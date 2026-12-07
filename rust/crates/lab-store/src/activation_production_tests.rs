//! Composed generated production-origin replay; no live authority or observer.
//!
//! Real private ArchiveStore objects carry the complete retained proof graph.
//! The source provenance, interpreter/source bytes, directory identities,
//! mountinfo, checker enrollment and reply are generated test evidence. No
//! interpreter, checker, socket, provider or worker is invoked. This qualifies
//! retained consistency only, not an installed Linux fence or historical audit.
use super::*;
use crate::retired_source_checker::{ExpectedBindings, FileIdentity, ObservedResponse};

struct ReplayFixture {
    _temp: tempfile::TempDir,
    archives: ArchiveStore,
    origin: Origin,
    opening: lab_core::handoff::HandoffData,
    missing_socket: PathBuf,
}

fn digest(c: char) -> String {
    c.to_string().repeat(64)
}

fn file_pin(name: &str, bytes: &[u8]) -> Value {
    json!({"path":format!("/var/lib/generated/control/{name}.json"),"sha256":hash(bytes)})
}

fn tiny_release_fixture(executable: &str) -> (tiny_release::Release, BTreeMap<String, Vec<u8>>, Vec<u8>) {
    let interpreter = b"generated interpreter bytes; never executable\n".to_vec();
    let sources: BTreeMap<_, _> = tiny_release::SOURCE_FILES
        .iter()
        .map(|name| ((*name).to_owned(), format!("# generated inert {name}\n").into_bytes()))
        .collect();
    let mut release = tiny_release::Release {
        schema_version: 1,
        adapter: "rust_tiny_local_v1".into(),
        executable: executable.into(),
        python: "generated Python metadata; never invoked".into(),
        interpreter_sha256: hash(&interpreter),
        torch_version: "generated-0".into(),
        numpy_version: "generated-0".into(),
        source_sha256: sources.iter().map(|(name, bytes)| (name.clone(), hash(bytes))).collect(),
        release_sha256: digest('0'),
    };
    let mut document = serde_json::to_value(&release).unwrap();
    document.as_object_mut().unwrap().remove("release_sha256");
    release.release_sha256 = hash(&record(&document).unwrap());
    tiny_release::validate_release(&release).unwrap();
    (release, sources, interpreter)
}

fn fixed_fixture(release: &tiny_release::Release, fault: &str) -> (Value, BTreeMap<String, Vec<u8>>) {
    let launcher = b"# generated fixed worker launcher";
    let shim = b"# generated stdio source";
    let supervisor = b"# generated host supervisor source";
    let prefix = "/opt/onesesh-tiny-stdio";
    let python = "/usr/local/bin/python3.12";
    let image = record(&json!({"os":"linux","architecture":"amd64",
        "config":{"User":if fault == "root" {"0"} else {"10001:10001"}, "WorkingDir":prefix,
            "Entrypoint":[python,"-I","-B",format!("{prefix}/worker.py")]},
        "rootfs":{"type":"layers","diff_ids":[format!("sha256:{}", digest('3'))]}})).unwrap();
    let manifest = record(&json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
        "config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":image.len(),
            "digest":format!("sha256:{}",if fault == "crossed-manifest" {digest('1')} else {hash(&image)})},
        "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":42,
            "digest":format!("sha256:{}",digest('2'))}]})).unwrap();
    let use_manifest = ["manifest","crossed-manifest"].contains(&fault);
    let image_id = format!("sha256:{}", if use_manifest {hash(&manifest)} else {hash(&image)});
    let mut files: BTreeMap<_,_> = release.source_sha256.iter().map(|(k,v)|
        (format!("{prefix}/research_lab/{k}"), v.clone())).collect();
    files.insert(python.into(), release.interpreter_sha256.clone());
    files.insert(format!("{prefix}/worker.py"), hash(launcher));
    files.insert(format!("{prefix}/research_lab/rust_tiny_stdio_v1.py"), hash(shim));
    if fault == "extra-file" {
        files.insert(format!("{prefix}/sitecustomize.py"), hash(b"extra source"));
    }
    let readback = record(&json!({"schema_version":1,"profile":"fixed_tiny_image_files_v1",
        "image_id":if fault == "other-image" {format!("sha256:{}",digest('a'))} else {image_id.clone()},
        "installed_files":files})).unwrap();
    let envelope = record(&json!({"schema_version":2,"profile":"fixed_host_tiny_target_archive_v2",
        "supervisor_source_sha256":hash(supervisor),"stdio_source_sha256":hash(shim),
        "worker_launcher_sha256":hash(launcher),"image_readback_sha256":hash(&readback),
        "oci_config_sha256":hash(&image)})).unwrap();
    let config = record(&json!({"schema_version":1,"profile":"fixed_tiny_host_supervisor_v1",
        "peer_uid":if fault=="peer" {11002} else {11001},"image_id":image_id,
        "adapter_release_sha256":release.release_sha256,"docker_client_sha256":digest('c')})).unwrap();
    let sender = json!({"schema_version":2,"profile":tiny_release::FIXED_V2, "supervisor_sha256":hash(&config),
        "work_root":"/var/lib/generated/scratch/tiny","release":release,"target_evidence_sha256":hash(&envelope)});
    let mut objects: BTreeMap<_, _> = [("fixed_host_config",config), ("fixed_host_target_v2",envelope), ("fixed_host_oci_config",image),
         ("fixed_host_image_readback",readback), ("fixed_host_supervisor_source",supervisor.to_vec()),
         ("fixed_host_stdio_source",shim.to_vec()), ("fixed_host_worker_launcher",launcher.to_vec())]
            .into_iter().map(|(name,bytes)|(name.to_owned(),bytes)).collect();
    if use_manifest { objects.insert("fixed_host_oci_manifest".into(),manifest); }
    (sender,objects)
}

impl ReplayFixture {
    fn new() -> Self {
        Self::selected(None)
    }
    fn selected(fixed: Option<&str>) -> Self {
        let (release, sources, interpreter) = tiny_release_fixture(if fixed.is_some() {
            "/usr/local/bin/python3.12" } else { "/usr/bin/generated-python" });
        let (adapter, extra_objects) = match fixed {
            Some(fault) => fixed_fixture(&release, fault),
            None => (json!({"schema_version":1,"source_root":"/var/lib/generated/control/tiny-source",
                "work_root":"/var/lib/generated/scratch/tiny","release":release}), BTreeMap::new()),
        };
        Self::assembled(fixed.is_some(), release, sources, interpreter, adapter, extra_objects)
    }
    fn assembled(fixed: bool, release: tiny_release::Release, sources: BTreeMap<String,Vec<u8>>,
        interpreter: Vec<u8>, adapter: Value, extra_objects: BTreeMap<String,Vec<u8>>) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let archives = ArchiveStore::create(&temp.path().join("private-archives")).unwrap();
        let missing_socket = temp.path().join("not-installed-checker/check.sock");
        assert!(!missing_socket.exists());
        let (mut controls, mut doc, fence, opening_document, handoff_id) = provenance::generated_fixture();
        let adapter_bytes = record(&adapter).unwrap();
        let target = TargetEnrollment {
            capability_id: "generated-tiny".into(),
            adapter_config: FilePin {
                path: if fixed {tiny_release::FIXED_SENDER_PATH} else {"/var/lib/generated/control/tiny.json"}.into(),
                sha256: hash(&adapter_bytes),
            },
            work_root: DirectoryIdentity {
                path: "/var/lib/generated/scratch/tiny".into(),
                device: 66305,
                inode: 20,
            },
        };
        doc.obligation_mapping_sha256 = source_records_sha256(&[]).unwrap();
        let enrollment = Enrollment {
            schema_version: 1,
            profile: "linux_operational_enrollment_v1".into(),
            handoff_id: handoff_id.clone(),
            source_records_sha256: doc.obligation_mapping_sha256.clone(),
            targets: vec![target.clone()],
        };
        doc.enrollment_sha256 = hash(&record(&enrollment).unwrap());
        doc.capabilities = vec![core::Capability::Tiny {
            evaluation_release_sha256: None,
            capability_id: target.capability_id.clone(),
            adapter_release_sha256: release.release_sha256.clone(),
            target_enrollment_sha256: target_sha256(&target).unwrap(),
            maximum_timeout_seconds: 60,
            maximum_input_bytes: 1024 * 1024,
            maximum_output_bytes: 1024 * 1024,
            maximum_reservation_nano_usd: lab_accounting::Money::ZERO,
        }];
        core::validate_document(&doc).unwrap();
        controls.insert("document".into(), record(&doc).unwrap());
        controls.insert("enrollment".into(), record(&enrollment).unwrap());
        let layout = targets::Layout {
            schema_version: 1,
            profile: "private_linux_tiny_target_layout_v1".into(),
            alias: DirectoryIdentity { path: "/var/lib/generated".into(), device: 66305, inode: 10 },
            host_mount: "/srv/generated".into(),
            filesystem_root: "/authority".into(),
            mount_major: 259,
            mount_minor: 1,
        };
        controls.insert("target_layout".into(), record(&layout).unwrap());
        let command = Envelope {
            schema_version: 2,
            command_id: "generated-activation".into(),
            command_type: "authority.handoff_activate".into(),
            expected_head: None,
            preconditions: BTreeMap::new(),
            payload: json!({"activation_sha256":core::document_id(&doc).unwrap()}),
        };
        let expected = ExpectedBindings {
            activation_sha256: core::document_id(&doc).unwrap(),
            enrollment_sha256: doc.enrollment_sha256.clone(),
            target_generation: doc.target_generation.clone(),
            target_release_sha256: doc.target_release_sha256.clone(),
            checker_config_sha256: digest('a'),
            checker_release_sha256: doc.verifier_sha256.clone(),
            daemon_executable_sha256: digest('c'),
            boot_id: fence.boot_id.clone(),
            retirement_plan_sha256: doc.retirement_plan_sha256.clone(),
            retirement_receipt_sha256: doc.retirement_receipt_sha256.clone(),
            retirement_completion_sha256: doc.retirement_completion_sha256.clone(),
            source_fence_fingerprint_sha256: fence.source_fence_fingerprint_sha256.clone(),
        };
        assert_ne!(expected.daemon_executable_sha256, expected.target_release_sha256);
        let client = ClientEnrollment {
            schema_version: 1,
            profile: "retired_source_checker_client_v1".into(),
            socket_path: missing_socket.clone(),
            socket_identity: FileIdentity { device: 1, inode: 50 },
            socket_directory_identity: FileIdentity { device: 1, inode: 51 },
            client_uid: 11001,
            client_gid: 11001,
            timeout_seconds: 1,
            expected: expected.clone(),
        };
        let client_bytes = record(&client).unwrap();
        let response = ObservedResponse {
            schema_version: 1,
            profile: "retired_source_check_response_v1".into(),
            status: "observed".into(),
            nonce: digest('b'),
            command_request_sha256: request_hash(&command).unwrap(),
            activation_sha256: expected.activation_sha256,
            enrollment_sha256: expected.enrollment_sha256,
            checker_config_sha256: expected.checker_config_sha256,
            checker_release_sha256: expected.checker_release_sha256,
            target_generation: expected.target_generation,
            target_release_sha256: expected.target_release_sha256,
            daemon_executable_sha256: expected.daemon_executable_sha256,
            boot_id: expected.boot_id,
            retirement_plan_sha256: expected.retirement_plan_sha256,
            retirement_receipt_sha256: expected.retirement_receipt_sha256,
            retirement_completion_sha256: expected.retirement_completion_sha256,
            source_fence_fingerprint_sha256: expected.source_fence_fingerprint_sha256,
            access_observation_sha256: digest('d'),
            // Deliberately ancient retained times: no current clock or fresh
            // observation is involved in the replay contract.
            started_monotonic_ns: 1,
            completed_monotonic_ns: 2,
            current_selected_access_closed: true,
            full_archive_rehashed: false,
            outer_terminal_authenticated_by_enrollment: true,
            authority_activated: false,
            dispatch_authorized: false,
        };
        let mut extra = serde_json::Map::new();
        for spec in provenance::REQUIRED_EVIDENCE {
            if spec.capture_path.is_none()
                && !["retirement_plan", "retirement_receipt", "retirement_completion"].contains(&spec.name)
            {
                extra.insert(spec.name.into(), file_pin(spec.name, &controls[spec.name]));
            }
        }
        let config_path = PathBuf::from("/var/lib/generated/control/verifier.json");
        let config_json = json!({"schema_version":2,"profile":LINUX_CHECKER,
            "document":file_pin("document",&controls["document"]),
            "enrollment":file_pin("enrollment",&controls["enrollment"]),
            "retirement_plan":file_pin("retirement_plan",&controls["retirement_plan"]),
            "retirement_receipt":file_pin("retirement_receipt",&controls["retirement_receipt"]),
            "retirement_completion":file_pin("retirement_completion",&controls["retirement_completion"]),
            "capture_root":"/var/lib/generated/control/custody-copy",
            "work_root":"/var/lib/generated/scratch/verification",
            "python":null,"fixture_access":null,
            "checker_client":file_pin("checker-client",&client_bytes),
            "production_provenance":extra,
            "target_layout":file_pin("target-layout",&controls["target_layout"])});
        let config_bytes = record(&config_json).unwrap();
        let config: Config = parse(&config_bytes).unwrap();
        validate_config(&config).unwrap();
        let paths = if fixed { fixed_host::protected_paths() } else {
            vec!["/var/lib/generated/control/tiny-source".into(), release.executable.clone().into()]
        };
        let protected = target_paths(&controls, &target, &paths, &config, &config_path).unwrap();
        let mounts = b"9 0 259:1 / /srv/generated ro,noexec,nosuid,nodev - ext4 /dev/generated rw\n1 0 259:1 /authority /var/lib/generated ro,noexec,nosuid,nodev - ext4 /dev/generated rw\n2 1 259:1 /authority/state /var/lib/generated/state rw,noexec,nosuid,nodev - ext4 /dev/generated rw\n3 1 259:1 /authority/scratch /var/lib/generated/scratch rw,noexec,nosuid,nodev - ext4 /dev/generated rw\n4 1 259:1 /authority/control /var/lib/generated/control ro,noexec,nosuid,nodev - ext4 /dev/generated rw\n";
        let mut refs = BTreeMap::new();
        for (name, bytes) in extra_objects {
            put(&archives, &mut refs, &name, &bytes).unwrap();
        }
        for (name, bytes) in &controls {
            put(&archives, &mut refs, name, bytes).unwrap();
        }
        for (name, bytes) in [
            ("verifier_config", config_bytes),
            ("verifier_config_path", record(&config_path).unwrap()),
            ("target_mounts", mounts.to_vec()),
            ("target_protected_paths", record(&protected).unwrap()),
            ("target_generated-tiny", adapter_bytes),
            ("tiny_interpreter", interpreter),
            ("checker_client", client_bytes),
            ("checker_response", record(&response).unwrap()),
        ] {
            put(&archives, &mut refs, name, &bytes).unwrap();
        }
        for (name, bytes) in sources {
            put(&archives, &mut refs, &format!("tiny_source:{name}"), &bytes).unwrap();
        }
        put(&archives, &mut refs, &format!("legacy_{}", hash(provenance::GENERATED_ARTIFACT)),
            provenance::GENERATED_ARTIFACT).unwrap();
        let opening: lab_core::handoff::HandoffData = serde_json::from_value(json!({
            "handoff_id":handoff_id,"document":opening_document,
            "authority":{"ceiling_nano_usd":100,"released_nano_usd":100},
            "opening_totals":{"nominal_reservation_nano_usd":"0","reserved_nano_usd":"0","spent_nano_usd":"0"},
            "imported_execution_ids":[],"restrictions_id":digest('e'),"private_objects":[]
        })).unwrap();
        let origin = Origin {
            schema_version: 1,
            profile: LINUX_CHECKER.into(),
            command,
            generation: doc.target_generation.clone(),
            opening_sha256: opening.handoff_id.clone(),
            source_records_sha256: doc.obligation_mapping_sha256.clone(),
            references: refs,
            evidence: core::Evidence::Activate {
                document: doc,
                fence,
                origin_sha256: String::new(),
                private_objects: vec![],
            },
        };
        Self { _temp: temp, archives, origin, opening, missing_socket }
    }

    fn check(&self) -> Result<(), LabError> {
        replay(&self.origin, &self.opening, &self.archives)
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        retained(&self.archives, &self.origin.references, name).unwrap()
    }

    // Rehash and retain a changed object, so negatives must detect broken joins
    // rather than merely failing ArchiveStore's content-address verification.
    fn replace(&mut self, name: &str, bytes: &[u8]) {
        assert!(self.origin.references.remove(name).is_some());
        put(&self.archives, &mut self.origin.references, name, bytes).unwrap();
    }

    fn change_json(&mut self, name: &str, change: impl FnOnce(&mut Value)) {
        let mut value: Value = serde_json::from_slice(&self.bytes(name)).unwrap();
        change(&mut value);
        self.replace(name, &record(&value).unwrap());
    }

    fn assert_refused(&self, expected: &str) {
        let result = self.check();
        assert!(result.is_err(), "unexpected retained replay acceptance");
        let actual = result.unwrap_err().to_string();
        assert!(actual.contains(expected), "wrong refusal boundary: expected {expected:?}, got {actual:?}");
    }
}

#[test]
fn fixed_host_v2_replays_only_the_complete_selected_archive() {
    let mut fixture = ReplayFixture::selected(Some(""));
    fixture.check().unwrap();
    assert!(!fixture.missing_socket.exists());
    for name in ["fixed_host_target_v2","fixed_host_config","fixed_host_oci_config",
        "fixed_host_image_readback","fixed_host_supervisor_source","fixed_host_stdio_source","fixed_host_worker_launcher"] {
        let reference = fixture.origin.references.remove(name).unwrap();
        fixture.assert_refused("retained fixed host evidence differs");
        fixture.origin.references.insert(name.into(), reference);
    }
    fixture.replace("tiny_source:backends/tiny_worker.py", b"changed numerical source");
    fixture.assert_refused("retained Tiny source differs");
}

#[test]
fn fixed_host_v2_refuses_rehashed_crossed_posture_and_install_records() {
    ReplayFixture::selected(Some("manifest")).check().unwrap();
    for (change, refusal) in [("root","image configuration differs"), ("peer","fixed supervisor differs"),
        ("other-image","fixed image files differ"), ("extra-file","fixed image files differ"),
        ("crossed-manifest","retained fixed image manifest differs")] {
        ReplayFixture::selected(Some(change)).assert_refused(refusal);
    }
}

#[test]
#[ignore = "requires local image readback collected outside the test"]
fn collected_fixed_image_replays_with_generated_operational_provenance() {
    let directory = PathBuf::from(std::env::var_os("ONESESH_TINY_OBSERVED_IMAGE").unwrap());
    let read = |name: &str| {
        let p = directory.join(name);
        assert!(fs::metadata(&p).unwrap().len() <= 64*1024*1024);
        fs::read(p).unwrap()
    };
    let release: tiny_release::Release = parse(&read("release.json")).unwrap();
    tiny_release::validate_release(&release).unwrap();
    let sources = tiny_release::SOURCE_FILES.into_iter()
        .map(|name|(name.to_owned(),read(&format!("tiny_source/{name}")))).collect();
    let interpreter = read("tiny_interpreter");
    let mut objects: BTreeMap<_,_> = ["fixed_host_oci_manifest","fixed_host_oci_config","fixed_host_image_readback",
        "fixed_host_stdio_source","fixed_host_worker_launcher"].into_iter().map(|k|(k.to_owned(),read(k))).collect();
    // The host, checker and controls belong to the generated fixture. Only
    // image and numerical inputs come from the independently collected files.
    let supervisor = b"# generated host source, never deployed".to_vec();
    let host = record(&json!({"schema_version":1,"profile":"fixed_tiny_host_supervisor_v1","peer_uid":11001,
        "image_id":format!("sha256:{}",hash(&objects["fixed_host_oci_manifest"])),
        "adapter_release_sha256":release.release_sha256,"docker_client_sha256":digest('c')})).unwrap();
    let envelope = record(&json!({"schema_version":2,"profile":"fixed_host_tiny_target_archive_v2",
        "supervisor_source_sha256":hash(&supervisor),"stdio_source_sha256":hash(&objects["fixed_host_stdio_source"]),
        "worker_launcher_sha256":hash(&objects["fixed_host_worker_launcher"]),
        "image_readback_sha256":hash(&objects["fixed_host_image_readback"]),
        "oci_config_sha256":hash(&objects["fixed_host_oci_config"])})).unwrap();
    let sender = json!({"schema_version":2,"profile":tiny_release::FIXED_V2,"work_root":"/var/lib/generated/scratch/tiny",
        "release":release,"supervisor_sha256":hash(&host),"target_evidence_sha256":hash(&envelope)});
    objects.insert("fixed_host_supervisor_source".into(),supervisor);
    objects.insert("fixed_host_config".into(),host);
    objects.insert("fixed_host_target_v2".into(),envelope);
    let fixture = ReplayFixture::assembled(true,release,sources,interpreter,sender,objects);
    fixture.check().unwrap();
    assert!(!fixture.missing_socket.exists());
}

#[test]
fn fixed_sender_versions_are_closed_and_do_not_upgrade_implicitly() {
    let f = ReplayFixture::selected(Some(""));
    let mut doc: Value = parse(&f.bytes("target_generated-tiny")).unwrap();
    tiny_release::FixedSenderConfig::parse(&record(&doc).unwrap()).unwrap();
    doc["schema_version"] = json!(1);
    doc["profile"] = json!("fixed_host_tiny_sender_v1");
    assert!(tiny_release::FixedSenderConfig::parse(&record(&doc).unwrap()).is_err());
    doc["target_evidence_sha256"] = Value::Null;
    assert!(tiny_release::FixedSenderConfig::parse(&record(&doc).unwrap()).is_err());
    doc.as_object_mut().unwrap().remove("target_evidence_sha256");
    tiny_release::FixedSenderConfig::parse(&record(&doc).unwrap()).unwrap();
    doc["schema_version"] = json!(2);
    doc["profile"] = json!(tiny_release::FIXED_V2);
    assert!(tiny_release::FixedSenderConfig::parse(&record(&doc).unwrap()).is_err());
}

#[test]
fn complete_generated_origin_replays_from_actual_private_archive_without_live_checker() {
    let fixture = ReplayFixture::new();
    let before = record(&fixture.origin).unwrap();
    let private = ArtifactStore::create(&fixture._temp.path().join("private-origin")).unwrap();
    let saved = private.put(&before).unwrap();
    let retained_origin: Origin = parse(&private.read(&saved.sha256).unwrap()).unwrap();
    replay(&retained_origin, &fixture.opening, &fixture.archives).unwrap();
    assert_eq!(record(&fixture.origin).unwrap(), before);
    assert!(!fixture.missing_socket.exists());
    let (raw, rows) = inventory(&fixture.opening, &fixture.archives).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].sha256, hash(provenance::GENERATED_ARTIFACT));
    assert_eq!(rows[0].size_bytes, provenance::GENERATED_ARTIFACT.len() as u64);
    let core::Evidence::Activate { document, .. } = &fixture.origin.evidence else { panic!() };
    assert_eq!(hash(&raw), document.custody_index_sha256);
    let reopened = ArchiveStore::open(fixture.archives.root()).unwrap();
    let private = ArtifactStore::open(private.root()).unwrap();
    let retained_origin: Origin = parse(&private.read(&saved.sha256).unwrap()).unwrap();
    replay(&retained_origin, &fixture.opening, &reopened).unwrap();
}

#[test]
fn paired_releases_cannot_inherit_a_single_release_production_proof() {
    let mut fixture = ReplayFixture::new();
    fixture.check().unwrap();
    let core::Evidence::Activate { document, .. } = &mut fixture.origin.evidence else { panic!() };
    document.schema_version = 2;
    document.profile = core::PAIRED_TINY_PROFILE.into();
    let core::Capability::Tiny { adapter_release_sha256, evaluation_release_sha256, .. } =
        &mut document.capabilities[0] else { panic!() };
    *adapter_release_sha256 = core::MIXED_TRAIN.into();
    *evaluation_release_sha256 = Some(core::MIXED_DRAW.into());
    core::validate_document(document).unwrap();
    fixture.assert_refused("paired Tiny activation requires a qualified mixed worker target");
}

#[test]
fn provider_capability_is_refused_before_retained_tiny_proof_can_authorize_it() {
    let mut fixture = ReplayFixture::new();
    fixture.check().unwrap();
    let core::Evidence::Activate { document, .. } = &mut fixture.origin.evidence else { panic!() };
    let target = document.capabilities[0].target().to_owned();
    let (model, continuation) = lab_core::investigator::route_identity("anthropic_direct").unwrap();
    document.capabilities = vec![core::Capability::Provider {
        capability_id: "generated-provider".into(), route: "anthropic_direct".into(),
        model: model.into(), continuation_format: continuation.into(),
        adapter_release_sha256: digest('a'), account_reference: "generated-account".into(),
        target_enrollment_sha256: target, cost_bound_policy_sha256: digest('b'),
        maximum_timeout_seconds: 60, maximum_request_bytes: 1024, maximum_output_tokens: 64,
        minimum_reservation_nano_usd: lab_accounting::Money::new(1).unwrap(),
        maximum_reservation_nano_usd: lab_accounting::Money::new(2).unwrap(),
    }];
    core::validate_document(document).unwrap();
    let provider_document = record(document).unwrap();
    fixture.assert_refused("retained production document differs");
    // Even replacing the document with matching rehashed bytes cannot turn
    // the retained Tiny target enrollment into a Provider target.
    fixture.replace("document", &provider_document);
    fixture.assert_refused("unknown target capability");
}

#[test]
fn rehashed_verifier_config_cannot_change_control_layout_or_provenance_pins() {
    for pointer in ["/document/sha256", "/retirement_receipt/sha256",
        "/target_layout/sha256", "/production_provenance/producer_selection/sha256"] {
        let mut fixture = ReplayFixture::new();
        fixture.check().unwrap();
        fixture.change_json("verifier_config", |v| *v.pointer_mut(pointer).unwrap() = json!(digest('f')));
        fixture.assert_refused(if pointer.contains("target_layout") {
            "retained target layout pin differs"
        } else { "retained production control pin differs" });
    }
}

#[test]
fn rehashed_layout_cannot_escape_its_pin_or_the_observed_mount_mapping() {
    let mut fixture = ReplayFixture::new();
    fixture.check().unwrap();
    fixture.change_json("target_layout", |v| v["host_mount"] = json!("/srv/other-generated"));
    fixture.assert_refused("retained target layout pin differs");
    let changed = hash(&fixture.bytes("target_layout"));
    fixture.change_json("verifier_config", |v| v["target_layout"]["sha256"] = json!(changed));
    // The actual /srv/generated mount remains in the observation. Changing the
    // enrolled host mount makes that real row an additional, unqualified alias;
    // the stricter alias inventory rejects it before the host-binding check.
    fixture.assert_refused("unqualified additional alias of the data filesystem");
}

#[test]
fn changed_original_provenance_still_refuses_after_its_content_pin_is_repaired() {
    let mut fixture = ReplayFixture::new();
    fixture.check().unwrap();
    fixture.change_json("producer_selection", |v| v["source_authority_sha256"] = json!(digest('f')));
    fixture.assert_refused("retained production control pin differs");
    let changed = hash(&fixture.bytes("producer_selection"));
    fixture.change_json("verifier_config", |v| {
        v["production_provenance"]["producer_selection"]["sha256"] = json!(changed);
    });
    assert!(fixture.check().is_err(), "a repaired object pin is not provenance authority");
}

#[test]
fn missing_or_rehashed_wrong_original_artifact_refuses_complete_custody() {
    for fault in ["missing_reference", "wrong_body", "missing_object"] {
        let mut fixture = ReplayFixture::new();
        fixture.check().unwrap();
        let name = format!("legacy_{}", hash(provenance::GENERATED_ARTIFACT));
        if fault == "wrong_body" {
            let mut wrong = provenance::GENERATED_ARTIFACT.to_vec();
            wrong[0] ^= 1;
            fixture.replace(&name, &wrong);
            fixture.assert_refused("retained production original differs");
        } else if fault == "missing_reference" {
            assert!(fixture.origin.references.remove(&name).is_some());
            fixture.assert_refused("production retained input missing");
        } else {
            let reference = &fixture.origin.references[&name];
            fs::remove_file(fixture.archives.root().join(&reference.sha256)).unwrap();
            assert!(fixture.check().is_err(), "a retained reference cannot replace missing private bytes");
        }
    }
}

#[test]
fn rehashed_interpreter_and_missing_source_cannot_weaken_tiny_release_closure() {
    let mut fixture = ReplayFixture::new();
    fixture.check().unwrap();
    fixture.replace("tiny_interpreter", b"other generated bytes");
    fixture.assert_refused("retained interpreter differs");
    let mut fixture = ReplayFixture::new();
    fixture.check().unwrap();
    assert!(fixture.origin.references.remove("tiny_source:backends/tiny_worker.py").is_some());
    fixture.assert_refused("production retained input missing");
}

#[test]
fn retained_reply_is_response_data_only_and_cannot_rebind_command_or_claim_authority() {
    let fixture = ReplayFixture::new();
    fixture.check().unwrap();
    // Explicit return type: historical bytes provide ObservedResponse, not the
    // private, non-cloneable FreshObservation needed by a new start/commit.
    let observed: ObservedResponse = crate::retired_source_checker::verify_retained_response(
        &fixture.bytes("checker_client"), &fixture.bytes("checker_response"),
        &request_hash(&fixture.origin.command).unwrap(),
    ).unwrap();
    assert_eq!((observed.started_monotonic_ns, observed.completed_monotonic_ns), (1, 2));
    assert!(!observed.authority_activated && !observed.dispatch_authorized);
    assert!(!fixture.missing_socket.exists());
    let mut changed = fixture.origin.command.clone();
    changed.command_id = "another-command".into();
    assert!(crate::retired_source_checker::verify_retained_response(
        &fixture.bytes("checker_client"), &fixture.bytes("checker_response"),
        &request_hash(&changed).unwrap(),
    ).is_err());
    for flag in ["authority_activated", "dispatch_authorized"] {
        let mut fixture = ReplayFixture::new();
        fixture.change_json("checker_response", |v| v[flag] = json!(true));
        fixture.assert_refused("checker response overclaims authority");
    }
}
