//! Retained selection tests. All directories and AWS observations are generated.
use super::*;

#[test]
fn archive_layout_version_keeps_v1_distinct_from_complete_replacement_evidence() {
    let mut refs = BTreeMap::new();
    let reference = core::PrivateRef {
        sha256: "a".repeat(64),
        size_bytes: 1,
    };
    let v1 = br#"{"schema_version":1}"#;
    let v2 = br#"{"schema_version":2}"#;
    let v3 = br#"{"schema_version":3}"#;
    let v4 = br#"{"schema_version":4}"#;
    assert_eq!(archived_layout_version(v1, &refs).unwrap(), 1);
    assert!(archived_layout_version(v2, &refs).is_err());
    for key in ["replacement_work_observation", "replacement_manager_input"] {
        refs.insert(key.to_owned(), reference.clone());
        assert!(archived_layout_version(v1, &refs).is_err());
        assert!(archived_layout_version(v2, &refs).is_err());
    }
    refs.insert("replacement_store_observation".into(), reference.clone());
    assert_eq!(archived_layout_version(v2, &refs).unwrap(), 2);
    assert!(archived_layout_version(v3, &refs).is_err());
    assert!(archived_layout_version(v4, &refs).is_err());
    refs.insert("replacement_capture_observation".into(), reference);
    assert_eq!(archived_layout_version(v3, &refs).unwrap(), 3);
    assert_eq!(archived_layout_version(v4, &refs).unwrap(), 4);
    assert!(archived_layout_version(v1, &refs).is_err());
    assert!(archived_layout_version(v2, &refs).is_err());
    for name in refs.keys() {
        let mut partial = refs.clone();
        partial.remove(name);
        assert!(archived_layout_version(v3, &partial).is_err());
        assert!(archived_layout_version(v4, &partial).is_err());
    }
}

enum ArchivedLayout {
    HistoricalV2,
    PreservedV3,
    PreservedV3WithStoreRootCollision,
}

struct ArchiveFixture {
    _temp: tempfile::TempDir,
    archives: ArchiveStore,
    origin: Origin,
    config_path: PathBuf,
    layout: replacement_targets::Layout,
    target: TargetEnrollment,
    protected: Vec<PathBuf>,
    mounts: String,
}

impl ArchiveFixture {
    fn new() -> Self {
        Self::with_layout(ArchivedLayout::HistoricalV2)
    }

    fn with_layout(choice: ArchivedLayout) -> Self {
        let (mut layout, target, protected, mounts) = match choice {
            ArchivedLayout::HistoricalV2 => replacement_targets::tests::qualified_example(),
            _ => replacement_targets::tests::qualified_preserved_capture_example(),
        };
        let generated: Value = serde_json::from_slice(include_bytes!(
            "replacement_storage/cloud_fence_generated.json"
        ))
        .unwrap();
        let window = &generated["window"];
        layout.ebs_serial = window["ebs_serial"].as_str().unwrap().into();
        let generation = window["generation"].as_str().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("source.db");
        let source = crate::Store::create(&db, generation).unwrap();
        let mut plan = crate::canonical_storage::tests::plan(&source);
        if matches!(choice, ArchivedLayout::PreservedV3WithStoreRootCollision) {
            plan.artifacts.identity.inode = layout.require_preserved_capture().unwrap().inode;
        }
        let archive_dir = source.private_archives.root().to_path_buf();
        let plan_hash = source
            .private_archives
            .put(&record(&plan).unwrap())
            .unwrap()
            .sha256;
        drop(source);
        let archives = ArchiveStore::open(&archive_dir).unwrap();
        let roots = [
            ("/state/lab.sqlite3.artifacts", plan.artifacts.identity),
            (
                "/state/lab.sqlite3.provider-private",
                plan.provider_private.identity,
            ),
            (
                "/state/lab.sqlite3.legacy-private",
                plan.legacy_private.identity,
            ),
        ]
        .map(|(path, old)| DirectoryIdentity {
            path: path.into(),
            device: layout.state.device,
            inode: old.inode,
        });
        let anchor = StoreAnchor {
            schema_version: 1,
            generation: generation.into(),
            machine_id: window["machine_id"].as_str().unwrap().into(),
            ebs_serial: layout.ebs_serial.clone(),
            filesystem_root: "/rust-authority-2881/state".into(),
            state: layout.state.clone(),
            database: DirectoryIdentity {
                path: "/state/lab.sqlite3".into(),
                device: layout.state.device,
                inode: 130,
            },
            source_database: lab_artifacts::RootIdentity {
                device: plan.artifacts.identity.device,
                inode: 130,
            },
            owner_uid: 11001,
            owner_gid: 11001,
            roots,
            canonical_plan_sha256: plan_hash,
        };
        let control = Path::new("/etc/1sesh/olmo-campaign")
            .join(&layout.window)
            .join("controls");
        let config_path = control.join("activation-verifier.json");
        let verifier = json!({
            "schema_version":3,"profile":REPLACEMENT_OLMO,
            "work_root":"/olmo/verifier-work","capture_root":"/olmo/capture",
            "target_layout":FilePin{path:control.join("target-layout.json"),sha256:hash(&record(&layout).unwrap())},
            "document":generated_pin(&control,"activation"),"enrollment":generated_pin(&control,"enrollment"),
            "retirement_plan":generated_pin(&control,"retirement_plan"),
            "retirement_receipt":generated_pin(&control,"retirement_receipt"),
            "retirement_completion":generated_pin(&control,"retirement_completion")});
        let manager = json!({
            "storage": {
                "cut":{"generation":generation}, "mount":"/state","database":anchor.database.path,
                "machine_id":anchor.machine_id,"ebs_serial":anchor.ebs_serial,"filesystem_root":anchor.filesystem_root,
                "owner_uid":11001,"owner_gid":11001,"source_database":anchor.source_database,
                "journals":{"canonical_plan_sha256":anchor.canonical_plan_sha256}
            },
            "operational_verifier":{"path":config_path,"sha256":hash(&record(&verifier).unwrap())},
            "replacement_window":{"path":control.parent().unwrap().join("inputs/replacement-window.json"),
                                  "sha256":hash(&record(window).unwrap())}
        });
        let mut challenge = generated["challenge"].clone();
        let command = Envelope {
            schema_version: 2,
            command_id: "generated-olmo-activation".into(),
            command_type: "authority.handoff_activate".into(),
            expected_head: Some(challenge["head"].as_str().unwrap().into()),
            preconditions: BTreeMap::new(),
            payload: json!({"activation_sha256":window["activation_sha256"]}),
        };
        challenge["action_sha256"] = json!(request_hash(&command).unwrap());
        let mut observation = generated["observation"].clone();
        observation["challenge_sha256"] = json!(hash(&record(&challenge).unwrap()));
        let mut references = BTreeMap::new();
        for (name, bytes) in [
            ("verifier_config", record(&verifier).unwrap()),
            ("replacement_manager_input", record(&manager).unwrap()),
            ("replacement_store_observation", record(&anchor).unwrap()),
            (
                "replacement_work_observation",
                record(&target.work_root).unwrap(),
            ),
            ("replacement_fence_window", record(window).unwrap()),
            ("replacement_fence_challenge", record(&challenge).unwrap()),
            (
                "replacement_fence_observation",
                record(&observation).unwrap(),
            ),
        ] {
            put(&archives, &mut references, name, &bytes).unwrap();
        }
        if let Some(capture) = &layout.capture {
            put(&archives, &mut references, "replacement_capture_observation", &record(capture).unwrap()).unwrap();
        }
        // The target subproof consumes the command, generation and private references.
        // The full activation replay independently verifies the scientific document.
        let (_, doc, fence, _, _) = provenance::generated_fixture();
        let origin = Origin {
            schema_version: 1,
            profile: REPLACEMENT_OLMO.into(),
            command,
            generation: generation.into(),
            opening_sha256: "a".repeat(64),
            source_records_sha256: "b".repeat(64),
            references,
            evidence: core::Evidence::Activate {
                document: doc,
                fence,
                origin_sha256: String::new(),
                private_objects: vec![],
            },
        };
        Self {
            _temp: temp,
            archives,
            origin,
            config_path,
            layout,
            target,
            protected,
            mounts,
        }
    }

    fn check(&self) -> Result<(), LabError> {
        let raw = record(&self.layout)?;
        assert_eq!(archived_layout_version(&raw, &self.origin.references)?, u64::from(self.layout.schema_version));
        replay_replacement_target(
            &self.origin,
            &self.archives,
            &self.config_path,
            &raw,
            &self.target,
            &self.protected,
            self.mounts.as_bytes(),
        )
    }

    fn change(&mut self, key: &str, edit: impl FnOnce(&mut Value)) {
        let mut value: Value =
            parse(&retained(&self.archives, &self.origin.references, key).unwrap()).unwrap();
        edit(&mut value);
        self.origin.references.remove(key).unwrap();
        put(
            &self.archives,
            &mut self.origin.references,
            key,
            &record(&value).unwrap(),
        )
        .unwrap();
    }
}

fn generated_pin(dir: &Path, name: &str) -> FilePin {
    FilePin {
        path: dir.join(format!("{name}.json")),
        sha256: hash(name.as_bytes()),
    }
}

#[test]
fn retained_replacement_joins_actual_archive_and_selected_verifier() {
    let mut f = ArchiveFixture::new();
    f.check().unwrap();
    for profile in [REPLACEMENT_ROLE, LINUX_CHECKER] {
        f.origin.profile = profile.into();
        assert!(f.check().is_err());
    }
    f.origin.profile = REPLACEMENT_OLMO.into();
    let original = f
        .origin
        .references
        .remove("replacement_work_observation")
        .unwrap();
    assert!(f.check().is_err());
    f.origin
        .references
        .insert("replacement_work_observation".into(), original);
    f.target.capability_id = "generated-tiny".into();
    assert!(f.check().is_err());
}

#[test]
fn retained_preserved_capture_requires_its_own_observation_and_exact_inode() {
    let mut f = ArchiveFixture::with_layout(ArchivedLayout::PreservedV3);
    f.check().unwrap();
    let complete = f.origin.references.clone();
    for key in ["replacement_work_observation", "replacement_capture_observation", "replacement_store_observation", "replacement_manager_input"] {
        f.origin.references.remove(key).unwrap();
        assert!(f.check().is_err(), "missing {key}");
        f.origin.references = complete.clone();
    }
    f.change("replacement_capture_observation", |v| v["inode"] = json!(262215));
    assert!(f.check().is_err());
    f.origin.references = complete;
    let source = "/rust-authority-2881/control/activation-capture-2889";
    f.mounts = f.mounts.replace(source, &format!("/olmo-campaign-runtime/{}/capture", f.layout.window));
    assert!(f.check().is_err());
}

#[test]
fn retained_preserved_capture_must_be_distinct_from_the_canonical_artifact_store() {
    let f = ArchiveFixture::with_layout(ArchivedLayout::PreservedV3WithStoreRootCollision);
    let anchor: StoreAnchor = parse(&retained(&f.archives, &f.origin.references, "replacement_store_observation").unwrap()).unwrap();
    anchor.verify_archived_roots(&f.archives).unwrap();
    assert_eq!(anchor.roots[0].inode, f.layout.require_preserved_capture().unwrap().inode);
    let error = f.check().unwrap_err();
    assert!(error.to_string().contains("capture directory aliases the Store"), "{error}");
}

#[test]
fn rehashed_private_observation_and_manager_files_must_match_their_independent_sources() {
    let mut f = ArchiveFixture::new();
    f.check().unwrap();
    let original = f.origin.references.clone();
    for (key, attribute) in [
        ("verifier_config", "profile"),
        ("replacement_work_observation", "inode"),
        ("replacement_store_observation", "state"),
        ("replacement_manager_input", "operational_verifier"),
        ("replacement_fence_observation", "challenge_sha256"),
    ] {
        f.change(key, |v| match attribute {
            "profile" => v[attribute] = json!(REPLACEMENT_ROLE),
            "inode" => v[attribute] = json!(333),
            "state" => v[attribute]["inode"] = json!(334),
            "operational_verifier" => v[attribute]["sha256"] = json!("f".repeat(64)),
            _ => v[attribute] = json!("e".repeat(64)),
        });
        assert!(
            f.check().is_err(),
            "{key} was accepted despite different {attribute}"
        );
        f.origin.references = original.clone();
    }
    // This valid JSON hashes correctly and its other two paths do not change.
    // The original canonical plan provides the independent inode for the third root.
    f.change("replacement_store_observation", |v| {
        v["roots"][2]["inode"] = json!(500)
    });
    assert!(f.check().is_err());
}

#[test]
fn selected_numerical_directory_and_canonical_roots_cannot_be_the_same_inode() {
    let mut f = ArchiveFixture::new();
    let observed: StoreAnchor = parse(
        &retained(
            &f.archives,
            &f.origin.references,
            "replacement_store_observation",
        )
        .unwrap(),
    )
    .unwrap();
    let duplicate = observed.roots[1].inode;
    f.target.work_root.inode = duplicate;
    f.change("replacement_work_observation", |v| {
        v["inode"] = json!(duplicate)
    });
    assert!(f.check().is_err());
}

#[test]
fn manager_and_anchor_cannot_substitute_a_different_filesystem_root_than_the_mount_record() {
    let mut f = ArchiveFixture::new();
    let other = "/other-science/state";
    f.change("replacement_store_observation", |v| {
        v["filesystem_root"] = json!(other)
    });
    f.change("replacement_manager_input", |v| {
        v["storage"]["filesystem_root"] = json!(other)
    });
    assert!(f.check().is_err());
}
