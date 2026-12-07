//! Actual default labd HTTP guest fixture; generated scientific/host inputs.
use super::staged_http_support::{request, request_status, Daemon};
use super::staged_lifecycle_linux_tests::{
    assert_child, now, planned_output_publication, publish, response_copy, seal_read_only, source,
    ANSWER, CAPTURE, CONTROL, EXCHANGE, RETENTION_PER_EXECUTION_BYTES, STORAGE_CONFIG,
};
use super::*;
use crate::existing_host::staged_seed_fixture::{ProvenanceSeed, StagedPolicyInputs};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
// Selected once in the new disposable fixture before geometry/window bytes
// are published. This is not renewal of an enrolled window or a live duration.
fn select_fixture_interval(geometry: &mut super::super::physical_capacity::Profile, selected_at: u64, paid: bool) -> (u64, u64, u64) {
    let duration = if paid { 120 } else { 70 };
    let from = selected_at.checked_sub(1).expect("fixture clock");
    let until = selected_at.checked_add(duration).expect("fixture clock overflow");
    geometry.valid_from_unix_seconds = from;
    geometry.valid_until_unix_seconds = until;
    (from, until, duration)
}

fn emit(kind: &str, value: Value, wait: bool) {
    let raw = record(&value).unwrap();
    assert!(raw.len() <= 524288);
    fs::write(format!("{EXCHANGE}.{kind}"), raw).unwrap();
    println!("ONESESH_STAGE:{kind}");
    std::io::stdout().flush().unwrap();
    if wait {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        assert_eq!(line, "continue\n");
    }
}
fn announce_host(r: &ObservedResponse, c: &Envelope) {
    let mut r = response_copy(r);
    r.command_request_sha256 = request_hash(c).unwrap();
    emit("host", serde_json::to_value(r).unwrap(), false);
}
fn canonical_host_snapshot(
    store: &Store,
    db: &Path,
    geometry: &super::super::physical_capacity::Profile,
) -> Value {
    static INDEX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let index = INDEX.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    assert!(index < 3);
    let local = staged_fixture_physics::canonical_from_store(store, db, geometry).unwrap();
    emit("canonical-host", json!({"index":index,"local":local}), true);
    let raw = fs::read(format!("/root-drill/staged-canonical-host-{index}.json")).unwrap();
    assert!(raw.len() <= 32768);
    serde_json::from_slice(&raw).unwrap()
}
fn parent_canonical_host(mut value: Value) -> Value {
    // Exact fixed paths only; parent reads metadata, never private record bodies.
    let base = Path::new("/root-drill/staged-volume/lab/state");
    let join = |v: &mut Value, path: &Path| {
        let prior: canonical_acquisition::Location = serde_json::from_value(v.clone()).unwrap();
        let actual = staged_fixture_setup::location(path).unwrap();
        assert_eq!((prior.device, prior.inode), (actual.device, actual.inode));
        assert_ne!(prior.mount_id, actual.mount_id);
        *v = serde_json::to_value(actual).unwrap();
    };
    for (i, suffix) in ["artifacts", "provider-private", "legacy-private"]
        .iter()
        .enumerate()
    {
        join(
            &mut value["observation"]["roots"][i]["location"],
            &base.join(format!("lab.sqlite3.{suffix}")),
        );
    }
    for (name, suffix) in [("database", ""), ("wal", "-wal"), ("shm", "-shm")] {
        if !value["observation"]["database"][name].is_null() {
            join(
                &mut value["observation"]["database"][name]["location"],
                &base.join(format!("lab.sqlite3{suffix}")),
            );
        }
    }
    value
}
fn layout_hash() -> String {
    sagrada_lab::sha256(&fs::read("/root-drill/staged-layout.json").unwrap())
}
fn apply_host_geometry(p: &mut super::super::physical_capacity::Profile, value: &Value) {
    use super::super::physical_capacity::Location;
    let h: Vec<Location> = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(h.len(), 8);
    let local = [
        p.primary.root,
        p.database.location,
        Location {
            device: p.artifacts.allocation.identity.device,
            inode: p.artifacts.allocation.identity.inode,
            mount_id: p.artifacts.mount_id,
        },
        Location {
            device: p.provider_private.allocation.identity.device,
            inode: p.provider_private.allocation.identity.inode,
            mount_id: p.provider_private.mount_id,
        },
        Location {
            device: p.legacy_private.allocation.identity.device,
            inode: p.legacy_private.allocation.identity.inode,
            mount_id: p.legacy_private.mount_id,
        },
        p.provider_workspaces.root,
        p.provider_workspaces.slot_journal,
        p.worker_journal.backing,
    ];
    for (a, b) in local.iter().zip(&h) {
        assert_eq!((a.device, a.inode), (b.device, b.inode));
        assert_ne!(
            a.mount_id, b.mount_id,
            "fixture must exercise actual distinct bind views"
        );
        assert_eq!(b.mount_id, h[0].mount_id);
    }
    p.primary.root = h[0];
    p.database.location = h[1];
    p.artifacts.mount_id = h[2].mount_id;
    p.provider_private.mount_id = h[3].mount_id;
    p.legacy_private.mount_id = h[4].mount_id;
    p.provider_workspaces.root = h[5];
    p.provider_workspaces.slot_journal = h[6];
    p.worker_journal.backing = h[7];
}
fn initialize_mapped_workspace(
    setup: &staged_fixture_setup::StorageSetup,
    geometry_hash: &str,
    layout_sha: &str,
) {
    // Use the verifier's selected owner-private Layout, not the root-owned
    // diagnostic copy. Both carry identical bytes but different custody roles.
    let config: crate::activation::Config =
        serde_json::from_slice(&fs::read(Path::new(CONTROL).join("verifier.json")).unwrap())
            .unwrap();
    let layout = config
        .target_layout
        .expect("fixture verifier selects Layout");
    assert_eq!(layout.path, Path::new(CONTROL).join("target-layout.json"));
    let metadata = fs::symlink_metadata(&layout.path).unwrap();
    assert!(metadata.is_file() && !metadata.file_type().is_symlink());
    assert_eq!(
        (
            metadata.uid(),
            metadata.gid(),
            metadata.mode() & 0o7777,
            metadata.nlink()
        ),
        (11001, 11001, 0o400, 1)
    );
    assert_eq!(layout.sha256, layout_sha);
    assert_eq!(
        sagrada_lab::sha256(&fs::read(&layout.path).unwrap()),
        layout.sha256
    );
    let mut child = Command::new(std::env::var_os("ONESESH_HTTP_DAEMON_INSTALLED").unwrap())
        .args([
            "provider-workspace-control-v1",
            "--workspace-action",
            "initialize-mapped-v2",
            "--workspace-root",
        ])
        .arg(&setup.workspace)
        .args([
            crate::provider_workspace::GEOMETRY_ARGUMENT,
            "/opt/onesesh-staged-storage/workspace-geometry.json",
            crate::provider_workspace::HASH_ARGUMENT,
            geometry_hash,
            "--generation",
            &setup.config.geometry.generation,
            "--workspace-adapter-release",
            &setup
                .config
                .geometry
                .provider_workspaces
                .adapter_release_sha256,
            "--workspace-layout",
            layout.path.to_str().unwrap(),
            "--workspace-layout-sha256",
            layout_sha,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "mapped workspace CLI refused: {status}");
            break;
        }
        if std::time::Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("mapped workspace CLI timeout");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let raw = fs::read(setup.workspace.join(".provider-workspace-slots-v1")).unwrap();
    assert!(raw.len() <= 4096);
    let header: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(header["schema_version"], 2);
    assert_eq!(header["layout_sha256"], layout_sha);
    assert_eq!(header["host_geometry"]["geometry_sha256"], geometry_hash);
}
#[test]
#[ignore = "only exact disposable default-daemon HTTP guest fixture"]
fn staged_http_child() {
    assert_eq!(
        std::env::var("ONESESH_STAGED_HTTP_CHILD").as_deref(),
        Ok("1")
    );
    assert_child();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap()
        .trim()
        .to_string();
    // Planning metadata only. Each actual request later binds the running daemon PID/executable.
    let image = staged_http_support::daemon_fact(0, &boot);
    let alias = Path::new("/root-drill/staged-target");
    let db = alias.join("state/lab.sqlite3");
    let mut seed = ProvenanceSeed::at_from(&boot, Some(&db), Some(source()));
    let mut inherited = seed.imported_preservation_snapshot();
    let paid = std::env::var("ONESESH_PAID_COMPOSITE").as_deref()==Ok("1");
    let mut mixed = seed.bind_mixed_target(
        &PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_EPISODE").unwrap()),
        &PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_SOURCES").unwrap()),
        &alias.join("scratch/worker"),
    );
    let mut fixture: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/collector6/owned_components.json"
    ))
    .unwrap();
    let mut client: crate::tiny_host_observer::ClientEnrollment =
        serde_json::from_value(fixture["client"].take()).unwrap();
    let mut response: ObservedResponse =
        serde_json::from_value(fixture["response"].take()).unwrap();
    let t = now();
    let mut setup = staged_fixture_setup::create_prepared(
        &mut seed.seed.store,
        &db,
        alias,
        &image.sha256,
        &boot,
        t,
        false,
    )
    .unwrap();
    let (window_from, window_until, fixture_window_seconds) = select_fixture_interval(&mut setup.config.geometry, t, paid);
    eprintln!("FIXED_DISPOSABLE_WINDOW selected_at={} from={} until={} duration={} whole_test=180 no_renewal=true paid={}", t, window_from, window_until, fixture_window_seconds, paid);
    if paid {
        let g=&mut setup.config.geometry;
        g.provider_workspaces.maximum_attempts=4;
        g.provider_private.allocation.new_lifecycle_growth=lab_artifacts::PublicationLimits{maximum_payload_bytes:537919488,maximum_files:48};
        g.provider_private.allocation.preparation_growth=lab_artifacts::PublicationLimits{maximum_payload_bytes:1152*1024*1024,maximum_files:6144};
        g.artifacts.allocation.preparation_growth=lab_artifacts::PublicationLimits{maximum_payload_bytes:128*1024*1024,maximum_files:6144};
        let bounds=g.bounds().unwrap();
        // Actual backing qualifies canonical custody only. Provider workspace
        // subprocess envelopes remain explicitly generated and are NOT exercised.
        let mut required=super::super::physical_capacity::Space::default();
        for part in [bounds.database,bounds.wal,bounds.shm,bounds.worker_backing,g.primary_metadata,g.primary_safety_slack].into_iter().chain(bounds.roots.iter().map(|r|r.total)) {
            required.bytes=required.bytes.checked_add(part.bytes).unwrap();required.inodes=required.inodes.checked_add(part.inodes).unwrap();
        }
        use std::os::fd::AsRawFd;
        let f=fs::File::open(alias.join("state")).unwrap();
        let mut stat=std::mem::MaybeUninit::<libc::statvfs>::uninit();
        assert_eq!(unsafe{libc::fstatvfs(f.as_raw_fd(),stat.as_mut_ptr())},0);
        let stat=unsafe{stat.assume_init()};
        let bytes=(stat.f_bavail as u64).checked_mul(stat.f_frsize as u64).unwrap();
        assert!(bytes>=required.bytes && stat.f_favail as u64>=required.inodes,"actual dedicated fixture filesystem lacks canonical custody headroom");
        eprintln!("PAID_FIXTURE_CANONICAL_CUSTODY_ONLY_CAPACITY required_bytes={} available_bytes={} required_inodes={} available_inodes={}",required.bytes,bytes,required.inodes,stat.f_favail);
    }
    // Parent observes the same actual objects through the root-only host view.
    // Child never guesses a mount ID or gains access to that protected view.
    emit("host-geometry", json!({"prepared":true}), true);
    let host: Value =
        serde_json::from_slice(&fs::read("/root-drill/staged-host-geometry.json").unwrap())
            .unwrap();
    apply_host_geometry(&mut setup.config.geometry, &host);
    let (_provider_temp, provider_config) = crate::provider_release::tests::fixture();
    let mut provider: Value = serde_json::from_slice(&fs::read(&provider_config).unwrap()).unwrap();
    provider["work_root"] = json!(setup.workspace);
    setup
        .config
        .geometry
        .provider_workspaces
        .adapter_release_sha256 = provider["release"]["release_sha256"]
        .as_str()
        .unwrap()
        .into();
    fs::write(&provider_config, record(&provider).unwrap()).unwrap();
    let absent_credential = PathBuf::from(
        provider["credentials"]["anthropic_direct"]["credential_file"]
            .as_str()
            .unwrap(),
    );
    assert!(!absent_credential.exists());
    let composite=std::env::var("ONESESH_COMPOSITE_HTTP").as_deref()==Ok("1");
    let mut issuer_files=BTreeMap::new();
    if composite {
        let m=fs::metadata(&setup.workspace).unwrap();
        let target=crate::activation::TargetEnrollment{capability_id:"generated-fable".into(),adapter_config:crate::activation::FilePin{path:provider_config.clone(),sha256:sagrada_lab::sha256(&record(&provider).unwrap())},work_root:crate::activation::DirectoryIdentity{path:setup.workspace.clone(),device:m.dev(),inode:m.ino()}};
        let reserve=lab_accounting::Money::new(11_028_160_000).unwrap();
        seed.activation.schema_version=4;seed.activation.profile=lab_core::activation::COMPOSITE_PROFILE.into();
        seed.activation.capabilities.push(lab_core::activation::Capability::Provider{capability_id:target.capability_id.clone(),route:"anthropic_direct".into(),model:"claude-fable-5-1".into(),continuation_format:"anthropic_messages_v1".into(),adapter_release_sha256:setup.config.geometry.provider_workspaces.adapter_release_sha256.clone(),account_reference:provider["credentials"]["anthropic_direct"]["account_reference"].as_str().unwrap().into(),target_enrollment_sha256:crate::activation::target_sha256(&target).unwrap(),cost_bound_policy_sha256:"a".repeat(64),maximum_timeout_seconds:60,maximum_request_bytes:4*1024*1024,maximum_output_tokens:512,minimum_reservation_nano_usd:reserve,maximum_reservation_nano_usd:reserve});
        mixed.enrollment.targets.push(target);
        seed.activation.enrollment_sha256=sagrada_lab::sha256(&record(&mixed.enrollment).unwrap());
        let(issuer,roles,token)=crate::fable_policy::generated_issuer_fixture(&seed.activation,"generated-fable",&record(&provider).unwrap(),t-1,t+1200,4).unwrap();
        let lab_core::activation::Capability::Provider{cost_bound_policy_sha256,..}=&mut seed.activation.capabilities[1] else{unreachable!()};*cost_bound_policy_sha256=sagrada_lab::sha256(&issuer);
        lab_core::activation::validate_document(&seed.activation).unwrap();
        seed.controls.insert("document".into(),record(&seed.activation).unwrap());seed.controls.insert("enrollment".into(),record(&mixed.enrollment).unwrap());
        let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&absent_credential).unwrap();f.write_all(&token).unwrap();f.sync_all().unwrap();
        issuer_files.insert(PathBuf::from(crate::fable_policy::ISSUER_PATH),issuer);
        for(role,bytes)in roles {issuer_files.insert(Path::new(crate::fable_policy::ISSUER_ROOT).join(role),bytes);}
    }
    let (checker, mut retired) = seed.generated_checker_fixture(&image);

    setup.config.geometry.bounds().unwrap();
    let geometry_raw = record(&setup.config.geometry).unwrap();
    let geometry_hash = sagrada_lab::sha256(&geometry_raw);
    let window = core::operating_window::Binding {
        schema_version: 1,
        profile: core::operating_window::PROFILE.into(),
        generation: seed.seed.store.info().unwrap().generation,
        window_id: "generated-owned-lifecycle".into(),
        manifest_sha256: "a".repeat(64),
        maximum_new_worker_starts: 4,
        valid_from_unix_seconds: window_from,
        valid_until_unix_seconds: window_until,
    };
    staged_fixture_physics::rebind_template(
        &mut response,
        &mut client,
        &setup.config.geometry,
        &window,
        &image,
        t,
    )
    .unwrap();
    client.activation_sha256 = sagrada_lab::sha256(&record(&seed.activation).unwrap());
    client.target_sha256 = crate::activation::target_sha256(&mixed.enrollment.targets[0]).unwrap();
    response.activation_sha256 = client.activation_sha256.clone();
    response.target_sha256 = client.target_sha256.clone();
    emit(
        "channels",
        json!({"collector":client,"checker":checker}),
        true,
    );
    let answer: Value = serde_json::from_slice(&fs::read(ANSWER).unwrap()).unwrap();
    client = serde_json::from_value(answer["collector"].clone()).unwrap();
    let checker_raw = record(&answer["checker"]).unwrap();
    let client_raw = record(&client).unwrap();
    let layout = fs::read("/root-drill/staged-layout.json").unwrap();
    let mut files = seed.protected_bundle(checker_raw, client_raw.clone(), layout);
    files.extend(issuer_files);
    files.insert(
        PathBuf::from(crate::tiny_release::MIXED_SENDER_PATH),
        mixed.sender.clone(),
    );
    files.insert(
        PathBuf::from("/opt/onesesh-staged-storage/workspace-geometry.json"),
        geometry_raw,
    );
    emit("publish", serde_json::to_value(files).unwrap(), true);
    initialize_mapped_workspace(&setup, &geometry_hash, &layout_hash());
    let workspace_header_before =
        fs::read(setup.workspace.join(".provider-workspace-slots-v1")).unwrap();

    let ac = seed.activation_command();
    let generation = seed.seed.store.info().unwrap().generation;
    let suspended = seed.suspend();
    let daemon = Daemon::start(&db, &generation, None);
    retired.command_request_sha256 = request_hash(&ac).unwrap();
    emit("retired", serde_json::to_value(&retired).unwrap(), false);
    let activated = request("/v2/handoff/commands", Some(&ac));
    assert_eq!(request("/v2/handoff/commands", Some(&ac)), activated);
    daemon.stop();
    let mut seed = suspended.resume();
    setup.config.legacy.handoff_id = seed.seed.handoff.handoff_id.clone();
    setup.config.legacy.standing_authority_sha256 = client
        .supervised_scope_selection
        .as_ref()
        .unwrap()
        .authority_reference
        .sha256
        .clone();
    setup.config.legacy.activation_id = client.activation_sha256.clone();
    setup.config.legacy.target_enrollment_sha256 = client.target_sha256.clone();
    setup.config.legacy.collector_release_sha256 = client.collector_release_sha256.clone();
    setup.config.legacy.channel_enrollment_sha256 = sagrada_lab::sha256(&client_raw);
    let marker = seed
        .seed
        .store
        .private_archives
        .install_partitioned_publication_allowance_v2(&setup.config.legacy.storage)
        .unwrap();
    let sender_sha = sagrada_lab::sha256(&mixed.sender);
    let installed_worker =
        super::super::resource_closure::plan_installed_worker_contract(&response, &sender_sha)
            .unwrap();
    let package = super::super::resource_closure::plan_resource_package_from_retained(
        &response,
        &client,
        &setup.config.geometry,
        &marker.stable_identity_sha256,
        &window,
        &sender_sha,
    )
    .unwrap();
    let expected_package_sha = sagrada_lab::sha256(&package);
    assert!(seed.seed.store.private_archives.read(&expected_package_sha).is_err());
    let planning_tip = seed.seed.store.info().unwrap();
    let response_raw = record(&response).unwrap();
    let configuration_raw = record(&setup.config).unwrap();
    let window_raw = record(&window).unwrap();
    // Exercise the public deployment entrypoint against the real committed
    // activation. Malformed selections must not publish or advance state.
    let mut missing = mixed.enrollment.clone(); missing.targets.clear();
    let mut duplicate = mixed.enrollment.clone(); duplicate.targets.push(duplicate.targets[0].clone());
    let mut wrong = mixed.enrollment.clone(); wrong.targets[0].capability_id = "unselected-member".into();
    let mut substituted = mixed.enrollment.clone(); substituted.targets[0].work_root.inode += 1;
    let mut invalid = vec![missing, duplicate, wrong, substituted];
    if composite {
        let mut cross = mixed.enrollment.clone();
        cross.targets[0].adapter_config = cross.targets[1].adapter_config.clone();
        invalid.push(cross);
    }
    for enrollment in invalid {
        assert!(seed.seed.store.stage_staged_resource_package_plan(
            &planning_tip, &response_raw, &client_raw, &configuration_raw,
            &window_raw, &mixed.sender, &record(&enrollment).unwrap(),
        ).is_err());
        assert_eq!(seed.seed.store.info().unwrap(), planning_tip);
        assert!(seed.seed.store.private_archives.read(&expected_package_sha).is_err());
    }
    let planning = seed.seed.store.stage_staged_resource_package_plan(
        &planning_tip, &response_raw, &client_raw, &configuration_raw,
        &window_raw, &mixed.sender, &record(&mixed.enrollment).unwrap(),
    ).unwrap();
    assert_eq!(seed.seed.store.info().unwrap(), planning_tip);
    assert_eq!(planning["resource_package_reference"]["sha256"], expected_package_sha);
    assert_eq!(planning["installed_worker"], serde_json::to_value(&installed_worker).unwrap());
    assert_eq!(seed.seed.store.private_archives.read(&expected_package_sha).unwrap(), package);
    for field in ["canonical_transition", "fresh_custody", "execution_authority", "financial_authority"] {
        assert_eq!(planning[field], false);
    }
    let package_sha = expected_package_sha;
    let policy = seed.staged_policy_template(StagedPolicyInputs {
        installed_worker,
        storage: setup.config.storage_binding().unwrap(),
        window: window.clone(),
        standing_authority_sha256: setup.config.legacy.standing_authority_sha256.clone(),
        collector_release_sha256: client.collector_release_sha256.clone(),
        resource_package_sha256: package_sha,
        sender_sha256: sender_sha,
        retained_bytes_per_execution: RETENTION_PER_EXECUTION_BYTES,
        authorized_host_until_unix_seconds: t + 1200,
    });
    let policy_raw = record(&policy).unwrap();
    let policy_sha = sagrada_lab::sha256(&policy_raw);
    assert!(seed.seed.store.private_archives.read(&policy_sha).is_err());
    let policy_command = seed.staged_enrollment_declaration_command(&policy);
    let policy_tip = seed.seed.store.info().unwrap();
    let policy_planning = seed.seed.store.stage_staged_policy_plan(
        &policy_tip, &policy_command, &policy_raw, &configuration_raw,
    ).unwrap();
    assert_eq!(seed.seed.store.info().unwrap(), policy_tip);
    assert_eq!(policy_planning["policy_reference"]["sha256"], policy_sha);
    assert_eq!(seed.seed.store.private_archives.read(&policy_sha).unwrap(), policy_raw);
    for field in ["canonical_transition", "enrolled", "fresh_custody", "execution_authority", "financial_authority"] {
        assert_eq!(policy_planning[field], false);
    }
    staged_fixture_setup::install_canonical(
        &mut seed.seed.store,
        &setup.config,
        &policy_sha,
        planned_output_publication(),
    )
    .unwrap();
    if paid {
        assert!(composite);
        let prepared=staged_paid_fixture::prepare(&mut seed,&provider);
        let issuer=fs::read(crate::fable_policy::ISSUER_PATH).unwrap();
        let (document,session)=seed.paid_session_declaration("generated-fable","paid-agent","paid-context",&prepared.request,&record(&provider).unwrap(),&issuer,t-1,t+1200,4);
        emit("paid-session",json!({"sha256":document.cost_policy_sha256,"bytes":session}),true);
        let verifier=crate::activation::FixedOperationalVerifier::load(&Path::new(CONTROL).join("verifier.json")).unwrap();
        let token=fs::read(&absent_credential).unwrap(); // Generated isolated token only.
        staged_paid_fixture::run(&mut seed,prepared,&document,&provider_config,&verifier,&token,|command|{
            retired.command_request_sha256=request_hash(command).unwrap();
            emit("retired",serde_json::to_value(&retired).unwrap(),false);
        });
        let after=seed.imported_preservation_snapshot();
        assert_eq!(after["inherited_rows"],inherited["inherited_rows"]);
        // New paid holds are expected and remain held; old imported250 is not refunded.
        assert_eq!(after["budget_totals"]["reserved_nano_usd"],json!((250u64+4*11_028_160_000u64).to_string()));
        inherited=after;
        eprintln!("PAID_PHASE_BEFORE_SECOND_DAEMON: four collected responses, three continuations, Store.verify passed, financial holds retained; no provider effect");
    }
    let config_raw = record(&setup.config).unwrap();
    emit("storage", json!({"bytes":config_raw}), true);

    let config_sha = sagrada_lab::sha256(&config_raw);
    let db_profile = seed
        .seed
        .store
        .database_capacity_status()
        .unwrap()
        .unwrap()
        .profile_sha256;
    let canonical_sha = seed
        .seed
        .store
        .canonical_storage_status()
        .unwrap()
        .plan_sha256;
    let command = seed.staged_enrollment_command(&policy);
    let concurrent_input = seed.command(
        "http-during-acquisition",
        "session.create",
        json!({"session_id":"http-during-acquisition"}),
        ["session:http-during-acquisition".into()],
    );
    eprintln!("SECOND_DAEMON_PREPARATION: current database and canonical profile hashes selected; actual Store still held by fixture");
    let canonical = canonical_host_snapshot(&seed.seed.store, &db, &setup.config.geometry);
    staged_fixture_physics::complete_native(&mut response, &setup.config.geometry, canonical)
        .unwrap();
    let suspended = seed.suspend();
    eprintln!("SECOND_DAEMON_PREPARATION: fixture Store writer dropped; starting default daemon with full storage and provider configuration");
    let daemon = Daemon::start_with_provider(
        &db,
        &generation,
        Some((&config_sha, &db_profile, &canonical_sha, &setup.workspace)),
        Some((&provider_config, &geometry_hash)),
    );
    staged_fixture_physics::rebind_template(
        &mut response,
        &mut client,
        &setup.config.geometry,
        &window,
        &daemon.fact(&boot),
        now(),
    )
    .unwrap();
    let mut barrier_response = response_copy(&response);
    barrier_response.command_request_sha256 = request_hash(&command).unwrap();
    emit(
        "host-input",
        json!({"response":barrier_response,"input":concurrent_input}),
        false,
    );
    let (status, refusal) = request_status("/v2/execution/commands", Some(&command));
    eprintln!(
        "HTTP_STALE_CAPTURE_REFUSAL status={} body={}",
        status, refusal
    );
    assert_eq!(status, 400);
    assert_eq!(refusal["error"], "invalid");
    assert!(
        matches!(
            refusal["message"].as_str(),
            Some("staged expected head changed" | "storage inspection expected head changed")
        ),
        "expected held-capture current-head refusal, got {}",
        refusal
    );
    daemon.stop();
    let seed = suspended.resume();
    assert!(seed
        .seed
        .store
        .entity("session:http-during-acquisition")
        .unwrap()
        .is_some());
    assert!(seed
        .seed
        .store
        .entity(&format!("existing_host_staged_policy:{policy_sha}"))
        .unwrap()
        .is_none());
    assert!(seed
        .seed
        .store
        .receipt(&command.command_id)
        .unwrap()
        .is_none());
    let mut command = seed.staged_enrollment_command(&policy);
    command.command_id = "enroll-staged-after-concurrent-input".into();
    let canonical = canonical_host_snapshot(&seed.seed.store, &db, &setup.config.geometry);
    staged_fixture_physics::complete_native(&mut response, &setup.config.geometry, canonical)
        .unwrap();
    let suspended = seed.suspend();
    let daemon = Daemon::start_with_provider(
        &db,
        &generation,
        Some((&config_sha, &db_profile, &canonical_sha, &setup.workspace)),
        Some((&provider_config, &geometry_hash)),
    );
    staged_fixture_physics::rebind_template(
        &mut response,
        &mut client,
        &setup.config.geometry,
        &window,
        &daemon.fact(&boot),
        now(),
    )
    .unwrap();
    announce_host(&response, &command);
    let enrolled = request("/v2/execution/commands", Some(&command));
    assert_eq!(request("/v2/execution/commands", Some(&command)), enrolled);
    daemon.stop();
    let mut seed = suspended.resume();
    // Ordinary Store commands prepare only generated scope/claims while daemon
    // is stopped. They are not reported as HTTP or numerical qualification.
    eprintln!("TINY_SCOPE_FIXED_WINDOW now={} from={} until={} elapsed_since_selection={}", now(), window.valid_from_unix_seconds, window.valid_until_unix_seconds, now().saturating_sub(t));
    let scientific = seed.prepare_scientific_scope();
    let consume = seed.claim_research(&scientific);
    let canonical = canonical_host_snapshot(&seed.seed.store, &db, &setup.config.geometry);
    staged_fixture_physics::complete_native(&mut response, &setup.config.geometry, canonical)
        .unwrap();
    let suspended = seed.suspend();
    let daemon = Daemon::start_with_provider(
        &db,
        &generation,
        Some((&config_sha, &db_profile, &canonical_sha, &setup.workspace)),
        Some((&provider_config, &geometry_hash)),
    );
    staged_fixture_physics::rebind_template(
        &mut response,
        &mut client,
        &setup.config.geometry,
        &window,
        &daemon.fact(&boot),
        now(),
    )
    .unwrap();
    retired.command_request_sha256 = request_hash(&consume).unwrap();
    emit("retired", serde_json::to_value(&retired).unwrap(), false);
    // One request triggers the retired check then host capture; parent serves
    // the second stage while the HTTP call runs in this bounded thread.
    let call = consume.clone();
    let started = std::thread::spawn(move || request("/v2/local-tiny/run", Some(&call)));
    announce_host(&response, &consume);
    let start_receipt = started.join().unwrap();
    emit("worker-lost", json!({"supervisor":mixed.sender}), true);
    assert_eq!(request("/v2/local-tiny/run", Some(&consume)), start_receipt);
    daemon.stop();
    let mut seed = suspended.resume();
    assert!(
        matches!(
            seed.seed.store.tiny_recovery_admission(&consume).unwrap(),
            crate::tiny_recovery::TinyRecoveryAdmission::Pending(_)
        ),
        "lost acknowledgement must retain the exact uncollected start obligation"
    );
    let old_policy = seed
        .seed
        .store
        .entity(&format!("existing_host_staged_policy:{policy_sha}"))
        .unwrap();
    let allocation = seed
        .seed
        .store
        .entity("existing_host_allocation:staged-execution")
        .unwrap();
    let count = seed.seed.store.entity(&window.entity_key()).unwrap();
    assert!(allocation.is_some());
    seed.revoke_and_pause_research();
    let remaining = window.valid_until_unix_seconds.saturating_sub(now());
    assert!(remaining <= fixture_window_seconds);
    eprintln!("POST_EXPIRY_COLLECTION_WAIT now={} fixed_until={} remaining={} no_renewal=true", now(), window.valid_until_unix_seconds, remaining);
    std::thread::sleep(std::time::Duration::from_secs(remaining + 1));
    assert!(now() > window.valid_until_unix_seconds);
    let suspended = seed.suspend();
    let daemon = Daemon::start_with_provider(
        &db,
        &generation,
        Some((&config_sha, &db_profile, &canonical_sha, &setup.workspace)),
        Some((&provider_config, &geometry_hash)),
    );
    let post_expiry_started = std::time::Instant::now();
    let phase = |label: &str, event: &str| {
        eprintln!("POST_EXPIRY_PHASE label={} event={} elapsed_ms={}", label, event, post_expiry_started.elapsed().as_millis());
    };
    phase("worker_collect_announce", "begin");
    emit("worker-collect", json!({}), false);
    phase("worker_collect_announce", "end");
    phase("first_reconcile", "begin");
    let collected = request("/v2/local-tiny/reconcile", Some(&consume));
    phase("first_reconcile", "end");
    phase("duplicate_reconcile", "begin");
    assert_eq!(request("/v2/local-tiny/reconcile", Some(&consume)), collected);
    phase("duplicate_reconcile", "end");
    phase("daemon_stop", "begin");
    daemon.stop();
    phase("daemon_stop", "end");
    phase("store_resume", "begin");
    let mut seed = suspended.resume();
    phase("store_resume", "end");
    phase("settle", "begin");
    seed.settle_research();
    phase("settle", "end");
    assert_eq!(
        seed.seed
            .store
            .entity(&format!("existing_host_staged_policy:{policy_sha}"))
            .unwrap(),
        old_policy
    );
    assert_eq!(
        seed.seed
            .store
            .entity("existing_host_allocation:staged-execution")
            .unwrap(),
        allocation
    );
    assert_eq!(seed.seed.store.entity(&window.entity_key()).unwrap(), count);
    assert_eq!(seed.imported_preservation_snapshot(), inherited);
    phase("final_reopen", "begin");
    seed.reopen_and_verify();
    phase("final_reopen", "end");
    assert_eq!(absent_credential.exists(),composite);
    println!(
        "MAPPED_PROVIDER_INSPECTOR_STARTUP_COMPLETE; GENERATED_INERT_PROVIDER; ZERO_PROVIDER_CALLS"
    );
    if paid {println!("PAID_COMPOSITE_ACTIVATION_TINY_AND_SESSION_COMPLETE; GENERATED_CALLBACKS; NO_PROVIDER_CALL; WORKSPACE_PHYSICS_GENERATED");} else if composite {println!("COMPOSITE_HTTP_ACTIVATION_AND_TINY_COMPLETE; GENERATED_STATIC_ISSUER; NO_PAID_SESSION_OR_PROVIDER_CALL");}
    println!("HTTP_OWNED_LIFECYCLE_COMPLETE; GENERATED_REFUSAL; NO_NUMERICAL_WORKER");
}

#[test]
#[ignore = "exact reviewed disposable TCG guest, generated reports and fresh ext4 disk only"]
fn staged_http_root_drill() {http_root_drill(false,false)}
#[test]
#[ignore = "exact reviewed composite issuer and owned Tiny HTTP guest only"]
fn composite_http_root_drill(){http_root_drill(true,false)}
#[test]
#[ignore="disposable installed issuer/session paid custody only"]
fn paid_composite_http_root_drill(){http_root_drill(true,true)}
fn http_root_drill(composite:bool,paid:bool) {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_eq!(
        std::env::var("ONESESH_OWNED_WINDOW_DISPOSABLE_ROOT").as_deref(),
        Ok("1")
    );
    let layout = staged_fixture_mount::FixtureLayout::create().unwrap();
    layout.seal_control().unwrap();
    publish(Path::new("/root-drill/staged-layout.json"), &layout.layout);
    fs::create_dir_all(CONTROL).unwrap();
    let workspace = Path::new("/root-drill/staged-work");
    fs::create_dir(workspace).unwrap();
    use std::os::unix::ffi::OsStrExt;
    let cw = std::ffi::CString::new(workspace.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::chown(cw.as_ptr(), 11001, 11001) }, 0);
    fs::set_permissions(workspace, fs::Permissions::from_mode(0o700)).unwrap();
    let raw = fs::read("/proc/self/exe").unwrap();
    assert!(raw.len() <= 128 * 1024 * 1024);
    let sha = sagrada_lab::sha256(&raw);
    let release = PathBuf::from(format!("/opt/research-lab-rust/sha256-{sha}"));
    fs::create_dir_all(&release).unwrap();
    let executable = release.join("labd");
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o555)
        .open(&executable)
        .unwrap();
    f.write_all(&raw).unwrap();
    f.sync_all().unwrap();
    drop(f);
    let daemon_raw = fs::read(std::env::var_os("ONESESH_HTTP_DAEMON_SOURCE").unwrap()).unwrap();
    assert!(daemon_raw.len() <= 64 * 1024 * 1024);
    let daemon_sha = sagrada_lab::sha256(&daemon_raw);
    assert_eq!(
        daemon_sha,
        std::env::var("ONESESH_HTTP_DAEMON_SHA256").unwrap()
    );
    let daemon_dir = PathBuf::from(format!("/opt/research-lab-rust/sha256-{daemon_sha}"));
    fs::create_dir_all(&daemon_dir).unwrap();
    let daemon_path = daemon_dir.join("labd");
    let mut daemon_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o555)
        .open(&daemon_path)
        .unwrap();
    daemon_file.write_all(&daemon_raw).unwrap();
    daemon_file.sync_all().unwrap();
    drop(daemon_file);
    let mut worker = staged_http_support::RefusalWorker::install();
    let mut cmd = Command::new(&executable);
    cmd.args([
        "--exact",
        "existing_host::storage_v3::staged_http_linux_tests::staged_http_child",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("ONESESH_STAGED_HTTP_CHILD", "1")
    .env("ONESESH_COMPOSITE_HTTP",if composite{"1"}else{"0"})
    .env("ONESESH_PAID_COMPOSITE",if paid{"1"}else{"0"})
    .env("ONESESH_OWNED_WINDOW_IMAGE", &sha)
    .env("ONESESH_HTTP_DAEMON_INSTALLED", &daemon_path)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    unsafe {
        cmd.pre_exec(|| {
            for cap in 0..64 {
                if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(11001) != 0
                || libc::setuid(11001) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut collector = None;
    let mut checker = None;
    let mut stages = 0;
    let mut total = 0;
    let mut complete = false;
    let mut paid_complete = false;
    loop {
        let mut line = String::new();
        let n = output.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        total += n;
        assert!(total <= 131072);
        if line.contains("INSTALLED_PAID_SESSION_FOUR_TURNS_COMPLETE;"){paid_complete=true;}
        if line.contains("HTTP_OWNED_LIFECYCLE_COMPLETE;") {
            complete = true;
        }
        let Some((_, name)) = line.split_once("ONESESH_STAGE:") else {
            continue;
        };
        stages += 1;
        assert!(stages <= if paid {20}else{14});
        let bytes = fs::read(format!("{EXCHANGE}.{}", name.trim())).unwrap();
        assert!(bytes.len() <= 524288);
        let body: Value = lab_core::decode_record_json(&bytes).unwrap();
        match name.trim() {
            "canonical-host" => {
                let index = body["index"].as_u64().unwrap();
                assert!(index < 3);
                let mapped = parent_canonical_host(body["local"].clone());
                publish(
                    &PathBuf::from(format!("/root-drill/staged-canonical-host-{index}.json")),
                    &record(&mapped).unwrap(),
                );
                input.write_all(b"continue\n").unwrap();
            }
            "host-geometry" => {
                assert_eq!(body, json!({"prepared":true}));
                let base = Path::new("/root-drill/staged-volume/lab/state");
                let paths = [
                    "",
                    "lab.sqlite3",
                    "lab.sqlite3.artifacts",
                    "lab.sqlite3.provider-private",
                    "lab.sqlite3.legacy-private",
                    "provider-workspaces",
                    "provider-workspaces/.provider-workspace-slots-v1",
                    "generated-journal-backing",
                ];
                let rows: Vec<_> = paths
                    .iter()
                    .map(|p| staged_fixture_setup::location(&base.join(p)).unwrap())
                    .collect();
                assert!(rows
                    .iter()
                    .all(|r| r.mount_id == rows[0].mount_id && r.device == rows[0].device));
                publish(
                    Path::new("/root-drill/staged-host-geometry.json"),
                    &record(&rows).unwrap(),
                );
                input.write_all(b"continue\n").unwrap();
            }
            "channels" => {
                assert!(collector.is_none() && checker.is_none());
                let mut c: crate::tiny_host_observer::ClientEnrollment =
                    serde_json::from_value(body["collector"].clone()).unwrap();
                let mut r: crate::retired_source_checker::ClientEnrollment =
                    serde_json::from_value(body["checker"].clone()).unwrap();
                collector = Some(
                    staged_fixture_channel::GeneratedRootChannel::install(
                        &mut c,
                        &Path::new(CONTROL).join("socket-collector-bootstrap.json"),
                    )
                    .unwrap(),
                );
                checker = Some(
                    staged_fixture_channel::GeneratedRetirementChannel::install(
                        &mut r,
                        &Path::new(CONTROL).join("socket-checker-bootstrap.json"),
                    )
                    .unwrap(),
                );
                publish(
                    Path::new(ANSWER),
                    &record(&json!({"collector":c,"checker":r})).unwrap(),
                );
                input.write_all(b"continue\n").unwrap();
            }
            "publish" => {
                let files: std::collections::BTreeMap<PathBuf, Vec<u8>> =
                    serde_json::from_value(body).unwrap();
                assert!(files.len() <= 40);
                let total: usize = files.values().map(Vec::len).sum();
                assert!(total <= 524288);
                for (path, bytes) in files {
                    publish(&path, &bytes);
                }
                let capture = Path::new(CAPTURE);
                use std::os::unix::ffi::OsStrExt;
                let cp = std::ffi::CString::new(capture.as_os_str().as_bytes()).unwrap();
                assert_eq!(unsafe { libc::chown(cp.as_ptr(), 11001, 11001) }, 0);
                fs::set_permissions(capture, fs::Permissions::from_mode(0o700)).unwrap();
                seal_read_only(Path::new(CONTROL));
                seal_read_only(capture);
                input.write_all(b"continue\n").unwrap();
            }
            "paid-session" => {
                assert!(paid);
                let sha=body["sha256"].as_str().unwrap();
                lab_core::validate_digest(sha).unwrap();
                let bytes:Vec<u8>=serde_json::from_value(body["bytes"].clone()).unwrap();
                assert!(bytes.len()<=65536);
                assert_eq!(sagrada_lab::sha256(&bytes),sha);
                publish(&Path::new(crate::fable_policy::SESSIONS_ROOT).join(format!("{sha}.json")),&bytes);
                input.write_all(b"continue\n").unwrap();
            }
            "storage" => {
                let bytes: Vec<u8> = serde_json::from_value(body["bytes"].clone()).unwrap();
                publish(&Path::new(STORAGE_CONFIG).to_path_buf(), &bytes);
                input.write_all(b"continue\n").unwrap();
            }
            "retired" => checker
                .as_ref()
                .unwrap()
                .serve_one(serde_json::from_value(body).unwrap())
                .unwrap(),
            "host-input" => {
                let input_command: Envelope =
                    serde_json::from_value(body["input"].clone()).unwrap();
                collector
                    .as_ref()
                    .unwrap()
                    .serve_one_at_barrier(
                        serde_json::from_value(body["response"].clone()).unwrap(),
                        || {
                            let begin = std::time::Instant::now();
                            let receipt = request("/v2/commands", Some(&input_command));
                            let elapsed = begin.elapsed();
                            eprintln!(
                                "HTTP_DURABLE_INPUT_WHILE_COLLECTOR_HELD elapsed_ns={} receipt={}",
                                elapsed.as_nanos(),
                                receipt
                            );
                            assert!(
                                elapsed < std::time::Duration::from_secs(5),
                                "durable input blocked behind held collector"
                            );
                            Ok(())
                        },
                    )
                    .unwrap();
            }
            "host" => collector
                .as_ref()
                .unwrap()
                .serve_one(serde_json::from_value(body).unwrap())
                .unwrap(),
            "worker-lost" => {
                let raw: Vec<u8> = serde_json::from_value(body["supervisor"].clone()).unwrap();
                let config = crate::tiny_release::MixedSenderConfig::parse(&raw).unwrap();
                worker.serve(false, &config.supervisor_sha256);
                input.write_all(b"continue\n").unwrap();
            }
            "worker-collect" => {
                let raw = fs::read(crate::tiny_release::MIXED_SENDER_PATH).unwrap();
                let config = crate::tiny_release::MixedSenderConfig::parse(&raw).unwrap();
                worker.serve(true, &config.supervisor_sha256);
            }
            _ => panic!("unrecognized bounded fixture stage"),
        }
    }
    assert!(child.wait().unwrap().success());
    assert!(complete);
    assert!(!paid || paid_complete);
    assert_eq!(stages, if paid {19}else{14});
    worker.cleanup();
    collector.unwrap().cleanup().unwrap();
    checker.unwrap().cleanup().unwrap();
    for path in [CAPTURE, CONTROL] {
        let p = std::ffi::CString::new(path).unwrap();
        assert_eq!(unsafe { libc::umount2(p.as_ptr(), 0) }, 0);
    }
    layout.cleanup().unwrap();
    println!("ACTUAL_HTTP_OWNED_LIFECYCLE_WITH_GENERATED_HOST_AND_REFUSAL; NO_NUMERICAL_WORKER");
}

#[test]
fn disposable_window_selection_is_fixed_before_publication_and_expiry_stays_closed() {
    for (paid, duration) in [(false, 70), (true, 120)] {
        let mut geometry = super::tests::fixture_version(5).config.geometry;
        let (from, until, selected_duration) = select_fixture_interval(&mut geometry, 1000, paid);
        assert_eq!((from, until, selected_duration), (999, 1000 + duration, duration));
        let published_geometry = record(&geometry).unwrap();
        let window = lab_core::exposure::AdmissionWindow::ExistingHostLocal {
            policy_sha256: "a".repeat(64), valid_from_unix_seconds: from, valid_until_unix_seconds: until,
        };
        assert_eq!(geometry.valid_from_unix_seconds, from);
        assert_eq!(geometry.valid_until_unix_seconds, until);
        lab_core::exposure::check_time(&window, until - 1).unwrap();
        assert!(lab_core::exposure::check_time(&window, from - 1).is_err());
        assert!(lab_core::exposure::check_time(&window, until).is_err());
        assert!(lab_core::exposure::check_time(&window, until + 1).is_err());
        assert_eq!(record(&geometry).unwrap(), published_geometry);
        assert!(duration + 1 < 180, "fixed expiry wait remains inside unchanged whole-test limit");
    }
}
