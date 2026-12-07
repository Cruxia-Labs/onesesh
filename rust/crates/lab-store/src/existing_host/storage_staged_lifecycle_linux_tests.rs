//! Full disposable guest lifecycle. Real root-channel, executable, filesystem
//! and Store custody; generated retirement/engine/resource observations. No
//! provider, Docker worker or numerical computation is invoked.
use super::*;
use crate::existing_host::staged_seed_fixture::{
    ProvenanceSeed, SourceFixtureBytes, StagedPolicyInputs,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
pub(super) const CONTROL: &str = "/opt/onesesh-staged-fixture/control";
pub(super) const RETENTION_PER_EXECUTION_BYTES: u64 = 40 * 1024 * 1024;
pub(super) const CAPTURE: &str = "/root-drill/staged-capture";
pub(super) const STORAGE_CONFIG: &str = "/opt/onesesh-staged-storage/config.json";
pub(super) const EXCHANGE: &str = "/root-drill/staged-target/state/fixture-exchange.json";
pub(super) const ANSWER: &str = "/root-drill/staged-answer.json";
pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub(super) fn emit(kind: &str, value: Value, wait: bool) {
    let raw = record(&value).unwrap();
    assert!(raw.len() <= 524288);
    fs::write(EXCHANGE, raw).unwrap();
    println!("ONESESH_STAGE:{kind}");
    std::io::stdout().flush().unwrap();
    if wait {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        assert_eq!(line, "continue\n");
    }
}
pub(super) fn source() -> SourceFixtureBytes {
    let p = PathBuf::from(std::env::var_os("ONESESH_GENERATED_OBLIGATION_SEED").unwrap());
    let read = |n: &str| fs::read(p.join(n)).unwrap();
    SourceFixtureBytes {
        original: read("original.sqlite3"),
        exported: read("logical.sqlite3"),
        audit: read("audit.json"),
        manifest: read("manifest.json"),
    }
}
pub(super) fn response_copy(r: &ObservedResponse) -> ObservedResponse {
    serde_json::from_slice(&record(r).unwrap()).unwrap()
}
pub(super) fn announce_host(r: &ObservedResponse, c: &Envelope) {
    let mut r = response_copy(r);
    r.command_request_sha256 = request_hash(c).unwrap();
    emit("host", serde_json::to_value(r).unwrap(), false);
}
pub(super) fn assert_child() {
    assert_eq!(unsafe { libc::getuid() }, 11001);
    assert_eq!(unsafe { libc::getgid() }, 11001);
    let s = fs::read_to_string("/proc/self/status").unwrap();
    for k in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        assert!(s.lines().any(|l| l == format!("{k}:\t0000000000000000")));
    }
    assert!(s.lines().any(|l| l == "NoNewPrivs:\t1"));
}
#[test]
#[ignore = "only installed child of exact disposable TCG lifecycle fixture"]
fn staged_owned_lifecycle_child() {
    assert_eq!(
        std::env::var("ONESESH_STAGED_LIFECYCLE_CHILD").as_deref(),
        Ok("1")
    );
    assert_child();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap()
        .trim()
        .to_string();
    let image = crate::held_self_image::HeldSelfImage::inspect(
        &std::env::var("ONESESH_OWNED_WINDOW_IMAGE").unwrap(),
        &boot,
    )
    .unwrap();
    let alias = Path::new("/root-drill/staged-target");
    let db = alias.join("state/lab.sqlite3");
    let mut seed = ProvenanceSeed::at_from(&boot, Some(&db), Some(source()));
    let inherited = seed.imported_preservation_snapshot();
    let mixed = seed.bind_mixed_target(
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
    let (checker, mut retired) = seed.generated_checker_fixture(image.fact());
    let t = now();
    let mut setup = staged_fixture_setup::create(
        &mut seed.seed.store,
        &db,
        alias,
        &image.fact().sha256,
        &boot,
        t,
    )
    .unwrap();
    let window = core::operating_window::Binding {
        schema_version: 1,
        profile: core::operating_window::PROFILE.into(),
        generation: seed.seed.store.info().unwrap().generation,
        window_id: "generated-owned-lifecycle".into(),
        manifest_sha256: "a".repeat(64),
        maximum_new_worker_starts: 4,
        valid_from_unix_seconds: t - 1,
        valid_until_unix_seconds: t + 70,
    };
    staged_fixture_physics::rebind_template(
        &mut response,
        &mut client,
        &setup.config.geometry,
        &window,
        image.fact(),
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
    files.insert(
        PathBuf::from(crate::tiny_release::MIXED_SENDER_PATH),
        mixed.sender.clone(),
    );
    emit("publish", serde_json::to_value(files).unwrap(), true);
    let verifier = crate::activation::FixedOperationalVerifier::load(
        &Path::new(CONTROL).join("verifier.json"),
    )
    .unwrap();
    let activation = seed.activation_snapshot();
    let ac = seed.activation_command();
    retired.command_request_sha256 = request_hash(&ac).unwrap();
    emit("retired", serde_json::to_value(&retired).unwrap(), false);
    let verified = activation.verify(&verifier).unwrap();
    seed.seed.store.execute_activation(verified).unwrap();
    seed = seed.reopened_and_verified();
    let retained_activation = Arc::new(seed.seed.store.select_committed_paired_activation().unwrap().verify(&verifier).unwrap());
    seed.seed.store.verify().unwrap();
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
    let installed_worker = super::super::resource_closure::plan_installed_worker_contract(&response, &sender_sha).unwrap();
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
    let planning = seed.seed.store.stage_staged_resource_package_plan(
        &planning_tip, &record(&response).unwrap(), &client_raw,
        &record(&setup.config).unwrap(), &record(&window).unwrap(),
        &mixed.sender, &record(&mixed.enrollment).unwrap(),
    ).unwrap();
    assert_eq!(seed.seed.store.info().unwrap(), planning_tip);
    assert_eq!(planning["resource_package_reference"]["sha256"], expected_package_sha);
    assert_eq!(planning["installed_worker"], serde_json::to_value(&installed_worker).unwrap());
    assert_eq!(planning["storage_binding"], serde_json::to_value(setup.config.storage_binding().unwrap()).unwrap());
    for field in ["canonical_transition", "fresh_custody", "execution_authority", "financial_authority"] {
        assert_eq!(planning[field], false);
    }
    assert_eq!(seed.seed.store.private_archives.read(&expected_package_sha).unwrap(), package);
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
    let command = seed.staged_enrollment_declaration_command(&policy);
    let policy_tip = seed.seed.store.info().unwrap();
    let staged = seed.seed.store.stage_staged_policy_plan(
        &policy_tip, &command, &policy_raw, &record(&setup.config).unwrap(),
    ).unwrap();
    assert_eq!(seed.seed.store.info().unwrap(), policy_tip);
    assert_eq!(staged["policy_reference"]["sha256"], policy_sha);
    for field in ["canonical_transition", "enrolled", "fresh_custody", "execution_authority", "financial_authority"] {
        assert_eq!(staged[field], false);
    }
    assert_eq!(seed.seed.store.private_archives.read(&policy_sha).unwrap(), policy_raw);
    staged_fixture_setup::install_canonical(
        &mut seed.seed.store,
        &setup.config,
        &policy_sha,
        planned_output_publication(),
    )
    .unwrap();
    let config_raw = record(&setup.config).unwrap();
    emit("storage", json!({"bytes":config_raw}), true);
    let config_path = Path::new(STORAGE_CONFIG).to_path_buf();
    let config_sha = sagrada_lab::sha256(&record(&setup.config).unwrap());
    let installed = InstalledCollectorConfigurationV3::load(&config_path, &config_sha).unwrap();
    let inspector = Arc::new(
        ExistingHostStorageInspectorV3::load(
            &config_path,
            &config_sha,
            &Path::new(CONTROL).join("collector-client.json"),
        )
        .unwrap()
        .with_provider_workspace_root(&setup.workspace)
        .unwrap(),
    );
    let verifier = Arc::new(
        verifier
            .with_existing_host_inspector_v3(inspector.clone())
            .unwrap(),
    );
    let canonical =
        staged_fixture_physics::canonical_from_store(&seed.seed.store, &db, &setup.config.geometry)
            .unwrap();
    staged_fixture_physics::complete_native(&mut response, &setup.config.geometry, canonical)
        .unwrap();
    announce_host(&response, &command);
    let pending = seed
        .seed
        .store
        .prepare_existing_host_storage_inspection_v3(&command)
        .unwrap();
    let prepared = pending.prepare_storage_v3_inspection(&inspector).unwrap();
    let prepared = seed
        .seed
        .store
        .finalize_storage_physical_inspection(prepared)
        .unwrap();
    staged_lifecycle_assertions::enroll_once(
        &mut seed.seed.store,
        &command,
        prepared,
        &installed,
        retained_activation.clone(),
        verifier.clone(),
    )
    .unwrap();
    let scientific = seed.prepare_scientific_scope();
    let consume = seed.claim_research(&scientific);
    let pending = match seed.seed.store.execution_admission(&consume).unwrap() {
        crate::execution::ExecutionAdmission::Pending(s) => s,
        _ => panic!("new start"),
    };
    let verified = pending.verify().unwrap();
    retired.command_request_sha256 = request_hash(&consume).unwrap();
    emit("retired", serde_json::to_value(&retired).unwrap(), false);
    let verified = verified
        .qualify_operational_start(&verifier, &sagrada_lab::sha256(&mixed.sender))
        .unwrap();
    let canonical =
        staged_fixture_physics::canonical_from_store(&seed.seed.store, &db, &setup.config.geometry)
            .unwrap();
    staged_fixture_physics::complete_native(&mut response, &setup.config.geometry, canonical)
        .unwrap();
    announce_host(&response, &consume);
    let pending = seed
        .seed
        .store
        .prepare_staged_existing_host_start_physical_v3(&verified)
        .unwrap();
    let prepared = pending.prepare_storage_v3_inspection(&inspector).unwrap();
    let prepared = seed
        .seed
        .store
        .finalize_storage_physical_inspection(prepared)
        .unwrap();
    let verified = seed
        .seed
        .store
        .prepare_owned_staged_start(
            verified,
            prepared,
            &installed,
            retained_activation.clone(),
            verifier,
        )
        .unwrap();
    let admission =
        staged_lifecycle_assertions::consume_once(&mut seed.seed.store, &consume, verified)
            .unwrap();
    let completion = staged_lifecycle_assertions::complete_bounded_failure(
        admission,
        &sagrada_lab::sha256(&mixed.sender),
    )
    .unwrap();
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
    assert!(old_policy.is_some() && allocation.is_some() && count.is_some());
    seed.revoke_and_pause_research();
    let remaining = window.valid_until_unix_seconds.saturating_sub(now());
    assert!(remaining <= 71);
    std::thread::sleep(std::time::Duration::from_secs(remaining + 1));
    assert!(now() > window.valid_until_unix_seconds);
    seed.collect_research(completion);
    seed.settle_research();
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
    seed.seed.store.verify().unwrap();
    image.check().unwrap();
    seed.reopen_and_verify();
    println!(
        "OWNED_LIFECYCLE_COMPLETE; GENERATED_HOST_PHYSICS; NO_WORKER_OR_SCIENTIFIC_CAPABILITY"
    );
}
// Exact loader contracts, not a caller-supplied uid/mode choice.
fn publication_owner(path: &Path) -> Option<(u32, u32, u32)> {
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    if path.parent()==Some(Path::new(crate::fable_policy::SESSIONS_ROOT)) && path.file_name().and_then(|n|n.to_str()).and_then(|n|n.strip_suffix(".json")).is_some_and(|sha|lab_core::validate_digest(sha).is_ok()) { return Some((0,11001,0o440)); }
    if path==Path::new(crate::fable_policy::ISSUER_PATH) || path.parent()==Some(Path::new(crate::fable_policy::ISSUER_ROOT)) && path.file_name().and_then(|n|n.to_str()).is_some_and(|n|["account","model","collector","credential_reader","terminal","tariff","service_tier","review","applicability"].contains(&n)) {return Some((0,11001,0o440));}
    if [
        crate::tiny_release::MIXED_SENDER_PATH,
        ANSWER,
        "/root-drill/staged-layout.json",
        STORAGE_CONFIG,
        "/root-drill/staged-host-geometry.json",
        "/root-drill/staged-canonical-host-0.json",
        "/root-drill/staged-canonical-host-1.json",
        "/root-drill/staged-canonical-host-2.json",
        "/opt/onesesh-staged-storage/workspace-geometry.json",
    ]
    .iter()
    .any(|p| path == Path::new(p))
    {
        return Some((0, 0, 0o444));
    }
    if let Ok(relative) = path.strip_prefix(CONTROL) {
        if ["checker-client.json", "collector-client.json"]
            .iter()
            .any(|name| relative == Path::new(name))
        {
            return Some((0, 0, 0o444));
        }
        let private = [
            "document.json",
            "enrollment.json",
            "verifier.json",
            "target-layout.json",
        ]
        .iter()
        .any(|name| relative == Path::new(name))
            || crate::activation_provenance::REQUIRED_EVIDENCE
                .iter()
                .any(|e| relative == Path::new(&format!("{}.json", e.name)));
        if private {
            return Some((11001, 11001, 0o400));
        }
    }
    if let Ok(relative) = path.strip_prefix(CAPTURE) {
        if crate::activation_provenance::REQUIRED_EVIDENCE
            .iter()
            .any(|e| e.capture_path.is_some_and(|p| relative == Path::new(p)))
        {
            return Some((11001, 11001, 0o400));
        }
    }
    None
}
pub(super) fn publish(path: &Path, bytes: &[u8]) {
    use std::os::fd::AsRawFd;
    assert!(bytes.len() <= 524288);
    let (uid, gid, mode) = publication_owner(path).expect("unlisted fixture publication role");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    assert_eq!(unsafe { libc::fchown(f.as_raw_fd(), uid, gid) }, 0);
    assert_eq!(unsafe { libc::fchmod(f.as_raw_fd(), mode) }, 0);
    f.sync_all().unwrap();
    let m = f.metadata().unwrap();
    assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (uid, gid, mode));
}
pub(super) fn seal_read_only(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe {
            libc::mount(
                c.as_ptr(),
                c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        },
        0
    );
    assert_eq!(
        unsafe {
            libc::mount(
                std::ptr::null(),
                c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_RDONLY
                    | libc::MS_NODEV
                    | libc::MS_NOSUID
                    | libc::MS_NOEXEC,
                std::ptr::null(),
            )
        },
        0
    );
}
#[test]
fn staged_fixture_publication_matches_exact_loader_roles() {
    for name in [
        "verifier.json",
        "document.json",
        "enrollment.json",
        "target-layout.json",
    ] {
        assert_eq!(
            publication_owner(&Path::new(CONTROL).join(name)),
            Some((11001, 11001, 0o400))
        );
    }
    for e in crate::activation_provenance::REQUIRED_EVIDENCE {
        assert_eq!(
            publication_owner(&Path::new(CONTROL).join(format!("{}.json", e.name))),
            Some((11001, 11001, 0o400))
        );
        if let Some(p) = e.capture_path {
            assert_eq!(
                publication_owner(&Path::new(CAPTURE).join(p)),
                Some((11001, 11001, 0o400))
            );
        }
    }
    for name in ["checker-client.json", "collector-client.json"] {
        assert_eq!(
            publication_owner(&Path::new(CONTROL).join(name)),
            Some((0, 0, 0o444))
        );
    }
    for path in [STORAGE_CONFIG, crate::tiny_release::MIXED_SENDER_PATH] {
        assert_eq!(publication_owner(Path::new(path)), Some((0, 0, 0o444)));
    }
    assert_eq!(
        publication_owner(&Path::new(CONTROL).join("unknown.json")),
        None
    );
    assert_eq!(
        publication_owner(&Path::new(CAPTURE).join("../escape")),
        None
    );
}
#[test]
#[ignore = "exact reviewed disposable TCG guest, generated reports and fresh ext4 disk only"]
fn staged_owned_lifecycle_root_drill() {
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
    let mut cmd = Command::new(&executable);
    cmd.args([
        "--exact",
        "existing_host::storage_v3::staged_lifecycle_linux_tests::staged_owned_lifecycle_child",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("ONESESH_STAGED_LIFECYCLE_CHILD", "1")
    .env("ONESESH_OWNED_WINDOW_IMAGE", &sha)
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
    loop {
        let mut line = String::new();
        let n = output.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        total += n;
        assert!(total <= 131072);
        if line.contains("OWNED_LIFECYCLE_COMPLETE;") {
            complete = true;
        }
        let Some((_, name)) = line.split_once("ONESESH_STAGE:") else {
            continue;
        };
        stages += 1;
        assert!(stages <= 10);
        let bytes = fs::read(EXCHANGE).unwrap();
        assert!(bytes.len() <= 524288);
        let body: Value = lab_core::decode_record_json(&bytes).unwrap();
        match name.trim() {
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
            "host" => collector
                .as_ref()
                .unwrap()
                .serve_one(serde_json::from_value(body).unwrap())
                .unwrap(),
            _ => panic!("unrecognized bounded fixture stage"),
        }
    }
    assert!(child.wait().unwrap().success());
    assert!(complete);
    assert_eq!(stages, 7);
    collector.unwrap().cleanup().unwrap();
    checker.unwrap().cleanup().unwrap();
    for path in [CAPTURE, CONTROL] {
        let p = std::ffi::CString::new(path).unwrap();
        assert_eq!(unsafe { libc::umount2(p.as_ptr(), 0) }, 0);
    }
    layout.cleanup().unwrap();
    println!("ACTUAL_OWNED_LIFECYCLE_WITH_GENERATED_HOST_REPORTS; NO_PROVIDER_OR_WORKER");
}

pub(super) fn planned_output_publication() -> lab_artifacts::PublicationLimits {
    crate::local::publication_bound(
        &record(&crate::existing_host::staged_seed_fixture::tiny_output_contract()).unwrap(),
    )
    .unwrap()
}
#[test]
fn staged_complete_output_contract_fits_selected_retention() {
    let selected = planned_output_publication();
    assert_eq!(selected.maximum_payload_bytes, 163840);
    assert_eq!(selected.maximum_files, 6);
    assert!(selected.maximum_payload_bytes <= RETENTION_PER_EXECUTION_BYTES);
    assert!(
        selected.maximum_payload_bytes.checked_mul(2).unwrap()
            <= staged_fixture_setup::LIFECYCLE_BYTES
    );
    assert!(
        RETENTION_PER_EXECUTION_BYTES.checked_mul(2).unwrap()
            <= staged_fixture_setup::LIFECYCLE_BYTES
    );
}
