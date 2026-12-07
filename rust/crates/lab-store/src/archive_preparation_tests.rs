//! Disposable Store/archive maintenance tests only. No host, SDK, financial
//! authority or production allocation is manufactured by these plans.
use super::*;
use lab_artifacts::PublicationLimits;
use lab_core::Envelope;
use serde_json::json;
use std::{fs::{self, OpenOptions}, io::Write,
    os::{fd::AsRawFd, unix::fs::{OpenOptionsExt, PermissionsExt}}};

const MARKER: &str = ".sagrada-publication-allowance-v2";
fn limits(bytes: u64, files: u64) -> PublicationLimits {
    PublicationLimits { maximum_payload_bytes: bytes, maximum_files: files }
}
fn plan() -> PartitionedPublicationPlanV2 {
    PartitionedPublicationPlanV2 {
        allocation_identity_sha256: "a".repeat(64),
        baseline_ceiling: limits(1024 * 1024, 64),
        preparation_growth: limits(256 * 1024 * 1024, 128),
        old_collection_growth: limits(1024 * 1024, 16),
        new_lifecycle_growth: limits(1024 * 1024, 16),
    }
}
fn fixture() -> (tempfile::TempDir, Store) {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::create(&temp.path().join("lab.db"), "archive-preparation-tests").unwrap();
    (temp, store)
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: serde_json::Value, keys: &[&str]) {
    let command = Envelope { schema_version: 2, command_id: id.into(), expected_head: None,
        preconditions: keys.iter().map(|key| ((*key).into(), store.entity(key).unwrap().map_or(0, |e| e.version))).collect(),
        command_type: kind.into(), payload };
    store.execute(&command).unwrap();
}
fn pause(store: &mut Store, id: &str, value: bool) {
    ordinary(store, id, "lab.pause", json!({"paused":value}), &["lab:control"]);
}
fn names(store: &Store) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(store.private_archives.root()).unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    names.sort(); names
}
fn write_private(path: &std::path::Path, raw: &[u8]) {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();
    file.write_all(raw).unwrap(); file.sync_all().unwrap();
}
/// Snapshot every canonical logical row, including receipts and any retained
/// financial/occupancy rows, without depending on a second database writer.
fn canonical_rows(store: &Store) -> Vec<String> {
    let mut rows = Vec::new();
    for query in [
        "SELECT event_json FROM events ORDER BY sequence",
        "SELECT key || ':' || kind || ':' || version || ':' || data_json || ':' || updated_sequence FROM entities ORDER BY key",
        "SELECT command_id || ':' || request_hash || ':' || sequence || ':' || head || ':' || outcome_json FROM command_receipts ORDER BY sequence",
    ] {
        let mut statement = store.connection.prepare(query).unwrap();
        rows.extend(statement.query_map([], |row| row.get::<_, String>(0)).unwrap()
            .collect::<std::result::Result<Vec<_>, _>>().unwrap());
    }
    rows
}

#[test]
fn seedless_install_has_only_a_marker_and_no_canonical_or_growth_charge() {
    let (_temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let before = store.info().unwrap();
    let rows = canonical_rows(&store);
    let status = store.install_archive_guard_v2(&before, &plan()).unwrap();
    assert_eq!(status.store, before);
    assert_eq!(status.allowance.plan, plan());
    assert_eq!(names(&store), vec![MARKER.to_owned()]);
    assert_eq!(fs::metadata(store.private_archives.root().join(MARKER)).unwrap().len(), 288);
    assert_eq!(status.allowance.baseline_payload_bytes, 0);
    assert_eq!(status.allowance.baseline_files, 0);
    assert_eq!(status.allowance.preparation_charged, limits(0, 0));
    assert_eq!(status.allowance.old_collection_charged, limits(0, 0));
    assert_eq!(status.allowance.new_lifecycle_charged, limits(0, 0));
    assert_eq!(status.allowance.publication_attempts, 0);
    assert_eq!(store.info().unwrap(), before);
    assert_eq!(canonical_rows(&store), rows);
    assert_eq!(serde_json::to_value(&status).unwrap()["store"]["head"], before.head);
    store.verify().unwrap();
    // The pre-existing startup preflight now has real mechanical headroom;
    // installation itself created no Runtime or startup observation.
    assert!(store.prepare_startup_failure_retention().is_ok());
}

#[test]
fn every_expected_tip_field_is_checked_before_archive_mutation() {
    let (_temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let current = store.info().unwrap();
    let mut cases = Vec::new();
    let mut wrong = current.clone(); wrong.generation = "other-generation".into(); cases.push(wrong);
    let mut wrong = current.clone(); wrong.head = "0".repeat(64); cases.push(wrong);
    let mut wrong = current.clone(); wrong.sequence += 1; cases.push(wrong);
    let mut wrong = current.clone(); wrong.schema_version += 1; cases.push(wrong);
    for stale in cases {
        assert!(matches!(store.install_archive_guard_v2(&stale, &plan()), Err(LabError::Conflict(_))));
        assert!(names(&store).is_empty());
        assert_eq!(store.info().unwrap(), current);
    }
}

#[test]
fn missing_or_running_control_refuses_instead_of_implicitly_pausing() {
    let (_temp, mut store) = fixture();
    let missing = store.info().unwrap();
    assert!(store.install_archive_guard_v2(&missing, &plan()).is_err());
    assert!(names(&store).is_empty());
    assert!(store.entity("lab:control").unwrap().is_none());
    pause(&mut store, "running", false);
    let running = store.info().unwrap();
    assert!(store.install_archive_guard_v2(&running, &plan()).is_err());
    assert!(names(&store).is_empty());
    assert_eq!(store.info().unwrap(), running);
    assert_eq!(store.entity("lab:control").unwrap().unwrap().data, json!({"paused":false}));
}

#[test]
fn same_plan_repeats_and_reopen_preserve_baseline_temps_rows_and_spent_growth() {
    let (temp, mut store) = fixture();
    ordinary(&mut store, "session", "session.create", json!({"session_id":"retained"}), &[]);
    pause(&mut store, "pause", true);
    let original = store.private_archives.put(b"existing private original").unwrap();
    let pending = store.private_archives.root().join(".pending-retained-crash");
    write_private(&pending, b"unresolved private temporary");
    let before = store.info().unwrap();
    let rows = canonical_rows(&store);
    let initial = store.install_archive_guard_v2(&before, &plan()).unwrap();
    assert_eq!(initial.allowance.baseline_files, 2);
    assert_eq!(initial.allowance.baseline_payload_bytes,
        b"existing private original".len() as u64 + b"unresolved private temporary".len() as u64);
    let added = store.private_archives.put(b"new preparation original").unwrap();
    let charged = store.private_archives.partitioned_publication_status().unwrap();
    let marker = fs::read(store.private_archives.root().join(MARKER)).unwrap();
    let repeated = store.install_archive_guard_v2(&before, &plan()).unwrap();
    assert_eq!(repeated.allowance, charged);
    assert_eq!(fs::read(store.private_archives.root().join(MARKER)).unwrap(), marker);
    assert_eq!(fs::read(&pending).unwrap(), b"unresolved private temporary");
    assert_eq!(canonical_rows(&store), rows);
    assert_eq!(charged.old_collection_charged, limits(0, 0));
    assert_eq!(charged.new_lifecycle_charged, limits(0, 0));
    drop(store);
    let mut reopened = Store::open(&temp.path().join("lab.db"), "archive-preparation-tests").unwrap();
    assert_eq!(reopened.install_archive_guard_v2(&before, &plan()).unwrap().allowance, charged);
    assert_eq!(canonical_rows(&reopened), rows);
    assert_eq!(reopened.private_archives.read(&original.sha256).unwrap(), b"existing private original");
    assert_eq!(reopened.private_archives.read(&added.sha256).unwrap(), b"new preparation original");
    assert_eq!(fs::read(&pending).unwrap(), b"unresolved private temporary");
    reopened.verify().unwrap();
}

#[test]
fn changed_plan_or_allocation_cannot_reset_an_existing_guard() {
    let (_temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let before = store.info().unwrap();
    store.install_archive_guard_v2(&before, &plan()).unwrap();
    store.private_archives.put(b"charged bytes").unwrap();
    let original = store.private_archives.partitioned_publication_status().unwrap();
    let raw = fs::read(store.private_archives.root().join(MARKER)).unwrap();
    let mut cap = plan(); cap.preparation_growth.maximum_payload_bytes += 1;
    let mut allocation = plan(); allocation.allocation_identity_sha256 = "b".repeat(64);
    for changed in [cap, allocation] {
        assert!(store.install_archive_guard_v2(&before, &changed).is_err());
        assert_eq!(fs::read(store.private_archives.root().join(MARKER)).unwrap(), raw);
        assert_eq!(store.private_archives.partitioned_publication_status().unwrap(), original);
        assert_eq!(store.info().unwrap(), before);
    }
}

#[test]
fn v1_and_partial_or_corrupt_v2_markers_refuse_without_repair() {
    let (_temp, mut old) = fixture();
    pause(&mut old, "pause", true);
    old.private_archives.put_with_publication_allowance(b"V1 retained bytes", limits(4096, 16)).unwrap();
    let before = old.info().unwrap();
    let v1 = old.private_archives.root().join(".sagrada-publication-allowance-v1");
    let original = fs::read(&v1).unwrap();
    assert!(old.install_archive_guard_v2(&before, &plan()).is_err());
    assert_eq!(fs::read(&v1).unwrap(), original);
    assert!(!old.private_archives.root().join(MARKER).exists());
    for corrupt in [b"partial marker".as_slice(), &[0u8; 288][..]] {
        let (_temp, mut store) = fixture();
        pause(&mut store, "pause", true);
        let path = store.private_archives.root().join(MARKER);
        write_private(&path, corrupt);
        let before = store.info().unwrap();
        assert!(store.install_archive_guard_v2(&before, &plan()).is_err());
        assert_eq!(fs::read(&path).unwrap(), corrupt);
        assert_eq!(names(&store), vec![MARKER.to_owned()]);
        assert_eq!(store.info().unwrap(), before);
    }
}

#[test]
fn unsafe_or_over_limit_baselines_refuse_before_marker_creation() {
    for case in ["unknown-name", "open-mode", "over-limit"] {
        let (_temp, mut store) = fixture();
        pause(&mut store, "pause", true);
        let name = if case == "unknown-name" { "not-a-private-object".into() } else { "e".repeat(64) };
        let path = store.private_archives.root().join(name);
        write_private(&path, b"existing bytes");
        let mut selected = plan();
        if case == "open-mode" { fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(); }
        if case == "over-limit" { selected.baseline_ceiling.maximum_payload_bytes = 1; }
        let before = store.info().unwrap();
        assert!(store.install_archive_guard_v2(&before, &selected).is_err());
        assert!(!store.private_archives.root().join(MARKER).exists());
        assert_eq!(fs::read(path).unwrap(), b"existing bytes");
        assert_eq!(store.info().unwrap(), before);
    }
}

#[test]
fn metadata_baseline_does_not_claim_content_authentication() {
    let (_temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let false_digest = "f".repeat(64);
    write_private(&store.private_archives.root().join(&false_digest), b"not these digest bytes");
    let before = store.info().unwrap();
    let status = store.install_archive_guard_v2(&before, &plan()).unwrap();
    assert_eq!(status.allowance.baseline_files, 1);
    assert!(store.private_archives.read(&false_digest).is_err());
    assert_eq!(store.info().unwrap(), before);
}

#[test]
fn original_store_writer_and_nonblocking_archive_lock_remain_exclusive() {
    let (temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let before = store.info().unwrap();
    assert!(matches!(Store::open(&temp.path().join("lab.db"), "archive-preparation-tests"),
        Err(LabError::Conflict(_))));
    let directory = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(store.private_archives.root()).unwrap();
    assert_eq!(unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    assert!(store.install_archive_guard_v2(&before, &plan()).is_err());
    assert!(names(&store).is_empty());
    assert_eq!(unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_UN) }, 0);
    store.install_archive_guard_v2(&before, &plan()).unwrap();
    assert!(matches!(Store::open(&temp.path().join("lab.db"), "archive-preparation-tests"),
        Err(LabError::Conflict(_))));
    assert_eq!(store.info().unwrap(), before);
}

#[test]
fn installed_guard_constrains_unbound_writes_without_borrowing_protected_pools() {
    let (_temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let before = store.info().unwrap();
    let mut small = plan(); small.preparation_growth = limits(2, 2);
    let status = store.install_archive_guard_v2(&before, &small).unwrap();
    assert_eq!(status.allowance.preparation_charged, limits(0, 0));
    store.private_archives.put(b"x").unwrap();
    assert!(store.private_archives.put(b"y").is_err());
    let after = store.private_archives.partitioned_publication_status().unwrap();
    assert_eq!(after.preparation_charged, limits(2, 2));
    assert_eq!(after.old_collection_charged, limits(0, 0));
    assert_eq!(after.new_lifecycle_charged, limits(0, 0));
    assert_eq!(store.info().unwrap(), before);
}
