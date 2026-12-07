//! V2 mechanical baseline/growth custody, not disk or execution authority.
use lab_artifacts::{
    ArchiveStore, ArtifactStore, Error, PartitionedPublicationPlanV2 as Plan,
    ProtectedPublicationPoolV2 as Pool, PublicationLimits,
};
use std::{
    fs,
    fs::OpenOptions,
    io::Write,
    os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt},
};
const MARKER: &str = ".sagrada-publication-allowance-v2";

#[test]
fn epoch_file_expansion_prepares_a_journal_with_all_original_charges() {
    use std::os::unix::fs::MetadataExt;
    let home = tempfile::tempdir().unwrap();
    let store = ArtifactStore::create(&home.path().join("pool")).unwrap();
    let before_plan = plan();
    store.install_partitioned_publication_allowance_v2(&before_plan).unwrap();
    let id = "1".repeat(64);
    let binding = store.bind_protected_publication_v2(Pool::NewLifecycle, &id, l(16, 8)).unwrap();
    store.put_bound_v2(b"evidence", &binding).unwrap();
    let marker = store.root().join(MARKER);
    let before = fs::read(&marker).unwrap();
    let directory = fs::File::open(store.root()).unwrap();
    let owner = directory.metadata().unwrap().uid();
    let mut after_plan = before_plan.clone();
    after_plan.allocation_identity_sha256 = "b".repeat(64);
    after_plan.new_lifecycle_growth.maximum_files = 16;
    let candidate = lab_artifacts::prepare_publication_epoch_v2(
        &directory, owner, &before_plan, &after_plan,
    ).unwrap();
    assert_eq!(fs::read(&marker).unwrap(), before);
    assert_eq!(before.len(), 288 + 256);
    assert_eq!(candidate.journal_bytes[288..], before[288..]);
    assert_eq!(candidate.predecessor_stable_identity_sha256, store.partitioned_publication_status().unwrap().stable_identity_sha256);

    // On a disposable root, simulate selection and exercise the normal reader.
    fs::write(&marker, &candidate.journal_bytes).unwrap();
    let status = store.partitioned_publication_status().unwrap();
    assert_eq!(status.plan, after_plan);
    assert_eq!(status.stable_identity_sha256, candidate.successor_stable_identity_sha256);
    assert_eq!(status.new_lifecycle_charged, l(16, 2));
    assert_eq!(status.publication_attempts, 1);
    assert!(store.protected_publication_charged_v2(&binding).is_err());
    let rebound = store.bind_protected_publication_v2(Pool::NewLifecycle, &id, l(16, 8)).unwrap();
    assert_eq!(store.protected_publication_charged_v2(&rebound).unwrap(), l(16, 2));
    assert!(lab_artifacts::prepare_publication_epoch_v2(&directory, owner, &after_plan, &before_plan).is_err());
}

fn l(bytes: u64, files: u64) -> PublicationLimits {
    PublicationLimits {
        maximum_payload_bytes: bytes,
        maximum_files: files,
    }
}
fn plan() -> Plan {
    Plan {
        allocation_identity_sha256: "a".repeat(64),
        baseline_ceiling: l(1024, 64),
        preparation_growth: l(8, 8),
        old_collection_growth: l(16, 8),
        new_lifecycle_growth: l(16, 8),
    }
}
fn file(p: &std::path::Path, b: &[u8]) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .unwrap();
    f.write_all(b).unwrap();
}

#[test]
fn existing_baseline_is_retained_once_and_does_not_consume_new_growth() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("a")).unwrap();
    a.put(&vec![5; 300]).unwrap();
    file(&a.root().join(".pending-old"), b"old");
    a.put_with_partitioned_allowance(b"prep", &plan()).unwrap();
    let s = a.partitioned_publication_status().unwrap();
    assert_eq!(s.baseline_payload_bytes, 303);
    assert_eq!(s.baseline_files, 2);
    assert_eq!(s.preparation_charged, l(8, 2));
    assert_eq!(s.old_collection_charged, l(0, 0));
    assert_eq!(
        ArchiveStore::open(a.root())
            .unwrap()
            .partitioned_publication_status()
            .unwrap(),
        s
    );
    a.put(b"prep").unwrap();
    assert_eq!(a.partitioned_publication_status().unwrap(), s);
}

#[test]
fn prep_exhaustion_cannot_take_collection_or_lifecycle_and_unspecified_writes_cannot_bypass() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("a")).unwrap();
    a.put_with_partitioned_allowance(b"prep", &plan()).unwrap();
    assert_eq!(a.put(b"x"), Err(Error::AllowanceExceeded));
    assert_eq!(
        ArtifactStore::open(a.root()).unwrap().put(b"x"),
        Err(Error::AllowanceExceeded)
    );
    assert!(a
        .bind_protected_publication_v2(Pool::OldCollection, &"0".repeat(64), l(8, 4))
        .is_err());
    let old = a
        .bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), l(8, 4))
        .unwrap();
    let life = a
        .bind_protected_publication_v2(Pool::NewLifecycle, &"2".repeat(64), l(8, 4))
        .unwrap();
    a.put_bound_v2(b"old", &old).unwrap();
    a.put_bound_v2(b"life", &life).unwrap();
    let s = a.partitioned_publication_status().unwrap();
    assert_eq!(s.preparation_charged, l(8, 2));
    assert_eq!(s.old_collection_charged, l(6, 2));
    assert_eq!(s.new_lifecycle_charged, l(8, 2));
    assert_eq!(a.put_bound_v2(b"more", &old), Err(Error::AllowanceExceeded));
    a.put_bound_v2(b"old", &old).unwrap();
    assert_eq!(a.partitioned_publication_status().unwrap(), s);
}

#[test]
fn binding_charge_remains_distinct_from_exhausted_shared_pool() {
    let t = tempfile::tempdir().unwrap();
    let store = ArtifactStore::create(&t.path().join("a")).unwrap();
    store.install_partitioned_publication_allowance_v2(&plan()).unwrap();
    let used = store.bind_protected_publication_v2(Pool::NewLifecycle, &"1".repeat(64), l(16, 8)).unwrap();
    let unused = store.bind_protected_publication_v2(Pool::NewLifecycle, &"2".repeat(64), l(8, 4)).unwrap();
    store.put_bound_v2(b"12345678", &used).unwrap();
    assert_eq!(store.protected_publication_charged_v2(&used).unwrap(), l(16, 2));
    assert_eq!(store.protected_publication_charged_v2(&unused).unwrap(), l(0, 0));
    assert_eq!(store.protected_publication_remaining_v2(&unused).unwrap(), l(0, 4));
    let wrong = store.bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), l(16, 8));
    assert!(wrong.is_err());
}

#[test]
fn protected_per_binding_limits_survive_reopen_and_cannot_be_redefined() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("a")).unwrap();
    a.put_with_partitioned_allowance(b"p", &plan()).unwrap();
    let first = a
        .bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), l(4, 2))
        .unwrap();
    a.put_bound_v2(b"aa", &first).unwrap();
    let b = ArchiveStore::open(a.root()).unwrap();
    assert!(b
        .bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), l(8, 4))
        .is_err());
    assert!(b
        .bind_protected_publication_v2(Pool::NewLifecycle, &"1".repeat(64), l(4, 2))
        .is_err());
    let same = b
        .bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), l(4, 2))
        .unwrap();
    assert_eq!(b.put_bound_v2(b"bb", &same), Err(Error::AllowanceExceeded));
    let second = b
        .bind_protected_publication_v2(Pool::OldCollection, &"3".repeat(64), l(4, 2))
        .unwrap();
    b.put_bound_v2(b"cc", &second).unwrap();
}

#[test]
fn stale_binding_cannot_succeed_via_duplicate_under_changed_pool_or_ceiling() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("a")).unwrap();
    a.put_with_partitioned_allowance(b"p", &plan()).unwrap();
    let id = "1".repeat(64);
    let original = a
        .bind_protected_publication_v2(Pool::OldCollection, &id, l(4, 2))
        .unwrap();
    let changed_pool = a
        .bind_protected_publication_v2(Pool::NewLifecycle, &id, l(4, 2))
        .unwrap();
    let changed_ceiling = a
        .bind_protected_publication_v2(Pool::OldCollection, &id, l(8, 4))
        .unwrap();
    let reference = a.put_bound_v2(b"aa", &original).unwrap();
    let before = a.partitioned_publication_status().unwrap();
    let journal = fs::read(a.root().join(MARKER)).unwrap();
    for stale in [&changed_pool, &changed_ceiling] {
        assert_eq!(
            a.put_bound_v2(b"aa", stale),
            Err(Error::AllowanceUnavailable)
        );
        assert_eq!(
            a.put_bound_v2(b"bb", stale),
            Err(Error::AllowanceUnavailable)
        );
        assert_eq!(a.partitioned_publication_status().unwrap(), before);
        assert_eq!(fs::read(a.root().join(MARKER)).unwrap(), journal);
    }
    assert_eq!(a.put_bound_v2(b"aa", &original).unwrap(), reference);
    assert_eq!(a.partitioned_publication_status().unwrap(), before);
}

#[test]
fn v1_v2_implicit_migration_and_plan_reset_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("v1")).unwrap();
    a.put_with_publication_allowance(b"v1", l(100, 10)).unwrap();
    let before = fs::read(a.root().join(".sagrada-publication-allowance-v1")).unwrap();
    assert!(a.put_with_partitioned_allowance(b"v2", &plan()).is_err());
    assert_eq!(
        fs::read(a.root().join(".sagrada-publication-allowance-v1")).unwrap(),
        before
    );
    let b = ArchiveStore::create(&t.path().join("v2")).unwrap();
    b.put_with_partitioned_allowance(b"v2", &plan()).unwrap();
    let old = b.partitioned_publication_status().unwrap();
    assert!(b.put_with_publication_allowance(b"v1", l(100, 10)).is_err());
    assert!(b.publication_allowance_status().is_err());
    let mut changed = plan();
    changed.preparation_growth.maximum_payload_bytes += 2;
    assert!(b.put_with_partitioned_allowance(b"x", &changed).is_err());
    changed = plan();
    changed.allocation_identity_sha256 = "b".repeat(64);
    assert!(b.put_with_partitioned_allowance(b"x", &changed).is_err());
    assert_eq!(b.partitioned_publication_status().unwrap(), old);
}

#[test]
fn cross_root_protected_permit_and_copied_journal_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("a")).unwrap();
    let b = ArchiveStore::create(&t.path().join("b")).unwrap();
    a.put_with_partitioned_allowance(b"p", &plan()).unwrap();
    b.put_with_partitioned_allowance(b"p", &plan()).unwrap();
    let bound = a
        .bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), l(8, 4))
        .unwrap();
    assert!(b.put_bound_v2(b"old", &bound).is_err());
    fs::write(
        b.root().join(MARKER),
        fs::read(a.root().join(MARKER)).unwrap(),
    )
    .unwrap();
    assert!(b.put(b"x").is_err());
}

#[test]
fn lost_published_bytes_do_not_refund_growth() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("a")).unwrap();
    let r = a.put_with_partitioned_allowance(b"prep", &plan()).unwrap();
    let before = a.partitioned_publication_status().unwrap();
    fs::remove_file(a.root().join(r.sha256)).unwrap();
    let reopened = ArchiveStore::open(a.root()).unwrap();
    assert_eq!(reopened.partitioned_publication_status().unwrap(), before);
    assert_eq!(reopened.put(b"again"), Err(Error::AllowanceExceeded));
}

#[test]
fn partial_or_whole_record_truncation_and_unsafe_marker_never_reinitialize() {
    for damage in ["header", "partial", "whole", "hardlink", "symlink", "mode"] {
        let t = tempfile::tempdir().unwrap();
        let a = ArchiveStore::create(&t.path().join("a")).unwrap();
        a.put_with_partitioned_allowance(b"p", &plan()).unwrap();
        let p = a.root().join(MARKER);
        match damage {
            "header" => {
                let mut b = fs::read(&p).unwrap();
                b[24] ^= 1;
                fs::write(&p, b).unwrap();
            }
            "partial" => {
                let b = fs::read(&p).unwrap();
                fs::write(&p, &b[..b.len() - 1]).unwrap();
            }
            "whole" => {
                let b = fs::read(&p).unwrap();
                fs::write(&p, &b[..288]).unwrap();
            }
            "hardlink" => fs::hard_link(&p, t.path().join("copy")).unwrap(),
            "symlink" => {
                fs::rename(&p, t.path().join("copy")).unwrap();
                symlink(t.path().join("copy"), &p).unwrap();
            }
            "mode" => fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap(),
            _ => unreachable!(),
        }
        assert!(a.put_with_partitioned_allowance(b"next", &plan()).is_err());
        assert!(a.put(b"next").is_err());
    }
}

#[test]
fn baseline_or_growth_overflow_and_unsafe_entries_refuse_before_marker() {
    for mode in ["baseline", "overflow", "symlink"] {
        let t = tempfile::tempdir().unwrap();
        let a = ArchiveStore::create(&t.path().join("a")).unwrap();
        let mut p = plan();
        match mode {
            "baseline" => {
                a.put(&vec![1; 1025]).unwrap();
            }
            "overflow" => p.preparation_growth.maximum_payload_bytes = u64::MAX,
            "symlink" => symlink("outside", a.root().join(".pending-unsafe")).unwrap(),
            _ => unreachable!(),
        };
        assert!(a.put_with_partitioned_allowance(b"p", &p).is_err());
        assert!(!a.root().join(MARKER).exists());
    }
}

#[test]
fn protected_permit_survives_directory_rename_without_targeting_replacement() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("a");
    let a = ArchiveStore::create(&root).unwrap();
    a.put_with_partitioned_allowance(b"p", &plan()).unwrap();
    let bound = a
        .bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), l(8, 4))
        .unwrap();
    let moved = t.path().join("moved");
    fs::rename(&root, &moved).unwrap();
    ArchiveStore::create(&root).unwrap();
    let r = a.put_bound_v2(b"old", &bound).unwrap();
    assert!(moved.join(&r.sha256).exists());
    assert!(!root.join(&r.sha256).exists());
}
