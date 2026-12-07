//! Real held-directory status reads; no installation or publication by observer.
use lab_artifacts::{observe_partitioned_publication_v2 as observe, ArchiveStore,
    PartitionedPublicationPlanV2, PublicationLimits};
use std::{fs::{self, File, OpenOptions}, io::Write,
    os::{fd::AsRawFd, unix::fs::{symlink, MetadataExt, OpenOptionsExt}}};
const MARKER: &str = ".sagrada-publication-allowance-v2";
fn plan() -> PartitionedPublicationPlanV2 {
    let l = PublicationLimits { maximum_payload_bytes: 4096, maximum_files: 16 };
    PartitionedPublicationPlanV2 { allocation_identity_sha256: "a".repeat(64),
        baseline_ceiling:l, preparation_growth:l, old_collection_growth:l, new_lifecycle_growth:l }
}
#[test]
fn observed_status_matches_publisher_without_changes_and_survives_path_rename() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("a")).unwrap();
    a.put_with_partitioned_allowance(b"owned", &plan()).unwrap();
    let expected = a.partitioned_publication_status().unwrap();
    let directory = File::open(a.root()).unwrap();
    let before = fs::read(a.root().join(MARKER)).unwrap();
    let before_m = fs::metadata(a.root().join(MARKER)).unwrap();
    fs::rename(a.root(), t.path().join("moved")).unwrap();
    let uid = directory.metadata().unwrap().uid();
    assert_eq!(observe(&directory, uid).unwrap(), expected);
    assert_eq!(fs::read(t.path().join("moved").join(MARKER)).unwrap(), before);
    let after = fs::metadata(t.path().join("moved").join(MARKER)).unwrap();
    assert_eq!((after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec(),after.len()),
        (before_m.mtime(),before_m.mtime_nsec(),before_m.ctime(),before_m.ctime_nsec(),before_m.len()));
    assert!(observe(&directory, uid.checked_add(1).unwrap()).is_err());
}
#[test]
fn missing_corrupt_symlink_and_hardlink_guards_are_not_repaired() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("a")).unwrap();
    let d = File::open(a.root()).unwrap(); let uid = d.metadata().unwrap().uid();
    assert!(observe(&d, uid).is_err()); assert!(!a.root().join(MARKER).exists());
    a.install_partitioned_publication_allowance_v2(&plan()).unwrap();
    let marker = a.root().join(MARKER); let saved = fs::read(&marker).unwrap();
    let mut f = OpenOptions::new().append(true).open(&marker).unwrap(); f.write_all(b"torn").unwrap();
    let corrupt = fs::read(&marker).unwrap();
    assert!(observe(&d, uid).is_err()); assert_eq!(fs::read(&marker).unwrap(),corrupt);
    fs::remove_file(&marker).unwrap();
    let original = t.path().join("original");
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&original).unwrap();
    f.write_all(&saved).unwrap(); symlink(&original, &marker).unwrap();
    assert!(observe(&d, uid).is_err()); fs::remove_file(&marker).unwrap();
    fs::hard_link(&original,&marker).unwrap(); assert!(observe(&d, uid).is_err());
}
#[test]
fn active_writer_lock_refuses_without_waiting_then_read_succeeds() {
    let t = tempfile::tempdir().unwrap(); let a=ArchiveStore::create(&t.path().join("a")).unwrap();
    a.install_partitioned_publication_allowance_v2(&plan()).unwrap();
    let d=File::open(a.root()).unwrap(); let uid=d.metadata().unwrap().uid();
    let lock=File::open(a.root()).unwrap();
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB) },0);
    assert!(observe(&d,uid).is_err());
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(),libc::LOCK_UN) },0);
    assert!(observe(&d,uid).is_ok());
}
