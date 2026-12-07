use super::*;

fn limits(bytes: u64, names: u64) -> PublicationLimits {
    PublicationLimits { maximum_payload_bytes: bytes, maximum_files: names }
}

fn plan() -> PartitionedPublicationPlanV2 {
    PartitionedPublicationPlanV2 {
        allocation_identity_sha256: digest(b"generated clone fixture plan"),
        baseline_ceiling: limits(128, 8),
        preparation_growth: limits(128, 8),
        old_collection_growth: limits(128, 8),
        new_lifecycle_growth: limits(128, 8),
    }
}

/// Produce an empty historical marker on one filesystem for portable tests.
/// The independent Linux mount case below uses the actual source device.
fn generated_clone(path: &Path) -> (RootIdentity, RootIdentity) {
    let store = ArtifactStore::create(path).unwrap();
    store.install_partitioned_publication_allowance_v2(&plan()).unwrap();
    let physical = store.root_identity().unwrap();
    let historical = RootIdentity { device: physical.device ^ 1, inode: physical.inode };
    let marker = path.join(PARTITIONED_NAME);
    let raw = std::fs::read(&marker).unwrap();
    let (mut head, _) = decode_partitioned(&raw, physical, Some(&plan()), 0).unwrap();
    head.device = historical.device;
    std::fs::write(marker, head.encode()).unwrap();
    (physical, historical)
}

#[test]
fn enrolled_storage_preserves_charges_and_epochs_through_restart() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("archive");
    let (physical, historical) = generated_clone(&path);
    let marker = path.join(PARTITIONED_NAME);
    let original = std::fs::read(&marker).unwrap();
    let archive = ArchiveStore::open_enrolled_clone(&path, physical, historical).unwrap();
    assert_eq!(std::fs::read(&marker).unwrap(), original);
    assert_eq!(archive.root_identity().unwrap(), physical);
    assert_eq!(archive.publication_root_identity().unwrap(), historical);
    let source_plan = plan();
    let source_status = archive.partitioned_publication_status().unwrap();
    assert_eq!(verify_sealed_publication_journal(&original, historical, &digest(&original)).unwrap(),
        source_status);
    let purpose = digest(b"generated investigator");
    let allocation = limits(16, 4);
    let grant = archive.bind_protected_publication_v2(ProtectedPublicationPoolV2::OldCollection,
        &purpose, allocation).unwrap();
    let old = archive.put_bound_v2(b"left", &grant).unwrap();
    let mut expanded = source_plan.clone();
    expanded.allocation_identity_sha256 = digest(b"generated archive name expansion");
    expanded.preparation_growth.maximum_files += 2;
    let prepared = archive.prepare_preparation_name_expansion_v3(&source_plan, &expanded).unwrap();
    std::fs::write(&marker, prepared.journal_bytes).unwrap();
    drop(archive);
    let archive = ArchiveStore::open_enrolled_clone(&path, physical, historical).unwrap();
    assert_eq!(archive.retained_preparation_identity_v3(&source_plan).unwrap(), source_status.stable_identity_sha256);
    assert_eq!(archive.read(&old.sha256).unwrap(), b"left");
    let store = ArtifactStore::open_enrolled_clone(&path, physical, historical).unwrap();
    let grant = store.bind_protected_publication_v2(ProtectedPublicationPoolV2::OldCollection,
        &purpose, allocation).unwrap();
    assert_eq!(store.protected_publication_charged_v2(&grant).unwrap(), limits(8, 2));
    let second = store.put_bound_v2(b"next", &grant).unwrap();
    let charged = std::fs::read(&marker).unwrap();
    assert_eq!(store.put_bound_v2(b"next", &grant).unwrap(), second);
    assert_eq!(store.put_bound_v2(b"over", &grant), Err(Error::AllowanceExceeded));
    assert_eq!(std::fs::read(marker).unwrap(), charged);
    assert_eq!(store.protected_publication_charged_v2(&grant).unwrap(), allocation);
    assert_eq!(archive.partitioned_publication_marker_sha256().unwrap(), digest(&charged));
    assert_eq!(store.partitioned_publication_status().unwrap(),
        verify_sealed_publication_journal(&charged, historical, &digest(&charged)).unwrap());
}

#[test]
fn enrollment_refuses_wrong_root_missing_or_corrupt_marker_and_cannot_reinstall() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("data");
    let (physical, historical) = generated_clone(&path);
    let strict = ArtifactStore::open(&path).unwrap();
    assert_eq!(strict.partitioned_publication_status(), Err(Error::AllowanceUnavailable));
    assert_eq!(strict.put(b"blocked"), Err(Error::AllowanceUnavailable));
    let swapped = ArtifactStore::create(&t.path().join("swapped")).unwrap();
    assert!(ArtifactStore::open_enrolled_clone(&path, swapped.root_identity().unwrap(), historical).is_err());
    assert!(ArtifactStore::open_enrolled_clone(&path, historical, physical).is_err());
    assert!(ArtifactStore::open_enrolled_clone(&path, physical, physical).is_err());
    let wrong = RootIdentity { device: historical.device, inode: swapped.root_identity().unwrap().inode };
    assert!(ArtifactStore::open_enrolled_clone(&path, physical, wrong).is_err());
    let store = ArchiveStore::open_enrolled_clone(&path, physical, historical).unwrap();
    let marker = path.join(PARTITIONED_NAME);
    std::fs::write(&marker, b"torn marker").unwrap();
    assert!(ArchiveStore::open_enrolled_clone(&path, physical, historical).is_err());
    assert!(store.put(b"blocked").is_err());
    assert_eq!(std::fs::read(&marker).unwrap(), b"torn marker");
    std::fs::remove_file(&marker).unwrap();
    assert!(store.put(b"blocked").is_err());
    assert!(store.put_with_partitioned_allowance(b"blocked", &plan()).is_err());
    assert!(store.put_with_publication_allowance(b"blocked", limits(128, 8)).is_err());
    assert!(store.install_partitioned_publication_allowance_v2(&plan()).is_err());
    assert!(store.partitioned_publication_status_if_installed().is_err());
    assert!(ArchiveStore::open_enrolled_clone(&path, physical, historical).is_err());
    assert!(std::fs::read_dir(&path).unwrap().next().is_none());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires two empty owner-private disposable filesystems mounted at /lab-src and /lab-dst"]
fn real_separate_linux_mounts_keep_source_marker_and_quota() {
    let src = Path::new("/lab-src");
    let dst = Path::new("/lab-dst");
    for path in [src, dst] {
        assert!(std::fs::read_dir(path).unwrap().next().is_none());
    }
    let source = ArtifactStore::open(src).unwrap();
    let target = ArtifactStore::open(dst).unwrap().root_identity().unwrap();
    let historical = source.root_identity().unwrap();
    assert_ne!(target.device, historical.device);
    assert_eq!(target.inode, historical.inode);
    let initial = plan();
    source.install_partitioned_publication_allowance_v2(&initial).unwrap();
    let binding = source.bind_protected_publication_v2(ProtectedPublicationPoolV2::OldCollection,
        &digest(b"duplicated operation"), limits(16,4)).unwrap();
    let object = source.put_bound_v2(b"left", &binding).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
    }
    let source_status = source.partitioned_publication_status().unwrap();
    let clone = ArtifactStore::open_enrolled_clone(dst, target, historical).unwrap();
    assert_eq!(source_status, clone.partitioned_publication_status().unwrap());
    assert_eq!(clone.put_bound_v2(b"left", &binding).unwrap(), object);
    assert_eq!(source_status, clone.partitioned_publication_status().unwrap());
    clone.put_bound_v2(b"next", &binding).unwrap();
    drop(clone);
    let reopened = ArtifactStore::open_enrolled_clone(dst, target, historical).unwrap();
    assert_eq!(reopened.protected_publication_charged_v2(&binding).unwrap(), limits(16,4));
    assert_eq!(reopened.put_bound_v2(b"over", &binding), Err(Error::AllowanceExceeded));
    assert_eq!(source.partitioned_publication_status().unwrap(), source_status);
    let mut expanded = initial.clone();
    expanded.allocation_identity_sha256 = digest(b"generated results expansion");
    expanded.new_lifecycle_growth.maximum_files += 2;
    let candidate = reopened.prepare_publication_epoch_v2(&initial, &expanded).unwrap();
    std::fs::write(dst.join(PARTITIONED_NAME), candidate.journal_bytes).unwrap();
    assert_eq!(reopened.retained_publication_identity_v2(&initial).unwrap(), source_status.stable_identity_sha256);
}

#[test]
fn replacing_the_path_cannot_redirect_an_enrolled_publisher() {
    let t = tempfile::tempdir().unwrap();
    let original = t.path().join("current");
    let moved = t.path().join("retained");
    let (physical, historical) = generated_clone(&original);
    let enrolled = ArtifactStore::open_enrolled_clone(&original, physical, historical).unwrap();
    std::fs::rename(&original, &moved).unwrap();
    ArtifactStore::create(&original).unwrap();
    std::fs::copy(moved.join(PARTITIONED_NAME), original.join(PARTITIONED_NAME)).unwrap();
    assert!(ArtifactStore::open_enrolled_clone(&original, physical, historical).is_err());
    let published = enrolled.put(b"held directory only").unwrap();
    assert!(moved.join(&published.sha256).is_file());
    assert!(!original.join(&published.sha256).exists());
}
