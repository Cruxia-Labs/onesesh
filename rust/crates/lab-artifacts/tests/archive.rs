use lab_artifacts::{ArchiveStore, ArtifactStore, Error, MAX_ARCHIVE_BYTES, MAX_ARTIFACT_BYTES};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn private_archive_capacity_does_not_enlarge_ordinary_artifacts() {
    let temporary = tempfile::tempdir().unwrap();
    let archives = ArchiveStore::create(&temporary.path().join("archives")).unwrap();
    let ordinary = ArtifactStore::create(&temporary.path().join("ordinary")).unwrap();
    let data = vec![73u8; MAX_ARTIFACT_BYTES + 1];
    assert_eq!(ordinary.put(&data), Err(Error::TooLarge));
    let reference = archives.put(&data).unwrap();
    assert_eq!(archives.put(&data).unwrap(), reference);
    assert_eq!(archives.read(&reference.sha256).unwrap(), data);
    let small_reader = ArtifactStore::open(archives.root()).unwrap();
    assert_eq!(small_reader.read(&reference.sha256), Err(Error::TooLarge));
    drop(archives);
    let reopened = ArchiveStore::open(&temporary.path().join("archives")).unwrap();
    assert_eq!(reopened.read(&reference.sha256).unwrap(), data);
    assert_eq!(
        reopened.put(&vec![0; MAX_ARCHIVE_BYTES + 1]),
        Err(Error::TooLarge)
    );
}

#[test]
fn archive_keeps_original_no_follow_private_integrity_rules() {
    let temporary = tempfile::tempdir().unwrap();
    let archives = ArchiveStore::create(&temporary.path().join("archives")).unwrap();
    let reference = archives.put(b"private source archive").unwrap();
    let object = archives.root().join(&reference.sha256);
    fs::write(&object, b"changed source archive").unwrap();
    assert_eq!(
        archives.read(&reference.sha256),
        Err(Error::IntegrityMismatch)
    );
    assert_eq!(
        archives.put(b"private source archive"),
        Err(Error::IntegrityMismatch)
    );
    fs::remove_file(&object).unwrap();
    let outside = temporary.path().join("outside");
    fs::write(&outside, b"private source archive").unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&outside, &object).unwrap();
    assert_eq!(archives.read(&reference.sha256), Err(Error::InsecureObject));
    assert_eq!(fs::read(&outside).unwrap(), b"private source archive");
}
