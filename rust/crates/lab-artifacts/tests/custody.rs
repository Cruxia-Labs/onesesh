use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Barrier};

use lab_artifacts::{ArtifactStore, Error, MAX_ARTIFACT_BYTES};
use sha2::{Digest, Sha256};

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn names(path: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

#[test]
fn exact_binary_bytes_private_modes_and_verified_duplicate_survive_reopen() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("objects");
    let store = ArtifactStore::create(&root).unwrap();
    let bytes = b"\0\xff\r\nnot normalized\0";
    let reference = store.put(bytes).unwrap();
    assert_eq!(reference.sha256, hash(bytes));
    assert_eq!(reference.bytes, bytes.len() as u64);
    assert_eq!(store.read(&reference.sha256).unwrap(), bytes);
    let path = root.join(&reference.sha256);
    let original = fs::metadata(&path).unwrap();
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(original.mode() & 0o7777, 0o600);
    assert_eq!(original.nlink(), 1);
    assert_eq!(store.put(bytes).unwrap(), reference);
    assert_eq!(fs::metadata(&path).unwrap().ino(), original.ino());
    assert_eq!(names(&root).len(), 1);
    let reopened = ArtifactStore::open(&root).unwrap();
    assert_eq!(reopened.read(&reference.sha256).unwrap(), bytes);
    assert_eq!(ArtifactStore::create(&root).unwrap().root(), store.root());
}

#[test]
fn read_and_open_are_pure_even_for_missing_corrupt_orphaned_or_invalid_objects() {
    let temporary = tempfile::tempdir().unwrap();
    let absent = temporary.path().join("absent");
    assert!(ArtifactStore::open(&absent).is_err());
    assert!(!absent.exists());
    let root = temporary.path().join("objects");
    let store = ArtifactStore::create(&root).unwrap();
    let reference = store.put(b"retained").unwrap();
    let orphan = root.join(".pending-from-a-crashed-call");
    private_file(&orphan, b"partial");
    let partial_digest = hash(b"complete content which was never published");
    private_file(&root.join(&partial_digest), b"complete");
    let before = names(&root);
    let directory = fs::metadata(&root).unwrap();
    assert_eq!(store.read(&reference.sha256).unwrap(), b"retained");
    assert_eq!(store.read(&hash(b"missing")), Err(Error::Missing));
    assert_eq!(store.read(&partial_digest), Err(Error::IntegrityMismatch));
    for invalid in [
        "../objects",
        ".pending-from-a-crashed-call",
        "",
        &"A".repeat(64),
    ] {
        assert_eq!(store.read(invalid), Err(Error::InvalidDigest));
    }
    assert_eq!(names(&root), before);
    let after = fs::metadata(&root).unwrap();
    assert_eq!(
        (directory.mtime(), directory.mtime_nsec()),
        (after.mtime(), after.mtime_nsec())
    );
    assert_eq!(fs::read(&orphan).unwrap(), b"partial");
    assert_eq!(fs::read(root.join(&partial_digest)).unwrap(), b"complete");
    store.put(b"a separate valid object").unwrap();
    assert_eq!(fs::read(&orphan).unwrap(), b"partial");
}

#[test]
fn corruption_and_partial_publication_are_never_overwritten_or_repaired() {
    let temporary = tempfile::tempdir().unwrap();
    let store = ArtifactStore::create(&temporary.path().join("objects")).unwrap();
    let original = b"expected original bytes";
    let reference = store.put(original).unwrap();
    let object = store.root().join(&reference.sha256);
    fs::write(&object, vec![b'!'; original.len()]).unwrap();
    let before = fs::read(&object).unwrap();
    let inode = fs::metadata(&object).unwrap().ino();
    assert_eq!(store.read(&reference.sha256), Err(Error::IntegrityMismatch));
    assert_eq!(store.put(original), Err(Error::IntegrityMismatch));
    assert_eq!(fs::read(&object).unwrap(), before);
    assert_eq!(fs::metadata(&object).unwrap().ino(), inode);
    assert_eq!(names(store.root()).len(), 1);

    let incomplete = b"pending whole object";
    let partial = store.root().join(hash(incomplete));
    private_file(&partial, b"");
    assert_eq!(store.put(incomplete), Err(Error::IntegrityMismatch));
    assert!(fs::read(&partial).unwrap().is_empty());
}

#[test]
fn root_aliases_are_resolved_but_leaf_symlinks_and_insecure_roots_are_rejected() {
    let temporary = tempfile::tempdir().unwrap();
    let parent = temporary.path().join("parent");
    fs::create_dir(&parent).unwrap();
    let alias = temporary.path().join("parent-alias");
    symlink(&parent, &alias).unwrap();
    let store = ArtifactStore::create(&alias.join("objects")).unwrap();
    assert_eq!(store.root(), parent.canonicalize().unwrap().join("objects"));
    let leaf_alias = parent.join("objects-alias");
    symlink(store.root(), &leaf_alias).unwrap();
    assert!(ArtifactStore::open(&leaf_alias).is_err());
    assert!(ArtifactStore::create(&leaf_alias).is_err());
    fs::set_permissions(store.root(), fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        ArtifactStore::open(store.root()),
        Err(Error::InsecureRoot)
    ));
    assert!(matches!(
        ArtifactStore::create(store.root()),
        Err(Error::InsecureRoot)
    ));
    assert_eq!(store.put(b"not admitted"), Err(Error::InsecureRoot));
    assert_eq!(fs::metadata(store.root()).unwrap().mode() & 0o7777, 0o750);
    assert!(names(store.root()).is_empty());
}

#[test]
fn symlink_hardlink_directory_and_changed_file_permissions_fail_closed() {
    let temporary = tempfile::tempdir().unwrap();
    let store = ArtifactStore::create(&temporary.path().join("objects")).unwrap();
    let bytes = b"an object outside the store";
    let outside = temporary.path().join("outside");
    private_file(&outside, bytes);
    let target = store.root().join(hash(bytes));
    symlink(&outside, &target).unwrap();
    assert_eq!(store.read(&hash(bytes)), Err(Error::InsecureObject));
    assert_eq!(store.put(bytes), Err(Error::InsecureObject));
    assert_eq!(fs::read(&outside).unwrap(), bytes);
    assert!(fs::symlink_metadata(&target)
        .unwrap()
        .file_type()
        .is_symlink());

    let linked = store.put(b"another object").unwrap();
    fs::hard_link(
        store.root().join(&linked.sha256),
        temporary.path().join("hardlink"),
    )
    .unwrap();
    assert_eq!(store.read(&linked.sha256), Err(Error::InsecureObject));
    assert_eq!(store.put(b"another object"), Err(Error::InsecureObject));

    let directory_digest = hash(b"directory mismatch");
    fs::create_dir(store.root().join(&directory_digest)).unwrap();
    assert_eq!(store.read(&directory_digest), Err(Error::InsecureObject));

    let public = store.put(b"mode changed").unwrap();
    let path = store.root().join(&public.sha256);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(store.read(&public.sha256), Err(Error::InsecureObject));
    assert_eq!(store.put(b"mode changed"), Err(Error::InsecureObject));
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, 0o644);
}

#[test]
fn cloned_and_separately_opened_stores_publish_without_duplicates_or_partial_reads() {
    let temporary = tempfile::tempdir().unwrap();
    let store = ArtifactStore::create(&temporary.path().join("objects")).unwrap();
    let bytes = Arc::new(vec![0x81; 512 * 1024]);
    let digest = hash(&bytes);
    let barrier = Arc::new(Barrier::new(9));
    let mut threads = Vec::new();
    for index in 0..8 {
        let store = if index % 2 == 0 {
            store.clone()
        } else {
            ArtifactStore::open(store.root()).unwrap()
        };
        let barrier = Arc::clone(&barrier);
        let bytes = Arc::clone(&bytes);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            store.put(&bytes).unwrap()
        }));
    }
    barrier.wait();
    // The object may be absent or complete. No partial object is acceptable.
    match store.read(&digest) {
        Err(Error::Missing) => {}
        Ok(actual) => assert_eq!(actual, *bytes),
        Err(error) => panic!("unexpected publication state: {error}"),
    }
    for thread in threads {
        assert_eq!(thread.join().unwrap().sha256, digest);
    }
    assert_eq!(store.read(&digest).unwrap(), *bytes);
    assert_eq!(names(store.root()).len(), 1);
    assert_eq!(fs::metadata(store.root().join(digest)).unwrap().nlink(), 1);
}

#[test]
fn fixed_directory_handle_does_not_follow_a_replaced_root_name() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("objects");
    let store = ArtifactStore::create(&root).unwrap();
    let moved = temporary.path().join("moved");
    fs::rename(&root, &moved).unwrap();
    let replacement = ArtifactStore::create(&root).unwrap();
    let reference = store.put(b"pinned directory").unwrap();
    assert_eq!(
        fs::read(moved.join(&reference.sha256)).unwrap(),
        b"pinned directory"
    );
    assert_eq!(replacement.read(&reference.sha256), Err(Error::Missing));
    assert!(names(replacement.root()).is_empty());
}

#[test]
fn size_bound_applies_before_publication_and_to_existing_sparse_objects() {
    let temporary = tempfile::tempdir().unwrap();
    let store = ArtifactStore::create(&temporary.path().join("objects")).unwrap();
    assert_eq!(
        store.put(&vec![0; MAX_ARTIFACT_BYTES + 1]),
        Err(Error::TooLarge)
    );
    assert!(names(store.root()).is_empty());
    let name = hash(b"oversized");
    let path = store.root().join(&name);
    private_file(&path, b"");
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(MAX_ARTIFACT_BYTES as u64 + 1)
        .unwrap();
    assert_eq!(store.read(&name), Err(Error::TooLarge));
    assert_eq!(
        fs::metadata(&path).unwrap().len(),
        MAX_ARTIFACT_BYTES as u64 + 1
    );
    let empty = store.put(b"").unwrap();
    assert_eq!(empty.bytes, 0);
    assert_eq!(store.read(&empty.sha256).unwrap(), b"");
}
