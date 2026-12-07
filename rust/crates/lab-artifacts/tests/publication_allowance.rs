//! Mechanical custody limits only; no OS quota, resource or financial proof.
use lab_artifacts::{ArchiveStore, ArtifactStore, Error, PublicationLimits};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt},
};
const MARKER: &str = ".sagrada-publication-allowance-v1";
fn limits(bytes: u64, files: u64) -> PublicationLimits {
    PublicationLimits {
        maximum_payload_bytes: bytes,
        maximum_files: files,
    }
}
fn private_file(path: &std::path::Path, bytes: &[u8]) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}

#[test]
fn baseline_counts_existing_objects_and_crashed_temporaries_and_never_resets_on_reopen() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("archive");
    let a = ArchiveStore::create(&root).unwrap();
    a.put(b"old").unwrap();
    private_file(&root.join(".pending-old-crash"), b"four");
    let r = a
        .put_with_publication_allowance(b"xy", limits(40, 12))
        .unwrap();
    let s = a.publication_allowance_status().unwrap();
    assert_eq!(s.baseline_payload_bytes, 7);
    assert_eq!(s.baseline_files, 2);
    assert_eq!(s.charged_payload_bytes, 11);
    assert_eq!(s.charged_files, 4);
    assert_eq!(s.publication_attempts, 1);
    let reopened = ArchiveStore::open(&root).unwrap();
    assert_eq!(reopened.publication_allowance_status().unwrap(), s);
    assert_eq!(
        reopened
            .put_with_publication_allowance(b"xy", limits(40, 12))
            .unwrap(),
        r
    );
    assert_eq!(reopened.publication_allowance_status().unwrap(), s);
    assert_eq!(fs::read(root.join(".pending-old-crash")).unwrap(), b"four");
}

#[test]
fn alternate_put_handles_cannot_bypass_installed_caps_or_replace_limits() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("archive");
    let a = ArchiveStore::create(&root).unwrap();
    a.put_with_publication_allowance(b"abc", limits(6, 2))
        .unwrap();
    let before = a.publication_allowance_status().unwrap();
    assert_eq!(a.put(b"d"), Err(Error::AllowanceExceeded));
    assert_eq!(
        ArchiveStore::open(&root).unwrap().put(b"e"),
        Err(Error::AllowanceExceeded)
    );
    assert_eq!(
        ArtifactStore::open(&root).unwrap().put(b"f"),
        Err(Error::AllowanceExceeded)
    );
    assert_eq!(
        a.put_with_publication_allowance(b"abc", limits(600, 200)),
        Err(Error::AllowanceUnavailable)
    );
    assert_eq!(a.publication_allowance_status().unwrap(), before);
    assert_eq!(a.put(b"abc").unwrap().bytes, 3);
}

#[test]
fn count_limit_bounds_zero_length_and_small_publications_separately_from_payload() {
    let t = tempfile::tempdir().unwrap();
    let a = ArchiveStore::create(&t.path().join("archive")).unwrap();
    a.put_with_publication_allowance(b"", limits(1_000_000, 2))
        .unwrap();
    let s = a.publication_allowance_status().unwrap();
    assert_eq!(s.charged_payload_bytes, 0);
    assert_eq!(s.charged_files, 2);
    assert_eq!(a.put(b"x"), Err(Error::AllowanceExceeded));
    assert_eq!(a.publication_allowance_status().unwrap(), s);
}

#[test]
fn lost_object_or_orphan_never_refunds_a_durable_attempt() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("archive");
    let a = ArchiveStore::create(&root).unwrap();
    let r = a
        .put_with_publication_allowance(b"lost", limits(8, 4))
        .unwrap();
    let before = a.publication_allowance_status().unwrap();
    // Simulate a crash/storage-loss boundary after debit; no API performs this
    // deletion and no recovery infers a refund from absent published bytes.
    fs::remove_file(root.join(r.sha256)).unwrap();
    drop(a);
    let reopened = ArchiveStore::open(&root).unwrap();
    assert_eq!(reopened.publication_allowance_status().unwrap(), before);
    assert_eq!(reopened.put(b"again"), Err(Error::AllowanceExceeded));
}

#[test]
fn corrupt_or_truncated_journal_is_never_repaired_or_reinitialized() {
    for damage in ["header", "partial-tail", "whole-tail"] {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("archive");
        let a = ArchiveStore::create(&root).unwrap();
        a.put_with_publication_allowance(b"first", limits(100, 10))
            .unwrap();
        let p = root.join(MARKER);
        let mut b = fs::read(&p).unwrap();
        match damage {
            "header" => b[20] ^= 1,
            "partial-tail" => {
                b.pop();
            }
            "whole-tail" => b.truncate(144),
            _ => unreachable!(),
        };
        fs::write(&p, &b).unwrap();
        let reopened = ArchiveStore::open(&root).unwrap();
        assert_eq!(
            reopened.put_with_publication_allowance(b"next", limits(100, 10)),
            Err(Error::AllowanceUnavailable)
        );
        assert_eq!(reopened.put(b"next"), Err(Error::AllowanceUnavailable));
        assert_eq!(fs::read(&p).unwrap(), b);
    }
}

#[test]
fn unsafe_markers_and_unsafe_baselines_fail_without_publishing() {
    for damage in ["symlink", "hardlink", "mode", "baseline-symlink"] {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("archive");
        let a = ArchiveStore::create(&root).unwrap();
        let p = root.join(MARKER);
        if damage == "baseline-symlink" {
            private_file(&t.path().join("outside"), b"opaque");
            symlink(t.path().join("outside"), root.join(".pending-bad")).unwrap();
        } else {
            a.put_with_publication_allowance(b"first", limits(100, 10))
                .unwrap();
            match damage {
                "symlink" => {
                    fs::rename(&p, t.path().join("marker-copy")).unwrap();
                    symlink(t.path().join("marker-copy"), &p).unwrap();
                }
                "hardlink" => fs::hard_link(&p, t.path().join("marker-copy")).unwrap(),
                "mode" => fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap(),
                _ => unreachable!(),
            }
        }
        assert!(a
            .put_with_publication_allowance(b"next", limits(100, 10))
            .is_err());
        assert_eq!(
            fs::read_dir(&root)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_str().is_some_and(|n| n.len() == 64))
                .count(),
            if damage == "baseline-symlink" { 0 } else { 1 }
        );
    }
}

#[test]
fn held_directory_fd_keeps_the_same_allowance_after_named_root_replacement() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("archive");
    let moved = t.path().join("moved");
    let a = ArchiveStore::create(&root).unwrap();
    a.put_with_publication_allowance(b"first", limits(20, 6))
        .unwrap();
    let identity = a
        .publication_allowance_status()
        .unwrap()
        .stable_identity_sha256;
    fs::rename(&root, &moved).unwrap();
    let replacement = ArchiveStore::create(&root).unwrap();
    let r = a.put(b"next").unwrap();
    assert!(moved.join(&r.sha256).is_file());
    assert!(!root.join(&r.sha256).exists());
    assert!(replacement.publication_allowance_status().is_err());
    assert_eq!(
        a.publication_allowance_status()
            .unwrap()
            .stable_identity_sha256,
        identity
    );
}

#[test]
fn invalid_overflow_sized_limits_refuse_before_creating_a_marker() {
    for l in [limits(u64::MAX, 2), limits(1, u64::MAX), limits(1, 0)] {
        let t = tempfile::tempdir().unwrap();
        let a = ArchiveStore::create(&t.path().join("archive")).unwrap();
        assert_eq!(
            a.put_with_publication_allowance(b"x", l),
            Err(Error::AllowanceUnavailable)
        );
        assert!(!a.root().join(MARKER).exists());
    }
}

#[test]
fn held_exclusive_root_lock_refuses_without_waiting_or_advancing_journal() {
    use std::os::fd::AsRawFd;
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("archive");
    let a = ArchiveStore::create(&root).unwrap();
    a.put_with_publication_allowance(b"first", limits(100, 10))
        .unwrap();
    let before = fs::read(root.join(MARKER)).unwrap();
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&root)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(a.put(b"blocked"), Err(Error::AllowanceUnavailable));
    assert_eq!(fs::read(root.join(MARKER)).unwrap(), before);
    drop(lock);
    a.put(b"next").unwrap();
}
