//! Opt-in, actual kernel checks on an auto-removed ext4 volume. The profile
//! needs a root-owned directory and works with all process capabilities dropped.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use lab_store::existing_host::ext4_backing::{HeldBacking, BACKING_NAME};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    os::{
        fd::AsRawFd,
        unix::fs::{symlink, FileExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

const BYTES: u64 = 1024 * 1024;

fn owned_root() -> tempfile::TempDir {
    tempfile::tempdir_in(
        std::env::var_os("LAB_TEST_EXT4_DIRECTORY").expect("disposable ext4 mount"),
    )
    .unwrap()
}

fn new_backing(dir: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(BACKING_NAME.to_str().unwrap()))
        .unwrap()
}

fn initialized(dir: &Path) -> File {
    let f = new_backing(dir);
    // SAFETY: fd remains open and the interval is positive and within off_t.
    assert_eq!(
        unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, BYTES as _) },
        0
    );
    f.write_all_at(&vec![42; BYTES as usize], 0).unwrap();
    f.sync_all().unwrap();
    f
}

#[test]
#[ignore = "requires an explicitly disposable root-owned Linux ext4 mount"]
fn measured_initialized_extents_survive_in_place_overwrite_and_reopen() {
    let t = owned_root();
    let file = initialized(t.path());
    let parent = File::open(t.path()).unwrap();
    let held = HeldBacking::open(&parent, BYTES).unwrap();
    let before = held.reobserve().unwrap();
    assert_eq!(before.allocation.bytes, BYTES);
    assert!(before.allocation.extents > 0 && before.available_filesystem_inodes > 0);
    file.write_all_at(b"generated bounded result", 8192)
        .unwrap();
    file.sync_all().unwrap();
    let after = held.reobserve().unwrap();
    assert_eq!(after.allocation, before.allocation);
    assert_eq!(
        HeldBacking::open(&parent, BYTES)
            .unwrap()
            .reobserve()
            .unwrap()
            .allocation,
        before.allocation
    );
    println!("EXT4_BACKING {}", serde_json::to_string(&after).unwrap());
}

#[test]
#[ignore = "requires an explicitly disposable root-owned Linux ext4 mount"]
fn apparent_size_unwritten_extents_and_a_punched_hole_are_refused() {
    let t = owned_root();
    let parent = File::open(t.path()).unwrap();
    let file = new_backing(t.path());
    file.set_len(BYTES).unwrap();
    assert!(HeldBacking::open(&parent, BYTES).is_err());
    assert_eq!(
        unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, BYTES as _) },
        0
    );
    file.sync_all().unwrap();
    assert!(HeldBacking::open(&parent, BYTES).is_err());
    file.write_all_at(&vec![1; BYTES as usize], 0).unwrap();
    file.sync_all().unwrap();
    assert!(HeldBacking::open(&parent, 2 * BYTES).is_err());
    let held = HeldBacking::open(&parent, BYTES).unwrap();
    assert_eq!(
        unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                4096,
                4096,
            )
        },
        0
    );
    file.sync_all().unwrap();
    assert!(held.reobserve().is_err());
}

#[test]
#[ignore = "requires an explicitly disposable root-owned Linux ext4 mount"]
fn replaced_aliased_and_unprotected_backings_are_refused() {
    let t = owned_root();
    let path = t.path().join(BACKING_NAME.to_str().unwrap());
    let old = t.path().join("original");
    let parent = File::open(t.path()).unwrap();
    initialized(t.path());
    let held = HeldBacking::open(&parent, BYTES).unwrap();
    fs::rename(&path, &old).unwrap();
    initialized(t.path());
    assert!(held.reobserve().is_err());
    fs::remove_file(&path).unwrap();
    symlink(&old, &path).unwrap();
    assert!(HeldBacking::open(&parent, BYTES).is_err());
    fs::remove_file(&path).unwrap();
    fs::hard_link(&old, &path).unwrap();
    assert!(HeldBacking::open(&parent, BYTES).is_err());
    fs::remove_file(&old).unwrap();
    assert!(HeldBacking::open(&parent, BYTES).is_ok());
    fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    assert!(HeldBacking::open(&parent, BYTES).is_err());
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(t.path(), Permissions::from_mode(0o770)).unwrap();
    assert!(HeldBacking::open(&parent, BYTES).is_err());
}

#[test]
#[ignore = "requires disposable tmpfs /tmp and a root-owned process"]
fn populated_tmpfs_is_not_ext4_capacity() {
    let t = tempfile::tempdir_in("/tmp").unwrap();
    initialized(t.path());
    assert!(HeldBacking::open(&File::open(t.path()).unwrap(), BYTES).is_err());
}
