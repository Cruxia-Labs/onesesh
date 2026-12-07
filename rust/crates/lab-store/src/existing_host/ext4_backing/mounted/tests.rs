use super::*;

const ROW: &str =
    "73 25 7:48 / /var/lib/onesesh-tiny-host-v1 rw,nodev - ext4 /dev/loop3 rw,errors=remount-ro";
const OTHER: &str = "25 0 259:1 / / rw - ext4 /dev/nvme0n1p1 rw";

#[test]
fn exact_mount_and_whole_disk_required() {
    let dev = libc::makedev(7, 48); // minors need not be loop numbers
    let rows = format!("{OTHER}\n{ROW}\n");
    assert_eq!(mount_loop(&rows, 73, dev).unwrap(), 3);
    for (from, to) in [
        ("73 25", "74 25"),
        ("7:48", "7:3"),
        ("7:48 / ", "7:48 /subtree "),
        (JOURNAL, "/var/lib/other"),
        ("rw,nodev", "ro,nodev"),
        ("- ext4", "- ext3"),
        ("loop3 ", "loop03 "),
        ("loop3 ", "loop3p1 "),
        ("loop3 rw", "loop3 ro"),
    ] {
        assert!(
            mount_loop(&rows.replace(from, to), 73, dev).is_err(),
            "{to}"
        );
    }
    for extra in [
        ROW,
        "76 73 0:12 / /var/lib/onesesh-tiny-host-v1/x rw - tmpfs tmpfs rw",
        "76 25 0:12 / /var/lib/onesesh-tiny-host-v1 rw - tmpfs tmpfs rw",
        "76 25 7:48 / /alias rw - ext4 /dev/loop3 rw",
    ] {
        assert!(mount_loop(&format!("{rows}{extra}"), 73, dev).is_err());
    }
    let data = "MAJOR=7\nMINOR=48\nDEVNAME=loop3\nDEVTYPE=disk\nDISKSEQ=555\n";
    assert!(parse_sysfs_disk(data, 7, 48, 3).is_ok());
    for tainted in [
        data.replace("disk", "partition"),
        data.replace("loop3", "loop3p1"),
        data.replace("MINOR=48", "MINOR=3"),
        format!("{data}DEVTYPE=disk\n"),
    ] {
        assert!(parse_sysfs_disk(&tainted, 7, 48, 3).is_err());
    }
}

fn backing() -> Allocation {
    Allocation {
        device: libc::makedev(259, 0x123),
        inode: 87423,
        mount_id: 25,
        bytes: 8 * 1024 * 1024,
        block_size: 4096,
        extents: 1,
        extent_map_sha256: "fixture-only".into(),
    }
}
fn status() -> LoopStatus {
    LoopStatus {
        device: 0x110323,
        inode: 87423,
        rdevice: 0,
        offset: 0,
        size_limit: 0,
        number: 3,
        encrypt_type: 0,
        encrypt_key_size: 0,
        flags: 4 | 16,
        _unused: [0; 176],
    }
}

#[test]
fn loop_identity_and_entire_byte_range_are_all_required() {
    let a = backing();
    let mut s = status();
    assert!(validate_loop(&s, a.bytes, 3, &a).is_ok());
    s.size_limit = a.bytes;
    assert!(validate_loop(&s, a.bytes, 3, &a).is_ok());
    for s in [
        LoopStatus {
            device: (259 << 20) | 0x123,
            ..status()
        },
        LoopStatus {
            inode: 87424,
            ..status()
        },
        LoopStatus {
            rdevice: 7,
            ..status()
        },
        LoopStatus {
            offset: 512,
            ..status()
        },
        LoopStatus {
            size_limit: a.bytes - 512,
            ..status()
        },
        LoopStatus {
            size_limit: a.bytes + 512,
            ..status()
        },
        LoopStatus {
            number: 48,
            ..status()
        },
        LoopStatus {
            flags: 1,
            ..status()
        },
        LoopStatus {
            flags: 8,
            ..status()
        },
        LoopStatus {
            flags: u32::MAX,
            ..status()
        },
        LoopStatus {
            encrypt_type: 1,
            ..status()
        },
        LoopStatus {
            encrypt_key_size: 1,
            ..status()
        },
    ] {
        assert!(validate_loop(&s, a.bytes, 3, &a).is_err());
    }
    assert!(validate_loop(&status(), a.bytes - 512, 3, &a).is_err());
}

#[test]
fn current_directory_must_match_held_mount_even_when_inodes_repeat() {
    let held = (1792, 2, 73);
    assert!(same_directory(held, held).is_ok());
    for changed in [(1793, 2, 73), (1792, 55, 73), (1792, 2, 74)] {
        assert!(same_directory(held, changed).is_err());
    }
}

#[test]
fn journal_free_headroom_uses_unprivileged_blocks_and_rejects_impossible_geometry() {
    // libc statvfs contains only integer fields and padding. This is synthetic geometry.
    let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
    v.f_frsize = 4096;
    v.f_blocks = 1024;
    v.f_bfree = 72;
    v.f_bavail = 64;
    v.f_files = 128;
    v.f_ffree = 100;
    v.f_favail = 99;
    let bytes = 4096 * 1024;
    assert_eq!(headroom(&v, bytes).unwrap(), (bytes, 64 * 4096));
    assert!(headroom(&v, bytes - 1).is_err());
    v.f_bavail = 0;
    assert_eq!(headroom(&v, bytes).unwrap(), (bytes, 0));
    v.f_favail = 101;
    assert!(headroom(&v, bytes).is_err());
    v.f_favail = 99;
    v.f_bavail = 73;
    assert!(headroom(&v, bytes).is_err());
    v.f_bavail = 0;
    v.f_blocks = u64::MAX;
    assert!(headroom(&v, u64::MAX).is_err());
}

#[test]
fn actual_kernel_directory_ids_and_ioctl_refusal_on_character_device() {
    let root = File::open("/").unwrap();
    assert!(mount_id(&root).unwrap() > 0);
    let rows = proc_text("/proc/thread-self/mountinfo", 1024 * 1024).unwrap();
    assert!(mount_loop(
        &rows,
        mount_id(&root).unwrap(),
        root.metadata().unwrap().dev()
    )
    .is_err());
    let null = File::open("/dev/null").unwrap();
    assert!(null.metadata().unwrap().file_type().is_char_device());
    assert_eq!(
        read_loop(&null).err().unwrap().raw_os_error(),
        Some(libc::ENOTTY)
    );
}

/// Observation only. The trusted operator supplies a pre-mounted, disposable whole loop
/// and the existing private backing directory; no preparation is performed by the test.
#[test]
#[ignore = "requires an existing disposable, root-owned loop/ext4 journal at the fixed worker path"]
fn actual_installed_whole_loop_reobservation() {
    let parent_path = std::env::var_os("LAB_TEST_MOUNTED_JOURNAL_BACKING_DIR")
        .expect("existing disposable backing directory required");
    let bytes: u64 = std::env::var("LAB_TEST_MOUNTED_JOURNAL_BYTES")
        .expect("expected backing length required")
        .parse()
        .unwrap();
    let parent = File::open(parent_path).unwrap();
    let backing = HeldBacking::open(&parent, bytes).unwrap();
    let journal = backing.hold_journal().unwrap();
    let first = journal.reobserve().unwrap();
    let second = journal.reobserve().unwrap();
    assert_eq!(first.journal, second.journal);
    assert_eq!(first.backing.allocation, second.backing.allocation);
    assert_eq!(second.journal.loop_bytes, bytes);
    assert_eq!(second.journal.root_inode, 2);
    assert_eq!(libc::major(second.journal.device), LOOP_MAJOR);
    assert!(second.journal_filesystem_bytes > 0 && second.journal_filesystem_bytes <= bytes);
}
