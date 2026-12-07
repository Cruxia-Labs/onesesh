//! Read-only binding of the existing worker journal in this mount namespace.
//! This module never mounts, attaches, flushes, configures or provisions a device.
use super::{
    filesystem, mount_id, proc_text, require, writable_geometry, Allocation, HeldBacking,
    Measurement, EXT_SUPER_MAGIC,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
};

const JOURNAL: &str = "/var/lib/onesesh-tiny-host-v1";
const LOOP_GET_STATUS64: libc::c_ulong = 0x4c05;
const BLKGETSIZE64: libc::c_ulong = 0x80081272; // Linux x86_64 _IOR(0x12,114,size_t)
const LOOP_MAJOR: u32 = 7;
const LO_FLAGS_AUTOCLEAR: u32 = 4;
const LO_FLAGS_DIRECT_IO: u32 = 16;
const SYSFS_MAGIC: libc::c_long = 0x62656572;

#[repr(C)]
struct LoopStatus {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    size_limit: u64,
    number: u32,
    encrypt_type: u32,
    encrypt_key_size: u32,
    flags: u32,
    // Opaque names, obsolete key buffer and lo_init. No strings or key material leave the syscall boundary.
    _unused: [u8; 176],
}
const _: () =
    assert!(size_of::<LoopStatus>() == 232 && std::mem::offset_of!(LoopStatus, flags) == 52);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalIdentity {
    pub mount_id: u64,
    pub device: u64,
    pub root_inode: u64,
    pub loop_number: u32,
    pub loop_flags: u32,
    pub loop_bytes: u64,
    pub loop_size_limit: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalMeasurement {
    pub backing: Measurement,
    pub journal: JournalIdentity,
    pub journal_filesystem_bytes: u64,
    pub available_journal_bytes: u64,
    pub available_journal_inodes: u64,
}

pub struct HeldJournal<'a> {
    backing: &'a HeldBacking,
    directory: File,
    device: File,
    selected: JournalIdentity,
}

fn open_journal() -> io::Result<File> {
    let mut dir = File::open("/")?;
    for name in [c"var", c"lib", c"onesesh-tiny-host-v1"] {
        let st = dir.metadata()?;
        require(
            st.is_dir() && st.uid() == 0 && st.mode() & 0o022 == 0,
            "unprotected journal ancestry",
        )?;
        // SAFETY: live parent FD and fixed, NUL-terminated basename; no symlink traversal.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        dir = unsafe { File::from_raw_fd(fd) };
    }
    let st = dir.metadata()?;
    require(
        st.uid() == 0 && st.gid() == 0 && st.mode() & 0o7777 == 0o700 && st.ino() == 2,
        "journal must be a private ext4 root directory",
    )?;
    Ok(dir)
}

fn mount_loop(text: &str, id: u64, dev: u64) -> io::Result<u32> {
    let major = libc::major(dev);
    require(major == LOOP_MAJOR, "journal is not on a loop device")?;
    let device = format!("{major}:{}", libc::minor(dev));
    let selected = id.to_string();
    let mut found = None;
    for row in text.lines() {
        let (lhs, rhs) = row.split_once(" - ").ok_or(io::ErrorKind::InvalidData)?;
        let mut fields = lhs.split_ascii_whitespace();
        let mid = fields.next().ok_or(io::ErrorKind::InvalidData)?;
        let _parent = fields.next().ok_or(io::ErrorKind::InvalidData)?;
        let row_dev = fields.next().ok_or(io::ErrorKind::InvalidData)?;
        let root = fields.next().ok_or(io::ErrorKind::InvalidData)?;
        let point = fields.next().ok_or(io::ErrorKind::InvalidData)?;
        let opts = fields.next().ok_or(io::ErrorKind::InvalidData)?;
        if mid != selected {
            require(
                point != JOURNAL
                    && !point
                        .strip_prefix(JOURNAL)
                        .is_some_and(|tail| tail.starts_with('/'))
                    && row_dev != device,
                "ambiguous, nested or aliased journal mount",
            )?;
            continue;
        }
        let mut fs = rhs.split_ascii_whitespace();
        require(
            found.is_none()
                && row_dev == device
                && point == JOURNAL
                && root == "/"
                && opts.split(',').any(|o| o == "rw")
                && fs.next() == Some("ext4"),
            "wrong journal mount or subroot",
        )?;
        let source = fs
            .next()
            .and_then(|s| s.strip_prefix("/dev/loop"))
            .ok_or(io::ErrorKind::InvalidData)?;
        let number: u32 = source.parse().map_err(|_| io::ErrorKind::InvalidData)?;
        require(
            source == number.to_string()
                && fs.next().is_some_and(|v| v.split(',').any(|o| o == "rw"))
                && fs.next().is_none(),
            "wrong loop mount source or superblock mode",
        )?;
        found = Some(number);
    }
    found.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "journal mount is absent"))
}

fn sysfs_disk(dev: u64, number: u32) -> io::Result<()> {
    let major = libc::major(dev);
    let minor = libc::minor(dev);
    let file = File::open(format!("/sys/dev/block/{major}:{minor}/uevent"))?;
    require(
        filesystem(&file)?.f_type == SYSFS_MAGIC,
        "loop metadata is not on sysfs",
    )?;
    let mut text = String::new();
    file.take(4097).read_to_string(&mut text)?;
    require(text.len() <= 4096, "oversized block metadata")?;
    parse_sysfs_disk(&text, major, minor, number)
}

fn parse_sysfs_disk(text: &str, major: u32, minor: u32, number: u32) -> io::Result<()> {
    for (key, wanted) in [
        ("MAJOR", major.to_string()),
        ("MINOR", minor.to_string()),
        ("DEVTYPE", "disk".into()),
        ("DEVNAME", format!("loop{number}")),
    ] {
        let mut values = text
            .lines()
            .filter_map(|l| l.split_once('='))
            .filter(|(k, _)| *k == key);
        require(
            values.next().is_some_and(|(_, v)| v == wanted) && values.next().is_none(),
            "journal must use the kernel whole loop disk",
        )?;
    }
    Ok(())
}

fn open_loop(dev: u64, number: u32) -> io::Result<File> {
    sysfs_disk(dev, number)?;
    // O_PATH first: do not activate any device before validating its type and rdev.
    let node = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(format!("/dev/loop{number}"))?;
    let st = node.metadata()?;
    require(
        st.file_type().is_block_device() && st.rdev() == dev && st.uid() == 0,
        "wrong journal block node",
    )?;
    let fd_dir = File::open("/proc/thread-self/fd")?;
    require(
        filesystem(&fd_dir)?.f_type == 0x9fa0,
        "block reopen requires procfs",
    )?;
    let name = std::ffi::CString::new(node.as_raw_fd().to_string())?;
    // SAFETY: reopen only the checked O_PATH descriptor via the held procfs directory.
    let fd = unsafe {
        libc::openat(
            fd_dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let actual = file.metadata()?;
    require(
        actual.file_type().is_block_device()
            && actual.rdev() == dev
            && (actual.dev(), actual.ino()) == (st.dev(), st.ino()),
        "loop node changed while opening",
    )?;
    Ok(file)
}

fn validate_loop(
    status: &LoopStatus,
    size: u64,
    number: u32,
    backing: &Allocation,
) -> io::Result<()> {
    // loop_get_status writes huge_encode_dev(kdev_t), which uses new_encode_dev.
    let major = libc::major(backing.device);
    let minor = libc::minor(backing.device);
    require(
        major <= 0xfff && minor <= 0xfffff,
        "backing device is outside kernel encoding",
    )?;
    let encoded = ((minor & 255) | (major << 8) | ((minor & !255) << 12)) as u64;
    require(
        status.device == encoded
            && status.inode == backing.inode
            && status.rdevice == 0
            && status.number == number
            && status.offset == 0
            && (status.size_limit == 0 || status.size_limit == backing.bytes)
            && size == backing.bytes
            && size > 0
            && size.is_multiple_of(512)
            && status.flags & !(LO_FLAGS_AUTOCLEAR | LO_FLAGS_DIRECT_IO) == 0
            && status.encrypt_type == 0
            && status.encrypt_key_size == 0,
        "loop does not expose the complete selected writable backing",
    )?;
    Ok(())
}

fn read_loop(block: &File) -> io::Result<(LoopStatus, u64)> {
    let mut status = MaybeUninit::<LoopStatus>::uninit();
    let mut size = 0u64;
    // SAFETY: both read-only requests write to correctly sized Linux x86_64 UAPI output buffers.
    if unsafe { libc::ioctl(block.as_raw_fd(), LOOP_GET_STATUS64, status.as_mut_ptr()) } != 0
        || unsafe { libc::ioctl(block.as_raw_fd(), BLKGETSIZE64, &mut size) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let status = unsafe { status.assume_init() };
    Ok((status, size))
}

fn same_directory(held: (u64, u64, u64), current: (u64, u64, u64)) -> io::Result<()> {
    require(held == current, "held directory and current journal differ")
}

fn identity(dir: &File, block: &File, backing: &Allocation) -> io::Result<JournalIdentity> {
    let current = open_journal()?;
    let held = dir.metadata()?;
    let visible = current.metadata()?;
    let id = mount_id(dir)?;
    same_directory(
        (held.dev(), held.ino(), id),
        (visible.dev(), visible.ino(), mount_id(&current)?),
    )?;
    require(
        filesystem(dir)?.f_type == EXT_SUPER_MAGIC && held.dev() != backing.device,
        "journal must use a separate ext4 filesystem",
    )?;
    let number = mount_loop(
        &proc_text("/proc/thread-self/mountinfo", 1024 * 1024)?,
        id,
        held.dev(),
    )?;
    let block_meta = block.metadata()?;
    require(
        block_meta.file_type().is_block_device() && block_meta.rdev() == held.dev(),
        "loop FD differs from mounted device",
    )?;
    sysfs_disk(held.dev(), number)?;
    let (status, size) = read_loop(block)?;
    validate_loop(&status, size, number, backing)?;
    Ok(JournalIdentity {
        mount_id: id,
        device: held.dev(),
        root_inode: held.ino(),
        loop_number: number,
        loop_flags: status.flags,
        loop_bytes: size,
        loop_size_limit: status.size_limit,
    })
}

impl HeldBacking {
    /// Bind the current fixed worker path; the caller must own the installation and its namespace.
    pub fn hold_journal(&self) -> io::Result<HeldJournal<'_>> {
        let backing = self.reobserve()?;
        let directory = open_journal()?;
        let dev = directory.metadata()?.dev();
        let number = mount_loop(
            &proc_text("/proc/thread-self/mountinfo", 1024 * 1024)?,
            mount_id(&directory)?,
            dev,
        )?;
        let device = open_loop(dev, number)?;
        let selected = identity(&directory, &device, &backing.allocation)?;
        let held = HeldJournal {
            backing: self,
            directory,
            device,
            selected,
        };
        held.reobserve()?;
        Ok(held)
    }
}

fn headroom(vfs: &libc::statvfs, loop_bytes: u64) -> io::Result<(u64, u64)> {
    let total = vfs
        .f_blocks
        .checked_mul(vfs.f_frsize)
        .ok_or(io::ErrorKind::InvalidData)?;
    require(
        total > 0
            && total <= loop_bytes
            && vfs.f_bavail <= vfs.f_bfree
            && vfs.f_bfree <= vfs.f_blocks
            && vfs.f_favail <= vfs.f_ffree
            && vfs.f_ffree <= vfs.f_files,
        "journal geometry exceeds backing",
    )?;
    let available = vfs
        .f_bavail
        .checked_mul(vfs.f_frsize)
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok((total, available))
}

impl HeldJournal<'_> {
    /// Separately versioned, read-only UUID/root/allocation observations. The
    /// held loop/backing association brackets both volume samples. No selected
    /// geometry supplies any measured field, and no space is reserved here.
    pub fn reobserve_volumes(&self) -> io::Result<(super::VolumePairObservation, super::VolumePairObservation)> {
        let before = self.reobserve()?;
        let pair = super::volumes::observe_pair(&self.backing.file, &self.directory)?;
        let after = self.reobserve()?;
        require(before.backing.allocation == after.backing.allocation && before.journal == after.journal,
            "journal changed around volume observation")?;
        for observation in [&pair.0, &pair.1] {
            let primary = &observation.primary.volume;
            let journal = &observation.journal.volume;
            require(primary.root.device == before.backing.allocation.device
                && primary.root.mount_id == before.backing.allocation.mount_id
                && primary.allocation_unit_bytes == before.backing.allocation.block_size
                && journal.root.device == before.journal.device
                && journal.root.mount_id == before.journal.mount_id
                && journal.root.inode == before.journal.root_inode
                && observation.journal.filesystem_bytes <= before.journal.loop_bytes,
                "volume observation does not join held journal")?;
        }
        Ok(pair)
    }

    /// Sample free space between repeated checks of the held mount and device association.
    /// Other privileged writers and changes between observations remain outside this evidence.
    pub fn reobserve(&self) -> io::Result<JournalMeasurement> {
        let before = identity(&self.directory, &self.device, &self.backing.selected)?;
        require(before == self.selected, "journal association changed")?;
        self.backing.reobserve()?;
        let vfs = writable_geometry(&self.directory)?;
        let (total, available) = headroom(&vfs, before.loop_bytes)?;
        let backing = self.backing.reobserve()?;
        require(
            identity(&self.directory, &self.device, &backing.allocation)? == before,
            "journal changed during measurement",
        )?;
        self.backing.same_name()?;
        Ok(JournalMeasurement {
            backing,
            journal: before,
            journal_filesystem_bytes: total,
            available_journal_bytes: available,
            available_journal_inodes: vfs.f_favail,
        })
    }
}

#[cfg(test)]
mod tests;
