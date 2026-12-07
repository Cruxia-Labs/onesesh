//! Physical backing for a prospective bounded retention partition. This is a
//! kernel measurement of one existing file, not a collector observation or an
//! enrollment. The optional mounted-journal observation also joins the actual
//! destination, whole loop device and backing inode in the calling namespace.
mod mounted;
mod volumes;
pub use mounted::{HeldJournal, JournalIdentity, JournalMeasurement};
pub use volumes::{VolumeObservation, VolumePairObservation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CStr,
    fs::{File, Metadata},
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
};

/// Relative to a private installation directory held by the collector.
pub const BACKING_NAME: &CStr = c"tiny-retention-v1.reserve";
const EXT_SUPER_MAGIC: libc::c_long = 0xef53; // shared by ext2, ext3 and ext4
const MAX_BACKING_BYTES: u64 = 32 * 1024 * 1024 * 1024;
const BATCH: usize = 32;
const MAX_EXTENTS: usize = 4096;

// Linux x86_64 UAPI: _IOWR('f', 11, struct fiemap), flexible fm_extents[].
const FS_IOC_FIEMAP: libc::c_ulong = 0xc020660b;
const EXTENT_LAST: u32 = 1;
#[repr(C)]
#[derive(Default)]
struct Header {
    start: u64,
    length: u64,
    flags: u32,
    mapped: u32,
    count: u32,
    reserved: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Extent {
    logical: u64,
    physical: u64,
    length: u64,
    reserved64: [u64; 2],
    flags: u32,
    reserved: [u32; 3],
}
#[repr(C)]
#[derive(Default)]
struct Batch {
    header: Header,
    extents: [Extent; BATCH],
}
const _: () = assert!(size_of::<Header>() == 32 && size_of::<Extent>() == 56);

fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, why))
    }
}

fn filesystem(file: &File) -> io::Result<libc::statfs> {
    let mut fs = MaybeUninit::uninit();
    // SAFETY: fstatfs fills the native object on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { fs.assume_init() })
}

fn proc_text(path: &str, limit: u64) -> io::Result<String> {
    let file = File::open(path)?;
    require(
        filesystem(&file)?.f_type == 0x9fa0,
        "mount evidence is not from procfs",
    )?;
    let mut text = String::new();
    file.take(limit + 1).read_to_string(&mut text)?;
    require(text.len() as u64 <= limit, "mount evidence exceeds limit")?;
    Ok(text)
}

// Use the calling thread in case its file table or mount namespace differs from the leader.
fn mount_id(file: &File) -> io::Result<u64> {
    let text = proc_text(
        &format!("/proc/thread-self/fdinfo/{}", file.as_raw_fd()),
        4096,
    )?;
    let mut ids = text.lines().filter_map(|line| line.strip_prefix("mnt_id:"));
    let id = ids
        .next()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing descriptor mount identity",
            )
        })?;
    require(
        id > 0 && ids.next().is_none(),
        "ambiguous descriptor mount identity",
    )?;
    Ok(id)
}

fn require_ext4_mount(mount: u64) -> io::Result<()> {
    let text = proc_text("/proc/thread-self/mountinfo", 1024 * 1024)?;
    let id = mount.to_string();
    let mut rows = text
        .lines()
        .filter(|line| line.split_once(' ').is_some_and(|(n, _)| n == id));
    let fs = rows
        .next()
        .and_then(|line| line.split_once(" - "))
        .and_then(|(_, fields)| fields.split_whitespace().next());
    require(
        fs == Some("ext4") && rows.next().is_none(),
        "backing is not mounted as ext4",
    )
}

fn open_selected(parent: &File) -> io::Result<File> {
    let dir = parent.metadata()?;
    require(
        dir.is_dir() && dir.uid() == 0 && dir.mode() & 0o022 == 0,
        "backing directory is not protected",
    )?;
    // SAFETY: parent and the fixed NUL-terminated basename remain valid. O_NONBLOCK
    // prevents an unexpectedly substituted FIFO from blocking the collector.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            BACKING_NAME.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned this unique live descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.uid() == 0
            && m.nlink() == 1
            && m.mode() & 0o077 == 0
            && m.dev() == dir.dev()
            && mount_id(&file)? == mount_id(parent)?,
        "backing is not a private regular file on the selected device",
    )?;
    Ok(file)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    pub device: u64,
    pub inode: u64,
    pub mount_id: u64,
    pub bytes: u64,
    pub block_size: u64,
    pub extents: usize,
    /// Fingerprint only. Physical disk addresses are never returned.
    pub extent_map_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measurement {
    pub allocation: Allocation,
    pub available_filesystem_bytes: u64,
    pub available_filesystem_inodes: u64,
}

/// Holds both descriptors so an unlink/recreate cannot silently select new
/// backing. Only a future trusted enrollment may treat a specific directory
/// and expected size as the installation's selected allocation.
pub struct HeldBacking {
    parent: File,
    file: File,
    selected: Allocation,
}

impl HeldBacking {
    pub fn open(parent: &File, expected_bytes: u64) -> io::Result<Self> {
        require(
            expected_bytes > 0 && expected_bytes <= MAX_BACKING_BYTES,
            "backing length outside profile",
        )?;
        let file = open_selected(parent)?;
        let measured = measure(&file, expected_bytes)?;
        let held = Self {
            parent: parent.try_clone()?,
            file,
            selected: measured.allocation,
        };
        held.same_name()?;
        Ok(held)
    }

    fn same_name(&self) -> io::Result<()> {
        let m = open_selected(&self.parent)?.metadata()?;
        require(
            m.dev() == self.selected.device && m.ino() == self.selected.inode,
            "selected backing was replaced",
        )
    }

    /// Reread current kernel geometry. Content may have been overwritten inside
    /// the allocated blocks, but a changed extent map requires requalification.
    pub fn reobserve(&self) -> io::Result<Measurement> {
        self.same_name()?;
        let current = measure(&self.file, self.selected.bytes)?;
        self.same_name()?;
        require(
            current.allocation == self.selected,
            "physical backing allocation changed",
        )?;
        Ok(current)
    }
}

fn stamp(m: &Metadata) -> (u64, u64, u64, u64, u32, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.blocks(),
        m.mode(),
        m.nlink(),
        m.ctime(),
        m.ctime_nsec(),
        m.mtime(),
        m.mtime_nsec(),
    )
}

fn measure(file: &File, expected_bytes: u64) -> io::Result<Measurement> {
    let before = file.metadata()?;
    require(
        before.is_file()
            && before.uid() == 0
            && before.nlink() == 1
            && before.mode() & 0o077 == 0
            && before.len() == expected_bytes,
        "backing identity or length changed",
    )?;
    let fd = file.as_raw_fd();
    let mount = mount_id(file)?;
    require_ext4_mount(mount)?;
    let fs = filesystem(file)?;
    require(
        fs.f_type == EXT_SUPER_MAGIC && fs.f_bsize > 0,
        "backing filesystem type unsupported",
    )?;
    let block = fs.f_bsize as u64;
    require(
        expected_bytes.is_multiple_of(block)
            && before
                .blocks()
                .checked_mul(512)
                .is_some_and(|b| b >= expected_bytes),
        "backing file has unallocated bytes",
    )?;
    let mut logical = 0;
    let mut count = 0;
    let mut digest = Sha256::new();
    digest.update(b"linux-ext4-initialized-extent-map-v1\0");
    let mut last = false;
    while !last {
        let mut batch = Batch::default();
        batch.header.start = logical;
        batch.header.length = u64::MAX - logical;
        batch.header.count = BATCH as u32;
        // No FIEMAP_FLAG_SYNC. Acquisition does not flush a writer; outstanding
        // delayed, unknown, unwritten, shared or otherwise flagged extents fail.
        // SAFETY: ioctl writes at most BATCH extents after the native UAPI header.
        if unsafe { libc::ioctl(fd, FS_IOC_FIEMAP, &mut batch) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let n = batch.header.mapped as usize;
        require(
            (1..=BATCH).contains(&n) && count + n <= MAX_EXTENTS,
            "missing or excessive extent list",
        )?;
        for (index, e) in batch.extents[..n].iter().enumerate() {
            require(
                e.flags & !EXTENT_LAST == 0
                    && e.logical == logical
                    && e.physical != 0
                    && e.physical.is_multiple_of(block)
                    && e.length != 0
                    && e.length.is_multiple_of(block),
                "backing has a hole or unsupported extent",
            )?;
            logical = logical
                .checked_add(e.length)
                .filter(|v| *v <= expected_bytes)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "extent exceeds selected backing",
                    )
                })?;
            last = e.flags & EXTENT_LAST != 0;
            require(
                !last || (logical == expected_bytes && index + 1 == n),
                "incomplete terminal extent",
            )?;
            digest.update(e.logical.to_le_bytes());
            digest.update(e.physical.to_le_bytes());
            digest.update(e.length.to_le_bytes());
        }
        count += n;
        require(last || logical < expected_bytes, "missing terminal extent")?;
    }
    let vfs = writable_geometry(file)?;
    let available = vfs.f_bavail.checked_mul(vfs.f_frsize).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "filesystem byte count overflow")
    })?;
    require(
        stamp(&before) == stamp(&file.metadata()?),
        "backing changed during measurement",
    )?;
    Ok(Measurement {
        allocation: Allocation {
            device: before.dev(),
            inode: before.ino(),
            mount_id: mount,
            bytes: expected_bytes,
            block_size: block,
            extents: count,
            extent_map_sha256: format!("{:x}", digest.finalize()),
        },
        available_filesystem_bytes: available,
        available_filesystem_inodes: vfs.f_favail,
    })
}

fn writable_geometry(file: &File) -> io::Result<libc::statvfs> {
    let mut vfs = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the descriptor is live and fstatvfs initializes its output on success.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), vfs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let vfs = unsafe { vfs.assume_init() };
    require(
        vfs.f_flag & libc::ST_RDONLY == 0
            && vfs.f_frsize > 0
            && vfs.f_files > 0
            && vfs.f_bavail <= vfs.f_blocks
            && vfs.f_favail <= vfs.f_files,
        "invalid writable filesystem geometry",
    )?;
    Ok(vfs)
}
