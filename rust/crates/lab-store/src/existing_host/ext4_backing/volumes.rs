//! Held-descriptor volume identities. No block-device opens or mutating ioctls.
//! This is a separately versioned observation; historical journal records keep
//! their exact schema. Free space is sampled, never reserved by this instrument.
use super::{filesystem, mount_id, proc_text, require, writable_geometry, EXT_SUPER_MAGIC};
use crate::existing_host::physical_capacity::{Location, Space, Volume};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString, fs::File, io,
    os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt},
    path::{Component, Path},
};

// Linux v6.8 include/uapi/linux/ext4.h: _IOR('f', 44, struct fsuuid).
// The UAPI size is the eight-byte header, not the UUID buffer below.
// https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/ext4.h
// Read handler: https://github.com/torvalds/linux/blob/v6.8/fs/ext4/ioctl.c
const EXT4_IOC_GETFSUUID: libc::c_ulong = 0x8008662c;
#[repr(C)]
struct FsUuid { len: u32, flags: u32, uuid: [u8; 16] }
const _: () = assert!(size_of::<FsUuid>() == 24 && std::mem::offset_of!(FsUuid, uuid) == 8);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeObservation {
    pub volume: Volume,
    pub filesystem_bytes: u64,
    pub available: Space,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumePairObservation {
    pub primary: VolumeObservation,
    pub journal: VolumeObservation,
}

fn location(file: &File) -> io::Result<Location> {
    let m = file.metadata()?;
    Ok(Location { device: m.dev(), inode: m.ino(), mount_id: mount_id(file)? })
}
fn uuid(file: &File) -> io::Result<String> {
    let mut value = FsUuid { len: 16, flags: 0, uuid: [0; 16] };
    // SAFETY: this GET ioctl reads a valid eight-byte header and fills its
    // sixteen-byte trailing UUID. The held descriptor and buffer remain live.
    if unsafe { libc::ioctl(file.as_raw_fd(), EXT4_IOC_GETFSUUID, &mut value) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if matches!(error.raw_os_error(), Some(libc::ENOTTY) | Some(libc::EOPNOTSUPP)) {
            io::Error::new(io::ErrorKind::Unsupported, "kernel does not expose ext4 UUID GET")
        } else { error });
    }
    require(value.len == 16 && value.flags == 0, "unexpected ext4 UUID response")?;
    let mut text = String::with_capacity(36);
    for (i, byte) in value.uuid.iter().enumerate() {
        if [4, 6, 8, 10].contains(&i) { text.push('-'); }
        use std::fmt::Write;
        write!(&mut text, "{byte:02x}").map_err(io::Error::other)?;
    }
    Ok(text)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MountRoot { id: u64, device: u64, point: String }
fn parse_mount_root(text: &str, wanted: Location) -> io::Result<MountRoot> {
    let mut selected = None;
    for line in text.lines() {
        let (left, right) = line.split_once(" - ").ok_or(io::ErrorKind::InvalidData)?;
        let fields: Vec<_> = left.split_ascii_whitespace().collect();
        require(fields.len() >= 6, "incomplete mount row")?;
        let id: u64 = fields[0].parse().map_err(|_| io::ErrorKind::InvalidData)?;
        if id != wanted.mount_id { continue; }
        let fs: Vec<_> = right.split_ascii_whitespace().collect();
        let device = format!("{}:{}", libc::major(wanted.device), libc::minor(wanted.device));
        let point = fields[4];
        require(selected.is_none() && fields[2] == device && fields[3] == "/"
            && fs.len() == 3 && fs[0] == "ext4"
            && fields[5].split(',').any(|x| x == "rw")
            && fs[2].split(',').any(|x| x == "rw"), "not a unique writable whole ext4 mount")?;
        // Supported installation paths do not need mountinfo escape decoding.
        // Reject escapes and lexical aliases rather than guessing their target.
        require(point.starts_with('/') && point.len() <= 512 && !point.contains('\\')
            && (point == "/" || (!point.ends_with('/') && point.split('/').skip(1)
                .all(|x| !x.is_empty() && x != "." && x != ".."))), "unsupported mount-root spelling")?;
        selected = Some(MountRoot { id, device: wanted.device, point: point.into() });
    }
    selected.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "selected mount root absent"))
}
fn mounted_root(file: &File) -> io::Result<MountRoot> {
    parse_mount_root(&proc_text("/proc/thread-self/mountinfo", 1024 * 1024)?, location(file)?)
}
fn protected_root(path: &str) -> io::Result<File> {
    let mut file = File::open("/")?;
    for part in Path::new(path).components().skip(1) {
        let m = file.metadata()?;
        require(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0, "unprotected volume ancestry")?;
        let Component::Normal(name) = part else { return Err(io::ErrorKind::InvalidData.into()) };
        let name = CString::new(name.as_encoded_bytes())?;
        // SAFETY: live parent and single NUL-terminated basename, no symlinks.
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 { return Err(io::Error::last_os_error()); }
        file = unsafe { File::from_raw_fd(fd) };
    }
    let m = file.metadata()?;
    require(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0 && m.ino() == 2,
        "volume root is not a protected ext4 root")?;
    Ok(file)
}

struct HeldVolume<'a> { reference: &'a File, root: File, mount: MountRoot, volume: Volume }
impl<'a> HeldVolume<'a> {
    fn open(reference: &'a File) -> io::Result<Self> {
        let mount = mounted_root(reference)?;
        let root = protected_root(&mount.point)?;
        let loc = location(&root)?;
        require(loc.device == mount.device && loc.mount_id == mount.id
            && filesystem(&root)?.f_type == EXT_SUPER_MAGIC, "volume root and reference disagree")?;
        let unit = writable_geometry(&root)?.f_frsize;
        require((512..=65536).contains(&unit) && unit.is_power_of_two(), "invalid volume allocation unit")?;
        let volume = Volume { root: loc, filesystem_uuid: uuid(&root)?, allocation_unit_bytes: unit };
        let held = Self { reference, root, mount, volume };
        held.check()?;
        Ok(held)
    }
    fn check(&self) -> io::Result<()> {
        require(mounted_root(self.reference)? == self.mount && mounted_root(&self.root)? == self.mount
            && location(&self.root)? == self.volume.root
            && location(&protected_root(&self.mount.point)?)? == self.volume.root
            && uuid(&self.root)? == self.volume.filesystem_uuid
            && writable_geometry(&self.root)?.f_frsize == self.volume.allocation_unit_bytes,
            "held volume changed")
    }
    fn observe(&self) -> io::Result<VolumeObservation> {
        self.check()?;
        let fs = writable_geometry(&self.root)?;
        require(fs.f_bavail <= fs.f_bfree && fs.f_bfree <= fs.f_blocks
            && fs.f_favail <= fs.f_ffree && fs.f_ffree <= fs.f_files, "inconsistent volume counters")?;
        let filesystem_bytes = fs.f_blocks.checked_mul(fs.f_frsize).ok_or(io::ErrorKind::InvalidData)?;
        let available = Space { bytes: fs.f_bavail.checked_mul(fs.f_frsize).ok_or(io::ErrorKind::InvalidData)?,
            inodes: fs.f_favail };
        self.check()?;
        Ok(VolumeObservation { volume: self.volume.clone(), filesystem_bytes, available })
    }
}

pub(super) fn observe_pair(primary: &File, journal: &File) -> io::Result<(VolumePairObservation, VolumePairObservation)> {
    let primary = HeldVolume::open(primary)?;
    let journal = HeldVolume::open(journal)?;
    require(primary.volume.root.device != journal.volume.root.device, "journal is not a separate volume")?;
    let first = VolumePairObservation { primary: primary.observe()?, journal: journal.observe()? };
    let last = VolumePairObservation { primary: primary.observe()?, journal: journal.observe()? };
    primary.check()?;
    journal.check()?;
    Ok((first, last))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mount_selection_uses_kernel_identity_not_source_alias() {
        let loc = Location {device: libc::makedev(253,1), mount_id:25, inode:400};
        for source in ["/dev/root", "/dev/vda1", "UUID=opaque-source-text"] {
            let row = format!("25 1 253:1 / /srv/research-lab-private rw,relatime - ext4 {source} rw\n");
            assert_eq!(parse_mount_root(&row,loc).unwrap().point,"/srv/research-lab-private");
        }
    }
    #[test]
    fn rejects_wrong_device_bind_subroot_alias_and_readonly() {
        let loc = Location {device: libc::makedev(253,1), mount_id:25, inode:400};
        let row = "25 1 253:1 / /srv/research-lab-private rw - ext4 /dev/root rw\n";
        for changed in [row.replace("253:1","253:2"),row.replace(" / /srv"," /subroot /srv"),
            row.replace("/srv/","/srv/../"), row.replace("/srv/","/srv//"),
            row.replace("/srv/","/srv/\\040"), row.replace(" rw "," ro "),
            row.replace("root rw","root ro"),row.replace("ext4","ext3"),format!("{row}{row}")] {
            assert!(parse_mount_root(&changed,loc).is_err(),"{changed}");
        }
    }
    #[test]
    fn uuid_get_abi_is_read_only_header_sized() {
        assert_eq!(EXT4_IOC_GETFSUUID, (2<<30)|(8<<16)|(u64::from(b'f')<<8)|44);
        assert_eq!(size_of::<FsUuid>(),24);
    }
}
