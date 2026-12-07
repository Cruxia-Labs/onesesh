//! Read-only verification of a root-controlled terminal workspace archive.
//! Acceptance still needs the terminal ledger join, proof of the original
//! provider writer's retirement, and proof that the writable copy is gone.
use super::{encoded, hash, invalid, location, need, storage, Location};
use crate::existing_host::physical_capacity::{provider_attempt_envelope, FileEnvelope, RetiredWorkspaceArchive, Space,
    KIMI_SESSION_WORKSPACE_PROFILE, PROVIDER_WORKSPACE_PROFILE};
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path},
};

#[derive(Debug, Serialize)]
pub struct ArchiveObservation {
    pub schema_version: u32,
    pub attempt_slot: String,
    pub root: Location,
    pub tree_sha256: String,
    pub allocated: Space,
}

#[derive(Deserialize)]
struct RetainedManifest {
    schema_version: u32,
    generation: String,
    archive_inode: u64,
    filesystem_device: u64,
    copies: Vec<RetainedCopy>,
    #[serde(default)]
    source_bound_profile: Option<String>,
}

#[derive(Deserialize)]
struct RetainedCopy {
    slot: String,
    archive_inode: u64,
    allocated_bytes: u64,
    entries: u64,
    tree_sha256: String,
}

/// Administrative verification before selecting the successor geometry. The
/// independent ledger and live-slot checks are still required at selection.
pub fn verify_selection(
    archive_root: &Path,
    generation: &str,
    selection: &RetiredWorkspaceArchive,
) -> Result<(), LabError> {
    verify_profile_selection(archive_root, generation, selection, PROVIDER_WORKSPACE_PROFILE)
}

pub fn verify_profile_selection(
    archive_root: &Path, generation: &str, selection: &RetiredWorkspaceArchive, source_profile: &str,
) -> Result<(), LabError> {
    provider_attempt_envelope(source_profile)?;
    need(!selection.slots.is_empty() && selection.slots.len() <= 64,
        "archive selection slot count differs")?;
    let parent = open_entry(archive_root, true)?;
    let initial = parent.metadata().map_err(storage)?;
    need(initial.uid() == 0 && initial.mode() & 0o7777 == 0o500,
        "archive is not sealed")?;
    let manifest_path = archive_root.join("manifest.json");
    let mut file = open_entry(&manifest_path, false)?;
    let stat = file.metadata().map_err(storage)?;
    need(stat.uid() == 0 && stat.mode() & 0o7777 == 0o400 && stat.is_file() && stat.nlink() == 1
        && stat.len() <= 64 * 1024 && location(&file)?.mount_id == location(&parent)?.mount_id,
        "archive manifest custody differs")?;
    let mut bytes = Vec::new();
    (&mut file).take(stat.len() + 1).read_to_end(&mut bytes).map_err(storage)?;
    need(bytes.len() as u64 == stat.len() && hash(&bytes) == selection.manifest_sha256,
        "archive manifest digest differs")?;
    let manifest: RetainedManifest = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("archive manifest fields differ"))?;
    let envelope = manifest_envelope(&manifest, source_profile)?;
    need(manifest.generation == generation
        && manifest.archive_inode == initial.ino() && manifest.filesystem_device == initial.dev(),
        "archive manifest identity differs")?;
    let mut slots = Vec::new();
    let mut allocated = blocks(&initial)?.checked_add(blocks(&stat)?)
        .ok_or_else(|| invalid("archive allocation overflow"))?;
    let mut inodes = 2u64;
    need(manifest.copies.len() == selection.slots.len(), "archive manifest slot count differs")?;
    for copy in manifest.copies {
        let observed = observe_tree(archive_root, &copy.slot, envelope)?;
        need(observed.tree_sha256 == copy.tree_sha256 && observed.root.inode == copy.archive_inode
            && observed.allocated == (Space { bytes: copy.allocated_bytes, inodes: copy.entries }),
            "archive tree differs from retained manifest")?;
        allocated = allocated.checked_add(observed.allocated.bytes)
            .ok_or_else(|| invalid("archive allocation overflow"))?;
        inodes += observed.allocated.inodes;
        slots.push(copy.slot);
    }
    slots.sort_unstable();
    need(slots == selection.slots && selection.allocated == (Space { bytes: allocated, inodes }),
        "archive manifest space or slot selection differs")?;
    need(same(&stat, &file.metadata().map_err(storage)?)
        && same(&stat, &fs::symlink_metadata(manifest_path).map_err(storage)?)
        && same(&initial, &parent.metadata().map_err(storage)?)
        && same(&initial, &fs::symlink_metadata(archive_root).map_err(storage)?),
        "archive custody changed during verification")
}

fn manifest_envelope(manifest: &RetainedManifest, source_profile: &str) -> Result<FileEnvelope, LabError> {
    match (manifest.schema_version, manifest.source_bound_profile.as_deref()) {
        (1, _) => provider_attempt_envelope(PROVIDER_WORKSPACE_PROFILE),
        (2, Some(KIMI_SESSION_WORKSPACE_PROFILE)) if source_profile == KIMI_SESSION_WORKSPACE_PROFILE =>
            provider_attempt_envelope(KIMI_SESSION_WORKSPACE_PROFILE),
        _ => Err(invalid("archive manifest workspace source profile differs")),
    }
}

fn blocks(meta: &Metadata) -> Result<u64, LabError> {
    meta.blocks().checked_mul(512).ok_or_else(|| invalid("archive block count overflow"))
}

#[derive(Serialize)]
struct Entry {
    path: String,
    content_sha256: Option<String>,
    bytes: u64,
}

#[derive(Default)]
struct Scan {
    entries: Vec<Entry>,
    allocated: u64,
    payload: u64,
    files: u64,
    directories: u64,
}

/// `archive_root` is deliberately separate from the service-owned workspace.
/// Only the trusted system administrator may replace the archive or ancestors.
pub fn observe(archive_root: &Path, attempt_slot: &str) -> Result<ArchiveObservation, LabError> {
    observe_tree(archive_root, attempt_slot, provider_attempt_envelope(PROVIDER_WORKSPACE_PROFILE)?)
}

fn observe_tree(archive_root: &Path, attempt_slot: &str, envelope: FileEnvelope) -> Result<ArchiveObservation, LabError> {
    lab_core::validate_digest(attempt_slot)?;
    need(archive_root.is_absolute() && archive_root.parent().is_some()
        && archive_root.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "archive path is not an absolute resolved directory")?;
    for ancestor in archive_root.ancestors() {
        let stat = fs::symlink_metadata(ancestor).map_err(storage)?;
        need(stat.is_dir() && stat.uid() == 0 && stat.mode() & 0o022 == 0,
            "archive ancestor is writable by the provider user or unresolved")?;
    }
    let archive = open_entry(archive_root, true)?;
    let archive_stat = archive.metadata().map_err(storage)?;
    need(archive_stat.uid() == 0 && matches!(archive_stat.mode() & 0o7777, 0o500 | 0o700),
        "archive parent is not root-private")?;
    let archive_place = location(&archive)?;
    let path = archive_root.join(attempt_slot);
    let held = open_entry(&path, true)?;
    let root = location(&held)?;
    need(root.device == archive_place.device && root.mount_id == archive_place.mount_id,
        "archived attempt is on a different filesystem")?;
    let mut scan = Scan::default();
    scan_entry(&path, "", held, root, &mut scan, envelope)?;
    need(same(&archive_stat, &archive.metadata().map_err(storage)?)
        && same(&archive_stat, &fs::symlink_metadata(archive_root).map_err(storage)?),
        "archive parent changed during observation")?;
    Ok(ArchiveObservation {
        schema_version: 1,
        attempt_slot: attempt_slot.to_owned(),
        root,
        tree_sha256: hash(&encoded(&scan.entries)?),
        allocated: Space { bytes: scan.allocated, inodes: scan.files + scan.directories },
    })
}

fn open_entry(path: &Path, directory: bool) -> Result<File, LabError> {
    let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if directory {
        flags |= libc::O_DIRECTORY;
    }
    OpenOptions::new().read(true).custom_flags(flags).open(path).map_err(storage)
}

fn scan_entry(path: &Path, relative: &str, mut file: File, root: Location, scan: &mut Scan, envelope: FileEnvelope)
    -> Result<(), LabError>
{
    let before = file.metadata().map_err(storage)?;
    let place = location(&file)?;
    need(place.device == root.device && place.mount_id == root.mount_id && before.uid() == 0,
        "archive entry crosses custody boundary")?;
    let bytes = blocks(&before)?;
    scan.allocated = scan.allocated.checked_add(bytes).ok_or_else(|| invalid("archive allocation overflow"))?;
    if before.is_dir() {
        need(before.mode() & 0o7777 == 0o500, "archive directory is not sealed")?;
        scan.directories += 1;
        need(scan.directories <= envelope.directories, "archive directory bound exceeded")?;
        scan.entries.push(Entry { path: relative.into(), content_sha256: None, bytes: 0 });
        let mut children = Vec::new();
        for child in fs::read_dir(path).map_err(storage)? {
            need(children.len() < (envelope.regular_files + envelope.directories) as usize,
                "archive entry bound exceeded")?;
            children.push(child.map_err(storage)?);
        }
        children.sort_by_key(|child| child.file_name());
        for child in children {
            let name = child.file_name().into_string().map_err(|_| invalid("archive filename encoding"))?;
            need(name.len() <= 255, "archive filename bound exceeded")?;
            let kind = child.file_type().map_err(storage)?;
            need(kind.is_file() || kind.is_dir(), "archive has a special file or symlink")?;
            let child_rel = if relative.is_empty() { name } else { format!("{relative}/{name}") };
            let child_path = child.path();
            scan_entry(&child_path, &child_rel, open_entry(&child_path, kind.is_dir())?, root, scan, envelope)?;
        }
    } else {
        need(before.is_file() && before.nlink() == 1 && before.mode() & 0o7777 == 0o400,
            "archive file is not sealed or has multiple links")?;
        scan.files += 1;
        scan.payload = scan.payload.checked_add(before.len()).ok_or_else(|| invalid("archive payload overflow"))?;
        need(scan.files <= envelope.regular_files && scan.payload <= envelope.payload_bytes,
            "archive file or payload bound exceeded")?;
        let mut digest = Sha256::new();
        let mut bounded = std::io::Read::take(&mut file, before.len() + 1);
        need(io::copy(&mut bounded, &mut digest).map_err(storage)? == before.len(),
            "archive changed during hashing")?;
        scan.entries.push(Entry { path: relative.into(), content_sha256: Some(format!("{:x}", digest.finalize())), bytes: before.len() });
    }
    need(same(&before, &file.metadata().map_err(storage)?)
        && same(&before, &fs::symlink_metadata(path).map_err(storage)?), "archive changed during observation")
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino() && a.mode() == b.mode()
        && a.uid() == b.uid() && a.nlink() == b.nlink() && a.len() == b.len()
        && a.blocks() == b.blocks() && a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec()
        && a.mtime() == b.mtime() && a.mtime_nsec() == b.mtime_nsec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn archive_profile_preserves_legacy_limits_after_the_kimi_successor() {
        let mut manifest = RetainedManifest { schema_version:1, generation:"test".into(),
            archive_inode:1, filesystem_device:1, copies:Vec::new(),source_bound_profile:None };
        assert_eq!(manifest_envelope(&manifest,KIMI_SESSION_WORKSPACE_PROFILE).unwrap().regular_files,114);
        manifest.schema_version=2;
        assert!(manifest_envelope(&manifest,KIMI_SESSION_WORKSPACE_PROFILE).is_err());
        manifest.source_bound_profile=Some(KIMI_SESSION_WORKSPACE_PROFILE.into());
        assert_eq!(manifest_envelope(&manifest,KIMI_SESSION_WORKSPACE_PROFILE).unwrap().regular_files,116);
        assert!(manifest_envelope(&manifest,PROVIDER_WORKSPACE_PROFILE).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_six_source_tree_charges_every_file() {
        if unsafe { libc::geteuid() } != 0 { return; }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sealed");
        fs::create_dir(&root).unwrap();
        for index in 0..116 {
            let path = root.join(format!("file-{index}"));
            fs::write(&path, b"").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        let scan = |source| {
            fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
            let held = open_entry(&root,true)?;
            let place = location(&held)?;
            let mut seen = Scan::default();
            scan_entry(&root,"",held,place,&mut seen,provider_attempt_envelope(source)?)?;
            Ok::<_,LabError>(seen.files)
        };
        assert!(scan(PROVIDER_WORKSPACE_PROFILE).is_err());
        assert_eq!(scan(KIMI_SESSION_WORKSPACE_PROFILE).unwrap(),116);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("one-more");
        fs::write(&path, b"").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(scan(KIMI_SESSION_WORKSPACE_PROFILE).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn sealed_tree_retains_content_identity_and_refuses_writeable_or_linked_files() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("tree");
        fs::create_dir(&root).unwrap();
        let artifact = root.join("result");
        fs::write(&artifact, b"full tool result").unwrap();
        let mode = |path: &Path, bits| fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
        mode(&root, 0o500);
        mode(&artifact, 0o400);
        let run = || {
            let held = open_entry(&root, true)?;
            let place = location(&held)?;
            let mut scan = Scan::default();
            scan_entry(&root, "", held, place, &mut scan, provider_attempt_envelope(PROVIDER_WORKSPACE_PROFILE)?)?;
            Ok::<_, LabError>(scan)
        };
        if unsafe { libc::geteuid() } != 0 {
            assert!(run().is_err());
            return;
        }
        let scan = run().unwrap();
        assert_eq!(scan.entries[1].content_sha256.as_deref(), Some(hash(b"full tool result").as_str()));
        assert_eq!(scan.files + scan.directories, 2);
        mode(&artifact, 0o600);
        assert!(run().is_err());
        mode(&artifact, 0o400);
        let alternate = home.path().join("alternate");
        fs::hard_link(&artifact, &alternate).unwrap();
        assert!(run().is_err());
        fs::remove_file(alternate).unwrap();
        mode(&root, 0o700);
        symlink(&artifact, root.join("linked")).unwrap();
        mode(&root, 0o500);
        assert!(run().is_err());
        mode(&root, 0o700);
    }
}
