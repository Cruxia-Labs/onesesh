//! Actual child Store/root/workspace geometry, with generated journal selection.
//! The separate root fixture reports generated ext4 facts, never host proof.
use super::super::physical_capacity as geo;
use super::*;
use std::{
    fs,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
pub(super) fn location(path: &Path) -> Result<geo::Location, LabError> {
    let f = fs::File::open(path).map_err(storage)?;
    let m = f.metadata().map_err(storage)?;
    let raw = fs::read_to_string(format!("/proc/thread-self/fdinfo/{}", f.as_raw_fd()))
        .map_err(storage)?;
    let mount_id = raw
        .lines()
        .find_map(|s| s.strip_prefix("mnt_id:\t"))
        .ok_or_else(|| invalid("fixture mount id unavailable"))?
        .parse()
        .map_err(storage)?;
    Ok(geo::Location {
        device: m.dev(),
        inode: m.ino(),
        mount_id,
    })
}
fn limits(bytes: u64, files: u64) -> lab_artifacts::PublicationLimits {
    lab_artifacts::PublicationLimits {
        maximum_payload_bytes: bytes,
        maximum_files: files,
    }
}
pub(super) const LIFECYCLE_BYTES: u64 = 96 * 1024 * 1024;
pub(super) struct StorageSetup {
    pub config: CollectorConfigurationV3,
    pub workspace: PathBuf,
}
pub(super) fn create(
    store: &mut Store,
    db: &Path,
    alias: &Path,
    image: &str,
    boot: &str,
    now: u64,
) -> Result<StorageSetup, LabError> {
    create_prepared(store, db, alias, image, boot, now, true)
}
pub(super) fn create_prepared(
    store: &mut Store,
    db: &Path,
    alias: &Path,
    image: &str,
    boot: &str,
    now: u64,
    initialize_legacy: bool,
) -> Result<StorageSetup, LabError> {
    let mut config = super::tests::fixture_version(5).config;
    let generation = store.info()?.generation;
    let profile = crate::database_capacity::Profile {
        schema_version: 1,
        profile: crate::database_capacity::PROFILE.into(),
        authority_generation: generation.clone(),
        expected_head: store.info()?.head,
        page_size: 4096,
        ordinary_max_pages: 4096,
        hard_max_pages: 8192,
    };
    store.install_database_capacity(&profile)?;
    let workspace = alias.join("state/provider-workspaces");
    fs::create_dir(&workspace).map_err(storage)?;
    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700)).map_err(storage)?;
    let journal = crate::provider_workspace::Capacity::prepare_empty_journal(&workspace)?;
    let backing = alias.join("state/generated-journal-backing");
    let f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&backing)
        .map_err(storage)?;
    f.set_len(256 * 1024 * 1024).map_err(storage)?;
    drop(f);
    let root = |path: &Path, identity| -> Result<geo::RootGeometry, LabError> {
        Ok(geo::RootGeometry {
            mount_id: location(path)?.mount_id,
            allocation: crate::canonical_storage::RootAllocation {
                identity,
                baseline_ceiling: limits(64 * 1024 * 1024, 4096),
                preparation_growth: limits(31 * 1024 * 1024, 4096),
                old_collection_growth: limits(1024 * 1024, 128),
                new_lifecycle_growth: limits(LIFECYCLE_BYTES, 128),
            },
        })
    };
    let p = &mut config.geometry;
    p.generation = generation;
    p.boot_id = boot.into();
    p.installed_daemon_sha256 = image.into();
    p.valid_from_unix_seconds = now.checked_sub(1).ok_or_else(|| invalid("fixture clock"))?;
    p.valid_until_unix_seconds = now
        .checked_add(70)
        .ok_or_else(|| invalid("fixture clock overflow"))?;
    // The state subtree is its own restricted bind mount. All seven primary
    // components below are acquired through that view, so bind their actual
    // mount identity rather than the containing alias mount's identity.
    p.primary.root = location(&alias.join("state"))?;
    p.database.location = location(db)?;
    p.database.profile = profile;
    p.artifacts = root(
        store.artifacts.root(),
        store.artifacts.root_identity().map_err(storage)?,
    )?;
    p.provider_private = root(
        store.private_artifacts.root(),
        store.private_artifacts.root_identity().map_err(storage)?,
    )?;
    p.legacy_private = root(
        store.private_archives.root(),
        store.private_archives.root_identity().map_err(storage)?,
    )?;
    p.provider_workspaces.root = location(&workspace)?;
    p.provider_workspaces.slot_journal = journal;
    p.worker_journal.backing = location(&backing)?;
    p.worker_journal.backing_bytes = 256 * 1024 * 1024;
    // Selected identities for generated journal observations. The actual dedicated target filesystem
    // does NOT establish these separate journal ext4/loop claims.
    p.worker_journal.volume.root.device = p
        .primary
        .root
        .device
        .checked_add(100)
        .ok_or_else(|| invalid("fixture journal device"))?;
    p.worker_journal.volume.root.mount_id = p
        .primary
        .root
        .mount_id
        .checked_add(100)
        .ok_or_else(|| invalid("fixture journal mount"))?;
    let a = &p.legacy_private.allocation;
    let legacy = &mut config.legacy;
    legacy.storage.baseline_ceiling = a.baseline_ceiling;
    legacy.storage.preparation_growth = a.preparation_growth;
    legacy.storage.old_collection_growth = a.old_collection_growth;
    legacy.storage.new_lifecycle_growth = a.new_lifecycle_growth;
    legacy.reserved_baseline_preparation_collection_bytes =
        64 * 1024 * 1024 + 31 * 1024 * 1024 + 1024 * 1024;
    legacy.new_lifecycle_capacity_bytes = LIFECYCLE_BYTES;
    p.bounds()?;
    if initialize_legacy {
        crate::provider_workspace::Capacity::install_empty(&workspace, p)?;
    }
    config.storage_binding()?;
    Ok(StorageSetup { config, workspace })
}
pub(super) fn install_canonical(
    store: &mut Store,
    c: &CollectorConfigurationV3,
    policy_sha: &str,
    complete_output_bound: lab_artifacts::PublicationLimits,
) -> Result<crate::canonical_storage::CanonicalStoragePlanV1, LabError> {
    let p = &c.geometry;
    let plan = crate::canonical_storage::CanonicalStoragePlanV1 {
        schema_version: 1,
        profile: crate::canonical_storage::PROFILE.into(),
        generation: p.generation.clone(),
        existing_host_policy_sha256: policy_sha.into(),
        artifacts: p.artifacts.allocation.clone(),
        provider_private: p.provider_private.allocation.clone(),
        legacy_private: crate::canonical_storage::LegacyRootAllocation {
            identity: p.legacy_private.allocation.identity,
            plan: c.legacy.storage.clone(),
        },
        maximum_tiny_allocations: 2,
        tiny_per_execution: crate::canonical_storage::RootPublicationLimits {
            artifacts: complete_output_bound,
            provider_private: limits(0, 0),
            legacy_private: limits(0, 0),
        },
    };
    store.install_canonical_storage_guards_v1(&store.info()?, &plan)?;
    Ok(plan)
}
