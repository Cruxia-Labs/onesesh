//! Candidate arithmetic only. No filesystem calls, paths, collector issuer,
//! operational admission or reservation capability lives in this module.
//! A public profile or measurement cannot authenticate its own provenance.
use crate::{canonical_storage::RootAllocation, database_capacity};
use lab_artifacts::PublicationLimits;
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const PROFILE: &str = "single_host_physical_geometry_v1";
pub const ARCHIVE_EPOCH_PROFILE: &str = "single_host_physical_geometry_v2";
pub const PROVIDER_WORKSPACE_PROFILE: &str = "fixed_provider_33_children_32mib_files_v1";
pub const KIMI_SESSION_WORKSPACE_PROFILE: &str = "kimi_session_six_sources_33_children_v1";
pub const PROVIDER_SOURCE_BYTES: usize = 16 * 1024 * 1024;
// Source envelope in PHYSICAL_DEPLOYMENT_NEXT.md; the Rust pre-exec limit now
// closes the pre-bootstrap gap. Actual release/source correspondence still
// requires independent qualification. These bytes are not a disk reservation.
pub const PROVIDER_ATTEMPT_BYTES: u64 = 2_870_280_192;
pub const PROVIDER_ATTEMPT_FILES: u64 = 114;
pub const PROVIDER_ATTEMPT_DIRECTORIES: u64 = 6;
pub const PROVIDER_SLOT_JOURNAL_BYTES: u64 = 4096 + 64 * 65;
const MAX_PROFILE_BYTES: usize = 64 * 1024;

fn invalid(code: &str) -> LabError { LabError::Invalid(code.into()) }
fn need(ok: bool, code: &str) -> Result<(), LabError> { if ok { Ok(()) } else { Err(invalid(code)) } }
fn add(a: u64, b: u64) -> Result<u64, LabError> { a.checked_add(b).ok_or_else(|| invalid("physical geometry addition overflow")) }
fn mul(a: u64, b: u64) -> Result<u64, LabError> { a.checked_mul(b).ok_or_else(|| invalid("physical geometry multiplication overflow")) }
fn round(bytes: u64, unit: u64) -> Result<u64, LabError> {
    if bytes == 0 { return Ok(0); }
    mul(add(bytes, unit - 1)? / unit, unit)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Space { pub bytes: u64, pub inodes: u64 }
impl Space {
    fn plus(self, other: Self) -> Result<Self, LabError> {
        Ok(Self { bytes: add(self.bytes, other.bytes)?, inodes: add(self.inodes, other.inodes)? })
    }
    fn times(self, count: u64) -> Result<Self, LabError> {
        Ok(Self { bytes: mul(self.bytes, count)?, inodes: mul(self.inodes, count)? })
    }
    fn fits(self, available: Self) -> bool { self.bytes <= available.bytes && self.inodes <= available.inodes }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Location { pub device: u64, pub mount_id: u64, pub inode: u64 }
impl Location {
    fn validate(self) -> Result<(), LabError> {
        need(self.device > 0 && self.mount_id > 0 && self.inode > 0, "physical location is incomplete")
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub root: Location,
    pub filesystem_uuid: String,
    pub allocation_unit_bytes: u64,
}
impl Volume {
    fn validate(&self) -> Result<(), LabError> {
        self.root.validate()?;
        uuid(&self.filesystem_uuid)?;
        need((512..=65536).contains(&self.allocation_unit_bytes) && self.allocation_unit_bytes.is_power_of_two(),
            "physical allocation unit is unsupported")
    }
    fn contains(&self, place: Location) -> bool {
        place.device == self.root.device && place.mount_id == self.root.mount_id
    }
}
fn uuid(value: &str) -> Result<(), LabError> {
    need(value.len() == 36 && value.bytes().enumerate().all(|(n,b)| {
        if [8,13,18,23].contains(&n) { b == b'-' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) }
    }), "physical UUID must be exact lowercase UUID text")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEnvelope { pub payload_bytes: u64, pub regular_files: u64, pub directories: u64 }
impl FileEnvelope {
    /// Aggregate payload allocation plus one full rounding block per file and
    /// directory. Extent/directory growth beyond this rounding provision belongs
    /// in the separately selected filesystem-metadata allowance.
    fn allocated(self, unit: u64) -> Result<Space, LabError> {
        need(self.regular_files > 0 || self.payload_bytes == 0, "payload without a file provision")?;
        let nodes = add(self.regular_files, self.directories)?;
        Ok(Space { bytes: add(round(self.payload_bytes, unit)?, mul(nodes, unit)?)?, inodes: nodes })
    }
}

pub fn provider_attempt_envelope(profile: &str) -> Result<FileEnvelope, LabError> {
    let files = match profile {
        PROVIDER_WORKSPACE_PROFILE => PROVIDER_ATTEMPT_FILES,
        // Six sources in the same aggregate byte budget, three controls, eight
        // final objects, 66 logs and at most one unfinished publication per child.
        KIMI_SESSION_WORKSPACE_PROFILE => 6 + 3 + 8 + 66 + 33,
        _ => return Err(invalid("unsupported provider workspace source profile")),
    };
    Ok(FileEnvelope { payload_bytes: PROVIDER_ATTEMPT_BYTES, regular_files: files,
        directories: PROVIDER_ATTEMPT_DIRECTORIES })
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootGeometry {
    pub mount_id: u64,
    /// Same four-pool meanings as the canonical plan, without its policy hash.
    /// Growth payload and names are already two-copy charged; never double them.
    pub allocation: RootAllocation,
}
impl RootGeometry {
    fn location(&self) -> Location { Location { device: self.allocation.identity.device,
        mount_id: self.mount_id, inode: self.allocation.identity.inode } }
    fn bounds(&self, unit: u64, epoch_overhead: u64) -> Result<RootBounds, LabError> {
        self.location().validate()?;
        let a = &self.allocation;
        let mut payload = 0;
        for p in [a.baseline_ceiling,a.preparation_growth,a.old_collection_growth,a.new_lifecycle_growth] {
            need(p.maximum_payload_bytes > 0 && p.maximum_payload_bytes <= 1024*1024*1024*1024
                && (2..=65_536).contains(&p.maximum_files), "physical root pool differs from canonical guard bounds")?;
            payload = add(payload,p.maximum_payload_bytes)?;
        }
        need(payload <= 1024*1024*1024*1024, "physical root total differs from canonical guard bound")?;
        let growth = add(add(a.preparation_growth.maximum_files, a.old_collection_growth.maximum_files)?,
            a.new_lifecycle_growth.maximum_files)?;
        need(growth <= 65_536, "publication journal name provision exceeds fixed guard")?;
        let pool = |p: PublicationLimits| FileEnvelope { payload_bytes:p.maximum_payload_bytes,
            regular_files:p.maximum_files, directories:0 }.allocated(unit);
        let baseline = pool(a.baseline_ceiling)?;
        let ordinary = pool(a.preparation_growth)?;
        let old_observation = pool(a.old_collection_growth)?;
        let new_lifecycle = pool(a.new_lifecycle_growth)?;
        let journal_payload_bytes = add(add(288, mul(growth / 2, 256)?)?, epoch_overhead)?;
        let journal_and_root = FileEnvelope { payload_bytes:journal_payload_bytes,
            regular_files:1, directories:1 }.allocated(unit)?;
        Ok(RootBounds { baseline, ordinary, old_observation, new_lifecycle,
            journal_payload_bytes, journal_and_root,
            total:baseline.plus(ordinary)?.plus(old_observation)?.plus(new_lifecycle)?.plus(journal_and_root)? })
    }
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RootBounds {
    pub baseline: Space,
    pub ordinary: Space,
    pub old_observation: Space,
    pub new_lifecycle: Space,
    pub journal_payload_bytes: u64,
    pub journal_and_root: Space,
    pub total: Space,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseGeometry { pub location: Location, pub profile: database_capacity::Profile }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderWorkspaces {
    pub root: Location,
    pub slot_journal: Location,
    pub source_bound_profile: String,
    pub adapter_release_sha256: String,
    /// Retained attempts across the whole window, not concurrent workers.
    pub maximum_attempts: u32,
    /// Explicit successor selection. Omitted from historical profile bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_archive: Option<RetiredWorkspaceArchive>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredWorkspaceArchive {
    pub manifest_sha256: String,
    /// Sorted, unique digests of consumed journal slots, in no way reusable.
    pub slots: Vec<String>,
    /// Includes the archived trees, their parent directory and manifest.
    pub allocated: Space,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerJournal {
    pub backing: Location,
    pub backing_bytes: u64,
    pub initialized_extent_map_sha256: String,
    pub volume: Volume,
    pub loop_number: u32,
    pub loop_flags: u32,
    pub workload: FileEnvelope,
    pub filesystem_metadata: Space,
    pub safety_slack: Space,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompetingWriter { pub writer_id: String, pub maximum_growth: Space }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema_version: u32,
    pub profile: String,
    pub generation: String,
    /// Exact installed labd binary; the Python adapter release alone does not
    /// bind the Rust child's attempt count or pre-exec resource limits.
    pub installed_daemon_sha256: String,
    pub boot_id: String,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
    pub primary: Volume,
    pub database: DatabaseGeometry,
    pub artifacts: RootGeometry,
    pub provider_private: RootGeometry,
    pub legacy_private: RootGeometry,
    pub provider_workspaces: ProviderWorkspaces,
    pub worker_journal: WorkerJournal,
    /// Allocated occupancy outside the specifically enumerated components.
    pub other_baseline: Space,
    /// Controls, daemon logs, directory/extent/filesystem metadata and bounded
    /// restrictive pause overhead not already counted. Not an inferred default.
    pub primary_metadata: Space,
    pub primary_safety_slack: Space,
    pub competing_writers: Vec<CompetingWriter>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Bounds {
    pub roots: [RootBounds;3],
    pub database: Space,
    pub wal: Space,
    pub shm: Space,
    pub provider_workspaces: Space,
    pub worker_backing: Space,
    pub other_baseline: Space,
    pub primary_metadata: Space,
    pub primary_safety_slack: Space,
    pub competing_writer_growth: Space,
    /// Full envelope, without credit for currently occupied blocks. Comparing
    /// this against available space is deliberately conservative, not a claim
    /// those baseline blocks are free or reserved a second time.
    pub conservative_primary_headroom: Space,
    pub conservative_journal_headroom: Space,
}
impl Profile {
    pub fn bounds(&self) -> Result<Bounds, LabError> {
        let archive_overhead = match (self.schema_version, self.profile.as_str()) {
            (1, PROFILE) => 0,
            (2, ARCHIVE_EPOCH_PROFILE) => lab_artifacts::MAX_PREPARATION_EPOCH_OVERHEAD_BYTES as u64,
            _ => return Err(invalid("physical geometry profile differs")),
        };
        lab_core::validate_id(&self.generation)?;
        lab_core::validate_digest(&self.installed_daemon_sha256)?;
        uuid(&self.boot_id)?;
        need(self.valid_from_unix_seconds > 0 && self.valid_from_unix_seconds < self.valid_until_unix_seconds
            && self.valid_until_unix_seconds <= i64::MAX as u64, "physical operating interval is invalid")?;
        self.primary.validate()?;
        self.worker_journal.volume.validate()?;
        need(self.primary.root.device != self.worker_journal.volume.root.device
            && self.primary.root.mount_id != self.worker_journal.volume.root.mount_id,
            "worker journal must be a distinct measured filesystem")?;
        let locations = [self.database.location, self.artifacts.location(), self.provider_private.location(),
            self.legacy_private.location(), self.provider_workspaces.root, self.provider_workspaces.slot_journal, self.worker_journal.backing];
        let mut unique = BTreeSet::new();
        for place in locations {
            place.validate()?;
            need(self.primary.contains(place) && place != self.primary.root && unique.insert((place.device,place.inode)),
                "primary component is aliased or on another mount")?;
        }
        need(self.database.profile.authority_generation == self.generation, "database geometry generation differs")?;
        let db = self.database.profile.limits()?;
        let unit = self.primary.allocation_unit_bytes;
        let object = |bytes| FileEnvelope { payload_bytes:bytes,regular_files:1,directories:0 }.allocated(unit);
        let database = object(db.maximum_database_bytes)?;
        let wal = object(db.maximum_wal_bytes)?;
        let shm = object(db.maximum_shm_bytes)?;
        let roots = [self.artifacts.bounds(unit, 0)?, self.provider_private.bounds(unit, 0)?,
            self.legacy_private.bounds(unit, archive_overhead)?];
        let p = &self.provider_workspaces;
        need((1..=64).contains(&p.maximum_attempts),
            "provider workspace profile or finite attempt count differs")?;
        lab_core::validate_digest(&p.adapter_release_sha256)?;
        let full_workspace = provider_attempt_envelope(&p.source_bound_profile)?.allocated(unit)?;
        let (retired, archived) = if let Some(archive) = &p.retired_archive {
            lab_core::validate_digest(&archive.manifest_sha256)?;
            need(!archive.slots.is_empty() && archive.slots.len() <= p.maximum_attempts as usize
                && archive.slots.windows(2).all(|pair| pair[0] < pair[1]),
                "retired workspace slots are empty, unordered or exceed capacity")?;
            for slot in &archive.slots {
                lab_core::validate_digest(slot)?;
            }
            let count = archive.slots.len() as u64;
            need(archive.allocated.bytes >= unit && archive.allocated.bytes % unit == 0
                && archive.allocated.inodes >= count + 2
                && archive.allocated.fits(full_workspace.times(count)?),
                "retired workspace archive allocation differs")?;
            (count, archive.allocated)
        } else {
            (0, Space::default())
        };
        let provider_workspaces = full_workspace.times(u64::from(p.maximum_attempts) - retired)?
            .plus(archived)?
            .plus(FileEnvelope {payload_bytes:PROVIDER_SLOT_JOURNAL_BYTES,regular_files:1,directories:1}.allocated(unit)?)?;
        let w = &self.worker_journal;
        lab_core::validate_digest(&w.initialized_extent_map_sha256)?;
        need(w.backing_bytes > 0 && w.backing_bytes <= 32*1024*1024*1024
            && w.backing_bytes % unit == 0 && w.volume.root.inode == 2
            && matches!(w.loop_flags,4|20), "worker journal backing geometry differs")?;
        let worker_backing = object(w.backing_bytes)?;
        need(self.primary_metadata.bytes > 0 && self.primary_safety_slack.bytes > 0
            && w.filesystem_metadata.bytes > 0 && w.safety_slack.bytes > 0,
            "explicit metadata and slack provisions are required")?;
        for a in [self.other_baseline,self.primary_metadata,self.primary_safety_slack] {
            need(a.bytes % unit == 0, "primary physical allowance is not allocation-unit aligned")?;
        }
        for a in [w.filesystem_metadata,w.safety_slack] {
            need(a.bytes % w.volume.allocation_unit_bytes == 0, "journal physical allowance is not allocation-unit aligned")?;
        }
        let conservative_journal_headroom = w.workload.allocated(w.volume.allocation_unit_bytes)?
            .plus(w.filesystem_metadata)?.plus(w.safety_slack)?;
        need(conservative_journal_headroom.bytes <= w.backing_bytes, "worker workload exceeds backing even before measured free-space check")?;
        need(self.competing_writers.len() <= 32, "too many competing writer entries")?;
        let mut writers = BTreeSet::new();
        let mut competing_writer_growth = Space::default();
        for writer in &self.competing_writers {
            lab_core::validate_id(&writer.writer_id)?;
            need(writers.insert(&writer.writer_id), "duplicate competing writer")?;
            need(writer.maximum_growth.bytes % unit == 0, "competing writer allowance is not allocation-unit aligned")?;
            competing_writer_growth = competing_writer_growth.plus(writer.maximum_growth)?;
        }
        let mut total = database.plus(wal)?.plus(shm)?.plus(provider_workspaces)?.plus(worker_backing)?
            .plus(self.other_baseline)?.plus(self.primary_metadata)?.plus(self.primary_safety_slack)?.plus(competing_writer_growth)?;
        for root in &roots { total = total.plus(root.total)?; }
        let encoded = lab_core::canonical_record_bytes(&serde_json::to_value(self).map_err(|_| invalid("physical geometry encoding"))?)?;
        need(encoded.len() <= MAX_PROFILE_BYTES, "physical profile exceeds byte bound")?;
        Ok(Bounds {roots,database,wal,shm,provider_workspaces,worker_backing,other_baseline:self.other_baseline,
            primary_metadata:self.primary_metadata,primary_safety_slack:self.primary_safety_slack,
            competing_writer_growth,conservative_primary_headroom:total,conservative_journal_headroom})
    }
}

/// Inputs for planning a successor profile. A measured size must include the
/// entire sealed workspace subtree, including directories.
pub struct SealedWorkspaceEstimate {
    pub attempt_id: String,
    pub custody_receipt_sha256: String,
    pub allocated: Space,
}

impl Profile {
    /// Estimates a full primary-disk floor for a proposed successor. This
    /// arithmetic does not authenticate receipts or qualify a live profile.
    /// All slots lacking an estimate keep their full allocation.
    pub fn preview_sealed_workspace_headroom(
        &self,
        proposed_maximum: u32,
        retained_attempt_ids: &[String],
        sealed: &[SealedWorkspaceEstimate],
    ) -> Result<Space, LabError> {
        let bounds = self.bounds()?;
        need((1..=64).contains(&proposed_maximum)
            && retained_attempt_ids.len() <= self.provider_workspaces.maximum_attempts as usize
            && retained_attempt_ids.len() <= proposed_maximum as usize
            && sealed.len() <= retained_attempt_ids.len(), "invalid successor workspace count")?;
        let mut retained = BTreeSet::new();
        for attempt in retained_attempt_ids {
            lab_core::validate_id(attempt)?;
            need(retained.insert(attempt.as_str()), "duplicate retained attempt")?;
        }

        let unit = self.primary.allocation_unit_bytes;
        let full_attempt = provider_attempt_envelope(&self.provider_workspaces.source_bound_profile)?.allocated(unit)?;
        let mut workspace = FileEnvelope { payload_bytes: PROVIDER_SLOT_JOURNAL_BYTES,
            regular_files: 1, directories: 1 }.allocated(unit)?
            .plus(full_attempt.times(u64::from(proposed_maximum) - sealed.len() as u64)?)?;
        for entry in sealed {
            lab_core::validate_digest(&entry.custody_receipt_sha256)?;
            need(retained.remove(entry.attempt_id.as_str()), "unknown or duplicate sealed attempt")?;
            need(entry.allocated.bytes >= unit && entry.allocated.bytes % unit == 0
                && entry.allocated.inodes > 0 && entry.allocated.fits(full_attempt),
                "invalid sealed workspace allocation")?;
            workspace = workspace.plus(entry.allocated)?;
        }

        Space {
            bytes: bounds.conservative_primary_headroom.bytes - bounds.provider_workspaces.bytes,
            inodes: bounds.conservative_primary_headroom.inodes - bounds.provider_workspaces.inodes,
        }.plus(workspace)
    }
}

/// Raw typed observations, not authenticated collector evidence. The shape
/// names every expected identity without allowing a caller to select a path.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measurement {
    pub generation: String,
    pub installed_daemon_sha256: String,
    pub boot_id: String,
    pub observed_at_unix_seconds: u64,
    pub primary: Volume,
    pub database: Location,
    pub database_profile: database_capacity::Profile,
    pub artifact_roots: [Location;3],
    pub artifact_allocations: [RootAllocation;3],
    pub provider_workspace_root: Location,
    pub provider_slot_journal: Location,
    pub provider_adapter_release_sha256: String,
    pub worker_backing: Location,
    pub worker_backing_bytes: u64,
    pub initialized_extent_map_sha256: String,
    pub journal: Volume,
    pub loop_number: u32,
    pub loop_flags: u32,
    pub available_primary: Space,
    pub available_journal: Space,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all="snake_case")]
pub enum Comparison { Unknown, IdentityMismatch, OutsideWindow, InsufficientHeadroom, ArithmeticFitsUnqualified }
#[derive(Clone, Debug, Serialize)]
pub struct Assessment {
    pub comparison: Comparison,
    pub bounds: Bounds,
    pub physical_capacity_reserved: bool,
    pub operationally_qualified: bool,
    pub missing_qualification: [&'static str;4],
}
pub fn compare(profile:&Profile, measurement:Option<&Measurement>) -> Result<Assessment,LabError> {
    let bounds=profile.bounds()?;
    let comparison=match measurement {
        None=>Comparison::Unknown,
        Some(m) if m.generation!=profile.generation || m.installed_daemon_sha256!=profile.installed_daemon_sha256
            || m.boot_id!=profile.boot_id || m.primary!=profile.primary
            || m.database!=profile.database.location || m.database_profile!=profile.database.profile
            || m.artifact_roots!=[profile.artifacts.location(),profile.provider_private.location(),profile.legacy_private.location()]
            || m.artifact_allocations!=[profile.artifacts.allocation.clone(),profile.provider_private.allocation.clone(),profile.legacy_private.allocation.clone()]
            || m.provider_workspace_root!=profile.provider_workspaces.root
            || m.provider_slot_journal!=profile.provider_workspaces.slot_journal || m.worker_backing!=profile.worker_journal.backing
            || m.provider_adapter_release_sha256!=profile.provider_workspaces.adapter_release_sha256
            || m.worker_backing_bytes!=profile.worker_journal.backing_bytes
            || m.initialized_extent_map_sha256!=profile.worker_journal.initialized_extent_map_sha256
            || m.journal!=profile.worker_journal.volume || m.loop_number!=profile.worker_journal.loop_number
            || m.loop_flags!=profile.worker_journal.loop_flags =>Comparison::IdentityMismatch,
        Some(m) if !(profile.valid_from_unix_seconds..profile.valid_until_unix_seconds).contains(&m.observed_at_unix_seconds)=>Comparison::OutsideWindow,
        Some(m) if !bounds.conservative_primary_headroom.fits(m.available_primary)
            || !bounds.conservative_journal_headroom.fits(m.available_journal)=>Comparison::InsufficientHeadroom,
        Some(_)=>Comparison::ArithmeticFitsUnqualified,
    };
    Ok(Assessment {comparison,bounds,physical_capacity_reserved:false,operationally_qualified:false,
        missing_qualification:["authenticated_producer_and_fresh_original","held_custody_and_enforced_limits",
            "complete_competing_writer_and_backup_scope","authorized_current_operating_window"]})
}

#[cfg(test)]
#[path="physical_capacity_tests.rs"]
mod tests;
