//! Join acquired canonical storage to a separately selected physical geometry.
//!
//! The shared wire below is data, never authentication. Only `bind` accepts the
//! opaque, live collector observation. Its result borrows that observation and
//! cannot extend its deadline or become an operational/resource proof.
//!
//! Keep the geometry/resource package used by a policy independent of this
//! post-install report: the acquired canonical plan already refers to the policy.
//! Hashing this report into that policy would create a dependency cycle.
use super::physical_capacity as geometry;
use crate::{canonical_storage::{CanonicalStoragePlanV1, RootAllocation}, database_capacity,
    tiny_host_observer::{FindingStatus, FreshObservation, ObservedResponse}};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::PartitionedPublicationStatusV2;
use lab_core::LabError;
use serde::{Deserialize, Serialize};

pub const OBSERVATION_PROFILE: &str = "held_canonical_storage_observation_v1";
pub const BINDING_PROFILE: &str = "fixed_canonical_geometry_binding_v1";
pub const UNQUALIFIED: [&str; 5] = ["finite_provider_workspace", "authorized_operating_window",
    "complete_competing_writer_scope", "filesystem_reservation", "sqlite_connection_settings"];
const MAX_ORIGINAL: usize = 131072;

// These are the existing native observer's exact v1 fields. Moving their
// definitions here adds strict decoding, not a second allocation/geometry plan.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Location { pub device: u64, pub inode: u64, pub mount_id: u64 }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Filesystem { pub allocation_unit_bytes: u64, pub available_bytes: u64, pub available_inodes: u64 }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootObservation {
    pub role: String, pub location: Location, pub filesystem: Filesystem,
    pub status: PartitionedPublicationStatusV2,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileObservation { pub location: Location, pub logical_file_bytes: u64, pub allocated_bytes: u64 }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DatabaseObservation {
    pub profile_sha256: String, pub profile: database_capacity::Profile,
    pub limits: database_capacity::Limits, pub database: FileObservation,
    pub wal: Option<FileObservation>, pub shm: Option<FileObservation>, pub filesystem: Filesystem,
    pub header_page_size: u64, pub header_database_pages: u64,
    pub current_logical_page_count: Option<u64>, pub connection_settings_verified: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub schema_version: u32, pub profile: String,
    pub canonical_plan_sha256: String, pub canonical_plan: CanonicalStoragePlanV1,
    pub roots: [RootObservation; 3], pub database: DatabaseObservation,
    pub physical_capacity_reserved: bool, pub operationally_qualified: bool,
    pub unqualified: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalOriginal { status: FindingStatus, code: String, observation: Observation }

/// Audit attribution only. It cannot be deserialized into `Binding` or a proof.
#[derive(Debug, Serialize)]
pub struct Attribution {
    pub schema_version: u32, pub profile: &'static str,
    pub geometry_sha256: String, pub canonical_plan_sha256: String,
    pub collector_response_sha256: String, pub native_original_sha256: String,
    pub canonical_original_sha256: String, pub coordinator_original_sha256: String,
    pub collector_configuration_sha256: String, pub collector_release_sha256: String,
    pub command_request_sha256: String, pub generation: String, pub boot_id: String,
    pub activation_sha256: String, pub target_sha256: String,
    pub installed_daemon_sha256: String, pub database_profile_sha256: String,
    pub physical_capacity_reserved: bool, pub operationally_qualified: bool,
    pub remaining_qualification: Vec<&'static str>,
}

/// A bounded subset of the existing actual collector response, not permission
/// to dispatch or install. The raw response and all originals remain available
/// from the borrowed observation; they are never replaced by this projection.
pub struct Binding<'a> {
    source: &'a FreshObservation,
    observation: Observation,
    attribution: Attribution,
}
impl Binding<'_> {
    pub fn is_fresh(&self) -> bool { self.source.is_fresh() }
    pub fn source(&self) -> &FreshObservation { self.source }
    pub fn observation(&self) -> &Observation { &self.observation }
    pub fn attribution(&self) -> &Attribution { &self.attribution }
}

/// No raw-JSON or owner-measurement constructor exists. Current grants, policy,
/// deadline, request ownership and complete physical qualification still belong
/// to the later operational admission; this function does not perform them.
pub fn bind<'a>(profile: &geometry::Profile, selected: &CanonicalStoragePlanV1,
                source: &'a FreshObservation) -> Result<Binding<'a>, LabError> {
    need(source.is_fresh(), "canonical acquisition expired")?;
    let (observation, attribution) = inspect(profile, selected, source.response(), source.original_bytes())?;
    need(source.is_fresh(), "canonical acquisition expired during binding")?;
    Ok(Binding { source, observation, attribution })
}
fn need(ok: bool, message: &str) -> Result<(), LabError> {
    if ok { Ok(()) } else { Err(LabError::Invalid(message.into())) }
}
fn record<T: Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value)
        .map_err(|_| LabError::Invalid("canonical acquisition encoding differs".into()))?)
}
fn original(r: &ObservedResponse, role: &str) -> Result<(Vec<u8>, serde_json::Value), LabError> {
    let o = r.originals.get(role).ok_or_else(|| LabError::Invalid("canonical acquisition original absent".into()))?;
    need(o.bytes > 0 && o.bytes <= MAX_ORIGINAL as u64 && o.body_base64.len() <= MAX_ORIGINAL * 2,
        "canonical acquisition original exceeds bound")?;
    let raw = STANDARD.decode(&o.body_base64)
        .map_err(|_| LabError::Invalid("canonical acquisition original encoding differs".into()))?;
    need(raw.len() as u64 == o.bytes && sagrada_lab::sha256(&raw) == o.sha256
        && STANDARD.encode(&raw) == o.body_base64, "canonical acquisition original identity differs")?;
    let value = lab_core::decode_record_json(&raw)?;
    need(lab_core::canonical_record_bytes(&value)? == raw, "canonical acquisition original is not canonical")?;
    Ok((raw, value))
}
fn same_location(actual: &Location, expected: geometry::Location) -> bool {
    actual.device == expected.device && actual.inode == expected.inode && actual.mount_id == expected.mount_id
}
fn root_location(root: &geometry::RootGeometry) -> geometry::Location {
    geometry::Location { device: root.allocation.identity.device, inode: root.allocation.identity.inode,
        mount_id: root.mount_id }
}
fn root_allocation(root: &RootObservation) -> RootAllocation {
    let p = &root.status.plan;
    RootAllocation { identity: lab_artifacts::RootIdentity { device: root.location.device, inode: root.location.inode },
        baseline_ceiling: p.baseline_ceiling, preparation_growth: p.preparation_growth,
        old_collection_growth: p.old_collection_growth, new_lifecycle_growth: p.new_lifecycle_growth }
}

// Parent-private pure decoder for fault tests and historical preparation data.
// It cannot construct Binding, FreshObservation or FixedCollectorObservation.
pub(super) fn inspect(profile: &geometry::Profile, selected: &CanonicalStoragePlanV1,
           r: &ObservedResponse, response_bytes: &[u8]) -> Result<(Observation, Attribution), LabError> {
    profile.bounds()?;
    selected.validate()?;
    need(response_bytes.len() <= MAX_ORIGINAL && record(r)? == response_bytes,
        "canonical acquisition response identity differs")?;
    need(((r.schema_version == 2 && r.profile == "fixed_tiny_preactivation_response_v2")
        || (r.schema_version == 3 && r.profile == "fixed_tiny_preactivation_response_v3")
        || (r.schema_version == 4 && r.profile == "fixed_tiny_preactivation_response_v4")
        || (r.schema_version == 5 && r.profile == "fixed_tiny_preactivation_response_v5")
        || (r.schema_version == 6 && r.profile == "fixed_tiny_preactivation_response_v6"))
        && r.findings.worker_service.is_some() == matches!(r.schema_version,4|5|6)
        && r.findings.host_resources.is_some() == matches!(r.schema_version,5|6)
        && r.findings.docker_endpoint.is_some() == (r.schema_version == 6)
        && r.generation == profile.generation && r.boot_id == profile.boot_id
        && selected.generation == profile.generation,
        "canonical acquisition generation or boot differs")?;
    need(r.findings.canonical_storage.status == FindingStatus::Matched
        && r.findings.canonical_storage.code == "held_canonical_storage_observed"
        && r.findings.canonical_storage.original_roles == ["canonical_storage"]
        && r.findings.coordinator_peer.status == FindingStatus::Matched
        && r.findings.coordinator_peer.code == "enrolled_main_process_observed"
        && r.findings.coordinator_peer.original_roles == ["coordinator_peer"],
        "canonical acquisition finding is unavailable or misattributed")?;
    let (native_raw, native) = original(r, "physical_journal")?;
    let (raw, canonical) = original(r, "canonical_storage")?;
    let expected_native=crate::tiny_host_observer::native_version(r.schema_version)?;
    let native_version=native["schema_version"]==expected_native
        &&native["profile"]==format!("fixed_tiny_storage_observation_v{}",expected_native);
    if native["schema_version"]==3 {super::physical_acquisition::validate_native_v3(&native_raw)?;}
    need(native_version
        && native["collector_configuration_sha256"] == r.collector_configuration_sha256
        && native.get("canonical_storage") == Some(&canonical),
        "canonical acquisition differs from native original")?;
    let c: CanonicalOriginal = serde_json::from_slice(&raw)
        .map_err(|_| LabError::Invalid("canonical acquisition fields differ".into()))?;
    need(c.status == FindingStatus::Matched && c.code == "held_canonical_storage_observed",
        "canonical acquisition original finding differs")?;
    let o = c.observation;
    let plan_sha256 = sagrada_lab::sha256(&record(selected)?);
    need(o.schema_version == 1 && o.profile == OBSERVATION_PROFILE
        && !o.physical_capacity_reserved && !o.operationally_qualified
        && o.unqualified == UNQUALIFIED && o.canonical_plan == *selected
        && o.canonical_plan_sha256 == plan_sha256, "canonical acquisition selected plan differs")?;
    let physical = profile.bounds()?;
    for (((actual, expected), role), bounds) in o.roots.iter().zip([
        &profile.artifacts, &profile.provider_private, &profile.legacy_private
    ]).zip(["artifacts", "provider_private", "legacy_private"]).zip(&physical.roots) {
        need(actual.role == role && same_location(&actual.location, root_location(expected))
            && root_allocation(actual) == expected.allocation
            && actual.status.maximum_journal_bytes <= bounds.journal_payload_bytes
            && actual.filesystem.allocation_unit_bytes == profile.primary.allocation_unit_bytes,
            "canonical acquisition root geometry differs")?;
    }
    need(o.roots[0].status.plan.allocation_identity_sha256 == plan_sha256
        && o.roots[1].status.plan.allocation_identity_sha256 == plan_sha256
        && o.roots[2].status.plan == selected.legacy_private.plan
        && root_allocation(&o.roots[0]) == selected.artifacts
        && root_allocation(&o.roots[1]) == selected.provider_private
        && o.roots[2].location.device == selected.legacy_private.identity.device
        && o.roots[2].location.inode == selected.legacy_private.identity.inode,
        "canonical acquisition held plan differs")?;
    let d = &o.database;
    lab_core::validate_digest(&d.profile_sha256)?;
    let limits = profile.database.profile.limits()?;
    need(d.profile == profile.database.profile && d.limits == limits
        && same_location(&d.database.location, profile.database.location)
        && d.filesystem.allocation_unit_bytes == profile.primary.allocation_unit_bytes
        && d.header_page_size == profile.database.profile.page_size
        && d.database.logical_file_bytes >= 100
        && d.database.logical_file_bytes <= limits.maximum_database_bytes
        && d.database.logical_file_bytes % d.header_page_size == 0
        && d.current_logical_page_count.is_none() && !d.connection_settings_verified,
        "canonical acquisition database geometry or measurement scope differs")?;
    for (sidecar, maximum) in [(&d.wal, limits.maximum_wal_bytes), (&d.shm, limits.maximum_shm_bytes)] {
        if let Some(file) = sidecar {
            need(file.location.device == profile.primary.root.device
                && file.location.mount_id == profile.primary.root.mount_id
                && file.location.inode != 0 && file.location.inode != d.database.location.inode
                && file.logical_file_bytes <= maximum, "canonical acquisition sidecar differs")?;
        }
    }
    if let (Some(wal), Some(shm)) = (&d.wal, &d.shm) {
        need(wal.location != shm.location, "canonical acquisition sidecars alias")?;
    }
    let (_, peer) = original(r, "coordinator_peer")?;
    let installed = &peer["installed_executable"];
    need(peer["profile"] == "current_coordinator_peer_v1"
        && installed["sha256"] == profile.installed_daemon_sha256
        && installed["path"] == format!("/opt/research-lab-rust/sha256-{}/labd", profile.installed_daemon_sha256)
        && installed["bytes"].as_u64().is_some_and(|n| n > 0 && n <= 128 * 1024 * 1024)
        && installed["inode"].as_u64().is_some_and(|n| n > 0)
        && peer["running_executable"]["status"] == "unavailable"
        && peer["running_executable"]["code"] == "live_executable_measurement_unavailable",
        "canonical acquisition installed runtime differs")?;
    let attribution = Attribution {
        schema_version: 1, profile: BINDING_PROFILE,
        geometry_sha256: sagrada_lab::sha256(&record(profile)?), canonical_plan_sha256: plan_sha256,
        collector_response_sha256: sagrada_lab::sha256(response_bytes),
        native_original_sha256: r.originals["physical_journal"].sha256.clone(),
        canonical_original_sha256: r.originals["canonical_storage"].sha256.clone(),
        coordinator_original_sha256: r.originals["coordinator_peer"].sha256.clone(),
        collector_configuration_sha256: r.collector_configuration_sha256.clone(),
        collector_release_sha256: r.collector_release_sha256.clone(),
        command_request_sha256: r.command_request_sha256.clone(), generation: r.generation.clone(), boot_id: r.boot_id.clone(),
        activation_sha256: r.activation_sha256.clone(), target_sha256: r.target_sha256.clone(),
        installed_daemon_sha256: profile.installed_daemon_sha256.clone(), database_profile_sha256: d.profile_sha256.clone(),
        physical_capacity_reserved: false, operationally_qualified: false,
        remaining_qualification: vec!["primary_filesystem_uuid_and_root", "worker_journal_join",
            "finite_provider_workspace", "authorized_operating_window", "complete_competing_writer_scope",
            "filesystem_reservation", "sqlite_connection_settings", "live_executable_image",
            "complete_operational_admission"],
    };
    Ok((o, attribution))
}

#[cfg(test)]
#[path = "canonical_acquisition_tests.rs"]
pub(crate) mod tests;
