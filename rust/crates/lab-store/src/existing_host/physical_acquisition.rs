//! Compose actual collector evidence with the caller's guarded SQLite checks.
//! Missing physical identities remain missing; selected geometry is never used
//! as a substitute measurement. This is not a resource proof or reservation.
use super::{canonical_acquisition as canonical, physical_capacity as geometry};
use crate::{database_capacity, held_self_image::SelfImageFact, Store,
    tiny_host_observer::{ClientEnrollment, FindingStatus, FreshObservation, ObservedResponse}};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn need(ok:bool, why:&str)->Result<(),LabError>{if ok {Ok(())}else{Err(LabError::Invalid(why.into()))}}
fn record(value:&impl Serialize)->Result<Vec<u8>,LabError>{
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(crate::storage)?)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DatabaseRecord {
    generation:String, head:String, canonical_plan_sha256:String,
    observed_at_unix_seconds:u64, pid:u32, uid:u32, gid:u32,
    status:database_capacity::Status,
}
/// Created only from the actual Store connection/guard, never deserialized.
#[derive(Clone)]
pub(super) struct DatabaseCapture {data:DatabaseRecord, deadline:Instant}
impl DatabaseCapture {
    pub(super) fn current(&self)->Result<(),LabError>{
        need(Instant::now()<self.deadline,"physical database capture expired")
    }
    pub(super) fn deadline(&self)->Instant{self.deadline}
    /// Timestamp from this actual Store capture, not from replayed Inputs.
    pub(super) fn observed_at_unix_seconds(&self)->u64 {self.data.observed_at_unix_seconds}
}
pub(super) fn capture(store:&Store)->Result<DatabaseCapture,LabError>{
    let anchor=Instant::now();let info=store.info()?;
    let canonical=store.canonical_storage_status()?;
    let status=store.database_capacity_status()?.ok_or_else(||LabError::Invalid(
        "physical inspection requires the installed database guard".into()))?;
    let observed=SystemTime::now().duration_since(UNIX_EPOCH).map_err(crate::storage)?.as_secs();
    Ok(DatabaseCapture {data:DatabaseRecord {generation:info.generation,head:info.head,
        canonical_plan_sha256:canonical.plan_sha256,observed_at_unix_seconds:observed,
        pid:std::process::id(),uid:unsafe{libc::geteuid()},gid:unsafe{libc::getegid()},status},
        deadline:anchor+Duration::from_secs(30)})
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inputs {
    schema_version:u32,profile:String,
    before:DatabaseRecord,after:DatabaseRecord,
    #[serde(skip_serializing_if="Option::is_none")]
    workspace:Option<WorkspaceRecords>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceRecords {
    before:crate::provider_workspace::ObservedSelection,
    after:crate::provider_workspace::ObservedSelection,
}
pub(super) struct WorkspaceCapture {
    guard:crate::provider_workspace::Capacity,
    before:crate::provider_workspace::ObservedSelection,
}
pub(super) fn capture_workspace(guard:&crate::provider_workspace::Capacity,profile:&geometry::Profile)
    ->Result<WorkspaceCapture,LabError> {
    let before=guard.observe_selection()?;workspace_selection(profile,&before)?;
    Ok(WorkspaceCapture {guard:guard.clone(),before})
}
fn workspace_selection(profile:&geometry::Profile,observed:&crate::provider_workspace::ObservedSelection)->Result<(),LabError> {
    let s=&observed.status;
    let mapped=match (&observed.namespace,s.schema_version,s.profile.as_str()) {
        (None,1,"provider_workspace_capacity_status_v1")=>false,
        (Some(m),2,"provider_workspace_capacity_status_v2")=>{m.verify(profile)?;true},
        _=>return Err(LabError::Invalid("workspace namespace version differs".into())),
    };
    let _=mapped;
    need(true
        &&s.geometry_sha256==sagrada_lab::sha256(&record(profile)?)&&s.generation==profile.generation
        &&s.root==profile.provider_workspaces.root&&s.slot_journal==profile.provider_workspaces.slot_journal
        &&s.maximum_attempts==profile.provider_workspaces.maximum_attempts&&s.retained_slots<=s.maximum_attempts
        &&observed.adapter_release_sha256==profile.provider_workspaces.adapter_release_sha256
        &&observed.installed_daemon_sha256==profile.installed_daemon_sha256
        &&!s.execution_authority&&!s.physical_capacity_reserved,"physical workspace guard selection differs")
}
impl WorkspaceCapture {
    pub(super) fn is_current(&self)->bool {
        self.guard.observe_selection().is_ok_and(|current|current==self.before)
    }
    pub(super) fn check(&self,profile:&geometry::Profile)->Result<(),LabError> {
        let current=self.guard.observe_selection()?;workspace_selection(profile,&current)?;
        need(current==self.before,"physical workspace guard changed during acquisition")
    }
}
#[derive(Debug, Serialize)]
pub struct JournalJoin {
    pub backing:geometry::Location,
    pub backing_bytes:u64,
    pub initialized_extent_map_sha256:String,
    pub journal_root:geometry::Location,
    pub loop_number:u32,
    pub loop_flags:u32,
    pub available_primary:geometry::Space,
    pub available_journal:geometry::Space,
}
#[derive(Debug, Serialize)]
#[serde(rename_all="snake_case")]
pub enum Headroom {Unavailable, ObservedEnvelopeFits, Insufficient}
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version:u32,
    pub profile:&'static str,
    pub collector_response_sha256:String,
    pub native_original_sha256:String,
    pub database_profile_sha256:String,
    pub database_before_sha256:String,
    pub database_after_sha256:String,
    pub database_provenance:&'static str,
    pub journal:Option<JournalJoin>,
    pub provider_workspace:Option<crate::provider_workspace::CapacityStatus>,
    pub volumes:Option<VolumeJoin>,
    pub measurement:Option<geometry::Measurement>,
    pub assessment:geometry::Assessment,
    pub operating_window_inspection:Option<WindowAttribution>,
    pub primary_headroom:Headroom,
    pub journal_headroom:Headroom,
    pub missing_measurements:Vec<&'static str>,
    pub full_physical_measurement:bool,
    pub physical_capacity_reserved:bool,
    pub operationally_qualified:bool,
}
#[derive(Debug,Serialize)]
pub struct WindowAttribution {
    pub original_sha256:String,
    pub manifest_sha256:String,
    pub window_status:String,
    pub unknown_scope:Vec<String>,
    pub source_semantics_verified:bool,
    pub operating_permission_granted:bool,
}
#[derive(Debug,Serialize)]
pub struct VolumeJoin {
    pub primary:geometry::Volume,
    pub journal:geometry::Volume,
    pub available_primary:geometry::Space,
    pub available_journal:geometry::Space,
}

pub(super) fn live(profile:&geometry::Profile, plan:&crate::canonical_storage::CanonicalStoragePlanV1,
    source:&FreshObservation,client:&ClientEnrollment,image:&SelfImageFact,before:&DatabaseCapture,after:&DatabaseCapture,
    workspace:Option<&WorkspaceCapture>)
    ->Result<(Inputs,Report),LabError>{
    before.current()?;after.current()?;need(source.is_fresh(),"physical collector observation expired")?;
    let workspace=workspace.map(|w| {
        w.check(profile)?;
        Ok::<_,LabError>(WorkspaceRecords {before:w.before.clone(),after:w.guard.observe_selection()?})
    }).transpose()?;
    let mapped=workspace.as_ref().is_some_and(|w|w.before.namespace.is_some());
    let inputs=Inputs {schema_version:if mapped{2}else{1},profile:if mapped{"rust_store_physical_acquisition_inputs_v2"}else{"rust_store_physical_acquisition_inputs_v1"}.into(),
        before:before.data.clone(),after:after.data.clone(),workspace};
    let report=historical(profile,plan,source.response(),source.original_bytes(),client,image,&inputs)?;
    before.current()?;need(source.is_fresh(),"physical collector observation expired during join")?;
    Ok((inputs,report))
}

/// Historical consistency only. This returns data, not DatabaseCapture or live provenance.
pub(super) fn historical(profile:&geometry::Profile,plan:&crate::canonical_storage::CanonicalStoragePlanV1,
    response:&ObservedResponse,response_bytes:&[u8],client:&ClientEnrollment,image:&SelfImageFact,inputs:&Inputs)
    ->Result<Report,LabError>{
    let mapped=inputs.workspace.as_ref().is_some_and(|w|w.before.namespace.is_some());
    need((!mapped&&inputs.schema_version==1&&inputs.profile=="rust_store_physical_acquisition_inputs_v1")
        ||(mapped&&inputs.schema_version==2&&inputs.profile=="rust_store_physical_acquisition_inputs_v2"),
        "physical acquisition input version differs")?;
    let (canonical,attribution)=canonical::inspect(profile,plan,response,response_bytes)?;
    crate::held_self_image::join_peer(image,&profile.installed_daemon_sha256,&profile.boot_id,response)?;
    let b=&inputs.before;let a=&inputs.after;
    need(b.head==a.head&&b.generation==a.generation&&b.canonical_plan_sha256==a.canonical_plan_sha256
        &&a.canonical_plan_sha256==attribution.canonical_plan_sha256&&b.status==a.status
        &&b.observed_at_unix_seconds<=a.observed_at_unix_seconds
        &&a.observed_at_unix_seconds-b.observed_at_unix_seconds<=30,
        "physical Store selection changed or capture interval expired")?;
    for sample in [b,a] {
        let s=&sample.status;let p=&profile.database.profile;
        need(sample.generation==profile.generation&&sample.pid==image.pid&&sample.uid==image.uid&&sample.gid==image.gid
            &&s.profile_sha256==canonical.database.profile_sha256&&s.authority_generation==profile.generation
            &&s.installed_head==p.expected_head&&s.page_size==p.page_size
            &&s.ordinary_max_pages==p.ordinary_max_pages&&s.hard_max_pages==p.hard_max_pages
            &&s.limits==p.limits()?&&s.page_count<=s.hard_max_pages
            &&s.wal_bytes<=s.limits.maximum_wal_bytes&&s.shm_bytes<=s.limits.maximum_shm_bytes
            &&!s.physical_capacity_reserved,"physical database caller/guard join differs")?;
    }
    let raw = native_original(response)?;
    let (journal,volumes)=journal(profile,response,&raw)?;
    let bounds=profile.bounds()?;
    let mut primary=geometry::Space {bytes:canonical.database.filesystem.available_bytes,
        inodes:canonical.database.filesystem.available_inodes};
    for root in &canonical.roots {primary.bytes=primary.bytes.min(root.filesystem.available_bytes);
        primary.inodes=primary.inodes.min(root.filesystem.available_inodes);}
    if let Some(j)=&journal {primary.bytes=primary.bytes.min(j.available_primary.bytes);
        primary.inodes=primary.inodes.min(j.available_primary.inodes);}
    if let Some(v)=&volumes {primary.bytes=primary.bytes.min(v.available_primary.bytes);
        primary.inodes=primary.inodes.min(v.available_primary.inodes);}
    let fits=|maximum:geometry::Space,available:geometry::Space|
        if maximum.bytes<=available.bytes&&maximum.inodes<=available.inodes {Headroom::ObservedEnvelopeFits}else{Headroom::Insufficient};
    let journal_available=journal.as_ref().map(|j| {
        let mut available=j.available_journal;
        if let Some(v)=&volumes {available.bytes=available.bytes.min(v.available_journal.bytes);
            available.inodes=available.inodes.min(v.available_journal.inodes);}
        available
    });
    let journal_headroom=journal_available.map_or(Headroom::Unavailable,|available|
        fits(bounds.conservative_journal_headroom,available));
    let workspace=inputs.workspace.as_ref().map(|w| {
        workspace_selection(profile,&w.before)?;workspace_selection(profile,&w.after)?;
        need(w.before==w.after,"physical workspace observation changed")?;
        Ok::<_,LabError>(w.after.status.clone())
    }).transpose()?;
    let mut missing=vec!["authorized_operating_window","complete_competing_writer_and_backup_scope"];
    if volumes.is_none(){missing.extend(["primary_filesystem_uuid_and_root","journal_filesystem_uuid_and_allocation_unit"]);}
    if workspace.is_none(){missing.push("held_provider_workspace_capacity");}
    if journal.is_none(){missing.push("worker_journal_acquisition");}
    // Every measurement field comes from an original or held Rust guard. The
    // separately selected geometry is used only for comparison above/below.
    let measurement=match (&journal,&volumes,&inputs.workspace,journal_available) {
        (Some(j),Some(v),Some(w),Some(available_journal))=> {
            let location=|l:&canonical::Location|geometry::Location {device:l.device,inode:l.inode,mount_id:l.mount_id};
            let allocation=|root:&canonical::RootObservation|crate::canonical_storage::RootAllocation {
                identity:lab_artifacts::RootIdentity {device:root.location.device,inode:root.location.inode},
                baseline_ceiling:root.status.plan.baseline_ceiling,preparation_growth:root.status.plan.preparation_growth,
                old_collection_growth:root.status.plan.old_collection_growth,new_lifecycle_growth:root.status.plan.new_lifecycle_growth};
            Some(geometry::Measurement {generation:a.generation.clone(),installed_daemon_sha256:image.sha256.clone(),
                boot_id:image.boot_id.clone(),observed_at_unix_seconds:a.observed_at_unix_seconds,
                primary:v.primary.clone(),database:location(&canonical.database.database.location),
                database_profile:canonical.database.profile.clone(),
                artifact_roots:std::array::from_fn(|i|location(&canonical.roots[i].location)),
                artifact_allocations:std::array::from_fn(|i|allocation(&canonical.roots[i])),
                provider_workspace_root:w.after.status.root,provider_slot_journal:w.after.status.slot_journal,
                provider_adapter_release_sha256:w.after.adapter_release_sha256.clone(),worker_backing:j.backing,
                worker_backing_bytes:j.backing_bytes,initialized_extent_map_sha256:j.initialized_extent_map_sha256.clone(),
                journal:v.journal.clone(),loop_number:j.loop_number,loop_flags:j.loop_flags,
                available_primary:primary,available_journal})
        },_=>None,
    };
    let assessment=geometry::compare(profile,measurement.as_ref())?;
    let complete=measurement.is_some();
    let window=window(profile,response,client,b.observed_at_unix_seconds,a.observed_at_unix_seconds)?;
    Ok(Report {schema_version:if mapped{2}else{1},profile:if mapped{"attributed_physical_acquisition_v2"}else{"attributed_physical_acquisition_v1"},
        collector_response_sha256:attribution.collector_response_sha256,native_original_sha256:sagrada_lab::sha256(&raw),
        database_profile_sha256:a.status.profile_sha256.clone(),database_before_sha256:sagrada_lab::sha256(&record(b)?),
        database_after_sha256:sagrada_lab::sha256(&record(a)?),database_provenance:"rust_store_guard_status_before_after",
        primary_headroom:fits(bounds.conservative_primary_headroom,primary),journal_headroom,journal,
        provider_workspace:workspace,volumes,measurement,assessment,operating_window_inspection:window,missing_measurements:missing,
        full_physical_measurement:complete,physical_capacity_reserved:false,operationally_qualified:false})
}
fn window(profile:&geometry::Profile,response:&ObservedResponse,client:&ClientEnrollment,before:u64,after:u64)->Result<Option<WindowAttribution>,LabError>{
    let finding=&response.findings.operating_window;
    let Some(original)=response.originals.get("operating_window_inspection") else {
        need(finding.status!=FindingStatus::Matched&&finding.original_roles.is_empty(),"window finding lacks its original")?;
        return Ok(None);
    };
    need(matches!(response.schema_version,3|4|5|6)&&finding.status==FindingStatus::Matched&&finding.code=="installed_window_inspected"
        &&finding.original_roles==["operating_window_inspection"]&&original.bytes>0&&original.bytes<=32768
        &&original.body_base64.len()<=65536,"window original role or bound differs")?;
    let raw=STANDARD.decode(&original.body_base64).map_err(crate::storage)?;
    need(raw.len() as u64==original.bytes&&sagrada_lab::sha256(&raw)==original.sha256&&STANDARD.encode(&raw)==original.body_base64,
        "window original identity differs")?;
    need(response.schema_version==client.schema_version
        &&response.collector_configuration_sha256==client.collector_configuration_sha256,
        "physical window retained client identity differs")?;
    let inspected=crate::tiny_host_observer::window_inspection_bytes(response,client)?;
    let observed=super::operating_window_inspection::inspect(&inspected,&response.generation,&response.boot_id)?;
    need(observed.binding.geometry_sha256==sagrada_lab::sha256(&record(profile)?)
        &&observed.binding.installed_daemon_sha256==profile.installed_daemon_sha256
        &&observed.binding.boot_id==profile.boot_id
        &&before<=observed.observed_at_unix_seconds&&observed.observed_at_unix_seconds<=after,
        "window inspection selection or capture interval differs")?;
    Ok(Some(WindowAttribution {original_sha256:original.sha256.clone(),manifest_sha256:observed.manifest_sha256,
        window_status:observed.window_status,unknown_scope:observed.unknown_scope,
        source_semantics_verified:false,operating_permission_granted:false}))
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Native {schema_version:u32,profile:String,collector_configuration_sha256:String,
    status:FindingStatus,code:String,first:Option<super::ext4_backing::JournalMeasurement>,last:Option<super::ext4_backing::JournalMeasurement>,
    canonical_storage:serde_json::Value,
    #[serde(skip_serializing_if="Option::is_none")]
    physical_volumes:Option<NativeVolumes>}
#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct NativeVolumes {status:FindingStatus,code:String,
    first:Option<super::ext4_backing::VolumePairObservation>,last:Option<super::ext4_backing::VolumePairObservation>}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
fn native(raw:&[u8])->Result<Native,LabError> {
    let value=lab_core::decode_record_json(raw)?;
    let native:Native=serde_json::from_value(value).map_err(crate::storage)?;
    need(record(&native)?==raw&&((native.schema_version==2&&native.profile=="fixed_tiny_storage_observation_v2"&&native.physical_volumes.is_none())
        ||(native.schema_version==3&&native.profile=="fixed_tiny_storage_observation_v3"&&native.physical_volumes.is_some())),
        "physical native original version differs")?;
    if let Some(v)=&native.physical_volumes {
        need(match v.status {
            FindingStatus::Matched=>v.code=="held_ext4_volumes_observed"&&v.first.is_some()&&v.last.is_some(),
            FindingStatus::Unavailable=>v.code=="physical_volume_observation_unavailable"&&v.first.is_none()&&v.last.is_none(),
            FindingStatus::Mismatch=>v.code=="physical_volume_observer_refused"&&v.first.is_none()&&v.last.is_none(),
        },"physical native volume finding differs")?;
    }
    Ok(native)
}
fn native_original(response: &ObservedResponse) -> Result<Vec<u8>, LabError> {
    let original=response.originals.get("physical_journal")
        .ok_or_else(||LabError::Invalid("physical native original absent".into()))?;
    need(original.bytes>0&&original.bytes<=131072&&original.body_base64.len()<=262144,
        "physical native original exceeds bound")?;
    let raw=STANDARD.decode(&original.body_base64).map_err(crate::storage)?;
    need(raw.len() as u64==original.bytes&&sagrada_lab::sha256(&raw)==original.sha256
        &&STANDARD.encode(&raw)==original.body_base64,"physical native original identity differs")?;
    Ok(raw)
}

pub(super) fn check_policy_volume_headroom(
    profile: &geometry::Profile,
    response: &ObservedResponse,
) -> Result<(), LabError> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        need(profile.generation == response.generation && profile.boot_id == response.boot_id,
            "policy disk evidence belongs to another host generation")?;
        let raw = native_original(response)?;
        validate_native_v3(&raw)?;
        let (_, volumes) = journal(profile, response, &raw)?;
        let volumes = volumes.ok_or_else(|| LabError::Invalid("policy held volume evidence missing".into()))?;
        let bounds = profile.bounds()?;
        require_volume_headroom(&bounds, volumes.available_primary, volumes.available_journal)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (profile, response);
        Err(LabError::Invalid("native volume acquisition requires Linux x86_64".into()))
    }
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
fn require_volume_headroom(
    bounds: &geometry::Bounds,
    primary: geometry::Space,
    journal: geometry::Space,
) -> Result<(), LabError> {
    let p = bounds.conservative_primary_headroom;
    let j = bounds.conservative_journal_headroom;
    need(primary.bytes >= p.bytes && primary.inodes >= p.inodes
        && journal.bytes >= j.bytes && journal.inodes >= j.inodes,
        "policy primary or worker journal headroom is insufficient")
}

/// Strict wire validation only. This cannot construct a fresh observation.
pub(crate) fn validate_native_v3(raw:&[u8])->Result<(),LabError> {
    #[cfg(all(target_os="linux",target_arch="x86_64"))]
    {let native=native(raw)?;need(native.schema_version==3,"physical native version differs")}
    #[cfg(not(all(target_os="linux",target_arch="x86_64")))]
    {let _=raw;Err(LabError::Invalid("native volume acquisition requires Linux x86_64".into()))}
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
fn journal(profile:&geometry::Profile,response:&ObservedResponse,raw:&[u8])->Result<(Option<JournalJoin>,Option<VolumeJoin>),LabError>{
    let native=native(raw)?;
    need(native.collector_configuration_sha256==response.collector_configuration_sha256
        &&native.status==response.findings.physical_journal.status&&native.code==response.findings.physical_journal.code,
        "physical native finding attribution differs")?;
    if native.status!=FindingStatus::Matched {
        need(native.first.is_none()&&native.last.is_none()
            &&matches!(native.code.as_str(),"physical_observer_unavailable"|"physical_observer_refused"),
            "physical unavailable finding carries measurements")?;
        need(native.physical_volumes.as_ref().is_none_or(|v|v.status!=FindingStatus::Matched),
            "physical volumes have no held journal source")?;
        return Ok((None,None));
    }
    need(native.code=="held_journal_observed","physical native match code differs")?;
    let first=native.first.ok_or_else(||LabError::Invalid("physical first sample absent".into()))?;
    let last=native.last.ok_or_else(||LabError::Invalid("physical last sample absent".into()))?;
    need(first.backing.allocation==last.backing.allocation&&first.journal==last.journal,
        "physical held journal changed during observation")?;
    let selected=&profile.worker_journal;
    for sample in [&first,&last] {
        let b=&sample.backing.allocation;let j=&sample.journal;
        lab_core::validate_digest(&b.extent_map_sha256)?;
        need(geometry::Location {device:b.device,inode:b.inode,mount_id:b.mount_id}==selected.backing
            &&b.bytes==selected.backing_bytes&&b.block_size==profile.primary.allocation_unit_bytes
            &&b.extents>0&&b.extent_map_sha256==selected.initialized_extent_map_sha256
            &&geometry::Location {device:j.device,inode:j.root_inode,mount_id:j.mount_id}==selected.volume.root
            &&j.loop_number==selected.loop_number&&j.loop_flags==selected.loop_flags&&j.loop_bytes==selected.backing_bytes
            &&j.loop_size_limit==0&&sample.journal_filesystem_bytes>0
            &&sample.journal_filesystem_bytes<=j.loop_bytes&&sample.available_journal_bytes<=sample.journal_filesystem_bytes,
            "physical acquired backing or loop selection differs")?;
    }
    let volumes=if let Some(v)=native.physical_volumes.filter(|v|v.status==FindingStatus::Matched) {
        let a=v.first.unwrap();let b=v.last.unwrap();
        need(a.primary.volume==b.primary.volume&&a.journal.volume==b.journal.volume
            &&a.primary.filesystem_bytes==b.primary.filesystem_bytes&&a.journal.filesystem_bytes==b.journal.filesystem_bytes,
            "physical held volume identity changed")?;
        for sample in [&a,&b] {
            need(sample.primary.volume==profile.primary&&sample.journal.volume==profile.worker_journal.volume
                &&sample.primary.filesystem_bytes>0&&sample.journal.filesystem_bytes==first.journal_filesystem_bytes
                &&sample.journal.filesystem_bytes==last.journal_filesystem_bytes
                &&sample.primary.available.bytes<=sample.primary.filesystem_bytes
                &&sample.journal.available.bytes<=sample.journal.filesystem_bytes,
                "physical acquired volume selection differs")?;
        }
        let minimum=|a:geometry::Space,b:geometry::Space|geometry::Space {bytes:a.bytes.min(b.bytes),inodes:a.inodes.min(b.inodes)};
        Some(VolumeJoin {primary:a.primary.volume,journal:a.journal.volume,
            available_primary:minimum(a.primary.available,b.primary.available),available_journal:minimum(a.journal.available,b.journal.available)})
    }else{None};
    Ok((Some(JournalJoin {backing:geometry::Location {device:first.backing.allocation.device,
        inode:first.backing.allocation.inode,mount_id:first.backing.allocation.mount_id},backing_bytes:first.backing.allocation.bytes,
        initialized_extent_map_sha256:first.backing.allocation.extent_map_sha256,
        journal_root:geometry::Location {device:first.journal.device,inode:first.journal.root_inode,mount_id:first.journal.mount_id},
        loop_number:first.journal.loop_number,loop_flags:first.journal.loop_flags,
        available_primary:geometry::Space {bytes:first.backing.available_filesystem_bytes.min(last.backing.available_filesystem_bytes),
            inodes:first.backing.available_filesystem_inodes.min(last.backing.available_filesystem_inodes)},
        available_journal:geometry::Space {bytes:first.available_journal_bytes.min(last.available_journal_bytes),
            inodes:first.available_journal_inodes.min(last.available_journal_inodes)}}),volumes))
}
#[cfg(not(all(target_os="linux",target_arch="x86_64")))]
fn journal(_: &geometry::Profile,_:&ObservedResponse,_:&[u8])->Result<(Option<JournalJoin>,Option<VolumeJoin>),LabError>{
    Err(LabError::Invalid("physical journal acquisition requires Linux x86_64".into()))
}

#[cfg(test)]
#[path="physical_acquisition_tests.rs"]
mod tests;
