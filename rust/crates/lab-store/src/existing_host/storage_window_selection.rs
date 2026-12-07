//! Own the original acquisition guards while selecting an exact window.
//! This is not the missing private authorization/runtime closure or a proof.
use super::*;
use super::super::qualified_window_selection::{self,ExpectedWindowSelection,SelectedWindowBinding,SuppliedCaptureInterval};
use crate::tiny_host_observer::FindingStatus;
use base64::{engine::general_purpose::STANDARD,Engine};
use std::time::{Duration,Instant,SystemTime,UNIX_EPOCH};

pub(crate) struct OwnedWindowSelection {
    prepared: PreparedStorageAcquisitionV3,
    selected: SelectedWindowBinding,
    // Fixed once. Wallclock rollback cannot renew this cap.
    window_deadline: Instant,
}
impl OwnedWindowSelection {
    /// Guard reads only. No reacquisition, clock renewal, permit or mutation.
    pub(crate) fn check_current(&self)->Result<(),LabError> {
        need(Instant::now()<self.window_deadline,"owned window monotonic deadline expired")?;
        need(self.prepared.image.is_some()&&self.prepared.physical_capture_interval.is_some()
            &&self.prepared.physical_deadline.is_some()&&self.prepared.physical_before.is_none()
            &&self.prepared.is_fresh(),"owned window acquisition guards are absent or expired")?;
        need(self.prepared.is_fresh(),"owned window guards expired during currentness check")?;
        // Both clocks are sampled after all potentially expensive guard reads.
        // Instant follows the wallclock sample, so crossing the immutable cap
        // during that sample also refuses. No guard reads occur afterward.
        let wall=SystemTime::now().duration_since(UNIX_EPOCH).map_err(storage)?;
        check_window_time(self.selected.selected_binding(),self.selected.observed_at_unix_seconds(),
            wall,Instant::now(),self.window_deadline)
    }
    pub(in crate::existing_host) fn acquired_response(&self)->&ObservedResponse {self.prepared.source.response()}
    pub(in crate::existing_host) fn preparation_report(&self)->&StoragePreparationReportV3 {self.prepared.report()}
    /// Exact resource operation retained by the owned producer, distinct from
    /// the activation command that selected its target. No caller hash input.
    pub(in crate::existing_host) fn acquired_command(&self)->Result<Envelope,LabError> {
        let original:PreparationOriginalV5=parse(self.prepared.original_bytes())?;
        let v3=original.storage_preparation_v4.storage_preparation_v3;
        need(v3.generation==self.prepared.source.response().generation
            &&request_hash(&v3.command)?==self.prepared.source.response().command_request_sha256,
            "owned resource command attribution differs")?;
        Ok(v3.command)
    }
    pub(in crate::existing_host) fn acquired_scope_selection(&self)->Result<lab_core::existing_host::staged::scope::ScopeSelectionV1,LabError> {
        let original:PreparationOriginalV5=parse(self.prepared.original_bytes())?;
        scope_selection(&original.storage_preparation_v4.storage_preparation_v3)
    }
    pub(in crate::existing_host) fn retained_observation(&self)->Result<(Vec<u8>,Vec<u8>,Instant),LabError>{
        self.check_current()?;
        let original:PreparationOriginalV5=parse(self.prepared.original_bytes())?;
        let v3=&original.storage_preparation_v4.storage_preparation_v3;
        let response=record(self.prepared.source.response())?;
        need(response==v3.collector_response_json.as_bytes(),"owned retained observation differs")?;
        let client=v3.collector_client_json.as_bytes().to_vec();
        self.check_current()?;Ok((response,client,self.window_deadline))
    }
    pub(in crate::existing_host) fn acquired_publication_guard(&self)->Result<String,LabError> {
        let original:PreparationOriginalV5=parse(self.prepared.original_bytes())?;
        Ok(original.storage_preparation_v4.storage_preparation_v3.captured_roots.legacy_private)
    }
    pub(crate) fn selected_binding(&self)->&core::operating_window::Binding {self.selected.selected_binding()}
    pub(crate) fn original_bytes(&self)->&[u8] {self.prepared.original_bytes()}
    pub(crate) fn observed_unknown_scope(&self)->&[String] {self.selected.observed_unknown_scope()}
    /// Fresh ownership is now held, but none of these remaining obligations is
    /// satisfied by either metadata selection or a live collector observation.
    pub(crate) fn remaining_closure(&self)->&'static[&'static str] {
        &["qualified_private_authorization_and_dispositions",
          "joined_worker_runtime_access_and_resource_closure",
          "current_store_permission_funding_and_counter_commit"]
    }
}
/// Pure timing arithmetic only; never creates acquisition custody. Anchor is
/// sampled BEFORE wallclock in the production caller. Full subsecond precision
/// avoids rounding the remaining validity up by almost a second.
fn fixed_window_deadline(anchor:Instant,wall:Duration,original:Instant,until:u64)->Result<Instant,LabError> {
    let remaining=Duration::from_secs(until).checked_sub(wall)
        .filter(|v|!v.is_zero()).ok_or_else(||invalid("owned window already expired"))?;
    let candidate=anchor.checked_add(remaining).ok_or_else(||invalid("owned window deadline overflow"))?;
    Ok(original.min(candidate))
}
fn check_window_time(binding:&core::operating_window::Binding,observed:u64,
    wall:Duration,now:Instant,deadline:Instant)->Result<(),LabError> {
    need(now<deadline&&wall>=Duration::from_secs(binding.valid_from_unix_seconds)
        &&wall<Duration::from_secs(binding.valid_until_unix_seconds)
        &&wall>=Duration::from_secs(observed),"owned window interval is no longer current")
}

fn original(response:&ObservedResponse,role:&str)->Result<Vec<u8>,LabError> {
    let value=response.originals.get(role).ok_or_else(||invalid("owned window required original is missing"))?;
    need(value.bytes>0&&value.bytes<=32768&&value.body_base64.len()<=43692,"owned window original exceeds bound")?;
    let bytes=STANDARD.decode(&value.body_base64).map_err(storage)?;
    need(bytes.len()as u64==value.bytes&&sagrada_lab::sha256(&bytes)==value.sha256
        &&STANDARD.encode(&bytes)==value.body_base64,"owned window original identity differs")?;
    Ok(bytes)
}
/// Pure comparison helper. It cannot construct the owned wrapper; its fact and
fn scope_selection(v3:&PreparationOriginal)->Result<lab_core::existing_host::staged::scope::ScopeSelectionV1,LabError> {
    let client:serde_json::Value=lab_core::decode_record_json(v3.collector_client_json.as_bytes())?;
    let selection:lab_core::existing_host::staged::scope::ScopeSelectionV1=serde_json::from_value(
        client.get("supervised_scope_selection").cloned().ok_or_else(||invalid("protected scope selection missing"))?).map_err(storage)?;
    selection.validate()?;Ok(selection)
}
/// interval arguments are metadata here, not authenticated guards on their own.
fn select_inputs(response:&ObservedResponse,v3:&PreparationOriginal,image:&SelfImageFact,
    interval:&OwnedCaptureInterval,expected:ExpectedWindowSelection)->Result<SelectedWindowBinding,LabError> {
    need(matches!(response.schema_version,5|6)&&response.generation==expected.binding.generation
        &&response.boot_id==expected.boot_id&&v3.generation==response.generation
        &&v3.collector_response_json.as_bytes()==record(response)?
        &&expected.geometry_sha256==sagrada_lab::sha256(&record(&v3.configuration.geometry)?)
        &&expected.installed_daemon_sha256==v3.configuration.geometry.installed_daemon_sha256
        &&image.sha256==expected.installed_daemon_sha256&&image.boot_id==expected.boot_id,
        "owned window daemon, geometry or response selection differs")?;
    crate::held_self_image::join_peer(image,&expected.installed_daemon_sha256,&expected.boot_id,response)?;
    let package=&response.findings.service_package;
    need(package.status==FindingStatus::Matched&&package.code=="protected_package_observed"
        &&package.original_roles==["worker_manifest","worker_files"],"owned window protected worker package is unavailable")?;
    let raw=original(response,"worker_manifest")?;
    let manifest:serde_json::Value=lab_core::decode_record_json(&raw)?;
    need(record(&manifest)?==raw,"owned worker manifest is not canonical")?;
    let exe=manifest["supervisor_executable"].as_str().ok_or_else(||invalid("owned worker release path missing"))?;
    need(manifest["image_id"]==expected.worker_image_id
        &&exe==format!("/opt/onesesh-tiny-host-v2/{}/supervisor.pyz",expected.worker_release_sha256)
        &&manifest["files"][exe]["sha256"]==expected.worker_release_sha256,
        "owned window worker release or configured image differs")?;
    let f=&response.findings.operating_window;
    need(f.status==FindingStatus::Matched&&f.code=="installed_window_inspected"
        &&f.original_roles==["operating_window_inspection"],"owned window inspection is unavailable")?;
    let client:crate::tiny_host_observer::ClientEnrollment=parse(v3.collector_client_json.as_bytes())?;
    let raw=crate::tiny_host_observer::window_inspection_bytes(response,&client)?;
    let inspection=super::super::operating_window_inspection::inspect(&raw,&response.generation,&response.boot_id)?;
    qualified_window_selection::select_window_binding(inspection,expected,SuppliedCaptureInterval {
        before_unix_seconds:interval.before_unix_seconds,after_unix_seconds:interval.after_unix_seconds,
    })
}
impl PreparedStorageAcquisitionV3 {
    /// Derive metadata exclusively from protected installed selection and this
    /// already validated observation; no caller expected-worker strings.
    pub(crate) fn select_staged_owned_window(self,selected:&super::super::resource_closure::SelectedStagedPolicy,
        installed:&InstalledCollectorConfigurationV3)->Result<OwnedWindowSelection,LabError>{
        installed.recheck()?;need(self.is_fresh(),"staged acquisition expired")?;
        let retained:PreparationOriginalV5=parse(self.original_bytes())?;
        let v3=&retained.storage_preparation_v4.storage_preparation_v3;
        let configuration=installed.configuration();
        need(record(&v3.configuration)?==record(configuration)?&&v3.policy_sha256==selected.policy_hash()
            &&v3.staged_policy.as_ref()==Some(selected.policy()),"staged installed selection differs from retained acquisition")?;
        let response=self.source.response();
        let manifest=lab_core::decode_record_json(&original(response,"worker_manifest")?)?;
        let executable=manifest["supervisor_executable"].as_str().ok_or_else(||invalid("protected worker executable absent"))?;
        let release=executable.strip_prefix("/opt/onesesh-tiny-host-v2/").and_then(|s|s.strip_suffix("/supervisor.pyz"))
            .ok_or_else(||invalid("protected worker executable selection differs"))?;
        lab_core::validate_digest(release)?;
        need(manifest["files"][executable]["sha256"]==release&&manifest["image_id"]==crate::tiny_release::MIXED_IMAGE,
            "protected worker package/image selection differs")?;
        let expected=ExpectedWindowSelection{binding:selected.policy().window_policy.operating_window.clone().ok_or_else(||invalid("staged selected window missing"))?,
            boot_id:configuration.geometry.boot_id.clone(),geometry_sha256:sagrada_lab::sha256(&record(&configuration.geometry)?),
            installed_daemon_sha256:configuration.geometry.installed_daemon_sha256.clone(),worker_release_sha256:release.into(),worker_image_id:crate::tiny_release::MIXED_IMAGE.into()};
        let owned=self.select_owned_window(expected)?;installed.recheck()?;owned.check_current()?;Ok(owned)
    }

    /// Consume already finalized live physical preparation. No caller original,
    /// supplied clock, replayed Inputs, or arbitrary FreshObservation is accepted.
    pub(in crate::existing_host) fn select_owned_window(self,expected:ExpectedWindowSelection)->Result<OwnedWindowSelection,LabError> {
        need(self.is_fresh(),"owned window preparation expired before selection")?;
        let interval=self.physical_capture_interval.as_ref()
            .ok_or_else(||invalid("owned window requires actual finalized Store capture interval"))?;
        need(self.physical_before.is_none()&&self.physical_deadline.is_some(),"owned window physical finalization is incomplete")?;
        let image=self.image.as_ref().ok_or_else(||invalid("owned window requires held caller image"))?;
        image.check()?;
        let original:PreparationOriginalV5=parse(&self.original)?;
        need(original.schema_version==5&&original.profile=="existing_host_storage_preparation_original_v5",
            "owned window requires physical preparation wrapper5")?;
        let v3=&original.storage_preparation_v4.storage_preparation_v3;
        let selected=select_inputs(self.source.response(),v3,image.fact(),interval,expected)?;
        need(self.is_fresh(),"owned window preparation expired during selection")?;
        // Keep the original physical capture bound, also still checked by the
        // owned preparation. Never derive or renew it from serialized Inputs.
        let original_deadline=self.physical_deadline
            .ok_or_else(||invalid("owned window original deadline missing"))?;
        let anchor=Instant::now();
        let wall=SystemTime::now().duration_since(UNIX_EPOCH).map_err(storage)?;
        let window_deadline=fixed_window_deadline(anchor,wall,original_deadline,
            selected.selected_binding().valid_until_unix_seconds)?;
        let owned=OwnedWindowSelection {prepared:self,selected,window_deadline};
        owned.check_current()?;
        Ok(owned)
    }
}
#[cfg(test)]
#[path="storage_window_selection_tests.rs"]
pub(super) mod tests;
