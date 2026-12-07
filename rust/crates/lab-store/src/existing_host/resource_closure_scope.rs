//! Safe declaration projection from the SAME authenticated owned acquisition.
//! Private source bodies are never read by the daemon or accepted as arguments.
use super::*;
use serde_json::Value;
use base64::{engine::general_purpose::STANDARD,Engine};
use lab_core::existing_host::staged::scope as codec;
#[derive(Debug,Serialize)]
pub(crate) struct FiniteScopeFacts {
    schema_version:u32,profile:&'static str,
    pub(super) scope_source_sha256:String,
    pub(super) selected_authority_provenance_sha256:String,
    pub(super) retention_backup_closure_sha256:String,
    pub(super) host_identity_sha256:String,
    source_projection:Value,
}
/// No deserialization/clone or public constructor. Custody stays in parent.
pub(super) struct HeldSupervisedScope {pub(super) facts:FiniteScopeFacts,policy_sha256:String,
    pub(super) engine_volume:Option<lab_core::existing_host::staged::EngineVolumeBoundsV1>,
    pub(super) memory_capacity:Option<lab_core::existing_host::staged::MemoryCapacityV1>,
    pub(super) engine_location:Option<EngineLocation>}
impl HeldSupervisedScope {
    pub(super) fn acquire(owned:&OwnedWindowSelection,selected:&SelectedStagedPolicy)->Result<Self,LabError> {
        owned.check_current()?;selected.check_acquisition(owned)?;
        let response=owned.acquired_response();
        let original=response.originals.get("operating_window_inspection").ok_or_else(||invalid("scoped window original missing"))?;
        let raw=STANDARD.decode(&original.body_base64).map_err(storage)?;
        need(raw.len()as u64==original.bytes&&sagrada_lab::sha256(&raw)==original.sha256&&raw.len()<=32768,"scope original identity differs")?;
        let wrapper=lab_core::decode_record_json(&raw)?;
        let selection=owned.acquired_scope_selection()?;
        let projection=codec::verify_safe_projection(&wrapper,&selection)?;
        let report=projection.report();let d=&selected.policy.window_policy;
        need(report["declared_scope_complete"]==true&&report["unknown_dispositions"].as_array().is_some_and(Vec::is_empty),"finite operating scope has unresolved dispositions")?;
        need(selection.authority_reference.sha256==d.standing_authority_sha256,
            "scope declaration does not match current selected standing authority")?;
        // This digest records actual retained policy/current-binding selection;
        // declaration matching is not elevated to cryptographic owner proof.
        #[derive(Serialize)] struct Provenance<'a> {schema_version:u32,profile:&'static str,policy_sha256:&'a str,
            activation:&'a lab_core::Entity,activation_selection:&'a lab_core::Entity,source_inventory:&'a lab_accounting::legacy_exposure::SourceInventory,
            selected_authority:&'a codec::SourceReference,decision_reference:&'a Value}
        let provenance=Provenance {schema_version:1,profile:"store_selected_supervised_scope_authority_v1",policy_sha256:&selected.policy_sha256,
            activation:&selected.bindings.activation,activation_selection:&selected.bindings.activation_current,source_inventory:&selected.source,selected_authority:&selection.authority_reference,decision_reference:&report["decision_reference"]};
        #[derive(Serialize)]struct Host<'a>{schema_version:u32,profile:&'static str,host_id:&'a Value,boot_id:&'a str,generation:&'a str,scope_source:&'a str}
        let host=Host{schema_version:1,profile:"owned_supervised_host_selection_v1",host_id:&report["host_id"],boot_id:&response.boot_id,generation:&response.generation,scope_source:&selection.scope_reference.sha256};
        #[derive(Serialize)]struct Retention<'a>{schema_version:u32,profile:&'static str,scope_source:&'a str,backups:&'a Value,writers:&'a Value,retention_owner:&'a Value,retention_reference:&'a Value}
        let retention=Retention{schema_version:1,profile:"selected_finite_scope_retention_declarations_v1",scope_source:&selection.scope_reference.sha256,
            backups:&report["backup_dispositions"],writers:&report["writer_dispositions"],retention_owner:&report["retention_owner_id"],retention_reference:&report["retention_reference"]};
        let facts=FiniteScopeFacts {schema_version:1,profile:"owned_finite_supervised_scope_facts_v1",scope_source_sha256:selection.scope_reference.sha256.clone(),
            selected_authority_provenance_sha256:sagrada_lab::sha256(&record(&provenance)?),retention_backup_closure_sha256:sagrada_lab::sha256(&record(&retention)?),
            host_identity_sha256:sagrada_lab::sha256(&record(&host)?),source_projection:report.clone()};
        let engine_volume=projection.engine_allowance().map(|e|engine_volume(e,&selection,&response.boot_id,&response.generation)).transpose()?;
        let memory_capacity=projection.engine_allowance().filter(|e|e["schema_version"]==2)
            .map(|e|memory_capacity(e,&selection,response)).transpose()?;
        let engine_location=projection.engine_allowance().map(|e|EngineLocation::from_checked(&e["expected_volume"])).transpose()?;
        owned.check_current()?;
        Ok(Self {facts,policy_sha256:selected.policy_sha256.clone(),engine_volume,memory_capacity,engine_location})
    }
    pub(super) fn require_policy(&self,selected:&SelectedStagedPolicy)->Result<(),LabError>{need(self.policy_sha256==selected.policy_sha256,"attached scope belongs to different policy")}
}

/// Only called with the independently checked projection owned above. Raw caller
/// JSON cannot construct HeldSupervisedScope or attach this component.
fn engine_volume(e:&Value,selection:&codec::ScopeSelectionV1,boot:&str,generation:&str)->Result<lab_core::existing_host::staged::EngineVolumeBoundsV1,LabError>{
    #[derive(Serialize)]struct Identity<'a>{schema_version:u32,profile:&'static str,generation:&'a str,boot_id:&'a str,
        source_reference:&'a codec::SourceReference,volume:&'a Value,host_id:&'a Value}
    let source=selection.engine_allowance_reference.as_ref().ok_or_else(||invalid("selected engine allowance absent"))?;
    let identity=Identity{schema_version:1,profile:"owned_engine_volume_selection_v1",generation,boot_id:boot,source_reference:source,volume:&e["expected_volume"],host_id:&e["host_id"]};
    let n=|k:&str|e[k].as_u64().ok_or_else(||invalid("validated engine integer absent"));
    let rows=e["fixed_path_observations"].as_array().ok_or_else(||invalid("validated engine observations absent"))?;
    let minimum=|key:&str|rows.iter().map(|r|r[key].as_u64().ok_or_else(||invalid("engine measurement absent"))).collect::<Result<Vec<_>,_>>()?.into_iter().min().ok_or_else(||invalid("engine observations empty"));
    Ok(lab_core::existing_host::staged::EngineVolumeBoundsV1{volume_identity_sha256:sagrada_lab::sha256(&record(&identity)?),
        measured_free_bytes:minimum("free_bytes")?,measured_free_inodes:minimum("free_inodes")?,
        maximum_growth_bytes:n("maximum_growth_bytes")?,maximum_growth_inodes:n("maximum_growth_inodes")?,
        minimum_headroom_bytes:n("minimum_headroom_bytes")?,minimum_headroom_inodes:n("minimum_headroom_inodes")?})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(target_os="linux",target_arch="x86_64"))]
    #[test]
    fn retained_measured_components_reject_raw_or_proof_mutations(){
        let f:Value=serde_json::from_str(include_str!("../../tests/fixtures/collector6/owned_components.json")).unwrap();
        let mut response:ObservedResponse=serde_json::from_value(f["response"].clone()).unwrap();
        let client:crate::tiny_host_observer::ClientEnrollment=serde_json::from_value(f["client"].clone()).unwrap();
        let selection=client.supervised_scope_selection.as_ref().unwrap();
        let raw=STANDARD.decode(&response.originals["operating_window_inspection"].body_base64).unwrap();let wrapper=lab_core::decode_record_json(&raw).unwrap();
        let checked=codec::verify_safe_projection(&wrapper,selection).unwrap();let e=checked.engine_allowance().unwrap();
        let worker=super::super::worker::derive(&response).unwrap();let engine=super::super::engine::derive(&response,&worker).unwrap();
        let h="a".repeat(64);
        let proof:lab_core::existing_host::staged::ResourceProofV1=serde_json::from_value(serde_json::json!({
            "schema_version":2,"profile":lab_core::existing_host::staged::MEMORY_PROOF_PROFILE,
            "host_identity_sha256":h,"allocated_volume_sha256":h,"publication_guard_identity_sha256":h,"original_evidence_sha256":h,
            "installed_worker":worker.staged_contract(&h).unwrap(),"engine_volume":engine_volume(e,selection,&response.boot_id,&response.generation).unwrap(),
            "memory_capacity":memory_capacity(e,selection,&response).unwrap(),"supervised_engine_boundary_sha256":engine.stable_boundary_digest().unwrap(),
            "finite_scope_source_sha256":selection.scope_reference.sha256,"selected_authority_provenance_sha256":h,"retention_backup_closure_sha256":h,
            "lifecycle":{"maximum_new_worker_starts":1,"primary_volume_growth_bytes":1,"primary_volume_growth_inodes":1,"journal_growth_bytes":1,"journal_growth_inodes":1,"retained_collection_bytes":1,"retained_collection_inodes":1,"mechanism_sources_sha256":h},
            "measured_free_bytes":100,"minimum_headroom_bytes":1,"observed_at_unix_seconds":1})).unwrap();
        // Scope is measured/installed component consistency only: placeholders
        // cannot pass final physical or Store provenance admission.
        super::super::verify_retained_measured_components(&response,&client,&proof,&h).unwrap();
        assert!(super::super::verify_retained_measured_components(&response,&client,&proof,&"b".repeat(64)).is_err());
        let mut bad=proof.clone();bad.memory_capacity.as_mut().unwrap().minimum_mem_available_bytes+=1;
        assert!(super::super::verify_retained_measured_components(&response,&client,&bad,&h).is_err());
        let mut bad=proof.clone();bad.engine_volume.measured_free_bytes+=1;
        assert!(super::super::verify_retained_measured_components(&response,&client,&bad,&h).is_err());
        let original=response.originals.get_mut("host_resources_inspection").unwrap();let mut body=lab_core::decode_record_json(&STANDARD.decode(&original.body_base64).unwrap()).unwrap();
        body["host_last"]["memory"]["MemAvailable"]=serde_json::json!(1);
        let raw=record(&body).unwrap();original.bytes=raw.len()as u64;original.sha256=sagrada_lab::sha256(&raw);original.body_base64=STANDARD.encode(raw);
        assert!(super::super::verify_retained_measured_components(&response,&client,&proof,&h).is_err());
    }
    #[test]
    fn engine_must_be_distinct_from_both_primary_and_journal(){
        let engine=EngineLocation{mount_id:28,device_major:259,device_minor:2};
        let make=|device,mount_id|physical_capacity::Volume{root:physical_capacity::Location{device,mount_id,inode:2},filesystem_uuid:"00000000-0000-4000-8000-000000000001".into(),allocation_unit_bytes:4096};
        let primary=make(66305,57);let journal=make(1799,66);
        engine.distinct_from(&primary).unwrap();engine.distinct_from(&journal).unwrap();
        assert!(engine.distinct_from(&make(66306,57)).is_err());
        assert!(engine.distinct_from(&make(66306,66)).is_err());
        assert!(engine.distinct_from(&make(66305,28)).is_err());
    }
    #[test]
    fn runtime_memory_uses_both_owned_samples_and_no_swap_credit(){
        let f:Value=serde_json::from_str(include_str!("../../tests/fixtures/collector6/engine_memory_scoped.json")).unwrap();
        let mut response:ObservedResponse=serde_json::from_value(f["response"].clone()).unwrap();
        let client:crate::tiny_host_observer::ClientEnrollment=serde_json::from_value(f["client"].clone()).unwrap();
        let selection=client.supervised_scope_selection.unwrap();
        let raw=STANDARD.decode(&response.originals["operating_window_inspection"].body_base64).unwrap();
        let wrapper=lab_core::decode_record_json(&raw).unwrap();let checked=codec::verify_safe_projection(&wrapper,&selection).unwrap();
        let e=checked.engine_allowance().unwrap();
        let original=response.originals.get_mut("host_resources_inspection").unwrap();
        let raw=STANDARD.decode(&original.body_base64).unwrap();let mut resources=lab_core::decode_record_json(&raw).unwrap();
        resources["host_first"]["memory"]["MemAvailable"]=serde_json::json!(10u64<<30);
        resources["host_last"]["memory"]["MemAvailable"]=serde_json::json!(8u64<<30);
        let raw=record(&resources).unwrap();original.bytes=raw.len() as u64;original.sha256=sagrada_lab::sha256(&raw);original.body_base64=STANDARD.encode(raw);
        let m=memory_capacity(e,&selection,&response).unwrap();assert_eq!(m.minimum_mem_available_bytes,8u64<<30);assert_eq!(m.swap_credit_bytes,0);
        let original=response.originals.get_mut("host_resources_inspection").unwrap();resources["host_last"]["memory"]["MemAvailable"]=serde_json::json!(1);resources["host_last"]["memory"]["SwapFree"]=serde_json::json!(100u64<<30);
        let raw=record(&resources).unwrap();original.bytes=raw.len() as u64;original.sha256=sagrada_lab::sha256(&raw);original.body_base64=STANDARD.encode(raw);
        assert!(memory_capacity(e,&selection,&response).is_err());
    }
    #[test]
    fn engine_volume_identity_is_stable_while_free_measurement_is_fresh() {
        let fixture:Value=serde_json::from_str(include_str!("../../../lab-core/src/existing_host/staged/engine_scope_fixture.json")).unwrap();
        let selection:codec::ScopeSelectionV1=serde_json::from_value(fixture["selection"].clone()).unwrap();
        let checked=codec::verify_safe_projection(&fixture["wrapper"],&selection).unwrap();
        let e=checked.engine_allowance().unwrap();
        let first=engine_volume(e,&selection,"boot","generation").unwrap();
        let mut later=e.clone();
        for row in later["fixed_path_observations"].as_array_mut().unwrap(){row["free_bytes"]=serde_json::json!(90000);}
        later["observed_at_unix_seconds"]=serde_json::json!(42);
        let second=engine_volume(&later,&selection,"boot","generation").unwrap();
        assert_eq!(first.volume_identity_sha256,second.volume_identity_sha256);
        assert_ne!(first.measured_free_bytes,second.measured_free_bytes);
        assert_ne!(first.volume_identity_sha256,engine_volume(e,&selection,"different-boot","generation").unwrap().volume_identity_sha256);
    }
}

pub(super) fn observed_minimum_memory(response: &ObservedResponse) -> Result<u64, LabError> {
    let original=response.originals.get("host_resources_inspection").ok_or_else(||invalid("same-acquisition host memory missing"))?;
    let raw=STANDARD.decode(&original.body_base64).map_err(storage)?;
    need(raw.len()as u64==original.bytes&&sagrada_lab::sha256(&raw)==original.sha256,"host resource identity differs")?;
    let resources=lab_core::decode_record_json(&raw)?;
    for phase in ["host_first","host_last"]{need(resources[phase]["boot_id"]==response.boot_id,"memory boot differs")?;}
    let a=resources["host_first"]["memory"]["MemAvailable"].as_u64().ok_or_else(||invalid("before MemAvailable missing"))?;
    let b=resources["host_last"]["memory"]["MemAvailable"].as_u64().ok_or_else(||invalid("after MemAvailable missing"))?;
    Ok(a.min(b))
}

fn memory_capacity(e:&Value,selection:&codec::ScopeSelectionV1,response:&ObservedResponse)->Result<lab_core::existing_host::staged::MemoryCapacityV1,LabError>{
    let run=&e["runtime_journal"];
    #[derive(Serialize)]struct Identity<'a>{schema_version:u32,profile:&'static str,generation:&'a str,boot_id:&'a str,
        source_reference:&'a codec::SourceReference,runtime:&'a Value}
    let identity=Identity{schema_version:1,profile:"owned_runtime_memory_reserve_v1",generation:&response.generation,boot_id:&response.boot_id,
        source_reference:selection.engine_allowance_reference.as_ref().ok_or_else(||invalid("memory selected source missing"))?,runtime:run};
    let n=|k:&str|run[k].as_u64().ok_or_else(||invalid("validated runtime integer missing"));
    let m=lab_core::existing_host::staged::MemoryCapacityV1{runtime_volume_identity_sha256:sagrada_lab::sha256(&record(&identity)?),
        runtime_journal_capacity_bytes:n("capacity_bytes")?,runtime_journal_capacity_inodes:n("capacity_inodes")?,
        worker_memory_bytes:n("worker_memory_bytes")?,supervisor_memory_bytes:n("supervisor_memory_bytes")?,
        engineering_reserve_bytes:n("engineering_reserve_bytes")?,scratch_allowance_bytes:n("scratch_allowance_bytes")?,
        minimum_mem_available_bytes:observed_minimum_memory(response)?,swap_credit_bytes:n("swap_credit_bytes")?,engineering_reserve_is_hard_cap:false};
    need(run["engineering_reserve_is_hard_cap"]==false,"reserve is not hard cap")?;m.validate_shape()?;Ok(m)
}

/// Native collector reports Linux dev_t; decode that format explicitly even in
/// portable component tests rather than using the build host's dev_t layout.
pub(super) struct EngineLocation {pub(super) mount_id:u64,pub(super) device_major:u64,pub(super) device_minor:u64}
impl EngineLocation {
 fn from_checked(v:&Value)->Result<Self,LabError>{
  let n=|k:&str|v[k].as_u64().ok_or_else(||invalid("engine location missing"));
  Ok(Self{mount_id:n("mount_id")?,device_major:n("device_major")?,device_minor:n("device_minor")?})
 }
 pub(super) fn distinct_from(&self,v:&physical_capacity::Volume)->Result<(),LabError>{
  let d=v.root.device;let major=((d>>8)&0xfff)|((d>>32)&0xfffff000);let minor=(d&0xff)|((d>>12)&0xffffff00);
  need(self.mount_id!=v.root.mount_id&&(self.device_major!=major||self.device_minor!=minor),"engine volume aliases protected primary or journal volume")
 }
}

pub(super) fn verify_retained_components(response:&ObservedResponse,client:&crate::tiny_host_observer::ClientEnrollment,proof:&lab_core::existing_host::staged::ResourceProofV1)->Result<(),LabError>{
    crate::tiny_host_observer::verify_retained_v6(&record(response)?,client)?;
    let selection=client.supervised_scope_selection.as_ref().ok_or_else(||invalid("retained scope selection missing"))?;
    let original=response.originals.get("operating_window_inspection").ok_or_else(||invalid("retained window original missing"))?;
    let raw=STANDARD.decode(&original.body_base64).map_err(storage)?;
    let wrapper=lab_core::decode_record_json(&raw)?;
    let checked=codec::verify_safe_projection(&wrapper,selection)?;
    let e=checked.engine_allowance().ok_or_else(||invalid("retained engine allowance missing"))?;
    need(e["schema_version"]==2,"retained runtime memory evidence missing")?;
    let expected_engine=engine_volume(e,selection,&response.boot_id,&response.generation)?;
    let expected_memory=memory_capacity(e,selection,response)?;
    need(proof.engine_volume==expected_engine&&proof.memory_capacity.as_ref()==Some(&expected_memory)
        &&proof.finite_scope_source_sha256==selection.scope_reference.sha256,"retained resource measurements differ from proof")
}

pub(super) fn retained_engine_location(response:&ObservedResponse,client:&crate::tiny_host_observer::ClientEnrollment)->Result<EngineLocation,LabError>{
 let original=response.originals.get("operating_window_inspection").ok_or_else(||invalid("retained window absent"))?;
 let raw=STANDARD.decode(&original.body_base64).map_err(storage)?;let wrapper=lab_core::decode_record_json(&raw)?;
 let selection=client.supervised_scope_selection.as_ref().ok_or_else(||invalid("retained scope absent"))?;
 let checked=codec::verify_safe_projection(&wrapper,selection)?;
 EngineLocation::from_checked(&checked.engine_allowance().ok_or_else(||invalid("retained engine absent"))?["expected_volume"])
}

/// Pure descriptor proposal from retained evidence, never a HeldSupervisedScope.
pub(super) fn planning_hashes(response:&ObservedResponse,client:&crate::tiny_host_observer::ClientEnrollment)->Result<(String,String,String),LabError>{
 crate::tiny_host_observer::verify_retained_v6(&record(response)?,client)?;
 let selection=client.supervised_scope_selection.as_ref().ok_or_else(||invalid("planning scope missing"))?;
 let original=response.originals.get("operating_window_inspection").ok_or_else(||invalid("planning window missing"))?;
 let raw=STANDARD.decode(&original.body_base64).map_err(storage)?;
 let checked=codec::verify_safe_projection(&lab_core::decode_record_json(&raw)?,selection)?;
 let e=checked.engine_allowance().ok_or_else(||invalid("planning engine allowance missing"))?;
 need(e["schema_version"]==2,"planning memory capacity missing")?;
 Ok((selection.scope_reference.sha256.clone(),engine_volume(e,selection,&response.boot_id,&response.generation)?.volume_identity_sha256,
  memory_capacity(e,selection,response)?.runtime_volume_identity_sha256))
}
