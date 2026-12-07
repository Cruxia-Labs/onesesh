//! Final staged resource assembly from retained owned acquisitions. No caller
//! numbers, measured-namespace substitutes or independent JSON proof constructor.
use super::*;
use lab_core::existing_host::staged::{self,ResourceProofV1,LifecycleBoundsV1};

impl ResourceClosureAssembly {
    /// Returns proof metadata AND the unchanged owned guards. The caller must
    /// retain this owner through final transactional permission/fund/start checks
    /// and send. This method itself commits nothing and grants no execution.
    pub(crate) fn finalize_staged(self,selected:&SelectedStagedPolicy,store:&Store,verifier:&FixedOperationalVerifier)->Result<(ResourceProofV1,Self),LabError>{
        selected.recheck(store)?;selected.check_acquisition(&self.owned)?;self.check_current(verifier)?;
        need(self.paired.is_some(),"protected paired target missing")?;
        let scope=self.scope.as_ref().ok_or_else(||invalid("selected finite scope missing"))?;scope.require_policy(selected)?;
        let worker=self.fields.installed_worker_contract.as_ref().ok_or_else(||invalid("installed worker enforcement missing"))?;
        let engine=self.fields.supervised_engine_contract.as_ref().ok_or_else(||invalid("supervised engine relation missing"))?;
        let engine_volume=scope.engine_volume.clone().ok_or_else(||invalid("protected engine allowance and fresh volume acquisition missing"))?;
        let memory=scope.memory_capacity.clone().ok_or_else(||invalid("selected /run capacity and same-acquisition MemAvailable missing"))?;
        let physical=self.fields.volume_evidence.as_ref().ok_or_else(||invalid("owned primary and journal volume assessment missing"))?;
        let engine_location=scope.engine_location.as_ref().ok_or_else(||invalid("typed engine location missing"))?;
        engine_location.distinct_from(&physical.primary)?;engine_location.distinct_from(&physical.journal)?;
        let assessment=self.owned.preparation_report().physical_acquisition.as_ref().ok_or_else(||invalid("owned physical acquisition missing"))?;
        let bounds=&assessment.assessment.bounds;
        let window=self.owned.selected_binding();
        let paired=self.paired.as_ref().ok_or_else(||invalid("protected paired target missing"))?;
        need(paired.sender_configuration_sha256()==selected.policy.window_policy.sender_config_sha256,"selected sender differs from retained paired custody")?;
        let installed=worker.staged_contract(paired.sender_configuration_sha256())?;
        let volume_hash=volume_digest(physical)?;
        let engine_hash=engine.stable_boundary_digest()?;
        let package_bytes=plan_stable_resource_package(&StableResourceDescriptor {
            generation:&physical.generation,boot_id:&physical.boot_id,worker:&installed,
            engine_boundary_sha256:&engine_hash,scope_sha256:&scope.facts.scope_source_sha256,
            engine_volume_sha256:&engine_volume.volume_identity_sha256,runtime_volume_sha256:&memory.runtime_volume_identity_sha256,
            physical_volume_sha256:&volume_hash,publication_guard_sha256:&self.fields.publication_guard_identity_sha256,window,
        })?;
        let package_sha=sagrada_lab::sha256(&package_bytes);
        need(package_sha==selected.policy.window_policy.resource_evidence_sha256,"selected staged resource package differs from actual installed descriptors")?;
        let retained=store.private_archives.read(&package_sha).map_err(storage)?;
        need(retained==package_bytes,"selected staged resource package is not retained")?;
        let lifecycle=lifecycle(physical,bounds,window,&installed)?;
        let proof=ResourceProofV1{schema_version:2,profile:staged::MEMORY_PROOF_PROFILE.into(),host_identity_sha256:scope.facts.host_identity_sha256.clone(),
            allocated_volume_sha256:volume_hash,publication_guard_identity_sha256:self.fields.publication_guard_identity_sha256.clone(),original_evidence_sha256:package_sha,
            installed_worker:installed,engine_volume,memory_capacity:Some(memory),supervised_engine_boundary_sha256:engine_hash,
            finite_scope_source_sha256:scope.facts.scope_source_sha256.clone(),selected_authority_provenance_sha256:scope.facts.selected_authority_provenance_sha256.clone(),
            retention_backup_closure_sha256:scope.facts.retention_backup_closure_sha256.clone(),
            lifecycle,
            measured_free_bytes:physical.available_primary.bytes,minimum_headroom_bytes:bounds.primary_safety_slack.bytes,observed_at_unix_seconds:physical.observed_at_unix_seconds};
        proof.validate_shape()?;
        need(selected.policy.resource_profile==proof.profile,"selected staged profile differs")?;
        selected.recheck(store)?;self.check_current(verifier)?;
        Ok((proof,self))
    }
}
fn decompose(b:&physical_capacity::Bounds)->Result<(physical_capacity::Space,physical_capacity::Space),LabError>{
    let mut retained=physical_capacity::Space{bytes:0,inodes:0};
    for r in &b.roots {retained.bytes=retained.bytes.checked_add(r.total.bytes).ok_or_else(||invalid("retention byte overflow"))?;retained.inodes=retained.inodes.checked_add(r.total.inodes).ok_or_else(||invalid("retention inode overflow"))?;}
    // Full three protected-root envelopes include baseline/recovery retention;
    // they are not measured incremental writes or extra free-space credits.
    let bytes=b.conservative_primary_headroom.bytes.checked_sub(retained.bytes).and_then(|n|n.checked_sub(b.primary_safety_slack.bytes)).ok_or_else(||invalid("primary byte envelopes overlap"))?;
    let inodes=b.conservative_primary_headroom.inodes.checked_sub(retained.inodes).and_then(|n|n.checked_sub(b.primary_safety_slack.inodes)).ok_or_else(||invalid("primary inode envelopes overlap"))?;
    Ok((physical_capacity::Space{bytes,inodes},retained))
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test]
 fn primary_envelopes_are_nonoverlapping_and_underflow_refuses(){
  use physical_capacity::{Space,RootBounds,Bounds};
  let z=Space{bytes:0,inodes:0};let retained=Space{bytes:10,inodes:2};
  let r=RootBounds{baseline:retained,ordinary:z,old_observation:z,new_lifecycle:z,journal_payload_bytes:0,journal_and_root:z,total:retained};
  let mut b=Bounds{roots:[r.clone(),r.clone(),r],database:z,wal:z,shm:z,provider_workspaces:z,worker_backing:z,other_baseline:z,primary_metadata:z,primary_safety_slack:Space{bytes:5,inodes:1},competing_writer_growth:z,conservative_primary_headroom:Space{bytes:100,inodes:20},conservative_journal_headroom:Space{bytes:8,inodes:2}};
  let (growth,retention)=decompose(&b).unwrap();assert_eq!(growth.bytes+retention.bytes+b.primary_safety_slack.bytes,100);assert_eq!(growth.inodes+retention.inodes+b.primary_safety_slack.inodes,20);
  assert_eq!(retention.bytes,30);b.conservative_primary_headroom.bytes=34;assert!(decompose(&b).is_err());
 }
}

fn volume_digest(physical:&AllocatedVolumeEvidence)->Result<String,LabError>{
    plan_physical_volume_identity(&physical.generation,&physical.boot_id,&physical.geometry_sha256,&physical.primary,&physical.journal)
}
/// Stable identity planning only. No filesystem observation or owned proof is created.
pub(crate) fn plan_physical_volume_identity(generation:&str,boot_id:&str,geometry_sha256:&str,primary:&physical_capacity::Volume,journal:&physical_capacity::Volume)->Result<String,LabError>{
    lab_core::validate_digest(geometry_sha256)?;
    #[derive(Serialize)]struct Volume<'a>{schema_version:u32,profile:&'static str,generation:&'a str,boot_id:&'a str,geometry_sha256:&'a str,primary:&'a physical_capacity::Volume,journal:&'a physical_capacity::Volume}
    let volume=Volume{schema_version:1,profile:"staged_owned_volume_identity_v1",generation,boot_id,geometry_sha256,primary,journal};
    Ok(sagrada_lab::sha256(&record(&volume)?))
}

fn lifecycle(physical:&AllocatedVolumeEvidence,bounds:&physical_capacity::Bounds,window:&core::operating_window::Binding,installed:&staged::InstalledWorkerContractV1)->Result<LifecycleBoundsV1,LabError>{
 let (primary_growth,retention)=decompose(bounds)?;
 #[derive(Serialize)]struct Mechanism<'a>{schema_version:u32,profile:&'static str,geometry_sha256:&'a str,bounds:&'a physical_capacity::Bounds,window:&'a core::operating_window::Binding,worker_contract_sha256:&'a str}
 let mechanism=Mechanism{schema_version:1,profile:"staged_existing_physical_envelopes_v1",geometry_sha256:&physical.geometry_sha256,bounds,window,worker_contract_sha256:&installed.create_inspect_start_contract_sha256};
 let mechanism_sha=sagrada_lab::sha256(&record(&mechanism)?);

 Ok(LifecycleBoundsV1{maximum_new_worker_starts:window.maximum_new_worker_starts,
 primary_volume_growth_bytes:primary_growth.bytes,primary_volume_growth_inodes:primary_growth.inodes,
 journal_growth_bytes:bounds.conservative_journal_headroom.bytes,journal_growth_inodes:bounds.conservative_journal_headroom.inodes,
 retained_collection_bytes:retention.bytes,retained_collection_inodes:retention.inodes,mechanism_sources_sha256:mechanism_sha})
}
pub(super) fn verify_retained_physical(response:&ObservedResponse,client:&crate::tiny_host_observer::ClientEnrollment,proof:&ResourceProofV1,raw:&[u8],policy:&staged::PolicyEnvelopeV5)->Result<(),LabError>{
 let report=super::super::storage_v3::validate_storage_preparation_original(raw)?;
 let v=lab_core::decode_record_json(raw)?;let original=&v["storage_preparation_v4"]["storage_preparation_v3"];
 let publication=original["captured_roots"]["legacy_private"].as_str().ok_or_else(||invalid("retained publication identity missing"))?;
 need(proof.publication_guard_identity_sha256==publication&&original["staged_policy"]==serde_json::to_value(policy).map_err(storage)?,"retained publication or policy differs")?;
 let fields=derive_fields(&report,response,publication.into())?;
 let physical=fields.volume_evidence.as_ref().ok_or_else(||invalid("retained positive physical assessment absent"))?;
 let engine=scope::retained_engine_location(response,client)?;engine.distinct_from(&physical.primary)?;engine.distinct_from(&physical.journal)?;
 let bounds=&report.physical_acquisition.as_ref().ok_or_else(||invalid("retained physical inputs absent"))?.assessment.bounds;
 let window=policy.window_policy.operating_window.as_ref().ok_or_else(||invalid("retained window missing"))?;
 need(proof.allocated_volume_sha256==volume_digest(physical)?&&proof.lifecycle==lifecycle(physical,bounds,window,&proof.installed_worker)?
  &&proof.measured_free_bytes==physical.available_primary.bytes&&proof.minimum_headroom_bytes==bounds.primary_safety_slack.bytes
  &&proof.observed_at_unix_seconds==physical.observed_at_unix_seconds,"retained physical arithmetic differs from proof")
}

/// Declared stable inputs for an artifact proposal. Constructing this value or
/// serializing it establishes no observation, permission, custody or resource
/// proof. The finalizer independently fills it from its retained owned evidence.
pub(crate) struct StableResourceDescriptor<'a> {
    pub generation:&'a str,pub boot_id:&'a str,pub worker:&'a staged::InstalledWorkerContractV1,
    pub engine_boundary_sha256:&'a str,pub scope_sha256:&'a str,
    pub engine_volume_sha256:&'a str,pub runtime_volume_sha256:&'a str,
    pub physical_volume_sha256:&'a str,pub publication_guard_sha256:&'a str,
    pub window:&'a core::operating_window::Binding,
}
/// One byte codec shared by planning and final acceptance. No policy digest,
/// changing free-space measurement or timestamp enters this descriptor.
pub(crate) fn plan_stable_resource_package(d:&StableResourceDescriptor<'_>)->Result<Vec<u8>,LabError>{
    d.window.validate()?;
    need(d.generation==d.window.generation&&!d.boot_id.is_empty(),"planned resource identity differs")?;
    for h in [d.engine_boundary_sha256,d.scope_sha256,d.engine_volume_sha256,d.runtime_volume_sha256,
        d.physical_volume_sha256,d.publication_guard_sha256] {lab_core::validate_digest(h)?;}
    #[derive(Serialize)]struct Package<'a>{schema_version:u32,profile:&'static str,generation:&'a str,boot_id:&'a str,
        worker:&'a staged::InstalledWorkerContractV1,engine_boundary_sha256:&'a str,scope_sha256:&'a str,
        engine_volume_sha256:&'a str,runtime_volume_sha256:&'a str,physical_volume_sha256:&'a str,
        publication_guard_sha256:&'a str,window:&'a core::operating_window::Binding}
    record(&Package{schema_version:1,profile:"staged_supervised_resource_package_v1",generation:d.generation,boot_id:d.boot_id,
        worker:d.worker,engine_boundary_sha256:d.engine_boundary_sha256,scope_sha256:d.scope_sha256,
        engine_volume_sha256:d.engine_volume_sha256,runtime_volume_sha256:d.runtime_volume_sha256,
        physical_volume_sha256:d.physical_volume_sha256,publication_guard_sha256:d.publication_guard_sha256,window:d.window})
}

#[cfg(test)]
mod planning_tests {
 use super::*;
 #[test]
 fn planned_descriptor_preserves_existing_bytes_and_has_no_dynamic_measurements(){
  let h="a".repeat(64);
  let w=staged::InstalledWorkerContractV1{schema_version:1,profile:"installed_create_inspect_start_v1".into(),worker_release_sha256:h.clone(),sender_configuration_sha256:h.clone(),image_id:format!("sha256:{h}"),create_inspect_start_contract_sha256:h.clone(),maximum_memory_bytes:2147483648,maximum_scratch_bytes:83886080,maximum_pids:64};
  let window=core::operating_window::Binding{schema_version:1,profile:core::operating_window::PROFILE.into(),generation:"generated".into(),window_id:"window".into(),manifest_sha256:h.clone(),maximum_new_worker_starts:4,valid_from_unix_seconds:10,valid_until_unix_seconds:100};
  let d=StableResourceDescriptor{generation:"generated",boot_id:"generated-boot",worker:&w,engine_boundary_sha256:&h,scope_sha256:&h,engine_volume_sha256:&h,runtime_volume_sha256:&h,physical_volume_sha256:&h,publication_guard_sha256:&h,window:&window};
  let raw=plan_stable_resource_package(&d).unwrap();
  let expected=record(&serde_json::json!({"schema_version":1,"profile":"staged_supervised_resource_package_v1","generation":"generated","boot_id":"generated-boot","worker":w,"engine_boundary_sha256":h,"scope_sha256":h,"engine_volume_sha256":h,"runtime_volume_sha256":h,"physical_volume_sha256":h,"publication_guard_sha256":h,"window":window})).unwrap();
  assert_eq!(raw,expected);
  let mut changed=d;changed.generation="other";assert!(plan_stable_resource_package(&changed).is_err());
  changed.generation="generated";changed.scope_sha256="not-a-digest";assert!(plan_stable_resource_package(&changed).is_err());
 }
}
