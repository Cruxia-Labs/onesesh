//! Explicit succession preserves cumulative storage and window ownership.
use super::*;

fn same_contract(old: &PolicyEnvelopeV5, new: &PolicyEnvelopeV5) -> Result<(), LabError> {
    let mut normalized = new.clone();
    // Only the actual newly selected activation and fresh evidence package differ.
    normalized.window_policy.activation_id = old.window_policy.activation_id.clone();
    normalized.window_policy.activation_current_version = old.window_policy.activation_current_version;
    normalized.window_policy.resource_evidence_sha256 = old.window_policy.resource_evidence_sha256.clone();
    if normalized != *old { return Err(conflict("successor changes immutable window or resource contract")); }
    Ok(())
}

pub(super) fn validate(c:&Envelope, r:&impl StateReader, b:&old::EnrollmentBindings, next:&PolicyDataV5)->Result<u64,LabError>{
    let request:SuccessorRequest=payload(&c.payload)?;
    let pointer=b.policy_current.as_ref().ok_or_else(||conflict("successor predecessor missing"))?;
    let current:old::CurrentData=parse_stored(&pointer.data)?;
    if current.active || current.policy_sha256!=request.predecessor_policy_sha256 || current.handoff_id!=next.document.window_policy.handoff_id {
        return Err(conflict("successor requires exact revoked predecessor"));
    }
    let prior=required(r,&key(POLICY,&current.policy_sha256))?;
    require_precondition(c,&prior.key)?;
    let data:PolicyDataV5=parse_stored(&prior.data)?;
    if prior.version!=1 || data.policy_sha256!=current.policy_sha256 || exposure::digest(&data.document)?!=current.policy_sha256 {
        return Err(corrupt("successor predecessor identity differs"));
    }
    validate_policy(&data.document,&data.resource_proof)?;
    same_contract(&data.document,&next.document)?;
    let mut stable=next.resource_proof.clone();
    stable.original_evidence_sha256=data.resource_proof.original_evidence_sha256.clone();
    stable.observed_at_unix_seconds=data.resource_proof.observed_at_unix_seconds;
    stable.measured_free_bytes=data.resource_proof.measured_free_bytes;
    stable.engine_volume.measured_free_bytes=data.resource_proof.engine_volume.measured_free_bytes;
    stable.engine_volume.measured_free_inodes=data.resource_proof.engine_volume.measured_free_inodes;
    if let (Some(fresh),Some(old))=(&mut stable.memory_capacity,&data.resource_proof.memory_capacity){fresh.minimum_mem_available_bytes=old.minimum_mem_available_bytes;}
    if stable!=data.resource_proof { return Err(conflict("successor resource identity or bounds changed")); }

    if data.source!=next.source { return Err(conflict("successor source inventory differs")); }
    let storage=required(r,&key("existing_host_storage",&current.policy_sha256))?;
    require_precondition(c,&storage.key)?;
    let retained:old::StorageData=parse_stored(&storage.data)?;
    let limit=next.document.window_policy.storage_v2.as_ref().ok_or_else(||invalid("successor storage missing"))?.new_lifecycle_capacity_bytes;
    if retained.policy_sha256!=current.policy_sha256 || retained.reserved_retention_bytes>limit { return Err(corrupt("successor retained storage differs")); }
    let window=next.document.window_policy.operating_window.as_ref().ok_or_else(||invalid("successor window missing"))?;
    let attempts=old::operating_window::retained_successor_attempts(c,r,window,&next.enrollment_observation_v2.generation,next.resource_proof.observed_at_unix_seconds)?;
    // Consumed work must have an attributed terminal collection and settled ledger.
    // Revocation alone cannot turn an uncertain start into completed work.
    for id in attempts {
        let (row,a)=ex::attempt(r,&id)?;
        require_precondition(c,&row.key)?;
        let (row,e)=ex::execution(r,&a.execution_id)?;
        require_precondition(c,&row.key)?;
        if !matches!(a.status,ex::AttemptStatus::Completed|ex::AttemptStatus::Failed|ex::AttemptStatus::Refused)
            || a.collection_id.is_none() || e.hard_conflict || e.ledger.needs_reconciliation()
            || e.ledger.attempts().iter().any(|a|!a.settled()) {
            return Err(conflict("successor has unresolved consumed work"));
        }
    }
    // Dispatching work has not necessarily entered the window counter yet.
    // Require quiescent current capacities; inherited obligations remain unchanged
    // in the captured opening/budget and are not treated as newly completed work.
    for resource in [ex::ResourceClass::Cpu,ex::ResourceClass::Gpu,ex::ResourceClass::Investigator] {
        let k=key("resource_capacity",resource.as_str());
        require_precondition(c,&k)?;
        if let Some(row)=read(r,&k)? {
            let capacity:ex::CapacityData=parse_stored(&row.data)?;
            if capacity.resource_class!=resource {return Err(corrupt("successor capacity identity differs"));}
            if !capacity.active_attempt_ids.is_empty(){return Err(conflict("successor requires no active dispatches"));}
        }
    }
    // Queued old scopes remain bound to the revoked policy and cannot start under
    // its successor. Their reservations are carried, never refunded or rewritten.
    Ok(retained.reserved_retention_bytes)
}

#[cfg(test)]
mod tests {
 use super::*;
 fn policy()->PolicyEnvelopeV5 {
 let h="a".repeat(64);
        let d=serde_json::from_value(serde_json::json!({"schema_version":4,"profile":old::PROFILE_V4,"handoff_id":"h","source_inventory_sha256":h,"budget_id":"b","activation_id":"a","activation_current_version":1,"capability_id":"c","target_enrollment_sha256":h,"adapter_release_sha256":crate::activation::MIXED_TRAIN,"evaluation_release_sha256":crate::activation::MIXED_DRAW,"sender_config_sha256":h,"standing_authority_sha256":h,"collector_release_sha256":h,"resource_evidence_sha256":h,"maximum_timeout_seconds":1,"maximum_input_bytes":1,"maximum_output_bytes":1,"maximum_scope_entries":1,"scratch_limit_bytes":1024,"retention_allocation_bytes":100,"proof_publication_partition_bytes":1,"retained_bytes_per_execution":2,"command_metadata_bytes":1,"valid_from_unix_seconds":1,"valid_until_unix_seconds":2,"authorized_host_until_unix_seconds":3,"operating_window":{"schema_version":1,"profile":old::operating_window::PROFILE,"generation":"g","window_id":"w","manifest_sha256":h,"maximum_new_worker_starts":2,"valid_from_unix_seconds":1,"valid_until_unix_seconds":2}})).unwrap();
 PolicyEnvelopeV5{schema_version:5,profile:POLICY_PROFILE.into(),window_policy:d,resource_profile:PROOF_PROFILE.into()}
 }
 #[test]
 fn staged_successor_preserves_window_storage_and_limits(){
  let old=policy(); let mut next=old.clone();
  next.window_policy.activation_id="actual-new-activation".into();
  next.window_policy.activation_current_version=3;
  next.window_policy.resource_evidence_sha256="b".repeat(64);
  same_contract(&old,&next).unwrap();
  for field in ["valid_until_unix_seconds","retention_allocation_bytes","maximum_input_bytes","scratch_limit_bytes","authorized_host_until_unix_seconds"] {
   let mut value=serde_json::to_value(&next).unwrap();
   let n=value["window_policy"][field].as_u64().unwrap();value["window_policy"][field]=json!(n+1);
   assert!(same_contract(&old,&serde_json::from_value(value).unwrap()).is_err(),"{field}");
  }
  next.window_policy.operating_window.as_mut().unwrap().maximum_new_worker_starts+=1;
  assert!(same_contract(&old,&next).is_err());
 }
 #[test]
 fn staged_successor_request_is_explicit_and_rejects_implicit_replacement(){
 let mut c:Envelope=serde_json::from_value(json!({"schema_version":2,"command_id":"successor","expected_head":null,"preconditions":{},"type":SUCCESSOR,"payload":{"policy_sha256":"b".repeat(64),"predecessor_policy_sha256":"a".repeat(64)}})).unwrap();
 request(&c).unwrap(); assert!(is_command(SUCCESSOR));
 c.command_type=ENROLL_COMMAND.into();assert!(request(&c).is_err());
 c.command_type=SUCCESSOR.into();c.payload["policy_sha256"]=json!("a".repeat(64));assert!(request(&c).is_err());
 c.payload=json!({"policy_sha256":"b".repeat(64)});assert!(request(&c).is_err());
 }
}
