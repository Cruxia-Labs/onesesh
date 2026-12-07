// Only the new paid CPU's reserve calls this projection. Imported obligations stay immutable.
pub const CAPACITY_DECISION: &str = "c916b999b8a78df8d8e90bdc680cf32bfaa7300d4a2f70fc59a6d1725095a53a";
const SLOT_PROPOSAL: &str = "e889a2aefc2eeecf3310d7b8204461ebad41d5a55fe49b33f35a974693fe1906";
const OBSERVED_SLOTS: &str = "c58cc1a1229a94dde44ecaf906f7a682a8b4d7f2760fd5b80b08f83fa9fec0b9";
const IMPORTED_CPU_SHA: &str = "f1a0cb46e0b90dd29a0d1da68925520b9c4c05f183c3c0ae7f92c18412a259d4";
const LOOKUP_SHA: &str = "284765ad3844ca9405766e9973b153e6e4fe9736757efdeadb8e92e439678e17";
const LOOKUP_OBLIGATION: &str = "e2f5dc1cbb89c2c837b88d29ce479b9c8e3b8ceeec38ebd0073ae05f572d3744";
const LOOKUP_ATTEMPT: &str = "attempt_28f85d48d65d4740b1aadd23e495d8ed";
const LOOKUP_EXECUTION: &str = "exec_26b8eeeec125419b98158cdf58fd5c39";
const SOURCE_AUTHORITY: &str = "14721417579c6a584efc05f3e88256fb59010fca858136f75f4299a769d87fdf";

fn lookup_matches(slots:&Entity, obligation:&Entity, expected_sha:&str)->Result<bool,LabError>{
    let source=&obligation.data["source"];
    let attempts=source["attempts"].as_array();
    let attempt=&source["attempts"][0];
    Ok(slots.version==1 && obligation.version==1 &&
       crate::reserved_paid::digest(&slots.data)?==IMPORTED_CPU_SHA &&
       crate::reserved_paid::digest(&obligation.data)?==expected_sha &&
       slots.data["active_obligation_ids"]==json!([crate::handoff::imported_attempt_id(SOURCE_AUTHORITY,LOOKUP_ATTEMPT)]) &&
       obligation.data["imported_id"]==LOOKUP_OBLIGATION &&
       crate::handoff::imported_id(SOURCE_AUTHORITY,LOOKUP_EXECUTION)==LOOKUP_OBLIGATION &&
       obligation.data["handoff_id"]==slots.data["handoff_id"] &&
       obligation.data["reconciliation_owner"].as_str().is_some_and(|s|!s.is_empty()) &&
       source["source_execution_id"]==LOOKUP_EXECUTION && source["source_status"]=="uncertain" &&
       source["source_resource"]=="cpu" && attempts.is_some_and(|v|v.len()==1) &&
       attempt["source_attempt_id"]==LOOKUP_ATTEMPT && attempt["source_status"]=="uncertain" &&
       attempt["settled"]==false)
}

// Entry is after ordinary imported_capacity_count. Any changed enrollment or inventory keeps the raw count.
#[cfg(test)]
fn selected_count(r:&impl StateReader,raw:usize,limit:usize,lookup_sha:&str)->Result<usize,LabError>{
    selected_count_for(r,raw,limit,lookup_sha,SUCCESSOR_PLAN)
}
fn selected_count_for(r:&impl StateReader,raw:usize,limit:usize,lookup_sha:&str,id:&str)->Result<usize,LabError>{
    let (profile,attempt)=match id {SUCCESSOR_PLAN=>(SUCCESSOR_PROFILE,NEXT_ATTEMPT),THIRD_PLAN=>(THIRD_PROFILE,THIRD_ATTEMPT),FOURTH_PLAN=>(FOURTH_PROFILE,FOURTH_ATTEMPT),_=>return Ok(raw)};
    if raw!=1 || limit!=2 || read(r,row_for(id))?.is_some() {return Ok(raw)}
    let Some(management)=read(r,&key("olmo_path_management",id))? else {return Ok(raw)};
    let Some(plan)=read(r,&key("olmo_recovery_enrollment",id))? else{return Ok(raw)};
    let Some(control)=read(r,"lab:control")? else{return Ok(raw)};
    let Some(native)=read(r,"resource_capacity:cpu")? else{return Ok(raw)};
    if management.version!=1 || management.data!=json!({"profile_sha256":profile}) ||
        plan.version!=1 || crate::reserved_paid::digest(&plan.data)?!=id ||
        plan.data["cpu"]["attempt"]!=attempt ||
        control.version!=288 || control.data!=json!({"paused":true}) ||
        native.data["resource_class"]!="cpu" ||
        native.data["active_attempt_ids"]!=json!([crate::olmo_import_status::ATTEMPT]) {return Ok(raw)}
    let Some(slots)=read(r,"imported_capacity:cpu")? else{return Ok(raw)};
    let Some(obligation)=read(r,&key("imported_obligation",LOOKUP_OBLIGATION))? else{return Ok(raw)};
    Ok(if lookup_matches(&slots,&obligation,lookup_sha)? {0} else {raw})
}

fn cpu_counts_for(r:&impl StateReader,id:&str)->Result<(usize,usize),LabError>{
    let cpu=execution::ResourceClass::Cpu;
    let raw=crate::handoff::imported_capacity_count(r,cpu)?;
    if raw!=1 {return Ok((raw,raw))}
    let Some(policy)=crate::operating_policy::current(r)? else{return Ok((raw,raw))};
    let limit=policy.maximum_cpu_jobs as usize;
    Ok((raw,selected_count_for(r,raw,limit,LOOKUP_SHA,id)?))
}

/// Ordinary occupancy except during the exact approved successor's first supervised preflight.
pub fn effective_imported_cpu(r:&impl StateReader)->Result<usize,LabError>{effective_imported_cpu_for(r,SUCCESSOR_PLAN)}

fn slot_receipt(cpu:&CpuSpec, native:usize, raw:usize, effective:usize)->Value{
    json!({"schema":"olmo-single-cpu-capacity-exception-applied/1",
        "decision_sha256":CAPACITY_DECISION,"proposal_sha256":SLOT_PROPOSAL,
        "observed_slots_sha256":OBSERVED_SLOTS,"original_stopped_head":SUCCESSOR_CUT,
        "management_sha256":SUCCESSOR_PROFILE,"run_owner_sha256":SUCCESSOR_OWNER,
        "plan_sha256":SUCCESSOR_PLAN,"cpu":cpu,
        "imported_capacity_sha256":IMPORTED_CPU_SHA,"imported_obligation_sha256":LOOKUP_SHA,
        "imported_obligation_id":LOOKUP_OBLIGATION,"lookup_execution":LOOKUP_EXECUTION,"lookup_attempt":LOOKUP_ATTEMPT,
        "retained_native_attempt":crate::olmo_import_status::ATTEMPT,
        "raw_native_before":native,"raw_imported_before":raw,"effective_imported_before":effective,
        "effective_total_after":native+effective+1,"maximum_cpu_jobs":2,
        "maximum_provider_starts":1,"maximum_automatic_retries":0,"host_deadline_unix":HOST_END,
        "source_reconciled":false,"worker_stage_ceiling_nano_usd":33_000_000_000_i64})
}
