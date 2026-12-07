//! The private-path preflight is an administrative CPU operation while research admission is paused.
use crate::{execution, olmo::{self, Campaign, Role}, olmo_recovery::{self, CpuSpec, Plan}, *};
use lab_accounting::{self as accounting, ExecutionLedger, IndexedBudget, Money};

pub const ROW: &str = "olmo_path_cpu:preflight";
pub const OWNER: &str = "eb4746010717d81cb2cc85ed9dd624e695fa6ae407002317379b554c30cf568c";
pub const HOST_END: u64 = 1796251320;
const GPU: [(Role,i64);4] = [
    (Role::Parent, 2_592_000_000), (Role::Writer, 6_048_000_000),
    (Role::ReadUpdate2, 3_456_000_000), (Role::ReadUpdate3, 3_456_000_000)
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Charge {
    pub enrollment_sha256:String, pub cpu:CpuSpec, pub consumption_request_sha256:String,
    pub owner_sha256:String, pub ledger:ExecutionLedger, pub verified_observation:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub failure:Option<FailedCpu>,
}

fn ensure(ok:bool, error:&'static str)->Result<(),LabError>{
    if !ok {return Err(conflict(error));} Ok(())
}

fn acc<T>(v:Result<T,accounting::AccountingError>)->Result<T,LabError>{
    v.map_err(|_| conflict("OLMo preflight accounting refused"))
}

pub fn current(r:&impl StateReader)->Result<Option<Charge>,LabError>{
    read(r,ROW)?.map(|e|parse_stored(&e.data)).transpose()
}

fn charge_matches(v:&Charge,id:&str,c:&CpuSpec)->bool{
    let allowed = match (&v.verified_observation, &v.failure) {
        (None, None) => accounting::Status::Uncertain,
        (Some(_), None) => accounting::Status::Completed,
        (None, Some(f)) if f.attempt==c.attempt && f.execution==c.execution && f.consumed_start==c.start
            && f.consumed_request_sha256==v.consumption_request_sha256 && f.deployment_sha256==c.deployment_sha256
            && f.status==2 && f.exitcode!=0 => accounting::Status::Failed,
        _ => return false,
    };
    v.owner_sha256==owner_for(id) && v.enrollment_sha256==id && v.cpu==*c && v.ledger.id()==c.execution
        && v.ledger.attempts().len()==1 && v.ledger.attempts()[0].id()==c.attempt
        && v.ledger.attempts()[0].status()==allowed && v.ledger.original_reservation().get()==c.reservation_nano_usd
        && !v.ledger.attempts()[0].settled() && v.ledger.attempts()[0].known_cost().is_none()
}

pub fn consumed(r:&impl StateReader,id:&str,c:&CpuSpec)->Result<bool,LabError>{
    let row=if renewed(id) {for_plan(r,id)?}else{current(r)?};
    Ok(row.is_some_and(|v|charge_matches(&v,id,c)))
}

pub fn add_contribution(r:&impl StateReader,totals:IndexedBudget)->Result<IndexedBudget,LabError>{
    let mut combined=totals;
    for row in [ROW,SUCCESSOR_ROW,THIRD_ROW,FOURTH_ROW] {
        if let Some(e)=read(r,row)?{
            let v:Charge=parse_stored(&e.data)?;
            ensure(row_for(&v.enrollment_sha256)==row && charge_matches(&v,&v.enrollment_sha256,&v.cpu),
                   "CPU charge and its reserved identity differ")?;
            combined=acc(accounting::replace_contribution(&combined,None,Some(&acc(accounting::execution_contribution(&v.ledger))?)))?;
        }
    }
    Ok(combined)
}

fn due(v:&IndexedBudget)->Result<i128,LabError>{
    v.reserved_nano_usd.get().checked_add(v.spent_nano_usd.get()).ok_or_else(||corrupt("Credit sum overflow"))
}

/// Recalculate carried exposure and every as-yet-unreserved role at the current transaction.
pub fn available(r:&impl StateReader,p:&Plan,c:&Campaign)->Result<(),LabError>{
    let setup = crate::olmo_setup::current(r)?.ok_or_else(||conflict("Missing existing OLMo allocation"))?;
    let image = crate::olmo_image_cpu::current(r)?.ok_or_else(||conflict("Missing original image obligation"))?;
    let (_, budget)=execution::budget(r,"legacy")?;
    let tranche=crate::olmo_tranche::funded_scope(p,c,&budget,&setup.allocation.budget_approval_sha256)?;
    ensure(setup.allocation.scope_sha256==crate::olmo_setup::SCOPE
        && p.source_campaign_sha256==crate::olmo_funding::CAMPAIGN
        && p.source_activation==crate::olmo_funding::ACT, "Historical OLMo allocation changed")?;
    let mut exposure=due(&image.add_contributions(setup.add_contributions(IndexedBudget::empty())?)?)?;
    ensure(exposure>=11_290_000_000,"Historical stage obligations missing")?;
    let mut unreserved=0i128;
    let new_id=crate::reserved_paid::digest(c)?;
    ensure(new_id!=p.source_campaign_sha256 && c.recovery_enrollment_sha256.as_ref()==Some(&crate::reserved_paid::digest(p)?),
           "Wrong new campaign")?;
    for (campaign, role, maximum, required) in [(p.source_campaign_sha256.as_str(),Role::Inspector,1_728_000_000,true),
        (p.source_campaign_sha256.as_str(),Role::Parent,2_592_000_000,true)].into_iter()
        .chain(GPU.into_iter().map(|(role,cap)|(new_id.as_str(),role,cap,false))) {
        let pin=crate::reserved_paid::digest(&json!({"campaign_sha256":campaign,"role":role}))?;
        let eid=format!("exec_{}",&pin[..32]);
        let aid=format!("attempt_{}",&pin[32..]);
        if read(r,&key("execution",&eid))?.is_some() {
            let (_,run)=execution::execution(r,&eid)?;
            ensure(run.current_attempt_id==aid && run.first_attempt_id==aid && run.plan_sha256==olmo::PLAN &&
                run.resource_class==execution::ResourceClass::Gpu && run.scope_id==format!("olmo-scope-{}",&pin[..32])
                && crate::olmo_recovery::parent_replication::matches_liability(r,role,&run)? && run.reservation_nano_usd.get()==maximum
                && run.ledger.original_reservation().get()==maximum && run.ledger.attempts().len()==1 &&
                run.ledger.attempts()[0].id()==aid, "GPU liability or role identity changed")?;
            let committed=due(&acc(accounting::execution_contribution(&run.ledger))?)?;
            ensure(committed<=i128::from(maximum),"GPU charge exceeds the role ceiling")?;
            exposure=exposure.checked_add(committed).ok_or_else(||corrupt("Charge overflow"))?;
        } else {
            ensure(!required,"Missing original paid attempt")?;
            unreserved+=i128::from(maximum);
        }
    }
    let plan_id=crate::reserved_paid::digest(p)?;
    let ceiling=if renewed(&plan_id) {
        recovery_link(r,p)?;
        33_000_000_000
    } else {
        ensure(read(r,SUCCESSOR_ROW)?.is_none(),"Earlier stage cannot admit more work after its successor")?;
        32_000_000_000
    };
    if read(r,row_for(&plan_id))?.is_some() {
        ensure(consumed(r,&plan_id,&p.cpu)?,"Another CPU charge already exists")?;
    } else {unreserved+=i128::from(p.cpu.reservation_nano_usd);}
    exposure+=due(&add_contribution(r,IndexedBudget::empty())?)?;
    let free=acc(accounting::indexed_budget_totals(&budget.authority,&budget.totals))?.available_nano_usd.get();
    if let Some(t)=tranche { t.headroom(free,unreserved)?; }
    remaining_funds(exposure,unreserved,free,ceiling)
}

/// Only a fresh Store commit may turn this transition into an effect ticket.
pub fn reserve(c:&Envelope,r:&impl StateReader,p:&Plan,campaign:&Campaign)->Result<Transition,LabError>{
    let id=crate::reserved_paid::digest(p)?;
    ensure(olmo_recovery::install_campaign(r,campaign)?.writes.is_empty() && read(r,row_for(&id))?.is_none() &&
           c.command_id==p.cpu.start && p.cpu.reservation_nano_usd==reserve_limit(&id) &&
           required(r,"lab:control")?.data==json!({"paused":true}),"CPU must be fresh, enrolled and supervised")?;
    let capacity:execution::CapacityData=parse_stored(&required(r,"resource_capacity:cpu")?.data)?;
    ensure(capacity.resource_class==execution::ResourceClass::Cpu && capacity.active_attempt_ids.len()<2,
        "No second CPU slot is available")?;
    available(r,p,campaign)?;
    let (be,mut budget)=execution::budget(r,"legacy")?;
    let amount=acc(Money::new(p.cpu.reservation_nano_usd))?;
    acc(acc(accounting::indexed_budget_totals(&budget.authority,&budget.totals))?.check_reservation(amount))?;
    let queued=acc(accounting::new_first_execution(p.cpu.execution.clone(),p.cpu.attempt.clone(),amount))?;
    let ledger=acc(accounting::project_first_start_consumed(&acc(accounting::project_first_claim(&queued))?))?;
    budget.totals=acc(accounting::replace_contribution(&budget.totals,None,Some(&acc(accounting::execution_contribution(&ledger))?)))?;
    let replacement=renewed(&id);
    let slot_plan=id.clone();
    let new_row=row_for(&id).split_once(':').unwrap().1;
    let entry=Charge{owner_sha256:owner_for(&id).into(),enrollment_sha256:id,consumption_request_sha256:request_hash(c)?,
                     cpu:p.cpu.clone(),ledger,verified_observation:None,failure:None};
    let mut writes=vec![changed(be,to_value(budget)?)?,created("olmo_path_cpu",new_row,to_value(entry)?)];
    let mut outcome=json!({"execution":p.cpu.execution,"attempt":p.cpu.attempt,"consumed_start":p.cpu.start,
            "reservation_nano_usd":p.cpu.reservation_nano_usd,"maximum_provider_starts":1});
    if replacement {
        let (raw,effective)=cpu_counts_for(r,&slot_plan)?;
        writes.push(capacity_change_assessed(r,&p.cpu.attempt,true,Some(effective))?);
        if raw!=effective {outcome["capacity_exception"]=slot_receipt_for(&slot_plan,&p.cpu,capacity.active_attempt_ids.len(),raw,effective);}
    }
    Ok(Transition{writes,outcome})
}

/// Completes the operational observation. Its expense remains held until an attributable charge exists.
pub fn finish(r:&impl StateReader,id:&str,proof:&olmo_recovery::VerifiedCpu,stdout:&[u8])->Result<Transition,LabError>{
    let mut t=olmo_recovery::complete_cpu(r,id,proof,stdout)?;
    let row=required(r,row_for(id))?;
    let mut charge:Charge=parse_stored(&row.data)?;
    ensure(charge_matches(&charge,id,&charge.cpu) && charge.verified_observation.is_none() && charge.failure.is_none(),
           "CPU result already applied or unowned")?;
    let before=acc(accounting::execution_contribution(&charge.ledger))?;
    charge.ledger=acc(accounting::project_provider_collection(&charge.ledger,&charge.cpu.attempt,accounting::Status::Completed,false))?;
    let after=acc(accounting::execution_contribution(&charge.ledger))?;
    let (be,mut budget)=execution::budget(r,"legacy")?;
    budget.totals=acc(accounting::replace_contribution(&budget.totals,Some(&before),Some(&after)))?;
    charge.verified_observation=Some(proof.observation_sha256.clone());
    if renewed(id) {t.writes.push(capacity_change(r,&charge.cpu.attempt,false)?);}
    t.writes.extend([changed(be,to_value(budget)?)?,changed(row,to_value(charge)?)?]);
    Ok(t)
}


/// Attributed terminal provider evidence for a paid CPU attempt. It contains no verified paths.
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailedCpu {
    pub attempt: String, pub execution: String, pub consumed_start: String,
    pub consumed_request_sha256: String, pub deployment_sha256: String,
    pub create_sha256: String, pub capture_sha256: String, pub observer_sha256: String,
    pub sandbox_id: String, pub task_id: String, pub info_sha256: String,
    pub stdout_response_sha256: String, pub stderr_response_sha256: String,
    pub status: u8, pub exitcode: i32,
}

pub fn record_failure(r:&impl StateReader, p:&Plan, proof:&FailedCpu) -> Result<Transition,LabError>{
    ensure(!renewed(&crate::reserved_paid::digest(p)?),"Use the selected replacement failure evidence")?;
    record_failed_charge(r,p,proof)
}

pub(crate) fn record_failed_charge(r:&impl StateReader,p:&Plan,proof:&FailedCpu)->Result<Transition,LabError>{
    let id=crate::reserved_paid::digest(p)?;
    let row=required(r,row_for(&id))?;
    let mut charge:Charge=parse_stored(&row.data)?;
    for value in [&proof.capture_sha256,&proof.observer_sha256,&proof.consumed_request_sha256,&proof.deployment_sha256,
                  &proof.create_sha256,&proof.info_sha256,&proof.stdout_response_sha256,&proof.stderr_response_sha256]{
        validate_digest(value)?;
    }
    ensure(required(r,"lab:control")?.data==json!({"paused":true}) && charge_matches(&charge,&id,&p.cpu) &&
           proof.attempt==p.cpu.attempt && proof.execution==p.cpu.execution && proof.consumed_start==p.cpu.start &&
           proof.consumed_request_sha256==charge.consumption_request_sha256 && proof.deployment_sha256==p.cpu.deployment_sha256 &&
           proof.status==2 && proof.exitcode!=0 && charge.verified_observation.is_none() &&
           read(r,&key("olmo_recovery_cpu_ready",&id))?.is_none() &&
           olmo_recovery::bind_cpu(r,&id)?.writes.is_empty(), "CPU failure is foreign, successful, or not yet bound")?;
    let outcome=json!({"attempt":proof.attempt,"execution":proof.execution,"capture_sha256":proof.capture_sha256,
                        "provider_status":"failed","exitcode":proof.exitcode,"scientific_ready":false,"dispatch_authorized":false,
                        "settled":false,"holds_released":false,"reservation_nano_usd":p.cpu.reservation_nano_usd});
    if let Some(prior)=&charge.failure {
        ensure(prior==proof, "Conflicting original CPU failure")?;
        return Ok(Transition{writes:vec![],outcome});
    }
    let before=acc(accounting::execution_contribution(&charge.ledger))?;
    charge.ledger=acc(accounting::project_remote_collection(&charge.ledger,&p.cpu.attempt,accounting::Status::Failed,false))?;
    let after=acc(accounting::execution_contribution(&charge.ledger))?;
    ensure(before==after && after.reserved_nano_usd.get()==i128::from(p.cpu.reservation_nano_usd),
           "Original failed CPU must retain the full unpaid hold")?;
    charge.failure=Some(proof.clone());
    let mut writes=vec![changed(row,to_value(charge)?)?];
    if matches!(id.as_str(),SUCCESSOR_PLAN|THIRD_PLAN) {writes.push(capacity_change(r,&p.cpu.attempt,false)?);}
    Ok(Transition{writes,outcome})
}

pub const SUCCESSOR_PROFILE:&str="110353986fd45930169958abc389d183226ae2f70ee13f00c7be9fcc3a70caae";
pub const SUCCESSOR_OWNER:&str="80a21672d50495fbe98249761a53b8fd91a65704906f51271d627aebac2bc4fa";
pub const SUCCESSOR_PLAN:&str="c48791a3bd1b9cd7658725c5334fd6a0cb8a351c1832dcf14e448fe79b7d8db8";
pub const SUCCESSOR_CUT:&str="2cdf3e9b481266c5c486f6840e69c2ce75bfe4a53b711bd24315d55ba2adc7f6";
pub const ORIGINAL_PLAN:&str="27a70edd63a86a52193c3a797cf12dad12e18dc079620912a2c6984f19a29128";
pub const ORIGINAL_PROFILE:&str="3c738ad14a0fd50877d71e01412ca9313f5c61c7e7662f011cdfe9670164c27b";
pub const SUCCESSOR_ROW:&str="olmo_path_cpu:import-recovery";
const NEXT_ATTEMPT:&str="attempt_5a792614f8009b9d2dbeb2d11dcc52e1";
const EVIDENCE:&str="2d4842bbe597342f8c1b6180599dcf5976352e923d77b61a6abe542badde2797";
const CREATE:&str="57439f68d164583fbd158e4dc15202f22d8ef7fcb94f1429cc6aa78e1052f357";

fn row_for(id:&str)->&'static str { match id {FOURTH_PLAN=>FOURTH_ROW,THIRD_PLAN=>THIRD_ROW,SUCCESSOR_PLAN=>SUCCESSOR_ROW,_=>ROW} }
pub fn owner_for(id:&str)->&'static str { match id {FOURTH_PLAN=>FOURTH_OWNER,THIRD_PLAN=>THIRD_OWNER,SUCCESSOR_PLAN=>SUCCESSOR_OWNER,_=>OWNER} }
pub fn for_plan(r:&impl StateReader,id:&str)->Result<Option<Charge>,LabError>{
    validate_digest(id)?;
    let Some(row)=read(r,row_for(id))? else{return Ok(None)};
    let charge:Charge=parse_stored(&row.data)?;
    ensure(charge.enrollment_sha256==id,"CPU charge belongs to another enrollment")?;
    Ok(Some(charge))
}

pub fn prior_plan(r:&impl StateReader)->Result<Plan,LabError>{
    let row=required(r,&key("olmo_recovery_enrollment",ORIGINAL_PLAN))?;
    let p:Plan=parse_stored(&row.data)?;
    ensure(row.version==1 && crate::reserved_paid::digest(&p)?==ORIGINAL_PLAN &&
        required(r,&key("olmo_path_management",ORIGINAL_PLAN))?.data==json!({"profile_sha256":ORIGINAL_PROFILE}) &&
        required(r,&key("olmo_parent_recovery",&p.failed_attempt))?.data==json!({"enrollment_sha256":ORIGINAL_PLAN}),
        "Original CPU enrollment and failed-parent ownership differ")?;
    Ok(p)
}

fn prior_has_no_gpu(r:&impl StateReader)->Result<(),LabError>{
    let lineage=required(r,&key("olmo_recovery_campaign",ORIGINAL_PLAN))?;
    let campaign=lineage.data["campaign_sha256"].as_str().ok_or_else(||corrupt("Missing original recovery campaign"))?;
    ensure(lineage.version==1 && campaign=="dd8debab63c85087c24693d4ac3687cef059427a09ef189ed5bf30ba9e78a559" &&
           lineage.data["source_campaign_sha256"]==crate::olmo_funding::CAMPAIGN,
           "Original scientific lineage and GPU exposure differ")?;
    for (role,_) in GPU {
        let pin=crate::reserved_paid::digest(&json!({"campaign_sha256":campaign,"role":role}))?;
        ensure(read(r,&key("execution",&format!("exec_{}",&pin[..32])))?.is_none(),
               "An original recovery GPU role has an outstanding execution")?;
    }
    Ok(())
}

pub(crate) fn failure_link(r:&impl StateReader,p:&Plan,f:&FailedCpu)->Result<Value,LabError>{
    let old=prior_plan(r)?;
    ensure(crate::reserved_paid::digest(p)?==SUCCESSOR_PLAN &&
        old.failed_attempt==p.failed_attempt && old.disposition_sha256==p.disposition_sha256 &&
        old.inspector_result_sha256==p.inspector_result_sha256 && old.source_activation==p.source_activation &&
        old.source_campaign_sha256==p.source_campaign_sha256 && old.cpu.attempt!=p.cpu.attempt &&
        old.cpu.execution!=p.cpu.execution && old.cpu.start!=p.cpu.start &&
        f.attempt==old.cpu.attempt && f.execution==old.cpu.execution &&
        f.consumed_start==old.cpu.start && f.deployment_sha256==old.cpu.deployment_sha256 &&
        f.observer_sha256==EVIDENCE && f.create_sha256==CREATE && f.status==2 && f.exitcode!=0 &&
        read(r,&key("olmo_recovery_cpu_ready",ORIGINAL_PLAN))?.is_none(),
        "New enrollment does not descend from the verified original CPU failure")?;
    prior_has_no_gpu(r)?;
    Ok(json!({"schema":"olmo-failed-cpu-recovery/1","enrollment_sha256":SUCCESSOR_PLAN,
        "previous_enrollment_sha256":ORIGINAL_PLAN,"original_parent":p.failed_attempt,
        "failed_cpu_attempt":old.cpu.attempt,"capture_sha256":f.capture_sha256,
        "failure_evidence_sha256":f.observer_sha256,"create_sha256":f.create_sha256}))
}

fn remaining_funds(exposure:i128,unreserved:i128,free:i128,ceiling:i128)->Result<(),LabError>{
    ensure(exposure>=0 && unreserved>=0 &&
        exposure.checked_add(unreserved).is_some_and(|total|total<=ceiling) &&
        free.checked_sub(25_000_000_000).is_some_and(|headroom|headroom>=unreserved),
        "Insufficient released funds for the remaining CPU/GPU jobs and recovery host")
}

pub(crate) fn approved_link(r:&impl StateReader,p:&Plan)->Result<(String,Value),LabError>{
    let charge=current(r)?.ok_or_else(||conflict("Missing original CPU charge"))?;
    let old=prior_plan(r)?;
    ensure(charge_matches(&charge,ORIGINAL_PLAN,&old.cpu) &&
        required(r,&key("olmo_path_management",SUCCESSOR_PLAN))?.data==json!({"profile_sha256":SUCCESSOR_PROFILE}),
        "Successor approval or original unpaid obligation differs")?;
    let f=charge.failure.as_ref().ok_or_else(||conflict("Original CPU has no attributed terminal failure"))?;
    Ok((old.cpu.attempt.clone(),failure_link(r,p,f)?))
}

/// The first CPU used a private charge only. The replacement explicitly occupies one shared slot.
pub(crate) fn owns_capacity(r:&impl StateReader,id:&str)->Result<bool,LabError>{
    let plan=match id {NEXT_ATTEMPT=>SUCCESSOR_PLAN,FOURTH_ATTEMPT=>FOURTH_PLAN,THIRD_ATTEMPT=>THIRD_PLAN,_=>return Ok(false)};
    let charge=for_plan(r,plan)?.ok_or_else(||corrupt("Missing selected CPU capacity charge"))?;
    ensure(charge_matches(&charge,plan,&charge.cpu) && charge.cpu.attempt==id &&
        charge.verified_observation.is_none() && charge.failure.is_none(),"CPU slot differs from the uncertain charge")?;
    Ok(true)
}

fn capacity_change(r:&impl StateReader,id:&str,add:bool)->Result<Entity,LabError>{
    capacity_change_assessed(r,id,add,None)
}

fn capacity_change_assessed(r:&impl StateReader,id:&str,add:bool,assessed:Option<usize>)->Result<Entity,LabError>{
    let row=required(r,"resource_capacity:cpu")?;
    let (_,mut c)=execution::capacity(r,execution::ResourceClass::Cpu)?;
    if add {
        let resource=execution::ResourceClass::Cpu;
        let imported=match assessed {Some(count)=>count,None=>crate::handoff::imported_capacity_count(r,resource)?};
        let limit=crate::operating_policy::capacity(r,resource)?.min(resource.capacity());
        ensure(matches!(id,NEXT_ATTEMPT|THIRD_ATTEMPT|FOURTH_ATTEMPT) && c.active_attempt_ids.len().checked_add(imported).is_some_and(|n|n<limit) &&
            !c.active_attempt_ids.iter().any(|v|v==id),
            "A fresh CPU capacity slot is required")?;
        c.active_attempt_ids.push(id.to_owned());c.active_attempt_ids.sort();
    }else{
        ensure(matches!(id,NEXT_ATTEMPT|THIRD_ATTEMPT|FOURTH_ATTEMPT) && c.active_attempt_ids.iter().any(|v|v==id),"Missing original CPU reservation slot")?;
        c.active_attempt_ids.retain(|v|v!=id);
    }
    changed(row,to_value(c)?)
}

#[cfg(test)]
mod import_recovery_tests;

include!("olmo_path_operation/capacity_exception.rs");
#[cfg(test)]
mod capacity_exception_tests;

pub const SECOND_CAPTURE:&str="d20b22ba7c4177b8c9e12e3e5536ab392033ef57b3108190e25409d8efb8d17f";
pub const SECOND_OBSERVER:&str="883ad5b12756f1a6bc50e0b9526014bfca1748e3915db8d5cdeea3633621d4fa";
pub const SECOND_BOUND_HEAD:&str="ddc3e6fb09e75435740f34f55dd1b2a9402e06fb749345abf73102e85471dd2e";

/// Reconstruct the already committed reservation including its scoped exception; never reserves capacity.
pub fn selected_reservation_outcome(cpu:&CpuSpec)->Value {
    json!({"execution":cpu.execution,"attempt":cpu.attempt,"consumed_start":cpu.start,
        "reservation_nano_usd":cpu.reservation_nano_usd,"maximum_provider_starts":1,
        "capacity_exception":slot_receipt(cpu,1,1,0)})
}

/// This only records the current task and releases its occupied slot. The caller owns any subsequent enrollment.
pub(crate) fn record_observed_second_failure(r:&impl StateReader,p:&Plan,f:&FailedCpu)->Result<Transition,LabError>{
    ensure(crate::reserved_paid::digest(p)?==SUCCESSOR_PLAN && f.capture_sha256==SECOND_CAPTURE &&
        f.observer_sha256==SECOND_OBSERVER && f.status==2 && f.exitcode==1 &&
        required(r,&key("olmo_path_management",SUCCESSOR_PLAN))?.data==json!({"profile_sha256":SUCCESSOR_PROFILE}) &&
        crate::olmo_path_window::current(r)?.is_none(),"Wrong second CPU failure or management enrollment")?;
    record_failed_charge(r,p,f)
}

pub const THIRD_PLAN:&str="9bcc5d2744d3db227954d8e40b0d4160a923597947981afc839ecb4e1c0ffd33";
pub const THIRD_PROFILE:&str="91ec29a4381a7303efbc929c24ee7661b922ecd3ff687e4909b49bdefb2a798f";
pub const THIRD_OWNER:&str="b93a633a097686957895147fb9dc4a5bb4a1ee939eb8e96a684ea4f0fd9ca855";
pub const THIRD_ATTEMPT:&str="attempt_5fcc1bab705144f085565fa939b14ecd";
pub const THIRD_ROW:&str="olmo_path_cpu:identity-recovery";
pub const THIRD_PROPOSAL:&str="dc475b27be1bbfbcb91f5b11ec12633dab1a9b7b56e8b540b842ee4d2ccf9f88";
const SECOND_CAMPAIGN:&str="21f82da1003c9502ba62918dfb40632d3069c1a4dd486c7325f2b0eec25d1c8b";

pub fn renewed(id:&str)->bool{matches!(id,SUCCESSOR_PLAN|THIRD_PLAN|FOURTH_PLAN)}
pub fn reserve_limit(id:&str)->i64 {match id {FOURTH_PLAN=>85_000_000,THIRD_PLAN=>250_000_000,_=>750_000_000}}

pub fn second_plan(r:&impl StateReader)->Result<Plan,LabError>{
    let row=required(r,&key("olmo_recovery_enrollment",SUCCESSOR_PLAN))?;
    let p:Plan=parse_stored(&row.data)?;
    ensure(row.version==1 && crate::reserved_paid::digest(&p)?==SUCCESSOR_PLAN &&
           p.cpu.attempt==NEXT_ATTEMPT,"Wrong second CPU enrollment")?;
    let (attempt,link)=approved_link(r,&p)?;
    ensure(required(r,&key("olmo_parent_recovery",&attempt))?.data==link,
           "Missing original CPU/second CPU lineage")?;
    let origin=required(r,&key("olmo_recovery_campaign",SUCCESSOR_PLAN))?;
    ensure(origin.version==1 && origin.data["campaign_sha256"]==SECOND_CAMPAIGN &&
        origin.data["source_campaign_sha256"]==p.source_campaign_sha256,"Second campaign differs")?;
    for (role,_) in GPU {
        let pin=crate::reserved_paid::digest(&json!({"campaign_sha256":SECOND_CAMPAIGN,"role":role}))?;
        ensure(read(r,&key("execution",&format!("exec_{}",&pin[..32])))?.is_none(),
            "Second CPU campaign already admitted a GPU")?;
    }
    Ok(p)
}

pub(crate) fn third_failure_link(r:&impl StateReader,p:&Plan,f:&FailedCpu)->Result<(String,Value),LabError>{
    let previous=second_plan(r)?;
    ensure(crate::reserved_paid::digest(p)?==THIRD_PLAN && p.cpu.attempt==THIRD_ATTEMPT &&
        p.source_activation==previous.source_activation && p.source_campaign_sha256==previous.source_campaign_sha256 &&
        p.failed_attempt==previous.failed_attempt && p.disposition_sha256==previous.disposition_sha256 &&
        p.inspector_result_sha256==previous.inspector_result_sha256 && p.cpu.attempt!=previous.cpu.attempt &&
        p.cpu.execution!=previous.cpu.execution && p.cpu.start!=previous.cpu.start &&
        previous.cpu.attempt==f.attempt && previous.cpu.execution==f.execution &&
        previous.cpu.start==f.consumed_start && previous.cpu.deployment_sha256==f.deployment_sha256 &&
        f.capture_sha256==SECOND_CAPTURE && f.observer_sha256==SECOND_OBSERVER && f.status==2 && f.exitcode==1 &&
        read(r,&key("olmo_recovery_cpu_ready",SUCCESSOR_PLAN))?.is_none(),"Different second CPU failure or successor")?;
    Ok((previous.cpu.attempt.clone(),json!({"schema":"olmo-failed-cpu-recovery/1",
        "enrollment_sha256":THIRD_PLAN,"previous_enrollment_sha256":SUCCESSOR_PLAN,
        "original_parent":p.failed_attempt,"failed_cpu_attempt":previous.cpu.attempt,
        "capture_sha256":f.capture_sha256,"failure_evidence_sha256":f.observer_sha256,
        "create_sha256":f.create_sha256})))
}

pub(crate) fn recovery_link(r:&impl StateReader,p:&Plan)->Result<(String,Value),LabError>{
    let id=crate::reserved_paid::digest(p)?;
    if id==FOURTH_PLAN {return fourth_link(r,p)}
    if id!=THIRD_PLAN {return approved_link(r,p)}
    let previous=for_plan(r,SUCCESSOR_PLAN)?.ok_or_else(||conflict("Missing second charge"))?;
    ensure(charge_matches(&previous,SUCCESSOR_PLAN,&previous.cpu) &&
        required(r,&key("olmo_path_management",THIRD_PLAN))?.data==json!({"profile_sha256":THIRD_PROFILE}),
        "Wrong third management authority or second charge")?;
    let f=previous.failure.as_ref().ok_or_else(||conflict("Second CPU is not an attributed paid failure"))?;
    third_failure_link(r,p,f)
}

pub fn effective_imported_cpu_for(r:&impl StateReader,id:&str)->Result<usize,LabError>{
    if !renewed(id){return crate::handoff::imported_capacity_count(r,execution::ResourceClass::Cpu)}
    Ok(cpu_counts_for(r,id)?.1)
}

fn slot_receipt_for(id:&str,cpu:&CpuSpec,native:usize,raw:usize,effective:usize)->Value{
    let mut s=slot_receipt(cpu,native,raw,effective);
    if id==FOURTH_PLAN {
        s["decision_sha256"]=json!(FOURTH_OWNER);s["proposal_sha256"]=json!(FOURTH_PROPOSAL);
        s["original_stopped_head"]=json!(THIRD_BOUND_HEAD);s["management_sha256"]=json!(FOURTH_PROFILE);
        s["run_owner_sha256"]=json!(FOURTH_OWNER);s["plan_sha256"]=json!(FOURTH_PLAN);
        s["previous_cpu_failure_sha256"]=json!(THIRD_CAPTURE);
    }
    if id==THIRD_PLAN {
        s["decision_sha256"]=json!(THIRD_OWNER);s["proposal_sha256"]=json!(THIRD_PROPOSAL);
        s["original_stopped_head"]=json!(SECOND_BOUND_HEAD);s["management_sha256"]=json!(THIRD_PROFILE);
        s["run_owner_sha256"]=json!(THIRD_OWNER);s["plan_sha256"]=json!(THIRD_PLAN);
        s["previous_cpu_failure_sha256"]=json!(SECOND_CAPTURE);
    }
    s
}

pub fn third_reservation_outcome(cpu:&CpuSpec)->Value {
    json!({"execution":cpu.execution,"attempt":cpu.attempt,"consumed_start":cpu.start,
        "reservation_nano_usd":cpu.reservation_nano_usd,"maximum_provider_starts":1,
        "capacity_exception":slot_receipt_for(THIRD_PLAN,cpu,1,1,0)})
}

pub const THIRD_CAPTURE:&str="98315c988b4bfd9d74fa6736bb2f00e37c781c4959d8932b46a18846483bc2b2";
pub const THIRD_OBSERVER:&str="a0194c613e8f0d3f080cb14b39ccafcd3fa3dff741223065f93dd216f34dcb88";
pub const THIRD_BOUND_HEAD:&str="3f3fd0cbf0efd88bf7c73c96056c9430de1cfade67da24333ecd100b9377da63";

/// This only records the current task and releases its occupied slot. The caller owns any subsequent enrollment.
pub(crate) fn record_observed_third_failure(r:&impl StateReader,p:&Plan,f:&FailedCpu)->Result<Transition,LabError>{
    ensure(crate::reserved_paid::digest(p)?==THIRD_PLAN && f.capture_sha256==THIRD_CAPTURE &&
        f.observer_sha256==THIRD_OBSERVER && f.status==2 && f.exitcode==1 &&
        required(r,&key("olmo_path_management",THIRD_PLAN))?.data==json!({"profile_sha256":THIRD_PROFILE}) &&
        crate::olmo_path_window::current(r)?.is_none(),"Wrong third CPU failure or management enrollment")?;
    record_failed_charge(r,p,f)
}

pub const FOURTH_PLAN: &str = "25caaf6a5a467f8aedfebdb4f7e468f90eac7dc8542c9a9f279ecb193d1f1665";
pub const FOURTH_PROFILE: &str = "dafb434a5f047591a8bff17f401da279fadbdba96f465623e20b6a89001159b8";
pub const FOURTH_OWNER: &str = "840e4bd021fca2b7902c8353f7e3b63eb11555befa4d59fdd63811e41978d0e3";
pub const FOURTH_PROPOSAL: &str = "fbb7949fcdde0f7ed0dd11d3bc267caaaeb905009d66c1fdad235215bc1e5673";
pub const FOURTH_ATTEMPT: &str = "attempt_f4855eac87ec915ffdaba1b781cd17fa";
pub const FOURTH_TRANSPORT: &str = "e157229fa150a952438786960319a2ad4291efdf8c435266f7adefdc7072e9d2";
const FOURTH_ROW: &str = "olmo_path_cpu:mount-recovery";

pub(crate) fn third_plan(r:&impl StateReader)->Result<Plan,LabError>{
    let row=required(r,&key("olmo_recovery_enrollment",THIRD_PLAN))?;
    let p:Plan=parse_stored(&row.data)?;
    ensure(row.version==1 && crate::reserved_paid::digest(&p)?==THIRD_PLAN && p.cpu.attempt==THIRD_ATTEMPT,
        "Different third CPU enrollment")?;
    let (owner,link)=recovery_link(r,&p)?;
    let marker=required(r,&key("olmo_parent_recovery",&owner))?;
    ensure(marker.version==1 && marker.data==link,"Third CPU lineage differs")?;
    let prior:crate::olmo_path_command::Profile=serde_json::from_slice(include_bytes!("olmo_path_operation/third.json"))
        .map_err(|_|corrupt("Missing third management enrollment"))?;
    let cid=crate::reserved_paid::digest(&prior.campaign)?;
    let origin=required(r,&key("olmo_recovery_campaign",THIRD_PLAN))?;
    ensure(origin.version==1 && prior.id()?==THIRD_PROFILE && prior.plan==p && origin.data["campaign_sha256"]==cid
        && origin.data["source_campaign_sha256"]==p.source_campaign_sha256,"Third campaign differs")?;
    for (role,_) in GPU {
        let (id,_)=olmo_recovery::identity(&prior.campaign,role)?;
        ensure(read(r,&key("execution",&id))?.is_none(),"Third campaign already admitted a GPU")?;
    }
    Ok(p)
}

pub(crate) fn fourth_failure_link(r:&impl StateReader,p:&Plan,f:&FailedCpu)->Result<(String,Value),LabError>{
    let prev=third_plan(r)?;
    ensure(crate::reserved_paid::digest(p)?==FOURTH_PLAN && p.cpu.attempt==FOURTH_ATTEMPT &&
        p.transport_sha256==FOURTH_TRANSPORT && p.cpu.reservation_nano_usd==85_000_000 &&
        p.source_activation==prev.source_activation && p.source_campaign_sha256==prev.source_campaign_sha256 &&
        p.failed_attempt==prev.failed_attempt && p.disposition_sha256==prev.disposition_sha256 &&
        p.inspector_result_sha256==prev.inspector_result_sha256 && p.cpu.attempt!=prev.cpu.attempt &&
        p.cpu.execution!=prev.cpu.execution && p.cpu.start!=prev.cpu.start &&
        f.attempt==prev.cpu.attempt && f.execution==prev.cpu.execution && f.consumed_start==prev.cpu.start &&
        f.deployment_sha256==prev.cpu.deployment_sha256 && f.capture_sha256==THIRD_CAPTURE && f.observer_sha256==THIRD_OBSERVER &&
        f.status==2 && f.exitcode==1 && read(r,&key("olmo_recovery_cpu_ready",THIRD_PLAN))?.is_none(),
        "Different third terminal, fourth protected-file enrollment, or existing readiness")?;
    Ok((prev.cpu.attempt.clone(),json!({"schema":"olmo-failed-cpu-recovery/1","enrollment_sha256":FOURTH_PLAN,
        "previous_enrollment_sha256":THIRD_PLAN,"original_parent":p.failed_attempt,"failed_cpu_attempt":prev.cpu.attempt,
        "capture_sha256":f.capture_sha256,"failure_evidence_sha256":f.observer_sha256,"create_sha256":f.create_sha256})))
}

fn fourth_link(r:&impl StateReader,p:&Plan)->Result<(String,Value),LabError>{
    let charge=for_plan(r,THIRD_PLAN)?.ok_or_else(||conflict("Missing third charge"))?;
    let marker=required(r,&key("olmo_path_management",FOURTH_PLAN))?;
    ensure(charge_matches(&charge,THIRD_PLAN,&charge.cpu) && marker.version==1 && marker.data==json!({"profile_sha256":FOURTH_PROFILE}),
        "Different fourth authority or earlier unpaid third CPU obligation")?;
    fourth_failure_link(r,p,charge.failure.as_ref().ok_or_else(||conflict("Third terminal unrecorded"))?)
}

pub fn fourth_reservation_outcome(cpu:&CpuSpec)->Value {
    json!({"execution":cpu.execution,"attempt":cpu.attempt,"consumed_start":cpu.start,
        "reservation_nano_usd":cpu.reservation_nano_usd,"maximum_provider_starts":1,
        "capacity_exception":slot_receipt_for(FOURTH_PLAN,cpu,1,1,0)})
}
