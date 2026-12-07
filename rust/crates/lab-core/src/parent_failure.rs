//! A failed owned OLMo task frees compute capacity while retaining its financial hold.
use crate::{execution as ex, olmo, *};

const KIND: &str = "olmo_stage_failure";

/// Issued by an enrolled administrative observer/importer, never accepted from
/// an API client. The detached qualification does not install an issuer.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Enrollment {
    pub(crate) statement_sha256: String,
    pub(crate) observer_source_sha256: String,
    pub(crate) closed_head: String,
    pub(crate) reservation_nano_usd: i64,
}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    schema:String, source_sha256:String, archive_observation_sha256:String,
    rpc_sha256:BTreeMap<String,String>, role:olmo::Role, campaign:String, attempt:String,
    app:String, sandbox:String, task:String, start_sequence:u64, create_frame_sha256:String,
    start_receipt_sha256:String, status:u8, exitcode:i32, started_at:f64, finished_at:f64,
}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    stage:olmo::StageUse,
    enrollment:Enrollment,
    // Exact bounded sanitized statement. This preserves its original encoding and pin.
    statement:String,
}

fn bound(r:&impl StateReader, e:&Enrollment, raw:&[u8])->Result<(olmo::StageUse,Statement),LabError> {
    if raw.is_empty() || raw.len()>4096 || format!("{:x}",Sha256::digest(raw)) != e.statement_sha256 {
        return Err(invalid("Enrolled failure statement required"));
    }
    let s:Statement=serde_json::from_slice(raw).map_err(|_|invalid("Invalid failure statement"))?;
    for pin in [&e.closed_head,&s.source_sha256,&s.campaign,&s.create_frame_sha256,&s.start_receipt_sha256,
                &s.archive_observation_sha256] {validate_digest(pin)?;}
    let rpc=["task-request","task-response","times-request","times-response"];
    if s.rpc_sha256.len()!=rpc.len() || rpc.iter().any(|key|s.rpc_sha256.get(*key).is_none_or(|v|validate_digest(v).is_err())) {
        return Err(invalid("Missing original task identity or status RPC"));
    }
    // FAILURE is provider status 2; timeout and termination have separate meanings.
    if s.schema!="olmo-original-parent-guest-failure/1" || s.role!=olmo::Role::Parent || s.status!=2
        || s.exitcode==0 || s.source_sha256!=e.observer_source_sha256 || s.start_sequence==0
        || !s.started_at.is_finite() || !s.finished_at.is_finite() || s.started_at<=0.0 || s.finished_at<s.started_at
        || e.reservation_nano_usd<0 || !s.app.starts_with("ap-") || !s.task.starts_with("ta-") || !s.sandbox.starts_with("sb-") {
        return Err(invalid("Invalid enrolled parent failure"));
    }
    for id in [&s.app,&s.sandbox,&s.task,&s.attempt] {validate_id(id)?;}
    let stage=olmo::stage_use(r,&s.campaign,s.role)?.ok_or_else(||conflict("Missing original stage"))?;
    let create:sandbox::NativeCreateObservation=parse_stored(
        &required(r,&key("native_checkpoint_create_observation",&s.attempt))?.data)?;
    if stage.attempt_id!=s.attempt || create.attempt_id!=s.attempt || create.consumption_sequence!=s.start_sequence
        || !create.response_bound || create.response_frame.as_ref().is_none_or(|o|o.sha256!=s.create_frame_sha256||o.size_bytes==0) {
        return Err(conflict("Provider evidence and original create custody differ"));
    }
    if let Some(ent)=read(r,&key("olmo_native_task",&s.attempt))? {
        let original:olmo::NativeTask=parse_stored(&ent.data)?;
        if original.stage!=stage || original.consumption_sequence!=s.start_sequence || original.sandbox_id!=s.sandbox ||
            original.task_id!=s.task {return Err(conflict("Existing native task and failure disagree"));}
    }
    Ok((stage,s))
}

/// Typed reopening verifies pinned sanitized evidence and original stage even after a subsequent window.
pub(crate) fn failed_stage(r:&impl StateReader,id:&str,e:&ex::ExecutionData)->Result<Option<olmo::StageUse>,LabError>{
    if e.resource_class!=ex::ResourceClass::Gpu{return Ok(None);}
    let Some(row)=read(r,&key(KIND,id))? else{return Ok(None)};
    let original:Failure=parse_stored(&row.data)?;
    let (stage,_)=bound(r,&original.enrollment,original.statement.as_bytes())?;
    if row.version!=1 || id!=stage.attempt_id || stage!=original.stage ||
        stage.execution_id!=e.execution_id || stage.request_sha256!=e.request_sha256 {
        return Err(corrupt("Invalid OLMo failure collection"));
    }
    Ok(Some(stage))
}

/// Pure transition. The committing service supplies the qualified observer enrollment.
pub(crate) fn observe(r:&impl StateReader,enrollment:&Enrollment,raw:&[u8])->Result<Transition,LabError>{
    let (stage,s)=bound(r,enrollment,raw)?;
    let id=&stage.attempt_id;
    absent(r,&key("olmo_stage_readback",&olmo::stage_id(&s.campaign,s.role)))?;
    let (_,a)=ex::attempt(r,id)?;
    let (_,e)=ex::execution(r,&stage.execution_id)?;
    let outcome=json!({"attempt_id":id,"execution_id":stage.execution_id,"status":"failed","guest_exitcode":s.exitcode,
        "capacity_released":true,"holds_released":false,"settled":false,"scientific_readback":false,"dispatch_authorized":false});
    let fact=to_value(Failure{stage:stage.clone(),enrollment:enrollment.clone(),statement:String::from_utf8(raw.to_vec())
        .map_err(|_|invalid("Invalid observation UTF-8"))?})?;
    if let Some(row)=read(r,&key(KIND,id))?{
        if row.data==fact && a.status==ex::AttemptStatus::Failed && a.collection_id.as_ref()==Some(id)
            && e.first_collection_id.as_ref()==Some(id) && failed_stage(r,id,&e)?.as_ref()==Some(&stage){
            return Ok(Transition{writes:vec![],outcome});
        }
        return Err(conflict("Conflicting retained failure disposition"));
    }
    let control:LabPause=parse_stored(&required(r,"lab:control")?.data)?;
    if !control.paused || r.entity_source_head("lab:control","lab.pause")?.as_ref()!=Some(&enrollment.closed_head)
        || stage.consumption_command_id!=format!("olmo-{}-start-{}",s.role.label(),id)
        || e.request_sha256!=stage.request_sha256 || e.plan_sha256!=olmo::PLAN
        || e.ledger.nominal_reservation().get()!=enrollment.reservation_nano_usd || e.ledger.settled_spend().get()!=0
        || e.ledger.attempts().len()!=1 || e.ledger.attempts()[0].known_cost().is_some() || e.ledger.attempts()[0].settled(){
        return Err(conflict("Source closure or financial disposition differs"));
    }
    let worker:ex::WorkerData=parse_stored(&required(r,&key("worker",&stage.worker_id))?.data)?;
    let capacity:ex::CapacityData=parse_stored(&required(r,"resource_capacity:gpu")?.data)?;
    if worker.worker_id!=stage.worker_id || capacity.resource_class!=ex::ResourceClass::Gpu
        || capacity.active_attempt_ids.as_slice()!=[id.as_str()] {
        return Err(conflict("Original GPU slot identity differs"));
    }
    let mut writes=olmo::collect_terminal(r,&stage,id,ex::AttemptStatus::Failed)?;
    writes.push(created(KIND,id,fact));
    Ok(Transition{writes,outcome})
}

#[cfg(test)]
pub(crate) mod tests;

