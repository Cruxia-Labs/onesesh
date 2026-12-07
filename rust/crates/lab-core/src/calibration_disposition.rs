//! Distinct retained observations for first-attempt pretransport failure and replacement expiry before sandbox creation.
//! CPU ownership and Modal cost are adjudicated in distinct commands. Neither
//! command produces an experiment outcome or permission to send again.
use crate::{calibration_admission::Ticket, execution as ex, *};
use lab_accounting as accounting;
use sha2::{Digest, Sha256};

pub const COMMAND: &str = "catechism_calibration.disposition";
pub const SETTLE: &str = "catechism_calibration.settle_unsent";
pub const PRECREATE: &str = "catechism_calibration.dispose_precreate";
pub const SETTLE_PRECREATE: &str = "catechism_calibration.settle_no_sandbox";
pub fn is_precreate(kind: &str) -> bool { matches!(kind, PRECREATE | SETTLE_PRECREATE) }
pub fn command_types(replacement: bool) -> [&'static str; 2] {
    if replacement { [PRECREATE, SETTLE_PRECREATE] } else { [COMMAND, SETTLE] }
}
pub const KIND: &str = "catechism_calibration_disposition";

pub fn is_command(v: &str) -> bool {
    matches!(v, COMMAND | SETTLE | PRECREATE | SETTLE_PRECREATE)
}
fn need(b: bool) -> Result<(), LabError> {
    if b {
        Ok(())
    } else {
        Err(conflict("pre-provider calibration disposition differs"))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub attempt_id: String,
    pub proof_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zero_charge_sha256: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Disposition {
    pub command_id: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub ticket_sha256: String,
    pub proof_sha256: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub consumption_head: String,
    pub capacity_released: bool,
    pub cost_settled: bool,
    pub zero_charge_sha256: Option<String>,
}

pub fn command_id(kind: &str, attempt: &str) -> Result<String, LabError> {
    validate_id(attempt)?;
    let name = match kind {
        COMMAND => "disposition",
        SETTLE => "settle-unsent",
        PRECREATE => "precreate",
        SETTLE_PRECREATE => "settle-no-sandbox",
        _ => return Err(invalid("unknown CPU disposition")),
    };
    Ok(format!(
        "calibration-{name}-{:x}",
        Sha256::digest(attempt.as_bytes())
    ))
}
pub fn request(c: &Envelope) -> Result<Request, LabError> {
    let p: Request = serde_json::from_value(c.payload.clone())
        .map_err(|_| invalid("invalid CPU disposition request"))?;
    validate_digest(&p.proof_sha256)?;
    if let Some(h) = &p.zero_charge_sha256 {
        validate_digest(h)?;
    }
    need(
        c.command_id == command_id(&c.command_type, &p.attempt_id)?
            && c.expected_head.is_some()
            && p.zero_charge_sha256.is_some() == matches!(c.command_type.as_str(), SETTLE | SETTLE_PRECREATE),
    )?;
    Ok(p)
}
pub fn retained(r: &impl StateReader, attempt: &str) -> Result<Option<Disposition>, LabError> {
    retained_as(r, attempt, COMMAND)
}

/// Read only a replacement that failed before entering its sandbox create RPC.
pub fn precreate(r: &impl StateReader, attempt: &str) -> Result<Option<Disposition>, LabError> {
    retained_as(r, attempt, PRECREATE)
}

fn retained_as(r: &impl StateReader, attempt: &str, kind: &str) -> Result<Option<Disposition>, LabError> {
    let Some(e) = read(r, &key(KIND, attempt))? else {
        return Ok(None);
    };
    let p: Disposition = parse_stored(&e.data)?;
    for v in [&p.proof_sha256, &p.ticket_sha256, &p.consumption_head] {
        validate_digest(v)?;
    }
    for v in [&p.execution_id, &p.worker_id, &p.consumption_command_id] {
        validate_id(v)?;
    }
    if let Some(pin) = &p.zero_charge_sha256 {
        validate_digest(pin)?;
    }
    need(
        p.attempt_id == attempt
            && e.kind == KIND
            && e.key == key(KIND, attempt)
            && e.version == if p.cost_settled { 2 } else { 1 }
            && p.command_id == command_id(kind, attempt)?
            && p.capacity_released
            && p.cost_settled == p.zero_charge_sha256.is_some()
            && p.consumption_sequence > 0,
    )?;
    Ok(Some(p))
}
pub(crate) fn collected(
    r: &impl StateReader,
    id: &str,
    run: &ex::ExecutionData,
) -> Result<Option<Disposition>, LabError> {
    let (kind, attempt) = if id.starts_with("calibration-disposition-") {
        (COMMAND, run.first_attempt_id.as_str())
    } else if id.starts_with("calibration-precreate-") {
        let prior = command_id(COMMAND, &run.first_attempt_id)?;
        need(run.current_attempt_id != run.first_attempt_id && run.first_collection_id.as_deref() == Some(prior.as_str()))?;
        let binding = crate::calibration_replacement::retained(r, &run.current_attempt_id)?
            .ok_or_else(|| corrupt("missing disposed replacement binding"))?;
        crate::calibration_replacement::check_execution(&binding, run)?;
        let attempt = if binding.selection.predecessor.is_some() {
            // The enrolled predecessor's receipt stays readable after a new
            // attempt starts. This profile covers just that first replacement.
            run.ledger.attempts()[1].id()
        } else { run.current_attempt_id.as_str() };
        (PRECREATE, attempt)
    } else { return Ok(None); };
    let d = retained_as(r, attempt, kind)?.ok_or_else(|| corrupt("missing CPU disposition"))?;
    let a = run.ledger.attempts().iter().find(|v| v.id()==attempt)
        .ok_or_else(|| corrupt("missing disposed attempt"))?;
    need(
        id == d.command_id
            && d.execution_id == run.execution_id
            && run.resource_class == ex::ResourceClass::Cpu
            && a.id() == d.attempt_id
            && a.status() == accounting::Status::Failed
            && a.settled() == d.cost_settled
            && a.known_cost() == d.cost_settled.then_some(accounting::Money::ZERO),
    )?;
    Ok(Some(d))
}

/// Evidence identities are re-established from the original start and private
/// observations by the Store, including during replay.
pub fn decide(
    c: &Envelope,
    r: &impl StateReader,
    t: &Ticket,
    consume: &Envelope,
    seq: u64,
    head: &str,
) -> Result<Transition, LabError> {
    validate_envelope(c)?;
    let p = request(c)?;
    let pin = t.digest()?;
    let (ee, mut run) = ex::execution(r, &t.execution_id)?;
    let (ae, mut attempt) = ex::attempt(r, &t.attempt_id)?;
    let budget = key("budget", &t.budget_id);
    let dk = key(KIND, &t.attempt_id);
    let marker = required(r, &key("calibration_ticket_use", &consume.command_id))?;
    crate::calibration_admission::check_start_marker(
        &marker,
        &pin,
        &request_hash(consume)?,
        &t.attempt_id,
    )?;
    need(
        p.attempt_id == t.attempt_id
            && seq > 0
            && validate_digest(head).is_ok()
            && required(r, "lab:control")?.data["paused"] == true
            && run.ledger.accepted_result_id().is_none()
            && t.prepare(
                crate::calibration_admission::Stage::ConsumeStart,
                consume.preconditions.clone(),
            )? == *consume,
    )?;
    for k in [&ee.key, &ae.key, &budget, &marker.key, &dk, "lab:control"] {
        require_precondition(c, k)?;
    }
    for (k, v) in &c.preconditions {
        need(read(r, k)?.map_or(0, |e| e.version) == *v)?;
    }
    for phase in ["create", "task", "status"] {
        need(crate::sandbox::phase(r, &t.attempt_id, phase)?.is_none())?;
    }
    let precreate = is_precreate(&c.command_type);
    let original = run.clone();
    if precreate {
        let binding = crate::calibration_replacement::retained(r, &t.attempt_id)?
            .ok_or_else(|| conflict("missing pre-create replacement binding"))?;
        crate::calibration_replacement::check_execution(&binding, &run)?;
        let first = command_id(COMMAND, &binding.original_attempt_id)?;
        let first_row = &run.ledger.attempts()[0];
        need(binding.successor.digest()? == pin && run.first_collection_id.as_deref()==Some(first.as_str())
            && !run.hard_conflict && first_row.settled() && first_row.status()==accounting::Status::Failed
            && first_row.known_cost()==Some(accounting::Money::ZERO))?;
    }
    let [disposition, settle] = command_types(precreate);
    if c.command_type == settle {
        let mut d =
            retained_as(r, &t.attempt_id, disposition)?.ok_or_else(|| conflict("no prior CPU disposition"))?;
        need(
            !d.cost_settled
                && !run.hard_conflict
                && d.execution_id == t.execution_id
                && d.worker_id == t.worker_id
                && run.current_attempt_id == t.attempt_id
                && (precreate || run.first_collection_id.as_ref() == Some(&d.command_id))
                && attempt.collection_id.as_ref() == Some(&d.command_id)
                && d.ticket_sha256 == pin
                && d.proof_sha256 == p.proof_sha256
                && d.consumption_head == head
                && d.consumption_sequence == seq
                && d.consumption_command_id == consume.command_id,
        )?;
        run.ledger = if precreate {
            accounting::project_zero_sandbox_compute(&run.ledger, &t.attempt_id)
        } else { accounting::project_zero_cost_pretransport_failure(&run.ledger, &t.attempt_id) }
            .map_err(|_| conflict("calibration financial evidence conflicts with held ledger"))?;
        d.cost_settled = true;
        d.zero_charge_sha256 = p.zero_charge_sha256;
        return Ok(Transition {
            writes: vec![
                ex::budget_delta(r, &original, &run)?,
                changed(ee, to_value(run)?)?,
                changed(required(r, &dk)?, to_value(d)?)?,
            ],
            outcome: if precreate {
                json!({"attempt_id":t.attempt_id,"modal_sandbox_compute_nano_usd":0,"settled":true,"worker_changed":false,"dispatch_authorized":false})
            } else { json!({"attempt_id":t.attempt_id,"modal_charge_nano_usd":0,"settled":true,"worker_changed":false,"dispatch_authorized":false}) },
        });
    }
    if precreate { crate::calibration_collection::validate_current_ownership(t, &run, &attempt, consume)?; }
    else { crate::calibration_collection::validate_ownership(t, &run, &attempt, consume)?; }
    absent(r, &dk)?;
    let we = required(r, &key("worker", &t.worker_id))?;
    let ce = required(r, "resource_capacity:cpu")?;
    let mut w: ex::WorkerData = parse_stored(&we.data)?;
    let mut capacity: ex::CapacityData = parse_stored(&ce.data)?;
    require_precondition(c, &we.key)?;
    require_precondition(c, &ce.key)?;
    let existing = match (precreate, run.ledger.attempts()) {
        (false, [first]) => first,
        (true, [_, second]) => second,
        _ => return Err(conflict("CPU disposition attempt count differs")),
    };
    need(
        w.worker_id == t.worker_id
            && w.active_attempt_id.as_deref() == Some(t.attempt_id.as_str())
            && capacity.resource_class == ex::ResourceClass::Cpu
            && capacity
                .active_attempt_ids
                .iter()
                .filter(|a| **a == t.attempt_id)
                .count()
                == 1
            && !existing.settled()
            && existing.known_cost().is_none()
            && run.ledger.settled_spend() == accounting::Money::ZERO,
    )?;
    run.ledger = accounting::project_remote_collection(
        &run.ledger,
        &t.attempt_id,
        accounting::Status::Failed,
        false,
    )
    .map_err(|_| conflict("consumed CPU accounting disagrees"))?;
    need(
        accounting::execution_contribution(&run.ledger)
            .map_err(|_| corrupt("invalid adjudicated accounting contribution"))?
            == accounting::execution_contribution(&original.ledger)
                .map_err(|_| corrupt("invalid original accounting contribution"))?,
    )?;
    if !precreate { run.first_collection_id = Some(c.command_id.clone()); }
    attempt.collection_id = Some(c.command_id.clone());
    attempt.status = ex::AttemptStatus::Failed;
    w.active_attempt_id = None;
    capacity.active_attempt_ids.retain(|a| a != &t.attempt_id);
    let d = Disposition {
        command_id: c.command_id.clone(),
        execution_id: t.execution_id.clone(),
        attempt_id: t.attempt_id.clone(),
        worker_id: t.worker_id.clone(),
        ticket_sha256: pin,
        proof_sha256: p.proof_sha256,
        consumption_command_id: consume.command_id.clone(),
        consumption_sequence: seq,
        consumption_head: head.into(),
        capacity_released: true,
        cost_settled: false,
        zero_charge_sha256: None,
    };
    Ok(Transition {
        writes: vec![
            changed(ee, to_value(run)?)?,
            changed(ae, to_value(attempt)?)?,
            changed(we, to_value(w)?)?,
            changed(ce, to_value(capacity)?)?,
            created(KIND, &t.attempt_id, to_value(d)?),
        ],
        outcome: if precreate {
            json!({"attempt_id":t.attempt_id,"sandbox_create":"excluded","external_contact":"unknown","capacity_released":true,
                "settled":false,"holds_released":false,"scientific_claim":false,"dispatch_authorized":false})
        } else { json!({"attempt_id":t.attempt_id,"dispatch":"excluded_before_provider","capacity_released":true,
            "settled":false,"holds_released":false,"scientific_claim":false,"dispatch_authorized":false}) },
    })
}
