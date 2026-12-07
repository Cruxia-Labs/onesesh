//! Release unused publishing capacity of an immutable, settled Tiny result.
use super::*;
use lab_accounting as accounting;

pub const COMMAND: &str = "tiny_storage.close_completed_v1";
pub const KIND: &str = "policy_tiny_result_closure";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub execution_id: String,
    pub collection_id: String,
    pub receipt_sha256: String,
    pub publication_binding_sha256: String,
    pub charged: Limits,
}

pub fn request(c: &Envelope) -> Result<Request, LabError> {
    if c.command_type != COMMAND {
        return Err(invalid("unexpected Tiny storage command"));
    }
    let q: Request = payload(&c.payload)?;
    validate_id(&q.execution_id)?;
    validate_id(&q.collection_id)?;
    validate_digest(&q.receipt_sha256)?;
    validate_digest(&q.publication_binding_sha256)?;
    Ok(q)
}

pub fn closure_key(id: &str) -> String {
    key(KIND, id)
}

/// The store reconstructs the evidence independently from canonical artifact
/// bytes and the physical per-binding journal, both on commit and on reopen.
pub fn close(
    c: &Envelope,
    r: &impl StateReader,
    observed: &Request,
) -> Result<Transition, LabError> {
    let req = request(c)?;
    if req != *observed {
        return Err(conflict("Tiny terminal custody evidence changed"));
    }
    for (k, v) in &c.preconditions {
        if read(r, k)?.map_or(0, |row| row.version) != *v {
            return Err(conflict("Tiny closure version changed"));
        }
    }
    let allocated = required(r, &key(RESULT_ALLOCATION, &req.execution_id))?;
    let a: ResultAllocation = parse_stored(&allocated.data)?;
    let marker = required(r, MIGRATION_KEY)?;
    let m: Migration = parse_stored(&marker.data)?;
    let usage = required(r, &key(RESULT_USAGE, &m.plan_sha256))?;
    let mut u: VariableUsage = parse_stored(&usage.data)?;
    let cap = required(r, "resource_capacity:cpu")?;
    let capacity: execution::CapacityData = parse_stored(&cap.data)?;
    let (er, e) = execution::execution(r, &req.execution_id)?;
    let (ar, at) = execution::attempt(r, &e.current_attempt_id)?;
    let (cr, col) = execution::local_collection(r, &req.collection_id)?;
    let closed = closure_key(&req.execution_id);
    for k in [
        &allocated.key,
        &usage.key,
        &cap.key,
        &marker.key,
        &er.key,
        &ar.key,
        &cr.key,
        &closed,
    ] {
        require_precondition(c, k)?;
    }
    require_precondition(c, "lab:control")?;
    absent(r, &closed)?;
    let b = &col.binding;
    if required(r, "lab:control")?.data != json!({"paused":true})
        || marker.version != 1
        || allocated.version != 1
        || cr.version != 1
        || a.execution_id != e.execution_id
        || a.instrument_sha256 != e.instrument_sha256
        || a.plan_sha256 != m.plan_sha256
        || a.ordinal == 0
        || a.ordinal > u.used
        || e.hard_conflict
        || e.resource_class != execution::ResourceClass::Cpu
        || e.ledger.needs_reconciliation()
        || e.ledger.nominal_reservation() != accounting::Money::ZERO
        || e.ledger.status() != accounting::Status::Completed
        || !e.ledger.attempts().iter().all(|attempt| attempt.settled())
        || e.first_collection_id.as_deref() != Some(req.collection_id.as_str())
        || at.collection_id.as_deref() != Some(req.collection_id.as_str())
        || at.status != execution::AttemptStatus::Completed
        || at.execution_id != e.execution_id
        || capacity.resource_class != execution::ResourceClass::Cpu
        || capacity.active_attempt_ids.contains(&at.attempt_id)
        || b.outcome != execution::LocalOutcome::Completed
        || b.attempt_id != at.attempt_id
        || b.execution_id != e.execution_id
        || b.receipt_sha256 != req.receipt_sha256
        || b.instrument_sha256 != e.instrument_sha256
        || b.request_sha256 != e.request_sha256
        || b.specification_sha256 != e.specification_sha256
    {
        return Err(conflict(
            "Tiny closure requires settled completed owned output",
        ));
    }
    let maximum = match (
        a.ordinal <= m.accounting.legacy_allocations,
        a.publication_limits,
    ) {
        (true, None) => m.accounting.legacy_share,
        (false, Some(limit)) if m.accounting.legacy_share.contains(limit) => limit,
        _ => return Err(conflict("Tiny closure allocation generation differs")),
    };
    let released = difference(maximum, req.charged)?;
    let net = u.net(&m.accounting)?;
    if !difference(net, released)?.contains(m.accounting.unattributed_charged) {
        return Err(conflict("Tiny closure would release unattributed charges"));
    }
    if u.expanded_public_file_ceiling.is_none() {
        u.schema_version = 3;
    }
    u.released = Some(u.released.unwrap_or(ZERO).checked_add(released)?);
    u.net(&m.accounting)?;
    let proof = json!({"schema_version":1,"custody":req,"attempt_id":at.attempt_id,
        "ordinal":a.ordinal,"maximum":maximum,"released":released,"result_plan_sha256":m.plan_sha256});
    Ok(Transition {
        writes: vec![
            changed(usage, to_value(u)?)?,
            created(KIND, &req.execution_id, proof),
        ],
        outcome: json!({"public_storage_released":released,"execution_id":req.execution_id}),
    })
}
