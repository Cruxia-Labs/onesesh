//! The stopped first publication and the single owner-approved corrected run.
use super::*;
use crate::admin_registry_policy as policy;

const AMOUNT: i64 = 2_000_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    attempt_id: String,
    original_observation_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retirement {
    original: Observation,
    stopped_observation_id: String,
    receipt: remote::ObjectRef,
}

pub fn retirement_key(attempt_id: &str) -> Result<String, LabError> {
    validate_id(attempt_id)?;
    Ok(key("admin_registry_retirement", attempt_id))
}

pub(super) fn validate(c: &Envelope) -> Result<(), LabError> {
    let q: Request = payload(&c.payload)?;
    if q.attempt_id != policy::ORIGINAL_ATTEMPT
        || q.original_observation_id != policy::ORIGINAL_OBSERVATION
    {
        return Err(invalid(
            "partial retirement requires the selected original attempt and observation",
        ));
    }
    Ok(())
}

fn original_execution_id() -> String {
    format!("oci-{}-execution", policy::ORIGINAL_TARGET_SEMANTIC)
}

pub(super) fn preconditions(c: &Envelope) -> Result<(), LabError> {
    for k in [
        retirement_key(policy::ORIGINAL_ATTEMPT)?,
        key("attempt", policy::ORIGINAL_ATTEMPT),
        key("execution", &original_execution_id()),
        key("execution_spec", policy::ORIGINAL_TARGET_SEMANTIC),
    ] {
        require_precondition(c, &k)?;
    }
    Ok(())
}

fn original_binding(e: &ex::ExecutionData) -> Result<&Binding, LabError> {
    let b = e
        .admin_registry
        .as_ref()
        .ok_or_else(|| conflict("original administrative binding absent"))?;
    let attempt = e
        .ledger
        .attempts()
        .first()
        .ok_or_else(|| corrupt("original financial attempt missing"))?;
    if e.execution_id != original_execution_id()
        || e.budget_id != "legacy"
        || e.first_attempt_id != policy::ORIGINAL_ATTEMPT
        || e.current_attempt_id != e.first_attempt_id
        || e.hard_conflict
        || e.ledger.attempts().len() != 1
        || semantic_sha256(&e.specification_sha256)? != policy::ORIGINAL_TARGET_SEMANTIC
        || b.declaration.sender_source_sha256 != policy::LEGACY_SENDER
        || b.declaration.owner_id != "olmo-publication-8839d8a32975"
        || b.declaration.implementation_directive.sha256 != policy::DIRECTIVE
        || b.declaration.implementation_directive.size_bytes != 733
        || attempt.reservation().get() != AMOUNT
        || attempt.settled()
        || attempt.known_cost().is_some()
        || e.reservation_nano_usd.get() != AMOUNT
    {
        return Err(conflict(
            "original publication binding or unresolved financial hold differs",
        ));
    }
    Ok(b)
}

pub(super) fn retire(
    c: &Envelope,
    r: &impl StateReader,
    evidence: Option<&Evidence>,
    cap: &AdministrativeCoreContext,
) -> Result<Transition, LabError> {
    validate(c)?;
    let Some(Evidence::RetirePartial {
        original_observation_id,
        receipt,
    }) = evidence
    else {
        return Err(invalid("verified stopped publisher original required"));
    };
    if original_observation_id != policy::ORIGINAL_OBSERVATION {
        return Err(conflict("stopped proof selects another observation"));
    }
    object(receipt)?;
    let key_retired = retirement_key(policy::ORIGINAL_ATTEMPT)?;
    for k in [
        &key_retired,
        &original_observation_key(policy::ORIGINAL_ATTEMPT)?,
        &key("admin_registry_observation", original_observation_id),
    ] {
        require_precondition(c, k)?;
    }
    absent(r, &key_retired)?;
    let original = original_observation(r, policy::ORIGINAL_ATTEMPT)?;
    let (_, e) = ex::execution(r, &original.execution_id)?;
    let b = original_binding(&e)?;
    if original != observation(r, original_observation_id)?
        || original.outcome != Outcome::Unknown
        || original.receipt == *receipt
        || original.enrollment_id != b.enrollment_id
        || original.request_sha256 != e.request_sha256
        || original.read_id.is_some()
        || e.first_collection_id.is_some()
    {
        return Err(conflict(
            "retirement requires the original consumed unknown publication",
        ));
    }
    let stopped = Observation {
        observation_id: policy::RETIRED_OBSERVATION.into(),
        receipt: receipt.clone(),
        outcome: Outcome::Failed,
        ..original.clone()
    };
    let retirement = Retirement {
        original,
        stopped_observation_id: stopped.observation_id.clone(),
        receipt: receipt.clone(),
    };
    let marker = created(
        "admin_registry_retirement",
        policy::ORIGINAL_ATTEMPT,
        to_value(retirement)?,
    );
    let q = ObserveRequest {
        attempt_id: stopped.attempt_id.clone(),
        observation_id: stopped.observation_id.clone(),
    };
    let mut result = apply_observation(c, r, &q, &stopped, &None, cap, Some(vec![marker]))?;
    result.outcome["original_observation_id"] = policy::ORIGINAL_OBSERVATION.into();
    result.outcome["sender_retired"] = true.into();
    Ok(result)
}

pub(crate) fn check_retired_original(r: &impl StateReader, i: &Instrument) -> Result<(), LabError> {
    let marker = required(r, &retirement_key(policy::ORIGINAL_ATTEMPT)?)?;
    let retired: Retirement = parse_stored(&marker.data)?;
    let original = original_observation(r, policy::ORIGINAL_ATTEMPT)?;
    let (_, old) = ex::execution(r, &original_execution_id())?;
    let (_, attempt) = ex::attempt(r, policy::ORIGINAL_ATTEMPT)?;
    let first = original_binding(&old)?;
    let index = required(r, &key("execution_spec", policy::ORIGINAL_TARGET_SEMANTIC))?;
    let index_data: ex::SemanticData = parse_stored(&index.data)?;
    let stopped = observation(r, policy::RETIRED_OBSERVATION)?;
    let (_, fresh) = paid::data(r, &i.purpose.enrollment_id)?;
    if marker.version != 1
        || retired.original != original
        || original.observation_id != policy::ORIGINAL_OBSERVATION
        || original.outcome != Outcome::Unknown
        || retired.stopped_observation_id != stopped.observation_id
        || retired.receipt != stopped.receipt
        || stopped.outcome != Outcome::Failed
        || stopped.execution_id != old.execution_id
        || attempt.status != ex::AttemptStatus::Failed
        || attempt.collection_id.as_deref() != Some(policy::RETIRED_OBSERVATION)
        || old.first_collection_id != attempt.collection_id
        || index.version != 1
        || index_data.investigation_id.is_some()
        || index_data.semantic_sha256 != policy::ORIGINAL_TARGET_SEMANTIC
        || index_data.execution_id != old.execution_id
        || index_data.specification_sha256 != old.specification_sha256
        || old.specification_sha256 != specification_sha256(&i.purpose)?
        || first.declaration.target != i.purpose.declaration.target
        || first.enrollment_id == i.purpose.enrollment_id
        || fresh.document.retained_hold_floor_nano_usd.get() < i128::from(AMOUNT)
    {
        return Err(conflict(
            "corrected publication requires its retired predecessor and outstanding hold",
        ));
    }
    Ok(())
}
