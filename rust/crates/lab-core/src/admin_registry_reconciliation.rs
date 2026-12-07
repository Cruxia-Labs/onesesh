//! One terminal readback of the corrected OCI publication. The Store attests
//! the original sender journal and retained registry evidence before admission.
use super::*;
use crate::admin_registry_policy as policy;

pub const CORRECTED_UNKNOWN: &str = "registry-native-b90ff554cc60cc6af70f2e17d10ff4de";
const READ: &str = "oci-correction1-terminal-read";
const PUBLISHED: &str = "registry-readback-b90ff554cc60cc6af70f2e17d10ff4de";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    attempt_id: String,
    original_observation_id: String,
}

pub fn reconciliation_ids(attempt: &str) -> Result<(String, String), LabError> {
    let run = policy::corrected_id(policy::ORIGINAL_TARGET_SEMANTIC)?;
    if attempt != format!("oci-{run}-attempt") {
        return Err(conflict(
            "reconciliation requires the single corrected publication attempt",
        ));
    }
    Ok((READ.into(), PUBLISHED.into()))
}

pub(super) fn validate(c: &Envelope) -> Result<(), LabError> {
    let q: Request = payload(&c.payload)?;
    reconciliation_ids(&q.attempt_id)?;
    if q.original_observation_id != CORRECTED_UNKNOWN {
        return Err(conflict("different original corrected observation"));
    }
    Ok(())
}

pub(super) fn decide(
    c: &Envelope,
    r: &impl StateReader,
    evidence: Option<&Evidence>,
    cap: &AdministrativeCoreContext,
) -> Result<Transition, LabError> {
    let q: Request = payload(&c.payload)?;
    let (read_id, observation_id) = reconciliation_ids(&q.attempt_id)?;
    let Some(Evidence::ReconcilePublication {
        original_observation_id,
        receipt,
        readback_manifest,
    }) = evidence
    else {
        return Err(invalid("verified original-linked OCI readback required"));
    };
    require_precondition(c, &key("admin_registry_observation", CORRECTED_UNKNOWN))?;
    let first = original_observation(r, &q.attempt_id)?;
    let (_, execution) = ex::execution(r, &first.execution_id)?;
    let b = execution
        .admin_registry
        .as_ref()
        .ok_or_else(|| conflict("administrative execution absent"))?;
    let run = policy::corrected_id(&semantic_sha256(&execution.specification_sha256)?)?;
    policy::Selection::check_actors(
        &run,
        &first.execution_id,
        &q.attempt_id,
        Some(&first.worker_id),
    )?;
    let d = original(r, &execution, cap)?;
    let allowance = d
        .document
        .image_read_allowance
        .as_ref()
        .ok_or_else(|| conflict("original OCI read allowance absent"))?;
    if original_observation_id != CORRECTED_UNKNOWN
        || q.original_observation_id != CORRECTED_UNKNOWN
        || first.observation_id != CORRECTED_UNKNOWN
        || first != observation(r, CORRECTED_UNKNOWN)?
        || first.outcome != Outcome::Unknown
        || execution.first_collection_id.is_some()
        || execution.first_attempt_id != q.attempt_id
        || execution.current_attempt_id != q.attempt_id
        || b.declaration.owner_id != policy::CORRECTED_OWNER
        || b.declaration.sender_source_sha256 != policy::CORRECTED_SENDER
        || b.declaration.implementation_directive.sha256 != policy::CORRECTED_DIRECTIVE
        || b.declaration.implementation_directive.size_bytes != 1083
        || execution.budget_id != "legacy"
        || execution.reservation_nano_usd.get() != 2_000_000_000
        || execution.hard_conflict
        || execution.ledger.attempts().len() != 1
        || execution.ledger.attempts()[0].settled()
        || first.receipt.sha256 == receipt.sha256
        || receipt.size_bytes > allowance.maximum_response_bytes
        || readback_manifest.len() as u64 > allowance.maximum_response_bytes
    {
        return Err(conflict(
            "corrected unknown, readback, original hold or enrolled read bound differs",
        ));
    }
    // No remote call occurs here. Debit the original read and store its terminal
    // evidence atomically, including when control is paused and the sender expired.
    let read_request = ReadRequest {
        attempt_id: q.attempt_id.clone(),
        read_id: read_id.clone(),
        original_observation_id: first.observation_id.clone(),
    };
    let read = ReadData {
        read_id: read_id.clone(),
        execution_id: first.execution_id.clone(),
        attempt_id: q.attempt_id.clone(),
        worker_id: first.worker_id.clone(),
        consumption_command_id: first.consumption_command_id.clone(),
        request_sha256: first.request_sha256.clone(),
        enrollment_id: first.enrollment_id.clone(),
        original_observation_id: first.observation_id.clone(),
        original_receipt: first.receipt.clone(),
        maximum_response_bytes: allowance.maximum_response_bytes,
        timeout_seconds: allowance.maximum_timeout_seconds,
        observation_id: None,
    };
    let debited = admit_read(c, r, &read_request, &read, cap, Some(&observation_id))?;
    let observation_request = ObserveRequest {
        attempt_id: q.attempt_id,
        observation_id: observation_id.clone(),
    };
    let published = Observation {
        observation_id,
        outcome: Outcome::Published,
        receipt: receipt.clone(),
        read_id: Some(read_id.clone()),
        ..first
    };
    let mut committed = apply_observation(
        c,
        r,
        &observation_request,
        &published,
        &Some(readback_manifest.clone()),
        cap,
        Some(debited.writes),
    )?;
    committed.outcome["original_observation_id"] = CORRECTED_UNKNOWN.into();
    committed.outcome["read_id"] = read_id.into();
    committed.outcome["allocation_debited"] = true.into();
    Ok(committed)
}

/// Verify the original terminal publication or the single atomic reconciliation
/// whose read grant still points to the immutable original UNKNOWN.
pub fn check_publication_lineage(
    r: &impl StateReader,
    attempt: &str,
    published: &Observation,
) -> Result<(), LabError> {
    let first = original_observation(r, attempt)?;
    if published.outcome != Outcome::Published || published.attempt_id != attempt {
        return Err(conflict("completed publication belongs to another attempt"));
    }
    if first == *published && published.read_id.is_none() {
        return Ok(());
    }
    let (read_id, observation_id) = reconciliation_ids(attempt)?;
    let row = required(r, &key("admin_registry_read", &read_id))?;
    let link: ReadData = parse_stored(&row.data)?;
    let (_, a) = ex::attempt(r, attempt)?;
    let (_, e) = ex::execution(r, &first.execution_id)?;
    let expected = Observation {
        observation_id: observation_id.clone(),
        read_id: Some(read_id.clone()),
        receipt: published.receipt.clone(),
        outcome: Outcome::Published,
        ..first.clone()
    };
    if first.outcome != Outcome::Unknown
        || first.observation_id != CORRECTED_UNKNOWN
        || first != observation(r, CORRECTED_UNKNOWN)?
        || published != &expected
        || published.receipt.sha256 == first.receipt.sha256
        || row.version != 1
        || link.read_id != read_id
        || link.execution_id != first.execution_id
        || link.attempt_id != attempt
        || link.worker_id != first.worker_id
        || link.consumption_command_id != first.consumption_command_id
        || link.request_sha256 != first.request_sha256
        || link.enrollment_id != first.enrollment_id
        || link.original_observation_id != first.observation_id
        || link.original_receipt != first.receipt
        || link.observation_id.as_deref() != Some(&observation_id)
        || a.status != ex::AttemptStatus::Completed
        || a.collection_id.as_deref() != Some(&observation_id)
        || e.current_attempt_id != attempt
        || e.first_collection_id != a.collection_id
    {
        return Err(conflict(
            "verified readback does not link to the original corrected publication",
        ));
    }
    Ok(())
}
