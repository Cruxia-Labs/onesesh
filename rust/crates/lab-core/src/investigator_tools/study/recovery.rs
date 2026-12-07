//! Qualify the complete local attempt history when a study evaluation needed recovery.
use super::*;

fn valid_member(
    first: bool,
    last: bool,
    recorded_first: Option<&str>,
    collection: &str,
    reason: Option<&str>,
    status: execution::AttemptStatus,
) -> bool {
    use execution::AttemptStatus::{Completed, Failed, Refused};
    (recorded_first == Some(collection)) == first
        && (if first { reason.is_none() } else { reason.is_some_and(|s| !s.trim().is_empty()) })
        && (if last { status == Completed } else { matches!(status, Failed | Refused) })
}

pub(super) fn capture(
    reader: &impl StateReader,
    ex: &execution::ExecutionData,
    accepted: &crate::evaluation::AcceptedEvaluationData,
    facts: &mut Vec<Entity>,
) -> Result<(), LabError> {
    let history = ex.ledger.attempts();
    if history.first().map(|a| a.id()) != Some(ex.first_attempt_id.as_str())
        || history.last().map(|a| a.id()) != Some(accepted.attempt_id.as_str())
        || ex.first_collection_id.is_none()
    {
        return Err(conflict("study evaluation ledger endpoints differ"));
    }
    if history.len() == 1 {
        if ex.first_collection_id.as_deref() != Some(accepted.collection_id.as_str()) {
            return Err(conflict("single study evaluation collection differs"));
        }
        return Ok(());
    }
    let mut last_consumption = 0;
    for (i, entry) in history.iter().enumerate() {
        let (attempt_row, attempt) = execution::attempt(reader, entry.id())?;
        let collection_id = attempt.collection_id.as_deref()
            .ok_or_else(|| conflict("study recovery attempt missing collection"))?;
        let (collection_row, collection) = execution::local_collection(reader, collection_id)?;
        let binding = &collection.binding;
        let last = i + 1 == history.len();
        if !entry.settled()
            || attempt.execution_id != ex.execution_id
            || !valid_member(i == 0, last, ex.first_collection_id.as_deref(), collection_id,
                             attempt.recovery_reason.as_deref(), attempt.status)
            || (last && collection_id != accepted.collection_id)
            || binding.execution_id != ex.execution_id
            || binding.attempt_id != attempt.attempt_id
            || binding.specification_sha256 != ex.specification_sha256
            || binding.instrument_sha256 != ex.instrument_sha256
            || binding.request_sha256 != ex.request_sha256
            || binding.consumption_sequence <= last_consumption
        {
            return Err(conflict("study recovery history differs from accepted evaluation"));
        }
        last_consumption = binding.consumption_sequence;
        // The caller already captures the accepted attempt.
        if !last { facts.push(attempt_row); }
        facts.push(collection_row);
    }
    Ok(())
}
