//! Read-only, portable staging instructions for an already observed calibration task.
use super::{
    calibration_collection as original, calibration_phases, conflict, exact, invalid, stdout,
};
use crate::{replacement_fence_wire as fence, storage, SqlReader, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{execution, sandbox, worker_gate::SandboxIdentityV1, LabError, StateReader};
use rusqlite::Connection;
use serde_json::{json, Value};

fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict(
            "no open calibration staging handoff for this investigation",
        ))
    }
}
fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str, LabError> {
    v[name]
        .as_str()
        .ok_or_else(|| invalid("calibration staging reference missing"))
}
fn read_archive(archives: &ArchiveStore, pin: &str, maximum: usize) -> Result<Value, LabError> {
    lab_core::validate_digest(pin)?;
    let bytes = archives.read(pin).map_err(storage)?;
    need(bytes.len() <= maximum && sagrada_lab::sha256(&bytes) == pin)?;
    original::wire(&bytes, maximum)
}
fn expires(start: u64, now: u64) -> Result<u64, LabError> {
    let end = start
        .checked_add(3600)
        .ok_or_else(|| invalid("calibration staging expiry overflow"))?;
    need(start > 0 && start <= now && now < end)?;
    Ok(end)
}
impl Store {
    /// Authenticated operator access is supplied by the private service. No receipt,
    /// credential or provider reply is returned to the workstation.
    pub fn calibration_staging_packet(
        &self,
        investigation_id: &str,
        attempt_id: &str,
    ) -> Result<Value, LabError> {
        let tip = self.info()?;
        let rows = SqlReader(&self.connection);
        need(sandbox::phase(&rows, attempt_id, "status")?.is_none())?;
        let packet = retained_packet(
            &rows,
            &self.connection,
            &tip.generation,
            tip.sequence,
            &self.artifacts,
            &self.private_artifacts,
            &self.private_archives,
            investigation_id,
            attempt_id,
            fence::utc()?,
        )?;
        need(self.info()? == tip)?;
        Ok(packet)
    }
}

/// Reconstruct the exact packet at its original issue time during collection and replay.
pub(super) fn retained_packet(
    rows: &impl StateReader,
    db: &Connection,
    generation: &str,
    through: u64,
    artifacts: &ArtifactStore,
    protected: &ArtifactStore,
    private: &ArchiveStore,
    investigation_id: &str,
    attempt_id: &str,
    now: u64,
) -> Result<Value, LabError> {
    lab_core::validate_id(investigation_id)?;
    lab_core::validate_id(attempt_id)?;
    let (_, attempt) = execution::attempt(rows, attempt_id)?;
    let (_, exec) = execution::execution(rows, &attempt.execution_id)?;
    need(
        attempt.status == execution::AttemptStatus::StartConsumed
            && exec.current_attempt_id == attempt_id
            && !exec.hard_conflict
            && exec.investigation_id.as_deref() == Some(investigation_id),
    )?;
    let identity = sandbox::created_task_identity(rows, attempt_id)?
        .ok_or_else(|| conflict("a committed create and task observation is required"))?;
    let phase = |name: &str| {
        sandbox::phase(rows, attempt_id, name)?
            .map(|(_, v)| v)
            .ok_or_else(|| conflict("missing committed staging observation"))
    };
    let create = phase("create")?;
    let task = phase("task")?;
    need(
        create.state == "created"
            && task.state == "task_observed"
            && create.on_time
            && task.on_time
            && create.source_original == task.source_original
            && create.observation_id == task.observation_id
            && create.consumption_command_id == task.consumption_command_id
            && create.consumption_sequence == task.consumption_sequence,
    )?;
    let (phase_cmd, committed) =
        original::committed(db, &task.observation_id, generation, through)?;
    need(
        phase_cmd.command_type == calibration_phases::COMMAND
            && phase_cmd.payload == json!({"attempt_id":attempt_id,"stage":"task"})
            && committed.outcome["source_sha256"] == task.source_original.sha256
            && committed.outcome["sandbox_id"] == identity.sandbox_id
            && committed.outcome["task_id"] == identity.task_id,
    )?;

    let journal = read_archive(private, &task.source_original.sha256, 65536)?;
    let jq = field(&journal["query"], "sha256")?;
    let jr = field(&journal["reply"], "sha256")?;
    let query = read_archive(private, jq, 65536)?;
    let reply = read_archive(private, jr, 32 * 1024 * 1024)?;
    let selected = field(&journal, "selection_sha256")?;
    need(
        journal["schema"] == "catechism-calibration-worker-observation/1"
            && journal["generation"] == generation
            && journal["attempt_id"] == attempt_id
            && query["expected_task_id"].is_null()
            && query["sandbox_id"] == identity.sandbox_id
            && reply["task_id"] == identity.task_id
            && reply["state"] == "task_observed",
    )?;
    let (ticket, consumed, receipt, created) = original::observed_owner(
        generation, attempt_id, selected, &query, &reply, db, through, rows, private,
    )?;
    need(
        ticket.investigation_id == investigation_id
            && ticket.execution_id == exec.execution_id
            && ticket.scope_id == exec.scope_id
            && ticket.worker_id == attempt.worker_id.as_deref().unwrap_or("")
            && consumed.command_id == task.consumption_command_id
            && receipt.sequence == task.consumption_sequence,
    )?;
    let spec = artifacts
        .read(&ticket.specification_sha256)
        .map_err(storage)?;
    let instrument = artifacts.read(&ticket.instrument_sha256).map_err(storage)?;
    let request = artifacts.read(&ticket.request_sha256).map_err(storage)?;
    lab_core::calibration_replacement::verify_enrolled_inputs(
        rows,
        &ticket,
        &spec,
        &instrument,
        &request,
    )?;
    let tool = lab_core::decode_record_json(&instrument)?;
    let selection = lab_core::decode_record_json(&request)?;
    need(selection["attempt_id"] == exec.first_attempt_id)?;
    let app = field(&tool, "app_id")?;
    need(
        tool["timeout_seconds"] == 3600 && tool["sandbox_create_sha256"] == create.prepared.sha256,
    )?;
    let ack = exact(
        protected,
        create
            .raw_response
            .as_ref()
            .ok_or_else(|| invalid("missing create original"))?,
    )?;
    let identity: SandboxIdentityV1 = identity;
    need(
        super::native_create_observation::olmo_create_identity(&ack, app)? == identity.sandbox_id,
    )?;
    let task_raw = exact(
        protected,
        task.raw_response
            .as_ref()
            .ok_or_else(|| invalid("missing task original"))?,
    )?;
    let mut remainder = ack.as_slice();
    stdout::field(&mut remainder)?;
    stdout::verify_bootstrap_target(&identity, &ack[..ack.len() - remainder.len()], &task_raw)?;
    let lower = read_archive(private, field(&created, "sender_selection_sha256")?, 32768)?;
    let use_marker = rows
        .entity(&format!("calibration_ticket_use:{}", consumed.command_id))?
        .ok_or_else(|| invalid("missing calibration source binding"))?;
    let ticket_pin = ticket.digest()?;
    need(
        use_marker.data["ticket_sha256"] == ticket_pin
            && use_marker.data["attempt_id"] == attempt_id
            && use_marker.data["request_hash"] == receipt.request_hash,
    )?;
    let source = read_archive(private, field(&use_marker.data, "source_sha256")?, 65536)?;
    let challenge = read_archive(private, field(&source, "challenge_sha256")?, 4096)?;
    let binding = lab_core::calibration_replacement::retained(rows, attempt_id)?;
    let chained = binding
        .as_ref()
        .is_some_and(|v| v.selection.predecessor.is_some());
    need(
        source["schema"]
            == if chained {
                "catechism-calibration-start-source/2"
            } else {
                "catechism-calibration-start-source/1"
            }
            && (!chained
                || source["tls_witness_sha256"]
                    .as_str()
                    .is_some_and(|v| lab_core::validate_digest(v).is_ok()))
            && source["tip"]["generation"] == generation
            && challenge["schema"] == "catechism-calibration-source-challenge/1"
            && challenge["generation"] == generation
            && challenge["head"] == source["tip"]["head"],
    )?;
    let start = challenge["issued_unix_seconds"]
        .as_u64()
        .ok_or_else(|| invalid("missing start clock"))?;

    let end = expires(start, now)?;
    let mut packet = json!({"schema":"catechism-calibration-staging/1","generation":generation,
            "investigation_id":investigation_id,"attempt_id":attempt_id,"execution_id":ticket.execution_id,
            "ticket_sha256":ticket_pin,"request_sha256":ticket.request_sha256,"selection":selection,
            "app_id":app,"sandbox_create_sha256":create.prepared.sha256,"sandbox_id":identity.sandbox_id,
            "task_id":identity.task_id,"workspace_id":field(&lower,"expected_workspace_id")?,
            "workspace_name":field(&lower,"expected_workspace_name")?,"start_issued_unix_seconds":start,
            "server_unix_seconds":now,"expires_unix_seconds":end});
    if let Some(binding) = binding {
        packet["schema"] = json!("catechism-calibration-staging/2");
        packet["replacement"] = json!(binding.selection);
    }
    Ok(packet)
}
#[cfg(test)]
mod tests {
    #[test]
    fn staging_read_spends_the_original_hour() {
        assert_eq!(super::expires(100, 3699).unwrap(), 3700);
        assert!(super::expires(100, 3700).is_err());
        assert!(super::expires(100, 99).is_err());
        assert!(super::expires(u64::MAX, u64::MAX).is_err());
    }
}
