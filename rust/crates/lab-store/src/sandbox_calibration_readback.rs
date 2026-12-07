//! Prepare a result from original provider phases and the enrolled collector's log bytes.
//! This read cannot release a slot, settle funds or promote a caller's log frames.
use super::{
    calibration_result, conflict, exact, invalid, native_create_observation, prepare_read, stdout,
};
use crate::{storage, Receipt, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{calibration_admission::Ticket, StateReader};
use lab_core::{execution as ex, sandbox as phases, LabError};
use serde_json::json;

fn sha(data: &[u8]) -> String {
    sagrada_lab::sha256(data)
}

impl Store {
    pub(crate) fn calibration_readback_candidate(
        &self,
        attempt_id: &str,
        log_request: &[u8],
        log_frames: &[Vec<u8>],
    ) -> Result<(Vec<u8>, Vec<u8>), LabError> {
        let tip = self.info()?;
        let rows = SqlReader(&self.connection);
        let (_, attempt) = ex::attempt(&rows, attempt_id)?;
        let consume = attempt
            .consumption_command_id
            .as_deref()
            .ok_or_else(|| conflict("missing start"))?;
        let receipt = self
            .receipt(consume)?
            .ok_or_else(|| conflict("missing original start receipt"))?;
        let ticket_pin = receipt.outcome["calibration_ticket_sha256"]
            .as_str()
            .ok_or_else(|| invalid("start lacks private calibration ticket"))?;
        let ticket = self.archived_calibration_ticket(ticket_pin)?;
        let result = derive(
            &rows,
            &self.artifacts,
            &self.private_artifacts,
            &tip.generation,
            &ticket,
            &receipt,
            attempt_id,
            log_request,
            log_frames,
        )?;
        if self.info()? != tip {
            return Err(conflict("ledger changed during calibration result read"));
        }
        Ok(result)
    }
}

/// Verify original phases and output against the state at this exact decision.
/// Replay supplies its historical reader; custody is established by its caller.
pub(super) fn derive(
    rows: &impl StateReader,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    generation: &str,
    ticket: &Ticket,
    receipt: &Receipt,
    attempt_id: &str,
    log_request: &[u8],
    log_frames: &[Vec<u8>],
) -> Result<(Vec<u8>, Vec<u8>), LabError> {
    let (result, proof, _) = derive_terminal(
        rows,
        artifacts,
        private,
        generation,
        ticket,
        receipt,
        attempt_id,
        Some((log_request, log_frames)),
    )?;
    Ok((
        result.ok_or_else(|| invalid("missing successful calibration output"))?,
        proof,
    ))
}

/// Verify original phases and output against the state at this exact decision.
/// Replay supplies its historical reader; custody is established by its caller.
pub(super) fn derive_terminal(
    rows: &impl StateReader,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    generation: &str,
    ticket: &Ticket,
    receipt: &Receipt,
    attempt_id: &str,
    logs: Option<(&[u8], &[Vec<u8>])>,
) -> Result<(Option<Vec<u8>>, Vec<u8>, i32), LabError> {
    let (result,proof,terminal)=derive_owned_terminal(rows,artifacts,private,generation,ticket,receipt,attempt_id,logs,None)?;
    Ok((result,proof,terminal.exit_code().ok_or_else(||invalid("missing verified process exit"))?))
}

pub(super) fn derive_owned_terminal(
    rows: &impl StateReader,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    generation: &str,
    ticket: &Ticket,
    receipt: &Receipt,
    attempt_id: &str,
    logs: Option<(&[u8], &[Vec<u8>])>,
    timeout: Option<lab_core::calibration_collection::ProviderTimeout>,
) -> Result<(Option<Vec<u8>>, Vec<u8>, lab_core::calibration_collection::TerminalOutcome), LabError> {
    let (_, attempt) = ex::attempt(rows, attempt_id)?;
    let (_, execution) = ex::execution(rows, &attempt.execution_id)?;
    if execution.current_attempt_id != attempt_id
        || execution.resource_class != ex::ResourceClass::Cpu
        || execution.hard_conflict
        || attempt.status != ex::AttemptStatus::StartConsumed
        || attempt.collection_id.is_some()
    {
        return Err(conflict("calibration does not own a pending CPU result"));
    }
    let consume = attempt
        .consumption_command_id
        .as_deref()
        .ok_or_else(|| conflict("missing start"))?;
    if receipt.command_id != consume
        || receipt.outcome["calibration_ticket_sha256"] != ticket.digest()?
    {
        return Err(invalid("different committed calibration consumption"));
    }
    if ticket.generation != generation
        || ticket.execution_id != execution.execution_id
        || ticket.attempt_id != attempt_id
        || Some(&ticket.worker_id) != attempt.worker_id.as_ref()
        || Some(&ticket.investigation_id) != execution.investigation_id.as_ref()
        || ticket.scope_id != execution.scope_id
        || ticket.plan_sha256 != execution.plan_sha256
        || ticket.budget_id != execution.budget_id
        || execution.reservation_nano_usd.get() != ticket.reservation_nano_usd
        || ticket.specification_sha256 != execution.specification_sha256
        || ticket.instrument_sha256 != execution.instrument_sha256
        || ticket.request_sha256 != execution.request_sha256
    {
        return Err(invalid("calibration owner differs from the original start"));
    }
    let spec = artifacts
        .read(&execution.specification_sha256)
        .map_err(storage)?;
    let instrument = artifacts
        .read(&execution.instrument_sha256)
        .map_err(storage)?;
    let selection = artifacts.read(&execution.request_sha256).map_err(storage)?;
    lab_core::calibration_replacement::verify_enrolled_inputs(rows, ticket, &spec, &instrument, &selection)?;
    if lab_core::decode_record_json(&selection)?["attempt_id"] != execution.first_attempt_id {
        return Err(invalid("calibration scientific attempt differs from the execution's original selection"));
    }
    let tool = lab_core::decode_record_json(&instrument)?;
    let identity = phases::created_task_identity(rows, attempt_id)?
        .ok_or_else(|| conflict("original sandbox and task unavailable"))?;
    let phase = |name: &str, state: &str| -> Result<phases::PhaseObservation, LabError> {
        let (_, p) = phases::phase(rows, attempt_id, name)?
            .ok_or_else(|| conflict("missing provider observation"))?;
        if p.state != state
            || !p.on_time
            || p.sandbox_id.as_ref() != Some(&identity.sandbox_id)
            || p.consumption_command_id != consume
            || p.consumption_sequence != receipt.sequence
        {
            return Err(invalid("calibration phase belongs to a different start"));
        }
        Ok(p)
    };
    let load = |phase: &phases::PhaseObservation| {
        exact(
            private,
            phase
                .raw_response
                .as_ref()
                .ok_or_else(|| invalid("missing provider original"))?,
        )
    };
    let create = phase("create", "created")?;
    let task = phase("task", "task_observed")?;
    let status = phase("status", "terminal")?;
    if tool["sandbox_create_sha256"].as_str() != Some(create.prepared.sha256.as_str())
        || task.task_id.as_ref() != Some(&identity.task_id)
        || task.prepared.sha256 != sha(&prepare_read("task", &identity.sandbox_id)?)
        || status.prepared.sha256 != sha(&prepare_read("status", &identity.sandbox_id)?)
    {
        return Err(invalid("calibration provider request or task changed"));
    }
    let (ack, raw_task, wait) = (load(&create)?, load(&task)?, load(&status)?);
    let app = tool["app_id"]
        .as_str()
        .ok_or_else(|| invalid("missing enrolled Modal app"))?;
    if native_create_observation::olmo_create_identity(&ack, app)? != identity.sandbox_id {
        return Err(invalid("original calibration create names another sandbox"));
    }
    // Validate the complete ACK first. The task decoder also expects its basic sandbox ID field.
    let mut rest = ack.as_slice();
    stdout::field(&mut rest)?;
    stdout::verify_bootstrap_target(&identity, &ack[..ack.len() - rest.len()], &raw_task)?;
    let app = (!rest.is_empty()).then_some(app);
    let mut proof = json!({"sandbox_id":identity.sandbox_id,"task_id":identity.task_id,
        "execution_id":ticket.execution_id,"attempt_id":attempt_id,"selection_sha256":ticket.request_sha256,
        "create_request_sha256":create.prepared.sha256,"create_response_sha256":sha(&ack),
        "task_response_sha256":sha(&raw_task),"status_response_sha256":sha(&wait)});
    use lab_core::calibration_collection::TerminalOutcome;
    let (result, outcome) = if let Some(reason)=timeout {
        if logs.is_some() || super::calibration_timeout::wait(&wait,app)?!=reason {
            return Err(invalid("provider timeout differs from retained sandbox wait"));
        }
        proof["schema"]=json!("catechism-calibration-provider-timeout/1");
        proof["provider_terminal"]=json!(reason);
        (None,TerminalOutcome::ProviderTimeout(reason))
    } else if let Some((log_request, log_frames)) = logs {
        stdout::successful_olmo_wait(&wait, app)?;
        let result =
            calibration_result::decode(&identity, &ticket.request_sha256, log_request, log_frames)?;
        proof["schema"] = json!("catechism-calibration-transport-proof/1");
        proof["result_sha256"] = json!(sha(&result));
        proof["stdout_request_sha256"] = json!(sha(log_request));
        proof["stdout_eof"] = json!(true);
        proof["stdout_frame_sha256s"] =
            json!(log_frames.iter().map(|b| sha(b)).collect::<Vec<_>>());
        (Some(result), TerminalOutcome::ProcessExit(0))
    } else {
        let code = explicit_failed_exit(&wait, app)?;
        proof["schema"] = json!("catechism-calibration-terminal-failure/1");
        (None, TerminalOutcome::ProcessExit(code))
    };
    proof["exit_code"] = json!(outcome.exit_code());
    if let Some(binding) = lab_core::calibration_replacement::retained(rows, attempt_id)? {
        if let Some(exit)=outcome.exit_code(){
            proof["schema"] = json!(if exit == 0 { "catechism-calibration-transport-proof/2" } else { "catechism-calibration-terminal-failure/2" });
        }
        proof["replacement"] = json!(binding.selection);
    }
    Ok((
        result,
        lab_core::canonical_artifact_record_bytes_v1(&proof)?,
        outcome,
    ))
}

/// Modal 1.4.2 SandboxWaitResponse. Proto3 scalar defaults and the SDK's
/// synthesized 124/137 values are insufficient evidence of a process exit.
pub(super) fn explicit_failed_exit(
    mut wait: &[u8],
    create_app: Option<&str>,
) -> Result<i32, LabError> {
    use stdout::Field;
    let err = || invalid("calibration wait lacks an explicit nonzero terminal process exit");
    if wait.is_empty() || wait.len() > 8192 {
        return Err(err());
    }
    let (mut result, mut details) = (None, None);
    while !wait.is_empty() {
        match stdout::field(&mut wait)? {
            (1, Field::Bytes(v)) if result.is_none() => result = Some(v),
            (2, Field::Bytes(v)) if details.is_none() => details = Some(v),
            _ => return Err(err()),
        }
    }
    let result = result.ok_or_else(err)?;
    if let Some(mut outer) = details {
        let (mut repeated, mut application) = (None, None);
        while !outer.is_empty() {
            match stdout::field(&mut outer)? {
                (1, Field::Bytes(v)) if repeated.is_none() => repeated = Some(v),
                (2, Field::Bytes(v)) if application.is_none() => application = Some(v),
                _ => return Err(err()),
            }
        }
        if repeated != Some(result) || application != Some(create_app.ok_or_else(err)?.as_bytes()) {
            return Err(err());
        }
    }
    let (mut inner, mut status, mut exit) = (result, None, None);
    while !inner.is_empty() {
        match stdout::field(&mut inner)? {
            (1, Field::Int(n)) if status.is_none() => status = Some(n),
            (3, Field::Int(n)) if exit.is_none() => {
                exit = Some(i32::try_from(n as i64).map_err(|_| err())?)
            }
            (1 | 3, _) => return Err(err()),
            _ => (),
        }
    }
    match (status, exit) {
        (Some(1..=7), Some(code)) if code != 0 => Ok(code),
        _ => Err(err()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_exit_requires_real_pinned_sdk_nonzero_field_and_terminal_status() {
        // Exact wire bytes from modal_proto 1.4.2 SandboxWaitResponse.
        assert_eq!(
            explicit_failed_exit(&[10, 4, 8, 2, 24, 9], None).unwrap(),
            9
        );
        assert_eq!(
            explicit_failed_exit(
                &[10, 13, 8, 2, 24, 249, 255, 255, 255, 255, 255, 255, 255, 255, 1],
                None
            )
            .unwrap(),
            -7
        );
        for wire in [
            &[10, 2, 8, 4][..],
            &[10, 2, 8, 3],
            &[10, 2, 8, 1],
            &[10, 2, 24, 1],
            &[10, 4, 8, 8, 24, 1],
            &[10, 4, 8, 2, 24, 0],
        ] {
            assert!(explicit_failed_exit(wire, None).is_err());
        }
        assert!(explicit_failed_exit(&[10, 6, 8, 2, 24, 9, 24, 1], None).is_err());
    }
}
