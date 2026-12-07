//! Terminal collection of a paid, single-attempt CPU calibration. The trusted
//! producer verifies original provider messages and complete bytes before calling
//! this transition. This module has no HTTP or generic evidence decoder.
use crate::{
    calibration_admission::{Stage, Ticket},
    execution as ex, *,
};
use lab_accounting as accounting;
use sha2::{Digest, Sha256};

pub const COMMAND: &str = "catechism_calibration.collect";
pub const KIND: &str = "catechism_calibration_collection";
pub const SCHEMA: &str = "catechism-calibration-external-collection/1";
pub const PROVIDER_TERMINAL_SCHEMA:&str = "catechism-calibration-external-collection/2";
pub const OPERATIONAL_SCHEMA: &str = "catechism-calibration-external-collection/3";
pub const TIMEOUT_REFERENCE: &str = "catechism-provider-timeout-reference/1";
pub const CHANNEL: &str = "qualified_modal_sandbox_channel_v1";
pub const NAMED_OPERATOR: &str = "qualified_named_operator_modal_read_v1";
pub const COST: &str = "remote_external_cost_unknown_v1";

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn collection_id(attempt: &str) -> Result<String, LabError> {
    validate_id(attempt)?;
    Ok(format!("cx-calibration-{}", digest(attempt.as_bytes())))
}
fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict("external calibration terminal custody differs"))
    }
}
/// An enumerated provider condition. Neither variant describes a process exit.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
pub enum ProviderTimeout { SandboxTimeout, IdleTimeout }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalOutcome { ProcessExit(i32), ProviderTimeout(ProviderTimeout) }
impl From<i32> for TerminalOutcome {
    fn from(exit:i32)->Self { Self::ProcessExit(exit) }
}
impl TerminalOutcome {
    pub fn exit_code(self)->Option<i32> {
        match self { Self::ProcessExit(code)=>Some(code),Self::ProviderTimeout(_)=>None }
    }
    pub fn provider_timeout(self)->Option<ProviderTimeout> {
        match self { Self::ProcessExit(_)=>None,Self::ProviderTimeout(reason)=>Some(reason) }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub grant_id: String,
    pub grant_version: u64,
    pub sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Collect {
    pub collection_id: String,
    pub attempt_id: String,
    pub outputs: BTreeMap<String, Output>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TimeoutReference {
    pub schema: String,
    pub status_receipt_id: String,
    pub status_response_sha256: String,
}

fn timeout_reference(rows: &impl StateReader, attempt: &str) -> Result<TimeoutReference, LabError> {
    let (_, status) = sandbox::phase(rows, attempt, "status")?
        .ok_or_else(|| conflict("missing original terminal phase"))?;
    let id = format!("calibration-status-{}", digest(attempt.as_bytes()));
    let response = status.raw_response.ok_or_else(|| conflict("missing terminal response"))?;
    need(status.observation_id == id && status.state == "terminal" && response.size_bytes > 0)?;
    validate_digest(&response.sha256)?;
    Ok(TimeoutReference { schema: TIMEOUT_REFERENCE.into(), status_receipt_id: id,
        status_response_sha256: response.sha256 })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    pub schema: String,
    pub qualification_profile: String,
    pub cost_profile: String,
    pub collection_id: String,
    pub investigation_id: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub ticket_sha256: String,
    pub request_sha256: String,
    pub exit_code: Option<i32>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub provider_terminal: Option<ProviderTimeout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_evidence: Option<TimeoutReference>,
    pub outputs: BTreeMap<String, Output>,
}
impl Collection {
    pub fn attempt_status(&self) -> ex::AttemptStatus {
        if self.exit_code == Some(0) {
            ex::AttemptStatus::Completed
        } else {
            ex::AttemptStatus::Failed
        }
    }
}

/// Only a trusted collector may supply these physically verified originals.
/// The exit code is from the owned Modal wait. A caller's claimed exit status
/// or unverified log stream cannot be used to construct production evidence.
pub struct Evidence<'a, T = i32> {
    pub ticket: &'a Ticket,
    pub consumed: &'a Envelope,
    pub consumption_sequence: u64,
    pub result: Option<&'a [u8]>,
    pub transport_proof: &'a [u8],
    pub observed_exit_code: T,
}

fn validate_outputs(outputs: &BTreeMap<String, Output>, success: bool) -> Result<(), LabError> {
    let proof = outputs
        .get("transport_proof")
        .ok_or_else(|| invalid("missing calibration proof output"))?;
    let expected_count = if success { 2 } else { 1 };
    need(outputs.len() == expected_count && outputs.contains_key("result") == success)?;
    if let Some(result) = outputs.get("result") {
        need(result.grant_id != proof.grant_id && result.sha256 != proof.sha256)?;
    }
    for v in outputs.values() {
        validate_id(&v.grant_id)?;
        validate_digest(&v.sha256)?;
        need(v.grant_version > 0)?;
    }
    Ok(())
}

pub fn request(c: &Envelope) -> Result<Collect, LabError> {
    let p: Collect = payload(&c.payload)?;
    need(
        c.command_type == COMMAND
            && c.command_id == p.collection_id
            && p.collection_id == collection_id(&p.attempt_id)?,
    )?;
    if let Some(projection) = p.projection.as_deref() {
        need(projection == TIMEOUT_REFERENCE && p.outputs.is_empty())?;
    } else {
        validate_outputs(&p.outputs, p.outputs.contains_key("result"))?;
    }
    Ok(p)
}

fn validate_artifact(
    reader: &impl StateReader,
    c: &Envelope,
    investigation: &str,
    binding: &Output,
    bytes: &[u8],
) -> Result<(), LabError> {
    let (entity, grant) = science::scientific_grant(reader, &binding.grant_id)?;
    provider::require_not_private(reader, &binding.sha256)?;
    need(
        !bytes.is_empty()
            && bytes.len() as u64 == grant.size_bytes
            && digest(bytes) == binding.sha256
            && entity.kind == "scientific_grant"
            && entity.version == binding.grant_version
            && c.preconditions.get(&entity.key) == Some(&entity.version)
            && grant.investigation_id == investigation
            && grant.active
            && grant.provider_disclosure == Some(false)
            && grant.artifact_sha256 == binding.sha256,
    )
}

fn check_phases(
    r: &impl StateReader,
    evidence: &Evidence<'_, impl Copy>,
    proof: &Value,
) -> Result<(), LabError> {
    let t = evidence.ticket;
    let sandbox = proof["sandbox_id"]
        .as_str()
        .ok_or_else(|| invalid("missing sandbox identity"))?;
    let task = proof["task_id"]
        .as_str()
        .ok_or_else(|| invalid("missing worker task identity"))?;
    validate_id(sandbox)?;
    validate_id(task)?;
    need(
        sandbox.starts_with("sb-")
            && sandbox.len() > 3
            && task.starts_with("ta-")
            && task.len() > 3,
    )?;
    for (name, wanted) in [
        ("create", "created"),
        ("task", "task_observed"),
        ("status", "terminal"),
    ] {
        let (_, ph) = sandbox::phase(r, &t.attempt_id, name)?
            .ok_or_else(|| conflict("original calibration phase missing"))?;
        let raw = ph
            .raw_response
            .ok_or_else(|| conflict("original calibration response missing"))?;
        validate_digest(&raw.sha256)?;
        need(
            ph.on_time
                && ph.state == wanted
                && ph.sandbox_id.as_deref() == Some(sandbox)
                && ph.consumption_command_id == evidence.consumed.command_id
                && ph.consumption_sequence == evidence.consumption_sequence
                && raw.size_bytes > 0
                && proof[format!("{name}_response_sha256")] == raw.sha256
                && (name != "task" || ph.task_id.as_deref() == Some(task))
                && (name != "create"
                    || (ph.prepared.size_bytes > 0
                        && proof["create_request_sha256"] == ph.prepared.sha256)),
        )?;
    }
    Ok(())
}

fn check_proof(
    r: &impl StateReader,
    e: &Evidence<'_,impl Copy + Into<TerminalOutcome>>,
    outputs: &BTreeMap<String, Output>,
) -> Result<(), LabError> {
    // Bounds match the result-frame envelope. The proof carries at most
    // 8,192 hexadecimal frame digests plus the fixed attribution fields.
    need(
        e.result
            .is_none_or(|v| (1..=8 * 1024 * 1024).contains(&v.len()))
            && (1..=1024 * 1024).contains(&e.transport_proof.len()),
    )?;
    let p = decode_record_json(e.transport_proof)?;
    let terminal=e.observed_exit_code.into();
    let timeout=terminal.provider_timeout();
    need(
        canonical_artifact_record_bytes_v1(&p)? == e.transport_proof
            && p["execution_id"] == e.ticket.execution_id
            && p["attempt_id"] == e.ticket.attempt_id
            && p["selection_sha256"] == e.ticket.request_sha256
            && p.get("exit_code")==Some(&json!(terminal.exit_code())),
    )?;
    let mut fields = vec![
        "schema",
        "sandbox_id",
        "task_id",
        "execution_id",
        "attempt_id",
        "selection_sha256",
        "exit_code",
        "create_request_sha256",
        "create_response_sha256",
        "task_response_sha256",
        "status_response_sha256",
    ];
    if let Some(kind)=timeout {
        fields.push("provider_terminal");
        need(p["schema"]=="catechism-calibration-provider-timeout/1" && p["provider_terminal"]==json!(kind) && p["exit_code"].is_null())?;
    }
    let named=timeout.is_some() || matches!(p["schema"].as_str(),Some("catechism-calibration-transport-proof/3"|"catechism-calibration-terminal-failure/3"));
    if named {
        fields.push("terminal_custody");
        let custody=&p["terminal_custody"];
        let keys=custody.as_object().ok_or_else(||invalid("missing operator custody"))?;
        need(keys.len()==5 && custody["origin"]=="named_mac_operator")?;
        for key in ["collector_sha256","observation_sha256","early_journal_sha256","terminal_journal_sha256"]{
            validate_digest(custody[key].as_str().ok_or_else(||invalid("missing operator custody digest"))?)?;
        }
        let phase = |name|sandbox::phase(r,&e.ticket.attempt_id,name)?.ok_or_else(||conflict("missing original calibration phase"));
        need(custody["early_journal_sha256"]==phase("task")?.1.source_original.sha256
            && custody["early_journal_sha256"]==phase("create")?.1.source_original.sha256
            && custody["terminal_journal_sha256"]==phase("status")?.1.source_original.sha256
            && custody["early_journal_sha256"]!=custody["terminal_journal_sha256"])?;
    }
    let replacement = crate::calibration_replacement::retained(r, &e.ticket.attempt_id)?;
    if let Some(binding) = &replacement {
        fields.push("replacement");
        need(p["replacement"] == json!(binding.selection) && binding.successor.digest()? == e.ticket.digest()?)?;
    }
    validate_digest(
        p["create_request_sha256"]
            .as_str()
            .ok_or_else(|| invalid("missing create digest"))?,
    )?;
    if terminal.exit_code() == Some(0) {
        fields.extend([
            "result_sha256",
            "stdout_request_sha256",
            "stdout_eof",
            "stdout_frame_sha256s",
        ]);
        need(
            p["schema"] == if named {"catechism-calibration-transport-proof/3"} else if replacement.is_some() {"catechism-calibration-transport-proof/2"} else {"catechism-calibration-transport-proof/1"}
                && p["stdout_eof"] == true
                && p["result_sha256"] == outputs["result"].sha256,
        )?;
        let frames = p["stdout_frame_sha256s"]
            .as_array()
            .ok_or_else(|| invalid("missing log digests"))?;
        need((1..=8192).contains(&frames.len()))?;
        validate_digest(
            p["stdout_request_sha256"]
                .as_str()
                .ok_or_else(|| invalid("missing stdout request digest"))?,
        )?;
        for frame in frames {
            validate_digest(
                frame
                    .as_str()
                    .ok_or_else(|| invalid("invalid log digest"))?,
            )?;
        }
    } else if timeout.is_none() {
        need(p["schema"] == if named {"catechism-calibration-terminal-failure/3"} else if replacement.is_some() {"catechism-calibration-terminal-failure/2"} else {"catechism-calibration-terminal-failure/1"})?;
    }
    let object = p
        .as_object()
        .ok_or_else(|| invalid("missing proof object"))?;
    need(object.len() == fields.len() && fields.iter().all(|name| object.contains_key(*name)))?;
    check_phases(r, e, &p)
}

pub(crate) fn validate_ownership(
    t: &Ticket,
    run: &ex::ExecutionData,
    attempt: &ex::AttemptData,
    consumed: &Envelope,
) -> Result<(), LabError> {
    need(run.first_attempt_id == t.attempt_id && run.first_collection_id.is_none())?;
    validate_current_ownership(t, run, attempt, consumed)
}

pub(crate) fn validate_current_ownership(
    t: &Ticket,
    run: &ex::ExecutionData,
    attempt: &ex::AttemptData,
    consumed: &Envelope,
) -> Result<(), LabError> {
    need(
        t.prepare(Stage::ConsumeStart, consumed.preconditions.clone())? == *consumed
            && t.execution_id == run.execution_id
            && attempt.attempt_id == t.attempt_id
            && attempt.execution_id == run.execution_id
            && run.scientific_owner()? == t.investigation_id
            && run.resource_class == ex::ResourceClass::Cpu
            && !run.hard_conflict
            && run.admin_registry.is_none()
            && run.provisioning.is_none()
            && run.current_attempt_id == t.attempt_id
            && run.request_sha256 == t.request_sha256
            && run.scope_id == t.scope_id
            && run.plan_sha256 == t.plan_sha256
            && run.budget_id == t.budget_id
            && run.specification_sha256 == t.specification_sha256
            && run.instrument_sha256 == t.instrument_sha256
            && run.reservation_nano_usd.get() == catechism_calibration::RESERVATION
            && run.reservation_nano_usd.get() == t.reservation_nano_usd
            && attempt.status == ex::AttemptStatus::StartConsumed
            && attempt.collection_id.is_none()
            && attempt.worker_id.as_deref() == Some(&t.worker_id)
            && attempt.consumption_command_id.as_deref() == Some(&consumed.command_id),
    )
}

fn check_replacement_lineage(r: &impl StateReader, run: &ex::ExecutionData, attempt: &str, ticket: &str) -> Result<(), LabError> {
    let binding = crate::calibration_replacement::retained(r, attempt)?
        .ok_or_else(|| invalid("missing calibration replacement lineage"))?;
    let first_collection = crate::calibration_disposition::command_id(crate::calibration_disposition::COMMAND, &binding.original_attempt_id)?;
    need(binding.selection.replacement_ticket_sha256 == ticket
        && binding.execution_id == run.execution_id
        && binding.original_attempt_id == run.first_attempt_id
        && run.first_collection_id.as_deref() == Some(first_collection.as_str()))
}

/// Trusted Store producer calls this again under its SQLite transaction. Replays
/// use retained originals. Current operating grants may close after dispatch.
pub fn transition(
    c: &Envelope,
    r: &impl StateReader,
    e: &Evidence<'_,impl Copy + Into<TerminalOutcome>>,
) -> Result<Transition, LabError> {
    validate_envelope(c)?;
    let p = request(c)?;
    let t = e.ticket;
    let pin = t.digest()?;
    let terminal=e.observed_exit_code.into();
    let success = terminal.exit_code()==Some(0);
    need(
        c.command_type == COMMAND
            && c.command_id == p.collection_id
            && p.collection_id == collection_id(&t.attempt_id)?
            && p.attempt_id == t.attempt_id
            && e.consumption_sequence > 0
            && e.result.is_some() == success,
    )?;
    let operational = p.projection.as_deref() == Some(TIMEOUT_REFERENCE);
    if operational {
        need(terminal.provider_timeout().is_some() && e.result.is_none() && p.outputs.is_empty())?;
    } else {
        validate_outputs(&p.outputs, success)?;
    }
    let (ae, mut attempt) = ex::attempt(r, &p.attempt_id)?;
    let (ee, mut run) = ex::execution(r, &t.execution_id)?;
    if run.first_attempt_id == t.attempt_id {
        validate_ownership(t, &run, &attempt, e.consumed)?;
    } else {
        check_replacement_lineage(r, &run, &t.attempt_id, &pin)?;
        validate_current_ownership(t, &run, &attempt, e.consumed)?;
    }
    let marker = required(r, &key("calibration_ticket_use", &e.consumed.command_id))?;
    crate::calibration_admission::check_start_marker(&marker,&pin,&request_hash(e.consumed)?,&t.attempt_id)?;
    let we = required(r, &key("worker", &t.worker_id))?;
    let mut worker: ex::WorkerData = parse_stored(&we.data)?;
    let ce = required(r, "resource_capacity:cpu")?;
    let mut cap: ex::CapacityData = parse_stored(&ce.data)?;
    need(
        worker.worker_id == t.worker_id
            && worker.active_attempt_id.as_deref() == Some(&t.attempt_id)
            && cap.resource_class == ex::ResourceClass::Cpu
            && cap
                .active_attempt_ids
                .iter()
                .filter(|v| v.as_str() == t.attempt_id)
                .count()
                == 1,
    )?;
    let terminal_key = key(KIND, &p.collection_id);
    let budget_key = key("budget", &run.budget_id);
    for k in [
        &ee.key,
        &ae.key,
        &we.key,
        &ce.key,
        &budget_key,
        &marker.key,
        &terminal_key,
    ] {
        require_precondition(c, k)?;
    }
    for (k, v) in &c.preconditions {
        need(read(r, k)?.map_or(0, |row| row.version) == *v)?;
    }
    absent(r, &terminal_key)?;
    check_proof(r, e, &p.outputs)?;
    let operational_evidence = if operational {
        Some(timeout_reference(r, &t.attempt_id)?)
    } else {
        validate_artifact(r, c, &t.investigation_id, &p.outputs["transport_proof"], e.transport_proof)?;
        None
    };
    if let Some(bytes) = e.result {
        validate_artifact(r, c, &t.investigation_id, &p.outputs["result"], bytes)?;
    }
    let original = run.clone();
    let status = if success {
        accounting::Status::Completed
    } else {
        accounting::Status::Failed
    };
    run.ledger =
        accounting::project_remote_collection(&run.ledger, &attempt.attempt_id, status, false)
            .map_err(|_| {
                conflict("external calibration completion differs from consumed accounting")
            })?;
    let contribution = |ledger: &accounting::ExecutionLedger| {
        accounting::execution_contribution(ledger)
            .map_err(|_| corrupt("invalid calibration accounting contribution"))
    };
    need(contribution(&original.ledger)? == contribution(&run.ledger)?)?;
    let collection = Collection {
        schema: if operational { OPERATIONAL_SCHEMA } else if terminal.provider_timeout().is_some() {
            PROVIDER_TERMINAL_SCHEMA
        } else { SCHEMA }.into(),
        qualification_profile: if decode_record_json(e.transport_proof)?.get("terminal_custody").is_some(){NAMED_OPERATOR}else{CHANNEL}.into(),
        cost_profile: COST.into(),
        collection_id: p.collection_id.clone(),
        investigation_id: t.investigation_id.clone(),
        execution_id: t.execution_id.clone(),
        attempt_id: t.attempt_id.clone(),
        worker_id: t.worker_id.clone(),
        consumption_command_id: e.consumed.command_id.clone(),
        consumption_sequence: e.consumption_sequence,
        ticket_sha256: pin,
        request_sha256: t.request_sha256.clone(),
        exit_code: terminal.exit_code(),
        provider_terminal: terminal.provider_timeout(),
        operational_evidence,
        outputs: p.outputs,
    };
    attempt.status = collection.attempt_status();
    attempt.collection_id = Some(p.collection_id.clone());
    run.first_collection_id.get_or_insert_with(|| p.collection_id.clone());
    worker.active_attempt_id = None;
    cap.active_attempt_ids.retain(|id| id != &t.attempt_id);
    let mut outcome=json!({"collection_id":p.collection_id,"attempt_id":t.attempt_id,"status":collection.attempt_status(),
            "capacity_released":true,"cost_profile":COST,"settled":false,"holds_released":false,
            "scientific_claim":false,"dispatch_authorized":false});
    if let Some(timeout)=collection.provider_terminal {
        outcome["provider_terminal"]=json!(timeout);
        outcome["exit_code"]=Value::Null;
    }

    Ok(Transition {
        writes: vec![
            ex::budget_delta(r, &original, &run)?,
            changed(ee, to_value(run)?)?,
            changed(ae, to_value(attempt)?)?,
            changed(we, to_value(worker)?)?,
            changed(ce, to_value(cap)?)?,
            created(KIND, &p.collection_id, to_value(&collection)?),
        ],
        outcome,
    })
}

/// Historical validation uses the immutable collection, so later revocation
/// of a grant cannot erase an execution. A new evidence read checks grants.
pub(crate) fn collected(
    r: &impl StateReader,
    id: &str,
    run: &ex::ExecutionData,
) -> Result<Option<Collection>, LabError> {
    if !id.starts_with("cx-calibration-") {
        return Ok(None);
    }
    let Some(row) = read(r, &key(KIND, id))? else {
        return Ok(None);
    };
    let c: Collection = parse_stored(&row.data)?;
    need(
        row.kind == KIND
            && row.version == 1
            && match c.provider_terminal {
                None => c.schema==SCHEMA && c.exit_code.is_some() && c.operational_evidence.is_none(),
                Some(_) => matches!(c.schema.as_str(), PROVIDER_TERMINAL_SCHEMA | OPERATIONAL_SCHEMA) && c.exit_code.is_none()
                    && c.qualification_profile==NAMED_OPERATOR,
            }
            && matches!(c.qualification_profile.as_str(),CHANNEL|NAMED_OPERATOR)
            && c.cost_profile == COST
            && c.collection_id == id
            && collection_id(&c.attempt_id)? == id
            && c.execution_id == run.execution_id
            && c.investigation_id == run.scientific_owner()?
            && c.request_sha256 == run.request_sha256
            && c.consumption_sequence > 0
            && c.attempt_id == run.current_attempt_id
            && run.resource_class == ex::ResourceClass::Cpu
            && !run.hard_conflict
            && run.provisioning.is_none()
            && run.admin_registry.is_none(),
    )?;
    if c.attempt_id != run.first_attempt_id {
        check_replacement_lineage(r, run, &c.attempt_id, &c.ticket_sha256)?;
    }
    validate_digest(&c.ticket_sha256)?;
    validate_id(&c.worker_id)?;
    need(c.consumption_command_id == format!("calibration-{}-start", c.ticket_sha256))?;
    let marker = required(r, &key("calibration_ticket_use", &c.consumption_command_id))?;
    need(
        marker.version == 1
            && marker.data["ticket_sha256"] == c.ticket_sha256
            && marker.data["attempt_id"] == c.attempt_id,
    )?;
    if c.schema == OPERATIONAL_SCHEMA {
        need(c.outputs.is_empty() && c.operational_evidence.as_ref() == Some(&timeout_reference(r, &c.attempt_id)?))?;
    } else {
        need(c.operational_evidence.is_none())?;
        validate_outputs(&c.outputs, c.exit_code == Some(0))?;
    }
    Ok(Some(c))
}

#[cfg(test)]
mod tests;
