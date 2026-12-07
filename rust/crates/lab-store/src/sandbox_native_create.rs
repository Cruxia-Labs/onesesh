//! Re-derive the fixed checkpoint-only create request from the owned Rust claim.

use super::{
    core, invalid, prepare_bootstrap, prepare_read, proto_bytes, varint, SqlReader, Store,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::remote::ObjectRef;
use lab_core::{
    execution as ex, science, validate_digest, validate_id, Envelope, LabError, StateReader,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::{fs::File, io::Read, time::Instant};

pub(crate) fn create_frame(
    ticket: &Value,
    wire: &[u8],
    consumption: &Value,
    deadline: Instant,
) -> Result<Vec<u8>, LabError> {
    Ok(create_frame_for("native-checkpoint-sidecar-request/1", ticket, wire, consumption, deadline)?.0)
}

pub(crate) fn create_frame_for(
    profile: &'static str, ticket: &Value, wire: &[u8], consumption: &Value, deadline: Instant,
) -> Result<(Vec<u8>, u64), LabError> {
    let mut nonce = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(crate::storage)?;
    // Sample the shared clock first so conversion cannot extend the permit.
    let mut clock = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the timespec is initialized and writable.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } != 0
        || clock.tv_sec < 0
        || !(0..1_000_000_000).contains(&clock.tv_nsec)
    {
        return Err(invalid("Native monotonic clock unavailable"));
    }
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .as_nanos();
    if remaining == 0 {
        return Err(invalid("Native create permit expired"));
    }
    let absolute = (clock.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(clock.tv_nsec as u64))
        .and_then(|value| value.checked_add(remaining.min(30_000_000_000) as u64))
        .filter(|value| *value <= i64::MAX as u64)
        .ok_or_else(|| invalid("Native monotonic deadline overflow"))?;
    let inner = lab_core::canonical_record_bytes(&json!({
        "schema_version": 1, "profile": "rust_modal_sandbox_ipc_v1", "phase": "create",
        "exchange_nonce": nonce.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        "authority_generation": ticket["authority_generation"], "attempt_id": ticket["attempt_id"],
        "worker_id": ticket["worker_id"], "consumption_command_id": ticket["consumption_command_id"],
        "consumption_sequence": consumption["receipt"]["sequence"],
        "deadline_monotonic_ns": absolute, "prepared_proto_base64": STANDARD.encode(wire),
        "prepared_proto_sha256": sagrada_lab::sha256(wire),
    }))?;
    let frame = lab_core::canonical_record_bytes(&json!({
        "schema": profile, "frame_base64": STANDARD.encode(inner),
        "ticket": ticket, "consumption": consumption, "create": null, "task": null,
    }))?;
    Ok((frame, absolute))
}

fn create_custody(
    raw: &[u8],
    ticket: &Value,
    wire: &[u8],
    receipt: &crate::Receipt,
    claim: &str,
) -> Result<core::NativeCreateCustody, LabError> {
    let selected = super::olmo_probe::public_inspector::Contract::from_ticket(ticket)?;
    let staged=ticket.get("staged_transport_sha256").is_some();
    if staged && (!ticket["staged_transport_sha256"].as_str().is_some_and(super::staged_transport::supports) ||
                  ticket.get("staged_worker_selection").is_none() || selected.is_some() || wire.len()>super::staged_transport::WIRE_LIMIT) {
        return Err(invalid("Invalid corrected numerical custody"));
    }
    let max = if staged {super::MAX_OLMO_CREATE_CUSTODY} else if selected.is_some() { core::PUBLIC_INSPECTOR_CREATE_CUSTODY_BYTES }
        else if ticket.get("role").is_some() { super::MAX_OLMO_CREATE_CUSTODY } else { 16 * 1024 };
    if !(1..=max).contains(&raw.len()) {
        return Err(invalid("Native create custody size differs"));
    }
    let outer: Value = serde_json::from_slice(raw).map_err(crate::storage)?;
    let decode = |v: &Value| {
        STANDARD
            .decode(v.as_str().unwrap_or_default())
            .map_err(crate::storage)
    };
    let profile = if ticket.get("role").is_some() {"olmo-gpu-numerical-sidecar-request/1"} else if ticket["request_sha256"].as_str().is_some_and(super::olmo_probe::fixed_request) {
        "olmo-gpu-probe-sidecar-request/1"
    } else {
        "native-checkpoint-sidecar-request/1"
    };
    let frame = decode(&outer["frame_base64"])?;
    let inner: Value = serde_json::from_slice(&frame).map_err(crate::storage)?;
    let nonce = inner["exchange_nonce"].as_str().unwrap_or_default();
    validate_digest(nonce)?;
    let deadline = inner["deadline_monotonic_ns"].as_u64().unwrap_or_default();
    let command: Envelope =
        serde_json::from_value(outer["consumption"]["command"].clone()).map_err(crate::storage)?;
    if deadline == 0
        || deadline > i64::MAX as u64
        || command.command_id != ticket["consumption_command_id"]
        || command.command_type != "attempt.consume_start"
        || command.payload
            != json!({"attempt_id":ticket["attempt_id"],"worker_id":ticket["worker_id"]})
        || crate::request_hash(&command)? != receipt.request_hash
        || outer["consumption"]["receipt"]
            != serde_json::to_value(receipt).map_err(crate::storage)?
        || frame
            != lab_core::canonical_record_bytes(&json!({
                "schema_version":1,"profile":"rust_modal_sandbox_ipc_v1","phase":"create",
                "exchange_nonce":nonce,"authority_generation":ticket["authority_generation"],
                "attempt_id":ticket["attempt_id"],"worker_id":ticket["worker_id"],
                "consumption_command_id":command.command_id,"consumption_sequence":receipt.sequence,
                "deadline_monotonic_ns":deadline,"prepared_proto_base64":STANDARD.encode(wire),
                "prepared_proto_sha256":sagrada_lab::sha256(wire),
            }))?
        || raw
            != lab_core::canonical_record_bytes(&json!({
                "schema":profile,"frame_base64":STANDARD.encode(&frame),
                "ticket":ticket,"consumption":{"command":command,"receipt":receipt},"create":null,"task":null,
            }))?
    {
        return Err(invalid(
            "Native create custody does not match the owned original",
        ));
    }
    Ok(core::NativeCreateCustody {
        receipt_profile: if staged {Some(core::NativeCreateProfile::OlmoStagedRole)} else {selected.map(|_| core::NativeCreateProfile::OlmoPublicInspector)},
        attempt_id: ticket["attempt_id"]
            .as_str()
            .ok_or_else(|| invalid("Native attempt missing"))?
            .into(),
        claim_command_id: claim.into(),
        consumption_command_id: receipt.command_id.clone(),
        consumption_sequence: receipt.sequence,
        request: reference(raw),
    })
}

impl Store {
    pub(crate) fn retain_native_create_custody(
        &mut self,
        claim_id: &str,
        attempt_id: &str,
        raw: &[u8],
    ) -> Result<crate::Receipt, LabError> {
        let (ticket, wire, original) =
            self.native_checkpoint_create_source(claim_id, attempt_id)?;
        let consumed: crate::Receipt =
            serde_json::from_value(original["receipt"].clone()).map_err(crate::storage)?;
        let custody = create_custody(raw, &ticket, &wire, &consumed, claim_id)?;
        let reader = SqlReader(&self.connection);
        let (attempt, a) = ex::attempt(&reader, attempt_id)?;
        let (execution, _) = ex::execution(&reader, &a.execution_id)?;
        let command = Envelope {
            schema_version: 2,
            command_type: core::NATIVE_CREATE_CUSTODY.into(),
            command_id: format!(
                "native-create-custody-{}",
                sagrada_lab::sha256(consumed.command_id.as_bytes())
            ),
            expected_head: None,
            preconditions: BTreeMap::from([
                (attempt.key, attempt.version),
                (execution.key, execution.version),
                (format!("native_checkpoint_create_custody:{attempt_id}"), 0),
            ]),
            payload: json!({"attempt_id":attempt_id,"claim_command_id":claim_id,
                "request_sha256":custody.request.sha256}),
        };
        if self.receipt(&command.command_id)?.is_some() {
            return Err(invalid(
                "Native create custody already retained; reconcile the original",
            ));
        }
        let evidence = ex::Evidence::Sandbox {
            evidence: core::Evidence::NativeCreateCustody { custody },
        };
        ex::decide(&command, &reader, &evidence)?;
        self.private_artifacts.put(raw).map_err(crate::storage)?;
        self.execute_bound(&command, None, None, Some(&evidence))
    }
}

pub(crate) fn replay_create_custody(
    command: &Envelope,
    reader: &impl StateReader,
    connection: &rusqlite::Connection,
    artifacts: &lab_artifacts::ArtifactStore,
    private: &lab_artifacts::ArtifactStore,
    archives:&lab_artifacts::ArchiveStore,
    generation: &str,
    prefix: u64,
) -> Result<lab_core::Transition, LabError> {
    core::validate(command)?;
    let claim = command.payload["claim_command_id"]
        .as_str()
        .ok_or_else(|| invalid("Native claim missing"))?;
    let attempt = command.payload["attempt_id"]
        .as_str()
        .ok_or_else(|| invalid("Native attempt missing"))?;
    let claim_receipt = crate::read_receipt(connection, claim)?
        .ok_or_else(|| invalid("Native claim unavailable"))?;
    let (ticket, wire) = custody_selection(
        reader,
        artifacts,private,archives,
        generation,
        &claim_receipt,
        attempt,
        ex::AttemptStatus::StartConsumed,
    )?;
    let id = ticket["consumption_command_id"]
        .as_str()
        .ok_or_else(|| invalid("Native consumed identity missing"))?;
    let receipt = crate::read_receipt(connection, id)?
        .ok_or_else(|| invalid("Native consumption unavailable"))?;
    if !(claim_receipt.sequence < receipt.sequence && receipt.sequence <= prefix) {
        return Err(invalid("Native consumption is outside the replay prefix"));
    }
    let pin = command.payload["request_sha256"]
        .as_str()
        .ok_or_else(|| invalid("Native create request missing"))?;
    let raw = private.read(pin).map_err(crate::storage)?;
    let custody = create_custody(&raw, &ticket, &wire, &receipt, claim)?;
    ex::decide(
        command,
        reader,
        &ex::Evidence::Sandbox {
            evidence: core::Evidence::NativeCreateCustody { custody },
        },
    )
}

fn custody_selection(reader: &impl StateReader, artifacts: &lab_artifacts::ArtifactStore,private:&lab_artifacts::ArtifactStore,archives:&lab_artifacts::ArchiveStore,
    generation: &str, claim: &crate::Receipt, attempt: &str, status: ex::AttemptStatus,
) -> Result<(Value,Vec<u8>),LabError> {
    let (_, owned) = ex::attempt(reader,attempt)?;
    let (_, execution) = ex::execution(reader,&owned.execution_id)?;
    if execution.resource_class == ex::ResourceClass::Gpu {
        if status==ex::AttemptStatus::StartConsumed && !super::olmo_probe::fixed_request(&execution.request_sha256) {
            let bound=lab_core::activation::execution_binding(reader,&execution)?.ok_or_else(||invalid("Numerical create role missing"))?;
            let lab_core::activation::Effect::Olmo{role,..}=bound.effect.effect else{return Err(invalid("Numerical create role differs"));};
            return super::olmo_numerical::selection(reader,artifacts,private,archives,generation,claim,attempt,role,status)?.transport();
        }
        if status != ex::AttemptStatus::StartConsumed {
            return Err(invalid("Only the consumed fixed OLMo probe has GPU custody"));
        }
        return super::olmo_probe::consumed_selection(reader,artifacts,archives,generation,claim,attempt,&execution.instrument_sha256);
    }
    native_selection(reader,artifacts,generation,claim,attempt,status)
}

fn unsigned(output: &mut Vec<u8>, number: u64, value: u64) {
    varint(output, number << 3);
    varint(output, value);
}

fn target(value: &Value, prefix: &str) -> Result<String, LabError> {
    let id = value
        .as_str()
        .ok_or_else(|| invalid("Native sandbox target missing"))?;
    validate_id(id)?;
    if !id.starts_with(prefix) || id.len() <= prefix.len() {
        return Err(invalid("Native sandbox target differs"));
    }
    Ok(id.to_owned())
}

fn create_wire(app: &str, image: &str, volume: &str, ticket_sha: &str) -> Vec<u8> {
    let mut definition = Vec::new();
    for arg in [
        "/usr/local/bin/python3.12",
        "-I",
        "-S",
        "-B",
        "/opt/research-lab/native-checkpoint.pyz",
        ticket_sha,
    ] {
        proto_bytes(&mut definition, 1, arg.as_bytes());
    }
    proto_bytes(&mut definition, 3, image.as_bytes());
    let mut resources = Vec::new();
    for (number, value) in [(2, 256), (3, 1000), (5, 256), (7, 1000)] {
        unsigned(&mut resources, number, value);
    }
    proto_bytes(&mut definition, 5, &resources);
    unsigned(&mut definition, 7, 900);
    let mut mount = Vec::new();
    proto_bytes(&mut mount, 1, volume.as_bytes());
    proto_bytes(&mut mount, 2, b"/mnt/native-checkpoints");
    unsigned(&mut mount, 4, 1);
    proto_bytes(&mut definition, 13, &mount);
    proto_bytes(&mut definition, 22, &[8, 2]); // NetworkAccess.BLOCKED
    let mut request = Vec::new();
    proto_bytes(&mut request, 1, app.as_bytes());
    proto_bytes(&mut request, 2, &definition);
    request
}

fn reference(bytes: &[u8]) -> ObjectRef {
    ObjectRef {
        sha256: sagrada_lab::sha256(bytes),
        size_bytes: bytes.len() as u64,
    }
}

fn bootstrap_wire(
    ticket: &Value,
    create_request: &[u8],
    create: &core::PhaseObservation,
    task: &core::PhaseObservation,
    consumed_sequence: u64,
) -> Result<(Vec<u8>, Vec<u8>), LabError> {
    let sandbox = create
        .sandbox_id
        .as_deref()
        .ok_or_else(|| invalid("Native sandbox identity missing"))?;
    let task_id = task
        .task_id
        .as_deref()
        .ok_or_else(|| invalid("Native task identity missing"))?;
    lab_core::worker_gate::validate_sandbox_identity(&lab_core::worker_gate::SandboxIdentityV1 {
        sandbox_id: sandbox.to_owned(),
        task_id: task_id.to_owned(),
    })?;
    if consumed_sequence == 0
        || create.prepared != reference(create_request)
        || task.prepared != reference(&prepare_read("task", sandbox)?)
        || task.sandbox_id != create.sandbox_id
        || create.phase != "create"
        || task.phase != "task"
        || create.state != "created"
        || task.state != "task_observed"
    {
        return Err(invalid("Native create or task original differs"));
    }
    for phase in [create, task] {
        if ticket["attempt_id"] != phase.attempt_id
            || ticket["consumption_command_id"] != phase.consumption_command_id
            || phase.consumption_sequence != consumed_sequence
            || !phase.on_time
            || phase
                .raw_response
                .as_ref()
                .is_none_or(|r| r.size_bytes == 0)
            || phase.source_original.size_bytes == 0
        {
            return Err(invalid("Native create and task ownership differ"));
        }
    }
    let packet = lab_core::canonical_record_bytes(
        &json!({"ticket":ticket,"sandbox_id":sandbox,"task_id":task_id}),
    )?;
    if packet.len() > 2048 {
        return Err(invalid("Native bootstrap exceeds worker bound"));
    }
    let wire = prepare_bootstrap(sandbox, &packet);
    Ok((packet, wire))
}

impl Store {
    /// Private adapter input for an already consumed create. Reopening these
    /// records does not mint a fresh permit or renew the original deadline.
    pub fn native_checkpoint_create_consumption(
        &self,
        claim_command_id: &str,
        attempt_id: &str,
    ) -> Result<Value, LabError> {
        let (_, _, consumption) =
            self.native_checkpoint_create_source(claim_command_id, attempt_id)?;
        Ok(consumption)
    }

    pub(crate) fn native_checkpoint_create_source(
        &self,
        claim_command_id: &str,
        attempt_id: &str,
    ) -> Result<(Value, Vec<u8>, Value), LabError> {
        let info = self.info()?;
        let reader = SqlReader(&self.connection);
        let claim = self
            .receipt(claim_command_id)?
            .ok_or_else(|| invalid("Native claim unavailable"))?;
        let (ticket, wire) = custody_selection(
            &reader,
            &self.artifacts,&self.private_artifacts,&self.private_archives,
            &info.generation,
            &claim,
            attempt_id,
            ex::AttemptStatus::StartConsumed,
        )?;
        let (_, attempt) = ex::attempt(&reader, attempt_id)?;
        let id = attempt
            .consumption_command_id
            .as_deref()
            .ok_or_else(|| invalid("Native create has not been consumed"))?;
        let receipt = self
            .receipt(id)?
            .ok_or_else(|| invalid("Native create receipt missing"))?;
        let (raw, head): (String, String) = self
            .connection
            .query_row(
                "SELECT event_json, head FROM events WHERE sequence=?1 AND command_id=?2",
                rusqlite::params![crate::integer(receipt.sequence)?, id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(crate::storage)?;
        let event: crate::Event = serde_json::from_str(&raw).map_err(crate::storage)?;
        let command = event.command;
        let mut expected = json!({"attempt_id":attempt_id,"worker_id":ticket["worker_id"],
            "status":"start_consumed","dispatch_authorized":false,"external_outcome":"unresolved"});
        if ticket.get("role").is_some() || ticket["request_sha256"].as_str().is_some_and(super::olmo_probe::fixed_request) {
            if let Some(policy) = lab_core::operating_policy::consumed(&reader,attempt_id)? {
                expected["operating_policy_use"] = serde_json::to_value(policy).map_err(crate::storage)?;
            }
        }
        if !(claim.sequence < receipt.sequence && receipt.sequence <= info.sequence)
            || event.generation != info.generation
            || event.sequence != receipt.sequence
            || head != receipt.head
            || event.request_hash != receipt.request_hash
            || command.command_id != id
            || ticket["consumption_command_id"] != id
            || command.command_type != "attempt.consume_start"
            || command.payload != json!({"attempt_id":attempt_id,"worker_id":ticket["worker_id"]})
            || crate::request_hash(&command)? != receipt.request_hash
            || event.outcome != receipt.outcome
            || receipt.outcome != expected
        {
            return Err(invalid("Original native create event and receipt differ"));
        }
        Ok((ticket, wire, json!({"command":command,"receipt":receipt})))
    }

    /// Preparation only. The caller must independently qualify the deployed
    /// image and obtain a fresh durable start through a typed adapter.
    pub fn prepare_native_checkpoint_create(
        &self,
        claim_command_id: &str,
        attempt_id: &str,
    ) -> Result<(Value, Vec<u8>), LabError> {
        let info = self.info()?;
        let receipt = self
            .receipt(claim_command_id)?
            .ok_or_else(|| invalid("Native claim unavailable"))?;
        native_selection(
            &SqlReader(&self.connection),
            &self.artifacts,
            &info.generation,
            &receipt,
            attempt_id,
            ex::AttemptStatus::Dispatching,
        )
    }

    /// Prepare exact native stdin after a consumed create and accepted task.
    /// The caller still needs a separate durable bootstrap permit.
    pub fn prepare_native_checkpoint_bootstrap(
        &self,
        claim_command_id: &str,
        attempt_id: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), LabError> {
        let info = self.info()?;
        native_bootstrap(
            &SqlReader(&self.connection),
            &self.connection,
            &self.artifacts,
            &self.private_artifacts,
            &info.generation,
            info.sequence,
            claim_command_id,
            attempt_id,
        )
    }

    /// Retain the verified wire for restart and future admission. This returns
    /// a preparation receipt without creating a provider send capability.
    pub fn retain_native_checkpoint_bootstrap(
        &mut self,
        command: &Envelope,
    ) -> Result<crate::Receipt, LabError> {
        let (claim, attempt) = preparation_ids(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != crate::request_hash(command)? {
                return Err(invalid("Native preparation command identity changed"));
            }
            return Ok(receipt);
        }
        let (packet, wire) = self.prepare_native_checkpoint_bootstrap(claim, attempt)?;
        let proof = preparation(command, &packet, &wire)?;
        let evidence = ex::Evidence::Sandbox {
            evidence: core::Evidence::NativeBootstrap { preparation: proof },
        };
        ex::decide(command, &SqlReader(&self.connection), &evidence)?;
        super::object(&self.private_artifacts, &packet)?;
        super::object(&self.private_artifacts, &wire)?;
        self.execute_bound(command, None, None, Some(&evidence))
    }
}

fn preparation_ids(command: &Envelope) -> Result<(&str, &str), LabError> {
    lab_core::validate_envelope(command)?;
    core::validate(command)?;
    if command.command_type != core::NATIVE_BOOTSTRAP_PREPARE {
        return Err(invalid("Native bootstrap preparation command required"));
    }
    let field = |key| {
        command.payload[key]
            .as_str()
            .ok_or_else(|| invalid("Native claim or attempt missing"))
    };
    Ok((field("claim_command_id")?, field("attempt_id")?))
}

fn preparation(
    command: &Envelope,
    packet: &[u8],
    wire: &[u8],
) -> Result<core::NativeBootstrapPreparation, LabError> {
    let (claim, attempt) = preparation_ids(command)?;
    Ok(core::NativeBootstrapPreparation {
        attempt_id: attempt.into(),
        claim_command_id: claim.into(),
        prepared: reference(wire),
        payload: reference(packet),
    })
}

#[allow(clippy::too_many_arguments)]
fn native_bootstrap(
    reader: &impl StateReader,
    connection: &rusqlite::Connection,
    artifacts: &lab_artifacts::ArtifactStore,
    private: &lab_artifacts::ArtifactStore,
    generation: &str,
    prefix: u64,
    claim_id: &str,
    attempt_id: &str,
) -> Result<(Vec<u8>, Vec<u8>), LabError> {
    let claim = crate::read_receipt(connection, claim_id)?
        .ok_or_else(|| invalid("Native claim unavailable"))?;
    let (ticket, request) = native_selection(
        reader,
        artifacts,
        generation,
        &claim,
        attempt_id,
        ex::AttemptStatus::StartConsumed,
    )?;
    let (_, attempt) = ex::attempt(reader, attempt_id)?;
    let start = attempt
        .consumption_command_id
        .as_deref()
        .ok_or_else(|| invalid("Native create has not been consumed"))?;
    if ticket["consumption_command_id"] != start
        || reader
            .entity(&format!("sandbox_bootstrap_intent:{attempt_id}"))?
            .is_some()
    {
        return Err(invalid("Native create or bootstrap intent differs"));
    }
    let receipt = crate::read_receipt(connection, start)?
        .ok_or_else(|| invalid("Native create receipt missing"))?;
    if !(claim.sequence < receipt.sequence && receipt.sequence <= prefix) {
        return Err(invalid(
            "Native claim or create receipt is outside the retained prefix",
        ));
    }
    let pending = || invalid("Native create or task observation missing");
    let (_, create) = core::phase(reader, attempt_id, "create")?.ok_or_else(pending)?;
    let (_, task) = core::phase(reader, attempt_id, "task")?.ok_or_else(pending)?;
    let output = bootstrap_wire(&ticket, &request, &create, &task, receipt.sequence)?;
    let response = |phase: &core::PhaseObservation| {
        super::exact(private, &phase.source_original)?;
        super::exact(private, phase.raw_response.as_ref().ok_or_else(pending)?)
    };
    let identity = lab_core::worker_gate::SandboxIdentityV1 {
        sandbox_id: create.sandbox_id.clone().ok_or_else(pending)?,
        task_id: task.task_id.clone().ok_or_else(pending)?,
    };
    super::stdout::verify_bootstrap_target(&identity, &response(&create)?, &response(&task)?)?;
    Ok(output)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn replay_preparation(
    command: &Envelope,
    reader: &impl StateReader,
    connection: &rusqlite::Connection,
    artifacts: &lab_artifacts::ArtifactStore,
    private: &lab_artifacts::ArtifactStore,
    generation: &str,
    prefix: u64,
) -> Result<lab_core::Transition, LabError> {
    let (claim, attempt) = preparation_ids(command)?;
    let (packet, wire) = native_bootstrap(
        reader, connection, artifacts, private, generation, prefix, claim, attempt,
    )?;
    let proof = preparation(command, &packet, &wire)?;
    if super::exact(private, &proof.payload)? != packet
        || super::exact(private, &proof.prepared)? != wire
    {
        return Err(invalid("Native retained preparation differs"));
    }
    ex::decide(
        command,
        reader,
        &ex::Evidence::Sandbox {
            evidence: core::Evidence::NativeBootstrap { preparation: proof },
        },
    )
}

fn native_selection(
    reader: &impl StateReader,
    artifacts: &lab_artifacts::ArtifactStore,
    generation: &str,
    receipt: &crate::Receipt,
    attempt_id: &str,
    expected_status: ex::AttemptStatus,
) -> Result<(Value, Vec<u8>), LabError> {
    let (_, attempt) = ex::attempt(reader, attempt_id)?;
    let (_, execution) = ex::execution(reader, &attempt.execution_id)?;
    let worker = attempt
        .worker_id
        .as_deref()
        .ok_or_else(|| invalid("Native worker not claimed"))?;
    let owner = execution.scientific_owner()?;
    if attempt.status != expected_status
        || execution.current_attempt_id != attempt_id
        || execution.hard_conflict
        || execution.ledger.nominal_reservation() != execution.reservation_nano_usd
        || execution.reservation_nano_usd.get() == 0
        || execution.resource_class != ex::ResourceClass::Cpu
        || receipt.outcome
            != json!({"attempt_id":attempt_id,"worker_id":worker,"status":"dispatching",
            "dispatch_authorized":false,"external_outcome":"unresolved"})
        || execution.specification_sha256 != execution.plan_sha256
        || execution.specification_sha256 != execution.request_sha256
        || execution.grant_bindings.len() != 2
    {
        return Err(invalid("Native owned CPU claim and reservation differ"));
    }
    let actor: ex::WorkerData = serde_json::from_value(
        reader
            .entity(&format!("worker:{worker}"))?
            .ok_or_else(|| invalid("Native worker unavailable"))?
            .data,
    )
    .map_err(crate::storage)?;
    let capacity: ex::CapacityData = serde_json::from_value(
        reader
            .entity("resource_capacity:cpu")?
            .ok_or_else(|| invalid("Native CPU capacity unavailable"))?
            .data,
    )
    .map_err(crate::storage)?;
    if actor.worker_id != worker
        || actor.active_attempt_id.as_deref() != Some(attempt_id)
        || capacity.resource_class != ex::ResourceClass::Cpu
        || !capacity
            .active_attempt_ids
            .iter()
            .any(|id| id == attempt_id)
    {
        return Err(invalid("Native worker and CPU capacity ownership differ"));
    }
    let mut grants = std::collections::BTreeMap::new();
    for binding in &execution.grant_bindings {
        let (row, grant) = science::scientific_grant(reader, &binding.grant_id)?;
        if !grant.active
            || grant.investigation_id != owner
            || row.version != binding.version
            || grant.artifact_sha256 != binding.artifact_sha256
            || !(1..=65_536).contains(&grant.size_bytes)
        {
            return Err(invalid("Native input grant is inactive or changed"));
        }
        lab_core::disclosure::require_disclosable(reader, &grant.artifact_sha256)?;
        let content = artifacts
            .read(&grant.artifact_sha256)
            .map_err(crate::storage)?;
        if content.len() as u64 != grant.size_bytes {
            return Err(invalid("Native grant size differs"));
        }
        let document: Value = serde_json::from_slice(&content).map_err(crate::storage)?;
        grants.insert(grant.artifact_sha256, document);
    }
    let spec = grants
        .get(&execution.specification_sha256)
        .ok_or_else(|| invalid("Native specification grant missing"))?;
    let deployment = grants
        .get(&execution.instrument_sha256)
        .ok_or_else(|| invalid("Native deployment grant missing"))?;
    let volume = target(&deployment["volume_id"], "vo-")?;
    let app = target(&deployment["app_id"], "ap-")?;
    let image = target(&deployment["image_id"], "im-")?;
    target(&deployment["workspace_id"], "wk-")?;
    let worker_sha = deployment["worker_sha256"]
        .as_str()
        .ok_or_else(|| invalid("Native worker pin missing"))?;
    validate_digest(worker_sha)?;
    validate_digest(
        deployment["image_manifest_sha256"]
            .as_str()
            .unwrap_or_default(),
    )?;
    if deployment.as_object().map(|d| d.len()) != Some(8)
        || deployment["schema"] != "native-checkpoint-sandbox-deployment/1"
        || deployment["specification_sha256"] != execution.specification_sha256
        || spec["schema"] != "native-checkpoint-sandbox-spec/1"
        || spec["grant"]["volume_id"] != volume
        || spec["grant"]["mount_path"] != "/mnt/native-checkpoints"
        || spec["resources"]
            != json!({"cpu_milli":1000,"memory_mib":256,"gpu_count":0,"lifetime_seconds":900,
            "network":"blocked","application_retries":0,"max_result_bytes":8192})
    {
        return Err(invalid("Native deployment or resource profile differs"));
    }
    let intent = format!(
        "native-content-start-{}",
        sagrada_lab::sha256(&lab_core::canonical_record_bytes(&json!([
            generation, attempt_id
        ]))?)
    );
    let ticket = json!({"schema":"native-checkpoint-attempt/1","authority_generation":generation,
        "execution_id":execution.execution_id,"attempt_id":attempt_id,"worker_id":worker,"consumption_command_id":intent,
        "specification_sha256":execution.specification_sha256,"deployment_sha256":execution.instrument_sha256,
        "worker_sha256":worker_sha});
    let ticket_sha = sagrada_lab::sha256(&lab_core::canonical_record_bytes(&ticket)?);
    let wire = create_wire(&app, &image, &volume, &ticket_sha);
    Ok((ticket, wire))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Rows(BTreeMap<String, lab_core::Entity>);

    impl StateReader for Rows {
        fn entity(&self, key: &str) -> Result<Option<lab_core::Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }

    impl Rows {
        fn put(&mut self, key: &str, body: Value) {
            self.0.insert(
                key.into(),
                lab_core::Entity {
                    key: key.into(),
                    kind: key.split(':').next().unwrap().into(),
                    version: 1,
                    data: body,
                },
            );
        }
    }

    #[test]
    fn public_inspector_custody_selects_only_the_reconstructed_original() {
        use super::super::olmo_probe::public_inspector::{GUEST_SHA, MARKER_INPUT_SHA};
        let command = Envelope { schema_version:2, command_type:"attempt.consume_start".into(),
            command_id:"consume".into(), expected_head:None, preconditions:BTreeMap::new(),
            payload:json!({"attempt_id":"attempt","worker_id":"worker"}) };
        let receipt = crate::Receipt { command_id:command.command_id.clone(),request_hash:crate::request_hash(&command).unwrap(),
            sequence:7,head:"e".repeat(64),outcome:json!({}) };
        let consumption = json!({"command":command, "receipt":receipt});
        let mut ticket = json!({"attempt_id":"attempt","worker_id":"worker","authority_generation":"gen",
            "consumption_command_id":"consume","request_sha256":lab_core::olmo::PROBE,
            "public_inspector_receipt":{"schema":"olmo-public-inspector-receipt-selection/1",
                "guest_sha256":GUEST_SHA,"marker_input_sha256":MARKER_INPUT_SHA}});
        let wire = include_bytes!("../fixtures/olmo_public_inspector_generated.protobuf");
        let envelope = |t: &Value,w: &[u8]| create_frame_for("olmo-gpu-probe-sidecar-request/1",t,w,&consumption,
            Instant::now()+std::time::Duration::from_secs(10)).unwrap().0;
        let frame = envelope(&ticket,wire);
        assert!(frame.len()>16*1024 && frame.len()<=core::PUBLIC_INSPECTOR_CREATE_CUSTODY_BYTES);
        let record = create_custody(&frame,&ticket,wire,&receipt,"claim").unwrap();
        assert_eq!(record.receipt_profile,Some(core::NativeCreateProfile::OlmoPublicInspector));
        let mut other = ticket.clone();
        other["public_inspector_receipt"]["marker_input_sha256"] = json!("f".repeat(64));
        assert!(create_custody(&frame,&other,wire,&receipt,"claim").is_err());
        assert!(create_custody(&frame,&ticket,b"other",&receipt,"claim").is_err());
        ticket.as_object_mut().unwrap().remove("public_inspector_receipt");
        let old = envelope(&ticket,wire);
        assert!(create_custody(&old,&ticket,wire,&receipt,"claim").is_err());
        let small = b"legacy-bounded-wire";
        let legacy = create_custody(&envelope(&ticket,small),&ticket,small,&receipt,"claim").unwrap();
        let serialized = serde_json::to_value(legacy).unwrap();
        assert!(serialized.get("receipt_profile").is_none());
        assert_eq!(serde_json::from_value::<core::NativeCreateCustody>(serialized).unwrap().receipt_profile,None);
    }

    #[test]
    fn native_preparation_retains_exact_objects_without_an_effect_or_new_reservation() {
        let mut rows = Rows::default();
        let reservation = lab_accounting::Money::new(50).unwrap();
        let ledger =
            lab_accounting::new_first_execution("e".into(), "a".into(), reservation).unwrap();
        let ledger = lab_accounting::project_current_claim(&ledger, "a").unwrap();
        let ledger = lab_accounting::project_current_start_consumed(&ledger, "a").unwrap();
        let hash = "0".repeat(64);
        rows.put(
            "execution:e",
            json!({"execution_id":"e","investigation_id":"i","scope_id":"s",
            "scope_sha256":hash,"plan_sha256":hash,"specification_sha256":hash,
            "request_sha256":hash,"instrument_sha256":hash,"resource_class":"cpu",
            "budget_id":"budget","reservation_nano_usd":reservation,"ledger":ledger,
            "current_attempt_id":"a","first_attempt_id":"a","first_collection_id":null,
            "hard_conflict":false,"replication_of":null,"grant_bindings":[]}),
        );
        rows.put("attempt:a", json!({"attempt_id":"a","execution_id":"e","status":"start_consumed",
            "worker_id":"worker","consumption_command_id":"create-a","collection_id":null,"recovery_reason":null}));
        let create = core::phase_key("a", "create").unwrap();
        let task = core::phase_key("a", "task").unwrap();
        let original = reference(b"fixture");
        for (name, phase, status, task_id) in [
            (&create, "create", "created", None),
            (&task, "task", "task_observed", Some("ta-fixture")),
        ] {
            rows.put(
                name,
                json!({"attempt_id":"a","phase":phase,"state":status,
                "observation_id":phase,"sandbox_id":"sb-fixture","task_id":task_id,
                "prepared":original,"raw_response":original,"source_original":original,
                "consumption_command_id":"create-a","consumption_sequence":2,"on_time":true}),
            );
        }
        let payload = b"prepared payload";
        let wire = b"prepared wire";
        let prep_key = "native_checkpoint_bootstrap:a";
        let effect = "sandbox_bootstrap_intent:a";
        let command = Envelope {
            schema_version: 2,
            command_id: "prepare-a".into(),
            expected_head: None,
            command_type: core::NATIVE_BOOTSTRAP_PREPARE.into(),
            payload: json!({"attempt_id":"a","claim_command_id":"claim-a",
                "prepared_sha256":reference(wire).sha256,"payload_sha256":reference(payload).sha256}),
            preconditions: [
                ("attempt:a", 1),
                ("execution:e", 1),
                (&create, 1),
                (&task, 1),
                (prep_key, 0),
                (effect, 0),
            ]
            .into_iter()
            .map(|(k, v)| (k.into(), v))
            .collect(),
        };
        let proof = preparation(&command, payload, wire).unwrap();
        let accepted = core::Evidence::NativeBootstrap { preparation: proof };
        assert!(core::decide(&command, &rows, None).is_err());
        let transition = core::decide(&command, &rows, Some(&accepted)).unwrap();
        assert_eq!(transition.outcome["dispatch_authorized"], false);
        assert_eq!(transition.outcome["consumed"], false);
        assert_eq!(transition.writes.len(), 3);
        assert_eq!(transition.writes[0].key, prep_key);
        assert!(transition.writes[1..]
            .iter()
            .all(|row| row.kind == "private_artifact"));
        let mut changed = command.clone();
        changed.payload["prepared_sha256"] = json!(hash);
        assert!(core::decide(&changed, &rows, Some(&accepted)).is_err());
        rows.put(effect, json!({}));
        assert!(core::decide(&command, &rows, Some(&accepted)).is_err());
        rows.0.remove(effect);
        rows.put(prep_key, transition.writes[0].data.clone());
        assert!(core::decide(&command, &rows, Some(&accepted)).is_err());
    }

    #[test]
    fn native_bootstrap_reopens_the_provider_sandbox_and_nonterminal_task() {
        // Emitted by the retained Modal 1.4.2 protobuf SDK.
        let created = b"\x0a\x0asb-fixture";
        let task = b"\x0a\x0ata-fixture";
        let identity = lab_core::worker_gate::SandboxIdentityV1 {
            sandbox_id: "sb-fixture".into(),
            task_id: "ta-fixture".into(),
        };
        let verify = super::super::stdout::verify_bootstrap_target;
        verify(&identity, created, task).unwrap();
        verify(&identity, created, b"\x0a\x0ata-fixture\x12\x00").unwrap();
        for (create_bytes, task_bytes) in [
            (&b"\x0a\x0asb-another"[..], &task[..]),
            (&created[..], &b"\x0a\x0ata-another"[..]),
            (&created[..], &b"\x0a\x0ata-fixture\x12\x02\x08\x01"[..]),
            (&created[..], &b"\x0a\x0ata-fixture\x0a\x0ata-fixture"[..]),
            (&created[..], &task[..task.len() - 1]),
        ] {
            assert!(verify(&identity, create_bytes, task_bytes).is_err());
        }
    }

    #[test]
    fn native_bootstrap_wire_matches_sdk_and_requires_the_original_task() {
        let ticket = json!({"schema":"native-checkpoint-attempt/1","attempt_id":"a","consumption_command_id":"create-a"});
        let original = b"native-create-request";
        let create = core::PhaseObservation {
            attempt_id: "a".into(),
            observation_id: "create".into(),
            phase: "create".into(),
            state: "created".into(),
            sandbox_id: Some("sb-fixture".into()),
            task_id: None,
            prepared: reference(original),
            source_original: reference(b"original fixture"),
            raw_response: Some(reference(b"create response")),
            consumption_command_id: "create-a".into(),
            consumption_sequence: 5,
            on_time: true,
        };
        let task = core::PhaseObservation {
            observation_id: "task".into(),
            phase: "task".into(),
            state: "task_observed".into(),
            task_id: Some("ta-fixture".into()),
            prepared: reference(&prepare_read("task", "sb-fixture").unwrap()),
            raw_response: Some(reference(b"task response")),
            ..create.clone()
        };
        let (packet, wire) = bootstrap_wire(&ticket, original, &create, &task, 5).unwrap();
        assert_eq!(
            lab_core::decode_record_json(&packet).unwrap()["ticket"],
            ticket
        );
        assert_eq!(
            sagrada_lab::sha256(&wire),
            "ccbf3078781c66b49e3f4604bd6a92e79ef6b6dbf8e70bbba73572d3532a609c"
        );
        assert!(bootstrap_wire(&ticket, b"changed", &create, &task, 5).is_err());
        assert!(bootstrap_wire(&ticket, original, &create, &task, 6).is_err());
        let late = core::PhaseObservation {
            on_time: false,
            ..task.clone()
        };
        assert!(bootstrap_wire(&ticket, original, &create, &late, 5).is_err());
        let different = core::PhaseObservation {
            sandbox_id: Some("sb-different".into()),
            ..task
        };
        assert!(bootstrap_wire(&ticket, original, &create, &different, 5).is_err());
    }
}
