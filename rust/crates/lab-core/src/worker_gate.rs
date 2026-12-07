//! Remote Tiny work preserves the existing numerical instrument and source-model
//! semantics. Transport, worker compute and retained result are distinct facts.
//! The first fixed verifier profile is explicitly fixture-only; production
//! openings cannot use it. Ordinary uploaded ACK/grant JSON is never evidence.
use crate::{execution as ex, remote, *};
use lab_accounting as accounting;

pub const PROFILE: &str = "rust_remote_tiny_v1";
pub const FIXTURE_QUALIFICATION: &str = "remote_tiny_test_fixture_channel_v1";
pub const SANDBOX_QUALIFICATION: &str = "qualified_modal_sandbox_channel_v1";
pub const SANDBOX_FIXTURE_QUALIFICATION: &str = "remote_tiny_sandbox_test_fixture_channel_v1";
pub const COST_PROFILE: &str = "remote_external_cost_unknown_v1";
pub const CHECKER_ID: &str = "lab-store.remote-tiny-output-contract.v1";
pub const MAX_START_LEASE_NS: u64 = 30_000_000_000;
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DispatchData {
    pub schema_version: u32,
    pub profile: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
    pub tiny_instrument_sha256: String,
    pub tiny: crate::tiny::TinyInstrument,
    pub transport: remote::Instrument,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkerIdentity {
    pub schema_version: u32,
    pub profile: String,
    pub authority_generation: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub worker_instance_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub call_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub input_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxIdentityV1>,
    pub request_nonce: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SandboxIdentityV1 {
    pub sandbox_id: String,
    pub task_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AckData {
    pub attempt_id: String,
    pub observation_id: String,
    pub qualification_profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub call_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub input_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxIdentityV1>,
    pub raw_ack: remote::ObjectRef,
    pub source_original: remote::ObjectRef,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedData {
    pub preparation_id: String,
    pub identity: WorkerIdentity,
    pub context: remote::ObjectRef,
    pub channel_original: remote::ObjectRef,
    pub qualification_profile: String,
    pub grant_bindings: Vec<science::GrantBinding>,
    pub permitted_inputs: Vec<ex::OutputBinding>,
    pub exposure: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ComputeData {
    pub attempt_id: String,
    pub preparation_id: String,
    pub identity: WorkerIdentity,
    pub start_nonce: String,
    pub compute_nonce: String,
    pub qualification_profile: String,
    pub channel_original: remote::ObjectRef,
    pub lease_duration_ns: u64,
    pub consumed_command_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollectionData {
    pub collection_id: String,
    pub binding: ex::LocalCollectionBinding,
    pub preparation_id: String,
    pub worker_instance_id: String,
    pub compute_nonce: String,
    pub qualification_profile: String,
    pub manifest: remote::ObjectRef,
    pub numerical_report: remote::ObjectRef,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutputStageData {
    pub identity: WorkerIdentity,
    pub preparation_id: String,
    pub compute_nonce: String,
    pub output: ex::OutputBinding,
    pub channel_original: remote::ObjectRef,
    pub qualification_profile: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Evidence {
    Observe {
        observation: remote::ObservationData,
    },
    Ack {
        ack: AckData,
    },
    Prepare {
        prepared: PreparedData,
    },
    Compute {
        compute: ComputeData,
    },
    Collect {
        collection: CollectionData,
    },
    Stage {
        stage: OutputStageData,
    },
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveRequest {
    pub attempt_id: String,
    pub observation_id: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckRequest {
    pub attempt_id: String,
    pub observation_id: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareRequest {
    pub preparation_id: String,
    pub identity: WorkerIdentity,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeRequest {
    pub attempt_id: String,
    pub preparation_id: String,
    pub start_nonce: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectRequest {
    pub attempt_id: String,
    pub collection_id: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageRequest {
    pub attempt_id: String,
    pub preparation_id: String,
    pub compute_nonce: String,
    pub slot: String,
    pub artifact_sha256: String,
    pub size_bytes: u64,
}
pub enum Command {
    Observe(ObserveRequest),
    Ack(AckRequest),
    Prepare(PrepareRequest),
    Compute(ComputeRequest),
    Collect(CollectRequest),
    Stage(StageRequest),
}

fn object(reference: &remote::ObjectRef, maximum: u64) -> Result<(), LabError> {
    validate_digest(&reference.sha256)?;
    if reference.size_bytes > maximum {
        return Err(invalid("remote Tiny object bound"));
    }
    Ok(())
}
fn private_marks(
    reader: &impl StateReader,
    refs: &[&remote::ObjectRef],
) -> Result<Vec<Entity>, LabError> {
    let mut objects = BTreeMap::new();
    for r in refs {
        object(r, ex::MAX_OBJECT_BYTES)?;
        objects.insert(r.sha256.clone(), r.size_bytes);
    }
    let mut writes = Vec::new();
    for (hash, size) in objects {
        let k = key("private_artifact", &hash);
        let data = crate::provider::PrivateArtifactData {
            artifact_sha256: hash.clone(),
            size_bytes: size,
            classification: crate::provider::PRIVATE_CLASS.into(),
        };
        match read(reader, &k)? {
            Some(e) => {
                let old: crate::provider::PrivateArtifactData = parse_stored(&e.data)?;
                if e.kind != "private_artifact" || e.version != 1 || old != data {
                    return Err(conflict(
                        "remote Tiny private original classification differs",
                    ));
                }
            }
            None => writes.push(created("private_artifact", &hash, to_value(data)?)),
        }
    }
    Ok(writes)
}
fn account<T>(value: Result<T, accounting::AccountingError>) -> Result<T, LabError> {
    value.map_err(|_| invalid("remote Tiny accounting projection rejected"))
}
pub fn validate_identity(v: &WorkerIdentity) -> Result<(), LabError> {
    let legacy = v.schema_version == 1 && v.profile == "rust_remote_tiny_worker_identity_v1";
    let sandbox = v.schema_version == 2 && v.profile == "rust_remote_tiny_worker_identity_v2";
    if !legacy && !sandbox {
        return Err(invalid("remote Tiny worker identity profile"));
    }
    for id in [
        &v.authority_generation,
        &v.execution_id,
        &v.attempt_id,
        &v.worker_id,
        &v.worker_instance_id,
    ] {
        validate_id(id)?;
    }
    validate_digest(&v.request_nonce)?;
    if legacy {
        validate_id(&v.call_id)?;
        validate_id(&v.input_id)?;
        if v.sandbox.is_some() || !v.call_id.starts_with("fc-") || !v.input_id.starts_with("in-") {
            return Err(invalid("remote Tiny provider input identity"));
        }
    } else if !v.call_id.is_empty() || !v.input_id.is_empty() {
        return Err(invalid("Sandbox worker cannot carry Function identifiers"));
    } else {
        validate_sandbox_identity(
            v.sandbox
                .as_ref()
                .ok_or_else(|| invalid("Sandbox worker identity missing"))?,
        )?;
    }
    Ok(())
}
pub fn validate_sandbox_identity(v: &SandboxIdentityV1) -> Result<(), LabError> {
    validate_id(&v.sandbox_id)?;
    validate_id(&v.task_id)?;
    if !v.sandbox_id.starts_with("sb-") || !v.task_id.starts_with("ta-") {
        return Err(invalid("remote Tiny provider input identity"));
    }
    Ok(())
}
pub fn ack_matches(a: &AckData, i: &WorkerIdentity) -> bool {
    a.call_id == i.call_id && a.input_id == i.input_id && a.sandbox == i.sandbox
}
fn qualification(reader: &impl StateReader, profile: &str, attempt: &str) -> Result<(), LabError> {
    let (_, d) = dispatch(reader, attempt)?;
    match profile {
        FIXTURE_QUALIFICATION
            if d.transport.schema_version == 1 && crate::handoff::current(reader)?.is_none() =>
        {
            Ok(())
        }
        SANDBOX_FIXTURE_QUALIFICATION
            if d.transport.schema_version == 2 && crate::handoff::current(reader)?.is_none() =>
        {
            Ok(())
        }
        SANDBOX_QUALIFICATION if d.transport.schema_version == 2 => {
            let (_, e) = crate::sandbox::enrollment(reader, &d.transport.target)?;
            if !crate::sandbox::is_production_source(&e.producer_profile) {
                return Err(invalid("Sandbox fixture origin cannot become production"));
            }
            Ok(())
        }
        _ => Err(invalid(
            "remote Tiny channel qualification does not match enrolled transport",
        )),
    }
}
pub fn validate_transport(
    tiny: &crate::tiny::TinyInstrument,
    transport: &remote::Instrument,
    execution: &ex::ExecutionData,
) -> Result<(), LabError> {
    remote::validate_tiny_transport(transport)?;
    // Decode the existing qualified numerical contract, not a weakened remote
    // clone of its model/data/loss semantics.
    crate::tiny::decode_instrument(&canonical_record_bytes(&to_value(tiny)?)?)?;
    if execution.resource_class != ex::ResourceClass::Cpu
        || transport.target.resource_class != ex::ResourceClass::Cpu
        || transport.specification_sha256 != execution.specification_sha256
        || transport.request_sha256 != execution.request_sha256
        || transport.reservation_nano_usd != execution.reservation_nano_usd
        || transport.target.outputs.len() != tiny.outputs.len()
        || !transport
            .target
            .outputs
            .iter()
            .zip(&tiny.outputs)
            .all(|(a, b)| {
                a.slot == b.slot
                    && a.maximum_bytes == b.maximum_bytes
                    && a.required_on_success == b.required_on_success
            })
    {
        return Err(invalid(
            "remote Tiny transport/numerical/resource binding differs",
        ));
    }
    Ok(())
}
pub fn dispatch(
    reader: &impl StateReader,
    attempt_id: &str,
) -> Result<(Entity, DispatchData), LabError> {
    let entity = required(reader, &key("remote_tiny_dispatch", attempt_id))?;
    let d: DispatchData = parse_stored(&entity.data)?;
    let (_, a) = ex::attempt(reader, attempt_id)?;
    let (_, e) = ex::execution(reader, &a.execution_id)?;
    validate_transport(&d.tiny, &d.transport, &e)?;
    if entity.version != 1
        || d.schema_version != 1
        || d.profile != PROFILE
        || d.execution_id != e.execution_id
        || d.attempt_id != attempt_id
        || d.tiny_instrument_sha256 != e.instrument_sha256
        || a.worker_id.as_deref() != Some(d.worker_id.as_str())
        || a.consumption_command_id.as_deref() != Some(d.consumption_command_id.as_str())
    {
        return Err(corrupt("remote Tiny dispatch ownership differs"));
    }
    let (_, scope) = ex::scope(reader, &e.scope_id)?;
    let entry = scope
        .document
        .entries
        .iter()
        .find(|x| x.specification_sha256 == e.specification_sha256)
        .ok_or_else(|| corrupt("remote Tiny original scope entry missing"))?;
    if entry.remote_tiny_transport.as_ref() != Some(&d.transport) {
        return Err(corrupt("remote Tiny target differs from admitted scope"));
    }
    Ok((entity, d))
}
pub fn consumed_dispatch(
    reader: &impl StateReader,
    command: &Envelope,
    e: &ex::ExecutionData,
    a: &ex::AttemptData,
    tiny: &crate::tiny::TinyInstrument,
    transport: &remote::Instrument,
) -> Result<Entity, LabError> {
    validate_transport(tiny, transport, e)?;
    if crate::handoff::current(reader)?.is_some() {
        if transport.schema_version != 2 {
            return Err(invalid(
                "production Function remote Tiny dispatch is not enrolled",
            ));
        }
        crate::sandbox::recheck(reader, command, &transport.target)?;
    }
    let (_, scope) = ex::scope(reader, &e.scope_id)?;
    let admitted = scope
        .document
        .entries
        .iter()
        .find(|x| x.specification_sha256 == e.specification_sha256)
        .and_then(|x| x.remote_tiny_transport.as_ref());
    if admitted != Some(transport) {
        return Err(invalid("remote target was not explicitly admitted"));
    }
    let k = key("remote_tiny_dispatch", &a.attempt_id);
    require_precondition(command, &k)?;
    absent(reader, &k)?;
    Ok(created(
        "remote_tiny_dispatch",
        &a.attempt_id,
        to_value(DispatchData {
            schema_version: 1,
            profile: PROFILE.into(),
            execution_id: e.execution_id.clone(),
            attempt_id: a.attempt_id.clone(),
            worker_id: a
                .worker_id
                .clone()
                .ok_or_else(|| invalid("remote worker missing"))?,
            consumption_command_id: command.command_id.clone(),
            tiny_instrument_sha256: e.instrument_sha256.clone(),
            tiny: tiny.clone(),
            transport: transport.clone(),
        })?,
    ))
}
/// New remote Tiny launch packets contain an attempt-scoped capability and are
/// private at the initial dispatch-intent commit. The old unqualified remote
/// profile deliberately retains its historical classification behavior.
pub fn dispatch_private_marks(
    reader: &impl StateReader,
    transport: &remote::Instrument,
) -> Result<Vec<Entity>, LabError> {
    private_marks(
        reader,
        &[&transport.invocation, &transport.prepared_request],
    )
}
pub fn is_command(kind: &str) -> bool {
    matches!(
        kind,
        "remote_tiny.observe"
            | "remote_tiny.ack_bind"
            | "remote_tiny.prepare_worker"
            | "remote_tiny.compute_start"
            | "remote_tiny.collect"
            | "remote_tiny.output_stage"
    )
}
pub fn request(command: &Envelope) -> Result<Command, LabError> {
    let result = match command.command_type.as_str() {
        "remote_tiny.observe" => {
            let p: ObserveRequest = payload(&command.payload)?;
            validate_id(&p.attempt_id)?;
            validate_id(&p.observation_id)?;
            Command::Observe(p)
        }
        "remote_tiny.ack_bind" => {
            let p: AckRequest = payload(&command.payload)?;
            validate_id(&p.attempt_id)?;
            validate_id(&p.observation_id)?;
            Command::Ack(p)
        }
        "remote_tiny.prepare_worker" => {
            let p: PrepareRequest = payload(&command.payload)?;
            validate_id(&p.preparation_id)?;
            validate_identity(&p.identity)?;
            Command::Prepare(p)
        }
        "remote_tiny.compute_start" => {
            let p: ComputeRequest = payload(&command.payload)?;
            validate_id(&p.attempt_id)?;
            validate_id(&p.preparation_id)?;
            validate_digest(&p.start_nonce)?;
            Command::Compute(p)
        }
        "remote_tiny.collect" => {
            let p: CollectRequest = payload(&command.payload)?;
            validate_id(&p.attempt_id)?;
            validate_id(&p.collection_id)?;
            Command::Collect(p)
        }
        "remote_tiny.output_stage" => {
            let p: StageRequest = payload(&command.payload)?;
            for id in [&p.attempt_id, &p.preparation_id, &p.slot] {
                validate_id(id)?;
            }
            validate_digest(&p.compute_nonce)?;
            validate_digest(&p.artifact_sha256)?;
            if p.size_bytes > ex::MAX_OBJECT_BYTES {
                return Err(invalid("remote Tiny stage byte bound"));
            }
            Command::Stage(p)
        }
        _ => return Err(invalid("unsupported remote Tiny command")),
    };
    Ok(result)
}
pub fn capture(command: &Envelope, reader: &impl StateReader) -> Result<(), LabError> {
    let attempt = match request(command)? {
        Command::Observe(p) => p.attempt_id,
        Command::Ack(p) => p.attempt_id,
        Command::Prepare(p) => p.identity.attempt_id,
        Command::Compute(p) => p.attempt_id,
        Command::Collect(p) => p.attempt_id,
        Command::Stage(p) => p.attempt_id,
    };
    dispatch(reader, &attempt)?;
    Ok(())
}
pub fn observation(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, remote::ObservationData), LabError> {
    let entity = required(reader, &key("remote_tiny_observation", id))?;
    let data: remote::ObservationData = parse_stored(&entity.data)?;
    if entity.version != 1 || data.observation_id != id {
        return Err(corrupt("remote Tiny observation differs"));
    }
    Ok((entity, data))
}
pub fn ack(reader: &impl StateReader, attempt: &str) -> Result<(Entity, AckData), LabError> {
    let entity = required(reader, &key("remote_tiny_ack", attempt))?;
    let data: AckData = parse_stored(&entity.data)?;
    if entity.version != 1 || data.attempt_id != attempt {
        return Err(corrupt("remote Tiny ACK differs"));
    }
    Ok((entity, data))
}
pub fn preparation(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, PreparedData), LabError> {
    let entity = required(reader, &key("remote_tiny_preparation", id))?;
    let data: PreparedData = parse_stored(&entity.data)?;
    if entity.version != 1 || data.preparation_id != id {
        return Err(corrupt("remote Tiny preparation differs"));
    }
    Ok((entity, data))
}
pub fn compute(
    reader: &impl StateReader,
    attempt: &str,
) -> Result<(Entity, ComputeData), LabError> {
    let entity = required(reader, &key("remote_tiny_compute", attempt))?;
    let data: ComputeData = parse_stored(&entity.data)?;
    if entity.version != 1 || data.attempt_id != attempt {
        return Err(corrupt("remote Tiny compute differs"));
    }
    Ok((entity, data))
}
pub fn output_key(attempt_id: &str, slot: &str) -> Result<String, LabError> {
    validate_id(attempt_id)?;
    validate_id(slot)?;
    Ok(key(
        "remote_tiny_output",
        &sha(&canonical_record_bytes(
            &json!({"attempt_id":attempt_id,"slot":slot}),
        )?),
    ))
}
pub fn output_stage(
    reader: &impl StateReader,
    attempt_id: &str,
    slot: &str,
) -> Result<Option<(Entity, OutputStageData)>, LabError> {
    let Some(entity) = read(reader, &output_key(attempt_id, slot)?)? else {
        return Ok(None);
    };
    let data: OutputStageData = parse_stored(&entity.data)?;
    if entity.version != 1
        || entity.kind != "remote_tiny_output"
        || data.identity.attempt_id != attempt_id
        || data.output.slot != slot
    {
        return Err(corrupt("remote Tiny staged output identity differs"));
    }
    Ok(Some((entity, data)))
}
pub fn collection(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, ex::LocalCollectionData), LabError> {
    let entity = required(reader, &key("remote_tiny_collection", id))?;
    let data: CollectionData = parse_stored(&entity.data)?;
    validate_collection(&data)?;
    if entity.version != 1 || data.collection_id != id {
        return Err(corrupt("remote Tiny collection differs"));
    }
    Ok((
        entity,
        ex::LocalCollectionData {
            collection_id: data.collection_id,
            binding: data.binding,
            model_acceptance: false,
            scientific_claim: false,
        },
    ))
}
fn validate_collection(c: &CollectionData) -> Result<(), LabError> {
    let b = &c.binding;
    for id in [
        &c.collection_id,
        &c.preparation_id,
        &c.worker_instance_id,
        &b.execution_id,
        &b.attempt_id,
        &b.worker_id,
        &b.consumption_command_id,
    ] {
        validate_id(id)?;
    }
    for hash in [
        &c.compute_nonce,
        &b.specification_sha256,
        &b.instrument_sha256,
        &b.request_sha256,
        &b.receipt_sha256,
        &b.checker_sha256,
    ] {
        validate_digest(hash)?;
    }
    object(&c.manifest, ex::MAX_OBJECT_BYTES)?;
    object(&c.numerical_report, 128 * 1024)?;
    if b.cost_profile != COST_PROFILE
        || b.checker_sha256 != sha(CHECKER_ID.as_bytes())
        || b.consumption_sequence == 0
        || b.outputs.len() > ex::MAX_OUTPUTS
    {
        return Err(invalid("remote Tiny collection contract"));
    }
    let mut slots = BTreeSet::new();
    let mut bytes = 0u64;
    for o in &b.outputs {
        validate_id(&o.slot)?;
        validate_digest(&o.artifact_sha256)?;
        bytes = bytes
            .checked_add(o.size_bytes)
            .ok_or_else(|| invalid("remote Tiny output sum overflow"))?;
        if !slots.insert(&o.slot) || o.size_bytes > ex::MAX_OBJECT_BYTES {
            return Err(invalid("remote Tiny output identity"));
        }
    }
    if bytes > ex::MAX_OBJECT_BYTES {
        return Err(invalid("remote Tiny total output bound"));
    }
    Ok(())
}

pub fn decide(
    command: &Envelope,
    reader: &impl StateReader,
    evidence: Option<&Evidence>,
) -> Result<Transition, LabError> {
    capture(command, reader)?;
    match (request(command)?, evidence) {
        (Command::Observe(p), Some(Evidence::Observe { observation: o })) => {
            let (_, d) = dispatch(reader, &p.attempt_id)?;
            let view = remote::DispatchData {
                schema_version: 1,
                execution_id: d.execution_id,
                attempt_id: d.attempt_id,
                worker_id: d.worker_id,
                consumption_command_id: d.consumption_command_id,
                instrument_sha256: d.tiny_instrument_sha256,
                instrument: d.transport,
                provider_origin_verified: false,
                compute_start_authorized: false,
            };
            remote::validate_observation(&o.binding, &view)?;
            if o.private_originals
                .as_ref()
                .is_none_or(|refs| !refs.contains(&view.instrument.invocation))
            {
                return Err(invalid(
                    "remote Tiny capability invocation must remain private",
                ));
            }
            if o.observation_id != p.observation_id {
                return Err(invalid("remote Tiny observation identity"));
            }
            let k = key("remote_tiny_observation", &p.observation_id);
            require_precondition(command, &k)?;
            absent(reader, &k)?;
            let mut writes = vec![created(
                "remote_tiny_observation",
                &p.observation_id,
                to_value(o)?,
            )];
            writes.extend(remote::private_marks(reader, o, &view)?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":p.attempt_id,"observation_id":p.observation_id,"external_outcome":"unknown","compute_start_authorized":false}),
            })
        }
        (Command::Ack(p), Some(Evidence::Ack { ack: a })) => {
            qualification(reader, &a.qualification_profile, &p.attempt_id)?;
            let (_, d) = dispatch(reader, &p.attempt_id)?;
            let source_matches = if d.transport.schema_version == 2 {
                let Some((e, create)) = crate::sandbox::phase(reader, &p.attempt_id, "create")?
                else {
                    return Err(conflict("Sandbox create pending"));
                };
                require_precondition(command, &e.key)?;
                let ready = crate::sandbox::ready_identity(reader, &p.attempt_id)?
                    .ok_or_else(|| conflict("Sandbox create/task/bootstrap pending"))?;
                create.observation_id == p.observation_id
                    && a.sandbox.as_ref() == Some(&ready)
                    && create.raw_response.as_ref() == Some(&a.raw_ack)
            } else {
                let (o_entity, o) = observation(reader, &p.observation_id)?;
                require_precondition(command, &o_entity.key)?;
                o.binding.attempt_id == p.attempt_id
            };
            if a.attempt_id != p.attempt_id
                || a.observation_id != p.observation_id
                || !source_matches
            {
                return Err(invalid("remote Tiny ACK attribution"));
            }
            object(&a.raw_ack, remote::MAX_OBSERVATION_BYTES)?;
            object(&a.source_original, remote::MAX_OBSERVATION_BYTES)?;
            let ids_valid = if d.transport.schema_version == 2 {
                a.call_id.is_empty()
                    && a.input_id.is_empty()
                    && a.sandbox
                        .as_ref()
                        .is_some_and(|s| validate_sandbox_identity(s).is_ok())
            } else {
                a.sandbox.is_none()
                    && validate_id(&a.call_id).is_ok()
                    && validate_id(&a.input_id).is_ok()
                    && a.call_id.starts_with("fc-")
                    && a.input_id.starts_with("in-")
                    && !d.transport.target.function_id.is_empty()
            };
            if !ids_valid || a.raw_ack.size_bytes == 0 {
                return Err(invalid("remote Tiny ACK input binding"));
            }
            let k = key("remote_tiny_ack", &p.attempt_id);
            require_precondition(command, &k)?;
            absent(reader, &k)?;
            let mut writes = vec![created("remote_tiny_ack", &p.attempt_id, to_value(a)?)];
            writes.extend(private_marks(reader, &[&a.source_original, &a.raw_ack])?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":p.attempt_id,"ack_bound":true,"qualification_profile":a.qualification_profile,"production_qualified":a.qualification_profile==SANDBOX_QUALIFICATION,"compute_start_authorized":false}),
            })
        }
        (Command::Prepare(p), Some(Evidence::Prepare { prepared: x })) => {
            qualification(reader, &x.qualification_profile, &p.identity.attempt_id)?;
            validate_identity(&x.identity)?;
            let (_, a) = ack(reader, &p.identity.attempt_id)?;
            let (_, d) = dispatch(reader, &p.identity.attempt_id)?;
            ex::recheck_consumed_start(
                reader,
                command,
                &p.identity.attempt_id,
                &p.identity.worker_id,
            )?;
            let (_, execution) = ex::execution(reader, &p.identity.execution_id)?;
            if x.preparation_id != p.preparation_id
                || x.identity != p.identity
                || !ack_matches(&a, &x.identity)
                || x.identity.execution_id != d.execution_id
                || x.identity.worker_id != d.worker_id
                || x.grant_bindings != execution.grant_bindings
                || x.exposure != "permitted_not_delivery"
            {
                return Err(invalid("remote Tiny preparation binding"));
            }
            object(&x.context, ex::MAX_OBJECT_BYTES)?;
            object(&x.channel_original, remote::MAX_OBSERVATION_BYTES)?;
            let expected: Vec<_> = d
                .tiny
                .inputs
                .iter()
                .map(|i| ex::OutputBinding {
                    slot: i.role.clone(),
                    artifact_sha256: i.artifact_sha256.clone(),
                    size_bytes: i.size_bytes,
                })
                .collect();
            if x.permitted_inputs != expected {
                return Err(invalid("remote Tiny permitted input closure"));
            }
            let k = key("remote_tiny_preparation", &p.preparation_id);
            let instance = key("remote_tiny_instance", &p.identity.worker_instance_id);
            require_precondition(command, &k)?;
            require_precondition(command, &instance)?;
            absent(reader, &k)?;
            absent(reader, &instance)?;
            let mut writes = vec![
                created("remote_tiny_preparation", &p.preparation_id, to_value(x)?),
                created(
                    "remote_tiny_instance",
                    &p.identity.worker_instance_id,
                    json!({"preparation_id":p.preparation_id,"attempt_id":p.identity.attempt_id}),
                ),
            ];
            writes.extend(private_marks(reader, &[&x.context, &x.channel_original])?);
            Ok(Transition {
                writes,
                outcome: json!({"preparation_id":p.preparation_id,"context_sha256":x.context.sha256,"context_size_bytes":x.context.size_bytes,"identity":x.identity,"exposure":"permitted_not_delivery","compute_start_authorized":false}),
            })
        }
        (Command::Compute(p), Some(Evidence::Compute { compute: x })) => {
            qualification(reader, &x.qualification_profile, &p.attempt_id)?;
            let (prep_entity, prepared) = preparation(reader, &p.preparation_id)?;
            let (_, a) = ack(reader, &p.attempt_id)?;
            require_precondition(command, &prep_entity.key)?;
            ex::recheck_consumed_start(
                reader,
                command,
                &p.attempt_id,
                &prepared.identity.worker_id,
            )?;
            validate_digest(&x.compute_nonce)?;
            object(&x.channel_original, remote::MAX_OBSERVATION_BYTES)?;
            if x.attempt_id != p.attempt_id
                || x.preparation_id != p.preparation_id
                || x.start_nonce != p.start_nonce
                || x.identity != prepared.identity
                || x.consumed_command_id != command.command_id
                || !ack_matches(&a, &x.identity)
                || prepared.qualification_profile != x.qualification_profile
                || x.lease_duration_ns == 0
                || x.lease_duration_ns > MAX_START_LEASE_NS
            {
                return Err(invalid("remote Tiny one-shot compute binding"));
            }
            let k = key("remote_tiny_compute", &p.attempt_id);
            require_precondition(command, &k)?;
            absent(reader, &k)?;
            let mut writes = vec![created("remote_tiny_compute", &p.attempt_id, to_value(x)?)];
            writes.extend(private_marks(reader, &[&x.channel_original])?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":p.attempt_id,"preparation_id":p.preparation_id,"compute_consumed":true,"production_qualified":x.qualification_profile==SANDBOX_QUALIFICATION,"grant_replayable":false}),
            })
        }
        (Command::Collect(p), Some(Evidence::Collect { collection: c })) => {
            collect(command, reader, &p, c)
        }
        (Command::Stage(p), Some(Evidence::Stage { stage: s })) => {
            qualification(reader, &s.qualification_profile, &p.attempt_id)?;
            let (_, d) = dispatch(reader, &p.attempt_id)?;
            let (_, compute) = compute(reader, &p.attempt_id)?;
            if s.identity != compute.identity
                || s.qualification_profile != compute.qualification_profile
                || s.preparation_id != compute.preparation_id
                || s.compute_nonce != compute.compute_nonce
                || p.preparation_id != s.preparation_id
                || p.compute_nonce != s.compute_nonce
                || p.slot != s.output.slot
                || p.artifact_sha256 != s.output.artifact_sha256
                || p.size_bytes != s.output.size_bytes
            {
                return Err(invalid(
                    "remote Tiny staged output differs from consumed worker",
                ));
            }
            let slot = d
                .tiny
                .outputs
                .iter()
                .find(|x| x.slot == p.slot)
                .ok_or_else(|| invalid("remote Tiny staged slot not declared"))?;
            if s.output.size_bytes > slot.maximum_bytes {
                return Err(invalid("remote Tiny staged slot exceeds declared bound"));
            }
            let k = output_key(&p.attempt_id, &p.slot)?;
            require_precondition(command, &k)?;
            absent(reader, &k)?;
            let mut total = s.output.size_bytes;
            for slot in &d.tiny.outputs {
                if let Some((_, stored)) = output_stage(reader, &p.attempt_id, &slot.slot)? {
                    if stored.identity != s.identity || stored.compute_nonce != s.compute_nonce {
                        return Err(corrupt("remote Tiny staged output owner differs"));
                    }
                    total = total
                        .checked_add(stored.output.size_bytes)
                        .ok_or_else(|| invalid("remote Tiny staged aggregate overflow"))?;
                }
            }
            if total > ex::MAX_OBJECT_BYTES {
                return Err(invalid(
                    "remote Tiny staged aggregate exceeds original output bound",
                ));
            }
            let mut writes = vec![Entity {
                key: k,
                kind: "remote_tiny_output".into(),
                version: 1,
                data: to_value(s)?,
            }];
            writes.extend(private_marks(reader, &[&s.channel_original])?);
            writes.extend(crate::disclosure::tiny_output_restrictions(
                reader,
                std::slice::from_ref(&s.output),
            )?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":p.attempt_id,"slot":p.slot,"artifact_sha256":p.artifact_sha256,"size_bytes":p.size_bytes,"staged":true,"collected":false,"settled":false}),
            })
        }
        _ => Err(invalid("sealed remote Tiny evidence required")),
    }
}
fn collect(
    command: &Envelope,
    reader: &impl StateReader,
    p: &CollectRequest,
    c: &CollectionData,
) -> Result<Transition, LabError> {
    qualification(reader, &c.qualification_profile, &p.attempt_id)?;
    validate_collection(c)?;
    let (_, d) = dispatch(reader, &p.attempt_id)?;
    let (_, compute) = compute(reader, &p.attempt_id)?;
    if c.qualification_profile != compute.qualification_profile {
        return Err(invalid("Sandbox collection source qualification changed"));
    }
    let (a_entity, mut a) = ex::attempt(reader, &p.attempt_id)?;
    let (e_entity, mut e) = ex::execution(reader, &a.execution_id)?;
    let k = key("remote_tiny_collection", &p.collection_id);
    for key in [&a_entity.key, &e_entity.key, &k] {
        require_precondition(command, key)?;
    }
    absent(reader, &k)?;
    absent(reader, &key("local_collection", &p.collection_id))?;
    let b = &c.binding;
    if c.collection_id != p.collection_id
        || b.attempt_id != p.attempt_id
        || b.execution_id != e.execution_id
        || b.worker_id != d.worker_id
        || b.instrument_sha256 != e.instrument_sha256
        || b.specification_sha256 != e.specification_sha256
        || b.request_sha256 != e.request_sha256
        || b.consumption_command_id != d.consumption_command_id
        || c.preparation_id != compute.preparation_id
        || c.worker_instance_id != compute.identity.worker_instance_id
        || c.compute_nonce != compute.compute_nonce
        || a.status != ex::AttemptStatus::StartConsumed
        || a.collection_id.is_some()
        || e.current_attempt_id != p.attempt_id
    {
        return Err(invalid("remote Tiny result ownership differs"));
    }
    for output in &b.outputs {
        let (_, staged) = output_stage(reader, &p.attempt_id, &output.slot)?
            .ok_or_else(|| invalid("remote Tiny complete result includes an unstaged output"))?;
        if staged.output != *output
            || staged.identity != compute.identity
            || staged.compute_nonce != compute.compute_nonce
            || staged.preparation_id != compute.preparation_id
        {
            return Err(invalid(
                "remote Tiny complete result differs from durable staged owner",
            ));
        }
    }
    let w_entity = required(reader, &key("worker", &d.worker_id))?;
    let mut worker: ex::WorkerData = parse_stored(&w_entity.data)?;
    let cap_entity = required(reader, "resource_capacity:cpu")?;
    let mut capacity: ex::CapacityData = parse_stored(&cap_entity.data)?;
    if worker.active_attempt_id.as_deref() != Some(p.attempt_id.as_str())
        || !capacity.active_attempt_ids.contains(&p.attempt_id)
    {
        return Err(conflict("remote Tiny active ownership lost"));
    }
    let status = match b.outcome {
        ex::LocalOutcome::Completed => accounting::Status::Completed,
        ex::LocalOutcome::Failed => accounting::Status::Failed,
        ex::LocalOutcome::Refused => accounting::Status::Refused,
    };
    let before = account(accounting::execution_contribution(&e.ledger))?;
    e.ledger = account(accounting::project_remote_collection(
        &e.ledger,
        &p.attempt_id,
        status,
        e.hard_conflict,
    ))?;
    let after = account(accounting::execution_contribution(&e.ledger))?;
    let (budget_entity, mut budget) = ex::budget(reader, &e.budget_id)?;
    budget.totals = account(accounting::replace_contribution(
        &budget.totals,
        Some(&before),
        Some(&after),
    ))?;
    if e.first_collection_id.is_none() {
        e.first_collection_id = Some(p.collection_id.clone());
    }
    a.status = match b.outcome {
        ex::LocalOutcome::Completed => ex::AttemptStatus::Completed,
        ex::LocalOutcome::Failed => ex::AttemptStatus::Failed,
        ex::LocalOutcome::Refused => ex::AttemptStatus::Refused,
    };
    a.collection_id = Some(p.collection_id.clone());
    worker.active_attempt_id = None;
    capacity.active_attempt_ids.retain(|id| id != &p.attempt_id);
    let mut writes = crate::disclosure::local_restrictions(reader, b)?;
    writes.extend(private_marks(reader, &[&c.manifest, &c.numerical_report])?);
    writes.extend(vec![
        changed(budget_entity, to_value(budget)?)?,
        changed(e_entity, to_value(e)?)?,
        changed(a_entity, to_value(a)?)?,
        changed(w_entity, to_value(worker)?)?,
        changed(cap_entity, to_value(capacity)?)?,
        created("remote_tiny_collection", &p.collection_id, to_value(c)?),
    ]);
    Ok(Transition {
        writes,
        outcome: json!({"attempt_id":p.attempt_id,"collection_id":p.collection_id,"outcome":b.outcome,"collected":true,"capacity_released":true,"settled":false,"cost_known":false,"holds_released":false,"model_acceptance":false,"scientific_claim":false}),
    })
}
