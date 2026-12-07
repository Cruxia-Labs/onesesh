//! Remote dispatch metadata over the existing execution start transition.
//! This first profile is explicitly unqualified embedding, not Modal/provider
//! authentication. No production target or compute-start verifier is installed.
use crate::{execution as ex, *};
use lab_accounting::Money;

pub const PROFILE: &str = "remote_dispatch_instrument_v1";
pub const TRANSPORT_PROFILE: &str = "unqualified_remote_embedding_v1";
pub const SANDBOX_PROFILE: &str = "remote_dispatch_instrument_v2";
pub const SANDBOX_TRANSPORT_PROFILE: &str = "qualified_modal_sandbox_v1";
pub const MAX_INVOCATION_BYTES: u64 = 1024 * 1024;
pub const MAX_PREPARED_BYTES: u64 = MAX_INVOCATION_BYTES + 1024;
pub const MAX_OBSERVATION_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObjectRef {
    pub sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutputSlot {
    pub slot: String,
    pub maximum_bytes: u64,
    pub required_on_success: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub sender_config_sha256: String,
    pub deployment_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub function_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxTargetV1>,
    pub worker_release_sha256: String,
    pub image_manifest_sha256: String,
    pub resource_profile_sha256: String,
    pub output_checker_sha256: String,
    pub resource_class: ex::ResourceClass,
    pub outputs: Vec<OutputSlot>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SandboxTargetV1 {
    pub app_id: String,
    pub image_id: String,
    pub definition_sha256: String,
    pub resource_profile_sha256: String,
    pub lifetime_seconds: u32,
    pub network_policy_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Instrument {
    pub schema_version: u32,
    pub profile: String,
    pub transport_profile: String,
    pub target: Target,
    pub specification_sha256: String,
    pub request_sha256: String,
    pub reservation_nano_usd: Money,
    pub invocation: ObjectRef,
    pub prepared_request: ObjectRef,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DispatchData {
    pub schema_version: u32,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
    pub instrument_sha256: String,
    pub instrument: Instrument,
    pub provider_origin_verified: bool,
    pub compute_start_authorized: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObservationBinding {
    pub authority_generation: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub instrument_sha256: String,
    pub prepared_request_sha256: String,
    pub sender_config_sha256: String,
    pub raw_response: ObjectRef,
    pub diagnostic_code: String,
    pub transport_profile: String,
    pub provider_origin_verified: bool,
    pub accepted_ack: bool,
    pub compute_start_authorized: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObservationData {
    pub observation_id: String,
    pub receipt: ObjectRef,
    pub binding: ObservationBinding,
    /// New trusted observations classify their exact private transport closure.
    /// Historical observations omit this field, preserving original replay bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_originals: Option<Vec<ObjectRef>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObserveRequest {
    pub observation_id: String,
    pub attempt_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkerStartRequest {
    pub attempt_id: String,
    pub worker_id: String,
    pub worker_instance_id: String,
    pub observation_id: String,
}
pub enum Command {
    Observe(ObserveRequest),
    WorkerStart(WorkerStartRequest),
}

fn object(value: &ObjectRef, maximum: u64, allow_empty: bool) -> Result<(), LabError> {
    validate_digest(&value.sha256)?;
    if (!allow_empty && value.size_bytes == 0) || value.size_bytes > maximum {
        return Err(invalid("remote object byte bound"));
    }
    Ok(())
}
pub fn validate_instrument(v: &Instrument) -> Result<(), LabError> {
    if v.schema_version != 1
        || v.profile != PROFILE
        || v.transport_profile != TRANSPORT_PROFILE
        || v.target.sandbox.is_some()
    {
        return Err(invalid("unsupported remote instrument/profile schema"));
    }
    validate_id(&v.target.function_id)?;
    validate_structural_bounds(v)
}
fn validate_structural_bounds(v: &Instrument) -> Result<(), LabError> {
    if v.target.resource_class == ex::ResourceClass::Investigator
        || v.target.outputs.is_empty()
        || v.target.outputs.len() > ex::MAX_OUTPUTS
        || !v.target.outputs.iter().any(|s| s.required_on_success)
    {
        return Err(invalid(
            "unsupported remote instrument/profile/output schema",
        ));
    }
    for digest in [
        &v.target.sender_config_sha256,
        &v.target.deployment_sha256,
        &v.target.worker_release_sha256,
        &v.target.image_manifest_sha256,
        &v.target.resource_profile_sha256,
        &v.target.output_checker_sha256,
        &v.specification_sha256,
        &v.request_sha256,
    ] {
        validate_digest(digest)?;
    }
    object(&v.invocation, MAX_INVOCATION_BYTES, false)?;
    object(&v.prepared_request, MAX_PREPARED_BYTES, false)?;
    let mut seen = BTreeSet::new();
    let mut total = 0u64;
    for slot in &v.target.outputs {
        validate_id(&slot.slot)?;
        if !seen.insert(&slot.slot) || slot.maximum_bytes > ex::MAX_OBJECT_BYTES {
            return Err(invalid("duplicate or oversized remote output slot"));
        }
        total = total
            .checked_add(slot.maximum_bytes)
            .ok_or_else(|| invalid("remote output bound overflow"))?;
    }
    if total > ex::MAX_OBJECT_BYTES {
        return Err(invalid("remote aggregate output bound"));
    }
    Ok(())
}
/// The qualified Sandbox codec is selected only by the numerical Tiny path.
/// The historical generic embedding decoder remains strictly V1/unqualified.
pub fn validate_sandbox_instrument(v: &Instrument) -> Result<(), LabError> {
    let s = v
        .target
        .sandbox
        .as_ref()
        .ok_or_else(|| invalid("Sandbox target missing"))?;
    if v.schema_version != 2
        || v.profile != SANDBOX_PROFILE
        || v.transport_profile != SANDBOX_TRANSPORT_PROFILE
        || !v.target.function_id.is_empty()
        || v.target.resource_class != ex::ResourceClass::Cpu
        || !s.app_id.starts_with("ap-")
        || !s.image_id.starts_with("im-")
        || s.lifetime_seconds == 0
        || s.lifetime_seconds > 3600
        || s.resource_profile_sha256 != v.target.resource_profile_sha256
    {
        return Err(invalid("unsupported Sandbox transport/target"));
    }
    validate_id(&s.app_id)?;
    validate_id(&s.image_id)?;
    for d in [
        &s.definition_sha256,
        &s.resource_profile_sha256,
        &s.network_policy_sha256,
    ] {
        validate_digest(d)?;
    }
    validate_structural_bounds(v)
}
pub fn validate_tiny_transport(v: &Instrument) -> Result<(), LabError> {
    if v.schema_version == 2 || v.profile == SANDBOX_PROFILE || v.target.sandbox.is_some() {
        validate_sandbox_instrument(v)
    } else {
        validate_instrument(v)
    }
}
pub fn decode_instrument(bytes: &[u8]) -> Result<Option<Instrument>, LabError> {
    let Ok(value) = decode_record_json(bytes) else {
        return Ok(None);
    };
    if value.get("profile").and_then(Value::as_str) != Some(PROFILE) {
        return Ok(None);
    }
    if bytes.len() > 64 * 1024 {
        return Err(invalid("remote instrument byte bound"));
    }
    let value: Instrument =
        serde_json::from_value(value).map_err(|_| invalid("invalid remote instrument fields"))?;
    validate_instrument(&value)?;
    Ok(Some(value))
}
pub fn validate_execution(v: &Instrument, e: &ex::ExecutionData) -> Result<(), LabError> {
    validate_instrument(v)?;
    if v.specification_sha256 != e.specification_sha256
        || v.request_sha256 != e.request_sha256
        || v.reservation_nano_usd != e.reservation_nano_usd
        || v.target.resource_class != e.resource_class
    {
        return Err(conflict(
            "remote instrument differs from exact execution binding",
        ));
    }
    if e.source_model.is_some() {
        return Err(invalid(
            "remote accepted-model numerical binding is not yet qualified",
        ));
    }
    Ok(())
}
pub fn dispatch(
    reader: &impl StateReader,
    attempt_id: &str,
) -> Result<(Entity, DispatchData), LabError> {
    validate_id(attempt_id)?;
    let entity = required(reader, &key("remote_dispatch", attempt_id))?;
    let data: DispatchData = parse_stored(&entity.data)?;
    let (_, attempt) = ex::attempt(reader, attempt_id)?;
    let (_, execution) = ex::execution(reader, &attempt.execution_id)?;
    validate_execution(&data.instrument, &execution)?;
    if entity.version != 1
        || data.schema_version != 1
        || data.attempt_id != attempt_id
        || data.execution_id != execution.execution_id
        || data.instrument_sha256 != execution.instrument_sha256
        || attempt.worker_id.as_deref() != Some(data.worker_id.as_str())
        || attempt.consumption_command_id.as_deref() != Some(data.consumption_command_id.as_str())
        || data.provider_origin_verified
        || data.compute_start_authorized
    {
        return Err(corrupt("remote dispatch ownership differs"));
    }
    Ok((entity, data))
}
pub fn consumed_dispatch(
    reader: &impl StateReader,
    envelope: &Envelope,
    e: &ex::ExecutionData,
    attempt: &ex::AttemptData,
    instrument: &Instrument,
) -> Result<Entity, LabError> {
    validate_execution(instrument, e)?;
    if crate::handoff::current(reader)?.is_some() {
        return Err(conflict(
            "remote production target/adapter activation is not qualified",
        ));
    }
    let k = key("remote_dispatch", &attempt.attempt_id);
    require_precondition(envelope, &k)?;
    absent(reader, &k)?;
    Ok(created(
        "remote_dispatch",
        &attempt.attempt_id,
        to_value(DispatchData {
            schema_version: 1,
            execution_id: e.execution_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            worker_id: attempt
                .worker_id
                .clone()
                .ok_or_else(|| conflict("remote worker missing"))?,
            consumption_command_id: envelope.command_id.clone(),
            instrument_sha256: e.instrument_sha256.clone(),
            instrument: instrument.clone(),
            provider_origin_verified: false,
            compute_start_authorized: false,
        })?,
    ))
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, "remote.observe" | "remote.worker_start")
}
pub fn request(c: &Envelope) -> Result<Command, LabError> {
    match c.command_type.as_str() {
        "remote.observe" => {
            let p: ObserveRequest = payload(&c.payload)?;
            validate_id(&p.observation_id)?;
            validate_id(&p.attempt_id)?;
            Ok(Command::Observe(p))
        }
        "remote.worker_start" => {
            let p: WorkerStartRequest = payload(&c.payload)?;
            for id in [
                &p.attempt_id,
                &p.worker_id,
                &p.worker_instance_id,
                &p.observation_id,
            ] {
                validate_id(id)?;
            }
            Ok(Command::WorkerStart(p))
        }
        _ => Err(invalid("unsupported remote command")),
    }
}
pub fn validate(c: &Envelope) -> Result<(), LabError> {
    request(c).map(|_| ())
}
pub fn capture(c: &Envelope, r: &impl StateReader) -> Result<(), LabError> {
    match request(c)? {
        Command::Observe(p) => {
            dispatch(r, &p.attempt_id)?;
        }
        Command::WorkerStart(p) => {
            dispatch(r, &p.attempt_id)?;
            ex::recheck_consumed_start(r, c, &p.attempt_id, &p.worker_id)?;
        }
    }
    Ok(())
}
pub fn validate_observation(v: &ObservationBinding, d: &DispatchData) -> Result<(), LabError> {
    validate_id(&v.authority_generation)?;
    validate_id(&v.diagnostic_code)?;
    object(&v.raw_response, MAX_OBSERVATION_BYTES, true)?;
    if v.execution_id != d.execution_id
        || v.attempt_id != d.attempt_id
        || v.worker_id != d.worker_id
        || v.consumption_command_id != d.consumption_command_id
        || v.consumption_sequence == 0
        || v.consumption_sequence > i64::MAX as u64
        || v.instrument_sha256 != d.instrument_sha256
        || v.prepared_request_sha256 != d.instrument.prepared_request.sha256
        || v.sender_config_sha256 != d.instrument.target.sender_config_sha256
        || v.transport_profile != d.instrument.transport_profile
        || v.provider_origin_verified
        || v.accepted_ack
        || v.compute_start_authorized
    {
        return Err(invalid(
            "remote observation cannot establish provider ACK/start authority",
        ));
    }
    Ok(())
}
pub(crate) fn private_marks(
    reader: &impl StateReader,
    o: &ObservationData,
    d: &DispatchData,
) -> Result<Vec<Entity>, LabError> {
    let mut writes = Vec::new();
    if let Some(originals) = &o.private_originals {
        if originals.is_empty() || originals.len() > 8 {
            return Err(invalid("remote private original closure bound"));
        }
        let mut objects = BTreeMap::new();
        let mut total = 0u64;
        let mut previous: Option<&str> = None;
        for reference in originals {
            object(reference, crate::provider::MAX_ARTIFACT_BYTES, true)?;
            if previous.is_some_and(|p| p >= reference.sha256.as_str()) {
                return Err(invalid(
                    "remote private originals must be sorted and unique",
                ));
            }
            previous = Some(&reference.sha256);
            total = total
                .checked_add(reference.size_bytes)
                .ok_or_else(|| invalid("remote private original byte overflow"))?;
            objects.insert(reference.sha256.as_str(), reference.size_bytes);
        }
        if total > crate::provider::MAX_ARTIFACT_BYTES {
            return Err(invalid("remote aggregate private original bound"));
        }
        for required in [
            &o.receipt,
            &o.binding.raw_response,
            &d.instrument.prepared_request,
        ] {
            if objects.get(required.sha256.as_str()) != Some(&required.size_bytes) {
                return Err(invalid("remote required private original missing"));
            }
        }
        for reference in originals {
            let data = crate::provider::PrivateArtifactData {
                artifact_sha256: reference.sha256.clone(),
                size_bytes: reference.size_bytes,
                classification: crate::provider::PRIVATE_CLASS.into(),
            };
            let marker = key("private_artifact", &reference.sha256);
            match read(reader, &marker)? {
                Some(entity) => {
                    let old: crate::provider::PrivateArtifactData = parse_stored(&entity.data)?;
                    if entity.kind != "private_artifact" || entity.version != 1 || old != data {
                        return Err(conflict("remote private classification differs"));
                    }
                }
                None => writes.push(created(
                    "private_artifact",
                    &reference.sha256,
                    to_value(data)?,
                )),
            }
        }
    }
    Ok(writes)
}
pub fn decide(
    c: &Envelope,
    r: &impl StateReader,
    observation: Option<&ObservationData>,
) -> Result<Transition, LabError> {
    capture(c, r)?;
    match request(c)? {
        Command::WorkerStart(_) => Err(invalid(
            "qualified remote ACK verifier is unavailable; compute-start remains blocked",
        )),
        Command::Observe(p) => {
            let o =
                observation.ok_or_else(|| invalid("owned consumed-permit observation required"))?;
            let (entity, d) = dispatch(r, &p.attempt_id)?;
            require_precondition(c, &entity.key)?;
            validate_observation(&o.binding, &d)?;
            object(&o.receipt, MAX_OBSERVATION_BYTES, false)?;
            if o.observation_id != p.observation_id {
                return Err(conflict("remote observation identity differs"));
            }
            let k = key("remote_observation", &p.observation_id);
            require_precondition(c, &k)?;
            absent(r, &k)?;
            let mut writes = vec![created(
                "remote_observation",
                &p.observation_id,
                to_value(o)?,
            )];
            if let Some(originals) = &o.private_originals {
                if originals.is_empty() || originals.len() > 8 {
                    return Err(invalid("remote private original closure bound"));
                }
                let mut objects = BTreeMap::new();
                let mut total = 0u64;
                let mut previous: Option<&str> = None;
                for reference in originals {
                    object(reference, crate::provider::MAX_ARTIFACT_BYTES, true)?;
                    if previous.is_some_and(|p| p >= reference.sha256.as_str()) {
                        return Err(invalid(
                            "remote private originals must be sorted and unique",
                        ));
                    }
                    previous = Some(&reference.sha256);
                    total = total
                        .checked_add(reference.size_bytes)
                        .ok_or_else(|| invalid("remote private original byte overflow"))?;
                    objects.insert(reference.sha256.as_str(), reference.size_bytes);
                }
                if total > crate::provider::MAX_ARTIFACT_BYTES {
                    return Err(invalid("remote aggregate private original bound"));
                }
                for required in [
                    &o.receipt,
                    &o.binding.raw_response,
                    &d.instrument.prepared_request,
                ] {
                    if objects.get(required.sha256.as_str()) != Some(&required.size_bytes) {
                        return Err(invalid("remote required private original missing"));
                    }
                }
                for reference in originals {
                    let data = crate::provider::PrivateArtifactData {
                        artifact_sha256: reference.sha256.clone(),
                        size_bytes: reference.size_bytes,
                        classification: crate::provider::PRIVATE_CLASS.into(),
                    };
                    let marker = key("private_artifact", &reference.sha256);
                    match read(r, &marker)? {
                        Some(entity) => {
                            let old: crate::provider::PrivateArtifactData =
                                parse_stored(&entity.data)?;
                            if entity.kind != "private_artifact"
                                || entity.version != 1
                                || old != data
                            {
                                return Err(conflict("remote private classification differs"));
                            }
                        }
                        None => writes.push(created(
                            "private_artifact",
                            &reference.sha256,
                            to_value(data)?,
                        )),
                    }
                }
            }
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":p.attempt_id,"observation_id":p.observation_id,
                    "transport_profile":TRANSPORT_PROFILE,"external_outcome":"unknown",
                    "provider_origin_verified":false,"accepted_ack":false,"compute_start_authorized":false,
                    "dispatch_authorized":false,"holds_released":false,"settled":false}),
            })
        }
    }
}
