//! Consumed-start provider observations with separate private byte custody.
//! The callback is trusted embedding code. HTTP uploads, returned digests and
//! serialized reports cannot construct a ProviderCompletion.
use crate::{read_receipt, request_hash, storage, Receipt, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{
    execution, investigator, provider as core, Entity, Envelope, LabError, StateReader,
};
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Instant;

pub const TRANSPORT_PROFILE: &str = "inert_fixture_v1";
const MAX_PRIVATE_BYTES: usize = 16 * 1024 * 1024;
const MAX_METADATA_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub(crate) enum PaidStartGuard {
    Fable(std::sync::Arc<crate::fable_policy::StartGuard>),
    Kimi {
        custody: std::sync::Arc<crate::kimi_issuer::StartGuard>,
        enrollment_sha256: String,
        request_sha256: String,
    },
}
impl PaidStartGuard {
    pub(crate) fn expires(&self) -> Instant {
        match self {
            Self::Fable(guard) => guard.expires(),
            Self::Kimi { custody, .. } => custody.expires(),
        }
    }
}

#[derive(Clone)]
pub struct ProviderInvocation {
    pub ticket: crate::execution::StartTicket,
    pub request_bytes: Vec<u8>,
    pub investigator_session: Entity,
    pub investigator_request: Entity,
    pub instrument: Option<core::ProviderInstrument>,
    pub start_deadline: Option<Instant>,
    pub(crate) provider_guard: Option<crate::provider::PaidStartGuard>,
}
impl ProviderInvocation {
    /// The actual token remains private to the sender. A fresh installed-policy
    /// guard, when present, must match it immediately before the one-shot spawn.
    pub fn check_admitted_credential(&self, token: Option<&[u8]>) -> Result<(), LabError> {
        let kimi = self
            .instrument
            .as_ref()
            .is_some_and(|i| i.profile == core::CAPPED_KIMI_SESSION);
        match (&self.provider_guard, kimi) {
            (
                Some(PaidStartGuard::Kimi {
                    custody,
                    request_sha256,
                    ..
                }),
                true,
            ) if self.ticket.execution.data["request_sha256"].as_str()
                == Some(request_sha256.as_str())
                && sagrada_lab::sha256(&self.request_bytes) == *request_sha256 =>
            {
                custody.check_token(token.ok_or_else(|| invalid("Kimi admitted token missing"))?)
            }
            (Some(PaidStartGuard::Fable(guard)), false) => {
                guard.check_token(token.ok_or_else(|| invalid("Fable admitted token missing"))?)
            }
            (None, false) => Ok(()),
            _ => Err(invalid(
                "provider credential guard differs from selected route/request",
            )),
        }
    }
}
pub(crate) struct ProviderOwned {
    pub(crate) investigator_session: Entity,
    pub(crate) investigator_request: Entity,
}
pub struct TransportAcknowledgement {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}
pub struct ProviderReport {
    pub transport: TransportAcknowledgement,
    pub normalized_report: Vec<u8>,
    pub private_continuation: Option<Vec<u8>>,
    pub adapter_release_sha256: String,
    /// Must match the consumed instrument and trusted adapter. This field
    /// alone cannot establish live route qualification or financial settlement.
    pub transport_profile: String,
    pub account_reference: Option<String>,
}
pub struct ProviderCompletion {
    private_root: PathBuf,
    binding: core::ProviderCollectionBinding,
}
pub enum ProviderCollectionAdmission {
    Retained(Receipt),
    Pending(ProviderCollectionSnapshot),
}
pub struct ProviderCollectionSnapshot {
    command: Envelope,
    generation: String,
    private_artifacts: ArtifactStore,
    artifacts: ArtifactStore,
    binding: core::ProviderCollectionBinding,
}
pub struct VerifiedProviderCommand {
    command: Envelope,
    generation: String,
    private_root: PathBuf,
    evidence: core::Evidence,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransportMetadata {
    schema_version: u32,
    status: u16,
    headers: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCall {
    id: String,
    name: String,
    arguments: BTreeMap<String, Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Normalized {
    schema_version: u32,
    request_sha256: String,
    response_sha256: String,
    response_status: u16,
    route: String,
    requested_model: String,
    returned_model: Option<String>,
    provider_request_id: Option<String>,
    finish_reason: Option<String>,
    outcome: core::ProviderOutcome,
    text: String,
    tool_calls: Vec<ToolCall>,
    usage: BTreeMap<String, Value>,
    error_code: Option<String>,
    continuation_sha256: Option<String>,
}
fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn require(condition: bool, message: &str) -> Result<(), LabError> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn hash(bytes: &[u8]) -> String {
    sagrada_lab::sha256(bytes)
}
fn record(value: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(storage)?)
}

// Provider arguments may contain finite f64 values. Preserve their original
// bytes; never reinterpret them through the integer-only command codec or a
// cross-language float serialization. Reject duplicates and excessive nesting.
struct Finite(usize);
impl<'de> DeserializeSeed<'de> for Finite {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.0 > 64 {
            return Err(serde::de::Error::custom("provider metadata depth"));
        }
        d.deserialize_any(FiniteVisitor(self.0))
    }
}
struct FiniteVisitor(usize);
impl<'de> Visitor<'de> for FiniteVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("finite unique-key provider JSON")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("nonfinite provider JSON"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(Finite(self.0 + 1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate provider JSON key"));
            }
            values.insert(key, map.next_value_seed(Finite(self.0 + 1))?);
        }
        Ok(Value::Object(values))
    }
}
pub(crate) fn private_json(bytes: &[u8]) -> Result<Value, LabError> {
    require(
        !bytes.is_empty() && bytes.len() <= MAX_PRIVATE_BYTES,
        "provider private JSON bound",
    )?;
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    decoder.disable_recursion_limit();
    let value = Finite(0)
        .deserialize(&mut decoder)
        .map_err(|_| invalid("provider private JSON invalid"))?;
    decoder
        .end()
        .map_err(|_| invalid("provider private JSON trailing bytes"))?;
    Ok(value)
}

/// Screen only the completion part of a reservation. Input, fees, live tariff
/// coverage and the account's total-cost qualification remain independent.
pub(crate) fn capped_kimi_terms(
    bytes: &[u8],
    reservation: lab_accounting::Money,
) -> Result<u32, LabError> {
    let tokens = lab_context::kimi_capped::maximum_completion_tokens(bytes)
        .map_err(|_| invalid("capped Kimi first-turn request differs from its instrument"))?;
    completion_floor(tokens, reservation)
}

pub(crate) fn capped_kimi_session_terms(
    bytes: &[u8], reservation: lab_accounting::Money,
) -> Result<u32, LabError> {
    let tokens = lab_context::kimi_capped::maximum_session_completion_tokens(bytes)
        .map_err(|_| invalid("capped Kimi session request differs from its instrument"))?;
    completion_floor(tokens, reservation)
}

pub(crate) fn kimi_session_opening_terms(bytes: &[u8], reservation: lab_accounting::Money) -> Result<u32, LabError> {
    let tokens = lab_context::kimi_capped::session_opening_tokens(bytes)
        .map_err(|_| invalid("Kimi session opening requires a capped text-only first turn"))?;
    completion_floor(tokens, reservation)
}

pub(crate) fn owned_kimi_session_terms(
    bytes: &[u8], reservation: lab_accounting::Money, profile: Option<lab_core::context::FreshRequestProfile>,
) -> Result<u32, LabError> {
    let disabled = profile == Some(lab_core::context::FreshRequestProfile::KimiSessionMaxPriceWebOffV2);
    let tokens = lab_context::kimi_capped::profiled_session_tokens(bytes, disabled)
        .map_err(|_| invalid("owned Kimi request differs from retained session profile"))?;
    completion_floor(tokens, reservation)
}

fn completion_floor(tokens: u32, reservation: lab_accounting::Money) -> Result<u32, LabError> {
    const COMPLETION_NANO_USD_PER_TOKEN: i64 = 22_000; // USD 22 per million tokens.
    require(
        reservation.get() >= i64::from(tokens) * COMPLETION_NANO_USD_PER_TOKEN,
        "capped Kimi reservation excludes allowed completion cost",
    )?;
    Ok(tokens)
}
fn bounded_optional(value: &Option<String>, maximum: usize) -> bool {
    value
        .as_ref()
        .is_none_or(|v| !v.is_empty() && v.len() <= maximum)
}
fn normalize_binding(
    raw: &[u8],
    continuation: Option<&[u8]>,
    route: &str,
    model: &str,
    request_sha256: &str,
    body: &[u8],
    status: u16,
) -> Result<(core::ProviderOutcome, u32), LabError> {
    let normalized: Normalized = serde_json::from_value(private_json(raw)?)
        .map_err(|_| invalid("provider normalized report fields differ"))?;
    require(
        normalized.schema_version == 1
            && normalized.request_sha256 == request_sha256
            && normalized.response_sha256 == hash(body)
            && normalized.response_status == status
            && normalized.route == route
            && normalized.requested_model == model,
        "provider normalized report binding differs",
    )?;
    require(
        normalized.tool_calls.len() <= 128
            && normalized.text.len() <= MAX_PRIVATE_BYTES
            && bounded_optional(&normalized.provider_request_id, 1024)
            && bounded_optional(&normalized.finish_reason, 256)
            && bounded_optional(&normalized.error_code, 256)
            && bounded_optional(&normalized.returned_model, 256)
            && normalized.usage.len() <= 128,
        "provider normalized metadata bounds",
    )?;
    let mut calls = BTreeSet::new();
    for call in &normalized.tool_calls {
        require(
            !call.id.is_empty()
                && call.id.len() <= 200
                && !call.name.is_empty()
                && call.name.len() <= 256
                && calls.insert(&call.id),
            "provider observed tool identity invalid",
        )?;
        require(
            serde_json::to_vec(&call.arguments).map_err(storage)?.len() <= 1024 * 1024,
            "provider observed tool arguments exceed bound",
        )?;
    }
    match (&normalized.continuation_sha256, continuation) {
        (Some(expected), Some(bytes)) => {
            lab_core::validate_digest(expected)?;
            require(
                hash(bytes) == *expected,
                "provider continuation bytes differ",
            )?;
            let value = private_json(bytes)?;
            require(
                value.is_object() && value.get("role").and_then(Value::as_str) == Some("assistant"),
                "provider continuation is not a compatible assistant message",
            )?;
        }
        (None, None) => {}
        _ => return Err(invalid("provider continuation closure differs")),
    }
    if normalized.outcome != core::ProviderOutcome::Uncertain {
        require(
            status == 200
                && normalized.returned_model.as_deref() == Some(model)
                && continuation.is_some(),
            "known provider result lacks exact returned route continuation",
        )?;
    } else {
        require(
            normalized.tool_calls.is_empty()
                && normalized.text.is_empty()
                && continuation.is_none(),
            "uncertain provider output cannot supply usable continuation",
        )?;
    }
    Ok((normalized.outcome, normalized.tool_calls.len() as u32))
}

pub(crate) fn capture_owned(
    reader: &impl StateReader,
    execution: &execution::ExecutionData,
    attempt: &execution::AttemptData,
) -> Result<Option<ProviderOwned>, LabError> {
    if execution.resource_class != execution::ResourceClass::Investigator {
        return Ok(None);
    }
    investigator::require_execution_owner(reader, execution, attempt)?;
    let request = reader
        .entity(&format!("investigator_request:{}", execution.execution_id))?
        .ok_or_else(|| invalid("provider request ownership unavailable"))?;
    let data: investigator::InvestigatorRequestData =
        serde_json::from_value(request.data.clone()).map_err(storage)?;
    let (session, _) = investigator::session(reader, &data.investigator_id)?;
    Ok(Some(ProviderOwned {
        investigator_session: session,
        investigator_request: request,
    }))
}

pub(crate) fn complete(
    invocation: &ProviderInvocation,
    private_artifacts: &ArtifactStore,
    publisher: Option<&crate::provider_storage::ProviderPublisher>,
    report: ProviderReport,
) -> Result<ProviderCompletion, LabError> {
    if let Some(publisher) = publisher { publisher.check(invocation, private_artifacts)?; }
    let execution: execution::ExecutionData =
        serde_json::from_value(invocation.ticket.execution.data.clone()).map_err(storage)?;
    let request: investigator::InvestigatorRequestData =
        serde_json::from_value(invocation.investigator_request.data.clone()).map_err(storage)?;
    let session: investigator::InvestigatorSessionData =
        serde_json::from_value(invocation.investigator_session.data.clone()).map_err(storage)?;
    require(
        execution.resource_class == execution::ResourceClass::Investigator
            && execution.execution_id == request.execution_id
            && invocation.ticket.attempt_id == request.attempt_id
            && request.request_sha256 == execution.request_sha256
            && hash(&invocation.request_bytes) == request.request_sha256
            && session.investigator_id == request.investigator_id
            && session.pending_request.as_deref() == Some(request.execution_id.as_str())
            && invocation.investigator_session.version == request.investigator_version + 1,
        "provider completion does not belong to the consumed owned request",
    )?;
    match &invocation.instrument {
        Some(instrument) => {
            instrument.validate()?;
            require(
                instrument.route == request.route
                    && instrument.model == request.model
                    && instrument.continuation_format == request.continuation_format
                    && report.transport_profile == instrument.transport_profile
                    && report.adapter_release_sha256 == instrument.adapter_release_sha256
                    && report.account_reference == instrument.account_reference,
                "provider report differs from its qualified instrument",
            )?;
        }
        None => require(
            report.transport_profile == TRANSPORT_PROFILE && report.account_reference.is_none(),
            "legacy provider fixture cannot promote its transport profile",
        )?,
    }
    lab_core::validate_digest(&report.adapter_release_sha256)?;
    require(
        (100..=599).contains(&report.transport.status)
            && report.transport.body.len() <= MAX_PRIVATE_BYTES
            && report.transport.headers.len() <= 256,
        "provider acknowledgement bound",
    )?;
    let metadata = TransportMetadata {
        schema_version: 1,
        status: report.transport.status,
        headers: report.transport.headers,
    };
    let metadata_bytes = record(&metadata)?;
    require(
        metadata_bytes.len() <= MAX_METADATA_BYTES,
        "provider transport metadata bound",
    )?;
    // Preserve acknowledgement before normalization validation. A malformed
    // trusted report leaves private orphan evidence and an unresolved hold;
    // it never becomes successful collection or proof that no send occurred.
    crate::provider_storage::publish(private_artifacts, publisher, &report.transport.body)?;
    crate::provider_storage::publish(private_artifacts, publisher, &metadata_bytes)?;
    crate::provider_storage::publish(private_artifacts, publisher, &report.normalized_report)?;
    if let Some(bytes) = &report.private_continuation {
        crate::provider_storage::publish(private_artifacts, publisher, bytes)?;
    }
    let (outcome, count) = normalize_binding(
        &report.normalized_report,
        report.private_continuation.as_deref(),
        &request.route,
        &request.model,
        &request.request_sha256,
        &report.transport.body,
        report.transport.status,
    )?;
    let mut artifacts = Vec::new();
    for (slot, bytes) in [
        ("raw_body", report.transport.body.as_slice()),
        ("transport_metadata", metadata_bytes.as_slice()),
        ("normalized_report", report.normalized_report.as_slice()),
    ] {
        artifacts.push(core::ArtifactBinding {
            slot: slot.into(),
            artifact_sha256: hash(bytes),
            size_bytes: bytes.len() as u64,
        });
    }
    if let Some(bytes) = &report.private_continuation {
        artifacts.push(core::ArtifactBinding {
            slot: "continuation".into(),
            artifact_sha256: hash(bytes),
            size_bytes: bytes.len() as u64,
        });
    }
    artifacts.sort_by(|a, b| a.slot.cmp(&b.slot));
    let mut binding = core::ProviderCollectionBinding {
        authority_generation: invocation.ticket.authority_generation.clone(),
        investigator_id: request.investigator_id,
        investigator_request_version: invocation.investigator_request.version,
        execution_id: execution.execution_id,
        attempt_id: invocation.ticket.attempt_id.clone(),
        worker_id: invocation.ticket.worker_id.clone(),
        specification_sha256: execution.specification_sha256,
        instrument_sha256: execution.instrument_sha256,
        request_sha256: execution.request_sha256,
        consumption_command_id: invocation.ticket.consumption_command_id.clone(),
        consumption_sequence: invocation.ticket.consumption_sequence,
        receipt_sha256: "0".repeat(64),
        receipt_bytes: 0,
        artifacts,
        route: request.route,
        model: request.model,
        continuation_format: request.continuation_format,
        outcome,
        transport_profile: report.transport_profile,
        adapter_release_sha256: report.adapter_release_sha256,
        observed_tool_call_count: count,
        account_reference: invocation
            .instrument
            .as_ref()
            .and_then(|i| i.account_reference.clone()),
    };
    let bytes = receipt_bytes(&binding)?;
    require(bytes.len() as u64 <= lab_core::provider_storage::MAX_RECEIPT_BYTES,
        "provider collection receipt exceeds reserved bound")?;
    binding.receipt_sha256 = hash(&bytes);
    binding.receipt_bytes = bytes.len() as u64;
    core::validate_binding(&binding)?;
    crate::provider_storage::publish(private_artifacts, publisher, &bytes)?;
    Ok(ProviderCompletion {
        private_root: private_artifacts.root().to_path_buf(),
        binding,
    })
}

fn receipt_bytes(binding: &core::ProviderCollectionBinding) -> Result<Vec<u8>, LabError> {
    let mut value = serde_json::to_value(binding).map_err(storage)?;
    let map = value
        .as_object_mut()
        .ok_or_else(|| storage("provider receipt binding unavailable"))?;
    map.remove("receipt_sha256");
    map.remove("receipt_bytes");
    record(&json!({"schema_version":1,"binding":value}))
}

/// Verify a route-specific correction against the original transport.
/// No provider transport is reachable from this operation.
pub(crate) fn corrected_tool_collection(
    prior: &core::ProviderCollectionBinding,
    private_artifacts: &ArtifactStore,
    normalized: &[u8],
    continuation: &[u8],
) -> Result<(core::ProviderCollectionBinding, Vec<u8>), LabError> {
    private_objects(prior, private_artifacts)?;
    require(
        prior.outcome == core::ProviderOutcome::Uncertain
            && prior.transport_profile == core::LIVE_TRANSPORT_PROFILE
            && matches!(prior.route.as_str(), "anthropic_direct" | "openrouter_inferencenet"),
        "tool correction requires a supported uncertain live acknowledgement",
    )?;
    let original = |slot: &str| {
        let reference = prior.artifacts.iter().find(|r| r.slot == slot)
            .ok_or_else(|| invalid("original correction slot missing"))?;
        private_artifacts.read(&reference.artifact_sha256).map_err(storage)
    };
    let body = original("raw_body")?;
    let transport: TransportMetadata = serde_json::from_value(private_json(&original("transport_metadata")?)?)
        .map_err(storage)?;
    let old: Normalized = serde_json::from_value(private_json(&original("normalized_report")?)?)
        .map_err(storage)?;
    require(transport.status == 200 && old.error_code.as_deref() == Some("unsupported_or_malformed_message"),
        "original provider failure is outside supported tool correction")?;
    let (outcome, count) = normalize_binding(normalized, Some(continuation),
        &prior.route, &prior.model, &prior.request_sha256, &body, transport.status)?;
    let response = private_json(&body)?;
    let corrected = private_json(normalized)?;
    let private = private_json(continuation)?;
    require(outcome == core::ProviderOutcome::Completed
        && corrected["provider_request_id"] == serde_json::to_value(&old.provider_request_id).map_err(storage)?,
        "corrected tool response identity or outcome differs")?;
    if prior.route == "openrouter_inferencenet" {
        verify_kimi_indexed_tools(&response, &corrected, &private, &transport)?;
    } else {
        verify_anthropic_direct_tools(&response, &corrected, &private, &prior.model)?;
    }
    let mut binding = prior.clone();
    binding.outcome = outcome;
    binding.observed_tool_call_count = count;
    binding.artifacts.retain(|item| item.slot != "normalized_report");
    for (slot, raw) in [("normalized_report", normalized), ("continuation", continuation)] {
        binding.artifacts.push(core::ArtifactBinding {
            slot: slot.into(), artifact_sha256: hash(raw), size_bytes: raw.len() as u64,
        });
    }
    binding.artifacts.sort_by(|a,b| a.slot.cmp(&b.slot));
    let receipt = receipt_bytes(&binding)?;
    binding.receipt_sha256 = hash(&receipt);
    binding.receipt_bytes = receipt.len() as u64;
    core::validate_binding(&binding)?;
    Ok((binding, receipt))
}

fn verify_anthropic_direct_tools(response: &Value, corrected: &Value, private: &Value, model: &str) -> Result<(), LabError> {
    let content = response["content"].as_array().ok_or_else(|| invalid("Anthropic content missing"))?;
    require(
        response["role"] == "assistant"
            && response["model"] == model
            && response["stop_reason"] == "tool_use"
            && corrected["finish_reason"] == response["stop_reason"]
            && corrected["usage"] == response["usage"]
            && corrected["error_code"].is_null()
            && *private == json!({"role":"assistant","content":content}),
        "corrected response does not preserve retained Anthropic content",
    )?;
    let mut text = String::new();
    let mut calls = Vec::new();
    let mut observed_direct = false;
    for block in content {
        match block["type"].as_str() {
            Some("text") => text.push_str(block["text"].as_str()
                .ok_or_else(|| invalid("retained text block is malformed"))?),
            Some("thinking" | "redacted_thinking") => {}
            Some("tool_use") => {
                let fields = block.as_object().ok_or_else(|| invalid("retained tool block is malformed"))?;
                require(fields.keys().all(|k| matches!(k.as_str(), "type" | "id" | "name" | "input" | "caller"))
                    && block["id"].is_string() && block["name"].is_string() && block["input"].is_object()
                    && fields.get("caller").is_none_or(|caller| *caller == json!({"type":"direct"})),
                    "retained tool is not a direct owned tool call")?;
                observed_direct |= fields.contains_key("caller");
                calls.push(json!({"id":block["id"],"name":block["name"],"arguments":block["input"]}));
            }
            _ => return Err(invalid("retained content contains an unsupported block")),
        }
    }
    require(observed_direct && !calls.is_empty() && corrected["text"] == text
            && corrected["tool_calls"] == json!(calls), "corrected report does not match retained tools")?;
    Ok(())
}

fn provider_id(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max
        && value.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
}

fn verify_kimi_indexed_tools(response: &Value, report: &Value, private: &Value, transport: &TransportMetadata) -> Result<(), LabError> {
    let choices = response["choices"].as_array().ok_or_else(|| invalid("Kimi choices missing"))?;
    let id = response["id"].as_str().ok_or_else(|| invalid("Kimi generation ID missing"))?;
    require(provider_id(id, 200) && id.starts_with("gen-") && response["model"] == "moonshotai/kimi-k3"
        && response["provider"] == "InferenceNet" && response["error"].is_null()
        && choices.len() == 1 && choices[0]["finish_reason"] == "tool_calls"
        && choices[0].get("index").is_none_or(|v| v.as_u64() == Some(0)),
        "Kimi retained route, choice or generation differs")?;
    let request_id = transport.headers.get("request-id").filter(|s| !s.is_empty())
        .or_else(|| transport.headers.get("x-request-id").filter(|s| !s.is_empty()))
        .map(String::as_str).unwrap_or(id);
    let message = &choices[0]["message"];
    let fields = message.as_object().ok_or_else(|| invalid("Kimi message missing"))?;
    require(fields.keys().all(|k| matches!(k.as_str(),"role"|"content"|"tool_calls"|"refusal"|"reasoning"|
            "reasoning_content"|"reasoning_details"|"annotations"))
        && message["role"] == "assistant" && (message["refusal"].is_null() || message["refusal"] == "")
        && ["content","reasoning","reasoning_content"].iter().all(|k| message[k].is_null() || message[k].is_string())
        && ["annotations","reasoning_details"].iter().all(|k| message[k].is_null()
            || message[k].as_array().is_some_and(|a| a.iter().all(Value::is_object)))
        && private == message, "corrected Kimi assistant content differs")?;
    let tools = message["tool_calls"].as_array().ok_or_else(|| invalid("Kimi tool calls missing"))?;
    require(!tools.is_empty() && tools.len() <= 128, "Kimi tool count outside bound")?;
    let mut indexed = false;
    let mut calls = Vec::with_capacity(tools.len());
    for (position, tool) in tools.iter().enumerate() {
        let fields = tool.as_object().ok_or_else(|| invalid("Kimi tool fields missing"))?;
        let function = &tool["function"];
        let id = tool["id"].as_str().ok_or_else(|| invalid("Kimi tool ID missing"))?;
        let name = function["name"].as_str().ok_or_else(|| invalid("Kimi tool name missing"))?;
        let args = function["arguments"].as_str().ok_or_else(|| invalid("Kimi function arguments missing"))?;
        require(fields.keys().all(|k| matches!(k.as_str(), "id"|"type"|"function"|"index"))
            && tool["type"] == "function" && function.as_object().is_some_and(|f| f.len() == 2)
            && provider_id(id,200) && provider_id(name,256) && args.len() <= 1024*1024,
            "Kimi function call differs from supported shape")?;
        if let Some(index) = tool.get("index") {
            require(index.as_u64() == Some(position as u64), "Kimi response tool position differs")?;
            indexed = true;
        }
        let arguments = private_json(args.as_bytes())?;
        require(arguments.is_object(), "Kimi function arguments must be an object")?;
        calls.push(json!({"id":id,"name":name,"arguments":arguments}));
    }
    require(indexed && report["tool_calls"] == json!(calls)
        && report["finish_reason"] == "tool_calls" && report["error_code"].is_null()
        && report["text"] == message["content"].as_str().unwrap_or("")
        && response["usage"].is_object() && report["usage"] == response["usage"]
        && report["provider_request_id"] == request_id, "corrected Kimi report differs from raw transport")
}
pub(crate) fn private_objects(
    binding: &core::ProviderCollectionBinding,
    private_artifacts: &ArtifactStore,
) -> Result<(), LabError> {
    core::validate_binding(binding)?;
    let receipt = private_artifacts
        .read(&binding.receipt_sha256)
        .map_err(storage)?;
    require(
        receipt.len() as u64 == binding.receipt_bytes && receipt == receipt_bytes(binding)?,
        "provider private receipt differs",
    )?;
    let mut objects = BTreeMap::new();
    for reference in &binding.artifacts {
        let bytes = private_artifacts
            .read(&reference.artifact_sha256)
            .map_err(storage)?;
        require(
            bytes.len() as u64 == reference.size_bytes,
            "provider private artifact size differs",
        )?;
        require(
            objects.insert(reference.slot.as_str(), bytes).is_none(),
            "duplicate provider artifact slot",
        )?;
    }
    let metadata = objects
        .get("transport_metadata")
        .ok_or_else(|| invalid("provider transport metadata missing"))?;
    require(
        metadata.len() <= MAX_METADATA_BYTES,
        "provider transport metadata bound",
    )?;
    let transport: TransportMetadata =
        serde_json::from_value(lab_core::decode_record_json(metadata)?).map_err(storage)?;
    require(
        transport.schema_version == 1
            && (100..=599).contains(&transport.status)
            && transport.headers.len() <= 256
            && record(&transport)? == *metadata,
        "provider transport metadata differs",
    )?;
    let raw = objects
        .get("raw_body")
        .ok_or_else(|| invalid("provider raw body missing"))?;
    let normalized = objects
        .get("normalized_report")
        .ok_or_else(|| invalid("provider normalized report missing"))?;
    let (outcome, count) = normalize_binding(
        normalized,
        objects.get("continuation").map(Vec::as_slice),
        &binding.route,
        &binding.model,
        &binding.request_sha256,
        raw,
        transport.status,
    )?;
    require(
        outcome == binding.outcome && count == binding.observed_tool_call_count,
        "provider normalized metadata changed",
    )
}

#[cfg(test)]
mod indexed_kimi_correction_tests {
    use super::*;

    fn fixture() -> (Value, Value, Value, TransportMetadata) {
        let private = json!({"role":"assistant","content":"Inspecting evidence.",
            "refusal":null,"reasoning":"fixture only","reasoning_details":[{"type":"reasoning.text","text":"fixture only"}],
            "tool_calls":[{"id":"tool.1","index":0,"type":"function","function":{"name":"evidence_lookup","arguments":"{\"grant_id\":\"demo\"}"}}]});
        let usage = json!({"total_tokens":20,"cost":0.0003});
        let body = json!({"object":"chat.completion","id":"gen-demo","model":"moonshotai/kimi-k3","provider":"InferenceNet",
            "choices":[{"index":0,"finish_reason":"tool_calls","message":private}],"usage":usage});
        let report = json!({"finish_reason":"tool_calls","error_code":null,"usage":usage,
            "provider_request_id":"req-transport","text":"Inspecting evidence.",
            "tool_calls":[{"id":"tool.1","name":"evidence_lookup","arguments":{"grant_id":"demo"}}]});
        let metadata = TransportMetadata { schema_version:1, status:200, headers:[("x-request-id".into(),"req-transport".into())].into() };
        (body,report,private,metadata)
    }

    #[test]
    fn indexed_kimi_correction_rederives_private_and_visible_results() {
        let (body, report, private, metadata) = fixture();
        verify_kimi_indexed_tools(&body, &report, &private, &metadata).unwrap();
        let mut no_header = metadata;
        no_header.headers.clear();
        assert!(verify_kimi_indexed_tools(&body, &report, &private, &no_header).is_err());
        let mut by_generation = report.clone();
        by_generation["provider_request_id"] = body["id"].clone();
        verify_kimi_indexed_tools(&body, &by_generation, &private, &no_header).unwrap();
        for (path, change) in [("/provider",json!("other")),("/model",json!("different")),
            ("/choices/0/finish_reason",json!("length")),("/choices/0/index",json!(true))] {
            let mut bad = body.clone();
            *bad.pointer_mut(path).unwrap() = change;
            assert!(verify_kimi_indexed_tools(&bad,&by_generation,&private,&no_header).is_err());
        }
        for (path, change) in [("/text",json!("invented")),("/usage/total_tokens",json!(0)),
            ("/tool_calls/0/name",json!("record_prediction")),("/tool_calls/0/arguments",json!({"grant_id":"other"}))] {
            let mut bad = by_generation.clone();
            *bad.pointer_mut(path).unwrap() = change;
            assert!(verify_kimi_indexed_tools(&body,&bad,&private,&no_header).is_err());
        }
        let mut bad = private.clone();
        bad["reasoning_details"][0]["text"] = json!("changed");
        assert!(verify_kimi_indexed_tools(&body,&by_generation,&bad,&no_header).is_err());
    }

    #[test]
    fn indexed_kimi_correction_rejects_other_shapes_even_with_matching_private_message() {
        let (body,report,private,metadata) = fixture();
        for (path, change) in [("/tool_calls/0/index",json!(false)),("/tool_calls/0/index",json!(1)),
            ("/tool_calls/0/index",json!(0.0)),("/tool_calls/0/index",json!("0")),
            ("/refusal",json!("declined")),("/tool_calls/0/function/arguments",json!("{\"x\":0,\"x\":1}"))] {
            let mut changed = private.clone();
            *changed.pointer_mut(path).unwrap() = change;
            let mut raw = body.clone();
            raw["choices"][0]["message"] = changed.clone();
            assert!(verify_kimi_indexed_tools(&raw,&report,&changed,&metadata).is_err());
        }
        let mut unindexed = private.clone();
        unindexed["tool_calls"][0].as_object_mut().unwrap().remove("index");
        let mut raw = body;
        raw["choices"][0]["message"] = unindexed.clone();
        assert!(verify_kimi_indexed_tools(&raw,&report,&unindexed,&metadata).is_err());
    }
}
pub(crate) fn verify_origin(
    binding: &core::ProviderCollectionBinding,
    generation: &str,
    connection: &rusqlite::Connection,
) -> Result<(), LabError> {
    require(
        binding.authority_generation == generation,
        "provider completion authority generation differs",
    )?;
    let consumed = read_receipt(connection, &binding.consumption_command_id)?
        .ok_or_else(|| invalid("provider consumed-start receipt unavailable"))?;
    require(
        consumed.sequence == binding.consumption_sequence
            && consumed.outcome.get("attempt_id").and_then(Value::as_str)
                == Some(binding.attempt_id.as_str())
            && consumed.outcome.get("worker_id").and_then(Value::as_str)
                == Some(binding.worker_id.as_str())
            && consumed.outcome.get("status").and_then(Value::as_str) == Some("start_consumed"),
        "provider collection does not bind the retained consumption receipt",
    )
}

pub(crate) fn verify_instrument_binding(
    binding: &core::ProviderCollectionBinding,
    artifacts: &ArtifactStore,
) -> Result<(), LabError> {
    let instrument = core::decode_instrument(
        &artifacts
            .read(&binding.instrument_sha256)
            .map_err(storage)?,
    )?;
    match instrument {
        Some(value) => require(
            value.route == binding.route
                && value.model == binding.model
                && value.continuation_format == binding.continuation_format
                && value.adapter_release_sha256 == binding.adapter_release_sha256
                && value.transport_profile == binding.transport_profile
                && value.account_reference == binding.account_reference,
            "retained provider bridge release differs from its instrument",
        ),
        None => require(
            binding.transport_profile == TRANSPORT_PROFILE,
            "retained legacy fixture cannot become a fixed bridge",
        ),
    }
}

impl ProviderCollectionSnapshot {
    /// All provider bytes are private. Verification never uses a supplied hash
    /// as a substitute for owned bytes and creates no send capability.
    pub fn publish(self) -> Result<VerifiedProviderCommand, LabError> {
        verify_instrument_binding(&self.binding, &self.artifacts)?;
        private_objects(&self.binding, &self.private_artifacts)?;
        Ok(VerifiedProviderCommand {
            command: self.command,
            generation: self.generation,
            private_root: self.private_artifacts.root().to_path_buf(),
            evidence: core::Evidence {
                binding: self.binding,
            },
        })
    }
}
impl Store {
    /// Read an existing collection receipt without reconstructing a completion,
    /// invoking transport, or interpreting its absence as permission to resend.
    pub fn provider_collection_receipt(
        &self,
        command: &Envelope,
    ) -> Result<Option<Receipt>, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        let expected_hash = request_hash(command)?;
        let receipt = self.receipt(&command.command_id)?;
        if receipt
            .as_ref()
            .is_some_and(|receipt| receipt.request_hash != expected_hash)
        {
            return Err(LabError::Conflict(
                "command ID already binds a different request".into(),
            ));
        }
        Ok(receipt)
    }

    pub fn provider_collection_admission(
        &self,
        command: &Envelope,
        completion: ProviderCompletion,
    ) -> Result<ProviderCollectionAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(ProviderCollectionAdmission::Retained(receipt));
        }
        let info = self.info()?;
        require(
            command
                .expected_head
                .as_ref()
                .is_none_or(|head| head == &info.head),
            "provider collection head changed",
        )?;
        require(
            self.private_artifacts.root() == completion.private_root,
            "provider completion belongs to another private store",
        )?;
        verify_origin(&completion.binding, &info.generation, &self.connection)?;
        core::decide(
            command,
            &SqlReader(&self.connection),
            &core::Evidence {
                binding: completion.binding.clone(),
            },
        )?;
        Ok(ProviderCollectionAdmission::Pending(
            ProviderCollectionSnapshot {
                command: command.clone(),
                generation: info.generation,
                private_artifacts: self.private_artifacts.clone(),
                artifacts: self.artifacts.clone(),
                binding: completion.binding,
            },
        ))
    }
    pub fn execute_provider(
        &mut self,
        verified: VerifiedProviderCommand,
    ) -> Result<Receipt, LabError> {
        require(
            self.info()?.generation == verified.generation
                && self.private_artifacts.root() == verified.private_root,
            "provider capability belongs to another store generation",
        )?;
        verify_origin(
            &verified.evidence.binding,
            &verified.generation,
            &self.connection,
        )?;
        self.execute_provider_bound(&verified.command, &verified.evidence)
    }
}
pub(crate) fn replay(
    command: &Envelope,
    writes: &[Entity],
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
) -> Result<lab_core::Transition, LabError> {
    let collection = writes
        .iter()
        .find(|entity| entity.kind == "provider_collection")
        .ok_or_else(|| storage("provider collection record missing"))?;
    let data: core::CollectionData =
        serde_json::from_value(collection.data.clone()).map_err(storage)?;
    verify_origin(&data.binding, generation, connection)?;
    verify_instrument_binding(&data.binding, artifacts)?;
    private_objects(&data.binding, private_artifacts)?;
    core::decide(
        command,
        reader,
        &core::Evidence {
            binding: data.binding,
        },
    )
}
