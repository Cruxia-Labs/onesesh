//! Pure, bounded continuation construction. Custody, current grants, owned
//! calls and execution permission remain the coordinator's responsibility.
//! Original private message fragments are copied with RawValue, not converted
//! through the public integer codec or reserialized floating-point values.
use crate::{encoding, Error, MAX_BINDINGS_BYTES, MAX_REQUEST_BYTES};
use lab_core::investigator_tools::{validate_policy, ToolPolicy};
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
mod matched_reports;
pub use matched_reports::MatchedReport;

pub const COMPOSER_VERSION: &str = "lab-context.continuation.v1";
pub const POLICY_COMPOSER_VERSION: &str = "lab-context.continuation-policy.v1";
pub const OUTPUT_LIMIT_COMPOSER_VERSION: &str = "lab-context.output-limit-recovery.v1";
pub const OWNER_FOLLOWUP_COMPOSER_VERSION: &str = "lab-context.owner-followup.v1";
pub type CompileError = Error;
type Result<T> = std::result::Result<T, CompileError>;
const MAX_PRIVATE: usize = 16 * 1024 * 1024;
const MAX_CALLS: usize = 128;
const MAX_ARGUMENTS: usize = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ComposeInput {
    pub route: String,
    pub request_bytes: Vec<u8>,
    pub normalized_report: Vec<u8>,
    pub private_continuation: Vec<u8>,
    pub policy: ToolPolicy,
    pub results: Vec<OwnedToolResult>,
}
#[derive(Clone, Debug)]
pub struct OwnedToolResult {
    pub call_id: String,
    pub result_bytes: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposedTurn {
    pub request_bytes: Vec<u8>,
    pub manifest_bytes: Vec<u8>,
}

fn invalid(message: &'static str) -> Error {
    Error::Invalid(message)
}
fn require(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn identity(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':'))
}
fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn route(route: &str) -> Result<(&'static str, &'static str)> {
    match route {
        "anthropic_direct" => Ok(("claude-fable-5-1", "anthropic_messages_v1")),
        "openrouter_inferencenet" => Ok(("moonshotai/kimi-k3", "openai_chat_v1")),
        _ => Err(invalid("unsupported continuation route; no substitution")),
    }
}

/// Exact route-native advertisement of scoped reads and explicitly admitted
/// experiment permits. The catalog cannot create or enlarge execution authority.
pub fn catalog(policy: &ToolPolicy, route_name: &str) -> Result<Value> {
    validate_policy(policy).map_err(|_| invalid("invalid investigator tool policy"))?;
    route(route_name)?;
    let mut definitions = Vec::new();
    let mut add = |name: &str, description: &str, parameters: Value| {
        definitions.push(if route_name == "anthropic_direct" {
            json!({"name":name,"description":description,"input_schema":parameters})
        } else { json!({"type":"function","function":{"name":name,"description":description,"parameters":parameters}}) });
    };
    if !policy.evidence_grant_ids.is_empty() {
        let mut grants = policy.evidence_grant_ids.clone();
        grants.sort();
        add("evidence_lookup","Read the complete permitted content of one explicitly granted evidence artifact. No private continuation, checkpoint or confirmation bytes.",
            json!({"type":"object","properties":{"grant_id":{"type":"string","enum":grants}},"required":["grant_id"],"additionalProperties":false}));
    }
    if !policy.executions.is_empty() {
        let mut executions: Vec<_> = policy
            .executions
            .iter()
            .map(|entry| entry.execution_id.clone())
            .collect();
        executions.sort();
        add("experiment_result","Read complete permitted outputs of an explicitly scoped existing experiment. This does not submit, retry or authorize an experiment.",
            json!({"type":"object","properties":{"execution_id":{"type":"string","enum":executions},
                "attempt_id":{"type":"string"},"collection_id":{"type":"string"}},
                "required":["execution_id","attempt_id","collection_id"],"additionalProperties":false}));
    }
    if !policy.experiment_permit_ids.is_empty() {
        let mut permits = policy.experiment_permit_ids.clone();
        permits.sort();
        add("submit_experiment", "Select one explicitly admitted experiment permit. The service enforces its exact plan, instrument, data, resource bounds and original result recipient. The call receives complete permitted outputs only after the actual outcome is collected; submission alone is not completion.",
            json!({"type":"object","properties":{"permit_id":{"type":"string","enum":permits}},"required":["permit_id"],"additionalProperties":false}));
    }
    if !policy.record_ids.is_empty() {
        let mut records = policy.record_ids.clone();
        records.sort();
        add("scientific_record", "Read the complete document and all current open-review metadata of one explicitly scoped scientific record. The returned review snapshot is as of retrieval, not a truth verdict or the complete supporting corpus. This does not revise records, grant permissions or submit work.",
            json!({"type":"object","properties":{"record_id":{"type":"string","enum":records}},"required":["record_id"],"additionalProperties":false}));
    }
    if policy.schema_version == 4 {
        let mut grants = policy.evidence_grant_ids.clone();
        grants.sort();
        add("record_prediction", "Record one development prediction for the child compared with its unchanged parent on post-edit MSE. Use the grant for the current accepted comparison plan. Both named evaluation executions must still be absent. This records no draw or execution.", json!({
            "type":"object","properties":{"plan_grant_id":{"type":"string","enum":grants},
                "direction":{"type":"string","enum":["lower","unchanged","higher","inconclusive"]}},
            "required":["plan_grant_id","direction"],"additionalProperties":false
        }));
    }
    if lab_core::investigator_tools::director::selected(policy) {
        add(lab_core::investigator_tools::director::TOOL, "Suggest a topic for one supplied owner message alongside this turn's visible answer.",
            json!({"type":"object","properties":{"message_id":{"type":"string"},"label":{"type":"string","maxLength":160}},
                   "required":["message_id","label"],"additionalProperties":false}));
    }
    if policy.schema_version == 5 {
        for (name, description, schema) in crate::study_tools::catalog(&policy.evidence_grant_ids) {
            add(name, description, schema);
        }
    }
    Ok(Value::Array(definitions))
}

// Validate uniqueness and finite values without replacing the original bytes.
// serde_json's ordinary Value parser would silently accept duplicate keys and
// reserialization could alter numeric lexemes or opaque vendor JSON fragments.
struct Checked(usize);
struct CheckedVisitor(usize);
impl<'de> DeserializeSeed<'de> for Checked {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        if self.0 > 64 {
            return Err(serde::de::Error::custom("continuation JSON depth"));
        }
        d.deserialize_any(CheckedVisitor(self.0))
    }
}
impl<'de> Visitor<'de> for CheckedVisitor {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("finite unique-key JSON")
    }
    fn visit_unit<E>(self) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<(), E> {
        if v.is_finite() {
            Ok(())
        } else {
            Err(E::custom("nonfinite continuation JSON"))
        }
    }
    fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_string<E>(self, _: String) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
        while seq.next_element_seed(Checked(self.0 + 1))?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(serde::de::Error::custom("duplicate continuation key"));
            }
            map.next_value_seed(Checked(self.0 + 1))?;
        }
        Ok(())
    }
}
pub(crate) fn checked(bytes: &[u8], maximum: usize) -> Result<()> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(Error::BoundExceeded("complete continuation input bytes"));
    }
    std::str::from_utf8(bytes).map_err(|_| invalid("continuation must be UTF-8 JSON"))?;
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    decoder.disable_recursion_limit();
    Checked(0)
        .deserialize(&mut decoder)
        .map_err(|_| invalid("continuation must be finite unique-key bounded JSON"))?;
    decoder
        .end()
        .map_err(|_| invalid("continuation has trailing JSON"))
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8], maximum: usize) -> Result<T> {
    checked(bytes, maximum)?;
    serde_json::from_slice(bytes).map_err(|_| invalid("continuation fields or types differ"))
}
fn value(raw: &RawValue) -> Result<Value> {
    serde_json::from_str(raw.get()).map_err(|_| invalid("continuation value malformed"))
}
fn string(raw: &RawValue) -> Result<String> {
    serde_json::from_str(raw.get()).map_err(|_| invalid("continuation string required"))
}
fn raw<T: Serialize>(input: &T) -> Result<Box<RawValue>> {
    let mut encoded = BoundedOutput { bytes: Vec::new() };
    serde_json::to_writer(&mut encoded, input)
        .map_err(|_| Error::BoundExceeded("complete continuation fragment bytes"))?;
    RawValue::from_string(
        String::from_utf8(encoded.bytes).map_err(|_| invalid("continuation fragment UTF-8"))?,
    )
    .map_err(|_| invalid("continuation fragment cannot encode"))
}
fn required<'a>(map: &'a BTreeMap<String, Box<RawValue>>, key: &str) -> Result<&'a RawValue> {
    map.get(key)
        .map(Box::as_ref)
        .ok_or(invalid("required continuation field missing"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    id: String,
    name: String,
    arguments: Box<RawValue>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema_version: u32,
    request_sha256: String,
    response_sha256: String,
    response_status: u16,
    route: String,
    requested_model: String,
    returned_model: Option<String>,
    provider_request_id: Option<String>,
    finish_reason: Option<String>,
    outcome: String,
    text: String,
    tool_calls: Vec<Call>,
    usage: BTreeMap<String, Box<RawValue>>,
    error_code: Option<String>,
    continuation_sha256: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolResult {
    status: String,
    content: Box<RawValue>,
    exposed_evidence: Vec<String>,
}

fn actual_calls(continuation: &[u8], route_name: &str) -> Result<(Vec<Call>, String, Option<Box<RawValue>>)> {
    let mut message: BTreeMap<String, Box<RawValue>> = parse(continuation, MAX_PRIVATE)?;
    require(
        string(required(&message, "role")?)? == "assistant",
        "private continuation is not an assistant message",
    )?;
    let mut calls = Vec::new();
    let mut text = String::new();
    let mut wire_message = None;
    if route_name == "anthropic_direct" {
        require(
            message.len() == 2 && message.contains_key("content"),
            "Fable continuation message fields differ",
        )?;
        let mut blocks: Vec<BTreeMap<String, Box<RawValue>>> =
            serde_json::from_str(required(&message, "content")?.get())
                .map_err(|_| invalid("Fable continuation blocks malformed"))?;
        require(blocks.len() <= 1024, "Fable content block bound")?;
        let mut removed_caller = false;
        for block in &mut blocks {
            match string(required(&block, "type")?)?.as_str() {
                "tool_use" => {
                    if let Some(caller) = block.remove("caller") {
                        require(value(&caller)? == json!({"type":"direct"}),
                            "unsupported Fable tool caller")?;
                        removed_caller = true;
                    }
                    require(
                        block.len() == 4
                            && block.contains_key("id")
                            && block.contains_key("name")
                            && block.contains_key("input"),
                        "Fable tool fields differ",
                    )?;
                    calls.push(Call {
                        id: string(required(&block, "id")?)?,
                        name: string(required(&block, "name")?)?,
                        arguments: RawValue::from_string(
                            required(&block, "input")?.get().to_owned(),
                        )
                        .map_err(|_| invalid("Fable arguments malformed"))?,
                    });
                }
                "text" => {
                    require(
                        block
                            .keys()
                            .all(|key| matches!(key.as_str(), "type" | "text" | "citations")),
                        "Fable text fields differ",
                    )?;
                    text.push_str(&string(required(&block, "text")?)?);
                }
                "thinking" => {
                    require(
                        block
                            .keys()
                            .all(|key| matches!(key.as_str(), "type" | "thinking" | "signature")),
                        "Fable thinking fields differ",
                    )?;
                    string(required(&block, "thinking")?)?;
                    if let Some(signature) = block.get("signature") {
                        string(signature)?;
                    }
                }
                "redacted_thinking" => {
                    require(
                        block.len() == 2 && block.contains_key("data"),
                        "Fable redacted fields differ",
                    )?;
                    string(required(&block, "data")?)?;
                }
                _ => return Err(invalid("unsupported or refused private Fable continuation")),
            }
        }
        if removed_caller {
            // Omit response-only attribution on the wire while preserving
            // retained continuation bytes and original signed thinking.
            message.insert("content".into(), serde_json::value::to_raw_value(&blocks)
                .map_err(|_| invalid("Fable request blocks could not be encoded"))?);
            wire_message = Some(serde_json::value::to_raw_value(&message)
                .map_err(|_| invalid("Fable request message could not be encoded"))?);
        }
    } else {
        require(
            message.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "role"
                        | "content"
                        | "tool_calls"
                        | "refusal"
                        | "reasoning"
                        | "reasoning_content"
                        | "reasoning_details"
                        | "annotations"
                )
            }),
            "Kimi continuation fields differ",
        )?;
        if let Some(content) = message.get("content") {
            if content.get() != "null" {
                text = string(content)?;
            }
        }
        if let Some(refusal) = message.get("refusal") {
            require(
                refusal.get() == "null" || string(refusal)?.is_empty(),
                "refused Kimi continuation cannot activate tools",
            )?;
        }
        let mut tools: Vec<BTreeMap<String, Box<RawValue>>> = match message.get("tool_calls") {
            None => vec![],
            Some(value) if value.get() == "null" => vec![],
            Some(value) => serde_json::from_str(value.get()).map_err(|_| invalid("Kimi tool calls malformed"))?,
        };
        if tools.is_empty() {
            require(!text.trim().is_empty(), "Kimi terminal response needs visible text")?;
            for k in ["reasoning", "reasoning_content"] {
                if let Some(v) = message.get(k) { if v.get() != "null" { string(v)?; } }
            }
            for k in ["reasoning_details", "annotations"] {
                if let Some(v) = message.get(k) {
                    let v = value(v)?;
                    require(v.is_null() || v.as_array().is_some_and(|a| a.iter().all(Value::is_object)),
                        "Kimi private message metadata differs")?;
                }
            }
        }
        let mut removed_index = false;
        for (position, tool) in tools.iter_mut().enumerate() {
            if let Some(index) = tool.remove("index") {
                require(value(&index)?.as_u64() == Some(position as u64),
                    "Kimi response tool position differs")?;
                removed_index = true;
            }
            require(
                tool.len() == 3
                    && tool.contains_key("id")
                    && tool.contains_key("function")
                    && string(required(&tool, "type")?)? == "function",
                "Kimi tool fields differ",
            )?;
            let function: BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(required(&tool, "function")?.get())
                    .map_err(|_| invalid("Kimi function fields malformed"))?;
            require(
                function.len() == 2
                    && function.contains_key("name")
                    && function.contains_key("arguments"),
                "Kimi function fields differ",
            )?;
            let arguments = string(required(&function, "arguments")?)?;
            checked(arguments.as_bytes(), MAX_ARGUMENTS)?;
            calls.push(Call {
                id: string(required(&tool, "id")?)?,
                name: string(required(&function, "name")?)?,
                arguments: RawValue::from_string(arguments)
                    .map_err(|_| invalid("Kimi arguments malformed"))?,
            });
        }
        if removed_index {
            // The completed acknowledgement retains response positions. The
            // chat request uses ordered calls and their provider-assigned IDs.
            message.insert("tool_calls".into(), serde_json::value::to_raw_value(&tools)
                .map_err(|_| invalid("Kimi request tools could not be encoded"))?);
            wire_message = Some(serde_json::value::to_raw_value(&message)
                .map_err(|_| invalid("Kimi request message could not be encoded"))?);
        }
    }
    Ok((calls, text, wire_message))
}
pub(super) fn kimi_tool_ids(message: &[u8]) -> Result<Vec<String>> {
    let (calls, _, wire_transform) = actual_calls(message, "openrouter_inferencenet")?;
    require(wire_transform.is_none(), "Kimi request contains response-only tool position")?;
    let mut seen = BTreeSet::new();
    require(calls.len() <= 128 && calls.iter().all(|call|
        !call.id.is_empty() && call.id.len() <= 256 && seen.insert(&call.id)),
        "Kimi session requires distinct owned tool calls")?;
    Ok(calls.into_iter().map(|call| call.id).collect())
}
fn call_permitted(call: &Call, policy: &ToolPolicy) -> Result<bool> {
    let args: BTreeMap<String, Box<RawValue>> = serde_json::from_str(call.arguments.get())
        .map_err(|_| invalid("tool arguments must be objects"))?;
    Ok(match call.name.as_str() {
        lab_core::investigator_tools::director::TOOL => {
            lab_core::investigator_tools::director::selected(policy)
                && lab_core::investigator_tools::director::proposal(&value(&call.arguments)?).is_some()
        }

        "submit_forecast" | "record_notebook" => {
            lab_core::investigator_tools::study::validate_arguments(&call.name, &value(&call.arguments)?, policy)
        }
        "record_prediction" => {
            lab_core::investigator_tools::prediction::offered(policy, &value(&call.arguments)?).is_some()
        }
        "scientific_record" if args.len() == 1 && args.contains_key("record_id") => {
            matches!(policy.schema_version, 3 | 4)
                && string(required(&args, "record_id")?)
                    .is_ok_and(|id| policy.record_ids.contains(&id))
        }
        "evidence_lookup" if args.len() == 1 && args.contains_key("grant_id") => {
            string(required(&args, "grant_id")?)
                .is_ok_and(|grant| policy.evidence_grant_ids.contains(&grant))
        }
        "submit_experiment" if args.len() == 1 && args.contains_key("permit_id") => {
            string(required(&args, "permit_id")?)
                .is_ok_and(|permit| policy.experiment_permit_ids.contains(&permit))
        }
        "experiment_result"
            if args.len() == 3
                && ["execution_id", "attempt_id", "collection_id"]
                    .iter()
                    .all(|key| args.contains_key(*key)) =>
        {
            let execution = string(required(&args, "execution_id")?);
            let attempt = string(required(&args, "attempt_id")?);
            let collection = string(required(&args, "collection_id")?);
            execution.is_ok_and(|id| {
                policy
                    .executions
                    .iter()
                    .any(|scope| scope.execution_id == id)
            }) && attempt.is_ok_and(|id| lab_core::validate_id(&id).is_ok())
                && collection.is_ok_and(|id| lab_core::validate_id(&id).is_ok())
        }
        _ => false,
    })
}
struct BoundedOutput {
    bytes: Vec<u8>,
}
impl Write for BoundedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_REQUEST_BYTES.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("complete request exceeds bound"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Offered {
    request: BTreeMap<String, Box<RawValue>>,
    messages: Vec<Box<RawValue>>,
    report: Report,
    wire_message: Option<Box<RawValue>>,
}

/// Validate the exact advertised catalog and the complete response's private
/// assistant/call correspondence before resolving tools. `results` is ignored:
/// this neither creates a next request nor requires outputs to exist yet. It
/// authenticates no external receipt and grants no tool execution permission.
pub fn validate_offered(input: &ComposeInput) -> Result<()> {
    offered(input).map(|_| ())
}

fn offered(input: &ComposeInput) -> Result<Offered> {
    validated_response(input, false)
}

fn validated_response(input: &ComposeInput, owner_followup: bool) -> Result<Offered> {
    let (model, _) = route(&input.route)?;
    validate_policy(&input.policy).map_err(|_| invalid("invalid read-tool policy"))?;
    let request: BTreeMap<String, Box<RawValue>> = parse(&input.request_bytes, MAX_REQUEST_BYTES)?;
    require(
        request.keys().all(|key| {
            matches!(
                key.as_str(),
                "model" | "max_tokens" | "messages" | "stream" | "provider" | "tools" | "system"
            ) || (key == "plugins" && input.route == "openrouter_inferencenet")
        }),
        "request fields differ",
    )?;
    require(
        string(required(&request, "model")?)? == model
            && required(&request, "stream")?.get() == "false",
        "request route or stream differs",
    )?;
    let maximum: u32 = serde_json::from_str(required(&request, "max_tokens")?.get())
        .map_err(|_| invalid("request output token bound invalid"))?;
    require(
        (1..=65536).contains(&maximum),
        "request output token bound invalid",
    )?;
    require(
        value(required(&request, "tools")?)? == catalog(&input.policy, &input.route)?,
        "actual request tool catalog differs from scoped policy",
    )?;
    if input.route == "anthropic_direct" {
        require(
            !request.contains_key("provider"),
            "direct route cannot contain routing instructions",
        )?;
        if let Some(system) = request.get("system") {
            string(system)?;
        }
    } else {
        let provider = required(&request, "provider")?;
        if let Some(plugins) = request.get("plugins") {
            require(value(plugins)? == crate::kimi_capped::web_off()
                && crate::kimi_capped::has_exact_capped_preferences(provider),
                "unexpected Kimi plugins or uncapped opt-out")?;
        }
        require(
            !request.contains_key("system")
                && (value(provider)?
                    == json!({"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny"})
                    || crate::kimi_capped::has_exact_capped_preferences(provider)),
            "Kimi routing restrictions or system placement changed",
        )?;
    }
    let messages: Vec<Box<RawValue>> = serde_json::from_str(required(&request, "messages")?.get())
        .map_err(|_| invalid("request messages malformed"))?;
    require(!messages.is_empty(), "request messages missing")?;
    let report: Report = parse(&input.normalized_report, MAX_PRIVATE)?;
    require(
        report.schema_version == 1
            && report.request_sha256 == sha(&input.request_bytes)
            && hash(&report.response_sha256)
            && report.response_status == 200
            && report.route == input.route
            && report.requested_model == model
            && report.returned_model.as_deref() == Some(model)
            && report.outcome == "completed"
            && report.error_code.is_none()
            && report.continuation_sha256.as_deref()
                == Some(sha(&input.private_continuation).as_str())
            && report.finish_reason.as_deref()
                == Some(if owner_followup {
                    if input.route == "anthropic_direct" { "end_turn" } else { "stop" }
                } else if input.route == "anthropic_direct" {
                    "tool_use"
                } else {
                    "tool_calls"
                })
            && report
                .provider_request_id
                .as_ref()
                .is_none_or(|id| identity(id, 200))
            && report.usage.len() <= 128
            && report.tool_calls.is_empty() == owner_followup
            && report.tool_calls.len() <= MAX_CALLS,
        "complete owned response does not match the requested continuation",
    )?;
    let (actual, visible_text, wire_message) = actual_calls(&input.private_continuation, &input.route)?;
    require(
        actual.len() == report.tool_calls.len() && visible_text == report.text,
        "private assistant and normalized report differ",
    )?;
    let mut seen = BTreeSet::new();
    for (reported, actual) in report.tool_calls.iter().zip(actual.iter()) {
        require(
            identity(&reported.id, 200)
                && identity(&reported.name, 256)
                && seen.insert(reported.id.as_str())
                && reported.arguments.get().len() <= MAX_ARGUMENTS
                && value(&reported.arguments)?.is_object()
                && actual.id == reported.id
                && actual.name == reported.name
                && value(&actual.arguments)? == value(&reported.arguments)?,
            "private assistant tools differ from unique normalized calls",
        )?;
    }
    Ok(Offered {
        request,
        messages,
        report,
        wire_message,
    })
}

/// Compile a human follow-up to a complete, tool-free response on its original route.
/// The caller must prove custody, current grants, and the owner's input binding
/// before this request can be retained or dispatched.
pub fn compose_owner_followup(
    input: ComposeInput,
    owner_message: &[u8],
    next_policy: ToolPolicy,
) -> Result<ComposedTurn> {
    compose_owner_followup_with_evidence(input, owner_message, next_policy, None)
}

/// Preserve the granted artifact byte for byte within the new user message.
/// Grant ownership and the retained artifact's size are verified by the store.
pub fn compose_owner_followup_with_evidence(
    input: ComposeInput,
    owner_message: &[u8],
    next_policy: ToolPolicy,
    evidence: Option<(&lab_core::science::GrantBinding, &[u8])>,
) -> Result<ComposedTurn> {
    require(input.results.is_empty(), "owner follow-up cannot supply tool results")?;
    let text = std::str::from_utf8(owner_message)
        .map_err(|_| invalid("owner follow-up must be UTF-8"))?;
    require(!text.trim().is_empty() && owner_message.len() <= MAX_BINDINGS_BYTES,
        "owner follow-up message outside bounds")?;
    require(input.policy.profile == next_policy.profile
        && input.policy.schema_version == next_policy.schema_version,
        "owner follow-up cannot change the retained system instruction profile")?;
    let next_tools = catalog(&next_policy, &input.route)?;
    let Offered { mut request, mut messages, wire_message, .. } = validated_response(&input, true)?;
    require(wire_message.is_none(), "tool-free assistant message changed during validation")?;
    if input.route == "openrouter_inferencenet" {
        crate::kimi_capped::valid_session_history(&messages)?;
    } else {
        let last = messages.last().ok_or_else(|| invalid("owner follow-up requires prior user input"))?;
        require(value(last)?.get("role").and_then(Value::as_str) == Some("user"),
            "owner follow-up requires prior user input")?;
    }
    let mut content = String::from(text);
    let prior_count = messages.len();
    let mut occurrence = None;
    if let Some((grant, bytes)) = evidence {
        require(!bytes.is_empty() && bytes.len() <= MAX_REQUEST_BYTES && sha(bytes) == grant.artifact_sha256,
            "complete follow-up evidence identity differs")?;
        let full = std::str::from_utf8(bytes).map_err(|_| invalid("follow-up evidence must be UTF-8"))?;
        content.push_str("\n\n");
        let start = content.len();
        content.push_str(full);
        occurrence = Some(json!({"grant":grant,"request_message_index":prior_count+1,
            "utf8_start":start,"utf8_end":content.len(),"size_bytes":bytes.len()}));
    }
    let assistant = String::from_utf8(input.private_continuation.clone())
        .map_err(|_| invalid("private continuation encoding"))?;
    messages.push(RawValue::from_string(assistant).map_err(|_| invalid("private continuation fragment"))?);
    messages.push(raw(&json!({"role":"user","content":content}))?);
    request.insert("messages".into(), raw(&messages)?);
    request.insert("tools".into(), raw(&next_tools)?);
    let mut encoded = BoundedOutput { bytes: Vec::new() };
    serde_json::to_writer(&mut encoded, &request)
        .map_err(|_| Error::BoundExceeded("owner follow-up request exceeds encoded byte limit"))?;
    checked(&encoded.bytes, MAX_REQUEST_BYTES)?;
    let mut manifest = json!({
        "schema_version":1, "compiler_version":OWNER_FOLLOWUP_COMPOSER_VERSION,
        "classification":"private_provider_continuation", "route":input.route,
        "source_request_sha256":sha(&input.request_bytes),
        "normalized_report_sha256":sha(&input.normalized_report),
        "private_continuation_sha256":sha(&input.private_continuation),
        "owner_message_sha256":sha(owner_message), "tool_policy":next_policy,
        "next_request_sha256":sha(&encoded.bytes), "dispatch_authorized":false,
    });
    if input.route != "anthropic_direct" || occurrence.is_some() {
        manifest["compiler_version"] = json!("lab-context.owner-followup.v2");
        manifest["original_message_count"] = json!(prior_count);
        manifest["output_message_count"] = json!(messages.len());
        manifest["evidence"] = json!(occurrence);
    }
    let manifest_bytes = encoding::canonical(&manifest, MAX_BINDINGS_BYTES)?;
    Ok(ComposedTurn { request_bytes: encoded.bytes, manifest_bytes })
}

/// Compose only. Success means complete bytes retained for a future request;
/// it does not mean a provider received them, a tool was authorized or a claim
/// was scientifically verified. No source content is synthesized or truncated.
mod study_revision;
pub use study_revision::compose_study_revision;

pub fn compose(input: ComposeInput) -> Result<ComposedTurn> {
    compose_inner(input, None, None, None)
}

/// The caller supplies two verified and individually granted report originals.
/// The reports are separately attributed evidence alongside genuine tool results.
pub fn compose_with_matched_reports(input: ComposeInput, reports: [MatchedReport; 2]) -> Result<ComposedTurn> {
    compose_inner(input, None, Some(reports), None)
}

/// Compose a new Fable request from a retained turn that produced only
/// thinking at its output limit. The caller must verify collection custody
/// and obtain separate admission for the new request.
pub fn compose_fable_output_limit_recovery(
    prior_request: &[u8],
    normalized_report: &[u8],
    next_max_tokens: u32,
) -> Result<ComposedTurn> {
    let (model, _) = route("anthropic_direct")?;
    let mut request: BTreeMap<String, Box<RawValue>> = parse(prior_request, MAX_REQUEST_BYTES)?;
    require(
        request.keys().all(|key| matches!(
            key.as_str(), "model" | "max_tokens" | "messages" | "stream" | "tools" | "system"
        )) && string(required(&request, "model")?)? == model
            && required(&request, "stream")?.get() == "false"
            && value(required(&request, "messages")?)?.as_array()
                .and_then(|messages| messages.last())
                .and_then(|message| message.get("role")).and_then(Value::as_str) == Some("user"),
        "output limit recovery requires a direct Fable request ending in user input",
    )?;
    let prior_max: u32 = serde_json::from_str(required(&request, "max_tokens")?.get())
        .map_err(|_| invalid("request output token bound invalid"))?;
    require(prior_max > 0 && next_max_tokens > prior_max && next_max_tokens <= 65536,
        "recovery output limit must increase within the supported bound")?;
    let report: Value = parse(normalized_report, MAX_PRIVATE)?;
    require(
        report["schema_version"] == 1
            && report["request_sha256"] == sha(prior_request)
            && report["response_status"] == 200
            && report["route"] == "anthropic_direct"
            && report["requested_model"] == model && report["returned_model"] == model
            && report["outcome"] == "incomplete" && report["finish_reason"] == "max_tokens"
            && report["text"] == "" && report["tool_calls"] == json!([])
            && report["usage"]["output_tokens"] == prior_max
            && report["usage"]["output_tokens_details"]["thinking_tokens"] == prior_max,
        "retained response is not a matching thinking-only output-limit outcome",
    )?;
    request.insert("max_tokens".into(), raw(&next_max_tokens)?);
    let mut encoded = BoundedOutput { bytes: Vec::new() };
    serde_json::to_writer(&mut encoded, &request)
        .map_err(|_| Error::BoundExceeded("recovery request exceeds encoded byte limit"))?;
    let request_bytes = encoded.bytes;
    checked(&request_bytes, MAX_REQUEST_BYTES)?;
    let manifest_bytes = encoding::canonical(&json!({
        "schema_version":1, "compiler_version":OUTPUT_LIMIT_COMPOSER_VERSION,
        "classification":"private_provider_continuation", "route":"anthropic_direct",
        "source_request_sha256":sha(prior_request), "normalized_report_sha256":sha(normalized_report),
        "prior_max_tokens":prior_max, "next_max_tokens":next_max_tokens,
        "next_request_sha256":sha(&request_bytes), "dispatch_authorized":false,
    }), MAX_BINDINGS_BYTES)?;
    Ok(ComposedTurn { request_bytes, manifest_bytes })
}

/// The current response and all its results are checked against input.policy.
/// Only the new request's tools change. This function confers no permissions;
/// the coordinator separately admits the exact future capability bindings.
pub fn compose_with_policy(input: ComposeInput, next_policy: ToolPolicy) -> Result<ComposedTurn> {
    validate_policy(&next_policy).map_err(|_| invalid("invalid future tool policy"))?;
    require(
        input.policy.schema_version == next_policy.schema_version
            && input.policy.profile == next_policy.profile,
        "future policy cannot change the retained system instruction profile",
    )?;
    compose_inner(input, Some(next_policy), None, None)
}

/// Show an optional invocation alongside the completed forecast result. The
/// caller binds the selected permit and plan from the captured future policy.
pub fn compose_with_permit_offer(
    input: ComposeInput, next_policy: ToolPolicy, plan_sha256: &str, responses_remaining: u32,
) -> Result<ComposedTurn> {
    validate_policy(&next_policy).map_err(|_| invalid("invalid future tool policy"))?;
    let [permit] = next_policy.experiment_permit_ids.as_slice() else {
        return Err(invalid("expected one admitted experiment permit"));
    };
    let mut expected = input.policy.clone();
    require(expected.schema_version == 4 && expected.experiment_permit_ids.is_empty()
        && hash(plan_sha256), "permit offer requires the prediction phase and an accepted plan")?;
    require((1..=lab_core::investigator::MAX_ALLOWANCE).contains(&responses_remaining),
        "permit offer requires the captured remaining response allowance")?;
    expected.experiment_permit_ids.push(permit.clone());
    require(next_policy == expected, "permit offer changed another capability")?;
    let permit = permit.clone();
    compose_inner(input, Some(next_policy), None, Some((&permit, plan_sha256, responses_remaining)))
}

fn compose_inner(input: ComposeInput, next_policy: Option<ToolPolicy>, reports: Option<[MatchedReport; 2]>,
                 permit_offer: Option<(&str, &str, u32)>) -> Result<ComposedTurn> {
    let Offered {
        mut request,
        mut messages,
        report,
        wire_message,
    } = offered(&input)?;
    let (model, format) = route(&input.route)?;
    let original_message_count = messages.len();
    let seen: BTreeSet<_> = report
        .tool_calls
        .iter()
        .map(|call| call.id.as_str())
        .collect();
    require(
        input.results.len() == report.tool_calls.len(),
        "every owned call needs one full result",
    )?;
    let mut supplied = BTreeMap::new();
    for result in &input.results {
        require(
            seen.contains(result.call_id.as_str())
                && supplied.insert(result.call_id.as_str(), result).is_none(),
            "unowned or duplicate tool result",
        )?;
    }
    messages.push(match wire_message {
        Some(message) => message,
        None => RawValue::from_string(
            std::str::from_utf8(&input.private_continuation)
                .map_err(|_| invalid("private continuation encoding"))?
                .to_owned(),
        )
        .map_err(|_| invalid("private continuation fragment"))?,
    });
    let mut blocks = Vec::new();
    let mut occurrences = Vec::new();
    let mut encoded_results = 0usize;
    let mut witnessed_prediction = false;
    for (index, call) in report.tool_calls.iter().enumerate() {
        let supplied = supplied[call.id.as_str()];
        let result: ToolResult = parse(
            &supplied.result_bytes,
            input.policy.max_result_bytes as usize,
        )?;
        require(
            matches!(
                result.status.as_str(),
                "completed" | "failed" | "refused" | "uncertain" | "pending"
            ) && result.content.get() != "null"
                && result.exposed_evidence.len() <= 64,
            "tool result status/content/exposure invalid",
        )?;
        if input.policy.schema_version == 5 {
            study_revision::check_record_result(call, &result)?;
        }
        if let Some((_, plan, _)) = permit_offer {
            if call.name == "record_prediction" && result.status == "completed" {
                let evidence: Value = value(&result.content)?;
                require(!witnessed_prediction && evidence["recorded_before_named_submissions"] == true
                    && evidence["draw_allocated"] == false && evidence["plan_sha256"] == plan,
                    "permit offer forecast differs from the admitted plan")?;
                witnessed_prediction = true;
            }
        }
        let mut exposure = BTreeSet::new();
        require(
            result
                .exposed_evidence
                .iter()
                .all(|id| hash(id) && exposure.insert(id)),
            "tool result exposure must be unique hashes",
        )?;
        require(
            call_permitted(call, &input.policy)?
                || (result.status == "refused" && result.exposed_evidence.is_empty()),
            "unadvertised or invalid tool call requires an explicit refusal",
        )?;
        let content = std::str::from_utf8(&supplied.result_bytes)
            .map_err(|_| invalid("tool result UTF-8 encoding"))?;
        let message_index = if input.route == "anthropic_direct" {
            original_message_count + 1
        } else {
            messages.len()
        };
        let path = if input.route == "anthropic_direct" {
            format!("$.messages[{message_index}].content[{index}].content")
        } else {
            format!("$.messages[{message_index}].content")
        };
        let encoded_content_bytes = serde_json::to_vec(content)
            .map_err(|_| invalid("tool content encoding"))?
            .len();
        encoded_results = encoded_results
            .checked_add(encoded_content_bytes)
            .ok_or(Error::BoundExceeded("encoded result content"))?;
        if encoded_results > MAX_REQUEST_BYTES {
            return Err(Error::BoundExceeded(
                "complete tool results exceed request bound",
            ));
        }
        occurrences.push(json!({"call_id":call.id,"call_index":index,"result_sha256":sha(&supplied.result_bytes),
            "result_bytes":supplied.result_bytes.len(),"status":result.status,"request_message_index":message_index,
            "request_jsonpath":path,"encoded_content_bytes":encoded_content_bytes}));
        if input.route == "anthropic_direct" {
            blocks.push(
                json!({"type":"tool_result","tool_use_id":call.id,"content":content,
                "is_error":matches!(result.status.as_str(),"failed"|"refused")}),
            );
        } else {
            messages.push(raw(
                &json!({"role":"tool","tool_call_id":call.id,"content":content}),
            )?);
        }
    }
    let fable = input.route == "anthropic_direct";
    let report_manifest = if let Some(reports) = reports {
        let (message, inventory) = matched_reports::message(
            &reports, fable, blocks, messages.len(), input.policy.max_result_bytes as usize,
        )?;
        messages.push(raw(&message)?);
        Some(inventory)
    } else {
        if let Some((permit, _, remaining)) = permit_offer {
            require(witnessed_prediction, "permit offer needs a completed recorded forecast")?;
            let args = json!({"permit_id":permit});
            let capacity = match remaining.saturating_sub(1) {
                0 => "When the lab prepared this offer, this reply would use your last available response. Before the lab can accept a training submission and return its results, it must extend your allowance under a paid enrollment covering another response. You may request that extension.".to_owned(),
                1 => "When the lab prepared this offer, you had one response left for reading the results after this reply.".to_owned(),
                n => format!("When the lab prepared this offer, your allowance had {n} responses available after this reply."),
            };
            let note = format!("The lab has admitted a permit for the fixed intervention in your recorded forecast. {capacity} If you choose to request the run, call the submit_experiment tool with {args}. You may decline or ask a question.");
            if fable {
                blocks.push(json!({"type":"text","text":note}));
            } else {
                messages.push(raw(&json!({"role":"user","content":note}))?);
            }
        }
        if fable {
            messages.push(raw(&json!({"role":"user","content":blocks}))?);
        }
        None
    };
    let output_message_count = messages.len();
    request.insert("messages".into(), raw(&messages)?);
    if let Some(policy) = &next_policy {
        request.insert("tools".into(), raw(&catalog(policy, &input.route)?)?);
    }
    let mut encoded = BoundedOutput { bytes: Vec::new() };
    serde_json::to_writer(&mut encoded, &request).map_err(|_| {
        Error::BoundExceeded("complete next request exceeds encoded byte limit; no truncation")
    })?;
    let request_bytes = encoded.bytes;
    // A preserved private fragment can be valid by itself but exceed the
    // provider's nesting bound once inserted into messages. Reject that before
    // retaining an unsendable request, without rewriting the fragment.
    checked(&request_bytes, MAX_REQUEST_BYTES)?;
    let policy = lab_core::canonical_record_bytes(
        &serde_json::to_value(&input.policy).map_err(|_| invalid("tool policy encoding"))?,
    )
    .map_err(|_| invalid("tool policy encoding"))?;
    let mut manifest = json!({"schema_version":1,"compiler_version":COMPOSER_VERSION,"classification":"private_provider_continuation",
        "route":input.route,"model":model,"continuation_format":format,
        "source_request":{"sha256":sha(&input.request_bytes),"size_bytes":input.request_bytes.len()},
        "normalized_report":{"sha256":sha(&input.normalized_report),"size_bytes":input.normalized_report.len()},
        "private_continuation":{"sha256":sha(&input.private_continuation),"size_bytes":input.private_continuation.len()},
        "tool_policy_sha256":sha(&policy),"next_request":{"sha256":sha(&request_bytes),"size_bytes":request_bytes.len()},
        "original_message_count":original_message_count,"output_message_count":output_message_count,"occurrences":occurrences,
        "dispatch_authorized":false,"delivery":"not_attempted"});
    if let Some(next_policy) = &next_policy {
        let bytes = lab_core::canonical_record_bytes(
            &serde_json::to_value(next_policy).map_err(|_| invalid("future policy encoding"))?,
        )
        .map_err(|_| invalid("future policy encoding"))?;
        manifest["schema_version"] = json!(2);
        manifest["compiler_version"] = json!(POLICY_COMPOSER_VERSION);
        manifest["source_tool_policy_sha256"] = json!(sha(&policy));
        manifest["future_tool_policy_sha256"] = json!(sha(&bytes));
    }
    if let Some((permit, plan, remaining)) = permit_offer {
        manifest["compiler_version"] = json!("lab-context.prediction-permit-offer.v1");
        manifest["permit_offer"] = json!({"permit_id":permit,"plan_sha256":plan,
            "responses_remaining_before_offer":remaining, "responses_remaining_after_offer":remaining.saturating_sub(1)});
    }
    if let Some(inventory) = report_manifest {
        if fable {
            manifest["schema_version"] = json!(3);
            manifest["compiler_version"] = json!("lab-context.continuation-matched-reports.v1");
        } else {
            manifest["schema_version"] = json!(4);
            manifest["compiler_version"] = json!("lab-context.continuation-kimi-matched-reports.v1");
        }
        manifest["matched_evaluation_reports"] = json!(inventory);
        matched_reports::verify(&request_bytes, &manifest)?;
    }
    let manifest_bytes = encoding::canonical(&manifest, MAX_BINDINGS_BYTES)?;
    Ok(ComposedTurn {
        request_bytes,
        manifest_bytes,
    })
}
