//! Attach the owner's frozen revision message and complete granted study outcomes
//! to a real batch of tool results. Authority and outcome custody belong to the store.
use super::*;

const FORECAST: &str = "study_forecast_commitment";
const NOTEBOOK: &str = "study_notebook_entry";
const VERSION: &str = "lab-context.study-revision.v1";

fn argument_digest(arguments: &Value) -> Result<String> {
    lab_core::canonical_record_bytes(arguments)
        .map(|bytes| sha(&bytes))
        .map_err(|_| invalid("invalid study tool arguments"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordAck {
    record_id: String,
    kind: String,
    arguments_sha256: String,
}

pub(super) fn check_record_result(call: &Call, result: &ToolResult) -> Result<()> {
    let kind = match call.name.as_str() {
        "submit_forecast" => FORECAST,
        "record_notebook" => NOTEBOOK,
        _ => return Ok(()),
    };
    require(
        result.exposed_evidence.is_empty(),
        "study record cannot expose peer material",
    )?;
    if result.status == "refused" {
        return Ok(());
    }
    require(
        result.status == "completed",
        "study record needs a terminal disposition",
    )?;
    let ack: RecordAck = serde_json::from_str(result.content.get())
        .map_err(|_| invalid("invalid study record acknowledgement"))?;
    require(
        lab_core::validate_id(&ack.record_id).is_ok()
            && ack.kind == kind
            && ack.arguments_sha256 == argument_digest(&value(&call.arguments)?)?,
        "study record acknowledgement differs from the actual tool call",
    )
}

fn owns_ack(raw: &str, owner: &str, kind: &str, expected: &str) -> Result<bool> {
    let result: ToolResult = parse(raw.as_bytes(), MAX_REQUEST_BYTES)?;
    if result.status != "completed" {
        return Ok(false);
    }
    let ack: RecordAck = serde_json::from_str(result.content.get())
        .map_err(|_| invalid("recorded forecast acknowledgement differs"))?;
    require(
        result.exposed_evidence.is_empty()
            && ack.record_id == owner
            && ack.kind == kind
            && ack.arguments_sha256 == expected,
        "forecast acknowledgement belongs to a different owner or prediction",
    )?;
    Ok(true)
}

// Read in occurrence order, including only results immediately following the
// assistant that called the tool. A quoted forecast or a later user message
// cannot act as the owner's acknowledgement.
fn forecast_in_history(
    messages: &[Box<RawValue>],
    route: &str,
    owner: &str,
    digest: &str,
) -> Result<()> {
    let fable = route == "anthropic_direct";
    let mut matched = 0usize;
    for (at, message) in messages.iter().enumerate() {
        if value(message)?.get("role").and_then(Value::as_str) != Some("assistant") {
            continue;
        }
        let (calls, _, _) = actual_calls(message.get().as_bytes(), route)?;
        for (index, call) in calls
            .iter()
            .enumerate()
            .filter(|(_, c)| matches!(c.name.as_str(), "submit_forecast" | "record_notebook"))
        {
            let id = &call.id;
            let result_index = if fable { at + 1 } else { at + 1 + index };
            let next = value(
                messages
                    .get(result_index)
                    .ok_or_else(|| invalid("forecast result is missing"))?,
            )?;
            let block = if fable {
                require(next["role"] == "user", "wrong forecast result role")?;
                let r = &next["content"][index];
                require(
                    r["type"] == "tool_result" && r["tool_use_id"].as_str() == Some(id.as_str()),
                    "wrong forecast result occurrence",
                )?;
                r
            } else {
                require(
                    next["role"] == "tool" && next["tool_call_id"].as_str() == Some(id.as_str()),
                    "wrong forecast result occurrence",
                )?;
                &next
            };
            let text = block["content"]
                .as_str()
                .ok_or_else(|| invalid("missing record result body"))?;
            let forecast = call.name == "submit_forecast";
            let args = argument_digest(&value(&call.arguments)?)?;
            if owns_ack(
                text,
                owner,
                if forecast { FORECAST } else { NOTEBOOK },
                &args,
            )? && forecast
            {
                require(
                    args == digest,
                    "acknowledged forecast differs from the private argument",
                )?;
                matched += 1;
            }
        }
    }
    require(
        matched == 1,
        "exactly one owned successful forecast acknowledgement is required",
    )
}

/// Pure composition for an accepted forecast (possibly from an earlier turn).
/// The caller must establish the native commitment and the current evidence
/// grant. All original requests, private blocks and ordered results are retained.
pub fn compose_study_revision(
    input: ComposeInput,
    investigator_id: &str,
    commitment_source_collection_id: &str,
    commitment_arguments_sha256: &str,
    owner_message: &[u8],
    grant: &lab_core::science::GrantBinding,
    evidence: &[u8],
) -> Result<ComposedTurn> {
    require(
        input.policy.schema_version == 5
            && input.policy.profile == "lab_context_study_tools_v1"
            && lab_core::validate_id(investigator_id).is_ok()
            && lab_core::validate_id(commitment_source_collection_id).is_ok()
            && hash(commitment_arguments_sha256)
            && grant.version > 0
            && lab_core::validate_id(&grant.grant_id).is_ok()
            && !evidence.is_empty()
            && evidence.len() <= MAX_REQUEST_BYTES
            && sha(evidence) == grant.artifact_sha256,
        "invalid forecast commitment or outcome grant",
    )?;
    let message =
        std::str::from_utf8(owner_message).map_err(|_| invalid("revision message encoding"))?;
    require(
        !message.trim().is_empty() && owner_message.len() <= MAX_BINDINGS_BYTES,
        "revision message outside bounds",
    )?;
    let complete = std::str::from_utf8(evidence).map_err(|_| invalid("outcome bundle encoding"))?;
    let route = input.route.clone();
    let base = compose(input)?;
    let mut request: BTreeMap<String, Box<RawValue>> =
        parse(&base.request_bytes, MAX_REQUEST_BYTES)?;
    let mut messages: Vec<Box<RawValue>> =
        serde_json::from_str(required(&request, "messages")?.get())
            .map_err(|_| invalid("invalid compiled study history"))?;
    forecast_in_history(
        &messages,
        &route,
        investigator_id,
        commitment_arguments_sha256,
    )?;
    let mut note = String::from(message);
    note.push_str("\n\n");
    let start = note.len();
    note.push_str(complete);
    let end = note.len();
    let (at, block) = if route == "anthropic_direct" {
        let idx = messages.len() - 1;
        let mut result_message = value(&messages[idx])?;
        let blocks = result_message["content"]
            .as_array_mut()
            .ok_or_else(|| invalid("missing complete Fable tool results"))?;
        let block = blocks.len();
        blocks.push(json!({"type":"text","text":note}));
        messages[idx] = raw(&result_message)?;
        (idx, Some(block))
    } else {
        let idx = messages.len();
        messages.push(raw(&json!({"role":"user","content":note}))?);
        crate::kimi_capped::valid_session_history(&messages)?;
        (idx, None)
    };
    request.insert("messages".into(), raw(&messages)?);
    let mut output = BoundedOutput { bytes: Vec::new() };
    serde_json::to_writer(&mut output, &request)
        .map_err(|_| Error::BoundExceeded("full study revision exceeds request bound"))?;
    checked(&output.bytes, MAX_REQUEST_BYTES)?;
    let mut manifest: Value = parse(&base.manifest_bytes, MAX_BINDINGS_BYTES)?;
    manifest["schema_version"] = json!(5);
    manifest["compiler_version"] = json!(VERSION);
    manifest["next_request"] = json!({"sha256":sha(&output.bytes),"size_bytes":output.bytes.len()});
    manifest["output_message_count"] = json!(messages.len());
    manifest["owner_message_sha256"] = json!(sha(owner_message));
    manifest["forecast_commitment"] = json!({"investigator_id":investigator_id,"source_collection_id":commitment_source_collection_id,
                                            "arguments_sha256":commitment_arguments_sha256});
    manifest["evidence"] = json!({"grant":grant,"request_message_index":at,"request_content_block_index":block,
                                "utf8_start":start,"utf8_end":end,"size_bytes":evidence.len()});
    Ok(ComposedTurn {
        request_bytes: output.bytes,
        manifest_bytes: encoding::canonical(&manifest, MAX_BINDINGS_BYTES)?,
    })
}
