use super::*;
use lab_core::investigator_tools::matched_reports::ReportSource;

pub struct MatchedReport {
    pub source: ReportSource,
    pub bytes: Vec<u8>,
}

pub(super) fn message(
    reports: &[MatchedReport; 2],
    fable: bool,
    mut blocks: Vec<Value>,
    message_index: usize,
    limit: usize,
) -> Result<(Value, Vec<Value>)> {
    let mut inventory = vec![];
    let mut user_text = String::new();
    for (report, arm) in reports.iter().zip(["parent", "child"]) {
        let source = &report.source;
        require(
            source.arm == arm
                && source.grant_version > 0
                && [
                    &source.evaluation_id,
                    &source.execution_id,
                    &source.collection_id,
                    &source.grant_id,
                ]
                .iter()
                .all(|id| identity(id, 128))
                && hash(&source.sha256)
                && sha(&report.bytes) == source.sha256
                && report.bytes.len() as u64 == source.size_bytes,
            "matched report identity or original bytes differ",
        )?;
        let data: Value = parse(&report.bytes, limit)?;
        require(
            data["metrics"]["post_edit_mse"]
                .as_f64()
                .is_some_and(|n| n.is_finite() && n >= 0.0)
                && data["split"] == "dev"
                && data["valid_post_edit_scalars"].as_u64().unwrap_or(0) > 0,
            "matched report lacks the complete development forecast endpoint",
        )?;
        let text = std::str::from_utf8(&report.bytes)
            .map_err(|_| invalid("matched report is not UTF-8"))?;
        let location = if fable {
            blocks.push(json!({"type":"text","text":format!(
                "Accepted {arm} development evaluation {}. The next text block is the complete evaluation report, SHA-256 {}.",
                source.evaluation_id, source.sha256)}));
            let index = blocks.len();
            blocks.push(json!({"type":"text","text":text}));
            json!({"request_block_index":index,"request_jsonpath":format!("$.messages[{message_index}].content[{index}].text")})
        } else {
            user_text.push_str(&format!(
                "Accepted {arm} development evaluation {}. Complete report, SHA-256 {}:\n",
                source.evaluation_id, source.sha256));
            let start = user_text.len();
            user_text.push_str(text);
            let end = user_text.len();
            user_text.push_str("\n\n");
            json!({"request_jsonpath":format!("$.messages[{message_index}].content"),"utf8_start":start,"utf8_end":end})
        };
        let mut row = location;
        row["source"] = json!(source);
        row["slot"] = json!("evaluation");
        row["request_message_index"] = json!(message_index);
        inventory.push(row);
    }
    let [parent, child] = reports;
    require(
        parent.source.collection_id != child.source.collection_id
            && parent.source.execution_id != child.source.execution_id
            && parent.source.evaluation_id != child.source.evaluation_id
            && parent.source.grant_id != child.source.grant_id,
        "comparison requires two individually granted evaluation arms",
    )?;
    let instruction = "Revisit your recorded child-versus-parent prediction using these two reports. Cite both evaluation IDs, state the observed post-edit MSE for each arm, and explain your revision and its limitations.";
    let content = if fable {
        blocks.push(json!({"type":"text","text":instruction}));
        Value::Array(blocks)
    } else {
        require(blocks.is_empty(), "Kimi tool results must already be in their owned tool messages")?;
        user_text.push_str(instruction);
        Value::String(user_text)
    };
    Ok((json!({"role":"user","content":content}), inventory))
}

/// Resolve manifest positions against the encoded request before publication.
pub(super) fn verify(bytes: &[u8], manifest: &Value) -> Result<()> {
    let request: Value =
        serde_json::from_slice(bytes).map_err(|_| invalid("malformed final comparison request"))?;
    let rows = manifest["matched_evaluation_reports"]
        .as_array()
        .ok_or(invalid("matched report manifest missing"))?;
    require(rows.len() == 2, "matched report manifest missing an arm")?;
    for (row, arm) in rows.iter().zip(["parent", "child"]) {
        let message = row["request_message_index"]
            .as_u64()
            .ok_or(invalid("missing message index"))? as usize;
        let source = &row["source"];
        let content = &request["messages"][message]["content"];
        let text = match manifest["route"].as_str() {
            Some("anthropic_direct") => {
                let block = row["request_block_index"].as_u64().ok_or(invalid("missing report block index"))? as usize;
                require(content[block]["type"] == "text" && row["request_jsonpath"] ==
                    format!("$.messages[{message}].content[{block}].text"), "invalid report block location")?;
                content[block]["text"].as_str().ok_or(invalid("missing exact report content"))?
            }
            Some("openrouter_inferencenet") => {
                require(row["request_jsonpath"] == format!("$.messages[{message}].content"),
                    "invalid report message location")?;
                let start = row["utf8_start"].as_u64().ok_or(invalid("missing report start"))? as usize;
                let end = row["utf8_end"].as_u64().ok_or(invalid("missing report end"))? as usize;
                content.as_str().and_then(|text| text.get(start..end)).ok_or(invalid("invalid report byte range"))?
            }
            _ => return Err(invalid("unknown matched report route")),
        };
        require(
            request["messages"][message]["role"] == "user"
                && source["arm"] == arm
                && row["slot"] == "evaluation"
                && sha(text.as_bytes()) == source["sha256"]
                && source["size_bytes"] == text.len(),
            "matched report manifest does not locate the complete original",
        )?;
    }
    Ok(())
}
