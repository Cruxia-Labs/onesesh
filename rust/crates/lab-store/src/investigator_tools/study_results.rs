//! Reopen all five complete outputs of each settled evaluation in the supplied shared packet.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::evaluation::{AcceptedEvaluationData, EvaluationSource};

fn source_heads_match(doc:&Value,row:&Value,freeze:&str,accepted:&str,settled:&str)->bool {
    doc["study_freeze"]==freeze && row["acceptance"]==accepted && row["settlement"]==settled
}

pub(super) fn verify(c: &core::Captured, bytes: &[u8]) -> Result<(), LabError> {
    let doc = lab_core::decode_artifact_record_json_v1(bytes)?;
    fn shape(v: &Value, keys: &[&str]) -> bool {
        v.as_object()
            .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
    }
    check(shape(&doc,&["profile","study_freeze","data_identity","ordered_outcomes","limitations"]) &&
        doc["study_freeze"].as_str().is_some_and(|v|lab_core::validate_digest(v).is_ok()) &&
        doc["limitations"]=="Eight reset-optimizer updates per intervention. All four evaluations use one shared development draw.",
        "study packet has unsupported fields or limitations")?;
    let ids = c.get("structured_study")?.data["executions"]
        .as_array()
        .ok_or_else(|| invalid("study scientific identity list missing"))?;
    let rows = doc["ordered_outcomes"]
        .as_array()
        .ok_or_else(|| invalid("study outcomes missing"))?;
    check(
        doc["profile"] == "four_development_results_v1" && rows.len() == 4 && ids.len() == 8,
        "study outcome shape differs",
    )?;
    for (n, row) in rows.iter().enumerate() {
        let id = ids[2 * n + 1]
            .as_str()
            .ok_or_else(|| invalid("study evaluation ID missing"))?;
        let key = format!("accepted_evaluation:{id}");
        let entity = c
            .entities
            .iter()
            .find(|e| e.key == key)
            .ok_or_else(|| invalid("accepted evaluation was not captured"))?;
        let eval: AcceptedEvaluationData = parse(entity)?;
        let EvaluationSource::AcceptedModel { binding } = &eval.source else {
            return Err(invalid("study requires actual evaluated child model"));
        };
        let model_key = format!("accepted_model:{}", binding.model_id);
        let model = c
            .entities
            .iter()
            .find(|e| e.key == model_key)
            .ok_or_else(|| invalid("study model absent"))?;
        check(
            shape(
                row,
                &[
                    "condition",
                    "rate",
                    "source_model_id",
                    "training_execution",
                    "evaluation_execution",
                    "child_model",
                    "tensor_digest",
                    "collection",
                    "acceptance",
                    "settlement",
                    "metrics",
                    "checker",
                    "outputs",
                ],
            ) && row["source_model_id"] == model.data["parent_model_label"]
                && doc["data_identity"] == eval.data_digest
                && source_heads_match(&doc,row,c.get("structured_study")?.data["freeze_head"].as_str().ok_or_else(||invalid("freeze event missing"))?,
                    c.study_source_heads.get(&key).ok_or_else(||invalid("acceptance event missing"))?,
                    c.study_source_heads.get(&format!("execution:{id}")).ok_or_else(||invalid("settlement event missing"))?),
            "study source fields differ",
        )?;
        check(
            row["condition"] == ["residual", "dense"][n / 2]
                && row["rate"] == ["0.001", "0.0005"][n % 2]
                && row["training_execution"] == ids[2 * n]
                && row["evaluation_execution"] == id
                && row["child_model"] == binding.model_id
                && row["tensor_digest"] == eval.model_tensor_digest
                && row["collection"] == eval.collection_id
                && row["checker"] == eval.checker_profile
                && row["metrics"] == serde_json::to_value(&eval.metrics).map_err(storage)?,
            "study result attribution differs",
        )?;
        let outputs = row["outputs"]
            .as_object()
            .filter(|o| o.len() == 5)
            .ok_or_else(|| invalid("study requires five complete outputs"))?;
        for (name, reference) in [
            ("report", &eval.report),
            ("predictions", &eval.predictions),
            ("manifest", &eval.manifest),
            ("local_checker", &eval.local_checker),
            ("adapter_result", &eval.adapter_result),
        ] {
            let o = outputs
                .get(name)
                .ok_or_else(|| invalid("study output missing"))?;
            let text = o["content"]
                .as_str()
                .ok_or_else(|| invalid("study output body missing"))?;
            let decoded;
            let raw = if name == "predictions" {
                check(o["encoding"] == "base64", "study predictions codec differs")?;
                decoded = STANDARD.decode(text).map_err(storage)?;
                decoded.as_slice()
            } else {
                check(o["encoding"] == "utf-8", "study text codec differs")?;
                text.as_bytes()
            };
            check(
                shape(o, &["sha256", "size_bytes", "encoding", "content"])
                    && o["sha256"] == reference.sha256
                    && o["size_bytes"] == reference.size_bytes
                    && raw.len() as u64 == reference.size_bytes
                    && hash(raw) == reference.sha256,
                "study output identity differs",
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn well_formed_unrelated_receipts_cannot_label_a_result() {
        let (freeze,accepted,settled,unrelated)=("a".repeat(64),"b".repeat(64),"c".repeat(64),"d".repeat(64));
        let doc=json!({"study_freeze":freeze});let row=json!({"acceptance":accepted,"settlement":settled});
        assert!(source_heads_match(&doc,&row,&freeze,&accepted,&settled));
        for (d,r) in [(json!({"study_freeze":unrelated}),row.clone()),(doc.clone(),json!({"acceptance":unrelated,"settlement":settled})),
            (doc.clone(),json!({"acceptance":accepted,"settlement":unrelated}))] {
            assert!(!source_heads_match(&d,&r,&freeze,&accepted,&settled));
        }
    }
}
