//! Report-only evidence for the investigator that forecast and requested the intervention.
use super::*;
use crate::{development_draw, evaluation};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    investigator_id: String,
    batch_id: String,
    prepared_turn_id: String,
    parent_report_grant_id: String,
    child_report_grant_id: String,
}

pub(super) fn request(command: &Envelope) -> Result<Command, LabError> {
    let p: Request = payload(&command.payload)?;
    for id in [
        &p.investigator_id,
        &p.batch_id,
        &p.prepared_turn_id,
        &p.parent_report_grant_id,
        &p.child_report_grant_id,
    ] {
        validate_id(id)?;
    }
    if p.parent_report_grant_id == p.child_report_grant_id {
        return Err(invalid(
            "provide an explicit report grant for each comparison arm",
        ));
    }
    Ok(Command::Prepare(Prepare {
        investigator_id: p.investigator_id,
        batch_id: p.batch_id,
        prepared_turn_id: p.prepared_turn_id,
        tool_policy: None,
        report_grants: Some([p.parent_report_grant_id, p.child_report_grant_id]),
    }))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportSource {
    pub arm: &'static str,
    pub execution_id: String,
    pub collection_id: String,
    pub evaluation_id: String,
    pub grant_id: String,
    pub grant_version: u64,
    pub sha256: String,
    pub size_bytes: u64,
}

fn report_source(
    reader: &impl StateReader,
    owner: &investigator::InvestigatorSessionData,
    arm: &'static str,
    execution_id: &str,
    grant_id: String,
) -> Result<(ReportSource, evaluation::AcceptedEvaluationData), LabError> {
    let (_, execution) = execution::execution(reader, execution_id)?;
    let (_, attempt) = execution::attempt(reader, &execution.current_attempt_id)?;
    let collection_id = attempt
        .collection_id
        .as_deref()
        .ok_or_else(|| conflict("matched evaluation collection is pending"))?;
    let evaluation = prospective::accepted(
        reader,
        &owner.investigator_id,
        &owner.investigation_id,
        collection_id,
    )?
    .ok_or_else(|| conflict("matched report needs an accepted prospective evaluation"))?;
    if evaluation.execution_id != execution_id {
        return Err(conflict("matched evaluation belongs to another execution"));
    }
    let grant_version = report_grant(
        reader,
        &owner.investigation_id,
        &grant_id,
        &evaluation.report,
    )?;
    Ok((
        ReportSource {
            arm,
            execution_id: evaluation.execution_id.clone(),
            collection_id: evaluation.collection_id.clone(),
            evaluation_id: evaluation.evaluation_id.clone(),
            grant_id,
            grant_version,
            sha256: evaluation.report.sha256.clone(),
            size_bytes: evaluation.report.size_bytes,
        },
        evaluation,
    ))
}

fn report_grant(
    reader: &impl StateReader,
    investigation: &str,
    id: &str,
    report: &crate::models::ArtifactIdentity,
) -> Result<u64, LabError> {
    let (entity, grant) = science::scientific_grant(reader, id)?;
    crate::disclosure::require_disclosable(reader, &grant.artifact_sha256)?;
    if grant.investigation_id != investigation
        || !grant.active
        || grant.artifact_sha256 != report.sha256
        || grant.size_bytes != report.size_bytes
        || grant.size_bytes == 0
        || grant.size_bytes > MAX_RESULT_BYTES
    {
        return Err(conflict(
            "matched report needs its exact active scoped report grant",
        ));
    }
    Ok(entity.version)
}

pub(super) fn capture(
    reader: &impl StateReader,
    owner: &investigator::InvestigatorSessionData,
    batch: &BatchData,
    [parent_grant, child_grant]: [String; 2],
) -> Result<[ReportSource; 2], LabError> {
    let (model, format) = investigator::route_identity(&owner.route)?;
    if owner.model != model
        || owner.continuation_format != format
        || batch.investigator_id != owner.investigator_id
    {
        return Err(conflict(
            "matched reports require the owning investigator and its compatible route",
        ));
    }
    let (_, issued) = execution::execution(reader, &batch.source_execution_id)?;
    if issued.scientific_owner()? != owner.investigation_id || issued.hard_conflict {
        return Err(conflict("matched report batch origin differs"));
    }
    let round = crate::development_round::Location::for_plan(reader, &owner.investigation_id, &issued.plan_sha256)?;
    let allocation: development_draw::Allocation = parse(&required(
        reader,
        &round.draw_key(),
    )?)?;
    let (parent, parent_result) = report_source(
        reader,
        owner,
        "parent",
        &allocation.comparison.parent_execution_id,
        parent_grant,
    )?;
    let (child, child_result) = report_source(
        reader,
        owner,
        "child",
        &allocation.comparison.child_execution_id,
        child_grant,
    )?;
    if parent.execution_id == child.execution_id
        || parent.collection_id == child.collection_id
        || parent.evaluation_id == child.evaluation_id
        || parent_result.data != child_result.data
        || parent_result.data_digest != child_result.data_digest
        || parent_result.prospective_draw != child_result.prospective_draw
        || parent_result.world_count != child_result.world_count
        || parent_result.valid_post_edit_scalars != child_result.valid_post_edit_scalars
    {
        return Err(conflict(
            "reports do not cover both arms on the same complete draw",
        ));
    }
    let evaluation::EvaluationSource::AcceptedModel { binding } = child_result.source else {
        return Err(conflict("matched child has no accepted model"));
    };
    let model: crate::models::AcceptedModelData = parse(&required(
        reader,
        &key("accepted_model", &binding.model_id),
    )?)?;
    require_owned_training(reader, batch, &model.execution_id, &model.collection_id)?;
    Ok([parent, child])
}

fn require_owned_training(
    reader: &impl StateReader,
    batch: &BatchData,
    training_execution: &str,
    training_collection: &str,
) -> Result<(), LabError> {
    for (index, call) in batch.calls.iter().enumerate() {
        if let ToolAction::SubmitExperiment { permit_id } = &call.action {
            let (execution_id, _) =
                crate::experiments::execution_ids(&batch.batch_id, index as u32, permit_id);
            if training_execution != execution_id {
                continue;
            }
            let id = result_id(&batch.batch_id, index as u32);
            let result: ResultData =
                parse(&required(reader, &key("investigator_tool_result", &id))?)?;
            if result.batch_id == batch.batch_id
                && result.call_index == index as u32
                && result.result_id == id
                && result.status == "completed"
                && result
                    .experiment_exposures
                    .iter()
                    .all(|e| e.execution_id == execution_id)
                && exposed_numerical_collection(&call.action, &result)? == Some(training_collection)
            {
                return Ok(());
            }
        }
    }
    Err(conflict(
        "matched child was not trained by an owned completed call in this batch",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Rows(BTreeMap<String, Entity>);
    impl StateReader for Rows {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }
    #[test]
    fn only_the_new_prepare_command_accepts_two_named_report_grants() {
        let mut envelope: Envelope = serde_json::from_value(json!({"schema_version":1,"command_id":"cmd",
            "type":"investigator.prepare_next_matched_reports","payload":{"investigator_id":"agent","batch_id":"batch",
            "prepared_turn_id":"prepared","parent_report_grant_id":"grant-parent","child_report_grant_id":"grant-child"}})).unwrap();
        assert!(super::super::request(&envelope).is_ok());
        envelope.command_type = "investigator.prepare_next".into();
        assert!(super::super::request(&envelope).is_err());
        envelope.command_type = "investigator.prepare_next_matched_reports".into();
        envelope.payload["child_report_grant_id"] = json!("grant-parent");
        assert!(super::super::request(&envelope).is_err());
        envelope.payload["child_report_grant_id"] = json!("grant-child");
        envelope.payload["predictions_grant_id"] = json!("never-implied");
        assert!(super::super::request(&envelope).is_err());
    }
    #[test]
    fn reports_follow_only_the_completed_training_owned_by_this_tool_call() {
        let batch: BatchData = serde_json::from_value(json!({"schema_version":1,"batch_id":"b","investigator_id":"i",
            "source_collection_id":"p","source_execution_id":"x","source_request_sha256":"x","source_normalized_sha256":"n",
            "source_continuation_sha256":"c","turn_index":6,"live_qualified":false,"policy":{"schema_version":4,
            "profile":prediction::PROFILE,"evidence_grant_ids":[],"executions":[],"max_result_bytes":1024},
            "calls":[{"call_id":"real","name":"submit_experiment","arguments_sha256":"a",
                "action":{"kind":"submit_experiment","permit_id":"fixed"}}]})).unwrap();
        let (exec, _) = crate::experiments::execution_ids("b", 0, "fixed");
        let id = result_id("b", 0);
        let row = created(
            "investigator_tool_result",
            &id,
            json!({"schema_version":1,"result_id":id,"batch_id":"b","call_index":0,
            "result_sha256":"r","result_bytes":2,"manifest_sha256":"m","manifest_bytes":5,"status":"completed","grants":[],
            "source_collection_id":"training-collection","exposed_evidence":["hash"],"experiment_exposures":[{
            "permit_id":"fixed","permit_version":1,"execution_id":exec,"recipient_version":1,"collection_id":"training-collection",
            "output_policy_sha256":"policy","artifact_sha256":["hash"]}]}),
        );
        let key = row.key.clone();
        let mut rows = Rows(BTreeMap::from([(key.clone(), row)]));
        assert!(require_owned_training(&rows, &batch, &exec, "training-collection").is_ok());
        assert!(
            require_owned_training(&rows, &batch, "other-training", "training-collection").is_err()
        );
        assert!(require_owned_training(&rows, &batch, &exec, "other-collection").is_err());
        rows.0.get_mut(&key).unwrap().data["status"] = json!("pending");
        assert!(require_owned_training(&rows, &batch, &exec, "training-collection").is_err());
    }
    #[test]
    fn report_grant_requires_its_exact_slot_investigation_size_and_current_disclosure() {
        let report = crate::models::ArtifactIdentity {
            sha256: "a".repeat(64),
            size_bytes: 100,
        };
        let g = created(
            "scientific_grant",
            "g",
            json!({"grant_id":"g","investigation_id":"lab","active":true,
            "artifact_sha256":report.sha256,"size_bytes":report.size_bytes}),
        );
        let key = g.key.clone();
        let mut rows = Rows(BTreeMap::from([(key.clone(), g)]));
        assert_eq!(report_grant(&rows, "lab", "g", &report).unwrap(), 1);
        assert!(report_grant(&rows, "elsewhere", "g", &report).is_err());
        for (field, value) in [
            ("active", json!(false)),
            ("artifact_sha256", json!("b".repeat(64))),
            ("size_bytes", json!(99)),
        ] {
            let mut changed = Rows(rows.0.clone());
            changed.0.get_mut(&key).unwrap().data[field] = value;
            assert!(report_grant(&changed, "lab", "g", &report).is_err());
        }
        let restricted = created(
            "provider_restricted_artifact",
            &report.sha256,
            json!({"artifact_sha256":report.sha256,
            "size_bytes":report.size_bytes,"classification":"restricted_local_output_v1"}),
        );
        rows.0.insert(restricted.key.clone(), restricted);
        assert!(report_grant(&rows, "lab", "g", &report).is_err());
    }
}
