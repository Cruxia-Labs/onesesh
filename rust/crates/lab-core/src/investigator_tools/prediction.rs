//! A single scoped forecast from a verified provider call, before either named execution exists.
use super::*;

pub const PROFILE: &str = "lab_prediction_tools_v1";
pub const PLAN_PROFILE: &str = "tiny_development_comparison_plan_v1";
/// For this opt-in plan the intervention digest is the exact full numerical training request.
pub const DRAW_PLAN_PROFILE: &str = "tiny_development_full_request_comparison_plan_v2";
pub const REGISTERED_PLAN_PROFILE: &str = "tiny_registered_parent_comparison_plan_v3";
pub const REGISTERED_COMPARATOR: &str = "child_vs_registered_update_zero_parent";

pub fn is_draw_profile(profile: &str) -> bool {
    matches!(profile, DRAW_PLAN_PROFILE | REGISTERED_PLAN_PROFILE)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    Dense,
    Residual,
}

impl Condition {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dense => "dense",
            Self::Residual => "residual",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegisteredComparison {
    pub condition: Condition,
    pub parent_model_id: String,
    pub training_release_sha256: String,
    pub evaluation_release_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Lower,
    Unchanged,
    Higher,
    Inconclusive,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub plan_grant_id: String,
    pub direction: Direction,
}

pub fn offered(policy: &ToolPolicy, args: &Value) -> Option<Call> {
    let call: Call = serde_json::from_value(args.clone()).ok()?;
    (policy.schema_version == 4
        && policy.profile == PROFILE
        && policy.evidence_grant_ids.contains(&call.plan_grant_id))
    .then_some(call)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub profile: String,
    pub parent_checkpoint_sha256: String,
    pub intervention_sha256: String,
    pub parent_execution_id: String,
    pub child_execution_id: String,
    pub metric: String,
    pub comparator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_comparison: Option<RegisteredComparison>,
}

impl Plan {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, LabError> {
        let value = decode_record_json(raw)?;
        let plan: Self = serde_json::from_value(value)
            .map_err(|_| invalid("invalid prediction comparison plan"))?;
        validate_digest(&plan.parent_checkpoint_sha256)?;
        validate_digest(&plan.intervention_sha256)?;
        validate_id(&plan.parent_execution_id)?;
        validate_id(&plan.child_execution_id)?;
        if canonical_record_bytes(&to_value(&plan)?)? != raw
            || plan.metric != "post_edit_mse"
            || plan.parent_execution_id == plan.child_execution_id
        {
            return Err(invalid("unsupported prediction comparison plan"));
        }
        match (plan.profile.as_str(), plan.comparator.as_str(), &plan.registered_comparison) {
            (PLAN_PROFILE | DRAW_PLAN_PROFILE, "child_vs_unchanged_parent", None) => {}
            (REGISTERED_PLAN_PROFILE, REGISTERED_COMPARATOR, Some(registered)) => {
                validate_id(&registered.parent_model_id)?;
                if !matches!((registered.training_release_sha256.as_str(), registered.evaluation_release_sha256.as_str()),
                    (activation::MIXED_TRAIN, activation::MIXED_DRAW) | (activation::POLICY_TRAIN, activation::POLICY_DRAW)) {
                    return Err(invalid("comparison requires a qualified Tiny training and evaluation release pair"));
                }
            }
            _ => return Err(invalid("unsupported comparison profile, condition or comparator")),
        }
        Ok(plan)
    }
}

pub(super) fn capture(
    command: &Envelope,
    reader: &impl StateReader,
    captured: &mut Captured,
    batch: &BatchData,
    owner: &investigator::InvestigatorSessionData,
    call: &Call,
) -> Result<(), LabError> {
    if batch.policy.schema_version != 4
        || !batch
            .policy
            .evidence_grant_ids
            .contains(&call.plan_grant_id)
        || batch
            .calls
            .iter()
            .filter(|c| c.name == "record_prediction")
            .count()
            != 1
    {
        return Err(conflict("prediction needs one unambiguous advertised call"));
    }
    let (investigation_entity, inv) = investigation(reader, &owner.investigation_id)?;
    let (source, execution) = execution::execution(reader, &batch.source_execution_id)?;
    let location = crate::development_round::Location::for_plan(reader, &owner.investigation_id, &execution.plan_sha256)?;
    require_precondition(command, &location.prediction_key())?;
    absent(reader, &location.prediction_key())?;
    let (collection_entity, collection) =
        provider::collection(reader, &batch.source_collection_id)?;
    let (grant_entity, grant) = science::scientific_grant(reader, &call.plan_grant_id)?;
    if execution.scientific_owner()? != owner.investigation_id
        || execution.hard_conflict
        || execution.first_collection_id.as_deref() != Some(&batch.source_collection_id)
        || collection.binding.investigator_id != owner.investigator_id
        || collection.binding.execution_id != execution.execution_id
        || collection.binding.outcome != provider::ProviderOutcome::Completed
        || collection.binding.request_sha256 != batch.source_request_sha256
        || inv.accepted_plan_sha256.as_ref() != Some(&execution.plan_sha256)
        || grant.artifact_sha256 != execution.plan_sha256
        || !grant.active
        || grant.investigation_id != owner.investigation_id
        || grant.size_bytes > 4096
        || !execution.grant_bindings.contains(&science::GrantBinding {
            grant_id: call.plan_grant_id.clone(),
            version: grant_entity.version,
            artifact_sha256: grant.artifact_sha256.clone(),
        })
    {
        return Err(conflict(
            "prediction plan, grant or owned provider collection changed",
        ));
    }
    for fact in [
        investigation_entity,
        source,
        collection_entity,
        grant_entity,
    ] {
        require_precondition(command, &fact.key)?;
        take(captured, fact);
    }
    Ok(())
}

pub(super) fn record(
    command: &Envelope,
    reader: &impl StateReader,
    current: &Captured,
    owner: &investigator::InvestigatorSessionData,
    index: u32,
    plan: &Plan,
) -> Result<Entity, LabError> {
    let batch: BatchData = parse(current.get("investigator_tool_batch")?)?;
    let call = &batch.calls[index as usize];
    let ToolAction::RecordPrediction { prediction } = &call.action else {
        return Err(conflict(
            "prediction requires a verified provider tool call",
        ));
    };
    let source: execution::ExecutionData = parse(current.get("execution")?)?;
    let collection: provider::CollectionData = parse(current.get("provider_collection")?)?;
    let digest = format!(
        "{:x}",
        Sha256::digest(canonical_record_bytes(&to_value(plan)?)?)
    );
    if digest != source.plan_sha256 {
        return Err(conflict(
            "verified comparison differs from accepted provider plan",
        ));
    }
    if let Some(registered) = &plan.registered_comparison {
        development_draw::check_prediction_parent(reader, &owner.investigation_id, plan, registered)?;
    }
    let location = crate::development_round::Location::for_plan(reader, &owner.investigation_id, &digest)?;
    for id in [&plan.parent_execution_id, &plan.child_execution_id] {
        let target = key("execution", id);
        require_precondition(command, &target)?;
        absent(reader, &target)?;
        if location.plan_sha256.is_some() {
            absent(reader, &key("development_draw_target", id))?;
        }
    }
    Ok(created(
        location.prediction_kind(),
        &location.id,
        json!({
            "schema_version":1, "investigation_id":owner.investigation_id,
            "prediction_command_id":command.command_id,
            "human_session_id":owner.human_session_id, "investigator_id":owner.investigator_id,
            "context_id":owner.context_id, "context_manifest_sha256":owner.context_manifest_sha256,
            "plan_sha256":digest, "comparison":plan, "direction":prediction.direction,
            "plan_grant_id":prediction.plan_grant_id, "route":owner.route,"model":owner.model,
            "source_collection_id":batch.source_collection_id,"source_execution_id":batch.source_execution_id,
            "source_attempt_id":collection.binding.attempt_id, "source_request_sha256":batch.source_request_sha256,
            "source_receipt_sha256":collection.binding.receipt_sha256,
            "start_sequence":collection.binding.consumption_sequence,
            "source_normalized_sha256":batch.source_normalized_sha256,
            "transport_profile":collection.binding.transport_profile,"batch_id":batch.batch_id,
            "call_index":index,"call_id":call.call_id,"arguments_sha256":call.arguments_sha256,
            "result_id":result_id(&batch.batch_id,index), "recorded_before_named_submissions":true,
            "draw_allocated":false, "prior_exposure_audited":false
        }),
    ))
}
 
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draw_plan_v3_serialization_and_frozen_v2_identity() {
        let legacy = br#"{"child_execution_id":"first-hosted-tiny-child-dev","comparator":"child_vs_unchanged_parent","intervention_sha256":"bd8bbd24ec9812ad5f0e011323cb35f06f75ddd62d5cab5131d66327b2b5cc6e","metric":"post_edit_mse","parent_checkpoint_sha256":"62cd03c1f17753af514cb639531a9116f966d31f279244343b57a479e8e36f02","parent_execution_id":"first-hosted-tiny-parent-dev","profile":"tiny_development_full_request_comparison_plan_v2"}"#;
        let plan = Plan::from_bytes(legacy).unwrap();
        assert_eq!(canonical_record_bytes(&to_value(&plan).unwrap()).unwrap(), legacy);
        assert_eq!(format!("{:x}", Sha256::digest(legacy)),
            "90bb74946ee476d46f4cfe70cf8ad382af6d023a1c2ccf74e105e4601927408a");
        let mut document = to_value(&plan).unwrap();
        let parse = |v: &Value| Plan::from_bytes(&canonical_record_bytes(v).unwrap());
        document["registered_comparison"] = json!({
            "condition":"dense","parent_model_id":"dense-at-zero",
            "training_release_sha256":activation::POLICY_TRAIN,"evaluation_release_sha256":activation::POLICY_DRAW
        });
        assert!(parse(&document).is_err(), "a legacy plan cannot attach a condition");
        document["profile"] = json!(REGISTERED_PLAN_PROFILE);
        assert!(parse(&document).is_err(), "a registered comparator must be explicit");
        document["comparator"] = json!(REGISTERED_COMPARATOR);
        for condition in ["residual", "dense"] {
            document["registered_comparison"]["condition"] = json!(condition);
            let result = parse(&document).unwrap();
            assert_eq!(to_value(&result).unwrap(), document);
        }
        for (field, value) in [("condition", "other"), ("parent_model_id", ""),
                               ("training_release_sha256", activation::MIXED_TRAIN),
                               ("evaluation_release_sha256", activation::MIXED_DRAW)] {
            let mut wrong = document.clone();
            wrong["registered_comparison"][field] = json!(value);
            assert!(parse(&wrong).is_err(), "{field}");
        }
        document["registered_comparison"] = Value::Null;
        assert!(parse(&document).is_err());
    }
}
