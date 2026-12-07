//! Acceptance of a complete owned development evaluation. The fixed checker
//! establishes metric consistency; this record establishes neither improvement
//! nor permission to disclose data, execute work or spend funds.
use super::*;
use crate::{execution as ex, models, science};
use models::{ArtifactIdentity, SourceModelBinding};
pub mod prospective;

pub const PROFILE: &str = "tiny_development_metrics_acceptance_v1";
pub const CHECKER_PROFILE: &str = "tiny_local_development_metrics_v2";
pub const METRIC_PROFILE: &str = "normalizedfinite-f64-decimal-v1";
pub const METRICS: [&str; 4] = [
    "addressed_mse",
    "overall_mse",
    "post_edit_mse",
    "unrelated_mse",
];
pub const PARENT_MANIFEST_SHA: &str =
    "629875cdb2f82d8221af1dab396bc1600a05ad2204f58b05427590db2c6f5d74";
pub const PARENT_CHECKPOINT_SHA: &str =
    "92ff35cb345c4655652a1bc6062669cd8e26d76a8290578346cb7d586c034ebd";
pub const PRODUCER_LIMITATIONS: [&str; 2] = [
    "Synthetic bounded source-overwrite worlds; no general capability claim.",
    "Confirmation isolation requires coordinator-scoped workers; Python types are not a sandbox.",
];
pub const LIMITATIONS:[&str;4]=[
    "The qualified checker verifies development metric consistency against complete retained predictions and data.",
    "Normalized metric strings represent parsed finite binary64 values; original report bytes and their identity remain authoritative.",
    "Acceptance establishes no improvement, general capability, independent replication or confirmation finding.",
    "No execution, spending, artifact grant, automatic delivery or scientific belief is created.",
];
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationRequest {
    pub evaluation_id: String,
    pub collection_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvaluationSource {
    AcceptedModel {
        binding: SourceModelBinding,
    },
    UnchangedParent {
        checkpoint: ArtifactIdentity,
        manifest: ArtifactIdentity,
        tensor_digest: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcceptedEvaluationData {
    pub schema_version: u32,
    pub evaluation_id: String,
    pub acceptance_profile: String,
    pub backend: String,
    pub investigation_id: String,
    pub collection_id: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub operational_plan_sha256: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub adapter_release_sha256: String,
    pub source: EvaluationSource,
    pub model_tensor_digest: String,
    pub data: ArtifactIdentity,
    pub data_digest: String,
    pub split: String,
    pub dtype: String,
    pub report: ArtifactIdentity,
    pub predictions: ArtifactIdentity,
    pub manifest: ArtifactIdentity,
    pub local_checker: ArtifactIdentity,
    pub adapter_result: ArtifactIdentity,
    pub collection_receipt: ArtifactIdentity,
    pub checker_profile: String,
    pub metric_profile: String,
    pub metrics: BTreeMap<String, String>,
    pub world_count: u64,
    pub valid_post_edit_scalars: u64,
    pub grant_bindings: Vec<science::GrantBinding>,
    pub metrics_consistency_verified: bool,
    pub scientific_validity_established: bool,
    pub model_accepted: bool,
    pub producer_limitations: Vec<String>,
    pub limitations: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "prospective::present"
    )]
    pub prospective_draw: Option<prospective::Draw>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvaluationSourceData {
    pub evaluation_id: String,
    pub collection_id: String,
    pub report_sha256: String,
    pub predictions_sha256: String,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Bindings {
    pub collection: Entity,
    pub execution: Entity,
    pub attempt: Entity,
    pub grant_bindings: Vec<science::GrantBinding>,
    pub source_model: Option<Entity>,
    pub source_index: Option<Entity>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub bindings: Bindings,
    pub evaluation: AcceptedEvaluationData,
}

pub fn is_command(kind: &str) -> bool {
    kind == "evaluation.accept_tiny"
}
pub fn request(command: &Envelope) -> Result<EvaluationRequest, LabError> {
    if !is_command(&command.command_type) {
        return Err(invalid("unsupported evaluation command"));
    }
    let p: EvaluationRequest = payload(&command.payload)?;
    validate_id(&p.evaluation_id)?;
    validate_id(&p.collection_id)?;
    Ok(p)
}
pub fn validate(command: &Envelope) -> Result<(), LabError> {
    request(command).map(|_| ())
}
pub fn source_key(collection_id: &str) -> String {
    key(
        "evaluation_source",
        &format!(
            "{:x}",
            Sha256::digest(format!("tiny-evaluation-source-v1\0{collection_id}").as_bytes())
        ),
    )
}
pub(crate) fn check_input_grants(
    reader: &impl StateReader,
    investigation_id: &str,
    instrument_sha256: &str,
    bindings: &[science::GrantBinding],
) -> Result<(), LabError> {
    for bound in bindings {
        if let Some((entity, grant)) = crate::tiny_input_grant::get(reader, &bound.grant_id)? {
            if !grant.active || entity.version != bound.version
                || grant.input.artifact_sha256 != bound.artifact_sha256
                || grant.instrument_sha256 != instrument_sha256
                || grant.investigation_id != investigation_id
                || read(reader, &key("scientific_grant", &bound.grant_id))?.is_some()
            {
                return Err(conflict("evaluation private input grant revoked or changed"));
            }
            continue;
        }
        let (entity, grant) = science::scientific_grant(reader, &bound.grant_id)?;
        if !grant.active
            || entity.version != bound.version
            || grant.artifact_sha256 != bound.artifact_sha256
            || grant.investigation_id != investigation_id
        {
            return Err(conflict("evaluation input grant revoked or changed"));
        }
    }
    Ok(())
}

pub fn capture(command: &Envelope, reader: &impl StateReader) -> Result<Bindings, LabError> {
    let p = request(command)?;
    for (k, v) in &command.preconditions {
        if read(reader, k)?.map_or(0, |e| e.version) != *v {
            return Err(conflict("evaluation entity version changed"));
        }
    }
    for k in [
        key("accepted_evaluation", &p.evaluation_id),
        source_key(&p.collection_id),
    ] {
        require_precondition(command, &k)?;
        absent(reader, &k)?;
    }
    let (collection, c) = ex::owned_collection(reader, &p.collection_id)?;
    let (execution, e) = ex::execution(reader, &c.binding.execution_id)?;
    let investigation_id = e.scientific_owner()?;
    let (attempt, a) = ex::attempt(reader, &c.binding.attempt_id)?;
    for entity in [&collection, &execution, &attempt] {
        require_precondition(command, &entity.key)?;
    }
    if collection.version != 1
        || c.binding.outcome != ex::LocalOutcome::Completed
        || a.status != ex::AttemptStatus::Completed
        || a.collection_id.as_deref() != Some(p.collection_id.as_str())
        || a.execution_id != e.execution_id
        || e.current_attempt_id != a.attempt_id
        || e.hard_conflict
        || e.ledger.needs_reconciliation()
        || e.resource_class != ex::ResourceClass::Cpu
        || c.binding.specification_sha256 != e.specification_sha256
        || c.binding.instrument_sha256 != e.instrument_sha256
        || c.binding.request_sha256 != e.request_sha256
        || Some(c.binding.worker_id.as_str()) != a.worker_id.as_deref()
        || Some(c.binding.consumption_command_id.as_str()) != a.consumption_command_id.as_deref()
    {
        return Err(conflict(
            "evaluation requires exact completed nonconflicting current collection",
        ));
    }
    for bound in &e.grant_bindings {
        require_precondition(command, &execution::execution_grant_key(reader, &bound.grant_id)?)?;
    }
    check_input_grants(reader, investigation_id, &e.instrument_sha256, &e.grant_bindings)?;
    let (source_model, source_index) = if let Some(source) = &e.source_model {
        models::check_source_binding(reader, source)?;
        let m = required(reader, &key("accepted_model", &source.model_id))?;
        let s = required(reader, &source.source_key)?;
        require_precondition(command, &m.key)?;
        require_precondition(command, &s.key)?;
        (Some(m), Some(s))
    } else {
        (None, None)
    };
    Ok(Bindings {
        collection,
        execution,
        attempt,
        grant_bindings: e.grant_bindings,
        source_model,
        source_index,
    })
}
pub fn metric_string(value: f64) -> Result<String, LabError> {
    if !value.is_finite() || value < 0.0 {
        return Err(invalid(
            "evaluation metric is not finite nonnegative binary64",
        ));
    }
    Ok(serde_json::Number::from_f64(value)
        .ok_or_else(|| invalid("nonfinite metric"))?
        .to_string())
}
fn object(reference: &ArtifactIdentity) -> Result<(), LabError> {
    validate_digest(&reference.sha256)?;
    if reference.size_bytes == 0 || reference.size_bytes > tiny::MAX_ARTIFACT_BYTES {
        return Err(invalid("evaluation artifact bound"));
    }
    Ok(())
}
pub fn validate_accepted(data: &AcceptedEvaluationData) -> Result<(), LabError> {
    for id in [
        &data.evaluation_id,
        &data.investigation_id,
        &data.collection_id,
        &data.execution_id,
        &data.attempt_id,
    ] {
        validate_id(id)?;
    }
    match (&data.prospective_draw, data.schema_version) {
        (None, 1)
            if data.acceptance_profile == PROFILE
                && data.checker_profile == CHECKER_PROFILE
                && data.limitations == LIMITATIONS => {}
        (Some(draw), 2)
            if data.acceptance_profile == prospective::PROFILE
                && data.checker_profile == prospective::CHECKER
                && data
                    .limitations
                    .iter()
                    .map(String::as_str)
                    .eq(LIMITATIONS.into_iter().chain([prospective::LIMITATION]))
                && (4096..=8192).contains(&data.valid_post_edit_scalars)
                && data.valid_post_edit_scalars % 16 == 0 =>
        {
            draw.validate()?;
            prospective::validate_data_identity(&data.data_digest)?;
        }
        _ => return Err(invalid("accepted evaluation provenance profile differs")),
    }
    if data.backend != tiny::BACKEND
        || data.split != "dev"
        || data.dtype != "float64"
        || data.metric_profile != METRIC_PROFILE
        || !data.metrics_consistency_verified
        || data.scientific_validity_established
        || data.model_accepted
        || data.world_count != 256
        || data.valid_post_edit_scalars == 0
        || data.valid_post_edit_scalars > 8192
        || data
            .metrics
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            != METRICS.into_iter().collect()
        || data.producer_limitations != PRODUCER_LIMITATIONS
    {
        return Err(invalid(
            "accepted evaluation exceeds fixed development profile",
        ));
    }
    for value in data.metrics.values() {
        let f = value
            .parse::<f64>()
            .map_err(|_| invalid("invalid metric decimal"))?;
        if metric_string(f)? != *value {
            return Err(invalid("metric decimal is not normalized binary64"));
        }
    }
    for reference in [
        &data.data,
        &data.report,
        &data.predictions,
        &data.manifest,
        &data.local_checker,
        &data.adapter_result,
        &data.collection_receipt,
    ] {
        object(reference)?;
    }
    for hash in [
        &data.operational_plan_sha256,
        &data.specification_sha256,
        &data.instrument_sha256,
        &data.request_sha256,
        &data.adapter_release_sha256,
        &data.model_tensor_digest,
        &data.data_digest,
    ] {
        validate_digest(hash)?;
    }
    match &data.source {
        EvaluationSource::AcceptedModel { binding } => {
            models::validate_source_binding(binding)?;
            if binding.tensor_digest != data.model_tensor_digest {
                return Err(invalid("evaluation accepted source tensor differs"));
            }
        }
        EvaluationSource::UnchangedParent {
            checkpoint,
            manifest,
            tensor_digest,
        } => {
            object(checkpoint)?;
            object(manifest)?;
            validate_digest(tensor_digest)?;
            if checkpoint.sha256 != PARENT_CHECKPOINT_SHA
                || manifest.sha256 != PARENT_MANIFEST_SHA
                || tensor_digest != &data.model_tensor_digest
            {
                return Err(invalid("evaluation external root differs"));
            }
        }
    }
    if data.grant_bindings.len() > science::MAX_GRANTS {
        return Err(invalid("evaluation grant bound"));
    }
    let mut ids = BTreeSet::new();
    for bound in &data.grant_bindings {
        validate_id(&bound.grant_id)?;
        validate_digest(&bound.artifact_sha256)?;
        if bound.version == 0 || !ids.insert(&bound.grant_id) {
            return Err(invalid("evaluation grant identity differs"));
        }
    }
    Ok(())
}
pub fn decide(
    command: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    validate_envelope(command)?;
    let p = request(command)?;
    let bindings = capture(command, reader)?;
    if bindings != evidence.bindings {
        return Err(conflict("evaluation snapshot changed during verification"));
    }
    let e: ex::ExecutionData = parse_stored(&bindings.execution.data)?;
    let c: ex::LocalCollectionData = parse_stored(&bindings.collection.data)?;
    let d = &evidence.evaluation;
    validate_accepted(d)?;
    if d.evaluation_id != p.evaluation_id
        || d.collection_id != p.collection_id
        || d.execution_id != e.execution_id
        || d.attempt_id != c.binding.attempt_id
        || d.investigation_id != e.scientific_owner()?
        || d.operational_plan_sha256 != e.plan_sha256
        || d.specification_sha256 != e.specification_sha256
        || d.instrument_sha256 != e.instrument_sha256
        || d.request_sha256 != e.request_sha256
        || d.collection_receipt.sha256 != c.binding.receipt_sha256
        || d.grant_bindings != e.grant_bindings
    {
        return Err(conflict("verified evaluation attribution differs"));
    }
    match (&d.source, &e.source_model) {
        (EvaluationSource::AcceptedModel { binding }, Some(source)) if binding == source => {}
        (EvaluationSource::UnchangedParent { .. }, None) => {}
        _ => return Err(conflict("evaluation model source differs from execution")),
    }
    for (slot, reference) in [
        ("evaluation", &d.report),
        ("predictions", &d.predictions),
        ("manifest", &d.manifest),
        ("local_checker", &d.local_checker),
        ("adapter_result", &d.adapter_result),
    ] {
        if !c.binding.outputs.iter().any(|o| {
            o.slot == slot
                && o.artifact_sha256 == reference.sha256
                && o.size_bytes == reference.size_bytes
        }) {
            return Err(conflict("evaluation output not in exact collection"));
        }
    }
    let source = EvaluationSourceData {
        evaluation_id: p.evaluation_id.clone(),
        collection_id: p.collection_id.clone(),
        report_sha256: d.report.sha256.clone(),
        predictions_sha256: d.predictions.sha256.clone(),
    };
    let source_id = source_key(&p.collection_id);
    Ok(Transition {
        writes: vec![
            created("accepted_evaluation", &p.evaluation_id, to_value(d)?),
            Entity {
                key: source_id,
                version: 1,
                kind: "evaluation_source".into(),
                data: to_value(source)?,
            },
        ],
        outcome: json!({"evaluation_id":p.evaluation_id,"collection_id":p.collection_id,"accepted":true,"metrics_consistency_verified":true,"scientific_validity_established":false,"dispatch_authorized":false}),
    })
}
