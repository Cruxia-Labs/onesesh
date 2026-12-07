//! Owned read-tool results and private prepared investigator turns.
pub mod director;
pub mod prediction;
pub mod study;
pub mod prospective;
pub mod matched_reports;
use super::*;
use crate::{context, execution, investigator, provider, science};

pub const PROFILE: &str = "lab_read_tools_v1";
pub const SCIENTIFIC_PROFILE: &str = "lab_scientific_tools_v1";
pub const MAX_RECORD_SCOPES: usize = 16;
pub const MAX_RECORD_EXPOSURES: usize = 64;
pub const MAX_RESULT_BYTES: u64 = 1024 * 1024;
/// Leave two of the execution scope's 64 grant slots for the next exact
/// specification and instrument. The request itself uses private ownership.
pub const MAX_CARRIED_GRANTS: usize = 62;

pub fn validate_carried_grants(grants: &[science::GrantBinding]) -> Result<(), LabError> {
    if grants.len() > MAX_CARRIED_GRANTS {
        return Err(invalid(
            "carried evidence exceeds next execution grant capacity",
        ));
    }
    let mut ids = BTreeSet::new();
    for grant in grants {
        validate_id(&grant.grant_id)?;
        validate_digest(&grant.artifact_sha256)?;
        if grant.version == 0 || grant.version > i64::MAX as u64 || !ids.insert(&grant.grant_id) {
            return Err(invalid("carried evidence requires unique versioned grants"));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    pub schema_version: u32,
    pub profile: String,
    pub evidence_grant_ids: Vec<String>,
    pub executions: Vec<ExecutionReadScope>,
    pub max_result_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub experiment_permit_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_ids: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReadScope {
    pub execution_id: String,
    pub grant_ids: Vec<String>,
}
impl ToolPolicy {
    pub fn validate(&self) -> Result<(), LabError> {
        validate_policy(self)
    }
}
pub fn validate_policy(policy: &ToolPolicy) -> Result<(), LabError> {
    if !(director::selected(policy) || study::validate_policy(policy) || (policy.schema_version == 1
        && policy.profile == PROFILE
        && policy.experiment_permit_ids.is_empty()
        && policy.record_ids.is_empty())
        || (policy.schema_version == 2
            && policy.profile == "lab_owned_experiments_v1"
            && policy.record_ids.is_empty())
        || (policy.schema_version == 3 && policy.profile == SCIENTIFIC_PROFILE)
        || (policy.schema_version == 4 && policy.profile == prediction::PROFILE
            && !policy.evidence_grant_ids.is_empty()))
        || !(1..=MAX_RESULT_BYTES).contains(&policy.max_result_bytes)
        || policy.evidence_grant_ids.len() > 32
        || policy.executions.len() > 16
    {
        return Err(invalid("invalid bounded investigator tool policy"));
    }
    fn unique(ids: &[String], maximum: usize) -> Result<(), LabError> {
        let mut seen = BTreeSet::new();
        if ids.len() > maximum {
            return Err(invalid("tool scope identity bound exceeded"));
        }
        for id in ids {
            validate_id(id)?;
            if !seen.insert(id) {
                return Err(invalid("duplicate tool scope identity"));
            }
        }
        Ok(())
    }
    unique(&policy.evidence_grant_ids, 32)?;
    unique(&policy.record_ids, MAX_RECORD_SCOPES)?;
    unique(
        &policy.experiment_permit_ids,
        crate::experiments::MAX_PERMITS,
    )?;
    let mut executions = BTreeSet::new();
    for entry in &policy.executions {
        validate_id(&entry.execution_id)?;
        if !executions.insert(&entry.execution_id) {
            return Err(invalid("duplicate scoped execution"));
        }
        unique(&entry.grant_ids, 32)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub call_id: String,
    pub name: String,
    pub arguments_sha256: String,
    pub action: ToolAction,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToolAction {
    ProposeMessageTopic { observation: director::Observation },
    SubmitStudyForecast,
    RecordStudyNotebook,
    RecordPrediction { prediction: prediction::Call },
    Evidence {
        grant_id: String,
    },
    Experiment {
        execution_id: String,
        attempt_id: String,
        collection_id: String,
    },
    SubmitExperiment {
        permit_id: String,
    },
    ScientificRecord {
        record_id: String,
    },
    Refused,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BatchData {
    pub schema_version: u32,
    pub batch_id: String,
    pub investigator_id: String,
    pub source_collection_id: String,
    pub source_execution_id: String,
    pub source_request_sha256: String,
    pub source_normalized_sha256: String,
    pub source_continuation_sha256: String,
    pub turn_index: u32,
    pub policy: ToolPolicy,
    pub calls: Vec<ToolCall>,
    pub live_qualified: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResultData {
    pub schema_version: u32,
    pub result_id: String,
    pub batch_id: String,
    pub call_index: u32,
    pub result_sha256: String,
    pub result_bytes: u64,
    pub manifest_sha256: String,
    pub manifest_bytes: u64,
    pub status: String,
    pub grants: Vec<science::GrantBinding>,
    pub source_collection_id: Option<String>,
    pub exposed_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub experiment_exposures: Vec<crate::experiments::ExperimentExposure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_refusal: Option<crate::experiments::SubmissionRefusal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_exposures: Vec<RecordExposure>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedTurnData {
    pub schema_version: u32,
    pub prepared_turn_id: String,
    pub investigator_id: String,
    pub investigation_id: String,
    pub batch_id: String,
    pub source_collection_id: String,
    pub turn_index: u32,
    pub request_sha256: String,
    pub request_bytes: u64,
    pub manifest_sha256: String,
    pub manifest_bytes: u64,
    pub grants: Vec<science::GrantBinding>,
    pub live_qualified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub experiment_exposures: Vec<crate::experiments::ExperimentExposure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub future_policy: Option<FutureToolPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_exposures: Vec<RecordExposure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prospective_collection_ids: Vec<String>,
}
/// An immutable capability catalog for one future request. These grants are
/// capability metadata, not a claim that their bodies were delivered.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FutureToolPolicy {
    pub tool_policy: ToolPolicy,
    pub experiment_permits: Vec<crate::experiments::PermitBinding>,
    pub grants: Vec<science::GrantBinding>,
    pub plan_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_scopes: Vec<RecordScopeBinding>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecordScopeBinding {
    pub record_id: String,
    pub record_version: u64,
    pub document_sha256: String,
    pub document_bytes: u64,
    pub grants: Vec<science::GrantBinding>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct ReviewExposure {
    pub review_id: String,
    pub version: u64,
}
/// Immutable as-of retrieval evidence, not a claim that reviews remain current.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct RecordExposure {
    pub record_id: String,
    pub record_version: u64,
    pub document_sha256: String,
    pub document_bytes: u64,
    pub review_state_version: u64,
    pub open_reviews: Vec<ReviewExposure>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct RecordRead {
    pub record: Entity,
    pub review_state: Entity,
    pub open_reviews: Vec<Entity>,
    pub exposure: RecordExposure,
    pub source_entities: Vec<Entity>,
    pub security: BTreeMap<String, Option<Entity>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrivateRequestData {
    pub prepared_turn_id: String,
    pub investigator_id: String,
    pub investigation_id: String,
    pub request_sha256: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    pub investigator_id: String,
    pub source_collection_id: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolve {
    pub batch_id: String,
    pub call_index: u32,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepare {
    pub investigator_id: String,
    pub batch_id: String,
    pub prepared_turn_id: String,
    #[serde(skip)]
    pub tool_policy: Option<ToolPolicy>,
    #[serde(skip)]
    pub report_grants: Option<[String; 2]>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparePolicy {
    pub investigator_id: String,
    pub batch_id: String,
    pub prepared_turn_id: String,
    pub tool_policy: ToolPolicy,
}
#[derive(Clone, Debug)]
pub enum Command {
    Open(Open),
    Resolve(Resolve),
    Prepare(Prepare),
    RecoverOutputLimit(RecoverOutputLimit),
    PrepareOwnerFollowup(PrepareOwnerFollowup),
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareOwnerFollowup {
    pub investigator_id: String,
    pub source_collection_id: String,
    pub prepared_turn_id: String,
    pub message_id: String,
    pub tool_policy: ToolPolicy,
    /// Optional full UTF-8 evidence artifact, bound to this investigation and version.
    pub evidence_grant: Option<science::GrantBinding>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverOutputLimit {
    pub investigator_id: String,
    pub source_collection_id: String,
    pub prepared_turn_id: String,
    pub enrollment_sha256: String,
    pub max_output_tokens: u32,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Captured {
    pub study_source_heads: BTreeMap<String,String>,
    pub start_policy: Option<crate::operating_policy::Consumption>,
    /// Internal checked assessment. This grants no provider-visible input bytes.
    pub prospective_evaluation: Option<crate::evaluation::AcceptedEvaluationData>,
    pub entities: Vec<Entity>,
    pub submission_refusal: Option<crate::experiments::SubmissionRefusal>,
    pub source_policy: Option<ToolPolicy>,
    pub future_policy: Option<FutureToolPolicy>,
    /// Includes numerical capability grants: never copy this list to carried
    /// provider exposure or infer permission to read their bodies.
    pub policy_entities: Vec<Entity>,
    pub record_read: Option<RecordRead>,
    /// Numerical sources whose already exposed bytes continue into this request.
    pub prospective_collection_ids: Vec<String>,
    pub matched_reports: Vec<matched_reports::ReportSource>,
}
impl Captured {
    pub fn get(&self, kind: &str) -> Result<&Entity, LabError> {
        self.entities
            .iter()
            .find(|e| e.kind == kind)
            .ok_or_else(|| corrupt("tool capture missing entity"))
    }
}
#[derive(Clone, Debug)]
pub enum Evidence {
    Open {
        captured: Captured,
        batch: BatchData,
    },
    Resolve {
        captured: Captured,
        result: ResultData,
        prediction_plan: Option<prediction::Plan>,
    },
    Prepare {
        captured: Captured,
        prepared: PreparedTurnData,
    },
}
pub const PREPARE_PERMIT_OFFER: &str = "investigator.prepare_prediction_permit_offer";

pub fn is_command(kind: &str) -> bool {
    matches!(
        kind,
        "investigator.tools_open"
            | "investigator.tool_resolve"
            | "investigator.prepare_next"
            | study::REVISION
            | PREPARE_PERMIT_OFFER
            | "investigator.prepare_next_policy"
            | "investigator.prepare_next_matched_reports"
            | "investigator.recover_output_limit"
            | "investigator.prepare_owner_followup"
    )
}
pub fn request(command: &Envelope) -> Result<Command, LabError> {
    match command.command_type.as_str() {
        study::REVISION => {
            let p=study::revision(command)?;
            Ok(Command::Prepare(Prepare{investigator_id:p.investigator_id,batch_id:p.batch_id,prepared_turn_id:p.prepared_turn_id,tool_policy:None,report_grants:None}))
        }
        "investigator.prepare_next_matched_reports" => matched_reports::request(command),
        "investigator.prepare_owner_followup" => {
            let p: PrepareOwnerFollowup = payload(&command.payload)?;
            for id in [&p.investigator_id, &p.source_collection_id, &p.prepared_turn_id, &p.message_id] {
                validate_id(id)?;
            }
            p.tool_policy.validate()?;
            if let Some(grant) = &p.evidence_grant {
                validate_carried_grants(std::slice::from_ref(grant))?;
            }
            Ok(Command::PrepareOwnerFollowup(p))
        }
        "investigator.recover_output_limit" => {
            let p: RecoverOutputLimit = payload(&command.payload)?;
            validate_id(&p.investigator_id)?;
            validate_id(&p.source_collection_id)?;
            validate_id(&p.prepared_turn_id)?;
            validate_digest(&p.enrollment_sha256)?;
            if !(1..=65536).contains(&p.max_output_tokens) {
                return Err(invalid("invalid recovery output token bound"));
            }
            Ok(Command::RecoverOutputLimit(p))
        }
        "investigator.tools_open" => {
            let p: Open = payload(&command.payload)?;
            validate_id(&p.investigator_id)?;
            validate_id(&p.source_collection_id)?;
            Ok(Command::Open(p))
        }
        "investigator.tool_resolve" => {
            let p: Resolve = payload(&command.payload)?;
            validate_id(&p.batch_id)?;
            if p.call_index >= 128 {
                return Err(invalid("tool index exceeds bound"));
            }
            Ok(Command::Resolve(p))
        }
        "investigator.prepare_next" => {
            let p: Prepare = payload(&command.payload)?;
            validate_id(&p.investigator_id)?;
            validate_id(&p.batch_id)?;
            validate_id(&p.prepared_turn_id)?;
            Ok(Command::Prepare(p))
        }
        "investigator.prepare_next_policy" | PREPARE_PERMIT_OFFER => {
            let p: PreparePolicy = payload(&command.payload)?;
            validate_id(&p.investigator_id)?;
            validate_id(&p.batch_id)?;
            validate_id(&p.prepared_turn_id)?;
            p.tool_policy.validate()?;
            Ok(Command::Prepare(Prepare {
                investigator_id: p.investigator_id,
                batch_id: p.batch_id,
                prepared_turn_id: p.prepared_turn_id,
                tool_policy: Some(p.tool_policy),
                report_grants: None,
            }))
        }
        _ => Err(invalid("unsupported investigator tool command")),
    }
}
pub fn validate(command: &Envelope) -> Result<(), LabError> {
    request(command).map(|_| ())
}
pub fn batch_id(collection_id: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("batch-{:x}", Sha256::digest(collection_id.as_bytes()))
}
pub fn result_id(batch_id: &str, index: u32) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "result-{:x}",
        Sha256::digest(format!("{batch_id}:{index}").as_bytes())
    )
}
fn parse<T: DeserializeOwned>(entity: &Entity) -> Result<T, LabError> {
    serde_json::from_value(entity.data.clone())
        .map_err(|_| corrupt("invalid retained investigator tool record"))
}
pub fn batch(reader: &impl StateReader, id: &str) -> Result<(Entity, BatchData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("investigator_tool_batch", id))?;
    let data: BatchData = parse(&entity)?;
    data.policy.validate()?;
    if data.schema_version != 1
        || data.batch_id != id
        || entity.version != 1
        || data.live_qualified
        || data.calls.is_empty()
        || data.calls.len() > 128
    {
        return Err(corrupt("invalid owned tool batch"));
    }
    Ok((entity, data))
}
/// Capture the immutable inputs for an explicit output-limit recovery. The
/// store must verify the retained normalized response before composing bytes.
pub fn capture_output_limit_source(
    command: &Envelope,
    reader: &impl StateReader,
    investigator_id: &str,
    collection_id: &str,
) -> Result<(Entity, PreparedTurnData, provider::CollectionData), LabError> {
    let (owner_entity, owner) = investigator::session(reader, investigator_id)?;
    let (collection_entity, collection) = provider::collection(reader, collection_id)?;
    let binding = &collection.binding;
    let (execution_entity, execution) = crate::execution::execution(reader, &binding.execution_id)?;
    let (attempt_entity, attempt) = crate::execution::attempt(reader, &binding.attempt_id)?;
    let (context_entity, context) = investigator::retained_context(reader, &owner.context_id)?;
    investigator::session_context(&owner, &context_entity, &context)?;
    for entity in [&owner_entity, &collection_entity, &execution_entity, &attempt_entity, &context_entity] {
        require_precondition(command, &entity.key)?;
        if command.preconditions.get(&entity.key) != Some(&entity.version) {
            return Err(conflict("output-limit source version changed"));
        }
    }
    if owner.response_state != Some(investigator::ProviderResponseState::Blocked)
        || owner.pending_request.is_some()
        || owner.prepared_turn_id.is_some()
        || owner.active_tool_batch_id.is_some()
        || owner.last_provider_collection_id.as_deref() != Some(collection_id)
        || binding.outcome != provider::ProviderOutcome::Incomplete
        || binding.transport_profile != provider::LIVE_TRANSPORT_PROFILE
        || binding.route != "anthropic_direct"
        || binding.route != owner.route
        || binding.model != owner.model
        || binding.investigator_id != investigator_id
        || binding.request_sha256 != owner.request_sha256
        || binding.observed_tool_call_count != 0
        || execution.scientific_owner()? != owner.investigation_id
        || execution.hard_conflict
        || execution.first_collection_id.as_deref() != Some(collection_id)
        || execution.current_attempt_id != binding.attempt_id
        || attempt.status != crate::execution::AttemptStatus::Incomplete
        || attempt.execution_id != binding.execution_id
        || attempt.collection_id.as_deref() != Some(collection_id)
    {
        return Err(conflict("recovery requires the current owned incomplete Fable collection"));
    }
    let prior = private_request_source(reader, &owner.investigation_id, &binding.request_sha256)?;
    if prior.investigator_id != investigator_id || prior.turn_index != owner.request_turn_index {
        return Err(conflict("incomplete collection does not match the retained investigator turn"));
    }
    for key in [
        key("investigator_prepared_turn", &prior.prepared_turn_id),
        key("investigator_private_request", &prior.request_sha256),
    ] {
        require_precondition(command, &key)?;
        if command.preconditions.get(&key) != Some(&1) {
            return Err(conflict("retained request version changed"));
        }
    }
    Ok((owner_entity, prior, collection))
}

pub fn prepared(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, PreparedTurnData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("investigator_prepared_turn", id))?;
    let data: PreparedTurnData = parse(&entity)?;
    validate_carried_grants(&data.grants)?;
    crate::experiments::validate_exposures(&data.experiment_exposures)?;
    validate_prospective_collection_ids(&data.prospective_collection_ids)?;
    if !((data.schema_version == 1 && data.future_policy.is_none())
        || (data.schema_version == 2 && data.future_policy.is_some()))
        || data.prepared_turn_id != id
        || entity.version != 1
        || data.live_qualified
        || data.turn_index == 0
        || data.request_bytes == 0
        || data.request_bytes > context::MAX_REQUEST_BYTES
    {
        return Err(corrupt("invalid private prepared investigator turn"));
    }
    validate_digest(&data.request_sha256)?;
    validate_digest(&data.manifest_sha256)?;
    if let Some(policy) = &data.future_policy {
        validate_future_policy_shape(policy)?;
    }
    Ok((entity, data))
}
fn validate_future_policy_shape(future: &FutureToolPolicy) -> Result<(), LabError> {
    future.tool_policy.validate()?;
    validate_digest(&future.plan_sha256)?;
    let expected: BTreeSet<_> = future.tool_policy.experiment_permit_ids.iter().collect();
    let actual: BTreeSet<_> = future
        .experiment_permits
        .iter()
        .map(|p| &p.permit_id)
        .collect();
    if expected != actual
        || actual.len() != future.experiment_permits.len()
        || future.experiment_permits.iter().any(|p| p.version == 0)
        || future.grants.len() > science::MAX_GRANTS
    {
        return Err(corrupt("invalid future tool capability bindings"));
    }
    let expected_grants: BTreeSet<_> = future
        .tool_policy
        .evidence_grant_ids
        .iter()
        .chain(
            future
                .tool_policy
                .executions
                .iter()
                .flat_map(|e| e.grant_ids.iter()),
        )
        .collect();
    let actual_grants: BTreeSet<_> = future.grants.iter().map(|g| &g.grant_id).collect();
    if expected_grants != actual_grants || actual_grants.len() != future.grants.len() {
        return Err(corrupt("future tool grant closure differs"));
    }
    for grant in &future.grants {
        validate_id(&grant.grant_id)?;
        validate_digest(&grant.artifact_sha256)?;
        if grant.version == 0 {
            return Err(corrupt("future tool grant version missing"));
        }
    }
    let expected_records: BTreeSet<_> = future.tool_policy.record_ids.iter().collect();
    let actual_records: BTreeSet<_> = future.record_scopes.iter().map(|r| &r.record_id).collect();
    if expected_records != actual_records || actual_records.len() != future.record_scopes.len() {
        return Err(corrupt("future record scope differs"));
    }
    Ok(())
}

/// Permission facts for a named immutable record. Review state is intentionally
/// absent: advertising a read capability does not freeze a future review view.
pub fn capture_record_scope(
    reader: &impl StateReader,
    investigation_id: &str,
    record_ids: &[String],
) -> Result<(Vec<RecordScopeBinding>, Vec<Entity>), LabError> {
    if record_ids.len() > MAX_RECORD_SCOPES {
        return Err(invalid("record capability bound exceeded"));
    }
    let mut ids = BTreeSet::new();
    let mut scopes = Vec::new();
    let mut facts = BTreeMap::new();
    for id in record_ids {
        validate_id(id)?;
        if !ids.insert(id) {
            return Err(invalid("duplicate record capability"));
        }
        let (entity, data) = crate::records::current_record_access(reader, id)?;
        if data.investigation_id != investigation_id {
            return Err(conflict("record belongs to another investigation"));
        }
        facts.insert(entity.key.clone(), entity.clone());
        for grant in &data.grant_bindings {
            let (entity, _) = science::scientific_grant(reader, &grant.grant_id)?;
            facts.insert(entity.key.clone(), entity);
        }
        for source in &data.sources {
            if let crate::records::Source::NativeConcept { preparation_id, .. } = source {
                let (entity, _) = science::scientific_preparation(reader, preparation_id)?;
                facts.insert(entity.key.clone(), entity);
            }
        }
        scopes.push(RecordScopeBinding {
            record_id: id.clone(),
            record_version: entity.version,
            document_sha256: data.document.sha256,
            document_bytes: data.document.size_bytes,
            grants: data.grant_bindings,
        });
    }
    scopes.sort_by(|a, b| a.record_id.cmp(&b.record_id));
    Ok((scopes, facts.into_values().collect()))
}
pub fn check_record_scopes(
    reader: &impl StateReader,
    investigation_id: &str,
    scopes: &[RecordScopeBinding],
) -> Result<Vec<Entity>, LabError> {
    let ids: Vec<_> = scopes.iter().map(|r| r.record_id.clone()).collect();
    let (current, facts) = capture_record_scope(reader, investigation_id, &ids)?;
    if current != scopes {
        return Err(conflict("record capability source changed"));
    }
    Ok(facts)
}
pub fn capture_record_read(
    reader: &impl StateReader,
    investigation_id: &str,
    record_id: &str,
) -> Result<RecordRead, LabError> {
    let (_, source_entities) = capture_record_scope(reader, investigation_id, &[record_id.into()])?;
    let (record, data) = crate::records::current_record_access(reader, record_id)?;
    let (review_state, state) = crate::records::review_state(reader, record_id)?;
    let mut open_reviews = Vec::new();
    let mut review_exposures = Vec::new();
    for id in &state.open_review_ids {
        let (entity, review) = crate::records::review(reader, id)?;
        if review.investigation_id != investigation_id
            || review.record_id != record_id
            || review.status != crate::records::ReviewStatus::Open
        {
            return Err(corrupt("record open review identity differs"));
        }
        review_exposures.push(ReviewExposure {
            review_id: id.clone(),
            version: entity.version,
        });
        open_reviews.push(entity);
    }
    let security = crate::disclosure::capture_requirements(reader, [data.document.sha256.clone()])?;
    Ok(RecordRead {
        exposure: RecordExposure {
            record_id: record_id.into(),
            record_version: record.version,
            document_sha256: data.document.sha256,
            document_bytes: data.document.size_bytes,
            review_state_version: review_state.version,
            open_reviews: review_exposures,
        },
        record,
        review_state,
        open_reviews,
        source_entities,
        security,
    })
}
pub fn validate_record_exposures(exposures: &[RecordExposure]) -> Result<(), LabError> {
    if exposures.len() > MAX_RECORD_EXPOSURES {
        return Err(invalid("carried record exposure bound exceeded"));
    }
    let mut seen = BTreeSet::new();
    for exposure in exposures {
        validate_id(&exposure.record_id)?;
        validate_digest(&exposure.document_sha256)?;
        if exposure.record_version != 1
            || exposure.review_state_version == 0
            || exposure.document_bytes == 0
            || exposure.document_bytes > crate::records::MAX_DOCUMENT_BYTES as u64
            || exposure.open_reviews.len() > crate::records::MAX_OPEN_REVIEWS
            || !seen.insert(exposure)
        {
            return Err(invalid("invalid immutable record exposure"));
        }
        let mut reviews = BTreeSet::new();
        for review in &exposure.open_reviews {
            validate_id(&review.review_id)?;
            if review.version != 1 || !reviews.insert(&review.review_id) {
                return Err(invalid("record review exposure identity differs"));
            }
        }
    }
    Ok(())
}
/// Current permission, historical content: a later review never silently edits
/// or invalidates the truthful as-of snapshot already retained for delivery.
pub fn check_record_exposures(
    reader: &impl StateReader,
    investigation_id: &str,
    exposures: &[RecordExposure],
) -> Result<(), LabError> {
    validate_record_exposures(exposures)?;
    for exposure in exposures {
        let (entity, data) = crate::records::current_record_access(reader, &exposure.record_id)?;
        if data.investigation_id != investigation_id
            || entity.version != exposure.record_version
            || data.document.sha256 != exposure.document_sha256
            || data.document.size_bytes != exposure.document_bytes
        {
            return Err(conflict("carried record source identity changed"));
        }
        for observed in &exposure.open_reviews {
            let (_, review) = crate::records::review(reader, &observed.review_id)?;
            if review.record_id != exposure.record_id || review.investigation_id != investigation_id
            {
                return Err(conflict("carried review attribution differs"));
            }
        }
    }
    Ok(())
}
/// Capture permissions for a future catalog without reading bodies, reserving
/// money, or claiming that the model has seen its referenced evidence.
pub fn capture_future_policy(
    reader: &impl StateReader,
    investigation_id: &str,
    policy: &ToolPolicy,
) -> Result<(FutureToolPolicy, Vec<Entity>), LabError> {
    policy.validate()?;
    let (inv_entity, inv) = investigation(reader, investigation_id)?;
    let plan = inv
        .accepted_plan_sha256
        .ok_or_else(|| conflict("future policy needs a current accepted plan"))?;
    let permits = crate::experiments::capture_permits(
        reader,
        investigation_id,
        &policy.experiment_permit_ids,
    )?;
    let mut facts = BTreeMap::from([(inv_entity.key.clone(), inv_entity)]);
    for entity in
        crate::experiments::permit_policy_facts(reader, investigation_id, &permits, &plan)?
    {
        facts.insert(entity.key.clone(), entity);
    }
    let ids: BTreeSet<_> = policy
        .evidence_grant_ids
        .iter()
        .chain(policy.executions.iter().flat_map(|e| e.grant_ids.iter()))
        .collect();
    let mut grants = vec![];
    for id in ids {
        let (entity, data) = science::scientific_grant(reader, id)?;
        crate::disclosure::require_disclosable(reader, &data.artifact_sha256)?;
        if !data.active || data.investigation_id != investigation_id {
            return Err(conflict("future tool source grant unavailable"));
        }
        grants.push(science::GrantBinding {
            grant_id: id.clone(),
            artifact_sha256: data.artifact_sha256,
            version: entity.version,
        });
        facts.insert(entity.key.clone(), entity);
    }
    for read_scope in &policy.executions {
        let (entity, data) = execution::execution(reader, &read_scope.execution_id)?;
        if data.scientific_owner()? != investigation_id
            || data.resource_class != execution::ResourceClass::Cpu
        {
            return Err(conflict("future result scope belongs elsewhere"));
        }
        facts.insert(entity.key.clone(), entity);
    }
    let (record_scopes, record_facts) =
        capture_record_scope(reader, investigation_id, &policy.record_ids)?;
    for entity in record_facts {
        facts.insert(entity.key.clone(), entity);
    }
    let future = FutureToolPolicy {
        tool_policy: policy.clone(),
        experiment_permits: permits,
        grants,
        plan_sha256: plan,
        record_scopes,
    };
    validate_future_policy_shape(&future)?;
    Ok((future, facts.into_values().collect()))
}
pub fn validate_future_policy_current(
    reader: &impl StateReader,
    investigation_id: &str,
    future: &FutureToolPolicy,
) -> Result<Vec<Entity>, LabError> {
    validate_future_policy_shape(future)?;
    let (current, facts) = capture_future_policy(reader, investigation_id, &future.tool_policy)?;
    if &current != future {
        return Err(conflict(
            "future tool policy permissions or accepted plan changed",
        ));
    }
    Ok(facts)
}
/// Actual request policy, never a newly proposed catalog applied retroactively.
pub fn advertised_policy(
    reader: &impl StateReader,
    owner: &investigator::InvestigatorSessionData,
) -> Result<(ToolPolicy, Vec<crate::experiments::PermitBinding>), LabError> {
    if owner.request_turn_index > 0 {
        let turn = private_request_source(reader, &owner.investigation_id, &owner.request_sha256)?;
        if let Some(future) = turn.future_policy {
            return Ok((future.tool_policy, future.experiment_permits));
        }
    }
    let (_, context) = investigator::retained_context(reader, &owner.context_id)?;
    let policy = context
        .policy
        .tool_policy
        .ok_or_else(|| conflict("request did not advertise a tool policy"))?;
    policy.validate()?;
    Ok((policy, context.bindings.experiment_permits))
}
pub fn check_grants(
    reader: &impl StateReader,
    investigation_id: &str,
    grants: &[science::GrantBinding],
) -> Result<(), LabError> {
    for bound in grants {
        let (entity, data) = science::scientific_grant(reader, &bound.grant_id)?;
        crate::disclosure::require_disclosable(reader, &data.artifact_sha256)?;
        if !data.active
            || data.investigation_id != investigation_id
            || entity.version != bound.version
            || data.artifact_sha256 != bound.artifact_sha256
        {
            return Err(conflict(
                "carried investigator evidence was revoked or changed",
            ));
        }
    }
    Ok(())
}

fn validate_prospective_collection_ids(ids: &[String]) -> Result<(), LabError> {
    if ids.len() > crate::experiments::MAX_EXPOSURES
        || ids.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(invalid(
            "prospective collection closure exceeds bound or is not canonical",
        ));
    }
    for id in ids {
        validate_id(id)?;
    }
    Ok(())
}

fn exposed_numerical_collection<'a>(
    action: &ToolAction,
    result: &'a ResultData,
) -> Result<Option<&'a str>, LabError> {
    if !matches!(
        action,
        ToolAction::Experiment { .. } | ToolAction::SubmitExperiment { .. }
    ) || result.exposed_evidence.is_empty()
    {
        return Ok(None);
    }
    let source = result
        .source_collection_id
        .as_deref()
        .ok_or_else(|| corrupt("exposed numerical result lacks a collection"))?;
    if result.status != "completed" {
        return Err(corrupt(
            "incomplete numerical result contains exposed evidence",
        ));
    }
    let matched = match action {
        ToolAction::Experiment { collection_id, .. } => collection_id == source,
        ToolAction::SubmitExperiment { permit_id } => matches!(
            result.experiment_exposures.as_slice(),
            [exposure] if exposure.permit_id == *permit_id
                && exposure.collection_id == source
                && exposure.artifact_sha256 == result.exposed_evidence
        ),
        _ => unreachable!(),
    };
    if !matched {
        return Err(corrupt(
            "exposed numerical result differs from owned tool call",
        ));
    }
    Ok(Some(source))
}
/// Private request custody is derived from an immutable prepared-turn owner,
/// never from an HTTP flag or a public evidence grant.
pub fn private_request_source(
    reader: &impl StateReader,
    investigation_id: &str,
    sha256: &str,
) -> Result<PreparedTurnData, LabError> {
    validate_digest(sha256)?;
    let mapping = required(reader, &key("investigator_private_request", sha256))?;
    let data: PrivateRequestData = parse(&mapping)?;
    let (_, turn) = prepared(reader, &data.prepared_turn_id)?;
    let (_, owner) = investigator::session(reader, &turn.investigator_id)?;
    if mapping.version != 1
        || data.request_sha256 != sha256
        || turn.request_sha256 != sha256
        || data.investigator_id != turn.investigator_id
        || data.investigation_id != investigation_id
        || turn.investigation_id != investigation_id
        || owner.investigation_id != investigation_id
    {
        return Err(conflict(
            "private request does not belong to this investigator",
        ));
    }
    check_grants(reader, investigation_id, &turn.grants)?;
    crate::experiments::check_exposures(reader, investigation_id, &turn.experiment_exposures)?;
    check_record_exposures(reader, investigation_id, &turn.record_exposures)?;
    for id in &turn.prospective_collection_ids {
        if prospective::accepted(reader, &turn.investigator_id, investigation_id, id)?.is_none() {
            return Err(conflict(
                "carried prospective collection lost its accepted source",
            ));
        }
    }
    let (_, context) = investigator::retained_context(reader, &owner.context_id)?;
    context::validate_context_access(reader, &context.bindings)?;
    if let Some(policy) = &turn.future_policy {
        validate_future_policy_current(reader, investigation_id, policy)?;
    }
    Ok(turn)
}
fn take(captured: &mut Captured, entity: Entity) {
    if !captured.entities.iter().any(|e| e.key == entity.key) {
        captured.entities.push(entity);
    }
}
fn take_grant(
    c: &mut Captured,
    reader: &impl StateReader,
    investigation: &str,
    id: &str,
) -> Result<(), LabError> {
    let (entity, data) = science::scientific_grant(reader, id)?;
    crate::disclosure::require_disclosable(reader, &data.artifact_sha256)?;
    if !data.active || data.investigation_id != investigation {
        return Err(conflict("tool source grant unavailable"));
    }
    take(c, entity);
    Ok(())
}
pub fn capture(command: &Envelope, reader: &impl StateReader) -> Result<Captured, LabError> {
    validate_envelope(command)?;
    for (k, version) in &command.preconditions {
        if read(reader, k)?.map_or(0, |e| e.version) != *version {
            return Err(conflict("tool entity version changed"));
        }
    }
    let mut c = Captured {
        study_source_heads: BTreeMap::new(),
        start_policy: None,
        entities: vec![],
        prospective_evaluation: None,
        submission_refusal: None,
        source_policy: None,
        future_policy: None,
        policy_entities: vec![],
        record_read: None,
        prospective_collection_ids: vec![],
        matched_reports: vec![],
    };
    let (owner_id, batch_data) = match request(command)? {
        Command::PrepareOwnerFollowup(p) => {
            let (entity, owner) = investigator::session(reader, &p.investigator_id)?;
            let (source, collection) = provider::collection(reader, &p.source_collection_id)?;
            let binding = &collection.binding;
            let (execution, exec) = execution::execution(reader, &binding.execution_id)?;
            let (attempt, att) = execution::attempt(reader, &binding.attempt_id)?;
            let (context, context_data) = investigator::retained_context(reader, &owner.context_id)?;
            investigator::session_context(&owner, &context, &context_data)?;
            if !matches!(owner.route.as_str(), "anthropic_direct" | "openrouter_inferencenet")
                || owner.response_state != Some(investigator::ProviderResponseState::ResponseCollected)
                || owner.pending_request.is_some() || owner.prepared_turn_id.is_some()
                || owner.active_tool_batch_id.is_some()
                || owner.consumed_responses == 0 || owner.consumed_responses >= owner.allowance
                || owner.last_provider_collection_id.as_deref() != Some(p.source_collection_id.as_str())
                || binding.outcome != provider::ProviderOutcome::Completed
                || binding.transport_profile != provider::LIVE_TRANSPORT_PROFILE
                || binding.route != owner.route || binding.model != owner.model
                || binding.investigator_id != owner.investigator_id
                || binding.request_sha256 != owner.request_sha256 || binding.observed_tool_call_count != 0
                || exec.scientific_owner()? != owner.investigation_id
                || exec.hard_conflict || exec.current_attempt_id != binding.attempt_id
                || att.status != execution::AttemptStatus::Completed
                || att.execution_id != binding.execution_id
                || att.collection_id.as_deref() != Some(p.source_collection_id.as_str())
            {
                return Err(conflict("owner follow-up requires the investigator's current completed tool-free response"));
            }
            let prior = if owner.request_turn_index > 0 {
                let prior = private_request_source(reader, &owner.investigation_id, &owner.request_sha256)?;
                if prior.investigator_id != owner.investigator_id || prior.turn_index != owner.request_turn_index {
                    return Err(conflict("owner follow-up prior request differs"));
                }
                Some(prior)
            } else {
                None
            };
            let message = required(reader, &key("message", &p.message_id))?;
            let cursor_key = key("investigator_followup_cursor", &owner.investigator_id);
            let cursor = read(reader, &cursor_key)?;
            let cutoff = cursor.as_ref()
                .map(|e| e.data["insertion_session_version"].as_u64().ok_or_else(|| corrupt("invalid owner follow-up cursor")))
                .transpose()?.unwrap_or(context_data.bindings.input_cutoff_session_version);
            let insertion = message.data["insertion_session_version"].as_u64()
                .ok_or_else(|| corrupt("owner follow-up message insertion missing"))?;
            if message.version != 1 || message.data["message_id"] != p.message_id
                || message.data["session_id"] != context_data.bindings.human_session_id
                || insertion <= cutoff {
                return Err(conflict("owner follow-up requires a new message in the owning session"));
            }
            let target = key("investigator_prepared_turn", &p.prepared_turn_id);
            for key in [&target, &cursor_key] { require_precondition(command, key)?; }
            absent(reader, &target)?;
            let (source_policy, _) = advertised_policy(reader, &owner)?;
            if source_policy.profile != p.tool_policy.profile || source_policy.schema_version != p.tool_policy.schema_version {
                return Err(conflict("owner follow-up changes the retained system profile"));
            }
            let (future_policy, facts) = capture_future_policy(reader, &owner.investigation_id, &p.tool_policy)?;
            for fact in &facts { require_precondition(command, &fact.key)?; }
            if let Some(grant) = &p.evidence_grant {
                check_grants(reader, &owner.investigation_id, std::slice::from_ref(grant))?;
                let grant_key = key("scientific_grant", &grant.grant_id);
                require_precondition(command, &grant_key)?;
                take(&mut c, required(reader, &grant_key)?);
            }
            check_grants(reader, &owner.investigation_id, &context_data.bindings.grant_bindings)?;
            if let Some(prior) = prior {
                if let Some(future) = &prior.future_policy {
                    validate_future_policy_current(reader, &owner.investigation_id, future)?;
                }
                check_grants(reader, &owner.investigation_id, &prior.grants)?;
                crate::experiments::check_exposures(reader, &owner.investigation_id, &prior.experiment_exposures)?;
                check_record_exposures(reader, &owner.investigation_id, &prior.record_exposures)?;
                let fact = required(reader, &key("investigator_prepared_turn", &prior.prepared_turn_id))?;
                require_precondition(command, &fact.key)?;
                take(&mut c, fact);
                c.prospective_collection_ids = prior.prospective_collection_ids;
            }
            for fact in [entity, source, execution, attempt, context, message] {
                require_precondition(command, &fact.key)?;
                take(&mut c, fact);
            }
            if let Some(cursor) = cursor { take(&mut c, cursor); }
            c.source_policy = Some(source_policy);
            c.future_policy = Some(future_policy);
            c.policy_entities = facts;
            return Ok(c);
        }
        Command::RecoverOutputLimit(p) => {
            let (owner, prior, _) = capture_output_limit_source(
                command, reader, &p.investigator_id, &p.source_collection_id)?;
            recovery_allowance(command, reader, &p, &parse(&owner)?)?;
            let target = key("investigator_prepared_turn", &p.prepared_turn_id);
            require_precondition(command, &target)?;
            absent(reader, &target)?;
            if let Some(policy) = &prior.future_policy {
                for fact in validate_future_policy_current(reader, &prior.investigation_id, policy)? {
                    require_precondition(command, &fact.key)?;
                }
            }
            for grant in &prior.grants {
                require_precondition(command, &key("scientific_grant", &grant.grant_id))?;
            }
            take(&mut c, owner);
            take(&mut c, required(reader, &key("provider_collection", &p.source_collection_id))?);
            take(&mut c, required(reader, &key("investigator_prepared_turn", &prior.prepared_turn_id))?);
            return Ok(c);
        }
        Command::Open(p) => {
            let (entity, collection) = provider::collection(reader, &p.source_collection_id)?;
            if collection.binding.investigator_id != p.investigator_id
                || collection.binding.outcome != provider::ProviderOutcome::Completed
            {
                return Err(conflict("only a completed owned response can offer tools"));
            }
            let id = batch_id(&p.source_collection_id);
            validate_id(&id)?;
            require_precondition(command, &key("investigator_tool_batch", &id))?;
            absent(reader, &key("investigator_tool_batch", &id))?;
            let request = required(
                reader,
                &key("investigator_request", &collection.binding.execution_id),
            )?;
            take(&mut c, request);
            take(&mut c, entity);
            (p.investigator_id, None)
        }
        Command::Resolve(p) => {
            let (entity, data) = batch(reader, &p.batch_id)?;
            let call = data
                .calls
                .get(p.call_index as usize)
                .ok_or_else(|| invalid("tool index missing"))?;
            let id = result_id(&p.batch_id, p.call_index);
            validate_id(&id)?;
            require_precondition(command, &key("investigator_tool_result", &id))?;
            absent(reader, &key("investigator_tool_result", &id))?;
            match &call.action {
                ToolAction::Experiment {
                    execution_id,
                    attempt_id,
                    collection_id,
                } => {
                    let (e, execution) = execution::execution(reader, execution_id)?;
                    execution.scientific_owner()?;
                    let (a, attempt) = execution::attempt(reader, attempt_id)?;
                    if attempt.execution_id != *execution_id
                        || execution.resource_class != execution::ResourceClass::Cpu
                    {
                        return Err(conflict("tool result attribution differs"));
                    }
                    if let Some(actual) = &attempt.collection_id {
                        if actual != collection_id {
                            return Err(conflict("tool collection identity differs"));
                        }
                        let (l, local) = execution::owned_collection(reader, collection_id)?;
                        if local.binding.execution_id != *execution_id
                            || local.binding.attempt_id != *attempt_id
                        {
                            return Err(conflict("tool collection attribution differs"));
                        }
                        take(&mut c, l);
                    }
                    take(&mut c, e);
                    take(&mut c, a);
                }
                ToolAction::SubmitExperiment { permit_id } => {
                    if let Some((refusal, facts)) =
                        crate::experiments::submission_refusal(reader, &data, p.call_index)?
                    {
                        for fact in facts {
                            take(&mut c, fact);
                        }
                        c.submission_refusal = Some(refusal);
                    } else {
                        let (execution_id, _) = crate::experiments::execution_ids(
                            &data.batch_id,
                            p.call_index,
                            permit_id,
                        );
                        let (recipient_entity, recipient) =
                            crate::experiments::recipient(reader, &execution_id)?;
                        if recipient.batch_id != data.batch_id
                            || recipient.call_index != p.call_index
                            || recipient.investigator_id != data.investigator_id
                            || recipient.permit_id != *permit_id
                        {
                            return Err(conflict("experiment recipient differs from owned call"));
                        }
                        let (permit_entity, permit) =
                            crate::experiments::permit(reader, permit_id)?;
                        crate::experiments::check_permit_bindings(
                            reader,
                            &permit.investigation_id,
                            &[crate::experiments::PermitBinding {
                                permit_id: permit_id.clone(),
                                version: recipient.permit_version,
                            }],
                        )?;
                        let (e, execution) = execution::execution(reader, &execution_id)?;
                        let (a, attempt) =
                            execution::attempt(reader, &execution.current_attempt_id)?;
                        let collection_id = attempt.collection_id.as_ref().ok_or_else(||conflict("owned experiment is unresolved; status is visible but its tool result remains pending"))?;
                        let (l, local) = execution::owned_collection(reader, collection_id)?;
                        if local.binding.execution_id != execution_id
                            || local.binding.attempt_id != attempt.attempt_id
                            || execution.scientific_owner()? != permit.investigation_id
                            || execution.resource_class != execution::ResourceClass::Cpu
                        {
                            return Err(conflict(
                                "owned experiment collection attribution differs",
                            ));
                        }
                        take(&mut c, recipient_entity);
                        take(&mut c, permit_entity);
                        take(&mut c, e);
                        take(&mut c, a);
                        take(&mut c, l);
                    }
                }
                _ => {}
            }
            let owner = data.investigator_id.clone();
            take(&mut c, entity);
            (owner, Some(data))
        }
        Command::Prepare(p) => {
            let (entity, data) = batch(reader, &p.batch_id)?;
            if data.investigator_id != p.investigator_id {
                return Err(conflict("tool batch owner differs"));
            }
            for index in 0..data.calls.len() {
                let id = result_id(&data.batch_id, index as u32);
                let expected_key = key("investigator_tool_result", &id);
                let result = required(reader, &expected_key)?;
                if result.kind != "investigator_tool_result"
                    || result.version != 1
                    || result.key != expected_key
                    || result.data.get("result_id").and_then(Value::as_str) != Some(id.as_str())
                {
                    return Err(corrupt("prepared batch result source differs"));
                }
                take(&mut c, result);
            }
            require_precondition(
                command,
                &key("investigator_prepared_turn", &p.prepared_turn_id),
            )?;
            absent(
                reader,
                &key("investigator_prepared_turn", &p.prepared_turn_id),
            )?;
            let (collection, _) = provider::collection(reader, &data.source_collection_id)?;
            take(&mut c, collection);
            take(&mut c, entity);
            (p.investigator_id, Some(data))
        }
    };
    let (owner_entity, owner) = investigator::session(reader, &owner_id)?;
    require_precondition(command, &owner_entity.key)?;
    let (context_entity, context_data) = investigator::retained_context(reader, &owner.context_id)?;
    let (policy, _) = advertised_policy(reader, &owner)?;
    c.source_policy = Some(policy.clone());
    policy.validate()?;
    if owner.pending_request.is_some()
        || owner.response_state != Some(investigator::ProviderResponseState::ResponseCollected)
        || owner.consumed_responses == 0
        || (matches!(request(command)?, Command::Prepare(_))
            && owner.consumed_responses >= owner.allowance)
    {
        return Err(conflict("investigator is not at a completed tool boundary"));
    }
    match &batch_data {
        None => {
            if owner.active_tool_batch_id.is_some() || owner.prepared_turn_id.is_some() {
                return Err(conflict("response tools already opened"));
            }
            let collection = c.get("provider_collection")?;
            if owner.last_provider_collection_id.as_deref()
                != Some(collection.key.trim_start_matches("provider_collection:"))
            {
                return Err(conflict("response is not current owned turn"));
            }
        }
        Some(batch) => {
            if owner.active_tool_batch_id.as_deref() != Some(&batch.batch_id)
                || owner.prepared_turn_id.is_some()
                || batch.policy != policy
                || batch.turn_index != owner.request_turn_index
                || owner.last_provider_collection_id.as_deref() != Some(&batch.source_collection_id)
            {
                return Err(conflict("tool batch ownership changed"));
            }
            if let Command::Resolve(p) = request(command)? {
                match &batch.calls[p.call_index as usize].action {
                    ToolAction::RecordPrediction { prediction } => {
                        context::validate_context_bindings_current(reader, &context_data.bindings)?;
                        if !context_data.policy.ordered_ids.contains(&format!("grant:{}", prediction.plan_grant_id)) {
                            return Err(conflict("comparison plan was not included in the original investigator context"));
                        }
                        prediction::capture(command, reader, &mut c, batch, &owner, prediction)?;
                    }
                    ToolAction::ScientificRecord { record_id } => {
                        if !matches!(policy.schema_version, 3 | 4) || !policy.record_ids.contains(record_id) {
                            return Err(conflict("scientific record is outside the offered scope"));
                        }
                        let read = capture_record_read(reader, &owner.investigation_id, record_id)?;
                        for entity in read
                            .source_entities
                            .iter()
                            .chain(std::iter::once(&read.review_state))
                            .chain(read.open_reviews.iter())
                        {
                            require_precondition(command, &entity.key)?;
                        }
                        for source in &read.source_entities {
                            take(&mut c, source.clone());
                        }
                        c.record_read = Some(read);
                    }
                    ToolAction::Evidence { grant_id } => {
                        take_grant(&mut c, reader, &owner.investigation_id, grant_id)?
                    }
                    ToolAction::Experiment { execution_id, .. } => {
                        let scope = policy
                            .executions
                            .iter()
                            .find(|e| &e.execution_id == execution_id)
                            .ok_or_else(|| conflict("execution not scoped for investigator"))?;
                        let execution: execution::ExecutionData = parse(c.get("execution")?)?;
                        if execution.scientific_owner()? != owner.investigation_id {
                            return Err(conflict("experiment belongs to another investigation"));
                        }
                        // Status-only observations disclose no output bodies.
                        // Prospective grants may not exist yet, and failed
                        // output bytes remain restricted. Require the complete
                        // current grant closure only for completed disclosure.
                        let completed = if let Some(entity) = c.entities.iter().find(|entity| {
                            entity.kind == "local_collection"
                                || entity.kind == "remote_tiny_collection"
                        }) {
                            let id = entity
                                .data
                                .get("collection_id")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    corrupt("owned numerical collection identity missing")
                                })?;
                            let (_, collection) = execution::owned_collection(reader, id)?;
                            collection.binding.outcome == execution::LocalOutcome::Completed
                        } else {
                            false
                        };
                        if completed {
                            for id in &scope.grant_ids {
                                take_grant(&mut c, reader, &owner.investigation_id, id)?;
                            }
                        }
                    }
                    ToolAction::SubmitExperiment { permit_id } => {
                        let (_, permit) = crate::experiments::permit(reader, permit_id)?;
                        if permit.investigation_id != owner.investigation_id {
                            return Err(conflict(
                                "owned experiment belongs to another investigation",
                            ));
                        }
                        if c.submission_refusal.is_none() {
                            let execution: execution::ExecutionData = parse(c.get("execution")?)?;
                            if execution.scientific_owner()? != owner.investigation_id {
                                return Err(conflict(
                                    "owned experiment belongs to another investigation",
                                ));
                            }
                        }
                    }
                    ToolAction::SubmitStudyForecast | ToolAction::RecordStudyNotebook => {
                        study::capture(command, reader, &mut c, batch, &owner, p.call_index)?;
                    }
                    ToolAction::ProposeMessageTopic { .. } | ToolAction::Refused => {}
                }
                if let Some(entity) = c.entities.iter().find(|e| matches!(
                    e.kind.as_str(), "local_collection" | "remote_tiny_collection"
                )) {
                    let collection_id = entity.data["collection_id"]
                        .as_str().ok_or_else(|| corrupt("numerical collection ID missing"))?;
                    let (_, collection) = execution::owned_collection(reader, collection_id)?;
                    let execution: execution::ExecutionData = parse(c.get("execution")?)?;
                    if collection.binding.outcome == execution::LocalOutcome::Completed
                        && !execution.hard_conflict && !execution.ledger.needs_reconciliation()
                    {
                        c.prospective_evaluation = prospective::accepted(
                            reader, &owner.investigator_id, &owner.investigation_id, collection_id,
                        )?;
                        if c.prospective_evaluation.is_some() && matches!(
                            batch.calls[p.call_index as usize].action, ToolAction::SubmitExperiment { .. }
                        ) {
                            let permit: crate::experiments::PermitData = parse(c.get("experiment_permit")?)?;
                            crate::experiments::disclosable_outputs(reader, &permit.output_policy, &collection)?;
                        }
                    }
                }
            }
        }
    }
    for grant in &context_data.bindings.grant_bindings {
        take_grant(&mut c, reader, &owner.investigation_id, &grant.grant_id)?;
    }
    if owner.request_turn_index > 0 {
        let previous =
            private_request_source(reader, &owner.investigation_id, &owner.request_sha256)?;
        if matches!(request(command)?, Command::Prepare(_)) {
            c.prospective_collection_ids = previous.prospective_collection_ids.clone();
        }
        take(
            &mut c,
            required(
                reader,
                &key("investigator_prepared_turn", &previous.prepared_turn_id),
            )?,
        );
        for grant in &previous.grants {
            take_grant(&mut c, reader, &owner.investigation_id, &grant.grant_id)?;
        }
        if let Some(future) = previous.future_policy {
            c.policy_entities.extend(validate_future_policy_current(
                reader,
                &owner.investigation_id,
                &future,
            )?);
            if matches!(request(command)?, Command::Prepare(_)) {
                c.future_policy = Some(future);
            }
        }
    }
    if let Command::Prepare(preparation) = request(command)? {
        let batch = batch_data
            .as_ref()
            .ok_or_else(|| corrupt("prepared batch missing"))?;
        let mut collections: BTreeSet<_> = std::mem::take(&mut c.prospective_collection_ids)
            .into_iter()
            .collect();
        if let Some(grants) = preparation.report_grants {
            let pair = matched_reports::capture(reader, &owner, batch, grants)?;
            for report in pair {
                take_grant(&mut c, reader, &owner.investigation_id, &report.grant_id)?;
                collections.insert(report.collection_id.clone());
                c.matched_reports.push(report);
            }
        }
        let results: Vec<ResultData> = c
            .entities
            .iter()
            .filter(|e| e.kind == "investigator_tool_result")
            .map(parse)
            .collect::<Result<_, _>>()?;
        for result in results {
            let call = batch
                .calls
                .get(result.call_index as usize)
                .ok_or_else(|| corrupt("tool result index differs from batch"))?;
            if result.batch_id != batch.batch_id
                || result.result_id != result_id(&batch.batch_id, result.call_index)
            {
                return Err(corrupt("tool result belongs to a different batch"));
            }
            if let Some(id) = exposed_numerical_collection(&call.action, &result)? {
                if prospective::accepted(reader, &owner.investigator_id, &owner.investigation_id, id)?
                    .is_some()
                {
                    collections.insert(id.to_owned());
                }
            }
            check_grants(reader, &owner.investigation_id, &result.grants)?;
            crate::experiments::check_exposures(
                reader,
                &owner.investigation_id,
                &result.experiment_exposures,
            )?;
            check_record_exposures(reader, &owner.investigation_id, &result.record_exposures)?;
            for grant in result.grants {
                take_grant(&mut c, reader, &owner.investigation_id, &grant.grant_id)?;
            }
        }
        c.prospective_collection_ids = collections.into_iter().collect();
        validate_prospective_collection_ids(&c.prospective_collection_ids)?;
    }
    if let Command::Prepare(p) = request(command)? {
        if command.command_type==study::REVISION {
            study::capture_revision(command,reader,&mut c,&owner,&context_data,&policy)?;
        }
        if let Some(next_policy) = p.tool_policy {
            if next_policy.schema_version != policy.schema_version
                || next_policy.profile != policy.profile
            {
                return Err(conflict(
                    "future policy cannot change the retained system instruction profile",
                ));
            }
            let (future, facts) =
                capture_future_policy(reader, &owner.investigation_id, &next_policy)?;
            c.future_policy = Some(future);
            c.policy_entities.extend(facts);
            // New policy admission also freezes the complete existing response
            // and result set. It cannot race a changed owner or batch.
            for entity in &c.entities {
                require_precondition(command, &entity.key)?;
            }
        }
    }
    c.policy_entities.sort_by(|a, b| a.key.cmp(&b.key));
    c.policy_entities.dedup_by(|a, b| a.key == b.key);
    for entity in &c.policy_entities {
        require_precondition(command, &entity.key)?;
    }
    take(&mut c, context_entity);
    take(&mut c, owner_entity);
    if matches!(
        request(command)?,
        Command::Prepare(Prepare { tool_policy: Some(_), .. } | Prepare { report_grants: Some(_), .. })
    ) {
        for entity in &c.entities {
            require_precondition(command, &entity.key)?;
        }
    }
    c.entities.sort_by(|a, b| a.key.cmp(&b.key));
    if let Some(attempt) = c.entities.iter().find(|entity| entity.kind == "attempt") {
        c.start_policy = crate::operating_policy::consumed(reader, attempt.key.strip_prefix("attempt:")
            .ok_or_else(|| corrupt("captured attempt key differs"))?)?;
    }
    Ok(c)
}
fn mark_private(
    reader: &impl StateReader,
    writes: &mut Vec<Entity>,
    sha: &str,
    bytes: u64,
) -> Result<(), LabError> {
    validate_digest(sha)?;
    let data = provider::PrivateArtifactData {
        artifact_sha256: sha.into(),
        size_bytes: bytes,
        classification: provider::PRIVATE_CLASS.into(),
    };
    if let Some(existing) = read(reader, &key("private_artifact", sha))? {
        let old: provider::PrivateArtifactData = parse(&existing)?;
        if old != data {
            return Err(conflict("private artifact identity conflict"));
        }
    } else {
        writes.push(created("private_artifact", sha, to_value(data)?));
    }
    Ok(())
}

fn recovery_allowance(
    command: &Envelope,
    reader: &impl StateReader,
    p: &RecoverOutputLimit,
    owner: &investigator::InvestigatorSessionData,
) -> Result<u32, LabError> {
    let enrollment = crate::reserved_paid::recheck(command, reader, &p.enrollment_sha256)?;
    let (_, context) = investigator::retained_context(reader, &owner.context_id)?;
    match enrollment.document.selection {
        crate::reserved_paid::Selection::SessionProvider {
            investigator_id, context_id, initial_request_sha256, maximum_turns, maximum_output_tokens, ..
        } if investigator_id == owner.investigator_id && context_id == owner.context_id
            && initial_request_sha256 == context.request_sha256
            && owner.consumed_responses < maximum_turns && owner.allowance <= maximum_turns
            && p.max_output_tokens <= maximum_output_tokens => Ok(maximum_turns),
        _ => Err(conflict("successor enrollment cannot cover the recovered investigator request")),
    }
}
/// Construct the retained bindings shared by preparation and replay. The
/// compiler replaces the four request/manifest identity fields.
pub fn owner_followup_template(
    captured: &Captured,
    owner: &investigator::InvestigatorSessionData,
    request: &PrepareOwnerFollowup,
) -> Result<PreparedTurnData, LabError> {
    let mut prepared = if owner.request_turn_index > 0 {
        parse(captured.get("investigator_prepared_turn")?)?
    } else {
        let context: context::ResearchContextData = parse(captured.get("research_context")?)?;
        PreparedTurnData {
            schema_version: 2,
            prepared_turn_id: request.prepared_turn_id.clone(),
            investigator_id: owner.investigator_id.clone(),
            investigation_id: owner.investigation_id.clone(),
            batch_id: batch_id(&request.source_collection_id),
            source_collection_id: request.source_collection_id.clone(),
            turn_index: owner.consumed_responses,
            request_sha256: owner.request_sha256.clone(),
            request_bytes: owner.request_bytes,
            manifest_sha256: owner.context_manifest_sha256.clone(),
            manifest_bytes: owner.context_manifest_bytes,
            grants: context.bindings.grant_bindings,
            live_qualified: false,
            experiment_exposures: vec![],
            future_policy: None,
            record_exposures: vec![],
            prospective_collection_ids: vec![],
        }
    };
    prepared.schema_version = 2;
    prepared.prepared_turn_id = request.prepared_turn_id.clone();
    prepared.source_collection_id = request.source_collection_id.clone();
    prepared.turn_index = owner.consumed_responses;
    prepared.future_policy = captured.future_policy.clone();
    if let Some(grant) = &request.evidence_grant {
        if let Some(prior) = prepared.grants.iter().find(|row| row.grant_id == grant.grant_id) {
            if prior != grant { return Err(conflict("follow-up evidence grant changed")); }
        } else {
            prepared.grants.push(grant.clone());
            prepared.grants.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
        }
        validate_carried_grants(&prepared.grants)?;
    }
    Ok(prepared)
}

pub fn decide(
    command: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    let current = capture(command, reader)?;
    let saved = match evidence {
        Evidence::Open { captured, .. }
        | Evidence::Resolve { captured, .. }
        | Evidence::Prepare { captured, .. } => captured,
    };
    if &current != saved {
        return Err(conflict("tool inputs changed during verification"));
    }
    let owner_entity = current.get("investigator_session")?.clone();
    let mut owner: investigator::InvestigatorSessionData = parse(&owner_entity)?;
    let mut writes = vec![];
    let outcome = match (request(command)?, evidence) {
        (Command::PrepareOwnerFollowup(p), Evidence::Prepare { prepared, .. }) => {
            let mut expected = owner_followup_template(&current, &owner, &p)?;
            expected.request_sha256 = prepared.request_sha256.clone();
            expected.request_bytes = prepared.request_bytes;
            expected.manifest_sha256 = prepared.manifest_sha256.clone();
            expected.manifest_bytes = prepared.manifest_bytes;
            validate_digest(&prepared.manifest_sha256)?;
            if &expected != prepared || prepared.request_bytes == 0
                || prepared.request_bytes > context::MAX_REQUEST_BYTES
                || prepared.request_sha256 == owner.request_sha256 {
                return Err(conflict("verified follow-up changed retained turn bindings"));
            }
            absent(reader, &key("investigator_private_request", &prepared.request_sha256))?;
            mark_private(reader, &mut writes, &prepared.request_sha256, prepared.request_bytes)?;
            writes.push(created("investigator_prepared_turn", &p.prepared_turn_id, to_value(prepared)?));
            writes.push(created("investigator_private_request", &prepared.request_sha256,
                to_value(PrivateRequestData {
                    prepared_turn_id: p.prepared_turn_id.clone(),
                    investigator_id: p.investigator_id.clone(),
                    investigation_id: owner.investigation_id.clone(),
                    request_sha256: prepared.request_sha256.clone(),
                })?));
            let mut data = json!({"message_id":p.message_id,
                "insertion_session_version":current.get("message")?.data["insertion_session_version"],
                "prepared_turn_id":p.prepared_turn_id});
            if let Some(seal)=crate::reserved_paid::kimi_window::registered_return(reader,&owner,&p,prepared,current.get("message")?)? {
                data["kimi_window_return"]=seal;
            }
            let cursor_key = key("investigator_followup_cursor", &p.investigator_id);
            writes.push(match read(reader, &cursor_key)? {
                Some(row) => changed(row, data)?,
                None => created("investigator_followup_cursor", &p.investigator_id, data),
            });
            owner.prepared_turn_id = Some(p.prepared_turn_id.clone());
            writes.push(changed(owner_entity, to_value(owner)?)?);
            json!({"prepared_turn_id":p.prepared_turn_id,"request_sha256":prepared.request_sha256,
                "request_bytes":prepared.request_bytes,"manifest_sha256":prepared.manifest_sha256,
                "prepared":true,"delivered":false,"live_qualified":false,"dispatch_authorized":false})
        }
        (Command::RecoverOutputLimit(p), Evidence::Prepare { prepared, .. }) => {
            let mut expected: PreparedTurnData = parse(current.get("investigator_prepared_turn")?)?;
            expected.prepared_turn_id = p.prepared_turn_id.clone();
            expected.source_collection_id = p.source_collection_id.clone();
            expected.turn_index = owner.consumed_responses;
            expected.request_sha256 = prepared.request_sha256.clone();
            expected.request_bytes = prepared.request_bytes;
            expected.manifest_sha256 = prepared.manifest_sha256.clone();
            expected.manifest_bytes = prepared.manifest_bytes;
            validate_digest(&expected.manifest_sha256)?;
            if &expected != prepared || prepared.request_bytes == 0
                || prepared.request_bytes > context::MAX_REQUEST_BYTES
                || prepared.request_sha256 == owner.request_sha256 {
                return Err(conflict("verified recovery changed the retained turn bindings"));
            }
            absent(reader, &key("investigator_private_request", &prepared.request_sha256))?;
            mark_private(reader, &mut writes, &prepared.request_sha256, prepared.request_bytes)?;
            writes.push(created("investigator_prepared_turn", &p.prepared_turn_id, to_value(prepared)?));
            writes.push(created("investigator_private_request", &prepared.request_sha256,
                to_value(PrivateRequestData {
                    prepared_turn_id: p.prepared_turn_id.clone(),
                    investigator_id: p.investigator_id.clone(),
                    investigation_id: owner.investigation_id.clone(),
                    request_sha256: prepared.request_sha256.clone(),
                })?));
            owner.allowance = recovery_allowance(command, reader, &p, &owner)?;
            owner.prepared_turn_id = Some(p.prepared_turn_id.clone());
            writes.push(changed(owner_entity, to_value(owner)?)?);
            json!({"prepared_turn_id":p.prepared_turn_id,"request_sha256":prepared.request_sha256,
                "request_bytes":prepared.request_bytes,"manifest_sha256":prepared.manifest_sha256,
                "prepared":true,"delivered":false,"live_qualified":false,"dispatch_authorized":false})
        }
        (Command::Open(p), Evidence::Open { batch, .. }) => {
            if batch.batch_id != batch_id(&p.source_collection_id)
                || batch.investigator_id != p.investigator_id
                || batch.source_collection_id != p.source_collection_id
                || batch.turn_index != owner.request_turn_index
                || batch.source_request_sha256 != owner.request_sha256
                || batch.live_qualified
                || batch.calls.is_empty()
                || batch.calls.len() > 128
                || current.source_policy.as_ref() != Some(&batch.policy)
            {
                return Err(conflict("verified tool batch differs"));
            }
            owner.active_tool_batch_id = Some(batch.batch_id.clone());
            writes.push(created(
                "investigator_tool_batch",
                &batch.batch_id,
                to_value(batch)?,
            ));
            writes.push(changed(owner_entity, to_value(owner)?)?);
            json!({"batch_id":batch.batch_id,"calls":batch.calls.len(),"offered":true,"live_qualified":false,"dispatch_authorized":false})
        }
        (Command::Resolve(p), Evidence::Resolve { result, prediction_plan, .. }) => {
            let batch: BatchData = parse(current.get("investigator_tool_batch")?)?;
            let is_prediction = matches!(batch.calls[p.call_index as usize].action, ToolAction::RecordPrediction { .. });
            if is_prediction != prediction_plan.is_some() {
                return Err(conflict("prediction proof must match exactly one verified call"));
            }
            if let Some(plan) = prediction_plan {
                if result.status != "completed" {
                    return Err(conflict("incomplete prediction result"));
                }
                writes.push(prediction::record(command, reader, &current, &owner, p.call_index, plan)?);
            }
            if study::record_kind(&batch.calls[p.call_index as usize].action).is_some() {
                if let Some(row) = study::record(reader,&current,&owner,&batch,p.call_index,result)? {
                    writes.push(row);
                }
            }
            if result.batch_id != p.batch_id
                || result.call_index != p.call_index
                || result.result_id != result_id(&p.batch_id, p.call_index)
                || result.result_bytes == 0
                || result.result_bytes > MAX_RESULT_BYTES
                || result.manifest_bytes == 0
            {
                return Err(conflict("verified tool result differs"));
            }
            if result.submission_refusal != current.submission_refusal
                || (result.submission_refusal.is_some()
                    && (result.status != "refused"
                        || !result.exposed_evidence.is_empty()
                        || !result.experiment_exposures.is_empty()
                        || !result.record_exposures.is_empty()
                        || result.source_collection_id.is_some()))
            {
                return Err(conflict(
                    "submission refusal must retain exact no-effect ownership proof",
                ));
            }
            check_grants(reader, &owner.investigation_id, &result.grants)?;
            crate::experiments::check_exposures(
                reader,
                &owner.investigation_id,
                &result.experiment_exposures,
            )?;
            let expected_records: Vec<_> = current
                .record_read
                .iter()
                .map(|r| r.exposure.clone())
                .collect();
            if result.record_exposures != expected_records {
                return Err(conflict("verified record result attribution differs"));
            }
            check_record_exposures(reader, &owner.investigation_id, &result.record_exposures)?;
            mark_private(
                reader,
                &mut writes,
                &result.result_sha256,
                result.result_bytes,
            )?;
            writes.push(created(
                "investigator_tool_result",
                &result.result_id,
                to_value(result)?,
            ));
            json!({"result_id":result.result_id,"status":result.status,"available":true,"delivered":false,"dispatch_authorized":false})
        }
        (Command::Prepare(p), Evidence::Prepare { prepared, .. }) => {
            if prepared.prepared_turn_id != p.prepared_turn_id
                || prepared.batch_id != p.batch_id
                || prepared.investigator_id != p.investigator_id
                || prepared.investigation_id != owner.investigation_id
                || prepared.turn_index != owner.consumed_responses
                || prepared.request_bytes == 0
                || prepared.request_bytes > context::MAX_REQUEST_BYTES
                || prepared.live_qualified
                || prepared.future_policy != current.future_policy
                || prepared.prospective_collection_ids != current.prospective_collection_ids
                || prepared.schema_version
                    != if prepared.future_policy.is_some() {
                        2
                    } else {
                        1
                    }
            {
                return Err(conflict("verified prepared turn differs"));
            }
            validate_carried_grants(&prepared.grants)?;
            if command.command_type==study::REVISION {
                let revision=study::revision(command)?;
                if !prepared.grants.contains(&revision.evidence_grant){return Err(conflict("study revision outcome grant missing"));}
                if !current.entities.iter().any(|e|e.kind=="study_outcome_packet") {
                    let digest=current.get("study_recording_scope")?.data["plan_sha256"].as_str().ok_or_else(||corrupt("study plan missing"))?;
                    writes.push(created("study_outcome_packet",digest,json!({"artifact_sha256":revision.evidence_grant.artifact_sha256})));
                }
                writes.push(created("investigator_followup_cursor",&owner.investigator_id,json!({
                    "message_id":revision.message_id,"insertion_session_version":current.get("message")?.data["insertion_session_version"],
                    "prepared_turn_id":p.prepared_turn_id
                })));
            }
            for report in &current.matched_reports {
                if !prepared.grants.iter().any(|g| g.grant_id == report.grant_id
                    && g.artifact_sha256 == report.sha256 && g.version == report.grant_version) {
                    return Err(conflict("matched report grant absent from carried disclosure"));
                }
            }
            check_grants(reader, &owner.investigation_id, &prepared.grants)?;
            crate::experiments::check_exposures(
                reader,
                &owner.investigation_id,
                &prepared.experiment_exposures,
            )?;
            check_record_exposures(reader, &owner.investigation_id, &prepared.record_exposures)?;
            if let Some(future) = &prepared.future_policy {
                validate_future_policy_current(reader, &owner.investigation_id, future)?;
            }
            absent(
                reader,
                &key("investigator_private_request", &prepared.request_sha256),
            )?;
            mark_private(
                reader,
                &mut writes,
                &prepared.request_sha256,
                prepared.request_bytes,
            )?;
            writes.push(created(
                "investigator_prepared_turn",
                &p.prepared_turn_id,
                to_value(prepared)?,
            ));
            writes.push(created(
                "investigator_private_request",
                &prepared.request_sha256,
                to_value(PrivateRequestData {
                    prepared_turn_id: p.prepared_turn_id.clone(),
                    investigator_id: p.investigator_id.clone(),
                    investigation_id: owner.investigation_id.clone(),
                    request_sha256: prepared.request_sha256.clone(),
                })?,
            ));
            owner.prepared_turn_id = Some(p.prepared_turn_id.clone());
            let mut result = json!({"prepared_turn_id":p.prepared_turn_id,"request_sha256":prepared.request_sha256,"request_bytes":prepared.request_bytes,"manifest_sha256":prepared.manifest_sha256,"prepared":true,"delivered":false,"live_qualified":false,"dispatch_authorized":false});
            if command.command_type == PREPARE_PERMIT_OFFER {
                let remaining = owner.allowance.saturating_sub(owner.consumed_responses);
                result["responses_remaining_before_offer"] = json!(remaining);
                result["responses_remaining_after_offer"] = json!(remaining.saturating_sub(1));
            }
            writes.push(changed(owner_entity, to_value(owner)?)?);
            result
        }
        _ => return Err(invalid("tool evidence command mismatch")),
    };
    Ok(Transition { writes, outcome })
}

#[cfg(test)]
mod carry_tests {
    use super::*;
    #[test]
    fn prospective_collection_carry_requires_bounded_sorted_unique_ids() {
        let ids: Vec<_> = (0..crate::experiments::MAX_EXPOSURES)
            .map(|i| format!("collection-{i:02}"))
            .collect();
        assert!(validate_prospective_collection_ids(&ids).is_ok());
        for bad in [
            vec!["b".to_owned(), "a".to_owned()],
            vec!["a".to_owned(), "a".to_owned()],
            vec!["invalid id".to_owned()],
            [ids, vec!["last".to_owned()]].concat(),
        ] {
            assert!(validate_prospective_collection_ids(&bad).is_err());
        }
    }

    #[test]
    fn numerical_carry_requires_the_completed_result_of_its_actual_call() {
        let experiment = ToolAction::Experiment {
            execution_id: "execution".into(),
            attempt_id: "attempt".into(),
            collection_id: "collection".into(),
        };
        let submit = ToolAction::SubmitExperiment { permit_id: "permit".into() };
        let hash = "1".repeat(64);
        let mut result: ResultData = serde_json::from_value(json!({
            "schema_version": 1, "result_id": "result", "batch_id": "batch", "call_index": 0,
            "result_sha256": hash, "result_bytes": 1, "manifest_sha256": hash, "manifest_bytes": 1,
            "status": "completed", "grants": [], "source_collection_id": "collection",
            "exposed_evidence": [hash], "experiment_exposures": [{
                "permit_id": "permit", "permit_version": 1, "execution_id": "execution",
                "recipient_version": 1, "collection_id": "collection",
                "output_policy_sha256": hash, "artifact_sha256": [hash]
            }]
        })).unwrap();
        for call in [&experiment, &submit] {
            assert_eq!(exposed_numerical_collection(call, &result).unwrap(), Some("collection"));
        }
        result.experiment_exposures[0].artifact_sha256.clear();
        assert!(exposed_numerical_collection(&submit, &result).is_err());
        result.source_collection_id = Some("another".into());
        assert!(exposed_numerical_collection(&experiment, &result).is_err());
        result.status = "uncertain".into();
        assert!(exposed_numerical_collection(&experiment, &result).is_err());
        result.exposed_evidence.clear();
        assert_eq!(exposed_numerical_collection(&experiment, &result).unwrap(), None);
    }

    fn grants(count: usize) -> Vec<science::GrantBinding> {
        (0..count)
            .map(|index| science::GrantBinding {
                grant_id: format!("source-{index}"),
                artifact_sha256: format!("{index:064x}"),
                version: 1,
            })
            .collect()
    }
    #[test]
    fn next_turn_carry_bound_leaves_two_execution_grants_without_truncation() {
        assert!(validate_carried_grants(&grants(62)).is_ok());
        for count in [63, 64, 65, 96] {
            assert!(validate_carried_grants(&grants(count)).is_err());
        }
        assert!(validate_carried_grants(&[]).is_ok());
    }
    #[test]
    fn carried_grants_retain_unique_versioned_source_identity() {
        let mut values = grants(2);
        values[1] = values[0].clone();
        assert!(validate_carried_grants(&values).is_err());
        let mut values = grants(1);
        values[0].version = 0;
        assert!(validate_carried_grants(&values).is_err());
    }
}
