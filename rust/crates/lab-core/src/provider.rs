//! Private, runtime-owned provider observations. A live transport requires its
//! exact qualified bridge/account binding, never caller assertions of delivery.
//! Collection alone authorizes no tools, continuation or billing settlement.
use super::*;
use crate::{execution as ex, investigator as inv};
use lab_accounting::{self as accounting, Status};

pub const TRANSPORT_PROFILE: &str = "inert_fixture_v1";
pub const FIXED_TRANSPORT_PROFILE: &str = "fixed_fixture_v1";
pub const LIVE_TRANSPORT_PROFILE: &str = "live_http_once_v1";
pub const BRIDGE_PROFILE: &str = "investigator_provider_bridge_v1";
/// Price-capped first-turn instrument for preparation. No sender release is qualified yet.
pub const CAPPED_KIMI_FIRST_TURN: &str = "investigator_provider_kimi_first_turn_max_price_v1";
/// Owned, price-capped Kimi sessions require their own sender release and issuer.
pub const CAPPED_KIMI_SESSION: &str = "investigator_provider_kimi_session_max_price_v1";
pub const PRIVATE_CLASS: &str = "provider_private_v1";
pub const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_OBSERVED_CALLS: u32 = 128;
pub const CANCEL_UNSENT: &str = "attempt.cancel_provider_unsent";
pub const CORRECT_COLLECTION: &str = "attempt.correct_provider_collection";

/// Exact bridge release admitted before a consumed start. This document is
/// neither a launch permission nor a caller-selected executable.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderInstrument {
    pub schema_version: u32,
    pub profile: String,
    pub route: String,
    pub model: String,
    pub continuation_format: String,
    pub adapter_release_sha256: String,
    pub transport_profile: String,
    pub timeout_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_reference: Option<String>,
}
impl ProviderInstrument {
    pub fn validate(&self) -> Result<(), LabError> {
        let (model, format) = inv::route_identity(&self.route)?;
        validate_digest(&self.adapter_release_sha256)?;
        let live_account = self.account_reference.as_deref().is_some_and(|id| validate_id(id).is_ok());
        let transport_valid = match (self.profile.as_str(), self.transport_profile.as_str(), self.schema_version) {
            (BRIDGE_PROFILE, FIXED_TRANSPORT_PROFILE, 1) => self.account_reference.is_none(),
            (BRIDGE_PROFILE, LIVE_TRANSPORT_PROFILE, 2) => live_account,
            (CAPPED_KIMI_FIRST_TURN, LIVE_TRANSPORT_PROFILE, 3) | (CAPPED_KIMI_SESSION, LIVE_TRANSPORT_PROFILE, 4) => {
                live_account && self.route == "openrouter_inferencenet"
            }
            _ => false,
        };
        if !transport_valid
            || self.model != model
            || self.continuation_format != format
            || !(1..=7200).contains(&self.timeout_seconds)
        {
            return Err(invalid("unqualified provider bridge instrument"));
        }
        Ok(())
    }
}

pub fn is_bridge_profile(profile: &str) -> bool {
    matches!(profile, BRIDGE_PROFILE | CAPPED_KIMI_FIRST_TURN | CAPPED_KIMI_SESSION)
}

/// Both accepted instruments are closed. None identifies only the legacy
/// trusted in-process fixture and cannot be promoted to the fixed bridge.
pub fn decode_instrument(bytes: &[u8]) -> Result<Option<ProviderInstrument>, LabError> {
    let value = decode_record_json(bytes)?;
    if value.get("profile").and_then(Value::as_str).is_some_and(is_bridge_profile) {
        if value.get("schema_version") == Some(&json!(1))
            && value.get("account_reference").is_some()
        {
            return Err(invalid("fixture instrument cannot declare a live account"));
        }
        let instrument: ProviderInstrument = serde_json::from_value(value)
            .map_err(|_| invalid("invalid provider bridge instrument fields"))?;
        instrument.validate()?;
        return Ok(Some(instrument));
    }
    let route = value
        .get("route")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("provider instrument route missing"))?;
    let (model, format) = inv::route_identity(route)?;
    if value
        != json!({"schema_version":1,"profile":"investigator_provider_v1",
        "route":route,"model":model,"continuation_format":format})
    {
        return Err(invalid("unsupported provider instrument"));
    }
    Ok(None)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderOutcome {
    Completed,
    Refused,
    Incomplete,
    Uncertain,
}
impl ProviderOutcome {
    pub fn is_known(self) -> bool {
        self != Self::Uncertain
    }
    pub fn accounting_status(self) -> Status {
        match self {
            Self::Completed | Self::Incomplete => Status::Completed,
            Self::Refused => Status::Refused,
            Self::Uncertain => Status::Uncertain,
        }
    }
    pub fn attempt_status(self) -> Option<ex::AttemptStatus> {
        match self {
            Self::Completed => Some(ex::AttemptStatus::Completed),
            Self::Incomplete => Some(ex::AttemptStatus::Incomplete),
            Self::Refused => Some(ex::AttemptStatus::Refused),
            Self::Uncertain => None,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactBinding {
    pub slot: String,
    pub artifact_sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderCollectionBinding {
    pub authority_generation: String,
    pub investigator_id: String,
    pub investigator_request_version: u64,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub receipt_sha256: String,
    pub receipt_bytes: u64,
    pub artifacts: Vec<ArtifactBinding>,
    pub route: String,
    pub model: String,
    pub continuation_format: String,
    pub outcome: ProviderOutcome,
    pub transport_profile: String,
    pub adapter_release_sha256: String,
    pub observed_tool_call_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_reference: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollectionData {
    pub collection_id: String,
    pub binding: ProviderCollectionBinding,
    pub live_qualified: bool,
    pub tools_authorized: bool,
    pub continuation_authorized: bool,
    pub payload_complete: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrivateArtifactData {
    pub artifact_sha256: String,
    pub size_bytes: u64,
    pub classification: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollectRequest {
    pub attempt_id: String,
    pub collection_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CorrectCollectionRequest {
    pub attempt_id: String,
    pub collection_id: String,
    pub prior_collection_id: String,
    pub correction_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CancelUnsentRequest {
    pub attempt_id: String,
    pub closure_id: String,
    pub proof_sha256: String,
}

/// Derived from a qualified, fenced sender observation by the owning runtime.
/// A command payload or a missing provider receipt cannot supply this evidence.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UnsentEvidence {
    pub attempt_id: String,
    pub execution_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
    pub request_sha256: String,
    pub proof_sha256: String,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Bindings {
    pub execution: Entity,
    pub attempt: Entity,
    pub investigator: Entity,
    pub request: Entity,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub binding: ProviderCollectionBinding,
}

fn parse<T: DeserializeOwned>(entity: &Entity) -> Result<T, LabError> {
    serde_json::from_value(entity.data.clone())
        .map_err(|_| corrupt("invalid retained provider record"))
}
fn account<T>(result: Result<T, accounting::AccountingError>) -> Result<T, LabError> {
    result.map_err(|_| conflict("provider accounting transition rejected"))
}
pub fn is_command(kind: &str) -> bool {
    kind == "attempt.collect_provider"
}
pub fn request(envelope: &Envelope) -> Result<CollectRequest, LabError> {
    if !is_command(&envelope.command_type) {
        return Err(invalid("unsupported provider command"));
    }
    let p: CollectRequest = payload(&envelope.payload)?;
    validate_id(&p.attempt_id)?;
    validate_id(&p.collection_id)?;
    Ok(p)
}
pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    request(envelope).map(|_| ())
}
pub fn cancel_unsent_request(envelope: &Envelope) -> Result<CancelUnsentRequest, LabError> {
    if envelope.command_type != CANCEL_UNSENT {
        return Err(invalid("unsupported unsent closure command"));
    }
    let p: CancelUnsentRequest = payload(&envelope.payload)?;
    validate_id(&p.attempt_id)?;
    validate_id(&p.closure_id)?;
    validate_digest(&p.proof_sha256)?;
    Ok(p)
}
pub fn correct_collection_request(envelope: &Envelope) -> Result<CorrectCollectionRequest, LabError> {
    if envelope.command_type != CORRECT_COLLECTION {
        return Err(invalid("unsupported provider correction command"));
    }
    let p: CorrectCollectionRequest = payload(&envelope.payload)?;
    validate_id(&p.attempt_id)?;
    validate_id(&p.collection_id)?;
    validate_id(&p.prior_collection_id)?;
    validate_digest(&p.correction_sha256)?;
    if p.collection_id == p.prior_collection_id {
        return Err(invalid("provider correction requires a fresh collection identity"));
    }
    Ok(p)
}

pub fn validate_binding(b: &ProviderCollectionBinding) -> Result<(), LabError> {
    for id in [
        &b.authority_generation,
        &b.investigator_id,
        &b.execution_id,
        &b.attempt_id,
        &b.worker_id,
        &b.consumption_command_id,
    ] {
        validate_id(id)?;
    }
    for hash in [
        &b.specification_sha256,
        &b.instrument_sha256,
        &b.request_sha256,
        &b.receipt_sha256,
        &b.adapter_release_sha256,
    ] {
        validate_digest(hash)?;
    }
    let (model, format) = inv::route_identity(&b.route)?;
    if b.investigator_request_version == 0
        || b.investigator_request_version > i64::MAX as u64
        || b.consumption_sequence == 0
        || b.consumption_sequence > i64::MAX as u64
        || b.receipt_bytes == 0
        || b.receipt_bytes > MAX_ARTIFACT_BYTES
        || b.model != model
        || b.continuation_format != format
        || !matches!(
            b.transport_profile.as_str(),
            TRANSPORT_PROFILE | FIXED_TRANSPORT_PROFILE | LIVE_TRANSPORT_PROFILE
        )
        || b.observed_tool_call_count > MAX_OBSERVED_CALLS
        || !(3..=4).contains(&b.artifacts.len())
    {
        return Err(invalid("invalid bounded provider collection profile"));
    }
    match (b.transport_profile.as_str(), b.account_reference.as_deref()) {
        (LIVE_TRANSPORT_PROFILE, Some(id)) => validate_id(id)?,
        (TRANSPORT_PROFILE | FIXED_TRANSPORT_PROFILE, None) => (),
        _ => {
            return Err(invalid(
                "provider account attribution differs from transport",
            ))
        }
    }
    let mut slots = BTreeSet::new();
    let mut total = b.receipt_bytes;
    for object in &b.artifacts {
        validate_digest(&object.artifact_sha256)?;
        if !matches!(
            object.slot.as_str(),
            "transport_metadata" | "raw_body" | "normalized_report" | "continuation"
        ) || !slots.insert(object.slot.as_str())
            || object.size_bytes > MAX_ARTIFACT_BYTES
            || (object.slot != "raw_body" && object.size_bytes == 0)
        {
            return Err(invalid("provider private artifact closure is invalid"));
        }
        total = total
            .checked_add(object.size_bytes)
            .ok_or_else(|| invalid("provider object size overflow"))?;
    }
    if !["transport_metadata", "raw_body", "normalized_report"]
        .iter()
        .all(|slot| slots.contains(slot))
        || (b.outcome.is_known() && !slots.contains("continuation"))
        || (b.outcome == ProviderOutcome::Uncertain
            && (slots.contains("continuation") || b.observed_tool_call_count != 0))
        || total > MAX_TOTAL_BYTES
    {
        return Err(invalid(
            "provider complete private evidence is missing or oversized",
        ));
    }
    Ok(())
}

pub fn collection(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, CollectionData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("provider_collection", id))?;
    let data: CollectionData = parse(&entity)?;
    validate_binding(&data.binding)?;
    if entity.version != 1
        || data.collection_id != id
        || data.live_qualified
        || data.tools_authorized
        || data.continuation_authorized
        || data.payload_complete
            != matches!(
                data.binding.outcome,
                ProviderOutcome::Completed | ProviderOutcome::Refused
            )
    {
        return Err(corrupt(
            "provider collection attribution or authority is invalid",
        ));
    }
    Ok((entity, data))
}

/// Classification governs future access even when a grant existed earlier.
/// Metadata inspection, grant revocation and private collection do not use it.
pub fn require_not_private(reader: &impl StateReader, sha256: &str) -> Result<(), LabError> {
    validate_digest(sha256)?;
    if let Some(entity) = read(reader, &key("private_archive", sha256))? {
        if entity.kind != "private_archive"
            || entity.version != 1
            || entity.data.get("sha256").and_then(Value::as_str) != Some(sha256)
            || entity.data.get("classification").and_then(Value::as_str)
                != Some("legacy_private_archive_v1")
            || !entity
                .data
                .get("bytes")
                .and_then(Value::as_u64)
                .is_some_and(|n| n <= 128 * 1024 * 1024)
        {
            return Err(corrupt("invalid private archive classification"));
        }
        return Err(conflict(
            "private administrative archive cannot become public evidence",
        ));
    }
    if let Some(entity) = read(reader, &key("private_artifact", sha256))? {
        let data: PrivateArtifactData = parse(&entity)?;
        if data.artifact_sha256 != sha256
            || data.classification != PRIVATE_CLASS
            || data.size_bytes > MAX_ARTIFACT_BYTES
        {
            return Err(corrupt("invalid private artifact classification"));
        }
        return Err(conflict(
            "provider-private artifact cannot become public context or evidence",
        ));
    }
    Ok(())
}

pub fn capture(envelope: &Envelope, reader: &impl StateReader) -> Result<Bindings, LabError> {
    validate_envelope(envelope)?;
    let p = request(envelope)?;
    capture_owned(envelope, reader, &p.attempt_id, &key("provider_collection", &p.collection_id))
}

fn capture_owned(envelope: &Envelope, reader: &impl StateReader, attempt_id: &str, result_key: &str) -> Result<Bindings, LabError> {
    for (k, version) in &envelope.preconditions {
        if read(reader, k)?.map_or(0, |entity| entity.version) != *version {
            return Err(conflict("provider collection version changed"));
        }
    }
    let (attempt, a) = ex::attempt(reader, attempt_id)?;
    let (execution, e) = ex::execution(reader, &a.execution_id)?;
    let request = required(reader, &key("investigator_request", &e.execution_id))?;
    let owner: inv::InvestigatorRequestData = parse(&request)?;
    let (investigator, session) = inv::session(reader, &owner.investigator_id)?;
    // Execution accounting can advance after consumption (cost observations or
    // explicit conflicts). Ownership is fenced by the consumed attempt and the
    // immutable request sidecar/session instead. Read current accounting inside
    // the commit transaction below; never project the earlier snapshot over it.
    // An explicitly supplied execution/global-head precondition remains strict.
    for entity in [&attempt, &request, &investigator] {
        require_precondition(envelope, &entity.key)?;
    }
    require_precondition(envelope, result_key)?;
    absent(reader, result_key)?;
    if e.resource_class != ex::ResourceClass::Investigator
        || e.current_attempt_id != attempt_id
        || e.first_attempt_id != attempt_id
        || a.status != ex::AttemptStatus::StartConsumed
        || a.collection_id.is_some()
        || a.worker_id.is_none()
        || a.consumption_command_id.is_none()
        || request.version != 1
        || owner.schema_version != 1
        || owner.execution_id != e.execution_id
        || owner.attempt_id != a.attempt_id
        || owner.investigator_version == 0
        || investigator.version <= owner.investigator_version
        || owner.request_sha256 != e.request_sha256
        || owner.specification_sha256 != e.specification_sha256
        || owner.instrument_sha256 != e.instrument_sha256
        || owner.provider_receipt != "not_received"
        || owner.investigator_id != session.investigator_id
        || owner.investigation_id != e.scientific_owner()?
        || owner.investigation_id != session.investigation_id
        || owner.human_session_id != session.human_session_id
        || owner.context_id != session.context_id
        || owner.context_version != session.context_version
        || owner.request_sha256 != session.request_sha256
        || owner.request_bytes != session.request_bytes
        || owner.context_manifest_sha256 != session.context_manifest_sha256
        || owner.context_manifest_bytes != session.context_manifest_bytes
        || owner.route != session.route
        || owner.model != session.model
        || owner.continuation_format != session.continuation_format
        || session.pending_request.as_deref() != Some(e.execution_id.as_str())
        || session.consumed_responses != owner.turn_index
        || session.request_turn_index != owner.turn_index
        || !matches!(
            session.response_state,
            None | Some(inv::ProviderResponseState::Uncertain)
        )
    {
        return Err(conflict(
            "provider collection does not own the consumed request turn",
        ));
    }
    // Deliberately no current-mode, scientific-head, grant or funding gate.
    // These facts describe already committed work and must remain collectable.
    Ok(Bindings {
        execution,
        attempt,
        investigator,
        request,
    })
}

pub fn decide_cancel_unsent(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &UnsentEvidence,
) -> Result<Transition, LabError> {
    validate_envelope(envelope)?;
    let p = cancel_unsent_request(envelope)?;
    let owned = capture_owned(envelope, reader, &p.attempt_id, &key("provider_unsent", &p.closure_id))?;
    let mut execution: ex::ExecutionData = parse(&owned.execution)?;
    let mut attempt: ex::AttemptData = parse(&owned.attempt)?;
    let mut investigator: inv::InvestigatorSessionData = parse(&owned.investigator)?;
    if evidence.attempt_id != p.attempt_id
        || evidence.execution_id != execution.execution_id
        || Some(evidence.worker_id.as_str()) != attempt.worker_id.as_deref()
        || Some(evidence.consumption_command_id.as_str()) != attempt.consumption_command_id.as_deref()
        || evidence.request_sha256 != execution.request_sha256
        || evidence.proof_sha256 != p.proof_sha256
        || execution.first_collection_id.is_some()
        || investigator.response_state.is_some()
        || investigator.last_provider_collection_id.is_some()
    {
        return Err(conflict("unsent proof differs from the consumed request"));
    }
    let worker_entity = required(reader, &key("worker", &evidence.worker_id))?;
    let mut worker: ex::WorkerData = parse(&worker_entity)?;
    let capacity_entity = required(reader, &key("resource_capacity", "investigator"))?;
    let mut capacity: ex::CapacityData = parse(&capacity_entity)?;
    if worker.worker_id != evidence.worker_id
        || worker.active_attempt_id.as_deref() != Some(&p.attempt_id)
        || capacity.resource_class != ex::ResourceClass::Investigator
        || capacity.active_attempt_ids.iter().filter(|id| *id == &p.attempt_id).count() != 1
    {
        return Err(conflict("unsent attempt capacity ownership differs"));
    }
    let prior = account(accounting::execution_contribution(&execution.ledger))?;
    execution.ledger = account(accounting::project_provider_cancelled_unsent(
        &execution.ledger, &p.attempt_id, execution.hard_conflict,
    ))?;
    let (budget_entity, mut budget) = ex::budget(reader, &execution.budget_id)?;
    budget.totals = account(accounting::replace_contribution(
        &budget.totals, Some(&prior), Some(&account(accounting::execution_contribution(&execution.ledger))?),
    ))?;
    attempt.status = ex::AttemptStatus::CancelledUnsent;
    attempt.collection_id = Some(p.closure_id.clone());
    worker.active_attempt_id = None;
    capacity.active_attempt_ids.retain(|id| id != &p.attempt_id);
    investigator.pending_request = None;
    investigator.provider_receipt = "cancelled_unsent".into();
    investigator.response_state = Some(inv::ProviderResponseState::CancelledUnsent);
    Ok(Transition {
        writes: vec![
            changed(owned.execution, to_value(execution)?)?,
            changed(owned.attempt, to_value(attempt)?)?,
            changed(owned.investigator, to_value(investigator)?)?,
            changed(worker_entity, to_value(worker)?)?,
            changed(capacity_entity, to_value(capacity)?)?,
            changed(budget_entity, to_value(budget)?)?,
            created("provider_unsent", &p.closure_id, to_value(evidence)?),
        ],
        outcome: json!({"attempt_id":p.attempt_id,"closure_id":p.closure_id,
            "status":"cancelled_unsent","settled":true,"dispatch_authorized":false}),
    })
}

pub fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    let p = request(envelope)?;
    let captured = capture(envelope, reader)?;
    let owner: inv::InvestigatorSessionData = parse(&captured.investigator)?;
    if owner.last_provider_collection_id.is_some() {
        return Err(conflict("previous observation requires explicit provider correction"));
    }
    decide_collection(reader, p, captured, evidence)
}

pub fn decide_correction(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    validate_envelope(envelope)?;
    let p = correct_collection_request(envelope)?;
    let captured = capture_owned(envelope, reader, &p.attempt_id, &key("provider_collection", &p.collection_id))?;
    let owner: inv::InvestigatorSessionData = parse(&captured.investigator)?;
    let execution: ex::ExecutionData = parse(&captured.execution)?;
    let (prior_entity, prior) = collection(reader, &p.prior_collection_id)?;
    require_precondition(envelope, &prior_entity.key)?;
    let correction_key = key("provider_collection_correction", &p.collection_id);
    require_precondition(envelope, &correction_key)?;
    absent(reader, &correction_key)?;
    let b = &evidence.binding;
    if owner.last_provider_collection_id.as_deref() != Some(&p.prior_collection_id)
        || owner.response_state != Some(inv::ProviderResponseState::Uncertain)
        || owner.active_tool_batch_id.is_some()
        || owner.prepared_turn_id.is_some()
        || execution.first_collection_id.is_some()
        || execution.hard_conflict
        || prior.binding.outcome != ProviderOutcome::Uncertain
        || prior.binding.transport_profile != LIVE_TRANSPORT_PROFILE
        || !b.outcome.is_known()
    {
        return Err(conflict("provider correction requires the current unresolved live response"));
    }
    let mut attribution = b.clone();
    attribution.outcome = prior.binding.outcome;
    attribution.observed_tool_call_count = prior.binding.observed_tool_call_count;
    attribution.receipt_sha256.clone_from(&prior.binding.receipt_sha256);
    attribution.receipt_bytes = prior.binding.receipt_bytes;
    attribution.artifacts.clone_from(&prior.binding.artifacts);
    if attribution != prior.binding || ["raw_body", "transport_metadata"].iter().any(|slot|
        b.artifacts.iter().find(|a| a.slot == *slot)
            != prior.binding.artifacts.iter().find(|a| a.slot == *slot))
    {
        return Err(conflict("provider correction changed consumed transport attribution"));
    }
    let mut result = decide_collection(reader, CollectRequest {
        attempt_id: p.attempt_id, collection_id: p.collection_id.clone(),
    }, captured, evidence)?;
    result.writes.push(created("provider_collection_correction", &p.collection_id,
        json!({"prior_collection_id":p.prior_collection_id,"correction_sha256":p.correction_sha256})));
    result.outcome["corrected_collection_id"] = json!(p.prior_collection_id);
    Ok(result)
}

fn decide_collection(
    reader: &impl StateReader,
    p: CollectRequest,
    captured: Bindings,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    let b = &evidence.binding;
    validate_binding(b)?;
    let mut execution: ex::ExecutionData = parse(&captured.execution)?;
    let mut attempt: ex::AttemptData = parse(&captured.attempt)?;
    let mut investigator: inv::InvestigatorSessionData = parse(&captured.investigator)?;
    if b.investigator_id != investigator.investigator_id
        || b.investigator_request_version != captured.request.version
        || b.execution_id != execution.execution_id
        || b.attempt_id != attempt.attempt_id
        || b.specification_sha256 != execution.specification_sha256
        || b.instrument_sha256 != execution.instrument_sha256
        || b.request_sha256 != execution.request_sha256
        || b.route != investigator.route
        || b.model != investigator.model
        || b.continuation_format != investigator.continuation_format
        || attempt.worker_id.as_deref() != Some(b.worker_id.as_str())
        || attempt.consumption_command_id.as_deref() != Some(b.consumption_command_id.as_str())
    {
        return Err(conflict(
            "provider completion proof differs from its consumed owner",
        ));
    }
    let worker_entity = required(reader, &key("worker", &b.worker_id))?;
    let mut worker: ex::WorkerData = parse(&worker_entity)?;
    let capacity_entity = required(reader, &key("resource_capacity", "investigator"))?;
    let mut capacity: ex::CapacityData = parse(&capacity_entity)?;
    if worker.worker_id != b.worker_id
        || worker.active_attempt_id.as_deref() != Some(b.attempt_id.as_str())
        || capacity.resource_class != ex::ResourceClass::Investigator
        || capacity.active_attempt_ids.len() > ex::ResourceClass::Investigator.capacity()
        || capacity
            .active_attempt_ids
            .iter()
            .filter(|id| *id == &b.attempt_id)
            .count()
            != 1
    {
        return Err(conflict(
            "provider result lost exact worker or capacity ownership",
        ));
    }
    let mut writes = vec![];
    if b.outcome.is_known() {
        let old = execution.clone();
        execution.ledger = account(accounting::project_provider_collection(
            &execution.ledger,
            &b.attempt_id,
            b.outcome.accounting_status(),
            execution.hard_conflict,
        ))?;
        if execution.first_collection_id.is_none() {
            execution.first_collection_id = Some(p.collection_id.clone());
        }
        attempt.status = b
            .outcome
            .attempt_status()
            .ok_or_else(|| corrupt("known provider status missing"))?;
        attempt.collection_id = Some(p.collection_id.clone());
        worker.active_attempt_id = None;
        capacity.active_attempt_ids.retain(|id| id != &b.attempt_id);
        investigator.consumed_responses = investigator
            .consumed_responses
            .checked_add(1)
            .filter(|count| *count <= investigator.allowance)
            .ok_or_else(|| conflict("investigator allowance exhausted"))?;
        investigator.pending_request = None;
        investigator.provider_receipt = if b.transport_profile == LIVE_TRANSPORT_PROFILE {
            "live_response_received"
        } else {
            "fixture_received"
        }
        .into();
        investigator.response_state = Some(if b.outcome == ProviderOutcome::Completed {
            inv::ProviderResponseState::ResponseCollected
        } else {
            inv::ProviderResponseState::Blocked
        });
        let (budget_entity, mut budget) = ex::budget(reader, &execution.budget_id)?;
        budget.totals = account(accounting::replace_contribution(
            &budget.totals,
            Some(&account(accounting::execution_contribution(&old.ledger))?),
            Some(&account(accounting::execution_contribution(
                &execution.ledger,
            ))?),
        ))?;
        // Unknown cost and original holds remain. Usually no monetary index
        // write is needed; avoid pretending collection settled anything.
        let prior: ex::BudgetData = parse(&budget_entity)?;
        if budget != prior {
            writes.push(changed(budget_entity, to_value(budget)?)?);
        }
        writes.extend([
            changed(captured.execution, to_value(execution)?)?,
            changed(captured.attempt, to_value(attempt)?)?,
            changed(worker_entity, to_value(worker)?)?,
            changed(capacity_entity, to_value(capacity)?)?,
        ]);
    } else {
        investigator.provider_receipt = "uncertain".into();
        investigator.response_state = Some(inv::ProviderResponseState::Uncertain);
    }
    investigator.last_provider_collection_id = Some(p.collection_id.clone());
    writes.push(changed(captured.investigator, to_value(investigator)?)?);
    let collection = CollectionData {
        collection_id: p.collection_id.clone(),
        binding: b.clone(),
        live_qualified: false,
        tools_authorized: false,
        continuation_authorized: false,
        payload_complete: matches!(
            b.outcome,
            ProviderOutcome::Completed | ProviderOutcome::Refused
        ),
    };
    writes.push(created(
        "provider_collection",
        &p.collection_id,
        to_value(collection)?,
    ));
    let mut private_objects: BTreeMap<String, u64> = BTreeMap::new();
    private_objects.insert(b.receipt_sha256.clone(), b.receipt_bytes);
    for object in &b.artifacts {
        if private_objects
            .insert(object.artifact_sha256.clone(), object.size_bytes)
            .is_some_and(|old| old != object.size_bytes)
        {
            return Err(invalid("same provider private digest has conflicting size"));
        }
    }
    for (sha256, size_bytes) in private_objects {
        let data = PrivateArtifactData {
            artifact_sha256: sha256.clone(),
            size_bytes,
            classification: PRIVATE_CLASS.into(),
        };
        match read(reader, &key("private_artifact", &sha256))? {
            Some(entity) => {
                let existing: PrivateArtifactData = parse(&entity)?;
                if existing != data {
                    return Err(conflict("provider private classification changed"));
                }
            }
            None => writes.push(created("private_artifact", &sha256, to_value(data)?)),
        }
    }
    Ok(Transition {
        writes,
        outcome: json!({"collection_id":p.collection_id,"attempt_id":p.attempt_id,"outcome":b.outcome,
        "collected":true,"settled":false,"capacity_released":b.outcome.is_known(),"response_consumed":b.outcome.is_known(),
        "cost_status":"unsettled","live_qualified":false,"tools_authorized":false,"continuation_authorized":false,
        "payload_complete":matches!(b.outcome, ProviderOutcome::Completed | ProviderOutcome::Refused),
        "dispatch_authorized":false,"scientific_claim":false}),
    })
}
