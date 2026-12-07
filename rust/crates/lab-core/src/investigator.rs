//! Initial investigator ownership of an exact, retained fresh request.
//!
//! These transitions create neither provider responses nor tool calls. Binding
//! a queued execution consumes no allowance and is not a dispatch capability.
//! The owning Store verifies exact context/specification/instrument bytes before
//! providing Evidence; final transitions recheck current state and source grants.
use super::*;
use crate::{context, execution};

pub const MAX_ALLOWANCE: u32 = 24;
pub const PROVIDER_PROFILE: &str = "investigator_provider_v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    pub investigator_id: String,
    pub context_id: String,
    pub allowance: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExtendAllowanceRequest {
    pub investigator_id: String,
    pub enrollment_sha256: String,
    pub allowance: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BindRequest {
    pub investigator_id: String,
    pub execution_id: String,
    pub attempt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_turn_id: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Open(OpenRequest),
    ExtendAllowance(ExtendAllowanceRequest),
    BindRequest(BindRequest),
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderResponseState {
    CancelledUnsent,
    ResponseCollected,
    Blocked,
    Uncertain,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InvestigatorSessionData {
    pub schema_version: u32,
    pub investigator_id: String,
    pub investigation_id: String,
    pub human_session_id: String,
    pub context_id: String,
    pub context_version: u64,
    pub route: String,
    pub model: String,
    pub continuation_format: String,
    pub request_sha256: String,
    pub request_bytes: u64,
    pub context_manifest_sha256: String,
    pub context_manifest_bytes: u64,
    pub allowance: u32,
    pub consumed_responses: u32,
    pub pending_request: Option<String>,
    pub provider_receipt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_state: Option<ProviderResponseState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_provider_collection_id: Option<String>,
    #[serde(default)]
    pub request_turn_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tool_batch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_turn_id: Option<String>,
}

/// Immutable pre-dispatch ownership. The version is the investigator version
/// before binding; the first binding advances that session exactly once.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InvestigatorRequestData {
    pub schema_version: u32,
    pub investigator_id: String,
    pub investigator_version: u64,
    pub investigation_id: String,
    pub human_session_id: String,
    pub context_id: String,
    pub context_version: u64,
    pub route: String,
    pub model: String,
    pub continuation_format: String,
    pub request_sha256: String,
    pub request_bytes: u64,
    pub context_manifest_sha256: String,
    pub context_manifest_bytes: u64,
    pub execution_id: String,
    pub attempt_id: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub provider_receipt: String,
    #[serde(default)]
    pub turn_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_turn_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CapturedBindings {
    pub context: Entity,
    pub session: Option<Entity>,
    pub execution: Option<Entity>,
    pub attempt: Option<Entity>,
    pub prepared: Option<Entity>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub bindings: CapturedBindings,
    pub request_sha256: String,
    pub request_bytes: u64,
    pub manifest_sha256: String,
    pub manifest_bytes: u64,
    pub specification_sha256: Option<String>,
}

pub fn is_command(kind: &str) -> bool {
    matches!(kind, "investigator.open" | "investigator.bind_request" | "investigator.extend_allowance")
}
pub fn request(envelope: &Envelope) -> Result<Command, LabError> {
    match envelope.command_type.as_str() {
        "investigator.open" => {
            let p: OpenRequest = payload(&envelope.payload)?;
            validate_id(&p.investigator_id)?;
            validate_id(&p.context_id)?;
            if !(1..=MAX_ALLOWANCE).contains(&p.allowance) {
                return Err(invalid("investigator allowance must be between one and 24"));
            }
            Ok(Command::Open(p))
        }
        "investigator.extend_allowance" => {
            let p: ExtendAllowanceRequest = payload(&envelope.payload)?;
            validate_id(&p.investigator_id)?;
            validate_digest(&p.enrollment_sha256)?;
            if !(1..=MAX_ALLOWANCE).contains(&p.allowance) {
                return Err(invalid("investigator allowance must be between one and 24"));
            }
            Ok(Command::ExtendAllowance(p))
        }
        "investigator.bind_request" => {
            let p: BindRequest = payload(&envelope.payload)?;
            validate_id(&p.investigator_id)?;
            validate_id(&p.execution_id)?;
            validate_id(&p.attempt_id)?;
            if let Some(id) = &p.prepared_turn_id {
                validate_id(id)?;
            }
            Ok(Command::BindRequest(p))
        }
        _ => Err(invalid("unsupported investigator command")),
    }
}
pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    request(envelope).map(|_| ())
}

/// Continuation compatibility labels match the established Python adapters.
/// They are distinct from the context manifest's wire-format labels.
pub fn route_identity(route: &str) -> Result<(&'static str, &'static str), LabError> {
    match route {
        "anthropic_direct" => Ok(("claude-fable-5-1", "anthropic_messages_v1")),
        "openrouter_inferencenet" => Ok(("moonshotai/kimi-k3", "openai_chat_v1")),
        _ => Err(invalid("unsupported investigator route; no substitution")),
    }
}
fn parse<T: DeserializeOwned>(entity: &Entity) -> Result<T, LabError> {
    serde_json::from_value(entity.data.clone())
        .map_err(|_| corrupt("invalid retained investigator record"))
}
fn preconditions(envelope: &Envelope, reader: &impl StateReader) -> Result<(), LabError> {
    for (entity_key, expected) in &envelope.preconditions {
        if read(reader, entity_key)?.map_or(0, |e| e.version) != *expected {
            return Err(conflict("investigator entity version changed"));
        }
    }
    Ok(())
}
fn check_context(data: &context::ResearchContextData, id: &str) -> Result<(), LabError> {
    validate_id(id)?;
    validate_digest(&data.request_sha256)?;
    validate_digest(&data.manifest_sha256)?;
    route_identity(&data.policy.route)?;
    if data.policy.context_id != id
        || data.policy.investigation_id != data.bindings.investigation_id
        || data.status != "retained_unsent"
        || data.dispatch_authorized
        || data.delivery != "not_attempted"
        || data.request_bytes == 0
        || data.request_bytes > context::MAX_REQUEST_BYTES
        || data.manifest_bytes == 0
        || data.manifest_bytes > context::MAX_BYTES
    {
        return Err(conflict(
            "investigator requires an exact retained fresh context",
        ));
    }
    Ok(())
}
pub fn retained_context(
    reader: &impl StateReader,
    context_id: &str,
) -> Result<(Entity, context::ResearchContextData), LabError> {
    validate_id(context_id)?;
    let entity = required(reader, &key("research_context", context_id))?;
    let data: context::ResearchContextData = parse(&entity)?;
    check_context(&data, context_id)?;
    crate::disclosure::require_disclosable(reader, &data.request_sha256)?;
    crate::disclosure::require_disclosable(reader, &data.manifest_sha256)?;
    // This retains the original scientific boundary and human-input cutoff.
    // Later human messages do not change an already prepared request.
    context::validate_context_access(reader, &data.bindings)?;
    Ok((entity, data))
}
fn validate_session(data: &InvestigatorSessionData, id: &str) -> Result<(), LabError> {
    for value in [
        id,
        &data.investigation_id,
        &data.human_session_id,
        &data.context_id,
    ] {
        validate_id(value)?;
    }
    validate_digest(&data.request_sha256)?;
    validate_digest(&data.context_manifest_sha256)?;
    let (model, format) = route_identity(&data.route)?;
    if data.schema_version != 1
        || data.investigator_id != id
        || data.context_version == 0
        || data.context_version > i64::MAX as u64
        || data.model != model
        || data.continuation_format != format
        || !(1..=MAX_ALLOWANCE).contains(&data.allowance)
        || data.consumed_responses > data.allowance
        || data.request_turn_index >= data.allowance
        || data.request_bytes == 0
        || data.request_bytes > context::MAX_REQUEST_BYTES
        || data.context_manifest_bytes == 0
        || data.context_manifest_bytes > context::MAX_BYTES
    {
        return Err(corrupt("invalid investigator session"));
    }
    if let Some(execution_id) = &data.pending_request {
        validate_id(execution_id)?;
    }
    if let Some(collection_id) = &data.last_provider_collection_id {
        validate_id(collection_id)?;
    }
    let consistent = match data.response_state {
        Some(ProviderResponseState::CancelledUnsent) => {
            data.consumed_responses == data.request_turn_index
                && data.provider_receipt == "cancelled_unsent"
                && data.pending_request.is_none()
                && data.last_provider_collection_id.is_none()
        }
        None => {
            data.consumed_responses == data.request_turn_index
                && data.provider_receipt == "not_received"
                && data.last_provider_collection_id.is_none()
        }
        Some(ProviderResponseState::Uncertain) => {
            data.consumed_responses == data.request_turn_index
                && data.provider_receipt == "uncertain"
                && data.pending_request.is_some()
                && data.last_provider_collection_id.is_some()
        }
        Some(ProviderResponseState::ResponseCollected | ProviderResponseState::Blocked) => {
            data.consumed_responses == data.request_turn_index + 1
                && matches!(
                    data.provider_receipt.as_str(),
                    "fixture_received" | "live_response_received"
                )
                && data.pending_request.is_none()
                && data.last_provider_collection_id.is_some()
        }
    };
    if !consistent {
        return Err(corrupt("investigator response lifecycle is inconsistent"));
    }
    Ok(())
}
pub fn session(
    reader: &impl StateReader,
    investigator_id: &str,
) -> Result<(Entity, InvestigatorSessionData), LabError> {
    validate_id(investigator_id)?;
    let entity = required(reader, &key("investigator_session", investigator_id))?;
    let data = parse(&entity)?;
    validate_session(&data, investigator_id)?;
    Ok((entity, data))
}
/// Verify the original retained context of a named investigator.
pub fn session_context(
    session: &InvestigatorSessionData,
    entity: &Entity,
    context: &context::ResearchContextData,
) -> Result<(), LabError> {
    let (model, format) = route_identity(&context.policy.route)?;
    if session.context_id != context.policy.context_id
        || session.context_version != entity.version
        || session.investigation_id != context.bindings.investigation_id
        || session.human_session_id != context.bindings.human_session_id
        || session.route != context.policy.route
        || session.model != model
        || session.continuation_format != format
        || (session.request_turn_index == 0
            && (session.request_sha256 != context.request_sha256
                || session.request_bytes != context.request_bytes
                || session.context_manifest_sha256 != context.manifest_sha256
                || session.context_manifest_bytes != context.manifest_bytes))
    {
        return Err(conflict("investigator context binding changed"));
    }
    Ok(())
}
fn require_sources(
    envelope: &Envelope,
    context: &context::ResearchContextData,
) -> Result<(), LabError> {
    require_precondition(
        envelope,
        &key("research_context", &context.policy.context_id),
    )?;
    for grant in &context.bindings.grant_bindings {
        require_precondition(envelope, &key("scientific_grant", &grant.grant_id))?;
    }
    Ok(())
}

pub fn capture(
    envelope: &Envelope,
    reader: &impl StateReader,
) -> Result<CapturedBindings, LabError> {
    validate_envelope(envelope)?;
    preconditions(envelope, reader)?;
    match request(envelope)? {
        Command::Open(p) => {
            let session_key = key("investigator_session", &p.investigator_id);
            require_precondition(envelope, &session_key)?;
            absent(reader, &session_key)?;
            let (context, data) = retained_context(reader, &p.context_id)?;
            require_sources(envelope, &data)?;
            Ok(CapturedBindings {
                context,
                session: None,
                execution: None,
                attempt: None,
                prepared: None,
            })
        }
        Command::ExtendAllowance(p) => {
            let (entity, data) = session(reader, &p.investigator_id)?;
            require_precondition(envelope, &entity.key)?;
            let (context, context_data) = retained_context(reader, &data.context_id)?;
            session_context(&data, &context, &context_data)?;
            require_sources(envelope, &context_data)?;
            if data.pending_request.is_some()
                || data.response_state != Some(ProviderResponseState::ResponseCollected)
                || p.allowance <= data.allowance
            {
                return Err(conflict("investigator allowance extension requires a completed response boundary"));
            }
            if let Some(id) = &data.prepared_turn_id {
                let (prepared_entity, turn) = crate::investigator_tools::prepared(reader, id)?;
                require_precondition(envelope, &prepared_entity.key)?;
                if turn.investigator_id != data.investigator_id
                    || turn.turn_index != data.consumed_responses
                    || data.last_provider_collection_id.as_deref() != Some(turn.source_collection_id.as_str())
                {
                    return Err(conflict("allowance extension prepared turn differs from the collected response"));
                }
                crate::investigator_tools::private_request_source(
                    reader, &data.investigation_id, &turn.request_sha256,
                )?;
            }
            let enrollment = crate::reserved_paid::recheck(envelope, reader, &p.enrollment_sha256)?;
            let kimi = matches!(enrollment.document.selection, crate::reserved_paid::Selection::KimiSessionProviderV1 { .. });
            if kimi != (context_data.policy.request_profile.is_some_and(|p| p.is_kimi_session()))
                || data.route != if kimi { "openrouter_inferencenet" } else { "anthropic_direct" } {
                return Err(conflict("allowance enrollment differs from investigator family"));
            }
            match enrollment.document.selection {
                crate::reserved_paid::Selection::KimiSessionProviderV1 {
                    investigator_id, context_id, initial_request_sha256, maximum_turns, ..
                } | crate::reserved_paid::Selection::SessionProvider {
                    investigator_id, context_id, initial_request_sha256, maximum_turns, ..
                } if investigator_id == data.investigator_id
                    && context_id == data.context_id
                    && initial_request_sha256 == context_data.request_sha256
                    && p.allowance <= maximum_turns => {}
                _ => return Err(conflict("successor enrollment does not cover the exact investigator and allowance")),
            }
            Ok(CapturedBindings { context, session: Some(entity), execution: None, attempt: None, prepared: None })
        }
        Command::BindRequest(p) => {
            let (session_entity, data) = session(reader, &p.investigator_id)?;
            require_precondition(envelope, &session_entity.key)?;
            if data.pending_request.is_some()
                || data.consumed_responses >= data.allowance
                || (p.prepared_turn_id.is_none()
                    && (data.consumed_responses != 0 || data.response_state.is_some()))
            {
                return Err(conflict(
                    "investigator already has a pending request or no allowance",
                ));
            }
            let request_key = key("investigator_request", &p.execution_id);
            require_precondition(envelope, &request_key)?;
            absent(reader, &request_key)?;
            let (context, context_data) = retained_context(reader, &data.context_id)?;
            session_context(&data, &context, &context_data)?;
            let prepared = if let Some(id) = &p.prepared_turn_id {
                let (entity, turn) = crate::investigator_tools::prepared(reader, id)?;
                require_precondition(envelope, &entity.key)?;
                let continuation_allowed = match data.response_state {
                    Some(ProviderResponseState::ResponseCollected) => true,
                    Some(ProviderResponseState::Blocked)
                        if data.last_provider_collection_id.as_deref() == Some(turn.source_collection_id.as_str()) =>
                    {
                        let (source, collection) = crate::provider::collection(reader, &turn.source_collection_id)?;
                        require_precondition(envelope, &source.key)?;
                        collection.binding.outcome == crate::provider::ProviderOutcome::Incomplete
                            && collection.binding.investigator_id == data.investigator_id
                            && collection.binding.request_sha256 == data.request_sha256
                    }
                    _ => false,
                };
                if data.prepared_turn_id.as_deref() != Some(id)
                    || turn.investigator_id != data.investigator_id
                    || turn.turn_index != data.consumed_responses
                    || !continuation_allowed
                {
                    return Err(conflict("prepared request is not the next owned turn"));
                }
                crate::investigator_tools::private_request_source(
                    reader,
                    &data.investigation_id,
                    &turn.request_sha256,
                )?;
                for grant in &turn.grants {
                    require_precondition(envelope, &key("scientific_grant", &grant.grant_id))?;
                }
                if let Some(policy) = &turn.future_policy {
                    for fact in crate::investigator_tools::validate_future_policy_current(
                        reader,
                        &data.investigation_id,
                        policy,
                    )? {
                        require_precondition(envelope, &fact.key)?;
                    }
                }
                Some(entity)
            } else {
                context::validate_context_bindings_current(reader, &context_data.bindings)?;
                None
            };
            let expected_request = if let Some(entity) = &prepared {
                parse::<crate::investigator_tools::PreparedTurnData>(entity)?.request_sha256
            } else {
                data.request_sha256.clone()
            };
            require_sources(envelope, &context_data)?;
            if prepared.is_none() && context_data.bindings.scientific_head.is_some() {
                require_precondition(envelope, &key("scientific_head", &data.investigation_id))?;
            }
            let (execution, e) = execution::execution(reader, &p.execution_id)?;
            let (attempt, a) = execution::attempt(reader, &p.attempt_id)?;
            require_precondition(envelope, &execution.key)?;
            require_precondition(envelope, &attempt.key)?;
            if e.resource_class != execution::ResourceClass::Investigator
                || e.scientific_owner()? != data.investigation_id
                || e.request_sha256 != expected_request
                || e.first_attempt_id != p.attempt_id
                || e.current_attempt_id != p.attempt_id
                || e.first_collection_id.is_some()
                || e.hard_conflict
                || a.execution_id != p.execution_id
                || a.status != execution::AttemptStatus::Queued
                || a.worker_id.is_some()
                || a.consumption_command_id.is_some()
                || a.collection_id.is_some()
            {
                return Err(conflict(
                    "investigator binding requires its exact queued first attempt",
                ));
            }
            for source in &context_data.bindings.grant_bindings {
                if !e.grant_bindings.contains(source) {
                    return Err(conflict(
                        "investigator execution omits an original context grant",
                    ));
                }
            }
            for source in &e.grant_bindings {
                let (entity, grant) = crate::science::scientific_grant(reader, &source.grant_id)?;
                crate::disclosure::require_disclosable(reader, &grant.artifact_sha256)?;
                require_precondition(envelope, &entity.key)?;
                if !grant.active
                    || grant.investigation_id != data.investigation_id
                    || entity.version != source.version
                    || grant.artifact_sha256 != source.artifact_sha256
                {
                    return Err(conflict("investigator execution source grant changed"));
                }
            }
            Ok(CapturedBindings {
                context,
                session: Some(session_entity),
                execution: Some(execution),
                attempt: Some(attempt),
                prepared,
            })
        }
    }
}

pub fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    let current = capture(envelope, reader)?;
    if current != evidence.bindings {
        return Err(conflict("verified investigator bindings changed"));
    }
    let context: context::ResearchContextData = parse(&current.context)?;
    let expected = if let Some(entity) = &current.prepared {
        let turn: crate::investigator_tools::PreparedTurnData = parse(entity)?;
        (
            turn.request_sha256,
            turn.request_bytes,
            turn.manifest_sha256,
            turn.manifest_bytes,
        )
    } else {
        (
            context.request_sha256.clone(),
            context.request_bytes,
            context.manifest_sha256.clone(),
            context.manifest_bytes,
        )
    };
    if evidence.request_sha256 != expected.0
        || evidence.request_bytes != expected.1
        || evidence.manifest_sha256 != expected.2
        || evidence.manifest_bytes != expected.3
    {
        return Err(conflict(
            "verified investigator request or context manifest differs",
        ));
    }
    match request(envelope)? {
        Command::Open(p) => {
            if evidence.specification_sha256.is_some() {
                return Err(invalid("opening has no execution specification"));
            }
            let (model, format) = route_identity(&context.policy.route)?;
            let data = InvestigatorSessionData {
                schema_version: 1,
                investigator_id: p.investigator_id.clone(),
                investigation_id: context.bindings.investigation_id,
                human_session_id: context.bindings.human_session_id,
                context_id: p.context_id,
                context_version: current.context.version,
                route: context.policy.route,
                model: model.into(),
                continuation_format: format.into(),
                request_sha256: context.request_sha256,
                request_bytes: context.request_bytes,
                context_manifest_sha256: context.manifest_sha256,
                context_manifest_bytes: context.manifest_bytes,
                allowance: p.allowance,
                consumed_responses: 0,
                pending_request: None,
                provider_receipt: "not_received".into(),
                response_state: None,
                last_provider_collection_id: None,
                request_turn_index: 0,
                active_tool_batch_id: None,
                prepared_turn_id: None,
            };
            validate_session(&data, &p.investigator_id)?;
            let entity = created("investigator_session", &p.investigator_id, to_value(data)?);
            Ok(Transition {
                writes: vec![entity],
                outcome: json!({"investigator_id":p.investigator_id,"opened":true,
                "consumed_responses":0,"provider_receipt":"not_received","dispatch_authorized":false,"delivery":"not_attempted"}),
            })
        }
        Command::ExtendAllowance(p) => {
            if evidence.specification_sha256.is_some() {
                return Err(invalid("allowance extension has no execution specification"));
            }
            let mut entity = current.session.ok_or_else(|| corrupt("investigator session snapshot missing"))?;
            let mut data: InvestigatorSessionData = parse(&entity)?;
            let previous_allowance = data.allowance;
            data.allowance = p.allowance;
            validate_session(&data, &p.investigator_id)?;
            entity.version = entity.version.checked_add(1).ok_or_else(|| corrupt("investigator version overflow"))?;
            entity.data = to_value(data)?;
            Ok(Transition {
                writes: vec![entity],
                outcome: json!({"investigator_id":p.investigator_id,"previous_allowance":previous_allowance,
                    "allowance":p.allowance,"enrollment_sha256":p.enrollment_sha256,"dispatch_authorized":false}),
            })
        }
        Command::BindRequest(p) => {
            let session_entity = current
                .session
                .ok_or_else(|| corrupt("investigator session snapshot missing"))?;
            let mut data: InvestigatorSessionData = parse(&session_entity)?;
            let execution_entity = current
                .execution
                .ok_or_else(|| corrupt("investigator execution snapshot missing"))?;
            let execution: execution::ExecutionData = parse(&execution_entity)?;
            if evidence.specification_sha256.as_deref()
                != Some(execution.specification_sha256.as_str())
            {
                return Err(conflict("verified investigator specification differs"));
            }
            if let Some(entity) = &current.prepared {
                let turn: crate::investigator_tools::PreparedTurnData = parse(entity)?;
                data.request_turn_index = turn.turn_index;
                data.request_sha256 = turn.request_sha256;
                data.request_bytes = turn.request_bytes;
                data.context_manifest_sha256 = turn.manifest_sha256;
                data.context_manifest_bytes = turn.manifest_bytes;
                data.response_state = None;
                data.last_provider_collection_id = None;
                data.provider_receipt = "not_received".into();
                data.active_tool_batch_id = None;
                data.prepared_turn_id = None;
            }
            let request = InvestigatorRequestData {
                schema_version: 1,
                investigator_id: p.investigator_id.clone(),
                investigator_version: session_entity.version,
                investigation_id: data.investigation_id.clone(),
                human_session_id: data.human_session_id.clone(),
                context_id: data.context_id.clone(),
                context_version: data.context_version,
                route: data.route.clone(),
                model: data.model.clone(),
                continuation_format: data.continuation_format.clone(),
                request_sha256: data.request_sha256.clone(),
                request_bytes: data.request_bytes,
                context_manifest_sha256: data.context_manifest_sha256.clone(),
                context_manifest_bytes: data.context_manifest_bytes,
                execution_id: p.execution_id.clone(),
                attempt_id: p.attempt_id.clone(),
                specification_sha256: execution.specification_sha256,
                instrument_sha256: execution.instrument_sha256,
                provider_receipt: "not_received".into(),
                turn_index: data.request_turn_index,
                prepared_turn_id: p.prepared_turn_id.clone(),
            };
            data.pending_request = Some(p.execution_id.clone());
            Ok(Transition {
                writes: vec![
                    changed(session_entity, to_value(data)?)?,
                    created("investigator_request", &p.execution_id, to_value(request)?),
                ],
                outcome: json!({"investigator_id":p.investigator_id,"execution_id":p.execution_id,"attempt_id":p.attempt_id,
                    "bound":true,"consumed_responses":0,"provider_receipt":"not_received","dispatch_authorized":false,"delivery":"not_attempted"}),
            })
        }
    }
}

/// Required by investigator-resource claim/start. It is intentionally state
/// only: the Store must additionally verify the exact request and contract bytes.
/// Collection does not call this gate, so pause/revocation cannot erase work.
pub fn require_execution_owner(
    reader: &impl StateReader,
    execution: &execution::ExecutionData,
    attempt: &execution::AttemptData,
) -> Result<(), LabError> {
    if execution.resource_class != execution::ResourceClass::Investigator {
        return Ok(());
    }
    let entity = required(
        reader,
        &key("investigator_request", &execution.execution_id),
    )?;
    let bound: InvestigatorRequestData = parse(&entity)?;
    let (session_entity, data) = session(reader, &bound.investigator_id)?;
    let (context_entity, context) = retained_context(reader, &data.context_id)?;
    session_context(&data, &context_entity, &context)?;
    if bound.turn_index == 0 {
        context::validate_context_bindings_current(reader, &context.bindings)?;
    } else {
        let turn = crate::investigator_tools::private_request_source(
            reader,
            &data.investigation_id,
            &bound.request_sha256,
        )?;
        if bound.prepared_turn_id.as_deref() != Some(&turn.prepared_turn_id)
            || turn.turn_index != bound.turn_index
        {
            return Err(conflict("private request turn ownership differs"));
        }
    }
    let expected_session_version = bound
        .investigator_version
        .checked_add(1)
        .ok_or_else(|| corrupt("investigator version overflow"))?;
    if entity.version != 1
        || bound.schema_version != 1
        || bound.turn_index != data.request_turn_index
        || data.consumed_responses != bound.turn_index
        || bound.investigator_version == 0
        || session_entity.version != expected_session_version
        || bound.investigation_id != data.investigation_id
        || bound.human_session_id != data.human_session_id
        || bound.context_id != data.context_id
        || bound.context_version != data.context_version
        || bound.route != data.route
        || bound.model != data.model
        || bound.continuation_format != data.continuation_format
        || bound.request_sha256 != data.request_sha256
        || bound.request_bytes != data.request_bytes
        || bound.context_manifest_sha256 != data.context_manifest_sha256
        || bound.context_manifest_bytes != data.context_manifest_bytes
        || bound.provider_receipt != "not_received"
        || data.pending_request.as_deref() != Some(execution.execution_id.as_str())
        || data.consumed_responses >= data.allowance
        || bound.execution_id != execution.execution_id
        || bound.attempt_id != attempt.attempt_id
        || execution.scientific_owner()? != data.investigation_id
        || execution.request_sha256 != bound.request_sha256
        || execution.specification_sha256 != bound.specification_sha256
        || execution.instrument_sha256 != bound.instrument_sha256
        || execution.first_attempt_id != attempt.attempt_id
        || execution.current_attempt_id != attempt.attempt_id
        || attempt.execution_id != execution.execution_id
        || !matches!(
            attempt.status,
            execution::AttemptStatus::Queued
                | execution::AttemptStatus::Dispatching
                | execution::AttemptStatus::StartConsumed
        )
    {
        return Err(conflict(
            "investigator execution lacks its exact pending owner",
        ));
    }
    Ok(())
}
