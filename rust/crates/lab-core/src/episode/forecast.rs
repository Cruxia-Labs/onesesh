//! Read access to the original forecast is independent of the current operator,
//! selected investigation, or later turns of the original investigator.
use super::*;

#[derive(Deserialize)]
struct Prediction {
    human_session_id: String,
    investigation_id: String,
    investigator_id: String,
    prediction_command_id: String,
    plan_sha256: String,
    plan_grant_id: String,
    source_execution_id: String,
    source_collection_id: String,
    transport_profile: String,
    direction: investigator_tools::prediction::Direction,
    comparison: investigator_tools::prediction::Plan,
}

fn selected(
    reader: &impl StateReader,
    session: &str,
    inv: &str,
    record: &Entity,
) -> Result<Value, LabError> {
    let p: Prediction = parse_stored(&record.data)?;
    let (_, original) = execution::execution(reader, &p.source_execution_id)?;
    let bound: investigator::InvestigatorRequestData = parse_stored(
        &required(reader, &key("investigator_request", &p.source_execution_id))?.data,
    )?;
    let (_, source) = provider::collection(reader, &p.source_collection_id)?;
    let transport = &source.binding;
    if record.version != 1
        || p.investigation_id != inv
        || p.human_session_id != session
        || bound.investigation_id != inv
        || bound.human_session_id != session
        || bound.investigator_id != p.investigator_id
        || bound.execution_id != p.source_execution_id
        || bound.attempt_id != transport.attempt_id
        || bound.request_sha256 != transport.request_sha256
        || original.scientific_owner()? != inv
        || original.plan_sha256 != p.plan_sha256
        || original.hard_conflict
        || original.ledger.needs_reconciliation()
        || original.first_collection_id.as_deref() != Some(p.source_collection_id.as_str())
        || !original
            .grant_bindings
            .iter()
            .any(|g| g.grant_id == p.plan_grant_id && g.artifact_sha256 == p.plan_sha256)
        || transport.outcome != provider::ProviderOutcome::Completed
        || transport.execution_id != p.source_execution_id
        || transport.investigator_id != p.investigator_id
        || transport.transport_profile != p.transport_profile
    {
        return Err(conflict("forecast source unavailable"));
    }
    investigator_tools::check_grants(reader, inv, &original.grant_bindings)?;
    if bound.turn_index == 0 {
        let (_, ctx) = investigator::retained_context(reader, &bound.context_id)?;
        context::validate_context_access(reader, &ctx.bindings)?;
    } else {
        let turn = investigator_tools::private_request_source(reader, inv, &bound.request_sha256)?;
        if bound.prepared_turn_id.as_deref() != Some(turn.prepared_turn_id.as_str())
            || turn.investigator_id != p.investigator_id
            || turn.turn_index != bound.turn_index
        {
            return Err(conflict("forecast source turn differs"));
        }
    }
    let (origin, purpose) = match p.transport_profile.as_str() {
        provider::LIVE_TRANSPORT_PROFILE => ("live_provider", "episode"),
        provider::FIXED_TRANSPORT_PROFILE => ("fixture", "fixture"),
        _ => return Err(conflict("unsupported forecast source")),
    };
    let round = crate::development_round::Location::for_plan(reader, inv, &p.plan_sha256)?;
    if record.kind != round.prediction_kind() || record.key != round.prediction_key() {
        return Err(conflict("forecast round identity differs"));
    }
    let draw = if let Some(entity) = read(reader, &round.draw_key())? {
        let a: development_draw::Allocation = parse_stored(&entity.data)?;
        if entity.version != 1
            || !a.has_qualified_release()
            || a.session_id != session
            || a.investigation_id != inv
            || a.investigator_id != p.investigator_id
            || a.transport_profile != p.transport_profile
            || a.prediction_command_id != p.prediction_command_id
            || a.source_collection_id != p.source_collection_id
            || a.plan_sha256 != p.plan_sha256
            || a.comparison != p.comparison
            || a.draw.descriptor.boundary_sha256 != a.prediction_head
            || a.draw.descriptor.purpose != purpose
        {
            return Err(conflict("draw source differs from forecast"));
        }
        a.draw.validate_purpose(purpose)?;
        Some(
            json!({"purpose":purpose,"seed":a.draw.descriptor.seed,"world_count":a.draw.descriptor.world_count,
                    "descriptor_sha256":a.draw.descriptor_sha256}),
        )
    } else {
        None
    };
    let mut forecast = json!({"status":"recorded","origin":origin,"investigator_id":p.investigator_id,"model":bound.model,
        "route":bound.route,"direction":p.direction,"metric":p.comparison.metric,"plan_sha256":p.plan_sha256,
        "prediction_command_id":p.prediction_command_id,"draw":draw});
    if let Some(registered) = p.comparison.registered_comparison {
        forecast["registered_comparison"] = to_value(&registered)?;
        forecast["comparator"] = json!(p.comparison.comparator);
    }
    Ok(forecast)
}

pub(super) fn view(reader: &impl StateReader, session: &str, inv: &str) -> Result<Value, LabError> {
    let (_, investigation) = investigation(reader, inv)?;
    let round = match investigation.accepted_plan_sha256 {
        Some(plan) => crate::development_round::Location::for_plan(reader, inv, &plan)?,
        None => crate::development_round::Location::legacy(inv),
    };
    let Some(record) = read(reader, &round.prediction_key())? else {
        return Ok(json!({"status":"not_recorded"}));
    };
    guarded(reader, session, inv, &record)
}

fn guarded(reader: &impl StateReader, session: &str, inv: &str, record: &Entity) -> Result<Value, LabError> {
    match selected(reader, session, inv, record) {
        Err(LabError::Conflict(_) | LabError::Invalid(_) | LabError::NotFound(_)) => {
            Ok(json!({"status":"source_unavailable"}))
        }
        result => result,
    }
}

/// Authorize each historical entity using its own forecast and original grants.
pub fn visible(reader: &impl StateReader, entity: &Entity) -> Result<bool, LabError> {
    let id = entity.data["investigation_id"].as_str().ok_or_else(|| corrupt("forecast owner absent"))?;
    let (_, inv) = investigation(reader, id)?;
    let round = match entity.kind.as_str() {
        "round_prediction" | "round_draw" => crate::development_round::Location::round(
            id, entity.data["plan_sha256"].as_str().ok_or_else(|| corrupt("round plan absent"))?)?,
        "development_draw_seed" | "development_draw_target" => crate::development_round::Location::from_index(id, &entity.data)?,
        _ => crate::development_round::Location::legacy(id),
    };
    let Some(record) = read(reader, &round.prediction_key())? else { return Ok(false); };
    let view = guarded(reader, &inv.session_id, id, &record)?;
    if view["status"] != "recorded" || entity.version != 1 { return Ok(false); }
    let matches = match entity.kind.as_str() {
        "round_prediction" | "investigation_prediction" => entity == &record,
        "round_draw" | "development_draw" => entity.key == round.draw_key() && !view["draw"].is_null(),
        "development_draw_target" => {
            let target = match entity.data["arm"].as_str() {
                Some("parent") => &record.data["comparison"]["parent_execution_id"],
                Some("child") => &record.data["comparison"]["child_execution_id"],
                _ => return Ok(false),
            };
            !view["draw"].is_null() && target.as_str().is_some_and(|id| entity.key == key("development_draw_target", id))
        }
        "development_draw_seed" => view["draw"]["seed"].as_u64().is_some_and(|seed|
            entity.key == key("development_draw_seed", &seed.to_string())
                && entity.data["descriptor_sha256"] == view["draw"]["descriptor_sha256"]),
        _ => false,
    };
    Ok(matches)
}
