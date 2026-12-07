//! Current authority for reading a completed, allocated development evaluation.
use super::*;
use crate::{development_draw as draw, evaluation};

fn immutable(reader: &impl StateReader, entity_key: &str, kind: &str) -> Result<Entity, LabError> {
    let entity = required(reader, entity_key)?;
    if entity.kind != kind || entity.key != entity_key || entity.version != 1 {
        return Err(corrupt(
            "prospective result source is not its original immutable record",
        ));
    }
    Ok(entity)
}

/// Numerical capabilities authorize verification only. Their artifact hashes
/// are never added to the investigator's provider-visible grant list.
pub fn accepted(
    reader: &impl StateReader,
    investigator_id: &str,
    investigation_id: &str,
    collection_id: &str,
) -> Result<Option<evaluation::AcceptedEvaluationData>, LabError> {
    let (collection, c) = execution::owned_collection(reader, collection_id)?;
    let id = &c.binding.execution_id;
    let target = read(reader, &key("development_draw_target", id))?;
    let round = if let Some(entity) = &target {
        crate::development_round::Location::from_index(investigation_id, &entity.data)?
    } else {
        let (_, inv) = investigation(reader, investigation_id)?;
        match inv.accepted_plan_sha256 {
            Some(plan) => crate::development_round::Location::for_plan(reader, investigation_id, &plan)?,
            None => crate::development_round::Location::legacy(investigation_id),
        }
    };
    let forecast = read(reader, &round.prediction_key())?;
    let named_arm = forecast.as_ref().is_some_and(|f| {
        let plan = &f.data["comparison"];
        plan["profile"].as_str().is_some_and(prediction::is_draw_profile)
            && (plan["parent_execution_id"] == *id || plan["child_execution_id"] == *id)
    });
    if target.is_none() && !named_arm {
        // Never reinterpret a retained prospective assessment as legacy if its
        // forecast/target index is lost. Ordinary, unaccepted V1 results remain readable.
        if let Some(source) = read(reader, &evaluation::source_key(collection_id))? {
            let source: evaluation::EvaluationSourceData = parse(&source)?;
            let retained = required(reader, &key("accepted_evaluation", &source.evaluation_id))?;
            if retained.data["schema_version"] == 2 || !retained.data["prospective_draw"].is_null()
            {
                return Err(conflict(
                    "prospective acceptance lost its allocated forecast",
                ));
            }
        }
        return Ok(None);
    }
    let (target, forecast) = target
        .zip(forecast)
        .ok_or_else(|| conflict("forecast evaluation has no owned draw allocation"))?;
    let allocation: draw::Allocation = parse(&immutable(
        reader,
        &round.draw_key(),
        round.draw_kind(),
    )?)?;
    let child = match target.data["arm"].as_str() {
        Some("parent") if id == &allocation.comparison.parent_execution_id => false,
        Some("child") if id == &allocation.comparison.child_execution_id => true,
        _ => {
            return Err(conflict(
                "prospective result arm differs from allocated execution",
            ))
        }
    };
    let investigation = required(reader, &key("investigation", investigation_id))?;
    let seed = immutable(
        reader,
        &key(
            "development_draw_seed",
            &allocation.draw.descriptor.seed.to_string(),
        ),
        "development_draw_seed",
    )?;
    if !named_arm
        || target.version != 1
        || target.kind != "development_draw_target"
        || target.data["investigation_id"] != investigation_id
        || forecast.version != 1
        || forecast.kind != round.prediction_kind()
        || target.data.get("round_plan_sha256") != seed.data.get("round_plan_sha256")
        || round.plan_sha256.as_ref().is_some_and(|plan| plan != &allocation.plan_sha256)
        || !allocation.has_qualified_release()
        || allocation.investigation_id != investigation_id
        || allocation.investigator_id != investigator_id
        || allocation.transport_profile != provider::LIVE_TRANSPORT_PROFILE
        || allocation.draw.descriptor.boundary_sha256 != allocation.prediction_head
        || seed.data["investigation_id"] != investigation_id
        || seed.data["descriptor_sha256"] != allocation.draw.descriptor_sha256
        || forecast.data["investigation_id"] != investigation_id
        || forecast.data["human_session_id"] != allocation.session_id
        || forecast.data["transport_profile"] != allocation.transport_profile
        || forecast.data["investigator_id"] != investigator_id
        || forecast.data["prediction_command_id"] != allocation.prediction_command_id
        || forecast.data["source_collection_id"] != allocation.source_collection_id
        || forecast.data["comparison"] != to_value(&allocation.comparison)?
        || forecast.data["plan_sha256"] != allocation.plan_sha256
        || investigation.data["session_id"] != allocation.session_id
    {
        return Err(conflict(
            "prospective forecast ownership or selected release differs",
        ));
    }
    allocation.draw.validate_purpose("episode")?;
    let source_id = forecast.data["source_execution_id"]
        .as_str()
        .ok_or_else(|| corrupt("forecast execution missing"))?;
    let (_, original) = execution::execution(reader, source_id)?;
    if original.scientific_owner()? != investigation_id
        || original.hard_conflict
        || original.ledger.needs_reconciliation()
        || original.resource_class != execution::ResourceClass::Investigator
        || original.plan_sha256 != allocation.plan_sha256
        || original.first_collection_id.as_deref() != Some(allocation.source_collection_id.as_str())
        || !original.grant_bindings.iter().any(|g| {
            forecast.data["plan_grant_id"] == g.grant_id
                && g.artifact_sha256 == allocation.plan_sha256
        })
    {
        return Err(conflict(
            "prospective source execution, plan grant or outcome differs",
        ));
    }
    check_grants(reader, investigation_id, &original.grant_bindings)?;
    let (_, provider_source) = provider::collection(reader, &allocation.source_collection_id)?;
    let b = &provider_source.binding;
    if b.outcome != provider::ProviderOutcome::Completed
        || b.investigator_id != investigator_id
        || b.execution_id != original.execution_id
        || b.transport_profile != allocation.transport_profile
        || b.request_sha256 != original.request_sha256
        || forecast.data["source_request_sha256"] != b.request_sha256
        || forecast.data["source_receipt_sha256"] != b.receipt_sha256
        || forecast.data["source_attempt_id"] != b.attempt_id
        || !b.artifacts.iter().any(|a| {
            a.slot == "normalized_report"
                && forecast.data["source_normalized_sha256"] == a.artifact_sha256
        })
        || draw::derive(
            &b.authority_generation,
            &allocation.prediction_head,
            &allocation.prediction_request_hash,
            false,
        )? != allocation.draw
    {
        return Err(conflict(
            "prospective draw differs from its originating live forecast",
        ));
    }

    let (_, e) = execution::execution(reader, id)?;
    let (_, a) = execution::attempt(reader, &c.binding.attempt_id)?;
    let index: evaluation::EvaluationSourceData = parse(&immutable(
        reader,
        &evaluation::source_key(collection_id),
        "evaluation_source",
    )?)?;
    let d: evaluation::AcceptedEvaluationData = parse(&immutable(
        reader,
        &key("accepted_evaluation", &index.evaluation_id),
        "accepted_evaluation",
    )?)?;
    evaluation::validate_accepted(&d)?;
    if collection.version != 1
        || c.binding.outcome != execution::LocalOutcome::Completed
        || a.status != execution::AttemptStatus::Completed
        || a.execution_id != *id
        || a.collection_id.as_deref() != Some(collection_id)
        || a.attempt_id != e.current_attempt_id
        || e.hard_conflict
        || e.ledger.needs_reconciliation()
        || e.scientific_owner()? != investigation_id
        || e.resource_class != execution::ResourceClass::Cpu
        || index.collection_id != collection_id
        || d.evaluation_id != index.evaluation_id
        || index.report_sha256 != d.report.sha256
        || index.predictions_sha256 != d.predictions.sha256
        || d.schema_version != 2
        || d.prospective_draw.as_ref() != Some(&allocation.draw)
        || d.investigation_id != investigation_id
        || d.collection_id != collection_id
        || d.execution_id != *id
        || d.attempt_id != a.attempt_id
        || d.operational_plan_sha256 != allocation.plan_sha256
        || d.operational_plan_sha256 != e.plan_sha256
        || d.adapter_release_sha256 != allocation.numerical_release_sha256
        || d.specification_sha256 != e.specification_sha256
        || d.instrument_sha256 != e.instrument_sha256
        || d.request_sha256 != e.request_sha256
        || d.collection_receipt.sha256 != c.binding.receipt_sha256
        || d.grant_bindings != e.grant_bindings
    {
        return Err(conflict(
            "accepted prospective result has different ownership or draw",
        ));
    }
    match (&d.source, &e.source_model, child) {
        (evaluation::EvaluationSource::AcceptedModel { binding }, Some(source), _) if binding == source => {
            draw::check_evaluation_model(reader, investigation_id, &allocation.comparison, source, child)?;
        }
        (evaluation::EvaluationSource::UnchangedParent { checkpoint, .. }, None, false)
            if allocation.comparison.profile == prediction::DRAW_PLAN_PROFILE
                && checkpoint.sha256 == allocation.comparison.parent_checkpoint_sha256 => {}
        _ => {
            return Err(conflict(
                "accepted prospective model source differs from allocated arm",
            ))
        }
    }
    evaluation::check_input_grants(reader, investigation_id, &e.instrument_sha256, &e.grant_bindings)?;
    Ok(Some(d))
}
