//! Allocation uses an earlier verified journal entry, never a caller-provided head or seed.
use super::*;
use draw::Allocation;
use lab_artifacts::ArtifactStore;
use lab_core::{
    development_draw as draw, execution as ex, investigator_tools, models, provider, science, tiny,
    Transition,
};

fn conflict(message: &str) -> LabError {
    LabError::Conflict(message.into())
}
fn require(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict(message))
    }
}
fn entity(reader: &impl StateReader, kind: &str, id: &str) -> Result<Entity, LabError> {
    reader
        .entity(&format!("{kind}:{id}"))?
        .ok_or_else(|| conflict("draw source absent"))
}
fn new(kind: &str, id: &str, data: Value) -> Entity {
    Entity {
        key: format!("{kind}:{id}"),
        kind: kind.into(),
        version: 1,
        data,
    }
}
fn version(command: &Envelope, key: &str, expected: u64) -> Result<(), LabError> {
    require(
        command.preconditions.get(key) == Some(&expected),
        "missing or stale draw precondition",
    )
}
fn unique(reader: &impl StateReader, record: &Entity) -> Result<(), LabError> {
    require(
        reader.entity(&record.key)?.is_none(),
        "draw or target already allocated",
    )
}

#[derive(Deserialize)]
struct Prediction {
    prediction_command_id: String,
    investigation_id: String,
    human_session_id: String,
    investigator_id: String,
    plan_sha256: String,
    comparison: investigator_tools::prediction::Plan,
    source_collection_id: String,
    source_execution_id: String,
    source_attempt_id: String,
    source_normalized_sha256: String,
    source_request_sha256: String,
    plan_grant_id: String,
    transport_profile: String,
    result_id: String,
    batch_id: String,
    call_index: u32,
}

pub(super) fn allocate(
    command: &Envelope,
    reader: &impl StateReader,
    conn: &Connection,
    generation: &str,
    current_sequence: u64,
) -> Result<Transition, LabError> {
    let r = draw::request(command)?;
    for (key, expected) in &command.preconditions {
        require(
            reader.entity(key)?.map_or(0, |e| e.version) == *expected,
            "draw precondition changed",
        )?;
    }
    let investigation = entity(reader, "investigation", &r.investigation_id)?;
    let plan = investigation.data["accepted_plan_sha256"].as_str().ok_or_else(|| conflict("no accepted comparison plan"))?;
    let round = lab_core::development_round::Location::for_plan(reader, &r.investigation_id, plan)?;
    let forecast = entity(reader, round.prediction_kind(), &round.id)?;
    let p: Prediction = serde_json::from_value(forecast.data.clone()).map_err(storage)?;
    let source = entity(reader, "execution", &p.source_execution_id)?;
    let exec: ex::ExecutionData = serde_json::from_value(source.data.clone()).map_err(storage)?;
    let (owner, session) = lab_core::investigator::session(reader, &p.investigator_id)?;
    let (collection, collected) = provider::collection(reader, &p.source_collection_id)?;
    let (grant, plan_grant) = science::scientific_grant(reader, &p.plan_grant_id)?;
    for e in [
        &forecast,
        &investigation,
        &source,
        &owner,
        &collection,
        &grant,
    ] {
        version(command, &e.key, e.version)?;
    }
    require(
        forecast.version == 1
            && p.investigation_id == r.investigation_id
            && p.human_session_id == r.session_id
            && investigation.data["session_id"] == r.session_id
            && investigation.data["accepted_plan_sha256"] == p.plan_sha256
            && session.investigation_id == r.investigation_id
            && session.human_session_id == r.session_id
            && investigator_tools::prediction::is_draw_profile(&p.comparison.profile),
        "draw requires current episode, owner and opted-in full training request plan",
    )?;
    let b = &collected.binding;
    require(
        b.outcome == provider::ProviderOutcome::Completed
            && b.investigator_id == p.investigator_id
            && b.execution_id == p.source_execution_id
            && b.attempt_id == p.source_attempt_id
            && b.request_sha256 == p.source_request_sha256
            && b.transport_profile == p.transport_profile
            && b.artifacts.iter().any(|a| {
                a.slot == "normalized_report" && a.artifact_sha256 == p.source_normalized_sha256
            })
            && !exec.hard_conflict
            && exec.first_collection_id.as_deref() == Some(&p.source_collection_id)
            && exec.plan_sha256 == p.plan_sha256
            && exec.scientific_owner()? == r.investigation_id
            && plan_grant.artifact_sha256 == p.plan_sha256
            && exec
                .grant_bindings
                .iter()
                .any(|g| g.grant_id == p.plan_grant_id && g.version == grant.version),
        "draw provider evidence, plan or grant differs",
    )?;
    investigator_tools::check_grants(reader, &r.investigation_id, &exec.grant_bindings)?;
    let fixture = match p.transport_profile.as_str() {
        provider::LIVE_TRANSPORT_PROFILE => false,
        provider::FIXED_TRANSPORT_PROFILE => true,
        _ => return Err(conflict("draw origin is not a verified bridge transport")),
    };
    let receipt = read_receipt(conn, &p.prediction_command_id)?
        .ok_or_else(|| conflict("prediction receipt absent"))?;
    require(
        receipt.sequence <= current_sequence
            && receipt.outcome["result_id"] == p.result_id
            && receipt.outcome["status"] == "completed",
        "prediction receipt outside current history",
    )?;
    // This event is small by construction (one bounded forecast and tool result).
    let raw:String=conn.query_row("SELECT event_json FROM events WHERE sequence=?1 AND command_id=?2 AND head=?3 AND length(event_json)<=262144",
        params![integer(receipt.sequence)?,p.prediction_command_id,receipt.head],|row|row.get(0)).map_err(storage)?;
    let event: Event = serde_json::from_str(&raw).map_err(storage)?;
    require(
        event_hash(raw.as_bytes()) == receipt.head
            && event.generation == generation
            && event.sequence == receipt.sequence
            && event.command.command_id == receipt.command_id
            && event.outcome == receipt.outcome
            && request_hash(&event.command)? == receipt.request_hash
            && event.request_hash == receipt.request_hash
            && event.command.command_type == "investigator.tool_resolve"
            && event.command.payload == json!({"batch_id":p.batch_id,"call_index":p.call_index})
            && event.writes.contains(&forecast),
        "forecast does not match its original tool event",
    )?;
    let release = draw::allocation_release(command, reader, r.operating_policy_id.as_deref())?;
    require(p.comparison.registered_comparison.as_ref().is_none_or(|plan| plan.evaluation_release_sha256 == release),
        "allocation release differs from the forecast")?;
    let data = Allocation {
        schema_version: if r.operating_policy_id.is_some() { 2 } else { 1 },
        session_id: r.session_id,
        investigation_id: r.investigation_id.clone(),
        investigator_id: p.investigator_id,
        prediction_command_id: p.prediction_command_id,
        prediction_sequence: receipt.sequence,
        prediction_head: receipt.head.clone(),
        prediction_request_hash: receipt.request_hash.clone(),
        plan_sha256: p.plan_sha256,
        comparison: p.comparison,
        source_collection_id: p.source_collection_id,
        transport_profile: p.transport_profile,
        numerical_release_sha256: release.into(),
        draw: draw::derive(generation, &receipt.head, &receipt.request_hash, fixture)?,
    };
    let allocation = new(
        round.draw_kind(),
        &round.id,
        serde_json::to_value(&data).map_err(storage)?,
    );
    version(command, &allocation.key, 0)?;
    unique(reader, &allocation)?;
    let mut writes = vec![allocation];
    for (id, arm) in [
        (&data.comparison.parent_execution_id, "parent"),
        (&data.comparison.child_execution_id, "child"),
    ] {
        let key = format!("execution:{id}");
        version(command, &key, 0)?;
        require(
            reader.entity(&key)?.is_none(),
            "draw must precede both named submissions",
        )?;
        let target = new(
            "development_draw_target",
            id,
            round.index_data(json!({"investigation_id":r.investigation_id,"arm":arm})),
        );
        unique(reader, &target)?;
        writes.push(target);
    }
    if !fixture {
        let seed = new(
            "development_draw_seed",
            &data.draw.descriptor.seed.to_string(),
            round.index_data(json!({"investigation_id":r.investigation_id,"descriptor_sha256":data.draw.descriptor_sha256})),
        );
        unique(reader, &seed)?;
        writes.push(seed);
    }
    Ok(Transition {
        writes,
        outcome: json!({"investigation_id":r.investigation_id,
        "descriptor_sha256":data.draw.descriptor_sha256,"purpose":data.draw.descriptor.purpose,
        "prediction_head":receipt.head,"dispatch_authorized":false}),
    })
}

fn owned_bytes(
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    exec: &ex::ExecutionData,
    sha: &str,
    limit: usize,
) -> Result<Vec<u8>, LabError> {
    let grant = exec
        .grant_bindings
        .iter()
        .find(|g| g.artifact_sha256 == sha)
        .ok_or_else(|| conflict("draw evaluation lacks an original input grant"))?;
    let (e, g) = science::scientific_grant(reader, &grant.grant_id)?;
    require(
        g.active
            && e.version == grant.version
            && g.artifact_sha256 == sha
            && g.size_bytes <= limit as u64,
        "draw evaluation input grant or byte limit differs",
    )?;
    artifacts.read(sha).map_err(storage)
}

/// Only allocated names are constrained; earlier and unrelated V1 evaluations keep their meaning.
pub(super) fn check_transition(
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    transition: &Transition,
) -> Result<(), LabError> {
    for row in transition.writes.iter().filter(|row| {
        matches!(row.kind.as_str(), "execution" | "accepted_evaluation") && row.version == 1
    }) {
        let id = row.data["execution_id"]
            .as_str()
            .ok_or_else(|| storage("draw check missing execution ID"))?;
        let Some(target) = reader.entity(&format!("development_draw_target:{id}"))? else {
            continue;
        };
        let owner = target.data["investigation_id"]
            .as_str()
            .ok_or_else(|| storage("invalid draw target"))?;
        let round = lab_core::development_round::Location::from_index(owner, &target.data)?;
        let a: Allocation = serde_json::from_value(entity(reader, round.draw_kind(), &round.id)?.data)
            .map_err(storage)?;
        let forecast: Prediction =
            serde_json::from_value(entity(reader, round.prediction_kind(), &round.id)?.data)
                .map_err(storage)?;
        let (_, original) = ex::execution(reader, &forecast.source_execution_id)?;
        investigator_tools::check_grants(reader, owner, &original.grant_bindings)?;
        require(
            round.plan_sha256.as_ref().is_none_or(|plan| plan == &a.plan_sha256)
                && forecast.plan_sha256 == a.plan_sha256 && forecast.investigation_id == owner
                && a.investigation_id == owner && !original.hard_conflict,
            "allocated forecast grant, source or plan changed",
        )?;
        let child = target.data["arm"] == "child";
        if row.kind == "accepted_evaluation" {
            let d: lab_core::evaluation::AcceptedEvaluationData =
                serde_json::from_value(row.data.clone()).map_err(storage)?;
            let (_, admitted) = ex::execution(reader, id)?;
            require(
                admitted.scientific_owner()? == owner && !admitted.hard_conflict
                    && admitted.plan_sha256 == a.plan_sha256 && admitted.resource_class == ex::ResourceClass::Cpu
                    && admitted.current_attempt_id == d.attempt_id
                    && admitted.specification_sha256 == d.specification_sha256
                    && admitted.instrument_sha256 == d.instrument_sha256 && admitted.request_sha256 == d.request_sha256
                    && d.prospective_draw.as_ref() == Some(&a.draw)
                    && a.draw.descriptor.purpose == "episode"
                    && d.investigation_id == owner
                    && d.operational_plan_sha256 == a.plan_sha256
                    && d.adapter_release_sha256 == a.numerical_release_sha256
                    && d.metrics_consistency_verified,
                "accepted assessment does not match allocated draw",
            )?;
            match (&d.source, child) {
                (lab_core::evaluation::EvaluationSource::AcceptedModel { binding }, _) => {
                    draw::check_evaluation_model(reader, owner, &a.comparison, binding, child)?
                }
                (
                    lab_core::evaluation::EvaluationSource::UnchangedParent { checkpoint, .. },
                    false,
                ) if a.comparison.profile == investigator_tools::prediction::DRAW_PLAN_PROFILE
                    && checkpoint.sha256 == a.comparison.parent_checkpoint_sha256 => {}
                _ => return Err(conflict("accepted assessment differs from forecast arm")),
            }
            continue;
        }
        let exec: ex::ExecutionData = serde_json::from_value(row.data.clone()).map_err(storage)?;
        let current = entity(reader, "investigation", owner)?;
        require(
            current.data["accepted_plan_sha256"] == a.plan_sha256 && a.draw.descriptor.purpose == "episode"
                && exec.scientific_owner()? == owner
                && exec.resource_class == ex::ResourceClass::Cpu
                && exec.plan_sha256 == a.plan_sha256,
            "selected draw requires an episode-qualified numerical evaluation of its current plan",
        )?;
        let instrument = tiny::decode_instrument(&owned_bytes(
            reader,
            artifacts,
            &exec,
            &exec.instrument_sha256,
            tiny::MAX_INSTRUMENT_BYTES,
        )?)?;
        require(
            instrument.adapter_release_sha256 == a.numerical_release_sha256,
            "selected numerical release differs",
        )?;
        let info = tiny::validate_request(
            &instrument,
            &owned_bytes(
                reader,
                artifacts,
                &exec,
                &exec.request_sha256,
                tiny::MAX_REQUEST_BYTES,
            )?,
        )?;
        validate_request_shape(
            reader,
            &a,
            id,
            child,
            &exec.source_model,
            &instrument,
            &info,
        )?;
    }
    Ok(())
}

fn validate_request_shape(
    reader: &impl StateReader,
    a: &Allocation,
    id: &str,
    child: bool,
    model: &Option<models::SourceModelBinding>,
    instrument: &tiny::TinyInstrument,
    info: &tiny::RequestInfo,
) -> Result<(), LabError> {
    require(
        info.operation == "evaluate"
            && lab_core::evaluation::prospective::Draw::from_request(&info.parameters, model.is_some())?
                == a.draw,
        "selected evaluation does not use allocated draw",
    )?;
    let expected_id = if child { &a.comparison.child_execution_id } else { &a.comparison.parent_execution_id };
    require(id == expected_id, "selected evaluation identity differs")?;
    if let Some(binding) = model {
        draw::check_evaluation_model(reader, &a.investigation_id, &a.comparison, binding, child)?;
    } else {
        require(
            !child && a.comparison.profile == investigator_tools::prediction::DRAW_PLAN_PROFILE
                && instrument.inputs.iter().any(|i| {
                i.role == "parent_checkpoint"
                    && i.artifact_sha256 == a.comparison.parent_checkpoint_sha256
            }),
            "selected evaluation does not use unchanged forecast parent",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_allocated_descriptor_parent_and_role_are_accepted() {
        let h = "1".repeat(64);
        let d = draw::derive("generated", &h, &"2".repeat(64), false).unwrap();
        let plan = investigator_tools::prediction::Plan {
            profile: investigator_tools::prediction::DRAW_PLAN_PROFILE.into(),
            parent_checkpoint_sha256: h.clone(),
            intervention_sha256: "4".repeat(64),
            parent_execution_id: "p".into(),
            child_execution_id: "c".into(),
            metric: "post_edit_mse".into(),
            comparator: "child_vs_unchanged_parent".into(),
            registered_comparison: None,
        };
        let a = Allocation {
            schema_version: 1,
            session_id: "s".into(),
            investigation_id: "i".into(),
            investigator_id: "model".into(),
            prediction_command_id: "prediction".into(),
            prediction_sequence: 1,
            prediction_head: h.clone(),
            prediction_request_hash: "2".repeat(64),
            plan_sha256: "3".repeat(64),
            comparison: plan,
            source_collection_id: "col".into(),
            transport_profile: provider::LIVE_TRANSPORT_PROFILE.into(),
            numerical_release_sha256: draw::RELEASE.into(),
            draw: d.clone(),
        };
        let mut instrument = tiny::TinyInstrument {
            schema_version: 1,
            profile: tiny::PROFILE.into(),
            adapter_release_sha256: draw::RELEASE.into(),
            timeout_seconds: 10,
            inputs: vec![tiny::TinyInput {
                role: "parent_checkpoint".into(),
                artifact_sha256: h.clone(),
                size_bytes: 32,
                grant_id: "parent".into(),
            }],
            outputs: vec![],
        };
        let mut info = tiny::RequestInfo {
            schema_version: 1,
            backend: tiny::BACKEND.into(),
            operation: "evaluate".into(),
            files: vec![],
            parameters: json!({"evaluation_name":"dev","evaluation_identity":"7".repeat(64),"evaluation_profile":lab_core::evaluation::prospective::DRAW,
            "draw_descriptor":d.descriptor,"draw_descriptor_sha256":d.descriptor_sha256}),
            request_sha256: h.clone(),
            request_bytes: 1,
        };
        let r = MemoryState::default();
        validate_request_shape(&r, &a, "p", false, &None, &instrument, &info).unwrap();
        // A V3 parent row has to resolve to a registered model even when the raw
        // checkpoint digest is exactly the one named in the prospective plan.
        let mut registered = a.clone();
        registered.comparison.profile = investigator_tools::prediction::REGISTERED_PLAN_PROFILE.into();
        registered.comparison.comparator = investigator_tools::prediction::REGISTERED_COMPARATOR.into();
        registered.comparison.registered_comparison = Some(investigator_tools::prediction::RegisteredComparison {
            condition: investigator_tools::prediction::Condition::Dense, parent_model_id: "dense-zero".into(),
            training_release_sha256: lab_core::activation::MIXED_TRAIN.into(), evaluation_release_sha256: draw::RELEASE.into(),
        });
        assert!(registered.has_qualified_release());
        assert!(validate_request_shape(&r, &registered, "p", false, &None, &instrument, &info).is_err());
        registered.comparison.registered_comparison.as_mut().unwrap().evaluation_release_sha256 = lab_core::activation::POLICY_DRAW.into();
        assert!(!registered.has_qualified_release());
        assert!(validate_request_shape(&r, &a, "c", false, &None, &instrument, &info).is_err());
        assert!(validate_request_shape(&r, &a, "c", true, &None, &instrument, &info).is_err());
        instrument.inputs[0].artifact_sha256 = "8".repeat(64);
        assert!(validate_request_shape(&r, &a, "p", false, &None, &instrument, &info).is_err());
        instrument.inputs[0].artifact_sha256 = h;
        let other = draw::derive("generated", &"9".repeat(64), &"2".repeat(64), false).unwrap();
        info.parameters["draw_descriptor"] = json!(other.descriptor);
        info.parameters["draw_descriptor_sha256"] = json!(other.descriptor_sha256);
        assert!(validate_request_shape(&r, &a, "p", false, &None, &instrument, &info).is_err());
    }
}
