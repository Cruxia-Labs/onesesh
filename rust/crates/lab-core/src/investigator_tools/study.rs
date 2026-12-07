//! Structured, owner-scoped records from verified provider tool occurrences.
use super::*;

pub const PROFILE: &str = "lab_context_study_tools_v1";
pub const PLAN_PROFILE: &str = "four_private_structured_tiny_forecasts_v1";
pub const FORECAST: &str = "study_forecast_commitment";
pub const NOTEBOOK: &str = "study_notebook_entry";
pub const BIND: &str = "study.bind_recorders";
const ARMS: [&str; 2] = ["residual", "dense"];
const RATES: [&str; 2] = ["0.001", "0.0005"];

pub fn validate_policy(p: &ToolPolicy) -> bool {
    p.schema_version == 5
        && p.profile == PROFILE
        && p.evidence_grant_ids.len() == 5
        && p.evidence_grant_ids.iter().collect::<BTreeSet<_>>().len() == 5
        && p.evidence_grant_ids
            .iter()
            .all(|id| validate_id(id).is_ok())
        && p.executions.is_empty()
        && p.record_ids.is_empty()
        && p.experiment_permit_ids.is_empty()
        && p.max_result_bytes == 1_048_576
}

fn keys(value: &Value, fields: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == fields.len() && fields.iter().all(|k| map.contains_key(*k)))
}
fn decimal(s: &str) -> bool {
    fn digits(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
    }
    if s.len() > 64 {
        return false;
    }
    let mantissa = if let Some((m, e)) = s.split_once(['e', 'E']) {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        if e.len() > 2 || !digits(e) {
            return false;
        }
        m
    } else {
        s
    };
    match mantissa.split_once('.') {
        Some((whole, frac)) => digits(whole) && digits(frac),
        None => digits(mantissa),
    }
}
pub fn validate_arguments(name: &str, args: &Value, p: &ToolPolicy) -> bool {
    if !validate_policy(p) {
        return false;
    }
    let allowed = |v: &Value| {
        v.as_str()
            .is_some_and(|id| p.evidence_grant_ids.iter().any(|g| g == id))
    };
    match name {
        "evidence_lookup" => keys(args, &["grant_id"]) && allowed(&args["grant_id"]),
        "submit_forecast" => {
            keys(args, &["predictions", "choices"])
                && keys(&args["predictions"], &ARMS)
                && keys(&args["choices"], &ARMS)
                && ARMS.iter().all(|a| {
                    let row = &args["predictions"][a];
                    keys(row, &RATES)
                        && RATES.iter().all(|r| row[r].as_str().is_some_and(decimal))
                        && args["choices"][a]
                            .as_str()
                            .is_some_and(|r| RATES.contains(&r))
                })
        }
        "record_notebook" => {
            keys(
                args,
                &[
                    "observations",
                    "assumptions",
                    "interpretations",
                    "source_grant_ids",
                ],
            ) && ["observations", "assumptions", "interpretations"]
                .iter()
                .all(|f| {
                    args[f]
                        .as_str()
                        .is_some_and(|s| (1..=4096).contains(&s.chars().count()))
                })
                && args["source_grant_ids"].as_array().is_some_and(|a| {
                    (1..=5).contains(&a.len())
                        && a.iter().all(allowed)
                        && a.iter()
                            .filter_map(Value::as_str)
                            .collect::<BTreeSet<_>>()
                            .len()
                            == a.len()
                })
        }
        _ => false,
    }
}

pub fn record_kind(action: &ToolAction) -> Option<&'static str> {
    match action {
        ToolAction::SubmitStudyForecast => Some(FORECAST),
        ToolAction::RecordStudyNotebook => Some(NOTEBOOK),
        _ => None,
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bind {
    pub plan: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Scope {
    investigation_id: String,
    context_id: String,
    study_investigation: String,
    plan_sha256: String,
    forecast_executions: Vec<String>,
    initial_manifest_sha256: String,
    forecast_id: String,
    notebook_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Cohort {
    freeze_head:String,
    owners: Vec<String>,
    executions: Vec<String>,
    scopes: Vec<String>,
    study_investigation: String,
}
fn field<'a>(o: &'a Value, k: &str) -> Result<&'a str, LabError> {
    o.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("study registration field missing"))
}
fn id(o: &Value, k: &str) -> Result<String, LabError> {
    let s = field(o, k)?;
    validate_id(s)?;
    Ok(s.into())
}
fn ids(o: &Value, k: &str) -> Result<Vec<String>, LabError> {
    let v: Vec<String> =
        serde_json::from_value(o[k].clone()).map_err(|_| invalid("study identity list missing"))?;
    for id in &v {
        validate_id(id)?;
    }
    Ok(v)
}
fn distinct(rows: &[String]) -> bool {
    rows.iter().collect::<BTreeSet<_>>().len() == rows.len()
}

pub(crate) fn bind(
    command: &Envelope,
    reader: &impl StateReader,
    p: Bind,
) -> Result<Transition, LabError> {
    let plan = p.plan;
    if plan["profile"] != PLAN_PROFILE {
        return Err(invalid("unsupported structured recording plan"));
    }
    let admin = id(&plan, "study_investigation")?;
    let digest = format!("{:x}", Sha256::digest(canonical_bytes(&plan)?));
    let (entity, inv) = investigation(reader, &admin)?;
    let freeze_head=reader.entity_source_head(&entity.key,"plan.accept")?.ok_or_else(||conflict("study registration requires the actual accepted-plan event"))?;
    require_precondition(command, &entity.key)?;
    if inv.accepted_plan_sha256.as_deref() != Some(&digest) {
        return Err(conflict("study plan has not been accepted"));
    }
    let cohort_key = key("structured_study", &digest);
    absent(reader, &cohort_key)?;
    let cells = plan["sessions"]
        .as_array()
        .filter(|v| v.len() == 4)
        .ok_or_else(|| invalid("four registered owners required"))?;
    let candidates = plan["candidates"]
        .as_array()
        .filter(|v| v.len() == 4)
        .ok_or_else(|| invalid("four candidates required"))?;
    let mut writes = Vec::new();
    let mut owners = Vec::new();
    let mut scopes = Vec::new();
    let mut executions = Vec::new();
    let mut contexts = BTreeSet::new();
    let mut investigations = BTreeSet::new();
    let mut families = BTreeSet::new();
    let mut aliases = BTreeSet::new();
    let mut tool_records = BTreeSet::new();
    let mut provider_execs = BTreeSet::new();
    for cell in cells {
        let owner_id = id(cell, "investigator_id")?;
        let (entity, owner) = investigator::session(reader, &owner_id)?;
        require_precondition(command, &entity.key)?;
        let (ctx, data) = investigator::retained_context(reader, &owner.context_id)?;
        investigator::session_context(&owner, &ctx, &data)?;
        let family = field(cell, "family")?;
        let route = match family {
            "fable" => "anthropic_direct",
            "kimi" => "openrouter_inferencenet",
            _ => return Err(invalid("unknown investigator family")),
        };
        let arm = field(cell, "policy")?;
        if !matches!(arm, "chronological" | "dossier")
            || !families.insert((family, arm))
            || !contexts.insert(owner.context_id.clone())
            || !investigations.insert(owner.investigation_id.clone())
            || owner.investigation_id == admin
            || owner.route != route
            || owner.consumed_responses != 0
            || owner.pending_request.is_some()
            || owner.last_provider_collection_id.is_some()
            || owner.prepared_turn_id.is_some()
            || owner.active_tool_batch_id.is_some()
            || field(cell, "human_session_id")? != owner.human_session_id
            || field(cell, "investigation_id")? != owner.investigation_id
            || field(cell, "context_id")? != owner.context_id
            || field(cell, "initial_manifest_sha256")? != owner.context_manifest_sha256
            || field(cell, "initial_request_sha256")? != owner.request_sha256
            || owner.allowance != 6
            || data.policy.max_output_tokens != 16384
        {
            return Err(conflict("study cold owner or matched design differs"));
        }
        let policy = data
            .policy
            .tool_policy
            .as_ref()
            .filter(|p| validate_policy(p))
            .ok_or_else(|| conflict("retained study catalog differs"))?;
        for (alias, g) in ["Q", "P", "I", "R", "D"]
            .iter()
            .zip(&policy.evidence_grant_ids)
        {
            if field(&cell["aliases"], alias)? != g || !aliases.insert(g.clone()) {
                return Err(conflict("owner original grant aliases differ"));
            }
        }
        let forecast_executions = ids(cell, "forecast_executions")?;
        if forecast_executions.len() != 4
            || Some(field(cell, "first_execution")?)
                != forecast_executions.first().map(String::as_str)
            || !forecast_executions
                .iter()
                .all(|e| provider_execs.insert(e.clone()))
        {
            return Err(invalid(
                "four fresh ordered opening slots per owner required",
            ));
        }
        for e in &forecast_executions {
            absent(reader, &key("execution", e))?;
            absent(reader, &key("investigator_request", e))?;
        }
        let names = &cell["recording_scope"];
        let forecast_id = id(names, "forecast_id")?;
        let notebook_id = id(names, "notebook_id")?;
        if !tool_records.insert(forecast_id.clone()) || !tool_records.insert(notebook_id.clone()) {
            return Err(conflict("record names overlap"));
        }
        let scope = Scope {
            investigation_id: owner.investigation_id,
            context_id: owner.context_id,
            study_investigation: admin.clone(),
            plan_sha256: digest.clone(),
            forecast_executions,
            initial_manifest_sha256: owner.context_manifest_sha256,
            forecast_id,
            notebook_id,
        };
        absent(reader, &key("study_recording_scope", &owner_id))?;
        writes.push(created(
            "study_recording_scope",
            &owner_id,
            to_value(scope)?,
        ));
        owners.push(owner_id);
    }
    let mut guard_ids = BTreeSet::new();
    for (n, candidate) in candidates.iter().enumerate() {
        if field(candidate, "condition")? != ARMS[n / 2]
            || field(candidate, "rate")? != RATES[n % 2]
        {
            return Err(invalid("study candidate order differs"));
        }
        let scope = id(candidate, "scope_id")?;
        let execution = id(candidate, "execution_id")?;
        let evaluation = id(candidate, "evaluation_execution_id")?;
        let spec = field(candidate, "specification_sha256")?;
        validate_digest(spec)?;
        for (kind, value) in [
            ("study_guard_scope", scope.as_str()),
            ("study_guard_spec", spec),
            ("study_guard_execution", execution.as_str()),
            ("study_guard_execution", evaluation.as_str()),
        ] {
            absent(reader, &key(kind, value))?;
            if !guard_ids.insert(key(kind, value)) {
                return Err(invalid("overlapping study candidate identities"));
            }
            writes.push(created(kind, value, json!({"cohort_sha256":digest})));
        }
        absent(reader, &key("execution_scope", &scope))?;
        for e in [&execution, &evaluation] {
            absent(reader, &key("execution", e))?;
            if provider_execs.contains(e) {
                return Err(conflict("scientific and provider execution overlap"));
            }
        }
        executions.extend([execution, evaluation]);
        scopes.push(scope);
    }
    if !distinct(&owners) {
        return Err(invalid("duplicate study owner"));
    }
    writes.push(created(
        "structured_study",
        &digest,
        to_value(Cohort {
            freeze_head,
            owners,
            executions,
            scopes,
            study_investigation: admin,
        })?,
    ));
    Ok(Transition {
        writes,
        outcome: json!({"plan_sha256":digest,"recording_scopes":4,"forecast_commitments":0,"dispatch_authorized":false}),
    })
}

fn current_cohort(reader: &impl StateReader, digest: &str) -> Result<Cohort, LabError> {
    let row = required(reader, &key("structured_study", digest))?;
    let cohort: Cohort = parse(&row)?;
    let (_, inv) = investigation(reader, &cohort.study_investigation)?;
    if inv.accepted_plan_sha256.as_deref() != Some(digest) {
        return Err(conflict("structured study plan changed"));
    }
    Ok(cohort)
}
pub fn guard(reader: &impl StateReader, kind: &str, id: &str) -> Result<(), LabError> {
    let Some(row) = read(reader, &key(kind, id))? else {
        return Ok(());
    };
    let digest = field(&row.data, "cohort_sha256")?;
    let cohort = current_cohort(reader, digest)?;
    if cohort.owners.len() != 4 || !distinct(&cohort.owners) {
        return Err(corrupt("study cohort owner registry differs"));
    }
    for owner in cohort.owners {
        let r = required(reader, &key(FORECAST, &owner))?;
        if r.version != 1 || r.data["investigator_id"] != owner || r.data["plan_sha256"] != digest {
            return Err(conflict(
                "four independent prospective commitments required",
            ));
        }
    }
    Ok(())
}

fn bound_response(
    owner: &investigator::InvestigatorSessionData,
    batch: &BatchData,
    initial_manifest: &str,
    old: &investigator::InvestigatorRequestData,
    now: &investigator::InvestigatorRequestData,
) -> bool {
    // The investigator advances its current manifest when a private continuation is bound.
    // Opening attribution therefore comes from the immutable first request and retained context.
    [old, now].iter().all(|r| {
        r.investigator_id == owner.investigator_id
            && r.investigation_id == owner.investigation_id
            && r.context_id == owner.context_id
            && r.context_version == owner.context_version
            && r.route == owner.route
            && r.model == owner.model
    }) && old.context_manifest_sha256 == initial_manifest
        && now.context_manifest_sha256 == owner.context_manifest_sha256
        && now.request_sha256 == batch.source_request_sha256
        && now.execution_id == batch.source_execution_id
        && now.turn_index == batch.turn_index
        && ((now.turn_index == 0) == now.prepared_turn_id.is_none())
}
pub(super) fn capture(
    command: &Envelope,
    reader: &impl StateReader,
    c: &mut Captured,
    batch: &BatchData,
    owner: &investigator::InvestigatorSessionData,
    i: u32,
) -> Result<(), LabError> {
    let call = &batch.calls[i as usize];
    let kind = record_kind(&call.action).ok_or_else(|| invalid("unknown study action"))?;
    let scope_row = required(
        reader,
        &key("study_recording_scope", &owner.investigator_id),
    )?;
    let scope: Scope = parse(&scope_row)?;
    let cohort = current_cohort(reader, &scope.plan_sha256)?;
    if !validate_policy(&batch.policy)
        || owner.context_id != scope.context_id
        || owner.investigation_id != scope.investigation_id
        || !cohort.owners.contains(&owner.investigator_id)
        || scope.forecast_executions.get(batch.turn_index as usize)
            != Some(&batch.source_execution_id)
    {
        return Err(conflict(
            "study response outside bound owner, context or preforecast slot",
        ));
    }
    for ex in &cohort.executions {
        absent(reader, &key("execution", ex))?;
    }
    for id in &cohort.scopes {
        absent(reader, &key("execution_scope", id))?;
    }
    let (row, col) = provider::collection(reader, &batch.source_collection_id)?;
    let b = &col.binding;
    let (ex_row, ex) = execution::execution(reader, &batch.source_execution_id)?;
    if ex.scientific_owner()? != owner.investigation_id
        || ex.hard_conflict
        || ex.current_attempt_id != b.attempt_id
        || b.transport_profile != provider::LIVE_TRANSPORT_PROFILE
        || b.outcome != provider::ProviderOutcome::Completed
        || b.execution_id != batch.source_execution_id
        || b.investigator_id != owner.investigator_id
        || b.model != owner.model
        || b.route != owner.route
        || b.request_sha256 != batch.source_request_sha256
        || owner.request_sha256 != batch.source_request_sha256
    {
        return Err(conflict(
            "forecast source must be the live owned completed provider response",
        ));
    }
    let (context, ctx) = investigator::retained_context(reader, &owner.context_id)?;
    investigator::session_context(owner, &context, &ctx)?;
    let first = required(
        reader,
        &key("investigator_request", &scope.forecast_executions[0]),
    )?;
    let current = required(
        reader,
        &key("investigator_request", &batch.source_execution_id),
    )?;
    let old: investigator::InvestigatorRequestData = parse(&first)?;
    let now: investigator::InvestigatorRequestData = parse(&current)?;
    if ctx.manifest_sha256 != scope.initial_manifest_sha256
        || ctx.request_sha256 != old.request_sha256
        || old.execution_id != scope.forecast_executions[0]
        || old.turn_index != 0
        || old.prepared_turn_id.is_some()
        || now.attempt_id != b.attempt_id
        || !bound_response(owner, batch, &scope.initial_manifest_sha256, &old, &now)
    {
        return Err(conflict(
            "structured recording opening or continuation ownership differs",
        ));
    }
    take(c, first);
    take(c, current);
    let record_key = key(kind, &owner.investigator_id);
    require_precondition(command, &record_key)?;
    if let Some(existing) = read(reader, &record_key)? {
        take(c, existing);
    }
    for id in &batch.policy.evidence_grant_ids {
        take_grant(c, reader, &owner.investigation_id, id)?;
    }
    take(c, scope_row);
    take(c, row);
    take(c, ex_row);
    Ok(())
}
pub(super) fn record(
    reader: &impl StateReader,
    c: &Captured,
    owner: &investigator::InvestigatorSessionData,
    batch: &BatchData,
    i: u32,
    result: &ResultData,
) -> Result<Option<Entity>, LabError> {
    let call = &batch.calls[i as usize];
    let kind = record_kind(&call.action).ok_or_else(|| invalid("study action missing"))?;
    let existing = read(reader, &key(kind, &owner.investigator_id))?;
    if existing.is_some() {
        return if result.status == "refused" {
            Ok(None)
        } else {
            Err(conflict("duplicate study recording"))
        };
    }
    if result.status != "completed" {
        return Err(conflict("incomplete study record"));
    }
    let scope: Scope = parse(c.get("study_recording_scope")?)?;
    let (_, col) = provider::collection(reader, &batch.source_collection_id)?;
    Ok(Some(created(
        kind,
        &owner.investigator_id,
        json!({
            "schema_version":1,"investigator_id":owner.investigator_id,"investigation_id":owner.investigation_id,
            "context_id":owner.context_id,"initial_manifest_sha256":scope.initial_manifest_sha256,
            "recording_id":if kind==FORECAST {scope.forecast_id}else{scope.notebook_id},
            "plan_sha256":scope.plan_sha256,"route":owner.route,"model":owner.model,
            "source_collection_id":batch.source_collection_id,"source_execution_id":batch.source_execution_id,
            "source_attempt_id":col.binding.attempt_id,"source_request_sha256":batch.source_request_sha256,
            "source_normalized_sha256":batch.source_normalized_sha256,"turn_index":batch.turn_index,
            "batch_id":batch.batch_id,"call_index":i,"call_id":call.call_id,"arguments_sha256":call.arguments_sha256,
            "result_id":result.result_id,"result_sha256":result.result_sha256
        }),
    )))
}

pub const REVISION: &str = "investigator.prepare_study_revision";
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub investigator_id: String,
    pub batch_id: String,
    pub prepared_turn_id: String,
    pub message_id: String,
    pub evidence_grant: science::GrantBinding,
}
pub fn revision(command: &Envelope) -> Result<Revision, LabError> {
    if command.command_type != REVISION {
        return Err(invalid("structured revision command required"));
    }
    let p: Revision = payload(&command.payload)?;
    for id in [
        &p.investigator_id,
        &p.batch_id,
        &p.prepared_turn_id,
        &p.message_id,
    ] {
        validate_id(id)?;
    }
    validate_carried_grants(std::slice::from_ref(&p.evidence_grant))?;
    Ok(p)
}
pub(super) fn capture_revision(
    command: &Envelope,
    reader: &impl StateReader,
    c: &mut Captured,
    owner: &investigator::InvestigatorSessionData,
    context: &context::ResearchContextData,
    policy: &ToolPolicy,
) -> Result<(), LabError> {
    let p = revision(command)?;
    if !validate_policy(policy) {
        return Err(conflict("revision requires structured study policy"));
    }
    let scope = required(reader, &key("study_recording_scope", &p.investigator_id))?;
    let scope_data: Scope = parse(&scope)?;
    let cohort = current_cohort(reader, &scope_data.plan_sha256)?;
    let commitment = required(reader, &key(FORECAST, &p.investigator_id))?;
    if commitment.data["plan_sha256"] != scope_data.plan_sha256
        || commitment.data["context_id"] != owner.context_id
        || scope_data.context_id != owner.context_id
        || scope_data.investigation_id != owner.investigation_id
        || !cohort.owners.contains(&owner.investigator_id)
        || owner.request_turn_index as usize >= scope_data.forecast_executions.len()
    {
        return Err(conflict("study revision owner differs"));
    }
    let mut evaluations = Vec::new();
    take(
        c,
        required(reader, &key("structured_study", &scope_data.plan_sha256))?,
    );
    let packet_key = key("study_outcome_packet", &scope_data.plan_sha256);
    require_precondition(command, &packet_key)?;
    if let Some(packet) = read(reader, &packet_key)? {
        if packet.data["artifact_sha256"] != p.evidence_grant.artifact_sha256 {
            return Err(conflict(
                "study cells must receive the identical outcome packet",
            ));
        }
        take(c, packet);
    }
    for pair in cohort.executions.chunks_exact(2) {
        let ex_id = &pair[1];
        guard(reader, "study_guard_execution", ex_id)?;
        let (ex_entity, ex) = execution::execution(reader, ex_id)?;
        let row = required(reader, &key("accepted_evaluation", ex_id))?;
        for (source,kind) in [(&row.key,"evaluation.accept_tiny"),(&ex_entity.key,"execution.settle_local")] {
            let head=reader.entity_source_head(source,kind)?.ok_or_else(||conflict("study source event does not match the accepted evaluation or settlement"))?;
            c.study_source_heads.insert(source.clone(),head);
        }
        let accepted: crate::evaluation::AcceptedEvaluationData = parse(&row)?;
        crate::evaluation::validate_accepted(&accepted)?;
        if ex.hard_conflict
            || ex.ledger.needs_reconciliation()
            || !ex.ledger.attempts().iter().all(|a| a.settled())
            || accepted.execution_id != *ex_id
            || accepted.evaluation_id != *ex_id
            || ex.current_attempt_id != accepted.attempt_id
        {
            return Err(conflict(
                "study evaluation is unsettled or its source differs",
            ));
        }
        recovery::capture(reader, &ex, &accepted, &mut evaluations)?;
        let (att_row, att) = execution::attempt(reader, &accepted.attempt_id)?;
        if att.status != execution::AttemptStatus::Completed
            || att.collection_id.as_deref() != Some(accepted.collection_id.as_str())
        {
            return Err(conflict("study evaluation lacks its completed attempt"));
        }
        let crate::evaluation::EvaluationSource::AcceptedModel { binding } = &accepted.source
        else {
            return Err(conflict("study evaluation must use its child model"));
        };
        let model = required(reader, &key("accepted_model", &binding.model_id))?;
        if model.version != binding.model_version
            || model.data["execution_id"] != pair[0]
            || model.data["tensor_digest"] != accepted.model_tensor_digest
            || model.data["checkpoint"] != to_value(&binding.checkpoint)?
            || model.data["arm"] != binding.arm
        {
            return Err(conflict("study evaluated model or training source differs"));
        }
        let (train_row, train) = execution::execution(reader, &pair[0])?;
        if train.hard_conflict
            || train.ledger.needs_reconciliation()
            || !train.ledger.attempts().iter().all(|a| a.settled())
        {
            return Err(conflict("study training remains unsettled"));
        }
        evaluations.extend([row, ex_entity, att_row, model, train_row]);
    }
    let m = required(reader, &key("message", &p.message_id))?;
    let cursor_key = key("investigator_followup_cursor", &p.investigator_id);
    require_precondition(command, &cursor_key)?;
    // This is the first postforecast owner insertion. An existing cursor is a different boundary.
    absent(reader, &cursor_key)?;
    if m.version != 1
        || m.data["message_id"] != p.message_id
        || m.data["session_id"] != owner.human_session_id
        || !m.data["insertion_session_version"]
            .as_u64()
            .is_some_and(|v| v > context.bindings.input_cutoff_session_version)
    {
        return Err(conflict(
            "study revision message belongs to another owner or cutoff",
        ));
    }
    check_grants(
        reader,
        &owner.investigation_id,
        std::slice::from_ref(&p.evidence_grant),
    )?;
    if context
        .bindings
        .grant_bindings
        .iter()
        .any(|g| g.grant_id == p.evidence_grant.grant_id)
    {
        return Err(conflict("outcome grant is an opening original"));
    }
    take_grant(
        c,
        reader,
        &owner.investigation_id,
        &p.evidence_grant.grant_id,
    )?;
    for row in evaluations {
        take(c, row);
    }
    for row in [scope, commitment, m] {
        take(c, row);
    }
    let (future, facts) = capture_future_policy(reader, &owner.investigation_id, policy)?;
    c.future_policy = Some(future);
    c.policy_entities.extend(facts);
    for e in &c.entities {
        require_precondition(command, &e.key)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Memory(BTreeMap<String, Entity>);
    impl StateReader for Memory {
        fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(k).cloned())
        }
    }
    impl Memory {
        fn add(&mut self, e: Entity) {
            self.0.insert(e.key.clone(), e);
        }
    }
    fn policy() -> ToolPolicy {
        serde_json::from_value(json!({"schema_version":5,"profile":PROFILE,"evidence_grant_ids":["q","p","i","r","d"],"executions":[],"max_result_bytes":1048576})).unwrap()
    }
    #[test]
    fn strict_private_inputs_and_closed_policy() {
        let p = policy();
        for v in ["0", "000.01", "1.345e-99", "0E+03"] {
            assert!(decimal(v));
        }
        for v in [
            ".1", "1.e4", "1e100", "inf", "NaN", "-0", "0\n", "１２", "1e+", "1e--5", "000 1",
        ] {
            assert!(!decimal(v), "{v}");
        }
        let mut f = json!({"predictions":{"residual":{"0.001":"0","0.0005":"24e-3"},"dense":{"0.001":"1","0.0005":"2"}},
            "choices":{"residual":"0.001","dense":"0.0005"}});
        assert!(validate_arguments("submit_forecast", &f, &p));
        f["predictions"]["dense"]["0.001"] = json!(1);
        assert!(!validate_arguments("submit_forecast", &f, &p));
        let mut n = json!({"observations":"ab","assumptions":"unknown","interpretations":"unknown","source_grant_ids":["q","d"]});
        assert!(validate_arguments("record_notebook", &n, &p));
        n["source_grant_ids"] = json!(["q", "q"]);
        assert!(!validate_arguments("record_notebook", &n, &p));
        n["source_grant_ids"] = json!(["dossier"]);
        assert!(!validate_arguments("record_notebook", &n, &p));
        n["source_grant_ids"] = json!(["r"]);
        n["observations"] = json!("é".repeat(4096));
        assert!(validate_arguments("record_notebook", &n, &p));
        n["observations"] = json!("é".repeat(4097));
        assert!(!validate_arguments("record_notebook", &n, &p));
        let mut old = p;
        old.schema_version = 1;
        old.profile = super::super::PROFILE.into();
        assert!(!validate_arguments("submit_forecast", &f, &old));
    }
    #[test]
    fn opening_and_prepared_request_manifests_keep_separate_ownership() {
        let initial = "a".repeat(64);
        let next = "b".repeat(64);
        let owner:investigator::InvestigatorSessionData=serde_json::from_value(json!({"schema_version":1,"investigator_id":"u","investigation_id":"i","human_session_id":"h",
            "context_id":"c","context_version":1,"route":"anthropic_direct","model":"model","continuation_format":"format","request_sha256":"req-next",
            "request_bytes":4,"context_manifest_sha256":next,"context_manifest_bytes":8,"allowance":6,"consumed_responses":2,"pending_request":null,
            "provider_receipt":"received","request_turn_index":1})).unwrap();
        let old:investigator::InvestigatorRequestData=serde_json::from_value(json!({"schema_version":1,"investigator_id":"u","investigator_version":1,"investigation_id":"i",
            "human_session_id":"h","context_id":"c","context_version":1,"route":"anthropic_direct","model":"model","continuation_format":"format",
            "request_sha256":"req-open","request_bytes":1,"context_manifest_sha256":initial,"context_manifest_bytes":2,
            "execution_id":"turn-0","attempt_id":"attempt-0","specification_sha256":"s","instrument_sha256":"r","provider_receipt":"not_received"})).unwrap();
        let mut now = old.clone();
        now.turn_index = 1;
        now.prepared_turn_id = Some("prepared".into());
        now.execution_id = "turn-1".into();
        now.request_sha256 = "req-next".into();
        now.context_manifest_sha256 = next.clone();
        let batch = BatchData {
            schema_version: 1,
            batch_id: "batch".into(),
            investigator_id: "u".into(),
            source_collection_id: "collection".into(),
            source_execution_id: "turn-1".into(),
            source_request_sha256: "req-next".into(),
            source_normalized_sha256: "n".into(),
            source_continuation_sha256: "p".into(),
            turn_index: 1,
            policy: policy(),
            calls: vec![],
            live_qualified: false,
        };
        assert!(bound_response(&owner, &batch, &initial, &old, &now));
        assert!(!bound_response(&owner, &batch, &next, &old, &now));
        now.investigator_id = "other".into();
        assert!(!bound_response(&owner, &batch, &initial, &old, &now));
        now.investigator_id = "u".into();
        now.context_manifest_sha256 = initial.clone();
        assert!(!bound_response(&owner, &batch, &initial, &old, &now));
    }
    #[test]
    fn all_four_original_owners_must_have_committed_to_the_same_current_plan() {
        let mut m = Memory::default();
        let digest = "a".repeat(64);
        let owners: Vec<_> = (0..4).map(|i| format!("owner-{i}")).collect();
        let admin = |digest: &str| {
            created(
                "investigation",
                "admin",
                json!({"investigation_id":"admin","session_id":"s","question":"question","mode":"exploration","accepted_plan_sha256":digest}),
            )
        };
        m.add(admin(&digest));
        m.add(created(
            "structured_study",
            &digest,
            to_value(Cohort {
                freeze_head:"f".repeat(64),
                owners: owners.clone(),
                executions: vec![],
                scopes: vec![],
                study_investigation: "admin".into(),
            })
            .unwrap(),
        ));
        m.add(created(
            "study_guard_spec",
            "a-spec",
            json!({"cohort_sha256":digest}),
        ));
        assert!(guard(&m, "study_guard_spec", "unrelated").is_ok());
        for id in &owners {
            assert!(guard(&m, "study_guard_spec", "a-spec").is_err());
            m.add(created(
                FORECAST,
                id,
                json!({"investigator_id":id,"plan_sha256":digest}),
            ));
        }
        assert!(guard(&m, "study_guard_spec", "a-spec").is_ok());
        m.add(created(
            FORECAST,
            "owner-2",
            json!({"investigator_id":"owner-3","plan_sha256":digest}),
        ));
        assert!(guard(&m, "study_guard_spec", "a-spec").is_err());
        m.add(admin(&"b".repeat(64)));
        assert!(guard(&m, "study_guard_spec", "a-spec").is_err());
    }
}

mod recovery;
