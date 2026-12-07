//! Owner-admitted exact numerical permits and immutable investigator recipients.
//! The model selects a permit; it cannot create authority, change numerical
//! inputs, select commands or redirect an already reserved execution.
use super::*;
use crate::{execution as ex, investigator, investigator_tools as tools, science};

pub const MAX_PERMITS: usize = 16;
pub const MAX_EXPOSURES: usize = 16;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PermitBinding {
    pub permit_id: String,
    pub version: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutputPolicy {
    pub schema_version: u32,
    pub profile: String,
    pub slots: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PermitData {
    pub schema_version: u32,
    pub permit_id: String,
    pub active: bool,
    pub investigation_id: String,
    pub scope_id: String,
    pub scope_version: u64,
    pub scope_sha256: String,
    pub plan_sha256: String,
    pub budget_id: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub reservation_nano_usd: lab_accounting::Money,
    pub hypothesis: science::GrantBinding,
    pub intervention: science::GrantBinding,
    pub evidence: Vec<science::GrantBinding>,
    pub execution_grants: Vec<science::GrantBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_model: Option<crate::models::SourceModelBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_of: Option<String>,
    pub output_policy: OutputPolicy,
    pub output_policy_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecipientData {
    pub schema_version: u32,
    pub execution_id: String,
    pub first_attempt_id: String,
    pub permit_id: String,
    pub permit_version: u64,
    pub investigator_id: String,
    pub investigation_id: String,
    pub human_session_id: String,
    pub source_request_sha256: String,
    pub source_collection_id: String,
    pub source_normalized_sha256: String,
    pub batch_id: String,
    pub call_index: u32,
    pub call_id: String,
    pub arguments_sha256: String,
    pub plan_sha256: String,
    pub scope_id: String,
    pub scope_sha256: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub output_policy_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PermitUseData {
    pub permit_id: String,
    pub execution_id: String,
    pub batch_id: String,
    pub call_index: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExperimentExposure {
    pub permit_id: String,
    pub permit_version: u64,
    pub execution_id: String,
    pub recipient_version: u64,
    pub collection_id: String,
    pub output_policy_sha256: String,
    pub artifact_sha256: Vec<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admit {
    pub permit_id: String,
    pub scope_id: String,
    pub specification_sha256: String,
    pub hypothesis_grant_id: String,
    pub intervention_grant_id: String,
    pub evidence_grant_ids: Vec<String>,
    pub output_slots: Vec<String>,
    #[serde(default)]
    pub replication_of: Option<String>,
    #[serde(default)]
    pub local_tiny_policy_sha256: Option<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoke {
    pub permit_id: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submit {
    pub batch_id: String,
    pub call_index: u32,
    #[serde(default)]
    pub local_tiny_policy_sha256: Option<String>,
}
#[derive(Clone, Debug)]
pub enum Command {
    Admit(Admit),
    Revoke(Revoke),
    Submit(Submit),
}
#[derive(Clone, Debug, PartialEq)]
pub struct Captured {
    pub entities: Vec<Entity>,
    pub document: Option<PermitData>,
    pub submission: Option<Envelope>,
    pub reused: bool,
}
#[derive(Clone, Debug)]
pub struct Evidence {
    pub captured: Captured,
    pub numerical: Option<ex::Evidence>,
}
fn parse<T: DeserializeOwned>(entity: &Entity) -> Result<T, LabError> {
    serde_json::from_value(entity.data.clone()).map_err(|_| corrupt("invalid experiment record"))
}
fn unique(ids: &[String], max: usize) -> Result<(), LabError> {
    if ids.len() > max {
        return Err(invalid("experiment identity bound exceeded"));
    }
    let mut seen = BTreeSet::new();
    for id in ids {
        validate_id(id)?;
        if !seen.insert(id) {
            return Err(invalid("duplicate experiment identity"));
        }
    }
    Ok(())
}
pub fn is_command(kind: &str) -> bool {
    matches!(
        kind,
        "experiment.permit_admit" | "experiment.permit_revoke" | "investigator.experiment_submit"
    )
}
pub fn request(command: &Envelope) -> Result<Command, LabError> {
    match command.command_type.as_str() {
        "experiment.permit_admit" => {
            let p: Admit = payload(&command.payload)?;
            for id in [
                &p.permit_id,
                &p.scope_id,
                &p.hypothesis_grant_id,
                &p.intervention_grant_id,
            ] {
                validate_id(id)?;
            }
            validate_digest(&p.specification_sha256)?;
            if let Some(origin) = &p.replication_of {
                validate_id(origin)?;
            }
            if let Some(hash) = &p.local_tiny_policy_sha256 { validate_digest(hash)?; }
            unique(&p.evidence_grant_ids, 32)?;
            unique(&p.output_slots, 16)?;
            if p.output_slots.is_empty() {
                return Err(invalid("permit needs bounded output policy"));
            }
            Ok(Command::Admit(p))
        }
        "experiment.permit_revoke" => {
            let p: Revoke = payload(&command.payload)?;
            validate_id(&p.permit_id)?;
            Ok(Command::Revoke(p))
        }
        "investigator.experiment_submit" => {
            let p: Submit = payload(&command.payload)?;
            if let Some(hash) = &p.local_tiny_policy_sha256 { validate_digest(hash)?; }
            validate_id(&p.batch_id)?;
            if p.call_index >= 128 {
                return Err(invalid("experiment call index out of range"));
            }
            Ok(Command::Submit(p))
        }
        _ => Err(invalid("unsupported experiment command")),
    }
}
pub fn validate(command: &Envelope) -> Result<(), LabError> {
    request(command).map(|_| ())
}
pub fn permit(reader: &impl StateReader, id: &str) -> Result<(Entity, PermitData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("experiment_permit", id))?;
    let data: PermitData = parse(&entity)?;
    if data.schema_version != 1
        || data.permit_id != id
        || data.output_policy.schema_version != 1
        || data.output_policy.profile != "qualified_tiny_outputs_v1"
    {
        return Err(corrupt("invalid experiment permit"));
    }
    validate_digest(&data.output_policy_sha256)?;
    if digest_policy(&data.output_policy)? != data.output_policy_sha256 {
        return Err(corrupt("experiment output policy identity differs"));
    }
    Ok((entity, data))
}
fn digest_policy(policy: &OutputPolicy) -> Result<String, LabError> {
    use sha2::{Digest, Sha256};
    Ok(format!(
        "{:x}",
        Sha256::digest(canonical_record_bytes(&to_value(policy)?)?)
    ))
}
fn dependency_grants(p: &PermitData) -> Vec<science::GrantBinding> {
    let mut all: BTreeMap<String, science::GrantBinding> = BTreeMap::new();
    for g in std::iter::once(&p.hypothesis)
        .chain(std::iter::once(&p.intervention))
        .chain(p.evidence.iter())
    {
        all.insert(g.grant_id.clone(), g.clone());
    }
    all.into_values().collect()
}
fn check_access(
    reader: &impl StateReader,
    entity: &Entity,
    p: &PermitData,
    investigation_id: &str,
    version: u64,
) -> Result<(), LabError> {
    if !p.active || entity.version != version || p.investigation_id != investigation_id {
        return Err(conflict(
            "experiment permit revoked, changed or belongs elsewhere",
        ));
    }
    tools::check_grants(reader, investigation_id, &dependency_grants(p))?;
    let (scope_entity, scope) = ex::scope(reader, &p.scope_id)?;
    if scope_entity.version != p.scope_version
        || scope.scope_sha256 != p.scope_sha256
        || scope.document.plan_sha256 != p.plan_sha256
        || scope.document.investigation_id != investigation_id
    {
        return Err(conflict("experiment scope binding changed"));
    }
    if p.source_model.as_ref() != scope.source_models.get(&p.specification_sha256) {
        return Err(conflict("permit input model differs from selected scope"));
    }
    if let Some(source) = &p.source_model {
        crate::models::check_source_binding(reader, source)?;
    }
    let entry = ex::entry_for(&scope, &p.specification_sha256)?;
    ex::current_grants(reader, investigation_id, entry, &p.execution_grants)?;
    Ok(())
}
pub fn capture_permits(
    reader: &impl StateReader,
    investigation_id: &str,
    ids: &[String],
) -> Result<Vec<PermitBinding>, LabError> {
    unique(ids, MAX_PERMITS)?;
    let mut result = vec![];
    for id in ids {
        let (e, p) = permit(reader, id)?;
        check_access(reader, &e, &p, investigation_id, e.version)?;
        result.push(PermitBinding {
            permit_id: id.clone(),
            version: e.version,
        });
    }
    result.sort_by(|a, b| a.permit_id.cmp(&b.permit_id));
    Ok(result)
}
pub fn check_permit_bindings(
    reader: &impl StateReader,
    investigation_id: &str,
    bindings: &[PermitBinding],
) -> Result<(), LabError> {
    let ids: Vec<_> = bindings.iter().map(|p| p.permit_id.clone()).collect();
    unique(&ids, MAX_PERMITS)?;
    for b in bindings {
        let (e, p) = permit(reader, &b.permit_id)?;
        check_access(reader, &e, &p, investigation_id, b.version)?;
    }
    Ok(())
}
/// Exact capability dependencies for future-turn policy CAS. Numerical grants
/// remain separate from evidence that may be supplied to a provider.
pub fn permit_policy_facts(
    reader: &impl StateReader,
    investigation_id: &str,
    bindings: &[PermitBinding],
    plan_sha256: &str,
) -> Result<Vec<Entity>, LabError> {
    check_permit_bindings(reader, investigation_id, bindings)?;
    let mut captured = Captured {
        entities: vec![],
        document: None,
        submission: None,
        reused: false,
    };
    for binding in bindings {
        let (entity, data) = permit(reader, &binding.permit_id)?;
        if data.plan_sha256 != plan_sha256 {
            return Err(conflict(
                "future experiment permit uses another accepted plan",
            ));
        }
        take(&mut captured, entity);
        take_dependencies(&mut captured, reader, &data)?;
    }
    captured.entities.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(captured.entities)
}
pub fn recipient(
    reader: &impl StateReader,
    execution_id: &str,
) -> Result<(Entity, RecipientData), LabError> {
    validate_id(execution_id)?;
    let e = required(reader, &key("experiment_recipient", execution_id))?;
    let d: RecipientData = parse(&e)?;
    if e.version != 1 || d.schema_version != 1 || d.execution_id != execution_id {
        return Err(corrupt("invalid immutable experiment recipient"));
    }
    Ok((e, d))
}
pub fn execution_ids(batch_id: &str, index: u32, permit_id: &str) -> (String, String) {
    use sha2::{Digest, Sha256};
    let hash = format!(
        "{:x}",
        Sha256::digest(format!("owned-experiment-v1\0{batch_id}\0{index}\0{permit_id}").as_bytes())
    );
    (format!("experiment-{hash}"), format!("attempt-{hash}"))
}

fn take(c: &mut Captured, e: Entity) {
    if !c.entities.iter().any(|old| old.key == e.key) {
        c.entities.push(e);
    }
}
fn take_dependencies(
    c: &mut Captured,
    reader: &impl StateReader,
    p: &PermitData,
) -> Result<(), LabError> {
    for g in dependency_grants(p) {
        take(c, required(reader, &key("scientific_grant", &g.grant_id))?);
    }
    for g in &p.execution_grants {
        take(c, required(reader, &ex::execution_grant_key(reader, &g.grant_id)?)?);
    }
    take(c, required(reader, &key("execution_scope", &p.scope_id))?);
    if let Some(origin_id) = &p.replication_of {
        let semantic = ex::semantic_sha256(&p.investigation_id, &p.specification_sha256)?;
        let index = required(reader, &key("execution_spec", &semantic))?;
        let data: ex::SemanticData = parse(&index)?;
        let (origin, execution) = ex::execution(reader, origin_id)?;
        if index.version != 1
            || data.semantic_sha256 != semantic
            || data.execution_id != *origin_id
            || data.investigation_id.as_deref() != Some(p.investigation_id.as_str())
            || data.specification_sha256 != p.specification_sha256
            || execution.scientific_owner()? != p.investigation_id
            || execution.specification_sha256 != p.specification_sha256
            || execution.instrument_sha256 != p.instrument_sha256
            || execution.request_sha256 != p.request_sha256
            || execution.source_model != p.source_model
            || execution.resource_class != ex::ResourceClass::Cpu
        {
            return Err(conflict("replication permit differs from the original numerical execution"));
        }
        take(c, index);
        take(c, origin);
    }
    if let Some(source) = &p.source_model {
        crate::models::check_source_binding(reader, source)?;
        take(
            c,
            required(reader, &key("accepted_model", &source.model_id))?,
        );
        take(c, required(reader, &source.source_key)?);
    }
    Ok(())
}
pub fn numerical_inputs(p: &PermitData) -> ex::Inputs {
    ex::Inputs::Objects {
        specification_sha256: p.specification_sha256.clone(),
        instrument_sha256: p.instrument_sha256.clone(),
        request_sha256: p.request_sha256.clone(),
        grant_bindings: p.execution_grants.clone(),
        resource_class: ex::ResourceClass::Cpu,
        source_model: p.source_model.clone(),
    }
}
fn exact_grant(
    reader: &impl StateReader,
    investigation_id: &str,
    id: &str,
) -> Result<science::GrantBinding, LabError> {
    let (e, g) = science::scientific_grant(reader, id)?;
    if !g.active || g.investigation_id != investigation_id {
        return Err(conflict("scientific permit dependency unavailable"));
    }
    crate::disclosure::require_disclosable(reader, &g.artifact_sha256)?;
    Ok(science::GrantBinding {
        grant_id: id.into(),
        artifact_sha256: g.artifact_sha256,
        version: e.version,
    })
}
fn validate_owner_call(
    reader: &impl StateReader,
    b: &tools::BatchData,
    index: u32,
    p: &PermitData,
    permit_version: u64,
) -> Result<investigator::InvestigatorSessionData, LabError> {
    let (_, owner) = investigator::session(reader, &b.investigator_id)?;
    let call = b
        .calls
        .get(index as usize)
        .ok_or_else(|| invalid("experiment call missing"))?;
    // A newly dispatched experiment must have room for a response after its
    // result is delivered to this exact investigator. Retained origin replay
    // and collection bypass this new-work gate.
    if owner.consumed_responses >= owner.allowance
        || !matches!(&call.action,tools::ToolAction::SubmitExperiment{permit_id} if permit_id==&p.permit_id)
        || owner.investigation_id != p.investigation_id
        || owner.active_tool_batch_id.as_deref() != Some(&b.batch_id)
        || owner.prepared_turn_id.is_some()
        || owner.pending_request.is_some()
        || owner.last_provider_collection_id.as_deref() != Some(&b.source_collection_id)
        || owner.request_sha256 != b.source_request_sha256
        || owner.request_turn_index != b.turn_index
        || owner.response_state != Some(investigator::ProviderResponseState::ResponseCollected)
        || !b.policy.experiment_permit_ids.contains(&p.permit_id)
    {
        return Err(conflict(
            "experiment source call is not the current owned response",
        ));
    }
    absent(
        reader,
        &key(
            "investigator_tool_result",
            &tools::result_id(&b.batch_id, index),
        ),
    )?;
    let (advertised_policy, advertised_permits) = tools::advertised_policy(reader, &owner)?;
    if advertised_policy != b.policy
        || !advertised_permits.contains(&PermitBinding {
            permit_id: p.permit_id.clone(),
            version: permit_version,
        })
    {
        return Err(conflict(
            "experiment permit was not advertised at exact version",
        ));
    }
    if owner.request_turn_index > 0 {
        tools::private_request_source(reader, &owner.investigation_id, &owner.request_sha256)?;
    }
    Ok(owner)
}
pub fn capture(command: &Envelope, reader: &impl StateReader) -> Result<Captured, LabError> {
    validate_envelope(command)?;
    for (k, v) in &command.preconditions {
        if read(reader, k)?.map_or(0, |e| e.version) != *v {
            return Err(conflict("experiment entity version changed"));
        }
    }
    let mut c = Captured {
        entities: vec![],
        document: None,
        submission: None,
        reused: false,
    };
    match request(command)? {
        Command::Admit(a) => {
            let permit_key = key("experiment_permit", &a.permit_id);
            require_precondition(command, &permit_key)?;
            absent(reader, &permit_key)?;
            let (scope_entity, scope) = ex::scope(reader, &a.scope_id)?;
            let entry = scope
                .document
                .entries
                .iter()
                .find(|e| e.specification_sha256 == a.specification_sha256)
                .ok_or_else(|| conflict("permit specification absent from scope"))?;
            if entry.resource_class != ex::ResourceClass::Cpu {
                return Err(conflict(
                    "experiment permits require qualified CPU tiny work",
                ));
            }
            let (inv_entity, inv) = investigation(reader, &scope.document.investigation_id)?;
            if inv.accepted_plan_sha256.as_deref() != Some(scope.document.plan_sha256.as_str()) {
                return Err(conflict("permit accepted plan changed"));
            }
            let selected: BTreeSet<_> = entry.grant_ids.iter().collect();
            let p = PermitData {
                schema_version: 1,
                permit_id: a.permit_id,
                active: true,
                investigation_id: scope.document.investigation_id.clone(),
                scope_id: a.scope_id,
                scope_version: scope_entity.version,
                scope_sha256: scope.scope_sha256.clone(),
                plan_sha256: scope.document.plan_sha256.clone(),
                budget_id: scope.document.budget_id.clone(),
                specification_sha256: entry.specification_sha256.clone(),
                instrument_sha256: entry.instrument_sha256.clone(),
                request_sha256: entry.request_sha256.clone(),
                reservation_nano_usd: entry.maximum_reservation_nano_usd,
                hypothesis: exact_grant(
                    reader,
                    &scope.document.investigation_id,
                    &a.hypothesis_grant_id,
                )?,
                intervention: exact_grant(
                    reader,
                    &scope.document.investigation_id,
                    &a.intervention_grant_id,
                )?,
                evidence: a
                    .evidence_grant_ids
                    .iter()
                    .map(|id| exact_grant(reader, &scope.document.investigation_id, id))
                    .collect::<Result<_, _>>()?,
                execution_grants: scope
                    .grant_bindings
                    .iter()
                    .filter(|g| selected.contains(&g.grant_id))
                    .cloned()
                    .collect(),
                source_model: scope
                    .source_models
                    .get(&entry.specification_sha256)
                    .cloned(),
                output_policy: OutputPolicy {
                    schema_version: 1,
                    profile: "qualified_tiny_outputs_v1".into(),
                    slots: a.output_slots,
                },
                output_policy_sha256: String::new(),
                replication_of: a.replication_of,
            };
            let mut p = p;
            p.output_policy_sha256 = digest_policy(&p.output_policy)?;
            ex::current_grants(reader, &p.investigation_id, entry, &p.execution_grants)?;
            take(&mut c, scope_entity);
            take(&mut c, inv_entity);
            take_dependencies(&mut c, reader, &p)?;
            for e in &c.entities {
                require_precondition(command, &e.key)?;
            }
            c.document = Some(p);
        }
        Command::Revoke(a) => {
            let (e, p) = permit(reader, &a.permit_id)?;
            require_precondition(command, &e.key)?;
            take(&mut c, e);
            c.document = Some(p);
        }
        Command::Submit(a) => {
            let (be, b) = tools::batch(reader, &a.batch_id)?;
            let call = b
                .calls
                .get(a.call_index as usize)
                .ok_or_else(|| invalid("experiment call missing"))?;
            let tools::ToolAction::SubmitExperiment { permit_id } = &call.action else {
                return Err(conflict("owned call does not request an experiment"));
            };
            let (pe, p) = permit(reader, permit_id)?;
            let (execution_id, attempt_id) = execution_ids(&a.batch_id, a.call_index, permit_id);
            if let Some(used) = read(reader, &key("experiment_permit_use", permit_id))? {
                let u: PermitUseData = parse(&used)?;
                let (re, r) = recipient(reader, &u.execution_id)?;
                if u.execution_id != execution_id
                    || u.batch_id != a.batch_id
                    || u.call_index != a.call_index
                    || r.batch_id != a.batch_id
                    || r.call_index != a.call_index
                    || r.permit_id != *permit_id
                    || r.investigator_id != b.investigator_id
                    || r.call_id != call.call_id
                    || r.arguments_sha256 != call.arguments_sha256
                {
                    return Err(conflict(
                        "experiment permit already consumed by another owned call",
                    ));
                }
                take(&mut c, be);
                take(&mut c, pe);
                take(&mut c, used);
                take(&mut c, re);
                c.document = Some(p);
                c.reused = true;
            } else {
                check_access(reader, &pe, &p, &p.investigation_id, pe.version)?;
                let owner = validate_owner_call(reader, &b, a.call_index, &p, pe.version)?;
                execution_gate(reader, &p.investigation_id)?;
                let submission = Envelope {
                    schema_version: command.schema_version,
                    command_id: command.command_id.clone(),
                    expected_head: command.expected_head.clone(),
                    preconditions: command.preconditions.clone(),
                    command_type: "execution.submit".into(),
                    payload: json!({"execution_id":execution_id,"attempt_id":attempt_id,"scope_id":p.scope_id,"specification_sha256":p.specification_sha256,"instrument_sha256":p.instrument_sha256,"request_sha256":p.request_sha256,"resource_class":"cpu","reservation_nano_usd":p.reservation_nano_usd,"replication_of":p.replication_of}),
                };
                // Existing execution admission checks mode, grants, authority and semantic reuse before owned bytes are opened.
                let _ = ex::capture(&submission, reader)?;
                for k in [
                    &be.key,
                    &pe.key,
                    &key("investigator_session", &owner.investigator_id),
                    &key("experiment_permit_use", permit_id),
                    &key("experiment_recipient", &execution_id),
                ] {
                    require_precondition(command, k)?;
                }
                absent(reader, &key("experiment_recipient", &execution_id))?;
                take(&mut c, be);
                take(&mut c, pe);
                take(
                    &mut c,
                    required(reader, &key("investigator_session", &owner.investigator_id))?,
                );
                take_dependencies(&mut c, reader, &p)?;
                for g in dependency_grants(&p) {
                    require_precondition(command, &key("scientific_grant", &g.grant_id))?;
                }
                c.document = Some(p);
                c.submission = Some(submission);
            }
        }
    }
    c.entities.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(c)
}
pub fn decide(
    command: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    let current = capture(command, reader)?;
    if current != evidence.captured {
        return Err(conflict("experiment bindings changed during verification"));
    }
    let p = current
        .document
        .as_ref()
        .ok_or_else(|| corrupt("experiment capture missing permit"))?;
    match request(command)? {
        Command::Admit(_) => {
            let Some(ex::Evidence::TinyObjects { instrument, .. }) = &evidence.numerical else {
                return Err(invalid("permit needs verified tiny numerical inputs"));
            };
            let dependencies = dependency_grants(p);
            if instrument.inputs.iter().any(|input| {
                matches!(input.role.as_str(), "checkpoint" | "parent_checkpoint")
                    && dependencies
                        .iter()
                        .any(|grant| grant.artifact_sha256 == input.artifact_sha256)
            }) {
                return Err(conflict(
                    "public permit dependency is a typed checkpoint input",
                ));
            }
            let mut writes = crate::disclosure::tiny_input_restrictions(
                reader,
                instrument,
                &p.execution_grants,
            )?;
            writes.push(created("experiment_permit", &p.permit_id, to_value(p)?));
            Ok(Transition {
                writes,
                outcome: json!({"permit_id":p.permit_id,"active":true,"scope_id":p.scope_id,"output_policy_sha256":p.output_policy_sha256,"dispatch_authorized":false}),
            })
        }
        Command::Revoke(_) => {
            let (e, mut data) = permit(reader, &p.permit_id)?;
            if !data.active {
                return Ok(Transition {
                    writes: vec![],
                    outcome: json!({"permit_id":p.permit_id,"active":false,"changed":false}),
                });
            }
            data.active = false;
            Ok(Transition {
                writes: vec![changed(e, to_value(data)?)?],
                outcome: json!({"permit_id":p.permit_id,"active":false,"changed":true,"remote_cancellation_inferred":false}),
            })
        }
        Command::Submit(a) => {
            let (execution_id, attempt_id) = execution_ids(&a.batch_id, a.call_index, &p.permit_id);
            if current.reused {
                return Ok(Transition {
                    writes: vec![],
                    outcome: json!({"execution_id":execution_id,"attempt_id":attempt_id,"permit_id":p.permit_id,"reused":true,"result_resolved":false,"dispatch_authorized":false}),
                });
            }
            let numerical = evidence
                .numerical
                .as_ref()
                .ok_or_else(|| invalid("experiment numerical proof missing"))?;
            if !matches!(numerical, ex::Evidence::TinyObjects { .. }) {
                return Err(invalid(
                    "experiment requires qualified tiny numerical proof",
                ));
            }
            let mut transition = ex::decide(
                current
                    .submission
                    .as_ref()
                    .ok_or_else(|| corrupt("submission missing"))?,
                reader,
                numerical,
            )?;
            if transition.outcome.get("reused") == Some(&Value::Bool(true)) {
                return Err(conflict("semantic execution already has a different immutable origin; explicit replication permit required"));
            }
            let (_, b) = tools::batch(reader, &a.batch_id)?;
            let (pe, _) = permit(reader, &p.permit_id)?;
            let owner = validate_owner_call(reader, &b, a.call_index, p, pe.version)?;
            let call = &b.calls[a.call_index as usize];
            let recipient = RecipientData {
                schema_version: 1,
                execution_id: execution_id.clone(),
                first_attempt_id: attempt_id.clone(),
                permit_id: p.permit_id.clone(),
                permit_version: pe.version,
                investigator_id: owner.investigator_id,
                investigation_id: owner.investigation_id,
                human_session_id: owner.human_session_id,
                source_request_sha256: b.source_request_sha256,
                source_collection_id: b.source_collection_id,
                source_normalized_sha256: b.source_normalized_sha256,
                batch_id: b.batch_id,
                call_index: a.call_index,
                call_id: call.call_id.clone(),
                arguments_sha256: call.arguments_sha256.clone(),
                plan_sha256: p.plan_sha256.clone(),
                scope_id: p.scope_id.clone(),
                scope_sha256: p.scope_sha256.clone(),
                specification_sha256: p.specification_sha256.clone(),
                instrument_sha256: p.instrument_sha256.clone(),
                request_sha256: p.request_sha256.clone(),
                output_policy_sha256: p.output_policy_sha256.clone(),
            };
            transition.writes.push(created(
                "experiment_recipient",
                &execution_id,
                to_value(recipient)?,
            ));
            transition.writes.push(created(
                "experiment_permit_use",
                &p.permit_id,
                to_value(PermitUseData {
                    permit_id: p.permit_id.clone(),
                    execution_id: execution_id.clone(),
                    batch_id: a.batch_id,
                    call_index: a.call_index,
                })?,
            ));
            transition.outcome = json!({"execution_id":execution_id,"attempt_id":attempt_id,"permit_id":p.permit_id,"reused":false,"recipient_bound":true,"result_resolved":false,"dispatch_authorized":false});
            Ok(transition)
        }
    }
}
/// New claims must still have their immutable requesting investigator and a
/// current permit. Collection does not call this gate.
pub fn require_execution_recipient(
    reader: &impl StateReader,
    e: &ex::ExecutionData,
) -> Result<(), LabError> {
    let investigation_id = e.scientific_owner()?;
    if read(reader, &key("experiment_recipient", &e.execution_id))?.is_none() {
        return Ok(());
    }
    let (_, r) = recipient(reader, &e.execution_id)?;
    let (pe, p) = permit(reader, &r.permit_id)?;
    check_access(reader, &pe, &p, investigation_id, r.permit_version)?;
    if r.first_attempt_id != e.first_attempt_id
        || r.specification_sha256 != e.specification_sha256
        || r.instrument_sha256 != e.instrument_sha256
        || r.request_sha256 != e.request_sha256
        || r.scope_sha256 != e.scope_sha256
        || r.output_policy_sha256 != p.output_policy_sha256
    {
        return Err(conflict("immutable experiment recipient differs"));
    }
    let (_, b) = tools::batch(reader, &r.batch_id)?;
    validate_owner_call(reader, &b, r.call_index, &p, r.permit_version)?;
    Ok(())
}
pub fn validate_exposures(exposures: &[ExperimentExposure]) -> Result<(), LabError> {
    if exposures.len() > MAX_EXPOSURES {
        return Err(invalid("experiment exposure closure exceeds bound"));
    }
    let mut ids = BTreeSet::new();
    for x in exposures {
        for id in [&x.permit_id, &x.execution_id, &x.collection_id] {
            validate_id(id)?;
        }
        validate_digest(&x.output_policy_sha256)?;
        if x.permit_version == 0
            || x.recipient_version != 1
            || !ids.insert(&x.execution_id)
            || x.artifact_sha256.len() > 16
        {
            return Err(invalid("invalid experiment exposure identity"));
        }
        let mut hashes = BTreeSet::new();
        for sha in &x.artifact_sha256 {
            validate_digest(sha)?;
            if !hashes.insert(sha) {
                return Err(invalid("duplicate experiment exposure artifact"));
            }
        }
    }
    Ok(())
}
/// The permit authorizes slots; classifications on the actual collected bytes
/// still govern disclosure at resolution and each subsequent provider handoff.
pub(crate) fn disclosable_outputs(
    reader: &impl StateReader,
    policy: &OutputPolicy,
    collection: &ex::LocalCollectionData,
) -> Result<Vec<String>, LabError> {
    let mut hashes = Vec::new();
    for slot in &policy.slots {
        let output = collection.binding.outputs.iter().find(|o| &o.slot == slot)
            .ok_or_else(|| conflict("complete permitted experiment slot missing"))?;
        crate::disclosure::require_disclosable(reader, &output.artifact_sha256)?;
        hashes.push(output.artifact_sha256.clone());
    }
    hashes.sort();
    hashes.dedup();
    Ok(hashes)
}

pub fn check_exposures(
    reader: &impl StateReader,
    investigation_id: &str,
    exposures: &[ExperimentExposure],
) -> Result<(), LabError> {
    validate_exposures(exposures)?;
    for x in exposures {
        let (re, r) = recipient(reader, &x.execution_id)?;
        let (pe, p) = permit(reader, &x.permit_id)?;
        check_access(reader, &pe, &p, investigation_id, x.permit_version)?;
        let (_, local) = ex::owned_collection(reader, &x.collection_id)?;
        if re.version != x.recipient_version
            || r.investigation_id != investigation_id
            || r.permit_id != x.permit_id
            || r.permit_version != x.permit_version
            || r.output_policy_sha256 != x.output_policy_sha256
            || p.output_policy_sha256 != x.output_policy_sha256
            || local.binding.execution_id != x.execution_id
        {
            return Err(conflict("experiment exposure attribution changed"));
        }
        let (_, execution) = ex::execution(reader, &x.execution_id)?;
        if execution.scientific_owner()? != investigation_id {
            return Err(conflict("experiment exposure belongs to another investigation"));
        }
        let expected = if local.binding.outcome == ex::LocalOutcome::Completed
            && !execution.hard_conflict
            && !execution.ledger.needs_reconciliation()
        {
            disclosable_outputs(reader, &p.output_policy, &local)?
        } else {
            vec![]
        };
        let mut actual = x.artifact_sha256.clone();
        actual.sort();
        if expected != actual {
            return Err(conflict(
                "experiment exposure omits or changes permitted complete outputs",
            ));
        }
    }
    Ok(())
}

/// A rejected *submission* can still complete its original tool call. This
/// record derives from immutable competing ownership, never from a caught
/// exception or an inference that a remote job did not run.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SubmissionRefusal {
    pub batch_id: String,
    pub call_index: u32,
    pub permit_id: String,
    pub reason: String,
    pub competing_execution_id: String,
    pub basis_key: String,
    pub basis_version: u64,
}
pub fn submission_refusal(
    reader: &impl StateReader,
    b: &tools::BatchData,
    index: u32,
) -> Result<Option<(SubmissionRefusal, Vec<Entity>)>, LabError> {
    let call = b
        .calls
        .get(index as usize)
        .ok_or_else(|| invalid("experiment call missing"))?;
    let tools::ToolAction::SubmitExperiment { permit_id } = &call.action else {
        return Err(invalid("experiment call required"));
    };
    let (_, p) = permit(reader, permit_id)?;
    let (execution_id, _) = execution_ids(&b.batch_id, index, permit_id);
    if read(reader, &key("experiment_recipient", &execution_id))?.is_some() {
        return Ok(None);
    }
    if let Some(used) = read(reader, &key("experiment_permit_use", permit_id))? {
        let u: PermitUseData = parse(&used)?;
        let (re, r) = recipient(reader, &u.execution_id)?;
        if used.version != 1
            || u.permit_id != *permit_id
            || r.permit_id != *permit_id
            || r.investigation_id != p.investigation_id
            || r.batch_id != u.batch_id
            || r.call_index != u.call_index
            || r.execution_id != u.execution_id
            || (u.batch_id == b.batch_id && u.call_index == index)
        {
            return Err(corrupt("competing experiment use is inconsistent"));
        }
        return Ok(Some((
            SubmissionRefusal {
                batch_id: b.batch_id.clone(),
                call_index: index,
                permit_id: permit_id.clone(),
                reason: "permit_already_owned".into(),
                competing_execution_id: u.execution_id,
                basis_key: used.key.clone(),
                basis_version: used.version,
            },
            vec![used, re],
        )));
    }
    let semantic = ex::semantic_sha256(&p.investigation_id, &p.specification_sha256)?;
    if let Some(index_entity) = read(reader, &key("execution_spec", &semantic))? {
        let existing: ex::SemanticData = parse(&index_entity)?;
        let (_, execution) = ex::execution(reader, &existing.execution_id)?;
        if index_entity.version != 1
            || existing.semantic_sha256 != semantic
            || existing.investigation_id.as_deref() != Some(p.investigation_id.as_str())
            || existing.specification_sha256 != p.specification_sha256
            || execution.scientific_owner()? != p.investigation_id
            || execution.specification_sha256 != p.specification_sha256
        {
            return Err(corrupt("competing semantic execution differs"));
        }
        if p.replication_of.as_ref() == Some(&existing.execution_id) {
            return Ok(None);
        }
        return Ok(Some((
            SubmissionRefusal {
                batch_id: b.batch_id.clone(),
                call_index: index,
                permit_id: permit_id.clone(),
                reason: "semantic_execution_already_exists".into(),
                competing_execution_id: existing.execution_id,
                basis_key: index_entity.key.clone(),
                basis_version: index_entity.version,
            },
            vec![index_entity],
        )));
    }
    Ok(None)
}
