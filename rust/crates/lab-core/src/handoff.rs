//! Immutable bookkeeping opening from privately verified legacy snapshot bytes.
//! This first profile is always effect-blocked and makes no fencing claim.
use super::*;
use crate::execution::{BudgetData, ResourceClass};
use lab_accounting::{self as accounting, Authority, IndexedBudget, Money, Total};

pub const PROFILE: &str = "legacy_bookkeeping_opening_v1";
pub const CURRENT_KEY: &str = "authority_handoff_current:active";
pub const MAX_EXECUTIONS: usize = 256;
pub const MAX_ATTEMPTS: usize = 512;
pub const MAX_ATTEMPTS_PER_EXECUTION: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest {
    pub handoff_sha256: String,
}

/// Administrator document identities. Optional proof refs never imply that a
/// source, authority, host fence or target mapping has actually been qualified.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffDocument {
    pub schema_version: u32,
    pub profile: String,
    pub source_authority_sha256: String,
    pub source_original_sha256: String,
    pub source_export_sha256: String,
    pub source_audit_sha256: String,
    pub source_logical_sha256: String,
    pub source_schema_sha256: String,
    pub source_codec: String,
    pub source_head: String,
    pub source_sequence: u64,
    pub verifier_sha256: String,
    pub target_generation: String,
    pub target_store_identity_sha256: String,
    pub target_release_sha256: String,
    pub budget_id: String,
    pub reconciliation_owner: String,
    pub authority_receipt_sha256: Option<String>,
    pub fence_receipt_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImportedAttemptInput {
    pub source_attempt_id: String,
    pub ordinal: u32,
    pub source_status: String,
    pub reservation_nano_usd: Money,
    pub settled: bool,
    pub known_cost_nano_usd: Option<Money>,
    pub receipt_inventory_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImportedExecutionInput {
    pub source_execution_id: String,
    pub source_rows_sha256: String,
    pub source_resource: String,
    pub source_status: String,
    pub original_reservation_nano_usd: Money,
    pub reservation_nano_usd: Money,
    pub settled_spend_nano_usd: Option<Money>,
    pub needs_reconciliation: bool,
    pub accepted_result_id: Option<String>,
    pub replication_of: Option<String>,
    pub artifact_references_sha256: String,
    pub attempts: Vec<ImportedAttemptInput>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RestrictionsInput {
    pub target_inventory_sha256: String,
    pub mapping_evidence_sha256: Option<String>,
    pub blocked_resource_classes: Vec<ResourceClass>,
    pub all_new_effects_blocked: bool,
    pub unresolved_external_liabilities: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpeningInput {
    pub authority: Authority,
    pub executions: Vec<ImportedExecutionInput>,
    pub restrictions: RestrictionsInput,
}

/// Only the Store's opaque verifier capability may supply these facts to a
/// commit. Their typed shape alone is not authorization or source provenance.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub handoff_sha256: String,
    pub document: HandoffDocument,
    pub opening: OpeningInput,
    pub private_objects: Vec<PrivateArchiveIdentity>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrivateArchiveIdentity {
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrivateArchiveData {
    pub sha256: String,
    pub bytes: u64,
    pub classification: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpeningBinding {
    pub handoff_id: String,
    pub source_authority_sha256: String,
    pub snapshot_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffData {
    pub handoff_id: String,
    pub document: HandoffDocument,
    pub authority: Authority,
    pub opening_totals: IndexedBudget,
    pub imported_execution_ids: Vec<String>,
    pub restrictions_id: String,
    pub private_objects: Vec<PrivateArchiveIdentity>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CurrentData {
    pub handoff_id: String,
    pub source_authority_sha256: String,
    pub budget_id: String,
    pub target_generation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImportedObligationData {
    pub imported_id: String,
    pub handoff_id: String,
    pub source: ImportedExecutionInput,
    pub contribution: IndexedBudget,
    pub reconciliation_owner: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImportedCapacityData {
    pub handoff_id: String,
    pub resource_class: ResourceClass,
    pub active_obligation_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RestrictionsData {
    pub handoff_id: String,
    pub restrictions: RestrictionsInput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedOpening {
    pub totals: IndexedBudget,
    pub obligations: Vec<ImportedObligationData>,
    pub capacities: BTreeMap<ResourceClass, Vec<String>>,
}

fn account<T>(value: Result<T, accounting::AccountingError>) -> Result<T, LabError> {
    value.map_err(|_| invalid("legacy opening accounting is invalid"))
}
fn source_id(value: &str) -> Result<(), LabError> {
    if value.is_empty() || value.len() > 256 || value.contains('\0') {
        return Err(invalid("legacy source identity is invalid"));
    }
    Ok(())
}
fn status(value: &str) -> Result<(), LabError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(invalid("legacy status is invalid"));
    }
    Ok(())
}
fn active(value: &str) -> bool {
    matches!(value, "dispatching" | "running" | "uncertain")
}
fn resource(value: &str) -> Option<ResourceClass> {
    match value {
        "cpu" => Some(ResourceClass::Cpu),
        "gpu" => Some(ResourceClass::Gpu),
        "investigator" => Some(ResourceClass::Investigator),
        _ => None,
    }
}
fn hash_parts(profile: &str, source: &str, identity: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(profile.as_bytes());
    hash.update([0]);
    hash.update(source.as_bytes());
    hash.update([0]);
    hash.update(identity.as_bytes());
    format!("{:x}", hash.finalize())
}
pub fn imported_id(source: &str, execution: &str) -> String {
    hash_parts("imported-obligation-v1", source, execution)
}
pub fn imported_attempt_id(source: &str, attempt: &str) -> String {
    hash_parts("imported-attempt-v1", source, attempt)
}
pub fn is_command(kind: &str) -> bool {
    kind == "authority.handoff_install"
}
pub fn target_genesis(generation: &str) -> Result<String, LabError> {
    validate_id(generation)?;
    let bytes =
        canonical_bytes(&json!({"schema":"onesesh.rust.genesis.v1","generation":generation}))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}
pub fn request(envelope: &Envelope) -> Result<InstallRequest, LabError> {
    if !is_command(&envelope.command_type) {
        return Err(invalid("unsupported handoff command"));
    }
    let request: InstallRequest = serde_json::from_value(envelope.payload.clone())
        .map_err(|_| invalid("handoff installation has invalid fields"))?;
    validate_digest(&request.handoff_sha256)?;
    Ok(request)
}
pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    request(envelope).map(|_| ())
}
pub fn validate_document(document: &HandoffDocument) -> Result<(), LabError> {
    if document.schema_version != 1 || document.profile != PROFILE {
        return Err(invalid("unsupported handoff opening profile"));
    }
    for digest in [
        &document.source_authority_sha256,
        &document.source_original_sha256,
        &document.source_export_sha256,
        &document.source_audit_sha256,
        &document.source_logical_sha256,
        &document.source_schema_sha256,
        &document.source_head,
        &document.verifier_sha256,
        &document.target_store_identity_sha256,
        &document.target_release_sha256,
    ] {
        validate_digest(digest)?;
    }
    // The first profile has no qualified authority authentication or host fence.
    // Accepting an optional hash here would falsely imply that it was checked.
    if document.authority_receipt_sha256.is_some() || document.fence_receipt_sha256.is_some() {
        return Err(invalid(
            "bookkeeping opening cannot assert authority or fence proof",
        ));
    }
    validate_id(&document.target_generation)?;
    validate_id(&document.budget_id)?;
    validate_id(&document.reconciliation_owner)?;
    if document.source_sequence == 0 || document.source_sequence > i64::MAX as u64 {
        return Err(invalid("source sequence is invalid"));
    }
    if document.source_codec.is_empty() || document.source_codec.len() > 128 {
        return Err(invalid("source codec identity is invalid"));
    }
    Ok(())
}
fn validate_restrictions(value: &RestrictionsInput) -> Result<(), LabError> {
    validate_digest(&value.target_inventory_sha256)?;
    if value.mapping_evidence_sha256.is_some() || !value.all_new_effects_blocked {
        return Err(invalid(
            "bookkeeping opening must retain an independent global effect block",
        ));
    }
    let set: BTreeSet<_> = value.blocked_resource_classes.iter().copied().collect();
    if set.len() != value.blocked_resource_classes.len()
        || set.iter().copied().collect::<Vec<_>>() != value.blocked_resource_classes
    {
        return Err(invalid("blocked resources must be sorted and unique"));
    }
    Ok(())
}
fn contribution(input: &ImportedExecutionInput) -> Result<IndexedBudget, LabError> {
    source_id(&input.source_execution_id)?;
    validate_digest(&input.source_rows_sha256)?;
    validate_digest(&input.artifact_references_sha256)?;
    status(&input.source_resource)?;
    status(&input.source_status)?;
    if input.attempts.is_empty() || input.attempts.len() > MAX_ATTEMPTS_PER_EXECUTION {
        return Err(invalid(
            "legacy execution attempt count exceeds opening profile",
        ));
    }
    for value in [&input.accepted_result_id, &input.replication_of]
        .into_iter()
        .flatten()
    {
        source_id(value)?;
    }
    let mut unsettled = 0_i128;
    let mut settled_known = 0_i128;
    for (index, attempt) in input.attempts.iter().enumerate() {
        source_id(&attempt.source_attempt_id)?;
        status(&attempt.source_status)?;
        validate_digest(&attempt.receipt_inventory_sha256)?;
        if attempt.ordinal as usize != index + 1 {
            return Err(invalid(
                "legacy attempt ordinals must be complete and ordered",
            ));
        }
        if attempt.settled
            && (active(&attempt.source_status)
                || attempt.source_status == "queued"
                || input.settled_spend_nano_usd.is_none())
        {
            return Err(invalid("legacy settled attempt is inconsistent"));
        }
        let known = i128::from(attempt.known_cost_nano_usd.unwrap_or(Money::ZERO).get());
        let destination = if attempt.settled {
            &mut settled_known
        } else {
            &mut unsettled
        };
        let amount = if attempt.settled {
            known
        } else {
            known.max(i128::from(attempt.reservation_nano_usd.get()))
        };
        *destination = destination
            .checked_add(amount)
            .ok_or_else(|| invalid("legacy liability aggregate overflow"))?;
    }
    let spend = i128::from(input.settled_spend_nano_usd.unwrap_or(Money::ZERO).get());
    let unpaid_settled = settled_known
        .checked_sub(spend)
        .ok_or_else(|| invalid("legacy liability aggregate overflow"))?
        .max(0);
    let hold = unsettled
        .checked_add(unpaid_settled)
        .ok_or_else(|| invalid("legacy liability aggregate overflow"))?
        .max(i128::from(input.reservation_nano_usd.get()));
    let value = IndexedBudget {
        nominal_reservation_nano_usd: account(Total::try_from(
            input.reservation_nano_usd.get().to_string(),
        ))?,
        reserved_nano_usd: account(Total::try_from(hold.to_string()))?,
        spent_nano_usd: account(Total::try_from(spend.to_string()))?,
    };
    account(accounting::replace_contribution(
        &IndexedBudget::empty(),
        None,
        Some(&value),
    ))
}

pub fn validate_evidence(evidence: &Evidence) -> Result<DerivedOpening, LabError> {
    validate_digest(&evidence.handoff_sha256)?;
    validate_document(&evidence.document)?;
    let document_bytes = canonical_record_bytes(&to_value(&evidence.document)?)?;
    if format!("{:x}", Sha256::digest(&document_bytes)) != evidence.handoff_sha256 {
        return Err(conflict("handoff document digest changed"));
    }
    let expected: BTreeSet<_> = [
        &evidence.handoff_sha256,
        &evidence.document.source_original_sha256,
        &evidence.document.source_export_sha256,
        &evidence.document.source_audit_sha256,
    ]
    .into_iter()
    .cloned()
    .collect();
    let actual: Vec<_> = evidence
        .private_objects
        .iter()
        .map(|object| object.sha256.clone())
        .collect();
    if expected.iter().cloned().collect::<Vec<_>>() != actual {
        return Err(invalid(
            "opening private custody must bind exactly its four distinct source identities",
        ));
    }
    for object in &evidence.private_objects {
        let maximum = if object.sha256 == evidence.handoff_sha256 {
            16 * 1024 * 1024
        } else {
            128 * 1024 * 1024
        };
        if object.bytes == 0
            || object.bytes > maximum
            || (object.sha256 == evidence.handoff_sha256
                && object.bytes != document_bytes.len() as u64)
        {
            return Err(invalid("opening private object size is invalid"));
        }
    }
    if canonical_record_bytes(&to_value(evidence)?)?.len() > 384 * 1024 {
        return Err(invalid("opening evidence exceeds atomic profile bound"));
    }
    validate_restrictions(&evidence.opening.restrictions)?;
    if evidence.opening.executions.len() > MAX_EXECUTIONS {
        return Err(invalid("opening execution count exceeds profile"));
    }
    let source = &evidence.document.source_authority_sha256;
    let mut executions = BTreeSet::new();
    let mut attempts = BTreeSet::new();
    let mut total = IndexedBudget::empty();
    let mut obligations = vec![];
    let mut capacities: BTreeMap<_, Vec<String>> = [
        ResourceClass::Cpu,
        ResourceClass::Gpu,
        ResourceClass::Investigator,
    ]
    .into_iter()
    .map(|resource| (resource, vec![]))
    .collect();
    let mut previous: Option<&str> = None;
    for input in &evidence.opening.executions {
        if previous.is_some_and(|id| id >= input.source_execution_id.as_str())
            || !executions.insert(input.source_execution_id.clone())
        {
            return Err(invalid(
                "legacy executions must be sorted unique identities",
            ));
        }
        previous = Some(&input.source_execution_id);
        let value = contribution(input)?;
        total = account(accounting::replace_contribution(&total, None, Some(&value)))?;
        for attempt in &input.attempts {
            if !attempts.insert(attempt.source_attempt_id.clone()) || attempts.len() > MAX_ATTEMPTS
            {
                return Err(invalid(
                    "legacy attempt identity duplicated or count exceeded",
                ));
            }
            if active(&attempt.source_status) {
                if let Some(resource) = resource(&input.source_resource) {
                    capacities
                        .get_mut(&resource)
                        .expect("fixed resource map")
                        .push(imported_attempt_id(source, &attempt.source_attempt_id));
                }
            }
        }
        let id = imported_id(source, &input.source_execution_id);
        obligations.push(ImportedObligationData {
            imported_id: id,
            handoff_id: evidence.handoff_sha256.clone(),
            source: input.clone(),
            contribution: value,
            reconciliation_owner: evidence.document.reconciliation_owner.clone(),
        });
    }
    for input in &evidence.opening.executions {
        if input
            .replication_of
            .as_ref()
            .is_some_and(|id| id == &input.source_execution_id || !executions.contains(id))
        {
            return Err(invalid("legacy replication reference is invalid"));
        }
    }
    for ids in capacities.values_mut() {
        ids.sort();
    }
    account(accounting::indexed_budget_totals(
        &evidence.opening.authority,
        &total,
    ))?;
    Ok(DerivedOpening {
        totals: total,
        obligations,
        capacities,
    })
}

pub fn required_precondition_keys(evidence: &Evidence) -> Vec<String> {
    vec![
        CURRENT_KEY.into(),
        key("authority_handoff", &evidence.handoff_sha256),
        key(
            "authority_source",
            &evidence.document.source_authority_sha256,
        ),
        key("budget", &evidence.document.budget_id),
        "lab:control".into(),
    ]
}

pub fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    validate_envelope(envelope)?;
    let request = request(envelope)?;
    if request.handoff_sha256 != evidence.handoff_sha256 {
        return Err(conflict("handoff evidence does not bind the request"));
    }
    if envelope.expected_head.as_deref()
        != Some(target_genesis(&evidence.document.target_generation)?.as_str())
    {
        return Err(conflict(
            "handoff must be the target's first authoritative event",
        ));
    }
    for (entity_key, expected_version) in &envelope.preconditions {
        let current_version = read(reader, entity_key)?.map_or(0, |entity| entity.version);
        if current_version != *expected_version {
            return Err(conflict("handoff entity-version precondition failed"));
        }
    }
    let derived = validate_evidence(evidence)?;
    for entity_key in required_precondition_keys(evidence) {
        require_precondition(envelope, &entity_key)?;
        absent(reader, &entity_key)?;
    }
    let id = &evidence.handoff_sha256;
    let document = &evidence.document;
    let data = HandoffData {
        handoff_id: id.clone(),
        document: document.clone(),
        authority: evidence.opening.authority.clone(),
        opening_totals: derived.totals.clone(),
        imported_execution_ids: derived
            .obligations
            .iter()
            .map(|row| row.imported_id.clone())
            .collect(),
        restrictions_id: id.clone(),
        private_objects: evidence.private_objects.clone(),
    };
    let pointer = CurrentData {
        handoff_id: id.clone(),
        source_authority_sha256: document.source_authority_sha256.clone(),
        budget_id: document.budget_id.clone(),
        target_generation: document.target_generation.clone(),
    };
    let mut writes = vec![
        created("authority_handoff", id, to_value(data)?),
        created("authority_handoff_current", "active", to_value(&pointer)?),
        created(
            "authority_source",
            &document.source_authority_sha256,
            to_value(pointer)?,
        ),
        created(
            "budget",
            &document.budget_id,
            to_value(BudgetData {
                budget_id: document.budget_id.clone(),
                approval_sha256: document.source_audit_sha256.clone(),
                authority: evidence.opening.authority.clone(),
                totals: derived.totals.clone(),
                opening: Some(OpeningBinding {
                    handoff_id: id.clone(),
                    source_authority_sha256: document.source_authority_sha256.clone(),
                    snapshot_sha256: document.source_original_sha256.clone(),
                }),
            })?,
        ),
        created("lab", "control", json!({"paused":true})),
    ];
    for obligation in derived.obligations {
        let entity_key = key("imported_obligation", &obligation.imported_id);
        absent(reader, &entity_key)?;
        writes.push(created(
            "imported_obligation",
            &obligation.imported_id,
            to_value(&obligation)?,
        ));
    }
    for (resource, ids) in derived.capacities {
        absent(reader, &key("imported_capacity", resource.as_str()))?;
        writes.push(created(
            "imported_capacity",
            resource.as_str(),
            to_value(ImportedCapacityData {
                handoff_id: id.clone(),
                resource_class: resource,
                active_obligation_ids: ids,
            })?,
        ));
    }
    absent(reader, &key("handoff_restrictions", id))?;
    writes.push(created(
        "handoff_restrictions",
        id,
        to_value(RestrictionsData {
            handoff_id: id.clone(),
            restrictions: evidence.opening.restrictions.clone(),
        })?,
    ));
    for object in &evidence.private_objects {
        absent(reader, &key("private_archive", &object.sha256))?;
        writes.push(created(
            "private_archive",
            &object.sha256,
            to_value(PrivateArchiveData {
                sha256: object.sha256.clone(),
                bytes: object.bytes,
                classification: "legacy_private_archive_v1".into(),
            })?,
        ));
    }
    let transition = Transition {
        writes,
        outcome: json!({
            "handoff_id":id,"budget_id":document.budget_id,"qualification":"bookkeeping_only",
            "opening_totals":derived.totals,"paused":true,"all_new_effects_blocked":true,
            "source_authenticated":false,"fence_verified":false,"dispatch_authorized":false,
            "imported_work_dispatchable":false,"settlement_performed":false,
        }),
    };
    canonical_record_bytes(&to_value(&transition)?)?;
    Ok(transition)
}

pub fn current(reader: &impl StateReader) -> Result<Option<(Entity, HandoffData)>, LabError> {
    let Some(pointer_entity) = read(reader, CURRENT_KEY)? else {
        return Ok(None);
    };
    let pointer: CurrentData = parse_stored(&pointer_entity.data)?;
    validate_digest(&pointer.handoff_id).map_err(|_| corrupt("handoff pointer is invalid"))?;
    let entity = required(reader, &key("authority_handoff", &pointer.handoff_id))?;
    let data: HandoffData = parse_stored(&entity.data)?;
    let source = required(
        reader,
        &key("authority_source", &pointer.source_authority_sha256),
    )?;
    let source_data: CurrentData = parse_stored(&source.data)?;
    if entity.version != 1
        || pointer_entity.version != 1
        || source.version != 1
        || source_data != pointer
        || data.handoff_id != pointer.handoff_id
        || data.document.source_authority_sha256 != pointer.source_authority_sha256
        || data.document.target_generation != pointer.target_generation
        || data.document.budget_id != pointer.budget_id
        || data.restrictions_id != data.handoff_id
    {
        return Err(corrupt(
            "handoff current/source references are inconsistent",
        ));
    }
    validate_document(&data.document).map_err(|_| corrupt("stored handoff document is invalid"))?;
    let bytes = canonical_record_bytes(&to_value(&data.document)?)?;
    if format!("{:x}", Sha256::digest(bytes)) != data.handoff_id {
        return Err(corrupt("stored handoff document digest changed"));
    }
    account(accounting::indexed_budget_totals(
        &data.authority,
        &data.opening_totals,
    ))?;
    Ok(Some((entity, data)))
}
pub fn check_handoff_budget(reader: &impl StateReader, budget_id: &str) -> Result<(), LabError> {
    if current(reader)?.is_some_and(|(_, data)| data.document.budget_id != budget_id) {
        return Err(conflict("handoff permits only its original budget"));
    }
    Ok(())
}
pub fn check_budget_binding(
    reader: &impl StateReader,
    budget: &BudgetData,
) -> Result<(), LabError> {
    match (current(reader)?, &budget.opening) {
        (None, None) => Ok(()),
        (Some((_, data)), Some(binding))
            if data.document.budget_id == budget.budget_id
                && binding.handoff_id == data.handoff_id
                && binding.source_authority_sha256 == data.document.source_authority_sha256
                && binding.snapshot_sha256 == data.document.source_original_sha256
                && budget.authority.ceiling() == data.authority.ceiling()
                && budget.authority.released() >= data.authority.released()
                && budget.totals.nominal_reservation_nano_usd
                    >= data.opening_totals.nominal_reservation_nano_usd
                && budget.totals.reserved_nano_usd >= data.opening_totals.reserved_nano_usd
                && budget.totals.spent_nano_usd >= data.opening_totals.spent_nano_usd =>
        {
            Ok(())
        }
        _ => Err(corrupt(
            "budget opening reference or retained obligation changed",
        )),
    }
}
pub fn check_new_effect(
    reader: &impl StateReader,
    resource: ResourceClass,
) -> Result<(), LabError> {
    // Coarse preflight only. Exact owned effects are mandatory at operational
    // scope admission, submission, claim and consumed start.
    crate::activation::check_resource(reader, resource)
}
pub fn check_global_new_effect(reader: &impl StateReader) -> Result<(), LabError> {
    crate::activation::require_active(reader).map(|_| ())
}
pub fn imported_capacity_count(
    reader: &impl StateReader,
    resource: ResourceClass,
) -> Result<usize, LabError> {
    let Some((_, current)) = current(reader)? else {
        return Ok(0);
    };
    let entity = required(reader, &key("imported_capacity", resource.as_str()))?;
    let data: ImportedCapacityData = parse_stored(&entity.data)?;
    let ids: BTreeSet<_> = data.active_obligation_ids.iter().collect();
    if entity.version != 1
        || data.handoff_id != current.handoff_id
        || data.resource_class != resource
        || ids.len() != data.active_obligation_ids.len()
        || ids.len() > MAX_ATTEMPTS
        || ids.iter().any(|id| validate_digest(id).is_err())
        || ids.into_iter().cloned().collect::<Vec<_>>() != data.active_obligation_ids
    {
        return Err(corrupt("imported capacity is inconsistent"));
    }
    Ok(data.active_obligation_ids.len())
}

/// Full opening audit, deliberately separate from bounded routine point reads.
/// Native contributions must be added by Store's full index audit separately.
pub fn audit_opening(reader: &impl StateReader) -> Result<Option<IndexedBudget>, LabError> {
    let Some((_, current)) = current(reader)? else {
        return Ok(None);
    };
    if current.imported_execution_ids.len() > MAX_EXECUTIONS {
        return Err(corrupt("opening obligation count invalid"));
    }
    let mut seen = BTreeSet::new();
    let mut executions = vec![];
    for id in &current.imported_execution_ids {
        if !seen.insert(id) {
            return Err(corrupt("duplicate imported obligation"));
        }
        let entity = required(reader, &key("imported_obligation", id))?;
        let row: ImportedObligationData = parse_stored(&entity.data)?;
        if entity.version != 1
            || row.imported_id != *id
            || row.handoff_id != current.handoff_id
            || row.reconciliation_owner != current.document.reconciliation_owner
            || imported_id(
                &current.document.source_authority_sha256,
                &row.source.source_execution_id,
            ) != *id
            || contribution(&row.source)? != row.contribution
        {
            return Err(corrupt(
                "imported obligation identity or accounting changed",
            ));
        }
        executions.push(row.source);
    }
    let restriction_entity = required(
        reader,
        &key("handoff_restrictions", &current.restrictions_id),
    )?;
    let restrictions: RestrictionsData = parse_stored(&restriction_entity.data)?;
    if restriction_entity.version != 1 || restrictions.handoff_id != current.handoff_id {
        return Err(corrupt("opening restrictions changed"));
    }
    for object in &current.private_objects {
        let entity = required(reader, &key("private_archive", &object.sha256))?;
        let marker: PrivateArchiveData = parse_stored(&entity.data)?;
        if entity.version != 1
            || marker.sha256 != object.sha256
            || marker.bytes != object.bytes
            || marker.classification != "legacy_private_archive_v1"
        {
            return Err(corrupt("opening private custody classification changed"));
        }
    }
    let derived = validate_evidence(&Evidence {
        handoff_sha256: current.handoff_id.clone(),
        document: current.document.clone(),
        opening: OpeningInput {
            authority: current.authority.clone(),
            executions,
            restrictions: restrictions.restrictions,
        },
        private_objects: current.private_objects.clone(),
    })?;
    if derived.totals != current.opening_totals {
        return Err(corrupt(
            "opening index differs from exact imported contributions",
        ));
    }
    for (resource, expected) in derived.capacities {
        imported_capacity_count(reader, resource)?;
        let entity = required(reader, &key("imported_capacity", resource.as_str()))?;
        let data: ImportedCapacityData = parse_stored(&entity.data)?;
        if data.active_obligation_ids != expected {
            return Err(corrupt("imported capacity omits source obligations"));
        }
    }
    Ok(Some(derived.totals))
}
