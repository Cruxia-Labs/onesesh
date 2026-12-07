//! Evidence-derived account charges and distinct financial settlement. Core
//! prose/flags do not verify a charge: Store must verify original private bytes.
//! No command here dispatches, changes delivery or grants investigator access.
use super::*;
use crate::{execution as ex, provider};
use lab_accounting::{self as accounting, Money};

pub const VERIFIER_PROFILE: &str = "openrouter_account_charge_v1";
pub const ROUTE: &str = "openrouter_inferencenet";
pub const PROVIDER_NAME: &str = "InferenceNet";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BillingEvidence {
    pub collection_id: String,
    pub collection_version: u64,
    pub binding: provider::ProviderCollectionBinding,
    pub provider_request_id: String,
    pub provider_name: String,
    pub charge_lexeme: String,
    pub amount_nano_usd: Money,
    pub verifier_profile: String,
    pub contract_sha256: String,
    pub receipt_sha256: String,
    pub receipt_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BillingData {
    pub billing_id: String,
    pub evidence: BillingEvidence,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChargeIndexData {
    pub route: String,
    pub provider_request_id: String,
    pub billing_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcceptRequest {
    pub billing_id: String,
    pub collection_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettleRequest {
    pub execution_id: String,
    pub billing_id: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Accept(AcceptRequest),
    Settle(SettleRequest),
}
#[derive(Clone, Debug, PartialEq)]
pub struct Bindings {
    pub collection: Entity,
    pub execution: Entity,
    pub attempt: Entity,
    pub budget: Entity,
    pub billing: Option<Entity>,
}
fn account<T>(value: Result<T, accounting::AccountingError>) -> Result<T, LabError> {
    value.map_err(|_| conflict("provider billing accounting transition rejected"))
}
pub fn is_command(kind: &str) -> bool {
    matches!(
        kind,
        "provider.billing_accept" | "execution.settle_provider"
    )
}
pub fn request(envelope: &Envelope) -> Result<Command, LabError> {
    match envelope.command_type.as_str() {
        "provider.billing_accept" => {
            let p: AcceptRequest = payload(&envelope.payload)?;
            validate_id(&p.billing_id)?;
            validate_id(&p.collection_id)?;
            Ok(Command::Accept(p))
        }
        "execution.settle_provider" => {
            let p: SettleRequest = payload(&envelope.payload)?;
            validate_id(&p.billing_id)?;
            validate_id(&p.execution_id)?;
            Ok(Command::Settle(p))
        }
        _ => Err(invalid("unsupported billing command")),
    }
}
pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    request(envelope).map(|_| ())
}
fn validate_provider_id(id: &str) -> Result<(), LabError> {
    if id.is_empty() || id.len() > 200 || !id.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(invalid(
            "provider charge identity must be bounded printable ASCII",
        ));
    }
    Ok(())
}
pub fn validate_evidence(e: &BillingEvidence) -> Result<(), LabError> {
    validate_id(&e.collection_id)?;
    validate_provider_id(&e.provider_request_id)?;
    provider::validate_binding(&e.binding)?;
    validate_digest(&e.contract_sha256)?;
    validate_digest(&e.receipt_sha256)?;
    if e.collection_version != 1
        || e.verifier_profile != VERIFIER_PROFILE
        || e.provider_name != PROVIDER_NAME
        || e.binding.route != ROUTE
        || e.binding.model != "moonshotai/kimi-k3"
        || e.binding.continuation_format != "openai_chat_v1"
        || e.binding.transport_profile != provider::LIVE_TRANSPORT_PROFILE
        || e.binding.account_reference.is_none()
        || e.receipt_bytes == 0
        || e.receipt_bytes > provider::MAX_ARTIFACT_BYTES
        || e.charge_lexeme.is_empty()
        || e.charge_lexeme.len() > 128
        || !e
            .charge_lexeme
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        return Err(invalid("billing evidence profile differs"));
    }
    // Exact decimal parsing and applicable contract verification belong to the
    // opaque Store verifier, not a second independently evolving money parser.
    Ok(())
}
pub fn billing(reader: &impl StateReader, id: &str) -> Result<(Entity, BillingData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("provider_billing", id))?;
    let data: BillingData = parse_stored(&entity.data)?;
    if entity.version != 1 || data.billing_id != id {
        return Err(corrupt("billing identity differs"));
    }
    validate_evidence(&data.evidence).map_err(|_| corrupt("invalid retained billing evidence"))?;
    Ok((entity, data))
}
/// Account aliases intentionally do not enter this conservative unique key.
pub fn charge_key(route: &str, provider_request_id: &str) -> Result<String, LabError> {
    if route != ROUTE {
        return Err(invalid("unsupported charge route"));
    }
    validate_provider_id(provider_request_id)?;
    let bytes = canonical_bytes(
        &json!({"domain":"1sesh.provider-charge.v1","route":route,"provider_request_id":provider_request_id}),
    )?;
    Ok(key(
        "provider_charge",
        &format!("{:x}", Sha256::digest(bytes)),
    ))
}
fn charge_index(
    reader: &impl StateReader,
    e: &BillingEvidence,
) -> Result<Option<ChargeIndexData>, LabError> {
    let k = charge_key(&e.binding.route, &e.provider_request_id)?;
    let Some(entity) = read(reader, &k)? else {
        return Ok(None);
    };
    let data: ChargeIndexData = parse_stored(&entity.data)?;
    if entity.version != 1
        || data.route != e.binding.route
        || data.provider_request_id != e.provider_request_id
        || charge_key(&data.route, &data.provider_request_id)? != k
        || validate_id(&data.billing_id).is_err()
    {
        return Err(corrupt("provider charge index differs"));
    }
    Ok(Some(data))
}

pub fn capture(envelope: &Envelope, reader: &impl StateReader) -> Result<Bindings, LabError> {
    validate_envelope(envelope)?;
    let command = request(envelope)?;
    for (k, v) in &envelope.preconditions {
        if read(reader, k)?.map_or(0, |entity| entity.version) != *v {
            return Err(conflict("billing version changed"));
        }
    }
    let (billing_id, collection_id, existing) = match &command {
        Command::Accept(p) => (
            p.billing_id.clone(),
            p.collection_id.clone(),
            read(reader, &key("provider_billing", &p.billing_id))?,
        ),
        Command::Settle(p) => {
            let (entity, data) = billing(reader, &p.billing_id)?;
            if data.evidence.binding.execution_id != p.execution_id {
                return Err(conflict("billing belongs to another execution"));
            }
            (
                p.billing_id.clone(),
                data.evidence.collection_id,
                Some(entity),
            )
        }
    };
    let (collection, c) = provider::collection(reader, &collection_id)?;
    let (execution, e) = ex::execution(reader, &c.binding.execution_id)?;
    let (attempt, a) = ex::attempt(reader, &c.binding.attempt_id)?;
    let (budget, _) = ex::budget(reader, &e.budget_id)?;
    for entity in [&collection, &execution, &attempt, &budget] {
        require_precondition(envelope, &entity.key)?;
    }
    require_precondition(envelope, &key("provider_billing", &billing_id))?;
    if e.resource_class != ex::ResourceClass::Investigator
        || e.current_attempt_id != a.attempt_id
        || a.execution_id != e.execution_id
        || c.binding.execution_id != e.execution_id
        || c.binding.specification_sha256 != e.specification_sha256
        || c.binding.instrument_sha256 != e.instrument_sha256
        || c.binding.request_sha256 != e.request_sha256
        || a.worker_id.as_deref() != Some(c.binding.worker_id.as_str())
        || a.consumption_command_id.as_deref() != Some(c.binding.consumption_command_id.as_str())
        || (c.binding.outcome.is_known()
            && (a.collection_id.as_deref() != Some(collection_id.as_str())
                || Some(a.status) != c.binding.outcome.attempt_status()))
        || (!c.binding.outcome.is_known()
            && (a.status != ex::AttemptStatus::StartConsumed || a.collection_id.is_some()))
    {
        return Err(conflict(
            "billing collection does not own the current consumed attempt",
        ));
    }
    // No scientific grants/mode gate: this is private reconciliation of incurred
    // obligations. Pause and evidence revocation cannot discard a charge.
    Ok(Bindings {
        collection,
        execution,
        attempt,
        budget,
        billing: existing,
    })
}
pub fn required_precondition_keys(
    envelope: &Envelope,
    reader: &impl StateReader,
) -> Result<Vec<String>, LabError> {
    let command = request(envelope)?;
    let (id, collection_id) = match command {
        Command::Accept(p) => (p.billing_id, p.collection_id),
        Command::Settle(p) => {
            let (_, b) = billing(reader, &p.billing_id)?;
            (p.billing_id, b.evidence.collection_id)
        }
    };
    let (collection, c) = provider::collection(reader, &collection_id)?;
    let (execution, e) = ex::execution(reader, &c.binding.execution_id)?;
    let (attempt, _) = ex::attempt(reader, &c.binding.attempt_id)?;
    Ok(vec![
        collection.key,
        execution.key,
        attempt.key,
        key("budget", &e.budget_id),
        key("provider_billing", &id),
    ])
}
fn budget_delta(
    captured: &Bindings,
    old: &ex::ExecutionData,
    new: &ex::ExecutionData,
) -> Result<Entity, LabError> {
    let mut budget: ex::BudgetData = parse_stored(&captured.budget.data)?;
    budget.totals = account(accounting::replace_contribution(
        &budget.totals,
        Some(&account(accounting::execution_contribution(&old.ledger))?),
        Some(&account(accounting::execution_contribution(&new.ledger))?),
    ))?;
    changed(captured.budget.clone(), to_value(budget)?)
}
fn private_receipt(
    reader: &impl StateReader,
    e: &BillingEvidence,
) -> Result<Option<Entity>, LabError> {
    let expected = provider::PrivateArtifactData {
        artifact_sha256: e.receipt_sha256.clone(),
        size_bytes: e.receipt_bytes,
        classification: provider::PRIVATE_CLASS.into(),
    };
    match read(reader, &key("private_artifact", &e.receipt_sha256))? {
        Some(entity) => {
            let data: provider::PrivateArtifactData = parse_stored(&entity.data)?;
            if data != expected {
                return Err(conflict("billing receipt classification differs"));
            }
            Ok(None)
        }
        None => Ok(Some(created(
            "private_artifact",
            &e.receipt_sha256,
            to_value(expected)?,
        ))),
    }
}
pub fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &BillingEvidence,
) -> Result<Transition, LabError> {
    let captured = capture(envelope, reader)?;
    validate_evidence(evidence)?;
    let collection: provider::CollectionData = parse_stored(&captured.collection.data)?;
    if collection.collection_id != evidence.collection_id
        || captured.collection.version != evidence.collection_version
        || collection.binding != evidence.binding
    {
        return Err(conflict(
            "billing evidence differs from retained collection",
        ));
    }
    let mut execution: ex::ExecutionData = parse_stored(&captured.execution.data)?;
    match request(envelope)? {
        Command::Accept(p) => {
            if let Some(index) = charge_index(reader, evidence)? {
                let (_, original) = billing(reader, &index.billing_id)?;
                if original.evidence != *evidence {
                    return Err(conflict(
                        "provider charge already has different ownership or amount",
                    ));
                }
                if let Some(requested) = &captured.billing {
                    let data: BillingData = parse_stored(&requested.data)?;
                    if data != original {
                        return Err(conflict("requested billing identity already differs"));
                    }
                }
                return Ok(Transition {
                    writes: vec![],
                    outcome: json!({"billing_id":original.billing_id,"collection_id":evidence.collection_id,
                    "reused":true,"charge_basis":"provider_reported_account_charge","amount_nano_usd":evidence.amount_nano_usd,
                    "invoice_reconciled":false,"settlement_performed":false,"dispatch_authorized":false}),
                });
            }
            if captured.billing.is_some() {
                return Err(conflict(
                    "billing identity already exists without this charge index",
                ));
            }
            let old = execution.clone();
            execution.ledger = account(
                execution
                    .ledger
                    .with_cost_observation(&evidence.binding.attempt_id, evidence.amount_nano_usd),
            )?;
            let data = BillingData {
                billing_id: p.billing_id.clone(),
                evidence: evidence.clone(),
            };
            let index = ChargeIndexData {
                route: evidence.binding.route.clone(),
                provider_request_id: evidence.provider_request_id.clone(),
                billing_id: p.billing_id.clone(),
            };
            let index_key = charge_key(&index.route, &index.provider_request_id)?;
            let mut writes = vec![
                created("provider_billing", &p.billing_id, to_value(data)?),
                created(
                    "provider_charge",
                    index_key.split_once(':').unwrap().1,
                    to_value(index)?,
                ),
            ];
            if execution != old {
                writes.push(budget_delta(&captured, &old, &execution)?);
                writes.push(changed(captured.execution.clone(), to_value(execution)?)?);
            }
            if let Some(marker) = private_receipt(reader, evidence)? {
                writes.push(marker);
            }
            Ok(Transition {
                writes,
                outcome: json!({"billing_id":p.billing_id,"collection_id":evidence.collection_id,
                "reused":false,"charge_basis":"provider_reported_account_charge","amount_nano_usd":evidence.amount_nano_usd,
                "invoice_reconciled":false,"settlement_performed":false,"dispatch_authorized":false}),
            })
        }
        Command::Settle(p) => {
            let (_, bill) = billing(reader, &p.billing_id)?;
            let Some(index) = charge_index(reader, evidence)? else {
                return Err(corrupt("billing charge index absent"));
            };
            if bill.evidence != *evidence
                || index.billing_id != p.billing_id
                || p.execution_id != execution.execution_id
            {
                return Err(conflict("settlement differs from exact accepted billing"));
            }
            let attempt: ex::AttemptData = parse_stored(&captured.attempt.data)?;
            if execution.ledger.attempts().len() != 1
                || execution.first_attempt_id != evidence.binding.attempt_id
                || execution.current_attempt_id != evidence.binding.attempt_id
                || execution.first_collection_id.as_deref() != Some(evidence.collection_id.as_str())
                || attempt.collection_id.as_deref() != Some(evidence.collection_id.as_str())
                || !evidence.binding.outcome.is_known()
                || Some(attempt.status) != evidence.binding.outcome.attempt_status()
                || execution.hard_conflict
                || execution.ledger.needs_reconciliation()
                || execution.ledger.attempts()[0].known_cost() != Some(evidence.amount_nano_usd)
            {
                return Err(conflict("provider settlement requires one exact terminal charged attempt without higher liability"));
            }
            let old = execution.clone();
            execution.ledger = account(accounting::project_settlement(
                &execution.ledger,
                evidence.amount_nano_usd,
            ))?;
            let reused = execution == old;
            let writes = if reused {
                vec![]
            } else {
                vec![
                    budget_delta(&captured, &old, &execution)?,
                    changed(captured.execution, to_value(execution)?)?,
                ]
            };
            Ok(Transition {
                writes,
                outcome: json!({"execution_id":p.execution_id,"billing_id":p.billing_id,"reused":reused,
                "settled":true,"settled_spend_nano_usd":evidence.amount_nano_usd,"invoice_reconciled":false,
                "scientific_claim":false,"dispatch_authorized":false}),
            })
        }
    }
}
