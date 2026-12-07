//! An independently budgeted execution of the existing image. The historical
//! import can remain uncertain even when this execution verifies its contents.
use crate::{
    olmo_import_archive as archive, olmo_import_status as origin, reserved_paid as paid, *,
};
use lab_accounting::{self as accounting, ExecutionLedger, IndexedBudget, Money, Status};
use sha2::{Digest, Sha256};

pub use origin::{Evidence, Observe, StatusObservation};
pub const KIND: &str = "olmo_image_cpu";
pub const KEY: &str = "olmo_image_cpu:original";
pub const CONSUME: &str = "olmo_image_cpu.consume";
pub const OBSERVE: &str = "olmo_image_cpu.observe";
pub const CONSUME_ID: &str = "olmo-image-original-cpu-consume-01";
pub const OBSERVE_ID: &str = "olmo-image-original-cpu-observe-01";
pub const OBSERVATION: &str =
    "provobs-c24829284964f08465bc851f7e7a2133f262c19d63a6300a6680edceac04d7df";
pub const CLOSED_HEAD: &str = "2f73a4bb8b65b0398a46d0baa2716572845b85a5b54d02d0974960946bf43068";
pub const RESERVE: i64 = 5_000_000;
const EXECUTION: &str = "olmo-image-cpu-original";
const ATTEMPT: &str = "olmo-image-cpu-original-attempt";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Consume {
    pub original_observation_id: String,
    pub prior_archive_observation_id: String,
    pub collector_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Data {
    pub collector_sha256: String,
    pub ledger: ExecutionLedger,
    pub observation: Option<StatusObservation>,
}

pub fn collector_sha256() -> String {
    format!(
        "{:x}",
        Sha256::digest(include_bytes!(
            "../../../../src/research_lab/olmo_image_cpu_collector.py"
        ))
    )
}

pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | OBSERVE)
}

pub fn validate(c: &Envelope) -> Result<(), LabError> {
    match (c.command_type.as_str(), c.command_id.as_str()) {
        (CONSUME, CONSUME_ID) => {
            let q: Consume = payload(&c.payload)?;
            if c.expected_head.as_deref() != Some(CLOSED_HEAD)
                || q.original_observation_id != origin::ORIGINAL
                || q.prior_archive_observation_id != archive::OBSERVATION
                || q.collector_sha256 != collector_sha256()
            {
                return Err(invalid(
                    "image CPU check requires the selected import, archive and collector",
                ));
            }
        }
        (OBSERVE, OBSERVE_ID) => {
            let q: Observe = payload(&c.payload)?;
            validate_digest(&q.result_sha256)?;
            if q.observation_id != OBSERVATION {
                return Err(invalid("image CPU observation identity differs"));
            }
        }
        _ => return Err(invalid("unexpected image CPU command identity")),
    }
    Ok(())
}

pub fn precondition_keys() -> Vec<String> {
    let mut keys = archive::precondition_keys();
    keys.push(archive::KEY.into());
    keys.push(KEY.into());
    keys.sort();
    keys.dedup();
    keys
}

fn account<T>(result: Result<T, accounting::AccountingError>) -> Result<T, LabError> {
    result.map_err(|_| conflict("image CPU reservation or accounting transition refused"))
}

fn consumed_ledger() -> Result<ExecutionLedger, LabError> {
    let reserved = account(accounting::new_first_execution(
        EXECUTION.into(),
        ATTEMPT.into(),
        account(Money::new(RESERVE))?,
    ))?;
    account(accounting::project_first_start_consumed(&account(
        accounting::project_first_claim(&reserved),
    )?))
}

fn ledger_for(outcome: Option<paid::Outcome>) -> Result<ExecutionLedger, LabError> {
    let ledger = consumed_ledger()?;
    match outcome {
        None => Ok(ledger),
        Some(paid::Outcome::Refused) => Err(invalid(
            "a CPU image verification cannot report a model refusal",
        )),
        Some(outcome) => {
            // A failed proof never settles spend or releases an ambiguous effect.
            let status = if outcome == paid::Outcome::Completed {
                Status::Completed
            } else {
                Status::Uncertain
            };
            account(accounting::project_provider_collection(
                &ledger, ATTEMPT, status, false,
            ))
        }
    }
}

impl Data {
    pub fn add_contributions(&self, totals: IndexedBudget) -> Result<IndexedBudget, LabError> {
        let contribution = account(accounting::execution_contribution(&self.ledger))?;
        account(accounting::replace_contribution(
            &totals,
            None,
            Some(&contribution),
        ))
    }
}

pub fn current(r: &impl StateReader) -> Result<Option<Data>, LabError> {
    let Some(e) = read(r, KEY)? else {
        return Ok(None);
    };
    let data: Data = parse_stored(&e.data)?;
    if data.collector_sha256 != collector_sha256()
        || e.version != if data.observation.is_some() { 2 } else { 1 }
        || data.ledger != ledger_for(data.observation.as_ref().map(|o| o.outcome))?
    {
        return Err(corrupt("invalid retained image CPU execution"));
    }
    if let Some(o) = &data.observation {
        validate_digest(&o.result_sha256)?;
        validate_digest(&o.receipt.sha256)?;
        if o.observation_id != OBSERVATION || o.receipt.size_bytes == 0 {
            return Err(corrupt("invalid retained CPU evidence reference"));
        }
    }
    Ok(Some(data))
}

pub fn transition(
    c: &Envelope,
    r: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    validate(c)?;
    for k in precondition_keys() {
        require_precondition(c, &k)?;
    }
    for (k, v) in &c.preconditions {
        if read(r, k)?.map_or(0, |e| e.version) != *v {
            return Err(conflict("CPU execution precondition changed"));
        }
    }
    let (be, mut b) = execution::budget(r, "legacy")?;
    let mut writes = Vec::new();
    match (c.command_type.as_str(), evidence) {
        (CONSUME, Evidence::Consume) => {
            absent(r, KEY)?;
            origin::check_held_origin(r)?;
            let last = archive::current(r)?
                .and_then(|d| d.observation)
                .ok_or_else(|| conflict("verified prior archive observation is missing"))?;
            if last.outcome != paid::Outcome::Uncertain
                || last.result_sha256
                    != "2a6e0ac95ea3a5ca46e1be0ab61c09841a11fc22276c2e8faf629818abc78153"
                || last.receipt.sha256
                    != "6f46b543d48d4a228a23e776c62ad95cd81672978a4cd28dfd61a696f4315efc"
            {
                return Err(conflict("archived import outcome differs"));
            }
            let budget = account(accounting::indexed_budget_totals(&b.authority, &b.totals))?;
            account(budget.check_reservation(account(Money::new(RESERVE))?))?;
            let data = Data {
                collector_sha256: collector_sha256(),
                ledger: consumed_ledger()?,
                observation: None,
            };
            b.totals = data.add_contributions(b.totals)?;
            writes.push(changed(be, to_value(b)?)?);
            writes.push(created(KIND, "original", to_value(data)?));
        }
        (OBSERVE, Evidence::Observe { outcome, receipt }) => {
            let mut d = current(r)?.ok_or_else(|| conflict("CPU check has no consumed start"))?;
            if d.observation.is_some() || receipt.size_bytes == 0 {
                return Err(conflict("CPU result already attached or missing original"));
            }
            validate_digest(&receipt.sha256)?;
            let q: Observe = payload(&c.payload)?;
            let old = account(accounting::execution_contribution(&d.ledger))?;
            d.ledger = ledger_for(Some(*outcome))?;
            let new = account(accounting::execution_contribution(&d.ledger))?;
            if old != new {
                b.totals = account(accounting::replace_contribution(
                    &b.totals,
                    Some(&old),
                    Some(&new),
                ))?;
                writes.push(changed(be, to_value(b)?)?);
            }
            writes.extend(paid::private_mark(r, receipt)?);
            d.observation = Some(StatusObservation {
                observation_id: q.observation_id,
                outcome: *outcome,
                receipt: receipt.clone(),
                result_sha256: q.result_sha256,
            });
            writes.push(changed(required(r, KEY)?, to_value(d)?)?);
        }
        _ => return Err(invalid("image CPU command needs matching native evidence")),
    }
    Ok(Transition {
        writes,
        outcome: json!({"reserved_nano_usd":RESERVE, "observation_id":(c.command_type == OBSERVE).then_some(OBSERVATION),
            "worker_image_verified": matches!(evidence, Evidence::Observe {outcome:paid::Outcome::Completed,..}),
            "original_import_settled":false, "holds_released":false, "dispatch_authorized":false}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_of_usability_never_releases_the_cpu_cost_hold() {
        for result in [
            None,
            Some(paid::Outcome::Completed),
            Some(paid::Outcome::Failed),
            Some(paid::Outcome::Uncertain),
        ] {
            let ledger = ledger_for(result).unwrap();
            assert_eq!(ledger.attempts().len(), 1);
            assert!(ledger.attempts()[0].known_cost().is_none());
            assert_eq!(
                accounting::execution_contribution(&ledger)
                    .unwrap()
                    .reserved_nano_usd
                    .get(),
                i128::from(RESERVE)
            );
        }
    }

    #[test]
    fn command_cannot_choose_a_different_import_or_expand_resource_limits() {
        let c = Envelope {
            schema_version: 2,
            command_id: CONSUME_ID.into(),
            command_type: CONSUME.into(),
            expected_head: Some(CLOSED_HEAD.into()),
            preconditions: precondition_keys().into_iter().map(|k| (k, 0)).collect(),
            payload: json!({"original_observation_id":origin::ORIGINAL,"prior_archive_observation_id":archive::OBSERVATION,
                "collector_sha256":collector_sha256()}),
        };
        validate_envelope(&c).unwrap();
        let mut changed = c.clone();
        changed.payload["retry"] = json!(1);
        assert!(validate_envelope(&changed).is_err());
        let mut changed = c;
        changed.expected_head = Some(archive::CLOSED_HEAD.into());
        assert!(validate_envelope(&changed).is_err());
    }
}
