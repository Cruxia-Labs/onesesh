//! Pure accounting summaries and necessary accounting preconditions.
//!
//! Nothing in this crate installs authority, verifies a provider/billing receipt,
//! accepts a scientific result, consumes a capability or authorizes an external
//! send. Callers must retain original observations and check those independent
//! requirements against current authoritative state before any commit/effect.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub mod kimi_key_limit;
pub mod legacy_exposure;
pub mod operating_window;

/// The legacy Python `_money` limit for individual stored amounts, in nano-USD.
pub const MAX_MONEY: i64 = 9_000_000_000_000_000_000;

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum AccountingError {
    #[error("invalid accounting input: {0}")]
    Invalid(&'static str),
    #[error("accounting conflict: {0}")]
    Conflict(&'static str),
    #[error("insufficient released authority")]
    BudgetExceeded,
    #[error("accounting aggregate overflow")]
    Overflow,
}

/// A nonnegative individual stored amount. Totals use wider checked arithmetic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct Money(i64);

impl Money {
    pub const ZERO: Self = Self(0);
    pub fn new(value: i64) -> Result<Self, AccountingError> {
        if !(0..=MAX_MONEY).contains(&value) {
            return Err(AccountingError::Invalid(
                "individual amount is out of range",
            ));
        }
        Ok(Self(value))
    }
    pub fn get(self) -> i64 {
        self.0
    }
    fn wide(self) -> i128 {
        i128::from(self.0)
    }
}
impl TryFrom<i64> for Money {
    type Error = AccountingError;
    fn try_from(value: i64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}
impl From<Money> for i64 {
    fn from(value: Money) -> Self {
        value.0
    }
}

/// Aggregate amounts serialize as canonical decimal strings, never lossy JSON
/// floats or an overflowing signed-64 number. Availability can be negative.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Total(i128);
impl Total {
    pub fn get(self) -> i128 {
        self.0
    }
}
impl From<Total> for String {
    fn from(value: Total) -> Self {
        value.0.to_string()
    }
}
impl TryFrom<String> for Total {
    type Error = AccountingError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let number = value
            .parse::<i128>()
            .map_err(|_| AccountingError::Invalid("invalid aggregate decimal"))?;
        if number.to_string() != value {
            return Err(AccountingError::Invalid(
                "aggregate decimal is not canonical",
            ));
        }
        Ok(Self(number))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AuthorityFields")]
pub struct Authority {
    ceiling_nano_usd: Money,
    released_nano_usd: Money,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityFields {
    ceiling_nano_usd: Money,
    released_nano_usd: Money,
}
impl TryFrom<AuthorityFields> for Authority {
    type Error = AccountingError;
    fn try_from(v: AuthorityFields) -> Result<Self, Self::Error> {
        Self::new(v.ceiling_nano_usd, v.released_nano_usd)
    }
}
impl Authority {
    /// Validates supplied metadata. This does not install or release funds.
    pub fn new(ceiling: Money, released: Money) -> Result<Self, AccountingError> {
        if released > ceiling {
            return Err(AccountingError::Invalid("released amount exceeds ceiling"));
        }
        Ok(Self {
            ceiling_nano_usd: ceiling,
            released_nano_usd: released,
        })
    }
    pub fn ceiling(&self) -> Money {
        self.ceiling_nano_usd
    }
    pub fn released(&self) -> Money {
        self.released_nano_usd
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Queued,
    Dispatching,
    Running,
    Uncertain,
    Completed,
    Failed,
    Refused,
    CancelledUnsent,
}
impl Status {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Refused | Self::CancelledUnsent
        )
    }
    pub fn holds_active_capacity(self) -> bool {
        matches!(self, Self::Dispatching | Self::Running | Self::Uncertain)
    }
    pub fn is_unresolved(self) -> bool {
        !self.is_terminal()
    }
}

fn validate_id(id: &str) -> Result<(), AccountingError> {
    if id.is_empty()
        || id.len() > 120
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return Err(AccountingError::Invalid("invalid accounting identity"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AttemptFields")]
pub struct AttemptLedger {
    id: String,
    reservation_nano_usd: Money,
    status: Status,
    settled: bool,
    known_cost_nano_usd: Option<Money>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttemptFields {
    id: String,
    reservation_nano_usd: Money,
    status: Status,
    settled: bool,
    known_cost_nano_usd: Option<Money>,
}
impl TryFrom<AttemptFields> for AttemptLedger {
    type Error = AccountingError;
    fn try_from(v: AttemptFields) -> Result<Self, Self::Error> {
        Self::new(
            v.id,
            v.reservation_nano_usd,
            v.status,
            v.settled,
            v.known_cost_nano_usd,
        )
    }
}
impl AttemptLedger {
    pub fn new(
        id: String,
        reservation: Money,
        status: Status,
        settled: bool,
        known_cost: Option<Money>,
    ) -> Result<Self, AccountingError> {
        validate_id(&id)?;
        if settled && status.is_unresolved() {
            return Err(AccountingError::Invalid(
                "unresolved attempt cannot be marked settled",
            ));
        }
        Ok(Self {
            id,
            reservation_nano_usd: reservation,
            status,
            settled,
            known_cost_nano_usd: known_cost,
        })
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn reservation(&self) -> Money {
        self.reservation_nano_usd
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn settled(&self) -> bool {
        self.settled
    }
    pub fn known_cost(&self) -> Option<Money> {
        self.known_cost_nano_usd
    }

    /// A cumulative observation cannot reduce liability. The caller must retain
    /// the original observation separately, including lower corrections.
    pub fn with_cost_observation(&self, cumulative: Money) -> Self {
        let mut next = self.clone();
        next.known_cost_nano_usd = Some(
            self.known_cost_nano_usd
                .map_or(cumulative, |v| v.max(cumulative)),
        );
        next
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ExecutionFields")]
pub struct ExecutionLedger {
    id: String,
    original_reservation_nano_usd: Money,
    nominal_reservation_nano_usd: Money,
    settled_spend_nano_usd: Money,
    status: Status,
    attempts: Vec<AttemptLedger>,
    needs_reconciliation: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    has_conflicting_fact: bool,
    accepted_result_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionFields {
    id: String,
    original_reservation_nano_usd: Money,
    nominal_reservation_nano_usd: Money,
    settled_spend_nano_usd: Money,
    status: Status,
    attempts: Vec<AttemptLedger>,
    needs_reconciliation: bool,
    #[serde(default)]
    has_conflicting_fact: bool,
    accepted_result_id: Option<String>,
}
impl TryFrom<ExecutionFields> for ExecutionLedger {
    type Error = AccountingError;
    fn try_from(v: ExecutionFields) -> Result<Self, Self::Error> {
        if v.has_conflicting_fact && !v.needs_reconciliation {
            return Err(AccountingError::Invalid(
                "conflicting fact requires reconciliation",
            ));
        }
        let mut ledger = Self::new(
            v.id,
            v.original_reservation_nano_usd,
            v.nominal_reservation_nano_usd,
            v.settled_spend_nano_usd,
            v.status,
            v.attempts,
            v.needs_reconciliation,
            v.accepted_result_id,
        )?;
        ledger.has_conflicting_fact = v.has_conflicting_fact;
        Ok(ledger)
    }
}
impl ExecutionLedger {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        original: Money,
        nominal: Money,
        settled_spend: Money,
        status: Status,
        attempts: Vec<AttemptLedger>,
        needs_reconciliation: bool,
        accepted_result_id: Option<String>,
    ) -> Result<Self, AccountingError> {
        validate_id(&id)?;
        if let Some(result) = &accepted_result_id {
            validate_id(result)?;
        }
        if attempts.is_empty() {
            return Err(AccountingError::Invalid(
                "execution must retain at least one attempt",
            ));
        }
        let mut ids = BTreeSet::new();
        if attempts.iter().any(|a| !ids.insert(a.id.clone())) {
            return Err(AccountingError::Invalid("duplicate attempt identity"));
        }
        if needs_reconciliation && nominal < original {
            return Err(AccountingError::Invalid(
                "reconciliation must restore original nominal hold",
            ));
        }
        Ok(Self {
            id,
            original_reservation_nano_usd: original,
            nominal_reservation_nano_usd: nominal,
            settled_spend_nano_usd: settled_spend,
            status,
            attempts,
            needs_reconciliation,
            has_conflicting_fact: false,
            accepted_result_id,
        })
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn original_reservation(&self) -> Money {
        self.original_reservation_nano_usd
    }
    pub fn nominal_reservation(&self) -> Money {
        self.nominal_reservation_nano_usd
    }
    pub fn settled_spend(&self) -> Money {
        self.settled_spend_nano_usd
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn attempts(&self) -> &[AttemptLedger] {
        &self.attempts
    }
    pub fn needs_reconciliation(&self) -> bool {
        self.needs_reconciliation
    }
    pub fn has_conflicting_fact(&self) -> bool {
        self.has_conflicting_fact
    }
    pub fn accepted_result_id(&self) -> Option<&str> {
        self.accepted_result_id.as_deref()
    }

    pub fn with_cost_observation(
        &self,
        attempt_id: &str,
        cumulative: Money,
    ) -> Result<Self, AccountingError> {
        let mut next = self.clone();
        let attempt = next
            .attempts
            .iter_mut()
            .find(|a| a.id == attempt_id)
            .ok_or(AccountingError::Invalid("unknown attempt"))?;
        *attempt = attempt.with_cost_observation(cumulative);
        Ok(next)
    }

    /// Retains the accepted result and prior facts. There is intentionally no
    /// clear-reconciliation helper; resolving a conflict requires other evidence.
    pub fn with_conflicting_fact(&self) -> Self {
        let mut next = self.clone();
        next.needs_reconciliation = true;
        next.has_conflicting_fact = true;
        next.nominal_reservation_nano_usd = self
            .nominal_reservation_nano_usd
            .max(self.original_reservation_nano_usd);
        next
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExecutionTotals {
    pub known_cost_nano_usd: Total,
    pub settled_attempt_known_nano_usd: Total,
    pub unsettled_attempt_hold_nano_usd: Total,
    pub effective_hold_nano_usd: Total,
    pub unresolved_attempts: usize,
    pub active_capacity_attempts: usize,
    pub unknown_cost_attempts: usize,
}

fn add(a: i128, b: i128) -> Result<i128, AccountingError> {
    a.checked_add(b).ok_or(AccountingError::Overflow)
}
fn subtract(a: i128, b: i128) -> Result<i128, AccountingError> {
    a.checked_sub(b).ok_or(AccountingError::Overflow)
}

/// Calculate an execution summary. The attempt cost is its cumulative high-water
/// value; observations of the same attempt are never summed here.
pub fn execution_totals(execution: &ExecutionLedger) -> Result<ExecutionTotals, AccountingError> {
    let (mut known, mut settled_known, mut unsettled) = (0i128, 0i128, 0i128);
    let (mut unresolved, mut active, mut unknown) = (0usize, 0usize, 0usize);
    for attempt in &execution.attempts {
        let cost = attempt.known_cost_nano_usd.unwrap_or(Money::ZERO).wide();
        known = add(known, cost)?;
        if attempt.settled {
            settled_known = add(settled_known, cost)?;
        } else {
            unsettled = add(unsettled, attempt.reservation_nano_usd.wide().max(cost))?;
        }
        unresolved += usize::from(attempt.status.is_unresolved());
        active += usize::from(attempt.status.holds_active_capacity());
        unknown += usize::from(attempt.known_cost_nano_usd.is_none());
    }
    let late_unpaid = subtract(settled_known, execution.settled_spend_nano_usd.wide())?.max(0);
    let effective = execution
        .nominal_reservation_nano_usd
        .wide()
        .max(add(unsettled, late_unpaid)?);
    Ok(ExecutionTotals {
        known_cost_nano_usd: Total(known),
        settled_attempt_known_nano_usd: Total(settled_known),
        unsettled_attempt_hold_nano_usd: Total(unsettled),
        effective_hold_nano_usd: Total(effective),
        unresolved_attempts: unresolved,
        active_capacity_attempts: active,
        unknown_cost_attempts: unknown,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BudgetTotals {
    pub ceiling_nano_usd: Money,
    pub released_nano_usd: Money,
    pub nominal_reservation_nano_usd: Total,
    pub reserved_nano_usd: Total,
    pub spent_nano_usd: Total,
    pub unreserved_liability_nano_usd: Total,
    pub available_nano_usd: Total,
}
impl BudgetTotals {
    /// Accounting is only one admission condition; success is not a send permit.
    pub fn check_reservation(&self, amount: Money) -> Result<(), AccountingError> {
        if self.available_nano_usd.get() < amount.wide() {
            return Err(AccountingError::BudgetExceeded);
        }
        Ok(())
    }
    pub fn check_existing_claim(&self) -> Result<(), AccountingError> {
        self.check_reservation(Money::ZERO)
    }
}

/// Explicit reconciliation/audit across supplied executions. Routine command
/// paths should use qualified indexed totals and atomic deltas rather than scan
/// every historical execution on each claim.
pub fn budget_totals(
    authority: &Authority,
    executions: &[ExecutionLedger],
) -> Result<BudgetTotals, AccountingError> {
    let mut execution_ids = BTreeSet::new();
    let mut attempt_ids = BTreeSet::new();
    let (mut nominal, mut reserved, mut spent) = (0i128, 0i128, 0i128);
    for execution in executions {
        if !execution_ids.insert(&execution.id)
            || execution
                .attempts
                .iter()
                .any(|a| !attempt_ids.insert(&a.id))
        {
            return Err(AccountingError::Invalid(
                "accounting identities must be globally unique",
            ));
        }
        nominal = add(nominal, execution.nominal_reservation_nano_usd.wide())?;
        reserved = add(
            reserved,
            execution_totals(execution)?.effective_hold_nano_usd.get(),
        )?;
        spent = add(spent, execution.settled_spend_nano_usd.wide())?;
    }
    indexed_budget_totals(
        authority,
        &IndexedBudget {
            nominal_reservation_nano_usd: Total(nominal),
            reserved_nano_usd: Total(reserved),
            spent_nano_usd: Total(spent),
        },
    )
}

/// Necessary accounting preconditions only. Authentic final billing for every
/// attempt and verified collection are independent requirements, not booleans
/// accepted by this API.
pub fn check_accounting_settlement(
    execution: &ExecutionLedger,
    cumulative: Money,
) -> Result<(), AccountingError> {
    let totals = execution_totals(execution)?;
    if !execution.status.is_terminal()
        || execution.needs_reconciliation
        || totals.unresolved_attempts != 0
    {
        return Err(AccountingError::Conflict(
            "unresolved work retains its reservation",
        ));
    }
    if cumulative.wide() < totals.known_cost_nano_usd.get()
        || cumulative < execution.settled_spend_nano_usd
    {
        return Err(AccountingError::Conflict(
            "settlement cannot reverse known cost or prior debit",
        ));
    }
    if subtract(cumulative.wide(), execution.settled_spend_nano_usd.wide())?
        > totals.effective_hold_nano_usd.get()
    {
        return Err(AccountingError::Conflict(
            "settlement exceeds held liability",
        ));
    }
    Ok(())
}

/// Pure projection after accounting checks, not an authoritative settlement.
pub fn project_settlement(
    execution: &ExecutionLedger,
    cumulative: Money,
) -> Result<ExecutionLedger, AccountingError> {
    check_accounting_settlement(execution, cumulative)?;
    let mut next = execution.clone();
    next.nominal_reservation_nano_usd = Money::ZERO;
    next.settled_spend_nano_usd = cumulative;
    for attempt in &mut next.attempts {
        attempt.settled = true;
    }
    Ok(next)
}

/// The qualified caller proved zero Modal charges independently, after
/// disposing of the only pre-transport attempt. No other debit is reversible.
pub fn project_zero_cost_pretransport_failure(
    execution: &ExecutionLedger, attempt_id: &str,
) -> Result<ExecutionLedger, AccountingError> {
    let [attempt] = execution.attempts.as_slice() else {
        return Err(AccountingError::Conflict("expected a single disposed attempt"));
    };
    if execution.status != Status::Failed || attempt.status != Status::Failed
        || attempt.id != attempt_id || attempt.known_cost().is_some() || attempt.settled()
        || execution.needs_reconciliation || execution.accepted_result_id().is_some()
        || execution.settled_spend() != Money::ZERO {
        return Err(AccountingError::Conflict("zero charge conflicts with held execution"));
    }
    let mut with_cost = execution.clone();
    with_cost.attempts[0].known_cost_nano_usd = Some(Money::ZERO);
    project_settlement(&with_cost, Money::ZERO)
}

/// The caller independently proved the replacement produced no billable sandbox.
/// Only a failed replacement of an already settled zero-cost attempt is eligible.
pub fn project_zero_sandbox_compute(
    execution: &ExecutionLedger, attempt_id: &str,
) -> Result<ExecutionLedger, AccountingError> {
    let [first, last] = execution.attempts.as_slice() else {
        return Err(AccountingError::Conflict("expected two sandbox attempts"));
    };
    if first.id == last.id || first.status != Status::Failed || !first.settled
        || first.known_cost() != Some(Money::ZERO) || last.id != attempt_id
        || last.status != Status::Failed || last.settled || last.known_cost().is_some()
        || execution.status != Status::Failed || execution.needs_reconciliation
        || execution.accepted_result_id().is_some() || execution.settled_spend() != Money::ZERO
        || last.reservation_nano_usd != execution.nominal_reservation_nano_usd {
        return Err(AccountingError::Conflict("sandbox settlement conflicts with retained liabilities"));
    }
    let mut with_cost = execution.clone();
    with_cost.attempts[1].known_cost_nano_usd = Some(Money::ZERO);
    project_settlement(&with_cost, Money::ZERO)
}

/// Pure recovery projection. The caller must separately authorize recovery and
/// verify the exact old attempt/billing evidence before atomically committing it.
/// There is no clock or lease argument and no automatic retry path.
pub fn project_recovery(
    execution: &ExecutionLedger,
    budget: &BudgetTotals,
    new_attempt_id: String,
    reason: &str,
    requested_additional: Money,
) -> Result<ExecutionLedger, AccountingError> {
    if reason.trim().is_empty() || reason.len() > 65_536 {
        return Err(AccountingError::Invalid(
            "recovery requires a bounded explicit reason",
        ));
    }
    let totals = execution_totals(execution)?;
    if !matches!(
        execution.status,
        Status::Failed | Status::Refused | Status::CancelledUnsent
    ) || execution.needs_reconciliation
        || execution.has_conflicting_fact
        || totals.unresolved_attempts != 0
        || execution
            .attempts
            .iter()
            .any(|a| !a.settled || !a.status.is_terminal())
    {
        return Err(AccountingError::Conflict(
            "recovery requires a nonambiguous settled terminal failure or refusal",
        ));
    }
    if execution.attempts.iter().any(|a| a.id == new_attempt_id) {
        return Err(AccountingError::Invalid(
            "recovery must use a new attempt identity",
        ));
    }
    let additional = requested_additional.max(execution.original_reservation_nano_usd);
    budget.check_reservation(additional)?;
    let hold = add(totals.effective_hold_nano_usd.get(), additional.wide())?;
    let nominal = Money::new(i64::try_from(hold).map_err(|_| AccountingError::Overflow)?)?;
    let mut next = execution.clone();
    next.attempts.push(AttemptLedger::new(
        new_attempt_id,
        additional,
        Status::Queued,
        false,
        None,
    )?);
    next.status = Status::Queued;
    next.nominal_reservation_nano_usd = nominal;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checked_aggregate_helpers_do_not_wrap() {
        assert_eq!(add(i128::MAX, 1), Err(AccountingError::Overflow));
        assert_eq!(subtract(i128::MIN, 1), Err(AccountingError::Overflow));
    }
}

/// Qualified current aggregates. These are indexed facts, not authority and not
/// proof that a proposed delta belongs to this budget. The writer binds each
/// delta to one actual execution's before/after state in the same transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "IndexedBudgetFields")]
pub struct IndexedBudget {
    pub nominal_reservation_nano_usd: Total,
    pub reserved_nano_usd: Total,
    pub spent_nano_usd: Total,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexedBudgetFields {
    nominal_reservation_nano_usd: Total,
    reserved_nano_usd: Total,
    spent_nano_usd: Total,
}
impl TryFrom<IndexedBudgetFields> for IndexedBudget {
    type Error = AccountingError;
    fn try_from(v: IndexedBudgetFields) -> Result<Self, Self::Error> {
        let value = Self {
            nominal_reservation_nano_usd: v.nominal_reservation_nano_usd,
            reserved_nano_usd: v.reserved_nano_usd,
            spent_nano_usd: v.spent_nano_usd,
        };
        validate_indexed(&value)?;
        Ok(value)
    }
}
impl IndexedBudget {
    pub fn empty() -> Self {
        Self {
            nominal_reservation_nano_usd: Total(0),
            reserved_nano_usd: Total(0),
            spent_nano_usd: Total(0),
        }
    }
}
/// A contribution uses the same nonnegative validated three-field contract.
pub type ExecutionContribution = IndexedBudget;
fn validate_indexed(value: &IndexedBudget) -> Result<(), AccountingError> {
    if value.nominal_reservation_nano_usd.get() < 0
        || value.reserved_nano_usd.get() < value.nominal_reservation_nano_usd.get()
        || value.spent_nano_usd.get() < 0
    {
        return Err(AccountingError::Invalid(
            "indexed accounting contribution is invalid",
        ));
    }
    Ok(())
}
pub fn execution_contribution(
    execution: &ExecutionLedger,
) -> Result<ExecutionContribution, AccountingError> {
    let totals = execution_totals(execution)?;
    Ok(IndexedBudget {
        nominal_reservation_nano_usd: Total(execution.nominal_reservation().wide()),
        reserved_nano_usd: totals.effective_hold_nano_usd,
        spent_nano_usd: Total(execution.settled_spend().wide()),
    })
}
/// Replace one execution's indexed contribution without scanning other work.
/// Removing a contribution is reserved for an explicitly qualified writer path;
/// this helper alone cannot authorize releasing an obligation.
pub fn replace_contribution(
    current: &IndexedBudget,
    old: Option<&ExecutionContribution>,
    new: Option<&ExecutionContribution>,
) -> Result<IndexedBudget, AccountingError> {
    validate_indexed(current)?;
    let zero = IndexedBudget::empty();
    let old = old.unwrap_or(&zero);
    let new = new.unwrap_or(&zero);
    validate_indexed(old)?;
    validate_indexed(new)?;
    fn field(total: Total, old: Total, new: Total) -> Result<Total, AccountingError> {
        let remaining = subtract(total.get(), old.get())?;
        if remaining < 0 {
            return Err(AccountingError::Conflict(
                "old indexed contribution exceeds current aggregate",
            ));
        }
        Ok(Total(add(remaining, new.get())?))
    }
    let result = IndexedBudget {
        nominal_reservation_nano_usd: field(
            current.nominal_reservation_nano_usd,
            old.nominal_reservation_nano_usd,
            new.nominal_reservation_nano_usd,
        )?,
        reserved_nano_usd: field(
            current.reserved_nano_usd,
            old.reserved_nano_usd,
            new.reserved_nano_usd,
        )?,
        spent_nano_usd: field(
            current.spent_nano_usd,
            old.spent_nano_usd,
            new.spent_nano_usd,
        )?,
    };
    validate_indexed(&result)?;
    Ok(result)
}
pub fn indexed_budget_totals(
    authority: &Authority,
    index: &IndexedBudget,
) -> Result<BudgetTotals, AccountingError> {
    validate_indexed(index)?;
    let available = subtract(
        subtract(
            authority.ceiling().min(authority.released()).wide(),
            index.reserved_nano_usd.get(),
        )?,
        index.spent_nano_usd.get(),
    )?;
    Ok(BudgetTotals {
        ceiling_nano_usd: authority.ceiling(),
        released_nano_usd: authority.released(),
        nominal_reservation_nano_usd: index.nominal_reservation_nano_usd,
        reserved_nano_usd: index.reserved_nano_usd,
        spent_nano_usd: index.spent_nano_usd,
        unreserved_liability_nano_usd: Total(subtract(
            index.reserved_nano_usd.get(),
            index.nominal_reservation_nano_usd.get(),
        )?),
        available_nano_usd: Total(available),
    })
}

/// First-attempt accounting only. Recovery and settlement have distinct rules.
pub fn new_first_execution(
    id: String,
    attempt_id: String,
    reservation: Money,
) -> Result<ExecutionLedger, AccountingError> {
    ExecutionLedger::new(
        id,
        reservation,
        reservation,
        Money::ZERO,
        Status::Queued,
        vec![AttemptLedger::new(
            attempt_id,
            reservation,
            Status::Queued,
            false,
            None,
        )?],
        false,
        None,
    )
}
fn first_transition(
    execution: &ExecutionLedger,
    expected: Status,
    next: Status,
) -> Result<ExecutionLedger, AccountingError> {
    if execution.attempts.len() != 1
        || execution.accepted_result_id.is_some()
        || execution.settled_spend_nano_usd != Money::ZERO
    {
        return Err(AccountingError::Conflict(
            "not an untouched first-attempt transition",
        ));
    }
    current_transition(execution, &execution.attempts[0].id, expected, next)
}
fn current_transition(
    execution: &ExecutionLedger,
    attempt_id: &str,
    expected: Status,
    next: Status,
) -> Result<ExecutionLedger, AccountingError> {
    let current = execution
        .attempts
        .last()
        .ok_or(AccountingError::Invalid("missing current attempt"))?;
    if execution.status != expected
        || current.id != attempt_id
        || execution.needs_reconciliation
        || current.status != expected
        || current.settled
        || current.known_cost_nano_usd.is_some()
        || execution.attempts[..execution.attempts.len() - 1]
            .iter()
            .any(|a| !a.settled || !a.status.is_terminal())
    {
        return Err(AccountingError::Conflict(
            "not an untouched current-attempt transition",
        ));
    }
    let mut result = execution.clone();
    result.status = next;
    result.attempts.last_mut().unwrap().status = next;
    if next == Status::Uncertain {
        result.needs_reconciliation = true;
        result.nominal_reservation_nano_usd = result
            .nominal_reservation_nano_usd
            .max(result.original_reservation_nano_usd);
    }
    Ok(result)
}
pub fn project_first_claim(
    execution: &ExecutionLedger,
) -> Result<ExecutionLedger, AccountingError> {
    first_transition(execution, Status::Queued, Status::Dispatching)
}
/// Consuming a start does not prove whether an external operation occurred.
pub fn project_first_start_consumed(
    execution: &ExecutionLedger,
) -> Result<ExecutionLedger, AccountingError> {
    first_transition(execution, Status::Dispatching, Status::Uncertain)
}

pub fn project_current_claim(
    execution: &ExecutionLedger,
    attempt_id: &str,
) -> Result<ExecutionLedger, AccountingError> {
    current_transition(execution, attempt_id, Status::Queued, Status::Dispatching)
}
pub fn project_current_start_consumed(
    execution: &ExecutionLedger,
    attempt_id: &str,
) -> Result<ExecutionLedger, AccountingError> {
    current_transition(
        execution,
        attempt_id,
        Status::Dispatching,
        Status::Uncertain,
    )
}

/// Accounting projection of a genuinely retained local completion. The caller
/// separately proves custody, output checking and the zero-external-cost route.
/// This never accepts a scientific result or lowers a prior cost observation.
pub fn project_local_collection(
    execution: &ExecutionLedger,
    attempt_id: &str,
    outcome: Status,
    hard_conflict: bool,
) -> Result<ExecutionLedger, AccountingError> {
    let current = execution
        .attempts
        .last()
        .ok_or(AccountingError::Invalid("missing current attempt"))?;
    if !matches!(
        outcome,
        Status::Completed | Status::Failed | Status::Refused
    ) || execution.status != Status::Uncertain
        || current.id != attempt_id
        || current.status != Status::Uncertain
        || current.settled
    {
        return Err(AccountingError::Conflict(
            "local collection requires the current consumed start",
        ));
    }
    let mut result = execution.clone();
    result.status = outcome;
    let current = result.attempts.last_mut().unwrap();
    current.status = outcome;
    current.known_cost_nano_usd = Some(current.known_cost_nano_usd.unwrap_or(Money::ZERO));
    let reconciles = execution.has_conflicting_fact || hard_conflict;
    result.needs_reconciliation = reconciles;
    if reconciles {
        result.nominal_reservation_nano_usd = result
            .nominal_reservation_nano_usd
            .max(result.original_reservation_nano_usd);
    }
    Ok(result)
}

/// Project a proved pre-transport failure for a first provider attempt.
///
/// The caller must separately verify the stopped sender and its durable
/// pre-transport evidence. A missing acknowledgement is insufficient.
pub fn project_provider_cancelled_unsent(
    execution: &ExecutionLedger,
    attempt_id: &str,
    hard_conflict: bool,
) -> Result<ExecutionLedger, AccountingError> {
    let [attempt] = execution.attempts.as_slice() else {
        return Err(AccountingError::Conflict("unsent closure requires a single attempt"));
    };
    if hard_conflict
        || execution.has_conflicting_fact
        || execution.status != Status::Uncertain
        || attempt.id != attempt_id
        || attempt.status != Status::Uncertain
        || attempt.settled
        || attempt.known_cost_nano_usd.is_some()
        || execution.settled_spend_nano_usd != Money::ZERO
        || execution.accepted_result_id().is_some()
    {
        return Err(AccountingError::Conflict(
            "unsent closure conflicts with retained attempt or cost evidence",
        ));
    }
    let mut next = execution.clone();
    next.status = Status::CancelledUnsent;
    next.attempts[0].status = Status::CancelledUnsent;
    next.attempts[0].known_cost_nano_usd = Some(Money::ZERO);
    next.needs_reconciliation = false;
    project_settlement(&next, Money::ZERO)
}

/// A qualified provider observation never supplies an invented zero cost.
/// Known transport completion may release capacity while its full financial
/// obligation remains held until a separately qualified settlement.
pub fn project_provider_collection(
    execution: &ExecutionLedger,
    attempt_id: &str,
    outcome: Status,
    hard_conflict: bool,
) -> Result<ExecutionLedger, AccountingError> {
    let current = execution
        .attempts
        .last()
        .ok_or(AccountingError::Invalid("missing current attempt"))?;
    if !matches!(
        outcome,
        Status::Completed | Status::Refused | Status::Uncertain
    ) || execution.status != Status::Uncertain
        || current.id != attempt_id
        || current.status != Status::Uncertain
        || current.settled
    {
        return Err(AccountingError::Conflict(
            "provider collection requires the current consumed start",
        ));
    }
    let mut result = execution.clone();
    result.status = outcome;
    result.attempts.last_mut().unwrap().status = outcome;
    result.needs_reconciliation =
        execution.has_conflicting_fact || hard_conflict || outcome == Status::Uncertain;
    if result.needs_reconciliation {
        result.nominal_reservation_nano_usd = result
            .nominal_reservation_nano_usd
            .max(result.original_reservation_nano_usd);
    }
    Ok(result)
}

/// Verified remote numerical completion releases known operational capacity,
/// while unknown external cost and the original financial obligation remain.
/// This deliberately accepts terminal failure without inventing a zero charge.
pub fn project_remote_collection(
    execution: &ExecutionLedger,
    attempt_id: &str,
    outcome: Status,
    hard_conflict: bool,
) -> Result<ExecutionLedger, AccountingError> {
    if outcome != Status::Failed {
        return project_provider_collection(execution, attempt_id, outcome, hard_conflict);
    }
    let current = execution
        .attempts
        .last()
        .ok_or(AccountingError::Invalid("missing remote attempt"))?;
    if execution.status != Status::Uncertain
        || current.id != attempt_id
        || current.status != Status::Uncertain
        || current.settled
    {
        return Err(AccountingError::Conflict(
            "remote collection requires current consumed start",
        ));
    }
    let mut result = execution.clone();
    result.status = Status::Failed;
    result.attempts.last_mut().unwrap().status = Status::Failed;
    let reconciles = execution.has_conflicting_fact || hard_conflict;
    result.needs_reconciliation = reconciles;
    if reconciles {
        result.nominal_reservation_nano_usd = result
            .nominal_reservation_nano_usd
            .max(result.original_reservation_nano_usd);
    }
    Ok(result)
}

#[cfg(test)]
mod provider_collection_tests {
    use super::*;

    fn consumed() -> ExecutionLedger {
        let initial = new_first_execution(
            "provider".into(),
            "attempt".into(),
            Money::new(100).unwrap(),
        )
        .unwrap();
        project_first_start_consumed(&project_first_claim(&initial).unwrap()).unwrap()
    }

    #[test]
    fn proved_unsent_projection_releases_only_the_matching_unknown_attempt() {
        let original = consumed();
        assert!(project_provider_cancelled_unsent(&original, "other", false).is_err());
        assert!(project_provider_cancelled_unsent(&original, "attempt", true).is_err());
        let mut observed = original.clone();
        observed.attempts[0].known_cost_nano_usd = Some(Money::new(1).unwrap());
        assert!(project_provider_cancelled_unsent(&observed, "attempt", false).is_err());
        let closed = project_provider_cancelled_unsent(&original, "attempt", false).unwrap();
        assert_eq!(closed.status(), Status::CancelledUnsent);
        assert_eq!(closed.nominal_reservation(), Money::ZERO);
        assert_eq!(closed.settled_spend(), Money::ZERO);
        assert!(closed.attempts()[0].settled());
        assert!(project_provider_cancelled_unsent(&closed, "attempt", false).is_err());
    }

    #[test]
    fn pretransport_failure_and_zero_settlement_preserve_two_distinct_boundaries() {
        let original = consumed();
        let failed = project_remote_collection(&original, "attempt", Status::Failed, false).unwrap();
        assert_eq!(execution_contribution(&failed).unwrap(), execution_contribution(&original).unwrap());
        assert_eq!(failed.attempts()[0].known_cost(), None);
        assert!(!failed.attempts()[0].settled());
        assert!(project_zero_cost_pretransport_failure(&original, "attempt").is_err());
        assert!(project_zero_cost_pretransport_failure(&failed, "other").is_err());
        let observed = failed.clone().with_cost_observation("attempt", Money::new(1).unwrap()).unwrap();
        assert!(project_zero_cost_pretransport_failure(&observed, "attempt").is_err());
        let settled = project_zero_cost_pretransport_failure(&failed, "attempt").unwrap();
        assert_eq!(settled.nominal_reservation(), Money::ZERO);
        assert_eq!(settled.attempts()[0].known_cost(), Some(Money::ZERO));
        assert!(settled.attempts()[0].settled());
        assert!(project_zero_cost_pretransport_failure(&settled, "attempt").is_err());
    }

    #[test]
    fn replacement_expiry_settles_only_its_sandbox_compute_hold() {
        let first = project_remote_collection(&consumed(), "attempt", Status::Failed, false).unwrap();
        let settled = project_zero_cost_pretransport_failure(&first, "attempt").unwrap();
        let other = new_first_execution("other".into(), "occupied".into(), Money::new(70).unwrap()).unwrap();
        let authority = Authority::new(Money::new(400).unwrap(), Money::new(400).unwrap()).unwrap();
        let totals = budget_totals(&authority, &[settled.clone(), other.clone()]).unwrap();
        let recovered = project_recovery(&settled, &totals, "replacement".into(), "owner approval", Money::new(100).unwrap()).unwrap();
        let claimed = project_current_claim(&recovered, "replacement").unwrap();
        let consumed = project_current_start_consumed(&claimed, "replacement").unwrap();
        let failed = project_remote_collection(&consumed, "replacement", Status::Failed, false).unwrap();
        assert_eq!(execution_contribution(&failed).unwrap(), execution_contribution(&consumed).unwrap());
        assert!(project_zero_sandbox_compute(&consumed, "replacement").is_err());
        assert!(project_zero_sandbox_compute(&failed, "attempt").is_err());
        assert!(project_zero_cost_pretransport_failure(&failed, "replacement").is_err());
        let mut ambiguous = failed.clone();
        ambiguous.needs_reconciliation = true;
        assert!(project_zero_sandbox_compute(&ambiguous, "replacement").is_err());
        let observed = failed.clone().with_cost_observation("replacement", Money::new(1).unwrap()).unwrap();
        assert!(project_zero_sandbox_compute(&observed, "replacement").is_err());
        let mut unpaid = failed.clone();
        unpaid.attempts[0].settled = false;
        assert!(project_zero_sandbox_compute(&unpaid, "replacement").is_err());
        let closed = project_zero_sandbox_compute(&failed, "replacement").unwrap();
        assert_eq!(closed.attempts()[0], settled.attempts()[0]);
        assert!(closed.attempts()[1].settled());
        assert_eq!(closed.attempts()[1].known_cost(), Some(Money::ZERO));
        assert!(project_zero_sandbox_compute(&closed, "replacement").is_err());
        let final_totals = budget_totals(&authority, &[closed, other]).unwrap();
        assert_eq!(final_totals, totals);
        assert_eq!(final_totals.reserved_nano_usd.get(), 70);
    }

    #[test]
    fn known_provider_outcome_preserves_unknown_cost_and_full_hold() {
        for outcome in [Status::Completed, Status::Refused] {
            let original = consumed();
            let next = project_provider_collection(&original, "attempt", outcome, false).unwrap();
            assert_eq!(next.nominal_reservation(), original.nominal_reservation());
            assert_eq!(next.settled_spend(), Money::ZERO);
            assert_eq!(next.attempts()[0].known_cost(), None);
            assert!(!next.attempts()[0].settled());
            assert!(!next.needs_reconciliation());
            assert_eq!(
                execution_contribution(&next).unwrap(),
                execution_contribution(&original).unwrap()
            );
            assert!(project_provider_collection(&next, "attempt", outcome, false).is_err());
        }
    }

    #[test]
    fn uncertain_observation_keeps_capacity_status_and_preserves_late_cost() {
        let original = consumed()
            .with_cost_observation("attempt", Money::new(140).unwrap())
            .unwrap();
        let observed =
            project_provider_collection(&original, "attempt", Status::Uncertain, false).unwrap();
        assert!(observed.status().holds_active_capacity());
        assert!(observed.needs_reconciliation());
        assert_eq!(
            observed.attempts()[0].known_cost(),
            Some(Money::new(140).unwrap())
        );
        let known =
            project_provider_collection(&observed, "attempt", Status::Completed, true).unwrap();
        assert!(known.needs_reconciliation());
        assert_eq!(
            known.attempts()[0].known_cost(),
            Some(Money::new(140).unwrap())
        );
        assert_eq!(
            execution_contribution(&known).unwrap(),
            execution_contribution(&original).unwrap()
        );
    }
}
