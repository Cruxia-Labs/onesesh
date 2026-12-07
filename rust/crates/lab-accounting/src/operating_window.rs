//! Calculation-only reservation for one complete inherited portfolio window.
//!
//! Inputs are assertions to be authenticated elsewhere, not financial evidence.
//! Callers must separately verify issuer/source coverage, delayed-charge maxima,
//! resource/rate limits and owner/policy enrollment, then bind the latest margin
//! and budget versions atomically. Nothing here constructs a legacy BoundFact,
//! installs authority, authorizes dispatch, settles a charge or releases a hold.
//! Admission expiry does not terminate billing. The disclosed continuing tail
//! is deliberately outside this finite-window amount, never assigned zero.
use super::{
    add, indexed_budget_totals, subtract, validate_indexed, AccountingError, Authority,
    IndexedBudget, Money, Total,
};
use crate::legacy_exposure::{
    AttemptRef, SourceInventory, MAX_ATTEMPTS, MAX_ATTEMPTS_PER_EXECUTION, MAX_EXECUTIONS,
};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &str = "portfolio_operating_window_calculation_v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    pub execution_ids: Vec<String>,
    pub members: Vec<AttemptRef>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Amounts {
    /// Total covered historical accrued liability, including original debit.
    pub covered_accrued_nano_usd: Total,
    /// Additional, disjoint upper for unposted historical/delayed reporting.
    pub delayed_reporting_allowance_nano_usd: Total,
    /// Upper from accrued-through to usage-through, including response time.
    pub future_operating_reserve_nano_usd: Total,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    pub accrued_through_unix_seconds: u64,
    pub admission_from_unix_seconds: u64,
    /// Half-open admission expiry, not a resource termination time.
    pub admission_until_unix_seconds: u64,
    pub maximum_work_duration_seconds: u64,
    pub response_allowance_seconds: u64,
    pub usage_through_unix_seconds: u64,
}

/// Continuing billing remains visible after usage-through. This identity is a
/// join to separately authenticated resource/policy evidence, not a lifetime cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContinuingObligation {
    pub creation_execution_id: String,
    pub resource_identity_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub membership: Membership,
    pub amounts: Amounts,
    pub window: Window,
    /// Caller must authenticate completeness. An empty vector proves no finality.
    pub continuing_after_usage_through: Vec<ContinuingObligation>,
}

/// Opaque arithmetic history only. A caller must authenticate that this is the
/// latest state; passing None is valid only for the first portfolio calculation.
/// Deliberately no deserialization or conversion into a financial proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarginState {
    source: SourceInventory,
    membership: Membership,
    retained_supplement_nano_usd: Total,
    continuing_after_usage_through: Vec<ContinuingObligation>,
}
impl MarginState {
    pub fn source(&self) -> &SourceInventory {
        &self.source
    }
    pub fn retained_supplement_nano_usd(&self) -> Total {
        self.retained_supplement_nano_usd
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowReport {
    proposal: Proposal,
    original_settled_debit_nano_usd: Total,
    original_effective_hold_nano_usd: Total,
    upper_through_window_nano_usd: Total,
    latest_work_end_unix_seconds: u64,
    previous_supplement_nano_usd: Total,
    required_supplement_nano_usd: Total,
    margin_increase_nano_usd: Total,
    state: MarginState,
}
impl WindowReport {
    pub fn proposal(&self) -> &Proposal {
        &self.proposal
    }
    pub fn state(&self) -> &MarginState {
        &self.state
    }
    pub fn original_settled_debit_nano_usd(&self) -> Total {
        self.original_settled_debit_nano_usd
    }
    pub fn original_effective_hold_nano_usd(&self) -> Total {
        self.original_effective_hold_nano_usd
    }
    pub fn upper_through_window_nano_usd(&self) -> Total {
        self.upper_through_window_nano_usd
    }
    pub fn latest_work_end_unix_seconds(&self) -> u64 {
        self.latest_work_end_unix_seconds
    }
    pub fn required_supplement_nano_usd(&self) -> Total {
        self.required_supplement_nano_usd
    }
    pub fn margin_increase_nano_usd(&self) -> Total {
        self.margin_increase_nano_usd
    }
    pub fn retained_supplement_nano_usd(&self) -> Total {
        self.state.retained_supplement_nano_usd
    }

    /// Necessary time check only. The authoritative caller supplies its checked
    /// clock and separately enforces the admitted maximum duration/retry limits.
    pub fn check_admission(&self, now_unix_seconds: u64) -> Result<(), AccountingError> {
        let w = &self.proposal.window;
        if !(w.admission_from_unix_seconds..w.admission_until_unix_seconds)
            .contains(&now_unix_seconds)
        {
            return Err(AccountingError::Conflict("operating window is not current"));
        }
        Ok(())
    }

    /// Add only the high-water delta. Current must already include the prior
    /// supplement exactly once; this function neither commits nor releases it.
    pub fn apply_margin_increment(
        &self,
        current: &IndexedBudget,
    ) -> Result<IndexedBudget, AccountingError> {
        validate_indexed(current)?;
        let required_old_hold = add(
            self.original_effective_hold_nano_usd.get(),
            self.previous_supplement_nano_usd.get(),
        )?;
        if current.reserved_nano_usd.get() < required_old_hold
            || current.spent_nano_usd < self.original_settled_debit_nano_usd
        {
            return Err(AccountingError::Conflict(
                "indexed budget omits original obligations or window margin",
            ));
        }
        let next = IndexedBudget {
            nominal_reservation_nano_usd: current.nominal_reservation_nano_usd,
            reserved_nano_usd: Total(add(
                current.reserved_nano_usd.get(),
                self.margin_increase_nano_usd.get(),
            )?),
            spent_nano_usd: current.spent_nano_usd,
        };
        validate_indexed(&next)?;
        Ok(next)
    }

    /// Necessary funds/time check, never policy enrollment or send permission.
    /// Pass Money::ZERO when the native requested hold is already indexed.
    pub fn check_new_reservation(
        &self,
        authority: &Authority,
        current: &IndexedBudget,
        requested: Money,
        now_unix_seconds: u64,
    ) -> Result<(), AccountingError> {
        self.check_admission(now_unix_seconds)?;
        let projected = self.apply_margin_increment(current)?;
        indexed_budget_totals(authority, &projected)?.check_reservation(requested)
    }
}

fn invalid(message: &'static str) -> AccountingError {
    AccountingError::Invalid(message)
}
fn digest(value: &str) -> Result<(), AccountingError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    {
        return Err(invalid("invalid operating-window source digest"));
    }
    Ok(())
}
fn source_id(value: &str) -> Result<(), AccountingError> {
    if value.is_empty() || value.len() > 256 || value.contains('\0') {
        return Err(invalid("invalid original operating-window identity"));
    }
    Ok(())
}
fn nonnegative(value: Total) -> Result<i128, AccountingError> {
    if value.get() < 0 {
        return Err(invalid("negative operating-window amount"));
    }
    Ok(value.get())
}

/// Validate one whole-portfolio partition, including settled/never-claimed rows.
/// The source's authenticity and its complete original row set are external.
fn source_totals(
    source: &SourceInventory,
    selected: &Membership,
) -> Result<(Total, Total, Membership), AccountingError> {
    if source.schema_version != 1
        || source.binding.source_sequence == 0
        || source.executions.is_empty()
        || source.executions.len() > MAX_EXECUTIONS
        || selected.execution_ids.len() > MAX_EXECUTIONS
        || selected.members.len() > MAX_ATTEMPTS
    {
        return Err(invalid("unsupported operating-window source or membership"));
    }
    for value in [
        &source.binding.source_authority_sha256,
        &source.binding.snapshot_sha256,
        &source.binding.source_head_sha256,
        &source.binding.inventory_sha256,
    ] {
        digest(value)?;
    }
    let mut executions = BTreeSet::new();
    let mut attempts = BTreeSet::new();
    let mut members = BTreeSet::new();
    let mut debit = 0;
    let mut hold = 0;
    for e in &source.executions {
        source_id(&e.execution_id)?;
        digest(&e.facts_sha256)?;
        if !executions.insert(e.execution_id.clone())
            || e.attempts.len() > MAX_ATTEMPTS_PER_EXECUTION
        {
            return Err(invalid(
                "duplicate or excessive original executions/attempts",
            ));
        }
        debit = add(debit, nonnegative(e.original_settled_debit_nano_usd)?)?;
        hold = add(hold, nonnegative(e.original_effective_hold_nano_usd)?)?;
        for a in &e.attempts {
            source_id(&a.attempt_id)?;
            digest(&a.facts_sha256)?;
            if !attempts.insert(a.attempt_id.clone()) || attempts.len() > MAX_ATTEMPTS {
                return Err(invalid("duplicate or excessive original attempts"));
            }
            members.insert(AttemptRef {
                execution_id: e.execution_id.clone(),
                attempt_id: a.attempt_id.clone(),
            });
        }
    }
    let selected_executions: BTreeSet<_> = selected.execution_ids.iter().cloned().collect();
    let selected_members: BTreeSet<_> = selected.members.iter().cloned().collect();
    if selected_executions.len() != selected.execution_ids.len()
        || selected_members.len() != selected.members.len()
        || selected_executions != executions
        || selected_members != members
    {
        return Err(invalid(
            "operating window must cover every execution and attempt once",
        ));
    }
    Ok((
        Total(debit),
        Total(hold),
        Membership {
            execution_ids: executions.into_iter().collect(),
            members: members.into_iter().collect(),
        },
    ))
}

/// Sum disjoint caller-qualified components; this does not derive an issuer
/// fact from them. Future reserve includes the response allowance. Renewal must
/// include all accrued liabilities to date, never just the next window's costs.
pub fn calculate(
    source: &SourceInventory,
    proposal: &Proposal,
    previous: Option<&MarginState>,
) -> Result<WindowReport, AccountingError> {
    let (debit, hold, membership) = source_totals(source, &proposal.membership)?;
    let w = &proposal.window;
    if w.accrued_through_unix_seconds > w.admission_from_unix_seconds
        || w.admission_from_unix_seconds >= w.admission_until_unix_seconds
    {
        return Err(invalid("invalid operating-window admission interval"));
    }
    let latest_work_end = w
        .admission_until_unix_seconds
        .checked_add(w.maximum_work_duration_seconds)
        .ok_or(AccountingError::Overflow)?;
    let response_end = latest_work_end
        .checked_add(w.response_allowance_seconds)
        .ok_or(AccountingError::Overflow)?;
    if response_end > w.usage_through_unix_seconds {
        return Err(invalid(
            "latest admitted work/response exceeds covered horizon",
        ));
    }
    if proposal.continuing_after_usage_through.len() > MAX_ATTEMPTS {
        return Err(invalid("excessive continuing operating-window obligations"));
    }
    // No qualified terminal-resource transition exists in this arithmetic
    // slice. Omission on renewal therefore cannot erase an existing tail.
    let mut continuing: BTreeMap<_, _> = previous
        .into_iter()
        .flat_map(|p| &p.continuing_after_usage_through)
        .map(|tail| (tail.resource_identity_sha256.clone(), tail.clone()))
        .collect();
    let mut resources = BTreeSet::new();
    for tail in &proposal.continuing_after_usage_through {
        digest(&tail.resource_identity_sha256)?;
        if membership
            .execution_ids
            .binary_search(&tail.creation_execution_id)
            .is_err()
            || !resources.insert(&tail.resource_identity_sha256)
        {
            return Err(invalid("unknown or duplicate continuing resource"));
        }
        if continuing
            .get(&tail.resource_identity_sha256)
            .is_some_and(|old| old != tail)
        {
            return Err(AccountingError::Conflict(
                "continuing resource attribution changed",
            ));
        }
        continuing.insert(tail.resource_identity_sha256.clone(), tail.clone());
    }
    if continuing.len() > MAX_ATTEMPTS {
        return Err(invalid("excessive retained continuing obligations"));
    }
    let a = &proposal.amounts;
    let accrued = nonnegative(a.covered_accrued_nano_usd)?;
    if accrued < debit.get() {
        return Err(AccountingError::Conflict(
            "covered accrued amount omits original debit",
        ));
    }
    let upper = add(
        add(
            accrued,
            nonnegative(a.delayed_reporting_allowance_nano_usd)?,
        )?,
        nonnegative(a.future_operating_reserve_nano_usd)?,
    )?;
    let covered = add(debit.get(), hold.get())?;
    let required = Total(if upper > covered {
        subtract(upper, covered)?
    } else {
        0
    });
    let old = if let Some(p) = previous {
        if p.source != *source || p.membership != membership {
            return Err(AccountingError::Conflict(
                "original window source or membership changed",
            ));
        }
        nonnegative(p.retained_supplement_nano_usd)?;
        p.retained_supplement_nano_usd
    } else {
        Total(0)
    };
    let retained = old.max(required);
    let mut retained_proposal = proposal.clone();
    retained_proposal.continuing_after_usage_through = continuing.into_values().collect();
    Ok(WindowReport {
        proposal: retained_proposal.clone(),
        original_settled_debit_nano_usd: debit,
        original_effective_hold_nano_usd: hold,
        upper_through_window_nano_usd: Total(upper),
        latest_work_end_unix_seconds: latest_work_end,
        previous_supplement_nano_usd: old,
        required_supplement_nano_usd: required,
        margin_increase_nano_usd: Total(subtract(retained.get(), old.get())?),
        state: MarginState {
            source: source.clone(),
            membership,
            retained_supplement_nano_usd: retained,
            continuing_after_usage_through: retained_proposal.continuing_after_usage_through,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy_exposure::{AttemptFact, ExecutionFact, SourceBinding};

    fn hash(n: u64) -> String {
        format!("{n:064x}")
    }
    fn execution(n: u64, attempts: usize, debit: i128, hold: i128) -> ExecutionFact {
        ExecutionFact {
            execution_id: format!("execution-{n}"),
            facts_sha256: hash(n),
            attempts: (0..attempts)
                .map(|i| AttemptFact {
                    attempt_id: format!("attempt-{n}-{i}"),
                    facts_sha256: hash(i as u64),
                })
                .collect(),
            original_settled_debit_nano_usd: Total(debit),
            original_effective_hold_nano_usd: Total(hold),
        }
    }
    fn input() -> (SourceInventory, Proposal) {
        let source = SourceInventory {
            schema_version: 1,
            binding: SourceBinding {
                source_authority_sha256: hash(1),
                snapshot_sha256: hash(2),
                source_head_sha256: hash(3),
                source_sequence: 17,
                inventory_sha256: hash(4),
            },
            executions: vec![execution(1, 2, 10, 100), execution(2, 1, 20, 0)],
        };
        let proposal = Proposal {
            membership: membership(&source),
            amounts: Amounts {
                covered_accrued_nano_usd: Total(30),
                delayed_reporting_allowance_nano_usd: Total(20),
                future_operating_reserve_nano_usd: Total(150),
            },
            window: Window {
                accrued_through_unix_seconds: 100,
                admission_from_unix_seconds: 100,
                admission_until_unix_seconds: 150,
                maximum_work_duration_seconds: 10,
                response_allowance_seconds: 20,
                usage_through_unix_seconds: 180,
            },
            continuing_after_usage_through: vec![ContinuingObligation {
                creation_execution_id: "execution-1".into(),
                resource_identity_sha256: hash(50),
            }],
        };
        (source, proposal)
    }
    fn membership(source: &SourceInventory) -> Membership {
        Membership {
            execution_ids: source
                .executions
                .iter()
                .map(|e| e.execution_id.clone())
                .collect(),
            members: source
                .executions
                .iter()
                .flat_map(|e| {
                    e.attempts.iter().map(move |a| AttemptRef {
                        execution_id: e.execution_id.clone(),
                        attempt_id: a.attempt_id.clone(),
                    })
                })
                .collect(),
        }
    }
    fn index(held: i128) -> IndexedBudget {
        IndexedBudget {
            nominal_reservation_nano_usd: Total(100),
            reserved_nano_usd: Total(held),
            spent_nano_usd: Total(30),
        }
    }

    #[test]
    fn window_reserves_delayed_and_future_costs_without_releasing_original_holds() {
        let (source, p) = input();
        let original = source.clone();
        let r = calculate(&source, &p, None).unwrap();
        assert_eq!(r.upper_through_window_nano_usd(), Total(200));
        assert_eq!(r.required_supplement_nano_usd(), Total(70));
        assert_eq!(r.original_effective_hold_nano_usd(), Total(100));
        assert_eq!(r.apply_margin_increment(&index(100)).unwrap(), index(170));
        assert_eq!(r.state().source(), &original);
        assert_eq!(source, original);
        assert_eq!(
            r.proposal().continuing_after_usage_through,
            p.continuing_after_usage_through
        );
        let authority =
            Authority::new(Money::new(1000).unwrap(), Money::new(500).unwrap()).unwrap();
        assert!(r
            .check_new_reservation(&authority, &index(100), Money::new(300).unwrap(), 149)
            .is_ok());
        assert_eq!(
            r.check_new_reservation(&authority, &index(100), Money::new(301).unwrap(), 149),
            Err(AccountingError::BudgetExceeded)
        );
    }

    #[test]
    fn admission_expiry_is_distinct_from_latest_work_end_and_continuing_billing() {
        let (source, mut p) = input();
        let r = calculate(&source, &p, None).unwrap();
        assert_eq!(r.latest_work_end_unix_seconds(), 160);
        assert!(r.check_admission(100).is_ok());
        assert!(r.check_admission(149).is_ok());
        assert!(r.check_admission(99).is_err());
        assert!(r.check_admission(150).is_err());
        assert_eq!(r.proposal().continuing_after_usage_through.len(), 1);
        p.window.usage_through_unix_seconds = 179;
        assert!(calculate(&source, &p, None).is_err());
        p.window.usage_through_unix_seconds = u64::MAX;
        p.window.admission_until_unix_seconds = u64::MAX;
        assert_eq!(calculate(&source, &p, None), Err(AccountingError::Overflow));
    }

    #[test]
    fn lower_or_expired_renewal_keeps_high_water_and_later_cost_increases_it() {
        let (source, mut p) = input();
        let first = calculate(&source, &p, None).unwrap();
        p.amounts.delayed_reporting_allowance_nano_usd = Total(0);
        p.amounts.future_operating_reserve_nano_usd = Total(10);
        p.continuing_after_usage_through.clear();
        let lower = calculate(&source, &p, Some(first.state())).unwrap();
        assert_eq!(lower.required_supplement_nano_usd(), Total(0));
        assert_eq!(lower.retained_supplement_nano_usd(), Total(70));
        assert_eq!(lower.margin_increase_nano_usd(), Total(0));
        assert!(lower.check_admission(180).is_err());
        assert_eq!(lower.proposal().continuing_after_usage_through.len(), 1);
        assert_eq!(
            lower.apply_margin_increment(&index(170)).unwrap(),
            index(170)
        );
        assert!(lower.apply_margin_increment(&index(100)).is_err());
        p.amounts.future_operating_reserve_nano_usd = Total(370);
        let higher = calculate(&source, &p, Some(lower.state())).unwrap();
        assert_eq!(higher.retained_supplement_nano_usd(), Total(270));
        assert_eq!(higher.margin_increase_nano_usd(), Total(200));
        assert_eq!(
            higher.apply_margin_increment(&index(170)).unwrap(),
            index(370)
        );
        let mut changed = source.clone();
        changed.executions[0].facts_sha256 = hash(99);
        assert!(calculate(&changed, &p, Some(higher.state())).is_err());
    }

    #[test]
    fn all_58_executions_and_61_attempts_are_required_even_without_holds() {
        let (mut source, mut p) = input();
        // Generated scale only: no real source/issuer authentication claimed.
        source.executions = (0..58)
            .map(|n| execution(n, if n < 3 { 2 } else { 1 }, 0, 0))
            .collect();
        p.membership = membership(&source);
        p.continuing_after_usage_through.clear();
        assert_eq!(p.membership.members.len(), 61);
        assert!(calculate(&source, &p, None).is_ok());
        let complete = p.clone();
        p.membership.members.remove(0);
        assert!(calculate(&source, &p, None).is_err());
        p = complete.clone();
        p.membership.execution_ids.pop();
        assert!(calculate(&source, &p, None).is_err());
        p = complete;
        p.membership.members.push(p.membership.members[0].clone());
        assert!(calculate(&source, &p, None).is_err());
    }

    #[test]
    fn invalid_components_tail_identities_and_arithmetic_refuse() {
        let (source, p) = input();
        let mut bad = p.clone();
        bad.amounts.covered_accrued_nano_usd = Total(29);
        assert!(calculate(&source, &bad, None).is_err());
        bad = p.clone();
        bad.amounts.delayed_reporting_allowance_nano_usd = Total(-1);
        assert!(calculate(&source, &bad, None).is_err());
        bad = p.clone();
        bad.amounts.future_operating_reserve_nano_usd = Total(i128::MAX);
        assert_eq!(
            calculate(&source, &bad, None),
            Err(AccountingError::Overflow)
        );
        bad = p.clone();
        bad.continuing_after_usage_through[0].creation_execution_id = "foreign".into();
        assert!(calculate(&source, &bad, None).is_err());
        bad = p.clone();
        bad.continuing_after_usage_through
            .push(bad.continuing_after_usage_through[0].clone());
        assert!(calculate(&source, &bad, None).is_err());
        bad = p;
        bad.window.accrued_through_unix_seconds = 101;
        assert!(calculate(&source, &bad, None).is_err());
    }
}
