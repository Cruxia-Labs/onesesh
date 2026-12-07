//! Calculation-only inherited exposure margins over a complete fixed source.
//!
//! Source/evidence hashes are identity joins, not authentication. The caller
//! must qualify the source inventory, classifier, bound evidence, cost coverage
//! and current clock separately. No value in this module installs authority,
//! establishes target disjointness, settles a bill, or permits dispatch.
//!
//! The first profile groups whole executions because original debit and hold
//! are execution-level. It nevertheless checks every original attempt. A
//! recurring resource bound belongs to its original creation-execution group;
//! there are no empty groups, inferred free operations, or provider lifetime
//! caps inferred from a review deadline.
use super::{
    indexed_budget_totals, validate_indexed, AccountingError, Authority, IndexedBudget, Money,
    Total,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &str = "legacy_exposure_calculation_v2";
pub const MAX_EXECUTIONS: usize = 256;
pub const MAX_ATTEMPTS: usize = 512;
pub const MAX_ATTEMPTS_PER_EXECUTION: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBinding {
    pub source_authority_sha256: String,
    pub snapshot_sha256: String,
    pub source_head_sha256: String,
    pub source_sequence: u64,
    pub inventory_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptFact {
    pub attempt_id: String,
    /// Exact original attempt/outcome-closure identity, authenticated elsewhere.
    pub facts_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionFact {
    pub execution_id: String,
    pub facts_sha256: String,
    pub attempts: Vec<AttemptFact>,
    pub original_settled_debit_nano_usd: Total,
    pub original_effective_hold_nano_usd: Total,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceInventory {
    pub schema_version: u32,
    pub binding: SourceBinding,
    pub executions: Vec<ExecutionFact>,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRef {
    pub execution_id: String,
    pub attempt_id: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBinding {
    pub profile: String,
    pub classifier_release_sha256: String,
    pub evidence_sha256: String,
    /// Exact group-specific fact, including its coverage and interpretation.
    /// A shared rate document may support distinct facts; a fact cannot be
    /// counted in two groups or silently reinterpreted under the same identity.
    pub fact_sha256: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundBasis {
    TotalLiability,
    RemainingLiability,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundFact {
    pub evidence: EvidenceBinding,
    pub basis: BoundBasis,
    pub upper_nano_usd: Total,
    /// Half-open validity interval. Expiry blocks new reservations/starts but
    /// does not end resource billing or release any existing margin.
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsupportedReason {
    MissingBoundEvidence,
    UnknownProducer,
    UnboundedContinuingExposure,
    ConflictingEvidence,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Disposition {
    Bound {
        fact: BoundFact,
    },
    Unsupported {
        evidence: EvidenceBinding,
        reason: UnsupportedReason,
    },
}
impl Disposition {
    fn evidence(&self) -> &EvidenceBinding {
        match self {
            Self::Bound { fact } => &fact.evidence,
            Self::Unsupported { evidence, .. } => evidence,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureGroup {
    pub group_id: String,
    /// Explicit whole-execution partition, including executions never claimed.
    pub execution_ids: Vec<String>,
    pub members: Vec<AttemptRef>,
    pub disposition: Disposition,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupState {
    group: ExposureGroup,
    margin_nano_usd: Total,
}
/// Serializable retained arithmetic, not a proof. `calculate` validates every
/// supplied prior field, and the authoritative caller must authenticate that
/// it is the latest committed state (including its high-water history).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarginState {
    schema_version: u32,
    source: SourceInventory,
    groups: Vec<GroupState>,
}
impl MarginState {
    pub fn source(&self) -> &SourceInventory {
        &self.source
    }
    pub fn supplemental_nano_usd(&self) -> Result<Total, AccountingError> {
        nonnegative_sum(self.groups.iter().map(|g| g.margin_nano_usd))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GroupReport {
    pub group_id: String,
    pub execution_ids: Vec<String>,
    pub members: Vec<AttemptRef>,
    pub original_settled_debit_nano_usd: Total,
    pub original_effective_hold_nano_usd: Total,
    /// None means unsupported, never a zero liability assertion.
    pub required_supplement_nano_usd: Option<Total>,
    pub previous_margin_nano_usd: Total,
    pub retained_margin_nano_usd: Total,
    pub disposition: Disposition,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExposureReport {
    profile: &'static str,
    source: SourceBinding,
    original_settled_debit_nano_usd: Total,
    original_effective_hold_nano_usd: Total,
    previous_supplement_nano_usd: Total,
    retained_supplement_nano_usd: Total,
    margin_increase_nano_usd: Total,
    groups: Vec<GroupReport>,
    state: MarginState,
}
impl ExposureReport {
    pub fn state(&self) -> &MarginState {
        &self.state
    }
    pub fn source(&self) -> &SourceBinding {
        &self.source
    }
    pub fn groups(&self) -> &[GroupReport] {
        &self.groups
    }
    pub fn original_settled_debit_nano_usd(&self) -> Total {
        self.original_settled_debit_nano_usd
    }
    pub fn original_effective_hold_nano_usd(&self) -> Total {
        self.original_effective_hold_nano_usd
    }
    pub fn previous_supplement_nano_usd(&self) -> Total {
        self.previous_supplement_nano_usd
    }
    pub fn retained_supplement_nano_usd(&self) -> Total {
        self.retained_supplement_nano_usd
    }
    pub fn margin_increase_nano_usd(&self) -> Total {
        self.margin_increase_nano_usd
    }

    /// Required accounting freshness only. `now` must come from the qualified
    /// caller clock, not a claimant's request. No observation/collection gate.
    pub fn check_bound_window(&self, now_unix_seconds: u64) -> Result<(), AccountingError> {
        for group in &self.groups {
            let Disposition::Bound { fact } = &group.disposition else {
                return Err(AccountingError::Conflict(
                    "inherited exposure remains unsupported",
                ));
            };
            if !(fact.valid_from_unix_seconds..fact.valid_until_unix_seconds)
                .contains(&now_unix_seconds)
            {
                return Err(AccountingError::Conflict(
                    "inherited exposure bound is not currently valid",
                ));
            }
        }
        Ok(())
    }

    /// Add only the high-water delta to the existing index. The caller must
    /// atomically compare the latest margin state and budget version; `current`
    /// must already include the previous margin exactly once. This helper does
    /// not create an execution, alter original D/H, debit, or release a hold.
    pub fn apply_margin_increment(
        &self,
        current: &IndexedBudget,
    ) -> Result<IndexedBudget, AccountingError> {
        validate_indexed(current)?;
        let required_old_hold = checked_add(
            self.original_effective_hold_nano_usd.get(),
            self.previous_supplement_nano_usd.get(),
        )?;
        if current.reserved_nano_usd.get() < required_old_hold
            || current.spent_nano_usd < self.original_settled_debit_nano_usd
        {
            return Err(AccountingError::Conflict(
                "indexed budget omits retained source obligations or margin",
            ));
        }
        let next = IndexedBudget {
            nominal_reservation_nano_usd: current.nominal_reservation_nano_usd,
            reserved_nano_usd: Total(checked_add(
                current.reserved_nano_usd.get(),
                self.margin_increase_nano_usd.get(),
            )?),
            spent_nano_usd: current.spent_nano_usd,
        };
        validate_indexed(&next)?;
        Ok(next)
    }

    /// Necessary current-window/funds check, never dispatch authorization. For
    /// a claim/start whose native hold is already indexed, pass Money::ZERO.
    pub fn check_new_reservation(
        &self,
        authority: &Authority,
        current: &IndexedBudget,
        requested: Money,
        now_unix_seconds: u64,
    ) -> Result<(), AccountingError> {
        self.check_bound_window(now_unix_seconds)?;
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
        return Err(invalid("invalid inherited evidence digest"));
    }
    Ok(())
}
fn source_id(value: &str) -> Result<(), AccountingError> {
    if value.is_empty() || value.len() > 256 || value.contains('\0') {
        return Err(invalid("invalid original identity"));
    }
    Ok(())
}
fn checked_add(a: i128, b: i128) -> Result<i128, AccountingError> {
    a.checked_add(b).ok_or(AccountingError::Overflow)
}
fn nonnegative(value: Total) -> Result<(), AccountingError> {
    if value.get() < 0 {
        return Err(invalid("negative inherited amount"));
    }
    Ok(())
}
fn nonnegative_sum(mut values: impl Iterator<Item = Total>) -> Result<Total, AccountingError> {
    values
        .try_fold(0i128, |total, value| {
            nonnegative(value)?;
            checked_add(total, value.get())
        })
        .map(Total)
}
fn normalized_source(source: &SourceInventory) -> Result<SourceInventory, AccountingError> {
    if source.schema_version != 1
        || source.binding.source_sequence == 0
        || source.executions.len() > MAX_EXECUTIONS
    {
        return Err(invalid("unsupported inherited source inventory"));
    }
    for value in [
        &source.binding.source_authority_sha256,
        &source.binding.snapshot_sha256,
        &source.binding.source_head_sha256,
        &source.binding.inventory_sha256,
    ] {
        digest(value)?;
    }
    let mut result = source.clone();
    result
        .executions
        .sort_by(|a, b| a.execution_id.cmp(&b.execution_id));
    let mut executions = BTreeSet::new();
    let mut attempts = BTreeSet::new();
    for execution in &mut result.executions {
        source_id(&execution.execution_id)?;
        digest(&execution.facts_sha256)?;
        nonnegative(execution.original_settled_debit_nano_usd)?;
        nonnegative(execution.original_effective_hold_nano_usd)?;
        if !executions.insert(execution.execution_id.clone())
            || execution.attempts.len() > MAX_ATTEMPTS_PER_EXECUTION
        {
            return Err(invalid(
                "duplicate execution or incomplete original attempts",
            ));
        }
        execution
            .attempts
            .sort_by(|a, b| a.attempt_id.cmp(&b.attempt_id));
        for attempt in &execution.attempts {
            source_id(&attempt.attempt_id)?;
            digest(&attempt.facts_sha256)?;
            if !attempts.insert(attempt.attempt_id.clone()) || attempts.len() > MAX_ATTEMPTS {
                return Err(invalid("duplicate or excessive original attempts"));
            }
        }
    }
    nonnegative_sum(
        result
            .executions
            .iter()
            .map(|e| e.original_settled_debit_nano_usd),
    )?;
    nonnegative_sum(
        result
            .executions
            .iter()
            .map(|e| e.original_effective_hold_nano_usd),
    )?;
    Ok(result)
}
fn validate_disposition(value: &Disposition) -> Result<(), AccountingError> {
    let e = value.evidence();
    super::validate_id(&e.profile)?;
    for d in [
        &e.classifier_release_sha256,
        &e.evidence_sha256,
        &e.fact_sha256,
    ] {
        digest(d)?;
    }
    if let Disposition::Bound { fact } = value {
        nonnegative(fact.upper_nano_usd)?;
        if fact.valid_from_unix_seconds >= fact.valid_until_unix_seconds {
            return Err(invalid("empty inherited bound interval"));
        }
    }
    Ok(())
}
fn normalized_groups(
    source: &SourceInventory,
    groups: &[ExposureGroup],
) -> Result<Vec<ExposureGroup>, AccountingError> {
    if groups.len() > MAX_EXECUTIONS {
        return Err(invalid("too many inherited exposure groups"));
    }
    let expected: BTreeSet<_> = source
        .executions
        .iter()
        .flat_map(|e| {
            e.attempts.iter().map(|a| AttemptRef {
                execution_id: e.execution_id.clone(),
                attempt_id: a.attempt_id.clone(),
            })
        })
        .collect();
    let mut result = groups.to_vec();
    result.sort_by(|a, b| a.group_id.cmp(&b.group_id));
    let mut seen = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut facts = BTreeSet::new();
    let expected_executions: BTreeSet<_> = source
        .executions
        .iter()
        .map(|e| e.execution_id.clone())
        .collect();
    let mut seen_executions = BTreeSet::new();
    for group in &mut result {
        super::validate_id(&group.group_id)?;
        validate_disposition(&group.disposition)?;
        if group.execution_ids.is_empty()
            || group.execution_ids.len() > MAX_EXECUTIONS
            || group.members.len() > MAX_ATTEMPTS
            || !ids.insert(group.group_id.clone())
            || !facts.insert(group.disposition.evidence().fact_sha256.clone())
        {
            return Err(invalid(
                "empty, duplicated or overlapping exposure group fact",
            ));
        }
        group.execution_ids.sort();
        let mut selected = BTreeSet::new();
        for id in &group.execution_ids {
            if !expected_executions.contains(id)
                || !selected.insert(id.clone())
                || !seen_executions.insert(id.clone())
            {
                return Err(invalid("unknown or multiply grouped original execution"));
            }
        }
        group.members.sort();
        for member in &group.members {
            if !selected.contains(&member.execution_id)
                || !expected.contains(member)
                || !seen.insert(member.clone())
            {
                return Err(invalid("unknown or multiply grouped original attempt"));
            }
        }
    }
    if seen != expected || seen_executions != expected_executions {
        return Err(invalid(
            "exposure groups omit original executions or attempts",
        ));
    }
    Ok(result)
}
fn credits(
    source: &SourceInventory,
    group: &ExposureGroup,
) -> Result<(Total, Total), AccountingError> {
    let ids: BTreeSet<_> = group.execution_ids.iter().map(String::as_str).collect();
    let entries: Vec<_> = source
        .executions
        .iter()
        .filter(|e| ids.contains(e.execution_id.as_str()))
        .collect();
    Ok((
        nonnegative_sum(entries.iter().map(|e| e.original_settled_debit_nano_usd))?,
        nonnegative_sum(entries.iter().map(|e| e.original_effective_hold_nano_usd))?,
    ))
}
fn required(
    disposition: &Disposition,
    debit: Total,
    hold: Total,
) -> Result<Option<Total>, AccountingError> {
    let Disposition::Bound { fact } = disposition else {
        return Ok(None);
    };
    if fact.basis == BoundBasis::TotalLiability && fact.upper_nano_usd < debit {
        return Err(AccountingError::Conflict(
            "total liability bound is below original settled debit",
        ));
    }
    let covered = match fact.basis {
        BoundBasis::TotalLiability => checked_add(debit.get(), hold.get())?,
        BoundBasis::RemainingLiability => hold.get(),
    };
    // Nonnegative values avoid subtracting across i128's signed boundary.
    Ok(Some(Total(if fact.upper_nano_usd.get() > covered {
        fact.upper_nano_usd.get() - covered
    } else {
        0
    })))
}

/// Derive margins from complete qualified-by-the-caller facts. The source and
/// group membership are fixed for the first profile. Higher bounds raise the
/// margin; lower, unsupported or expired replacements never release it.
pub fn calculate(
    source: &SourceInventory,
    groups: &[ExposureGroup],
    previous: Option<&MarginState>,
) -> Result<ExposureReport, AccountingError> {
    let source = normalized_source(source)?;
    let groups = normalized_groups(&source, groups)?;
    let mut old = BTreeMap::new();
    if let Some(previous) = previous {
        if previous.schema_version != 2 || normalized_source(&previous.source)? != source {
            return Err(AccountingError::Conflict(
                "original source facts changed; explicit mapping refresh required",
            ));
        }
        let prior_groups: Vec<_> = previous.groups.iter().map(|g| g.group.clone()).collect();
        let prior_groups = normalized_groups(&source, &prior_groups)?;
        if prior_groups.len() != groups.len() {
            return Err(AccountingError::Conflict(
                "inherited exposure grouping changed",
            ));
        }
        for prior in &previous.groups {
            nonnegative(prior.margin_nano_usd)?;
            let (d, h) = credits(&source, &prior.group)?;
            if required(&prior.group.disposition, d, h)?
                .is_some_and(|needed| needed > prior.margin_nano_usd)
            {
                return Err(invalid("retained margin is below its original bound"));
            }
            old.insert(prior.group.group_id.clone(), prior);
        }
        for (prior, next) in prior_groups.iter().zip(&groups) {
            if prior.group_id != next.group_id
                || prior.execution_ids != next.execution_ids
                || prior.members != next.members
            {
                return Err(AccountingError::Conflict(
                    "inherited exposure membership changed",
                ));
            }
            if prior.disposition.evidence().fact_sha256 == next.disposition.evidence().fact_sha256
                && prior.disposition != next.disposition
            {
                return Err(AccountingError::Conflict(
                    "same bound fact has changed content",
                ));
            }
        }
        let prior_facts: BTreeMap<_, _> = prior_groups
            .iter()
            .map(|g| (g.disposition.evidence().fact_sha256.as_str(), g))
            .collect();
        for next in &groups {
            if let Some(prior) = prior_facts.get(next.disposition.evidence().fact_sha256.as_str()) {
                if prior.group_id != next.group_id || prior.disposition != next.disposition {
                    return Err(AccountingError::Conflict(
                        "retained fact identity cannot be reassigned or reinterpreted",
                    ));
                }
            }
        }
    }
    let mut reports = Vec::new();
    let mut states = Vec::new();
    for group in groups {
        let (debit, hold) = credits(&source, &group)?;
        let required_supplement = required(&group.disposition, debit, hold)?;
        let previous_margin = old
            .get(&group.group_id)
            .map_or(Total(0), |g| g.margin_nano_usd);
        let retained_margin = previous_margin.max(required_supplement.unwrap_or(Total(0)));
        reports.push(GroupReport {
            group_id: group.group_id.clone(),
            execution_ids: group.execution_ids.clone(),
            members: group.members.clone(),
            original_settled_debit_nano_usd: debit,
            original_effective_hold_nano_usd: hold,
            required_supplement_nano_usd: required_supplement,
            previous_margin_nano_usd: previous_margin,
            retained_margin_nano_usd: retained_margin,
            disposition: group.disposition.clone(),
        });
        states.push(GroupState {
            group,
            margin_nano_usd: retained_margin,
        });
    }
    let previous_margin = nonnegative_sum(reports.iter().map(|g| g.previous_margin_nano_usd))?;
    let next_margin = nonnegative_sum(reports.iter().map(|g| g.retained_margin_nano_usd))?;
    Ok(ExposureReport {
        profile: PROFILE,
        source: source.binding.clone(),
        original_settled_debit_nano_usd: nonnegative_sum(
            source
                .executions
                .iter()
                .map(|e| e.original_settled_debit_nano_usd),
        )?,
        original_effective_hold_nano_usd: nonnegative_sum(
            source
                .executions
                .iter()
                .map(|e| e.original_effective_hold_nano_usd),
        )?,
        previous_supplement_nano_usd: previous_margin,
        retained_supplement_nano_usd: next_margin,
        margin_increase_nano_usd: Total(next_margin.get() - previous_margin.get()),
        groups: reports,
        state: MarginState {
            schema_version: 2,
            source,
            groups: states,
        },
    })
}
