//! Independent property-style tests for `lab-accounting`.
//!
//! Written by the reviewer for the independent review (pilot, frozen copy 1).
//! Uses only the crate's public interface, `std`, and `serde_json`, which is
//! already a dev-dependency of the crate. No new package is needed.
//!
//! Deterministic: every case comes from a fixed-seed SplitMix64 generator. A
//! failing check prints the seed and the step, so the case can be replayed.
//!
//! Each test is named after the promise it checks. The promise numbers (A1 to
//! A14) are those of independent-review/scope/context-brief.md, section 5.

use lab_accounting::legacy_exposure as legacy;
use lab_accounting::operating_window as window;
use lab_accounting::{
    budget_totals, execution_contribution, execution_totals, indexed_budget_totals,
    new_first_execution, project_current_claim, project_current_start_consumed,
    project_first_claim, project_first_start_consumed, project_local_collection,
    project_provider_collection, project_recovery, project_remote_collection, project_settlement,
    replace_contribution, AccountingError, AttemptLedger, Authority, BudgetTotals, ExecutionLedger,
    IndexedBudget, Money, Status, Total, MAX_MONEY,
};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------- generator

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
    fn small(&mut self) -> i64 {
        self.below(400) as i64
    }
    /// Amounts with the range limits mixed in.
    fn amount(&mut self) -> i64 {
        match self.below(12) {
            0 => 0,
            1 => 1,
            2 => MAX_MONEY,
            3 => MAX_MONEY - 1,
            _ => self.small(),
        }
    }
}

fn money(value: i64) -> Money {
    Money::new(value).expect("test amount is in range")
}
fn total(value: i128) -> Total {
    Total::try_from(value.to_string()).expect("canonical decimal")
}
fn wide(value: Money) -> i128 {
    i128::from(value.get())
}

const ALL_STATUS: [Status; 8] = [
    Status::Queued,
    Status::Dispatching,
    Status::Running,
    Status::Uncertain,
    Status::Completed,
    Status::Failed,
    Status::Refused,
    Status::CancelledUnsent,
];

// ------------------------------------------------- a small lab that commits

/// What a correct writer does: one execution changes, and the index moves by
/// that execution's before/after contribution.
struct Lab {
    authority: Authority,
    executions: Vec<ExecutionLedger>,
    index: IndexedBudget,
    next_id: u64,
}

impl Lab {
    fn new(rng: &mut Rng) -> Self {
        let ceiling = 2_000 + rng.below(3_000) as i64;
        let released = rng.below(ceiling as u64 + 1) as i64;
        Self {
            authority: Authority::new(money(ceiling), money(released)).expect("authority"),
            executions: Vec::new(),
            index: IndexedBudget::empty(),
            next_id: 0,
        }
    }
    fn budget(&self) -> BudgetTotals {
        indexed_budget_totals(&self.authority, &self.index).expect("indexed totals")
    }
    fn fresh(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}-{}", self.next_id)
    }
    fn commit(&mut self, at: Option<usize>, next: ExecutionLedger, ctx: &str) {
        let old = at.map(|i| execution_contribution(&self.executions[i]).expect("old contribution"));
        let new = execution_contribution(&next).expect("new contribution");
        self.index = replace_contribution(&self.index, old.as_ref(), Some(&new))
            .unwrap_or_else(|e| panic!("A11 the index refused an exact delta ({e}): {ctx}"));
        match at {
            Some(i) => self.executions[i] = next,
            None => self.executions.push(next),
        }
    }
}

const OPS: usize = 12;
const OP_NAMES: [&str; OPS] = [
    "admit",
    "claim",
    "first-claim",
    "start",
    "first-start",
    "cost",
    "local-collect",
    "provider-collect",
    "remote-collect",
    "conflicting-fact",
    "settle",
    "recover",
];

fn settle_amount(e: &ExecutionLedger, rng: &mut Rng) -> Money {
    let known: i128 = e.attempts().iter().map(|a| a.known_cost().map_or(0, wide)).sum();
    let base = match rng.below(4) {
        0 => known,
        1 => wide(e.settled_spend()),
        2 => known + i128::from(rng.small()),
        _ => i128::from(rng.small()),
    };
    money(base.clamp(0, i128::from(MAX_MONEY)) as i64)
}

/// The operation a normal flow would take next from this state.
fn natural(e: &ExecutionLedger, rng: &mut Rng) -> u64 {
    let last = e.attempts().last().expect("an execution has an attempt");
    match e.status() {
        Status::Queued => 1,
        Status::Dispatching => 3,
        Status::Uncertain => 6 + rng.below(3),
        Status::Failed | Status::Refused if last.settled() => 11,
        _ => 10,
    }
}

/// A2, A7, A8: facts that no operation may reverse.
fn check_monotone(old: &ExecutionLedger, next: &ExecutionLedger, ctx: &str) {
    assert!(
        next.settled_spend() >= old.settled_spend(),
        "A8 the settled debit went down: {ctx}"
    );
    assert_eq!(
        old.original_reservation(),
        next.original_reservation(),
        "the original reservation changed: {ctx}"
    );
    assert_eq!(
        old.accepted_result_id(),
        next.accepted_result_id(),
        "A7 the accepted result changed: {ctx}"
    );
    for a in old.attempts() {
        let b = next
            .attempts()
            .iter()
            .find(|b| b.id() == a.id())
            .unwrap_or_else(|| panic!("attempt {} vanished: {ctx}", a.id()));
        if let Some(cost) = a.known_cost() {
            assert!(
                b.known_cost().is_some_and(|c| c >= cost),
                "A2 a known cost went down or became unknown: {ctx}"
            );
        }
        assert_eq!(a.reservation(), b.reservation(), "an attempt reservation changed: {ctx}");
        assert!(!a.settled() || b.settled(), "a settled attempt became unsettled: {ctx}");
    }
}

/// One random operation. Returns the operation kind, whether it was accepted,
/// and a description for the failure message.
fn step(lab: &mut Lab, rng: &mut Rng, ctx: &str) -> (usize, bool, String) {
    if lab.executions.is_empty() || rng.one_in(6) {
        let reservation = money(rng.small());
        if lab.budget().check_reservation(reservation).is_err() {
            return (0, false, format!("admit {} refused", reservation.get()));
        }
        let (e, a) = (lab.fresh("e"), lab.fresh("a"));
        let next = new_first_execution(e, a, reservation).expect("first execution");
        lab.commit(None, next, ctx);
        return (0, true, format!("admit {}", reservation.get()));
    }
    let i = rng.below(lab.executions.len() as u64) as usize;
    let old = lab.executions[i].clone();
    let last = old.attempts().last().expect("attempt").id().to_string();
    let any = old.attempts()[rng.below(old.attempts().len() as u64) as usize]
        .id()
        .to_string();
    let conflict = rng.one_in(6);
    let op = if rng.one_in(2) {
        natural(&old, rng)
    } else {
        1 + rng.below(OPS as u64 - 1)
    };
    let (detail, result): (String, Result<ExecutionLedger, AccountingError>) = match op {
        1 => (String::new(), project_current_claim(&old, &last)),
        2 => (String::new(), project_first_claim(&old)),
        3 => (String::new(), project_current_start_consumed(&old, &last)),
        4 => (String::new(), project_first_start_consumed(&old)),
        5 => {
            let cost = money(if rng.one_in(40) { rng.amount() } else { rng.small() });
            // One time in ten the observation names an attempt that does not exist.
            let target = if rng.one_in(10) { "no-such-attempt".to_string() } else { any };
            (
                format!("{} on {target}", cost.get()),
                old.with_cost_observation(&target, cost),
            )
        }
        6 => {
            let outcome = [Status::Completed, Status::Failed, Status::Refused][rng.below(3) as usize];
            (
                format!("{outcome:?} conflict={conflict}"),
                project_local_collection(&old, &last, outcome, conflict),
            )
        }
        7 => {
            let outcome =
                [Status::Completed, Status::Refused, Status::Uncertain][rng.below(3) as usize];
            (
                format!("{outcome:?} conflict={conflict}"),
                project_provider_collection(&old, &last, outcome, conflict),
            )
        }
        8 => {
            let outcome = [
                Status::Completed,
                Status::Refused,
                Status::Uncertain,
                Status::Failed,
            ][rng.below(4) as usize];
            (
                format!("{outcome:?} conflict={conflict}"),
                project_remote_collection(&old, &last, outcome, conflict),
            )
        }
        9 => (String::new(), Ok(old.with_conflicting_fact())),
        10 => {
            let cumulative = settle_amount(&old, rng);
            (
                format!("{}", cumulative.get()),
                project_settlement(&old, cumulative),
            )
        }
        _ => {
            let id = lab.fresh("a");
            let extra = money(rng.small());
            (
                format!("+{}", extra.get()),
                project_recovery(&old, &lab.budget(), id, "reviewer property test", extra),
            )
        }
    };
    let op = op as usize;
    match result {
        Ok(next) => {
            let did = format!("{} {detail} on #{i}: accepted", OP_NAMES[op]);
            check_monotone(&old, &next, &format!("{ctx}: {did}"));
            lab.commit(Some(i), next, ctx);
            (op, true, did)
        }
        Err(e) => (op, false, format!("{} {detail} on #{i}: {e}", OP_NAMES[op])),
    }
}

fn reload(e: &ExecutionLedger, ctx: &str) {
    let json = serde_json::to_string(e).expect("a ledger serializes");
    let back: ExecutionLedger = serde_json::from_str(&json).unwrap_or_else(|err| {
        panic!("a ledger the crate returned cannot be reloaded ({err}): {json}; {ctx}")
    });
    assert_eq!(&back, e, "reloading changed the ledger: {ctx}");
}

/// The promises that must hold in every state.
fn check_state(lab: &Lab, ctx: &str) {
    // A11: the indexed path and the full-ledger path agree.
    let indexed = lab.budget();
    let full = budget_totals(&lab.authority, &lab.executions).expect("full-ledger totals");
    assert_eq!(indexed, full, "A11 indexed totals differ from the full-ledger audit: {ctx}");

    let (mut holds, mut spent) = (0i128, 0i128);
    for e in &lab.executions {
        // A3, A4, A5 from an independent calculation.
        let (mut unsettled, mut settled_known) = (0i128, 0i128);
        for a in e.attempts() {
            let cost = a.known_cost().map_or(0, wide);
            if a.settled() {
                settled_known += cost;
            } else {
                unsettled += wide(a.reservation()).max(cost);
            }
        }
        let late = (settled_known - wide(e.settled_spend())).max(0);
        let hold = execution_totals(e).expect("execution totals").effective_hold_nano_usd.get();
        assert!(hold >= wide(e.nominal_reservation()), "A5 the hold is below the nominal hold: {ctx}");
        assert!(
            hold >= unsettled + late,
            "A3/A4/A5 the hold is below unsettled obligations plus late unpaid cost: {ctx}"
        );
        assert_eq!(
            hold,
            wide(e.nominal_reservation()).max(unsettled + late),
            "the hold is not the documented formula: {ctx}"
        );
        // A14: unresolved or conflicted work keeps its hold and cannot settle.
        let unresolved = e.attempts().iter().any(|a| a.status().is_unresolved());
        if unresolved || e.needs_reconciliation() || !e.status().is_terminal() {
            if unresolved || e.needs_reconciliation() {
                assert!(
                    hold >= wide(e.original_reservation()),
                    "A14 unresolved or conflicted work holds less than its original reservation: {ctx}"
                );
            }
            for cumulative in [Money::ZERO, e.settled_spend(), money(MAX_MONEY)] {
                assert!(
                    project_settlement(e, cumulative).is_err(),
                    "A8/A14 unresolved, conflicted or unfinished work settled: {ctx}"
                );
            }
        }
        holds += hold;
        spent += wide(e.settled_spend());
        // Every state the crate produced must be storable and reloadable.
        reload(e, ctx);
    }

    // A1: available = min(ceiling, released) - settled debit - effective holds.
    let cap = wide(lab.authority.ceiling().min(lab.authority.released()));
    let available = cap - spent - holds;
    assert_eq!(full.available_nano_usd.get(), available, "A1 availability: {ctx}");
    assert_eq!(full.reserved_nano_usd.get(), holds, "A1 reserved total: {ctx}");
    assert_eq!(full.spent_nano_usd.get(), spent, "A1 spent total: {ctx}");

    // A6: negative availability blocks every claim; the boundary is exact.
    if available < 0 {
        assert_eq!(
            full.check_existing_claim(),
            Err(AccountingError::BudgetExceeded),
            "A6 a claim passed with negative availability: {ctx}"
        );
        assert!(full.check_reservation(Money::ZERO).is_err(), "A6: {ctx}");
    } else if available <= i128::from(MAX_MONEY) {
        assert!(
            full.check_reservation(money(available as i64)).is_ok(),
            "A1 a reservation equal to the available amount was refused: {ctx}"
        );
        if available < i128::from(MAX_MONEY) {
            assert_eq!(
                full.check_reservation(money(available as i64 + 1)),
                Err(AccountingError::BudgetExceeded),
                "A1 a reservation one nano-dollar above the available amount passed: {ctx}"
            );
        }
    }
}

// ------------------------------------------------------------------- tests

#[test]
fn random_command_sequences_keep_the_money_promises() {
    const SEQUENCES: u64 = 3_000;
    const STEPS: u64 = 60;
    let mut accepted = [0u64; OPS];
    let mut refused = [0u64; OPS];
    let mut negative_states = 0u64;
    for seed in 0..SEQUENCES {
        let mut rng = Rng::new(0x1AB0_ACC0_0000 + seed);
        let mut lab = Lab::new(&mut rng);
        for n in 0..STEPS {
            let ctx = format!("seed {seed} step {n}");
            let (op, ok, did) = step(&mut lab, &mut rng, &ctx);
            if ok {
                accepted[op] += 1;
            } else {
                refused[op] += 1;
            }
            check_state(&lab, &format!("{ctx}: {did}"));
            if lab.budget().available_nano_usd.get() < 0 {
                negative_states += 1;
            }
        }
    }
    // The run must not pass on an empty result: every operation must have been
    // accepted and refused many times, and overruns must have occurred.
    for op in 0..OPS {
        println!("{:<17} accepted {:>7} refused {:>7}", OP_NAMES[op], accepted[op], refused[op]);
        assert!(accepted[op] >= 200, "operation {} was accepted only {} times", OP_NAMES[op], accepted[op]);
        if op != 9 {
            assert!(refused[op] >= 200, "operation {} was refused only {} times", OP_NAMES[op], refused[op]);
        }
    }
    println!("states with negative availability: {negative_states}");
    assert!(negative_states >= 1_000, "too few overrun states: {negative_states}");
}

fn arbitrary_ledger(rng: &mut Rng, tag: u64) -> Option<ExecutionLedger> {
    let mut attempts = Vec::new();
    for a in 0..1 + rng.below(3) {
        let status = ALL_STATUS[rng.below(8) as usize];
        let cost = if rng.one_in(3) { None } else { Some(money(rng.amount())) };
        attempts.push(
            AttemptLedger::new(format!("a-{tag}-{a}"), money(rng.amount()), status, rng.one_in(3), cost)
                .ok()?,
        );
    }
    ExecutionLedger::new(
        format!("e-{tag}"),
        money(rng.amount()),
        money(rng.amount()),
        money(rng.amount()),
        ALL_STATUS[rng.below(8) as usize],
        attempts,
        rng.one_in(4),
        if rng.one_in(4) { Some("result-1".into()) } else { None },
    )
    .ok()
}

/// Fails closed: for any ledger the constructor accepts, every operation
/// returns a value or an error. A panic fails this test. Accepted settlements
/// and recoveries keep their rules whatever the starting state.
#[test]
fn any_valid_ledger_gets_an_answer_and_settlement_and_recovery_keep_their_rules() {
    let mut rng = Rng::new(0xFA11_C105_ED00);
    let (mut made, mut settled, mut recovered) = (0u64, 0u64, 0u64);
    for tag in 0..60_000u64 {
        let Some(e) = arbitrary_ledger(&mut rng, tag) else {
            continue;
        };
        made += 1;
        let ctx = format!("ledger {tag}: {}", serde_json::to_string(&e).unwrap());
        let totals = execution_totals(&e).expect("totals of a valid ledger");
        let hold = totals.effective_hold_nano_usd.get();
        let last = e.attempts().last().unwrap().id().to_string();
        let authority = Authority::new(money(MAX_MONEY), money(MAX_MONEY)).unwrap();
        let budget = budget_totals(&authority, std::slice::from_ref(&e)).expect("budget of one ledger");

        // Settlement: only finished, unconflicted work; never below known cost or prior debit.
        let cumulative = settle_amount(&e, &mut rng);
        if let Ok(next) = project_settlement(&e, cumulative) {
            settled += 1;
            check_monotone(&e, &next, &ctx);
            assert!(e.status().is_terminal() && !e.needs_reconciliation(), "A8 settled unfinished or conflicted work: {ctx}");
            assert!(e.attempts().iter().all(|a| a.status().is_terminal()), "A8/A14 settled an unresolved attempt: {ctx}");
            assert!(wide(cumulative) >= totals.known_cost_nano_usd.get(), "A8 settlement discarded known cost: {ctx}");
            assert!(wide(cumulative) - wide(e.settled_spend()) <= hold, "settlement exceeded the held amount: {ctx}");
            assert_eq!(next.settled_spend(), cumulative, "settled debit: {ctx}");
            assert_eq!(execution_totals(&next).unwrap().effective_hold_nano_usd.get(), 0, "a settled execution still holds money: {ctx}");
        }

        // Recovery: only after a plain failure; adds at least the original reservation to the hold.
        let extra = money(rng.small());
        if let Ok(next) = project_recovery(&e, &budget, format!("new-{tag}"), "reviewer property test", extra) {
            recovered += 1;
            check_monotone(&e, &next, &ctx);
            assert!(matches!(e.status(), Status::Failed | Status::Refused | Status::CancelledUnsent), "recovery of work that did not fail: {ctx}");
            assert!(!e.needs_reconciliation() && e.attempts().iter().all(|a| a.status().is_terminal()), "recovery with an unresolved attempt or conflict: {ctx}");
            let added = wide(extra.max(e.original_reservation()));
            assert!(budget.available_nano_usd.get() >= added, "A1 recovery without available funds: {ctx}");
            assert_eq!(execution_totals(&next).unwrap().effective_hold_nano_usd.get(), hold + added, "recovery hold: {ctx}");
            assert_eq!(next.attempts().len(), e.attempts().len() + 1, "recovery attempt count: {ctx}");
        }

        // Everything else must answer without a panic and keep the one-way facts.
        let observed = e.with_cost_observation(&last, money(rng.amount())).expect("cost on a known attempt");
        check_monotone(&e, &observed, &ctx);
        assert!(e.with_cost_observation("no-such-attempt", Money::ZERO).is_err(), "cost on an unknown attempt: {ctx}");
        check_monotone(&e, &e.with_conflicting_fact(), &ctx);
        let outcome = ALL_STATUS[rng.below(8) as usize];
        let conflict = rng.one_in(2);
        for next in [
            project_first_claim(&e),
            project_first_start_consumed(&e),
            project_current_claim(&e, &last),
            project_current_start_consumed(&e, &last),
            project_local_collection(&e, &last, outcome, conflict),
            project_provider_collection(&e, &last, outcome, conflict),
            project_remote_collection(&e, &last, outcome, conflict),
        ]
        .into_iter()
        .flatten()
        {
            check_monotone(&e, &next, &ctx);
            // A14: a consumed start, an uncertain outcome or a conflict keeps the hold.
            if next.attempts().iter().any(|a| a.status().is_unresolved()) {
                let after = execution_totals(&next).unwrap().effective_hold_nano_usd.get();
                assert!(after >= hold, "A14 a transition to unresolved work lowered the hold: {ctx}");
            }
        }
    }
    println!("valid ledgers {made}, accepted settlements {settled}, accepted recoveries {recovered}");
    assert!(made >= 20_000 && settled >= 200 && recovered >= 200, "too few cases: {made} {settled} {recovered}");
}

// ------------------------------------------------------ inherited exposure

fn hash(n: u64) -> String {
    format!("{n:064x}")
}

fn random_source(rng: &mut Rng) -> legacy::SourceInventory {
    let mut executions = Vec::new();
    for e in 0..1 + rng.below(5) {
        let mut attempts = Vec::new();
        for a in 0..rng.below(4) {
            attempts.push(legacy::AttemptFact {
                attempt_id: format!("attempt-{e}-{a}"),
                facts_sha256: hash(2_000 + e * 10 + a),
            });
        }
        executions.push(legacy::ExecutionFact {
            execution_id: format!("execution-{e}"),
            facts_sha256: hash(1_000 + e),
            attempts,
            original_settled_debit_nano_usd: total(i128::from(rng.small())),
            original_effective_hold_nano_usd: total(i128::from(rng.small())),
        });
    }
    legacy::SourceInventory {
        schema_version: 1,
        binding: legacy::SourceBinding {
            source_authority_sha256: hash(1),
            snapshot_sha256: hash(2),
            source_head_sha256: hash(3),
            source_sequence: 1 + rng.below(100),
            inventory_sha256: hash(4),
        },
        executions,
    }
}

fn evidence(fact: u64) -> legacy::EvidenceBinding {
    legacy::EvidenceBinding {
        profile: legacy::PROFILE.to_string(),
        classifier_release_sha256: hash(10),
        evidence_sha256: hash(11),
        fact_sha256: hash(fact),
    }
}

fn all_members(source: &legacy::SourceInventory, picked: &[usize]) -> Vec<legacy::AttemptRef> {
    let mut members = Vec::new();
    for &i in picked {
        let e = &source.executions[i];
        for a in &e.attempts {
            members.push(legacy::AttemptRef {
                execution_id: e.execution_id.clone(),
                attempt_id: a.attempt_id.clone(),
            });
        }
    }
    members
}

#[test]
fn a12_inherited_margin_is_a_high_water_mark() {
    let (mut rounds, mut raised, mut kept_above_need, mut unsupported) = (0u64, 0u64, 0u64, 0u64);
    for seed in 0..1_500u64 {
        let mut rng = Rng::new(0x1E6A_C700_0000 + seed);
        let source = random_source(&mut rng);
        // A fixed partition of whole executions into groups.
        let mut parts: Vec<Vec<usize>> = Vec::new();
        for i in 0..source.executions.len() {
            if parts.is_empty() || rng.one_in(2) {
                parts.push(vec![i]);
            } else {
                let g = rng.below(parts.len() as u64) as usize;
                parts[g].push(i);
            }
        }
        let mut fact = seed * 1_000;
        let mut previous: Option<legacy::MarginState> = None;
        let mut retained: BTreeMap<String, i128> = BTreeMap::new();
        for round in 0..6 {
            let ctx = format!("seed {seed} round {round}");
            let mut groups = Vec::new();
            for (g, picked) in parts.iter().enumerate() {
                let debit: i128 = picked
                    .iter()
                    .map(|&i| source.executions[i].original_settled_debit_nano_usd.get())
                    .sum();
                fact += 1;
                let disposition = if rng.one_in(4) {
                    legacy::Disposition::Unsupported {
                        evidence: evidence(fact),
                        reason: legacy::UnsupportedReason::MissingBoundEvidence,
                    }
                } else {
                    let basis = if rng.one_in(2) {
                        legacy::BoundBasis::TotalLiability
                    } else {
                        legacy::BoundBasis::RemainingLiability
                    };
                    // A total bound below the settled debit is contradictory and is
                    // refused by design; generated bounds stay lawful.
                    let floor = if basis == legacy::BoundBasis::TotalLiability { debit } else { 0 };
                    let from = rng.below(1_000);
                    legacy::Disposition::Bound {
                        fact: legacy::BoundFact {
                            evidence: evidence(fact),
                            basis,
                            upper_nano_usd: total(floor + i128::from(rng.below(1_500))),
                            valid_from_unix_seconds: from,
                            valid_until_unix_seconds: from + 1 + rng.below(1_000),
                        },
                    }
                };
                groups.push(legacy::ExposureGroup {
                    group_id: format!("group-{g}"),
                    execution_ids: picked.iter().map(|&i| source.executions[i].execution_id.clone()).collect(),
                    members: all_members(&source, picked),
                    disposition,
                });
            }
            let report = legacy::calculate(&source, &groups, previous.as_ref())
                .unwrap_or_else(|e| panic!("a lawful mapping was refused ({e}): {ctx}"));
            let (mut sum_before, mut sum_after) = (0i128, 0i128);
            for g in report.groups() {
                rounds += 1;
                let before = retained.get(&g.group_id).copied().unwrap_or(0);
                let d = g.original_settled_debit_nano_usd.get();
                let h = g.original_effective_hold_nano_usd.get();
                let needed = match &g.disposition {
                    legacy::Disposition::Bound { fact } => Some(match fact.basis {
                        legacy::BoundBasis::TotalLiability => (fact.upper_nano_usd.get() - d - h).max(0),
                        legacy::BoundBasis::RemainingLiability => (fact.upper_nano_usd.get() - h).max(0),
                    }),
                    legacy::Disposition::Unsupported { .. } => None,
                };
                assert_eq!(
                    g.required_supplement_nano_usd.map(Total::get),
                    needed,
                    "A12 the required margin is not max(0, U-D-H) or max(0, U-H): {ctx}"
                );
                assert_eq!(g.previous_margin_nano_usd.get(), before, "A12 the earlier margin was not carried: {ctx}");
                let after = g.retained_margin_nano_usd.get();
                assert!(after >= before, "A12 a retained margin went down: {ctx}");
                assert_eq!(after, before.max(needed.unwrap_or(0)), "A12 the retained margin is not the high-water mark: {ctx}");
                raised += u64::from(after > before);
                kept_above_need += u64::from(needed.is_some_and(|n| n < after));
                unsupported += u64::from(needed.is_none());
                retained.insert(g.group_id.clone(), after);
                sum_before += before;
                sum_after += after;
            }
            assert_eq!(report.previous_supplement_nano_usd().get(), sum_before, "{ctx}");
            assert_eq!(report.retained_supplement_nano_usd().get(), sum_after, "{ctx}");
            assert_eq!(report.margin_increase_nano_usd().get(), sum_after - sum_before, "{ctx}");
            assert_eq!(report.state().supplemental_nano_usd().expect("sum").get(), sum_after, "{ctx}");

            // The increment adds exactly the increase, and refuses an index
            // that omits the original hold or the earlier margin.
            let h = report.original_effective_hold_nano_usd().get();
            let d = report.original_settled_debit_nano_usd().get();
            let extra = i128::from(rng.below(300));
            let current = IndexedBudget {
                nominal_reservation_nano_usd: total(0),
                reserved_nano_usd: total(h + sum_before + extra),
                spent_nano_usd: total(d),
            };
            let next = report.apply_margin_increment(&current).expect("increment");
            assert_eq!(next.reserved_nano_usd.get(), h + sum_after + extra, "A12 increment: {ctx}");
            assert_eq!(next.spent_nano_usd, current.spent_nano_usd, "{ctx}");
            if h + sum_before > 0 {
                let short = IndexedBudget {
                    nominal_reservation_nano_usd: total(0),
                    reserved_nano_usd: total(h + sum_before - 1),
                    spent_nano_usd: total(d),
                };
                assert!(
                    report.apply_margin_increment(&short).is_err(),
                    "A12 an index that omits one nano-dollar of the retained obligations was accepted: {ctx}"
                );
            }
            // The window gate opens only when every group is bound and current.
            let now = rng.below(2_100);
            let open = groups.iter().all(|g| match &g.disposition {
                legacy::Disposition::Bound { fact } => {
                    fact.valid_from_unix_seconds <= now && now < fact.valid_until_unix_seconds
                }
                legacy::Disposition::Unsupported { .. } => false,
            });
            assert_eq!(report.check_bound_window(now).is_ok(), open, "the bound-window gate: {ctx}");
            previous = Some(report.state().clone());
        }
    }
    println!("group rounds {rounds}, raised {raised}, kept above need {kept_above_need}, unsupported {unsupported}");
    assert!(raised >= 500 && kept_above_need >= 500 && unsupported >= 500, "too few cases");
}

#[test]
fn a12_operating_window_supplement_is_a_high_water_mark() {
    let (mut raised, mut kept) = (0u64, 0u64);
    for seed in 0..1_500u64 {
        let mut rng = Rng::new(0x0FE2_A700_0000 + seed);
        let source = random_source(&mut rng);
        let everything: Vec<usize> = (0..source.executions.len()).collect();
        let membership = window::Membership {
            execution_ids: source.executions.iter().map(|e| e.execution_id.clone()).collect(),
            members: all_members(&source, &everything),
        };
        let d: i128 = source.executions.iter().map(|e| e.original_settled_debit_nano_usd.get()).sum();
        let h: i128 = source.executions.iter().map(|e| e.original_effective_hold_nano_usd.get()).sum();
        let mut previous: Option<window::MarginState> = None;
        let mut retained = 0i128;
        let mut tails: BTreeSet<String> = BTreeSet::new();
        for round in 0..6 {
            let ctx = format!("seed {seed} round {round}");
            let accrued = d + i128::from(rng.below(300));
            let delayed = i128::from(rng.below(300));
            let future = i128::from(rng.below(600));
            let from = 1_000 + rng.below(1_000);
            let until = from + 1 + rng.below(500);
            let (work, response) = (rng.below(100), rng.below(100));
            let mut continuing = Vec::new();
            if rng.one_in(2) {
                let resource = rng.below(4);
                continuing.push(window::ContinuingObligation {
                    creation_execution_id: source.executions[resource as usize % source.executions.len()]
                        .execution_id
                        .clone(),
                    resource_identity_sha256: hash(9_000 + resource),
                });
                tails.insert(hash(9_000 + resource));
            }
            let proposal = window::Proposal {
                membership: membership.clone(),
                amounts: window::Amounts {
                    covered_accrued_nano_usd: total(accrued),
                    delayed_reporting_allowance_nano_usd: total(delayed),
                    future_operating_reserve_nano_usd: total(future),
                },
                window: window::Window {
                    accrued_through_unix_seconds: from - rng.below(10),
                    admission_from_unix_seconds: from,
                    admission_until_unix_seconds: until,
                    maximum_work_duration_seconds: work,
                    response_allowance_seconds: response,
                    usage_through_unix_seconds: until + work + response + rng.below(50),
                },
                continuing_after_usage_through: continuing,
            };
            let report = window::calculate(&source, &proposal, previous.as_ref())
                .unwrap_or_else(|e| panic!("a lawful window was refused ({e}): {ctx}"));
            let needed = (accrued + delayed + future - d - h).max(0);
            assert_eq!(report.required_supplement_nano_usd().get(), needed, "A12 window need: {ctx}");
            let after = report.retained_supplement_nano_usd().get();
            assert!(after >= retained, "A12 the window supplement went down: {ctx}");
            assert_eq!(after, retained.max(needed), "A12 the window supplement is not the high-water mark: {ctx}");
            assert_eq!(report.margin_increase_nano_usd().get(), after - retained, "{ctx}");
            assert_eq!(report.upper_through_window_nano_usd().get(), accrued + delayed + future, "{ctx}");
            assert_eq!(report.latest_work_end_unix_seconds(), until + work, "{ctx}");
            // Admission is a half-open interval.
            assert!(report.check_admission(from).is_ok() && report.check_admission(until - 1).is_ok(), "{ctx}");
            assert!(report.check_admission(until).is_err() && report.check_admission(from - 1).is_err(), "{ctx}");
            // A continuing obligation is never dropped by a later window.
            let kept_tails: BTreeSet<String> = report
                .proposal()
                .continuing_after_usage_through
                .iter()
                .map(|t| t.resource_identity_sha256.clone())
                .collect();
            assert_eq!(kept_tails, tails, "a continuing obligation was dropped on renewal: {ctx}");
            raised += u64::from(after > retained);
            kept += u64::from(needed < after);
            retained = after;
            previous = Some(report.state().clone());
        }
    }
    println!("window rounds raised {raised}, kept above need {kept}");
    assert!(raised >= 500 && kept >= 500, "too few cases");
}

// ------------------------------------------------------- exact decimal text

#[test]
fn a9_a10_totals_are_exact_canonical_decimal_strings_and_amounts_are_validated() {
    let mut rng = Rng::new(0xDEC1_3A10_0000);
    for _ in 0..20_000 {
        let value: i128 = match rng.below(8) {
            0 => i128::MAX,
            1 => i128::MIN,
            2 => 0,
            _ => (((u128::from(rng.next()) << 64) | u128::from(rng.next())) as i128) >> rng.below(127),
        };
        let text = value.to_string();
        let parsed = Total::try_from(text.clone()).expect("a canonical decimal is accepted");
        assert_eq!(parsed.get(), value);
        assert_eq!(String::from(parsed), text);
        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(json, format!("\"{text}\""), "a total is not written as a decimal string");
        assert_eq!(serde_json::from_str::<Total>(&json).unwrap(), parsed);
        for bad in [
            format!("+{text}"),
            format!(" {text}"),
            format!("{text} "),
            format!("0{text}"),
            format!("{text}.0"),
            format!("{text}e0"),
        ] {
            assert!(Total::try_from(bad.clone()).is_err(), "a non-canonical total was accepted: {bad:?}");
        }
    }
    for bad in [
        "",
        "-",
        "-0",
        "+0",
        "1_000",
        "0x10",
        "NaN",
        "1.5",
        "170141183460469231731687303715884105728",
        "-170141183460469231731687303715884105729",
    ] {
        assert!(Total::try_from(bad.to_string()).is_err(), "a bad total was accepted: {bad:?}");
    }
    assert!(serde_json::from_str::<Total>("5").is_err(), "a JSON number was accepted as a total");
    assert!(serde_json::from_str::<Money>("-1").is_err(), "a negative amount was accepted");
    assert!(serde_json::from_str::<Money>("1.0").is_err(), "a JSON float was accepted as an amount");
    assert!(serde_json::from_str::<Money>("\"1\"").is_err(), "a string was accepted as an amount");
    assert!(
        serde_json::from_str::<Money>(&(i128::from(MAX_MONEY) + 1).to_string()).is_err(),
        "an amount above the limit was accepted"
    );
    assert_eq!(serde_json::from_str::<Money>(&MAX_MONEY.to_string()).unwrap().get(), MAX_MONEY);
}
