//! Proof for pilot lead M2 (reviewer's own reading).
//!
//! Claim: `project_current_start_consumed` and `project_first_start_consumed`
//! can return a ledger that the crate's own deserializer refuses. The start
//! sets `needs_reconciliation` and does not restore the nominal hold, while
//! the constructor requires "reconciliation must restore original nominal
//! hold". A writer that stores this result cannot read it back.
//!
//! Expected on frozen copy 1: both tests FAIL on the named check below.
//! Expected after the minimal repair: both tests pass.

use lab_accounting::{
    project_current_start_consumed, project_first_start_consumed, project_local_collection,
    project_provider_collection, project_remote_collection, AttemptLedger, ExecutionLedger, Money,
    Status,
};

fn money(value: i64) -> Money {
    Money::new(value).unwrap()
}

fn reload(ledger: &ExecutionLedger) -> Result<ExecutionLedger, String> {
    let json = serde_json::to_string(ledger).map_err(|e| e.to_string())?;
    serde_json::from_str(&json).map_err(|e| format!("{e}; stored form: {json}"))
}

/// One attempt is dispatching and holds 100. The nominal hold is 40.
/// The constructor accepts this ledger, and it reloads.
fn dispatching_with_low_nominal() -> ExecutionLedger {
    let attempt =
        AttemptLedger::new("attempt-1".into(), money(100), Status::Dispatching, false, None).unwrap();
    let ledger = ExecutionLedger::new(
        "execution-1".into(),
        money(100),
        money(40),
        Money::ZERO,
        Status::Dispatching,
        vec![attempt],
        false,
        None,
    )
    .expect("the constructor accepts the starting ledger");
    reload(&ledger).expect("the starting ledger is storable");
    ledger
}

#[test]
fn m2_current_start_consumed_returns_a_ledger_that_reloads() {
    let after = project_current_start_consumed(&dispatching_with_low_nominal(), "attempt-1")
        .expect("the crate accepts the start");
    if let Err(why) = reload(&after) {
        panic!("NAMED CHECK M2: the ledger returned by start consumption cannot be reloaded: {why}");
    }
}

#[test]
fn m2_first_start_consumed_returns_a_ledger_that_reloads() {
    let after = project_first_start_consumed(&dispatching_with_low_nominal())
        .expect("the crate accepts the start");
    if let Err(why) = reload(&after) {
        panic!("NAMED CHECK M2: the ledger returned by start consumption cannot be reloaded: {why}");
    }
}

// ---- closure over random valid ledgers: every accepted result must reload ----

struct Rng(u64);
impl Rng {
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

#[test]
fn m2_every_result_from_any_valid_ledger_reloads() {
    let mut rng = Rng(0xC105_0000);
    let (mut results, mut broken) = (0u64, Vec::new());
    for tag in 0..40_000u64 {
        let mut attempts = Vec::new();
        for a in 0..1 + rng.below(3) {
            let cost = if rng.below(3) == 0 { None } else { Some(money(rng.below(300) as i64)) };
            let Ok(attempt) = AttemptLedger::new(
                format!("a-{tag}-{a}"),
                money(rng.below(300) as i64),
                ALL_STATUS[rng.below(8) as usize],
                rng.below(3) == 0,
                cost,
            ) else {
                continue;
            };
            attempts.push(attempt);
        }
        let Ok(ledger) = ExecutionLedger::new(
            format!("e-{tag}"),
            money(rng.below(300) as i64),
            money(rng.below(300) as i64),
            money(rng.below(300) as i64),
            ALL_STATUS[rng.below(8) as usize],
            attempts,
            rng.below(4) == 0,
            None,
        ) else {
            continue;
        };
        let last = ledger.attempts().last().unwrap().id().to_string();
        let outcome = ALL_STATUS[rng.below(8) as usize];
        let conflict = rng.below(2) == 0;
        let named = [
            ("with_conflicting_fact", Ok(ledger.with_conflicting_fact())),
            ("project_current_start_consumed", project_current_start_consumed(&ledger, &last)),
            ("project_first_start_consumed", project_first_start_consumed(&ledger)),
            ("project_local_collection", project_local_collection(&ledger, &last, outcome, conflict)),
            ("project_provider_collection", project_provider_collection(&ledger, &last, outcome, conflict)),
            ("project_remote_collection", project_remote_collection(&ledger, &last, outcome, conflict)),
        ];
        for (name, result) in named {
            if let Ok(next) = result {
                results += 1;
                if let Err(why) = reload(&next) {
                    broken.push(format!("{name}: {why}"));
                }
            }
        }
    }
    let mut by_function = std::collections::BTreeMap::new();
    for line in &broken {
        *by_function.entry(line.split(':').next().unwrap_or("?").to_string()).or_insert(0u64) += 1;
    }
    println!("accepted results checked: {results}; results that cannot be reloaded: {}", broken.len());
    println!("results that cannot be reloaded, by function: {by_function:?}");
    assert!(results >= 10_000, "too few accepted results: {results}");
    assert!(
        broken.is_empty(),
        "NAMED CHECK M2: {} of {results} accepted results cannot be reloaded; first: {}",
        broken.len(),
        broken[0]
    );
}
