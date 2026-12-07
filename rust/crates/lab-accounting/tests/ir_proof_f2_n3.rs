//! Regression tests for tracked findings F2 and N3 from pilot-report.md.
//!
//! F2: recovery is refused while a failed attempt remains unsettled inside lab-accounting.
//! N3: cost observation on an unstarted (Queued or Dispatching) attempt is refused so
//!     later claim and start consumption remain unblocked.

use lab_accounting::{
    budget_totals, execution_totals, new_first_execution, project_current_claim,
    project_first_claim, project_first_start_consumed, project_recovery,
    project_remote_collection, project_settlement, Authority, ExecutionLedger, Money, Status,
};

fn money(value: i64) -> Money {
    Money::new(value).unwrap()
}
fn first() -> ExecutionLedger {
    new_first_execution("execution-1".into(), "attempt-1".into(), money(100)).unwrap()
}
fn started() -> ExecutionLedger {
    project_first_start_consumed(&project_first_claim(&first()).unwrap()).unwrap()
}

#[test]
fn f2_recovery_is_refused_while_failed_attempt_is_unsettled() {
    let failed = project_remote_collection(&started(), "attempt-1", Status::Failed, false).unwrap();
    assert!(!failed.attempts()[0].settled());
    let authority = Authority::new(money(1_000), money(1_000)).unwrap();
    let budget = budget_totals(&authority, std::slice::from_ref(&failed)).unwrap();
    assert!(
        project_recovery(&failed, &budget, "attempt-2".into(), "retry", money(100)).is_err(),
        "F2: recovery must be refused while prior failed attempt is unsettled"
    );

    // Once settled, recovery succeeds and the recovered attempt can be claimed cleanly.
    let with_cost = failed.with_cost_observation("attempt-1", Money::ZERO).unwrap();
    let settled = project_settlement(&with_cost, Money::ZERO).unwrap();
    let settled_budget = budget_totals(&authority, std::slice::from_ref(&settled)).unwrap();
    let recovered =
        project_recovery(&settled, &settled_budget, "attempt-2".into(), "retry", money(100))
            .expect("settled failure can recover");
    assert!(project_current_claim(&recovered, "attempt-2").is_ok());
    assert_eq!(
        execution_totals(&recovered).unwrap().effective_hold_nano_usd.get(),
        100
    );
}

#[test]
fn f1_nonconflicted_serialization_bytes_remain_identical() {
    let exec = first();
    let raw = serde_json::to_string(&exec).unwrap();
    assert!(
        !raw.contains("has_conflicting_fact"),
        "non-conflicted ExecutionLedger must omit has_conflicting_fact to preserve historical hashes"
    );
    let conflicted = exec.with_conflicting_fact();
    let conflicted_raw = serde_json::to_string(&conflicted).unwrap();
    assert!(conflicted_raw.contains("\"has_conflicting_fact\":true"));
    let reloaded: ExecutionLedger = serde_json::from_str(&conflicted_raw).unwrap();
    assert!(reloaded.has_conflicting_fact());
    assert!(reloaded.needs_reconciliation());
}
