//! Proof for pilot lead M1 (reviewer's own reading).
//!
//! Claim: a conflict that is recorded while a start is still uncertain leaves
//! no trace of its own in the ledger. The next collection then clears it,
//! unless the caller repeats the conflict flag. The crate's README says:
//! "There is no generic helper to clear that condition."
//!
//! Expected on frozen copy 1: the tests FAIL on the named checks below.

use lab_accounting::{
    new_first_execution, project_first_claim, project_first_start_consumed,
    project_local_collection, project_provider_collection, project_remote_collection,
    project_settlement, ExecutionLedger, Money, Status,
};

fn started() -> ExecutionLedger {
    let first = new_first_execution("execution-1".into(), "attempt-1".into(), Money::new(100).unwrap())
        .unwrap();
    project_first_start_consumed(&project_first_claim(&first).unwrap()).unwrap()
}

#[test]
fn m1_a_conflict_recorded_during_uncertainty_is_visible_in_the_ledger() {
    let before = started();
    let after = before.with_conflicting_fact();
    assert!(after.needs_reconciliation());
    assert_ne!(
        after, before,
        "NAMED CHECK M1a: recording a conflict on an uncertain start changes nothing in the ledger"
    );
}

#[test]
fn m1_a_recorded_conflict_survives_a_local_collection_and_blocks_settlement() {
    let conflicted = started().with_conflicting_fact();
    let collected =
        project_local_collection(&conflicted, "attempt-1", Status::Completed, false).unwrap();
    assert!(
        collected.needs_reconciliation(),
        "NAMED CHECK M1b (A7): a recorded conflict was cleared by a local collection"
    );
}

#[test]
fn m1_conflicted_work_cannot_settle_after_a_local_collection() {
    let conflicted = started().with_conflicting_fact();
    let collected =
        project_local_collection(&conflicted, "attempt-1", Status::Completed, false).unwrap();
    assert!(
        project_settlement(&collected, Money::ZERO).is_err(),
        "NAMED CHECK M1c (A7, A8): conflicted work settled and released its whole hold"
    );
}

/// Control: when the caller repeats the conflict flag, the conflict survives
/// and settlement is refused. This test passes on frozen copy 1.
#[test]
fn m1_control_the_conflict_survives_when_the_caller_repeats_the_flag() {
    let conflicted = started().with_conflicting_fact();
    let collected =
        project_local_collection(&conflicted, "attempt-1", Status::Completed, true).unwrap();
    assert!(collected.needs_reconciliation());
    assert!(project_settlement(&collected, Money::ZERO).is_err());
}

#[test]
fn m1_a_recorded_conflict_survives_provider_and_remote_collections() {
    let conflicted = started().with_conflicting_fact();
    let provider =
        project_provider_collection(&conflicted, "attempt-1", Status::Completed, false).unwrap();
    let remote =
        project_remote_collection(&conflicted, "attempt-1", Status::Failed, false).unwrap();
    assert!(
        provider.needs_reconciliation() && remote.needs_reconciliation(),
        "NAMED CHECK M1d (A7): a recorded conflict was cleared by a provider or remote collection"
    );
}
