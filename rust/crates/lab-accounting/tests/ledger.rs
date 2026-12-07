use lab_accounting::{
    budget_totals, check_accounting_settlement, execution_totals, project_recovery,
    project_settlement, AccountingError, AttemptLedger, Authority, ExecutionLedger, Money, Status,
    Total, MAX_MONEY,
};

fn money(value: i64) -> Money {
    Money::new(value).unwrap()
}
fn authority() -> Authority {
    Authority::new(money(500), money(500)).unwrap()
}
fn attempt(id: &str, hold: i64, status: Status, settled: bool, cost: Option<i64>) -> AttemptLedger {
    AttemptLedger::new(id.into(), money(hold), status, settled, cost.map(money)).unwrap()
}
fn run(status: Status, cost: Option<i64>) -> ExecutionLedger {
    ExecutionLedger::new(
        "exec-one".into(),
        money(100),
        money(100),
        money(0),
        status,
        vec![attempt("attempt-one", 100, status, false, cost)],
        false,
        if status == Status::Completed {
            Some("result-first".into())
        } else {
            None
        },
    )
    .unwrap()
}
fn budget(execution: &ExecutionLedger) -> lab_accounting::BudgetTotals {
    budget_totals(&authority(), &[execution.clone()]).unwrap()
}
fn complete_recovery(execution: &ExecutionLedger, cost: i64) -> ExecutionLedger {
    let mut attempts = execution.attempts().to_vec();
    let last = attempts.last().unwrap();
    let completed = AttemptLedger::new(
        last.id().into(),
        last.reservation(),
        Status::Completed,
        false,
        Some(money(cost)),
    )
    .unwrap();
    *attempts.last_mut().unwrap() = completed;
    ExecutionLedger::new(
        execution.id().into(),
        execution.original_reservation(),
        execution.nominal_reservation(),
        execution.settled_spend(),
        Status::Completed,
        attempts,
        execution.needs_reconciliation(),
        Some("result-second".into()),
    )
    .unwrap()
}

#[test]
fn recorded_overrun_stays_visible_blocks_claim_and_can_be_projected_to_settlement() {
    let run = run(Status::Completed, Some(600));
    let before = budget(&run);
    assert_eq!(before.reserved_nano_usd.get(), 600);
    assert_eq!(before.unreserved_liability_nano_usd.get(), 500);
    assert_eq!(before.available_nano_usd.get(), -100);
    assert_eq!(
        before.check_existing_claim(),
        Err(AccountingError::BudgetExceeded)
    );
    assert_eq!(
        before.check_reservation(money(1)),
        Err(AccountingError::BudgetExceeded)
    );
    let settled = project_settlement(&run, money(600)).unwrap();
    assert_eq!(settled.accepted_result_id(), Some("result-first"));
    let after = budget(&settled);
    assert_eq!(after.spent_nano_usd.get(), 600);
    assert_eq!(after.reserved_nano_usd.get(), 0);
    assert_eq!(after.available_nano_usd.get(), -100);
    assert_eq!(
        after.check_existing_claim(),
        Err(AccountingError::BudgetExceeded)
    );
    assert_eq!(run.nominal_reservation(), money(100)); // Pure projection leaves input intact.
}

#[test]
fn recovery_preserves_overrun_and_adds_new_worst_case() {
    let failed = project_settlement(&run(Status::Failed, Some(0)), Money::ZERO)
        .unwrap()
        .with_cost_observation("attempt-one", money(150))
        .unwrap();
    let recovered = project_recovery(
        &failed,
        &budget(&failed),
        "attempt-two".into(),
        "Known failed attempt",
        Money::ZERO,
    )
    .unwrap();
    assert_eq!(recovered.id(), failed.id());
    assert_eq!(recovered.attempts().len(), 2);
    assert_eq!(recovered.status(), Status::Queued);
    assert_eq!(recovered.attempts()[1].reservation(), money(100));
    assert_eq!(budget(&recovered).reserved_nano_usd.get(), 250);
    let completed = complete_recovery(&recovered, 400);
    let current = budget(&completed);
    assert_eq!(current.reserved_nano_usd.get(), 550);
    assert_eq!(current.available_nano_usd.get(), -50);
    let settled = project_settlement(&completed, money(550)).unwrap();
    assert_eq!(budget(&settled).spent_nano_usd.get(), 550);
}

#[test]
fn late_old_attempt_increase_preserves_new_attempt_bound() {
    let failed = project_settlement(&run(Status::Failed, Some(0)), Money::ZERO)
        .unwrap()
        .with_cost_observation("attempt-one", money(150))
        .unwrap();
    let recovered = project_recovery(
        &failed,
        &budget(&failed),
        "attempt-two".into(),
        "Known failed attempt",
        Money::ZERO,
    )
    .unwrap();
    let corrected = recovered
        .with_cost_observation("attempt-one", money(200))
        .unwrap();
    assert_eq!(corrected.status(), Status::Queued);
    assert_eq!(budget(&corrected).reserved_nano_usd.get(), 300);
    assert_eq!(corrected.attempts()[1].reservation(), money(100));
    assert_eq!(corrected.attempts()[1].known_cost(), None);
}

#[test]
fn late_settled_cost_restores_only_unpaid_difference() {
    let original = run(Status::Completed, Some(50));
    let settled = project_settlement(&original, money(50)).unwrap();
    let corrected = settled
        .with_cost_observation("attempt-one", money(600))
        .unwrap();
    let totals = budget(&corrected);
    assert_eq!(totals.spent_nano_usd.get(), 50);
    assert_eq!(totals.reserved_nano_usd.get(), 550);
    assert_eq!(totals.available_nano_usd.get(), -100);
    assert_eq!(corrected.accepted_result_id(), Some("result-first"));
    // Same-receipt enrichment classification happens outside this calculator.
    let accounted = project_settlement(&corrected, money(600)).unwrap();
    assert_eq!(accounted.accepted_result_id(), Some("result-first"));
    assert_eq!(budget(&accounted).reserved_nano_usd.get(), 0);
}

#[test]
fn conflict_is_sticky_preserves_first_result_and_blocks_settlement_and_recovery() {
    let settled = project_settlement(&run(Status::Completed, Some(50)), money(50)).unwrap();
    let conflict = settled
        .with_cost_observation("attempt-one", money(600))
        .unwrap()
        .with_conflicting_fact();
    assert_eq!(conflict.accepted_result_id(), Some("result-first"));
    assert_eq!(conflict.nominal_reservation(), money(100));
    assert!(conflict.needs_reconciliation());
    assert_eq!(conflict.with_conflicting_fact(), conflict);
    assert_eq!(budget(&conflict).reserved_nano_usd.get(), 550);
    assert!(project_settlement(&conflict, money(600)).is_err());
    assert!(project_recovery(
        &conflict,
        &budget(&conflict),
        "attempt-two".into(),
        "New fact",
        money(100)
    )
    .is_err());
}

#[test]
fn aggregate_settlement_does_not_underreserve_recovery() {
    let failed = run(Status::Failed, None);
    let settled = project_settlement(&failed, money(80)).unwrap();
    let recovered = project_recovery(
        &settled,
        &budget(&settled),
        "attempt-two".into(),
        "Explicit second attempt",
        money(0),
    )
    .unwrap();
    let totals = budget(&recovered);
    assert_eq!(totals.spent_nano_usd.get(), 80);
    assert_eq!(totals.reserved_nano_usd.get(), 100);
    assert_eq!(totals.available_nano_usd.get(), 320);
}

#[test]
fn attempt_cost_is_high_water_not_sum_and_lower_updates_cannot_reverse_it() {
    let original = run(Status::Failed, None);
    let a = original
        .with_cost_observation("attempt-one", money(25))
        .unwrap();
    let b = a.with_cost_observation("attempt-one", money(40)).unwrap();
    let c = b.with_cost_observation("attempt-one", money(10)).unwrap();
    assert_eq!(execution_totals(&c).unwrap().known_cost_nano_usd.get(), 40);
    assert_eq!(c.attempts()[0].known_cost(), Some(money(40)));
    assert_eq!(original.attempts()[0].known_cost(), None);
    assert!(original
        .with_cost_observation("missing", money(10))
        .is_err());
}

#[test]
fn unknown_outcome_retains_hold_and_capacity_with_no_lease_escape() {
    for state in [Status::Dispatching, Status::Running, Status::Uncertain] {
        let pending = run(state, None);
        let totals = execution_totals(&pending).unwrap();
        assert_eq!(totals.effective_hold_nano_usd.get(), 100);
        assert_eq!(totals.unresolved_attempts, 1);
        assert_eq!(totals.active_capacity_attempts, 1);
        assert_eq!(totals.unknown_cost_attempts, 1);
        assert!(project_settlement(&pending, Money::ZERO).is_err());
        assert!(project_recovery(
            &pending,
            &budget(&pending),
            "new".into(),
            "Lease expired",
            money(100)
        )
        .is_err());
    }
    let queued = run(Status::Queued, None);
    assert_eq!(
        execution_totals(&queued).unwrap().active_capacity_attempts,
        0
    );
    assert_eq!(execution_totals(&queued).unwrap().unresolved_attempts, 1);
}

#[test]
fn terminal_execution_cannot_hide_an_unresolved_attempt() {
    let execution = ExecutionLedger::new(
        "e".into(),
        money(100),
        money(100),
        money(0),
        Status::Completed,
        vec![attempt("a", 100, Status::Uncertain, false, None)],
        false,
        Some("r".into()),
    )
    .unwrap();
    assert!(check_accounting_settlement(&execution, money(100)).is_err());
    assert_eq!(
        execution_totals(&execution)
            .unwrap()
            .effective_hold_nano_usd
            .get(),
        100
    );
}

#[test]
fn settlement_cannot_reverse_debit_discard_known_cost_or_exceed_hold() {
    let completed = run(Status::Completed, Some(50));
    assert!(project_settlement(&completed, money(49)).is_err());
    assert!(project_settlement(&completed, money(101)).is_err());
    let settled = project_settlement(&completed, money(80)).unwrap();
    assert!(project_settlement(&settled, money(79)).is_err());
    assert_eq!(project_settlement(&settled, money(80)).unwrap(), settled);
}

#[test]
fn recovery_requires_new_identity_reason_capacity_and_current_nonambiguous_state() {
    let failed = run(Status::Failed, Some(450));
    assert!(project_recovery(
        &failed,
        &budget(&failed),
        "new".into(),
        "Explicit",
        money(0)
    )
    .is_err());
    let failed = project_settlement(&run(Status::Failed, Some(0)), Money::ZERO).unwrap();
    for (id, reason) in [("attempt-one", "Explicit"), ("new", " ")] {
        assert!(project_recovery(&failed, &budget(&failed), id.into(), reason, money(0)).is_err());
    }
    let conflicted = failed.with_conflicting_fact();
    assert!(project_recovery(
        &conflicted,
        &budget(&conflicted),
        "new".into(),
        "Explicit",
        money(0)
    )
    .is_err());
    let enlarged = project_recovery(
        &failed,
        &budget(&failed),
        "new".into(),
        "Explicit",
        money(150),
    )
    .unwrap();
    assert_eq!(enlarged.attempts()[1].reservation(), money(150));
    assert_eq!(budget(&enlarged).reserved_nano_usd.get(), 150);
}

#[test]
fn aggregate_over_i64_remains_exact_visible_and_decimal_serialized() {
    let authority = Authority::new(money(MAX_MONEY), money(MAX_MONEY)).unwrap();
    let executions: Vec<_> = (0..3)
        .map(|n| {
            ExecutionLedger::new(
                format!("e-{n}"),
                money(MAX_MONEY),
                money(MAX_MONEY),
                Money::ZERO,
                Status::Failed,
                vec![attempt(
                    &format!("a-{n}"),
                    MAX_MONEY,
                    Status::Failed,
                    false,
                    Some(MAX_MONEY),
                )],
                false,
                None,
            )
            .unwrap()
        })
        .collect();
    let totals = budget_totals(&authority, &executions).unwrap();
    assert_eq!(
        totals.reserved_nano_usd.get(),
        27_000_000_000_000_000_000i128
    );
    assert_eq!(
        totals.available_nano_usd.get(),
        -18_000_000_000_000_000_000i128
    );
    let encoded = serde_json::to_value(&totals).unwrap();
    assert_eq!(encoded["reserved_nano_usd"], "27000000000000000000");
    assert_eq!(encoded["available_nano_usd"], "-18000000000000000000");
    assert!(totals.check_existing_claim().is_err());
}

#[test]
fn duplicate_ids_cannot_double_count_or_cancel_obligations() {
    let run = run(Status::Failed, None);
    assert!(budget_totals(&authority(), &[run.clone(), run.clone()]).is_err());
    let other = ExecutionLedger::new(
        "other".into(),
        money(100),
        money(100),
        Money::ZERO,
        Status::Failed,
        run.attempts().to_vec(),
        false,
        None,
    )
    .unwrap();
    assert!(budget_totals(&authority(), &[run.clone(), other]).is_err());
    assert!(ExecutionLedger::new(
        "e".into(),
        money(100),
        money(100),
        Money::ZERO,
        Status::Failed,
        vec![run.attempts()[0].clone(), run.attempts()[0].clone()],
        false,
        None
    )
    .is_err());
}

#[test]
fn validated_deserialization_rejects_invalid_money_authority_and_state() {
    assert!(Money::new(-1).is_err());
    assert!(Money::new(i64::MAX).is_err());
    assert!(serde_json::from_str::<Money>("1.0").is_err());
    assert!(serde_json::from_str::<Money>("true").is_err());
    assert!(
        serde_json::from_str::<Authority>(r#"{"ceiling_nano_usd":1,"released_nano_usd":2}"#)
            .is_err()
    );
    let encoded = serde_json::to_string(&run(Status::Completed, Some(50))).unwrap();
    let decoded: ExecutionLedger = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, run(Status::Completed, Some(50)));
    let mut invalid: serde_json::Value = serde_json::from_str(&encoded).unwrap();
    invalid["attempts"][0]["settled"] = true.into();
    invalid["attempts"][0]["status"] = "uncertain".into();
    assert!(serde_json::from_value::<ExecutionLedger>(invalid).is_err());
    for text in [r#""01""#, r#""-0""#, r#""+1""#, "1", "1.0"] {
        assert!(serde_json::from_str::<Total>(text).is_err());
    }
    assert_eq!(serde_json::from_str::<Total>(r#""-1""#).unwrap().get(), -1);
}
