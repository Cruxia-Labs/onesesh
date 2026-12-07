use lab_accounting::*;
use serde_json::json;

fn money(value: i64) -> Money {
    Money::new(value).unwrap()
}
fn first(id: &str, reservation: i64) -> ExecutionLedger {
    new_first_execution(id.into(), format!("{id}-attempt"), money(reservation)).unwrap()
}

#[test]
fn indexed_insertion_and_replacement_match_independent_full_ledger_audit() {
    let authority = Authority::new(money(1000), money(700)).unwrap();
    let mut records = vec![first("one", 100), first("two", 200)];
    let mut index = IndexedBudget::empty();
    for record in &records {
        index = replace_contribution(&index, None, Some(&execution_contribution(record).unwrap()))
            .unwrap();
    }
    assert_eq!(
        indexed_budget_totals(&authority, &index).unwrap(),
        budget_totals(&authority, &records).unwrap()
    );
    for next in [
        project_first_claim(&records[0]).unwrap(),
        project_first_start_consumed(&project_first_claim(&records[0]).unwrap()).unwrap(),
    ] {
        let old = execution_contribution(&records[0]).unwrap();
        let new = execution_contribution(&next).unwrap();
        index = replace_contribution(&index, Some(&old), Some(&new)).unwrap();
        records[0] = next;
        assert_eq!(
            indexed_budget_totals(&authority, &index).unwrap(),
            budget_totals(&authority, &records).unwrap()
        );
        assert_eq!(index.reserved_nano_usd.get(), 300);
    }
    assert!(records[0].needs_reconciliation());
}

#[test]
fn zero_cost_still_has_a_real_unresolved_attempt_and_retained_capacity() {
    let authority = Authority::new(Money::ZERO, Money::ZERO).unwrap();
    let queued = first("zero", 0);
    let claimed = project_first_claim(&queued).unwrap();
    let started = project_first_start_consumed(&claimed).unwrap();
    let totals = execution_totals(&started).unwrap();
    assert_eq!(totals.effective_hold_nano_usd.get(), 0);
    assert_eq!(totals.unresolved_attempts, 1);
    assert_eq!(totals.active_capacity_attempts, 1);
    assert!(started.needs_reconciliation());
    assert!(project_first_claim(&started).is_err());
    assert!(project_first_start_consumed(&started).is_err());
    assert!(project_settlement(&started, Money::ZERO).is_err());
    indexed_budget_totals(&authority, &execution_contribution(&started).unwrap())
        .unwrap()
        .check_existing_claim()
        .unwrap();
}

#[test]
fn wide_aggregate_is_exact_and_negative_availability_is_not_clamped() {
    let mut index = IndexedBudget::empty();
    for id in ["one", "two", "three"] {
        index = replace_contribution(
            &index,
            None,
            Some(&execution_contribution(&first(id, MAX_MONEY)).unwrap()),
        )
        .unwrap();
    }
    let expected = i128::from(MAX_MONEY) * 3;
    assert_eq!(index.reserved_nano_usd.get(), expected);
    let encoded = serde_json::to_value(&index).unwrap();
    assert_eq!(encoded["reserved_nano_usd"], expected.to_string());
    assert_eq!(
        serde_json::from_value::<IndexedBudget>(encoded).unwrap(),
        index
    );
    let totals = indexed_budget_totals(
        &Authority::new(money(MAX_MONEY), money(MAX_MONEY)).unwrap(),
        &index,
    )
    .unwrap();
    assert_eq!(totals.available_nano_usd.get(), -2 * i128::from(MAX_MONEY));
    assert_eq!(
        totals.check_existing_claim(),
        Err(AccountingError::BudgetExceeded)
    );
}

#[test]
fn invalid_aggregate_and_delta_underflow_or_overflow_fail_closed() {
    for (nominal, reserved, spent) in [
        ("-1", "0", "0"),
        ("2", "1", "0"),
        ("0", "0", "-1"),
        ("00", "0", "0"),
    ] {
        assert!(serde_json::from_value::<IndexedBudget>(json!({
            "nominal_reservation_nano_usd":nominal,
            "reserved_nano_usd":reserved,"spent_nano_usd":spent
        }))
        .is_err());
    }
    let one = execution_contribution(&first("one", 1)).unwrap();
    assert!(replace_contribution(&IndexedBudget::empty(), Some(&one), None).is_err());
    let maximal: IndexedBudget = serde_json::from_value(json!({
        "nominal_reservation_nano_usd":i128::MAX.to_string(),
        "reserved_nano_usd":i128::MAX.to_string(),"spent_nano_usd":"0"
    }))
    .unwrap();
    assert_eq!(
        replace_contribution(&maximal, None, Some(&one)),
        Err(AccountingError::Overflow)
    );
}

#[test]
fn observed_cost_overrun_is_preserved_by_the_index() {
    let original = first("overrun", 100);
    let observed = original
        .with_cost_observation("overrun-attempt", money(600))
        .unwrap();
    let index = replace_contribution(
        &execution_contribution(&original).unwrap(),
        Some(&execution_contribution(&original).unwrap()),
        Some(&execution_contribution(&observed).unwrap()),
    )
    .unwrap();
    let totals =
        indexed_budget_totals(&Authority::new(money(500), money(500)).unwrap(), &index).unwrap();
    assert_eq!(totals.reserved_nano_usd.get(), 600);
    assert_eq!(totals.available_nano_usd.get(), -100);
    assert!(project_first_claim(&observed).is_err());
}

#[test]
fn current_attempt_lifecycle_and_recovery_preserve_prior_attempts() {
    let authority = Authority::new(money(1000), money(1000)).unwrap();
    let original = first("lifecycle", 100);
    let claimed = project_current_claim(&original, "lifecycle-attempt").unwrap();
    let started = project_current_start_consumed(&claimed, "lifecycle-attempt").unwrap();
    let collected =
        project_local_collection(&started, "lifecycle-attempt", Status::Failed, false).unwrap();
    assert!(!collected.needs_reconciliation());
    assert!(collected.accepted_result_id().is_none());
    assert_eq!(collected.attempts()[0].known_cost(), Some(Money::ZERO));
    let settled = project_settlement(&collected, Money::ZERO).unwrap();
    let totals = budget_totals(&authority, &[settled.clone()]).unwrap();
    let recovered = project_recovery(
        &settled,
        &totals,
        "second-attempt".into(),
        "Explicit retained failure",
        money(150),
    )
    .unwrap();
    assert_eq!(recovered.attempts()[0], settled.attempts()[0]);
    assert!(project_first_claim(&recovered).is_err());
    assert!(project_current_claim(&recovered, "lifecycle-attempt").is_err());
    let claimed = project_current_claim(&recovered, "second-attempt").unwrap();
    let started = project_current_start_consumed(&claimed, "second-attempt").unwrap();
    let done =
        project_local_collection(&started, "second-attempt", Status::Completed, false).unwrap();
    let final_settlement = project_settlement(&done, Money::ZERO).unwrap();
    assert_eq!(final_settlement.attempts().len(), 2);
    assert!(final_settlement.attempts().iter().all(|a| a.settled()));
    assert!(final_settlement.accepted_result_id().is_none());
    assert_eq!(
        execution_contribution(&final_settlement).unwrap(),
        IndexedBudget::empty()
    );
}

#[test]
fn collection_resolves_start_uncertainty_but_not_hard_conflict_or_known_cost() {
    let started =
        project_first_start_consumed(&project_first_claim(&first("local", 100)).unwrap()).unwrap();
    let conflict = started.with_conflicting_fact();
    let collected =
        project_local_collection(&conflict, "local-attempt", Status::Completed, true).unwrap();
    assert!(collected.needs_reconciliation());
    assert_eq!(collected.nominal_reservation(), money(100));
    assert!(project_settlement(&collected, Money::ZERO).is_err());
    let costly = started
        .with_cost_observation("local-attempt", money(200))
        .unwrap();
    let collected =
        project_local_collection(&costly, "local-attempt", Status::Refused, false).unwrap();
    assert_eq!(collected.attempts()[0].known_cost(), Some(money(200)));
    assert_eq!(
        execution_totals(&collected)
            .unwrap()
            .effective_hold_nano_usd
            .get(),
        200
    );
    assert!(project_settlement(&collected, Money::ZERO).is_err());
    assert!(project_local_collection(&started, "other-attempt", Status::Completed, false).is_err());
    assert!(project_local_collection(&started, "local-attempt", Status::Running, false).is_err());
    assert!(project_local_collection(
        &first("queued", 100),
        "queued-attempt",
        Status::Completed,
        false
    )
    .is_err());
}
