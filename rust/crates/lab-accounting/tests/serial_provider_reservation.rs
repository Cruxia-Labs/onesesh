//! Conditional ledger regression for serial provider attempts. The provider charge
//! verifier and the external lifetime-limit verifier supply separate evidence.
use lab_accounting::{
    budget_totals, project_settlement, AttemptLedger, Authority, ExecutionLedger, Money, Status,
};

fn money(nano_usd: i64) -> Money {
    Money::new(nano_usd).unwrap()
}

#[test]
fn serial_calls_reuse_released_funds_and_preserve_actual_spend() {
    let headroom = money(108_704_774_220);
    let hold = money(50_000_000_000);
    let authority = Authority::new(headroom, headroom).unwrap();
    let mut executions = Vec::new();
    let mut total_cost = 0;
    // Generated charges exhaust the lifetime key on the last turn.
    for (index, charge) in [47_000_000_000, 1, 2_999_999_998, 1]
        .into_iter()
        .enumerate()
    {
        let before = budget_totals(&authority, &executions).unwrap();
        before.check_reservation(hold).unwrap();
        assert_eq!(before.reserved_nano_usd.get(), 0);
        let cost = money(charge);
        let attempt = AttemptLedger::new(
            format!("attempt-{index}"),
            hold,
            Status::Completed,
            false,
            Some(cost),
        )
        .unwrap();
        let execution = ExecutionLedger::new(
            format!("execution-{index}"),
            hold,
            hold,
            Money::ZERO,
            Status::Completed,
            vec![attempt],
            false,
            Some(format!("collection-{index}")),
        )
        .unwrap();
        executions.push(execution);
        let held = budget_totals(&authority, &executions).unwrap();
        assert_eq!(held.reserved_nano_usd.get(), hold.get().into());
        assert_eq!(held.spent_nano_usd.get(), total_cost);
        executions[index] = project_settlement(&executions[index], cost).unwrap();
        total_cost += i128::from(charge);
    }
    let after = budget_totals(&authority, &executions).unwrap();
    assert_eq!(after.spent_nano_usd.get(), 50_000_000_000);
    assert_eq!(after.available_nano_usd.get(), 58_704_774_220);
    assert_eq!(after.reserved_nano_usd.get(), 0);
}
