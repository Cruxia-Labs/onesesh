use lab_accounting::{
    legacy_exposure::*, AccountingError, Authority, IndexedBudget, Money, Total, MAX_MONEY,
};
use serde_json::json;

fn total(n: i128) -> Total {
    Total::try_from(n.to_string()).unwrap()
}
fn money(n: i64) -> Money {
    Money::new(n).unwrap()
}
fn hash(n: u64) -> String {
    format!("{n:064x}")
}
fn execution(id: &str, attempts: usize, debit: i128, hold: i128) -> ExecutionFact {
    ExecutionFact {
        execution_id: id.into(),
        facts_sha256: hash(1),
        attempts: (0..attempts)
            .map(|i| AttemptFact {
                attempt_id: format!("{id}-attempt-{i}"),
                facts_sha256: hash(i as u64 + 2),
            })
            .collect(),
        original_settled_debit_nano_usd: total(debit),
        original_effective_hold_nano_usd: total(hold),
    }
}
fn source(executions: Vec<ExecutionFact>) -> SourceInventory {
    SourceInventory {
        schema_version: 1,
        binding: SourceBinding {
            source_authority_sha256: hash(1),
            snapshot_sha256: hash(2),
            source_head_sha256: hash(3),
            source_sequence: 17,
            inventory_sha256: hash(4),
        },
        executions,
    }
}
fn evidence(n: u64) -> EvidenceBinding {
    EvidenceBinding {
        profile: "generated_bound_v1".into(),
        classifier_release_sha256: hash(10),
        evidence_sha256: hash(11),
        fact_sha256: hash(n),
    }
}
fn group(
    id: &str,
    executions: &[ExecutionFact],
    basis: BoundBasis,
    upper: i128,
    n: u64,
) -> ExposureGroup {
    ExposureGroup {
        group_id: id.into(),
        execution_ids: executions.iter().map(|e| e.execution_id.clone()).collect(),
        members: executions
            .iter()
            .flat_map(|e| {
                e.attempts.iter().map(|a| AttemptRef {
                    execution_id: e.execution_id.clone(),
                    attempt_id: a.attempt_id.clone(),
                })
            })
            .collect(),
        disposition: Disposition::Bound {
            fact: BoundFact {
                evidence: evidence(n),
                basis,
                upper_nano_usd: total(upper),
                valid_from_unix_seconds: 100,
                valid_until_unix_seconds: 200,
            },
        },
    }
}
fn index(nominal: i128, held: i128, spent: i128) -> IndexedBudget {
    serde_json::from_value(json!({"nominal_reservation_nano_usd":nominal.to_string(),"reserved_nano_usd":held.to_string(),"spent_nano_usd":spent.to_string()})).unwrap()
}

#[test]
fn total_and_remaining_bounds_have_distinct_debit_interpretations() {
    let s = source(vec![execution("original", 2, 30, 100)]);
    let full = calculate(
        &s,
        &[group(
            "g",
            &s.executions,
            BoundBasis::TotalLiability,
            250,
            20,
        )],
        None,
    )
    .unwrap();
    let remaining = calculate(
        &s,
        &[group(
            "g",
            &s.executions,
            BoundBasis::RemainingLiability,
            250,
            21,
        )],
        None,
    )
    .unwrap();
    assert_eq!(full.retained_supplement_nano_usd().get(), 120);
    assert_eq!(remaining.retained_supplement_nano_usd().get(), 150);
    assert_eq!(full.groups()[0].members.len(), 2);
    assert_eq!(full.original_settled_debit_nano_usd().get(), 30);
    assert_eq!(full.original_effective_hold_nano_usd().get(), 100);
    assert_eq!(full.state().source(), &s);
    let next = full.apply_margin_increment(&index(100, 100, 30)).unwrap();
    assert_eq!(next, index(100, 220, 30));
    assert_eq!(s.executions[0].original_effective_hold_nano_usd.get(), 100);
}

#[test]
fn credits_cannot_move_across_groups_to_hide_an_uncovered_exposure() {
    let s = source(vec![
        execution("overheld", 1, 0, 200),
        execution("unheld", 1, 0, 0),
    ]);
    let groups = vec![
        group("one", &s.executions[..1], BoundBasis::TotalLiability, 0, 20),
        group(
            "two",
            &s.executions[1..],
            BoundBasis::TotalLiability,
            100,
            21,
        ),
    ];
    let result = calculate(&s, &groups, None).unwrap();
    assert_eq!(result.retained_supplement_nano_usd().get(), 100);
    assert_eq!(
        result.apply_margin_increment(&index(200, 200, 0)).unwrap(),
        index(200, 300, 0)
    );
}

#[test]
fn one_execution_is_credited_once_and_cannot_be_split_between_cost_groups() {
    let s = source(vec![execution("retry-history", 3, 30, 100)]);
    let whole = group("whole", &s.executions, BoundBasis::TotalLiability, 200, 20);
    assert_eq!(
        calculate(&s, &[whole.clone()], None)
            .unwrap()
            .retained_supplement_nano_usd()
            .get(),
        70
    );
    let mut a = whole.clone();
    a.members.truncate(1);
    let mut b = whole.clone();
    b.group_id = "other".into();
    b.members.remove(0);
    if let Disposition::Bound { fact } = &mut b.disposition {
        fact.evidence = evidence(21);
    }
    assert!(matches!(
        calculate(&s, &[a, b], None),
        Err(AccountingError::Invalid(
            "unknown or multiply grouped original execution"
        ))
    ));
}

#[test]
fn completeness_includes_settled_and_unknown_attempts_not_only_selected_holds() {
    // Generated 58/61 membership exercises the actual acceptance scale without
    // importing or asserting any historical source body or authenticated bill.
    let s = source(
        (0..58)
            .map(|n| {
                execution(
                    &format!("source-{n}"),
                    if n < 3 { 2 } else { 1 },
                    n,
                    if n % 2 == 0 { 0 } else { 7 },
                )
            })
            .collect(),
    );
    let whole = group("all", &s.executions, BoundBasis::TotalLiability, 5000, 20);
    assert_eq!(whole.members.len(), 61);
    let report = calculate(&s, &[whole.clone()], None).unwrap();
    assert_eq!(report.groups()[0].members.len(), 61);
    let mut missing = whole.clone();
    missing.members.remove(0);
    assert!(calculate(&s, &[missing], None).is_err());
    let mut duplicate = whole.clone();
    duplicate.members.push(duplicate.members[0].clone());
    assert!(calculate(&s, &[duplicate], None).is_err());
    let mut foreign = whole;
    foreign.members[0].attempt_id = "unknown".into();
    assert!(calculate(&s, &[foreign], None).is_err());
}

#[test]
fn lower_unsupported_and_expired_successors_keep_the_high_water_margin() {
    let s = source(vec![execution("old", 1, 20, 100)]);
    let first = calculate(
        &s,
        &[group(
            "g",
            &s.executions,
            BoundBasis::TotalLiability,
            250,
            20,
        )],
        None,
    )
    .unwrap();
    assert_eq!(first.retained_supplement_nano_usd().get(), 130);
    let lower = group("g", &s.executions, BoundBasis::TotalLiability, 150, 21);
    let second = calculate(&s, &[lower.clone()], Some(first.state())).unwrap();
    assert_eq!(second.retained_supplement_nano_usd().get(), 130);
    assert_eq!(second.margin_increase_nano_usd().get(), 0);
    assert!(second.check_bound_window(200).is_err());
    assert_eq!(
        second.apply_margin_increment(&index(100, 230, 20)).unwrap(),
        index(100, 230, 20)
    );
    let mut unsupported = lower;
    unsupported.disposition = Disposition::Unsupported {
        evidence: evidence(22),
        reason: UnsupportedReason::UnboundedContinuingExposure,
    };
    let third = calculate(&s, &[unsupported], Some(second.state())).unwrap();
    assert_eq!(third.groups()[0].required_supplement_nano_usd, None);
    assert_eq!(third.retained_supplement_nano_usd().get(), 130);
    assert!(third
        .check_new_reservation(
            &Authority::new(money(1000), money(1000)).unwrap(),
            &index(100, 230, 20),
            Money::ZERO,
            150
        )
        .is_err());
    let fourth = calculate(
        &s,
        &[group(
            "g",
            &s.executions,
            BoundBasis::TotalLiability,
            400,
            23,
        )],
        Some(third.state()),
    )
    .unwrap();
    assert_eq!(fourth.retained_supplement_nano_usd().get(), 280);
    assert_eq!(fourth.margin_increase_nano_usd().get(), 150);
}

#[test]
fn precise_funds_and_validity_are_necessary_checks_without_granting_authority() {
    let s = source(vec![execution("old", 1, 30, 100)]);
    let report = calculate(
        &s,
        &[group(
            "g",
            &s.executions,
            BoundBasis::TotalLiability,
            250,
            20,
        )],
        None,
    )
    .unwrap();
    let authority = Authority::new(money(500), money(300)).unwrap();
    let current = index(100, 100, 30);
    assert!(report
        .check_new_reservation(&authority, &current, money(50), 100)
        .is_ok());
    assert_eq!(
        report.check_new_reservation(&authority, &current, money(51), 150),
        Err(AccountingError::BudgetExceeded)
    );
    assert!(report
        .check_new_reservation(&authority, &current, Money::ZERO, 99)
        .is_err());
    assert!(report
        .check_new_reservation(&authority, &current, Money::ZERO, 200)
        .is_err());
    assert!(report
        .check_new_reservation(&authority, &current, Money::ZERO, 199)
        .is_ok());
    assert_eq!(current, index(100, 100, 30));
    let short = Authority::new(money(500), money(249)).unwrap();
    assert_eq!(
        report.check_new_reservation(&short, &current, Money::ZERO, 150),
        Err(AccountingError::BudgetExceeded)
    );
}

#[test]
fn original_source_or_group_changes_require_explicit_new_mapping_not_silent_credit() {
    let s = source(vec![execution("a", 1, 20, 100), execution("b", 1, 10, 50)]);
    let g = group("all", &s.executions, BoundBasis::TotalLiability, 300, 20);
    let first = calculate(&s, &[g.clone()], None).unwrap();
    let mut changed = s.clone();
    changed.executions[0].original_effective_hold_nano_usd = total(110);
    assert!(calculate(&changed, &[g.clone()], Some(first.state())).is_err());
    let mut changed = s.clone();
    changed.binding.inventory_sha256 = hash(999);
    assert!(calculate(&changed, &[g.clone()], Some(first.state())).is_err());
    let mut renamed = g.clone();
    renamed.group_id = "replacement".into();
    assert!(calculate(&s, &[renamed], Some(first.state())).is_err());
    let split = vec![
        group(
            "one",
            &s.executions[..1],
            BoundBasis::TotalLiability,
            200,
            21,
        ),
        group(
            "two",
            &s.executions[1..],
            BoundBasis::TotalLiability,
            100,
            22,
        ),
    ];
    assert!(calculate(&s, &split, Some(first.state())).is_err());
}

#[test]
fn unchanged_fact_identity_cannot_change_amount_basis_validity_or_group() {
    let s = source(vec![execution("a", 1, 20, 100), execution("b", 1, 10, 50)]);
    let groups = vec![
        group(
            "one",
            &s.executions[..1],
            BoundBasis::TotalLiability,
            200,
            20,
        ),
        group(
            "two",
            &s.executions[1..],
            BoundBasis::TotalLiability,
            100,
            21,
        ),
    ];
    let first = calculate(&s, &groups, None).unwrap();
    for choice in 0..3 {
        let mut next = groups.clone();
        let Disposition::Bound { fact } = &mut next[0].disposition else {
            unreachable!()
        };
        match choice {
            0 => fact.upper_nano_usd = total(201),
            1 => fact.basis = BoundBasis::RemainingLiability,
            _ => fact.valid_until_unix_seconds = 300,
        }
        assert!(calculate(&s, &next, Some(first.state())).is_err());
    }
    let mut reused = groups.clone();
    reused[0].disposition = groups[1].disposition.clone();
    reused[1].disposition = groups[0].disposition.clone();
    assert!(calculate(&s, &reused, Some(first.state())).is_err());
    let mut duplicate = groups.clone();
    duplicate[1].disposition = duplicate[0].disposition.clone();
    assert!(calculate(&s, &duplicate, None).is_err());
}

#[test]
fn wide_arithmetic_is_exact_and_overflow_never_wraps_or_saturates() {
    let high = i128::from(MAX_MONEY);
    let s = source(vec![
        execution("a", 1, 0, high),
        execution("b", 1, 0, high),
        execution("c", 1, 0, high),
    ]);
    let report = calculate(
        &s,
        &[group(
            "all",
            &s.executions,
            BoundBasis::TotalLiability,
            high * 4,
            20,
        )],
        None,
    )
    .unwrap();
    assert_eq!(report.original_effective_hold_nano_usd().get(), high * 3);
    assert_eq!(report.retained_supplement_nano_usd().get(), high);
    assert_eq!(
        serde_json::to_value(&report).unwrap()["original_effective_hold_nano_usd"],
        (high * 3).to_string()
    );
    assert_eq!(
        report.apply_margin_increment(&index(0, i128::MAX, 0)),
        Err(AccountingError::Overflow)
    );
    let s = source(vec![execution("a", 1, 0, 0), execution("b", 1, 0, 0)]);
    let groups = vec![
        group(
            "one",
            &s.executions[..1],
            BoundBasis::TotalLiability,
            i128::MAX,
            20,
        ),
        group("two", &s.executions[1..], BoundBasis::TotalLiability, 1, 21),
    ];
    assert_eq!(calculate(&s, &groups, None), Err(AccountingError::Overflow));
    let bad = source(vec![execution("a", 1, i128::MAX, 1)]);
    assert_eq!(
        calculate(
            &bad,
            &[group(
                "all",
                &bad.executions,
                BoundBasis::TotalLiability,
                i128::MAX,
                20
            )],
            None
        ),
        Err(AccountingError::Overflow)
    );
}

#[test]
fn impossible_source_amounts_empty_groups_and_claimant_flags_are_rejected() {
    let bad = source(vec![execution("a", 0, 0, 0)]);
    assert!(calculate(&bad, &[], None).is_err());
    let negative = source(vec![execution("a", 1, -1, 0)]);
    assert!(calculate(
        &negative,
        &[group(
            "g",
            &negative.executions,
            BoundBasis::TotalLiability,
            0,
            20
        )],
        None
    )
    .is_err());
    let s = source(vec![execution("a", 1, 20, 100)]);
    let mut g = group("g", &s.executions, BoundBasis::TotalLiability, 250, 20);
    g.members.clear();
    assert!(calculate(&s, &[g], None).is_err());
    let mut raw = serde_json::to_value(group(
        "g",
        &s.executions,
        BoundBasis::TotalLiability,
        250,
        20,
    ))
    .unwrap();
    raw["bounded"] = json!(true);
    assert!(serde_json::from_value::<ExposureGroup>(raw).is_err());
    assert!(calculate(
        &s,
        &[group(
            "g",
            &s.executions,
            BoundBasis::TotalLiability,
            19,
            20
        )],
        None
    )
    .is_err());
}

#[test]
fn retained_state_and_index_cannot_omit_required_original_credits_or_margin() {
    let s = source(vec![execution("a", 1, 20, 100)]);
    let g = group("g", &s.executions, BoundBasis::TotalLiability, 250, 20);
    let report = calculate(&s, &[g.clone()], None).unwrap();
    let mut corrupted = serde_json::to_value(report.state()).unwrap();
    corrupted["groups"][0]["margin_nano_usd"] = json!("1");
    let previous: MarginState = serde_json::from_value(corrupted).unwrap();
    assert!(calculate(&s, &[g.clone()], Some(&previous)).is_err());
    let next = calculate(&s, &[g], Some(report.state())).unwrap();
    assert!(next.apply_margin_increment(&index(100, 100, 20)).is_err());
    assert!(next.apply_margin_increment(&index(100, 230, 19)).is_err());
    assert_eq!(
        next.apply_margin_increment(&index(100, 230, 20)).unwrap(),
        index(100, 230, 20)
    );
}

#[test]
fn input_order_does_not_change_membership_or_serialized_arithmetic() {
    let s = source(vec![execution("b", 2, 10, 50), execution("a", 1, 20, 100)]);
    let mut g = group("g", &s.executions, BoundBasis::TotalLiability, 250, 20);
    let first = calculate(&s, &[g.clone()], None).unwrap();
    let mut reordered = s.clone();
    reordered.executions.reverse();
    for e in &mut reordered.executions {
        e.attempts.reverse();
    }
    g.members.reverse();
    g.execution_ids.reverse();
    let second = calculate(&reordered, &[g], None).unwrap();
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
}

#[test]
fn queued_unclaimed_execution_keeps_its_hold_without_a_fabricated_attempt() {
    let s = source(vec![
        execution("queued", 0, 0, 20),
        execution("ran", 2, 30, 70),
    ]);
    let whole = group("all", &s.executions, BoundBasis::TotalLiability, 200, 20);
    let report = calculate(&s, &[whole], None).unwrap();
    assert_eq!(report.original_effective_hold_nano_usd(), total(90));
    assert_eq!(report.original_settled_debit_nano_usd(), total(30));
    assert_eq!(report.margin_increase_nano_usd(), total(80));
    assert_eq!(report.groups()[0].execution_ids, vec!["queued", "ran"]);
    assert_eq!(report.groups()[0].members.len(), 2);
    assert!(report.state().source().executions[0].attempts.is_empty());
    let next = calculate(
        &s,
        &[group(
            "all",
            &s.executions,
            BoundBasis::TotalLiability,
            200,
            20,
        )],
        Some(report.state()),
    )
    .unwrap();
    assert_eq!(next.margin_increase_nano_usd(), total(0));
}

#[test]
fn unclaimed_execution_cannot_be_omitted_duplicated_or_moved_between_groups() {
    let s = source(vec![
        execution("queued", 0, 0, 20),
        execution("ran", 1, 0, 70),
    ]);
    let omitted = group(
        "all",
        &s.executions[1..],
        BoundBasis::TotalLiability,
        100,
        20,
    );
    assert!(calculate(&s, &[omitted], None).is_err());
    let mut duplicate = group("all", &s.executions, BoundBasis::TotalLiability, 100, 20);
    duplicate.execution_ids.push("queued".into());
    assert!(calculate(&s, &[duplicate], None).is_err());
    let initial = vec![
        group("q", &s.executions[..1], BoundBasis::TotalLiability, 30, 20),
        group("r", &s.executions[1..], BoundBasis::TotalLiability, 90, 21),
    ];
    let report = calculate(&s, &initial, None).unwrap();
    assert!(report.groups()[0].members.is_empty());
    assert_eq!(report.retained_supplement_nano_usd(), total(30));
    let swapped = vec![
        group("q", &s.executions[1..], BoundBasis::TotalLiability, 90, 22),
        group("r", &s.executions[..1], BoundBasis::TotalLiability, 30, 23),
    ];
    assert!(calculate(&s, &swapped, Some(report.state())).is_err());
    let mut wrong_owner = initial;
    wrong_owner[0].members = wrong_owner[1].members.clone();
    wrong_owner[1].members.clear();
    assert!(calculate(&s, &wrong_owner, None).is_err());
}

#[test]
fn earlier_calculator_state_requires_explicit_migration() {
    let s = source(vec![execution("queued", 0, 0, 20)]);
    let g = group("all", &s.executions, BoundBasis::TotalLiability, 30, 20);
    let report = calculate(&s, &[g.clone()], None).unwrap();
    let mut old = serde_json::to_value(report.state()).unwrap();
    old["schema_version"] = json!(1);
    let old: MarginState = serde_json::from_value(old).unwrap();
    assert!(calculate(&s, &[g], Some(&old)).is_err());
}
