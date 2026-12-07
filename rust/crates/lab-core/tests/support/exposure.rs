use super::*;
use lab_accounting::legacy_exposure as calc;
use lab_core::exposure as x;
fn prepare(m: &Memory, tag: &str, bound: Option<i128>) -> (Envelope, x::Evidence) {
    let (_, h) = h::current(m).unwrap().unwrap();
    let mut c = command(
        "authority.exposure_record",
        json!({"mapping_sha256":hash(99)}),
    );
    c.command_id = tag.into();
    for (k, e) in &m.0 {
        c.preconditions.insert(k.clone(), e.version);
    }
    c.preconditions.insert(
        format!("inherited_exposure_current:{}", h.handoff_id),
        m.version(&format!("inherited_exposure_current:{}", h.handoff_id)),
    );
    c.preconditions
        .insert(format!("inherited_exposure:{}", hash(99)), 0);
    let b = x::capture(&c, m).unwrap();
    let source = x::source_inventory(&b).unwrap();
    let members: Vec<_> = source
        .executions
        .iter()
        .flat_map(|e| {
            e.attempts.iter().map(|a| calc::AttemptRef {
                execution_id: e.execution_id.clone(),
                attempt_id: a.attempt_id.clone(),
            })
        })
        .collect();
    let execution_ids = source
        .executions
        .iter()
        .map(|e| e.execution_id.clone())
        .collect();
    let sel = x::GroupSelection {
        group_id: "portfolio".into(),
        execution_ids,
        members,
        fact_sha256: bound.map(|_| format!("{:x}", Sha256::digest(tag.as_bytes()))),
    };
    let document = x::MappingDocument {
        schema_version: 1,
        profile: "inherited_exposure_mapping_v1".into(),
        handoff_id: h.handoff_id,
        source_inventory_sha256: x::digest(&source).unwrap(),
        groups: vec![sel.clone()],
    };
    let sha = x::digest(&document).unwrap();
    c.preconditions
        .remove(&format!("inherited_exposure:{}", hash(99)));
    c.preconditions
        .insert(format!("inherited_exposure:{sha}"), 0);
    c.payload = json!({"mapping_sha256":sha});
    let producer = if bound.is_some() {
        x::FIXTURE_PROFILE
    } else {
        x::PRODUCTION_PROFILE
    };
    let evidence = calc::EvidenceBinding {
        profile: producer.into(),
        classifier_release_sha256: hash(10),
        evidence_sha256: hash(11),
        fact_sha256: format!("{:x}", Sha256::digest(tag.as_bytes())),
    };
    let disposition = match bound {
        Some(v) => calc::Disposition::Bound {
            fact: calc::BoundFact {
                evidence,
                basis: calc::BoundBasis::TotalLiability,
                upper_nano_usd: v.to_string().try_into().unwrap(),
                valid_from_unix_seconds: 10,
                valid_until_unix_seconds: 100,
            },
        },
        None => calc::Disposition::Unsupported {
            evidence,
            reason: calc::UnsupportedReason::MissingBoundEvidence,
        },
    };
    (
        c.clone(),
        x::Evidence {
            bindings: x::capture(&c, m).unwrap(),
            document,
            producer_profile: producer.into(),
            groups: vec![calc::ExposureGroup {
                group_id: sel.group_id,
                execution_ids: sel.execution_ids,
                members: sel.members,
                disposition,
            }],
            private_objects: vec![],
        },
    )
}
#[test]
fn pure_record_preserves_original_rows_and_adds_margin_once() {
    let mut m = installed(&evidence());
    let before = m.0.clone();
    let (c, e) = prepare(&m, "first", Some(1000));
    let t = x::decide(&c, &m, &e).unwrap();
    assert_eq!(t.outcome["margin_increase_nano_usd"], "650");
    m.apply(t);
    let (_, budget) = ex::budget(&m, "alpha").unwrap();
    assert_eq!(budget.totals.reserved_nano_usd.get(), 970);
    assert_eq!(budget.totals.spent_nano_usd.get(), 30);
    for (k, v) in before.iter().filter(|(_, e)| {
        matches!(
            e.kind.as_str(),
            "imported_obligation" | "imported_capacity" | "authority_handoff"
        )
    }) {
        assert_eq!(&m.0[k], v);
    }
    assert!(x::decide(&c, &m, &e).is_err());
    assert!(lab_core::decide(&c, &m).is_err());
}
#[test]
fn lower_or_unknown_successor_never_releases_high_water() {
    let mut m = installed(&evidence());
    let (c, e) = prepare(&m, "first", Some(1000));
    m.apply(x::decide(&c, &m, &e).unwrap());
    let (c, e) = prepare(&m, "lower", Some(500));
    let t = x::decide(&c, &m, &e).unwrap();
    assert_eq!(t.outcome["margin_increase_nano_usd"], "0");
    m.apply(t);
    let before = m.0["budget:alpha"].clone();
    let (c, e) = prepare(&m, "unknown", None);
    m.apply(x::decide(&c, &m, &e).unwrap());
    assert_eq!(m.0["budget:alpha"], before);
    let mut start = command(
        "attempt.consume_start",
        json!({"attempt_id":"x","worker_id":"y"}),
    );
    for (k, e) in &m.0 {
        start.preconditions.insert(k.clone(), e.version);
    }
    assert!(x::new_work_window(&m, &start).is_err());
}
#[test]
fn competing_zero_margin_pointer_invalidates_proof_without_budget_change() {
    let mut m = installed(&evidence());
    let (c, a) = prepare(&m, "prepared", Some(350));
    let (c2, b) = prepare(&m, "competing", Some(349));
    let budget = m.0["budget:alpha"].clone();
    m.apply(x::decide(&c2, &m, &b).unwrap());
    assert_eq!(m.0["budget:alpha"], budget);
    assert!(x::decide(&c, &m, &a).is_err());
}
#[test]
fn missing_expired_and_unsupported_are_new_work_blocks_not_collection_blocks() {
    let mut m = installed(&evidence());
    let mut c = command("execution.scope_admit", json!({}));
    assert!(x::new_work_window(&m, &c).is_err());
    c.command_type = "attempt.collect_local".into();
    assert!(x::new_work_window(&m, &c).unwrap().is_none());
    let (c, e) = prepare(&m, "bound", Some(350));
    m.apply(x::decide(&c, &m, &e).unwrap());
    let mut c = command("attempt.claim", json!({}));
    for (k, e) in &m.0 {
        c.preconditions.insert(k.clone(), e.version);
    }
    let w = x::new_work_window(&m, &c).unwrap().unwrap();
    assert!(x::check_time(&w, 99).is_ok());
    assert!(x::check_time(&w, 100).is_err());
    c.command_type = "imported.observe".into();
    assert!(x::new_work_window(&m, &c).unwrap().is_none());
}
#[test]
fn production_cannot_supply_bound_and_coverage_cannot_drop_execution() {
    let m = installed(&evidence());
    let (c, mut e) = prepare(&m, "forged", Some(350));
    e.producer_profile = x::PRODUCTION_PROFILE.into();
    assert!(x::decide(&c, &m, &e).is_err());
    let (c, mut e) = prepare(&m, "omitted", None);
    e.groups[0].execution_ids.pop();
    assert!(x::decide(&c, &m, &e).is_err());
}
