use sagrada_lab::*;

const FIXTURE: &[u8] = include_bytes!("../fixtures/reassessment-request.json");
fn dep(record_id: &str, kind: DependencyKind) -> ClaimDependency {
    ClaimDependency {
        record_id: record_id.into(),
        kind,
    }
}
fn record(id: &str, deps: Vec<ClaimDependency>) -> ClaimRecord {
    ClaimRecord {
        id: id.into(),
        content_sha256: "a".repeat(64),
        dependencies: deps,
        needs_reassessment: false,
    }
}

#[test]
fn declared_and_inferred_dependents_need_review_without_falsity_or_input_mutation() {
    let request = decode_reassessment_request(FIXTURE).unwrap();
    let original = request.clone();
    let output = reassessment(&request).unwrap();
    assert_eq!(request, original);
    assert_eq!(
        output
            .affected
            .iter()
            .map(|r| r.record_id.as_str())
            .collect::<Vec<_>>(),
        vec!["conclusion", "decision"]
    );
    assert_eq!(output.unchanged_record_ids, vec!["independent", "premise"]);
    assert!(output
        .affected
        .iter()
        .all(|r| r.status == "needs_reassessment" && !r.prior_needs_reassessment));
    assert_eq!(
        output.affected[0].reasons[0].dependency_kind,
        DependencyKind::Declared
    );
    assert_eq!(
        output.affected[1].reasons[0].dependency_kind,
        DependencyKind::Inferred
    );
    assert_eq!(output.affected[1].reasons[0].via_record_id, "conclusion");
    assert!(output.limitations.iter().any(|s| s.contains("not falsity")));
    assert_eq!(output.input_sha256, sha256(FIXTURE));
}

#[test]
fn all_dependency_kinds_remain_separate_notification_reasons() {
    let request = ReassessmentRequest {
        schema_version: 1,
        changed_record_ids: vec!["source".into()],
        records: vec![
            record("source", vec![]),
            record(
                "mechanical",
                vec![dep("source", DependencyKind::MechanicallyCaptured)],
            ),
            record("declared", vec![dep("source", DependencyKind::Declared)]),
            record("inferred", vec![dep("source", DependencyKind::Inferred)]),
            record("unknown", vec![dep("source", DependencyKind::Unknown)]),
        ],
    };
    let output = reassessment(&request).unwrap();
    assert_eq!(output.affected.len(), 4);
    for item in &output.affected {
        assert_eq!(item.reasons[0].changed_record_id, "source");
        assert_eq!(item.reasons[0].via_record_id, "source");
    }
    assert_eq!(
        output
            .affected
            .iter()
            .find(|r| r.record_id == "unknown")
            .unwrap()
            .reasons[0]
            .dependency_kind,
        DependencyKind::Unknown
    );
    assert!(!encode_reassessment_report(&output)
        .unwrap()
        .windows(b"DerivesFrom".len())
        .any(|w| w == b"DerivesFrom"));
}

#[test]
fn multiple_changed_roots_keep_separate_reasons_and_prior_review_state() {
    let mut conclusion = record(
        "conclusion",
        vec![
            dep("a", DependencyKind::Declared),
            dep("b", DependencyKind::Unknown),
        ],
    );
    conclusion.needs_reassessment = true;
    let request = ReassessmentRequest {
        schema_version: 1,
        records: vec![record("a", vec![]), record("b", vec![]), conclusion],
        changed_record_ids: vec!["b".into(), "a".into()],
    };
    let output = reassessment(&request).unwrap();
    assert_eq!(output.affected.len(), 1);
    assert!(output.affected[0].prior_needs_reassessment);
    assert_eq!(
        output.affected[0]
            .reasons
            .iter()
            .map(|r| r.changed_record_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "b"]
    );
}

#[test]
fn traversal_is_deterministic_and_avoids_duplicate_notifications() {
    let request = ReassessmentRequest {
        schema_version: 1,
        records: vec![
            record("s", vec![]),
            record("a", vec![dep("s", DependencyKind::Declared)]),
            record("b", vec![dep("s", DependencyKind::Declared)]),
            record(
                "c",
                vec![
                    dep("b", DependencyKind::Unknown),
                    dep("a", DependencyKind::Inferred),
                ],
            ),
        ],
        changed_record_ids: vec!["s".into()],
    };
    let original = reassessment(&request).unwrap();
    let mut reordered = request.clone();
    reordered.records.reverse();
    for record in &mut reordered.records {
        record.dependencies.reverse();
    }
    let other = reassessment(&reordered).unwrap();
    assert_eq!(original.affected, other.affected);
    assert_ne!(
        original.input_sha256, other.input_sha256,
        "input sequence bytes remain bound even where traversal is equivalent"
    );
    let c = original
        .affected
        .iter()
        .find(|r| r.record_id == "c")
        .unwrap();
    assert_eq!(c.reasons.len(), 1);
    assert_eq!(c.reasons[0].via_record_id, "a");
}

#[test]
fn empty_change_is_a_truthful_noop() {
    let mut request = decode_reassessment_request(FIXTURE).unwrap();
    request.changed_record_ids.clear();
    let output = reassessment(&request).unwrap();
    assert!(output.affected.is_empty());
    assert_eq!(output.unchanged_record_ids.len(), 4);
}

#[test]
fn invalid_graph_identity_and_unsupported_schema_are_rejected() {
    let good = decode_reassessment_request(FIXTURE).unwrap();
    let mut request = good.clone();
    request.schema_version = 2;
    assert!(reassessment(&request).is_err());
    request = good.clone();
    request.records.push(request.records[0].clone());
    assert!(reassessment(&request).is_err());
    request = good.clone();
    request.records[1].dependencies[0].record_id = "missing".into();
    assert!(reassessment(&request).is_err());
    request = good.clone();
    request.records[1].dependencies[0].record_id = "conclusion".into();
    assert!(reassessment(&request).is_err());
    request = good.clone();
    request.changed_record_ids.push("premise".into());
    assert!(reassessment(&request).is_err());
    request = good;
    request.records[0].content_sha256 = "unknown".into();
    assert!(reassessment(&request).is_err());
}

#[test]
fn canonical_reassessment_rejects_unknown_fields_and_duplicate_keys() {
    assert_eq!(
        encode_reassessment_request(&decode_reassessment_request(FIXTURE).unwrap()).unwrap(),
        FIXTURE
    );
    let duplicate = String::from_utf8(FIXTURE.to_vec()).unwrap().replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(decode_reassessment_request(duplicate.as_bytes()).is_err());
    let mut value: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    value["records"][0]["secret_extra"] = serde_json::json!("do not ignore");
    assert!(decode_reassessment_request(&serde_json::to_vec(&value).unwrap()).is_err());
}
