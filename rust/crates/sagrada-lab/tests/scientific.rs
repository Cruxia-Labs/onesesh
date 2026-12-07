use chrono::{DateTime, Utc};
use sagrada_core::{
    Concept, ConceptId, ConceptStatus, EvolutionOperation, OperationSource, Relation, RelationId,
    RelationType, RetractionReason,
};
use sagrada_lab::*;
use serde_json::{json, Value};
use uuid::Uuid;

const EMPTY: &[u8] = include_bytes!("../fixtures/empty-history.json");
const ASSERT: &[u8] = include_bytes!("../fixtures/assert-request.json");
fn time() -> DateTime<Utc> {
    "2026-10-25T00:00:00Z".parse().unwrap()
}
fn concept(number: u128, term: &str) -> Concept {
    Concept {
        id: ConceptId::from_uuid(Uuid::from_u128(number)),
        term: term.into(),
        definition: format!("Definition of {term}"),
        confidence: 0.75,
        status: ConceptStatus::Active,
        created_at: time(),
        source_evidence: vec![],
    }
}
fn make_request(history: &[u8], operation: EvolutionOperation) -> NativeChangeRequest {
    NativeChangeRequest {
        schema_version: 1,
        profile: NATIVE_PROFILE.into(),
        history_sha256: sha256(history),
        operation,
        timestamp: time(),
        source: OperationSource::UserExplicit,
    }
}
fn apply(history: &[u8], operation: EvolutionOperation) -> ChangeArtifact {
    evaluate_change(history, &make_request(history, operation)).unwrap()
}
fn assertion() -> (NativeChangeRequest, ChangeArtifact) {
    let request = decode_request(ASSERT).unwrap();
    let result = evaluate_change(EMPTY, &request).unwrap();
    (request, result)
}

#[test]
fn shared_canonical_fixtures_roundtrip_without_admitting_truth() {
    assert_eq!(
        encode_history(&decode_history(EMPTY).unwrap()).unwrap(),
        EMPTY
    );
    assert_eq!(
        encode_request(&decode_request(ASSERT).unwrap()).unwrap(),
        ASSERT
    );
    let p = provenance(EMPTY).unwrap();
    assert_eq!(p.verified_records, 0);
    assert_eq!(p.graph.activity_count(), 0);
    assert!(p
        .limitations
        .iter()
        .any(|s| s.contains("truth is not established")));
}

#[test]
fn real_native_assertion_is_verified_and_full_state_is_retained() {
    let (request, output) = assertion();
    let bytes = encode_change(&output).unwrap();
    let verified = verify_change(EMPTY, &request, &bytes).unwrap();
    assert!(!verified.activation_authorized);
    assert_eq!(verified.verified_records, 1);
    assert_eq!(verified.artifact_sha256, sha256(&bytes));
    assert_eq!(output.provenance.graph.activity_count(), 1);
    let state = reconstruct(&encode_history(&output.history).unwrap()).unwrap();
    let id = ConceptId::from_uuid(Uuid::from_u128(1));
    assert_eq!(state.concepts[&id].confidence, 0.75);
    assert_eq!(state.state_hash().to_hex(), verified.resulting_state_hash);
    assert_eq!(
        output.full_state["concepts"][id.to_string()]["confidence"],
        0.75
    );
}

#[test]
fn repeated_evaluation_preserves_semantic_identity_without_fabricating_occurrence_identity() {
    let (request, first) = assertion();
    let second = evaluate_change(EMPTY, &request).unwrap();
    assert_eq!(first.resulting_state_hash, second.resulting_state_hash);
    assert_eq!(first.resulting_chain_hash, second.resulting_chain_hash);
    assert_eq!(first.full_state_sha256, second.full_state_sha256);
    assert_eq!(first.provenance.graph, second.provenance.graph);
    assert_ne!(first.history.records[0].id, second.history.records[0].id);
    assert_ne!(
        sha256(&encode_change(&first).unwrap()),
        sha256(&encode_change(&second).unwrap())
    );
}

#[test]
fn refinement_retains_exact_prefix_and_fresh_provenance() {
    let (_, first) = assertion();
    let original = encode_change(&first).unwrap();
    let history = encode_history(&first.history).unwrap();
    let operation = EvolutionOperation::Refine {
        concept_id: ConceptId::from_uuid(Uuid::from_u128(1)),
        new_definition:
            "Cooling improved the declared development result; confirmation remains open.".into(),
        evidence: vec![],
    };
    let request = make_request(&history, operation);
    let second = evaluate_change(&history, &request).unwrap();
    assert_eq!(second.history.records[..1], first.history.records);
    assert_eq!(encode_change(&first).unwrap(), original);
    assert_eq!(second.provenance.verified_records, 2);
    assert_eq!(second.provenance.graph.activity_count(), 2);
    assert_ne!(second.resulting_state_hash, first.resulting_state_hash);
    assert!(verify_change(&history, &request, &encode_change(&second).unwrap()).is_ok());
}

#[test]
fn native_revision_conflict_rules_are_used_instead_of_generic_reassessment() {
    let (_, first) = assertion();
    let history = encode_history(&first.history).unwrap();
    let id = ConceptId::from_uuid(Uuid::from_u128(1));
    let invalid = make_request(
        &history,
        EvolutionOperation::Revise {
            concept_id: id.clone(),
            new_definition: "Unqualified revision".into(),
            conflict_set: vec![],
            evidence: vec![],
        },
    );
    assert!(matches!(
        evaluate_change(&history, &invalid),
        Err(Error::Native(_))
    ));
    let other = concept(2, "opposing_hypothesis");
    let second = apply(
        &history,
        EvolutionOperation::Assert {
            concept: other.clone(),
        },
    );
    let relation = Relation {
        id: RelationId::from_uuid(Uuid::from_u128(3)),
        from_concept: id.clone(),
        to_concept: other.id.clone(),
        relation_type: RelationType::Contradicts,
        evidence: vec![],
        confidence: 0.5,
        source_document: Some("generated-evidence-1".into()),
        classification_confidence: Some(0.6),
    };
    let third = apply(
        &encode_history(&second.history).unwrap(),
        EvolutionOperation::Relate { relation },
    );
    let third_bytes = encode_history(&third.history).unwrap();
    let request = make_request(
        &third_bytes,
        EvolutionOperation::Revise {
            concept_id: id,
            new_definition: "Declared contradiction resolved under revised account.".into(),
            conflict_set: vec![other.id],
            evidence: vec![],
        },
    );
    let fourth = evaluate_change(&third_bytes, &request).unwrap();
    assert_eq!(third.full_state["relations"].as_object().unwrap().len(), 1);
    assert_eq!(fourth.full_state["relations"].as_object().unwrap().len(), 0);
    assert_eq!(fourth.history.records[..3], third.history.records);
    assert!(verify_change(&third_bytes, &request, &encode_change(&fourth).unwrap()).is_ok());
}

#[test]
fn explicit_retraction_remains_an_operation_not_reassessment() {
    let (_, first) = assertion();
    let history = encode_history(&first.history).unwrap();
    let output = apply(
        &history,
        EvolutionOperation::Retract {
            concept_id: ConceptId::from_uuid(Uuid::from_u128(1)),
            reason: RetractionReason::UserExplicit,
        },
    );
    let state = reconstruct(&encode_history(&output.history).unwrap()).unwrap();
    assert!(
        state.concepts.is_empty()
            || state.concepts[&ConceptId::from_uuid(Uuid::from_u128(1))].status
                != ConceptStatus::Active
    );
    assert_eq!(output.history.records.len(), 2);
}

#[test]
fn whole_source_bytes_and_request_context_are_bound() {
    let (request, output) = assertion();
    let encoded = encode_change(&output).unwrap();
    let mut changed = request.clone();
    changed.timestamp = "2026-10-25T00:00:01Z".parse().unwrap();
    assert!(verify_change(EMPTY, &changed, &encoded).is_err());
    changed = request.clone();
    changed.source = OperationSource::UserImplicit;
    assert!(verify_change(EMPTY, &changed, &encoded).is_err());
    changed = request;
    changed.history_sha256 = "f".repeat(64);
    assert!(evaluate_change(EMPTY, &changed).is_err());
    let mut whitespace = EMPTY.to_vec();
    whitespace.push(b'\n');
    assert!(decode_history(&whitespace).is_err());
}

#[test]
fn tampering_full_state_prefix_or_provenance_is_rejected() {
    let (request, output) = assertion();
    let mut changed = output.clone();
    changed.full_state["concepts"]["00000000-0000-0000-0000-000000000001"]["source_evidence"] =
        json!([{"invented":"source"}]);
    assert!(verify_change(EMPTY, &request, &encode_change(&changed).unwrap()).is_err());
    changed = output.clone();
    changed.provenance.graph.relations.clear();
    assert!(verify_change(EMPTY, &request, &encode_change(&changed).unwrap()).is_err());
    changed = output.clone();
    changed.history.records[0].chain_hash = sagrada_core::Hash::zero();
    assert!(verify_change(EMPTY, &request, &encode_change(&changed).unwrap()).is_err());
    let history = encode_history(&output.history).unwrap();
    let request2 = make_request(
        &history,
        EvolutionOperation::Refine {
            concept_id: ConceptId::from_uuid(Uuid::from_u128(1)),
            new_definition: "New account".into(),
            evidence: vec![],
        },
    );
    let mut next = evaluate_change(&history, &request2).unwrap();
    next.history.records[0].id = sagrada_core::RecordId::from_uuid(Uuid::from_u128(99));
    assert!(verify_change(&history, &request2, &encode_change(&next).unwrap()).is_err());
}

#[test]
fn unknown_profile_duplicate_keys_unknown_native_fields_and_nonfinite_values_fail() {
    let mut request = decode_request(ASSERT).unwrap();
    request.profile = "buto_horn_repair_v1".into();
    assert!(matches!(
        evaluate_change(EMPTY, &request),
        Err(Error::Unsupported(_))
    ));
    let duplicate = String::from_utf8(ASSERT.to_vec()).unwrap().replacen(
        "\"profile\":",
        "\"profile\":\"native_explicit_v1\",\"profile\":",
        1,
    );
    assert!(decode_request(duplicate.as_bytes()).is_err());
    let mut v: Value = serde_json::from_slice(ASSERT).unwrap();
    v["operation"]["Assert"]["concept"]["ignored_metadata"] = json!("cannot disappear");
    assert!(decode_request(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut bad = concept(9, "nonfinite");
    bad.confidence = f64::NAN;
    assert!(encode_request(&make_request(
        EMPTY,
        EvolutionOperation::Assert { concept: bad }
    ))
    .is_err());
}

#[test]
fn nonfinite_optional_relation_metadata_cannot_turn_into_null() {
    let relation = Relation {
        id: RelationId::from_uuid(Uuid::from_u128(3)),
        from_concept: ConceptId::from_uuid(Uuid::from_u128(1)),
        to_concept: ConceptId::from_uuid(Uuid::from_u128(2)),
        relation_type: RelationType::Supports,
        evidence: vec![],
        confidence: 0.8,
        source_document: None,
        classification_confidence: Some(f64::INFINITY),
    };
    assert!(encode_request(&make_request(
        EMPTY,
        EvolutionOperation::Relate { relation }
    ))
    .is_err());
}

#[test]
fn oversized_or_excessively_nested_artifacts_are_rejected() {
    assert!(decode_history(&vec![b' '; MAX_ARTIFACT_BYTES + 1]).is_err());
    let nested = format!("{}0{}", "[".repeat(66), "]".repeat(66));
    assert!(decode_request(nested.as_bytes()).is_err());
}

#[test]
fn supplied_justification_tampering_is_rejected_even_with_fresh_outer_hashes() {
    let (first_request, first) = assertion();
    let original_history = encode_history(&first.history).unwrap();
    let original_chain = first.history.records[0].chain_hash.clone();
    assert_ne!(
        first.history.records[0].justification.minimality_score,
        0.125
    );

    let mut tampered_first = first.clone();
    tampered_first.history.records[0]
        .justification
        .minimality_score = 0.125;
    assert_eq!(tampered_first.history.records[0].chain_hash, original_chain);
    let tampered_history = encode_history(&tampered_first.history).unwrap();
    tampered_first.provenance.history_sha256 = sha256(&tampered_history);

    assert!(reconstruct(&tampered_history).is_err());
    assert!(provenance(&tampered_history).is_err());
    assert!(verify_change(
        EMPTY,
        &first_request,
        &encode_change(&tampered_first).unwrap()
    )
    .is_err());

    let operation = EvolutionOperation::Refine {
        concept_id: ConceptId::from_uuid(Uuid::from_u128(1)),
        new_definition: "Follow-up hypothesis, requiring verified source history.".into(),
        evidence: vec![],
    };
    let tampered_request = make_request(&tampered_history, operation.clone());
    assert_eq!(tampered_request.history_sha256, sha256(&tampered_history));
    assert!(evaluate_change(&tampered_history, &tampered_request).is_err());

    // Also bind an altered input prefix consistently into a later candidate.
    // Verification must inspect the supplied native chain, not rely only on
    // matching outer hashes, operation replay or equality of the two prefixes.
    let valid_request = make_request(&original_history, operation);
    let mut child = evaluate_change(&original_history, &valid_request).unwrap();
    child.history.records[0].justification.minimality_score = 0.125;
    child.input_history_sha256 = sha256(&tampered_history);
    child.input_request_sha256 = sha256(&encode_request(&tampered_request).unwrap());
    child.provenance.history_sha256 = sha256(&encode_history(&child.history).unwrap());
    assert!(verify_change(
        &tampered_history,
        &tampered_request,
        &encode_change(&child).unwrap()
    )
    .is_err());
}
