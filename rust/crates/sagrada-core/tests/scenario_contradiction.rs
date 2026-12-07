//! T-P.4: Repeated contradictions scenario replay.
//!
//! Simulates a user's evolving understanding where concepts repeatedly
//! contradict each other and get revised. Tests AGM revision postulates
//! under stress: Contradicts relations are created, then Revise resolves them.

use sagrada_core::merkle;
use sagrada_core::types::*;
use sagrada_core::{check_agm_compliance, AgmReport, ApplyContext, PostulateResult};

/// Build a threaded ApplyContext from the last record's chain_hash.
fn threaded_ctx(records: &[EvolutionRecord]) -> ApplyContext {
    let previous_chain_hash = records
        .last()
        .map(|r| r.chain_hash.clone())
        .unwrap_or_else(Hash::zero);
    ApplyContext {
        source: OperationSource::UserExplicit,
        previous_chain_hash,
        timestamp: None,
    }
}

fn assert_agm_ok(report: &AgmReport) {
    assert!(
        matches!(report.closure, PostulateResult::Satisfied),
        "Closure violated: {:?}",
        report.closure
    );
    assert!(
        matches!(report.success, PostulateResult::Satisfied),
        "Success violated: {:?}",
        report.success
    );
    assert!(
        report.minimality_score >= 0.0 && report.minimality_score <= 1.0,
        "Minimality out of range: {}",
        report.minimality_score
    );
}

fn find_id(state: &KnowledgeState, term: &str) -> ConceptId {
    state
        .concepts
        .values()
        .find(|c| c.term == term && c.status == ConceptStatus::Active)
        .unwrap_or_else(|| panic!("concept '{}' not found", term))
        .id
        .clone()
}

#[test]
fn scenario_contradiction_evolution() {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();

    // 1. Assert initial understanding: "learning_style" is visual
    let op = EvolutionOperation::Assert {
        concept: Concept::new("learning_style", "people learn best visually"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 2. Assert contradicting evidence
    let op = EvolutionOperation::Assert {
        concept: Concept::new("kinesthetic_learning", "hands-on practice is most effective"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 3. Mark contradiction
    let ls_id = find_id(&state, "learning_style");
    let kl_id = find_id(&state, "kinesthetic_learning");
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: ls_id.clone(),
            to_concept: kl_id.clone(),
            relation_type: RelationType::Contradicts,
            evidence: vec![EvidenceRef {
                turn_number: 2,
                text_excerpt: "research contradicts visual-only learning".into(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: None,
                extractor: None,
            }],
            confidence: 0.8,
            source_document: None,
            classification_confidence: None,
        },
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // Verify consistency is violated (active Contradicts between two active concepts)
    let consistency_report = check_agm_compliance(
        &KnowledgeState::new(), // dummy before
        &EvolutionOperation::Assert {
            concept: Concept::new("dummy", "dummy"),
        },
        &state,
    );
    assert!(
        matches!(
            consistency_report.consistency,
            PostulateResult::Violated(_)
        ),
        "State with active Contradicts should violate consistency"
    );

    // 4. Revise learning_style to resolve contradiction
    let op = EvolutionOperation::Revise {
        concept_id: ls_id.clone(),
        new_definition: "learning is multimodal; visual aids enhance but don't replace practice"
            .into(),
        conflict_set: vec![kl_id.clone()],
        evidence: vec![EvidenceRef {
            turn_number: 3,
            text_excerpt: "meta-analysis shows multimodal approach".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        }],
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    let report = check_agm_compliance(&state, &op, &new_state);
    assert_agm_ok(&report);
    // Vacuity should be satisfied (there was a real Contradicts relation)
    assert!(
        matches!(report.vacuity, PostulateResult::Satisfied),
        "Vacuity should be satisfied when Contradicts existed: {:?}",
        report.vacuity
    );
    records.push(record);
    state = new_state;

    // Verify the Contradicts relation was removed by Revise
    let contradicts_count = state
        .relations
        .values()
        .filter(|r| r.relation_type == RelationType::Contradicts)
        .count();
    assert_eq!(
        contradicts_count, 0,
        "Revise should remove Contradicts relations"
    );

    // 5. Assert new concept that will also conflict
    let op = EvolutionOperation::Assert {
        concept: Concept::new(
            "spaced_repetition",
            "memory is best reinforced through timed intervals",
        ),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 6. Relate: spaced_repetition contradicts kinesthetic_learning (partially)
    let sr_id = find_id(&state, "spaced_repetition");
    let kl_id = find_id(&state, "kinesthetic_learning");
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: sr_id.clone(),
            to_concept: kl_id.clone(),
            relation_type: RelationType::Contradicts,
            evidence: vec![],
            confidence: 0.6,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 7. Revise kinesthetic_learning to resolve second contradiction
    let op = EvolutionOperation::Revise {
        concept_id: kl_id.clone(),
        new_definition:
            "hands-on practice is effective when combined with spaced review sessions".into(),
        conflict_set: vec![sr_id.clone()],
        evidence: vec![],
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    let report = check_agm_compliance(&state, &op, &new_state);
    assert_agm_ok(&report);
    assert!(matches!(report.vacuity, PostulateResult::Satisfied));
    records.push(record);
    state = new_state;

    // 8. Assert a higher-level synthesis
    let op = EvolutionOperation::Assert {
        concept: Concept::new(
            "learning_framework",
            "integrated framework combining visual, kinesthetic, and spaced repetition",
        ),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 9. Relate learning_framework subsumes learning_style
    let lf_id = find_id(&state, "learning_framework");
    let ls_id = find_id(&state, "learning_style");
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: lf_id.clone(),
            to_concept: ls_id.clone(),
            relation_type: RelationType::Subsumes,
            evidence: vec![],
            confidence: 1.0,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 10. Relate learning_framework subsumes kinesthetic_learning
    let kl_id = find_id(&state, "kinesthetic_learning");
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: lf_id.clone(),
            to_concept: kl_id,
            relation_type: RelationType::Subsumes,
            evidence: vec![],
            confidence: 1.0,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 11. Relate learning_framework subsumes spaced_repetition
    let sr_id = find_id(&state, "spaced_repetition");
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: lf_id.clone(),
            to_concept: sr_id,
            relation_type: RelationType::Subsumes,
            evidence: vec![],
            confidence: 1.0,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 12. Refine the framework definition
    let op = EvolutionOperation::Refine {
        concept_id: lf_id.clone(),
        new_definition: "evidence-based learning framework: visual scaffolding -> hands-on practice -> spaced review cycles".into(),
        evidence: vec![EvidenceRef {
            turn_number: 8,
            text_excerpt: "synthesized all evidence into coherent framework".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        }],
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // -- Final assertions --
    assert_eq!(records.len(), 12, "exactly 12 operations");
    assert_eq!(state.concept_count(), 4, "4 concepts (all still active)");

    // No Contradicts relations should remain
    let contradicts_count = state
        .relations
        .values()
        .filter(|r| r.relation_type == RelationType::Contradicts)
        .count();
    assert_eq!(
        contradicts_count, 0,
        "all contradictions should be resolved"
    );

    // Consistency should be satisfied in final state
    let final_report = check_agm_compliance(
        &KnowledgeState::new(),
        &EvolutionOperation::Assert {
            concept: Concept::new("dummy", "dummy"),
        },
        &state,
    );
    assert!(
        matches!(final_report.consistency, PostulateResult::Satisfied),
        "Final state should be consistent"
    );

    // All records produced valid hashes
    for rec in &records {
        assert_ne!(rec.resulting_state_hash, Hash::zero());
        assert_ne!(rec.chain_hash, Hash::zero());
    }

    // Chain hash verification (Phase 3)
    let result = merkle::verify_chain(&records, &Hash::zero()).unwrap();
    assert!(result.chain_valid, "chain hashes must verify");
    assert_eq!(result.records_checked, 12);

    // State continuity verification (Phase 3)
    let initial_hash = KnowledgeState::new().state_hash();
    merkle::verify_state_continuity(&records, &initial_hash).unwrap();

    // Combined verification
    merkle::verify_chain_and_continuity(&records, &Hash::zero(), &initial_hash).unwrap();
}
