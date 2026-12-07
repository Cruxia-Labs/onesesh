//! T-P.3: 15-operation product brief scenario replay.
//!
//! Simulates a user building a product requirements document through
//! iterative knowledge evolution. Exercises Assert, Relate, Refine,
//! Restructure, and Retract with AGM compliance checks.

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

#[test]
fn scenario_product_brief() {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();

    // 1. Assert user_persona
    let op = EvolutionOperation::Assert {
        concept: Concept::new("user_persona", "small business owner needing invoicing"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 2. Assert core_feature
    let op = EvolutionOperation::Assert {
        concept: Concept::new("core_feature", "automated invoice generation"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 3. Assert integration
    let op = EvolutionOperation::Assert {
        concept: Concept::new("integration", "Stripe payment gateway connection"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 4. Assert pricing_model
    let op = EvolutionOperation::Assert {
        concept: Concept::new("pricing_model", "freemium with premium tiers"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 5. Relate core_feature enables user_persona
    let persona_id = state
        .concepts
        .values()
        .find(|c| c.term == "user_persona")
        .unwrap()
        .id
        .clone();
    let feature_id = state
        .concepts
        .values()
        .find(|c| c.term == "core_feature")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: feature_id.clone(),
            to_concept: persona_id.clone(),
            relation_type: RelationType::Enables,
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

    // 6. Relate integration derives_from core_feature
    let integ_id = state
        .concepts
        .values()
        .find(|c| c.term == "integration")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: integ_id.clone(),
            to_concept: feature_id.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 0.9,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 7. Assert scalability
    let op = EvolutionOperation::Assert {
        concept: Concept::new("scalability", "must handle 10k invoices/month"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 8. Refine user_persona with more detail
    let op = EvolutionOperation::Refine {
        concept_id: persona_id.clone(),
        new_definition: "freelance consultants and small agencies (1-20 employees) needing recurring invoicing".into(),
        evidence: vec![EvidenceRef {
            turn_number: 5,
            text_excerpt: "user research showed freelancers as primary segment".into(),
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

    // 9. Restructure: create initial PRD structure
    let structure_hash = state.structure_hash();
    let overview = StructureNodeId::new();
    let features = StructureNodeId::new();
    let tech = StructureNodeId::new();
    let op = EvolutionOperation::Restructure {
        old_structure_hash: structure_hash,
        new_nodes: vec![
            StructureNode {
                id: overview.clone(),
                title: "Product Overview".into(),
                node_type: "section".into(),
                parent: None,
                position: 0,
                content_hash: Hash::zero(),
                concept_refs: vec![persona_id.clone()],
            },
            StructureNode {
                id: features.clone(),
                title: "Features".into(),
                node_type: "section".into(),
                parent: None,
                position: 1,
                content_hash: Hash::zero(),
                concept_refs: vec![feature_id.clone(), integ_id.clone()],
            },
            StructureNode {
                id: tech.clone(),
                title: "Technical Requirements".into(),
                node_type: "section".into(),
                parent: None,
                position: 2,
                content_hash: Hash::zero(),
                concept_refs: vec![],
            },
        ],
        justification: "initial PRD structure".into(),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 10. Assert competitor
    let op = EvolutionOperation::Assert {
        concept: Concept::new("competitor", "FreshBooks and Wave as main competitors"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 11. Relate competitor tension with pricing_model
    let competitor_id = state
        .concepts
        .values()
        .find(|c| c.term == "competitor")
        .unwrap()
        .id
        .clone();
    let pricing_id = state
        .concepts
        .values()
        .find(|c| c.term == "pricing_model")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: competitor_id.clone(),
            to_concept: pricing_id.clone(),
            relation_type: RelationType::Tension,
            evidence: vec![],
            confidence: 0.7,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 12. Refine pricing_model after competitive analysis
    let op = EvolutionOperation::Refine {
        concept_id: pricing_id.clone(),
        new_definition: "free tier (5 invoices/mo), pro $19/mo (unlimited), enterprise custom".into(),
        evidence: vec![],
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 13. Retract scalability (moved to non-functional requirements doc)
    let scalability_id = state
        .concepts
        .values()
        .find(|c| c.term == "scalability")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Retract {
        concept_id: scalability_id,
        reason: RetractionReason::UserExplicit,
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 14. Assert mvp_scope
    let op = EvolutionOperation::Assert {
        concept: Concept::new("mvp_scope", "invoice CRUD + Stripe connect + email delivery"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 15. Relate mvp_scope subsumes core_feature
    let mvp_id = state
        .concepts
        .values()
        .find(|c| c.term == "mvp_scope")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: mvp_id,
            to_concept: feature_id.clone(),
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

    // -- Final assertions --
    assert_eq!(records.len(), 15, "exactly 15 operations");
    assert_eq!(
        state.concept_count(),
        6,
        "6 concepts (7 asserted - 1 retracted)"
    );
    assert_eq!(state.structure_count(), 3, "3 structure nodes");
    assert!(state.relation_count() >= 4, "at least 4 relations");

    // All records have valid resulting hashes
    for rec in &records {
        assert_ne!(rec.resulting_state_hash, Hash::zero());
        assert_ne!(rec.chain_hash, Hash::zero());
    }

    // Chain hash verification (Phase 3)
    let result = merkle::verify_chain(&records, &Hash::zero()).unwrap();
    assert!(result.chain_valid, "chain hashes must verify");
    assert_eq!(result.records_checked, 15);

    // State continuity verification (Phase 3)
    let initial_hash = KnowledgeState::new().state_hash();
    merkle::verify_state_continuity(&records, &initial_hash).unwrap();

    // Combined verification
    merkle::verify_chain_and_continuity(&records, &Hash::zero(), &initial_hash).unwrap();
}
