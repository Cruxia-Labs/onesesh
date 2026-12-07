//! T-P.2: 20-operation novel writing session scenario replay.
//!
//! Simulates a user building a novel outline through iterative knowledge evolution.
//! Exercises all six operation types and verifies AGM compliance at each step.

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
        matches!(
            report.consistency,
            PostulateResult::Satisfied | PostulateResult::NotApplicable
        ),
        "Consistency violated: {:?}",
        report.consistency
    );
    assert!(
        report.minimality_score >= 0.0 && report.minimality_score <= 1.0,
        "Minimality out of range: {}",
        report.minimality_score
    );
}

#[test]
fn scenario_novel_writing_session() {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();

    // 1. Assert protagonist
    let op = EvolutionOperation::Assert {
        concept: Concept::new("protagonist", "main character of the novel"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    let report = check_agm_compliance(&state, &op, &new_state);
    assert_agm_ok(&report);
    records.push(record);
    state = new_state;

    // 2. Assert antagonist
    let op = EvolutionOperation::Assert {
        concept: Concept::new("antagonist", "opposing force to the protagonist"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 3. Assert setting
    let op = EvolutionOperation::Assert {
        concept: Concept::new("setting", "dystopian future city"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 4. Assert theme
    let op = EvolutionOperation::Assert {
        concept: Concept::new("theme", "the cost of freedom"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 5. Relate protagonist-antagonist tension
    let protag_id = state
        .concepts
        .values()
        .find(|c| c.term == "protagonist")
        .unwrap()
        .id
        .clone();
    let antag_id = state
        .concepts
        .values()
        .find(|c| c.term == "antagonist")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: protag_id.clone(),
            to_concept: antag_id.clone(),
            relation_type: RelationType::Tension,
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

    // 6. Relate setting-theme enables
    let setting_id = state
        .concepts
        .values()
        .find(|c| c.term == "setting")
        .unwrap()
        .id
        .clone();
    let theme_id = state
        .concepts
        .values()
        .find(|c| c.term == "theme")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: setting_id.clone(),
            to_concept: theme_id.clone(),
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

    // 7. Assert plot_twist
    let op = EvolutionOperation::Assert {
        concept: Concept::new("plot_twist", "protagonist discovers hidden truth"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 8. Relate plot_twist derives_from theme
    let twist_id = state
        .concepts
        .values()
        .find(|c| c.term == "plot_twist")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: twist_id.clone(),
            to_concept: theme_id.clone(),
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

    // 9. Refine protagonist definition
    let op = EvolutionOperation::Refine {
        concept_id: protag_id.clone(),
        new_definition: "reluctant hero forced into rebellion".into(),
        evidence: vec![EvidenceRef {
            turn_number: 3,
            text_excerpt: "user decided on reluctant hero archetype".into(),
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

    // 10. Assert conflict
    let op = EvolutionOperation::Assert {
        concept: Concept::new("conflict", "freedom vs security"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 11. Relate conflict exemplifies theme
    let conflict_id = state
        .concepts
        .values()
        .find(|c| c.term == "conflict")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: conflict_id.clone(),
            to_concept: theme_id.clone(),
            relation_type: RelationType::Exemplifies,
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

    // 12. Assert mentor
    let op = EvolutionOperation::Assert {
        concept: Concept::new("mentor", "wise elder who guides protagonist"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 13. Relate mentor subsumes theme
    let mentor_id = state
        .concepts
        .values()
        .find(|c| c.term == "mentor")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: mentor_id.clone(),
            to_concept: protag_id.clone(),
            relation_type: RelationType::Enables,
            evidence: vec![],
            confidence: 0.8,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 14. Restructure: create initial outline
    let structure_hash = state.structure_hash();
    let ch1 = StructureNodeId::new();
    let ch2 = StructureNodeId::new();
    let ch3 = StructureNodeId::new();
    let op = EvolutionOperation::Restructure {
        old_structure_hash: structure_hash,
        new_nodes: vec![
            StructureNode {
                id: ch1.clone(),
                title: "Act I: Setup".into(),
                node_type: "act".into(),
                parent: None,
                position: 0,
                content_hash: Hash::zero(),
                concept_refs: vec![protag_id.clone(), setting_id.clone()],
            },
            StructureNode {
                id: ch2.clone(),
                title: "Act II: Confrontation".into(),
                node_type: "act".into(),
                parent: None,
                position: 1,
                content_hash: Hash::zero(),
                concept_refs: vec![antag_id.clone(), conflict_id.clone()],
            },
            StructureNode {
                id: ch3.clone(),
                title: "Act III: Resolution".into(),
                node_type: "act".into(),
                parent: None,
                position: 2,
                content_hash: Hash::zero(),
                concept_refs: vec![twist_id.clone(), theme_id.clone()],
            },
        ],
        justification: "three-act structure for novel outline".into(),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 15. Assert climax
    let op = EvolutionOperation::Assert {
        concept: Concept::new("climax", "final confrontation between protagonist and antagonist"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 16. Relate climax derives_from conflict
    let climax_id = state
        .concepts
        .values()
        .find(|c| c.term == "climax")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: climax_id.clone(),
            to_concept: conflict_id.clone(),
            relation_type: RelationType::DerivesFrom,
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

    // 17. Refine setting with more detail
    let op = EvolutionOperation::Refine {
        concept_id: setting_id.clone(),
        new_definition: "neo-Tokyo in 2150, a stratified megacity with forbidden zones".into(),
        evidence: vec![],
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 18. Retract mentor (decided against this character)
    let op = EvolutionOperation::Retract {
        concept_id: mentor_id.clone(),
        reason: RetractionReason::UserExplicit,
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 19. Assert ally (replacement for mentor)
    let op = EvolutionOperation::Assert {
        concept: Concept::new("ally", "street-smart hacker who aids protagonist"),
    };
    let (new_state, record) = state.apply(&op, &threaded_ctx(&records)).unwrap();
    assert_agm_ok(&check_agm_compliance(&state, &op, &new_state));
    records.push(record);
    state = new_state;

    // 20. Relate ally enables protagonist
    let ally_id = state
        .concepts
        .values()
        .find(|c| c.term == "ally")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: ally_id,
            to_concept: protag_id.clone(),
            relation_type: RelationType::Enables,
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

    // -- Final assertions --
    assert_eq!(records.len(), 20, "exactly 20 operations");
    assert_eq!(state.concept_count(), 8, "8 concepts after retract+add");
    assert!(state.relation_count() >= 6, "at least 6 relations");
    assert_eq!(state.structure_count(), 3, "3 structure nodes");

    // All records have valid resulting hashes
    for rec in &records {
        assert_ne!(rec.resulting_state_hash, Hash::zero());
        assert_ne!(rec.chain_hash, Hash::zero());
    }

    // Chain hash verification (Phase 3)
    let result = merkle::verify_chain(&records, &Hash::zero()).unwrap();
    assert!(result.chain_valid, "chain hashes must verify");
    assert_eq!(result.records_checked, 20);

    // State continuity verification (Phase 3)
    let initial_hash = KnowledgeState::new().state_hash();
    merkle::verify_state_continuity(&records, &initial_hash).unwrap();

    // Combined verification
    merkle::verify_chain_and_continuity(&records, &Hash::zero(), &initial_hash).unwrap();
}
