//! T-P.6: State reconstruction / replay determinism test.
//!
//! Verifies that replaying EvolutionRecords from an initial state
//! reconstructs the exact same final state (same state_hash).

use sagrada_core::merkle;
use sagrada_core::types::*;
use sagrada_core::ApplyContext;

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

/// Build a 15-operation knowledge state with Assert, Relate, Refine, Retract.
fn build_test_chain() -> (KnowledgeState, Vec<EvolutionRecord>) {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();

    // 1-4: Assert four concepts
    for (term, def) in [
        ("alpha", "first concept"),
        ("beta", "second concept"),
        ("gamma", "third concept"),
        ("delta", "fourth concept"),
    ] {
        let op = EvolutionOperation::Assert {
            concept: Concept::new(term, def),
        };
        let ctx = threaded_ctx(&records);
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        records.push(record);
        state = new_state;
    }

    // 5: Relate alpha -> beta (Enables)
    let alpha_id = state
        .concepts
        .values()
        .find(|c| c.term == "alpha")
        .unwrap()
        .id
        .clone();
    let beta_id = state
        .concepts
        .values()
        .find(|c| c.term == "beta")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: alpha_id.clone(),
            to_concept: beta_id.clone(),
            relation_type: RelationType::Enables,
            evidence: vec![],
            confidence: 1.0,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 6: Relate gamma -> delta (DerivesFrom)
    let gamma_id = state
        .concepts
        .values()
        .find(|c| c.term == "gamma")
        .unwrap()
        .id
        .clone();
    let delta_id = state
        .concepts
        .values()
        .find(|c| c.term == "delta")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: gamma_id.clone(),
            to_concept: delta_id.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 0.9,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 7: Refine alpha
    let op = EvolutionOperation::Refine {
        concept_id: alpha_id.clone(),
        new_definition: "first concept — refined with more detail".into(),
        evidence: vec![],
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 8: Assert epsilon
    let op = EvolutionOperation::Assert {
        concept: Concept::new("epsilon", "fifth concept"),
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 9: Retract delta
    let op = EvolutionOperation::Retract {
        concept_id: delta_id,
        reason: RetractionReason::UserExplicit,
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 10: Assert zeta
    let op = EvolutionOperation::Assert {
        concept: Concept::new("zeta", "sixth concept"),
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 11: Relate epsilon -> beta (Exemplifies)
    let epsilon_id = state
        .concepts
        .values()
        .find(|c| c.term == "epsilon")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: epsilon_id.clone(),
            to_concept: beta_id.clone(),
            relation_type: RelationType::Exemplifies,
            evidence: vec![],
            confidence: 0.7,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 12: Restructure — 2 nodes
    let structure_hash = state.structure_hash();
    let n1 = StructureNodeId::new();
    let n2 = StructureNodeId::new();
    let op = EvolutionOperation::Restructure {
        old_structure_hash: structure_hash,
        new_nodes: vec![
            StructureNode {
                id: n1.clone(),
                title: "Overview".into(),
                node_type: "section".into(),
                parent: None,
                position: 0,
                content_hash: Hash::zero(),
                concept_refs: vec![alpha_id.clone()],
            },
            StructureNode {
                id: n2,
                title: "Details".into(),
                node_type: "section".into(),
                parent: Some(n1),
                position: 1,
                content_hash: Hash::zero(),
                concept_refs: vec![beta_id.clone(), epsilon_id],
            },
        ],
        justification: "initial outline".into(),
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 13: Refine gamma
    let op = EvolutionOperation::Refine {
        concept_id: gamma_id,
        new_definition: "third concept — updated after restructure".into(),
        evidence: vec![EvidenceRef {
            turn_number: 10,
            text_excerpt: "user clarified gamma".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        }],
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 14: Assert eta
    let op = EvolutionOperation::Assert {
        concept: Concept::new("eta", "seventh concept"),
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    // 15: Relate zeta -> eta (Subsumes)
    let zeta_id = state
        .concepts
        .values()
        .find(|c| c.term == "zeta")
        .unwrap()
        .id
        .clone();
    let eta_id = state
        .concepts
        .values()
        .find(|c| c.term == "eta")
        .unwrap()
        .id
        .clone();
    let op = EvolutionOperation::Relate {
        relation: Relation {
            id: RelationId::new(),
            from_concept: zeta_id,
            to_concept: eta_id,
            relation_type: RelationType::Subsumes,
            evidence: vec![],
            confidence: 1.0,
                        source_document: None,
                        classification_confidence: None,
        },
    };
    let ctx = threaded_ctx(&records);
    let (new_state, record) = state.apply(&op, &ctx).unwrap();
    records.push(record);
    state = new_state;

    (state, records)
}

#[test]
fn reconstruct_matches_final_state() {
    let (final_state, records) = build_test_chain();

    // Reconstruct from empty initial state + records
    let initial_state = KnowledgeState::new();
    let reconstructed =
        merkle::reconstruct_state(&initial_state, &records, &Hash::zero()).unwrap();

    // State hashes must match exactly
    assert_eq!(
        final_state.state_hash(),
        reconstructed.state_hash(),
        "reconstructed state hash must match original"
    );

    // Same concept count
    assert_eq!(final_state.concept_count(), reconstructed.concept_count());

    // Same relation count
    assert_eq!(final_state.relation_count(), reconstructed.relation_count());

    // Same structure count
    assert_eq!(
        final_state.structure_count(),
        reconstructed.structure_count()
    );
}

#[test]
fn reconstruct_verifies_chain_during_replay() {
    let (_final_state, records) = build_test_chain();

    // Reconstruction internally verifies chain + state hashes at each step
    let initial_state = KnowledgeState::new();
    let result = merkle::reconstruct_state(&initial_state, &records, &Hash::zero());
    assert!(result.is_ok(), "reconstruction should succeed for valid chain");
}

#[test]
fn reconstruct_detects_tampered_record() {
    let (_final_state, mut records) = build_test_chain();

    // Tamper with record 7's resulting_state_hash
    records[7].resulting_state_hash = Hash::zero();

    let initial_state = KnowledgeState::new();
    let result = merkle::reconstruct_state(&initial_state, &records, &Hash::zero());
    assert!(result.is_err(), "tampered records should fail reconstruction");
}

#[test]
fn reconstruct_empty_records_returns_initial_state() {
    let initial_state = KnowledgeState::new();
    let reconstructed =
        merkle::reconstruct_state(&initial_state, &[], &Hash::zero()).unwrap();
    assert_eq!(initial_state.state_hash(), reconstructed.state_hash());
}

#[test]
fn reconstruct_single_record() {
    let state = KnowledgeState::new();
    let op = EvolutionOperation::Assert {
        concept: Concept::new("solo", "single concept"),
    };
    let ctx = ApplyContext {
        source: OperationSource::UserExplicit,
        previous_chain_hash: Hash::zero(),
        timestamp: None,
    };
    let (new_state, record) = state.apply(&op, &ctx).unwrap();

    let initial = KnowledgeState::new();
    let reconstructed =
        merkle::reconstruct_state(&initial, &[record], &Hash::zero()).unwrap();
    assert_eq!(new_state.state_hash(), reconstructed.state_hash());
}

#[test]
fn chain_verification_and_reconstruction_agree() {
    let (final_state, records) = build_test_chain();

    // Chain verification passes
    let chain_result = merkle::verify_chain(&records, &Hash::zero()).unwrap();
    assert!(chain_result.chain_valid);

    // State continuity passes
    let initial_hash = KnowledgeState::new().state_hash();
    merkle::verify_state_continuity(&records, &initial_hash).unwrap();

    // Reconstruction produces same state
    let reconstructed =
        merkle::reconstruct_state(&KnowledgeState::new(), &records, &Hash::zero()).unwrap();
    assert_eq!(final_state.state_hash(), reconstructed.state_hash());
}
