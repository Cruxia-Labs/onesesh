//! T-P.5: Hash chain invariant test.
//!
//! Verifies that chain hashes and state continuity hold after many
//! operations, including proptest-driven random operation sequences.

use sagrada_core::merkle;
use sagrada_core::types::*;
use sagrada_core::ApplyContext;
use proptest::prelude::*;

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

/// Generate a valid operation for the given state deterministically from a seed.
///
/// Uses a simple modular dispatch:
///   - If no concepts exist: Assert a new one
///   - Otherwise pick from Assert, Relate, Refine, Retract based on seed
fn generate_op(state: &KnowledgeState, seed: usize) -> EvolutionOperation {
    let active: Vec<&Concept> = state
        .concepts
        .values()
        .filter(|c| c.status == ConceptStatus::Active)
        .collect();

    if active.is_empty() {
        // Must assert first
        return EvolutionOperation::Assert {
            concept: Concept::new(
                format!("concept_{}", seed),
                format!("definition for concept {}", seed),
            ),
        };
    }

    match seed % 5 {
        0 => {
            // Assert new concept
            EvolutionOperation::Assert {
                concept: Concept::new(
                    format!("concept_{}", seed),
                    format!("definition for concept {}", seed),
                ),
            }
        }
        1 if active.len() >= 2 => {
            // Relate two concepts (Enables — safe, no cycle risk)
            let from = active[seed % active.len()].id.clone();
            let to = active[(seed / 7 + 1) % active.len()].id.clone();
            if from == to {
                // Fallback to assert if same
                EvolutionOperation::Assert {
                    concept: Concept::new(
                        format!("concept_{}", seed),
                        format!("definition for concept {}", seed),
                    ),
                }
            } else {
                EvolutionOperation::Relate {
                    relation: Relation {
                        id: RelationId::new(),
                        from_concept: from,
                        to_concept: to,
                        relation_type: RelationType::Enables,
                        evidence: vec![],
                        confidence: 0.8,
                        source_document: None,
                        classification_confidence: None,
                    },
                }
            }
        }
        2 => {
            // Refine an existing concept
            let target = active[seed % active.len()].id.clone();
            EvolutionOperation::Refine {
                concept_id: target,
                new_definition: format!("refined definition v{}", seed),
                evidence: vec![],
            }
        }
        3 if active.len() > 2 => {
            // Retract (only if we have >2 concepts to keep things interesting)
            let target = active[seed % active.len()].id.clone();
            EvolutionOperation::Retract {
                concept_id: target,
                reason: RetractionReason::UserExplicit,
            }
        }
        _ => {
            // Default: assert new
            EvolutionOperation::Assert {
                concept: Concept::new(
                    format!("concept_{}", seed),
                    format!("definition for concept {}", seed),
                ),
            }
        }
    }
}

/// Deterministic 100-operation chain, verify chain + state continuity.
#[test]
fn invariant_chain_100_ops() {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();

    for i in 0..100 {
        let op = generate_op(&state, i);
        let ctx = threaded_ctx(&records);
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        records.push(record);
        state = new_state;
    }

    assert_eq!(records.len(), 100);

    // Chain verification
    let result = merkle::verify_chain(&records, &Hash::zero()).unwrap();
    assert!(result.chain_valid);
    assert_eq!(result.records_checked, 100);

    // State continuity
    let initial_hash = KnowledgeState::new().state_hash();
    merkle::verify_state_continuity(&records, &initial_hash).unwrap();

    // Combined
    merkle::verify_chain_and_continuity(&records, &Hash::zero(), &initial_hash).unwrap();
}

/// 1000-operation stress test.
#[test]
fn invariant_chain_1000_ops() {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();

    for i in 0..1000 {
        let op = generate_op(&state, i);
        let ctx = threaded_ctx(&records);
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        records.push(record);
        state = new_state;
    }

    assert_eq!(records.len(), 1000);

    let result = merkle::verify_chain(&records, &Hash::zero()).unwrap();
    assert!(result.chain_valid);
    assert_eq!(result.records_checked, 1000);

    let initial_hash = KnowledgeState::new().state_hash();
    merkle::verify_chain_and_continuity(&records, &Hash::zero(), &initial_hash).unwrap();
}

/// Merkle tree + proofs over a 100-op chain.
#[test]
fn invariant_merkle_proofs_100_ops() {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();

    for i in 0..100 {
        let op = generate_op(&state, i);
        let ctx = threaded_ctx(&records);
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        records.push(record);
        state = new_state;
    }

    let tree = merkle::MerkleTree::from_records(&records);
    assert_eq!(tree.leaf_count(), 100);

    // Verify proof for every leaf
    for i in 0..100 {
        let proof = tree.proof(i).expect("proof should exist");
        merkle::verify_proof(&proof, &tree.root()).unwrap();
    }
}

// Proptest: random seed, random number of ops (5-50), chain must verify.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(20))]
    #[test]
    fn proptest_chain_invariant(seed in 0u64..10000, op_count in 5usize..50) {
        let mut state = KnowledgeState::new();
        let mut records = Vec::new();

        for i in 0..op_count {
            let combined_seed = (seed as usize).wrapping_mul(31).wrapping_add(i);
            let op = generate_op(&state, combined_seed);
            let ctx = threaded_ctx(&records);
            let (new_state, record) = state.apply(&op, &ctx).unwrap();
            records.push(record);
            state = new_state;
        }

        let result = merkle::verify_chain(&records, &Hash::zero()).unwrap();
        prop_assert!(result.chain_valid);
        prop_assert_eq!(result.records_checked, op_count);

        let initial_hash = KnowledgeState::new().state_hash();
        merkle::verify_state_continuity(&records, &initial_hash).unwrap();
    }
}
