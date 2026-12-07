//! Shared test helpers for integration tests.

use sagrada_core::types::*;
use sagrada_core::ApplyContext;

/// Build a threaded ApplyContext from the last record's chain_hash.
pub fn threaded_ctx(records: &[EvolutionRecord]) -> ApplyContext {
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
/// Extended version: generates ALL NINE operations.
/// - If no concepts exist: Assert a new one
/// - seed % 11 dispatches: Assert, Relate, Refine, Retract, Revise-setup, Revise, Restructure,
///   Merge, Split, Reinforce, Assert
///
/// It used to dispatch on `seed % 8` over only six, so **Merge, Split and Reinforce were generated
/// by no property test anywhere** — and behind that single gap sat the worst defect this crate has
/// had: Merge and Split minted random UUIDs and wall-clock timestamps inside the transition, so
/// their records could not be replayed at all, while `verify_chain` reported the chain intact.
/// `proptest_reconstruction` finds it on contact once these arms exist (minimal failing input
/// seed=0, op_count=11), which is why the generator repair and the operator fix are one commit.
pub fn generate_op_extended(state: &KnowledgeState, seed: usize) -> EvolutionOperation {
    let active: Vec<&Concept> = state
        .concepts
        .values()
        .filter(|c| c.status == ConceptStatus::Active)
        .collect();

    if active.is_empty() {
        return EvolutionOperation::Assert {
            concept: Concept::new(
                format!("concept_{}", seed),
                format!("definition for concept {}", seed),
            ),
        };
    }

    // Find existing Contradicts relations for potential Revise
    let contradicts_pair: Option<(&ConceptId, &ConceptId)> = state
        .relations
        .values()
        .find(|r| r.relation_type == RelationType::Contradicts)
        .map(|r| (&r.from_concept, &r.to_concept));

    match seed % 11 {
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
        4 if active.len() >= 2 => {
            // Set up Contradicts relation (preparation for Revise)
            let from = active[seed % active.len()].id.clone();
            let to = active[(seed / 3 + 1) % active.len()].id.clone();
            if from == to {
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
                        relation_type: RelationType::Contradicts,
                        evidence: vec![],
                        confidence: 1.0,
                        source_document: None,
                        classification_confidence: None,
                    },
                }
            }
        }
        5 if contradicts_pair.is_some() => {
            // Revise: use an existing Contradicts relation
            let (from, to) = contradicts_pair.unwrap();
            // Revise the 'from' concept with 'to' in conflict_set
            EvolutionOperation::Revise {
                concept_id: from.clone(),
                new_definition: format!("revised definition v{}", seed),
                conflict_set: vec![to.clone()],
                evidence: vec![],
            }
        }
        6 => {
            // Restructure: replace structure with a single new node
            let new_node = StructureNode {
                id: StructureNodeId::new(),
                title: format!("Section {}", seed),
                node_type: "section".into(),
                parent: None,
                position: 0,
                content_hash: Hash::zero(),
                concept_refs: vec![],
            };
            EvolutionOperation::Restructure {
                old_structure_hash: state.structure_hash(),
                new_nodes: vec![new_node],
                justification: format!("reorganize v{}", seed),
            }
        }
        7 if active.len() >= 2 => {
            // Merge two distinct Active concepts.
            let a = &active[seed % active.len()];
            let b = &active[(seed + 1) % active.len()];
            if a.id == b.id {
                // Degenerate pick — fall back to something always legal.
                EvolutionOperation::Reinforce {
                    concept_id: a.id.clone(),
                    evidence: vec![],
                }
            } else {
                EvolutionOperation::Merge {
                    concept_ids: vec![a.id.clone(), b.id.clone()],
                    merged_term: format!("merged_{}", seed),
                    merged_definition: format!("merged definition {}", seed),
                    evidence: vec![],
                }
            }
        }
        8 => {
            // Split an Active concept into two.
            let target = &active[seed % active.len()];
            EvolutionOperation::Split {
                concept_id: target.id.clone(),
                new_concepts: vec![
                    (format!("split_{}_a", seed), format!("first half {}", seed)),
                    (format!("split_{}_b", seed), format!("second half {}", seed)),
                ],
                evidence: vec![],
            }
        }
        9 => {
            // Reinforce an Active concept.
            let target = &active[seed % active.len()];
            EvolutionOperation::Reinforce {
                concept_id: target.id.clone(),
                evidence: vec![],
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

/// Build a random chain of operations with error recovery.
///
/// If an operation fails (e.g., cycle detection, retract last concept),
/// falls back to Assert.
pub fn build_random_chain(
    seed: u64,
    op_count: usize,
) -> (KnowledgeState, Vec<EvolutionRecord>) {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();

    for i in 0..op_count {
        let combined_seed = (seed as usize).wrapping_mul(31).wrapping_add(i);
        let op = generate_op_extended(&state, combined_seed);
        let ctx = threaded_ctx(&records);

        match state.apply(&op, &ctx) {
            Ok((new_state, record)) => {
                records.push(record);
                state = new_state;
            }
            Err(_) => {
                // Fall back to Assert on any error
                let fallback = EvolutionOperation::Assert {
                    concept: Concept::new(
                        format!("fallback_{}", combined_seed),
                        format!("fallback definition {}", combined_seed),
                    ),
                };
                let (new_state, record) = state.apply(&fallback, &ctx).unwrap();
                records.push(record);
                state = new_state;
            }
        }
    }

    (state, records)
}
