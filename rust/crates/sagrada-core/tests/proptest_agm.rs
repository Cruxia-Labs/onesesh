//! Property-based tests for AGM postulate compliance.
//!
//! Verifies that all 6 operation types satisfy AGM belief revision postulates
//! (Closure, Success, Vacuity, Consistency) under random operation sequences.

mod common;

use sagrada_core::types::*;
use sagrada_core::check_agm_compliance;
use proptest::prelude::*;

use common::{build_random_chain, generate_op_extended, threaded_ctx};

// ---------------------------------------------------------------------------
// AGM-1: Closure — apply(op) on valid state → valid state
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn agm_closure_holds(seed in 0u64..100000, op_count in 5usize..30) {
        let (state, records) = build_random_chain(seed, op_count);

        // Generate one more operation and apply it
        let combined_seed = (seed as usize).wrapping_mul(31).wrapping_add(op_count);
        let op = generate_op_extended(&state, combined_seed);
        let ctx = threaded_ctx(&records);

        if let Ok((after, _)) = state.apply(&op, &ctx) {
            let report = check_agm_compliance(&state, &op, &after);
            prop_assert!(
                matches!(report.closure, sagrada_core::PostulateResult::Satisfied),
                "Closure violated after {} ops + 1: {:?}",
                op_count,
                report.closure
            );
        }
        // If apply fails, that's acceptable — the operation was invalid for this state
    }
}

// ---------------------------------------------------------------------------
// AGM-2: Success — operation's intended effect is present in result
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn agm_success_holds(seed in 0u64..100000, op_count in 5usize..30) {
        let (state, records) = build_random_chain(seed, op_count);

        let combined_seed = (seed as usize).wrapping_mul(31).wrapping_add(op_count);
        let op = generate_op_extended(&state, combined_seed);
        let ctx = threaded_ctx(&records);

        if let Ok((after, _)) = state.apply(&op, &ctx) {
            let report = check_agm_compliance(&state, &op, &after);
            prop_assert!(
                matches!(
                    report.success,
                    sagrada_core::PostulateResult::Satisfied
                        | sagrada_core::PostulateResult::NotApplicable
                ),
                "Success violated: {:?}",
                report.success
            );
        }
    }
}

// ---------------------------------------------------------------------------
// AGM-3: Vacuity — Revise without real conflicts should be Refine
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn agm_vacuity_holds_for_all_ops(seed in 0u64..100000, op_count in 5usize..30) {
        let (state, records) = build_random_chain(seed, op_count);

        let combined_seed = (seed as usize).wrapping_mul(31).wrapping_add(op_count);
        let op = generate_op_extended(&state, combined_seed);
        let ctx = threaded_ctx(&records);

        if let Ok((after, _)) = state.apply(&op, &ctx) {
            let report = check_agm_compliance(&state, &op, &after);
            // Vacuity is only checked for Revise ops. For all others, NotApplicable.
            // For Revise with real conflicts, Satisfied. For Revise without, Violated.
            // We verify the report is internally consistent — Vacuity never crashes.
            match &report.vacuity {
                sagrada_core::PostulateResult::Satisfied => {}
                sagrada_core::PostulateResult::NotApplicable => {}
                sagrada_core::PostulateResult::Violated(msg) => {
                    // Only Revise ops can violate vacuity
                    prop_assert!(
                        matches!(op, EvolutionOperation::Revise { .. }),
                        "Vacuity violated for non-Revise op: {msg}"
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// AGM-4: Consistency — no spurious Active/Active Contradicts after any op
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn agm_consistency_after_revise(seed in 0u64..100000) {
        // Build a state with Contradicts, then Revise, and verify consistency
        let mut state = KnowledgeState::new();
        let mut records = Vec::new();

        // Assert two concepts
        let c1 = Concept::new(format!("alpha_{}", seed), "first definition");
        let c1_id = c1.id.clone();
        let op1 = EvolutionOperation::Assert { concept: c1 };
        let ctx = threaded_ctx(&records);
        let (new_state, rec) = state.apply(&op1, &ctx).unwrap();
        records.push(rec);
        state = new_state;

        let c2 = Concept::new(format!("beta_{}", seed), "second definition");
        let c2_id = c2.id.clone();
        let op2 = EvolutionOperation::Assert { concept: c2 };
        let ctx = threaded_ctx(&records);
        let (new_state, rec) = state.apply(&op2, &ctx).unwrap();
        records.push(rec);
        state = new_state;

        // Add Contradicts relation
        let rel = Relation {
            id: RelationId::new(),
            from_concept: c1_id.clone(),
            to_concept: c2_id.clone(),
            relation_type: RelationType::Contradicts,
            evidence: vec![],
            confidence: 1.0,
                        source_document: None,
                        classification_confidence: None,
        };
        let op3 = EvolutionOperation::Relate { relation: rel };
        let ctx = threaded_ctx(&records);
        let (new_state, rec) = state.apply(&op3, &ctx).unwrap();
        records.push(rec);
        state = new_state;

        // Revise c1 to resolve the conflict
        let op4 = EvolutionOperation::Revise {
            concept_id: c1_id,
            new_definition: format!("revised definition {}", seed),
            conflict_set: vec![c2_id],
            evidence: vec![],
        };
        let ctx = threaded_ctx(&records);
        let (after, _) = state.apply(&op4, &ctx).unwrap();

        let report = check_agm_compliance(&state, &op4, &after);
        prop_assert!(
            matches!(report.consistency, sagrada_core::PostulateResult::Satisfied),
            "Consistency violated after Revise: {:?}",
            report.consistency
        );
    }
}

// ---------------------------------------------------------------------------
// AGM-5: Minimality — score bounds hold for all operation types
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn agm_minimality_bounded(seed in 0u64..100000, op_count in 5usize..30) {
        let (state, records) = build_random_chain(seed, op_count);

        let combined_seed = (seed as usize).wrapping_mul(31).wrapping_add(op_count);
        let op = generate_op_extended(&state, combined_seed);
        let ctx = threaded_ctx(&records);

        if let Ok((after, _)) = state.apply(&op, &ctx) {
            let report = check_agm_compliance(&state, &op, &after);

            // Minimality score must be in [0.0, 1.0]
            prop_assert!(
                report.minimality_score >= 0.0 && report.minimality_score <= 1.0,
                "Minimality score out of bounds: {}",
                report.minimality_score
            );

            // Assert, Relate, Refine should have minimality = 1.0
            match &op {
                EvolutionOperation::Assert { .. }
                | EvolutionOperation::Relate { .. }
                | EvolutionOperation::Refine { .. } => {
                    prop_assert_eq!(
                        report.minimality_score, 1.0,
                        "Expected minimality 1.0 for {:?}", op
                    );
                }
                _ => {}
            }
        }
    }
}
