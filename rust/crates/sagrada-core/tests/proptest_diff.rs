//! Property-based tests for diff algebraic properties.
//!
//! Verifies reflexivity and symmetry of counts for the diff engine.

mod common;

use sagrada_core::diff;

use proptest::prelude::*;

use common::build_random_chain;

// ---------------------------------------------------------------------------
// DIFF-1: Reflexivity — diff(K, K) is empty for all K
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn diff_reflexivity(seed in 0u64..100000, op_count in 0usize..30) {
        let (state, _) = build_random_chain(seed, op_count);

        let d = diff::diff(&state, &state);
        prop_assert!(
            d.is_empty(),
            "diff(K, K) is not empty after {} ops: added={}, removed={}, modified={}",
            op_count,
            d.concepts_added.len(),
            d.concepts_removed.len(),
            d.concepts_modified.len()
        );
    }
}

// ---------------------------------------------------------------------------
// DIFF-2: Symmetry of counts — |added(A, B)| == |removed(B, A)| and vice versa
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn diff_symmetry_of_counts(
        seed_a in 0u64..100000,
        seed_b in 0u64..100000,
        ops_a in 3usize..15,
        ops_b in 3usize..15,
    ) {
        let (state_a, _) = build_random_chain(seed_a, ops_a);
        let (state_b, _) = build_random_chain(seed_b, ops_b);

        let forward = diff::diff(&state_a, &state_b);
        let backward = diff::diff(&state_b, &state_a);

        // Concepts added in forward == concepts removed in backward
        prop_assert_eq!(
            forward.concepts_added.len(),
            backward.concepts_removed.len(),
            "added(A→B)={} != removed(B→A)={}",
            forward.concepts_added.len(),
            backward.concepts_removed.len()
        );

        // Concepts removed in forward == concepts added in backward
        prop_assert_eq!(
            forward.concepts_removed.len(),
            backward.concepts_added.len(),
            "removed(A→B)={} != added(B→A)={}",
            forward.concepts_removed.len(),
            backward.concepts_added.len()
        );

        // Same for relations
        prop_assert_eq!(
            forward.relations_added.len(),
            backward.relations_removed.len(),
        );
        prop_assert_eq!(
            forward.relations_removed.len(),
            backward.relations_added.len(),
        );

        // Same for structure
        prop_assert_eq!(
            forward.structure_added.len(),
            backward.structure_removed.len(),
        );
        prop_assert_eq!(
            forward.structure_removed.len(),
            backward.structure_added.len(),
        );
    }
}
