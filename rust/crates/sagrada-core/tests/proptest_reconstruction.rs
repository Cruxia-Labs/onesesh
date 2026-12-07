//! Property-based tests for state reconstruction determinism.
//!
//! Verifies that reconstructing state from evolution records always produces
//! the same result as direct application, including partial reconstruction.

mod common;

use sagrada_core::merkle;
use sagrada_core::types::*;
use proptest::prelude::*;

use common::build_random_chain;

// ---------------------------------------------------------------------------
// RECON-1: Determinism — reconstruction matches original state hash
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn reconstruction_matches_direct(seed in 0u64..100000, op_count in 5usize..30) {
        let (final_state, records) = build_random_chain(seed, op_count);

        let initial = KnowledgeState::new();
        let reconstructed = merkle::reconstruct_state(&initial, &records, &Hash::zero()).unwrap();

        prop_assert_eq!(
            final_state.state_hash(),
            reconstructed.state_hash(),
            "Reconstructed state hash doesn't match after {} ops",
            op_count
        );

        // Also verify concept counts match
        prop_assert_eq!(
            final_state.concept_count(),
            reconstructed.concept_count(),
        );
        prop_assert_eq!(
            final_state.relation_count(),
            reconstructed.relation_count(),
        );
    }
}

// ---------------------------------------------------------------------------
// RECON-2: Partial reconstruction — reconstructing from records[0..k]
//          matches applying the first k operations directly
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(50))]

    #[test]
    fn partial_reconstruction_matches(seed in 0u64..100000, op_count in 5usize..20, frac in 0.2f64..0.8) {
        let (_, records) = build_random_chain(seed, op_count);

        // Take a prefix of the records
        let k = ((frac * op_count as f64) as usize).max(1).min(op_count);
        let prefix = &records[..k];

        // Reconstruct from prefix
        let initial = KnowledgeState::new();
        let reconstructed = merkle::reconstruct_state(&initial, prefix, &Hash::zero()).unwrap();

        // The resulting state hash should match the k-th record's resulting_state_hash
        prop_assert_eq!(
            reconstructed.state_hash(),
            prefix.last().unwrap().resulting_state_hash.clone(),
            "Partial reconstruction ({}/{} records) state hash mismatch",
            k,
            op_count
        );
    }
}
