//! Property-based tests for chain hash integrity and Merkle tree correctness.
//!
//! Verifies that chain hashes are maintained under random operation sequences,
//! tamper detection works, and Merkle proofs are sound and complete.

mod common;

use sagrada_core::merkle::{self, MerkleTree};
use sagrada_core::operations;
use sagrada_core::types::*;
use proptest::prelude::*;

use common::build_random_chain;

// ---------------------------------------------------------------------------
// CHAIN-1: Random op sequences maintain chain hash integrity
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn chain_integrity_random_ops(seed in 0u64..100000, op_count in 5usize..50) {
        let (_, records) = build_random_chain(seed, op_count);

        let result = merkle::verify_chain(&records, &Hash::zero()).unwrap();
        prop_assert!(result.chain_valid);
        prop_assert_eq!(result.records_checked, op_count);

        let initial_hash = KnowledgeState::new().state_hash();
        merkle::verify_state_continuity(&records, &initial_hash).unwrap();
    }
}

// ---------------------------------------------------------------------------
// CHAIN-2: Tamper detection — modifying any single record's operation causes
//          verify_chain to fail
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(50))]

    #[test]
    fn chain_tamper_detected(seed in 0u64..100000, op_count in 3usize..20, tamper_idx_frac in 0.0f64..1.0) {
        let (_, mut records) = build_random_chain(seed, op_count);

        // Pick a record to tamper with
        let tamper_idx = (tamper_idx_frac * (op_count as f64)) as usize;
        let tamper_idx = tamper_idx.min(op_count - 1);

        // Tamper: modify the resulting_state_hash (doesn't update chain_hash)
        let original_hash = records[tamper_idx].resulting_state_hash.clone();
        records[tamper_idx].resulting_state_hash = Hash([0xde; 32]);

        // Only proceed if we actually changed something
        if original_hash != Hash([0xde; 32]) {
            let result = merkle::verify_chain(&records, &Hash::zero());
            prop_assert!(
                result.is_err(),
                "Tamper at index {} was not detected",
                tamper_idx
            );
        }
    }
}

// ---------------------------------------------------------------------------
// MERKLE-1: Proof soundness — every leaf gets a valid proof
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn merkle_proof_sound_for_all_leaves(seed in 0u64..100000, op_count in 2usize..50) {
        let (_, records) = build_random_chain(seed, op_count);

        let tree = MerkleTree::from_records(&records);
        prop_assert_eq!(tree.leaf_count(), op_count);

        for i in 0..op_count {
            let proof = tree.proof(i).unwrap();
            merkle::verify_proof(&proof, tree.root())
                .unwrap_or_else(|e| panic!("proof for leaf {} failed: {}", i, e));
        }
    }
}

// ---------------------------------------------------------------------------
// MERKLE-2: Proof completeness — modified leaf_hash causes verification to fail
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(50))]

    #[test]
    fn merkle_proof_rejects_wrong_leaf(seed in 0u64..100000, op_count in 2usize..30, leaf_idx_frac in 0.0f64..1.0) {
        let (_, records) = build_random_chain(seed, op_count);

        let tree = MerkleTree::from_records(&records);
        let leaf_idx = (leaf_idx_frac * (op_count as f64)) as usize;
        let leaf_idx = leaf_idx.min(op_count - 1);

        let mut proof = tree.proof(leaf_idx).unwrap();

        // Tamper with the leaf hash
        let original = proof.leaf_hash.clone();
        proof.leaf_hash = Hash([0xba; 32]);

        if original != Hash([0xba; 32]) {
            let result = merkle::verify_proof(&proof, tree.root());
            prop_assert!(
                result.is_err(),
                "Tampered leaf hash at index {} was not detected",
                leaf_idx
            );
        }
    }
}

// ---------------------------------------------------------------------------
// MERKLE-3: Root determinism — same records always produce the same root
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(50))]

    #[test]
    fn merkle_root_deterministic(seed in 0u64..100000, op_count in 2usize..50) {
        let (_, records) = build_random_chain(seed, op_count);

        let tree1 = MerkleTree::from_records(&records);
        let tree2 = MerkleTree::from_records(&records);

        prop_assert_eq!(tree1.root(), tree2.root());
        prop_assert_eq!(tree1.leaf_count(), tree2.leaf_count());
    }
}

// ---------------------------------------------------------------------------
// CHAIN+MERKLE: Combined — chain hash recomputation matches for all records
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(50))]

    #[test]
    fn chain_hash_recomputation_matches(seed in 0u64..100000, op_count in 5usize..30) {
        let (_, records) = build_random_chain(seed, op_count);

        let mut prev_chain = Hash::zero();
        for (i, record) in records.iter().enumerate() {
            let recomputed = operations::recompute_chain_hash(record, &prev_chain);
            prop_assert_eq!(
                record.chain_hash.clone(),
                recomputed,
                "Chain hash mismatch at record {}",
                i
            );
            prev_chain = record.chain_hash.clone();
        }
    }
}
