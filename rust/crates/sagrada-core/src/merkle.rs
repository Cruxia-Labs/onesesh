//! Merkle DAG verification and chain integrity checking.
//!
//! Provides:
//! - Chain hash verification: detect tampered or reordered records
//! - State continuity verification: ensure prior/resulting hashes link
//! - Merkle tree construction with inclusion proofs
//! - State reconstruction via operation replay

use crate::error::EngineError;
use crate::operations;
use crate::serialization;
use crate::types::*;

// ---------------------------------------------------------------------------
// Chain verification types
// ---------------------------------------------------------------------------

/// Result of verifying a chain of evolution records.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainVerificationResult {
    pub records_checked: usize,
    pub chain_valid: bool,
    pub state_continuity_valid: bool,
}

// ---------------------------------------------------------------------------
// Chain hash verification (T-3.1, T-3.2, T-3.3)
// ---------------------------------------------------------------------------

/// Verify the chain_hash integrity of a sequence of evolution records.
///
/// Recomputes each record's chain_hash from the previous record's chain_hash
/// (or `genesis_hash` for the first record). Fails at the first mismatch.
pub fn verify_chain(
    records: &[EvolutionRecord],
    genesis_hash: &Hash,
) -> Result<ChainVerificationResult, EngineError> {
    if records.is_empty() {
        // Vacuously true: both properties are universally quantified over an empty set. Callers
        // that need "something was actually verified" must read `records_checked`, which is 0.
        return Ok(ChainVerificationResult {
            records_checked: 0,
            chain_valid: true,
            state_continuity_valid: true,
        });
    }

    let mut previous_chain_hash = genesis_hash.clone();

    for (i, record) in records.iter().enumerate() {
        let expected = operations::recompute_chain_hash(record, &previous_chain_hash);
        if expected != record.chain_hash {
            return Err(EngineError::ChainVerificationFailed {
                index: i,
                reason: format!(
                    "chain_hash mismatch: expected {}, got {}",
                    expected.to_hex(),
                    record.chain_hash.to_hex()
                ),
            });
        }
        previous_chain_hash = record.chain_hash.clone();
    }

    // `state_continuity_valid: true` used to be hard-coded here, in a function that never called
    // any continuity check — so this struct asserted the result of a check that never ran, and a
    // chain this function declared continuous could be rejected outright by
    // `verify_state_continuity` on the same records. The `?` is the point: the field is now only
    // reachable once the check has actually passed.
    verify_pairwise_state_continuity(records)?;

    Ok(ChainVerificationResult {
        records_checked: records.len(),
        chain_valid: true,
        state_continuity_valid: true,
    })
}

// ---------------------------------------------------------------------------
// State continuity verification (T-3.5)
// ---------------------------------------------------------------------------

/// Verify state continuity: `record[n].prior_state_hash == record[n-1].resulting_state_hash`.
///
/// Also checks that the first record's `prior_state_hash` matches `initial_state_hash`.
pub fn verify_state_continuity(
    records: &[EvolutionRecord],
    initial_state_hash: &Hash,
) -> Result<(), EngineError> {
    if records.is_empty() {
        return Ok(());
    }

    if records[0].prior_state_hash != *initial_state_hash {
        return Err(EngineError::StateContinuityFailed {
            index: 0,
            expected: initial_state_hash.to_hex(),
            actual: records[0].prior_state_hash.to_hex(),
        });
    }

    verify_pairwise_state_continuity(records)
}

/// The pairwise half of state continuity: `record[n].prior_state_hash ==
/// record[n-1].resulting_state_hash` for every adjacent pair.
///
/// Split out from [`verify_state_continuity`] because this is the part that is well defined on a
/// SLICE — it needs no external anchor, so [`verify_chain`] can run it without being handed an
/// initial state hash. Both callers share this loop so the two cannot drift apart.
pub fn verify_pairwise_state_continuity(records: &[EvolutionRecord]) -> Result<(), EngineError> {
    for i in 1..records.len() {
        if records[i].prior_state_hash != records[i - 1].resulting_state_hash {
            return Err(EngineError::StateContinuityFailed {
                index: i,
                expected: records[i - 1].resulting_state_hash.to_hex(),
                actual: records[i].prior_state_hash.to_hex(),
            });
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Combined verification
// ---------------------------------------------------------------------------

/// Verify both chain hash integrity and state continuity.
pub fn verify_chain_and_continuity(
    records: &[EvolutionRecord],
    genesis_hash: &Hash,
    initial_state_hash: &Hash,
) -> Result<ChainVerificationResult, EngineError> {
    let chain_result = verify_chain(records, genesis_hash)?;
    verify_state_continuity(records, initial_state_hash)?;

    Ok(ChainVerificationResult {
        records_checked: chain_result.records_checked,
        chain_valid: true,
        state_continuity_valid: true,
    })
}

// ---------------------------------------------------------------------------
// State reconstruction (T-P.6)
// ---------------------------------------------------------------------------

/// Reconstruct a KnowledgeState by replaying evolution records from an initial state.
///
/// Replays each record's operation, verifying state hashes and chain hashes match
/// at every step. Returns the final reconstructed state.
pub fn reconstruct_state(
    initial_state: &KnowledgeState,
    records: &[EvolutionRecord],
    genesis_hash: &Hash,
) -> Result<KnowledgeState, EngineError> {
    let mut state = initial_state.clone();
    let mut previous_chain_hash = genesis_hash.clone();

    for (i, record) in records.iter().enumerate() {
        let current_hash = state.state_hash();
        if current_hash != record.prior_state_hash {
            return Err(EngineError::StateContinuityFailed {
                index: i,
                expected: record.prior_state_hash.to_hex(),
                actual: current_hash.to_hex(),
            });
        }

        let ctx = operations::ApplyContext {
            source: record.source.clone(),
            previous_chain_hash: previous_chain_hash.clone(),
            timestamp: Some(record.timestamp),
        };

        let (new_state, new_record) = state.apply(&record.operation, &ctx)?;

        if new_state.state_hash() != record.resulting_state_hash {
            return Err(EngineError::HashMismatch {
                expected: record.resulting_state_hash.to_hex(),
                actual: new_state.state_hash().to_hex(),
            });
        }

        if new_record.chain_hash != record.chain_hash {
            return Err(EngineError::ChainVerificationFailed {
                index: i,
                reason: format!(
                    "replay produced chain_hash {}, expected {}",
                    new_record.chain_hash.to_hex(),
                    record.chain_hash.to_hex()
                ),
            });
        }

        previous_chain_hash = record.chain_hash.clone();
        state = new_state;
    }

    Ok(state)
}

// ---------------------------------------------------------------------------
// Merkle tree (T-3.4)
// ---------------------------------------------------------------------------

/// A binary Merkle tree built over record chain_hashes.
///
/// Stored as a flat array in level-order (root at index 0).
/// If the leaf count is not a power of 2, the last leaf is duplicated to pad.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    nodes: Vec<Hash>,
    /// The untagged inputs, so a proof hands the caller back the value they supplied rather than
    /// its internal leaf-tagged form.
    raw_leaves: Vec<Hash>,
    leaf_count: usize,
    /// Precomputed `commit_root(leaf_count, nodes[0])` — the count is committed OUTSIDE the tree.
    root: Hash,
}

/// A Merkle inclusion proof for a single leaf.
#[derive(Debug, Clone)]
pub struct MerkleProof {
    pub leaf_index: usize,
    /// The number of leaves in the tree this proof is against.
    ///
    /// Load-bearing, not metadata: the root commits to it, so a verifier can bound `leaf_index` and
    /// the path length. Without it `verify_proof` accepted a proof for record 3 that claimed
    /// position 0, and accepted a path of any length.
    pub leaf_count: usize,
    pub leaf_hash: Hash,
    /// Sibling hashes from leaf to root. `bool` = is the sibling on the left.
    ///
    /// The bool is a HINT ONLY. `verify_proof` derives the true direction from `leaf_index` and
    /// rejects a path entry whose bool contradicts it, so forging the bool cannot help an attacker.
    pub path: Vec<(Hash, bool)>,
    pub root: Hash,
}

impl MerkleTree {
    /// Build a Merkle tree from evolution records (leaves = chain_hashes).
    pub fn from_records(records: &[EvolutionRecord]) -> Self {
        let leaves: Vec<Hash> = records.iter().map(|r| r.chain_hash.clone()).collect();
        Self::from_leaves(leaves)
    }

    /// Build a Merkle tree from leaf hashes directly.
    pub fn from_leaves(leaves: Vec<Hash>) -> Self {
        let original_count = leaves.len();
        if leaves.is_empty() {
            return Self {
                nodes: vec![Hash::zero()],
                raw_leaves: Vec::new(),
                leaf_count: 0,
                root: Hash::zero(),
            };
        }

        let raw_leaves = leaves.clone();
        // Leaf-tagged before placement: this is what stops an INTERNAL node being presented as a
        // leaf. Without the tag, `verify_proof` accepted an internal node as `leaf_hash` and
        // returned Ok — a proof of inclusion for something that was never a record.
        let mut leaves: Vec<Hash> = leaves.iter().map(hash_leaf).collect();

        // Pad to power of 2 (min 2) by duplicating last leaf.
        //
        // The padding stays. On its own it was a second preimage — the root never committed to the
        // leaf count, so 3 leaves and 4 leaves (and 5/6/7/8) produced the SAME root, and a log could
        // silently gain or lose a trailing record. `commit_root` below binds the count, which
        // removes the collision without changing the tree shape.
        let padded_count = leaves.len().max(2).next_power_of_two();
        while leaves.len() < padded_count {
            leaves.push(leaves.last().unwrap().clone());
        }

        // Flat array: leaves at [padded_count-1 .. 2*padded_count-2], root at 0
        let total = 2 * padded_count - 1;
        let mut nodes = vec![Hash::zero(); total];

        for (i, leaf) in leaves.into_iter().enumerate() {
            nodes[padded_count - 1 + i] = leaf;
        }

        // Build internal nodes bottom-up
        for i in (0..padded_count - 1).rev() {
            let left = &nodes[2 * i + 1];
            let right = &nodes[2 * i + 2];
            nodes[i] = hash_pair(left, right);
        }

        let root = commit_root(original_count, &nodes[0]);
        Self {
            nodes,
            raw_leaves,
            leaf_count: original_count,
            root,
        }
    }

    /// The Merkle root hash: the subtree root with the leaf count committed on top.
    pub fn root(&self) -> &Hash {
        &self.root
    }

    /// The bare subtree root, WITHOUT the leaf-count commitment.
    ///
    /// Diagnostics and tests only — never publish this as "the root". It is the value that
    /// collided across leaf counts.
    pub fn subtree_root(&self) -> &Hash {
        &self.nodes[0]
    }

    /// Number of original (non-padded) leaves.
    pub fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    /// Generate an inclusion proof for the leaf at `leaf_index`.
    /// Returns `None` if the index is out of range.
    pub fn proof(&self, leaf_index: usize) -> Option<MerkleProof> {
        if leaf_index >= self.leaf_count {
            return None;
        }

        let padded_count = self.nodes.len().div_ceil(2);
        let mut node_index = padded_count - 1 + leaf_index;
        // The caller's own value, not the tagged form the tree stores; verify_proof re-tags it.
        let leaf_hash = self.raw_leaves[leaf_index].clone();

        let mut path = Vec::new();
        while node_index > 0 {
            let sibling_index = if node_index % 2 == 1 {
                node_index + 1
            } else {
                node_index - 1
            };
            let is_left_sibling = node_index.is_multiple_of(2);
            path.push((self.nodes[sibling_index].clone(), is_left_sibling));
            node_index = (node_index - 1) / 2;
        }

        Some(MerkleProof {
            leaf_index,
            leaf_count: self.leaf_count,
            leaf_hash,
            path,
            root: self.root.clone(),
        })
    }
}

/// Verify a Merkle inclusion proof against an expected root hash.
///
/// This used to fold the path and compare, and nothing else — so it accepted three different
/// forgeries: a proof for record 3 that claimed `leaf_index: 0` (the index was never read), a path
/// of any length, and an INTERNAL node presented as `leaf_hash` (no domain separation, so an
/// internal node verified as a leaf — inclusion "proof" for something that was never a record).
///
/// Four checks now, in order:
///
/// 1. `leaf_index` must be inside `leaf_count`.
/// 2. The path length must be exactly the tree depth implied by `leaf_count`.
/// 3. The fold re-applies the LEAF TAG to `proof.leaf_hash`, and DERIVES each step's direction from
///    `leaf_index` rather than trusting the path's bool.
/// 4. The recomputed root must match after committing `leaf_count`.
///
/// Deriving the direction is provably equivalent to the tree's own rule: leaf `i` sits at flat index
/// `padded_count - 1 + i`, and `padded_count - 1` is odd for every power-of-two `padded_count >= 2`,
/// so whether a node is a left child at level `k` is exactly bit `k` of `leaf_index`. The path's
/// bool is kept for compatibility and cross-checked; a value that contradicts the derivation is
/// rejected rather than followed, so forging it cannot help.
pub fn verify_proof(proof: &MerkleProof, expected_root: &Hash) -> Result<(), EngineError> {
    if proof.leaf_count == 0 {
        return Err(EngineError::MerkleProofFailed(
            "proof claims a tree with no leaves".into(),
        ));
    }
    if proof.leaf_index >= proof.leaf_count {
        return Err(EngineError::MerkleProofFailed(format!(
            "leaf_index {} is outside a tree of {} leaves",
            proof.leaf_index, proof.leaf_count
        )));
    }

    let padded_count = proof.leaf_count.max(2).next_power_of_two();
    let depth = padded_count.trailing_zeros() as usize;
    if proof.path.len() != depth {
        return Err(EngineError::MerkleProofFailed(format!(
            "path length {} does not match the depth {} implied by {} leaves",
            proof.path.len(),
            depth,
            proof.leaf_count
        )));
    }

    // Re-tag: an internal node handed in as `leaf_hash` cannot survive this, because internal nodes
    // are built with the 0x01 tag and leaves with 0x00.
    let mut current = hash_leaf(&proof.leaf_hash);
    for (level, (sibling, claimed_is_left)) in proof.path.iter().enumerate() {
        let sibling_is_left = (proof.leaf_index >> level) & 1 == 1;
        if *claimed_is_left != sibling_is_left {
            return Err(EngineError::MerkleProofFailed(format!(
                "path direction at level {} contradicts leaf_index {}",
                level, proof.leaf_index
            )));
        }
        current = if sibling_is_left {
            hash_pair(sibling, &current)
        } else {
            hash_pair(&current, sibling)
        };
    }

    let computed = commit_root(proof.leaf_count, &current);
    if computed == *expected_root {
        Ok(())
    } else {
        Err(EngineError::MerkleProofFailed(format!(
            "computed root {} does not match expected root {}",
            computed.to_hex(),
            expected_root.to_hex()
        )))
    }
}

/// Domain tag for a leaf: `SHA256(0x00 || leaf)`.
///
/// The tag is the whole point. Without it a leaf and an internal node are the same 32 bytes to the
/// verifier, so an internal node could be presented as a leaf and verify.
fn hash_leaf(leaf: &Hash) -> Hash {
    let mut data = Vec::with_capacity(33);
    data.push(0x00);
    data.extend_from_slice(leaf.as_bytes());
    serialization::compute_hash(&data)
}

/// Hash two child nodes: `SHA256(0x01 || left || right)`.
fn hash_pair(left: &Hash, right: &Hash) -> Hash {
    let mut data = Vec::with_capacity(65);
    data.push(0x01);
    data.extend_from_slice(left.as_bytes());
    data.extend_from_slice(right.as_bytes());
    serialization::compute_hash(&data)
}

/// Commit the leaf count on top of the subtree root: `SHA256(0x02 || count_le_u64 || subtree)`.
///
/// This is what removes the padding second preimage. Duplicate-last-leaf padding means 3 leaves and
/// 4 leaves build the identical tree, so the subtree root alone cannot distinguish them and a log
/// could silently gain or lose a trailing record. Binding the count separates them without changing
/// the tree shape.
///
/// The empty tree keeps `Hash::zero()` as its sentinel.
fn commit_root(leaf_count: usize, subtree_root: &Hash) -> Hash {
    if leaf_count == 0 {
        return Hash::zero();
    }
    let mut data = Vec::with_capacity(41);
    data.push(0x02);
    data.extend_from_slice(&(leaf_count as u64).to_le_bytes());
    data.extend_from_slice(subtree_root.as_bytes());
    serialization::compute_hash(&data)
}

// ---------------------------------------------------------------------------
// Tests (T-3.1, T-3.2, T-3.3, T-3.4, T-3.5)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};

    fn fixed_ts() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn ctx_chained(previous_chain_hash: Hash) -> operations::ApplyContext {
        operations::ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash,
            timestamp: Some(fixed_ts()),
        }
    }

    /// Build a chain of N records with correct chaining, starting from empty state.
    fn build_chain(n: usize) -> (KnowledgeState, Vec<EvolutionRecord>) {
        let mut state = KnowledgeState::new();
        let mut records = Vec::new();
        let mut prev_chain = Hash::zero();

        for i in 0..n {
            let op = EvolutionOperation::Assert {
                concept: Concept::new(format!("concept_{i}"), format!("definition {i}")),
            };
            let ctx = ctx_chained(prev_chain);
            let (new_state, record) = state.apply(&op, &ctx).unwrap();
            prev_chain = record.chain_hash.clone();
            records.push(record);
            state = new_state;
        }

        (state, records)
    }

    /// Re-seal a chain: recompute every `chain_hash` from the (possibly tampered) record
    /// contents, so each link is internally consistent again.
    ///
    /// This is not a contrived helper — it is the ATTACK. `chain_hash` is an unkeyed SHA-256, so
    /// anyone holding the log can re-seal it after editing a record. Nothing about the chain-hash
    /// loop alone can detect that; the pairwise state-continuity check is the only thing standing
    /// between a re-sealed log and a spliced state.
    fn reseal(records: &mut [EvolutionRecord]) {
        let mut prev = Hash::zero();
        for r in records.iter_mut() {
            r.chain_hash = operations::recompute_chain_hash(r, &prev);
            prev = r.chain_hash.clone();
        }
    }

    /// `verify_chain` must not report `state_continuity_valid: true` for a chain whose states do
    /// not actually join up.
    ///
    /// It used to hard-code that field in a function that never ran any continuity check, so a
    /// re-sealed log with a spliced state passed `verify_chain` — chain_valid true, continuity
    /// "true" — while `verify_state_continuity` on the identical records rejected it outright.
    /// The struct asserted the result of a check that never happened.
    #[test]
    fn verify_chain_refuses_a_resealed_chain_with_spliced_state() {
        let (_, mut records) = build_chain(3);
        assert!(verify_chain(&records, &Hash::zero()).is_ok(), "the honest chain must verify");

        // Splice: record 1 now claims to start from a state record 0 never produced.
        records[1].prior_state_hash = Hash([0xAB; 32]);
        reseal(&mut records);

        // The chain-hash loop alone is satisfied — every link recomputes correctly.
        let mut prev = Hash::zero();
        for r in &records {
            assert_eq!(operations::recompute_chain_hash(r, &prev), r.chain_hash);
            prev = r.chain_hash.clone();
        }
        // ...and the standalone continuity check catches it.
        assert!(verify_state_continuity(&records, &Hash::zero()).is_err());

        // So verify_chain must too, rather than reporting a check it never ran.
        let result = verify_chain(&records, &Hash::zero());
        assert!(
            result.is_err(),
            "verify_chain accepted a spliced chain and reported {:?}",
            result.map(|r| r.state_continuity_valid)
        );
    }

    /// The two continuity entry points must never disagree about the same records.
    #[test]
    fn verify_chain_and_state_continuity_never_disagree() {
        for splice_at in 1..4usize {
            let (_, mut records) = build_chain(4);
            records[splice_at].prior_state_hash = Hash([splice_at as u8; 32]);
            reseal(&mut records);
            let standalone_ok = verify_state_continuity(&records, &Hash::zero()).is_ok();
            let combined_ok = verify_chain(&records, &Hash::zero())
                .map(|r| r.state_continuity_valid)
                .unwrap_or(false);
            assert_eq!(
                standalone_ok, combined_ok,
                "splice at {splice_at}: standalone={standalone_ok} verify_chain={combined_ok}"
            );
        }
    }

    /// `reconstruct_state` must reject a record whose chain_hash is forged, even when both of its
    /// state hashes are correct.
    ///
    /// This is one of only two forgery checks inside reconstruct_state, and the mutation gate found
    /// BOTH of them unexercised: the single reconstruction tamper test overwrites
    /// resulting_state_hash, which trips a third guard first and leaves these two untested. The
    /// distinction matters because `reconstruct_state` is the function a relying party runs to
    /// recompute an attested state — it cannot delegate its checking to `verify_chain`.
    #[test]
    fn reconstruct_rejects_a_forged_chain_hash() {
        let (_, mut records) = build_chain(3);
        let init = KnowledgeState::new();
        assert!(reconstruct_state(&init, &records, &Hash::zero()).is_ok());

        // Forge ONLY the chain hash. prior_state_hash and resulting_state_hash stay correct, so
        // the state-continuity and hash-match guards are both satisfied.
        let good_prior = records[1].prior_state_hash.clone();
        let good_result = records[1].resulting_state_hash.clone();
        records[1].chain_hash = Hash([0x5A; 32]);
        assert_eq!(records[1].prior_state_hash, good_prior);
        assert_eq!(records[1].resulting_state_hash, good_result);

        assert!(
            reconstruct_state(&init, &records, &Hash::zero()).is_err(),
            "reconstruct_state accepted a record with a forged chain_hash"
        );
    }

    /// `reconstruct_state` must reject a replay against a doctored initial state, AND must blame the
    /// right thing.
    ///
    /// The error variant is the assertion, not merely that an error occurred. I first wrote this
    /// test asserting only `is_err()`, and the mutation gate correctly reported the prior-state
    /// check as still unguarded: with that check disabled, the divergence propagates into the
    /// resulting state and the `resulting_state_hash` comparison catches it instead, so the test
    /// passed for a different reason than the guard it names. That is the exact failure mode this
    /// whole effort exists to stop, and asserting `is_err()` cannot see it.
    ///
    /// What the guard actually buys is therefore not accept-vs-reject — the chain is refused either
    /// way — but a correctly attributed diagnosis: `StateContinuityFailed { index: 0 }`, naming the
    /// initial state, instead of a `HashMismatch` between two hashes a relying party cannot
    /// interpret. Auditing tools read that distinction, so it is worth pinning.
    #[test]
    fn reconstruct_blames_the_initial_state_when_it_is_doctored() {
        let (_, records) = build_chain(2);
        assert!(reconstruct_state(&KnowledgeState::new(), &records, &Hash::zero()).is_ok());

        // An extra concept, present at genesis, that no record ever asserted.
        let mut doctored = KnowledgeState::new();
        let smuggled = Concept::new("backdoor", "never asserted by any record");
        doctored.concepts.insert(smuggled.id.clone(), smuggled);
        doctored.state_hash = crate::serialization::state_hash(&doctored);

        let err = reconstruct_state(&doctored, &records, &Hash::zero())
            .expect_err("replayed against an initial state the chain does not attest");
        match err {
            EngineError::StateContinuityFailed { index, ref expected, .. } => {
                assert_eq!(index, 0, "the fault is the initial state, i.e. before record 0");
                assert_eq!(
                    *expected,
                    records[0].prior_state_hash.to_hex(),
                    "the error must quote the prior_state_hash the chain attests"
                );
            }
            other => panic!(
                "wrong diagnosis: expected StateContinuityFailed at index 0, got {other:?}. \
                 A HashMismatch here means the prior-state check is not running and the resulting \
                 -state check is catching this instead."
            ),
        }
    }

    // ===================================================================
    // T-3.1: Chain hash computation
    // ===================================================================

    #[test]
    fn first_record_chain_hash_from_genesis() {
        let (_, records) = build_chain(1);
        let recomputed = operations::recompute_chain_hash(&records[0], &Hash::zero());
        assert_eq!(records[0].chain_hash, recomputed);
    }

    #[test]
    fn subsequent_record_chains_from_previous() {
        let (_, records) = build_chain(3);
        let mut prev = Hash::zero();
        for record in &records {
            let expected = operations::recompute_chain_hash(record, &prev);
            assert_eq!(record.chain_hash, expected);
            prev = record.chain_hash.clone();
        }
    }

    #[test]
    fn chain_hash_changes_when_data_changes() {
        let state = KnowledgeState::new();
        let ctx = ctx_chained(Hash::zero());

        let op_a = EvolutionOperation::Assert {
            concept: Concept::new("alpha", "definition alpha"),
        };
        let (_, rec_a) = state.apply(&op_a, &ctx).unwrap();

        let op_b = EvolutionOperation::Assert {
            concept: Concept::new("beta", "definition beta"),
        };
        let (_, rec_b) = state.apply(&op_b, &ctx).unwrap();

        assert_ne!(rec_a.chain_hash, rec_b.chain_hash);
    }

    #[test]
    fn chain_hash_cascades_on_previous_change() {
        let state = KnowledgeState::new();
        let op = EvolutionOperation::Assert {
            concept: Concept::new("cascade_test", "definition"),
        };

        let ctx_zero = ctx_chained(Hash::zero());
        let (_, rec_zero) = state.apply(&op, &ctx_zero).unwrap();

        let ctx_nonzero = ctx_chained(Hash([0xff; 32]));
        let (_, rec_nonzero) = state.apply(&op, &ctx_nonzero).unwrap();

        assert_ne!(rec_zero.chain_hash, rec_nonzero.chain_hash);
    }

    // ===================================================================
    // T-3.2: Chain verification (happy path)
    // ===================================================================

    #[test]
    fn verify_chain_empty_ok() {
        let result = verify_chain(&[], &Hash::zero()).unwrap();
        assert_eq!(result.records_checked, 0);
        assert!(result.chain_valid);
    }

    #[test]
    fn verify_chain_single_record_ok() {
        let (_, records) = build_chain(1);
        let result = verify_chain(&records, &Hash::zero()).unwrap();
        assert_eq!(result.records_checked, 1);
        assert!(result.chain_valid);
    }

    #[test]
    fn verify_chain_ten_records_ok() {
        let (_, records) = build_chain(10);
        let result = verify_chain(&records, &Hash::zero()).unwrap();
        assert_eq!(result.records_checked, 10);
        assert!(result.chain_valid);
    }

    // ===================================================================
    // T-3.3: Tamper detection
    // ===================================================================

    #[test]
    fn tamper_modify_data_detected() {
        let (_, mut records) = build_chain(5);
        // Modify concept term in record[2] without updating chain_hash
        if let EvolutionOperation::Assert { ref mut concept } = records[2].operation {
            concept.term = "tampered_concept".into();
        }
        let result = verify_chain(&records, &Hash::zero());
        match result {
            Err(EngineError::ChainVerificationFailed { index, .. }) => assert_eq!(index, 2),
            other => panic!("expected ChainVerificationFailed at index 2, got {other:?}"),
        }
    }

    #[test]
    fn tamper_delete_record_detected() {
        let (_, mut records) = build_chain(5);
        records.remove(2);
        // Record that was at index 3 is now at 2, its chain_hash was computed
        // from the removed record's chain_hash, so verification fails.
        let result = verify_chain(&records, &Hash::zero());
        match result {
            Err(EngineError::ChainVerificationFailed { index, .. }) => assert_eq!(index, 2),
            other => panic!("expected ChainVerificationFailed at index 2, got {other:?}"),
        }
    }

    #[test]
    fn tamper_insert_record_detected() {
        let (_, mut records) = build_chain(5);
        // Insert a clone of record[0] at position 2
        let foreign = records[0].clone();
        records.insert(2, foreign);
        let result = verify_chain(&records, &Hash::zero());
        match result {
            Err(EngineError::ChainVerificationFailed { index, .. }) => assert_eq!(index, 2),
            other => panic!("expected ChainVerificationFailed at index 2, got {other:?}"),
        }
    }

    #[test]
    fn tamper_recompute_one_but_not_subsequent() {
        let (_, mut records) = build_chain(5);
        // Modify record[2]'s data and recompute its chain_hash, but leave record[3] unchanged
        if let EvolutionOperation::Assert { ref mut concept } = records[2].operation {
            concept.definition = "tampered definition".into();
        }
        let new_chain = operations::recompute_chain_hash(&records[2], &records[1].chain_hash);
        records[2].chain_hash = new_chain;
        // Record[3] still has the old previous hash, so it fails
        let result = verify_chain(&records, &Hash::zero());
        match result {
            Err(EngineError::ChainVerificationFailed { index, .. }) => assert_eq!(index, 3),
            other => panic!("expected ChainVerificationFailed at index 3, got {other:?}"),
        }
    }

    #[test]
    fn tamper_modify_resulting_hash_detected() {
        let (_, mut records) = build_chain(5);
        records[2].resulting_state_hash = Hash([0xab; 32]);
        let result = verify_chain(&records, &Hash::zero());
        match result {
            Err(EngineError::ChainVerificationFailed { index, .. }) => assert_eq!(index, 2),
            other => panic!("expected ChainVerificationFailed at index 2, got {other:?}"),
        }
    }

    // ===================================================================
    // T-3.5: State continuity
    // ===================================================================

    #[test]
    fn state_continuity_empty_ok() {
        verify_state_continuity(&[], &Hash::zero()).unwrap();
    }

    #[test]
    fn state_continuity_single_record_ok() {
        let (_, records) = build_chain(1);
        let empty_hash = KnowledgeState::new().state_hash();
        verify_state_continuity(&records, &empty_hash).unwrap();
    }

    #[test]
    fn state_continuity_five_records_ok() {
        let (_, records) = build_chain(5);
        let empty_hash = KnowledgeState::new().state_hash();
        verify_state_continuity(&records, &empty_hash).unwrap();
    }

    #[test]
    fn state_continuity_first_record_wrong_prior_fails() {
        let (_, records) = build_chain(3);
        let wrong_hash = Hash([0xdd; 32]);
        let result = verify_state_continuity(&records, &wrong_hash);
        match result {
            Err(EngineError::StateContinuityFailed { index, .. }) => assert_eq!(index, 0),
            other => panic!("expected StateContinuityFailed at index 0, got {other:?}"),
        }
    }

    #[test]
    fn state_continuity_gap_detected() {
        let (_, mut records) = build_chain(5);
        // Break linkage: overwrite record[2]'s prior hash
        records[2].prior_state_hash = Hash([0xee; 32]);
        let empty_hash = KnowledgeState::new().state_hash();
        let result = verify_state_continuity(&records, &empty_hash);
        match result {
            Err(EngineError::StateContinuityFailed { index, .. }) => assert_eq!(index, 2),
            other => panic!("expected StateContinuityFailed at index 2, got {other:?}"),
        }
    }

    #[test]
    fn full_verification_chain_plus_continuity() {
        let (_, records) = build_chain(5);
        let empty_hash = KnowledgeState::new().state_hash();
        let result =
            verify_chain_and_continuity(&records, &Hash::zero(), &empty_hash).unwrap();
        assert_eq!(result.records_checked, 5);
        assert!(result.chain_valid);
        assert!(result.state_continuity_valid);
    }

    // ===================================================================
    // State reconstruction
    // ===================================================================

    #[test]
    fn reconstruct_matches_direct() {
        let (final_state, records) = build_chain(5);
        let initial = KnowledgeState::new();
        let reconstructed = reconstruct_state(&initial, &records, &Hash::zero()).unwrap();
        assert_eq!(final_state.state_hash(), reconstructed.state_hash());
    }

    #[test]
    fn reconstruct_empty_records_returns_initial() {
        let initial = KnowledgeState::new();
        let reconstructed = reconstruct_state(&initial, &[], &Hash::zero()).unwrap();
        assert_eq!(initial.state_hash(), reconstructed.state_hash());
    }

    #[test]
    fn reconstruct_detects_tampered_record() {
        let (_, mut records) = build_chain(3);
        // Tamper with the resulting state hash of record[1]
        records[1].resulting_state_hash = Hash([0xcc; 32]);
        let initial = KnowledgeState::new();
        let result = reconstruct_state(&initial, &records, &Hash::zero());
        assert!(result.is_err());
    }

    // ===================================================================
    // T-3.4: Merkle tree + inclusion proofs
    // ===================================================================

    #[test]
    fn merkle_tree_empty_root_is_zero() {
        let tree = MerkleTree::from_leaves(vec![]);
        assert_eq!(*tree.root(), Hash::zero());
        assert_eq!(tree.leaf_count(), 0);
    }

    #[test]
    fn merkle_tree_single_leaf() {
        let leaf = Hash([0x42; 32]);
        let tree = MerkleTree::from_leaves(vec![leaf.clone()]);
        // Single leaf padded to 2. Leaves are domain-tagged before placement, and the leaf count is
        // committed on top of the subtree root.
        let tagged = hash_leaf(&leaf);
        assert_eq!(*tree.subtree_root(), hash_pair(&tagged, &tagged));
        assert_eq!(*tree.root(), commit_root(1, tree.subtree_root()));
        assert_eq!(tree.leaf_count(), 1);
    }

    /// The root must commit to the leaf count.
    ///
    /// Duplicate-last-leaf padding means N and the next power of two build the IDENTICAL tree, so
    /// without a count commitment 3 and 4 leaves (and 5/6/7/8) shared a root — a second preimage
    /// letting a log silently gain or lose trailing records. Asserted over the whole class, not one
    /// pair, because the previous test suite pinned only power-of-two sizes.
    #[test]
    fn root_commits_to_the_leaf_count() {
        // THE ATTACK, precisely: padding duplicates the LAST leaf, so a log of [a,b,c] and a log of
        // [a,b,c,c] — one trailing record appended, a real record the attacker copied — build the
        // byte-identical tree. Distinct leaf values do not collide and never did; using them would
        // have made this test pass without demonstrating anything.
        let (a, b, c) = (Hash([1; 32]), Hash([2; 32]), Hash([3; 32]));
        let short = MerkleTree::from_leaves(vec![a.clone(), b.clone(), c.clone()]);
        let padded = MerkleTree::from_leaves(vec![a.clone(), b.clone(), c.clone(), c.clone()]);
        assert_eq!(
            short.subtree_root(),
            padded.subtree_root(),
            "the uncommitted subtree root should still collide — if it no longer does, this test \
             has stopped demonstrating what the count commitment buys"
        );
        assert_ne!(
            short.root(),
            padded.root(),
            "3 leaves and 4 leaves shared a root: a log can silently gain a trailing record"
        );

        // And no two leaf counts share a root, across the whole padding class.
        let leaves: Vec<Hash> = (0..8u8).map(|i| Hash([i + 1; 32])).collect();
        let mut roots: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for n in 1..=8usize {
            let tree = MerkleTree::from_leaves(leaves[..n].to_vec());
            if let Some(prev) = roots.insert(tree.root().to_hex(), n) {
                panic!("leaf counts {prev} and {n} produced the same root");
            }
        }
        assert_eq!(roots.len(), 8, "every leaf count must yield a distinct root");
    }

    /// A proof for one position must not verify while claiming another.
    ///
    /// `verify_proof` ignored `leaf_index` entirely, so a proof for record 3 verified as record 0.
    #[test]
    fn proof_index_cannot_be_relabelled() {
        let (_, records) = build_chain(4);
        let tree = MerkleTree::from_records(&records);
        let mut proof = tree.proof(3).unwrap();
        assert!(verify_proof(&proof, tree.root()).is_ok());

        proof.leaf_index = 0;
        assert!(
            verify_proof(&proof, tree.root()).is_err(),
            "a proof for leaf 3 verified while claiming to be leaf 0"
        );

        // THE case the range check is actually for, and the only one it alone can stop.
        //
        // Directions are derived as `(leaf_index >> level) & 1`, so leaf_index and
        // leaf_index + padded_count produce IDENTICAL direction bits and an identical fold. Every
        // other guard is therefore satisfied, and the proof verifies at a position that does not
        // exist in the tree — "record 4 is in this log" for a log holding records 0..3.
        //
        // I first wrote this test with `leaf_index = 0`, which does not alias, so the root
        // comparison caught it and the test passed while the range check itself stayed unguarded.
        // The mutation gate reported it as a survivor and was right to.
        for i in 0..4usize {
            let mut aliased = tree.proof(i).unwrap();
            aliased.leaf_index = i + 4; // + padded_count
            assert!(
                verify_proof(&aliased, tree.root()).is_err(),
                "a proof for leaf {i} verified while claiming the non-existent position {}",
                i + 4
            );
        }

        // Out of range entirely.
        let mut oob = tree.proof(1).unwrap();
        oob.leaf_index = 99;
        assert!(verify_proof(&oob, tree.root()).is_err(), "out-of-range leaf_index accepted");
    }

    /// An internal node is not a leaf.
    ///
    /// Note honestly what this does and does not prove. It confirms the substitution is refused; it
    /// does NOT isolate the leaf tag as the reason. Measured by brute force (every internal node ×
    /// every claimed index × every genuine path, at n=2/4/8): with `hash_leaf` reduced to the
    /// identity, ZERO forgeries verify anyway, because the path-length check and the leaf-count
    /// commitment already block it — an internal node sits at a shallower level, so a full-depth
    /// path from it folds to a different root.
    ///
    /// The tag is kept as RFC 6962 practice and as insurance if either of those is weakened, and
    /// `scripts/mutation_gate.py` records it as redundant-by-design rather than pretending a test
    /// covers it. Writing a test that "covers" it would be the failure this suite exists to stop.
    #[test]
    fn an_internal_node_cannot_pose_as_a_leaf() {
        let (_, records) = build_chain(4);
        let tree = MerkleTree::from_records(&records);
        let genuine = tree.proof(0).unwrap();
        assert!(verify_proof(&genuine, tree.root()).is_ok());

        // The parent of leaves 0 and 1 — a real node in the tree, but not a leaf.
        let internal = hash_pair(
            &hash_leaf(&records[0].chain_hash),
            &hash_leaf(&records[1].chain_hash),
        );
        let forged = MerkleProof {
            leaf_index: 0,
            leaf_count: tree.leaf_count(),
            leaf_hash: internal,
            path: genuine.path.clone(),
            root: tree.root().clone(),
        };
        assert!(
            verify_proof(&forged, tree.root()).is_err(),
            "an internal node verified as a leaf"
        );
    }

    /// The path length is bound by the leaf count, and a wrong length is DIAGNOSED as such.
    ///
    /// Measured honestly: with this check disabled, no wrong path length verifies anyway — the
    /// fold produces a different root and the root comparison refuses it. So the check is not
    /// load-bearing for accept-vs-reject, and asserting only `is_err()` would leave it unguarded
    /// while looking tested (the mutation gate caught exactly that and reported it as a survivor).
    ///
    /// What it does buy is a bounded fold and an interpretable error. Both are worth keeping — a
    /// verifier should refuse a malformed proof on its shape rather than by doing the work — so the
    /// assertion is on the DIAGNOSIS, which is the observable difference.
    #[test]
    fn proof_path_length_is_checked_and_diagnosed() {
        let (_, records) = build_chain(4);
        let tree = MerkleTree::from_records(&records);
        for delta in [-1i32, 1] {
            let mut proof = tree.proof(2).unwrap();
            if delta < 0 {
                proof.path.pop();
            } else {
                proof.path.push((Hash([0xAB; 32]), false));
            }
            let err = verify_proof(&proof, tree.root())
                .expect_err(&format!("a path of the wrong length was accepted (delta {delta})"));
            let msg = err.to_string();
            assert!(
                msg.contains("path length"),
                "wrong-length path must be refused ON ITS SHAPE, not by folding it and comparing \
                 roots. Got: {msg}"
            );
        }
    }

    /// The direction bool is a hint, not an authority.
    #[test]
    fn forging_the_path_direction_does_not_help() {
        let (_, records) = build_chain(4);
        let tree = MerkleTree::from_records(&records);
        for i in 0..4 {
            for level in 0..2 {
                let mut proof = tree.proof(i).unwrap();
                proof.path[level].1 = !proof.path[level].1;
                assert!(
                    verify_proof(&proof, tree.root()).is_err(),
                    "flipped direction accepted at leaf {i} level {level}"
                );
            }
        }
    }

    /// Every genuine proof still verifies, at every position and every tree size.
    #[test]
    fn every_genuine_proof_verifies() {
        for n in 1..=9usize {
            let (_, records) = build_chain(n);
            let tree = MerkleTree::from_records(&records);
            for i in 0..n {
                let proof = tree.proof(i).unwrap();
                assert_eq!(proof.leaf_count, n);
                assert_eq!(proof.leaf_hash, records[i].chain_hash, "proof must return the caller's leaf");
                verify_proof(&proof, tree.root())
                    .unwrap_or_else(|e| panic!("genuine proof failed at n={n} i={i}: {e}"));
                // ...and not against a different tree.
                if n > 1 {
                    let other = MerkleTree::from_records(&records[..n - 1]);
                    assert!(verify_proof(&proof, other.root()).is_err());
                }
            }
            assert!(tree.proof(n).is_none(), "out-of-range proof was generated");
        }
    }

    #[test]
    fn merkle_tree_power_of_two() {
        let (_, records) = build_chain(4);
        let tree = MerkleTree::from_records(&records);
        assert_eq!(tree.leaf_count(), 4);
        // Root should not be zero
        assert_ne!(*tree.root(), Hash::zero());
    }

    #[test]
    fn merkle_tree_non_power_of_two() {
        let (_, records) = build_chain(3);
        let tree = MerkleTree::from_records(&records);
        assert_eq!(tree.leaf_count(), 3);
        assert_ne!(*tree.root(), Hash::zero());
    }

    #[test]
    fn merkle_tree_deterministic() {
        let (_, records) = build_chain(5);
        let tree1 = MerkleTree::from_records(&records);
        let tree2 = MerkleTree::from_records(&records);
        assert_eq!(*tree1.root(), *tree2.root());
    }

    #[test]
    fn merkle_proof_verifies_against_root() {
        let (_, records) = build_chain(5);
        let tree = MerkleTree::from_records(&records);
        let proof = tree.proof(1).unwrap();
        verify_proof(&proof, tree.root()).unwrap();
    }

    #[test]
    fn merkle_proof_fails_against_wrong_root() {
        let (_, records) = build_chain(5);
        let tree = MerkleTree::from_records(&records);
        let proof = tree.proof(1).unwrap();
        let wrong_root = Hash([0xff; 32]);
        let result = verify_proof(&proof, &wrong_root);
        assert!(matches!(result, Err(EngineError::MerkleProofFailed(_))));
    }

    #[test]
    fn merkle_proof_for_every_leaf() {
        let (_, records) = build_chain(5);
        let tree = MerkleTree::from_records(&records);
        for i in 0..5 {
            let proof = tree.proof(i).expect("proof should exist");
            verify_proof(&proof, tree.root())
                .unwrap_or_else(|e| panic!("proof for leaf {i} failed: {e}"));
        }
    }

    #[test]
    fn merkle_proof_nonexistent_index_returns_none() {
        let (_, records) = build_chain(5);
        let tree = MerkleTree::from_records(&records);
        assert!(tree.proof(5).is_none());
        assert!(tree.proof(100).is_none());
    }

    #[test]
    fn merkle_from_records_matches_from_leaves() {
        let (_, records) = build_chain(4);
        let tree_records = MerkleTree::from_records(&records);
        let leaves: Vec<Hash> = records.iter().map(|r| r.chain_hash.clone()).collect();
        let tree_leaves = MerkleTree::from_leaves(leaves);
        assert_eq!(*tree_records.root(), *tree_leaves.root());
    }
}
