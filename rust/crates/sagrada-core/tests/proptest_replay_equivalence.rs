//! F2 equivalence property: `temporal::replay_state` (the hash-free fold) must return the exact
//! same semantic state as `temporal::state_at` (the historical, fully-hashed replay through
//! `apply`) at every prefix of every chain. This is the referee for the `apply()` -> `transition()`
//! extraction in `operations.rs` — if this test and `test_conformance.py`/`test_mind_v0.py`
//! (which replay frozen golden minds through `apply()` itself) ever disagree, the refactor is
//! wrong, full stop.
//!
//! Reuses the same nine-operation random-chain generator `proptest_reconstruction.rs` already
//! uses (`common::build_random_chain`), so Merge/Split — the two operations whose derived-id
//! computation is the one place `replay_state` still touches a hash (`record.prior_state_hash`,
//! read not recomputed) — are exercised on every run, not just the six simpler operations.
//!
//! COST SHAPE, deliberately: checking `state_at(records, i) == replay_state(records, i)` by
//! calling both from scratch at every `i` is O(n^2) in the chain length (each call itself
//! replays from genesis), and this crate's `sha2`/`serde_json` work is measurably slow in an
//! unoptimized `cargo test` build (the standing gate command) — the first version of this test
//! ran an 8-minute O(n^2) sweep before this rewrite. `state_at(records, i)` and
//! `replay_state(records, i)` are both pure, deterministic folds of `apply`/`transition` over
//! `records[0..=i]` starting from the same `initial`, so building BOTH trajectories
//! incrementally in one O(n) pass and comparing after every step is the exact same check as
//! calling the two functions at every index — just without paying to replay each prefix from
//! genesis n times. The actual named functions are still called directly too, at a handful of
//! sampled indices, so this pins their real behavior and not just the primitives under them.

mod common;

use proptest::prelude::*;
use sagrada_core::temporal;
use sagrada_core::types::*;
use sagrada_core::ApplyContext;

use common::build_random_chain;

/// The semantic fields only — concepts, relations, structure — never `state_hash`.
/// `replay_state`/`transition` deliberately leave `state_hash` at the `Hash::zero()` marker
/// rather than paying to compute it (see `KnowledgeState::transition`'s doc comment), so
/// comparing that field would fail by design, not by bug. Comparing the three real fields
/// directly (rather than finalizing both sides and comparing hashes) also means a failing case
/// shows which field diverged instead of just "the hashes differ."
fn semantic_json(state: &KnowledgeState) -> serde_json::Value {
    serde_json::json!({
        "concepts": &state.concepts,
        "relations": &state.relations,
        "structure": &state.structure,
    })
}

/// Fold `records` two ways in lockstep — via `apply` (what `state_at` does) and via
/// `temporal::fold_step` (what `replay_state` does) — asserting semantic equality after EVERY
/// record. Panics (via `assert_eq!`/`prop_assert_eq!` through the caller) on the first
/// divergence, with the index it happened at.
fn assert_folds_agree_at_every_step(records: &[EvolutionRecord], label: &str) {
    let initial = KnowledgeState::new();
    let mut via_apply = initial.clone();
    let mut via_transition = initial;

    for (i, record) in records.iter().enumerate() {
        let ctx = ApplyContext {
            source: record.source.clone(),
            previous_chain_hash: Hash::zero(), // chain_hash bookkeeping only; never read by state mutation
            timestamp: Some(record.timestamp),
        };
        let (next_via_apply, _) = via_apply
            .apply(&record.operation, &ctx)
            .expect("fixture records were built by a successful apply() and must replay cleanly");
        via_apply = next_via_apply;

        via_transition = temporal::fold_step(&via_transition, record)
            .expect("fold_step must succeed wherever apply() did");

        assert_eq!(
            semantic_json(&via_apply),
            semantic_json(&via_transition),
            "{label}: apply/transition folds diverged at record index {i}"
        );
    }
}

/// Call the actual public functions the F2 spec names — `state_at` and `replay_state` — at a
/// handful of sampled indices (not every index; `assert_folds_agree_at_every_step` already
/// covers every index at O(n) via the shared primitives). Confirms the named entry points
/// themselves agree, not just the loop bodies under them.
fn assert_named_functions_agree_at_sample(records: &[EvolutionRecord], label: &str) {
    let initial = KnowledgeState::new();
    let last = records.len() - 1;
    let mut sample = vec![0, last / 2, last];
    sample.dedup();

    for i in sample {
        let via_state_at = temporal::state_at(&initial, records, i).unwrap();
        let via_replay = temporal::replay_state(&initial, records, i).unwrap();
        assert_eq!(
            semantic_json(&via_state_at),
            semantic_json(&via_replay),
            "{label}: state_at/replay_state diverged at sampled index {i}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(60))]

    #[test]
    fn replay_state_matches_state_at(seed in 0u64..100_000, op_count in 5usize..40) {
        let (_, records) = build_random_chain(seed, op_count);
        assert_folds_agree_at_every_step(&records, "proptest case");
        assert_named_functions_agree_at_sample(&records, "proptest case");
    }
}

#[test]
fn replay_state_matches_state_at_dense_500_op_sweep() {
    // One fixed, larger, pinned fixture (reproduces byte-for-byte on this exact seed) hitting
    // all nine operations many times over — the dense sweep F2_SPEC names as an acceptable
    // fallback if proptest were awkward here; kept alongside the proptest above (breadth across
    // seeds/lengths) rather than instead of it, at the O(n) cost this file's rewrite bought back.
    let (_, records) = build_random_chain(2026, 500);
    assert_folds_agree_at_every_step(&records, "500-op dense sweep");
    assert_named_functions_agree_at_sample(&records, "500-op dense sweep");
}
