//! Scrub-latency baseline for the studio's time slider (BUTO E0/F0-F2).
//!
//! Builds a mind-shaped fixture — a bounded concept set under a long operation
//! stream (asserts, then reinforce/refine churn), which is how real minds grow
//! (specimen zero: 6,675 messages → 324 concepts) — then times the replay
//! primitives a scrubber actually calls. Single-shot `Instant` timings on
//! purpose: one `state_at` at 10⁵ records is seconds today, so a statistical
//! Criterion loop would be dishonest about what was actually measured. All
//! numbers print with the fixture parameters; quote them at no other scale.
//!
//! Usage: cargo run --release -p sagrada-core --example scrub_bench [n_ops] [n_concepts]

use std::time::Instant;

use sagrada_core::types::*;
use sagrada_core::{merkle, temporal, ApplyContext};

fn build_fixture(n_ops: usize, n_concepts: usize) -> (Vec<EvolutionRecord>, Vec<ConceptId>) {
    let mut state = KnowledgeState::new();
    let mut records = Vec::with_capacity(n_ops);
    let mut ids = Vec::with_capacity(n_concepts);
    let mut prev_chain = Hash::zero();

    for i in 0..n_ops {
        let op = if i < n_concepts {
            let concept = Concept::new(format!("concept_{}", i), format!("definition {}", i));
            ids.push(concept.id.clone());
            EvolutionOperation::Assert { concept }
        } else if i % 10 == 0 {
            EvolutionOperation::Refine {
                concept_id: ids[i % n_concepts].clone(),
                new_definition: format!("definition {} rev {}", i % n_concepts, i),
                evidence: Vec::new(),
            }
        } else {
            EvolutionOperation::Reinforce {
                concept_id: ids[i % n_concepts].clone(),
                evidence: Vec::new(),
            }
        };
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev_chain,
            timestamp: None,
        };
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        prev_chain = record.chain_hash.clone();
        records.push(record);
        state = new_state;
    }

    (records, ids)
}

fn time_ms<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let t0 = Instant::now();
    let out = f();
    (out, t0.elapsed().as_secs_f64() * 1000.0)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let n_ops: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(100_000);
    let n_concepts: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(1_000);

    println!("scrub_bench fixture: n_ops={} n_concepts={} (assert x{}, then 1-in-10 refine, rest reinforce)",
        n_ops, n_concepts, n_concepts.min(n_ops));

    let (fixture, build_ms) = time_ms(|| build_fixture(n_ops, n_concepts));
    let (records, _ids) = fixture;
    println!("build_fixture: {:.1} ms total, {:.3} ms/apply", build_ms, build_ms / n_ops as f64);

    let genesis = KnowledgeState::new();

    println!();
    println!("=== BEFORE (F0 baseline: apply()-based replay, hashed every step) ===");

    for frac_name_idx in [("10%", n_ops / 10), ("50%", n_ops / 2), ("100%", n_ops - 1)] {
        let (name, idx) = frac_name_idx;
        let (_, ms) = time_ms(|| temporal::state_at(&genesis, &records, idx).unwrap());
        println!("state_at[{} = idx {}]: {:.1} ms (unverified replay from genesis)", name, idx, ms);
    }

    let (_, tick_ms) = time_ms(|| {
        temporal::state_at(&genesis, &records, n_ops - 2).unwrap();
        temporal::state_at(&genesis, &records, n_ops - 1).unwrap();
    });
    println!("adjacent scrub tick near HEAD (two state_at calls, today's naive cost): {:.1} ms", tick_ms);

    let (_, verified_ms) = time_ms(|| merkle::reconstruct_state(&genesis, &records, &Hash::zero()).unwrap());
    println!("reconstruct_state[100%]: {:.1} ms (verified replay, every hash checked)", verified_ms);

    // -----------------------------------------------------------------------
    // AFTER (F2): hash-free fold (`temporal::fold_step`/`replay_state`) + k-spaced checkpoints
    // (`temporal::build_checkpoints`/`seek_checkpointed`) — the exact primitives the ScrubCursor
    // PyO3 binding folds through, not a bespoke bench-only implementation.
    // -----------------------------------------------------------------------
    println!();
    println!("=== AFTER (F2: hash-free fold + k=512 checkpoints) ===");

    let (_, replay_full_ms) =
        time_ms(|| temporal::replay_state(&genesis, &records, n_ops - 1).unwrap());
    println!(
        "replay_state[100%]: {:.1} ms (hash-free fold, unverified — compare to state_at[100%] above)",
        replay_full_ms
    );

    let (checkpoints, checkpoint_build_ms) =
        time_ms(|| temporal::build_checkpoints(&genesis, &records, 512).unwrap());
    println!(
        "build_checkpoints[k=512]: {:.1} ms total, {} checkpoints (one forward fold pass)",
        checkpoint_build_ms,
        checkpoints.len()
    );

    for frac_name_idx in [("10%", n_ops / 10), ("50%", n_ops / 2), ("100%", n_ops - 1)] {
        let (name, idx) = frac_name_idx;
        let (_, ms) =
            time_ms(|| temporal::seek_checkpointed(&checkpoints, &records, idx).unwrap());
        println!(
            "seek[{} = idx {}]: {:.3} ms (cold, nearest checkpoint <= k=512 records away)",
            name, idx, ms
        );
    }

    // Adjacent tick, F2 shape: hold the state at HEAD-1 and fold exactly ONE record onto it —
    // the actual per-frame cost a slider pays moving forward by one step, not two independent
    // from-genesis replays (the BEFORE section's "two state_at calls" comparison above).
    let held = temporal::seek_checkpointed(&checkpoints, &records, n_ops - 2).unwrap();
    let (_, tick_ms) = time_ms(|| temporal::fold_step(&held, &records[n_ops - 1]).unwrap());
    println!(
        "adjacent scrub tick near HEAD (fold-one-op onto held state): {:.3} ms",
        tick_ms
    );

    // Random 20-seek scatter, deterministic indices (i*4999 mod n) — a scrubber being dragged
    // around the timeline, not walked linearly from one end.
    let scatter_indices: Vec<usize> = (0..20u64).map(|i| ((i * 4999) as usize) % n_ops).collect();
    let (_, scatter_ms) = time_ms(|| {
        for &idx in &scatter_indices {
            temporal::seek_checkpointed(&checkpoints, &records, idx).unwrap();
        }
    });
    println!(
        "random 20-seek scatter (i*4999 mod n): {:.1} ms total, {:.3} ms/seek",
        scatter_ms,
        scatter_ms / 20.0
    );
}
