//! Where the per-op cost of a hashed replay goes, and a per-index state_hash dump.
//!
//! `profile`: for every record of an exchange-format ledger, time each stage a hashed apply pays —
//! `clone()` of the prior state, `canonical_serialize` (normalize copy + serde_json), raw
//! `serde_json::to_vec` of the prior state (so normalize = canonical − raw), `compute_hash`
//! (SHA-256) over the canonical bytes, and the whole `apply` — then the full `reconstruct_state`
//! as one number. Single-shot `Instant` timings, summed over the chain, printed with the ledger's
//! own dimensions; quote them at no other scale.
//!
//! `dump`: replay the ledger through the real hashed `apply` from the empty state and print one
//! line per index, `<index> <state_hash hex>`, refusing (exit 1) at the first index whose computed
//! hash differs from the ledger's `resulting_state_hash`. The same source builds against the
//! pre-cache and post-cache engine, which is what makes two dumps comparable byte for byte.
//!
//! Usage:
//!   cargo run --release -p sagrada-core --example canon_profile -- profile <records.json>
//!   cargo run --release -p sagrada-core --example canon_profile -- dump <records.json>

use std::time::{Duration, Instant};

use sagrada_core::serialization::{canonical_serialize, compute_hash, CanonFragments};
use sagrada_core::types::*;
use sagrada_core::{exchange, merkle, ApplyContext};

fn load(path: &str) -> Vec<EvolutionRecord> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read {path}: {e}");
        std::process::exit(2)
    });
    let value: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    exchange::records_from_json(&value).expect("exchange-format records")
}

fn ctx(record: &EvolutionRecord, prev_chain: &Hash) -> ApplyContext {
    ApplyContext {
        source: record.source.clone(),
        previous_chain_hash: prev_chain.clone(),
        timestamp: Some(record.timestamp),
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn profile(records: &[EvolutionRecord]) {
    let mut state = KnowledgeState::new();
    let mut prev_chain = Hash::zero();
    let (mut t_clone, mut t_canon, mut t_raw, mut t_sha, mut t_apply, mut t_carry) = (
        Duration::ZERO,
        Duration::ZERO,
        Duration::ZERO,
        Duration::ZERO,
        Duration::ZERO,
        Duration::ZERO,
    );
    let mut bytes_total: u64 = 0;
    let mut max_bytes = 0usize;
    for r in records {
        let t = Instant::now();
        let cloned = state.clone();
        t_clone += t.elapsed();
        std::hint::black_box(&cloned);

        let t = Instant::now();
        let canon = canonical_serialize(&state);
        t_canon += t.elapsed();

        let t = Instant::now();
        let raw = serde_json::to_vec(&state).unwrap();
        t_raw += t.elapsed();
        std::hint::black_box(&raw);

        let t = Instant::now();
        let h = compute_hash(&canon);
        t_sha += t.elapsed();
        std::hint::black_box(&h);
        bytes_total += canon.len() as u64;
        max_bytes = max_bytes.max(canon.len());

        let t = Instant::now();
        let (next, rec) = state.apply(&r.operation, &ctx(r, &prev_chain)).expect("apply");
        t_apply += t.elapsed();

        // The fragment carry on its own: prior fragments -> next fragments, reusing every
        // untouched entry (the per-op price of the cache, separate from the hash it feeds).
        let prev_frags = CanonFragments::of(&state);
        let t = Instant::now();
        let carried = CanonFragments::after(&prev_frags, &state, &next);
        t_carry += t.elapsed();
        std::hint::black_box(&carried);

        prev_chain = rec.chain_hash.clone();
        state = next;
    }
    let t = Instant::now();
    let rebuilt = merkle::reconstruct_state(&KnowledgeState::new(), records, &Hash::zero())
        .expect("reconstruct");
    let t_recon = t.elapsed();
    assert_eq!(rebuilt.state_hash(), state.state_hash());

    let n = records.len() as f64;
    println!("records={} concepts_final={} relations_final={}", records.len(), state.concepts.len(), state.relations.len());
    println!("canonical_bytes: final={} max={} mean_per_op={:.0} sum_over_chain={}", canonical_serialize(&state).len(), max_bytes, bytes_total as f64 / n, bytes_total);
    println!("per-op stage sums over the chain (ms) and mean per op (us):");
    for (name, d) in [
        ("clone(prior)", t_clone),
        ("canonical_serialize(prior) [normalize+serde]", t_canon),
        ("serde_json::to_vec(prior) [serde only]", t_raw),
        ("normalize ~= canonical - serde", t_canon.saturating_sub(t_raw)),
        ("sha256(canonical)", t_sha),
        ("CanonFragments::after (carry untouched entries)", t_carry),
        ("apply(op) [whole]", t_apply),
    ] {
        println!("  {:<48} {:>10.1} ms  {:>9.1} us/op", name, ms(d), ms(d) * 1000.0 / n);
    }
    println!("reconstruct_state (whole chain): {:.1} ms  ({:.1} us/op)", ms(t_recon), ms(t_recon) * 1000.0 / n);
    println!(
        "sha256 throughput: {:.0} MB/s; serde throughput: {:.0} MB/s",
        bytes_total as f64 / t_sha.as_secs_f64() / 1e6,
        bytes_total as f64 / t_raw.as_secs_f64() / 1e6
    );
}

fn dump(records: &[EvolutionRecord]) {
    let mut state = KnowledgeState::new();
    let mut prev_chain = Hash::zero();
    let t = Instant::now();
    for (i, r) in records.iter().enumerate() {
        let (next, rec) = state.apply(&r.operation, &ctx(r, &prev_chain)).unwrap_or_else(|e| {
            eprintln!("index {i}: apply refused: {e}");
            std::process::exit(1)
        });
        let h = next.state_hash();
        if h != r.resulting_state_hash {
            eprintln!(
                "index {i}: computed {} != ledger resulting_state_hash {}",
                h.to_hex(),
                r.resulting_state_hash.to_hex()
            );
            std::process::exit(1)
        }
        if rec.chain_hash != r.chain_hash {
            eprintln!("index {i}: chain_hash mismatch");
            std::process::exit(1)
        }
        println!("{i} {}", h.to_hex());
        prev_chain = rec.chain_hash.clone();
        state = next;
    }
    eprintln!(
        "dumped {} indices in {:.1} ms; final state_hash {}; belief_root {}",
        records.len(),
        ms(t.elapsed()),
        state.state_hash().to_hex(),
        sagrada_core::belief_root(&state).to_hex()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [mode, path] if mode == "profile" => profile(&load(path)),
        [mode, path] if mode == "dump" => dump(&load(path)),
        _ => {
            eprintln!("usage: canon_profile (profile|dump) <records.json>");
            std::process::exit(2)
        }
    }
}
