//! Benchmarks for chain verification, state continuity, and Merkle tree operations.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use sagrada_core::merkle::{self, MerkleTree};
use sagrada_core::types::*;
use sagrada_core::ApplyContext;

/// Build a chain of N records with correct chaining.
fn build_chain(n: usize) -> (KnowledgeState, Vec<EvolutionRecord>) {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();
    let mut prev_chain = Hash::zero();

    for i in 0..n {
        let op = EvolutionOperation::Assert {
            concept: Concept::new(format!("concept_{}", i), format!("definition {}", i)),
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

    (state, records)
}

fn bench_verify_chain(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify_chain");
    for chain_len in [10, 100, 1000, 10000] {
        let (_, records) = build_chain(chain_len);

        group.bench_with_input(
            BenchmarkId::from_parameter(chain_len),
            &chain_len,
            |b, _| {
                b.iter(|| merkle::verify_chain(&records, &Hash::zero()).unwrap());
            },
        );
    }
    group.finish();
}

fn bench_verify_state_continuity(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify_state_continuity");
    let initial_hash = KnowledgeState::new().state_hash();

    for chain_len in [10, 100, 1000, 10000] {
        let (_, records) = build_chain(chain_len);

        group.bench_with_input(
            BenchmarkId::from_parameter(chain_len),
            &chain_len,
            |b, _| {
                b.iter(|| merkle::verify_state_continuity(&records, &initial_hash).unwrap());
            },
        );
    }
    group.finish();
}

fn bench_merkle_tree_build(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_tree_build");
    for leaf_count in [10, 100, 1000, 10000] {
        let (_, records) = build_chain(leaf_count);

        group.bench_with_input(
            BenchmarkId::from_parameter(leaf_count),
            &leaf_count,
            |b, _| {
                b.iter(|| MerkleTree::from_records(&records));
            },
        );
    }
    group.finish();
}

fn bench_merkle_proof_generate(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_proof_generate");
    for tree_size in [100, 1000, 10000] {
        let (_, records) = build_chain(tree_size);
        let tree = MerkleTree::from_records(&records);

        group.bench_with_input(
            BenchmarkId::from_parameter(tree_size),
            &tree_size,
            |b, _| {
                b.iter(|| tree.proof(tree_size / 2).unwrap());
            },
        );
    }
    group.finish();
}

fn bench_merkle_proof_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_proof_verify");
    for tree_size in [128, 1024, 16384] {
        let (_, records) = build_chain(tree_size);
        let tree = MerkleTree::from_records(&records);
        let proof = tree.proof(tree_size / 2).unwrap();

        let depth = (tree_size as f64).log2().ceil() as usize;
        group.bench_with_input(
            BenchmarkId::new("depth", depth),
            &depth,
            |b, _| {
                b.iter(|| merkle::verify_proof(&proof, tree.root()).unwrap());
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_verify_chain,
    bench_verify_state_continuity,
    bench_merkle_tree_build,
    bench_merkle_proof_generate,
    bench_merkle_proof_verify,
);
criterion_main!(benches);
