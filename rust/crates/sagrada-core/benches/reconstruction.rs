//! Benchmarks for state reconstruction via operation replay.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use sagrada_core::merkle;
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

fn bench_reconstruct_state(c: &mut Criterion) {
    let mut group = c.benchmark_group("reconstruct_state");
    let initial = KnowledgeState::new();

    for chain_len in [10, 100, 500, 1000] {
        let (_, records) = build_chain(chain_len);

        group.bench_with_input(
            BenchmarkId::from_parameter(chain_len),
            &chain_len,
            |b, _| {
                b.iter(|| {
                    merkle::reconstruct_state(&initial, &records, &Hash::zero()).unwrap()
                });
            },
        );
    }
    group.finish();
}

fn bench_canonical_serialize(c: &mut Criterion) {
    let mut group = c.benchmark_group("canonical_serialize");

    for size in [0, 10, 100, 1000] {
        let (state, _) = {
            let mut state = KnowledgeState::new();
            let mut records = Vec::new();
            let mut prev_chain = Hash::zero();

            for i in 0..size {
                let op = EvolutionOperation::Assert {
                    concept: Concept::new(
                        format!("concept_{}", i),
                        format!("definition {}", i),
                    ),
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
        };

        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| serde_json::to_vec(&state).unwrap());
        });
    }
    group.finish();
}

criterion_group!(benches, bench_reconstruct_state, bench_canonical_serialize);
criterion_main!(benches);
