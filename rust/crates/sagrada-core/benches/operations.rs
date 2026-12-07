//! Benchmarks for all 6 VKE evolution operations at varying state sizes.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use sagrada_core::types::*;
use sagrada_core::ApplyContext;

/// Build a state with N active concepts (deterministic UUIDs from seed).
fn build_state_with_n_concepts(n: usize) -> (KnowledgeState, Vec<ConceptId>) {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();
    let mut ids = Vec::new();

    for i in 0..n {
        let concept = Concept::new(format!("concept_{}", i), format!("definition for concept {}", i));
        ids.push(concept.id.clone());
        let op = EvolutionOperation::Assert { concept };
        let prev_chain = records
            .last()
            .map(|r: &EvolutionRecord| r.chain_hash.clone())
            .unwrap_or_else(Hash::zero);
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev_chain,
            timestamp: None,
        };
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        records.push(record);
        state = new_state;
    }

    (state, ids)
}

/// Build a state with concepts and some relations for benchmarking.
fn build_state_with_relations(
    n_concepts: usize,
    n_relations: usize,
) -> (KnowledgeState, Vec<ConceptId>, Vec<EvolutionRecord>) {
    let (mut state, ids) = build_state_with_n_concepts(n_concepts);
    let mut records = Vec::new();

    for i in 0..n_relations.min(n_concepts.saturating_sub(1)) {
        let from = ids[i].clone();
        let to = ids[(i + 1) % n_concepts].clone();
        let relation = Relation {
            id: RelationId::new(),
            from_concept: from,
            to_concept: to,
            relation_type: RelationType::Enables,
            evidence: vec![],
            confidence: 0.8,
            source_document: None,
            classification_confidence: None,
        };
        let op = EvolutionOperation::Relate { relation };
        let prev_chain = records
            .last()
            .map(|r: &EvolutionRecord| r.chain_hash.clone())
            .unwrap_or_else(Hash::zero);
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev_chain,
            timestamp: None,
        };
        let (new_state, record) = state.apply(&op, &ctx).unwrap();
        records.push(record);
        state = new_state;
    }

    (state, ids, records)
}

fn bench_apply_assert(c: &mut Criterion) {
    let mut group = c.benchmark_group("apply_assert");
    for size in [0, 10, 100, 1000] {
        let (state, _) = build_state_with_n_concepts(size);
        let prev_chain = Hash::zero();

        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter_with_setup(
                || {
                    let concept = Concept::new(
                        format!("bench_new_{}", size),
                        "benchmark definition for new concept",
                    );
                    let op = EvolutionOperation::Assert { concept };
                    let ctx = ApplyContext {
                        source: OperationSource::UserExplicit,
                        previous_chain_hash: prev_chain.clone(),
                        timestamp: None,
                    };
                    (op, ctx)
                },
                |(op, ctx)| state.apply(&op, &ctx).unwrap(),
            );
        });
    }
    group.finish();
}

fn bench_apply_refine(c: &mut Criterion) {
    let mut group = c.benchmark_group("apply_refine");
    for size in [10, 100, 1000] {
        let (state, ids) = build_state_with_n_concepts(size);
        let target = ids[0].clone();

        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let op = EvolutionOperation::Refine {
                    concept_id: target.clone(),
                    new_definition: "refined benchmark definition".into(),
                    evidence: vec![],
                };
                let ctx = ApplyContext {
                    source: OperationSource::UserExplicit,
                    previous_chain_hash: Hash::zero(),
                    timestamp: None,
                };
                state.apply(&op, &ctx).unwrap()
            });
        });
    }
    group.finish();
}

fn bench_apply_revise(c: &mut Criterion) {
    let mut group = c.benchmark_group("apply_revise");
    for size in [10, 100, 1000] {
        // Build state with concepts and a Contradicts relation
        let (mut state, ids) = build_state_with_n_concepts(size);
        let c1 = ids[0].clone();
        let c2 = ids[1].clone();

        // Add Contradicts relation
        let rel = Relation {
            id: RelationId::new(),
            from_concept: c1.clone(),
            to_concept: c2.clone(),
            relation_type: RelationType::Contradicts,
            evidence: vec![],
            confidence: 1.0,
            source_document: None,
            classification_confidence: None,
        };
        let op = EvolutionOperation::Relate { relation: rel };
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: None,
        };
        let (new_state, _) = state.apply(&op, &ctx).unwrap();
        state = new_state;

        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let op = EvolutionOperation::Revise {
                    concept_id: c1.clone(),
                    new_definition: "revised benchmark definition".into(),
                    conflict_set: vec![c2.clone()],
                    evidence: vec![],
                };
                let ctx = ApplyContext {
                    source: OperationSource::UserExplicit,
                    previous_chain_hash: Hash::zero(),
                    timestamp: None,
                };
                state.apply(&op, &ctx).unwrap()
            });
        });
    }
    group.finish();
}

fn bench_apply_retract(c: &mut Criterion) {
    let mut group = c.benchmark_group("apply_retract");
    for (n_concepts, n_relations) in [(10, 0), (100, 5), (1000, 20)] {
        let (state, ids, _) = build_state_with_relations(n_concepts, n_relations);
        let target = ids.last().unwrap().clone(); // retract the last concept (fewest relations)

        let label = format!("c{}_r{}", n_concepts, n_relations);
        group.bench_with_input(BenchmarkId::new("state", &label), &label, |b, _| {
            b.iter(|| {
                let op = EvolutionOperation::Retract {
                    concept_id: target.clone(),
                    reason: RetractionReason::UserExplicit,
                };
                let ctx = ApplyContext {
                    source: OperationSource::UserExplicit,
                    previous_chain_hash: Hash::zero(),
                    timestamp: None,
                };
                state.apply(&op, &ctx).unwrap()
            });
        });
    }
    group.finish();
}

fn bench_apply_relate(c: &mut Criterion) {
    let mut group = c.benchmark_group("apply_relate");
    for size in [10, 100, 1000] {
        let (state, ids) = build_state_with_n_concepts(size);

        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let relation = Relation {
                    id: RelationId::new(),
                    from_concept: ids[0].clone(),
                    to_concept: ids[1].clone(),
                    relation_type: RelationType::Enables,
                    evidence: vec![],
                    confidence: 0.8,
                    source_document: None,
                    classification_confidence: None,
                };
                let op = EvolutionOperation::Relate { relation };
                let ctx = ApplyContext {
                    source: OperationSource::UserExplicit,
                    previous_chain_hash: Hash::zero(),
                    timestamp: None,
                };
                state.apply(&op, &ctx).unwrap()
            });
        });
    }
    group.finish();
}

fn bench_apply_restructure(c: &mut Criterion) {
    let mut group = c.benchmark_group("apply_restructure");
    for n_nodes in [5, 20, 100] {
        let (mut state, _) = build_state_with_n_concepts(5);

        // Add some structure nodes
        for i in 0..n_nodes {
            let node = StructureNode {
                id: StructureNodeId::new(),
                title: format!("Section {}", i),
                node_type: "section".into(),
                parent: None,
                position: i as u32,
                content_hash: Hash::zero(),
                concept_refs: vec![],
            };
            state = state.add_structure_node(node).unwrap();
        }

        group.bench_with_input(BenchmarkId::from_parameter(n_nodes), &n_nodes, |b, _| {
            b.iter(|| {
                let new_node = StructureNode {
                    id: StructureNodeId::new(),
                    title: "New Section".into(),
                    node_type: "section".into(),
                    parent: None,
                    position: 0,
                    content_hash: Hash::zero(),
                    concept_refs: vec![],
                };
                let op = EvolutionOperation::Restructure {
                    old_structure_hash: state.structure_hash(),
                    new_nodes: vec![new_node],
                    justification: "benchmark restructure".into(),
                };
                let ctx = ApplyContext {
                    source: OperationSource::UserExplicit,
                    previous_chain_hash: Hash::zero(),
                    timestamp: None,
                };
                state.apply(&op, &ctx).unwrap()
            });
        });
    }
    group.finish();
}

fn bench_state_hash(c: &mut Criterion) {
    let mut group = c.benchmark_group("state_hash");
    for size in [0, 10, 100, 1000] {
        let (state, _) = build_state_with_n_concepts(size);

        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| state.state_hash());
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_apply_assert,
    bench_apply_refine,
    bench_apply_revise,
    bench_apply_retract,
    bench_apply_relate,
    bench_apply_restructure,
    bench_state_hash,
);
criterion_main!(benches);
