//! W6 REPLAY_OPS (2026-09-02) through the PUBLIC surface only — crate-root re-exports and the
//! exchange JSON round trip a host actually goes through: build a chain through `apply`, write it
//! with `records_to_json`, read it back with `records_from_json`, translate with
//! `records_to_termops`, replay with `replay_ops` onto an empty prefix, and verify the fork with
//! `reconstruct_state`. The module's own tests (`engine/core/src/termops.rs`) pin every policy on
//! in-memory chains; this file pins that nothing is lost across the JSON boundary and that the
//! belief layer survives the re-derivation while the byte layer does not.

use sagrada_core::types::*;
use sagrada_core::{
    belief_root, diff_by_term, records_from_json, records_to_json, records_to_termops,
    reconstruct_state, relation_root, replay_ops, ripple_preview, ApplyContext, OnMissing,
    Outcome, ReplayPolicy, TermOpKind,
};

fn ctx(records: &[EvolutionRecord]) -> ApplyContext {
    ApplyContext {
        source: OperationSource::UserImplicit,
        previous_chain_hash: records
            .last()
            .map(|r| r.chain_hash.clone())
            .unwrap_or_else(Hash::zero),
        timestamp: Some(
            chrono::DateTime::parse_from_rfc3339("1859-11-24T00:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        ),
    }
}

fn id_of(state: &KnowledgeState, term: &str) -> ConceptId {
    state
        .concepts
        .values()
        .find(|c| c.term == term && c.status == ConceptStatus::Active)
        .unwrap()
        .id
        .clone()
}

fn step(state: &mut KnowledgeState, records: &mut Vec<EvolutionRecord>, op: EvolutionOperation) {
    let (ns, r) = state.apply(&op, &ctx(records)).unwrap();
    records.push(r);
    *state = ns;
}

fn span(s: &str) -> EvidenceRef {
    EvidenceRef {
        turn_number: 0,
        text_excerpt: String::new(),
        source: Some("sources/letters/0001.txt".into()),
        byte_start: Some(10),
        byte_end: Some(20),
        span_sha256: Some(s.to_string()),
        extractor: Some("test/0".into()),
    }
}

/// A small Darwin-shaped chain: asserts with span evidence, a DerivesFrom, a revise with a
/// conflict, a refine, a reinforce with a new span, a retract and a re-assert of the same term.
fn chain() -> (KnowledgeState, Vec<EvolutionRecord>) {
    let mut state = KnowledgeState::new();
    let mut records = Vec::new();
    let mut c = Concept::new("natural selection", "variation plus struggle");
    c.created_at = ctx(&records).timestamp.unwrap();
    c.source_evidence = vec![span(&"aa".repeat(32))];
    step(&mut state, &mut records, EvolutionOperation::Assert { concept: c });
    let mut c = Concept::new("finches", "beaks differ by island");
    c.created_at = ctx(&records).timestamp.unwrap();
    c.source_evidence = vec![span(&"bb".repeat(32))];
    step(&mut state, &mut records, EvolutionOperation::Assert { concept: c });
    let rel = Relation::new(
        id_of(&state, "finches"),
        id_of(&state, "natural selection"),
        RelationType::DerivesFrom,
        0.9,
    );
    step(&mut state, &mut records, EvolutionOperation::Relate { relation: rel });
    let op = EvolutionOperation::Revise {
        concept_id: id_of(&state, "finches"),
        new_definition: "beaks differ by island because selection differs".into(),
        conflict_set: vec![id_of(&state, "natural selection")],
        evidence: vec![span(&"cc".repeat(32))],
    };
    step(&mut state, &mut records, op);
    let op = EvolutionOperation::Refine {
        concept_id: id_of(&state, "natural selection"),
        new_definition: "variation plus struggle plus inheritance".into(),
        evidence: vec![],
    };
    step(&mut state, &mut records, op);
    let op = EvolutionOperation::Reinforce {
        concept_id: id_of(&state, "finches"),
        evidence: vec![span(&"dd".repeat(32))],
    };
    step(&mut state, &mut records, op);
    let mut c = Concept::new("lamarck", "acquired traits inherit");
    c.created_at = ctx(&records).timestamp.unwrap();
    step(&mut state, &mut records, EvolutionOperation::Assert { concept: c });
    let op = EvolutionOperation::Retract {
        concept_id: id_of(&state, "lamarck"),
        reason: RetractionReason::Contradiction,
    };
    step(&mut state, &mut records, op);
    let mut c = Concept::new("lamarck", "acquired traits inherit — retracted then re-read");
    c.created_at = ctx(&records).timestamp.unwrap();
    step(&mut state, &mut records, EvolutionOperation::Assert { concept: c });
    (state, records)
}

#[test]
fn json_roundtrip_then_replay_reproduces_the_belief_layer_and_verifies() {
    let (state, records) = chain();
    let json = serde_json::to_string(&records_to_json(&records)).unwrap();
    let back = records_from_json(&serde_json::from_str(&json).unwrap()).unwrap();
    let ops = records_to_termops(&back);
    assert_eq!(ops.len(), records.len());
    // Every op cites its record; the evidence rode through with its span hashes.
    for (i, op) in ops.iter().enumerate() {
        assert_eq!(op.source_index, i);
        assert_eq!(op.source_chain_hash, records[i].chain_hash);
        assert_eq!(op.source, OperationSource::UserImplicit);
    }
    assert!(matches!(&ops[5].op, TermOpKind::Reinforce { term, evidence } if term == "finches" && evidence[0].span_sha256.as_deref() == Some(&"dd".repeat(32))));
    assert!(matches!(&ops[7].op, TermOpKind::Retract { term, reason: RetractionReason::Contradiction } if term == "lamarck"));

    let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops, &ReplayPolicy::default()).unwrap();
    assert!(r.outcomes.iter().all(|o| matches!(o, Outcome::Applied { .. })), "{:?}", r.outcomes);
    assert_eq!(r.counts().total(), ops.len());
    assert_eq!(r.belief_root, belief_root(&state));
    assert_eq!(r.relation_root, relation_root(&state));
    assert!(diff_by_term(&state, &r.state).is_empty());
    assert_ne!(r.state.state_hash(), state.state_hash(), "byte layer: derived ids, not the recorded ones");
    // The fork is a real chain.
    let rebuilt = reconstruct_state(&KnowledgeState::new(), &r.records, &Hash::zero()).unwrap();
    assert_eq!(rebuilt.state_hash(), r.state.state_hash());
    // And its records are ordinary exchange records: they round-trip too.
    let fork_json = serde_json::to_string(&records_to_json(&r.records)).unwrap();
    let fork_back = records_from_json(&serde_json::from_str(&fork_json).unwrap()).unwrap();
    assert_eq!(fork_back, r.records);
}

#[test]
fn erasing_the_support_across_the_json_boundary_orphans_then_cascades_by_policy() {
    let (state, records) = chain();
    let json = serde_json::to_string(&records_to_json(&records)).unwrap();
    let back = records_from_json(&serde_json::from_str(&json).unwrap()).unwrap();
    let ops = records_to_termops(&back);
    // Erase "natural selection": drop its Assert (op 0); its Refine (op 4) and the Relate and
    // Revise that name it must be reported, never silently re-addressed.
    let erased: Vec<_> = ops[1..].to_vec();

    let skip = replay_ops(&KnowledgeState::new(), &Hash::zero(), &erased, &ReplayPolicy::default()).unwrap();
    let names: Vec<&str> = skip.outcomes.iter().map(Outcome::name).collect();
    assert_eq!(
        names,
        ["applied", "orphaned", "skipped", "skipped", "applied", "applied", "applied", "applied"]
    );
    assert_eq!(skip.counts().total(), erased.len());
    let d = diff_by_term(&skip.state, &state);
    assert_eq!(d.added.len(), 1, "the erased belief is the one thing the sand has that the fork lacks");
    assert_eq!(d.added[0].0, "natural selection");
    assert_eq!(d.changed.len(), 1, "the revise that named it as a conflict did not apply");
    assert_eq!(d.changed[0].0, "finches");
    assert_eq!(d.evidence_changed, Vec::<String>::new(), "the reinforce still applied: finches carries dd");
    assert!(reconstruct_state(&KnowledgeState::new(), &skip.records, &Hash::zero()).is_ok());
    assert_eq!(ripple_preview(&skip.state, "finches").unwrap(), Vec::<String>::new());

    let cascade = replay_ops(
        &KnowledgeState::new(),
        &Hash::zero(),
        &erased,
        &ReplayPolicy { on_missing: OnMissing::Cascade, orphan_dependents: true },
    )
    .unwrap();
    let names: Vec<&str> = cascade.outcomes.iter().map(Outcome::name).collect();
    assert_eq!(
        names,
        ["applied", "cascaded", "skipped", "skipped", "skipped", "applied", "applied", "applied"]
    );
    let cascaded_records: Vec<&EvolutionRecord> = cascade
        .records
        .iter()
        .filter(|r| matches!(r.operation, EvolutionOperation::Retract { reason: RetractionReason::Cascade, .. }))
        .collect();
    assert_eq!(cascaded_records.len(), 1);
    assert!(reconstruct_state(&KnowledgeState::new(), &cascade.records, &Hash::zero()).is_ok());
    let d = diff_by_term(&cascade.state, &state);
    let mut added: Vec<&str> = d.added.iter().map(|(t, _)| t.as_str()).collect();
    added.sort();
    assert_eq!(added, ["finches", "natural selection"]);
}

#[test]
fn ripple_preview_on_the_built_chain_is_the_dependent_and_empty_below_it() {
    let (state, _) = chain();
    assert_eq!(ripple_preview(&state, "natural selection").unwrap(), ["finches"]);
    assert_eq!(ripple_preview(&state, "finches").unwrap(), Vec::<String>::new());
    assert_eq!(ripple_preview(&state, "lamarck").unwrap(), Vec::<String>::new());
    assert_eq!(ripple_preview(&state, "darwin"), None);
}
