//! Does the property-test generator actually generate the whole operator?
//!
//! Every property test in this crate is only as good as what the generator can emit, and for a long
//! time it emitted six of the nine operations: `generate_op_extended` dispatched on `seed % 8`, so
//! **Merge, Split and Reinforce were produced by no property test anywhere**. Behind that single gap
//! sat the worst defect the crate has had — Merge and Split minted random UUIDs and wall-clock
//! timestamps inside the transition, so their records could never be replayed, while `verify_chain`
//! reported every chain intact. 403 tests were green over it.
//!
//! This file exists because that class of failure is invisible to every other kind of test,
//! including mutation testing. Narrowing a generator cannot make any test FAIL — it just quietly
//! stops exercising code, so `scripts/mutation_gate.py` reverting `% 11` to `% 8` is caught by
//! nothing, by construction. Coverage has to be asserted directly, as a property of the generator
//! itself, which is what these tests do.
//!
//! The rule: if the operator gains an operation, this file fails until the generator emits it.

mod common;

use sagrada_core::types::*;

/// Name the variant, so an unhandled one is a compile error rather than a silent "other".
fn variant_name(op: &EvolutionOperation) -> &'static str {
    match op {
        EvolutionOperation::Assert { .. } => "Assert",
        EvolutionOperation::Revise { .. } => "Revise",
        EvolutionOperation::Retract { .. } => "Retract",
        EvolutionOperation::Relate { .. } => "Relate",
        EvolutionOperation::Restructure { .. } => "Restructure",
        EvolutionOperation::Refine { .. } => "Refine",
        EvolutionOperation::Merge { .. } => "Merge",
        EvolutionOperation::Reinforce { .. } => "Reinforce",
        EvolutionOperation::Split { .. } => "Split",
    }
}

const ALL_OPERATIONS: [&str; 9] = [
    "Assert",
    "Revise",
    "Retract",
    "Relate",
    "Restructure",
    "Refine",
    "Merge",
    "Reinforce",
    "Split",
];

/// The generator must be able to emit all nine operations.
#[test]
fn the_generator_emits_every_operation() {
    let mut seen: std::collections::BTreeSet<&'static str> = std::collections::BTreeSet::new();

    // Walk a chain so the state grows and the state-dependent arms (Merge needs two Active
    // concepts, Revise needs an existing Contradicts relation) become reachable.
    let mut state = KnowledgeState::new();
    let mut prev_chain = Hash::zero();
    for seed in 0..600usize {
        let op = common::generate_op_extended(&state, seed);
        seen.insert(variant_name(&op));
        let ctx = sagrada_core::operations::ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: prev_chain.clone(),
            timestamp: Some(
                chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
        };
        if let Ok((next, record)) = state.apply(&op, &ctx) {
            prev_chain = record.chain_hash.clone();
            state = next;
        }
    }

    let missing: Vec<&str> = ALL_OPERATIONS
        .iter()
        .copied()
        .filter(|op| !seen.contains(op))
        .collect();
    assert!(
        missing.is_empty(),
        "the property-test generator never emits {missing:?}.\n\
         Every property test in this crate is blind to those operations, which is exactly how a \n\
         Critical lived behind a green suite. Add the missing arm(s) to \n\
         tests/common/mod.rs::generate_op_extended.\n\
         emitted: {seen:?}"
    );
}

/// A chain built by the generator must actually CONTAIN all nine operations.
///
/// Weaker-looking than the test above and it is not: `generate_op_extended` can propose an
/// operation that `apply()` then refuses, and `build_random_chain` falls back to Assert on error. So
/// an operation could be "generated" and never once land in a record — which is the same blind spot
/// wearing a disguise, since the property tests consume the RECORDS.
#[test]
fn a_generated_chain_contains_every_operation() {
    let mut seen: std::collections::BTreeSet<&'static str> = std::collections::BTreeSet::new();
    for seed in 0..40u64 {
        let (_, records) = common::build_random_chain(seed, 60);
        for r in &records {
            seen.insert(variant_name(&r.operation));
        }
    }
    let missing: Vec<&str> = ALL_OPERATIONS
        .iter()
        .copied()
        .filter(|op| !seen.contains(op))
        .collect();
    assert!(
        missing.is_empty(),
        "no generated chain ever contains {missing:?} — they are proposed but never applied, so \n\
         every record-consuming property test is still blind to them.\n\
         landed: {seen:?}"
    );
}
