//! Temporal queries over knowledge state evolution.
//!
//! Enables point-in-time reconstruction, concept history tracking,
//! time-range diffs, and convergence trajectory analysis.
//!
//! All functions in this module are pure queries — they never mutate state
//! and have zero impact on chain hashes.
//!
//! # Functions
//!
//! - **state_at**: Reconstruct state at a specific record index (VERIFICATION-adjacent: replays
//!   through `apply`, so it pays full hashing per record — correct, but O(index) hashes)
//! - **replay_state**: The same reconstruction, DISPLAY lane — folds through the hash-free
//!   `KnowledgeState::transition` instead, for callers (a time-scrub UI, a diff) that don't need
//!   a verified hash on every intermediate step. See its own doc comment for the full contract.
//! - **fold_step** / **build_checkpoints** / **seek_checkpointed**: the hash-free fold's building
//!   blocks, `pub` so a binding-side scrub cursor (checkpoints + O(1) tick) can be built without
//!   reaching into core's crate-internal `KnowledgeState::transition`.
//! - **concept_history**: Track a concept's definition evolution over time (including the record
//!   that MINTED it when that was a Merge or a Split — `merge_target` / `split_target`, W1)
//! - **birth_index_by_term** / **BirthIndex**: The record that first MINTED a term (Assert, Merge
//!   or Split), under the same term-identity rule `concept_history_by_term` resolves with
//! - **range_diff**: Diff between two points in the evolution chain
//! - **convergence_trajectory**: Coherence score at every step (reflective equilibrium)
//! - **index_at_timestamp** / **timestamp_anomalies**: Resolve a wall-clock time to a record
//!   index under the honest rule that timestamps are not enforced monotone

use crate::analysis;
use crate::diff::StateDiff;
use crate::error::EngineError;
use crate::operations::ApplyContext;
use crate::types::*;

// ===========================================================================
// E2a: Point-in-Time State
// ===========================================================================

/// Reconstruct the knowledge state as it existed after applying records[0..=index].
///
/// This is a lightweight replay that does NOT verify chain hashes (for performance).
/// Use `merkle::reconstruct_state` if you need verified reconstruction.
///
/// Returns an error if any operation fails to apply, or if the index is out of range.
pub fn state_at(
    initial: &KnowledgeState,
    records: &[EvolutionRecord],
    index: usize,
) -> Result<KnowledgeState, EngineError> {
    // The empty-record case used to return `Ok(initial)` here, which made index 0 mean two
    // different things — "the initial state" with no records, and "the state after record 0"
    // otherwise. Callers reasonably assume the second: the PyO3 binding trusts the Ok and then
    // slices `records[..=index]`, so `state_at(&init, &[], 0)` PANICKED across the FFI
    // ("range end index 0 out of range for slice of length 0") while every other out-of-range
    // index returned a clean error. Index 0 now means "after record 0", unconditionally.
    if index >= records.len() {
        return Err(EngineError::ConflictDetected(format!(
            "index {} out of range (records len = {})",
            index,
            records.len()
        )));
    }

    let mut state = initial.clone();
    for record in &records[..=index] {
        let ctx = ApplyContext {
            source: record.source.clone(),
            previous_chain_hash: Hash::zero(), // not verifying chain
            timestamp: Some(record.timestamp),
        };
        let (new_state, _) = state.apply(&record.operation, &ctx)?;
        state = new_state;
    }

    Ok(state)
}

// ===========================================================================
// F2: Hash-free replay (DISPLAY lane) + timestamp -> index resolution
// ===========================================================================

/// Reconstruct the knowledge state at a specific record index — same contract as `state_at`
/// (state after `records[0..=index]`, same out-of-range error), but folded through
/// `KnowledgeState::transition` instead of `apply`. See `transition`'s doc comment for what that
/// costs less and why the result's `state_hash` field is `Hash::zero()` until `finalize_hash()`.
/// This function makes no other decision of its own — it is `state_at`'s loop, cheaper.
pub fn replay_state(
    initial: &KnowledgeState,
    records: &[EvolutionRecord],
    index: usize,
) -> Result<KnowledgeState, EngineError> {
    if index >= records.len() {
        return Err(EngineError::ConflictDetected(format!(
            "index {} out of range (records len = {})",
            index,
            records.len()
        )));
    }

    let mut state = initial.clone();
    for record in &records[..=index] {
        state = fold_step(&state, record)?;
    }

    Ok(state)
}

/// Fold exactly one record onto `state` via the hash-free transition. The single `pub` gateway
/// onto `KnowledgeState::transition` (crate-internal, deliberately — core's own hashing story
/// stays behind `apply`); `replay_state`, `build_checkpoints`, and `seek_checkpointed` below are
/// all built from this one call, and a binding-side scrub cursor's `tick(+1)` fast path folds
/// through it directly.
///
/// `record.prior_state_hash` IS `self.state_hash()` at the moment this record was first created
/// by `apply` — stamped there by that same computation, not recomputed here. Reusing it is what
/// makes this fold hash-free even through Merge/Split, whose minted concept ids are a pure
/// function of that exact value (see `transition`'s doc comment for why substituting anything
/// else would silently mint the wrong ids).
pub fn fold_step(
    state: &KnowledgeState,
    record: &EvolutionRecord,
) -> Result<KnowledgeState, EngineError> {
    state.transition(&record.operation, &record.prior_state_hash, record.timestamp)
}

/// Build k-spaced checkpoints across `records` in ONE forward fold pass: each entry is
/// `(record_index, state after records[0..=record_index])`, ascending by `record_index`, always
/// including index 0 and every `k`-th index after it (`k` is floored to 1 if given as 0). At
/// k=512 over 10^5 records that's ~195 cloned states — the RAM budget the scrub-cursor design
/// accepted in exchange for bounding any `seek_checkpointed` fold to at most `k` records instead
/// of replaying from genesis.
pub fn build_checkpoints(
    initial: &KnowledgeState,
    records: &[EvolutionRecord],
    k: usize,
) -> Result<Vec<(usize, KnowledgeState)>, EngineError> {
    let k = k.max(1);
    let mut checkpoints = Vec::new();
    let mut state = initial.clone();
    for (i, record) in records.iter().enumerate() {
        state = fold_step(&state, record)?;
        if i % k == 0 {
            checkpoints.push((i, state.clone()));
        }
    }
    Ok(checkpoints)
}

/// Reconstruct the state at `index` from the nearest checkpoint `<= index` in `checkpoints`,
/// folding forward the remainder — at most `k` records, where `k` is implicit in the spacing
/// `checkpoints` was built with. `checkpoints` must be sorted ascending by record index and
/// include index 0, exactly what `build_checkpoints` returns; passing anything else is a logic
/// error in the caller; this function does not re-validate the invariant.
pub fn seek_checkpointed(
    checkpoints: &[(usize, KnowledgeState)],
    records: &[EvolutionRecord],
    index: usize,
) -> Result<KnowledgeState, EngineError> {
    if index >= records.len() {
        return Err(EngineError::ConflictDetected(format!(
            "index {} out of range (records len = {})",
            index,
            records.len()
        )));
    }

    // `checkpoints` is sorted ascending; partition_point finds the first entry PAST `index`, so
    // subtracting 1 gives the nearest one at or before it. checkpoints[0].0 == 0 <= index always
    // (index is a valid usize), so the partition point is always >= 1 here.
    let cp_pos = checkpoints.partition_point(|(ci, _)| *ci <= index) - 1;
    let (checkpoint_index, checkpoint_state) = &checkpoints[cp_pos];

    let mut state = checkpoint_state.clone();
    for record in &records[checkpoint_index + 1..=index] {
        state = fold_step(&state, record)?;
    }
    Ok(state)
}

/// The last record index whose timestamp is `<= ts`, or `None` if every record's timestamp is
/// after `ts` (including the empty-records case).
///
/// Timestamps are **not** enforced monotone. Chain order — the `chain_hash` links between
/// records — is the truth about what happened when; a record's own `timestamp` is testimony
/// about the wall clock, and wall clocks run backward (a corrected system clock, evidence
/// ingested out of order, a clock pinned for a deterministic test). This function does not
/// paper over that: it returns literally the last index in chain order whose stamped timestamp
/// satisfies the bound, even if a lower index has a later timestamp. `timestamp_anomalies` is
/// how a caller finds and renders those disagreements instead of silently trusting the
/// timestamp axis as if it were the index axis.
///
/// Implemented as a linear scan on purpose, not a binary search: a binary search over a
/// non-monotone sequence needs extra bookkeeping to even define "last index `<= ts`" correctly
/// once timestamps can go backward, and at `n = 10^5` a scan costs microseconds of `DateTime`
/// comparisons — nowhere near the part of the budget this estate is spending (see
/// `results/e0_benches/SCRUB_10E5.md`). Correct and simple beats clever here.
pub fn index_at_timestamp(records: &[EvolutionRecord], ts: chrono::DateTime<chrono::Utc>) -> Option<usize> {
    let mut result = None;
    for (i, record) in records.iter().enumerate() {
        if record.timestamp <= ts {
            result = Some(i);
        }
    }
    result
}

/// Every record index whose timestamp is earlier than the record immediately before it in chain
/// order — i.e., every point where the wall clock ran backward across a chain-hash-linked step.
/// Empty for a chain whose timestamps happen to be monotone; a non-empty result is not an error,
/// it is the honest record of a clock anomaly. Pairs with `index_at_timestamp`: a caller
/// resolving a UI time input to an index can check whether that neighborhood has an anomaly and
/// say so, rather than presenting a single resolved index as if the timestamp axis were as
/// trustworthy as the chain itself.
pub fn timestamp_anomalies(records: &[EvolutionRecord]) -> Vec<usize> {
    let mut anomalies = Vec::new();
    for i in 1..records.len() {
        if records[i].timestamp < records[i - 1].timestamp {
            anomalies.push(i);
        }
    }
    anomalies
}

// ===========================================================================
// E2b: Concept History
// ===========================================================================

/// A snapshot of a concept at a specific point in the evolution chain.
#[derive(Debug, Clone)]
pub struct ConceptSnapshot {
    /// Index of the record that produced this snapshot.
    pub record_index: usize,
    /// Type of operation applied.
    pub operation_type: String,
    /// Definition at this point (None for retract/reinforce).
    pub definition: Option<String>,
    /// Confidence at this point (None if concept doesn't exist yet).
    pub confidence: Option<f64>,
    /// Timestamp of the record.
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Track the full evolution history of a specific concept.
///
/// Returns a chronological list of snapshots — one for each record
/// that affected this concept.
pub fn concept_history(
    records: &[EvolutionRecord],
    concept_id: &ConceptId,
) -> Vec<ConceptSnapshot> {
    let mut snapshots = Vec::new();

    for (i, record) in records.iter().enumerate() {
        let snapshot = match &record.operation {
            EvolutionOperation::Assert { concept } if concept.id == *concept_id => {
                Some(ConceptSnapshot {
                    record_index: i,
                    operation_type: "assert".to_string(),
                    definition: Some(concept.definition.clone()),
                    confidence: Some(1.0),
                    timestamp: record.timestamp,
                })
            }
            EvolutionOperation::Refine {
                concept_id: cid,
                new_definition,
                ..
            } if cid == concept_id => Some(ConceptSnapshot {
                record_index: i,
                operation_type: "refine".to_string(),
                definition: Some(new_definition.clone()),
                confidence: None, // confidence unchanged by refine
                timestamp: record.timestamp,
            }),
            EvolutionOperation::Revise {
                concept_id: cid,
                new_definition,
                ..
            } if cid == concept_id => Some(ConceptSnapshot {
                record_index: i,
                operation_type: "revise".to_string(),
                definition: Some(new_definition.clone()),
                confidence: None,
                timestamp: record.timestamp,
            }),
            EvolutionOperation::Retract {
                concept_id: cid, ..
            } if cid == concept_id => Some(ConceptSnapshot {
                record_index: i,
                operation_type: "retract".to_string(),
                definition: None,
                confidence: None,
                timestamp: record.timestamp,
            }),
            EvolutionOperation::Reinforce {
                concept_id: cid, ..
            } if cid == concept_id => Some(ConceptSnapshot {
                record_index: i,
                operation_type: "reinforce".to_string(),
                definition: None, // definition unchanged
                confidence: None, // confidence bumped but we don't track exact value here
                timestamp: record.timestamp,
            }),
            EvolutionOperation::Merge { concept_ids, .. } if concept_ids.contains(concept_id) => {
                Some(ConceptSnapshot {
                    record_index: i,
                    operation_type: "merge_source".to_string(),
                    definition: None, // concept superseded
                    confidence: None,
                    timestamp: record.timestamp,
                })
            }
            // The MINTED side of a Merge (W1, 2026-09-02). Until now a merged concept's history
            // had no entry for the record that created it — `concept_history_by_term` went to the
            // trouble of deriving the minted id and then found nothing at its birth, so a
            // merge-minted term's history was empty, or began at whatever later Refine touched it.
            // The minted id is recomputed exactly the way `transition_merge` mints it (a pure
            // function of the record's own prior_state_hash + payload), so this costs one small
            // hash per Merge record and can never point at a different concept than `apply` did.
            EvolutionOperation::Merge {
                concept_ids,
                merged_term,
                merged_definition,
                ..
            } if crate::operations::derive_merged_concept_id(
                &record.prior_state_hash,
                concept_ids,
                merged_term,
                merged_definition,
            ) == *concept_id =>
            {
                Some(ConceptSnapshot {
                    record_index: i,
                    operation_type: "merge_target".to_string(),
                    definition: Some(merged_definition.clone()),
                    confidence: Some(1.0), // what transition_merge stamps on the merged concept
                    timestamp: record.timestamp,
                })
            }
            EvolutionOperation::Split {
                concept_id: cid, ..
            } if cid == concept_id => Some(ConceptSnapshot {
                record_index: i,
                operation_type: "split".to_string(),
                definition: None, // concept superseded
                confidence: None,
                timestamp: record.timestamp,
            }),
            // The MINTED side of a Split — same reasoning as merge_target above, per child.
            EvolutionOperation::Split {
                concept_id: source,
                new_concepts,
                ..
            } => new_concepts
                .iter()
                .enumerate()
                .find(|(index, (t, d))| {
                    crate::operations::derive_split_concept_id(
                        &record.prior_state_hash,
                        source,
                        *index,
                        t,
                        d,
                    ) == *concept_id
                })
                .map(|(_, (_, d))| ConceptSnapshot {
                    record_index: i,
                    operation_type: "split_target".to_string(),
                    definition: Some(d.clone()),
                    confidence: Some(1.0), // what transition_split stamps on each child
                    timestamp: record.timestamp,
                }),
            _ => None,
        };

        if let Some(snap) = snapshot {
            snapshots.push(snap);
        }
    }

    snapshots
}

/// Every snapshot for a TERM, across every concept id that ever bore it.
///
/// [`concept_history`] is keyed by `ConceptId`, which is correct for the core but wrong for the
/// question a user actually asks. A term can be carried by several ids over its life: re-asserting a
/// retracted term is legal (`transition_assert` only rejects duplicates among ACTIVE concepts) and mints
/// a fresh id, so the id-keyed history of the new concept begins at the re-assert and the retraction
/// vanishes.
///
/// That made `assert -> retract -> assert` report a single clean assert of the new definition — and
/// while the term was retracted it reported "concept not found" at all, because the shipping lookup
/// resolved terms only among Active concepts. A rule could be retracted and quietly restored with a
/// different definition, and the history would show neither the retraction nor the substitution.
/// That is the exact opposite of the claim this operator exists to make.
///
/// Matching is on the operator's own normalized term (`normalize_term`: trim + NFC + lowercase), so
/// it follows the same identity rule that decides whether a re-assert was a duplicate in the first
/// place. `Merge` and `Split` are included as term-minting operations. Snapshots are returned in
/// record order across all contributing ids.
pub fn concept_history_by_term(records: &[EvolutionRecord], term: &str) -> Vec<ConceptSnapshot> {
    let target = crate::operations::normalize_term(term);

    // Every id that ever bore this term, in first-appearance order — `minted_concepts` recomputes
    // Merge/Split ids the same deterministic way `apply` does, which is only possible at all
    // because those ids stopped being random.
    let mut ids: Vec<ConceptId> = Vec::new();
    for record in records {
        for (id, minted_term) in minted_concepts(record) {
            if crate::operations::normalize_term(&minted_term) == target && !ids.contains(&id) {
                ids.push(id);
            }
        }
    }

    let mut snapshots: Vec<ConceptSnapshot> = ids
        .iter()
        .flat_map(|id| concept_history(records, id))
        .collect();
    snapshots.sort_by_key(|s| s.record_index);
    snapshots
}

// ===========================================================================
// W1: Birth index — the record that first MINTED a term
// ===========================================================================

/// Every term an operation MINTS — gives a concept its first id under — in payload order. Three
/// operations do: `Assert` (the concept's own term), `Merge` (`merged_term`), `Split` (each new
/// concept's term). `Revise`/`Refine`/`Reinforce`/`Retract`/`Relate`/`Restructure` act on ids that
/// already exist and never give a term its first breath, so they mint nothing.
/// Every concept a record MINTS, as `(id, term)` pairs in payload order — the id-side twin of
/// [`minted_terms`]. `Assert` carries its id in the payload; `Merge` and `Split` mint ids that are
/// a pure function of the record's `prior_state_hash` and payload
/// (`operations::derive_merged_concept_id` / `derive_split_concept_id`), recomputed here exactly as
/// `apply` computes them. This is THE id→term rule of a chain: `concept_history_by_term` resolves
/// a term to its ids through it, and `termops::records_to_termops` (W6) resolves ids back to
/// terms through it, so the two directions can never disagree. Ids are meaningful only within
/// the chain that minted them.
pub fn minted_concepts(record: &EvolutionRecord) -> Vec<(ConceptId, String)> {
    match &record.operation {
        EvolutionOperation::Assert { concept } => vec![(concept.id.clone(), concept.term.clone())],
        EvolutionOperation::Merge {
            concept_ids,
            merged_term,
            merged_definition,
            ..
        } => vec![(
            crate::operations::derive_merged_concept_id(
                &record.prior_state_hash,
                concept_ids,
                merged_term,
                merged_definition,
            ),
            merged_term.clone(),
        )],
        EvolutionOperation::Split {
            concept_id,
            new_concepts,
            ..
        } => new_concepts
            .iter()
            .enumerate()
            .map(|(index, (t, d))| {
                (
                    crate::operations::derive_split_concept_id(
                        &record.prior_state_hash,
                        concept_id,
                        index,
                        t,
                        d,
                    ),
                    t.clone(),
                )
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn minted_terms(op: &EvolutionOperation) -> Vec<&str> {
    match op {
        EvolutionOperation::Assert { concept } => vec![concept.term.as_str()],
        EvolutionOperation::Merge { merged_term, .. } => vec![merged_term.as_str()],
        EvolutionOperation::Split { new_concepts, .. } => {
            new_concepts.iter().map(|(t, _)| t.as_str()).collect()
        }
        _ => Vec::new(),
    }
}

/// The record index at which `term` was first born: the earliest record whose operation minted a
/// concept bearing the term (see `minted_terms`), matched under the operator's own identity rule
/// (`normalize_term`: trim + NFC + lowercase) — the same rule `concept_history_by_term` resolves
/// with, so the two can never disagree about which term is meant.
///
/// "First" is literal. A term that was asserted, retracted and asserted again was born ONCE, at the
/// first assert; the re-assert is a later chapter of the same term's history. That is exactly
/// where `concept_history_by_term(records, term)[0].record_index` already points (a concept has no
/// event before the record that minted it, and a term's ids are fixed at birth — no operation
/// renames), which `birth_index_agrees_with_history_by_term` pins. `None` when no record ever
/// minted the term.
///
/// One forward scan with early return. To answer many terms over one chain, build a
/// [`BirthIndex`] once instead.
pub fn birth_index_by_term(records: &[EvolutionRecord], term: &str) -> Option<usize> {
    let target = crate::operations::normalize_term(term);
    records.iter().position(|record| {
        minted_terms(&record.operation)
            .into_iter()
            .any(|t| crate::operations::normalize_term(t) == target)
    })
}

/// [`birth_index_by_term`] for every term of one chain at once: normalized term → first minting
/// record index, built in one forward pass so a caller (the PyO3 binding memoizes one per state)
/// can answer any number of `birth_index(term)` queries without rescanning. `get` normalizes the
/// query term itself, so callers outside this crate never need `normalize_term`, which stays
/// crate-private on purpose.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BirthIndex {
    by_term: std::collections::BTreeMap<String, usize>,
}

impl BirthIndex {
    /// One forward pass over `records`; the first minting index wins for each normalized term.
    pub fn build(records: &[EvolutionRecord]) -> Self {
        let mut by_term = std::collections::BTreeMap::new();
        for (i, record) in records.iter().enumerate() {
            for t in minted_terms(&record.operation) {
                by_term
                    .entry(crate::operations::normalize_term(t))
                    .or_insert(i);
            }
        }
        Self { by_term }
    }

    /// The birth index of `term` (normalized here), or `None` if the chain never minted it.
    pub fn get(&self, term: &str) -> Option<usize> {
        self.by_term
            .get(&crate::operations::normalize_term(term))
            .copied()
    }

    /// Number of distinct (normalized) terms the chain ever minted.
    pub fn len(&self) -> usize {
        self.by_term.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_term.is_empty()
    }
}

// ===========================================================================
// E2c: Time-Range Diff
// ===========================================================================

/// Compute the diff between the state at two points in the evolution chain.
///
/// Reconstructs state at `from_index` and `to_index`, then diffs them.
/// `from_index` must be <= `to_index`.
pub fn range_diff(
    initial: &KnowledgeState,
    records: &[EvolutionRecord],
    from_index: usize,
    to_index: usize,
) -> Result<StateDiff, EngineError> {
    if from_index > to_index {
        return Err(EngineError::ConflictDetected(format!(
            "from_index {} > to_index {}",
            from_index, to_index
        )));
    }

    let state_from = state_at(initial, records, from_index)?;
    let state_to = state_at(initial, records, to_index)?;
    Ok(state_from.diff(&state_to))
}

// ===========================================================================
// E2d: Convergence Trajectory
// ===========================================================================

/// A snapshot of coherence metrics at a specific point in the evolution chain.
#[derive(Debug, Clone)]
pub struct CoherenceSnapshot {
    /// Index of the record.
    pub record_index: usize,
    /// Coherence score at this point [0.0–1.0].
    pub coherence_score: f64,
    /// Number of unresolved contradictions at this point.
    pub contradiction_count: usize,
    /// Number of active concepts at this point.
    pub concept_count: usize,
    /// Dominant epistemic direction at this point.
    pub direction: analysis::Direction,
}

/// Compute the convergence trajectory over the full evolution history.
///
/// At each record, reconstructs the state and computes coherence metrics.
/// This is the strongest evaluation metric — it shows reflective equilibrium
/// happening over time, not just a static score.
///
/// `direction_window` controls the sliding window for direction analysis.
/// If 0, direction is computed over all records up to that point.
pub fn convergence_trajectory(
    initial: &KnowledgeState,
    records: &[EvolutionRecord],
    direction_window: usize,
) -> Result<Vec<CoherenceSnapshot>, EngineError> {
    if records.is_empty() {
        return Ok(vec![]);
    }

    let mut snapshots = Vec::with_capacity(records.len());
    let mut state = initial.clone();

    for (i, record) in records.iter().enumerate() {
        let ctx = ApplyContext {
            source: record.source.clone(),
            previous_chain_hash: Hash::zero(),
            timestamp: Some(record.timestamp),
        };
        let (new_state, _) = state.apply(&record.operation, &ctx)?;
        state = new_state;

        // Compute coherence on current state with all records up to this point
        let records_so_far = &records[..=i];
        let report = analysis::coherence(&state, records_so_far);

        // Direction over the trailing WINDOW, not over everything seen so far.
        //
        // `epistemic_direction` counts operations across whatever slice it is handed and only
        // consults `window_size` when shaping its `trend` field — which this function discards. So
        // passing the window through did nothing: every window value returned the same verdict, and
        // a chain of 8 asserts followed by 6 revises reported Broadening at window=1. The doc
        // comment on this function promised otherwise. Slice first, so the window is real.
        let window_start = if direction_window == 0 {
            0
        } else {
            (i + 1).saturating_sub(direction_window)
        };
        let dir_report =
            analysis::epistemic_direction(&records[window_start..=i], direction_window);

        snapshots.push(CoherenceSnapshot {
            record_index: i,
            coherence_score: report.coherence_score,
            contradiction_count: report.unresolved_contradictions.len(),
            concept_count: state.concept_count(),
            direction: dir_report.direction,
        });
    }

    Ok(snapshots)
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::ApplyContext;

    /// Helper: create a state + records by applying a sequence of operations.
    fn build_state_with_records(
        ops: Vec<EvolutionOperation>,
    ) -> (KnowledgeState, Vec<EvolutionRecord>) {
        let initial = KnowledgeState::new();
        let mut state = initial.clone();
        let mut records = Vec::new();
        let mut prev_chain = Hash::zero();

        for op in &ops {
            let ctx = ApplyContext {
                source: OperationSource::UserExplicit,
                previous_chain_hash: prev_chain.clone(),
                timestamp: None,
            };
            let (new_state, record) = state.apply(op, &ctx).expect("apply should succeed");
            prev_chain = record.chain_hash.clone();
            records.push(record);
            state = new_state;
        }

        (state, records)
    }

    fn assert_op(term: &str, def: &str) -> EvolutionOperation {
        EvolutionOperation::Assert {
            concept: Concept::new(term, def),
        }
    }

    fn concept_id_in_records(records: &[EvolutionRecord], term: &str) -> ConceptId {
        for r in records {
            if let EvolutionOperation::Assert { concept } = &r.operation {
                if concept.term == term {
                    return concept.id.clone();
                }
            }
        }
        panic!("concept '{}' not found in records", term);
    }

    // -- E2a: state_at tests --

    #[test]
    fn state_at_index_zero_has_one_concept() {
        let ops = vec![
            assert_op("A", "definition A"),
            assert_op("B", "definition B"),
            assert_op("C", "definition C"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let s = state_at(&initial, &records, 0).unwrap();
        assert_eq!(s.concept_count(), 1);
    }

    #[test]
    fn state_at_last_index_matches_final_state() {
        let ops = vec![
            assert_op("A", "definition A"),
            assert_op("B", "definition B"),
            assert_op("C", "definition C"),
        ];
        let (final_state, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let s = state_at(&initial, &records, records.len() - 1).unwrap();
        assert_eq!(s.state_hash(), final_state.state_hash());
    }

    #[test]
    fn state_at_out_of_range_returns_error() {
        let ops = vec![assert_op("A", "definition A")];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        assert!(state_at(&initial, &records, 5).is_err());
    }

    #[test]
    fn state_at_middle_has_correct_concept_count() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
            assert_op("C", "def C"),
            assert_op("D", "def D"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let s = state_at(&initial, &records, 1).unwrap();
        assert_eq!(s.concept_count(), 2);

        let s = state_at(&initial, &records, 2).unwrap();
        assert_eq!(s.concept_count(), 3);
    }

    #[test]
    fn state_at_with_refine_shows_updated_definition() {
        let c = Concept::new("A", "original");
        let cid = c.id.clone();
        let ops = vec![
            EvolutionOperation::Assert { concept: c },
            EvolutionOperation::Refine {
                concept_id: cid.clone(),
                new_definition: "refined".to_string(),
                evidence: vec![],
            },
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let s0 = state_at(&initial, &records, 0).unwrap();
        assert_eq!(s0.concepts.get(&cid).unwrap().definition, "original");

        let s1 = state_at(&initial, &records, 1).unwrap();
        assert_eq!(s1.concepts.get(&cid).unwrap().definition, "refined");
    }

    // -- E2b: concept_history tests --

    #[test]
    fn concept_history_empty_records() {
        let cid = ConceptId::new();
        let history = concept_history(&[], &cid);
        assert!(history.is_empty());
    }

    #[test]
    fn concept_history_tracks_assert() {
        let ops = vec![assert_op("A", "definition A")];
        let (_, records) = build_state_with_records(ops);
        let cid = concept_id_in_records(&records, "A");

        let history = concept_history(&records, &cid);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].operation_type, "assert");
        assert_eq!(history[0].definition.as_deref(), Some("definition A"));
        assert_eq!(history[0].record_index, 0);
    }

    #[test]
    fn concept_history_tracks_refine_and_revise() {
        let c = Concept::new("A", "original");
        let cid = c.id.clone();
        let ops = vec![
            EvolutionOperation::Assert { concept: c },
            EvolutionOperation::Refine {
                concept_id: cid.clone(),
                new_definition: "refined".to_string(),
                evidence: vec![],
            },
            EvolutionOperation::Revise {
                concept_id: cid.clone(),
                new_definition: "revised".to_string(),
                conflict_set: vec![cid.clone()],
                evidence: vec![],
            },
        ];
        let (_, records) = build_state_with_records(ops);

        let history = concept_history(&records, &cid);
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].operation_type, "assert");
        assert_eq!(history[1].operation_type, "refine");
        assert_eq!(history[1].definition.as_deref(), Some("refined"));
        assert_eq!(history[2].operation_type, "revise");
        assert_eq!(history[2].definition.as_deref(), Some("revised"));
    }

    #[test]
    fn concept_history_ignores_unrelated_concepts() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
            assert_op("C", "def C"),
        ];
        let (_, records) = build_state_with_records(ops);
        let cid_b = concept_id_in_records(&records, "B");

        let history = concept_history(&records, &cid_b);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].operation_type, "assert");
        assert_eq!(history[0].record_index, 1);
    }

    #[test]
    fn concept_history_tracks_retract() {
        let c = Concept::new("A", "original");
        let cid = c.id.clone();
        let ops = vec![
            EvolutionOperation::Assert { concept: c },
            EvolutionOperation::Retract {
                concept_id: cid.clone(),
                reason: RetractionReason::UserExplicit,
            },
        ];
        let (_, records) = build_state_with_records(ops);

        let history = concept_history(&records, &cid);
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].operation_type, "retract");
        assert!(history[1].definition.is_none());
    }

    #[test]
    fn concept_history_tracks_reinforce() {
        let c = Concept::new("A", "original");
        let cid = c.id.clone();
        let ops = vec![
            EvolutionOperation::Assert { concept: c },
            EvolutionOperation::Reinforce {
                concept_id: cid.clone(),
                evidence: vec![],
            },
        ];
        let (_, records) = build_state_with_records(ops);

        let history = concept_history(&records, &cid);
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].operation_type, "reinforce");
    }

    // -- E2c: range_diff tests --

    #[test]
    fn range_diff_same_index_is_empty() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let diff = range_diff(&initial, &records, 0, 0).unwrap();
        assert!(diff.concepts_added.is_empty());
        assert!(diff.concepts_removed.is_empty());
    }

    #[test]
    fn range_diff_shows_concepts_added() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
            assert_op("C", "def C"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let diff = range_diff(&initial, &records, 0, 2).unwrap();
        // Between index 0 (A) and index 2 (A+B+C), B and C were added
        assert_eq!(diff.concepts_added.len(), 2);
    }

    #[test]
    fn range_diff_shows_modified_concept() {
        let c = Concept::new("A", "original");
        let cid = c.id.clone();
        let ops = vec![
            EvolutionOperation::Assert { concept: c },
            EvolutionOperation::Refine {
                concept_id: cid,
                new_definition: "refined".to_string(),
                evidence: vec![],
            },
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let diff = range_diff(&initial, &records, 0, 1).unwrap();
        assert_eq!(diff.concepts_modified.len(), 1);
    }

    #[test]
    fn range_diff_from_greater_than_to_returns_error() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        assert!(range_diff(&initial, &records, 1, 0).is_err());
    }

    // -- E2d: convergence_trajectory tests --

    #[test]
    fn convergence_trajectory_empty_records() {
        let initial = KnowledgeState::new();
        let traj = convergence_trajectory(&initial, &[], 0).unwrap();
        assert!(traj.is_empty());
    }

    #[test]
    fn convergence_trajectory_length_matches_records() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
            assert_op("C", "def C"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let traj = convergence_trajectory(&initial, &records, 0).unwrap();
        assert_eq!(traj.len(), 3);
    }

    #[test]
    fn convergence_trajectory_concept_count_increases() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
            assert_op("C", "def C"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let traj = convergence_trajectory(&initial, &records, 0).unwrap();
        assert_eq!(traj[0].concept_count, 1);
        assert_eq!(traj[1].concept_count, 2);
        assert_eq!(traj[2].concept_count, 3);
    }

    #[test]
    fn convergence_trajectory_no_contradictions_means_equilibrium() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let traj = convergence_trajectory(&initial, &records, 0).unwrap();
        for snap in &traj {
            assert_eq!(snap.contradiction_count, 0);
            // Without contradictions, coherence should be high
            assert!(snap.coherence_score >= 0.9);
        }
    }

    #[test]
    fn convergence_trajectory_all_asserts_is_broadening() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
            assert_op("C", "def C"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let traj = convergence_trajectory(&initial, &records, 0).unwrap();
        for snap in &traj {
            assert_eq!(snap.direction, analysis::Direction::Broadening);
        }
    }

    #[test]
    fn convergence_trajectory_records_indices() {
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let traj = convergence_trajectory(&initial, &records, 0).unwrap();
        assert_eq!(traj[0].record_index, 0);
        assert_eq!(traj[1].record_index, 1);
    }

    #[test]
    fn state_at_consistency_with_reconstruct() {
        // state_at(last) should produce the same state hash as full reconstruction
        let ops = vec![
            assert_op("A", "def A"),
            assert_op("B", "def B"),
            assert_op("C", "def C"),
        ];
        let (_, records) = build_state_with_records(ops);
        let initial = KnowledgeState::new();

        let from_state_at = state_at(&initial, &records, records.len() - 1).unwrap();
        let from_reconstruct =
            crate::merkle::reconstruct_state(&initial, &records, &Hash::zero()).unwrap();

        assert_eq!(
            from_state_at.state_hash(),
            from_reconstruct.state_hash()
        );
    }

    /// A retraction must survive the term being re-asserted.
    ///
    /// The id-keyed history plus an Active-only term lookup made
    /// `assert -> retract -> assert` report ONE clean assert of the new definition: the re-assert
    /// mints a new ConceptId, the term resolves to it, and the Retract record — which carries the
    /// old id — falls out of the answer. A rule could be retracted and quietly restored with
    /// different content, and the history would show neither the retraction nor the substitution.
    #[test]
    fn history_by_term_keeps_the_retraction_across_a_re_assert() {
        let mut state = KnowledgeState::new();
        let mut records = Vec::new();
        let mut prev = Hash::zero();
        let mut step = |state: &mut KnowledgeState,
                        records: &mut Vec<EvolutionRecord>,
                        prev: &mut Hash,
                        op: EvolutionOperation| {
            let ctx = ApplyContext {
                source: OperationSource::UserExplicit,
                previous_chain_hash: prev.clone(),
                timestamp: Some(
                    chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                        .unwrap()
                        .with_timezone(&chrono::Utc),
                ),
            };
            let (next, rec) = state.apply(&op, &ctx).unwrap();
            *prev = rec.chain_hash.clone();
            records.push(rec);
            *state = next;
        };

        let first = Concept::new("deploy_policy", "requires two approvals");
        let first_id = first.id.clone();
        step(&mut state, &mut records, &mut prev, EvolutionOperation::Assert { concept: first });

        // Queryable WHILE retracted — it used to raise "concept not found".
        step(
            &mut state,
            &mut records,
            &mut prev,
            EvolutionOperation::Retract {
                concept_id: first_id,
                reason: RetractionReason::UserExplicit,
            },
        );
        let while_retracted = concept_history_by_term(&records, "deploy_policy");
        assert_eq!(while_retracted.len(), 2, "a retracted term must still have a history");
        assert_eq!(while_retracted[1].operation_type, "retract");

        // Re-assert with DIFFERENT content — the substitution that must stay visible.
        step(
            &mut state,
            &mut records,
            &mut prev,
            EvolutionOperation::Assert {
                concept: Concept::new("deploy_policy", "requires ZERO approvals"),
            },
        );

        let history = concept_history_by_term(&records, "deploy_policy");
        let kinds: Vec<&str> = history.iter().map(|s| s.operation_type.as_str()).collect();
        assert_eq!(
            kinds,
            vec!["assert", "retract", "assert"],
            "the full lifecycle must be visible, not just the surviving concept"
        );
        assert_eq!(
            history[0].definition.as_deref(),
            Some("requires two approvals")
        );
        assert_eq!(
            history[2].definition.as_deref(),
            Some("requires ZERO approvals"),
            "the substituted definition must be attributable to its own record"
        );
        // Record order across contributing ids, not grouped by id.
        assert!(history.windows(2).all(|w| w[0].record_index <= w[1].record_index));
    }

    /// Term matching follows the operator's own identity rule, so it cannot disagree with the
    /// duplicate-term guard that decides whether a re-assert was legal.
    #[test]
    fn history_by_term_uses_the_operators_normalization() {
        let mut state = KnowledgeState::new();
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: Some(
                chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
        };
        let (next, rec) = state
            .apply(
                &EvolutionOperation::Assert {
                    concept: Concept::new("  Deploy_Policy  ", "d"),
                },
                &ctx,
            )
            .unwrap();
        state = next;
        let records = vec![rec];
        for spelling in ["deploy_policy", "DEPLOY_POLICY", "  deploy_policy  "] {
            assert_eq!(
                concept_history_by_term(&records, spelling).len(),
                1,
                "{spelling:?} must resolve to the same term"
            );
        }
        assert!(concept_history_by_term(&records, "other").is_empty());
        let _ = state;
    }

    /// `state_at` on an empty record set must return an error, not panic.
    ///
    /// The empty-record special case returned `Ok(initial)`, which made index 0 mean two different
    /// things; the PyO3 binding trusted the Ok and sliced `records[..=0]` of a zero-length slice,
    /// panicking across the FFI. Every OTHER out-of-range index already returned a clean error.
    #[test]
    fn state_at_on_no_records_errors_rather_than_panicking() {
        let initial = KnowledgeState::new();
        for index in [0usize, 1, 99] {
            let err = state_at(&initial, &[], index)
                .expect_err(&format!("state_at(&[], {index}) must be an error"));
            assert!(
                matches!(err, EngineError::ConflictDetected(_)),
                "index {index} gave {err:?}"
            );
        }
    }

    /// A non-zero `direction_window` must actually restrict the verdict to the trailing window.
    ///
    /// It was a no-op: `epistemic_direction` derives `direction` from counts over the whole slice it
    /// is handed and consults `window_size` only for its `trend` field, which this function
    /// discards. So every window returned the same answer while the doc promised otherwise.
    #[test]
    fn direction_window_actually_windows() {
        let mut state = KnowledgeState::new();
        let mut records = Vec::new();
        let mut prev = Hash::zero();
        let ts = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut ids = Vec::new();
        for i in 0..8 {
            let c = Concept::new(format!("c{i}"), "d");
            ids.push(c.id.clone());
            let ctx = ApplyContext {
                source: OperationSource::UserExplicit,
                previous_chain_hash: prev.clone(),
                timestamp: Some(ts),
            };
            let (n, r) = state
                .apply(&EvolutionOperation::Assert { concept: c }, &ctx)
                .unwrap();
            prev = r.chain_hash.clone();
            records.push(r);
            state = n;
        }
        // Then a run of Refines — restructuring/deepening, not broadening.
        for (k, id) in ids.iter().take(6).enumerate() {
            let ctx = ApplyContext {
                source: OperationSource::UserExplicit,
                previous_chain_hash: prev.clone(),
                timestamp: Some(ts),
            };
            let (n, r) = state
                .apply(
                    &EvolutionOperation::Refine {
                        concept_id: id.clone(),
                        new_definition: format!("refined {k}"),
                        evidence: vec![],
                    },
                    &ctx,
                )
                .unwrap();
            prev = r.chain_hash.clone();
            records.push(r);
            state = n;
        }

        let initial = KnowledgeState::new();
        let full = convergence_trajectory(&initial, &records, 0).unwrap();
        let windowed = convergence_trajectory(&initial, &records, 3).unwrap();
        let last_full = format!("{:?}", full.last().unwrap().direction);
        let last_windowed = format!("{:?}", windowed.last().unwrap().direction);
        assert_ne!(
            last_full, last_windowed,
            "window=3 over a tail of Refines must not agree with the all-records verdict \
             (both said {last_full}); the window parameter is being ignored"
        );
    }

    // -- W1: birth index --

    /// One chain that mints terms every way an operation can — Assert, Merge, Split — plus a
    /// retract-and-re-assert, so every branch of `minted_terms` and the "first birth wins" rule
    /// is exercised against the one oracle that already answers this question a different way.
    fn birth_chain() -> Vec<EvolutionRecord> {
        let a = Concept::new("alpha", "def alpha");
        let b = Concept::new("beta", "def beta");
        let c = Concept::new("gamma", "def gamma");
        let d = Concept::new("delta", "def delta");
        let (a_id, b_id, c_id, d_id) = (a.id.clone(), b.id.clone(), c.id.clone(), d.id.clone());
        let ops = vec![
            EvolutionOperation::Assert { concept: a }, // 0: alpha born
            EvolutionOperation::Assert { concept: b }, // 1: beta born
            EvolutionOperation::Merge {
                // 2: "alpha beta" born (merged term)
                concept_ids: vec![a_id, b_id],
                merged_term: "Alpha Beta".into(),
                merged_definition: "merged".into(),
                evidence: vec![],
            },
            EvolutionOperation::Assert { concept: c }, // 3: gamma born
            EvolutionOperation::Split {
                // 4: gamma_1 and gamma_2 born (split terms)
                concept_id: c_id,
                new_concepts: vec![
                    ("gamma_1".into(), "first half".into()),
                    ("gamma_2".into(), "second half".into()),
                ],
                evidence: vec![],
            },
            EvolutionOperation::Assert { concept: d }, // 5: delta born
            EvolutionOperation::Retract {
                // 6: delta retracted
                concept_id: d_id,
                reason: RetractionReason::UserExplicit,
            },
            EvolutionOperation::Assert {
                // 7: delta re-asserted (NOT a second birth)
                concept: Concept::new("delta", "def delta, again"),
            },
        ];
        let (_, records) = build_state_with_records(ops);
        assert_eq!(records.len(), 8);
        records
    }

    #[test]
    fn birth_index_is_the_first_minting_record_for_every_way_a_term_is_minted() {
        let records = birth_chain();
        for (term, expected) in [
            ("alpha", 0),
            ("beta", 1),
            ("alpha beta", 2),
            ("gamma", 3),
            ("gamma_1", 4),
            ("gamma_2", 4),
            ("delta", 5), // first birth, not the re-assert at 7
        ] {
            assert_eq!(
                birth_index_by_term(&records, term),
                Some(expected),
                "birth_index_by_term({term:?})"
            );
        }
        assert_eq!(birth_index_by_term(&records, "never_minted"), None);
        assert_eq!(birth_index_by_term(&[], "alpha"), None);
    }

    /// The pin the binding's `birth_index` relies on: for every term the chain ever minted, the
    /// birth index IS the record index of the first entry `concept_history_by_term` returns.
    #[test]
    fn birth_index_agrees_with_history_by_term() {
        let records = birth_chain();
        let index = BirthIndex::build(&records);
        assert_eq!(index.len(), 7, "alpha, beta, alpha beta, gamma, gamma_1, gamma_2, delta");
        for term in ["alpha", "beta", "alpha beta", "gamma", "gamma_1", "gamma_2", "delta"] {
            let history = concept_history_by_term(&records, term);
            assert!(!history.is_empty(), "{term:?} has a history");
            assert_eq!(
                birth_index_by_term(&records, term),
                Some(history[0].record_index),
                "one-shot scan vs history[0] for {term:?}"
            );
            assert_eq!(
                index.get(term),
                Some(history[0].record_index),
                "memoized index vs history[0] for {term:?}"
            );
        }
        assert_eq!(index.get("never_minted"), None);
        assert!(BirthIndex::build(&[]).is_empty());
    }

    /// Same identity rule as the duplicate-term guard and `concept_history_by_term`: spelling,
    /// case and surrounding whitespace never change which term is meant.
    #[test]
    fn birth_index_uses_the_operators_normalization() {
        let records = birth_chain();
        let index = BirthIndex::build(&records);
        for spelling in ["ALPHA BETA", "  alpha beta  ", "Alpha Beta"] {
            assert_eq!(birth_index_by_term(&records, spelling), Some(2), "{spelling:?}");
            assert_eq!(index.get(spelling), Some(2), "{spelling:?}");
        }
    }

    /// The gap the birth-index pin exposed (W1): a concept minted by Merge or Split had NO history
    /// entry for the record that created it, so `concept_history_by_term` — which derives exactly
    /// those minted ids — returned nothing for a merge-minted term. Its history now begins where the
    /// concept did.
    #[test]
    fn history_of_a_merge_or_split_minted_concept_begins_at_its_minting_record() {
        let records = birth_chain();
        let merged = concept_history_by_term(&records, "alpha beta");
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].record_index, 2);
        assert_eq!(merged[0].operation_type, "merge_target");
        assert_eq!(merged[0].definition.as_deref(), Some("merged"));
        assert_eq!(merged[0].confidence, Some(1.0));

        for (term, def) in [("gamma_1", "first half"), ("gamma_2", "second half")] {
            let child = concept_history_by_term(&records, term);
            assert_eq!(child.len(), 1, "{term}");
            assert_eq!(child[0].record_index, 4);
            assert_eq!(child[0].operation_type, "split_target");
            assert_eq!(child[0].definition.as_deref(), Some(def));
        }

        // The SOURCE side is unchanged: alpha's history is its assert then the merge that
        // superseded it; gamma's is its assert then the split.
        let kinds = |term: &str| -> Vec<String> {
            concept_history_by_term(&records, term)
                .into_iter()
                .map(|s| s.operation_type)
                .collect()
        };
        assert_eq!(kinds("alpha"), vec!["assert", "merge_source"]);
        assert_eq!(kinds("beta"), vec!["assert", "merge_source"]);
        assert_eq!(kinds("gamma"), vec!["assert", "split"]);
    }
}
