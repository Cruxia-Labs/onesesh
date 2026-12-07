//! Term-addressed replay: `TermOp`, `records_to_termops`, `replay_ops`, `ripple_preview`
//! (W6 REPLAY_OPS, 2026-09-02; pre-plan `docs/design/REWIND_WORKBENCH_PREPLAN_2026_09_02.md`
//! §4 L2, founder ruling §8.2: Skip + Orphaned is the executed default, a RIPPLE PREVIEW of the
//! DerivesFrom closure ships beside it, CASCADE is an explicit opt-in second policy with every
//! cascaded retraction receipted in the chain under `RetractionReason::Cascade`).
//!
//! # Why a recorded suffix cannot simply be re-applied onto an edited prefix
//!
//! An `EvolutionRecord` addresses concepts by `ConceptId` — a uuid minted by the `apply` that
//! created the concept, meaningful only inside its own chain — and carries the state hashes of the
//! exact state it was applied to. `merkle::reconstruct_state` re-applies records verbatim and
//! checks every step against those hashes. Remove one record from the middle of a chain and every
//! later record fails on contact: its `prior_state_hash` no longer matches, the id a later Revise
//! names may never have been minted, and the chain hash no longer threads. The recorded suffix
//! is a proof of what happened; it is not a program that can run elsewhere.
//!
//! A [`TermOp`] is the twin that can: the same recorded judgment (the op type and its payload —
//! term, definition, evidence, conflict terms, relation type, retraction reason) addressed by
//! **term** instead of id, plus `source_index` / `source_chain_hash` naming the record it came
//! from so every outcome cites the record. [`replay_ops`] re-executes a list of them against any
//! prefix through the REAL hashed `apply`, minting a real chain: the records it returns verify
//! with `reconstruct_state`, and each one carries prior/resulting state hashes and a chain hash
//! like any other. That is why the result is compared by `belief_root`, never `state_hash`:
//! re-derivation is term-deterministic, not byte-deterministic
//! (`docs/research/COUNTERFACTUAL_MINDS_E0_E2_READOUT_2026_08_31.md:36-57`).
//!
//! # The determinism boundary (law)
//!
//! `replay_ops` re-executes the ORIGINAL recorded judgments. It never re-classifies (an Assert
//! stays an Assert with its recorded definition and evidence; a Revise stays a Revise with its
//! recorded conflict set), never invents an op, never reorders. The one thing it adds to the
//! chain — and only under the opt-in `Cascade` policy — is a `Retract { reason: Cascade }` per
//! concept in the DerivesFrom closure of a dependent whose support is missing, each as its own
//! record so it is receipted, never implied.
//!
//! # What a missing term means, per policy
//!
//! An op "names a missing term" when any term it resolves (the target of Revise/Refine/Reinforce/
//! Retract, every conflict term of a Revise, both endpoints of a Relate) is not an Active concept
//! of the state at that moment. The term→id index is the operator's own identity rule
//! (`operations::normalize_term`: trim + NFC + lowercase), over Active concepts only, rebuilt
//! from the state after every apply that can change membership.
//!
//! - **Skip** (default): the op is `Skipped { reason }`. With `orphan_dependents` (default true),
//!   a skipped `DerivesFrom` Relate whose dependent (`from`) exists and whose support (`to`) is
//!   missing reports the dependent as `Orphaned { term, missing_support }` IF the dependent has no
//!   other DerivesFrom support in the state at that point — a report, never a retraction. Later
//!   ops on the dependent still apply (it exists).
//! - **Refuse**: the first op naming a missing term is `Refused { reason }` and every later op is
//!   `Refused { reason: "not attempted…" }`; the state is the prefix plus what applied before.
//! - **Cascade**: on the same DerivesFrom gap, the dependent AND everything that transitively
//!   derives from it (`analysis::impact_radius`) is retracted, each as its own record with
//!   `RetractionReason::Cascade`; the op's outcome is `Cascaded { from_term, retracted }`. Later
//!   ops on a cascaded term are then Skipped (missing), never silently re-applied.
//!
//! `Merge`, `Split` and `Restructure` are carried as [`TermOpKind::Unsupported`] in v0 (Merge and
//! Split derive their minted ids from the prior-state hash; Restructure carries id-bound nodes) and
//! are `Skipped { reason: "unsupported_v0…" }` under Skip/Cascade and `Refused` under Refuse —
//! never silent. An `apply` error other than a missing term (DuplicateTerm on a prefix that already
//! holds the term, CycleDetected, InvalidConfidence) is `Skipped { reason: "apply refused: …" }`
//! under Skip/Cascade and `Refused` under Refuse.
//!
//! # Reproducibility
//!
//! A replayed Assert mints its `ConceptId` as `derive_uuid("sagrada.replay.assert.v1",
//! prior_state_hash ‖ source_chain_hash ‖ term ‖ definition)` and a replayed Relate its
//! `RelationId` the same way — derived, not random, exactly as Merge and Split already do. Records
//! are re-executed under the recorded `timestamp` and `OperationSource` (a replayed concept's
//! `created_at` is the recorded timestamp, the same "believed since" rule the pinned clock
//! applies). So the same prefix and the same op list produce the same chain, byte for byte, every
//! time; a DIFFERENT prefix (the point of the verb) produces a different chain with the same
//! beliefs, which is what `belief_root` measures. Cascade retractions are stamped with the
//! triggering op's timestamp and `OperationSource::SystemEnrichment` (the closest existing
//! source; a new variant would change the frozen exchange vocabulary).
//!
//! `outcomes.len() == ops.len()` always: exactly one [`Outcome`] per input op, in order. Cascaded
//! retractions are listed inside the outcome of the op that triggered them.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::analysis;
use crate::belief_root::{belief_root, relation_root};
use crate::error::EngineError;
use crate::operations::{normalize_term, ApplyContext};
use crate::serialization::derive_uuid;
use crate::temporal::minted_concepts;
use crate::types::*;

// ---------------------------------------------------------------------------
// Serde helpers: hashes as hex, relation types in the exchange spelling
// ---------------------------------------------------------------------------

mod hex_hash {
    use crate::types::Hash;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(h: &Hash, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&h.to_hex())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Hash, D::Error> {
        let s = String::deserialize(d)?;
        Hash::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

mod rfc3339_ts {
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    /// Spelled exactly as the exchange format spells a record's timestamp (`to_rfc3339`,
    /// `+00:00`), so a term op's timestamp is byte-equal to the record it cites; read through
    /// `parse_from_rfc3339`, which accepts `Z` as well.
    pub fn serialize<S: Serializer>(t: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&t.to_rfc3339())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
        let s = String::deserialize(d)?;
        DateTime::parse_from_rfc3339(&s)
            .map(|t| t.with_timezone(&Utc))
            .map_err(serde::de::Error::custom)
    }
}

mod relation_type_wire {
    use crate::types::RelationType;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Written in the durable exchange spelling (`"DerivesFrom"`); read leniently through
    /// `RelationType::from_wire_str`, which also accepts the canonical `"derives_from"` form.
    pub fn serialize<S: Serializer>(r: &RelationType, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(r.wire_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<RelationType, D::Error> {
        let s = String::deserialize(d)?;
        RelationType::from_wire_str(&s)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown relation_type: {s}")))
    }
}

// ---------------------------------------------------------------------------
// TermOp
// ---------------------------------------------------------------------------

/// The judgment of one recorded operation, addressed by term. See the module doc.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TermOpKind {
    Assert {
        term: String,
        definition: String,
        confidence: f64,
        #[serde(default)]
        evidence: Vec<EvidenceRef>,
    },
    Revise {
        term: String,
        new_definition: String,
        conflict_terms: Vec<String>,
        #[serde(default)]
        evidence: Vec<EvidenceRef>,
    },
    Refine {
        term: String,
        new_definition: String,
        #[serde(default)]
        evidence: Vec<EvidenceRef>,
    },
    Reinforce {
        term: String,
        #[serde(default)]
        evidence: Vec<EvidenceRef>,
    },
    Retract {
        term: String,
        reason: RetractionReason,
    },
    Relate {
        from_term: String,
        to_term: String,
        #[serde(with = "relation_type_wire")]
        relation_type: RelationType,
        #[serde(default)]
        evidence: Vec<EvidenceRef>,
        confidence: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_document: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        classification_confidence: Option<f64>,
    },
    /// Merge / Split / Restructure in v0, or any op whose ids could not be mapped to terms within
    /// its own records. Carried so it is Skipped (or Refused) with its reason — never dropped.
    Unsupported {
        /// The recorded operation's name (`"Merge"`, `"Split"`, `"Restructure"`, or the op whose
        /// id could not be mapped).
        recorded_op: String,
        reason: String,
    },
}

impl TermOpKind {
    /// The operation's own name, for reasons and reports.
    pub fn name(&self) -> &'static str {
        match self {
            TermOpKind::Assert { .. } => "Assert",
            TermOpKind::Revise { .. } => "Revise",
            TermOpKind::Refine { .. } => "Refine",
            TermOpKind::Reinforce { .. } => "Reinforce",
            TermOpKind::Retract { .. } => "Retract",
            TermOpKind::Relate { .. } => "Relate",
            TermOpKind::Unsupported { .. } => "Unsupported",
        }
    }

    /// Every term this op must RESOLVE to an Active concept before it can apply, in payload
    /// order. An Assert resolves nothing (it mints; a clash is `apply`'s DuplicateTerm).
    pub fn terms_named(&self) -> Vec<&str> {
        match self {
            TermOpKind::Assert { .. } | TermOpKind::Unsupported { .. } => Vec::new(),
            TermOpKind::Revise {
                term,
                conflict_terms,
                ..
            } => std::iter::once(term.as_str())
                .chain(conflict_terms.iter().map(String::as_str))
                .collect(),
            TermOpKind::Refine { term, .. }
            | TermOpKind::Reinforce { term, .. }
            | TermOpKind::Retract { term, .. } => vec![term.as_str()],
            TermOpKind::Relate {
                from_term, to_term, ..
            } => vec![from_term.as_str(), to_term.as_str()],
        }
    }
}

/// One recorded judgment, term-addressed, citing the record it came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TermOp {
    /// Index of the source record in the records it was translated from.
    pub source_index: usize,
    /// `chain_hash` of that record — the citation that survives any re-indexing.
    #[serde(with = "hex_hash")]
    pub source_chain_hash: Hash,
    /// Re-executed as recorded.
    pub source: OperationSource,
    /// Re-executed as recorded: the replayed record's timestamp and a replayed concept's
    /// `created_at`. JSON spelling = the exchange format's (`+00:00`).
    #[serde(with = "rfc3339_ts")]
    pub timestamp: DateTime<Utc>,
    pub op: TermOpKind,
}

// ---------------------------------------------------------------------------
// Policy and outcomes
// ---------------------------------------------------------------------------

/// What to do when an op names a term the state does not hold. See the module doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnMissing {
    Skip,
    Refuse,
    Cascade,
}

impl OnMissing {
    /// Parse the policy's lowercase name (`"skip"`, `"refuse"`, `"cascade"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "skip" => Some(OnMissing::Skip),
            "refuse" => Some(OnMissing::Refuse),
            "cascade" => Some(OnMissing::Cascade),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            OnMissing::Skip => "skip",
            OnMissing::Refuse => "refuse",
            OnMissing::Cascade => "cascade",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayPolicy {
    pub on_missing: OnMissing,
    /// Under `Skip`: report a dependent left without DerivesFrom support as `Orphaned`.
    /// Ignored under `Refuse` (nothing after the refusal) and `Cascade` (dependents are retracted,
    /// not reported).
    pub orphan_dependents: bool,
}

impl Default for ReplayPolicy {
    /// The founder's executed default: Skip + Orphaned.
    fn default() -> Self {
        Self {
            on_missing: OnMissing::Skip,
            orphan_dependents: true,
        }
    }
}

/// One retraction performed under `Cascade`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CascadedRetraction {
    /// The retracted concept's term as stored in the state.
    pub term: String,
    /// Index of the `Retract { reason: Cascade }` record in `ReplayResult::records`.
    pub new_index: usize,
}

/// The fate of exactly one input op.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    /// Applied; `new_index` indexes `ReplayResult::records`.
    Applied { new_index: usize },
    /// Not applied, with the reason (a missing term, an unsupported op, or an `apply` refusal).
    Skipped { reason: String },
    /// Not applied (a DerivesFrom Relate whose support is missing), AND the dependent `term` is
    /// now without any DerivesFrom support in the state. Report only; nothing retracted.
    Orphaned { term: String, missing_support: String },
    /// Not applied (same gap as `Orphaned`), AND the dependent's DerivesFrom closure was retracted,
    /// each retraction its own record with `RetractionReason::Cascade`.
    Cascaded {
        from_term: String,
        retracted: Vec<CascadedRetraction>,
    },
    /// Under `Refuse`: the op that named a missing term, and every op after it (not attempted).
    Refused { reason: String },
}

impl Outcome {
    pub fn name(&self) -> &'static str {
        match self {
            Outcome::Applied { .. } => "applied",
            Outcome::Skipped { .. } => "skipped",
            Outcome::Orphaned { .. } => "orphaned",
            Outcome::Cascaded { .. } => "cascaded",
            Outcome::Refused { .. } => "refused",
        }
    }
}

/// How many ops met each fate. `total()` always equals the number of input ops.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeCounts {
    pub applied: usize,
    pub skipped: usize,
    pub orphaned: usize,
    pub cascaded: usize,
    pub refused: usize,
}

impl OutcomeCounts {
    pub fn of(outcomes: &[Outcome]) -> Self {
        let mut c = Self::default();
        for o in outcomes {
            match o {
                Outcome::Applied { .. } => c.applied += 1,
                Outcome::Skipped { .. } => c.skipped += 1,
                Outcome::Orphaned { .. } => c.orphaned += 1,
                Outcome::Cascaded { .. } => c.cascaded += 1,
                Outcome::Refused { .. } => c.refused += 1,
            }
        }
        c
    }

    pub fn total(&self) -> usize {
        self.applied + self.skipped + self.orphaned + self.cascaded + self.refused
    }
}

/// What `replay_ops` produced.
#[derive(Debug, Clone)]
pub struct ReplayResult {
    /// The prefix plus everything that applied. Its `state_hash` field is the real cached hash
    /// after at least one apply; equal to the prefix's otherwise.
    pub state: KnowledgeState,
    /// The NEW records only — the fork's suffix, chained from the `chain_from` the caller passed.
    /// `reconstruct_state(prefix, &records, chain_from)` reproduces `state`.
    pub records: Vec<EvolutionRecord>,
    /// Exactly one per input op, in input order.
    pub outcomes: Vec<Outcome>,
    pub belief_root: Hash,
    pub relation_root: Hash,
}

impl ReplayResult {
    pub fn counts(&self) -> OutcomeCounts {
        OutcomeCounts::of(&self.outcomes)
    }
}

// ---------------------------------------------------------------------------
// records_to_termops
// ---------------------------------------------------------------------------

/// Translate a chain's records into term-addressed ops, in order. Ids are resolved to terms
/// through `temporal::minted_concepts` walked over these SAME records (an id is meaningful only
/// inside the chain that minted it); an id no record minted yields `Unsupported` with the reason.
/// Merge, Split and Restructure are `Unsupported` in v0 but their minted ids ARE registered, so a
/// later op on a merged or split concept resolves to that term — and is then Skipped by
/// `replay_ops` as missing, never silently re-addressed to something else.
pub fn records_to_termops(records: &[EvolutionRecord]) -> Vec<TermOp> {
    let mut term_of: BTreeMap<ConceptId, String> = BTreeMap::new();
    let mut out = Vec::with_capacity(records.len());

    for (i, record) in records.iter().enumerate() {
        let unmapped = |recorded_op: &str, id: &ConceptId| TermOpKind::Unsupported {
            recorded_op: recorded_op.to_string(),
            reason: format!("unmapped concept id {id}: no earlier record in this chain minted it"),
        };
        let op = match &record.operation {
            EvolutionOperation::Assert { concept } => TermOpKind::Assert {
                term: concept.term.clone(),
                definition: concept.definition.clone(),
                confidence: concept.confidence,
                evidence: concept.source_evidence.clone(),
            },
            EvolutionOperation::Revise {
                concept_id,
                new_definition,
                conflict_set,
                evidence,
            } => match term_of.get(concept_id) {
                None => unmapped("Revise", concept_id),
                Some(term) => {
                    let mut conflict_terms = Vec::with_capacity(conflict_set.len());
                    let mut missing: Option<&ConceptId> = None;
                    for cid in conflict_set {
                        match term_of.get(cid) {
                            Some(t) => conflict_terms.push(t.clone()),
                            None => {
                                missing = Some(cid);
                                break;
                            }
                        }
                    }
                    match missing {
                        Some(cid) => unmapped("Revise", cid),
                        None => TermOpKind::Revise {
                            term: term.clone(),
                            new_definition: new_definition.clone(),
                            conflict_terms,
                            evidence: evidence.clone(),
                        },
                    }
                }
            },
            EvolutionOperation::Refine {
                concept_id,
                new_definition,
                evidence,
            } => match term_of.get(concept_id) {
                None => unmapped("Refine", concept_id),
                Some(term) => TermOpKind::Refine {
                    term: term.clone(),
                    new_definition: new_definition.clone(),
                    evidence: evidence.clone(),
                },
            },
            EvolutionOperation::Reinforce {
                concept_id,
                evidence,
            } => match term_of.get(concept_id) {
                None => unmapped("Reinforce", concept_id),
                Some(term) => TermOpKind::Reinforce {
                    term: term.clone(),
                    evidence: evidence.clone(),
                },
            },
            EvolutionOperation::Retract { concept_id, reason } => match term_of.get(concept_id) {
                None => unmapped("Retract", concept_id),
                Some(term) => TermOpKind::Retract {
                    term: term.clone(),
                    reason: reason.clone(),
                },
            },
            EvolutionOperation::Relate { relation } => {
                match (
                    term_of.get(&relation.from_concept),
                    term_of.get(&relation.to_concept),
                ) {
                    (None, _) => unmapped("Relate", &relation.from_concept),
                    (_, None) => unmapped("Relate", &relation.to_concept),
                    (Some(from), Some(to)) => TermOpKind::Relate {
                        from_term: from.clone(),
                        to_term: to.clone(),
                        relation_type: relation.relation_type.clone(),
                        evidence: relation.evidence.clone(),
                        confidence: relation.confidence,
                        source_document: relation.source_document.clone(),
                        classification_confidence: relation.classification_confidence,
                    },
                }
            }
            EvolutionOperation::Merge { .. } => TermOpKind::Unsupported {
                recorded_op: "Merge".to_string(),
                reason: "unsupported_v0: Merge mints ids from the prior-state hash".to_string(),
            },
            EvolutionOperation::Split { .. } => TermOpKind::Unsupported {
                recorded_op: "Split".to_string(),
                reason: "unsupported_v0: Split mints ids from the prior-state hash".to_string(),
            },
            EvolutionOperation::Restructure { .. } => TermOpKind::Unsupported {
                recorded_op: "Restructure".to_string(),
                reason: "unsupported_v0: Restructure carries id-bound structure nodes".to_string(),
            },
        };

        // Register what THIS record minted after translating it: a record's own Assert names its
        // id only in the payload (already turned into the term above); from the next record on
        // the id resolves.
        for (id, term) in minted_concepts(record) {
            term_of.insert(id, term);
        }

        out.push(TermOp {
            source_index: i,
            source_chain_hash: record.chain_hash.clone(),
            source: record.source.clone(),
            timestamp: record.timestamp,
            op,
        });
    }

    out
}

// ---------------------------------------------------------------------------
// The term → id index
// ---------------------------------------------------------------------------

/// Normalized term → id over the state's ACTIVE concepts — the same lookup rule the Python
/// surface's `apply_*` verbs use (Active only), under the operator's own term identity.
struct TermIndex(BTreeMap<String, ConceptId>);

impl TermIndex {
    fn build(state: &KnowledgeState) -> Self {
        Self(
            state
                .concepts
                .values()
                .filter(|c| c.status == ConceptStatus::Active)
                .map(|c| (normalize_term(&c.term), c.id.clone()))
                .collect(),
        )
    }

    fn get(&self, term: &str) -> Option<&ConceptId> {
        self.0.get(&normalize_term(term))
    }

    /// Keep the index exact after an APPLIED op without rebuilding it. Only Assert and Retract
    /// change which terms are Active: an applied Assert added one Active concept (and `apply`
    /// already refused it if an Active concept held the same normalized term, so the insert is
    /// injective); a Retract removed the concept outright. Revise / Refine / Reinforce / Relate
    /// leave membership alone. Identical to `build(state)` after the same apply — debug builds
    /// assert exactly that.
    fn note_applied(&mut self, op: &EvolutionOperation, state: &KnowledgeState) {
        match op {
            EvolutionOperation::Assert { concept } => {
                self.0.insert(normalize_term(&concept.term), concept.id.clone());
            }
            EvolutionOperation::Retract { concept_id, .. } => {
                self.0.retain(|_, id| id != concept_id);
            }
            _ => {}
        }
        debug_assert_eq!(self.0, TermIndex::build(state).0, "incremental term index drifted");
    }
}

/// Whether the concept has at least one DerivesFrom support in the state (an edge whose `from`
/// is the concept — `x DerivesFrom y` is stored `from = x`, see `types::Relation::from_concept`).
fn has_derives_from_support(state: &KnowledgeState, id: &ConceptId) -> bool {
    state
        .relations
        .values()
        .any(|r| r.relation_type == RelationType::DerivesFrom && r.from_concept == *id)
}

/// A skipped DerivesFrom Relate whose dependent exists and whose support is the missing term:
/// `(dependent id, dependent term as written in the op, missing support term as written)`.
fn derives_from_gap<'a>(
    op: &'a TermOpKind,
    index: &TermIndex,
    missing: &str,
) -> Option<(ConceptId, &'a str, &'a str)> {
    match op {
        TermOpKind::Relate {
            from_term,
            to_term,
            relation_type: RelationType::DerivesFrom,
            ..
        } if normalize_term(to_term) == normalize_term(missing) => index
            .get(from_term)
            .map(|id| (id.clone(), from_term.as_str(), to_term.as_str())),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// replay_ops
// ---------------------------------------------------------------------------

/// Re-execute `ops` against `prefix` through the real hashed `apply`, under `policy`. New
/// records thread from `chain_from` (the prefix's last `chain_hash`, or `Hash::zero()` for an
/// empty prefix). See the module doc for every rule. `Err` only on an internal invariant failure
/// (a cascade retraction of an id that vanished between closure and apply), never on an op that
/// merely cannot apply — those are outcomes.
pub fn replay_ops(
    prefix: &KnowledgeState,
    chain_from: &Hash,
    ops: &[TermOp],
    policy: &ReplayPolicy,
) -> Result<ReplayResult, EngineError> {
    let mut state = prefix.clone();
    let mut records: Vec<EvolutionRecord> = Vec::new();
    let mut outcomes: Vec<Outcome> = Vec::with_capacity(ops.len());
    let mut index = TermIndex::build(&state);
    let mut chain = chain_from.clone();
    // Computed once for the prefix; afterwards carried from each applied record's
    // resulting_state_hash so a skip costs no hash and an apply costs exactly its own.
    let mut prior_hash = state.state_hash();

    for (i, top) in ops.iter().enumerate() {
        let outcome = step(
            &mut state,
            &mut records,
            &mut index,
            &mut chain,
            &mut prior_hash,
            top,
            policy,
        )?;
        let refused = matches!(outcome, Outcome::Refused { .. });
        outcomes.push(outcome);
        if refused {
            for later in &ops[i + 1..] {
                outcomes.push(Outcome::Refused {
                    reason: format!(
                        "not attempted: replay refused at op {i} ({} from record {}); this op is {} from record {}",
                        top.op.name(),
                        top.source_index,
                        later.op.name(),
                        later.source_index
                    ),
                });
            }
            break;
        }
    }

    debug_assert_eq!(outcomes.len(), ops.len());
    Ok(ReplayResult {
        belief_root: belief_root(&state),
        relation_root: relation_root(&state),
        state,
        records,
        outcomes,
    })
}

#[allow(clippy::too_many_arguments)]
fn step(
    state: &mut KnowledgeState,
    records: &mut Vec<EvolutionRecord>,
    index: &mut TermIndex,
    chain: &mut Hash,
    prior_hash: &mut Hash,
    top: &TermOp,
    policy: &ReplayPolicy,
) -> Result<Outcome, EngineError> {
    let not_applied = |reason: String| match policy.on_missing {
        OnMissing::Refuse => Outcome::Refused { reason },
        OnMissing::Skip | OnMissing::Cascade => Outcome::Skipped { reason },
    };

    // 1. Unsupported in v0 — reported under every policy.
    if let TermOpKind::Unsupported {
        recorded_op,
        reason,
    } = &top.op
    {
        return Ok(not_applied(format!(
            "unsupported_v0: {recorded_op} (record {}): {reason}",
            top.source_index
        )));
    }

    // 2. Resolve every named term; the first missing one decides.
    if let Some(missing) = top
        .op
        .terms_named()
        .into_iter()
        .find(|t| index.get(t).is_none())
    {
        let reason = format!(
            "missing term: {missing:?} ({} from record {})",
            top.op.name(),
            top.source_index
        );
        return match policy.on_missing {
            OnMissing::Refuse => Ok(Outcome::Refused { reason }),
            OnMissing::Skip => {
                if policy.orphan_dependents {
                    if let Some((dep_id, dep_term, support)) =
                        derives_from_gap(&top.op, index, missing)
                    {
                        if !has_derives_from_support(state, &dep_id) {
                            return Ok(Outcome::Orphaned {
                                term: dep_term.to_string(),
                                missing_support: support.to_string(),
                            });
                        }
                    }
                }
                Ok(Outcome::Skipped { reason })
            }
            OnMissing::Cascade => match derives_from_gap(&top.op, index, missing) {
                None => Ok(Outcome::Skipped { reason }),
                Some((dep_id, _dep_term, support)) => {
                    // The closure at THIS moment: the dependent plus everything that transitively
                    // derives from it, retracted in normalized-term order so the chain is the same
                    // whatever order the state's maps iterate in.
                    let mut closure: Vec<ConceptId> = vec![dep_id.clone()];
                    closure.extend(analysis::impact_radius(state, &dep_id).downstream_concepts);
                    closure.sort_by_key(|id| {
                        state
                            .concepts
                            .get(id)
                            .map(|c| normalize_term(&c.term))
                            .unwrap_or_else(|| id.to_string())
                    });
                    closure.dedup();
                    let mut retracted = Vec::with_capacity(closure.len());
                    for id in closure {
                        let term = state
                            .concepts
                            .get(&id)
                            .map(|c| c.term.clone())
                            .ok_or_else(|| EngineError::ConceptNotFound(id.clone()))?;
                        let op = EvolutionOperation::Retract {
                            concept_id: id,
                            reason: RetractionReason::Cascade,
                        };
                        let ctx = ApplyContext {
                            source: OperationSource::SystemEnrichment,
                            previous_chain_hash: chain.clone(),
                            timestamp: Some(top.timestamp),
                        };
                        let (ns, rec) = state.apply(&op, &ctx)?;
                        *chain = rec.chain_hash.clone();
                        *prior_hash = rec.resulting_state_hash.clone();
                        records.push(rec);
                        *state = ns;
                        index.note_applied(&op, state);
                        retracted.push(CascadedRetraction {
                            term,
                            new_index: records.len() - 1,
                        });
                    }
                    Ok(Outcome::Cascaded {
                        from_term: support.to_string(),
                        retracted,
                    })
                }
            },
        };
    }

    // 3. Build the id-addressed twin and apply it through the real hashed path.
    let op = build_operation(&top.op, index, prior_hash, &top.source_chain_hash, top.timestamp);
    let ctx = ApplyContext {
        source: top.source.clone(),
        previous_chain_hash: chain.clone(),
        timestamp: Some(top.timestamp),
    };
    match state.apply(&op, &ctx) {
        Ok((ns, rec)) => {
            *chain = rec.chain_hash.clone();
            *prior_hash = rec.resulting_state_hash.clone();
            records.push(rec);
            *state = ns;
            // Only Assert and Retract can change which terms are Active; `note_applied` updates
            // the one entry instead of rebuilding the index over every concept (the rebuild was
            // O(N) allocating normalizations per op — a second quadratic under the hash one).
            index.note_applied(&op, state);
            Ok(Outcome::Applied {
                new_index: records.len() - 1,
            })
        }
        Err(e) => Ok(not_applied(format!(
            "apply refused: {e} ({} from record {})",
            top.op.name(),
            top.source_index
        ))),
    }
}

/// The id-addressed operation for a term op whose every named term resolves. Assert and Relate
/// mint DERIVED ids (see the module doc); everything else carries the resolved ids.
fn build_operation(
    kind: &TermOpKind,
    index: &TermIndex,
    prior_hash: &Hash,
    source_chain_hash: &Hash,
    timestamp: DateTime<Utc>,
) -> EvolutionOperation {
    let id_of = |term: &str| -> ConceptId {
        index
            .get(term)
            .cloned()
            .expect("every named term was resolved before build_operation")
    };
    match kind {
        TermOpKind::Assert {
            term,
            definition,
            confidence,
            evidence,
        } => EvolutionOperation::Assert {
            concept: Concept {
                id: ConceptId::from_uuid(derive_uuid(
                    "sagrada.replay.assert.v1",
                    &[
                        prior_hash.as_bytes(),
                        source_chain_hash.as_bytes(),
                        term.as_bytes(),
                        definition.as_bytes(),
                    ],
                )),
                term: term.clone(),
                definition: definition.clone(),
                confidence: *confidence,
                status: ConceptStatus::Active,
                created_at: timestamp,
                source_evidence: evidence.clone(),
            },
        },
        TermOpKind::Revise {
            term,
            new_definition,
            conflict_terms,
            evidence,
        } => EvolutionOperation::Revise {
            concept_id: id_of(term),
            new_definition: new_definition.clone(),
            conflict_set: conflict_terms.iter().map(|t| id_of(t)).collect(),
            evidence: evidence.clone(),
        },
        TermOpKind::Refine {
            term,
            new_definition,
            evidence,
        } => EvolutionOperation::Refine {
            concept_id: id_of(term),
            new_definition: new_definition.clone(),
            evidence: evidence.clone(),
        },
        TermOpKind::Reinforce { term, evidence } => EvolutionOperation::Reinforce {
            concept_id: id_of(term),
            evidence: evidence.clone(),
        },
        TermOpKind::Retract { term, reason } => EvolutionOperation::Retract {
            concept_id: id_of(term),
            reason: reason.clone(),
        },
        TermOpKind::Relate {
            from_term,
            to_term,
            relation_type,
            evidence,
            confidence,
            source_document,
            classification_confidence,
        } => {
            let from = id_of(from_term);
            let to = id_of(to_term);
            EvolutionOperation::Relate {
                relation: Relation {
                    id: RelationId::from_uuid(derive_uuid(
                        "sagrada.replay.relate.v1",
                        &[
                            prior_hash.as_bytes(),
                            source_chain_hash.as_bytes(),
                            from.0.as_bytes(),
                            to.0.as_bytes(),
                            relation_type.wire_str().as_bytes(),
                        ],
                    )),
                    from_concept: from,
                    to_concept: to,
                    relation_type: relation_type.clone(),
                    evidence: evidence.clone(),
                    confidence: *confidence,
                    source_document: source_document.clone(),
                    classification_confidence: *classification_confidence,
                },
            }
        }
        TermOpKind::Unsupported { .. } => {
            unreachable!("Unsupported ops are answered before build_operation")
        }
    }
}

// ---------------------------------------------------------------------------
// ripple_preview
// ---------------------------------------------------------------------------

/// The founder's preview: every term that would go with `term` — its transitive DerivesFrom
/// closure (`analysis::impact_radius`, dependents of dependents), as stored terms in sorted
/// order. Pure; nothing is retracted. `None` when `term` is not an Active concept of the state
/// (under `normalize_term`), so a typo is distinguishable from "nothing depends on it" — which
/// is `Some(vec![])`, the answer for every belief of a mind with no relations.
pub fn ripple_preview(state: &KnowledgeState, term: &str) -> Option<Vec<String>> {
    let target = normalize_term(term);
    let id = state
        .concepts
        .values()
        .find(|c| c.status == ConceptStatus::Active && normalize_term(&c.term) == target)?
        .id
        .clone();
    let report = analysis::impact_radius(state, &id);
    let mut terms: Vec<String> = report
        .downstream_concepts
        .iter()
        .map(|d| {
            state
                .concepts
                .get(d)
                .map(|c| c.term.clone())
                .unwrap_or_else(|| d.to_string())
        })
        .collect();
    terms.sort();
    Some(terms)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::reconstruct_state;
    use chrono::TimeZone;

    fn ts(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    fn ctx(records: &[EvolutionRecord]) -> ApplyContext {
        ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: records
                .last()
                .map(|r| r.chain_hash.clone())
                .unwrap_or_else(Hash::zero),
            timestamp: Some(ts(records.len() as i64)),
        }
    }

    /// A chain builder that speaks terms, so fixtures read like the exit texts.
    struct Chain {
        state: KnowledgeState,
        records: Vec<EvolutionRecord>,
    }

    impl Chain {
        fn new() -> Self {
            Self {
                state: KnowledgeState::new(),
                records: Vec::new(),
            }
        }

        fn id(&self, term: &str) -> ConceptId {
            self.state
                .concepts
                .values()
                .find(|c| c.term == term && c.status == ConceptStatus::Active)
                .unwrap_or_else(|| panic!("no active concept {term}"))
                .id
                .clone()
        }

        fn apply(&mut self, op: EvolutionOperation) -> &mut Self {
            let (ns, r) = self
                .state
                .apply(&op, &ctx(&self.records))
                .unwrap_or_else(|e| panic!("apply failed: {e}"));
            self.records.push(r);
            self.state = ns;
            self
        }

        fn assert(&mut self, term: &str, def: &str) -> &mut Self {
            let mut c = Concept::new(term, def);
            c.created_at = ts(self.records.len() as i64);
            self.apply(EvolutionOperation::Assert { concept: c })
        }

        fn assert_with_span(&mut self, term: &str, def: &str, span: &str) -> &mut Self {
            let mut c = Concept::new(term, def);
            c.created_at = ts(self.records.len() as i64);
            c.source_evidence = vec![EvidenceRef {
                turn_number: 1,
                text_excerpt: "x".into(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: Some(span.to_string()),
                extractor: None,
            }];
            self.apply(EvolutionOperation::Assert { concept: c })
        }

        fn relate(&mut self, from: &str, to: &str, rt: RelationType) -> &mut Self {
            let r = Relation::new(self.id(from), self.id(to), rt, 1.0);
            self.apply(EvolutionOperation::Relate { relation: r })
        }

        fn derives(&mut self, dependent: &str, support: &str) -> &mut Self {
            self.relate(dependent, support, RelationType::DerivesFrom)
        }

        fn revise(&mut self, term: &str, def: &str, conflicts: &[&str]) -> &mut Self {
            let op = EvolutionOperation::Revise {
                concept_id: self.id(term),
                new_definition: def.into(),
                conflict_set: conflicts.iter().map(|t| self.id(t)).collect(),
                evidence: vec![],
            };
            self.apply(op)
        }

        fn refine(&mut self, term: &str, def: &str) -> &mut Self {
            let op = EvolutionOperation::Refine {
                concept_id: self.id(term),
                new_definition: def.into(),
                evidence: vec![],
            };
            self.apply(op)
        }

        fn reinforce(&mut self, term: &str) -> &mut Self {
            let op = EvolutionOperation::Reinforce {
                concept_id: self.id(term),
                evidence: vec![],
            };
            self.apply(op)
        }

        fn retract(&mut self, term: &str) -> &mut Self {
            let op = EvolutionOperation::Retract {
                concept_id: self.id(term),
                reason: RetractionReason::UserExplicit,
            };
            self.apply(op)
        }

        fn merge(&mut self, terms: &[&str], merged: &str, def: &str) -> &mut Self {
            let op = EvolutionOperation::Merge {
                concept_ids: terms.iter().map(|t| self.id(t)).collect(),
                merged_term: merged.into(),
                merged_definition: def.into(),
                evidence: vec![],
            };
            self.apply(op)
        }

        fn split(&mut self, term: &str, parts: &[(&str, &str)]) -> &mut Self {
            let op = EvolutionOperation::Split {
                concept_id: self.id(term),
                new_concepts: parts
                    .iter()
                    .map(|(t, d)| (t.to_string(), d.to_string()))
                    .collect(),
                evidence: vec![],
            };
            self.apply(op)
        }
    }

    /// The exit-(b) fixture: assert A; assert B derives_from A; revise B; retract A; revise B.
    fn fixture_b() -> Chain {
        let mut c = Chain::new();
        c.assert("A", "a is so")
            .assert("B", "b rests on a")
            .derives("B", "A")
            .revise("B", "b, revised while a stood", &["A"])
            .retract("A")
            .revise("B", "b, revised after a fell", &["B"]);
        c
    }

    fn kinds(outcomes: &[Outcome]) -> Vec<&'static str> {
        outcomes.iter().map(Outcome::name).collect()
    }

    fn active_terms(state: &KnowledgeState) -> Vec<String> {
        let mut v: Vec<String> = state
            .concepts
            .values()
            .filter(|c| c.status == ConceptStatus::Active)
            .map(|c| c.term.clone())
            .collect();
        v.sort();
        v
    }

    // --- records_to_termops ---

    #[test]
    fn termops_cite_their_record_and_resolve_every_id_within_the_chain() {
        let c = fixture_b();
        let ops = records_to_termops(&c.records);
        assert_eq!(ops.len(), 6);
        for (i, op) in ops.iter().enumerate() {
            assert_eq!(op.source_index, i);
            assert_eq!(op.source_chain_hash, c.records[i].chain_hash);
            assert_eq!(op.timestamp, c.records[i].timestamp);
            assert_eq!(op.source, c.records[i].source);
        }
        assert!(matches!(&ops[0].op, TermOpKind::Assert { term, definition, .. } if term == "A" && definition == "a is so"));
        assert!(matches!(&ops[2].op, TermOpKind::Relate { from_term, to_term, relation_type: RelationType::DerivesFrom, .. } if from_term == "B" && to_term == "A"));
        assert!(matches!(&ops[3].op, TermOpKind::Revise { term, conflict_terms, .. } if term == "B" && conflict_terms == &["A".to_string()]));
        assert!(matches!(&ops[4].op, TermOpKind::Retract { term, reason: RetractionReason::UserExplicit } if term == "A"));
        assert!(matches!(&ops[5].op, TermOpKind::Revise { term, conflict_terms, .. } if term == "B" && conflict_terms == &["B".to_string()]));
    }

    #[test]
    fn termops_map_merge_and_split_minted_ids_and_carry_them_as_unsupported() {
        let mut c = Chain::new();
        c.assert("alpha", "a")
            .assert("beta", "b")
            .merge(&["alpha", "beta"], "alpha beta", "ab")
            .refine("alpha beta", "ab, refined")
            .split("alpha beta", &[("left", "l"), ("right", "r")])
            .reinforce("left");
        let ops = records_to_termops(&c.records);
        assert!(matches!(&ops[2].op, TermOpKind::Unsupported { recorded_op, .. } if recorded_op == "Merge"));
        // The op AFTER the merge resolves the merged concept's derived id to its term.
        assert!(matches!(&ops[3].op, TermOpKind::Refine { term, .. } if term == "alpha beta"));
        assert!(matches!(&ops[4].op, TermOpKind::Unsupported { recorded_op, .. } if recorded_op == "Split"));
        assert!(matches!(&ops[5].op, TermOpKind::Reinforce { term, .. } if term == "left"));
    }

    #[test]
    fn termops_unmapped_id_is_unsupported_with_the_id_in_the_reason() {
        let c = fixture_b();
        // Drop the Assert of A, so the Relate B->A cites an id no earlier record minted.
        let without_a: Vec<EvolutionRecord> = c.records[1..].to_vec();
        let ops = records_to_termops(&without_a);
        match &ops[1].op {
            TermOpKind::Unsupported {
                recorded_op,
                reason,
            } => {
                assert_eq!(recorded_op, "Relate");
                assert!(reason.contains("unmapped concept id"), "{reason}");
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    #[test]
    fn termops_json_roundtrip_uses_hex_hashes_and_wire_relation_types() {
        let c = fixture_b();
        let ops = records_to_termops(&c.records);
        let json = serde_json::to_string(&ops).unwrap();
        assert!(json.contains(&format!("\"{}\"", c.records[0].chain_hash.to_hex())));
        assert!(json.contains("\"DerivesFrom\""));
        assert!(json.contains("\"kind\":\"assert\""));
        assert!(json.contains(&format!("\"{}\"", c.records[0].timestamp.to_rfc3339())), "exchange spelling");
        let back: Vec<TermOp> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ops);
        // Lenient read: the canonical lowercase relation spelling is accepted too.
        let lenient = json.replace("\"DerivesFrom\"", "\"derives_from\"");
        let back2: Vec<TermOp> = serde_json::from_str(&lenient).unwrap();
        assert_eq!(back2, ops);
    }

    // --- exit (a) in miniature: replay a whole chain from empty reproduces its belief_root ---

    #[test]
    fn replay_from_empty_reproduces_belief_root_and_the_records_verify() {
        let mut c = Chain::new();
        c.assert_with_span("gravity", "things fall", "aa".repeat(32).as_str())
            .assert("apples", "apples fall")
            .derives("apples", "gravity")
            .revise("apples", "apples fall because of gravity", &["gravity"])
            .refine("gravity", "things fall, refined")
            .reinforce("apples")
            .assert("phlogiston", "burning releases it")
            .retract("phlogiston")
            .assert("phlogiston", "burning releases it, re-asserted");
        let ops = records_to_termops(&c.records);
        let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops, &ReplayPolicy::default())
            .unwrap();
        assert!(r.outcomes.iter().all(|o| matches!(o, Outcome::Applied { .. })), "{:?}", r.outcomes);
        assert_eq!(r.records.len(), ops.len());
        assert_eq!(r.belief_root, belief_root(&c.state));
        assert_eq!(r.relation_root, relation_root(&c.state));
        assert_ne!(r.state.state_hash(), c.state.state_hash(), "ids are derived, not copied");
        let rebuilt = reconstruct_state(&KnowledgeState::new(), &r.records, &Hash::zero()).unwrap();
        assert_eq!(rebuilt.state_hash(), r.state.state_hash());
        assert_eq!(r.state.state_hash, r.state.state_hash(), "cached hash is the real one");
        // Byte-reproducible: same prefix, same ops -> same chain.
        let again = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops, &ReplayPolicy::default())
            .unwrap();
        assert_eq!(again.state.state_hash(), r.state.state_hash());
        assert_eq!(
            again.records.last().unwrap().chain_hash,
            r.records.last().unwrap().chain_hash
        );
    }

    #[test]
    fn replay_onto_a_prefix_threads_the_chain_from_the_prefix() {
        let c = fixture_b();
        let ops = records_to_termops(&c.records);
        // Prefix = the first two records (A, B), replay the rest onto it.
        let prefix = crate::temporal::state_at(&KnowledgeState::new(), &c.records, 1).unwrap();
        let r = replay_ops(&prefix, &c.records[1].chain_hash, &ops[2..], &ReplayPolicy::default())
            .unwrap();
        assert_eq!(kinds(&r.outcomes), ["applied", "applied", "applied", "applied"]);
        let mut full = c.records[..2].to_vec();
        full.extend(r.records.iter().cloned());
        let rebuilt = reconstruct_state(&KnowledgeState::new(), &full, &Hash::zero()).unwrap();
        assert_eq!(rebuilt.state_hash(), r.state.state_hash());
        assert_eq!(r.belief_root, belief_root(&c.state));
    }

    // --- exit (b): the three policies on the prefix missing A ---

    #[test]
    fn skip_plus_orphan_reports_b_orphaned_at_the_gap_and_keeps_revising_b() {
        let c = fixture_b();
        let ops = records_to_termops(&c.records);
        let without_a = &ops[1..]; // assert B; relate B->A; revise B [A]; retract A; revise B [B]
        let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), without_a, &ReplayPolicy::default())
            .unwrap();
        assert_eq!(
            kinds(&r.outcomes),
            ["applied", "orphaned", "skipped", "skipped", "applied"],
            "{:?}",
            r.outcomes
        );
        assert_eq!(
            r.outcomes[1],
            Outcome::Orphaned {
                term: "B".into(),
                missing_support: "A".into()
            }
        );
        // The revise whose conflict set names A is skipped and says so; the retract of A too.
        assert!(matches!(&r.outcomes[2], Outcome::Skipped { reason } if reason.contains("missing term: \"A\"") && reason.contains("Revise")));
        assert!(matches!(&r.outcomes[3], Outcome::Skipped { reason } if reason.contains("missing term: \"A\"") && reason.contains("Retract")));
        let counts = r.counts();
        assert_eq!(counts.total(), without_a.len());
        assert_eq!((counts.applied, counts.orphaned, counts.skipped), (2, 1, 2));
        assert_eq!(active_terms(&r.state), ["B"]);
        assert_eq!(
            r.state.concepts.values().next().unwrap().definition,
            "b, revised after a fell"
        );
        assert_eq!(r.records.len(), 2);
        assert!(reconstruct_state(&KnowledgeState::new(), &r.records, &Hash::zero()).is_ok());
    }

    #[test]
    fn orphan_is_not_reported_when_the_dependent_keeps_another_support() {
        let mut c = Chain::new();
        c.assert("A", "a")
            .assert("U", "u")
            .assert("B", "b")
            .derives("B", "U")
            .derives("B", "A");
        let ops = records_to_termops(&c.records);
        let without_a: Vec<TermOp> = ops[1..].to_vec();
        let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), &without_a, &ReplayPolicy::default())
            .unwrap();
        assert_eq!(kinds(&r.outcomes), ["applied", "applied", "applied", "skipped"]);
    }

    #[test]
    fn orphan_reporting_can_be_switched_off() {
        let c = fixture_b();
        let ops = records_to_termops(&c.records);
        let policy = ReplayPolicy {
            on_missing: OnMissing::Skip,
            orphan_dependents: false,
        };
        let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops[1..], &policy).unwrap();
        assert_eq!(kinds(&r.outcomes), ["applied", "skipped", "skipped", "skipped", "applied"]);
    }

    #[test]
    fn cascade_retracts_b_with_reason_cascade_and_later_revise_b_is_skipped() {
        let c = fixture_b();
        let ops = records_to_termops(&c.records);
        let policy = ReplayPolicy {
            on_missing: OnMissing::Cascade,
            orphan_dependents: true,
        };
        let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops[1..], &policy).unwrap();
        assert_eq!(
            kinds(&r.outcomes),
            ["applied", "cascaded", "skipped", "skipped", "skipped"],
            "{:?}",
            r.outcomes
        );
        match &r.outcomes[1] {
            Outcome::Cascaded {
                from_term,
                retracted,
            } => {
                assert_eq!(from_term, "A");
                assert_eq!(retracted.len(), 1);
                assert_eq!(retracted[0].term, "B");
                let rec = &r.records[retracted[0].new_index];
                assert!(matches!(&rec.operation, EvolutionOperation::Retract { reason: RetractionReason::Cascade, .. }));
                assert_eq!(rec.source, OperationSource::SystemEnrichment);
                assert_eq!(rec.timestamp, ops[2].timestamp);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(&r.outcomes[4], Outcome::Skipped { reason } if reason.contains("missing term: \"B\"")));
        assert!(active_terms(&r.state).is_empty());
        assert_eq!(r.records.len(), 2, "assert B + cascade retract B");
        assert!(reconstruct_state(&KnowledgeState::new(), &r.records, &Hash::zero()).is_ok());
        assert_eq!(r.counts().total(), ops.len() - 1);
    }

    #[test]
    fn cascade_walks_the_whole_derives_from_closure_in_term_order() {
        // A <- B <- C, A <- D; erase A: B, C and D all go, each its own receipted record.
        let mut c = Chain::new();
        c.assert("A", "a")
            .assert("B", "b")
            .assert("C", "c")
            .assert("D", "d")
            .derives("C", "B")
            .derives("D", "A")
            .derives("B", "A");
        let ops = records_to_termops(&c.records);
        let policy = ReplayPolicy {
            on_missing: OnMissing::Cascade,
            orphan_dependents: true,
        };
        let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops[1..], &policy).unwrap();
        assert_eq!(
            kinds(&r.outcomes),
            ["applied", "applied", "applied", "applied", "cascaded", "cascaded"]
        );
        let names = |o: &Outcome| match o {
            Outcome::Cascaded { retracted, .. } => {
                retracted.iter().map(|x| x.term.clone()).collect::<Vec<_>>()
            }
            _ => panic!(),
        };
        assert_eq!(names(&r.outcomes[4]), ["D"]);
        assert_eq!(names(&r.outcomes[5]), ["B", "C"]);
        assert!(active_terms(&r.state).is_empty());
        assert_eq!(
            r.records
                .iter()
                .filter(|x| matches!(&x.operation, EvolutionOperation::Retract { reason: RetractionReason::Cascade, .. }))
                .count(),
            3
        );
        assert!(reconstruct_state(&KnowledgeState::new(), &r.records, &Hash::zero()).is_ok());
    }

    #[test]
    fn refuse_stops_at_the_first_missing_op_and_marks_the_rest_not_attempted() {
        let c = fixture_b();
        let ops = records_to_termops(&c.records);
        let policy = ReplayPolicy {
            on_missing: OnMissing::Refuse,
            orphan_dependents: true,
        };
        let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops[1..], &policy).unwrap();
        assert_eq!(
            kinds(&r.outcomes),
            ["applied", "refused", "refused", "refused", "refused"]
        );
        assert!(matches!(&r.outcomes[1], Outcome::Refused { reason } if reason.contains("missing term: \"A\"")));
        assert!(matches!(&r.outcomes[2], Outcome::Refused { reason } if reason.contains("not attempted")));
        assert_eq!(r.records.len(), 1, "state = prefix + applied so far");
        assert_eq!(active_terms(&r.state), ["B"]);
        assert_eq!(r.counts().total(), ops.len() - 1);
    }

    // --- exit (c): Merge / Split never silent ---

    #[test]
    fn merge_and_split_are_skipped_as_unsupported_v0_never_silent() {
        let mut c = Chain::new();
        c.assert("alpha", "a")
            .assert("beta", "b")
            .merge(&["alpha", "beta"], "alpha beta", "ab")
            .refine("alpha beta", "ab, refined")
            .assert("gamma", "g")
            .split("gamma", &[("left", "l"), ("right", "r")])
            .reinforce("left");
        let ops = records_to_termops(&c.records);
        let r = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops, &ReplayPolicy::default())
            .unwrap();
        assert_eq!(
            kinds(&r.outcomes),
            ["applied", "applied", "skipped", "skipped", "applied", "skipped", "skipped"]
        );
        assert!(matches!(&r.outcomes[2], Outcome::Skipped { reason } if reason.starts_with("unsupported_v0: Merge")));
        assert!(matches!(&r.outcomes[3], Outcome::Skipped { reason } if reason.contains("missing term: \"alpha beta\"")));
        assert!(matches!(&r.outcomes[5], Outcome::Skipped { reason } if reason.starts_with("unsupported_v0: Split")));
        assert!(matches!(&r.outcomes[6], Outcome::Skipped { reason } if reason.contains("missing term: \"left\"")));
        assert_eq!(active_terms(&r.state), ["alpha", "beta", "gamma"]);
        assert_eq!(r.counts().total(), ops.len());
        // Under Refuse the unsupported op is a refusal, not a hole.
        let policy = ReplayPolicy {
            on_missing: OnMissing::Refuse,
            orphan_dependents: true,
        };
        let r2 = replay_ops(&KnowledgeState::new(), &Hash::zero(), &ops, &policy).unwrap();
        assert_eq!(kinds(&r2.outcomes)[..3], ["applied", "applied", "refused"]);
        assert!(r2.outcomes[3..].iter().all(|o| matches!(o, Outcome::Refused { .. })));
    }

    #[test]
    fn an_apply_refusal_is_an_outcome_not_a_panic() {
        // Replaying an Assert of a term the prefix already holds: DuplicateTerm, reported.
        let c = fixture_b();
        let ops = records_to_termops(&c.records);
        let prefix = crate::temporal::state_at(&KnowledgeState::new(), &c.records, 0).unwrap();
        let r = replay_ops(&prefix, &c.records[0].chain_hash, &ops[..1], &ReplayPolicy::default())
            .unwrap();
        assert!(matches!(&r.outcomes[0], Outcome::Skipped { reason } if reason.contains("apply refused") && reason.contains("uplicate")), "{:?}", r.outcomes);
        assert!(r.records.is_empty());
    }

    #[test]
    fn term_matching_is_the_operators_normalization() {
        let mut c = Chain::new();
        c.assert("  Cache ", "redis");
        let refine = TermOp {
            source_index: 0,
            source_chain_hash: Hash::zero(),
            source: OperationSource::UserExplicit,
            timestamp: ts(9),
            op: TermOpKind::Refine {
                term: "cache".into(),
                new_definition: "redis, refined".into(),
                evidence: vec![],
            },
        };
        let r = replay_ops(&c.state, &c.records[0].chain_hash, &[refine], &ReplayPolicy::default())
            .unwrap();
        assert_eq!(kinds(&r.outcomes), ["applied"]);
    }

    #[test]
    fn empty_ops_is_the_prefix_unchanged() {
        let c = fixture_b();
        let r = replay_ops(&c.state, &c.records.last().unwrap().chain_hash, &[], &ReplayPolicy::default())
            .unwrap();
        assert!(r.outcomes.is_empty());
        assert!(r.records.is_empty());
        assert_eq!(r.belief_root, belief_root(&c.state));
        assert_eq!(r.state.state_hash(), c.state.state_hash());
    }

    // --- exit (e): ripple_preview ---

    #[test]
    fn ripple_preview_is_the_sorted_derives_from_closure() {
        let mut c = Chain::new();
        c.assert("root", "r")
            .assert("zeta", "z")
            .assert("alpha", "a")
            .assert("mid", "m")
            .assert("aside", "s")
            .derives("mid", "root")
            .derives("zeta", "mid")
            .derives("alpha", "root")
            .relate("aside", "root", RelationType::Supports); // not DerivesFrom: not in the ripple
        assert_eq!(
            ripple_preview(&c.state, "root").unwrap(),
            ["alpha", "mid", "zeta"]
        );
        assert_eq!(ripple_preview(&c.state, "mid").unwrap(), ["zeta"]);
        assert_eq!(ripple_preview(&c.state, "zeta").unwrap(), Vec::<String>::new());
        assert_eq!(ripple_preview(&c.state, "  ROOT ").unwrap(), ["alpha", "mid", "zeta"]);
        assert_eq!(ripple_preview(&c.state, "nope"), None);
        // Pure: nothing moved.
        assert_eq!(c.state.concept_count(), 5);
        assert_eq!(c.state.relation_count(), 4);
    }

    #[test]
    fn policy_names_parse_and_default_is_skip_plus_orphan() {
        assert_eq!(OnMissing::parse("skip"), Some(OnMissing::Skip));
        assert_eq!(OnMissing::parse(" Refuse "), Some(OnMissing::Refuse));
        assert_eq!(OnMissing::parse("CASCADE"), Some(OnMissing::Cascade));
        assert_eq!(OnMissing::parse("orphan"), None);
        let d = ReplayPolicy::default();
        assert_eq!(d.on_missing, OnMissing::Skip);
        assert!(d.orphan_dependents);
    }
}
