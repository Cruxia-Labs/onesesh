//! The TERM-KEYED identity of a mind: `belief_root`, `relation_root`, `diff_by_term`,
//! `divergence_index` (W2, 2026-09-02; pre-plan `docs/design/REWIND_WORKBENCH_PREPLAN_2026_09_02.md`
//! §4 L2, founder ruling §8.1: "belief_root is the receipt hash").
//!
//! # Why a second root exists at all
//!
//! `state_hash` commits to every byte of the state, and two of those bytes-worth are salt: every
//! fresh `apply_*` mints a `Uuid::new_v4` `ConceptId`, and every concept carries the clock it was
//! minted under. So two minds that hold the SAME beliefs — a fork and its twin fed identical
//! evidence, a mind re-derived from scratch, a chorus of arrival orders that happen to settle on
//! the same terminal set — have different `state_hash`es, and the equality a stranger most wants
//! to check ("do these two minds believe the same things?") is not answerable from it. Measured
//! and recorded as E-CF0(c)/(d): byte-exact FAIL, term layer EXACT
//! (`docs/research/COUNTERFACTUAL_MINDS_E0_E2_READOUT_2026_08_31.md`).
//!
//! `belief_root` is the term layer, hashed. `state_hash` and `chain_hash` stay the record's own
//! identity — the thing replay verifies; `belief_root` is the thing two lineages compare.
//!
//! # The contract (v0) — what is hashed, exactly
//!
//! `belief_root = SHA-256(belief_root_preimage)` where the preimage is the canonical JSON of a
//! sorted array of rows, one row per **Active** concept:
//!
//! ```text
//! [ [normalized_term, definition, status, [span_sha256, ...]], ... ]
//! ```
//!
//! - `normalized_term` — `operations::normalize_term`: trim, Unicode NFC, lowercase. The SAME
//!   function that decides `DuplicateTerm`, so "one Active row per term" is the operator's own
//!   invariant, not a new one. NOTE: this is the one column that inherits a Unicode-table
//!   dependence (`unicode-normalization` is pinned `=0.1.25` for exactly that reason); the other
//!   columns are verbatim.
//! - `definition` — verbatim, as stored (CANON_VERSION 2 rule: no trim, no NFC).
//! - `status` — the `ConceptStatus` name (`"Active"`). Constant in v0 because only Active rows are
//!   included; kept so a row is self-describing and a later version admitting `Coexisting` rows
//!   need not change the row shape. `Superseded` concepts (Merge/Split residue) are NOT beliefs
//!   the mind holds and are excluded.
//! - `[span_sha256, ...]` — every `EvidenceRef.span_sha256` on the concept, sorted (byte order),
//!   duplicates KEPT (a span cited twice is a different evidence record than a span cited once).
//!   Evidence without a span hash contributes nothing: the root binds to what the evidence IS,
//!   never to a `text_excerpt` or an offset.
//!
//! Rows are sorted as tuples (term, definition, status, spans) with Rust's `Ord` on `String` =
//! UTF-8 byte order = code-point order — no locale, no collation. Canonical JSON = `serde_json`
//! compact output: no whitespace, strings verbatim (only `"`, `\`, and U+0000–U+001F escaped,
//! lowercase `\u00xx`), no floats anywhere in the preimage. An empty mind's preimage is `[]`.
//!
//! **Excluded on purpose:** concept ids (the salt), timestamps (`created_at` is the clock, not
//! the belief), and **confidence**. Confidence is a judgment — it moves under `Reinforce` with no
//! change in what is believed, and it is an `f64`, whose shortest-round-trip rendering is
//! formatter-specific (`serde_json` writes `1e-7`, CPython writes `1e-07`). A root whose point is
//! that a stranger can recompute it must not carry a float. The brief allowed an optional
//! `belief_root_with_confidence` "only if trivially cheap"; the implementation is cheap, the
//! cross-implementation contract is not, so it is deliberately absent.
//!
//! **Relations are not in `belief_root` (v0).** They have their own root, so the chorus can
//! measure the belief layer and the relation layer separately:
//!
//! ```text
//! relation_root = SHA-256( canonical JSON of sorted [ [from_term, to_term, relation_type], ... ] )
//! ```
//!
//! over EVERY relation in the state (a post-Merge `DerivesFrom` edge into a Superseded source is
//! a real edge and stays), endpoints resolved to their normalized terms whatever the endpoint's
//! status, `relation_type` = `RelationType::wire_str` (the durable exchange spelling,
//! `"DerivesFrom"`), duplicates kept, sorted as tuples. An endpoint that resolves to no concept —
//! unreachable through the operator, which refuses dangling `Relate` and cascades `Retract` —
//! falls back to the id's string so the root is total rather than panicking.
//!
//! # Golden vector
//!
//! `mind-spec/golden_belief_root.json` pins a 3-belief + 1-relation state's preimage bytes and
//! both roots; `tests/belief_root_golden.rs` checks the engine against it and
//! `engine/python/tests/test_belief_root.py` recomputes the preimage in pure Python from the
//! exchange JSON. Both must agree with the file, and the file is never regenerated silently.

use std::collections::BTreeMap;

use crate::operations::normalize_term;
use crate::serialization::compute_hash;
use crate::types::{ConceptStatus, EvolutionRecord, Hash, KnowledgeState};

/// One preimage row: `(normalized_term, definition, status, sorted span hashes)`.
pub type BeliefRow = (String, String, String, Vec<String>);

/// One relation-root row: `(from_term, to_term, relation_type wire string)`.
pub type RelationRow = (String, String, String);

fn status_name(s: &ConceptStatus) -> &'static str {
    match s {
        ConceptStatus::Active => "Active",
        ConceptStatus::Superseded => "Superseded",
        ConceptStatus::Coexisting => "Coexisting",
    }
}

/// The sorted rows behind `belief_root` — exposed so a caller can see exactly what was hashed.
pub fn belief_rows(state: &KnowledgeState) -> Vec<BeliefRow> {
    let mut rows: Vec<BeliefRow> = state
        .concepts
        .values()
        .filter(|c| c.status == ConceptStatus::Active)
        .map(|c| {
            let mut spans: Vec<String> = c
                .source_evidence
                .iter()
                .filter_map(|e| e.span_sha256.clone())
                .collect();
            spans.sort();
            (
                normalize_term(&c.term),
                c.definition.clone(),
                status_name(&c.status).to_string(),
                spans,
            )
        })
        .collect();
    rows.sort();
    rows
}

/// The canonical bytes `belief_root` hashes. See the module doc for the exact rule.
pub fn belief_root_preimage(state: &KnowledgeState) -> Vec<u8> {
    serde_json::to_vec(&belief_rows(state)).expect("belief rows are plain strings; cannot fail")
}

/// The term-keyed root of a mind's Active beliefs: SHA-256 over `belief_root_preimage`.
/// Hash-free with respect to the state — never reads or requires `state_hash`.
pub fn belief_root(state: &KnowledgeState) -> Hash {
    compute_hash(&belief_root_preimage(state))
}

/// The sorted rows behind `relation_root`.
pub fn relation_rows(state: &KnowledgeState) -> Vec<RelationRow> {
    let term_of = |id: &crate::types::ConceptId| -> String {
        state
            .concepts
            .get(id)
            .map(|c| normalize_term(&c.term))
            .unwrap_or_else(|| id.to_string())
    };
    let mut rows: Vec<RelationRow> = state
        .relations
        .values()
        .map(|r| {
            (
                term_of(&r.from_concept),
                term_of(&r.to_concept),
                r.relation_type.wire_str().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// The canonical bytes `relation_root` hashes.
pub fn relation_root_preimage(state: &KnowledgeState) -> Vec<u8> {
    serde_json::to_vec(&relation_rows(state)).expect("relation rows are plain strings; cannot fail")
}

/// The term-keyed root of a mind's relations: SHA-256 over `relation_root_preimage`.
pub fn relation_root(state: &KnowledgeState) -> Hash {
    compute_hash(&relation_root_preimage(state))
}

/// The two-mind comparison with stable identity: what `b` believes that `a` does not, keyed by
/// normalized term rather than by `ConceptId` (which `diff::diff` uses, and which reports the
/// same belief in two independently grown minds as one removal plus one addition).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TermDiff {
    /// Active in `b` only: `(term, definition in b)`.
    pub added: Vec<(String, String)>,
    /// Active in `a` only: `(term, definition in a)`.
    pub removed: Vec<(String, String)>,
    /// Active in both with different definitions: `(term, definition in a, definition in b)`.
    pub changed: Vec<(String, String, String)>,
    /// Active in both, same definition, different sorted span-hash list. NOT counted in
    /// `distance()`; listed so that "`is_empty()` and `evidence_changed` empty" is exactly the
    /// condition under which the two `belief_root`s are equal.
    pub evidence_changed: Vec<String>,
    /// Relation rows (see `relation_rows`) present in `b` more times than in `a`, one entry per
    /// missing copy.
    pub relations_added: Vec<RelationRow>,
    /// Relation rows present in `a` more times than in `b`.
    pub relations_removed: Vec<RelationRow>,
}

impl TermDiff {
    /// The belief-layer distance the counterfactual-minds ladder is defined on:
    /// `added + removed + changed`. Relations and evidence are reported, not counted.
    pub fn distance(&self) -> usize {
        self.added.len() + self.removed.len() + self.changed.len()
    }

    /// No difference in any reported layer.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && self.evidence_changed.is_empty()
            && self.relations_added.is_empty()
            && self.relations_removed.is_empty()
    }
}

/// Term-keyed diff from `a` to `b`. Both sides' Active terms are unique under `normalize_term`
/// whenever the states came through the operator; a state that violates that (only reachable by
/// hand-editing exchange JSON past `validate_referential_integrity`) resolves each duplicate to
/// its last row in id order, deterministically.
pub fn diff_by_term(a: &KnowledgeState, b: &KnowledgeState) -> TermDiff {
    let index = |s: &KnowledgeState| -> BTreeMap<String, (String, Vec<String>)> {
        belief_rows(s)
            .into_iter()
            .map(|(term, def, _status, spans)| (term, (def, spans)))
            .collect()
    };
    let ia = index(a);
    let ib = index(b);

    let mut out = TermDiff::default();
    for (term, (def_b, spans_b)) in &ib {
        match ia.get(term) {
            None => out.added.push((term.clone(), def_b.clone())),
            Some((def_a, spans_a)) => {
                if def_a != def_b {
                    out.changed
                        .push((term.clone(), def_a.clone(), def_b.clone()));
                } else if spans_a != spans_b {
                    out.evidence_changed.push(term.clone());
                }
            }
        }
    }
    for (term, (def_a, _)) in &ia {
        if !ib.contains_key(term) {
            out.removed.push((term.clone(), def_a.clone()));
        }
    }

    let count = |s: &KnowledgeState| -> BTreeMap<RelationRow, usize> {
        let mut m = BTreeMap::new();
        for row in relation_rows(s) {
            *m.entry(row).or_insert(0) += 1;
        }
        m
    };
    let ra = count(a);
    let rb = count(b);
    for (row, nb) in &rb {
        let na = ra.get(row).copied().unwrap_or(0);
        for _ in na..*nb {
            out.relations_added.push(row.clone());
        }
    }
    for (row, na) in &ra {
        let nb = rb.get(row).copied().unwrap_or(0);
        for _ in nb..*na {
            out.relations_removed.push(row.clone());
        }
    }
    out
}

/// Length of the common record prefix of two lineages, by `chain_hash`: the first index at which
/// the chains differ, or the shorter length if one is a prefix of the other. A fork taken at
/// index `i` (inclusive, like `fork_at`) shares exactly `i + 1` records with its parent, whatever
/// either side did afterwards; two unrelated lineages share 0.
pub fn divergence_index(a: &[EvolutionRecord], b: &[EvolutionRecord]) -> usize {
    a.iter()
        .zip(b.iter())
        .take_while(|(x, y)| x.chain_hash == y.chain_hash)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;
    use crate::ApplyContext;
    use chrono::{TimeZone, Utc};

    fn ctx(records: &[EvolutionRecord], secs: i64) -> ApplyContext {
        ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: records
                .last()
                .map(|r| r.chain_hash.clone())
                .unwrap_or_else(Hash::zero),
            timestamp: Some(Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()),
        }
    }

    fn assert_term(
        state: &mut KnowledgeState,
        records: &mut Vec<EvolutionRecord>,
        term: &str,
        def: &str,
        spans: &[&str],
    ) {
        let mut c = Concept::new(term, def);
        c.source_evidence = spans
            .iter()
            .map(|s| EvidenceRef {
                turn_number: 0,
                text_excerpt: String::new(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: Some(s.to_string()),
                extractor: None,
            })
            .collect();
        let op = EvolutionOperation::Assert { concept: c };
        let (ns, r) = state.apply(&op, &ctx(records, records.len() as i64)).unwrap();
        records.push(r);
        *state = ns;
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

    fn three_beliefs() -> (KnowledgeState, Vec<EvolutionRecord>) {
        let mut s = KnowledgeState::new();
        let mut r = Vec::new();
        assert_term(&mut s, &mut r, "beta", "second", &["bb"]);
        assert_term(&mut s, &mut r, "Alpha", "first", &["zz", "aa"]);
        assert_term(&mut s, &mut r, "gamma", "third", &[]);
        (s, r)
    }

    #[test]
    fn empty_mind_preimage_is_an_empty_array() {
        let s = KnowledgeState::new();
        assert_eq!(belief_root_preimage(&s), b"[]");
        assert_eq!(relation_root_preimage(&s), b"[]");
        // sha256("[]")
        assert_eq!(
            belief_root(&s).to_hex(),
            "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
        );
    }

    #[test]
    fn rows_are_sorted_by_normalized_term_with_sorted_spans_and_no_ids_or_clocks() {
        let (s, _) = three_beliefs();
        let pre = String::from_utf8(belief_root_preimage(&s)).unwrap();
        assert_eq!(
            pre,
            r#"[["alpha","first","Active",["aa","zz"]],["beta","second","Active",["bb"]],["gamma","third","Active",[]]]"#
        );
        for c in s.concepts.values() {
            assert!(!pre.contains(&c.id.to_string()), "an id leaked into the preimage");
        }
        assert!(!pre.contains("2023"), "a timestamp leaked into the preimage");
    }

    #[test]
    fn same_beliefs_different_ids_and_clocks_share_a_root_but_not_a_state_hash() {
        // The E-CF0(c) fact, in core: two independent constructions of the same beliefs.
        let (a, _) = three_beliefs();
        let mut b = KnowledgeState::new();
        let mut rb = Vec::new();
        // different insertion order, different (wall-clock-free but distinct) timestamps
        assert_term(&mut b, &mut rb, "gamma", "third", &[]);
        assert_term(&mut b, &mut rb, "Alpha", "first", &["aa", "zz"]);
        assert_term(&mut b, &mut rb, "beta", "second", &["bb"]);
        assert_ne!(a.state_hash(), b.state_hash(), "fresh uuids must salt state_hash");
        assert_eq!(belief_root(&a), belief_root(&b));
        assert!(diff_by_term(&a, &b).is_empty());
    }

    #[test]
    fn confidence_is_not_in_the_root() {
        // Assert at confidence 0.5 (Concept::new starts at 1.0, where Reinforce's +0.1 is capped
        // to a no-op), then Reinforce: the state's bytes move, the belief_root does not.
        let mut s = KnowledgeState::new();
        let mut r = Vec::new();
        let mut c = Concept::new("beta", "second");
        c.confidence = 0.5;
        let (ns, rec) = s.apply(&EvolutionOperation::Assert { concept: c }, &ctx(&r, 0)).unwrap();
        r.push(rec);
        s = ns;
        let op = EvolutionOperation::Reinforce {
            concept_id: id_of(&s, "beta"),
            evidence: vec![],
        };
        let (s2, _) = s.apply(&op, &ctx(&r, 99)).unwrap();
        assert_ne!(s.state_hash(), s2.state_hash(), "confidence 0.5 -> 0.6 must move state_hash");
        assert_eq!(belief_root(&s), belief_root(&s2));
        assert_eq!(diff_by_term(&s, &s2), TermDiff::default());
    }

    #[test]
    fn a_term_case_variant_is_the_same_belief() {
        let mut a = KnowledgeState::new();
        let mut ra = Vec::new();
        assert_term(&mut a, &mut ra, "  Cache ", "redis", &[]);
        let mut b = KnowledgeState::new();
        let mut rb = Vec::new();
        assert_term(&mut b, &mut rb, "cache", "redis", &[]);
        assert_eq!(belief_root(&a), belief_root(&b));
        // ...and the definition is NOT normalized: a trailing space is a different belief.
        let mut c = KnowledgeState::new();
        let mut rc = Vec::new();
        assert_term(&mut c, &mut rc, "cache", "redis ", &[]);
        assert_ne!(belief_root(&a), belief_root(&c));
    }

    #[test]
    fn superseded_concepts_leave_the_root_and_relations_do_not_enter_it() {
        let (s, r) = three_beliefs();
        let before = belief_root(&s);
        // Relate: belief_root unchanged, relation_root changed.
        let op = EvolutionOperation::Relate {
            relation: Relation::new(
                id_of(&s, "gamma"),
                id_of(&s, "beta"),
                RelationType::DerivesFrom,
                1.0,
            ),
        };
        let (s2, r2) = s.apply(&op, &ctx(&r, 10)).unwrap();
        assert_eq!(belief_root(&s2), before);
        assert_ne!(relation_root(&s2), relation_root(&s));
        assert_eq!(
            String::from_utf8(relation_root_preimage(&s2)).unwrap(),
            r#"[["gamma","beta","DerivesFrom"]]"#
        );
        // Merge: sources go Superseded and leave the root; the merged term enters it.
        let mut rr = r.clone();
        rr.push(r2);
        let op = EvolutionOperation::Merge {
            concept_ids: vec![id_of(&s2, "Alpha"), id_of(&s2, "beta")],
            merged_term: "alphabeta".into(),
            merged_definition: "merged".into(),
            evidence: vec![],
        };
        let (s3, _) = s2.apply(&op, &ctx(&rr, 11)).unwrap();
        let rows = belief_rows(&s3);
        let terms: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(terms, vec!["alphabeta", "gamma"]);
        // The residue edges (merged DerivesFrom each superseded source) are still relations.
        let rel_terms: Vec<String> = relation_rows(&s3).iter().map(|r| r.1.clone()).collect();
        assert!(rel_terms.contains(&"alpha".to_string()));
        assert!(rel_terms.contains(&"beta".to_string()));
    }

    #[test]
    fn diff_by_term_reports_each_layer() {
        let (a, ra) = three_beliefs();
        // b = a + retract gamma + refine beta + assert delta + relate alpha->beta
        let op = EvolutionOperation::Retract {
            concept_id: id_of(&a, "gamma"),
            reason: RetractionReason::UserExplicit,
        };
        let (b, r1) = a.apply(&op, &ctx(&ra, 20)).unwrap();
        let mut rb = ra.clone();
        rb.push(r1);
        let op = EvolutionOperation::Refine {
            concept_id: id_of(&b, "beta"),
            new_definition: "second, refined".into(),
            evidence: vec![],
        };
        let (b, r2) = b.apply(&op, &ctx(&rb, 21)).unwrap();
        rb.push(r2);
        let mut b = b;
        assert_term(&mut b, &mut rb, "delta", "fourth", &[]);
        let op = EvolutionOperation::Relate {
            relation: Relation::new(
                id_of(&b, "Alpha"),
                id_of(&b, "beta"),
                RelationType::Supports,
                0.5,
            ),
        };
        let (b, _) = b.apply(&op, &ctx(&rb, 23)).unwrap();

        let d = diff_by_term(&a, &b);
        assert_eq!(d.added, vec![("delta".to_string(), "fourth".to_string())]);
        assert_eq!(d.removed, vec![("gamma".to_string(), "third".to_string())]);
        assert_eq!(
            d.changed,
            vec![("beta".to_string(), "second".to_string(), "second, refined".to_string())]
        );
        assert!(d.evidence_changed.is_empty());
        assert_eq!(
            d.relations_added,
            vec![("alpha".to_string(), "beta".to_string(), "Supports".to_string())]
        );
        assert!(d.relations_removed.is_empty());
        assert_eq!(d.distance(), 3);

        // The reverse diff is the mirror image.
        let e = diff_by_term(&b, &a);
        assert_eq!(e.added, d.removed);
        assert_eq!(e.removed, d.added);
        assert_eq!(e.relations_removed, d.relations_added);
        assert_eq!(e.changed.len(), 1);
        assert_eq!(e.changed[0].1, "second, refined");
    }

    #[test]
    fn evidence_only_change_is_reported_but_not_counted_and_moves_the_root() {
        let (a, ra) = three_beliefs();
        let op = EvolutionOperation::Reinforce {
            concept_id: id_of(&a, "gamma"),
            evidence: vec![EvidenceRef {
                turn_number: 0,
                text_excerpt: String::new(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: Some("cc".into()),
                extractor: None,
            }],
        };
        let (b, _) = a.apply(&op, &ctx(&ra, 30)).unwrap();
        let d = diff_by_term(&a, &b);
        assert_eq!(d.distance(), 0);
        assert_eq!(d.evidence_changed, vec!["gamma".to_string()]);
        assert!(!d.is_empty());
        assert_ne!(belief_root(&a), belief_root(&b));
    }

    #[test]
    fn empty_diff_iff_equal_roots() {
        let (a, _) = three_beliefs();
        let (b, _) = three_beliefs();
        let d = diff_by_term(&a, &b);
        assert!(d.is_empty());
        assert_eq!(belief_root(&a), belief_root(&b));
        assert_eq!(relation_root(&a), relation_root(&b));
    }

    #[test]
    fn divergence_index_is_the_shared_prefix_length() {
        let (s, r) = three_beliefs();
        assert_eq!(divergence_index(&r, &r), 3);
        assert_eq!(divergence_index(&r, &r[..2]), 2);
        assert_eq!(divergence_index(&r[..1], &r), 1);
        assert_eq!(divergence_index(&r, &[]), 0);
        // Fork at index 1 (inclusive) and grow both sides differently: shared = 2.
        let fork_records = r[..2].to_vec();
        let mut f = crate::temporal::replay_state(&KnowledgeState::new(), &r, 1).unwrap();
        f.finalize_hash();
        let mut fr = fork_records.clone();
        assert_term(&mut f, &mut fr, "epsilon", "fifth", &[]);
        assert_eq!(divergence_index(&r, &fr), 2);
        assert_eq!(divergence_index(&fr, &r), 2);
        // Two unrelated lineages: 0 (different first record => different chain hash).
        let (_, other) = {
            let mut s2 = KnowledgeState::new();
            let mut r2 = Vec::new();
            assert_term(&mut s2, &mut r2, "zeta", "sixth", &[]);
            (s2, r2)
        };
        assert_eq!(divergence_index(&r, &other), 0);
        let _ = s;
    }
}
