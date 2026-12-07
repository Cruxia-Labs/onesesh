use std::collections::BTreeMap;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::types::{
    Concept, ConceptId, Hash, KnowledgeState, Relation, RelationId, StructureNode, StructureNodeId,
};

/// The canonical form's version. **Not part of the hashed preimage** — putting it there would
/// rotate every hash ever minted. It belongs on the record envelope or the exchange document, for
/// a reader deciding which rule produced a hash it is checking.
///
/// - `1` — trim + Unicode NFC applied to every string before hashing (up to 2026-08-05).
/// - `2` — no normalization: strings are hashed exactly as stored. Current.
pub const CANON_VERSION: u32 = 2;

/// Strings enter the canonical form EXACTLY AS STORED — no trim, no Unicode normalization.
///
/// This used to be `s.trim().nfc().collect()`, and that was two defects in one line.
///
/// **It made the hash depend on the interpreter.** NFC is bound to whichever Unicode version the
/// normalizing library ships: this crate had `unicode-normalization = "0.1"` (caret, so a patch
/// bump could move it), CPython 3.12 carries Unicode 15.0 and Node 24 carries 16.0, and exactly 20
/// code points decompose under one table set and not the other. A state whose term used one of
/// them hashed to one value here and a different value under a reimplementation applying the
/// documented rule — which turns the central claim, that a stranger can recompute the hash
/// offline, into a claim about which Unicode tables the stranger happened to link against. Same
/// finding, same resolution as ER1: RFC 8785 does not normalize either.
///
/// **And it hashed a string the operator does not store.** Normalization ran on a throwaway copy
/// while `apply()` kept the raw text, so two definitions differing only by a trailing NBSP or
/// U+2028 were distinct in state and identical in the hash. The hash is now a function of what is
/// actually there.
///
/// Duplicate-TERM detection still normalizes — see `operations::normalize_term`. That is the right
/// place for it: "café" and "cafe\u{301}" naming one belief is a semantic judgement about identity,
/// not a question about bytes. It remains a determinism input (it decides which operations
/// succeed), which is why `unicode-normalization` is now pinned exactly.
pub fn normalize_string(s: &str) -> String {
    s.to_string()
}

/// Collapse `-0.0` into `0.0` for the hashed copy.
///
/// `PartialEq` on f64 says `-0.0 == 0.0`, so `diff` reported "unchanged" while `state_hash` moved:
/// the hash disagreed with the crate's own notion of equality. Non-finite values pass through
/// untouched — they are refused at the `apply()` boundary instead, because serde_json renders them
/// as `null` and a persisted record containing one cannot be read back at all.
fn normalize_f64(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

/// Canonical serialization of a KnowledgeState.
///
/// Determinism is guaranteed by:
/// - BTreeMap keys are sorted (Ord on UUID-based IDs)
/// - Strings are serialized exactly as stored — no normalization (see `normalize_string`)
/// - `-0.0` is collapsed to `0.0`; non-finite floats are refused at the `apply()` boundary
/// - serde_json produces consistent output for the same input
pub fn canonical_serialize(state: &KnowledgeState) -> Vec<u8> {
    let normalized = normalize_state(state);
    serde_json::to_vec(&normalized).expect("KnowledgeState serialization should never fail")
}

/// Compute SHA-256 hash of arbitrary bytes.
pub fn compute_hash(data: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    Hash(bytes)
}

/// Derive a UUID deterministically from data that is already in the record.
///
/// Merge and Split are the only two operations that SYNTHESISE identity — they invent concepts and
/// relations that the caller did not supply. They did it with `Uuid::new_v4()` and
/// `chrono::Utc::now()`, neither of which is recorded anywhere in the operation payload, so
/// applying the identical recorded operation to the identical prior state produced a DIFFERENT
/// state hash every time. `reconstruct_state` therefore failed on any legal history containing
/// either one, while `verify_chain` still returned Ok — the chain "verified as intact" over a state
/// nobody, including us, could recompute.
///
/// The fix is to derive the identity from data the record already carries, rather than to add it to
/// the payload. Adding fields would change the bytes fed to `recompute_chain_hash`, which would
/// flip every historical Merge/Split record from "chain valid" to "chain TAMPERED" — strictly worse
/// than leaving them merely unreplayable.
///
/// SHA-256 over the domain tag and each field, every part length-prefixed so concatenation is
/// injective (`"ab" + "c"` cannot collide with `"a" + "bc"`). Version nibble 8 = RFC 9562 custom,
/// so a derived id is visibly not random; variant bits per RFC 4122.
///
/// The domain tag strings are part of the hash contract for every future Merge and Split. Renaming
/// one silently moves every subsequent hash.
pub fn derive_uuid(domain: &str, fields: &[&[u8]]) -> uuid::Uuid {
    let mut hasher = Sha256::new();
    hasher.update((domain.len() as u32).to_be_bytes());
    hasher.update(domain.as_bytes());
    for f in fields {
        hasher.update((f.len() as u32).to_be_bytes());
        hasher.update(f);
    }
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80; // version 8 (custom)
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    uuid::Uuid::from_bytes(bytes)
}

/// Compute the deterministic hash of a KnowledgeState.
///
/// The value is ALWAYS `SHA-256(canonical_serialize(state))` — the hash contract has not moved.
/// What changed (2026-09-02, the quadratic) is the price: a state that carries a
/// [`CanonFragments`] cache (every state `apply()` or `finalize_hash()` produced) is hashed by
/// streaming its cached per-entry fragments through SHA-256 in the contract's order, which costs
/// one SHA-256 pass over the canonical bytes and zero serialization. A state without one (a
/// struct literal, `KnowledgeState::new()`, `exchange::state_from_json`'s output) pays the full
/// serialize-then-hash, exactly as before.
///
/// Debug builds — every `cargo test` — cross-check the cached answer against the full
/// recomputation on every call and panic on disagreement, so a stale cache can never pass the
/// suite silently; `--features canon-audit` turns the same check on in release for a proof run.
pub fn state_hash(state: &KnowledgeState) -> Hash {
    match state.canon.fragments() {
        Some(frags) => {
            let fast = hash_fragments(frags);
            #[cfg(any(debug_assertions, feature = "canon-audit"))]
            {
                let full = state_hash_uncached(state);
                assert!(
                    fast == full,
                    "canonical-fragment cache is stale: cached {} != full {} (a KnowledgeState's \
                     maps were mutated after apply()/finalize_hash() without invalidating its \
                     canon cell)",
                    fast.to_hex(),
                    full.to_hex()
                );
            }
            fast
        }
        None => state_hash_uncached(state),
    }
}

/// The reference computation: serialize the whole state canonically, hash the bytes. Ignores any
/// cache. This is the function the contract describes; `state_hash` must always equal it.
pub fn state_hash_uncached(state: &KnowledgeState) -> Hash {
    let bytes = canonical_serialize(state);
    compute_hash(&bytes)
}

// ---------------------------------------------------------------------------
// Per-entry canonical fragments (the quadratic, 2026-09-02)
// ---------------------------------------------------------------------------

/// The canonical JSON of a `KnowledgeState` is, byte for byte,
///
/// ```text
/// {"concepts":{<k>:<v>,<k>:<v>,…},"relations":{…},"structure":{…}}
/// ```
///
/// with each map's entries in key order (BTreeMap) and each `<k>:<v>` the serde_json rendering of
/// the id and of the normalized value (`normalize_concept` & co). Nothing about one entry's bytes
/// depends on any other entry, so each entry's `<k>:<v>` fragment can be cached and reused
/// unchanged until THAT entry changes. The state hash is then SHA-256 streamed over the same
/// bytes in the same order — the identical preimage, produced without re-serializing the
/// untouched entries.
///
/// Fragments are `Arc<[u8]>` so cloning a cache (which every `apply` does for the new state)
/// shares the bytes. Untouched entries are detected by comparing the prior and next state's
/// values with `PartialEq` — a memcmp-speed scan over the state, an order of magnitude cheaper
/// than re-serializing it and sound for every operation kind without enumerating what each one
/// touches.
///
/// Soundness rests on one invariant: a cache attached to a state describes that state's maps as
/// they were when the cache was built. `transition` drops the cache from the state it mutates;
/// `apply` and `finalize_hash` build a fresh one for the state they hand back; the `canon` field
/// is crate-private so nothing outside can attach a cache to a state it does not describe.
/// Mutating a state's `pub` maps directly after `apply`/`finalize_hash` (test code does this)
/// makes the cache stale — the debug cross-check in `state_hash` catches it, and
/// `KnowledgeState::invalidate_canon` is the explicit way to drop it.
#[derive(Clone, Default)]
pub struct CanonFragments {
    concepts: BTreeMap<ConceptId, Arc<[u8]>>,
    relations: BTreeMap<RelationId, Arc<[u8]>>,
    structure: BTreeMap<StructureNodeId, Arc<[u8]>>,
}

impl std::fmt::Debug for CanonFragments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CanonFragments({} concepts, {} relations, {} structure)",
            self.concepts.len(),
            self.relations.len(),
            self.structure.len()
        )
    }
}

fn entry_fragment<K: serde::Serialize, V: serde::Serialize>(key: &K, value: &V) -> Arc<[u8]> {
    let mut bytes = serde_json::to_vec(key).expect("id serialization should never fail");
    bytes.push(b':');
    bytes.extend(serde_json::to_vec(value).expect("entry serialization should never fail"));
    bytes.into()
}

impl CanonFragments {
    /// Build every fragment from scratch — one full serialization, the same work `canonical_serialize`
    /// does, split per entry.
    pub fn of(state: &KnowledgeState) -> Self {
        Self {
            concepts: state
                .concepts
                .iter()
                .map(|(id, c)| (id.clone(), entry_fragment(id, &normalize_concept(c))))
                .collect(),
            relations: state
                .relations
                .iter()
                .map(|(id, r)| (id.clone(), entry_fragment(id, &normalize_relation(r))))
                .collect(),
            structure: state
                .structure
                .iter()
                .map(|(id, n)| (id.clone(), entry_fragment(id, &normalize_structure_node(n))))
                .collect(),
        }
    }

    /// The fragments of `next`, given the fragments `prev` of `prev_state`: an entry whose value
    /// is unchanged between the two states (same id, `==` value) keeps its fragment; an added or
    /// changed entry is serialized; a removed entry is dropped.
    pub fn after(prev: &Self, prev_state: &KnowledgeState, next: &KnowledgeState) -> Self {
        fn carry<K, V>(
            prev: &BTreeMap<K, Arc<[u8]>>,
            prev_map: &BTreeMap<K, V>,
            next_map: &BTreeMap<K, V>,
            normalize: impl Fn(&V) -> V,
        ) -> BTreeMap<K, Arc<[u8]>>
        where
            K: Ord + Clone + serde::Serialize,
            V: PartialEq + serde::Serialize,
        {
            next_map
                .iter()
                .map(|(id, v)| {
                    let reused = match (prev.get(id), prev_map.get(id)) {
                        (Some(frag), Some(old)) if old == v => Some(frag.clone()),
                        _ => None,
                    };
                    (id.clone(), reused.unwrap_or_else(|| entry_fragment(id, &normalize(v))))
                })
                .collect()
        }
        Self {
            concepts: carry(&prev.concepts, &prev_state.concepts, &next.concepts, normalize_concept),
            relations: carry(&prev.relations, &prev_state.relations, &next.relations, normalize_relation),
            structure: carry(
                &prev.structure,
                &prev_state.structure,
                &next.structure,
                normalize_structure_node,
            ),
        }
    }

    /// Feed the exact canonical bytes to `sink`, section by section, without concatenating them.
    fn stream(&self, mut sink: impl FnMut(&[u8])) {
        fn section(frags: &BTreeMap<impl Ord, Arc<[u8]>>, sink: &mut impl FnMut(&[u8])) {
            sink(b"{");
            for (i, frag) in frags.values().enumerate() {
                if i > 0 {
                    sink(b",");
                }
                sink(frag);
            }
            sink(b"}");
        }
        sink(b"{\"concepts\":");
        section(&self.concepts, &mut sink);
        sink(b",\"relations\":");
        section(&self.relations, &mut sink);
        sink(b",\"structure\":");
        section(&self.structure, &mut sink);
        sink(b"}");
    }

    /// The assembled canonical bytes — equal to `canonical_serialize` of the state the fragments
    /// describe. A test and proof helper; hashing streams instead.
    pub fn assemble(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.stream(|b| out.extend_from_slice(b));
        out
    }

    /// Total canonical byte length.
    pub fn len(&self) -> usize {
        let mut n = 0;
        self.stream(|b| n += b.len());
        n
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `SHA-256` over the assembled fragments — `state_hash` of the state they describe.
pub fn hash_fragments(frags: &CanonFragments) -> Hash {
    let mut hasher = Sha256::new();
    frags.stream(|b| hasher.update(b));
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&hasher.finalize());
    Hash(bytes)
}

/// The cache slot on `KnowledgeState`. Compares equal to every other cell (a cache is a price,
/// not a fact about the state — two states with equal maps are equal whether or not one has been
/// hashed yet) and is skipped by serde.
#[derive(Clone, Default)]
pub struct CanonCell(Option<Arc<CanonFragments>>);

impl CanonCell {
    pub fn from_fragments(frags: CanonFragments) -> Self {
        Self(Some(Arc::new(frags)))
    }

    pub fn fragments(&self) -> Option<&CanonFragments> {
        self.0.as_deref()
    }

    pub fn clear(&mut self) {
        self.0 = None;
    }
}

impl PartialEq for CanonCell {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl std::fmt::Debug for CanonCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(c) => write!(f, "CanonCell({c:?})"),
            None => write!(f, "CanonCell(none)"),
        }
    }
}

/// Create the hashed copy of the state: strings verbatim, `-0.0` collapsed to `0.0`.
fn normalize_state(state: &KnowledgeState) -> KnowledgeState {
    let concepts = state
        .concepts
        .iter()
        .map(|(id, c)| (id.clone(), normalize_concept(c)))
        .collect();

    let relations = state
        .relations
        .iter()
        .map(|(id, r)| (id.clone(), normalize_relation(r)))
        .collect();

    let structure = state
        .structure
        .iter()
        .map(|(id, s)| (id.clone(), normalize_structure_node(s)))
        .collect();

    KnowledgeState {
        concepts,
        relations,
        structure,
        state_hash: Hash::zero(),
        canon: CanonCell::default(),
    }
}

fn normalize_evidence_ref(e: &crate::types::EvidenceRef) -> crate::types::EvidenceRef {
    let crate::types::EvidenceRef {
        turn_number,
        text_excerpt,
        source,
        byte_start,
        byte_end,
        span_sha256,
        extractor,
    } = e;
    crate::types::EvidenceRef {
        turn_number: *turn_number,
        text_excerpt: normalize_string(text_excerpt),
        source: source.clone(),
        byte_start: *byte_start,
        byte_end: *byte_end,
        span_sha256: span_sha256.clone(),
        extractor: extractor.clone(),
    }
}

fn normalize_concept(c: &Concept) -> Concept {
    Concept {
        id: c.id.clone(),
        term: normalize_string(&c.term),
        definition: normalize_string(&c.definition),
        confidence: normalize_f64(c.confidence),
        status: c.status.clone(),
        created_at: c.created_at,
        source_evidence: c
            .source_evidence
            .iter()
            .map(normalize_evidence_ref)
            .collect(),
    }
}

fn normalize_relation(r: &Relation) -> Relation {
    // Destructured on purpose: adding a field to `Relation` without deciding whether it enters the
    // hash is now a COMPILE ERROR rather than a silent hole in the preimage. That hole is exactly
    // how `source_document` and `classification_confidence` came to be excluded — they were
    // appended to the struct and the normalizer was patched with `None` placeholders (still visible
    // in the history as two mis-indented lines), so a state citing "sec-filing-2026Q1.pdf" and one
    // citing "forged-blog-post.html" hashed identically, and both matched the recorded
    // resulting_state_hash. Any snapshot audit accepted rewritten provenance.
    //
    // `source_document` is carried RAW: it is an identifier for a document, and normalizing it
    // would reintroduce the interpreter dependence this module just removed. `EvidenceRef`'s own
    // `source`/`byte_start`/`byte_end`/`span_sha256`/`extractor` are carried raw for the same reason.
    let Relation {
        id,
        from_concept,
        to_concept,
        relation_type,
        evidence,
        confidence,
        source_document,
        classification_confidence,
    } = r;
    Relation {
        id: id.clone(),
        from_concept: from_concept.clone(),
        to_concept: to_concept.clone(),
        relation_type: relation_type.clone(),
        evidence: evidence.iter().map(normalize_evidence_ref).collect(),
        confidence: normalize_f64(*confidence),
        source_document: source_document.clone(),
        classification_confidence: classification_confidence.map(normalize_f64),
    }
}

fn normalize_structure_node(s: &StructureNode) -> StructureNode {
    StructureNode {
        id: s.id.clone(),
        title: normalize_string(&s.title),
        node_type: normalize_string(&s.node_type),
        parent: s.parent.clone(),
        position: s.position,
        content_hash: s.content_hash.clone(),
        concept_refs: s.concept_refs.clone(),
    }
}

// ---------------------------------------------------------------------------
// Tests (T-0.2, T-0.3)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn empty_state() -> KnowledgeState {
        KnowledgeState {
            concepts: BTreeMap::new(),
            relations: BTreeMap::new(),
            structure: BTreeMap::new(),
            state_hash: Hash::zero(),
            canon: CanonCell::default(),
        }
    }

    fn state_with_concept(term: &str, definition: &str) -> KnowledgeState {
        let mut state = empty_state();
        let c = Concept::new(term, definition);
        state.concepts.insert(c.id.clone(), c);
        state
    }

    // T-0.2: Serialization determinism

    #[test]
    fn canonical_serialize_reflexive() {
        let state = empty_state();
        let a = canonical_serialize(&state);
        let b = canonical_serialize(&state);
        assert_eq!(a, b, "Same state must produce identical bytes");
    }

    #[test]
    fn canonical_serialize_with_concepts_reflexive() {
        let state = state_with_concept("test", "a test concept");
        let a = canonical_serialize(&state);
        let b = canonical_serialize(&state);
        assert_eq!(a, b);
    }

    #[test]
    fn canonical_serialize_order_independent() {
        // Insert concepts in different order, same BTreeMap result
        let mut state1 = empty_state();
        let id_a = ConceptId::from_uuid(uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap());
        let id_b = ConceptId::from_uuid(uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000002").unwrap());

        let c_a = Concept {
            id: id_a.clone(),
            term: "alpha".into(),
            definition: "first".into(),
            confidence: 1.0,
            status: ConceptStatus::Active,
            created_at: chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            source_evidence: vec![],
        };
        let c_b = Concept {
            id: id_b.clone(),
            term: "beta".into(),
            definition: "second".into(),
            confidence: 1.0,
            status: ConceptStatus::Active,
            created_at: chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            source_evidence: vec![],
        };

        // Insert A then B
        state1.concepts.insert(id_a.clone(), c_a.clone());
        state1.concepts.insert(id_b.clone(), c_b.clone());

        // Insert B then A
        let mut state2 = empty_state();
        state2.concepts.insert(id_b, c_b);
        state2.concepts.insert(id_a, c_a);

        let bytes1 = canonical_serialize(&state1);
        let bytes2 = canonical_serialize(&state2);
        assert_eq!(bytes1, bytes2, "Insert order must not affect serialization");
    }

    #[test]
    fn canonical_serialize_roundtrip() {
        let state = state_with_concept("temporal_economics", "Study of time as economic unit");
        let bytes = canonical_serialize(&state);
        let deserialized: KnowledgeState = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(state.concepts.len(), deserialized.concepts.len());
        for (id, concept) in &state.concepts {
            let dc = deserialized.concepts.get(id).expect("concept must exist");
            assert_eq!(concept.term, dc.term);
            assert_eq!(concept.definition, dc.definition);
        }
    }

    /// The canonical form serializes strings EXACTLY AS STORED.
    ///
    /// This test previously asserted the opposite — that the preimage was trimmed and
    /// NFC-normalized — and it was correct about the code at the time. The behaviour was removed on
    /// purpose (CANON_VERSION 1 -> 2): normalization ran on a throwaway copy while `apply()` kept
    /// the raw text, so the hash was a function of a string the operator does not store, and NFC
    /// bound the hash to whichever Unicode tables the running process linked against.
    #[test]
    fn canonical_form_does_not_normalize_strings() {
        let mut state = empty_state();
        let c = Concept::new("  padded_term  ", "  padded definition  ");
        let id = c.id.clone();
        state.concepts.insert(c.id.clone(), c);

        let bytes = canonical_serialize(&state);
        let deserialized: KnowledgeState = serde_json::from_slice(&bytes).unwrap();
        let dc = deserialized.concepts.get(&id).unwrap();
        assert_eq!(dc.term, "  padded_term  ", "the preimage must hold what is stored");
        assert_eq!(dc.definition, "  padded definition  ");
    }

    /// Two spellings are two strings, with two hashes — the ER1 rule.
    ///
    /// Under NFC these collided, so the hash could not distinguish states the operator held as
    /// distinct. Worse, WHICH pairs collided depended on the Unicode version of the normalizing
    /// library: 20 code points decompose under Node's tables and not CPython's, so a "recompute it
    /// yourself" claim silently became a claim about the recomputer's link-time dependencies.
    #[test]
    fn nfc_equivalent_spellings_now_hash_differently() {
        let composed = "caf\u{e9}"; // café, precomposed
        let decomposed = "cafe\u{301}"; // café, e + combining acute
        assert_ne!(composed, decomposed, "the two spellings are distinct strings");

        let mk = |term: &str| {
            let mut st = empty_state();
            let mut c = Concept::new(term, "a drink shop");
            c.id = ConceptId::from_uuid(uuid::Uuid::from_bytes([7u8; 16]));
            c.created_at = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc);
            st.concepts.insert(c.id.clone(), c);
            state_hash(&st)
        };
        assert_ne!(
            mk(composed),
            mk(decomposed),
            "NFC-equivalent spellings must not share a state hash"
        );

        // Trailing invisibles are likewise visible to the hash now.
        assert_ne!(mk("term"), mk("term\u{a0}"), "a trailing NBSP must change the hash");
        assert_ne!(mk("term"), mk("term "), "trailing whitespace must change the hash");
    }

    /// `-0.0` and `0.0` are equal under `PartialEq`, so `diff` called them unchanged while the
    /// hash moved — the hash disagreeing with the crate's own notion of equality.
    #[test]
    fn signed_zero_does_not_split_the_hash() {
        let mk = |conf: f64| {
            let mut st = empty_state();
            let mut c = Concept::new("t", "d");
            c.id = ConceptId::from_uuid(uuid::Uuid::from_bytes([9u8; 16]));
            c.created_at = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc);
            c.confidence = conf;
            st.concepts.insert(c.id.clone(), c);
            state_hash(&st)
        };
        assert_eq!(mk(0.0), mk(-0.0), "-0.0 and 0.0 are PartialEq; the hash must agree");
    }

    /// The state hash must commit to relation provenance.
    ///
    /// `normalize_relation` hard-coded both fields to `None`, so a state citing
    /// "sec-filing-2026Q1.pdf" and one citing "forged-blog-post.html" hashed identically and BOTH
    /// matched the recorded `resulting_state_hash` — any snapshot audit accepted rewritten
    /// provenance. Asserted as a property over each field independently, so covering one cannot
    /// stand in for the other.
    #[test]
    fn state_hash_commits_to_relation_provenance() {
        let mk = |doc: Option<&str>, cc: Option<f64>| {
            let mut st = empty_state();
            let a = ConceptId::from_uuid(uuid::Uuid::from_bytes([1u8; 16]));
            let b = ConceptId::from_uuid(uuid::Uuid::from_bytes([2u8; 16]));
            let t = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc);
            for (n, id) in [("alpha", &a), ("beta", &b)] {
                st.concepts.insert(
                    id.clone(),
                    Concept {
                        id: id.clone(),
                        term: n.into(),
                        definition: "d".into(),
                        confidence: 1.0,
                        status: ConceptStatus::Active,
                        created_at: t,
                        source_evidence: vec![],
                    },
                );
            }
            let mut r = Relation::new(a, b, RelationType::DerivesFrom, 0.9);
            r.id = RelationId::from_uuid(uuid::Uuid::from_bytes([3u8; 16]));
            r.source_document = doc.map(String::from);
            r.classification_confidence = cc;
            st.relations.insert(r.id.clone(), r);
            state_hash(&st)
        };

        let plain = mk(None, None);
        let genuine = mk(Some("sec-filing-2026Q1.pdf"), Some(0.97));
        let forged = mk(Some("forged-blog-post.html"), Some(0.01));
        assert_ne!(genuine, forged, "rewriting source_document must move the hash");
        assert_ne!(plain, genuine, "adding provenance must move the hash");
        // Each field independently, so one cannot silently stand in for the other.
        assert_ne!(
            mk(Some("a.pdf"), Some(0.5)),
            mk(Some("b.pdf"), Some(0.5)),
            "source_document alone must move the hash"
        );
        assert_ne!(
            mk(Some("a.pdf"), Some(0.5)),
            mk(Some("a.pdf"), Some(0.6)),
            "classification_confidence alone must move the hash"
        );
    }

    /// Old-shape EvidenceRef (turn_number + text_excerpt only, all five span fields None) must
    /// serialize byte-identically to before those fields existed — the whole hash-safety claim
    /// for every chain minted before this change rests on the new keys being ABSENT from the
    /// canonical bytes, not merely present-and-null.
    #[test]
    fn evidence_ref_old_shape_omits_new_keys_from_canonical_bytes() {
        let mut st = empty_state();
        let t = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let c = Concept {
            id: ConceptId::from_uuid(uuid::Uuid::from_bytes([9u8; 16])),
            term: "t".into(),
            definition: "d".into(),
            confidence: 1.0,
            status: ConceptStatus::Active,
            created_at: t,
            source_evidence: vec![EvidenceRef {
                turn_number: 3,
                text_excerpt: "excerpt".into(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: None,
                extractor: None,
            }],
        };
        st.concepts.insert(c.id.clone(), c);
        let bytes = canonical_serialize(&st);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("\"turn_number\":3"));
        assert!(text.contains("\"text_excerpt\":\"excerpt\""));
        for key in ["source", "byte_start", "byte_end", "span_sha256", "extractor"] {
            assert!(
                !text.contains(&format!("\"{key}\"")),
                "old-shape EvidenceRef must omit {key} from the canonical bytes entirely"
            );
        }
    }

    /// Each new EvidenceRef field independently moves the state hash when present — the
    /// evidence-side counterpart to `state_hash_commits_to_relation_provenance` above.
    #[test]
    fn state_hash_commits_to_evidence_span_provenance() {
        let mk = |source: Option<&str>,
                  byte_start: Option<u64>,
                  byte_end: Option<u64>,
                  span_sha256: Option<&str>,
                  extractor: Option<&str>| {
            let mut st = empty_state();
            let t = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc);
            let c = Concept {
                id: ConceptId::from_uuid(uuid::Uuid::from_bytes([7u8; 16])),
                term: "t".into(),
                definition: "d".into(),
                confidence: 1.0,
                status: ConceptStatus::Active,
                created_at: t,
                source_evidence: vec![EvidenceRef {
                    turn_number: 1,
                    text_excerpt: "e".into(),
                    source: source.map(String::from),
                    byte_start,
                    byte_end,
                    span_sha256: span_sha256.map(String::from),
                    extractor: extractor.map(String::from),
                }],
            };
            st.concepts.insert(c.id.clone(), c);
            state_hash(&st)
        };

        let plain = mk(None, None, None, None, None);
        let with_source = mk(Some("conversations/x.jsonl"), None, None, None, None);
        assert_ne!(plain, with_source, "adding span provenance must move the hash");

        let base = mk(Some("a"), Some(0), Some(10), Some("h1"), Some("ex/1.0"));
        assert_ne!(
            base,
            mk(Some("b"), Some(0), Some(10), Some("h1"), Some("ex/1.0")),
            "source alone must move the hash"
        );
        assert_ne!(
            base,
            mk(Some("a"), Some(1), Some(10), Some("h1"), Some("ex/1.0")),
            "byte_start alone must move the hash"
        );
        assert_ne!(
            base,
            mk(Some("a"), Some(0), Some(11), Some("h1"), Some("ex/1.0")),
            "byte_end alone must move the hash"
        );
        assert_ne!(
            base,
            mk(Some("a"), Some(0), Some(10), Some("h2"), Some("ex/1.0")),
            "span_sha256 alone must move the hash"
        );
        assert_ne!(
            base,
            mk(Some("a"), Some(0), Some(10), Some("h1"), Some("ex/2.0")),
            "extractor alone must move the hash"
        );
    }

    // T-0.3: Hash determinism

    #[test]
    fn state_hash_deterministic() {
        let state = empty_state();
        let h1 = state_hash(&state);
        let h2 = state_hash(&state);
        assert_eq!(h1, h2, "Same state must produce same hash");
    }

    #[test]
    fn state_hash_empty_is_known_constant() {
        let state = empty_state();
        let h = state_hash(&state);
        // Verify it's a valid 32-byte hash (not zero)
        assert_ne!(h, Hash::zero(), "Empty state hash should not be all zeroes");
        // Log the constant for documentation
        let hex = h.to_hex();
        assert_eq!(hex.len(), 64, "SHA-256 hex should be 64 chars");
    }

    #[test]
    fn state_hash_differs_on_concept_change() {
        let state1 = state_with_concept("concept_a", "definition A");
        let state2 = state_with_concept("concept_a", "definition B");
        let h1 = state_hash(&state1);
        let h2 = state_hash(&state2);
        assert_ne!(h1, h2, "Different definitions must produce different hashes");
    }

    #[test]
    fn state_hash_differs_on_single_char_change() {
        let state1 = state_with_concept("concept", "exact definition here");
        let state2 = state_with_concept("concept", "exact definition hera");
        let h1 = state_hash(&state1);
        let h2 = state_hash(&state2);
        assert_ne!(h1, h2, "Single char difference must change hash");
    }

    #[test]
    fn state_hash_changes_with_relation() {
        let state1 = empty_state();
        let h1 = state_hash(&state1);

        let mut state2 = empty_state();
        let r = Relation {
            id: RelationId::new(),
            from_concept: ConceptId::new(),
            to_concept: ConceptId::new(),
            relation_type: RelationType::Tension,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        state2.relations.insert(r.id.clone(), r);
        let h2 = state_hash(&state2);

        assert_ne!(h1, h2, "Adding relation must change hash");
    }

    #[test]
    fn state_hash_changes_with_structure() {
        let state1 = empty_state();
        let h1 = state_hash(&state1);

        let mut state2 = empty_state();
        let n = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter 1".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        state2.structure.insert(n.id.clone(), n);
        let h2 = state_hash(&state2);

        assert_ne!(h1, h2, "Adding structure node must change hash");
    }

    /// The fragment cache is a PRICE lever only: assembled fragments must be byte-equal to
    /// `canonical_serialize`, and the cached `state_hash` byte-equal to the uncached one, across
    /// every operation kind — including the entries a Merge / Split / Restructure / Retract touch
    /// indirectly (structure `concept_refs`, cascaded relation removal).
    #[test]
    fn fragment_cache_is_byte_identical_to_canonical_form_across_every_operation() {
        use crate::operations::ApplyContext;
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: Some(Utc::now()),
        };
        let ev = |src: &str| EvidenceRef {
            turn_number: 3,
            text_excerpt: "quote \" backslash \\ tab \t é \u{1F600}".into(),
            source: Some(src.into()),
            byte_start: Some(10),
            byte_end: Some(42),
            span_sha256: Some("ab".repeat(32)),
            extractor: Some("test/1".into()),
        };
        let check = |st: &KnowledgeState, where_: &str| {
            let frags = st.canon.fragments().unwrap_or_else(|| panic!("{where_}: no cache"));
            assert_eq!(frags.assemble(), canonical_serialize(st), "{where_}: fragment bytes");
            assert_eq!(hash_fragments(frags), state_hash_uncached(st), "{where_}: hash");
            assert_eq!(st.state_hash, state_hash_uncached(st), "{where_}: stored hash");
        };

        let mut a = Concept::new("Café \"A\"", "def a");
        a.confidence = -0.0; // collapses to 0.0 in the canonical form
        a.source_evidence = vec![ev("s1")];
        let b = Concept::new("b", "def b \\ \u{2028}");
        let c = Concept::new("c", "def c");
        let d = Concept::new("d", "def d");

        let s0 = KnowledgeState::new();
        assert!(s0.canon.fragments().is_none());
        let (s1, _) = s0.apply(&EvolutionOperation::Assert { concept: a.clone() }, &ctx).unwrap();
        check(&s1, "assert a");
        let (s2, _) = s1.apply(&EvolutionOperation::Assert { concept: b.clone() }, &ctx).unwrap();
        let (s3, _) = s2.apply(&EvolutionOperation::Assert { concept: c.clone() }, &ctx).unwrap();
        let (s4, _) = s3.apply(&EvolutionOperation::Assert { concept: d.clone() }, &ctx).unwrap();
        check(&s4, "assert d");

        let rel = Relation {
            id: RelationId::new(),
            from_concept: b.id.clone(),
            to_concept: a.id.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![ev("s2")],
            confidence: 0.75,
            source_document: Some("doc.pdf".into()),
            classification_confidence: Some(-0.0),
        };
        let (s5, _) = s4.apply(&EvolutionOperation::Relate { relation: rel }, &ctx).unwrap();
        check(&s5, "relate");

        let (s6, _) = s5
            .apply(
                &EvolutionOperation::Revise {
                    concept_id: a.id.clone(),
                    new_definition: "def a revised".into(),
                    conflict_set: vec![c.id.clone()],
                    evidence: vec![ev("s3")],
                },
                &ctx,
            )
            .unwrap();
        check(&s6, "revise");
        let (s7, _) = s6
            .apply(
                &EvolutionOperation::Reinforce { concept_id: b.id.clone(), evidence: vec![ev("s4")] },
                &ctx,
            )
            .unwrap();
        check(&s7, "reinforce");
        let (s8, _) = s7
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: c.id.clone(),
                    new_definition: "def c refined".into(),
                    evidence: vec![],
                },
                &ctx,
            )
            .unwrap();
        check(&s8, "refine");

        let node = StructureNode {
            id: StructureNodeId::new(),
            title: "root".into(),
            node_type: "section".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![a.id.clone(), b.id.clone(), d.id.clone()],
        };
        let (s9, _) = s8
            .apply(
                &EvolutionOperation::Restructure {
                    old_structure_hash: s8.structure_hash(),
                    new_nodes: vec![node],
                    justification: "layout".into(),
                },
                &ctx,
            )
            .unwrap();
        check(&s9, "restructure");

        let (s10, _) = s9
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![c.id.clone(), d.id.clone()],
                    merged_term: "cd".into(),
                    merged_definition: "def cd".into(),
                    evidence: vec![ev("s5")],
                },
                &ctx,
            )
            .unwrap();
        check(&s10, "merge");
        let (s11, _) = s10
            .apply(
                &EvolutionOperation::Split {
                    concept_id: b.id.clone(),
                    new_concepts: vec![("b1".into(), "def b1".into()), ("b2".into(), "def b2".into())],
                    evidence: vec![],
                },
                &ctx,
            )
            .unwrap();
        check(&s11, "split");
        let (s12, _) = s11
            .apply(
                &EvolutionOperation::Retract { concept_id: a.id.clone(), reason: RetractionReason::UserExplicit },
                &ctx,
            )
            .unwrap();
        check(&s12, "retract (cascades the relation, edits structure refs)");

        // A hash-free fold drops the cache; finalize_hash rebuilds it to the same bytes.
        let mut folded = s12.clone();
        folded.invalidate_canon();
        assert!(folded.canon.fragments().is_none());
        assert_eq!(folded.finalize_hash(), s12.state_hash());
        check(&folded, "finalize_hash");
    }

    #[test]
    fn compute_hash_basic() {
        let data = b"hello world";
        let h = compute_hash(data);
        assert_ne!(h, Hash::zero());
        // SHA-256 of "hello world" is known
        assert_eq!(
            h.to_hex(),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    /// Non-finite confidence must be refused at the boundary, not silently collapsed.
    ///
    /// serde_json renders NaN / +Inf / -Inf as `null`, so all three shared one state hash AND the
    /// resulting canonical bytes could not be parsed back at all — a persisted chain containing one
    /// was permanently unreadable. Pinned over the whole class and through both entry points.
    #[test]
    fn non_finite_confidence_is_refused_by_apply() {
        use crate::error::EngineError;
        use crate::operations::ApplyContext;
        let ctx = || ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: Some(
                chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
        };
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut c = Concept::new("t", "d");
            c.confidence = bad;
            let err = KnowledgeState::new()
                .apply(&EvolutionOperation::Assert { concept: c }, &ctx())
                .expect_err(&format!("Assert accepted confidence {bad}"));
            assert!(
                matches!(err, EngineError::InvalidConfidence(_)),
                "wrong error for {bad}: {err:?}"
            );
        }

        // Relate: both the relation's own confidence and its classification_confidence.
        let mut st = KnowledgeState::new();
        let (a, b) = (Concept::new("alpha", "da"), Concept::new("beta", "db"));
        let (ai, bi) = (a.id.clone(), b.id.clone());
        for c in [a, b] {
            st = st
                .apply(&EvolutionOperation::Assert { concept: c }, &ctx())
                .unwrap()
                .0;
        }
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut r = Relation::new(ai.clone(), bi.clone(), RelationType::DerivesFrom, bad);
            let err = st
                .apply(&EvolutionOperation::Relate { relation: r.clone() }, &ctx())
                .expect_err(&format!("Relate accepted confidence {bad}"));
            assert!(matches!(err, EngineError::InvalidConfidence(_)), "{err:?}");

            r.confidence = 1.0;
            r.classification_confidence = Some(bad);
            let err = st
                .apply(&EvolutionOperation::Relate { relation: r }, &ctx())
                .expect_err(&format!("Relate accepted classification_confidence {bad}"));
            assert!(matches!(err, EngineError::InvalidConfidence(_)), "{err:?}");
        }
    }

    /// The canonical form's version is recorded OUTSIDE the hashed bytes, on purpose.
    ///
    /// Putting a version marker in the preimage — the gauntlet's suggestion — would rotate every
    /// hash ever minted, which is the one thing a canonical-form change must not do gratuitously.
    #[test]
    fn canon_version_is_not_in_the_preimage() {
        let mut state = empty_state();
        let mut c = Concept::new("t", "d");
        c.id = ConceptId::from_uuid(uuid::Uuid::from_bytes([4u8; 16]));
        c.created_at = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        state.concepts.insert(c.id.clone(), c);
        let bytes = canonical_serialize(&state);
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("canon_version"), "version marker leaked into the preimage");
        assert!(!text.contains("CANON_VERSION"));
        assert_eq!(CANON_VERSION, 2, "bump this deliberately, with a migration note");
    }
}
