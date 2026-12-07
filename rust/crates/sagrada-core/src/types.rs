use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// ID newtypes
// ---------------------------------------------------------------------------

macro_rules! id_newtype {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            pub fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

id_newtype!(ConceptId);
id_newtype!(RelationId);
id_newtype!(StructureNodeId);
id_newtype!(RecordId);

// ---------------------------------------------------------------------------
// Hash (SHA-256)
// ---------------------------------------------------------------------------

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn zero() -> Self {
        Self([0u8; 32])
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn from_hex(hex: &str) -> Result<Self, String> {
        if hex.len() != 64 {
            return Err(format!("expected 64 hex chars, got {}", hex.len()));
        }
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("invalid hex at position {}: {}", i * 2, e))?;
        }
        Ok(Self(bytes))
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConceptStatus {
    Active,
    Superseded,
    Coexisting,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RelationType {
    // Original types (backward compatible)
    DerivesFrom,
    Contradicts,
    Exemplifies,
    Tension,
    Subsumes,
    Enables,
    // Epistemic relation types (11-class DeBERTa taxonomy)
    Supports,
    Explains,
    Extends,
    Qualifies,
    Contrasts,
    Motivates,
    Necessitates,
    Operationalizes,
    Reframes,
    Completes,
    Independent,
}

impl RelationType {
    /// Whether this is a constructive (integrative) relation.
    pub fn is_constructive(&self) -> bool {
        matches!(
            self,
            RelationType::Supports
                | RelationType::Explains
                | RelationType::Extends
                | RelationType::Motivates
                | RelationType::Necessitates
                | RelationType::Operationalizes
                | RelationType::Completes
                | RelationType::DerivesFrom
                | RelationType::Exemplifies
                | RelationType::Subsumes
                | RelationType::Enables
        )
    }

    /// Whether this is a tensional (adversarial) relation.
    pub fn is_tensional(&self) -> bool {
        matches!(
            self,
            RelationType::Contradicts
                | RelationType::Contrasts
                | RelationType::Qualifies
                | RelationType::Reframes
                | RelationType::Tension
        )
    }

    /// Whether this indicates no meaningful epistemic relation.
    pub fn is_neutral(&self) -> bool {
        matches!(self, RelationType::Independent)
    }

    /// Convert from the 11-class detector index.
    pub fn from_detector_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(RelationType::Supports),
            1 => Some(RelationType::Explains),
            2 => Some(RelationType::Extends),
            3 => Some(RelationType::Qualifies),
            4 => Some(RelationType::Contrasts),
            5 => Some(RelationType::Motivates),
            6 => Some(RelationType::Necessitates),
            7 => Some(RelationType::Operationalizes),
            8 => Some(RelationType::Reframes),
            9 => Some(RelationType::Completes),
            10 => Some(RelationType::Independent),
            _ => None,
        }
    }

    /// Every variant, in declaration order. Completeness is pinned by a test.
    pub const ALL: [RelationType; 17] = [
        RelationType::DerivesFrom,
        RelationType::Contradicts,
        RelationType::Exemplifies,
        RelationType::Tension,
        RelationType::Subsumes,
        RelationType::Enables,
        RelationType::Supports,
        RelationType::Explains,
        RelationType::Extends,
        RelationType::Qualifies,
        RelationType::Contrasts,
        RelationType::Motivates,
        RelationType::Necessitates,
        RelationType::Operationalizes,
        RelationType::Reframes,
        RelationType::Completes,
        RelationType::Independent,
    ];

    /// The DURABLE on-disk spelling used by the `exchange` JSON format.
    ///
    /// These 17 strings are the exchange vocabulary for every record log ever written and **must
    /// never change** — a rename orphans existing logs, and because exchange JSON is not hash
    /// input, no hash test would catch it.
    ///
    /// Spelled out explicitly rather than inherited from `Debug` or from the serde derive, on
    /// purpose. The derive is not a safe authority here: `primitives::RelationType` in this same
    /// repo already carries `#[serde(rename_all = "snake_case")]`, so a future attribute on this
    /// enum would silently rewrite the format with nothing to notice. An exhaustive `match` also
    /// forces a new variant to be given a spelling deliberately.
    ///
    /// It happens to agree byte-for-byte with `format!("{:?}")` and with serde's current
    /// representation, which is what makes this change backward compatible; a test pins that
    /// agreement so the day it stops being true is the day the build breaks.
    pub fn wire_str(&self) -> &'static str {
        match self {
            RelationType::DerivesFrom => "DerivesFrom",
            RelationType::Contradicts => "Contradicts",
            RelationType::Exemplifies => "Exemplifies",
            RelationType::Tension => "Tension",
            RelationType::Subsumes => "Subsumes",
            RelationType::Enables => "Enables",
            RelationType::Supports => "Supports",
            RelationType::Explains => "Explains",
            RelationType::Extends => "Extends",
            RelationType::Qualifies => "Qualifies",
            RelationType::Contrasts => "Contrasts",
            RelationType::Motivates => "Motivates",
            RelationType::Necessitates => "Necessitates",
            RelationType::Operationalizes => "Operationalizes",
            RelationType::Reframes => "Reframes",
            RelationType::Completes => "Completes",
            RelationType::Independent => "Independent",
        }
    }

    /// Inverse of [`Self::wire_str`], DERIVED from it rather than written out separately — so the
    /// accepted vocabulary can never be narrower than the emitted one.
    ///
    /// That is exactly how the defect this replaces arose: `exchange::relation_from_json` had a
    /// hand-written 6-arm match while the writer emitted all 17, so the 11 epistemic types
    /// exported fine and then failed to import ("unknown relation_type: Supports"), permanently
    /// bricking any record log containing one. `canonical_str` is also accepted, as leniency for
    /// hand-authored external JSON; the writer only ever emits `wire_str`.
    pub fn from_wire_str(s: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|rt| rt.wire_str() == s || rt.canonical_str() == s)
            .cloned()
    }

    /// Canonical lowercase string for this relation, round-trippable through the
    /// operator's `parse_relation_type` (the PyO3 bindings). This is the single
    /// source of truth for the detector-index → operator bridge: Python code must
    /// NOT hard-code the index→string table, it goes through here so the enum
    /// order and the accepted vocabulary can never drift apart.
    pub fn canonical_str(&self) -> &'static str {
        match self {
            RelationType::DerivesFrom => "derives_from",
            RelationType::Contradicts => "contradicts",
            RelationType::Exemplifies => "exemplifies",
            RelationType::Tension => "tension",
            RelationType::Subsumes => "subsumes",
            RelationType::Enables => "enables",
            RelationType::Supports => "supports",
            RelationType::Explains => "explains",
            RelationType::Extends => "extends",
            RelationType::Qualifies => "qualifies",
            RelationType::Contrasts => "contrasts",
            RelationType::Motivates => "motivates",
            RelationType::Necessitates => "necessitates",
            RelationType::Operationalizes => "operationalizes",
            RelationType::Reframes => "reframes",
            RelationType::Completes => "completes",
            RelationType::Independent => "independent",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetractionReason {
    UserExplicit,
    Contradiction,
    Cascade,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationSource {
    UserExplicit,
    UserImplicit,
    SystemEnrichment,
    SystemRestructure,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgmType {
    Expansion,
    Revision,
    Contraction,
}

// ---------------------------------------------------------------------------
// Core structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub turn_number: u32,
    pub text_excerpt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_start: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_end: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extractor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Concept {
    pub id: ConceptId,
    pub term: String,
    pub definition: String,
    pub confidence: f64,
    pub status: ConceptStatus,
    pub created_at: DateTime<Utc>,
    pub source_evidence: Vec<EvidenceRef>,
}

impl Concept {
    pub fn new(term: impl Into<String>, definition: impl Into<String>) -> Self {
        Self {
            id: ConceptId::new(),
            term: term.into(),
            definition: definition.into(),
            confidence: 1.0,
            status: ConceptStatus::Active,
            created_at: Utc::now(),
            source_evidence: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Relation {
    pub id: RelationId,
    /// The SUBJECT of the relation, read left-to-right in the relation type's own name.
    ///
    /// For `DerivesFrom` this is the **dependent**: `x DerivesFrom y` is stored
    /// `from_concept = x`, `to_concept = y`, so the arrow points from a belief to the thing
    /// it rests on. For `Supports` it is the **supporter**: `a Supports b` is `from = a`.
    /// The two therefore run in OPPOSITE directions and no reader may treat them alike.
    ///
    /// This orientation is normative, and it is stated here because its absence was the root
    /// cause of a real defect: with no convention pinned anywhere, `analysis::impact_radius`
    /// and `KnowledgeState::concepts_supporting` both read `DerivesFrom` backwards, two
    /// separate downstream consumers inverted their own authoring to compensate, and the
    /// blast-radius query answered "nothing depends on this" about a premise with live
    /// dependents. The normative statements are:
    ///
    /// - `formal/lean/Sagrada/Foundations/ComplianceTraceability.lean::derivesFromEdge` —
    ///   proved theorems (`RetractPropagates`) depend on `from = dependent`.
    /// - `provenance::ProvRelationType::WasDerivedFrom` — W3C PROV-DM
    ///   `wasDerivedFrom(generated, used)`, i.e. subject = the derived thing.
    ///
    /// Readers that must follow it: `analysis::impact_radius`,
    /// `KnowledgeState::concepts_supporting`, `operations::would_create_derives_from_cycle`.
    pub from_concept: ConceptId,
    /// The OBJECT of the relation. For `DerivesFrom`, the support that `from_concept` rests
    /// on; for `Supports`, the concept being supported. See `from_concept`.
    pub to_concept: ConceptId,
    pub relation_type: RelationType,
    pub evidence: Vec<EvidenceRef>,
    pub confidence: f64,
    /// Source document identifier for cross-document relations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_document: Option<String>,
    /// Classification confidence from the relation detector (0.0-1.0).
    /// Distinct from `confidence` which is the relation's epistemic confidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification_confidence: Option<f64>,
}

impl Relation {
    /// Create a basic relation (backward compatible, no cross-document metadata).
    pub fn new(
        from_concept: ConceptId,
        to_concept: ConceptId,
        relation_type: RelationType,
        confidence: f64,
    ) -> Self {
        Self {
            id: RelationId::new(),
            from_concept,
            to_concept,
            relation_type,
            evidence: Vec::new(),
            confidence,
            source_document: None,
            classification_confidence: None,
        }
    }

    /// Create a cross-document relation with full metadata.
    pub fn cross_document(
        from_concept: ConceptId,
        to_concept: ConceptId,
        relation_type: RelationType,
        confidence: f64,
        source_document: String,
        classification_confidence: f64,
    ) -> Self {
        Self {
            id: RelationId::new(),
            from_concept,
            to_concept,
            relation_type,
            evidence: Vec::new(),
            confidence,
            source_document: Some(source_document),
            classification_confidence: Some(classification_confidence),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructureNode {
    pub id: StructureNodeId,
    pub title: String,
    pub node_type: String,
    pub parent: Option<StructureNodeId>,
    pub position: u32,
    pub content_hash: Hash,
    pub concept_refs: Vec<ConceptId>,
}

// ---------------------------------------------------------------------------
// Knowledge State: K(t) = (C, R, S)
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeState {
    pub concepts: BTreeMap<ConceptId, Concept>,
    pub relations: BTreeMap<RelationId, Relation>,
    pub structure: BTreeMap<StructureNodeId, StructureNode>,
    #[serde(skip)]
    pub state_hash: Hash,
    /// Cached per-entry canonical fragments (`serialization::CanonFragments`), the price lever
    /// behind `state_hash()`. Crate-private on purpose: only `apply` / `finalize_hash` may attach
    /// one, and only to the state it describes. Never serialized, never compared.
    #[serde(skip)]
    pub(crate) canon: crate::serialization::CanonCell,
}

/// A clone copies the maps and the stored `state_hash`, NOT the fragment cache. Every clone in
/// this crate is made to be mutated (`transition`, `add_structure_node`, a test doctoring a
/// state), and a cache that outlives the maps it describes is exactly the one way the cache could
/// lie. The price is one full serialization the first time a clone is hashed — the price every
/// state paid on every hash before the cache existed.
impl Clone for KnowledgeState {
    fn clone(&self) -> Self {
        Self {
            concepts: self.concepts.clone(),
            relations: self.relations.clone(),
            structure: self.structure.clone(),
            state_hash: self.state_hash.clone(),
            canon: Default::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Evolution types (defined now, behavior in Phase 2+)
// ---------------------------------------------------------------------------

/// A typed evolution operation following AGM belief revision theory.
///
/// EventStoreDB stream design (Phase 3):
///   Stream: `project-{project_id}` — one stream per project
///   Event types: `EvolutionRecordCreated`, `StateSnapshotTaken`
///   Category projection: `$ce-project` for cross-project queries
///   Provenance stream: `provenance-{artifact_id}` for per-artifact chains
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EvolutionOperation {
    Assert {
        concept: Concept,
    },
    Revise {
        concept_id: ConceptId,
        new_definition: String,
        conflict_set: Vec<ConceptId>,
        evidence: Vec<EvidenceRef>,
    },
    Retract {
        concept_id: ConceptId,
        reason: RetractionReason,
    },
    Relate {
        relation: Relation,
    },
    Restructure {
        old_structure_hash: Hash,
        new_nodes: Vec<StructureNode>,
        justification: String,
    },
    Refine {
        concept_id: ConceptId,
        new_definition: String,
        evidence: Vec<EvidenceRef>,
    },
    Merge {
        concept_ids: Vec<ConceptId>,
        merged_term: String,
        merged_definition: String,
        evidence: Vec<EvidenceRef>,
    },
    Reinforce {
        concept_id: ConceptId,
        evidence: Vec<EvidenceRef>,
    },
    Split {
        concept_id: ConceptId,
        new_concepts: Vec<(String, String)>,
        evidence: Vec<EvidenceRef>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperationJustification {
    pub agm_type: AgmType,
    pub minimality_score: f64,
    pub content_shift_score: Option<f64>,
    pub structure_delta_score: Option<f64>,
    pub evidence_refs: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvolutionRecord {
    pub id: RecordId,
    pub operation: EvolutionOperation,
    pub timestamp: DateTime<Utc>,
    pub source: OperationSource,
    pub prior_state_hash: Hash,
    pub resulting_state_hash: Hash,
    pub chain_hash: Hash,
    pub justification: OperationJustification,
}

// ---------------------------------------------------------------------------
// Tests (T-0.1)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concept_constructs_without_panic() {
        let c = Concept::new("test_concept", "A test definition");
        assert_eq!(c.term, "test_concept");
        assert_eq!(c.definition, "A test definition");
        assert_eq!(c.confidence, 1.0);
        assert_eq!(c.status, ConceptStatus::Active);
    }

    #[test]
    fn id_newtypes_are_unique() {
        let a = ConceptId::new();
        let b = ConceptId::new();
        assert_ne!(a, b);
    }

    #[test]
    fn id_display_matches_uuid() {
        let uuid = Uuid::new_v4();
        let id = ConceptId::from_uuid(uuid);
        assert_eq!(id.to_string(), uuid.to_string());
    }

    #[test]
    fn hash_zero_is_all_zeroes() {
        let h = Hash::zero();
        assert!(h.as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn hash_hex_encoding() {
        let h = Hash([0xff; 32]);
        assert_eq!(h.to_hex(), "ff".repeat(32));
    }

    #[test]
    fn hash_from_hex_roundtrip() {
        let h = Hash([0xab; 32]);
        let hex = h.to_hex();
        let h2 = Hash::from_hex(&hex).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn hash_from_hex_zero() {
        let h = Hash::from_hex(&"00".repeat(32)).unwrap();
        assert_eq!(h, Hash::zero());
    }

    #[test]
    fn hash_from_hex_invalid_length() {
        assert!(Hash::from_hex("abcd").is_err());
        assert!(Hash::from_hex("").is_err());
        assert!(Hash::from_hex(&"ab".repeat(33)).is_err());
    }

    #[test]
    fn hash_from_hex_invalid_chars() {
        let mut bad = "00".repeat(31);
        bad.push_str("zz");
        assert!(Hash::from_hex(&bad).is_err());
    }

    #[test]
    fn concept_status_variants_exhaustive() {
        let statuses = vec![
            ConceptStatus::Active,
            ConceptStatus::Superseded,
            ConceptStatus::Coexisting,
        ];
        for s in statuses {
            match s {
                ConceptStatus::Active => {}
                ConceptStatus::Superseded => {}
                ConceptStatus::Coexisting => {}
            }
        }
    }

    #[test]
    fn relation_type_variants_exhaustive() {
        let types = vec![
            RelationType::DerivesFrom,
            RelationType::Contradicts,
            RelationType::Exemplifies,
            RelationType::Tension,
            RelationType::Subsumes,
            RelationType::Enables,
            RelationType::Supports,
            RelationType::Explains,
            RelationType::Extends,
            RelationType::Qualifies,
            RelationType::Contrasts,
            RelationType::Motivates,
            RelationType::Necessitates,
            RelationType::Operationalizes,
            RelationType::Reframes,
            RelationType::Completes,
            RelationType::Independent,
        ];
        assert_eq!(types.len(), 17);
        for t in &types {
            // Verify classification methods work
            let _ = t.is_constructive();
            let _ = t.is_tensional();
            let _ = t.is_neutral();
        }
        // Verify detector index roundtrip
        for i in 0..11 {
            assert!(RelationType::from_detector_index(i).is_some());
        }
        assert!(RelationType::from_detector_index(11).is_none());
    }

    #[test]
    fn detector_index_canonical_str_bridge() {
        // Every detector index maps to a non-empty canonical string, and distinct
        // indices map to distinct strings (no collisions in the bridge table).
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..11 {
            let rel = RelationType::from_detector_index(i).expect("index in range");
            let s = rel.canonical_str();
            assert!(!s.is_empty());
            assert!(seen.insert(s), "duplicate canonical_str for index {i}: {s}");
        }
        // Spot-check the contract Python depends on (the operator vocabulary).
        assert_eq!(RelationType::from_detector_index(0).unwrap().canonical_str(), "supports");
        assert_eq!(RelationType::from_detector_index(10).unwrap().canonical_str(), "independent");
        assert!(RelationType::from_detector_index(10).unwrap().is_neutral());
    }

    #[test]
    fn agm_type_variants_exhaustive() {
        let types = vec![AgmType::Expansion, AgmType::Revision, AgmType::Contraction];
        for t in types {
            match t {
                AgmType::Expansion => {}
                AgmType::Revision => {}
                AgmType::Contraction => {}
            }
        }
    }

    #[test]
    fn evolution_operation_variants() {
        let concept = Concept::new("test", "def");
        let cid = concept.id.clone();

        let ops = vec![
            EvolutionOperation::Assert {
                concept: concept.clone(),
            },
            EvolutionOperation::Revise {
                concept_id: cid.clone(),
                new_definition: "new def".into(),
                conflict_set: vec![],
                evidence: vec![],
            },
            EvolutionOperation::Retract {
                concept_id: cid.clone(),
                reason: RetractionReason::UserExplicit,
            },
            EvolutionOperation::Relate {
                relation: Relation {
                    id: RelationId::new(),
                    from_concept: cid.clone(),
                    to_concept: ConceptId::new(),
                    relation_type: RelationType::DerivesFrom,
                    evidence: vec![],
                    confidence: 1.0,
                source_document: None,
                classification_confidence: None,
                },
            },
            EvolutionOperation::Restructure {
                old_structure_hash: Hash::zero(),
                new_nodes: vec![],
                justification: "test".into(),
            },
            EvolutionOperation::Refine {
                concept_id: cid.clone(),
                new_definition: "refined def".into(),
                evidence: vec![],
            },
            EvolutionOperation::Merge {
                concept_ids: vec![cid.clone()],
                merged_term: "merged".into(),
                merged_definition: "merged def".into(),
                evidence: vec![],
            },
            EvolutionOperation::Reinforce {
                concept_id: cid.clone(),
                evidence: vec![],
            },
            EvolutionOperation::Split {
                concept_id: cid,
                new_concepts: vec![("a".into(), "def a".into()), ("b".into(), "def b".into())],
                evidence: vec![],
            },
        ];

        assert_eq!(ops.len(), 9);
    }

    #[test]
    fn concept_serialization_roundtrip() {
        let c = Concept::new("temporal_economics", "Study of time as economic unit");
        let json = serde_json::to_string(&c).unwrap();
        let c2: Concept = serde_json::from_str(&json).unwrap();
        assert_eq!(c.term, c2.term);
        assert_eq!(c.definition, c2.definition);
        assert_eq!(c.confidence, c2.confidence);
        assert_eq!(c.status, c2.status);
    }

    #[test]
    fn relation_serialization_roundtrip() {
        let r = Relation {
            id: RelationId::new(),
            from_concept: ConceptId::new(),
            to_concept: ConceptId::new(),
            relation_type: RelationType::Tension,
            evidence: vec![EvidenceRef {
                turn_number: 5,
                text_excerpt: "tension between concepts".into(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: None,
                extractor: None,
            }],
            confidence: 0.85,
                source_document: None,
                classification_confidence: None,
        };
        let json = serde_json::to_string(&r).unwrap();
        let r2: Relation = serde_json::from_str(&json).unwrap();
        assert_eq!(r, r2);
    }

    #[test]
    fn structure_node_serialization_roundtrip() {
        let n = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter 1".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![ConceptId::new()],
        };
        let json = serde_json::to_string(&n).unwrap();
        let n2: StructureNode = serde_json::from_str(&json).unwrap();
        assert_eq!(n, n2);
    }

    #[test]
    fn evidence_ref_construction() {
        let e = EvidenceRef {
            turn_number: 3,
            text_excerpt: "the user said something important".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        };
        assert_eq!(e.turn_number, 3);
        assert!(!e.text_excerpt.is_empty());
    }
}
