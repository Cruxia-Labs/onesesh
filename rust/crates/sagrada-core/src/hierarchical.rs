//! Hierarchical knowledge state for PbST (Provenance-bearing Sheaf Theory).
//!
//! Wraps the existing flat `KnowledgeState` into a multi-level structure where
//! each epistemic level (Token → Sentence → Argument → Document → Corpus) has
//! its own `KnowledgeState` and provenance chain.
//!
//! Design principle: **wrap, don't rewrite**. The flat API works unchanged via
//! `HierarchicalState::flat()` (single Document level). All 328+ existing tests
//! remain unaffected.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::EngineError;
use crate::operations::ApplyContext;
use crate::types::*;

// ---------------------------------------------------------------------------
// Epistemic levels
// ---------------------------------------------------------------------------

/// The five levels of the PbST hierarchy.
///
/// Ordered from finest granularity (Token) to coarsest (Corpus).
/// The `u8` repr enables compact storage in `.crux` format (Layer 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EpistemicLevel {
    Token = 0,
    Sentence = 1,
    Argument = 2,
    Document = 3,
    Corpus = 4,
}

impl EpistemicLevel {
    /// All levels in ascending order.
    pub const ALL: [EpistemicLevel; 5] = [
        EpistemicLevel::Token,
        EpistemicLevel::Sentence,
        EpistemicLevel::Argument,
        EpistemicLevel::Document,
        EpistemicLevel::Corpus,
    ];

    /// Convert from u8, returning None for invalid values.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(EpistemicLevel::Token),
            1 => Some(EpistemicLevel::Sentence),
            2 => Some(EpistemicLevel::Argument),
            3 => Some(EpistemicLevel::Document),
            4 => Some(EpistemicLevel::Corpus),
            _ => None,
        }
    }

    /// The level directly above this one, if any.
    pub fn parent(&self) -> Option<EpistemicLevel> {
        match self {
            EpistemicLevel::Token => Some(EpistemicLevel::Sentence),
            EpistemicLevel::Sentence => Some(EpistemicLevel::Argument),
            EpistemicLevel::Argument => Some(EpistemicLevel::Document),
            EpistemicLevel::Document => Some(EpistemicLevel::Corpus),
            EpistemicLevel::Corpus => None,
        }
    }

    /// The level directly below this one, if any.
    pub fn child(&self) -> Option<EpistemicLevel> {
        match self {
            EpistemicLevel::Token => None,
            EpistemicLevel::Sentence => Some(EpistemicLevel::Token),
            EpistemicLevel::Argument => Some(EpistemicLevel::Sentence),
            EpistemicLevel::Document => Some(EpistemicLevel::Argument),
            EpistemicLevel::Corpus => Some(EpistemicLevel::Document),
        }
    }
}

impl fmt::Display for EpistemicLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EpistemicLevel::Token => write!(f, "Token"),
            EpistemicLevel::Sentence => write!(f, "Sentence"),
            EpistemicLevel::Argument => write!(f, "Argument"),
            EpistemicLevel::Document => write!(f, "Document"),
            EpistemicLevel::Corpus => write!(f, "Corpus"),
        }
    }
}

// ---------------------------------------------------------------------------
// Per-level state
// ---------------------------------------------------------------------------

/// State at a single epistemic level: knowledge + provenance chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LevelState {
    pub state: KnowledgeState,
    pub records: Vec<EvolutionRecord>,
    pub entrenchment_scores: BTreeMap<ConceptId, f64>,
}

impl LevelState {
    pub fn new() -> Self {
        Self {
            state: KnowledgeState::new(),
            records: Vec::new(),
            entrenchment_scores: BTreeMap::new(),
        }
    }

    /// Get entrenchment score for a concept (defaults to 1.0).
    pub fn entrenchment(&self, concept_id: &ConceptId) -> f64 {
        self.entrenchment_scores
            .get(concept_id)
            .copied()
            .unwrap_or(1.0)
    }

    /// Set entrenchment score for a concept.
    pub fn set_entrenchment(&mut self, concept_id: ConceptId, score: f64) {
        self.entrenchment_scores.insert(concept_id, score.clamp(0.0, 1.0));
    }
}

impl Default for LevelState {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Hierarchical state
// ---------------------------------------------------------------------------

/// Multi-level knowledge state implementing the PbST hierarchy.
///
/// Each epistemic level has its own `KnowledgeState` and evolution record chain.
/// Operations are dispatched to a specific level, and restriction maps (Layer 2)
/// will propagate coherence constraints between levels.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HierarchicalState {
    levels: BTreeMap<EpistemicLevel, LevelState>,
}

impl HierarchicalState {
    /// Create an empty hierarchical state with all five levels initialized.
    pub fn new() -> Self {
        let mut levels = BTreeMap::new();
        for level in EpistemicLevel::ALL {
            levels.insert(level, LevelState::new());
        }
        Self { levels }
    }

    /// Create a flat (single Document-level) hierarchical state.
    ///
    /// This is the backward-compatible mode — equivalent to the original
    /// flat `KnowledgeState` behavior. Existing code can wrap an existing
    /// state with `HierarchicalState::from_flat(state, records)`.
    pub fn flat() -> Self {
        let mut levels = BTreeMap::new();
        levels.insert(EpistemicLevel::Document, LevelState::new());
        Self { levels }
    }

    /// Create a hierarchical state from an existing flat KnowledgeState.
    ///
    /// Places all existing knowledge at the Document level.
    pub fn from_flat(state: KnowledgeState, records: Vec<EvolutionRecord>) -> Self {
        let mut levels = BTreeMap::new();
        levels.insert(
            EpistemicLevel::Document,
            LevelState {
                state,
                records,
                entrenchment_scores: BTreeMap::new(),
            },
        );
        Self { levels }
    }

    // -----------------------------------------------------------------------
    // Level access
    // -----------------------------------------------------------------------

    /// Get the state at a specific level.
    pub fn level(&self, level: EpistemicLevel) -> Option<&LevelState> {
        self.levels.get(&level)
    }

    /// Get mutable access to a specific level.
    pub fn level_mut(&mut self, level: EpistemicLevel) -> Option<&mut LevelState> {
        self.levels.get_mut(&level)
    }

    /// Ensure a level exists, creating it if necessary.
    pub fn ensure_level(&mut self, level: EpistemicLevel) -> &mut LevelState {
        self.levels.entry(level).or_default()
    }

    /// All active levels.
    pub fn active_levels(&self) -> Vec<EpistemicLevel> {
        self.levels.keys().copied().collect()
    }

    /// Check if a level has any knowledge.
    pub fn level_is_empty(&self, level: EpistemicLevel) -> bool {
        self.levels
            .get(&level)
            .is_none_or(|ls| ls.state.is_empty())
    }

    // -----------------------------------------------------------------------
    // Operations (level-dispatched)
    // -----------------------------------------------------------------------

    /// Apply an operation at a specific epistemic level.
    ///
    /// Returns the resulting LevelState and EvolutionRecord.
    /// The operation is applied to the KnowledgeState at that level only.
    /// Cross-level propagation (restriction maps) is Layer 2 work.
    pub fn apply_at(
        &mut self,
        level: EpistemicLevel,
        operation: &EvolutionOperation,
        context: &ApplyContext,
    ) -> Result<EvolutionRecord, EngineError> {
        let level_state = self.ensure_level(level);
        let (new_state, record) = level_state.state.apply(operation, context)?;
        level_state.state = new_state;
        level_state.records.push(record.clone());
        Ok(record)
    }

    /// Apply an operation at the Document level (backward-compatible default).
    pub fn apply(
        &mut self,
        operation: &EvolutionOperation,
        context: &ApplyContext,
    ) -> Result<EvolutionRecord, EngineError> {
        self.apply_at(EpistemicLevel::Document, operation, context)
    }

    // -----------------------------------------------------------------------
    // Aggregate queries
    // -----------------------------------------------------------------------

    /// Total concept count across all levels.
    pub fn total_concept_count(&self) -> usize {
        self.levels.values().map(|ls| ls.state.concept_count()).sum()
    }

    /// Total relation count across all levels.
    pub fn total_relation_count(&self) -> usize {
        self.levels
            .values()
            .map(|ls| ls.state.relation_count())
            .sum()
    }

    /// Total evolution record count across all levels.
    pub fn total_record_count(&self) -> usize {
        self.levels.values().map(|ls| ls.records.len()).sum()
    }

    /// Whether the entire hierarchical state is empty.
    pub fn is_empty(&self) -> bool {
        self.levels.values().all(|ls| ls.state.is_empty())
    }

    /// Get the flat Document-level KnowledgeState (for backward compat).
    pub fn document_state(&self) -> Option<&KnowledgeState> {
        self.levels
            .get(&EpistemicLevel::Document)
            .map(|ls| &ls.state)
    }

    /// Get all evolution records across all levels, sorted by timestamp.
    pub fn all_records(&self) -> Vec<&EvolutionRecord> {
        let mut records: Vec<&EvolutionRecord> = self
            .levels
            .values()
            .flat_map(|ls| ls.records.iter())
            .collect();
        records.sort_by_key(|r| r.timestamp);
        records
    }

    /// Per-level concept counts.
    pub fn concept_counts(&self) -> BTreeMap<EpistemicLevel, usize> {
        self.levels
            .iter()
            .map(|(&level, ls)| (level, ls.state.concept_count()))
            .collect()
    }

    /// Per-level relation counts.
    pub fn relation_counts(&self) -> BTreeMap<EpistemicLevel, usize> {
        self.levels
            .iter()
            .map(|(&level, ls)| (level, ls.state.relation_count()))
            .collect()
    }
}

impl Default for HierarchicalState {
    fn default() -> Self {
        Self::new()
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::ApplyContext;
    use crate::types::{Concept, Relation, RelationId, RelationType};

    // -----------------------------------------------------------------------
    // EpistemicLevel tests
    // -----------------------------------------------------------------------

    #[test]
    fn level_ordering() {
        assert!(EpistemicLevel::Token < EpistemicLevel::Sentence);
        assert!(EpistemicLevel::Sentence < EpistemicLevel::Argument);
        assert!(EpistemicLevel::Argument < EpistemicLevel::Document);
        assert!(EpistemicLevel::Document < EpistemicLevel::Corpus);
    }

    #[test]
    fn level_parent_child_roundtrip() {
        for level in EpistemicLevel::ALL {
            if let Some(parent) = level.parent() {
                assert_eq!(parent.child(), Some(level));
            }
            if let Some(child) = level.child() {
                assert_eq!(child.parent(), Some(level));
            }
        }
    }

    #[test]
    fn level_endpoints() {
        assert_eq!(EpistemicLevel::Token.child(), None);
        assert_eq!(EpistemicLevel::Corpus.parent(), None);
    }

    #[test]
    fn level_from_u8_roundtrip() {
        for level in EpistemicLevel::ALL {
            let v = level as u8;
            assert_eq!(EpistemicLevel::from_u8(v), Some(level));
        }
        assert_eq!(EpistemicLevel::from_u8(5), None);
        assert_eq!(EpistemicLevel::from_u8(255), None);
    }

    #[test]
    fn level_display() {
        assert_eq!(EpistemicLevel::Token.to_string(), "Token");
        assert_eq!(EpistemicLevel::Corpus.to_string(), "Corpus");
    }

    #[test]
    fn level_serialization_roundtrip() {
        for level in EpistemicLevel::ALL {
            let json = serde_json::to_string(&level).unwrap();
            let deserialized: EpistemicLevel = serde_json::from_str(&json).unwrap();
            assert_eq!(level, deserialized);
        }
    }

    // -----------------------------------------------------------------------
    // LevelState tests
    // -----------------------------------------------------------------------

    #[test]
    fn level_state_default_entrenchment() {
        let ls = LevelState::new();
        let cid = ConceptId::new();
        assert_eq!(ls.entrenchment(&cid), 1.0);
    }

    #[test]
    fn level_state_set_entrenchment() {
        let mut ls = LevelState::new();
        let cid = ConceptId::new();
        ls.set_entrenchment(cid.clone(), 0.7);
        assert_eq!(ls.entrenchment(&cid), 0.7);
    }

    #[test]
    fn level_state_entrenchment_clamped() {
        let mut ls = LevelState::new();
        let cid = ConceptId::new();
        ls.set_entrenchment(cid.clone(), 1.5);
        assert_eq!(ls.entrenchment(&cid), 1.0);
        ls.set_entrenchment(cid.clone(), -0.3);
        assert_eq!(ls.entrenchment(&cid), 0.0);
    }

    // -----------------------------------------------------------------------
    // HierarchicalState construction
    // -----------------------------------------------------------------------

    #[test]
    fn new_has_all_five_levels() {
        let hs = HierarchicalState::new();
        assert_eq!(hs.active_levels().len(), 5);
        for level in EpistemicLevel::ALL {
            assert!(hs.level(level).is_some());
            assert!(hs.level_is_empty(level));
        }
    }

    #[test]
    fn flat_has_document_only() {
        let hs = HierarchicalState::flat();
        assert_eq!(hs.active_levels(), vec![EpistemicLevel::Document]);
        assert!(hs.level(EpistemicLevel::Token).is_none());
        assert!(hs.level(EpistemicLevel::Document).is_some());
    }

    #[test]
    fn from_flat_preserves_state() {
        let mut state = KnowledgeState::new();
        let c = Concept::new("test", "test def");
        state.concepts.insert(c.id.clone(), c);

        let hs = HierarchicalState::from_flat(state.clone(), vec![]);
        let doc_state = hs.document_state().unwrap();
        assert_eq!(doc_state.concept_count(), 1);
    }

    #[test]
    fn empty_hierarchical_state() {
        let hs = HierarchicalState::new();
        assert!(hs.is_empty());
        assert_eq!(hs.total_concept_count(), 0);
        assert_eq!(hs.total_relation_count(), 0);
        assert_eq!(hs.total_record_count(), 0);
    }

    // -----------------------------------------------------------------------
    // Level-dispatched operations
    // -----------------------------------------------------------------------

    #[test]
    fn apply_at_sentence_level() {
        let mut hs = HierarchicalState::new();
        let concept = Concept::new("gravity", "Force of attraction between masses");
        let op = EvolutionOperation::Assert {
            concept: concept.clone(),
        };
        let ctx = ApplyContext::default_user();

        let record = hs.apply_at(EpistemicLevel::Sentence, &op, &ctx).unwrap();

        // Concept exists at sentence level
        assert_eq!(
            hs.level(EpistemicLevel::Sentence)
                .unwrap()
                .state
                .concept_count(),
            1
        );
        // Other levels remain empty
        assert!(hs.level_is_empty(EpistemicLevel::Token));
        assert!(hs.level_is_empty(EpistemicLevel::Argument));
        assert!(hs.level_is_empty(EpistemicLevel::Document));

        // Record is stored at sentence level
        assert_eq!(
            hs.level(EpistemicLevel::Sentence).unwrap().records.len(),
            1
        );
        assert_eq!(record.id, hs.level(EpistemicLevel::Sentence).unwrap().records[0].id);
    }

    #[test]
    fn apply_default_goes_to_document() {
        let mut hs = HierarchicalState::new();
        let concept = Concept::new("entropy", "Measure of disorder");
        let op = EvolutionOperation::Assert { concept };
        let ctx = ApplyContext::default_user();

        hs.apply(&op, &ctx).unwrap();

        assert_eq!(
            hs.level(EpistemicLevel::Document)
                .unwrap()
                .state
                .concept_count(),
            1
        );
        assert!(hs.level_is_empty(EpistemicLevel::Sentence));
    }

    #[test]
    fn multi_level_operations() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        // Assert at sentence level
        let c1 = Concept::new("photon", "Quantum of light");
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Assert { concept: c1.clone() },
            &ctx,
        )
        .unwrap();

        // Assert at argument level
        let c2 = Concept::new("wave-particle duality", "Light behaves as both wave and particle");
        hs.apply_at(
            EpistemicLevel::Argument,
            &EvolutionOperation::Assert { concept: c2.clone() },
            &ctx,
        )
        .unwrap();

        // Assert at document level
        let c3 = Concept::new("quantum mechanics", "Framework for subatomic physics");
        hs.apply_at(
            EpistemicLevel::Document,
            &EvolutionOperation::Assert { concept: c3.clone() },
            &ctx,
        )
        .unwrap();

        assert_eq!(hs.total_concept_count(), 3);
        assert_eq!(
            hs.level(EpistemicLevel::Sentence)
                .unwrap()
                .state
                .concept_count(),
            1
        );
        assert_eq!(
            hs.level(EpistemicLevel::Argument)
                .unwrap()
                .state
                .concept_count(),
            1
        );
        assert_eq!(
            hs.level(EpistemicLevel::Document)
                .unwrap()
                .state
                .concept_count(),
            1
        );
    }

    #[test]
    fn ensure_level_creates_missing() {
        let mut hs = HierarchicalState::flat(); // Only Document
        assert!(hs.level(EpistemicLevel::Token).is_none());

        let _ls = hs.ensure_level(EpistemicLevel::Token);
        assert!(hs.level(EpistemicLevel::Token).is_some());
        assert!(hs.level_is_empty(EpistemicLevel::Token));
    }

    #[test]
    fn apply_at_creates_missing_level() {
        let mut hs = HierarchicalState::flat();
        let concept = Concept::new("token_test", "A token-level concept");
        let op = EvolutionOperation::Assert { concept };
        let ctx = ApplyContext::default_user();

        // apply_at ensures the level exists
        hs.apply_at(EpistemicLevel::Token, &op, &ctx).unwrap();
        assert_eq!(
            hs.level(EpistemicLevel::Token)
                .unwrap()
                .state
                .concept_count(),
            1
        );
    }

    // -----------------------------------------------------------------------
    // Aggregate queries
    // -----------------------------------------------------------------------

    #[test]
    fn all_records_sorted_by_timestamp() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        // Add records at different levels
        for (i, level) in [
            EpistemicLevel::Corpus,
            EpistemicLevel::Token,
            EpistemicLevel::Argument,
        ]
        .iter()
        .enumerate()
        {
            let c = Concept::new(format!("concept_{i}"), format!("def_{i}"));
            hs.apply_at(*level, &EvolutionOperation::Assert { concept: c }, &ctx)
                .unwrap();
        }

        let records = hs.all_records();
        assert_eq!(records.len(), 3);
        // Sorted by timestamp (monotonically increasing)
        for window in records.windows(2) {
            assert!(window[0].timestamp <= window[1].timestamp);
        }
    }

    #[test]
    fn concept_counts_per_level() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        // 2 concepts at sentence, 1 at document
        for i in 0..2 {
            let c = Concept::new(format!("sent_{i}"), format!("def_{i}"));
            hs.apply_at(
                EpistemicLevel::Sentence,
                &EvolutionOperation::Assert { concept: c },
                &ctx,
            )
            .unwrap();
        }
        let c = Concept::new("doc_0", "def_0");
        hs.apply_at(
            EpistemicLevel::Document,
            &EvolutionOperation::Assert { concept: c },
            &ctx,
        )
        .unwrap();

        let counts = hs.concept_counts();
        assert_eq!(counts[&EpistemicLevel::Sentence], 2);
        assert_eq!(counts[&EpistemicLevel::Document], 1);
        assert_eq!(counts[&EpistemicLevel::Token], 0);
    }

    // -----------------------------------------------------------------------
    // Entrenchment in hierarchical context
    // -----------------------------------------------------------------------

    #[test]
    fn entrenchment_per_level() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        let c = Concept::new("gravity", "Force of attraction");
        let cid = c.id.clone();
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Assert { concept: c },
            &ctx,
        )
        .unwrap();

        // Set entrenchment at sentence level
        hs.level_mut(EpistemicLevel::Sentence)
            .unwrap()
            .set_entrenchment(cid.clone(), 0.9);

        assert_eq!(
            hs.level(EpistemicLevel::Sentence)
                .unwrap()
                .entrenchment(&cid),
            0.9
        );
        // Same concept ID at document level has default entrenchment
        assert_eq!(
            hs.level(EpistemicLevel::Document)
                .unwrap()
                .entrenchment(&cid),
            1.0
        );
    }

    // -----------------------------------------------------------------------
    // Serialization
    // -----------------------------------------------------------------------

    #[test]
    fn hierarchical_state_serialization_roundtrip() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        let c = Concept::new("test", "test def");
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Assert { concept: c },
            &ctx,
        )
        .unwrap();

        let json = serde_json::to_string(&hs).unwrap();
        let hs2: HierarchicalState = serde_json::from_str(&json).unwrap();
        assert_eq!(hs2.total_concept_count(), 1);
        assert_eq!(
            hs2.level(EpistemicLevel::Sentence)
                .unwrap()
                .state
                .concept_count(),
            1
        );
    }

    // -----------------------------------------------------------------------
    // Backward compatibility
    // -----------------------------------------------------------------------

    #[test]
    fn flat_mode_matches_original_behavior() {
        // Flat mode: single Document level, same as original KnowledgeState
        let mut hs = HierarchicalState::flat();
        let ctx = ApplyContext::default_user();

        let c1 = Concept::new("concept_a", "Definition A");
        let c2 = Concept::new("concept_b", "Definition B");
        let c1_id = c1.id.clone();
        let c2_id = c2.id.clone();

        hs.apply(&EvolutionOperation::Assert { concept: c1 }, &ctx)
            .unwrap();
        hs.apply(&EvolutionOperation::Assert { concept: c2 }, &ctx)
            .unwrap();

        // Relate them
        let rel = Relation {
            id: RelationId::new(),
            from_concept: c1_id,
            to_concept: c2_id,
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        hs.apply(&EvolutionOperation::Relate { relation: rel }, &ctx)
            .unwrap();

        assert_eq!(hs.total_concept_count(), 2);
        assert_eq!(hs.total_relation_count(), 1);
        assert_eq!(hs.total_record_count(), 3);

        let doc = hs.document_state().unwrap();
        assert_eq!(doc.concept_count(), 2);
        assert_eq!(doc.relation_count(), 1);
    }
}
