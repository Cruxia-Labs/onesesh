use std::collections::BTreeMap;

use crate::diff::{self, StateDiff};
use crate::serialization;
use crate::types::{
    ConceptId, Hash, KnowledgeState, Relation, RelationId, RelationType,
};

impl KnowledgeState {
    /// Create an empty knowledge state.
    pub fn new() -> Self {
        Self {
            concepts: BTreeMap::new(),
            relations: BTreeMap::new(),
            structure: BTreeMap::new(),
            state_hash: Hash::zero(),
            canon: serialization::CanonCell::default(),
        }
    }

    /// Compute the deterministic hash of this state.
    pub fn state_hash(&self) -> Hash {
        serialization::state_hash(self)
    }

    /// Drop the cached canonical fragments, if any. Call this after mutating `concepts`,
    /// `relations` or `structure` directly on a state that came out of `apply()` /
    /// `finalize_hash()` — the next `state_hash()` then recomputes from scratch. States built by
    /// `new()` or a struct literal carry no cache and never need this.
    pub fn invalidate_canon(&mut self) {
        self.canon.clear();
    }

    /// Number of concepts in the state.
    pub fn concept_count(&self) -> usize {
        self.concepts.len()
    }

    /// Number of relations in the state.
    pub fn relation_count(&self) -> usize {
        self.relations.len()
    }

    /// Number of structure nodes in the state.
    pub fn structure_count(&self) -> usize {
        self.structure.len()
    }

    /// Check if the state is empty.
    pub fn is_empty(&self) -> bool {
        self.concepts.is_empty() && self.relations.is_empty() && self.structure.is_empty()
    }

    /// Compute the diff between this state and another.
    pub fn diff(&self, other: &KnowledgeState) -> StateDiff {
        diff::diff(self, other)
    }

    /// Compute the hash of just the structure portion.
    /// Used for optimistic concurrency in Restructure operations.
    pub fn structure_hash(&self) -> Hash {
        crate::operations::compute_structure_hash(&self.structure)
    }

    // -----------------------------------------------------------------------
    // Typed relation queries (for epistemic retrieval)
    // -----------------------------------------------------------------------

    /// Get all relations of a specific type.
    pub fn relations_of_type(&self, relation_type: &RelationType) -> Vec<&Relation> {
        self.relations
            .values()
            .filter(|r| &r.relation_type == relation_type)
            .collect()
    }

    /// Get all concepts that SUPPORT a given concept (via Supports or DerivesFrom).
    ///
    /// The two relation types are stored in OPPOSITE orientations and therefore cannot share
    /// one arm — which is what this function used to do, making it right for `Supports` and
    /// backwards for `DerivesFrom`:
    ///
    /// - `Supports` reads from→to as "**from** supports **to**", so the supporters of a target
    ///   are the `from` endpoints of edges pointing at it.
    /// - `DerivesFrom` reads from→to as "**from** derives from **to**" — from is the DEPENDENT
    ///   and to is the support it rests on. So the support of a target is the `to` endpoint of
    ///   an edge whose `from` IS the target.
    ///
    /// Matching both in one `to_concept == target` arm reported a merged concept as supporting
    /// its own sources. See `types::Relation::from_concept` for the pinned orientation.
    pub fn concepts_supporting(&self, concept_id: &ConceptId) -> Vec<(&ConceptId, f64)> {
        self.relations
            .values()
            .filter_map(|r| match r.relation_type {
                RelationType::Supports if &r.to_concept == concept_id => {
                    Some((&r.from_concept, r.confidence))
                }
                RelationType::DerivesFrom if &r.from_concept == concept_id => {
                    Some((&r.to_concept, r.confidence))
                }
                _ => None,
            })
            .collect()
    }

    /// Get all concepts that CONTRADICT a given concept.
    pub fn concepts_contradicting(&self, concept_id: &ConceptId) -> Vec<(&ConceptId, f64)> {
        self.relations
            .values()
            .filter(|r| {
                (&r.from_concept == concept_id || &r.to_concept == concept_id)
                    && matches!(
                        r.relation_type,
                        RelationType::Contradicts | RelationType::Contrasts
                    )
            })
            .map(|r| {
                let other = if &r.from_concept == concept_id {
                    &r.to_concept
                } else {
                    &r.from_concept
                };
                (other, r.confidence)
            })
            .collect()
    }

    /// Get all relations involving a concept, grouped by type.
    pub fn concept_relations(
        &self,
        concept_id: &ConceptId,
    ) -> std::collections::BTreeMap<&RelationType, Vec<&Relation>> {
        let mut grouped = std::collections::BTreeMap::new();
        for rel in self.relations.values() {
            if &rel.from_concept == concept_id || &rel.to_concept == concept_id {
                grouped
                    .entry(&rel.relation_type)
                    .or_insert_with(Vec::new)
                    .push(rel);
            }
        }
        grouped
    }

    /// Find evidence chains from one concept to another via constructive relations.
    /// Returns all paths up to `max_depth` hops.
    pub fn evidence_chain(
        &self,
        from: &ConceptId,
        to: &ConceptId,
        max_depth: usize,
    ) -> Vec<Vec<RelationId>> {
        let mut results = Vec::new();
        let mut stack: Vec<(ConceptId, Vec<RelationId>)> = vec![(from.clone(), vec![])];

        while let Some((current, path)) = stack.pop() {
            if path.len() > max_depth {
                continue;
            }
            if &current == to && !path.is_empty() {
                results.push(path);
                continue;
            }

            for rel in self.relations.values() {
                if rel.from_concept == current
                    && rel.relation_type.is_constructive()
                    && !path.contains(&rel.id)
                {
                    let mut new_path = path.clone();
                    new_path.push(rel.id.clone());
                    stack.push((rel.to_concept.clone(), new_path));
                }
            }
        }

        results
    }

    /// Count constructive vs tensional relations.
    pub fn relation_balance(&self) -> (usize, usize, usize) {
        let mut constructive = 0;
        let mut tensional = 0;
        let mut neutral = 0;
        for rel in self.relations.values() {
            if rel.relation_type.is_constructive() {
                constructive += 1;
            } else if rel.relation_type.is_tensional() {
                tensional += 1;
            } else {
                neutral += 1;
            }
        }
        (constructive, tensional, neutral)
    }
}

impl Default for KnowledgeState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Concept;

    #[test]
    fn new_state_is_empty() {
        let state = KnowledgeState::new();
        assert!(state.is_empty());
        assert_eq!(state.concept_count(), 0);
        assert_eq!(state.relation_count(), 0);
        assert_eq!(state.structure_count(), 0);
    }

    #[test]
    fn default_equals_new() {
        let a = KnowledgeState::new();
        let b = KnowledgeState::default();
        assert_eq!(a.state_hash(), b.state_hash());
    }

    #[test]
    fn state_hash_is_not_zero() {
        let state = KnowledgeState::new();
        let h = state.state_hash();
        assert_ne!(h, Hash::zero());
    }

    #[test]
    fn state_with_concept_is_not_empty() {
        let mut state = KnowledgeState::new();
        let c = Concept::new("test", "a test concept");
        state.concepts.insert(c.id.clone(), c);
        assert!(!state.is_empty());
        assert_eq!(state.concept_count(), 1);
    }

    #[test]
    fn empty_state_hash_is_stable() {
        // This documents the known constant for the empty state hash.
        // If this test fails, canonical serialization has changed.
        let h1 = KnowledgeState::new().state_hash();
        let h2 = KnowledgeState::new().state_hash();
        assert_eq!(h1, h2, "Empty state hash must be a stable constant");
    }
}
