use crate::types::{
    ConceptId, ConceptStatus, KnowledgeState, RelationId, StructureNodeId,
};

// ---------------------------------------------------------------------------
// Diff types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct StateDiff {
    pub concepts_added: Vec<ConceptId>,
    pub concepts_removed: Vec<ConceptId>,
    pub concepts_modified: Vec<(ConceptId, Vec<ConceptChange>)>,
    pub relations_added: Vec<RelationId>,
    pub relations_removed: Vec<RelationId>,
    pub structure_added: Vec<StructureNodeId>,
    pub structure_removed: Vec<StructureNodeId>,
    pub structure_modified: Vec<(StructureNodeId, Vec<StructureChange>)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConceptChange {
    DefinitionChanged { old: String, new: String },
    ConfidenceChanged { old: f64, new: f64 },
    StatusChanged { old: ConceptStatus, new: ConceptStatus },
}

#[derive(Debug, Clone, PartialEq)]
pub enum StructureChange {
    TitleChanged { old: String, new: String },
    ParentChanged { old: Option<StructureNodeId>, new: Option<StructureNodeId> },
    PositionChanged { old: u32, new: u32 },
    ConceptRefsChanged { added: Vec<ConceptId>, removed: Vec<ConceptId> },
}

impl StateDiff {
    pub fn is_empty(&self) -> bool {
        self.concepts_added.is_empty()
            && self.concepts_removed.is_empty()
            && self.concepts_modified.is_empty()
            && self.relations_added.is_empty()
            && self.relations_removed.is_empty()
            && self.structure_added.is_empty()
            && self.structure_removed.is_empty()
            && self.structure_modified.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Diff computation
// ---------------------------------------------------------------------------

pub fn diff(from: &KnowledgeState, to: &KnowledgeState) -> StateDiff {
    let mut result = StateDiff {
        concepts_added: Vec::new(),
        concepts_removed: Vec::new(),
        concepts_modified: Vec::new(),
        relations_added: Vec::new(),
        relations_removed: Vec::new(),
        structure_added: Vec::new(),
        structure_removed: Vec::new(),
        structure_modified: Vec::new(),
    };

    // --- Concepts ---
    for (id, to_concept) in &to.concepts {
        match from.concepts.get(id) {
            None => result.concepts_added.push(id.clone()),
            Some(from_concept) => {
                let mut changes = Vec::new();
                if from_concept.definition != to_concept.definition {
                    changes.push(ConceptChange::DefinitionChanged {
                        old: from_concept.definition.clone(),
                        new: to_concept.definition.clone(),
                    });
                }
                if (from_concept.confidence - to_concept.confidence).abs() > f64::EPSILON {
                    changes.push(ConceptChange::ConfidenceChanged {
                        old: from_concept.confidence,
                        new: to_concept.confidence,
                    });
                }
                if from_concept.status != to_concept.status {
                    changes.push(ConceptChange::StatusChanged {
                        old: from_concept.status.clone(),
                        new: to_concept.status.clone(),
                    });
                }
                if !changes.is_empty() {
                    result.concepts_modified.push((id.clone(), changes));
                }
            }
        }
    }
    for id in from.concepts.keys() {
        if !to.concepts.contains_key(id) {
            result.concepts_removed.push(id.clone());
        }
    }

    // --- Relations ---
    for id in to.relations.keys() {
        if !from.relations.contains_key(id) {
            result.relations_added.push(id.clone());
        }
    }
    for id in from.relations.keys() {
        if !to.relations.contains_key(id) {
            result.relations_removed.push(id.clone());
        }
    }

    // --- Structure ---
    for (id, to_node) in &to.structure {
        match from.structure.get(id) {
            None => result.structure_added.push(id.clone()),
            Some(from_node) => {
                let mut changes = Vec::new();
                if from_node.title != to_node.title {
                    changes.push(StructureChange::TitleChanged {
                        old: from_node.title.clone(),
                        new: to_node.title.clone(),
                    });
                }
                if from_node.parent != to_node.parent {
                    changes.push(StructureChange::ParentChanged {
                        old: from_node.parent.clone(),
                        new: to_node.parent.clone(),
                    });
                }
                if from_node.position != to_node.position {
                    changes.push(StructureChange::PositionChanged {
                        old: from_node.position,
                        new: to_node.position,
                    });
                }
                if from_node.concept_refs != to_node.concept_refs {
                    let added: Vec<_> = to_node
                        .concept_refs
                        .iter()
                        .filter(|c| !from_node.concept_refs.contains(c))
                        .cloned()
                        .collect();
                    let removed: Vec<_> = from_node
                        .concept_refs
                        .iter()
                        .filter(|c| !to_node.concept_refs.contains(c))
                        .cloned()
                        .collect();
                    if !added.is_empty() || !removed.is_empty() {
                        changes.push(StructureChange::ConceptRefsChanged { added, removed });
                    }
                }
                if !changes.is_empty() {
                    result.structure_modified.push((id.clone(), changes));
                }
            }
        }
    }
    for id in from.structure.keys() {
        if !to.structure.contains_key(id) {
            result.structure_removed.push(id.clone());
        }
    }

    result
}

// ---------------------------------------------------------------------------
// Tests (T-1.5)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;

    fn empty_state() -> KnowledgeState {
        KnowledgeState::new()
    }

    #[test]
    fn diff_identical_states_is_empty() {
        let state = empty_state();
        let d = diff(&state, &state);
        assert!(d.is_empty(), "diff(K, K) must be empty");
    }

    #[test]
    fn diff_identical_nonempty_states_is_empty() {
        let mut state = empty_state();
        let c = Concept::new("test", "a concept");
        state.concepts.insert(c.id.clone(), c);
        let d = diff(&state, &state);
        assert!(d.is_empty());
    }

    #[test]
    fn diff_shows_concept_added() {
        let before = empty_state();
        let mut after = empty_state();
        let c = Concept::new("protagonist", "main character");
        let cid = c.id.clone();
        after.concepts.insert(c.id.clone(), c);

        let d = diff(&before, &after);
        assert_eq!(d.concepts_added.len(), 1);
        assert_eq!(d.concepts_added[0], cid);
        assert!(d.concepts_removed.is_empty());
    }

    #[test]
    fn diff_shows_concept_removed() {
        let mut before = empty_state();
        let c = Concept::new("protagonist", "main character");
        let cid = c.id.clone();
        before.concepts.insert(c.id.clone(), c);
        let after = empty_state();

        let d = diff(&before, &after);
        assert_eq!(d.concepts_removed.len(), 1);
        assert_eq!(d.concepts_removed[0], cid);
        assert!(d.concepts_added.is_empty());
    }

    #[test]
    fn diff_shows_concept_modified() {
        let mut before = empty_state();
        let c = Concept::new("protagonist", "main character");
        let cid = c.id.clone();
        before.concepts.insert(c.id.clone(), c);

        let mut after = before.clone();
        after.concepts.get_mut(&cid).unwrap().definition = "the hero of the story".into();

        let d = diff(&before, &after);
        assert!(d.concepts_added.is_empty());
        assert!(d.concepts_removed.is_empty());
        assert_eq!(d.concepts_modified.len(), 1);
        assert_eq!(d.concepts_modified[0].0, cid);
        assert!(matches!(
            &d.concepts_modified[0].1[0],
            ConceptChange::DefinitionChanged { old, new }
                if old == "main character" && new == "the hero of the story"
        ));
    }

    #[test]
    fn diff_shows_relation_added_and_removed() {
        let mut before = empty_state();
        let r1 = Relation {
            id: RelationId::new(),
            from_concept: ConceptId::new(),
            to_concept: ConceptId::new(),
            relation_type: RelationType::Tension,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let r1_id = r1.id.clone();
        before.relations.insert(r1.id.clone(), r1);

        let mut after = empty_state();
        let r2 = Relation {
            id: RelationId::new(),
            from_concept: ConceptId::new(),
            to_concept: ConceptId::new(),
            relation_type: RelationType::Enables,
            evidence: vec![],
            confidence: 0.9,
                source_document: None,
                classification_confidence: None,
        };
        let r2_id = r2.id.clone();
        after.relations.insert(r2.id.clone(), r2);

        let d = diff(&before, &after);
        assert_eq!(d.relations_removed, vec![r1_id]);
        assert_eq!(d.relations_added, vec![r2_id]);
    }

    #[test]
    fn diff_symmetry_added_vs_removed() {
        let before = empty_state();
        let mut after = empty_state();
        let c = Concept::new("test", "definition");
        let cid = c.id.clone();
        after.concepts.insert(c.id.clone(), c);

        let forward = diff(&before, &after);
        let backward = diff(&after, &before);

        assert_eq!(forward.concepts_added, vec![cid.clone()]);
        assert!(forward.concepts_removed.is_empty());
        assert!(backward.concepts_added.is_empty());
        assert_eq!(backward.concepts_removed, vec![cid]);
    }

    #[test]
    fn diff_retract_with_cascade_shows_relation_removed() {
        // Simulate a retract cascade: concept removed + its relation removed
        let mut before = empty_state();
        let c1 = Concept::new("A", "concept A");
        let c2 = Concept::new("B", "concept B");
        let c1_id = c1.id.clone();
        let r = Relation {
            id: RelationId::new(),
            from_concept: c1.id.clone(),
            to_concept: c2.id.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let r_id = r.id.clone();
        before.concepts.insert(c1.id.clone(), c1);
        before.concepts.insert(c2.id.clone(), c2.clone());
        before.relations.insert(r.id.clone(), r);

        // After retract: c1 and its relation gone, c2 remains
        let mut after = empty_state();
        after.concepts.insert(c2.id.clone(), c2);

        let d = diff(&before, &after);
        assert_eq!(d.concepts_removed, vec![c1_id]);
        assert_eq!(d.relations_removed, vec![r_id]);
        assert!(d.concepts_added.is_empty());
    }

    #[test]
    fn diff_structure_changes() {
        let mut before = empty_state();
        let node = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter 1".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let nid = node.id.clone();
        before.structure.insert(node.id.clone(), node);

        let mut after = before.clone();
        after.structure.get_mut(&nid).unwrap().title = "Prologue".into();
        after.structure.get_mut(&nid).unwrap().position = 1;

        let d = diff(&before, &after);
        assert_eq!(d.structure_modified.len(), 1);
        let (id, changes) = &d.structure_modified[0];
        assert_eq!(id, &nid);
        assert_eq!(changes.len(), 2); // title + position
    }
}
