use crate::operations;
use crate::structure;
use crate::types::*;
use unicode_normalization::UnicodeNormalization;

// ---------------------------------------------------------------------------
// AGM postulate checking types
// ---------------------------------------------------------------------------

/// Result of checking a single AGM postulate.
#[derive(Debug, Clone, PartialEq)]
pub enum PostulateResult {
    Satisfied,
    Violated(String),
    NotApplicable,
}

/// Report of AGM compliance for a single operation.
#[derive(Debug, Clone, PartialEq)]
pub struct AgmReport {
    pub closure: PostulateResult,
    pub success: PostulateResult,
    pub vacuity: PostulateResult,
    pub consistency: PostulateResult,
    pub minimality_score: f64,
}

impl AgmReport {
    pub fn all_satisfied(&self) -> bool {
        matches!(
            (&self.closure, &self.success, &self.vacuity, &self.consistency),
            (
                PostulateResult::Satisfied | PostulateResult::NotApplicable,
                PostulateResult::Satisfied | PostulateResult::NotApplicable,
                PostulateResult::Satisfied | PostulateResult::NotApplicable,
                PostulateResult::Satisfied | PostulateResult::NotApplicable,
            )
        )
    }
}

// ---------------------------------------------------------------------------
// Operation classification (T-2.6)
// ---------------------------------------------------------------------------

/// Result of classifying an incoming concept against existing state.
#[derive(Debug, Clone, PartialEq)]
pub enum OperationClassification {
    /// No matching term found — this is a new concept.
    Assert,
    /// Matching term found — update the existing concept's definition.
    Refine(ConceptId),
    /// Matching term found with conflict — revise (requires LLM classifier, Phase 4).
    Revise(ConceptId),
    /// Near-duplicate detected but classification uncertain (requires LLM classifier, Phase 4).
    Ambiguous,
}

/// Classify an incoming concept against existing state.
///
/// Phase 2: uses exact term matching only. Returns Assert or Refine.
/// Phase 4 will add semantic similarity for Revise/Ambiguous.
pub fn classify_operation(
    state: &KnowledgeState,
    new_term: &str,
    _new_definition: &str,
) -> OperationClassification {
    let normalized = normalize_term(new_term);
    for concept in state.concepts.values() {
        if concept.status == ConceptStatus::Active && normalize_term(&concept.term) == normalized {
            return OperationClassification::Refine(concept.id.clone());
        }
    }
    OperationClassification::Assert
}

// ---------------------------------------------------------------------------
// AGM compliance checking
// ---------------------------------------------------------------------------

/// Check all applicable AGM postulates for an operation.
pub fn check_agm_compliance(
    before: &KnowledgeState,
    operation: &EvolutionOperation,
    after: &KnowledgeState,
) -> AgmReport {
    let closure = check_closure(after);
    let success = check_success(operation, after);
    let vacuity = check_vacuity(before, operation, after);
    let consistency = check_consistency(after);
    let minimality_score = operations::compute_minimality(before, operation, after);

    AgmReport {
        closure,
        success,
        vacuity,
        consistency,
        minimality_score,
    }
}

/// Closure: the result is a valid KnowledgeState.
fn check_closure(after: &KnowledgeState) -> PostulateResult {
    // All relation endpoints must exist
    for relation in after.relations.values() {
        if !after.concepts.contains_key(&relation.from_concept) {
            return PostulateResult::Violated(format!(
                "relation {} references nonexistent from_concept {}",
                relation.id, relation.from_concept
            ));
        }
        if !after.concepts.contains_key(&relation.to_concept) {
            return PostulateResult::Violated(format!(
                "relation {} references nonexistent to_concept {}",
                relation.id, relation.to_concept
            ));
        }
    }

    // Structure must be a valid forest
    if let Err(e) = structure::validate_structure(&after.structure) {
        return PostulateResult::Violated(format!("invalid structure: {}", e));
    }

    // All structure concept_refs must point to existing concepts
    for node in after.structure.values() {
        for cref in &node.concept_refs {
            if !after.concepts.contains_key(cref) {
                return PostulateResult::Violated(format!(
                    "structure node {} references nonexistent concept {}",
                    node.id, cref
                ));
            }
        }
    }

    PostulateResult::Satisfied
}

/// Success: the new information is present in the result.
fn check_success(operation: &EvolutionOperation, after: &KnowledgeState) -> PostulateResult {
    match operation {
        EvolutionOperation::Assert { concept } => {
            if after.concepts.contains_key(&concept.id) {
                PostulateResult::Satisfied
            } else {
                PostulateResult::Violated(format!(
                    "asserted concept {} not found in result",
                    concept.id
                ))
            }
        }
        EvolutionOperation::Revise {
            concept_id,
            new_definition,
            ..
        } => match after.concepts.get(concept_id) {
            Some(c) if c.definition == *new_definition => PostulateResult::Satisfied,
            Some(c) => PostulateResult::Violated(format!(
                "revised concept {} has definition '{}', expected '{}'",
                concept_id, c.definition, new_definition
            )),
            None => PostulateResult::Violated(format!(
                "revised concept {} not found in result",
                concept_id
            )),
        },
        EvolutionOperation::Refine {
            concept_id,
            new_definition,
            ..
        } => match after.concepts.get(concept_id) {
            Some(c) if c.definition == *new_definition => PostulateResult::Satisfied,
            Some(c) => PostulateResult::Violated(format!(
                "refined concept {} has definition '{}', expected '{}'",
                concept_id, c.definition, new_definition
            )),
            None => PostulateResult::Violated(format!(
                "refined concept {} not found in result",
                concept_id
            )),
        },
        EvolutionOperation::Retract { concept_id, .. } => {
            if !after.concepts.contains_key(concept_id) {
                PostulateResult::Satisfied
            } else {
                PostulateResult::Violated(format!(
                    "retracted concept {} still present in result",
                    concept_id
                ))
            }
        }
        EvolutionOperation::Relate { relation } => {
            if after.relations.contains_key(&relation.id) {
                PostulateResult::Satisfied
            } else {
                PostulateResult::Violated(format!(
                    "related relation {} not found in result",
                    relation.id
                ))
            }
        }
        EvolutionOperation::Restructure { new_nodes, .. } => {
            for node in new_nodes {
                if !after.structure.contains_key(&node.id) {
                    return PostulateResult::Violated(format!(
                        "restructured node {} not found in result",
                        node.id
                    ));
                }
            }
            PostulateResult::Satisfied
        }
        EvolutionOperation::Merge {
            concept_ids,
            merged_term,
            ..
        } => {
            // The merged concept must exist (by term) and all source concepts must be Superseded
            let merged_found = after
                .concepts
                .values()
                .any(|c| c.term == *merged_term && c.status == ConceptStatus::Active);
            if !merged_found {
                return PostulateResult::Violated(format!(
                    "merged concept '{}' not found as active in result",
                    merged_term
                ));
            }
            for cid in concept_ids {
                match after.concepts.get(cid) {
                    Some(c) if c.status == ConceptStatus::Superseded => {}
                    Some(c) => {
                        return PostulateResult::Violated(format!(
                            "source concept {} should be Superseded, got {:?}",
                            cid, c.status
                        ))
                    }
                    None => {
                        return PostulateResult::Violated(format!(
                            "source concept {} not found in result",
                            cid
                        ))
                    }
                }
            }
            PostulateResult::Satisfied
        }
        EvolutionOperation::Reinforce { concept_id, .. } => {
            // Concept must still exist and be Active
            match after.concepts.get(concept_id) {
                Some(c) if c.status == ConceptStatus::Active => PostulateResult::Satisfied,
                Some(c) => PostulateResult::Violated(format!(
                    "reinforced concept {} has status {:?}, expected Active",
                    concept_id, c.status
                )),
                None => PostulateResult::Violated(format!(
                    "reinforced concept {} not found in result",
                    concept_id
                )),
            }
        }
        EvolutionOperation::Split {
            concept_id,
            new_concepts,
            ..
        } => {
            // Original concept must be Superseded
            match after.concepts.get(concept_id) {
                Some(c) if c.status == ConceptStatus::Superseded => {}
                Some(c) => {
                    return PostulateResult::Violated(format!(
                        "split concept {} should be Superseded, got {:?}",
                        concept_id, c.status
                    ))
                }
                None => {
                    return PostulateResult::Violated(format!(
                        "split concept {} not found in result",
                        concept_id
                    ))
                }
            }
            // All new concepts must exist as Active
            for (term, _) in new_concepts {
                let found = after
                    .concepts
                    .values()
                    .any(|c| c.term == *term && c.status == ConceptStatus::Active);
                if !found {
                    return PostulateResult::Violated(format!(
                        "split result concept '{}' not found as active in result",
                        term
                    ));
                }
            }
            PostulateResult::Satisfied
        }
    }
}

/// Vacuity: if no conflict, Revise produces same result as Refine.
///
/// Only applicable to Revise operations. Checks if the conflict_set concepts
/// actually have Contradicts relations with the revised concept.
fn check_vacuity(
    before: &KnowledgeState,
    operation: &EvolutionOperation,
    _after: &KnowledgeState,
) -> PostulateResult {
    match operation {
        EvolutionOperation::Revise {
            concept_id,
            conflict_set,
            ..
        } => {
            // Check if there are actual Contradicts relations between the revised concept
            // and the conflict set
            let has_real_conflict = before.relations.values().any(|r| {
                r.relation_type == RelationType::Contradicts
                    && ((r.from_concept == *concept_id
                        && conflict_set.contains(&r.to_concept))
                        || (r.to_concept == *concept_id
                            && conflict_set.contains(&r.from_concept)))
            });

            if has_real_conflict {
                // There is a real conflict — vacuity does not apply, Revise is appropriate
                PostulateResult::Satisfied
            } else {
                // No real conflict — Revise should have been Refine (vacuity: revision == expansion when no conflict)
                PostulateResult::Violated(
                    "no Contradicts relations found between revised concept and conflict_set; \
                     Revise without real conflict should be Refine (vacuity postulate)"
                        .into(),
                )
            }
        }
        _ => PostulateResult::NotApplicable,
    }
}

/// Consistency: no Contradicts relation where both endpoints are Active concepts.
fn check_consistency(after: &KnowledgeState) -> PostulateResult {
    for relation in after.relations.values() {
        if relation.relation_type == RelationType::Contradicts {
            let from_active = after
                .concepts
                .get(&relation.from_concept)
                .is_some_and(|c| c.status == ConceptStatus::Active);
            let to_active = after
                .concepts
                .get(&relation.to_concept)
                .is_some_and(|c| c.status == ConceptStatus::Active);
            if from_active && to_active {
                return PostulateResult::Violated(format!(
                    "active concepts {} and {} have a Contradicts relation",
                    relation.from_concept, relation.to_concept
                ));
            }
        }
    }
    PostulateResult::Satisfied
}

/// Normalize a term for comparison: trim, NFC, lowercase.
pub(crate) fn normalize_term(term: &str) -> String {
    term.trim().nfc().collect::<String>().to_lowercase()
}

// ---------------------------------------------------------------------------
// Tests (T-2.4, T-2.6)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::ApplyContext;

    fn empty_state() -> KnowledgeState {
        KnowledgeState::new()
    }

    fn ctx() -> ApplyContext {
        ApplyContext::default_user()
    }

    fn assert_concept(
        state: &KnowledgeState,
        term: &str,
        definition: &str,
    ) -> (KnowledgeState, ConceptId) {
        let concept = Concept::new(term, definition);
        let id = concept.id.clone();
        let (new_state, _) = state
            .apply(&EvolutionOperation::Assert { concept }, &ctx())
            .unwrap();
        (new_state, id)
    }

    fn add_contradicts(
        state: &KnowledgeState,
        from: &ConceptId,
        to: &ConceptId,
    ) -> KnowledgeState {
        let relation = Relation {
            id: RelationId::new(),
            from_concept: from.clone(),
            to_concept: to.clone(),
            relation_type: RelationType::Contradicts,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        state
            .apply(&EvolutionOperation::Relate { relation }, &ctx())
            .unwrap()
            .0
    }

    // =======================================================================
    // T-2.4: AGM postulate checks
    // =======================================================================

    #[test]
    fn closure_valid_state() {
        let state = empty_state();
        let (after, _) = assert_concept(&state, "test", "definition");
        let report = check_agm_compliance(
            &state,
            &EvolutionOperation::Assert {
                concept: Concept::new("test", "definition"),
            },
            &after,
        );
        assert_eq!(report.closure, PostulateResult::Satisfied);
    }

    #[test]
    fn closure_detects_dangling_relation() {
        let state = empty_state();
        // Manually create an invalid state with a dangling relation
        let mut bad_state = state.clone();
        bad_state.relations.insert(
            RelationId::new(),
            Relation {
                id: RelationId::new(),
                from_concept: ConceptId::new(),
                to_concept: ConceptId::new(),
                relation_type: RelationType::Tension,
                evidence: vec![],
                confidence: 1.0,
                source_document: None,
                classification_confidence: None,
            },
        );
        let result = check_closure(&bad_state);
        assert!(matches!(result, PostulateResult::Violated(_)));
    }

    #[test]
    fn success_assert_concept_present() {
        let state = empty_state();
        let concept = Concept::new("test", "definition");
        let (after, _) = state
            .apply(
                &EvolutionOperation::Assert {
                    concept: concept.clone(),
                },
                &ctx(),
            )
            .unwrap();
        let result = check_success(
            &EvolutionOperation::Assert { concept },
            &after,
        );
        assert_eq!(result, PostulateResult::Satisfied);
    }

    #[test]
    fn success_retract_concept_absent() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "definition");
        let op = EvolutionOperation::Retract {
            concept_id: cid,
            reason: RetractionReason::UserExplicit,
        };
        let (after, _) = state.apply(&op, &ctx()).unwrap();
        let result = check_success(&op, &after);
        assert_eq!(result, PostulateResult::Satisfied);
    }

    #[test]
    fn success_revise_definition_updated() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "test", "old definition");
        let (state, c2) = assert_concept(&state, "other", "conflicting");
        let state = add_contradicts(&state, &c1, &c2);

        let op = EvolutionOperation::Revise {
            concept_id: c1,
            new_definition: "new definition".into(),
            conflict_set: vec![c2],
            evidence: vec![],
        };
        let (after, _) = state.apply(&op, &ctx()).unwrap();
        let result = check_success(&op, &after);
        assert_eq!(result, PostulateResult::Satisfied);
    }

    #[test]
    fn vacuity_revise_with_real_conflict_satisfied() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "test", "old definition");
        let (state, c2) = assert_concept(&state, "other", "conflicting");
        let state = add_contradicts(&state, &c1, &c2);

        let op = EvolutionOperation::Revise {
            concept_id: c1,
            new_definition: "new definition".into(),
            conflict_set: vec![c2],
            evidence: vec![],
        };
        let (after, _) = state.apply(&op, &ctx()).unwrap();
        let result = check_vacuity(&state, &op, &after);
        assert_eq!(result, PostulateResult::Satisfied);
    }

    #[test]
    fn vacuity_revise_without_real_conflict_violated() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "test", "old definition");
        let (state, c2) = assert_concept(&state, "other", "no contradiction");
        // No Contradicts relation between c1 and c2

        let op = EvolutionOperation::Revise {
            concept_id: c1,
            new_definition: "new definition".into(),
            conflict_set: vec![c2],
            evidence: vec![],
        };
        let (after, _) = state.apply(&op, &ctx()).unwrap();
        let result = check_vacuity(&state, &op, &after);
        assert!(matches!(result, PostulateResult::Violated(_)));
    }

    #[test]
    fn vacuity_not_applicable_for_assert() {
        let state = empty_state();
        let op = EvolutionOperation::Assert {
            concept: Concept::new("test", "def"),
        };
        let result = check_vacuity(&state, &op, &state);
        assert_eq!(result, PostulateResult::NotApplicable);
    }

    #[test]
    fn consistency_no_contradicts() {
        let state = empty_state();
        let (state, _) = assert_concept(&state, "A", "concept A");
        let (state, _) = assert_concept(&state, "B", "concept B");
        let result = check_consistency(&state);
        assert_eq!(result, PostulateResult::Satisfied);
    }

    #[test]
    fn consistency_detects_active_contradicts() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A");
        let (state, c2) = assert_concept(&state, "B", "concept B");
        let state = add_contradicts(&state, &c1, &c2);
        let result = check_consistency(&state);
        assert!(matches!(result, PostulateResult::Violated(_)));
    }

    #[test]
    fn check_agm_compliance_all_pass() {
        let state = empty_state();
        let concept = Concept::new("test", "definition");
        let op = EvolutionOperation::Assert {
            concept: concept.clone(),
        };
        let (after, _) = state.apply(&op, &ctx()).unwrap();
        let report = check_agm_compliance(&state, &op, &after);
        assert!(report.all_satisfied());
        assert_eq!(report.minimality_score, 1.0);
    }

    #[test]
    fn minimality_assert_is_one() {
        let state = empty_state();
        let concept = Concept::new("test", "definition");
        let op = EvolutionOperation::Assert { concept };
        let (after, _) = state.apply(&op, &ctx()).unwrap();
        let score = operations::compute_minimality(&state, &op, &after);
        assert_eq!(score, 1.0);
    }

    #[test]
    fn minimality_revise_single_change() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A");
        let (state, c2) = assert_concept(&state, "B", "concept B");
        let (state, c3) = assert_concept(&state, "C", "concept C");
        let state = add_contradicts(&state, &c1, &c2);

        let op = EvolutionOperation::Revise {
            concept_id: c1,
            new_definition: "revised A".into(),
            conflict_set: vec![c2],
            evidence: vec![],
        };
        let (after, _) = state.apply(&op, &ctx()).unwrap();
        let score = operations::compute_minimality(&state, &op, &after);
        // 1 concept modified out of 3 total
        assert!((score - (1.0 - 1.0 / 3.0)).abs() < 0.01);
        // Verify c3 untouched
        assert_eq!(after.concepts[&c3].definition, "concept C");
    }

    #[test]
    fn minimality_restructure_uses_delta() {
        let state = empty_state();
        let node1 = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter 1".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let state = state.add_structure_node(node1).unwrap();

        // Restructure with entirely new nodes
        let new_node = StructureNode {
            id: StructureNodeId::new(),
            title: "Part 1".into(),
            node_type: "part".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };

        let op = EvolutionOperation::Restructure {
            old_structure_hash: state.structure_hash(),
            new_nodes: vec![new_node],
            justification: "reorganize".into(),
        };
        let (after, _) = state.apply(&op, &ctx()).unwrap();
        let score = operations::compute_minimality(&state, &op, &after);
        // Delta should be > 0 (structure changed), so minimality < 1.0
        assert!(score < 1.0);
        assert!(score >= 0.0);
    }

    // =======================================================================
    // T-2.6: Operation classification
    // =======================================================================

    #[test]
    fn classify_new_term_is_assert() {
        let state = empty_state();
        let result = classify_operation(&state, "new_concept", "some definition");
        assert_eq!(result, OperationClassification::Assert);
    }

    #[test]
    fn classify_existing_term_is_refine() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "existing", "old definition");
        let result = classify_operation(&state, "existing", "new definition");
        assert_eq!(result, OperationClassification::Refine(cid));
    }

    #[test]
    fn classify_no_concepts_is_assert() {
        let state = empty_state();
        let result = classify_operation(&state, "anything", "definition");
        assert_eq!(result, OperationClassification::Assert);
    }

    #[test]
    fn classify_case_insensitive_match() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "Protagonist", "main character");
        let result = classify_operation(&state, "protagonist", "revised definition");
        assert_eq!(result, OperationClassification::Refine(cid));
    }
}
