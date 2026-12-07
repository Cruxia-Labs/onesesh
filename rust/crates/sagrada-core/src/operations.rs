use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::Serialize;
use unicode_normalization::UnicodeNormalization;

use crate::diff;
use crate::error::EngineError;
use crate::serialization::{self, CanonCell, CanonFragments};
use crate::structure;
use crate::types::*;

// ---------------------------------------------------------------------------
// ApplyContext
// ---------------------------------------------------------------------------

/// Context for apply() — metadata needed to build the EvolutionRecord.
pub struct ApplyContext {
    pub source: OperationSource,
    pub previous_chain_hash: Hash,
    /// If None, uses Utc::now(). Set for deterministic tests.
    pub timestamp: Option<DateTime<Utc>>,
}

impl ApplyContext {
    /// Default context for user-initiated operations.
    pub fn default_user() -> Self {
        Self {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: None,
        }
    }
}

// ---------------------------------------------------------------------------
// apply()
// ---------------------------------------------------------------------------

impl KnowledgeState {
    /// Apply an evolution operation, returning a new state and an EvolutionRecord.
    ///
    /// The original state is never mutated (immutable transitions).
    pub fn apply(
        &self,
        operation: &EvolutionOperation,
        context: &ApplyContext,
    ) -> Result<(KnowledgeState, EvolutionRecord), EngineError> {
        let prior_hash = self.state_hash();
        // THE clock read for this whole apply — exactly one. Merge and Split used to call
        // `Utc::now()` themselves while `build_evolution_record` called it again, so with
        // `context.timestamp: None` (which is what the Python surface passes) a concept's
        // `created_at` differed from its own record's timestamp by microseconds and replay failed
        // even with the ids made deterministic.
        let timestamp = context.timestamp.unwrap_or_else(Utc::now);

        let mut new_state = self.transition(operation, &prior_hash, timestamp)?;
        // The quadratic (2026-09-02): the resulting hash is SHA-256 over the same canonical
        // bytes as always, but assembled from per-entry fragments — the prior state's cache
        // carried forward for every entry this operation left untouched, fresh serialization
        // only for the entries it changed. A prior state without a cache (the empty genesis,
        // a struct literal) pays one full build here; every state this returns carries one.
        let frags = match self.canon.fragments() {
            Some(prev) => CanonFragments::after(prev, self, &new_state),
            None => CanonFragments::of(&new_state),
        };
        new_state.state_hash = serialization::hash_fragments(&frags);
        new_state.canon = CanonCell::from_fragments(frags);

        let resulting_hash = new_state.state_hash();
        let justification = build_justification(self, operation, &new_state);
        let record = build_evolution_record(
            operation.clone(),
            context,
            timestamp,
            prior_hash,
            resulting_hash,
            justification,
        );

        Ok((new_state, record))
    }

    /// The pure state-mutation core `apply()` and `temporal::replay_state` both fold through —
    /// the same nine-way dispatch `apply()` always did, minus every hash computation. `apply()`
    /// layers hashing and record-building on top (above); `replay_state` folds straight through
    /// to the next record and skips hashing entirely, which is the whole performance story.
    ///
    /// `prior_hash` is `self.state_hash()` — Merge/Split need it to derive deterministic concept
    /// ids, and it must be the REAL prior-state hash or a replay would mint different ids than
    /// the ones already sitting in later records. `apply()` computes it fresh, once, above.
    /// `replay_state` reads it straight off `EvolutionRecord::prior_state_hash` — already-known
    /// data stamped there when the record was first created by this same computation — so replay
    /// pays nothing to reuse it.
    ///
    /// The returned state's `state_hash` field is left at `Hash::zero()`, the same sentinel
    /// `KnowledgeState::new()` uses for "no hash yet" — deliberately, so it can never be mistaken
    /// for a real one. A caller that needs a real hash calls `finalize_hash()`. DISPLAY lane
    /// (`replay_state`, the time-scrub cursor) skips it by default; VERIFICATION lane
    /// (`merkle::reconstruct_state`) never calls `transition` at all — it hashes and checks every
    /// step against the chain itself.
    pub(crate) fn transition(
        &self,
        operation: &EvolutionOperation,
        prior_hash: &Hash,
        timestamp: DateTime<Utc>,
    ) -> Result<KnowledgeState, EngineError> {
        let mut new_state = match operation {
            EvolutionOperation::Assert { concept } => self.transition_assert(concept),
            EvolutionOperation::Retract {
                concept_id,
                reason: _,
            } => self.transition_retract(concept_id),
            EvolutionOperation::Relate { relation } => self.transition_relate(relation),
            EvolutionOperation::Revise {
                concept_id,
                new_definition,
                conflict_set,
                evidence,
            } => self.transition_revise(concept_id, new_definition, conflict_set, evidence),
            EvolutionOperation::Refine {
                concept_id,
                new_definition,
                evidence,
            } => self.transition_refine(concept_id, new_definition, evidence),
            EvolutionOperation::Restructure {
                old_structure_hash,
                new_nodes,
                justification,
            } => self.transition_restructure(old_structure_hash, new_nodes, justification),
            EvolutionOperation::Merge {
                concept_ids,
                merged_term,
                merged_definition,
                evidence,
            } => self.transition_merge(
                concept_ids,
                merged_term,
                merged_definition,
                evidence,
                prior_hash,
                timestamp,
            ),
            EvolutionOperation::Reinforce {
                concept_id,
                evidence,
            } => self.transition_reinforce(concept_id, evidence),
            EvolutionOperation::Split {
                concept_id,
                new_concepts,
                evidence,
            } => self.transition_split(concept_id, new_concepts, evidence, prior_hash, timestamp),
        }?;

        new_state.state_hash = Hash::zero();
        // The clone above copied `self`'s fragment cache; it describes `self`'s maps, not the
        // mutated ones. Dropped here so no hash-free fold ever hashes through a stale cache.
        new_state.canon.clear();
        Ok(new_state)
    }

    /// Compute and cache the real canonical hash on a state `transition`/`replay_state` produced.
    /// The one place outside `apply()` that pays for a hash on the display lane, and only when a
    /// caller actually asks — never automatic, never implied by a seek or a tick. Attaches the
    /// per-entry fragment cache too, so the finalized state's next `apply` is incremental.
    pub fn finalize_hash(&mut self) -> Hash {
        let frags = CanonFragments::of(self);
        let h = serialization::hash_fragments(&frags);
        self.canon = CanonCell::from_fragments(frags);
        self.state_hash = h.clone();
        h
    }

    // --- Assert ---

    fn transition_assert(&self, concept: &Concept) -> Result<KnowledgeState, EngineError> {
        // Non-finite confidence is refused at the boundary, not normalized away. serde_json
        // renders NaN / +Inf / -Inf as `null`, so all three collapsed to ONE state hash and — far
        // worse — the canonical bytes and the record's own operation JSON could not be parsed back
        // ("invalid type: null, expected f64"). A persisted chain containing such a record was
        // permanently unreadable. `transition_assert` and `transition_relate` are the only paths
        // that carry a caller-supplied f64 into state; everywhere else hardcodes 1.0 or derives
        // from a finite value.
        if !concept.confidence.is_finite() {
            return Err(EngineError::InvalidConfidence(format!(
                "concept {} confidence is not finite: {}",
                concept.id, concept.confidence
            )));
        }

        // Check for duplicate ID
        if self.concepts.contains_key(&concept.id) {
            return Err(EngineError::ConceptAlreadyExists(concept.id.clone()));
        }

        // Check for duplicate term (case-insensitive, NFC-normalized)
        let normalized_term = normalize_term(&concept.term);
        for existing in self.concepts.values() {
            if existing.status == ConceptStatus::Active
                && term_matches_normalized(&existing.term, &normalized_term)
            {
                return Err(EngineError::DuplicateTerm(concept.term.clone()));
            }
        }

        let mut new_state = self.clone();
        new_state
            .concepts
            .insert(concept.id.clone(), concept.clone());
        Ok(new_state)
    }

    // --- Retract ---

    fn transition_retract(&self, concept_id: &ConceptId) -> Result<KnowledgeState, EngineError> {
        if !self.concepts.contains_key(concept_id) {
            return Err(EngineError::ConceptNotFound(concept_id.clone()));
        }

        let mut new_state = self.clone();

        // Remove the concept
        new_state.concepts.remove(concept_id);

        // Cascade: remove relations referencing this concept
        new_state.relations.retain(|_, r| {
            r.from_concept != *concept_id && r.to_concept != *concept_id
        });

        // Cascade: remove concept from structure node concept_refs
        for node in new_state.structure.values_mut() {
            node.concept_refs.retain(|c| c != concept_id);
        }

        Ok(new_state)
    }

    // --- Relate ---

    fn transition_relate(&self, relation: &Relation) -> Result<KnowledgeState, EngineError> {
        // See transition_assert: a non-finite f64 makes the whole persisted chain unreadable.
        if !relation.confidence.is_finite() {
            return Err(EngineError::InvalidConfidence(format!(
                "relation {} confidence is not finite: {}",
                relation.id, relation.confidence
            )));
        }
        if let Some(cc) = relation.classification_confidence {
            if !cc.is_finite() {
                return Err(EngineError::InvalidConfidence(format!(
                    "relation {} classification_confidence is not finite: {}",
                    relation.id, cc
                )));
            }
        }

        // Validate both endpoints exist
        if !self.concepts.contains_key(&relation.from_concept) {
            return Err(EngineError::InvalidRelation(format!(
                "from_concept {} does not exist",
                relation.from_concept
            )));
        }
        if !self.concepts.contains_key(&relation.to_concept) {
            return Err(EngineError::InvalidRelation(format!(
                "to_concept {} does not exist",
                relation.to_concept
            )));
        }

        // Cycle detection for DerivesFrom
        if relation.relation_type == RelationType::DerivesFrom {
            if relation.from_concept == relation.to_concept {
                return Err(EngineError::CycleDetected(format!(
                    "self-referential DerivesFrom on {}",
                    relation.from_concept
                )));
            }
            if self.would_create_derives_from_cycle(
                &relation.from_concept,
                &relation.to_concept,
            ) {
                return Err(EngineError::CycleDetected(format!(
                    "adding DerivesFrom {} -> {} would create a cycle",
                    relation.from_concept, relation.to_concept
                )));
            }
        }

        let mut new_state = self.clone();
        new_state
            .relations
            .insert(relation.id.clone(), relation.clone());
        Ok(new_state)
    }

    /// Check if adding a DerivesFrom edge from -> to would create a cycle.
    ///
    /// A cycle would exist if `from` is reachable from `to` via existing
    /// DerivesFrom edges (meaning `to` already derives from `from` transitively).
    fn would_create_derives_from_cycle(
        &self,
        from: &ConceptId,
        to: &ConceptId,
    ) -> bool {
        // BFS/DFS from `to` following DerivesFrom edges: if we reach `from`, there's a cycle
        let mut visited = BTreeSet::new();
        let mut stack = vec![to.clone()];

        while let Some(current) = stack.pop() {
            if current == *from {
                return true;
            }
            if !visited.insert(current.clone()) {
                continue;
            }
            // Follow DerivesFrom edges: current derives_from X means edge current -> X
            for r in self.relations.values() {
                if r.relation_type == RelationType::DerivesFrom
                    && r.from_concept == current
                {
                    stack.push(r.to_concept.clone());
                }
            }
        }

        false
    }

    // --- Structure helpers ---

    /// Add a structure node to the state.
    ///
    /// Validates that the parent exists (if specified). Returns a new state.
    pub fn add_structure_node(
        &self,
        node: StructureNode,
    ) -> Result<KnowledgeState, EngineError> {
        // Validate parent exists
        if let Some(ref parent_id) = node.parent {
            if !self.structure.contains_key(parent_id) {
                return Err(EngineError::InvalidStructure(format!(
                    "parent {} does not exist",
                    parent_id
                )));
            }
        }

        self.reject_dangling_concept_refs(std::iter::once(&node))?;

        let mut new_state = self.clone();
        new_state.structure.insert(node.id.clone(), node);

        // Validate the resulting structure
        structure::validate_structure(&new_state.structure)?;

        new_state.finalize_hash();
        Ok(new_state)
    }

    /// Remove a structure node and all its descendants.
    ///
    /// Returns a new state.
    pub fn remove_structure_node(
        &self,
        id: &StructureNodeId,
    ) -> Result<KnowledgeState, EngineError> {
        if !self.structure.contains_key(id) {
            return Err(EngineError::InvalidStructure(format!(
                "node {} does not exist",
                id
            )));
        }

        let mut new_state = self.clone();

        // Collect all descendants (BFS)
        let mut to_remove = vec![id.clone()];
        let mut i = 0;
        while i < to_remove.len() {
            let current = to_remove[i].clone();
            for (child_id, child) in &new_state.structure {
                if child.parent.as_ref() == Some(&current) && !to_remove.contains(child_id) {
                    to_remove.push(child_id.clone());
                }
            }
            i += 1;
        }

        for remove_id in &to_remove {
            new_state.structure.remove(remove_id);
        }

        new_state.finalize_hash();
        Ok(new_state)
    }

    // --- Revise (Phase 2) ---

    fn transition_revise(
        &self,
        concept_id: &ConceptId,
        new_definition: &str,
        conflict_set: &[ConceptId],
        evidence: &[EvidenceRef],
    ) -> Result<KnowledgeState, EngineError> {
        // Concept must exist and be Active.
        //
        // The status check was missing here and present on all four other content-writing
        // operations (Refine, Reinforce, Merge, Split), so Revise — the operation whose whole job is
        // rewriting a belief — could silently rewrite the definition of a Superseded one. Not a
        // resurrection (the status stayed Superseded, so it was never re-counted as active), but the
        // rewritten text still surfaced through `concept_history`, and `check_success` reported
        // Satisfied. A guard on four of five writers is not a guard.
        let concept = self
            .concepts
            .get(concept_id)
            .ok_or_else(|| EngineError::ConceptNotFound(concept_id.clone()))?;
        if concept.status != ConceptStatus::Active {
            return Err(EngineError::ConflictDetected(format!(
                "cannot Revise concept {} with status {:?}; only Active concepts can be revised",
                concept_id, concept.status
            )));
        }

        // Conflict set must be non-empty
        if conflict_set.is_empty() {
            return Err(EngineError::ConflictDetected(
                "Revise requires a non-empty conflict_set; use Refine for non-conflicting updates"
                    .into(),
            ));
        }

        // All concepts in conflict_set must exist
        for cid in conflict_set {
            if !self.concepts.contains_key(cid) {
                return Err(EngineError::ConceptNotFound(cid.clone()));
            }
        }

        // Clone and update definition
        let mut new_state = self.clone();
        let c = new_state.concepts.get_mut(concept_id).unwrap();
        c.definition = new_definition.to_string();
        c.source_evidence.extend(evidence.iter().cloned());

        // Resolve contradictions: remove Contradicts relations between
        // the revised concept and its conflict set
        new_state.relations.retain(|_, r| {
            if r.relation_type != RelationType::Contradicts {
                return true;
            }
            let involves_revised =
                r.from_concept == *concept_id || r.to_concept == *concept_id;
            let involves_conflict = conflict_set
                .iter()
                .any(|cid| r.from_concept == *cid || r.to_concept == *cid);
            !(involves_revised && involves_conflict)
        });

        Ok(new_state)
    }

    // --- Refine (Phase 2) ---

    fn transition_refine(
        &self,
        concept_id: &ConceptId,
        new_definition: &str,
        evidence: &[EvidenceRef],
    ) -> Result<KnowledgeState, EngineError> {
        // Concept must exist
        let concept = self
            .concepts
            .get(concept_id)
            .ok_or_else(|| EngineError::ConceptNotFound(concept_id.clone()))?;

        // Must be Active
        if concept.status != ConceptStatus::Active {
            return Err(EngineError::ConflictDetected(format!(
                "cannot Refine concept {} with status {:?}; only Active concepts can be refined",
                concept_id, concept.status
            )));
        }

        // Clone and update definition
        let mut new_state = self.clone();
        let c = new_state.concepts.get_mut(concept_id).unwrap();
        c.definition = new_definition.to_string();
        c.source_evidence.extend(evidence.iter().cloned());

        Ok(new_state)
    }

    // --- Restructure (Phase 2) ---

    /// Reject any structure node whose `concept_refs` point at a concept that does not exist.
    ///
    /// `agm::check_closure` already treats a dangling `concept_ref` as a closure VIOLATION, but no
    /// write path enforced it — so `apply()` accepted a Restructure with a fabricated ref and
    /// produced a state that the operator's own AGM checker then rejected. The operator did not
    /// preserve closure, which is a property it is supposed to guarantee, not merely detect.
    ///
    /// This mirrors the `check_closure` loop deliberately: the check is now enforced at WRITE time
    /// rather than being discoverable after the fact.
    fn reject_dangling_concept_refs<'a>(
        &self,
        nodes: impl IntoIterator<Item = &'a StructureNode>,
    ) -> Result<(), EngineError> {
        for node in nodes {
            for cref in &node.concept_refs {
                if !self.concepts.contains_key(cref) {
                    return Err(EngineError::InvalidStructure(format!(
                        "structure node {} references nonexistent concept {}",
                        node.id, cref
                    )));
                }
            }
        }
        Ok(())
    }

    fn transition_restructure(
        &self,
        old_structure_hash: &Hash,
        new_nodes: &[StructureNode],
        _justification: &str,
    ) -> Result<KnowledgeState, EngineError> {
        // Optimistic concurrency: verify old_structure_hash matches
        let current_hash = compute_structure_hash(&self.structure);
        if *old_structure_hash != current_hash {
            return Err(EngineError::HashMismatch {
                expected: old_structure_hash.to_hex(),
                actual: current_hash.to_hex(),
            });
        }

        self.reject_dangling_concept_refs(new_nodes.iter())?;

        // Build new structure map
        let new_structure: std::collections::BTreeMap<StructureNodeId, StructureNode> = new_nodes
            .iter()
            .map(|n| (n.id.clone(), n.clone()))
            .collect();

        // Validate new structure
        structure::validate_structure(&new_structure)?;

        // Apply
        let mut new_state = self.clone();
        new_state.structure = new_structure;
        Ok(new_state)
    }

    // --- Merge (Phase E0) ---

    fn transition_merge(
        &self,
        concept_ids: &[ConceptId],
        merged_term: &str,
        merged_definition: &str,
        evidence: &[EvidenceRef],
        prior_hash: &Hash,
        timestamp: DateTime<Utc>,
    ) -> Result<KnowledgeState, EngineError> {
        // Must merge at least 2 concepts
        if concept_ids.len() < 2 {
            return Err(EngineError::ConflictDetected(
                "Merge requires at least 2 concepts".into(),
            ));
        }

        // All concepts must exist and be Active
        for cid in concept_ids {
            let concept = self
                .concepts
                .get(cid)
                .ok_or_else(|| EngineError::ConceptNotFound(cid.clone()))?;
            if concept.status != ConceptStatus::Active {
                return Err(EngineError::ConflictDetected(format!(
                    "cannot Merge concept {} with status {:?}; only Active concepts can be merged",
                    cid, concept.status
                )));
            }
        }

        // Check merged_term doesn't conflict with existing active concepts
        // (excluding the ones being merged)
        let normalized_merged = normalize_term(merged_term);
        for existing in self.concepts.values() {
            if existing.status == ConceptStatus::Active
                && !concept_ids.contains(&existing.id)
                && normalize_term(&existing.term) == normalized_merged
            {
                return Err(EngineError::DuplicateTerm(merged_term.to_string()));
            }
        }

        let mut new_state = self.clone();

        // Collect evidence from all source concepts
        let mut combined_evidence: Vec<EvidenceRef> = evidence.to_vec();
        for cid in concept_ids {
            if let Some(c) = new_state.concepts.get(cid) {
                combined_evidence.extend(c.source_evidence.clone());
            }
        }

        // Derived, not random. `prior_hash` (NOT previous_chain_hash — temporal::state_at
        // deliberately passes a zero chain hash, so seeding on it would make state_at disagree with
        // reconstruct_state) plus every field of the payload.
        let merged_id = derive_merged_concept_id(
            prior_hash,
            concept_ids,
            merged_term,
            merged_definition,
        );
        // Unreachable without a 128-bit collision; here so one errors instead of silently
        // overwriting a concept through BTreeMap::insert.
        if new_state.concepts.contains_key(&merged_id) {
            return Err(EngineError::ConceptAlreadyExists(merged_id));
        }
        let merged_concept = Concept {
            id: merged_id.clone(),
            term: merged_term.to_string(),
            definition: merged_definition.to_string(),
            confidence: 1.0,
            status: ConceptStatus::Active,
            created_at: timestamp,
            source_evidence: combined_evidence,
        };
        new_state
            .concepts
            .insert(merged_concept.id.clone(), merged_concept);

        // Set source concepts to Superseded
        for cid in concept_ids {
            if let Some(c) = new_state.concepts.get_mut(cid) {
                c.status = ConceptStatus::Superseded;
            }
        }

        // Create DerivesFrom relations: merged concept derives from each source
        for cid in concept_ids {
            let relation = Relation {
                id: RelationId::from_uuid(serialization::derive_uuid(
                    "sagrada.op.merge.derivesfrom.v1",
                    &[prior_hash.as_bytes(), merged_id.0.as_bytes(), cid.0.as_bytes()],
                )),
                from_concept: merged_id.clone(),
                to_concept: cid.clone(),
                relation_type: RelationType::DerivesFrom,
                evidence: vec![],
                confidence: 1.0,
                source_document: None,
                classification_confidence: None,
            };
            new_state
                .relations
                .insert(relation.id.clone(), relation);
        }

        // Update structure node concept_refs: replace source refs with merged ref
        for node in new_state.structure.values_mut() {
            let had_source = node.concept_refs.iter().any(|c| concept_ids.contains(c));
            if had_source {
                node.concept_refs.retain(|c| !concept_ids.contains(c));
                if !node.concept_refs.contains(&merged_id) {
                    node.concept_refs.push(merged_id.clone());
                }
            }
        }

        Ok(new_state)
    }

    // --- Reinforce (Phase E0) ---

    fn transition_reinforce(
        &self,
        concept_id: &ConceptId,
        evidence: &[EvidenceRef],
    ) -> Result<KnowledgeState, EngineError> {
        // Concept must exist
        let concept = self
            .concepts
            .get(concept_id)
            .ok_or_else(|| EngineError::ConceptNotFound(concept_id.clone()))?;

        // Must be Active
        if concept.status != ConceptStatus::Active {
            return Err(EngineError::ConflictDetected(format!(
                "cannot Reinforce concept {} with status {:?}; only Active concepts can be reinforced",
                concept_id, concept.status
            )));
        }

        let mut new_state = self.clone();
        let c = new_state.concepts.get_mut(concept_id).unwrap();

        // Append new evidence
        c.source_evidence.extend(evidence.iter().cloned());

        // Bump confidence (capped at 1.0)
        c.confidence = (c.confidence + 0.1).min(1.0);

        Ok(new_state)
    }

    // --- Split (Phase E0) ---

    fn transition_split(
        &self,
        concept_id: &ConceptId,
        new_concepts: &[(String, String)],
        evidence: &[EvidenceRef],
        prior_hash: &Hash,
        timestamp: DateTime<Utc>,
    ) -> Result<KnowledgeState, EngineError> {
        // Must split into at least 2 concepts
        if new_concepts.len() < 2 {
            return Err(EngineError::ConflictDetected(
                "Split requires at least 2 new concepts".into(),
            ));
        }

        // Source concept must exist and be Active
        let concept = self
            .concepts
            .get(concept_id)
            .ok_or_else(|| EngineError::ConceptNotFound(concept_id.clone()))?;
        if concept.status != ConceptStatus::Active {
            return Err(EngineError::ConflictDetected(format!(
                "cannot Split concept {} with status {:?}; only Active concepts can be split",
                concept_id, concept.status
            )));
        }

        // Check new terms don't conflict with existing active concepts (excluding the one being split)
        for (term, _) in new_concepts {
            let normalized = normalize_term(term);
            for existing in self.concepts.values() {
                if existing.status == ConceptStatus::Active
                    && existing.id != *concept_id
                    && normalize_term(&existing.term) == normalized
                {
                    return Err(EngineError::DuplicateTerm(term.clone()));
                }
            }
        }

        // Check new terms are unique among themselves
        let mut seen_terms = BTreeSet::new();
        for (term, _) in new_concepts {
            let normalized = normalize_term(term);
            if !seen_terms.insert(normalized) {
                return Err(EngineError::DuplicateTerm(term.clone()));
            }
        }

        let mut new_state = self.clone();

        // Create new concepts from each (term, definition) pair
        let mut new_ids = Vec::with_capacity(new_concepts.len());
        // Derived, not random. `index` frames each child so two children of one Split cannot
        // collide even if the duplicate-term guard above is ever relaxed.
        for (index, (term, definition)) in new_concepts.iter().enumerate() {
            let new_id =
                derive_split_concept_id(prior_hash, concept_id, index, term, definition);
            if new_state.concepts.contains_key(&new_id) {
                return Err(EngineError::ConceptAlreadyExists(new_id));
            }
            let new_concept = Concept {
                id: new_id,
                term: term.clone(),
                definition: definition.clone(),
                confidence: 1.0,
                status: ConceptStatus::Active,
                created_at: timestamp,
                source_evidence: evidence.to_vec(),
            };
            new_ids.push(new_concept.id.clone());
            new_state
                .concepts
                .insert(new_concept.id.clone(), new_concept);
        }

        // Set original concept to Superseded
        if let Some(c) = new_state.concepts.get_mut(concept_id) {
            c.status = ConceptStatus::Superseded;
        }

        // Create DerivesFrom relations: each new concept derives from the original
        for new_id in &new_ids {
            let relation = Relation {
                id: RelationId::from_uuid(serialization::derive_uuid(
                    "sagrada.op.split.derivesfrom.v1",
                    &[prior_hash.as_bytes(), new_id.0.as_bytes(), concept_id.0.as_bytes()],
                )),
                from_concept: new_id.clone(),
                to_concept: concept_id.clone(),
                relation_type: RelationType::DerivesFrom,
                evidence: vec![],
                confidence: 1.0,
                source_document: None,
                classification_confidence: None,
            };
            new_state
                .relations
                .insert(relation.id.clone(), relation);
        }

        // Update structure node concept_refs: replace original ref with all new refs
        for node in new_state.structure.values_mut() {
            if node.concept_refs.contains(concept_id) {
                node.concept_refs.retain(|c| c != concept_id);
                for new_id in &new_ids {
                    if !node.concept_refs.contains(new_id) {
                        node.concept_refs.push(new_id.clone());
                    }
                }
            }
        }

        Ok(new_state)
    }
}

/// Normalize a term for comparison: trim, NFC, lowercase.
/// Term identity for duplicate detection: trim + NFC + lowercase.
///
/// `pub(crate)` so `exchange::validate_referential_integrity` shares it rather than keeping a
/// second copy — a duplicated normalizer is how the write-path/read-path divergence started.
pub(crate) fn normalize_term(term: &str) -> String {
    term.trim().nfc().collect::<String>().to_lowercase()
}

/// `normalize_term(term) == normalized`, computed without allocating when `term` is ASCII.
///
/// `transition_assert` asks this once per existing concept per Assert, so the two allocations
/// inside `normalize_term` (the NFC collect and the lowercase) were paid N times per op — 0.6 ms
/// of the sand's 2.7 ms per-op cost, growing with the state. On an ASCII term NFC is the identity
/// and `str::to_lowercase` is exactly ASCII lowercasing (the context-sensitive final-sigma rule
/// only concerns U+03A3), and `str::trim` strips only ASCII whitespace from an ASCII string, so
/// `trim` + `eq_ignore_ascii_case` against the already-normalized needle is the same predicate.
/// Any non-ASCII term takes the original path unchanged.
pub(crate) fn term_matches_normalized(term: &str, normalized: &str) -> bool {
    if term.is_ascii() {
        term.trim().eq_ignore_ascii_case(normalized)
    } else {
        normalize_term(term) == normalized
    }
}

// ---------------------------------------------------------------------------
// Record building helpers
// ---------------------------------------------------------------------------

/// Struct for hashing — excludes id (non-deterministic) and chain_hash (circular).
#[derive(Serialize)]
struct EvolutionRecordForHashing<'a> {
    operation: &'a EvolutionOperation,
    timestamp: DateTime<Utc>,
    source: &'a OperationSource,
    prior_state_hash: &'a Hash,
    resulting_state_hash: &'a Hash,
    justification: &'a OperationJustification,
}

fn classify_agm_type(operation: &EvolutionOperation) -> AgmType {
    match operation {
        EvolutionOperation::Assert { .. } => AgmType::Expansion,
        EvolutionOperation::Relate { .. } => AgmType::Expansion,
        EvolutionOperation::Refine { .. } => AgmType::Expansion,
        EvolutionOperation::Revise { .. } => AgmType::Revision,
        EvolutionOperation::Retract { .. } => AgmType::Contraction,
        EvolutionOperation::Restructure { .. } => AgmType::Revision,
        // Merge = compound: expansion (new concept) + contraction (supersede sources).
        // Classified as Revision because it replaces existing beliefs with a unified one.
        EvolutionOperation::Merge { .. } => AgmType::Revision,
        // Reinforce = identity expansion (K + α where α ∈ K already).
        // State changes (confidence bumped) but belief content unchanged.
        EvolutionOperation::Reinforce { .. } => AgmType::Expansion,
        // Split = inverse of Merge: one concept becomes multiple.
        // Classified as Revision because it restructures existing belief.
        EvolutionOperation::Split { .. } => AgmType::Revision,
    }
}

fn extract_evidence_refs(operation: &EvolutionOperation) -> Vec<EvidenceRef> {
    match operation {
        EvolutionOperation::Assert { concept } => concept.source_evidence.clone(),
        EvolutionOperation::Revise { evidence, .. } => evidence.clone(),
        EvolutionOperation::Refine { evidence, .. } => evidence.clone(),
        EvolutionOperation::Retract { .. } => vec![],
        EvolutionOperation::Relate { relation } => relation.evidence.clone(),
        EvolutionOperation::Restructure { .. } => vec![],
        EvolutionOperation::Merge { evidence, .. } => evidence.clone(),
        EvolutionOperation::Reinforce { evidence, .. } => evidence.clone(),
        EvolutionOperation::Split { evidence, .. } => evidence.clone(),
    }
}

fn compute_content_shift(before: &KnowledgeState, after: &KnowledgeState) -> Option<f64> {
    if before.concepts == after.concepts {
        None
    } else {
        let d = diff::diff(before, after);
        let total = before.concept_count().max(1) as f64;
        let changed =
            (d.concepts_added.len() + d.concepts_removed.len() + d.concepts_modified.len()) as f64;
        Some(changed / total)
    }
}

/// Compute minimality score for the given operation.
pub fn compute_minimality(
    before: &KnowledgeState,
    operation: &EvolutionOperation,
    after: &KnowledgeState,
) -> f64 {
    match operation {
        EvolutionOperation::Assert { .. } => 1.0,
        EvolutionOperation::Relate { .. } => 1.0,
        EvolutionOperation::Refine { .. } => 1.0,
        EvolutionOperation::Revise { .. } => {
            let d = diff::diff(before, after);
            let total = before.concept_count().max(1) as f64;
            let changed = d.concepts_modified.len() as f64;
            1.0 - (changed / total)
        }
        EvolutionOperation::Retract { .. } => {
            let d = diff::diff(before, after);
            let total = (before.concept_count() + before.relation_count()).max(1) as f64;
            let removed = (d.concepts_removed.len() + d.relations_removed.len()) as f64;
            1.0 - (removed / total)
        }
        EvolutionOperation::Restructure { .. } => {
            let delta = structure::structure_delta(&before.structure, &after.structure);
            1.0 - delta
        }
        EvolutionOperation::Merge { concept_ids, .. } => {
            // Minimality: only the merged concepts should change.
            // Score = 1.0 - (concepts_changed / total_concepts)
            let total = before.concept_count().max(1) as f64;
            // concept_ids.len() concepts superseded + 1 new concept created
            let changed = (concept_ids.len() + 1) as f64;
            (1.0 - changed / total).max(0.0)
        }
        EvolutionOperation::Reinforce { .. } => {
            // Reinforce changes only confidence — minimal by definition
            1.0
        }
        EvolutionOperation::Split { new_concepts, .. } => {
            // Minimality: only the split concept + new concepts should change.
            let total = before.concept_count().max(1) as f64;
            // 1 concept superseded + new_concepts.len() created
            let changed = (1 + new_concepts.len()) as f64;
            (1.0 - changed / total).max(0.0)
        }
    }
}

/// Normalize an f64 value so it survives JSON string roundtrip without precision loss.
///
/// `serde_json`'s parser doesn't always recover the exact same f64 bits from the
/// decimal string produced by Ryū serialization (1-ULP drift for some values like 1/11).
/// Since chain_hash is computed from `serde_json::to_vec()` of the justification,
/// and records are persisted as JSON strings, we must ensure the f64 values used in
/// chain_hash computation are already in their JSON-stable form.
pub(crate) fn normalize_f64_for_json(v: f64) -> f64 {
    // Roundtrip through serde_json string format to get the stable representation.
    let s = serde_json::to_string(&v).expect("f64 serialization should never fail");
    serde_json::from_str(&s).expect("f64 deserialization should never fail")
}

fn build_justification(
    before: &KnowledgeState,
    operation: &EvolutionOperation,
    after: &KnowledgeState,
) -> OperationJustification {
    let agm_type = classify_agm_type(operation);
    let minimality_score = normalize_f64_for_json(compute_minimality(before, operation, after));
    let content_shift_score = compute_content_shift(before, after).map(normalize_f64_for_json);
    let structure_delta_score = if before.structure != after.structure {
        Some(normalize_f64_for_json(structure::structure_delta(
            &before.structure,
            &after.structure,
        )))
    } else {
        None
    };
    let evidence_refs = extract_evidence_refs(operation);

    OperationJustification {
        agm_type,
        minimality_score,
        content_shift_score,
        structure_delta_score,
        evidence_refs,
    }
}

/// The ConceptId a `Merge` mints, as a pure function of the record.
///
/// `pub(crate)` and shared with `temporal`, deliberately: a second copy of this rule elsewhere
/// would be a divergence waiting to happen, and the whole point of deriving these ids is that any
/// reader of the record can recompute them.
///
/// The domain tag and field order are a FROZEN part of the hash contract — see
/// `operations::tests::derived_identity_is_frozen_and_machine_independent`.
pub(crate) fn derive_merged_concept_id(
    prior_hash: &Hash,
    concept_ids: &[ConceptId],
    merged_term: &str,
    merged_definition: &str,
) -> ConceptId {
    let source_bytes: Vec<[u8; 16]> = concept_ids.iter().map(|c| *c.0.as_bytes()).collect();
    let mut seed: Vec<&[u8]> = vec![
        prior_hash.as_bytes(),
        merged_term.as_bytes(),
        merged_definition.as_bytes(),
    ];
    seed.extend(source_bytes.iter().map(|b| b.as_slice()));
    ConceptId::from_uuid(serialization::derive_uuid("sagrada.op.merge.concept.v1", &seed))
}

/// The ConceptId a `Split` mints for its `index`-th child. See [`derive_merged_concept_id`].
pub(crate) fn derive_split_concept_id(
    prior_hash: &Hash,
    concept_id: &ConceptId,
    index: usize,
    term: &str,
    definition: &str,
) -> ConceptId {
    ConceptId::from_uuid(serialization::derive_uuid(
        "sagrada.op.split.concept.v1",
        &[
            prior_hash.as_bytes(),
            concept_id.0.as_bytes(),
            &(index as u32).to_be_bytes(),
            term.as_bytes(),
            definition.as_bytes(),
        ],
    ))
}

fn build_evolution_record(
    operation: EvolutionOperation,
    context: &ApplyContext,
    timestamp: DateTime<Utc>,
    prior_hash: Hash,
    resulting_hash: Hash,
    justification: OperationJustification,
) -> EvolutionRecord {

    let record_for_hashing = EvolutionRecordForHashing {
        operation: &operation,
        timestamp,
        source: &context.source,
        prior_state_hash: &prior_hash,
        resulting_state_hash: &resulting_hash,
        justification: &justification,
    };

    let record_bytes = serde_json::to_vec(&record_for_hashing)
        .expect("record serialization should never fail");
    let mut chain_data = context.previous_chain_hash.0.to_vec();
    chain_data.extend_from_slice(&record_bytes);
    let chain_hash = serialization::compute_hash(&chain_data);

    EvolutionRecord {
        id: RecordId::new(),
        operation,
        timestamp,
        source: context.source.clone(),
        prior_state_hash: prior_hash,
        resulting_state_hash: resulting_hash,
        chain_hash,
        justification,
    }
}

/// Recompute the expected chain_hash for an EvolutionRecord given a previous_chain_hash.
///
/// Constructs `EvolutionRecordForHashing` from the record's fields (excluding `id` and
/// `chain_hash`), serializes it, and computes `SHA256(previous_chain_hash || serialized_record)`.
///
/// Used by `merkle::verify_chain` to check integrity without needing the original `ApplyContext`.
pub fn recompute_chain_hash(record: &EvolutionRecord, previous_chain_hash: &Hash) -> Hash {
    let record_for_hashing = EvolutionRecordForHashing {
        operation: &record.operation,
        timestamp: record.timestamp,
        source: &record.source,
        prior_state_hash: &record.prior_state_hash,
        resulting_state_hash: &record.resulting_state_hash,
        justification: &record.justification,
    };
    let record_bytes =
        serde_json::to_vec(&record_for_hashing).expect("record serialization should never fail");
    let mut chain_data = previous_chain_hash.0.to_vec();
    chain_data.extend_from_slice(&record_bytes);
    serialization::compute_hash(&chain_data)
}

/// Compute a hash of just the structure portion for optimistic concurrency.
pub fn compute_structure_hash(
    structure: &std::collections::BTreeMap<StructureNodeId, StructureNode>,
) -> Hash {
    let bytes =
        serde_json::to_vec(structure).expect("structure serialization should never fail");
    serialization::compute_hash(&bytes)
}

// ---------------------------------------------------------------------------
// Tests (T-1.2, T-1.3, T-1.4, T-P.1, T-P.6)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff;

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
    ) -> Result<(KnowledgeState, ConceptId), EngineError> {
        let concept = Concept::new(term, definition);
        let id = concept.id.clone();
        let (new_state, _record) =
            state.apply(&EvolutionOperation::Assert { concept }, &ctx())?;
        Ok((new_state, id))
    }

    // =======================================================================
    // T-1.2: Apply Assert
    // =======================================================================

    #[test]
    fn assert_adds_concept() {
        let state = empty_state();
        let (new_state, cid) = assert_concept(&state, "protagonist", "main character").unwrap();
        assert_eq!(new_state.concept_count(), 1);
        assert!(new_state.concepts.contains_key(&cid));
        assert_eq!(new_state.concepts[&cid].term, "protagonist");
    }

    #[test]
    fn assert_changes_hash() {
        let state = empty_state();
        let (new_state, _) = assert_concept(&state, "protagonist", "main character").unwrap();
        assert_ne!(state.state_hash(), new_state.state_hash());
    }

    #[test]
    fn assert_preserves_original_state() {
        let state = empty_state();
        let (_new_state, _) = assert_concept(&state, "protagonist", "main character").unwrap();
        assert!(state.is_empty(), "original state must be unchanged");
    }

    #[test]
    fn assert_same_id_twice_fails() {
        let concept = Concept::new("protagonist", "main character");
        let state = empty_state();
        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Assert {
                    concept: concept.clone(),
                },
                &ctx(),
            )
            .unwrap();
        let result = new_state.apply(&EvolutionOperation::Assert { concept }, &ctx());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("concept already exists"));
    }

    #[test]
    fn assert_duplicate_term_fails() {
        let state = empty_state();
        let (state, _) = assert_concept(&state, "protagonist", "main character").unwrap();
        let result = assert_concept(&state, "protagonist", "different definition");
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("duplicate term"));
    }

    #[test]
    fn assert_duplicate_term_case_insensitive() {
        let state = empty_state();
        let (state, _) = assert_concept(&state, "Protagonist", "main character").unwrap();
        let result = assert_concept(&state, "protagonist", "different definition");
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("duplicate term"));
    }

    #[test]
    fn assert_different_terms_succeeds() {
        let state = empty_state();
        let (state, _) = assert_concept(&state, "protagonist", "main character").unwrap();
        let (state, _) = assert_concept(&state, "antagonist", "opposing force").unwrap();
        assert_eq!(state.concept_count(), 2);
    }

    #[test]
    fn assert_superseded_concept_allows_same_term() {
        let state = empty_state();
        let concept = Concept {
            id: ConceptId::new(),
            term: "protagonist".into(),
            definition: "old definition".into(),
            confidence: 1.0,
            status: ConceptStatus::Superseded,
            created_at: chrono::Utc::now(),
            source_evidence: vec![],
        };
        let (state, _) = state
            .apply(&EvolutionOperation::Assert { concept }, &ctx())
            .unwrap();
        // Assert same term should succeed because existing is Superseded, not Active
        let result = assert_concept(&state, "protagonist", "new definition");
        assert!(result.is_ok());
    }

    // =======================================================================
    // T-1.3: Apply Retract
    // =======================================================================

    #[test]
    fn retract_removes_concept() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "protagonist", "main character").unwrap();
        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: cid.clone(),
                    reason: RetractionReason::UserExplicit,
                },
                &ctx(),
            )
            .unwrap();
        assert_eq!(new_state.concept_count(), 0);
        assert!(!new_state.concepts.contains_key(&cid));
    }

    #[test]
    fn retract_cascades_relations() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();

        let relation = Relation {
            id: RelationId::new(),
            from_concept: c1.clone(),
            to_concept: c2.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let (state, _) = state
            .apply(&EvolutionOperation::Relate { relation }, &ctx())
            .unwrap();
        assert_eq!(state.relation_count(), 1);

        // Retract c1 — relation should be removed too
        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: c1,
                    reason: RetractionReason::UserExplicit,
                },
                &ctx(),
            )
            .unwrap();
        assert_eq!(new_state.concept_count(), 1);
        assert_eq!(new_state.relation_count(), 0);
    }

    #[test]
    fn retract_updates_structure_concept_refs() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "a concept").unwrap();

        // Add a structure node referencing this concept
        let node = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter 1".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![cid.clone()],
        };
        let nid = node.id.clone();
        let state = state.add_structure_node(node).unwrap();
        assert_eq!(state.structure[&nid].concept_refs.len(), 1);

        // Retract the concept — concept_refs should be updated
        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: cid,
                    reason: RetractionReason::UserExplicit,
                },
                &ctx(),
            )
            .unwrap();
        assert!(new_state.structure[&nid].concept_refs.is_empty());
    }

    #[test]
    fn retract_nonexistent_fails() {
        let state = empty_state();
        let result = state.apply(
            &EvolutionOperation::Retract {
                concept_id: ConceptId::new(),
                reason: RetractionReason::UserExplicit,
            },
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("concept not found"));
    }

    #[test]
    fn retract_with_no_relations_only_removes_concept() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, _c2) = assert_concept(&state, "B", "concept B").unwrap();

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: c1,
                    reason: RetractionReason::UserExplicit,
                },
                &ctx(),
            )
            .unwrap();
        assert_eq!(new_state.concept_count(), 1);
        assert_eq!(new_state.relation_count(), 0);
    }

    // =======================================================================
    // T-1.4: Apply Relate
    // =======================================================================

    #[test]
    fn relate_succeeds_with_valid_concepts() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();

        let relation = Relation {
            id: RelationId::new(),
            from_concept: c1,
            to_concept: c2,
            relation_type: RelationType::Tension,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let (new_state, _) = state
            .apply(&EvolutionOperation::Relate { relation }, &ctx())
            .unwrap();
        assert_eq!(new_state.relation_count(), 1);
    }

    #[test]
    fn relate_fails_on_nonexistent_from() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();

        let relation = Relation {
            id: RelationId::new(),
            from_concept: ConceptId::new(), // does not exist
            to_concept: c1,
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let result = state.apply(&EvolutionOperation::Relate { relation }, &ctx());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("from_concept"));
    }

    #[test]
    fn relate_fails_on_nonexistent_to() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();

        let relation = Relation {
            id: RelationId::new(),
            from_concept: c1,
            to_concept: ConceptId::new(), // does not exist
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let result = state.apply(&EvolutionOperation::Relate { relation }, &ctx());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("to_concept"));
    }

    #[test]
    fn relate_derives_from_cycle_fails() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();

        // A derives_from B
        let r1 = Relation {
            id: RelationId::new(),
            from_concept: c1.clone(),
            to_concept: c2.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let state = state.apply(&EvolutionOperation::Relate { relation: r1 }, &ctx()).unwrap().0;

        // B derives_from A — would create cycle
        let r2 = Relation {
            id: RelationId::new(),
            from_concept: c2,
            to_concept: c1,
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let result = state.apply(&EvolutionOperation::Relate { relation: r2 }, &ctx());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("cycle"));
    }

    #[test]
    fn relate_self_referential_derives_from_fails() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();

        let relation = Relation {
            id: RelationId::new(),
            from_concept: c1.clone(),
            to_concept: c1,
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let result = state.apply(&EvolutionOperation::Relate { relation }, &ctx());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("self-referential"));
    }

    #[test]
    fn relate_multiple_types_same_pair_allowed() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();

        let r1 = Relation {
            id: RelationId::new(),
            from_concept: c1.clone(),
            to_concept: c2.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let state = state.apply(&EvolutionOperation::Relate { relation: r1 }, &ctx()).unwrap().0;

        let r2 = Relation {
            id: RelationId::new(),
            from_concept: c1,
            to_concept: c2,
            relation_type: RelationType::Tension,
            evidence: vec![],
            confidence: 0.8,
                source_document: None,
                classification_confidence: None,
        };
        let state = state.apply(&EvolutionOperation::Relate { relation: r2 }, &ctx()).unwrap().0;
        assert_eq!(state.relation_count(), 2);
    }

    #[test]
    fn relate_non_derives_from_allows_cycle() {
        // Tension, Contradicts, etc. don't need cycle checking
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();

        let r1 = Relation {
            id: RelationId::new(),
            from_concept: c1.clone(),
            to_concept: c2.clone(),
            relation_type: RelationType::Tension,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let state = state.apply(&EvolutionOperation::Relate { relation: r1 }, &ctx()).unwrap().0;

        let r2 = Relation {
            id: RelationId::new(),
            from_concept: c2,
            to_concept: c1,
            relation_type: RelationType::Tension,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let result = state.apply(&EvolutionOperation::Relate { relation: r2 }, &ctx());
        assert!(result.is_ok());
    }

    #[test]
    fn relate_transitive_cycle_detected() {
        // A -> B -> C, then C -> A should fail
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();
        let (state, c3) = assert_concept(&state, "C", "concept C").unwrap();

        let r1 = Relation {
            id: RelationId::new(),
            from_concept: c1.clone(),
            to_concept: c2.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let state = state.apply(&EvolutionOperation::Relate { relation: r1 }, &ctx()).unwrap().0;

        let r2 = Relation {
            id: RelationId::new(),
            from_concept: c2,
            to_concept: c3.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let state = state.apply(&EvolutionOperation::Relate { relation: r2 }, &ctx()).unwrap().0;

        // C -> A would create A -> B -> C -> A cycle
        let r3 = Relation {
            id: RelationId::new(),
            from_concept: c3,
            to_concept: c1,
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let result = state.apply(&EvolutionOperation::Relate { relation: r3 }, &ctx());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("cycle"));
    }

    // =======================================================================
    // Structure helpers (T-1.6 partial — add/remove)
    // =======================================================================

    #[test]
    fn add_structure_node_to_empty() {
        let state = empty_state();
        let node = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter 1".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let new_state = state.add_structure_node(node).unwrap();
        assert_eq!(new_state.structure_count(), 1);
    }

    #[test]
    fn add_structure_node_with_valid_parent() {
        let state = empty_state();
        let parent = StructureNode {
            id: StructureNodeId::new(),
            title: "Part 1".into(),
            node_type: "part".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let parent_id = parent.id.clone();
        let state = state.add_structure_node(parent).unwrap();

        let child = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter 1".into(),
            node_type: "chapter".into(),
            parent: Some(parent_id),
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let state = state.add_structure_node(child).unwrap();
        assert_eq!(state.structure_count(), 2);
    }

    #[test]
    fn add_structure_node_dangling_parent_fails() {
        let state = empty_state();
        let node = StructureNode {
            id: StructureNodeId::new(),
            title: "Orphan".into(),
            node_type: "chapter".into(),
            parent: Some(StructureNodeId::new()), // doesn't exist
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let result = state.add_structure_node(node);
        assert!(result.is_err());
    }

    #[test]
    fn remove_structure_node_cascades_children() {
        let state = empty_state();
        let parent = StructureNode {
            id: StructureNodeId::new(),
            title: "Part 1".into(),
            node_type: "part".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let parent_id = parent.id.clone();
        let state = state.add_structure_node(parent).unwrap();

        let child = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter 1".into(),
            node_type: "chapter".into(),
            parent: Some(parent_id.clone()),
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let state = state.add_structure_node(child).unwrap();
        assert_eq!(state.structure_count(), 2);

        // Remove parent — should cascade to child
        let new_state = state.remove_structure_node(&parent_id).unwrap();
        assert_eq!(new_state.structure_count(), 0);
    }

    #[test]
    fn remove_nonexistent_structure_node_fails() {
        let state = empty_state();
        let result = state.remove_structure_node(&StructureNodeId::new());
        assert!(result.is_err());
    }

    // =======================================================================
    // T-P.1: Property-based tests (basic)
    // =======================================================================

    #[test]
    fn property_assert_then_retract_returns_to_empty() {
        let state = empty_state();
        let original_hash = state.state_hash();

        let (state, cid) = assert_concept(&state, "test", "definition").unwrap();
        assert_ne!(state.state_hash(), original_hash);

        let (state, _) = state
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: cid,
                    reason: RetractionReason::UserExplicit,
                },
                &ctx(),
            )
            .unwrap();

        // State should be structurally empty again
        assert!(state.is_empty());
        // Hash should match original empty state hash
        assert_eq!(state.state_hash(), original_hash);
    }

    #[test]
    fn property_diff_self_always_empty() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();

        let r = Relation {
            id: RelationId::new(),
            from_concept: c1,
            to_concept: c2,
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let (state, _) = state
            .apply(&EvolutionOperation::Relate { relation: r }, &ctx())
            .unwrap();

        let d = diff::diff(&state, &state);
        assert!(d.is_empty(), "diff(K, K) must always be empty");
    }

    // =======================================================================
    // T-P.6: State reconstruction via replay
    // =======================================================================

    #[test]
    fn state_reconstruction_matches_direct() {
        // Build state directly
        let state = empty_state();
        let c1 = Concept::new("protagonist", "main character");
        let c2 = Concept::new("antagonist", "opposing force");
        let c1_id = c1.id.clone();
        let c2_id = c2.id.clone();

        let ops: Vec<EvolutionOperation> = vec![
            EvolutionOperation::Assert { concept: c1 },
            EvolutionOperation::Assert { concept: c2 },
            EvolutionOperation::Relate {
                relation: Relation {
                    id: RelationId::new(),
                    from_concept: c1_id.clone(),
                    to_concept: c2_id.clone(),
                    relation_type: RelationType::Tension,
                    evidence: vec![],
                    confidence: 1.0,
                source_document: None,
                classification_confidence: None,
                },
            },
        ];

        // Apply sequentially
        let mut direct_state = state.clone();
        for op in &ops {
            direct_state = direct_state.apply(op, &ctx()).unwrap().0;
        }

        // Replay from empty
        let mut replay_state = empty_state();
        for op in &ops {
            replay_state = replay_state.apply(op, &ctx()).unwrap().0;
        }

        assert_eq!(
            direct_state.state_hash(),
            replay_state.state_hash(),
            "replay must produce identical state hash"
        );
    }

    #[test]
    fn replay_determinism_multiple_runs() {
        let c1 = Concept::new("alpha", "first concept");
        let c2 = Concept::new("beta", "second concept");
        let c1_id = c1.id.clone();
        let c2_id = c2.id.clone();

        let relation_id = RelationId::new();
        let ops: Vec<EvolutionOperation> = vec![
            EvolutionOperation::Assert { concept: c1 },
            EvolutionOperation::Assert { concept: c2 },
            EvolutionOperation::Relate {
                relation: Relation {
                    id: relation_id,
                    from_concept: c1_id,
                    to_concept: c2_id,
                    relation_type: RelationType::Enables,
                    evidence: vec![],
                    confidence: 0.9,
                source_document: None,
                classification_confidence: None,
                },
            },
        ];

        let mut hashes = Vec::new();
        for _ in 0..5 {
            let mut state = empty_state();
            for op in &ops {
                state = state.apply(op, &ctx()).unwrap().0;
            }
            hashes.push(state.state_hash());
        }

        // All 5 runs should produce the same hash
        for h in &hashes {
            assert_eq!(h, &hashes[0], "replay must be deterministic");
        }
    }

    // =======================================================================
    // Helper for Phase 2 tests
    // =======================================================================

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
    // T-2.1: Revise
    // =======================================================================

    #[test]
    fn revise_changes_definition() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "protagonist", "main character").unwrap();
        let (state, c2) = assert_concept(&state, "antagonist", "opposing force").unwrap();
        let state = add_contradicts(&state, &c1, &c2);

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Revise {
                    concept_id: c1.clone(),
                    new_definition: "revised main character".into(),
                    conflict_set: vec![c2],
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(
            new_state.concepts[&c1].definition,
            "revised main character"
        );
    }

    #[test]
    fn revise_empty_conflict_set_fails() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "test", "definition").unwrap();

        let result = state.apply(
            &EvolutionOperation::Revise {
                concept_id: c1,
                new_definition: "new def".into(),
                conflict_set: vec![],
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("non-empty conflict_set"));
    }

    #[test]
    fn revise_nonexistent_concept_fails() {
        let state = empty_state();
        let result = state.apply(
            &EvolutionOperation::Revise {
                concept_id: ConceptId::new(),
                new_definition: "new def".into(),
                conflict_set: vec![ConceptId::new()],
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("concept not found"));
    }

    #[test]
    fn revise_nonexistent_conflict_concept_fails() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "test", "definition").unwrap();

        let result = state.apply(
            &EvolutionOperation::Revise {
                concept_id: c1,
                new_definition: "new def".into(),
                conflict_set: vec![ConceptId::new()],
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("concept not found"));
    }

    #[test]
    fn revise_resolves_contradicts_relations() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();
        let state = add_contradicts(&state, &c1, &c2);
        assert_eq!(state.relation_count(), 1);

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Revise {
                    concept_id: c1,
                    new_definition: "revised A".into(),
                    conflict_set: vec![c2],
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        // Contradicts relation should be removed
        assert_eq!(new_state.relation_count(), 0);
    }

    #[test]
    fn revise_preserves_original_state() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();
        let state = add_contradicts(&state, &c1, &c2);
        let original_hash = state.state_hash();

        let (_new_state, _) = state
            .apply(
                &EvolutionOperation::Revise {
                    concept_id: c1,
                    new_definition: "revised A".into(),
                    conflict_set: vec![c2],
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(state.state_hash(), original_hash, "original must not change");
    }

    #[test]
    fn revise_appends_evidence() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();
        let state = add_contradicts(&state, &c1, &c2);

        let evidence = vec![EvidenceRef {
            turn_number: 5,
            text_excerpt: "user contradicted A".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        }];
        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Revise {
                    concept_id: c1.clone(),
                    new_definition: "revised A".into(),
                    conflict_set: vec![c2],
                    evidence,
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(new_state.concepts[&c1].source_evidence.len(), 1);
        assert_eq!(
            new_state.concepts[&c1].source_evidence[0].text_excerpt,
            "user contradicted A"
        );
    }

    // =======================================================================
    // T-2.2: Refine
    // =======================================================================

    #[test]
    fn refine_updates_definition() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "protagonist", "main character").unwrap();

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "the central character who drives the story".into(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(
            new_state.concepts[&cid].definition,
            "the central character who drives the story"
        );
    }

    #[test]
    fn refine_nonexistent_fails() {
        let state = empty_state();
        let result = state.apply(
            &EvolutionOperation::Refine {
                concept_id: ConceptId::new(),
                new_definition: "new def".into(),
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("concept not found"));
    }

    #[test]
    fn refine_superseded_concept_fails() {
        let state = empty_state();
        let concept = Concept {
            id: ConceptId::new(),
            term: "test".into(),
            definition: "old".into(),
            confidence: 1.0,
            status: ConceptStatus::Superseded,
            created_at: chrono::Utc::now(),
            source_evidence: vec![],
        };
        let cid = concept.id.clone();
        let (state, _) = state
            .apply(&EvolutionOperation::Assert { concept }, &ctx())
            .unwrap();

        let result = state.apply(
            &EvolutionOperation::Refine {
                concept_id: cid,
                new_definition: "refined".into(),
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("only Active concepts"));
    }

    #[test]
    fn refine_preserves_original() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "original").unwrap();
        let original_hash = state.state_hash();

        let (_new_state, _) = state
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: cid,
                    new_definition: "refined".into(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(state.state_hash(), original_hash);
    }

    #[test]
    fn refine_appends_evidence() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "original").unwrap();

        let evidence = vec![EvidenceRef {
            turn_number: 3,
            text_excerpt: "more detail added".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        }];
        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Refine {
                    concept_id: cid.clone(),
                    new_definition: "refined".into(),
                    evidence,
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(new_state.concepts[&cid].source_evidence.len(), 1);
    }

    // =======================================================================
    // T-2.3: Restructure
    // =======================================================================

    #[test]
    fn restructure_replaces_structure() {
        let state = empty_state();
        let old_node = StructureNode {
            id: StructureNodeId::new(),
            title: "Old Chapter".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let state = state.add_structure_node(old_node).unwrap();

        let new_node = StructureNode {
            id: StructureNodeId::new(),
            title: "New Part 1".into(),
            node_type: "part".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let new_nid = new_node.id.clone();

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Restructure {
                    old_structure_hash: state.structure_hash(),
                    new_nodes: vec![new_node],
                    justification: "reorganize".into(),
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(new_state.structure_count(), 1);
        assert!(new_state.structure.contains_key(&new_nid));
    }

    #[test]
    fn restructure_hash_mismatch_fails() {
        let state = empty_state();
        let node = StructureNode {
            id: StructureNodeId::new(),
            title: "Chapter".into(),
            node_type: "chapter".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };
        let state = state.add_structure_node(node).unwrap();

        let result = state.apply(
            &EvolutionOperation::Restructure {
                old_structure_hash: Hash::zero(), // wrong hash
                new_nodes: vec![],
                justification: "test".into(),
            },
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("hash mismatch"));
    }

    #[test]
    fn restructure_invalid_structure_fails() {
        let state = empty_state();

        let bad_node = StructureNode {
            id: StructureNodeId::new(),
            title: "Orphan".into(),
            node_type: "chapter".into(),
            parent: Some(StructureNodeId::new()), // dangling parent
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };

        let result = state.apply(
            &EvolutionOperation::Restructure {
                old_structure_hash: state.structure_hash(),
                new_nodes: vec![bad_node],
                justification: "test".into(),
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn restructure_preserves_concepts_and_relations() {
        let state = empty_state();
        let (state, c1) = assert_concept(&state, "A", "concept A").unwrap();
        let (state, c2) = assert_concept(&state, "B", "concept B").unwrap();

        let relation = Relation {
            id: RelationId::new(),
            from_concept: c1,
            to_concept: c2,
            relation_type: RelationType::Tension,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        let (state, _) = state
            .apply(&EvolutionOperation::Relate { relation }, &ctx())
            .unwrap();

        let new_node = StructureNode {
            id: StructureNodeId::new(),
            title: "New Structure".into(),
            node_type: "part".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: vec![],
        };

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Restructure {
                    old_structure_hash: state.structure_hash(),
                    new_nodes: vec![new_node],
                    justification: "reorganize".into(),
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(new_state.concept_count(), 2);
        assert_eq!(new_state.relation_count(), 1);
    }

    // =======================================================================
    // T-2.5: Evolution record creation
    // =======================================================================

    #[test]
    fn apply_produces_evolution_record() {
        let state = empty_state();
        let concept = Concept::new("test", "definition");
        let (_, record) = state
            .apply(
                &EvolutionOperation::Assert { concept },
                &ctx(),
            )
            .unwrap();

        assert_eq!(record.source, OperationSource::UserExplicit);
        assert_ne!(record.chain_hash, Hash::zero());
    }

    #[test]
    fn record_prior_hash_matches() {
        let state = empty_state();
        let prior_hash = state.state_hash();
        let concept = Concept::new("test", "definition");
        let (_, record) = state
            .apply(
                &EvolutionOperation::Assert { concept },
                &ctx(),
            )
            .unwrap();

        assert_eq!(record.prior_state_hash, prior_hash);
    }

    #[test]
    fn record_resulting_hash_matches() {
        let state = empty_state();
        let concept = Concept::new("test", "definition");
        let (new_state, record) = state
            .apply(
                &EvolutionOperation::Assert { concept },
                &ctx(),
            )
            .unwrap();

        assert_eq!(record.resulting_state_hash, new_state.state_hash());
    }

    #[test]
    fn record_has_correct_agm_type() {
        let state = empty_state();

        // Assert → Expansion
        let concept = Concept::new("test", "def");
        let cid = concept.id.clone();
        let (state2, record) = state
            .apply(
                &EvolutionOperation::Assert { concept },
                &ctx(),
            )
            .unwrap();
        assert_eq!(record.justification.agm_type, AgmType::Expansion);

        // Retract → Contraction
        let (_, record) = state2
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: cid,
                    reason: RetractionReason::UserExplicit,
                },
                &ctx(),
            )
            .unwrap();
        assert_eq!(record.justification.agm_type, AgmType::Contraction);
    }

    #[test]
    fn record_has_correct_minimality() {
        let state = empty_state();
        let concept = Concept::new("test", "definition");
        let (_, record) = state
            .apply(
                &EvolutionOperation::Assert { concept },
                &ctx(),
            )
            .unwrap();

        assert_eq!(record.justification.minimality_score, 1.0);
    }

    #[test]
    fn record_chain_hash_deterministic_with_fixed_timestamp() {
        let state = empty_state();
        let concept = Concept::new("test", "definition");
        let fixed_ts = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let context = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: Some(fixed_ts),
        };

        let (_, record1) = state
            .apply(
                &EvolutionOperation::Assert {
                    concept: concept.clone(),
                },
                &context,
            )
            .unwrap();
        let (_, record2) = state
            .apply(
                &EvolutionOperation::Assert { concept },
                &context,
            )
            .unwrap();

        assert_eq!(record1.chain_hash, record2.chain_hash);
    }

    #[test]
    fn recompute_chain_hash_matches_original() {
        let state = empty_state();
        let concept = Concept::new("test_recompute", "verifying recompute");
        let (_, record) = state
            .apply(
                &EvolutionOperation::Assert { concept },
                &ctx(),
            )
            .unwrap();

        let recomputed = recompute_chain_hash(&record, &Hash::zero());
        assert_eq!(
            record.chain_hash, recomputed,
            "recompute_chain_hash must match the original"
        );
    }

    // =======================================================================
    // Merge
    // =======================================================================

    #[test]
    fn merge_two_concepts_succeeds() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "consciousness", "state of awareness").unwrap();
        let (state, id_b) =
            assert_concept(&state, "awareness", "being cognizant of environment").unwrap();
        assert_eq!(state.concept_count(), 2);

        let (new_state, record) = state
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![id_a.clone(), id_b.clone()],
                    merged_term: "conscious awareness".into(),
                    merged_definition: "unified state of being cognizant".into(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        // 3 concepts: 2 superseded + 1 new
        assert_eq!(new_state.concept_count(), 3);
        assert_eq!(new_state.concepts[&id_a].status, ConceptStatus::Superseded);
        assert_eq!(new_state.concepts[&id_b].status, ConceptStatus::Superseded);

        // Find the merged concept
        let merged = new_state
            .concepts
            .values()
            .find(|c| c.term == "conscious awareness")
            .expect("merged concept should exist");
        assert_eq!(merged.status, ConceptStatus::Active);
        assert_eq!(merged.definition, "unified state of being cognizant");

        // DerivesFrom relations created
        assert_eq!(new_state.relation_count(), 2);
        for r in new_state.relations.values() {
            assert_eq!(r.relation_type, RelationType::DerivesFrom);
            assert_eq!(r.from_concept, merged.id);
            assert!(r.to_concept == id_a || r.to_concept == id_b);
        }

        // Record has correct AGM type
        assert_eq!(record.justification.agm_type, AgmType::Revision);
    }

    #[test]
    fn merge_preserves_original_state() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "alpha", "first").unwrap();
        let (state, id_b) = assert_concept(&state, "beta", "second").unwrap();
        let original_hash = state.state_hash();

        let _result = state
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![id_a, id_b],
                    merged_term: "combined".into(),
                    merged_definition: "both".into(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(state.state_hash(), original_hash);
        assert_eq!(state.concept_count(), 2);
    }

    #[test]
    fn merge_combines_evidence() {
        let state = empty_state();
        let mut c1 = Concept::new("c1", "def1");
        c1.source_evidence.push(EvidenceRef {
            turn_number: 1,
            text_excerpt: "evidence 1".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        });
        let id1 = c1.id.clone();
        let (state, _) = state
            .apply(&EvolutionOperation::Assert { concept: c1 }, &ctx())
            .unwrap();

        let mut c2 = Concept::new("c2", "def2");
        c2.source_evidence.push(EvidenceRef {
            turn_number: 2,
            text_excerpt: "evidence 2".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        });
        let id2 = c2.id.clone();
        let (state, _) = state
            .apply(&EvolutionOperation::Assert { concept: c2 }, &ctx())
            .unwrap();

        let merge_evidence = vec![EvidenceRef {
            turn_number: 3,
            text_excerpt: "merge justification".into(),
            source: None,
            byte_start: None,
            byte_end: None,
            span_sha256: None,
            extractor: None,
        }];

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![id1, id2],
                    merged_term: "merged".into(),
                    merged_definition: "combined def".into(),
                    evidence: merge_evidence,
                },
                &ctx(),
            )
            .unwrap();

        let merged = new_state
            .concepts
            .values()
            .find(|c| c.term == "merged")
            .unwrap();
        // 3 pieces of evidence: merge_evidence + c1_evidence + c2_evidence
        assert_eq!(merged.source_evidence.len(), 3);
    }

    #[test]
    fn merge_fewer_than_two_fails() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "solo", "only one").unwrap();

        let result = state.apply(
            &EvolutionOperation::Merge {
                concept_ids: vec![id_a],
                merged_term: "merged".into(),
                merged_definition: "def".into(),
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn merge_nonexistent_concept_fails() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "exists", "real concept").unwrap();
        let fake_id = ConceptId::new();

        let result = state.apply(
            &EvolutionOperation::Merge {
                concept_ids: vec![id_a, fake_id],
                merged_term: "merged".into(),
                merged_definition: "def".into(),
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn merge_superseded_concept_fails() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "a", "def a").unwrap();
        let (state, id_b) = assert_concept(&state, "b", "def b").unwrap();
        let (state, id_c) = assert_concept(&state, "c", "def c").unwrap();

        // Merge a+b first
        let (state, _) = state
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![id_a.clone(), id_b],
                    merged_term: "ab".into(),
                    merged_definition: "def ab".into(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        // Now try to merge superseded 'a' with 'c' — should fail
        let result = state.apply(
            &EvolutionOperation::Merge {
                concept_ids: vec![id_a, id_c],
                merged_term: "ac".into(),
                merged_definition: "def ac".into(),
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn merge_duplicate_term_fails() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "a", "def a").unwrap();
        let (state, id_b) = assert_concept(&state, "b", "def b").unwrap();
        let (state, _) = assert_concept(&state, "existing", "already here").unwrap();

        let result = state.apply(
            &EvolutionOperation::Merge {
                concept_ids: vec![id_a, id_b],
                merged_term: "existing".into(),
                merged_definition: "def".into(),
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn merge_chain_hash_is_deterministic() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "x", "def x").unwrap();
        let (state, id_b) = assert_concept(&state, "y", "def y").unwrap();

        let ts = chrono::Utc::now();
        let ctx1 = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: Some(ts),
        };
        let ctx2 = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: Some(ts),
        };

        let op = EvolutionOperation::Merge {
            concept_ids: vec![id_a, id_b],
            merged_term: "xy".into(),
            merged_definition: "merged".into(),
            evidence: vec![],
        };

        let (s1, r1) = state.apply(&op, &ctx1).unwrap();
        let (s2, r2) = state.apply(&op, &ctx2).unwrap();

        // This test is named for determinism and used to assert only that recompute matched what
        // it had just stored — true of ANY record, including a nondeterministic one. Its comment
        // read "Chain hashes differ because the merged concept gets a random ConceptId", which
        // documented the defect as expected behaviour, so an auditor reading the suite would have
        // concluded the nondeterminism was intended. It now asserts what its name claims.
        assert_eq!(s1.state_hash(), s2.state_hash(), "same Merge on same state -> two states");
        assert_eq!(r1.chain_hash, r2.chain_hash, "same Merge on same state -> two chain hashes");
        assert_eq!(
            r1.resulting_state_hash, r2.resulting_state_hash,
            "the attested resulting state must be reproducible"
        );

        // ...and the recompute check the old test did keep.
        assert_eq!(r1.chain_hash, recompute_chain_hash(&r1, &Hash::zero()));
        assert_eq!(r2.chain_hash, recompute_chain_hash(&r2, &Hash::zero()));
    }

    /// Derived identity is a FROZEN part of the hash contract.
    ///
    /// The domain tag strings ("sagrada.op.merge.concept.v1" and friends) and the length-prefixed
    /// framing determine every id Merge and Split will ever mint. Renaming a tag or reordering a
    /// seed field silently moves every future Merge hash, with nothing else to notice. This pins the
    /// derivation to a constant so that change cannot be accidental.
    ///
    /// It also demonstrates the property that made the fix possible: the id is a pure function of
    /// data the record ALREADY carries, so it is stable across processes, builds and machines —
    /// unlike `Uuid::new_v4()`, and unlike the wall clock.
    #[test]
    fn derived_identity_is_frozen_and_machine_independent() {
        let prior = Hash([0x11; 32]);
        let a = ConceptId::from_uuid(uuid::Uuid::from_bytes([1u8; 16]));
        let b = ConceptId::from_uuid(uuid::Uuid::from_bytes([2u8; 16]));

        let merged = serialization::derive_uuid(
            "sagrada.op.merge.concept.v1",
            &[
                prior.as_bytes(),
                b"ab",
                b"merged def",
                a.0.as_bytes(),
                b.0.as_bytes(),
            ],
        );
        assert_eq!(
            merged.to_string(),
            "66ad07a7-c7eb-85cf-9b4d-97875999f27e",
            "DERIVATION CHANGED — every future Merge hash moves"
        );

        // Length prefixing makes concatenation injective: ("ab","c") must not collide with ("a","bc")
        assert_ne!(
            serialization::derive_uuid("d", &[b"ab", b"c"]),
            serialization::derive_uuid("d", &[b"a", b"bc"]),
            "field concatenation is not injective"
        );
        // Domain separation: the same seed under two tags must not collide.
        assert_ne!(
            serialization::derive_uuid("sagrada.op.merge.concept.v1", &[prior.as_bytes()]),
            serialization::derive_uuid("sagrada.op.merge.derivesfrom.v1", &[prior.as_bytes()]),
            "domain tags do not separate"
        );
        // RFC 9562 version 8 (custom) — a derived id is visibly not random.
        assert_eq!(merged.get_version_num(), 8);
    }

    /// An N-way Merge and an N-way Split must mint pairwise-distinct ids.
    #[test]
    fn derived_ids_are_pairwise_distinct() {
        let ctx = ApplyContext {
            source: OperationSource::UserExplicit,
            previous_chain_hash: Hash::zero(),
            timestamp: Some(
                chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
        };
        let mut state = empty_state();
        let mut ids = vec![];
        for i in 0..6 {
            let (s, id) = assert_concept(&state, &format!("c{i}"), "d").unwrap();
            state = s;
            ids.push(id);
        }
        let (merged_state, _) = state
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: ids.clone(),
                    merged_term: "all".into(),
                    merged_definition: "m".into(),
                    evidence: vec![],
                },
                &ctx,
            )
            .unwrap();
        let target = merged_state
            .concepts
            .values()
            .find(|c| c.term == "all")
            .unwrap()
            .id
            .clone();
        let children: Vec<(String, String)> = (0..12)
            .map(|i| (format!("child{i}"), format!("d{i}")))
            .collect();
        let (split_state, _) = merged_state
            .apply(
                &EvolutionOperation::Split {
                    concept_id: target,
                    new_concepts: children.clone(),
                    evidence: vec![],
                },
                &ctx,
            )
            .unwrap();

        let cids: std::collections::BTreeSet<_> = split_state.concepts.keys().collect();
        assert_eq!(cids.len(), split_state.concepts.len(), "duplicate ConceptId minted");
        let rids: std::collections::BTreeSet<_> = split_state.relations.keys().collect();
        assert_eq!(rids.len(), split_state.relations.len(), "duplicate RelationId minted");
        assert_eq!(
            split_state.relations.len(),
            6 + 12,
            "expected one DerivesFrom edge per merge source and per split child"
        );
    }

    // =======================================================================
    // Reinforce
    // =======================================================================

    #[test]
    fn reinforce_bumps_confidence() {
        let state = empty_state();
        let (state, cid) =
            assert_concept(&state, "reinforced_concept", "a concept to reinforce").unwrap();
        assert_eq!(state.concepts[&cid].confidence, 1.0);

        // Confidence is already 1.0, so bump should cap at 1.0
        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Reinforce {
                    concept_id: cid.clone(),
                    evidence: vec![EvidenceRef {
                        turn_number: 5,
                        text_excerpt: "user confirms".into(),
                        source: None,
                        byte_start: None,
                        byte_end: None,
                        span_sha256: None,
                        extractor: None,
                    }],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(new_state.concepts[&cid].confidence, 1.0);
        assert_eq!(new_state.concepts[&cid].source_evidence.len(), 1);
    }

    #[test]
    fn reinforce_adds_evidence() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "def").unwrap();

        let evidence = vec![
            EvidenceRef {
                turn_number: 1,
                text_excerpt: "first".into(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: None,
                extractor: None,
            },
            EvidenceRef {
                turn_number: 2,
                text_excerpt: "second".into(),
                source: None,
                byte_start: None,
                byte_end: None,
                span_sha256: None,
                extractor: None,
            },
        ];

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Reinforce {
                    concept_id: cid.clone(),
                    evidence,
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(new_state.concepts[&cid].source_evidence.len(), 2);
    }

    #[test]
    fn reinforce_preserves_definition() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "stable", "original definition").unwrap();

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Reinforce {
                    concept_id: cid.clone(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(
            new_state.concepts[&cid].definition,
            "original definition"
        );
        assert_eq!(new_state.concepts[&cid].term, "stable");
    }

    #[test]
    fn reinforce_changes_state_hash() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "def").unwrap();
        let hash_before = state.state_hash();

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Reinforce {
                    concept_id: cid,
                    evidence: vec![EvidenceRef {
                        turn_number: 10,
                        text_excerpt: "user reconfirmed".into(),
                        source: None,
                        byte_start: None,
                        byte_end: None,
                        span_sha256: None,
                        extractor: None,
                    }],
                },
                &ctx(),
            )
            .unwrap();

        assert_ne!(hash_before, new_state.state_hash());
    }

    #[test]
    fn reinforce_nonexistent_fails() {
        let state = empty_state();
        let fake_id = ConceptId::new();

        let result = state.apply(
            &EvolutionOperation::Reinforce {
                concept_id: fake_id,
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn reinforce_superseded_fails() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "soon_gone", "will be retracted").unwrap();

        // Retract it first
        let (state, _) = state
            .apply(
                &EvolutionOperation::Retract {
                    concept_id: cid.clone(),
                    reason: RetractionReason::UserExplicit,
                },
                &ctx(),
            )
            .unwrap();

        // Try to reinforce the retracted concept
        let result = state.apply(
            &EvolutionOperation::Reinforce {
                concept_id: cid,
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn reinforce_has_correct_agm_type() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "def").unwrap();

        let (_, record) = state
            .apply(
                &EvolutionOperation::Reinforce {
                    concept_id: cid,
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(record.justification.agm_type, AgmType::Expansion);
        assert_eq!(record.justification.minimality_score, 1.0);
    }

    #[test]
    fn reinforce_preserves_original_state() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "def").unwrap();
        let original_hash = state.state_hash();

        let _ = state
            .apply(
                &EvolutionOperation::Reinforce {
                    concept_id: cid,
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(state.state_hash(), original_hash);
    }

    // =======================================================================
    // Split
    // =======================================================================

    #[test]
    fn split_concept_into_two() {
        let state = empty_state();
        let (state, cid) =
            assert_concept(&state, "ai ethics", "ethical considerations in AI").unwrap();

        let (new_state, record) = state
            .apply(
                &EvolutionOperation::Split {
                    concept_id: cid.clone(),
                    new_concepts: vec![
                        ("ai safety".into(), "preventing AI harm".into()),
                        ("ai fairness".into(), "ensuring equitable AI".into()),
                    ],
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        // 3 concepts: 1 superseded + 2 new
        assert_eq!(new_state.concept_count(), 3);
        assert_eq!(new_state.concepts[&cid].status, ConceptStatus::Superseded);

        let safety = new_state
            .concepts
            .values()
            .find(|c| c.term == "ai safety")
            .expect("safety concept should exist");
        assert_eq!(safety.status, ConceptStatus::Active);

        let fairness = new_state
            .concepts
            .values()
            .find(|c| c.term == "ai fairness")
            .expect("fairness concept should exist");
        assert_eq!(fairness.status, ConceptStatus::Active);

        // 2 DerivesFrom relations: each new concept derives from original
        assert_eq!(new_state.relation_count(), 2);
        for r in new_state.relations.values() {
            assert_eq!(r.relation_type, RelationType::DerivesFrom);
            assert_eq!(r.to_concept, cid);
            assert!(r.from_concept == safety.id || r.from_concept == fairness.id);
        }

        assert_eq!(record.justification.agm_type, AgmType::Revision);
    }

    #[test]
    fn split_preserves_original_state() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "broad", "broad concept").unwrap();
        let original_hash = state.state_hash();

        let _ = state
            .apply(
                &EvolutionOperation::Split {
                    concept_id: cid,
                    new_concepts: vec![
                        ("narrow_a".into(), "def a".into()),
                        ("narrow_b".into(), "def b".into()),
                    ],
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        assert_eq!(state.state_hash(), original_hash);
    }

    #[test]
    fn split_fewer_than_two_fails() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "test", "def").unwrap();

        let result = state.apply(
            &EvolutionOperation::Split {
                concept_id: cid,
                new_concepts: vec![("only_one".into(), "def".into())],
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn split_nonexistent_concept_fails() {
        let state = empty_state();
        let fake_id = ConceptId::new();

        let result = state.apply(
            &EvolutionOperation::Split {
                concept_id: fake_id,
                new_concepts: vec![
                    ("a".into(), "def a".into()),
                    ("b".into(), "def b".into()),
                ],
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn split_superseded_concept_fails() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "a", "def a").unwrap();
        let (state, id_b) = assert_concept(&state, "b", "def b").unwrap();

        // Merge a+b — 'a' becomes superseded
        let (state, _) = state
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![id_a.clone(), id_b],
                    merged_term: "ab".into(),
                    merged_definition: "def ab".into(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        // Try to split the superseded concept
        let result = state.apply(
            &EvolutionOperation::Split {
                concept_id: id_a,
                new_concepts: vec![
                    ("x".into(), "def x".into()),
                    ("y".into(), "def y".into()),
                ],
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn split_duplicate_term_with_existing_fails() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "broad", "broad concept").unwrap();
        let (state, _) = assert_concept(&state, "existing", "already here").unwrap();

        let result = state.apply(
            &EvolutionOperation::Split {
                concept_id: cid,
                new_concepts: vec![
                    ("existing".into(), "conflicts".into()),
                    ("new_one".into(), "new".into()),
                ],
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn split_duplicate_terms_among_new_concepts_fails() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "broad", "broad concept").unwrap();

        let result = state.apply(
            &EvolutionOperation::Split {
                concept_id: cid,
                new_concepts: vec![
                    ("same_name".into(), "def 1".into()),
                    ("same_name".into(), "def 2".into()),
                ],
                evidence: vec![],
            },
            &ctx(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn split_into_three() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "broad", "broad concept").unwrap();

        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Split {
                    concept_id: cid.clone(),
                    new_concepts: vec![
                        ("a".into(), "def a".into()),
                        ("b".into(), "def b".into()),
                        ("c".into(), "def c".into()),
                    ],
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        // 4 concepts: 1 superseded + 3 new
        assert_eq!(new_state.concept_count(), 4);
        assert_eq!(new_state.relation_count(), 3);
    }

    #[test]
    fn split_chain_hash_verifiable() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "broad", "broad concept").unwrap();

        let (_, record) = state
            .apply(
                &EvolutionOperation::Split {
                    concept_id: cid,
                    new_concepts: vec![
                        ("a".into(), "def a".into()),
                        ("b".into(), "def b".into()),
                    ],
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        let recomputed = recompute_chain_hash(&record, &Hash::zero());
        assert_eq!(record.chain_hash, recomputed);
    }

    // =======================================================================
    // Cross-operation: Merge + Split + Reinforce combinations
    // =======================================================================

    #[test]
    fn reinforce_then_merge() {
        let state = empty_state();
        let (state, id_a) = assert_concept(&state, "a", "def a").unwrap();
        let (state, id_b) = assert_concept(&state, "b", "def b").unwrap();

        // Reinforce 'a'
        let (state, _) = state
            .apply(
                &EvolutionOperation::Reinforce {
                    concept_id: id_a.clone(),
                    evidence: vec![EvidenceRef {
                        turn_number: 5,
                        text_excerpt: "confirmed a".into(),
                        source: None,
                        byte_start: None,
                        byte_end: None,
                        span_sha256: None,
                        extractor: None,
                    }],
                },
                &ctx(),
            )
            .unwrap();

        // Now merge — reinforced evidence should be included
        let (new_state, _) = state
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![id_a, id_b],
                    merged_term: "ab".into(),
                    merged_definition: "combined".into(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        let merged = new_state
            .concepts
            .values()
            .find(|c| c.term == "ab")
            .unwrap();
        // The reinforcement evidence was on 'a', so it should be in the merged concept
        assert!(merged.source_evidence.len() >= 1);
    }

    #[test]
    fn split_then_merge_back() {
        let state = empty_state();
        let (state, cid) = assert_concept(&state, "broad", "broad definition").unwrap();

        // Split
        let (state, _) = state
            .apply(
                &EvolutionOperation::Split {
                    concept_id: cid,
                    new_concepts: vec![
                        ("narrow_a".into(), "def a".into()),
                        ("narrow_b".into(), "def b".into()),
                    ],
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        // Find the new concept IDs
        let id_a = state
            .concepts
            .values()
            .find(|c| c.term == "narrow_a")
            .unwrap()
            .id
            .clone();
        let id_b = state
            .concepts
            .values()
            .find(|c| c.term == "narrow_b")
            .unwrap()
            .id
            .clone();

        // Merge them back
        let (final_state, _) = state
            .apply(
                &EvolutionOperation::Merge {
                    concept_ids: vec![id_a, id_b],
                    merged_term: "reunited".into(),
                    merged_definition: "back together".into(),
                    evidence: vec![],
                },
                &ctx(),
            )
            .unwrap();

        // Original (superseded) + 2 split (now superseded) + 1 merged = 4
        assert_eq!(final_state.concept_count(), 4);
        let active: Vec<_> = final_state
            .concepts
            .values()
            .filter(|c| c.status == ConceptStatus::Active)
            .collect();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].term, "reunited");
    }

    /// Revise must refuse a non-Active target, like every other content-writing operation.
    ///
    /// The status guard was present on Refine, Reinforce, Merge and Split, and missing here — on
    /// the operation whose entire job is rewriting a belief. So a Superseded concept's definition
    /// could be silently rewritten, and that text then surfaced through `concept_history` while
    /// `check_success` reported Satisfied. Asserted over BOTH non-Active statuses, since covering
    /// one member of the class is how the original gap survived.
    #[test]
    fn revise_refuses_a_non_active_concept() {
        for status in [ConceptStatus::Superseded, ConceptStatus::Coexisting] {
            let state = empty_state();
            let (mut state, a) = assert_concept(&state, "a", "def a").unwrap();
            let (state2, b) = assert_concept(&state, "b", "def b").unwrap();
            state = state2;
            state.concepts.get_mut(&a).unwrap().status = status.clone();
            state.invalidate_canon(); // doctored in place after apply(): drop the fragment cache

            let err = state
                .apply(
                    &EvolutionOperation::Revise {
                        concept_id: a.clone(),
                        new_definition: "REWRITTEN".into(),
                        conflict_set: vec![b],
                        evidence: vec![],
                    },
                    &ctx(),
                )
                .expect_err(&format!("Revise accepted a {status:?} concept"));
            assert!(matches!(err, EngineError::ConflictDetected(_)), "{err:?}");
            assert_eq!(
                state.concepts[&a].definition, "def a",
                "the definition must be untouched after a refused Revise"
            );
        }
    }

    /// `apply()` must never produce a state its own AGM closure check rejects.
    ///
    /// `agm::check_closure` treats a structure node referencing a nonexistent concept as a closure
    /// VIOLATION, but neither structure write path enforced it — so a legal Restructure drove the
    /// operator into a state its own checker called invalid. Closure is a property the operator is
    /// supposed to GUARANTEE, not merely detect afterwards.
    #[test]
    fn structure_writes_cannot_dangle_a_concept_ref() {
        let state = empty_state();
        let (state, real) = assert_concept(&state, "a", "def a").unwrap();
        let ghost = ConceptId::new();

        let node = |refs: Vec<ConceptId>| StructureNode {
            id: StructureNodeId::new(),
            title: "Section".into(),
            node_type: "section".into(),
            parent: None,
            position: 0,
            content_hash: Hash::zero(),
            concept_refs: refs,
        };

        // Restructure
        let err = state
            .apply(
                &EvolutionOperation::Restructure {
                    old_structure_hash: state.structure_hash(),
                    new_nodes: vec![node(vec![ghost.clone()])],
                    justification: "j".into(),
                },
                &ctx(),
            )
            .expect_err("Restructure accepted a dangling concept_ref");
        assert!(matches!(err, EngineError::InvalidStructure(_)), "{err:?}");

        // add_structure_node
        assert!(
            state.add_structure_node(node(vec![ghost])).is_err(),
            "add_structure_node accepted a dangling concept_ref"
        );

        // A REAL ref still works, through both paths — the guard must not refuse valid writes.
        let ok = state
            .apply(
                &EvolutionOperation::Restructure {
                    old_structure_hash: state.structure_hash(),
                    new_nodes: vec![node(vec![real.clone()])],
                    justification: "j".into(),
                },
                &ctx(),
            )
            .expect("a resolvable concept_ref must be accepted")
            .0;
        assert_eq!(ok.structure.len(), 1);
        assert!(state.add_structure_node(node(vec![real])).is_ok());
    }

    /// And the guarantee stated as a property: every state `apply()` yields satisfies closure.
    #[test]
    fn apply_never_yields_a_closure_violation() {
        let state = empty_state();
        let (state, a) = assert_concept(&state, "a", "def a").unwrap();
        let (state, b) = assert_concept(&state, "b", "def b").unwrap();

        let ops = vec![
            EvolutionOperation::Relate {
                relation: Relation::new(a.clone(), b.clone(), RelationType::DerivesFrom, 1.0),
            },
            EvolutionOperation::Refine {
                concept_id: a.clone(),
                new_definition: "refined".into(),
                evidence: vec![],
            },
            EvolutionOperation::Restructure {
                old_structure_hash: state.structure_hash(),
                new_nodes: vec![StructureNode {
                    id: StructureNodeId::new(),
                    title: "S".into(),
                    node_type: "section".into(),
                    parent: None,
                    position: 0,
                    content_hash: Hash::zero(),
                    concept_refs: vec![a.clone(), b.clone()],
                }],
                justification: "j".into(),
            },
            EvolutionOperation::Merge {
                concept_ids: vec![a, b],
                merged_term: "ab".into(),
                merged_definition: "m".into(),
                evidence: vec![],
            },
        ];
        let mut cur = state;
        for op in ops {
            if let Ok((next, _)) = cur.apply(&op, &ctx()) {
                let report = crate::agm::check_agm_compliance(&cur, &op, &next);
                assert!(
                    !matches!(report.closure, crate::agm::PostulateResult::Violated(_)),
                    "apply() produced a closure violation for {op:?}: {:?}",
                    report.closure
                );
                cur = next;
            }
        }
    }
}
