//! Cross-document epistemic graph.
//!
//! Wraps multiple `KnowledgeState` instances (one per document) and provides
//! cross-document relation queries, evidence chain traversal, and coherence
//! verification.
//!
//! This is the core data structure for the Sagrada epistemic retrieval system.
//! Nodes are concepts from individual documents. Edges include both within-document
//! relations (from each document's KnowledgeState) and cross-document relations
//! (classified by the DeBERTa relation detector at ingestion time).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::*;

// ---------------------------------------------------------------------------
// Cross-document edge
// ---------------------------------------------------------------------------

/// A typed epistemic relation between concepts in different documents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossDocumentEdge {
    pub id: RelationId,
    /// Source document containing `from_concept`.
    pub from_document: String,
    pub from_concept: ConceptId,
    /// Target document containing `to_concept`.
    pub to_document: String,
    pub to_concept: ConceptId,
    /// The epistemic relation type (from 11-class detector).
    pub relation_type: RelationType,
    /// Classification confidence from the relation detector.
    pub confidence: f64,
    /// The source text that was classified (from_concept's definition or text).
    pub from_text: String,
    /// The target text that was classified.
    pub to_text: String,
}

// ---------------------------------------------------------------------------
// Epistemic graph
// ---------------------------------------------------------------------------

/// A cross-document epistemic graph.
///
/// Contains multiple documents' knowledge states plus typed edges between them.
/// Supports typed retrieval, evidence chain traversal, and coherence verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpistemicGraph {
    /// Per-document knowledge states.
    documents: BTreeMap<String, KnowledgeState>,
    /// Cross-document typed edges.
    cross_edges: Vec<CrossDocumentEdge>,
}

impl EpistemicGraph {
    pub fn new() -> Self {
        Self {
            documents: BTreeMap::new(),
            cross_edges: Vec::new(),
        }
    }

    // -----------------------------------------------------------------------
    // Document management
    // -----------------------------------------------------------------------

    /// Add a document's knowledge state to the graph.
    pub fn add_document(&mut self, doc_id: String, state: KnowledgeState) {
        self.documents.insert(doc_id, state);
    }

    /// Get a document's knowledge state.
    pub fn document(&self, doc_id: &str) -> Option<&KnowledgeState> {
        self.documents.get(doc_id)
    }

    /// Number of documents in the graph.
    pub fn document_count(&self) -> usize {
        self.documents.len()
    }

    /// All document IDs.
    pub fn document_ids(&self) -> Vec<&String> {
        self.documents.keys().collect()
    }

    // -----------------------------------------------------------------------
    // Cross-document edges
    // -----------------------------------------------------------------------

    /// Add a cross-document edge.
    pub fn add_cross_edge(&mut self, edge: CrossDocumentEdge) {
        self.cross_edges.push(edge);
    }

    /// Add multiple cross-document edges.
    pub fn add_cross_edges(&mut self, edges: Vec<CrossDocumentEdge>) {
        self.cross_edges.extend(edges);
    }

    /// Total number of cross-document edges.
    pub fn cross_edge_count(&self) -> usize {
        self.cross_edges.len()
    }

    // -----------------------------------------------------------------------
    // Typed retrieval
    // -----------------------------------------------------------------------

    /// Find all cross-document edges of a specific type.
    pub fn cross_edges_of_type(&self, relation_type: &RelationType) -> Vec<&CrossDocumentEdge> {
        self.cross_edges
            .iter()
            .filter(|e| &e.relation_type == relation_type)
            .collect()
    }

    /// Find all documents that SUPPORT content in a given document.
    pub fn documents_supporting(&self, doc_id: &str) -> Vec<(&str, f64)> {
        let mut supporters = BTreeMap::new();
        for edge in &self.cross_edges {
            if edge.to_document == doc_id && edge.relation_type.is_constructive() {
                let entry = supporters
                    .entry(edge.from_document.as_str())
                    .or_insert(0.0_f64);
                *entry = entry.max(edge.confidence);
            }
        }
        supporters.into_iter().collect()
    }

    /// Find all documents that CONTRADICT content in a given document.
    pub fn documents_contradicting(&self, doc_id: &str) -> Vec<(&str, f64)> {
        let mut contradictors = BTreeMap::new();
        for edge in &self.cross_edges {
            if (edge.to_document == doc_id || edge.from_document == doc_id)
                && edge.relation_type.is_tensional()
            {
                let other = if edge.from_document == doc_id {
                    edge.to_document.as_str()
                } else {
                    edge.from_document.as_str()
                };
                let entry = contradictors.entry(other).or_insert(0.0_f64);
                *entry = entry.max(edge.confidence);
            }
        }
        contradictors.into_iter().collect()
    }

    /// Find all cross-document edges involving a specific concept.
    pub fn edges_for_concept(&self, concept_id: &ConceptId) -> Vec<&CrossDocumentEdge> {
        self.cross_edges
            .iter()
            .filter(|e| &e.from_concept == concept_id || &e.to_concept == concept_id)
            .collect()
    }

    /// Trace an evidence chain across documents.
    ///
    /// Follows constructive cross-document edges from a starting concept
    /// to find chains of support/explanation up to `max_depth` hops.
    pub fn trace_evidence(
        &self,
        start_concept: &ConceptId,
        max_depth: usize,
    ) -> Vec<Vec<&CrossDocumentEdge>> {
        let mut chains: Vec<Vec<&CrossDocumentEdge>> = Vec::new();
        let mut stack: Vec<(ConceptId, Vec<usize>)> = vec![(start_concept.clone(), vec![])];

        while let Some((current, path_indices)) = stack.pop() {
            if path_indices.len() >= max_depth {
                if !path_indices.is_empty() {
                    let chain: Vec<&CrossDocumentEdge> =
                        path_indices.iter().map(|&i| &self.cross_edges[i]).collect();
                    chains.push(chain);
                }
                continue;
            }

            let mut found_next = false;
            for (i, edge) in self.cross_edges.iter().enumerate() {
                if edge.from_concept == current
                    && edge.relation_type.is_constructive()
                    && !path_indices.contains(&i)
                {
                    let mut new_path = path_indices.clone();
                    new_path.push(i);
                    stack.push((edge.to_concept.clone(), new_path));
                    found_next = true;
                }
            }

            // If no more hops, save the current chain
            if !found_next && !path_indices.is_empty() {
                let chain: Vec<&CrossDocumentEdge> =
                    path_indices.iter().map(|&i| &self.cross_edges[i]).collect();
                chains.push(chain);
            }
        }

        chains
    }

    // -----------------------------------------------------------------------
    // Coherence verification
    // -----------------------------------------------------------------------

    /// Verify coherence of a set of documents.
    ///
    /// Returns all contradiction edges between the specified documents.
    pub fn verify_coherence(&self, doc_ids: &[&str]) -> VerificationResult {
        let doc_set: std::collections::HashSet<&str> = doc_ids.iter().copied().collect();
        let mut contradictions = Vec::new();
        let mut supports = Vec::new();

        for edge in &self.cross_edges {
            let from_in = doc_set.contains(edge.from_document.as_str());
            let to_in = doc_set.contains(edge.to_document.as_str());
            if from_in && to_in {
                if edge.relation_type.is_tensional() {
                    contradictions.push(edge.clone());
                } else if edge.relation_type.is_constructive() {
                    supports.push(edge.clone());
                }
            }
        }

        let n_constructive = supports.len();
        let n_tensional = contradictions.len();
        let total = n_constructive + n_tensional;
        let coherence_score = if total > 0 {
            n_constructive as f64 / total as f64
        } else {
            1.0 // No edges = no contradictions = coherent
        };

        VerificationResult {
            coherent: contradictions.is_empty(),
            coherence_score,
            contradictions,
            n_constructive,
            n_tensional,
        }
    }

    // -----------------------------------------------------------------------
    // Statistics
    // -----------------------------------------------------------------------

    /// Get relation type distribution across all cross-document edges.
    pub fn relation_distribution(&self) -> BTreeMap<RelationType, usize> {
        let mut dist = BTreeMap::new();
        for edge in &self.cross_edges {
            *dist.entry(edge.relation_type.clone()).or_insert(0) += 1;
        }
        dist
    }

    /// Total concepts across all documents.
    pub fn total_concept_count(&self) -> usize {
        self.documents.values().map(|s| s.concept_count()).sum()
    }

    /// Total within-document relations.
    pub fn total_within_doc_relations(&self) -> usize {
        self.documents.values().map(|s| s.relation_count()).sum()
    }
}

impl Default for EpistemicGraph {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Verification result
// ---------------------------------------------------------------------------

/// Result of coherence verification across documents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    /// Whether the document set is coherent (no contradictions).
    pub coherent: bool,
    /// Coherence score: constructive / (constructive + tensional). 1.0 = fully coherent.
    pub coherence_score: f64,
    /// All contradiction/tension edges found.
    pub contradictions: Vec<CrossDocumentEdge>,
    /// Number of constructive edges.
    pub n_constructive: usize,
    /// Number of tensional edges.
    pub n_tensional: usize,
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_concept(term: &str) -> Concept {
        Concept::new(term, format!("Definition of {term}"))
    }

    fn make_edge(
        from_doc: &str,
        from_concept: &ConceptId,
        to_doc: &str,
        to_concept: &ConceptId,
        rel_type: RelationType,
        confidence: f64,
    ) -> CrossDocumentEdge {
        CrossDocumentEdge {
            id: RelationId::new(),
            from_document: from_doc.to_string(),
            from_concept: from_concept.clone(),
            to_document: to_doc.to_string(),
            to_concept: to_concept.clone(),
            relation_type: rel_type,
            confidence,
            from_text: String::new(),
            to_text: String::new(),
        }
    }

    #[test]
    fn empty_graph() {
        let g = EpistemicGraph::new();
        assert_eq!(g.document_count(), 0);
        assert_eq!(g.cross_edge_count(), 0);
        assert_eq!(g.total_concept_count(), 0);
    }

    #[test]
    fn add_documents() {
        let mut g = EpistemicGraph::new();
        let mut state1 = KnowledgeState::new();
        let c = make_concept("gravity");
        state1.concepts.insert(c.id.clone(), c);
        g.add_document("paper_1".to_string(), state1);

        assert_eq!(g.document_count(), 1);
        assert_eq!(g.total_concept_count(), 1);
        assert!(g.document("paper_1").is_some());
        assert!(g.document("paper_2").is_none());
    }

    #[test]
    fn cross_document_edges() {
        let mut g = EpistemicGraph::new();

        let c1 = make_concept("claim_A");
        let c2 = make_concept("claim_B");
        let c1id = c1.id.clone();
        let c2id = c2.id.clone();

        let mut s1 = KnowledgeState::new();
        s1.concepts.insert(c1.id.clone(), c1);
        g.add_document("doc_1".to_string(), s1);

        let mut s2 = KnowledgeState::new();
        s2.concepts.insert(c2.id.clone(), c2);
        g.add_document("doc_2".to_string(), s2);

        g.add_cross_edge(make_edge(
            "doc_1", &c1id, "doc_2", &c2id,
            RelationType::Supports, 0.9,
        ));

        assert_eq!(g.cross_edge_count(), 1);

        let supports = g.cross_edges_of_type(&RelationType::Supports);
        assert_eq!(supports.len(), 1);

        let supporters = g.documents_supporting("doc_2");
        assert_eq!(supporters.len(), 1);
        assert_eq!(supporters[0].0, "doc_1");
    }

    #[test]
    fn contradiction_detection() {
        let mut g = EpistemicGraph::new();

        let c1 = make_concept("earth_flat");
        let c2 = make_concept("earth_round");
        let c1id = c1.id.clone();
        let c2id = c2.id.clone();

        let mut s1 = KnowledgeState::new();
        s1.concepts.insert(c1.id.clone(), c1);
        g.add_document("doc_flat".to_string(), s1);

        let mut s2 = KnowledgeState::new();
        s2.concepts.insert(c2.id.clone(), c2);
        g.add_document("doc_round".to_string(), s2);

        g.add_cross_edge(make_edge(
            "doc_flat", &c1id, "doc_round", &c2id,
            RelationType::Contradicts, 0.95,
        ));

        let result = g.verify_coherence(&["doc_flat", "doc_round"]);
        assert!(!result.coherent);
        assert_eq!(result.contradictions.len(), 1);
        assert_eq!(result.n_tensional, 1);
        assert_eq!(result.n_constructive, 0);
        assert_eq!(result.coherence_score, 0.0);
    }

    #[test]
    fn mixed_coherence() {
        let mut g = EpistemicGraph::new();

        let c1 = make_concept("hypothesis");
        let c2 = make_concept("evidence");
        let c3 = make_concept("counter_evidence");
        let c1id = c1.id.clone();
        let c2id = c2.id.clone();
        let c3id = c3.id.clone();

        let mut s1 = KnowledgeState::new();
        s1.concepts.insert(c1.id.clone(), c1);
        g.add_document("doc_hyp".to_string(), s1);

        let mut s2 = KnowledgeState::new();
        s2.concepts.insert(c2.id.clone(), c2);
        g.add_document("doc_ev".to_string(), s2);

        let mut s3 = KnowledgeState::new();
        s3.concepts.insert(c3.id.clone(), c3);
        g.add_document("doc_counter".to_string(), s3);

        // Evidence supports hypothesis
        g.add_cross_edge(make_edge(
            "doc_ev", &c2id, "doc_hyp", &c1id,
            RelationType::Supports, 0.9,
        ));

        // Counter-evidence contradicts hypothesis
        g.add_cross_edge(make_edge(
            "doc_counter", &c3id, "doc_hyp", &c1id,
            RelationType::Contradicts, 0.8,
        ));

        let result = g.verify_coherence(&["doc_hyp", "doc_ev", "doc_counter"]);
        assert!(!result.coherent);
        assert_eq!(result.n_constructive, 1);
        assert_eq!(result.n_tensional, 1);
        assert!((result.coherence_score - 0.5).abs() < 0.01);
    }

    #[test]
    fn evidence_chain_traversal() {
        let mut g = EpistemicGraph::new();

        let c1 = make_concept("foundation");
        let c2 = make_concept("extension");
        let c3 = make_concept("application");
        let c1id = c1.id.clone();
        let c2id = c2.id.clone();
        let c3id = c3.id.clone();

        let mut s1 = KnowledgeState::new();
        s1.concepts.insert(c1.id.clone(), c1);
        g.add_document("doc_1".to_string(), s1);

        let mut s2 = KnowledgeState::new();
        s2.concepts.insert(c2.id.clone(), c2);
        g.add_document("doc_2".to_string(), s2);

        let mut s3 = KnowledgeState::new();
        s3.concepts.insert(c3.id.clone(), c3);
        g.add_document("doc_3".to_string(), s3);

        // Chain: foundation → extension → application
        g.add_cross_edge(make_edge(
            "doc_1", &c1id, "doc_2", &c2id,
            RelationType::Extends, 0.9,
        ));
        g.add_cross_edge(make_edge(
            "doc_2", &c2id, "doc_3", &c3id,
            RelationType::Extends, 0.85,
        ));

        let chains = g.trace_evidence(&c1id, 3);
        assert!(!chains.is_empty());
        // Should find chain of length 2: c1→c2→c3
        let has_two_hop = chains.iter().any(|c| c.len() == 2);
        assert!(has_two_hop, "Should find 2-hop chain");
    }

    #[test]
    fn relation_distribution() {
        let mut g = EpistemicGraph::new();
        let c1 = make_concept("a");
        let c2 = make_concept("b");
        let c1id = c1.id.clone();
        let c2id = c2.id.clone();

        g.add_cross_edge(make_edge("d1", &c1id, "d2", &c2id, RelationType::Supports, 0.9));
        g.add_cross_edge(make_edge("d1", &c1id, "d2", &c2id, RelationType::Supports, 0.8));
        g.add_cross_edge(make_edge("d1", &c1id, "d2", &c2id, RelationType::Contradicts, 0.7));

        let dist = g.relation_distribution();
        assert_eq!(dist.get(&RelationType::Supports), Some(&2));
        assert_eq!(dist.get(&RelationType::Contradicts), Some(&1));
    }

    #[test]
    fn serialization_roundtrip() {
        let mut g = EpistemicGraph::new();
        let c1 = make_concept("test");
        let c1id = c1.id.clone();
        let mut s = KnowledgeState::new();
        s.concepts.insert(c1.id.clone(), c1);
        g.add_document("doc_1".to_string(), s);
        g.add_cross_edge(make_edge(
            "doc_1", &c1id, "doc_1", &c1id,
            RelationType::Supports, 0.9,
        ));

        let json = serde_json::to_string(&g).unwrap();
        let g2: EpistemicGraph = serde_json::from_str(&json).unwrap();
        assert_eq!(g2.document_count(), 1);
        assert_eq!(g2.cross_edge_count(), 1);
    }
}
