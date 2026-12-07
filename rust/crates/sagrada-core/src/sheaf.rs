//! Sheaf Laplacian computation for per-level coherence measurement.
//!
//! The sheaf Laplacian L = D - A is a matrix whose spectral properties
//! measure how well-connected (coherent) a knowledge graph is:
//!
//! - **A** (adjacency matrix): Edge weights from relation confidence scores.
//! - **D** (degree matrix): Diagonal, row sums of A.
//! - **L = D - A**: The graph Laplacian.
//! - **λ₂** (algebraic connectivity / Fiedler value): Second-smallest eigenvalue
//!   of L. High λ₂ = well-integrated knowledge. Low λ₂ = fragmented.
//!
//! This implements the PbST per-level coherence measure. Each epistemic level
//! gets its own Laplacian computed from its relation subgraph. Cross-level
//! coherence (Layer 2: restriction maps) builds on top of this.
//!
//! # References
//!
//! - Gebhart et al. (2023) "Knowledge Sheaves" — sheaf Laplacian for KG embeddings
//! - Fiedler (1973) — algebraic connectivity of graphs

use std::collections::{BTreeMap, HashMap};

use crate::hierarchical::{EpistemicLevel, HierarchicalState};
use crate::types::*;

// ---------------------------------------------------------------------------
// Coherence report (per-level + aggregate)
// ---------------------------------------------------------------------------

/// Spectral coherence measurement at a single epistemic level.
#[derive(Debug, Clone)]
pub struct LevelCoherence {
    /// The epistemic level measured.
    pub level: EpistemicLevel,
    /// Number of concepts (nodes) in the graph at this level.
    pub node_count: usize,
    /// Number of relations (edges) in the graph at this level.
    pub edge_count: usize,
    /// Number of connected components in the graph.
    pub component_count: usize,
    /// Algebraic connectivity (λ₂ of the Laplacian). None if < 2 nodes.
    /// Higher = more coherent. Zero = disconnected graph.
    pub algebraic_connectivity: Option<f64>,
    /// Normalized algebraic connectivity [0, 1]. λ₂ / max(degree).
    /// More comparable across different-sized graphs.
    pub normalized_connectivity: Option<f64>,
    /// Spectral gap: λ₂ / λ_max. Measures how far from bipartite.
    pub spectral_gap: Option<f64>,
}

/// Aggregate coherence across all levels of a hierarchical state.
#[derive(Debug, Clone)]
pub struct HierarchicalCoherence {
    /// Per-level coherence measurements.
    pub levels: BTreeMap<EpistemicLevel, LevelCoherence>,
    /// Aggregate coherence: weighted geometric mean of per-level normalized connectivities.
    /// The weakest level dominates (geometric mean penalizes low values).
    pub aggregate_coherence: f64,
    /// The weakest level (lowest normalized connectivity).
    pub weakest_level: Option<EpistemicLevel>,
}

// ---------------------------------------------------------------------------
// Graph Laplacian computation
// ---------------------------------------------------------------------------

/// Compute the graph Laplacian and its spectral properties for a KnowledgeState.
///
/// Builds the adjacency matrix from relations between active concepts,
/// using relation confidence as edge weights. Returns the algebraic
/// connectivity (λ₂) and related spectral measures.
pub fn level_coherence(state: &KnowledgeState, level: EpistemicLevel) -> LevelCoherence {
    // Collect active concepts and index them
    let active_concepts: Vec<ConceptId> = state
        .concepts
        .values()
        .filter(|c| c.status == ConceptStatus::Active)
        .map(|c| c.id.clone())
        .collect();

    let n = active_concepts.len();

    if n == 0 {
        return LevelCoherence {
            level,
            node_count: 0,
            edge_count: 0,
            component_count: 0,
            algebraic_connectivity: None,
            normalized_connectivity: None,
            spectral_gap: None,
        };
    }

    // Map concept IDs to matrix indices
    let index_of: HashMap<&ConceptId, usize> = active_concepts
        .iter()
        .enumerate()
        .map(|(i, cid)| (cid, i))
        .collect();

    // Build adjacency matrix (symmetric, weighted by confidence)
    let mut adj = vec![vec![0.0_f64; n]; n];
    let mut edge_count = 0usize;

    for rel in state.relations.values() {
        let from_idx = index_of.get(&rel.from_concept);
        let to_idx = index_of.get(&rel.to_concept);

        if let (Some(&i), Some(&j)) = (from_idx, to_idx) {
            if i != j {
                // Use confidence as edge weight.
                // Contradicts relations get negative weight — they reduce coherence.
                let weight = if rel.relation_type == RelationType::Contradicts {
                    // Contradictions are anti-edges: they reduce connectivity.
                    // We handle this by NOT adding them to the adjacency matrix
                    // (they're captured separately as contradiction penalty).
                    // This keeps the Laplacian positive semi-definite.
                    continue;
                } else {
                    rel.confidence.max(0.0)
                };

                // Symmetric: undirected graph
                adj[i][j] += weight;
                adj[j][i] += weight;
                edge_count += 1;
            }
        }
    }

    if n < 2 {
        return LevelCoherence {
            level,
            node_count: n,
            edge_count,
            component_count: 1,
            algebraic_connectivity: None,
            normalized_connectivity: None,
            spectral_gap: None,
        };
    }

    // Build Laplacian L = D - A
    let mut laplacian = nalgebra::DMatrix::<f64>::zeros(n, n);
    let mut max_degree = 0.0_f64;

    for i in 0..n {
        let degree: f64 = adj[i].iter().sum();
        max_degree = max_degree.max(degree);
        laplacian[(i, i)] = degree;
        for j in 0..n {
            if i != j {
                laplacian[(i, j)] = -adj[i][j];
            }
        }
    }

    // Eigendecomposition (symmetric → real eigenvalues)
    let eigen = laplacian.symmetric_eigen();
    let mut eigenvalues: Vec<f64> = eigen.eigenvalues.iter().copied().collect();
    eigenvalues.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    // λ₁ ≈ 0 (by construction). λ₂ = algebraic connectivity.
    // Count near-zero eigenvalues to determine component count.
    let zero_threshold = 1e-10;
    let component_count = eigenvalues.iter().filter(|&&v| v.abs() < zero_threshold).count();

    let lambda_2 = if eigenvalues.len() >= 2 {
        // Second smallest eigenvalue. For connected graphs this is positive.
        // For disconnected graphs this is zero (multiplicity of zero eigenvalue
        // equals number of connected components).
        Some(eigenvalues[1].max(0.0))
    } else {
        None
    };

    let lambda_max = eigenvalues.last().copied().unwrap_or(0.0);

    let normalized = lambda_2.map(|l2| {
        if max_degree > 0.0 {
            (l2 / max_degree).clamp(0.0, 1.0)
        } else {
            0.0
        }
    });

    let spectral_gap = lambda_2.map(|l2| {
        if lambda_max > zero_threshold {
            l2 / lambda_max
        } else {
            0.0
        }
    });

    LevelCoherence {
        level,
        node_count: n,
        edge_count,
        component_count,
        algebraic_connectivity: lambda_2,
        normalized_connectivity: normalized,
        spectral_gap,
    }
}

// ---------------------------------------------------------------------------
// Hierarchical coherence (across all levels)
// ---------------------------------------------------------------------------

/// Compute coherence at every active level of a hierarchical state.
///
/// The aggregate coherence is the weighted geometric mean of per-level
/// normalized connectivities. Levels with no concepts are skipped.
/// The weakest level (lowest score) is identified as the quality bottleneck.
pub fn hierarchical_coherence(hs: &HierarchicalState) -> HierarchicalCoherence {
    let mut levels = BTreeMap::new();
    let mut weakest: Option<(EpistemicLevel, f64)> = None;
    let mut log_sum = 0.0_f64;
    let mut count = 0u32;

    for &lvl in &EpistemicLevel::ALL {
        if let Some(level_state) = hs.level(lvl) {
            let lc = level_coherence(&level_state.state, lvl);

            if let Some(nc) = lc.normalized_connectivity {
                // Use a small epsilon floor to avoid log(0) for disconnected graphs
                let score = nc.max(1e-12);
                log_sum += score.ln();
                count += 1;

                match &weakest {
                    None => weakest = Some((lvl, nc)),
                    Some((_, w)) if nc < *w => weakest = Some((lvl, nc)),
                    _ => {}
                }
            }

            levels.insert(lvl, lc);
        }
    }

    let aggregate_coherence = if count > 0 {
        (log_sum / count as f64).exp().clamp(0.0, 1.0)
    } else {
        0.0
    };

    HierarchicalCoherence {
        levels,
        aggregate_coherence,
        weakest_level: weakest.map(|(lvl, _)| lvl),
    }
}

// ---------------------------------------------------------------------------
// Convenience: single flat state coherence
// ---------------------------------------------------------------------------

/// Compute sheaf Laplacian coherence for a flat (non-hierarchical) KnowledgeState.
///
/// This is the simplest entry point — treats the state as Document level.
pub fn spectral_coherence(state: &KnowledgeState) -> LevelCoherence {
    level_coherence(state, EpistemicLevel::Document)
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hierarchical::HierarchicalState;
    use crate::operations::ApplyContext;
    use crate::types::*;

    /// Helper: build a state with N concepts connected in a chain.
    fn chain_graph(n: usize) -> KnowledgeState {
        let mut state = KnowledgeState::new();
        let mut concept_ids = Vec::new();

        for i in 0..n {
            let c = Concept::new(format!("concept_{i}"), format!("Definition {i}"));
            concept_ids.push(c.id.clone());
            state.concepts.insert(c.id.clone(), c);
        }

        // Chain: 0→1→2→...→(n-1)
        for i in 0..(n - 1) {
            let rel = Relation {
                id: RelationId::new(),
                from_concept: concept_ids[i].clone(),
                to_concept: concept_ids[i + 1].clone(),
                relation_type: RelationType::DerivesFrom,
                evidence: vec![],
                confidence: 1.0,
                source_document: None,
                classification_confidence: None,
            };
            state.relations.insert(rel.id.clone(), rel);
        }

        state
    }

    /// Helper: build a fully connected state with N concepts.
    fn complete_graph(n: usize) -> KnowledgeState {
        let mut state = KnowledgeState::new();
        let mut concept_ids = Vec::new();

        for i in 0..n {
            let c = Concept::new(format!("concept_{i}"), format!("Definition {i}"));
            concept_ids.push(c.id.clone());
            state.concepts.insert(c.id.clone(), c);
        }

        for i in 0..n {
            for j in (i + 1)..n {
                let rel = Relation {
                    id: RelationId::new(),
                    from_concept: concept_ids[i].clone(),
                    to_concept: concept_ids[j].clone(),
                    relation_type: RelationType::Enables,
                    evidence: vec![],
                    confidence: 1.0,
                source_document: None,
                classification_confidence: None,
                };
                state.relations.insert(rel.id.clone(), rel);
            }
        }

        state
    }

    /// Helper: build a disconnected state (two isolated components).
    fn disconnected_graph() -> KnowledgeState {
        let mut state = KnowledgeState::new();

        // Component 1: A--B
        let a = Concept::new("concept_a", "A");
        let b = Concept::new("concept_b", "B");
        let rel_ab = Relation {
            id: RelationId::new(),
            from_concept: a.id.clone(),
            to_concept: b.id.clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        state.concepts.insert(a.id.clone(), a);
        state.concepts.insert(b.id.clone(), b);
        state.relations.insert(rel_ab.id.clone(), rel_ab);

        // Component 2: C--D (isolated from A--B)
        let c = Concept::new("concept_c", "C");
        let d = Concept::new("concept_d", "D");
        let rel_cd = Relation {
            id: RelationId::new(),
            from_concept: c.id.clone(),
            to_concept: d.id.clone(),
            relation_type: RelationType::Enables,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        state.concepts.insert(c.id.clone(), c);
        state.concepts.insert(d.id.clone(), d);
        state.relations.insert(rel_cd.id.clone(), rel_cd);

        state
    }

    // -----------------------------------------------------------------------
    // Basic spectral properties
    // -----------------------------------------------------------------------

    #[test]
    fn empty_state_has_no_coherence() {
        let state = KnowledgeState::new();
        let lc = spectral_coherence(&state);
        assert_eq!(lc.node_count, 0);
        assert_eq!(lc.edge_count, 0);
        assert!(lc.algebraic_connectivity.is_none());
    }

    #[test]
    fn single_concept_has_no_coherence() {
        let mut state = KnowledgeState::new();
        let c = Concept::new("alone", "An isolated concept");
        state.concepts.insert(c.id.clone(), c);

        let lc = spectral_coherence(&state);
        assert_eq!(lc.node_count, 1);
        assert!(lc.algebraic_connectivity.is_none());
    }

    #[test]
    fn connected_pair_has_positive_lambda2() {
        let state = chain_graph(2);
        let lc = spectral_coherence(&state);

        assert_eq!(lc.node_count, 2);
        assert_eq!(lc.edge_count, 1);
        assert_eq!(lc.component_count, 1);
        let lambda2 = lc.algebraic_connectivity.unwrap();
        assert!(lambda2 > 0.0, "Connected pair must have λ₂ > 0");
    }

    #[test]
    fn disconnected_graph_has_zero_lambda2() {
        let state = disconnected_graph();
        let lc = spectral_coherence(&state);

        assert_eq!(lc.node_count, 4);
        assert_eq!(lc.component_count, 2);
        // With 2 components, λ₂ = 0 (multiplicity of zero eigenvalue = component count)
        let lambda2 = lc.algebraic_connectivity.unwrap();
        assert!(
            lambda2 < 1e-8,
            "Disconnected graph must have λ₂ ≈ 0, got {lambda2}"
        );
    }

    #[test]
    fn complete_graph_higher_than_chain() {
        let chain = chain_graph(5);
        let complete = complete_graph(5);

        let lc_chain = spectral_coherence(&chain);
        let lc_complete = spectral_coherence(&complete);

        let lambda2_chain = lc_chain.algebraic_connectivity.unwrap();
        let lambda2_complete = lc_complete.algebraic_connectivity.unwrap();

        assert!(
            lambda2_complete > lambda2_chain,
            "Complete graph (λ₂={lambda2_complete:.4}) must be more connected than chain (λ₂={lambda2_chain:.4})"
        );
    }

    #[test]
    fn normalized_connectivity_between_0_and_1() {
        let state = complete_graph(5);
        let lc = spectral_coherence(&state);
        let nc = lc.normalized_connectivity.unwrap();
        assert!((0.0..=1.0).contains(&nc), "Normalized connectivity must be in [0,1], got {nc}");
    }

    #[test]
    fn spectral_gap_between_0_and_1() {
        let state = chain_graph(5);
        let lc = spectral_coherence(&state);
        let sg = lc.spectral_gap.unwrap();
        assert!((0.0..=1.0).contains(&sg), "Spectral gap must be in [0,1], got {sg}");
    }

    // -----------------------------------------------------------------------
    // Contradiction handling
    // -----------------------------------------------------------------------

    #[test]
    fn contradictions_excluded_from_laplacian() {
        let mut state = KnowledgeState::new();
        let a = Concept::new("thesis", "X is true");
        let b = Concept::new("antithesis", "X is false");
        let aid = a.id.clone();
        let bid = b.id.clone();
        state.concepts.insert(a.id.clone(), a);
        state.concepts.insert(b.id.clone(), b);

        // Only a Contradicts relation
        let rel = Relation {
            id: RelationId::new(),
            from_concept: aid,
            to_concept: bid,
            relation_type: RelationType::Contradicts,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        state.relations.insert(rel.id.clone(), rel);

        let lc = spectral_coherence(&state);
        assert_eq!(lc.edge_count, 0, "Contradicts should not count as edges");
        // Two nodes, no edges = disconnected → λ₂ = 0
        let lambda2 = lc.algebraic_connectivity.unwrap();
        assert!(lambda2 < 1e-8, "Should be disconnected, got λ₂={lambda2}");
    }

    // -----------------------------------------------------------------------
    // Confidence weighting
    // -----------------------------------------------------------------------

    #[test]
    fn higher_confidence_edges_increase_connectivity() {
        // Build two identical 3-node chains but with different confidence
        let build = |conf: f64| -> KnowledgeState {
            let mut state = KnowledgeState::new();
            let mut ids = Vec::new();
            for i in 0..3 {
                let c = Concept::new(format!("c{i}"), format!("d{i}"));
                ids.push(c.id.clone());
                state.concepts.insert(c.id.clone(), c);
            }
            for i in 0..2 {
                let rel = Relation {
                    id: RelationId::new(),
                    from_concept: ids[i].clone(),
                    to_concept: ids[i + 1].clone(),
                    relation_type: RelationType::Enables,
                    evidence: vec![],
                    confidence: conf,
                source_document: None,
                classification_confidence: None,
                };
                state.relations.insert(rel.id.clone(), rel);
            }
            state
        };

        let low = spectral_coherence(&build(0.3));
        let high = spectral_coherence(&build(1.0));

        assert!(
            high.algebraic_connectivity.unwrap() > low.algebraic_connectivity.unwrap(),
            "Higher confidence edges should produce higher λ₂"
        );
    }

    // -----------------------------------------------------------------------
    // Hierarchical coherence
    // -----------------------------------------------------------------------

    #[test]
    fn hierarchical_coherence_empty() {
        let hs = HierarchicalState::new();
        let hc = hierarchical_coherence(&hs);
        assert_eq!(hc.aggregate_coherence, 0.0);
        assert!(hc.weakest_level.is_none());
    }

    #[test]
    fn hierarchical_coherence_identifies_weakest_level() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        // Build a well-connected graph at Document level (complete graph)
        let mut doc_ids = Vec::new();
        for i in 0..4 {
            let c = Concept::new(format!("doc_{i}"), format!("Doc def {i}"));
            doc_ids.push(c.id.clone());
            hs.apply_at(
                EpistemicLevel::Document,
                &EvolutionOperation::Assert { concept: c },
                &ctx,
            )
            .unwrap();
        }
        // Connect all document concepts
        for i in 0..4 {
            for j in (i + 1)..4 {
                let rel = Relation {
                    id: RelationId::new(),
                    from_concept: doc_ids[i].clone(),
                    to_concept: doc_ids[j].clone(),
                    relation_type: RelationType::Enables,
                    evidence: vec![],
                    confidence: 1.0,
                source_document: None,
                classification_confidence: None,
                };
                hs.apply_at(
                    EpistemicLevel::Document,
                    &EvolutionOperation::Relate { relation: rel },
                    &ctx,
                )
                .unwrap();
            }
        }

        // Build a sparse chain at Sentence level (weaker)
        let mut sent_ids = Vec::new();
        for i in 0..4 {
            let c = Concept::new(format!("sent_{i}"), format!("Sent def {i}"));
            sent_ids.push(c.id.clone());
            hs.apply_at(
                EpistemicLevel::Sentence,
                &EvolutionOperation::Assert { concept: c },
                &ctx,
            )
            .unwrap();
        }
        // Only one edge at sentence level
        let rel = Relation {
            id: RelationId::new(),
            from_concept: sent_ids[0].clone(),
            to_concept: sent_ids[1].clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 1.0,
                source_document: None,
                classification_confidence: None,
        };
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Relate { relation: rel },
            &ctx,
        )
        .unwrap();

        let hc = hierarchical_coherence(&hs);

        // Document level should be more coherent than Sentence level
        let doc_nc = hc.levels[&EpistemicLevel::Document]
            .normalized_connectivity
            .unwrap();
        let sent_nc = hc.levels[&EpistemicLevel::Sentence]
            .normalized_connectivity;

        // Sentence level has 4 nodes but only 1 edge → some nodes are disconnected
        // This should make it the weakest
        assert!(
            doc_nc > sent_nc.unwrap_or(0.0),
            "Document (complete, nc={doc_nc:.4}) should be more coherent than Sentence (sparse)"
        );

        assert_eq!(
            hc.weakest_level,
            Some(EpistemicLevel::Sentence),
            "Sentence should be identified as weakest level"
        );
    }

    #[test]
    fn aggregate_penalizes_weak_level() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        // Strong Document level (complete graph of 3)
        let mut ids = Vec::new();
        for i in 0..3 {
            let c = Concept::new(format!("d{i}"), format!("D{i}"));
            ids.push(c.id.clone());
            hs.apply_at(
                EpistemicLevel::Document,
                &EvolutionOperation::Assert { concept: c },
                &ctx,
            )
            .unwrap();
        }
        for i in 0..3 {
            for j in (i + 1)..3 {
                let rel = Relation {
                    id: RelationId::new(),
                    from_concept: ids[i].clone(),
                    to_concept: ids[j].clone(),
                    relation_type: RelationType::Enables,
                    evidence: vec![],
                    confidence: 1.0,
                source_document: None,
                classification_confidence: None,
                };
                hs.apply_at(
                    EpistemicLevel::Document,
                    &EvolutionOperation::Relate { relation: rel },
                    &ctx,
                )
                .unwrap();
            }
        }

        // Get coherence with just Document
        let hc_doc_only = hierarchical_coherence(&hs);
        let doc_agg = hc_doc_only.aggregate_coherence;

        // Now add a weak Argument level (chain of 4, barely connected)
        let mut arg_ids = Vec::new();
        for i in 0..4 {
            let c = Concept::new(format!("a{i}"), format!("A{i}"));
            arg_ids.push(c.id.clone());
            hs.apply_at(
                EpistemicLevel::Argument,
                &EvolutionOperation::Assert { concept: c },
                &ctx,
            )
            .unwrap();
        }
        let rel = Relation {
            id: RelationId::new(),
            from_concept: arg_ids[0].clone(),
            to_concept: arg_ids[1].clone(),
            relation_type: RelationType::DerivesFrom,
            evidence: vec![],
            confidence: 0.5,
                source_document: None,
                classification_confidence: None,
        };
        hs.apply_at(
            EpistemicLevel::Argument,
            &EvolutionOperation::Relate { relation: rel },
            &ctx,
        )
        .unwrap();

        let hc_both = hierarchical_coherence(&hs);

        assert!(
            hc_both.aggregate_coherence < doc_agg,
            "Adding a weak level should reduce aggregate coherence: {:.4} should be < {:.4}",
            hc_both.aggregate_coherence,
            doc_agg
        );
    }

    // -----------------------------------------------------------------------
    // Known spectral values
    // -----------------------------------------------------------------------

    #[test]
    fn complete_graph_k4_lambda2() {
        // K₄ (complete graph on 4 nodes, unit weights):
        // L has eigenvalues [0, 4, 4, 4]. λ₂ = 4.
        let state = complete_graph(4);
        let lc = spectral_coherence(&state);
        let lambda2 = lc.algebraic_connectivity.unwrap();
        assert!(
            (lambda2 - 4.0).abs() < 0.01,
            "K₄ should have λ₂ = 4.0, got {lambda2:.4}"
        );
    }

    #[test]
    fn path_graph_p4_lambda2() {
        // P₄ (path on 4 nodes, unit weights):
        // L eigenvalues ≈ [0, 0.586, 2.0, 3.414]. λ₂ ≈ 0.586.
        let state = chain_graph(4);
        let lc = spectral_coherence(&state);
        let lambda2 = lc.algebraic_connectivity.unwrap();
        assert!(
            (lambda2 - 0.586).abs() < 0.01,
            "P₄ should have λ₂ ≈ 0.586, got {lambda2:.4}"
        );
    }

    #[test]
    fn chain_connectivity_decreases_with_length() {
        // Longer chains are less connected
        let lc3 = spectral_coherence(&chain_graph(3));
        let lc5 = spectral_coherence(&chain_graph(5));
        let lc10 = spectral_coherence(&chain_graph(10));

        let l3 = lc3.algebraic_connectivity.unwrap();
        let l5 = lc5.algebraic_connectivity.unwrap();
        let l10 = lc10.algebraic_connectivity.unwrap();

        assert!(l3 > l5, "3-chain (λ₂={l3:.4}) > 5-chain (λ₂={l5:.4})");
        assert!(l5 > l10, "5-chain (λ₂={l5:.4}) > 10-chain (λ₂={l10:.4})");
    }

    // -----------------------------------------------------------------------
    // Spectral coherence convenience function
    // -----------------------------------------------------------------------

    #[test]
    fn spectral_coherence_convenience() {
        let state = complete_graph(3);
        let lc = spectral_coherence(&state);
        assert_eq!(lc.level, EpistemicLevel::Document);
        assert!(lc.algebraic_connectivity.is_some());
    }
}
