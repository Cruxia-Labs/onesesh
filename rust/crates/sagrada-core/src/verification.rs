//! Coherence verification for retrieved context.
//!
//! Given a set of passages (e.g., from RAG retrieval), verify whether they
//! are internally consistent by checking pairwise epistemic relations.
//!
//! This is the "verification layer" — the core product value. It answers:
//! - Are any retrieved passages contradicting each other?
//! - What is the support structure among the passages?
//! - Are there gaps (claims with no supporting evidence)?
//!
//! The verification result provides structured feedback that an LLM can
//! use to avoid generating from contradictory context.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::RelationType;

// ---------------------------------------------------------------------------
// Passage and pairwise relation
// ---------------------------------------------------------------------------

/// A passage (chunk) to be verified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Passage {
    /// Unique identifier for this passage.
    pub id: String,
    /// Source document this passage came from.
    pub document_id: String,
    /// The text content.
    pub text: String,
}

/// A classified pairwise relation between two passages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairwiseRelation {
    pub from_passage: String,
    pub to_passage: String,
    pub relation_type: RelationType,
    pub confidence: f64,
}

// ---------------------------------------------------------------------------
// Context verification
// ---------------------------------------------------------------------------

/// Result of verifying a set of passages for internal consistency.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextVerification {
    /// Whether the context is fully coherent (no contradictions above threshold).
    pub coherent: bool,
    /// Coherence score [0.0, 1.0]: constructive / (constructive + tensional).
    pub coherence_score: f64,
    /// Detected contradictions (tensional relations above threshold).
    pub contradictions: Vec<PairwiseRelation>,
    /// Detected support relations.
    pub supports: Vec<PairwiseRelation>,
    /// All pairwise relations classified.
    pub all_relations: Vec<PairwiseRelation>,
    /// Passages with no constructive connections to others (potential gaps).
    pub isolated_passages: Vec<String>,
    /// Total constructive relations.
    pub n_constructive: usize,
    /// Total tensional relations.
    pub n_tensional: usize,
    /// Total neutral/independent relations.
    pub n_neutral: usize,
}

/// Verify a set of pairwise relations for internal consistency.
///
/// This is the pure logic function — it takes already-classified pairwise
/// relations and produces a verification result. The classification itself
/// happens elsewhere (DeBERTa in Python, or NLI in the bridge layer).
pub fn verify_context(
    passages: &[Passage],
    relations: &[PairwiseRelation],
    contradiction_threshold: f64,
) -> ContextVerification {
    let mut contradictions = Vec::new();
    let mut supports = Vec::new();
    let mut n_constructive = 0;
    let mut n_tensional = 0;
    let mut n_neutral = 0;

    // Track which passages have constructive connections
    let mut has_constructive_connection: BTreeMap<&str, bool> = BTreeMap::new();
    for p in passages {
        has_constructive_connection.insert(&p.id, false);
    }

    for rel in relations {
        if rel.relation_type.is_constructive() {
            n_constructive += 1;
            supports.push(rel.clone());
            has_constructive_connection
                .entry(&rel.from_passage)
                .and_modify(|v| *v = true);
            has_constructive_connection
                .entry(&rel.to_passage)
                .and_modify(|v| *v = true);
        } else if rel.relation_type.is_tensional() {
            n_tensional += 1;
            if rel.confidence >= contradiction_threshold {
                contradictions.push(rel.clone());
            }
        } else {
            n_neutral += 1;
        }
    }

    let total_meaningful = n_constructive + n_tensional;
    let coherence_score = if total_meaningful > 0 {
        n_constructive as f64 / total_meaningful as f64
    } else {
        1.0 // No meaningful relations = no contradictions = coherent
    };

    let isolated_passages: Vec<String> = passages
        .iter()
        .filter(|p| !has_constructive_connection.get(p.id.as_str()).copied().unwrap_or(true))
        .map(|p| p.id.clone())
        .collect();

    ContextVerification {
        coherent: contradictions.is_empty(),
        coherence_score,
        contradictions,
        supports,
        all_relations: relations.to_vec(),
        isolated_passages,
        n_constructive,
        n_tensional,
        n_neutral,
    }
}

// ---------------------------------------------------------------------------
// Structured context builder
// ---------------------------------------------------------------------------

/// Structured epistemic context for an LLM.
///
/// Instead of flat "here are your top-K passages," this provides
/// passages organized by their epistemic role plus warnings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredContext {
    /// Passages that form a coherent support chain.
    pub supporting_passages: Vec<Passage>,
    /// Passages that contradict the main evidence.
    pub contradicting_passages: Vec<Passage>,
    /// Passages with no clear epistemic connection.
    pub unconnected_passages: Vec<Passage>,
    /// Warnings for the LLM.
    pub warnings: Vec<String>,
    /// The verification result.
    pub verification: ContextVerification,
}

/// Build structured context from passages and their pairwise relations.
///
/// Organizes passages into supporting, contradicting, and unconnected groups.
/// Generates warnings for contradictions and gaps.
pub fn build_structured_context(
    passages: Vec<Passage>,
    relations: &[PairwiseRelation],
    contradiction_threshold: f64,
) -> StructuredContext {
    let verification = verify_context(&passages, relations, contradiction_threshold);

    // Classify passages by role
    let contradiction_passage_ids: std::collections::HashSet<&str> = verification
        .contradictions
        .iter()
        .flat_map(|c| [c.from_passage.as_str(), c.to_passage.as_str()])
        .collect();

    let isolated_set: std::collections::HashSet<&str> = verification
        .isolated_passages
        .iter()
        .map(|s| s.as_str())
        .collect();

    let mut supporting = Vec::new();
    let mut contradicting = Vec::new();
    let mut unconnected = Vec::new();

    for passage in &passages {
        if contradiction_passage_ids.contains(passage.id.as_str()) {
            contradicting.push(passage.clone());
        } else if isolated_set.contains(passage.id.as_str()) {
            unconnected.push(passage.clone());
        } else {
            supporting.push(passage.clone());
        }
    }

    // Generate warnings
    let mut warnings = Vec::new();
    if !verification.coherent {
        warnings.push(format!(
            "WARNING: {} contradiction(s) detected in retrieved context. \
             Passages may contain conflicting information.",
            verification.contradictions.len()
        ));
        for c in &verification.contradictions {
            warnings.push(format!(
                "  CONTRADICTION: passage '{}' {} passage '{}' (confidence: {:.2})",
                c.from_passage,
                match c.relation_type {
                    RelationType::Contradicts => "contradicts",
                    RelationType::Contrasts => "contrasts with",
                    RelationType::Tension => "is in tension with",
                    _ => "conflicts with",
                },
                c.to_passage,
                c.confidence
            ));
        }
    }
    if !verification.isolated_passages.is_empty() {
        warnings.push(format!(
            "NOTE: {} passage(s) have no supporting connections to other passages: {}",
            verification.isolated_passages.len(),
            verification.isolated_passages.join(", ")
        ));
    }

    StructuredContext {
        supporting_passages: supporting,
        contradicting_passages: contradicting,
        unconnected_passages: unconnected,
        warnings,
        verification,
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn passage(id: &str, doc: &str, text: &str) -> Passage {
        Passage {
            id: id.to_string(),
            document_id: doc.to_string(),
            text: text.to_string(),
        }
    }

    fn relation(from: &str, to: &str, rel_type: RelationType, conf: f64) -> PairwiseRelation {
        PairwiseRelation {
            from_passage: from.to_string(),
            to_passage: to.to_string(),
            relation_type: rel_type,
            confidence: conf,
        }
    }

    #[test]
    fn empty_context_is_coherent() {
        let result = verify_context(&[], &[], 0.5);
        assert!(result.coherent);
        assert_eq!(result.coherence_score, 1.0);
        assert!(result.contradictions.is_empty());
    }

    #[test]
    fn all_supporting_is_coherent() {
        let passages = vec![
            passage("p1", "doc1", "Claim A"),
            passage("p2", "doc2", "Evidence for A"),
        ];
        let relations = vec![
            relation("p2", "p1", RelationType::Supports, 0.9),
        ];

        let result = verify_context(&passages, &relations, 0.5);
        assert!(result.coherent);
        assert_eq!(result.coherence_score, 1.0);
        assert_eq!(result.n_constructive, 1);
        assert!(result.isolated_passages.is_empty());
    }

    #[test]
    fn contradiction_detected() {
        let passages = vec![
            passage("p1", "doc1", "Drug X treats cancer"),
            passage("p2", "doc2", "Drug X does NOT treat cancer"),
        ];
        let relations = vec![
            relation("p1", "p2", RelationType::Contradicts, 0.95),
        ];

        let result = verify_context(&passages, &relations, 0.5);
        assert!(!result.coherent);
        assert_eq!(result.contradictions.len(), 1);
        assert_eq!(result.coherence_score, 0.0);
    }

    #[test]
    fn contradiction_below_threshold_ignored() {
        let passages = vec![
            passage("p1", "doc1", "Claim A"),
            passage("p2", "doc2", "Weak counter A"),
        ];
        let relations = vec![
            relation("p1", "p2", RelationType::Contrasts, 0.3),
        ];

        let result = verify_context(&passages, &relations, 0.5);
        assert!(result.coherent); // Below threshold
        assert!(result.contradictions.is_empty());
        assert_eq!(result.n_tensional, 1); // Still counted
    }

    #[test]
    fn mixed_context() {
        let passages = vec![
            passage("p1", "doc1", "Hypothesis H"),
            passage("p2", "doc2", "Evidence for H"),
            passage("p3", "doc3", "Counter-evidence against H"),
            passage("p4", "doc4", "Unrelated passage"),
        ];
        let relations = vec![
            relation("p2", "p1", RelationType::Supports, 0.9),
            relation("p3", "p1", RelationType::Contradicts, 0.8),
        ];

        let result = verify_context(&passages, &relations, 0.5);
        assert!(!result.coherent);
        assert_eq!(result.n_constructive, 1);
        assert_eq!(result.n_tensional, 1);
        assert_eq!(result.coherence_score, 0.5);
        assert!(result.isolated_passages.contains(&"p4".to_string()));
    }

    #[test]
    fn structured_context_organizes_passages() {
        let passages = vec![
            passage("p1", "doc1", "Main claim"),
            passage("p2", "doc2", "Supporting evidence"),
            passage("p3", "doc3", "Contradicting evidence"),
            passage("p4", "doc4", "Unrelated"),
        ];
        let relations = vec![
            relation("p2", "p1", RelationType::Supports, 0.9),
            relation("p3", "p1", RelationType::Contradicts, 0.85),
        ];

        let ctx = build_structured_context(passages, &relations, 0.5);
        assert_eq!(ctx.supporting_passages.len(), 1); // p2
        assert_eq!(ctx.contradicting_passages.len(), 2); // p1 and p3 (both in contradiction)
        assert_eq!(ctx.unconnected_passages.len(), 1); // p4
        assert!(!ctx.warnings.is_empty());
        assert!(ctx.warnings[0].contains("contradiction"));
    }

    #[test]
    fn structured_context_no_warnings_when_coherent() {
        let passages = vec![
            passage("p1", "doc1", "Claim"),
            passage("p2", "doc2", "Evidence"),
        ];
        let relations = vec![
            relation("p2", "p1", RelationType::Supports, 0.9),
        ];

        let ctx = build_structured_context(passages, &relations, 0.5);
        assert!(ctx.warnings.is_empty());
        assert!(ctx.verification.coherent);
    }

    #[test]
    fn serialization_roundtrip() {
        let passages = vec![passage("p1", "d1", "text")];
        let relations = vec![
            relation("p1", "p1", RelationType::Supports, 0.9),
        ];
        let result = verify_context(&passages, &relations, 0.5);
        let json = serde_json::to_string(&result).unwrap();
        let deserialized: ContextVerification = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.coherent, result.coherent);
    }
}
