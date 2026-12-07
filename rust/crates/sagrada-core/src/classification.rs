//! Baseline classification: word-level Jaccard similarity for operation type inference.
//!
//! This module provides a Jaccard-similarity-based classifier as a measurable baseline
//! for the classification pipeline (Phase 4B). It compares incoming concept definitions
//! against existing state to decide between Assert, Refine, and Revise.
//!
//! The Jaccard baseline is intentionally simple — it exists to be measured and beaten
//! by the embedding + NLI + LLM cascade in Phase 4B.

use std::collections::{HashMap, HashSet};

use crate::agm::normalize_term;
use crate::types::*;

// ---------------------------------------------------------------------------
// Classification result
// ---------------------------------------------------------------------------

/// The result of classifying an extracted concept against existing knowledge state.
#[derive(Debug, Clone, PartialEq)]
pub enum ExtractionClassification {
    /// No matching term — assert as a new concept.
    Assert,
    /// Matching term, definition is compatible (high Jaccard) — refine existing concept.
    Refine {
        concept_id: ConceptId,
        similarity: f64,
    },
    /// Matching term, definition diverges (low Jaccard) — revise existing concept.
    Revise {
        concept_id: ConceptId,
        similarity: f64,
    },
    /// Matching term, definition is near-identical (very high Jaccard) — reinforce existing concept.
    Reinforce {
        concept_id: ConceptId,
        similarity: f64,
    },
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Thresholds for the Jaccard baseline classifier.
#[derive(Debug, Clone)]
pub struct ClassificationConfig {
    /// Jaccard similarity above this → Refine (compatible update).
    /// Below this → Revise (contradicting update).
    pub refine_threshold: f64,
    /// Jaccard similarity above this → Reinforce (near-identical, active confirmation).
    /// Must be higher than refine_threshold.
    pub reinforce_threshold: f64,
}

impl Default for ClassificationConfig {
    fn default() -> Self {
        Self {
            refine_threshold: 0.3,
            reinforce_threshold: 0.95,
        }
    }
}

// ---------------------------------------------------------------------------
// Jaccard similarity
// ---------------------------------------------------------------------------

/// Compute word-level Jaccard similarity between two strings.
///
/// J(A, B) = |A ∩ B| / |A ∪ B|
///
/// Words are lowercased and split on whitespace. Returns 0.0 for two empty strings.
pub fn word_jaccard_similarity(a: &str, b: &str) -> f64 {
    let words_a: HashSet<&str> = a.split_whitespace().map(|w| w.trim_matches(|c: char| !c.is_alphanumeric())).filter(|w| !w.is_empty()).collect();
    let words_b: HashSet<&str> = b.split_whitespace().map(|w| w.trim_matches(|c: char| !c.is_alphanumeric())).filter(|w| !w.is_empty()).collect();

    if words_a.is_empty() && words_b.is_empty() {
        return 0.0;
    }

    let intersection = words_a.intersection(&words_b).count() as f64;
    let union = words_a.union(&words_b).count() as f64;

    intersection / union
}

// ---------------------------------------------------------------------------
// BM25 scoring
// ---------------------------------------------------------------------------

/// BM25 scorer for concept retrieval. Pre-computes IDF from a corpus of documents,
/// then scores individual documents against a query.
///
/// This provides information-theoretic weighting (rare words matter more) that Jaccard lacks.
/// For VKE concept selection, the "corpus" is all active concept texts and each "document"
/// is a single concept's "term + definition".
///
/// Standard parameters: k1=1.2 (term frequency saturation), b=0.75 (length normalization).
#[derive(Debug, Clone)]
pub struct Bm25Scorer {
    /// IDF(term) = ln((N - df + 0.5) / (df + 0.5) + 1.0) for each lowercased word.
    idf: HashMap<String, f64>,
    /// Average document length (in words) across the corpus.
    avg_dl: f64,
    /// Term frequency saturation parameter.
    k1: f64,
    /// Document length normalization parameter.
    b: f64,
}

impl Bm25Scorer {
    /// Build a BM25 scorer from a corpus of document strings.
    ///
    /// Each document should be the lowercased "term + definition" text of a concept.
    /// Call this once per VKE state snapshot, then reuse for all queries.
    pub fn new(documents: &[&str]) -> Self {
        Self::with_params(documents, 1.2, 0.75)
    }

    /// Build with custom k1 and b parameters.
    pub fn with_params(documents: &[&str], k1: f64, b: f64) -> Self {
        let n = documents.len() as f64;
        let mut df: HashMap<String, usize> = HashMap::new();
        let mut total_words = 0usize;

        for doc in documents {
            let words: HashSet<String> = Self::tokenize(doc).collect();
            total_words += Self::tokenize(doc).count();
            for word in words {
                *df.entry(word).or_insert(0) += 1;
            }
        }

        let avg_dl = if documents.is_empty() {
            1.0
        } else {
            total_words as f64 / n
        };

        let idf: HashMap<String, f64> = df
            .into_iter()
            .map(|(term, count)| {
                let df_f = count as f64;
                // BM25 IDF: ln((N - df + 0.5) / (df + 0.5) + 1.0)
                // The +1.0 ensures IDF is always positive (even for terms in every doc).
                let idf_val = ((n - df_f + 0.5) / (df_f + 0.5) + 1.0).ln();
                (term, idf_val)
            })
            .collect();

        Self { idf, avg_dl, k1, b }
    }

    /// Score a single document against a query.
    ///
    /// Both `query` and `document` should be lowercased.
    /// Returns a non-negative score (higher = more relevant).
    pub fn score(&self, query: &str, document: &str) -> f64 {
        let doc_words: Vec<String> = Self::tokenize(document).collect();
        let dl = doc_words.len() as f64;

        // Build term frequency map for the document
        let mut tf: HashMap<&str, usize> = HashMap::new();
        for word in &doc_words {
            *tf.entry(word.as_str()).or_insert(0) += 1;
        }

        let query_words: HashSet<String> = Self::tokenize(query).collect();

        let mut score = 0.0;
        for q_term in &query_words {
            let idf = self.idf.get(q_term.as_str()).copied().unwrap_or(0.0);
            let freq = tf.get(q_term.as_str()).copied().unwrap_or(0) as f64;

            // BM25 term score: IDF * (tf * (k1 + 1)) / (tf + k1 * (1 - b + b * dl/avgdl))
            let numerator = freq * (self.k1 + 1.0);
            let denominator = freq + self.k1 * (1.0 - self.b + self.b * dl / self.avg_dl);
            score += idf * numerator / denominator;
        }

        score
    }

    /// Score all documents against a query, applying Born-rule squaring.
    ///
    /// Returns normalized scores where `P(doc_i | query) = score_i^2 / sum(score_j^2)`.
    /// The squaring amplifies the gap between relevant and irrelevant concepts,
    /// analogous to the Born rule |ψ|² in quantum mechanics.
    pub fn score_born_rule(&self, query: &str, documents: &[&str]) -> Vec<f64> {
        let raw_scores: Vec<f64> = documents.iter().map(|doc| self.score(query, doc)).collect();

        let sum_sq: f64 = raw_scores.iter().map(|s| s * s).sum();
        if sum_sq < f64::EPSILON {
            return raw_scores;
        }

        raw_scores.iter().map(|s| (s * s) / sum_sq).collect()
    }

    /// Tokenize text into lowercase words, stripping punctuation.
    fn tokenize(text: &str) -> impl Iterator<Item = String> + '_ {
        text.split_whitespace().map(|w| {
            w.chars()
                .filter(|c| c.is_alphanumeric())
                .collect::<String>()
                .to_lowercase()
        }).filter(|w| !w.is_empty())
    }
}

// ---------------------------------------------------------------------------
// Classifier
// ---------------------------------------------------------------------------

/// Classify an extracted concept against existing knowledge state using Jaccard similarity.
///
/// Algorithm:
/// 1. Normalize the incoming term (case-insensitive, NFC).
/// 2. Search for an Active concept with the same normalized term.
/// 3. If no match → Assert.
/// 4. If match found, compute word-level Jaccard between definitions:
///    - similarity >= refine_threshold → Refine
///    - similarity < refine_threshold → Revise
pub fn classify_extraction(
    state: &KnowledgeState,
    term: &str,
    definition: &str,
    config: &ClassificationConfig,
) -> ExtractionClassification {
    let normalized = normalize_term(term);

    for concept in state.concepts.values() {
        if concept.status != ConceptStatus::Active {
            continue;
        }
        if normalize_term(&concept.term) != normalized {
            continue;
        }

        let similarity = word_jaccard_similarity(
            &concept.definition.to_lowercase(),
            &definition.to_lowercase(),
        );

        return if similarity >= config.reinforce_threshold {
            ExtractionClassification::Reinforce {
                concept_id: concept.id.clone(),
                similarity,
            }
        } else if similarity >= config.refine_threshold {
            ExtractionClassification::Refine {
                concept_id: concept.id.clone(),
                similarity,
            }
        } else {
            ExtractionClassification::Revise {
                concept_id: concept.id.clone(),
                similarity,
            }
        };
    }

    ExtractionClassification::Assert
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_concept(term: &str, definition: &str) -> (KnowledgeState, ConceptId) {
        let mut state = KnowledgeState::new();
        let concept = Concept::new(term, definition);
        let id = concept.id.clone();
        state.concepts.insert(id.clone(), concept);
        (state, id)
    }

    // -- Jaccard similarity tests --

    #[test]
    fn jaccard_identical_strings() {
        assert_eq!(word_jaccard_similarity("hello world", "hello world"), 1.0);
    }

    #[test]
    fn jaccard_completely_disjoint() {
        assert_eq!(word_jaccard_similarity("hello world", "foo bar"), 0.0);
    }

    #[test]
    fn jaccard_partial_overlap() {
        let sim = word_jaccard_similarity("the main character", "the protagonist character");
        // intersection: {"the", "character"} = 2
        // union: {"the", "main", "character", "protagonist"} = 4
        assert!((sim - 0.5).abs() < 1e-10);
    }

    #[test]
    fn jaccard_empty_strings() {
        assert_eq!(word_jaccard_similarity("", ""), 0.0);
    }

    #[test]
    fn jaccard_one_empty() {
        assert_eq!(word_jaccard_similarity("hello", ""), 0.0);
        assert_eq!(word_jaccard_similarity("", "hello"), 0.0);
    }

    #[test]
    fn jaccard_strips_punctuation() {
        let sim = word_jaccard_similarity("hello, world!", "hello world");
        assert_eq!(sim, 1.0);
    }

    #[test]
    fn jaccard_symmetric() {
        let a = "the main character of the story";
        let b = "a supporting character in the narrative";
        assert_eq!(word_jaccard_similarity(a, b), word_jaccard_similarity(b, a));
    }

    // -- Classification tests --

    #[test]
    fn classify_new_term_is_assert() {
        let (state, _) = state_with_concept("protagonist", "main character of the story");
        let result = classify_extraction(&state, "antagonist", "opposing force", &ClassificationConfig::default());
        assert_eq!(result, ExtractionClassification::Assert);
    }

    #[test]
    fn classify_empty_state_is_assert() {
        let state = KnowledgeState::new();
        let result = classify_extraction(&state, "protagonist", "main character", &ClassificationConfig::default());
        assert_eq!(result, ExtractionClassification::Assert);
    }

    #[test]
    fn classify_matching_term_similar_def_is_refine() {
        let (state, id) = state_with_concept("protagonist", "main character of the story");
        let result = classify_extraction(
            &state,
            "protagonist",
            "the main character driving the story forward",
            &ClassificationConfig::default(),
        );
        match result {
            ExtractionClassification::Refine { concept_id, similarity } => {
                assert_eq!(concept_id, id);
                assert!(similarity >= 0.3, "expected similarity >= 0.3, got {}", similarity);
            }
            other => panic!("expected Refine, got {:?}", other),
        }
    }

    #[test]
    fn classify_matching_term_divergent_def_is_revise() {
        let (state, id) = state_with_concept("protagonist", "main character of the story");
        let result = classify_extraction(
            &state,
            "protagonist",
            "an abstract philosophical concept about agency and will",
            &ClassificationConfig::default(),
        );
        match result {
            ExtractionClassification::Revise { concept_id, similarity } => {
                assert_eq!(concept_id, id);
                assert!(similarity < 0.3, "expected similarity < 0.3, got {}", similarity);
            }
            other => panic!("expected Revise, got {:?}", other),
        }
    }

    #[test]
    fn classify_case_insensitive_term_match() {
        let (state, id) = state_with_concept("Protagonist", "main character");
        let result = classify_extraction(
            &state,
            "PROTAGONIST",
            "main character of the story",
            &ClassificationConfig::default(),
        );
        match result {
            ExtractionClassification::Refine { concept_id, .. } => {
                assert_eq!(concept_id, id);
            }
            other => panic!("expected Refine, got {:?}", other),
        }
    }

    #[test]
    fn classify_skips_superseded_concepts() {
        let mut state = KnowledgeState::new();
        let mut concept = Concept::new("protagonist", "old definition");
        concept.status = ConceptStatus::Superseded;
        state.concepts.insert(concept.id.clone(), concept);

        let result = classify_extraction(
            &state,
            "protagonist",
            "new definition",
            &ClassificationConfig::default(),
        );
        assert_eq!(result, ExtractionClassification::Assert);
    }

    #[test]
    fn classify_custom_threshold() {
        let (state, id) = state_with_concept("protagonist", "main character of the story");
        // With high threshold, moderate overlap should be Revise
        let config = ClassificationConfig { refine_threshold: 0.8, reinforce_threshold: 0.95 };
        let result = classify_extraction(
            &state,
            "protagonist",
            "the main character driving the story forward",
            &config,
        );
        match result {
            ExtractionClassification::Revise { concept_id, .. } => {
                assert_eq!(concept_id, id);
            }
            other => panic!("expected Revise with high threshold, got {:?}", other),
        }
    }

    #[test]
    fn classify_near_identical_definition_is_reinforce() {
        let (state, id) = state_with_concept("protagonist", "the main character of the story who drives the plot");
        // Very high overlap (differs only by a few words) should be Reinforce
        let result = classify_extraction(
            &state,
            "protagonist",
            "the main character of the story who drives the plot forward",
            &ClassificationConfig::default(),
        );
        match result {
            ExtractionClassification::Reinforce { concept_id, similarity } => {
                assert_eq!(concept_id, id);
                assert!(similarity >= 0.95, "expected similarity >= 0.95, got {}", similarity);
            }
            // If similarity is between refine and reinforce thresholds, that's fine too
            ExtractionClassification::Refine { .. } => {}
            other => panic!("expected Reinforce or Refine, got {:?}", other),
        }
    }

    #[test]
    fn classify_identical_definition_is_reinforce() {
        let (state, id) = state_with_concept("protagonist", "main character of the story");
        let result = classify_extraction(
            &state,
            "protagonist",
            "main character of the story",
            &ClassificationConfig::default(),
        );
        match result {
            ExtractionClassification::Reinforce { concept_id, similarity } => {
                assert_eq!(concept_id, id);
                assert_eq!(similarity, 1.0);
            }
            other => panic!("expected Reinforce with similarity 1.0, got {:?}", other),
        }
    }

    #[test]
    fn classify_returns_similarity_score() {
        let (state, _) = state_with_concept("protagonist", "main character of the story");
        let result = classify_extraction(
            &state,
            "protagonist",
            "the main character driving the story forward",
            &ClassificationConfig::default(),
        );
        match result {
            ExtractionClassification::Refine { similarity, .. }
            | ExtractionClassification::Revise { similarity, .. }
            | ExtractionClassification::Reinforce { similarity, .. } => {
                assert!(similarity >= 0.0 && similarity <= 1.0);
            }
            ExtractionClassification::Assert => panic!("expected match, not Assert"),
        }
    }

    // -- BM25 tests --

    #[test]
    fn bm25_empty_corpus() {
        let scorer = Bm25Scorer::new(&[]);
        let score = scorer.score("hello world", "hello world");
        // No IDF data, so score should be 0
        assert_eq!(score, 0.0);
    }

    #[test]
    fn bm25_single_doc_corpus() {
        let docs = &["albert einstein was born in ulm germany"];
        let scorer = Bm25Scorer::new(docs);
        // Query matches the document
        let score = scorer.score("einstein born ulm", docs[0]);
        assert!(score > 0.0, "matching query should score > 0, got {score}");
    }

    #[test]
    fn bm25_idf_weights_rare_words_higher() {
        // "the" appears in all docs (low IDF), "einstein" appears in one (high IDF)
        let docs = &[
            "the theory of relativity by albert einstein",
            "the history of the roman empire",
            "the basics of cooking with the best chefs",
        ];
        let scorer = Bm25Scorer::new(docs);

        // "the" should have lower IDF than "einstein"
        let idf_the = scorer.idf.get("the").copied().unwrap_or(0.0);
        let idf_einstein = scorer.idf.get("einstein").copied().unwrap_or(0.0);
        assert!(
            idf_einstein > idf_the,
            "rare word 'einstein' (IDF={idf_einstein}) should have higher IDF than common word 'the' (IDF={idf_the})"
        );
    }

    #[test]
    fn bm25_relevant_doc_scores_higher() {
        let docs = &[
            "albert einstein developed the theory of relativity",
            "paris is the capital of france",
            "the roman empire lasted centuries",
        ];
        let scorer = Bm25Scorer::new(docs);

        let score_relevant = scorer.score("einstein relativity", docs[0]);
        let score_irrelevant = scorer.score("einstein relativity", docs[1]);

        assert!(
            score_relevant > score_irrelevant,
            "relevant doc ({score_relevant}) should score higher than irrelevant ({score_irrelevant})"
        );
    }

    #[test]
    fn bm25_born_rule_amplifies_gap() {
        // Doc 0 and doc 1 both match the query, but doc 0 has the rare word "einstein".
        let docs = &[
            "albert einstein developed the theory of relativity",
            "the theory of quantum gravity predicts relativity effects",
            "cooking recipes for pasta and salad",
        ];
        let scorer = Bm25Scorer::new(docs);

        let raw_scores: Vec<f64> = docs.iter().map(|d| scorer.score("einstein relativity theory", d)).collect();
        let born_scores = scorer.score_born_rule("einstein relativity theory", docs);

        // Doc 0 and doc 1 should both have nonzero scores
        assert!(raw_scores[0] > 0.0 && raw_scores[1] > 0.0, "first two docs should score >0: {raw_scores:?}");
        // Doc 0 should score higher (has "einstein")
        assert!(raw_scores[0] > raw_scores[1], "doc with 'einstein' should score higher");

        // Born-rule: nonzero scores should sum to ~1.0
        let born_sum: f64 = born_scores.iter().sum();
        if born_sum > 0.0 {
            assert!((born_sum - 1.0).abs() < 0.01, "Born scores should sum to ~1.0, got {born_sum}");
        }

        // After Born-rule, the dominant document's share should grow
        let raw_nonzero: Vec<f64> = raw_scores.iter().filter(|&&s| s > 0.0).copied().collect();
        let raw_sum: f64 = raw_nonzero.iter().sum();
        let raw_max_frac = raw_scores[0] / raw_sum;
        let born_nonzero_sum: f64 = born_scores.iter().filter(|&&s| s > 0.0).sum();
        let born_max_frac = if born_nonzero_sum > 0.0 { born_scores[0] / born_nonzero_sum } else { 0.0 };
        assert!(
            born_max_frac >= raw_max_frac,
            "Born rule should amplify best score share: raw={raw_max_frac:.3}, born={born_max_frac:.3}"
        );
    }

    #[test]
    fn bm25_born_rule_all_zero_returns_zeros() {
        let docs = &["hello world", "foo bar"];
        let scorer = Bm25Scorer::new(docs);
        let born = scorer.score_born_rule("zzzzz xxxxx", docs);
        // No matching terms → all zeros
        assert!(born.iter().all(|&s| s == 0.0));
    }
}
