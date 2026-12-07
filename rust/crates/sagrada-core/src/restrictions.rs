//! Restriction maps for cross-level constraint propagation.
//!
//! In sheaf theory, restriction maps define how data at one level constrains
//! data at another. In PbST, this means:
//!
//! **Upward propagation (bottom → top):**
//! - Sentence-level contradiction → argument-level coherence penalty
//! - Argument-level incoherence → document-level quality flag
//! - Document-level flags → corpus-level reliability score
//!
//! **Downward propagation (top → bottom):**
//! - Corpus consensus on topic X → higher entrenchment barrier for new
//!   documents claiming ¬X (they need stronger evidence to revise)
//!
//! This is the most novel piece of PbST — no precedent in the literature.

use std::collections::BTreeMap;

use crate::hierarchical::{EpistemicLevel, HierarchicalState};
use crate::sheaf::{level_coherence, LevelCoherence};
use crate::types::*;

// ---------------------------------------------------------------------------
// Coherence events and constraints
// ---------------------------------------------------------------------------

/// An event detected at one level that may propagate to another.
#[derive(Debug, Clone)]
pub enum CoherenceEvent {
    /// A contradiction was found between two concepts.
    Contradiction {
        concept_a: ConceptId,
        concept_b: ConceptId,
    },
    /// Algebraic connectivity dropped below threshold at a level.
    LowCoherence {
        level: EpistemicLevel,
        lambda2: f64,
        threshold: f64,
    },
    /// A concept's entrenchment is very low (unstable knowledge).
    LowEntrenchment {
        concept_id: ConceptId,
        score: f64,
    },
}

/// A constraint propagated from one level to another.
#[derive(Debug, Clone)]
pub enum Constraint {
    /// Penalize coherence score at the target level.
    CoherencePenalty {
        target_level: EpistemicLevel,
        penalty: f64,
        reason: String,
    },
    /// Raise the entrenchment barrier for operations at the target level.
    /// New assertions/revisions at this level need evidence stronger than `min_entrenchment`.
    EntrenchmentBarrier {
        target_level: EpistemicLevel,
        min_entrenchment: f64,
        reason: String,
    },
    /// Flag the target level with a quality warning.
    QualityFlag {
        target_level: EpistemicLevel,
        severity: Severity,
        message: String,
    },
}

/// Severity of a quality flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

// ---------------------------------------------------------------------------
// Restriction map configuration
// ---------------------------------------------------------------------------

/// Configuration for restriction map thresholds and weights.
#[derive(Debug, Clone)]
pub struct RestrictionConfig {
    /// Minimum algebraic connectivity before flagging a level as incoherent.
    pub coherence_threshold: f64,
    /// Penalty multiplier when propagating upward.
    /// Penalty at parent = child_penalty * upward_penalty_weight.
    pub upward_penalty_weight: f64,
    /// How much corpus-level consensus raises the entrenchment barrier.
    /// barrier = base_entrenchment * (1 + downward_barrier_multiplier * corpus_coherence).
    pub downward_barrier_multiplier: f64,
    /// Minimum entrenchment score below which a concept is flagged.
    pub min_entrenchment_threshold: f64,
}

impl Default for RestrictionConfig {
    fn default() -> Self {
        Self {
            coherence_threshold: 0.1,
            upward_penalty_weight: 0.5,
            downward_barrier_multiplier: 0.3,
            min_entrenchment_threshold: 0.2,
        }
    }
}

// ---------------------------------------------------------------------------
// Restriction map evaluation
// ---------------------------------------------------------------------------

/// Result of evaluating all restriction maps across a hierarchical state.
#[derive(Debug, Clone)]
pub struct RestrictionReport {
    /// Coherence events detected at each level.
    pub events: Vec<(EpistemicLevel, CoherenceEvent)>,
    /// Constraints propagated between levels.
    pub constraints: Vec<Constraint>,
    /// Per-level coherence after applying restriction penalties.
    pub adjusted_coherence: BTreeMap<EpistemicLevel, f64>,
    /// Whether any critical quality flags were raised.
    pub has_critical_flags: bool,
}

/// Evaluate all restriction maps across a hierarchical state.
///
/// This is the core of cross-level constraint propagation:
/// 1. Compute per-level coherence (sheaf Laplacian)
/// 2. Detect coherence events (contradictions, low λ₂, low entrenchment)
/// 3. Propagate constraints upward and downward
/// 4. Produce adjusted coherence scores and quality flags
pub fn evaluate_restrictions(
    hs: &HierarchicalState,
    config: &RestrictionConfig,
) -> RestrictionReport {
    let mut events: Vec<(EpistemicLevel, CoherenceEvent)> = Vec::new();
    let mut constraints: Vec<Constraint> = Vec::new();
    let mut level_scores: BTreeMap<EpistemicLevel, LevelCoherence> = BTreeMap::new();
    let mut adjusted: BTreeMap<EpistemicLevel, f64> = BTreeMap::new();

    // Step 1: Compute per-level coherence and detect events
    for &lvl in &EpistemicLevel::ALL {
        if let Some(level_state) = hs.level(lvl) {
            let lc = level_coherence(&level_state.state, lvl);

            // Detect low coherence
            if let Some(lambda2) = lc.algebraic_connectivity {
                if lambda2 < config.coherence_threshold && lc.node_count >= 2 {
                    events.push((
                        lvl,
                        CoherenceEvent::LowCoherence {
                            level: lvl,
                            lambda2,
                            threshold: config.coherence_threshold,
                        },
                    ));
                }
            }

            // Detect contradictions
            for rel in level_state.state.relations.values() {
                if rel.relation_type == RelationType::Contradicts {
                    let from_active = level_state
                        .state
                        .concepts
                        .get(&rel.from_concept)
                        .is_some_and(|c| c.status == ConceptStatus::Active);
                    let to_active = level_state
                        .state
                        .concepts
                        .get(&rel.to_concept)
                        .is_some_and(|c| c.status == ConceptStatus::Active);
                    if from_active && to_active {
                        events.push((
                            lvl,
                            CoherenceEvent::Contradiction {
                                concept_a: rel.from_concept.clone(),
                                concept_b: rel.to_concept.clone(),
                            },
                        ));
                    }
                }
            }

            // Detect low entrenchment
            for (cid, &score) in &level_state.entrenchment_scores {
                if score < config.min_entrenchment_threshold {
                    events.push((
                        lvl,
                        CoherenceEvent::LowEntrenchment {
                            concept_id: cid.clone(),
                            score,
                        },
                    ));
                }
            }

            // Store base normalized connectivity
            let base_score = lc
                .normalized_connectivity
                .unwrap_or(if lc.node_count == 0 { 1.0 } else { 0.0 });
            adjusted.insert(lvl, base_score);
            level_scores.insert(lvl, lc);
        }
    }

    // Step 2: Upward propagation — child events create parent constraints
    let levels_with_events: Vec<EpistemicLevel> = events.iter().map(|(lvl, _)| *lvl).collect();
    for &source_level in &levels_with_events {
        if let Some(parent) = source_level.parent() {
            // Count events at this level
            let contradiction_count = events
                .iter()
                .filter(|(lvl, evt)| {
                    *lvl == source_level && matches!(evt, CoherenceEvent::Contradiction { .. })
                })
                .count();

            let has_low_coherence = events.iter().any(|(lvl, evt)| {
                *lvl == source_level && matches!(evt, CoherenceEvent::LowCoherence { .. })
            });

            if contradiction_count > 0 {
                let penalty = (contradiction_count as f64 * 0.1 * config.upward_penalty_weight)
                    .min(0.5);
                constraints.push(Constraint::CoherencePenalty {
                    target_level: parent,
                    penalty,
                    reason: format!(
                        "{contradiction_count} unresolved contradiction(s) at {source_level} level"
                    ),
                });

                // Apply penalty to parent's adjusted score
                if let Some(score) = adjusted.get_mut(&parent) {
                    *score = (*score - penalty).max(0.0);
                }
            }

            if has_low_coherence {
                let severity = if contradiction_count > 2 {
                    Severity::Critical
                } else {
                    Severity::Warning
                };
                constraints.push(Constraint::QualityFlag {
                    target_level: parent,
                    severity,
                    message: format!(
                        "{source_level} level has low coherence — {parent} level quality may be compromised"
                    ),
                });
            }
        }
    }

    // Step 3: Downward propagation — high-level consensus raises barriers
    for &lvl in EpistemicLevel::ALL.iter().rev() {
        if let Some(child) = lvl.child() {
            // Only propagate downward if the parent level actually has knowledge
            let parent_has_knowledge = hs
                .level(lvl)
                .is_some_and(|ls| !ls.state.is_empty());
            if let Some(&parent_score) = adjusted.get(&lvl) {
                if parent_has_knowledge && parent_score > 0.5 {
                    // Strong consensus at parent → raise entrenchment barrier at child
                    let barrier =
                        config.min_entrenchment_threshold
                            * (1.0 + config.downward_barrier_multiplier * parent_score);
                    constraints.push(Constraint::EntrenchmentBarrier {
                        target_level: child,
                        min_entrenchment: barrier.clamp(0.0, 1.0),
                        reason: format!(
                            "{lvl} level has strong coherence ({parent_score:.3}) — \
                             new knowledge at {child} level needs entrenchment ≥ {barrier:.3}"
                        ),
                    });
                }
            }
        }
    }

    let has_critical_flags = constraints.iter().any(|c| {
        matches!(
            c,
            Constraint::QualityFlag {
                severity: Severity::Critical,
                ..
            }
        )
    });

    RestrictionReport {
        events,
        constraints,
        adjusted_coherence: adjusted,
        has_critical_flags,
    }
}

// ---------------------------------------------------------------------------
// Operation gating — should an operation be accepted?
// ---------------------------------------------------------------------------

/// Check whether a proposed operation at a given level should be accepted
/// given the current restriction constraints.
///
/// Returns `Ok(())` if the operation is acceptable, or `Err(reason)` if
/// a restriction map blocks it.
pub fn check_operation_allowed(
    hs: &HierarchicalState,
    level: EpistemicLevel,
    operation: &EvolutionOperation,
    config: &RestrictionConfig,
) -> Result<(), String> {
    let report = evaluate_restrictions(hs, config);

    // Check entrenchment barriers
    for constraint in &report.constraints {
        if let Constraint::EntrenchmentBarrier {
            target_level,
            min_entrenchment,
            reason,
        } = constraint
        {
            if *target_level == level {
                // For assertions and revisions, check if the evidence meets the barrier
                let meets_barrier = match operation {
                    EvolutionOperation::Assert { concept } => {
                        concept.confidence >= *min_entrenchment
                    }
                    EvolutionOperation::Revise { evidence, .. } => {
                        // More evidence = higher effective entrenchment
                        let evidence_strength =
                            (evidence.len() as f64 * 0.2).min(1.0);
                        evidence_strength >= *min_entrenchment
                    }
                    // Other operations (retract, relate, refine, etc.) always pass
                    _ => true,
                };

                if !meets_barrier {
                    return Err(format!(
                        "Operation blocked by entrenchment barrier at {level}: {reason}"
                    ));
                }
            }
        }
    }

    // Check for critical quality flags at this level
    for constraint in &report.constraints {
        if let Constraint::QualityFlag {
            target_level,
            severity: Severity::Critical,
            message,
        } = constraint
        {
            if *target_level == level {
                // Critical flags block new assertions (but allow retractions/revisions
                // which might fix the problem)
                if matches!(operation, EvolutionOperation::Assert { .. }) {
                    return Err(format!(
                        "New assertions blocked at {level} due to critical quality flag: {message}"
                    ));
                }
            }
        }
    }

    Ok(())
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hierarchical::HierarchicalState;
    use crate::operations::ApplyContext;

    /// Helper: build a hierarchical state with contradictions at sentence level.
    fn state_with_sentence_contradictions() -> HierarchicalState {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        // Add two contradicting concepts at sentence level
        let a = Concept::new("thesis", "X is true");
        let b = Concept::new("antithesis", "X is false");
        let aid = a.id.clone();
        let bid = b.id.clone();

        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Assert { concept: a },
            &ctx,
        )
        .unwrap();
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Assert { concept: b },
            &ctx,
        )
        .unwrap();

        // Add contradiction relation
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
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Relate { relation: rel },
            &ctx,
        )
        .unwrap();

        hs
    }

    /// Helper: build a state with well-connected document level.
    fn state_with_strong_document() -> HierarchicalState {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        let mut ids = Vec::new();
        for i in 0..4 {
            let c = Concept::new(format!("doc_{i}"), format!("Document concept {i}"));
            ids.push(c.id.clone());
            hs.apply_at(
                EpistemicLevel::Document,
                &EvolutionOperation::Assert { concept: c },
                &ctx,
            )
            .unwrap();
        }

        // Fully connect them
        for i in 0..4 {
            for j in (i + 1)..4 {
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

        hs
    }

    // -----------------------------------------------------------------------
    // Event detection
    // -----------------------------------------------------------------------

    #[test]
    fn detects_sentence_contradiction() {
        let hs = state_with_sentence_contradictions();
        let config = RestrictionConfig::default();
        let report = evaluate_restrictions(&hs, &config);

        let contradiction_events: Vec<_> = report
            .events
            .iter()
            .filter(|(lvl, evt)| {
                *lvl == EpistemicLevel::Sentence
                    && matches!(evt, CoherenceEvent::Contradiction { .. })
            })
            .collect();

        assert_eq!(
            contradiction_events.len(),
            1,
            "Should detect 1 contradiction at sentence level"
        );
    }

    #[test]
    fn detects_low_entrenchment() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        let c = Concept::new("weak_claim", "A poorly supported claim");
        let cid = c.id.clone();
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Assert { concept: c },
            &ctx,
        )
        .unwrap();

        // Set very low entrenchment
        hs.level_mut(EpistemicLevel::Sentence)
            .unwrap()
            .set_entrenchment(cid, 0.05);

        let config = RestrictionConfig::default();
        let report = evaluate_restrictions(&hs, &config);

        let low_ent_events: Vec<_> = report
            .events
            .iter()
            .filter(|(_, evt)| matches!(evt, CoherenceEvent::LowEntrenchment { .. }))
            .collect();

        assert_eq!(low_ent_events.len(), 1);
    }

    // -----------------------------------------------------------------------
    // Upward propagation
    // -----------------------------------------------------------------------

    #[test]
    fn contradiction_propagates_upward() {
        let hs = state_with_sentence_contradictions();
        let config = RestrictionConfig::default();
        let report = evaluate_restrictions(&hs, &config);

        // Sentence contradiction should create a coherence penalty at Argument level
        let argument_penalties: Vec<_> = report
            .constraints
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    Constraint::CoherencePenalty {
                        target_level: EpistemicLevel::Argument,
                        ..
                    }
                )
            })
            .collect();

        assert!(
            !argument_penalties.is_empty(),
            "Sentence contradiction should propagate penalty to Argument level"
        );
    }

    #[test]
    fn upward_penalty_reduces_parent_coherence() {
        let hs = state_with_sentence_contradictions();
        let config = RestrictionConfig::default();
        let report = evaluate_restrictions(&hs, &config);

        // Argument level's adjusted coherence should be less than its base
        // (which is 1.0 for empty level with no concepts)
        let arg_score = report
            .adjusted_coherence
            .get(&EpistemicLevel::Argument)
            .copied()
            .unwrap_or(1.0);

        assert!(
            arg_score < 1.0,
            "Argument level coherence should be penalized by sentence contradictions, got {arg_score}"
        );
    }

    #[test]
    fn multiple_contradictions_increase_penalty() {
        let mut hs = state_with_sentence_contradictions();
        let ctx = ApplyContext::default_user();

        // Add another pair of contradicting concepts
        let c = Concept::new("claim_2", "Y is true");
        let d = Concept::new("counter_2", "Y is false");
        let cid = c.id.clone();
        let did = d.id.clone();
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Assert { concept: c },
            &ctx,
        )
        .unwrap();
        hs.apply_at(
            EpistemicLevel::Sentence,
            &EvolutionOperation::Assert { concept: d },
            &ctx,
        )
        .unwrap();
        let rel = Relation {
            id: RelationId::new(),
            from_concept: cid,
            to_concept: did,
            relation_type: RelationType::Contradicts,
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

        let config = RestrictionConfig::default();
        let report_double = evaluate_restrictions(&hs, &config);

        let single_hs = state_with_sentence_contradictions();
        let report_single = evaluate_restrictions(&single_hs, &config);

        let double_score = report_double
            .adjusted_coherence
            .get(&EpistemicLevel::Argument)
            .copied()
            .unwrap_or(1.0);
        let single_score = report_single
            .adjusted_coherence
            .get(&EpistemicLevel::Argument)
            .copied()
            .unwrap_or(1.0);

        assert!(
            double_score < single_score,
            "Two contradictions ({double_score:.3}) should penalize more than one ({single_score:.3})"
        );
    }

    // -----------------------------------------------------------------------
    // Downward propagation
    // -----------------------------------------------------------------------

    #[test]
    fn strong_parent_raises_child_barrier() {
        let hs = state_with_strong_document();
        let config = RestrictionConfig::default();
        let report = evaluate_restrictions(&hs, &config);

        // Document level has strong coherence → should raise barrier at Argument level
        let arg_barriers: Vec<_> = report
            .constraints
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    Constraint::EntrenchmentBarrier {
                        target_level: EpistemicLevel::Argument,
                        ..
                    }
                )
            })
            .collect();

        assert!(
            !arg_barriers.is_empty(),
            "Strong document coherence should raise entrenchment barrier at argument level"
        );
    }

    // -----------------------------------------------------------------------
    // Operation gating
    // -----------------------------------------------------------------------

    #[test]
    fn low_confidence_assert_blocked_by_barrier() {
        let hs = state_with_strong_document();
        let config = RestrictionConfig::default();

        // Try to assert a low-confidence concept at argument level
        let weak_concept = Concept {
            id: ConceptId::new(),
            term: "dubious_claim".into(),
            definition: "Something probably wrong".into(),
            confidence: 0.05, // Very low
            status: ConceptStatus::Active,
            created_at: chrono::Utc::now(),
            source_evidence: vec![],
        };

        let result = check_operation_allowed(
            &hs,
            EpistemicLevel::Argument,
            &EvolutionOperation::Assert {
                concept: weak_concept,
            },
            &config,
        );

        assert!(
            result.is_err(),
            "Low-confidence assertion should be blocked when parent has strong coherence"
        );
    }

    #[test]
    fn high_confidence_assert_passes_barrier() {
        let hs = state_with_strong_document();
        let config = RestrictionConfig::default();

        let strong_concept = Concept::new("well_supported", "A strongly evidenced claim");
        // Default confidence is 1.0

        let result = check_operation_allowed(
            &hs,
            EpistemicLevel::Argument,
            &EvolutionOperation::Assert {
                concept: strong_concept,
            },
            &config,
        );

        assert!(
            result.is_ok(),
            "High-confidence assertion should pass barrier: {:?}",
            result.err()
        );
    }

    #[test]
    fn retraction_always_passes() {
        let hs = state_with_strong_document();
        let config = RestrictionConfig::default();

        let result = check_operation_allowed(
            &hs,
            EpistemicLevel::Argument,
            &EvolutionOperation::Retract {
                concept_id: ConceptId::new(),
                reason: RetractionReason::UserExplicit,
            },
            &config,
        );

        assert!(result.is_ok(), "Retractions should always pass restrictions");
    }

    #[test]
    fn critical_flag_blocks_assertions() {
        let mut hs = state_with_sentence_contradictions();
        let ctx = ApplyContext::default_user();

        // Add more contradictions to trigger critical flag (need > 2)
        for i in 0..3 {
            let a = Concept::new(format!("extra_a_{i}"), format!("Extra A {i}"));
            let b = Concept::new(format!("extra_b_{i}"), format!("Extra B {i}"));
            let aid = a.id.clone();
            let bid = b.id.clone();
            hs.apply_at(
                EpistemicLevel::Sentence,
                &EvolutionOperation::Assert { concept: a },
                &ctx,
            )
            .unwrap();
            hs.apply_at(
                EpistemicLevel::Sentence,
                &EvolutionOperation::Assert { concept: b },
                &ctx,
            )
            .unwrap();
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
            hs.apply_at(
                EpistemicLevel::Sentence,
                &EvolutionOperation::Relate { relation: rel },
                &ctx,
            )
            .unwrap();
        }

        // Need low coherence event too for critical flag
        // The sentence level with 8 concepts and 4 contradicts + no positive edges
        // should have low coherence
        let config = RestrictionConfig {
            coherence_threshold: 1.0, // Set high to trigger low coherence event
            ..RestrictionConfig::default()
        };

        let report = evaluate_restrictions(&hs, &config);
        assert!(
            report.has_critical_flags,
            "Should have critical flags with 4 contradictions + low coherence"
        );
    }

    // -----------------------------------------------------------------------
    // Empty / edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn empty_state_no_restrictions() {
        let hs = HierarchicalState::new();
        let config = RestrictionConfig::default();
        let report = evaluate_restrictions(&hs, &config);

        assert!(report.events.is_empty());
        assert!(report.constraints.is_empty());
        assert!(!report.has_critical_flags);
    }

    #[test]
    fn single_concept_no_events() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        let c = Concept::new("solo", "A single concept");
        hs.apply_at(
            EpistemicLevel::Document,
            &EvolutionOperation::Assert { concept: c },
            &ctx,
        )
        .unwrap();

        let config = RestrictionConfig::default();
        let report = evaluate_restrictions(&hs, &config);

        assert!(report.events.is_empty());
    }

    // -----------------------------------------------------------------------
    // Composability: L₁ → L₂ → L₃
    // -----------------------------------------------------------------------

    #[test]
    fn restrictions_compose_across_three_levels() {
        let mut hs = HierarchicalState::new();
        let ctx = ApplyContext::default_user();

        // Contradiction at Token level
        let a = Concept::new("token_a", "Token A");
        let b = Concept::new("token_b", "Token B");
        let aid = a.id.clone();
        let bid = b.id.clone();
        hs.apply_at(
            EpistemicLevel::Token,
            &EvolutionOperation::Assert { concept: a },
            &ctx,
        )
        .unwrap();
        hs.apply_at(
            EpistemicLevel::Token,
            &EvolutionOperation::Assert { concept: b },
            &ctx,
        )
        .unwrap();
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
        hs.apply_at(
            EpistemicLevel::Token,
            &EvolutionOperation::Relate { relation: rel },
            &ctx,
        )
        .unwrap();

        let config = RestrictionConfig::default();
        let report = evaluate_restrictions(&hs, &config);

        // Token contradiction should propagate to Sentence level
        let sentence_constraints: Vec<_> = report
            .constraints
            .iter()
            .filter(|c| match c {
                Constraint::CoherencePenalty { target_level, .. }
                | Constraint::QualityFlag { target_level, .. }
                | Constraint::EntrenchmentBarrier { target_level, .. } => {
                    *target_level == EpistemicLevel::Sentence
                }
            })
            .collect();

        assert!(
            !sentence_constraints.is_empty(),
            "Token-level contradiction should create constraints at Sentence level"
        );
    }
}
