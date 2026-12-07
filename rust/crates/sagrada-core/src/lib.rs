pub mod agm;
pub mod analysis;
pub mod belief_root;
pub mod classification;
pub mod diff;
pub mod error;
pub mod exchange;
pub mod knowledge_state;
pub mod merkle;
pub mod operations;
pub mod serialization;
pub mod structure;
pub mod types;

// Re-export core types at crate root
pub use agm::{check_agm_compliance, AgmReport, PostulateResult};
pub use belief_root::{
    belief_root, belief_root_preimage, belief_rows, diff_by_term, divergence_index, relation_root,
    relation_root_preimage, relation_rows, BeliefRow, RelationRow, TermDiff,
};
pub use analysis::{
    argumentation_status, coherence, concept_stability, epistemic_direction, impact_radius,
    relation_analytics, source_analytics, ArgumentationReport, ArcStep, CoherenceReport,
    Direction, DirectionReport, ImpactReport, RelationReport, SourceReport, StabilityMetrics,
};
pub use classification::{
    classify_extraction, word_jaccard_similarity, Bm25Scorer, ClassificationConfig,
    ExtractionClassification,
};
pub use diff::StateDiff;
pub use error::EngineError;
pub use merkle::{
    reconstruct_state, verify_chain, verify_chain_and_continuity, verify_proof,
    verify_state_continuity, ChainVerificationResult, MerkleProof, MerkleTree,
};
pub use exchange::{
    record_from_json, record_to_json, records_from_json, records_to_json, state_from_json,
    state_to_json,
};
pub use operations::{recompute_chain_hash, ApplyContext};
pub use types::*;

pub mod epistemic_graph;
pub mod hierarchical;
pub mod provenance;
#[cfg(feature = "sheaf")]
pub mod restrictions;
#[cfg(feature = "sheaf")]
pub mod sheaf;
pub mod temporal;
pub mod termops;
pub mod verification;

// Re-export epistemic graph types
pub use epistemic_graph::{CrossDocumentEdge, EpistemicGraph, VerificationResult};

// Re-export hierarchical types
pub use hierarchical::{EpistemicLevel, HierarchicalState, LevelState};

// Re-export restriction types
#[cfg(feature = "sheaf")]
pub use restrictions::{
    check_operation_allowed, evaluate_restrictions, Constraint, CoherenceEvent,
    RestrictionConfig, RestrictionReport, Severity,
};

// Re-export sheaf types
#[cfg(feature = "sheaf")]
pub use sheaf::{
    hierarchical_coherence, level_coherence, spectral_coherence, HierarchicalCoherence,
    LevelCoherence,
};

// Re-export verification types
pub use verification::{
    build_structured_context, verify_context, ContextVerification, Passage,
    PairwiseRelation, StructuredContext,
};

// Re-export temporal types
pub use temporal::{
    birth_index_by_term, concept_history, concept_history_by_term, convergence_trajectory,
    minted_concepts, range_diff, state_at, BirthIndex, CoherenceSnapshot, ConceptSnapshot,
};

// Re-export term-addressed replay (W6)
pub use termops::{
    records_to_termops, replay_ops, ripple_preview, CascadedRetraction, OnMissing, Outcome,
    OutcomeCounts, ReplayPolicy, ReplayResult, TermOp, TermOpKind,
};

// Re-export provenance types
pub use provenance::{
    ProvActivity, ProvActivityType, ProvAgent, ProvAgentType, ProvEntity, ProvEntityType,
    ProvRelation, ProvRelationType, ProvenanceGraph, ProvenanceId,
};
