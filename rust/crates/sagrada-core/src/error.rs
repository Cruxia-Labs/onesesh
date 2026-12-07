use crate::types::ConceptId;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("concept not found: {0}")]
    ConceptNotFound(ConceptId),

    #[error("concept already exists: {0}")]
    ConceptAlreadyExists(ConceptId),

    #[error("conflict detected: {0}")]
    ConflictDetected(String),

    #[error("relation references unknown concept: {0}")]
    InvalidRelation(String),

    #[error("invalid confidence: {0}")]
    InvalidConfidence(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("hash mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },

    #[error("duplicate term: concept with term '{0}' already exists")]
    DuplicateTerm(String),

    #[error("cycle detected in DerivesFrom relations: {0}")]
    CycleDetected(String),

    #[error("invalid structure: {0}")]
    InvalidStructure(String),

    #[error("chain verification failed at record index {index}: {reason}")]
    ChainVerificationFailed { index: usize, reason: String },

    #[error("state continuity failed at record index {index}: expected prior_state_hash {expected}, got {actual}")]
    StateContinuityFailed {
        index: usize,
        expected: String,
        actual: String,
    },

    #[error("merkle proof verification failed: {0}")]
    MerkleProofFailed(String),

    #[error("provenance error: {0}")]
    ProvenanceError(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn error_display_messages() {
        let id = ConceptId::from_uuid(Uuid::nil());
        let err = EngineError::ConceptNotFound(id);
        assert!(err.to_string().contains("concept not found"));

        let err = EngineError::ConflictDetected("test conflict".into());
        assert!(err.to_string().contains("test conflict"));

        let err = EngineError::HashMismatch {
            expected: "abc".into(),
            actual: "def".into(),
        };
        assert!(err.to_string().contains("abc"));
        assert!(err.to_string().contains("def"));
    }
}
