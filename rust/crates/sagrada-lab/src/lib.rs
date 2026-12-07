//! Scientific computation shared by independent lab clients. This crate has no
//! database, network, provider, funding, dispatch or activation authority.
//! Native Sagrada supplies state transitions and verified history replay.
//! Generic claim reassessment is an explicit extension, not logical retraction.
mod codec;
mod reassessment;

pub use codec::{sha256, MAX_ARTIFACT_BYTES};
pub use reassessment::*;
pub use sagrada_core;

use chrono::{DateTime, Utc};
use sagrada_core::{
    ApplyContext, EvolutionOperation, EvolutionRecord, Hash, KnowledgeState, OperationSource,
    ProvenanceGraph,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const SCHEMA_VERSION: u32 = 1;
pub const SEMANTICS_VERSION: &str = "sagrada-lab.native-explicit.v1+native-canon2";
pub const NATIVE_PROFILE: &str = "native_explicit_v1";
pub const MAX_HISTORY_RECORDS: usize = 4096;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid scientific input: {0}")]
    Invalid(String),
    #[error("unsupported scientific profile: {0}")]
    Unsupported(String),
    #[error("scientific verification failed: {0}")]
    Verification(String),
    #[error("native scientific operation failed: {0}")]
    Native(String),
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeHistory {
    pub schema_version: u32,
    pub records: Vec<EvolutionRecord>,
}
impl Default for NativeHistory {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            records: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeChangeRequest {
    pub schema_version: u32,
    pub profile: String,
    pub history_sha256: String,
    pub operation: EvolutionOperation,
    pub timestamp: DateTime<Utc>,
    pub source: OperationSource,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceReport {
    pub schema_version: u32,
    pub semantics_version: String,
    pub history_sha256: String,
    pub verified_records: usize,
    pub resulting_state_hash: String,
    pub full_state_sha256: String,
    pub graph: ProvenanceGraph,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ChangeArtifact {
    pub schema_version: u32,
    pub semantics_version: String,
    pub profile: String,
    pub input_history_sha256: String,
    pub input_request_sha256: String,
    pub prior_state_hash: String,
    pub resulting_state_hash: String,
    pub resulting_chain_hash: String,
    pub full_state_sha256: String,
    pub full_state: Value,
    pub history: NativeHistory,
    pub provenance: ProvenanceReport,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedChange {
    pub schema_version: u32,
    pub semantics_version: String,
    pub artifact_sha256: String,
    pub input_history_sha256: String,
    pub input_request_sha256: String,
    pub resulting_state_hash: String,
    pub resulting_chain_hash: String,
    pub full_state_sha256: String,
    pub verified_records: usize,
    pub activation_authorized: bool,
}

fn native_error(error: sagrada_core::EngineError) -> Error {
    Error::Native(error.to_string())
}
fn mismatch(message: &str) -> Error {
    Error::Verification(message.into())
}
fn schema(version: u32) -> Result<()> {
    if version == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(Error::Unsupported("scientific schema version".into()))
    }
}
fn finite_operation(operation: &EvolutionOperation) -> Result<()> {
    let valid = match operation {
        EvolutionOperation::Assert { concept } => concept.confidence.is_finite(),
        EvolutionOperation::Relate { relation } => {
            relation.confidence.is_finite()
                && relation
                    .classification_confidence
                    .is_none_or(f64::is_finite)
        }
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Invalid("nonfinite scientific number".into()))
    }
}
fn finite_record(record: &EvolutionRecord) -> Result<()> {
    finite_operation(&record.operation)?;
    let j = &record.justification;
    if j.minimality_score.is_finite()
        && j.content_shift_score.is_none_or(f64::is_finite)
        && j.structure_delta_score.is_none_or(f64::is_finite)
    {
        Ok(())
    } else {
        Err(Error::Invalid("nonfinite scientific justification".into()))
    }
}
fn validate_history(history: &NativeHistory) -> Result<()> {
    schema(history.schema_version)?;
    if history.records.len() > MAX_HISTORY_RECORDS {
        return Err(Error::Invalid("history exceeds 4096 records".into()));
    }
    let mut occurrences = BTreeSet::new();
    for record in &history.records {
        finite_record(record)?;
        if !occurrences.insert(record.id.clone()) {
            return Err(Error::Invalid("duplicate native occurrence ID".into()));
        }
    }
    Ok(())
}
fn validate_request(request: &NativeChangeRequest) -> Result<()> {
    schema(request.schema_version)?;
    if request.profile != NATIVE_PROFILE {
        return Err(Error::Unsupported(request.profile.clone()));
    }
    codec::digest(&request.history_sha256)?;
    finite_operation(&request.operation)
}

pub fn encode_history(history: &NativeHistory) -> Result<Vec<u8>> {
    validate_history(history)?;
    codec::encode(history)
}
pub fn decode_history(bytes: &[u8]) -> Result<NativeHistory> {
    let history = codec::decode(bytes)?;
    validate_history(&history)?;
    Ok(history)
}
pub fn encode_request(request: &NativeChangeRequest) -> Result<Vec<u8>> {
    validate_request(request)?;
    codec::encode(request)
}
pub fn decode_request(bytes: &[u8]) -> Result<NativeChangeRequest> {
    let request = codec::decode(bytes)?;
    validate_request(&request)?;
    Ok(request)
}
pub fn encode_change(change: &ChangeArtifact) -> Result<Vec<u8>> {
    schema(change.schema_version)?;
    validate_history(&change.history)?;
    codec::encode(change)
}
pub fn decode_change(bytes: &[u8]) -> Result<ChangeArtifact> {
    let change: ChangeArtifact = codec::decode(bytes)?;
    schema(change.schema_version)?;
    validate_history(&change.history)?;
    Ok(change)
}

pub fn encode_provenance(report: &ProvenanceReport) -> Result<Vec<u8>> {
    codec::encode(report)
}
pub fn encode_verified_change(report: &VerifiedChange) -> Result<Vec<u8>> {
    codec::encode(report)
}

/// Verify the supplied records themselves before replay. Native reconstruction
/// recomputes each operation's justification; that alone cannot establish that
/// the supplied justification bytes match their retained chain hash.
fn checked_reconstruct(history: &NativeHistory) -> Result<KnowledgeState> {
    validate_history(history)?;
    let initial = KnowledgeState::new();
    sagrada_core::merkle::verify_chain_and_continuity(
        &history.records,
        &Hash::zero(),
        &initial.state_hash(),
    )
    .map_err(native_error)?;
    sagrada_core::merkle::reconstruct_state(&initial, &history.records, &Hash::zero())
        .map_err(native_error)
}

/// Reconstruct from fixed empty genesis after checking supplied record bytes,
/// native chain continuity and native operation replay. No cached state or
/// unverified temporal-display path is trusted.
pub fn reconstruct(history_bytes: &[u8]) -> Result<KnowledgeState> {
    checked_reconstruct(&decode_history(history_bytes)?)
}

fn provenance_limits() -> Vec<String> {
    vec![
        "Native transition and chain integrity verified; semantic truth is not established.".into(),
        "Source references in native evidence are preserved, not independently fetched or authenticated.".into(),
        "Generic claim dependencies are not logical DerivesFrom edges.".into(),
    ]
}
fn change_limits() -> Vec<String> {
    vec![
        "Prepared scientific candidate only; current grants and source-version activation remain daemon responsibilities.".into(),
        "Native record occurrence IDs are retained. Repeated evaluation may differ in occurrence bytes while semantic state and chain identities agree.".into(),
        "No execution, financial, delivery or historical obligation is modified by this function.".into(),
    ]
}
fn state_value(state: &KnowledgeState) -> Result<Value> {
    serde_json::to_value(state)
        .map_err(|_| Error::Invalid("full scientific state cannot be encoded".into()))
}

pub fn provenance(history_bytes: &[u8]) -> Result<ProvenanceReport> {
    let history = decode_history(history_bytes)?;
    let state = checked_reconstruct(&history)?;
    let full_state = state_value(&state)?;
    Ok(ProvenanceReport {
        schema_version: SCHEMA_VERSION,
        semantics_version: SEMANTICS_VERSION.into(),
        history_sha256: sha256(history_bytes),
        verified_records: history.records.len(),
        resulting_state_hash: state.state_hash().to_hex(),
        full_state_sha256: sha256(&codec::encode_value(&full_state)?),
        graph: ProvenanceGraph::from_records(&history.records),
        limitations: provenance_limits(),
    })
}

/// Compute through native Sagrada. Explicit time prevents hidden clock choice;
/// the native engine still assigns a fresh occurrence UUID. No ID is rewritten.
pub fn evaluate_change(
    history_bytes: &[u8],
    request: &NativeChangeRequest,
) -> Result<ChangeArtifact> {
    validate_request(request)?;
    let request_bytes = encode_request(request)?;
    if request.history_sha256 != sha256(history_bytes) {
        return Err(mismatch("history bytes do not match request"));
    }
    let mut history = decode_history(history_bytes)?;
    if history.records.len() == MAX_HISTORY_RECORDS {
        return Err(Error::Invalid(
            "history has no remaining record capacity".into(),
        ));
    }
    let state = checked_reconstruct(&history)?;
    let previous_chain = history
        .records
        .last()
        .map_or(Hash::zero(), |r| r.chain_hash.clone());
    let context = ApplyContext {
        source: request.source.clone(),
        previous_chain_hash: previous_chain,
        timestamp: Some(request.timestamp),
    };
    let prior_state_hash = state.state_hash().to_hex();
    let (new_state, record) = state
        .apply(&request.operation, &context)
        .map_err(native_error)?;
    let chain_hash = record.chain_hash.to_hex();
    history.records.push(record);
    let full_state = state_value(&new_state)?;
    let history_out = encode_history(&history)?;
    let output = ChangeArtifact {
        schema_version: SCHEMA_VERSION,
        semantics_version: SEMANTICS_VERSION.into(),
        profile: NATIVE_PROFILE.into(),
        input_history_sha256: sha256(history_bytes),
        input_request_sha256: sha256(&request_bytes),
        prior_state_hash,
        resulting_state_hash: new_state.state_hash().to_hex(),
        resulting_chain_hash: chain_hash,
        full_state_sha256: sha256(&codec::encode_value(&full_state)?),
        full_state,
        provenance: provenance(&history_out)?,
        history,
        limitations: change_limits(),
    };
    // Exercise the same exported verifier as consumers before returning.
    verify_change(history_bytes, request, &encode_change(&output)?)?;
    Ok(output)
}

pub fn verify_change(
    history_bytes: &[u8],
    request: &NativeChangeRequest,
    change_bytes: &[u8],
) -> Result<VerifiedChange> {
    validate_request(request)?;
    if request.history_sha256 != sha256(history_bytes) {
        return Err(mismatch("request binds other source bytes"));
    }
    let input = decode_history(history_bytes)?;
    let change = decode_change(change_bytes)?;
    let request_sha = sha256(&encode_request(request)?);
    if change.semantics_version != SEMANTICS_VERSION
        || change.profile != NATIVE_PROFILE
        || change.input_history_sha256 != sha256(history_bytes)
        || change.input_request_sha256 != request_sha
        || change.limitations != change_limits()
    {
        return Err(mismatch(
            "scientific release, request or source binding mismatch",
        ));
    }
    if change.history.records.len() != input.records.len() + 1 {
        return Err(mismatch("candidate must append exactly one native record"));
    }
    if codec::encode(&change.history.records[..input.records.len()])?
        != codec::encode(&input.records)?
    {
        return Err(mismatch("candidate rewrites the retained native prefix"));
    }
    let record = change
        .history
        .records
        .last()
        .ok_or_else(|| mismatch("missing candidate record"))?;
    if codec::encode(&record.operation)? != codec::encode(&request.operation)?
        || record.timestamp != request.timestamp
        || record.source != request.source
    {
        return Err(mismatch(
            "candidate native operation or explicit context mismatch",
        ));
    }
    let prior = checked_reconstruct(&input)?;
    let new_state = checked_reconstruct(&change.history)?;
    let expected_state = state_value(&new_state)?;
    let expected_state_sha = sha256(&codec::encode_value(&expected_state)?);
    let history_out = encode_history(&change.history)?;
    if change.prior_state_hash != prior.state_hash().to_hex()
        || change.resulting_state_hash != new_state.state_hash().to_hex()
        || change.resulting_chain_hash != record.chain_hash.to_hex()
        || change.full_state_sha256 != expected_state_sha
        || codec::encode_value(&change.full_state)? != codec::encode_value(&expected_state)?
        || change.provenance != provenance(&history_out)?
    {
        return Err(mismatch(
            "candidate state, chain, full-field identity or provenance mismatch",
        ));
    }
    Ok(VerifiedChange {
        schema_version: SCHEMA_VERSION,
        semantics_version: SEMANTICS_VERSION.into(),
        artifact_sha256: sha256(change_bytes),
        input_history_sha256: sha256(history_bytes),
        input_request_sha256: request_sha,
        resulting_state_hash: change.resulting_state_hash,
        resulting_chain_hash: change.resulting_chain_hash,
        full_state_sha256: expected_state_sha,
        verified_records: change.history.records.len(),
        activation_authorized: false,
    })
}
