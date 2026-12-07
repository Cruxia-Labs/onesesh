//! Offline, root-attested recovery of a consumed attempt that stopped before transport.
use crate::{read_receipt, storage, Store};
use lab_core::{provider, Envelope, LabError, StateReader, Transition};
use serde::{Deserialize, Serialize};
use std::path::Path;

const PROFILE: &str = "fenced_provider_pretransport_refusal_v1";
const LIMIT: usize = 8192;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    schema_version: u32,
    profile: String,
    generation: String,
    command_id: String,
    closure_id: String,
    expected_head: String,
    attempt_id: String,
    execution_id: String,
    worker_id: String,
    consumption_command_id: String,
    consumption_sequence: u64,
    consumption_head: String,
    request_sha256: String,
    instrument_sha256: String,
    adapter_release_sha256: String,
    sender_config_sha256: String,
    sender_source_sha256: String,
    input_sha256: String,
    diagnostic_sha256: String,
    diagnostic_code: String,
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}

fn verify(
    raw: &[u8],
    command: &Envelope,
    generation: &str,
    connection: &rusqlite::Connection,
    artifacts: &lab_artifacts::ArtifactStore,
) -> Result<provider::UnsentEvidence, LabError> {
    let request = provider::cancel_unsent_request(command)?;
    if command.expected_head.is_none() || raw.len() > LIMIT
        || sagrada_lab::sha256(raw) != request.proof_sha256
    {
        return Err(invalid("unsent closure requires an exact head and proof digest"));
    }
    let value = lab_core::decode_record_json(raw)?;
    if lab_core::canonical_record_bytes(&value)? != raw {
        return Err(invalid("unsent proof is not canonical"));
    }
    let proof: Proof = serde_json::from_value(value).map_err(storage)?;
    if proof.schema_version != 1 || proof.profile != PROFILE || proof.generation != generation
        || proof.command_id != command.command_id || proof.closure_id != request.closure_id
        || command.expected_head.as_deref() != Some(proof.expected_head.as_str())
        || proof.attempt_id != request.attempt_id || proof.diagnostic_code != "binding_fields"
    {
        return Err(invalid("unsent proof profile or ownership differs"));
    }
    for hash in [&proof.expected_head, &proof.consumption_head, &proof.request_sha256, &proof.instrument_sha256,
        &proof.adapter_release_sha256, &proof.sender_config_sha256, &proof.sender_source_sha256,
        &proof.input_sha256, &proof.diagnostic_sha256]
    {
        lab_core::validate_digest(hash)?;
    }
    lab_core::validate_id(&proof.consumption_command_id)?;
    let receipt = read_receipt(connection, &proof.consumption_command_id)?
        .ok_or_else(|| invalid("unsent proof consumed receipt absent"))?;
    if receipt.sequence != proof.consumption_sequence || receipt.head != proof.consumption_head
        || receipt.outcome["status"] != "start_consumed"
        || receipt.outcome["attempt_id"] != proof.attempt_id
        || receipt.outcome["worker_id"] != proof.worker_id
    {
        return Err(invalid("unsent proof consumed receipt differs"));
    }
    let instrument = provider::decode_instrument(&artifacts.read(&proof.instrument_sha256).map_err(storage)?)?
        .ok_or_else(|| invalid("unsent proof requires a qualified bridge instrument"))?;
    if instrument.adapter_release_sha256 != proof.adapter_release_sha256
        || instrument.transport_profile != provider::LIVE_TRANSPORT_PROFILE
    {
        return Err(invalid("unsent proof sender release differs"));
    }
    Ok(provider::UnsentEvidence {
        attempt_id: proof.attempt_id,
        execution_id: proof.execution_id,
        worker_id: proof.worker_id,
        consumption_command_id: proof.consumption_command_id,
        request_sha256: proof.request_sha256,
        proof_sha256: request.proof_sha256,
    })
}

pub(crate) fn transition(
    raw: &[u8],
    command: &Envelope,
    reader: &impl StateReader,
    generation: &str,
    connection: &rusqlite::Connection,
    artifacts: &lab_artifacts::ArtifactStore,
) -> Result<Transition, LabError> {
    let evidence = verify(raw, command, generation, connection, artifacts)?;
    let proof: Proof = serde_json::from_slice(raw).map_err(storage)?;
    let (_, execution) = lab_core::execution::execution(reader, &proof.execution_id)?;
    if execution.instrument_sha256 != proof.instrument_sha256 {
        return Err(invalid("unsent proof instrument differs from execution"));
    }
    let control = reader.entity("lab:control")?.ok_or_else(|| invalid("lab control absent"))?;
    if control.data["paused"] != true || command.preconditions.get("lab:control") != Some(&control.version) {
        return Err(invalid("unsent closure requires paused admission and its exact version"));
    }
    provider::decide_cancel_unsent(command, reader, &evidence)
}

impl Store {
    /// This command is available only to the offline operator. The protected proof
    /// is installed by the host administrator after verifying the stopped sender.
    #[cfg(target_os = "linux")]
    pub fn close_provider_unsent(&mut self, command: &Envelope, proof_path: &Path) -> Result<crate::Receipt, LabError> {
        let request = provider::cancel_unsent_request(command)?;
        if proof_path.parent() != Some(Path::new("/etc/research-lab/provider-unsent"))
            || proof_path.file_name().and_then(|n| n.to_str()) != Some(&format!("{}.json", request.proof_sha256))
        {
            return Err(invalid("unsent proof is outside the installed proof directory"));
        }
        let (proof, _) = crate::root_observation::protected_config(proof_path, LIMIT)?;
        self.execute_provider_unsent_bound(command, &proof)
    }
}
