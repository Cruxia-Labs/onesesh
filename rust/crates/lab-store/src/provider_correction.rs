//! Append-only correction of a retained, already collected acknowledgement.
use crate::{provider, storage, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{provider as core, Envelope, LabError, StateReader, Transition};
use serde_json::json;

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}

fn read_slot(binding: &core::ProviderCollectionBinding, private: &ArtifactStore, slot: &str) -> Result<Vec<u8>, LabError> {
    let object = binding.artifacts.iter().find(|o| o.slot == slot)
        .ok_or_else(|| invalid("provider correction result missing artifact"))?;
    private.read(&object.artifact_sha256).map_err(storage)
}

fn profiles(route: &str) -> Result<(&'static str, &'static str), LabError> {
    match route {
        "anthropic_direct" => Ok(("anthropic_direct_caller_correction_v1", "provider_direct_caller_recovery_publication_v1")),
        "openrouter_inferencenet" => Ok(("openrouter_inferencenet_indexed_call_correction_v1", "provider_kimi_indexed_call_recovery_publication_v1")),
        _ => Err(invalid("unsupported provider correction route")),
    }
}

fn validate_correction(
    command: &Envelope,
    reader: &impl StateReader,
    previous: &core::ProviderCollectionBinding,
    corrected: &core::ProviderCollectionBinding,
) -> Result<Transition, LabError> {
    let request = core::correct_collection_request(command)?;
    let control = reader.entity("lab:control")?.ok_or_else(|| invalid("lab control absent"))?;
    if command.expected_head.is_none() || control.data["paused"] != true
        || command.preconditions.get("lab:control") != Some(&control.version)
    {
        return Err(invalid("provider correction requires exact paused ledger head"));
    }
    let material = lab_core::canonical_record_bytes(&json!({
        "schema_version":1,"profile":profiles(&previous.route)?.0,
        "prior_collection_id":request.prior_collection_id,
        "prior_receipt_sha256":previous.receipt_sha256,
        "corrected_receipt_sha256":corrected.receipt_sha256,
    }))?;
    if sagrada_lab::sha256(&material) != request.correction_sha256 {
        return Err(invalid("provider correction digest differs"));
    }
    core::decide_correction(command, reader, &core::Evidence { binding: corrected.clone() })
}

pub(crate) fn transition(
    command: &Envelope,
    reader: &impl StateReader,
    corrected: &core::ProviderCollectionBinding,
    private: &ArtifactStore,
    artifacts: &ArtifactStore,
    generation: &str,
    connection: &rusqlite::Connection,
) -> Result<Transition, LabError> {
    let request = core::correct_collection_request(command)?;
    let (_, prior) = core::collection(reader, &request.prior_collection_id)?;
    provider::verify_origin(&prior.binding, generation, connection)?;
    provider::verify_instrument_binding(&prior.binding, artifacts)?;
    provider::private_objects(corrected, private)?;
    let normalized = read_slot(corrected, private, "normalized_report")?;
    let continuation = read_slot(corrected, private, "continuation")?;
    let (checked, _) = provider::corrected_tool_collection(&prior.binding, private, &normalized, &continuation)?;
    if &checked != corrected {
        return Err(invalid("provider correction retained binding differs"));
    }
    validate_correction(command, reader, &prior.binding, corrected)
}

impl Store {
    #[cfg(target_os = "linux")]
    pub fn correct_provider_collection(
        &mut self, command: &Envelope, directory: &std::path::Path,
    ) -> Result<crate::Receipt, LabError> {
        let request = core::correct_collection_request(command)?;
        if directory.parent() != Some(std::path::Path::new("/etc/research-lab/provider-correction"))
            || directory.file_name().and_then(|n| n.to_str()) != Some(request.correction_sha256.as_str())
        {
            return Err(invalid("provider correction is outside the installed directory"));
        }
        let (normalized, _) = crate::root_observation::protected_config(&directory.join("normalized.json"), 2*1024*1024)?;
        let (continuation, _) = crate::root_observation::protected_config(&directory.join("continuation.json"), 2*1024*1024)?;
        self.publish_provider_correction(command, &normalized, &continuation)
    }

    #[cfg(target_os = "linux")]
    fn publish_provider_correction(&mut self, command: &Envelope, normalized: &[u8], continuation: &[u8]) -> Result<crate::Receipt, LabError> {
        lab_core::validate_envelope(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != crate::request_hash(command)? {
                return Err(invalid("provider correction command ID already binds another request"));
            }
            return Ok(receipt);
        }
        let request = core::correct_collection_request(command)?;
        let info = self.info()?;
        if command.expected_head.as_deref() != Some(info.head.as_str()) {
            return Err(invalid("provider correction head changed"));
        }
        let reader = crate::SqlReader(&self.connection);
        let (_, prior) = core::collection(&reader, &request.prior_collection_id)?;
        provider::verify_origin(&prior.binding, &info.generation, &self.connection)?;
        provider::verify_instrument_binding(&prior.binding, &self.artifacts)?;
        let (corrected, receipt) = provider::corrected_tool_collection(&prior.binding, &self.private_artifacts, normalized, continuation)?;
        validate_correction(command, &reader, &prior.binding, &corrected)?;
        // An already collected result can exhaust its per-start allowance.
        // Reconciliation charges the existing protected old-collection pool.
        // The command can publish three exact objects once, with temp-file headroom.
        self.provider_publication(&prior.binding.execution_id, true)?;
        let items = [normalized, continuation, receipt.as_slice()];
        let max_bytes = items.iter().map(|item| item.len() as u64).sum::<u64>() * 2;
        let purpose = lab_core::canonical_record_bytes(&json!({
            "profile":profiles(&prior.binding.route)?.1,
            "correction_sha256":request.correction_sha256,
        }))?;
        let publication = self.private_artifacts.bind_protected_publication_v2(
            lab_artifacts::ProtectedPublicationPoolV2::OldCollection,
            &sagrada_lab::sha256(&purpose),
            lab_artifacts::PublicationLimits { maximum_payload_bytes: max_bytes, maximum_files: 6 },
        ).map_err(storage)?;
        for item in items {
            self.private_artifacts.put_bound_v2(item, &publication).map_err(storage)?;
        }
        self.execute_provider_correction_bound(command, &corrected)
    }
}
