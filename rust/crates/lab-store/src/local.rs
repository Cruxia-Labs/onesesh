//! Runtime-owned local completion and complete output custody. This profile
//! verifies an operation's output contract, never a model's scientific validity.
use crate::{
    execution::VerifiedExecutionCommand, read_receipt, request_hash, storage, Receipt, SqlReader,
    Store,
};
use lab_artifacts::ArtifactStore;
use lab_core::{execution as core, Entity, Envelope, LabError, StateReader};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub const PROFILE: &str = "local_owned_outputs_v1";
pub const COST_PROFILE: &str = "local_zero_external_v1";
pub const CHECKER_ID: &str = "lab-store.local-output-contract.v1";
/// The supervised local writer may publish only this small proof to the lab.
/// Its numerical assets stay in the enrolled private worker directory.
pub fn catechism_learn_instrument_sha256() -> Result<String, LabError> {
    Ok(sagrada_lab::sha256(&lab_core::canonical_record_bytes(&serde_json::json!({
        "schema_version":1,"profile":PROFILE,
        "outputs":[{"slot":"learn_proof","maximum_bytes":4096,"required_on_success":true}]
    }))?))
}
const MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
use lab_core::operating_policy::result_storage::RECEIPT_BYTES as MAX_RECEIPT_BYTES;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSlot {
    pub slot: String,
    pub maximum_bytes: u64,
    pub required_on_success: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalInstrument {
    pub schema_version: u32,
    pub profile: String,
    pub outputs: Vec<OutputSlot>,
}

pub struct OwnedOutput {
    pub slot: String,
    pub bytes: Vec<u8>,
}

pub struct LocalReport {
    pub outcome: core::LocalOutcome,
    pub outputs: Vec<OwnedOutput>,
    pub diagnostic_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supervised_no_start: Option<SupervisedNoStart>,
    schema_version: u32,
    authority_generation: String,
    execution_id: String,
    attempt_id: String,
    worker_id: String,
    specification_sha256: String,
    instrument_sha256: String,
    request_sha256: String,
    consumption_command_id: String,
    consumption_sequence: u64,
    outcome: core::LocalOutcome,
    outputs: Vec<core::OutputBinding>,
    diagnostic_code: Option<String>,
    checker_sha256: String,
    cost_profile: String,
}

/// Created after a fresh StartPermit enters a trusted adapter, or a collection-
/// only recovery permit verifies an existing result through the fixed reconciler.
/// Neither its fields nor a deserializer are exposed to HTTP owners or workers.
pub struct LocalCompletion {
    artifact_root: PathBuf,
    receipt: LocalReceipt,
    outputs: Vec<OwnedOutput>,
}

pub struct LocalCollectionSnapshot {
    command: Envelope,
    artifacts: ArtifactStore,
    publisher: Option<crate::canonical_storage::LocalPublisher>,
    completion: LocalCompletion,
}

pub enum LocalCollectionAdmission {
    Retained(Receipt),
    Pending(LocalCollectionSnapshot),
}

fn invalid(reason: &str) -> LabError {
    LabError::Invalid(reason.into())
}
fn conflict(reason: &str) -> LabError {
    LabError::Conflict(reason.into())
}
fn text(entity: &Entity, field: &str) -> Result<String, LabError> {
    entity
        .data
        .get(field)
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| storage("local execution binding unavailable"))
}

pub(crate) fn instrument(bytes: &[u8]) -> Result<LocalInstrument, LabError> {
    if bytes.len() > 64 * 1024 {
        return Err(invalid("local instrument contract exceeds bound"));
    }
    let doc: LocalInstrument = serde_json::from_value(lab_core::decode_record_json(bytes)?)
        .map_err(|_| invalid("local instrument contract fields invalid"))?;
    if doc.schema_version != 1 || doc.profile != PROFILE || doc.outputs.len() > 16 {
        return Err(invalid(
            "unsupported local instrument profile or output bound; no fallback",
        ));
    }
    let mut slots = BTreeSet::new();
    let mut maximum = 0u64;
    for slot in &doc.outputs {
        lab_core::validate_id(&slot.slot)?;
        if !slots.insert(slot.slot.clone()) || slot.maximum_bytes > MAX_OUTPUT_BYTES {
            return Err(invalid("invalid local output slot"));
        }
        maximum = maximum
            .checked_add(slot.maximum_bytes)
            .ok_or_else(|| invalid("local output bound overflow"))?;
    }
    if maximum > MAX_OUTPUT_BYTES {
        return Err(invalid("total local output contract exceeds custody bound"));
    }
    Ok(doc)
}

pub(crate) fn is_tiny(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| {
            v.get("profile")
                .and_then(|v| v.as_str())
                .map(|v| v == lab_core::tiny::PROFILE)
        })
        .unwrap_or(false)
}

fn output_contract(bytes: &[u8]) -> Result<LocalInstrument, LabError> {
    if !is_tiny(bytes) {
        return instrument(bytes);
    }
    let tiny = lab_core::tiny::decode_instrument(bytes)?;
    Ok(LocalInstrument {
        schema_version: 1,
        profile: tiny.profile,
        outputs: tiny
            .outputs
            .into_iter()
            .map(|slot| OutputSlot {
                slot: slot.slot,
                maximum_bytes: slot.maximum_bytes,
                required_on_success: slot.required_on_success,
            })
            .collect(),
    })
}

/// Worst-case complete output contract and separately enforced receipt bound.
/// This is logical publication sizing, not a filesystem or numerical proof.
pub(crate) fn publication_bound(instrument_bytes: &[u8]) -> Result<lab_artifacts::PublicationLimits, LabError> {
    let doc = output_contract(instrument_bytes)?;
    let limits = lab_core::operating_policy::result_storage::publication_bound(
        doc.outputs.iter().map(|s| s.maximum_bytes))?;
    Ok(lab_artifacts::PublicationLimits {
        maximum_payload_bytes: limits.maximum_payload_bytes, maximum_files: limits.maximum_files,
    })
}

fn check_outputs(
    doc: &LocalInstrument,
    outcome: core::LocalOutcome,
    outputs: &[OwnedOutput],
) -> Result<Vec<core::OutputBinding>, LabError> {
    let allowed: BTreeMap<_, _> = doc
        .outputs
        .iter()
        .map(|slot| (slot.slot.as_str(), slot))
        .collect();
    let mut seen = BTreeSet::new();
    let mut bound = Vec::new();
    for output in outputs {
        let slot = allowed
            .get(output.slot.as_str())
            .ok_or_else(|| invalid("unexpected local output slot"))?;
        if !seen.insert(output.slot.as_str()) || output.bytes.len() as u64 > slot.maximum_bytes {
            return Err(invalid("duplicate or oversized local output"));
        }
        bound.push(core::OutputBinding {
            slot: output.slot.clone(),
            artifact_sha256: sagrada_lab::sha256(&output.bytes),
            size_bytes: output.bytes.len() as u64,
        });
    }
    if outcome == core::LocalOutcome::Completed
        && doc
            .outputs
            .iter()
            .any(|slot| slot.required_on_success && !seen.contains(slot.slot.as_str()))
    {
        return Err(invalid("local success is missing a required output"));
    }
    bound.sort_by(|a, b| a.slot.cmp(&b.slot));
    Ok(bound)
}

pub(crate) fn complete(
    ticket: &crate::execution::StartTicket,
    artifacts: &ArtifactStore,
    report: LocalReport,
) -> Result<LocalCompletion, LabError> {
    let instrument_sha256 = text(&ticket.execution, "instrument_sha256")?;
    let doc = output_contract(&artifacts.read(&instrument_sha256).map_err(storage)?)?;
    if let Some(code) = &report.diagnostic_code {
        lab_core::validate_id(code)?;
    }
    let outputs = check_outputs(&doc, report.outcome, &report.outputs)?;
    Ok(LocalCompletion {
        artifact_root: artifacts.root().to_path_buf(),
        outputs: report.outputs,
        receipt: LocalReceipt {
            supervised_no_start: None,
            schema_version: 1,
            authority_generation: ticket.authority_generation.clone(),
            execution_id: text(&ticket.execution, "execution_id")?,
            attempt_id: ticket.attempt_id.clone(),
            worker_id: ticket.worker_id.clone(),
            specification_sha256: text(&ticket.execution, "specification_sha256")?,
            instrument_sha256,
            request_sha256: text(&ticket.execution, "request_sha256")?,
            consumption_command_id: ticket.consumption_command_id.clone(),
            consumption_sequence: ticket.consumption_sequence,
            outcome: report.outcome,
            outputs,
            diagnostic_code: report.diagnostic_code,
            checker_sha256: sagrada_lab::sha256(CHECKER_ID.as_bytes()),
            cost_profile: COST_PROFILE.into(),
        },
    })
}

/// Decision from an independently qualified administrative verifier. This is a
/// provenance record distinct from worker output. The embedding authenticates
/// the decision and retains its private evidence before returning this object.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisedNoStart {
    pub authority_generation: String,
    pub attempt_id: String,
    pub consumption_request_sha256: String,
    pub decision_sha256: String,
    pub evidence_manifest_sha256: String,
    pub verifier_release_sha256: String,
}

const SUPERVISED_CHECKER: &str = "lab-store.supervised-tiny-no-start.v1";

fn verify_supervised(receipt: &LocalReceipt, consume: &Receipt) -> Result<(), LabError> {
    let decision = receipt.supervised_no_start.as_ref()
        .ok_or_else(|| invalid("supervised decision missing"))?;
    for hash in [&decision.decision_sha256, &decision.evidence_manifest_sha256,
                 &decision.verifier_release_sha256, &decision.consumption_request_sha256] {
        lab_core::validate_digest(hash)?;
    }
    if decision.authority_generation != receipt.authority_generation
        || decision.attempt_id != receipt.attempt_id
        || decision.consumption_request_sha256 != consume.request_hash
        || receipt.outcome != core::LocalOutcome::Refused
        || !receipt.outputs.is_empty()
        || receipt.diagnostic_code.as_deref() != Some("supervised_no_numerical_start")
        || receipt.checker_sha256 != sagrada_lab::sha256(SUPERVISED_CHECKER.as_bytes()) {
        return Err(conflict("supervised no-start decision differs from the consumed attempt"));
    }
    Ok(())
}

pub(crate) fn adjudicated_no_start(
    ticket: &crate::execution::StartTicket, artifacts: &ArtifactStore,
    decision: SupervisedNoStart,
) -> Result<LocalCompletion, LabError> {
    let mut completion = complete(ticket, artifacts, LocalReport {
        outcome: core::LocalOutcome::Refused, outputs: Vec::new(),
        diagnostic_code: Some("supervised_no_numerical_start".into()),
    })?;
    completion.receipt.schema_version = 2;
    completion.receipt.supervised_no_start = Some(decision);
    completion.receipt.checker_sha256 = sagrada_lab::sha256(SUPERVISED_CHECKER.as_bytes());
    Ok(completion)
}

fn receipt_bytes(receipt: &LocalReceipt) -> Result<Vec<u8>, LabError> {
    let bytes = lab_core::canonical_record_bytes(&serde_json::to_value(receipt).map_err(storage)?)?;
    if bytes.len() as u64 > MAX_RECEIPT_BYTES { return Err(invalid("local receipt exceeds publication bound")); }
    Ok(bytes)
}
fn binding(receipt: &LocalReceipt, digest: String) -> core::LocalCollectionBinding {
    core::LocalCollectionBinding {
        execution_id: receipt.execution_id.clone(),
        attempt_id: receipt.attempt_id.clone(),
        worker_id: receipt.worker_id.clone(),
        specification_sha256: receipt.specification_sha256.clone(),
        instrument_sha256: receipt.instrument_sha256.clone(),
        request_sha256: receipt.request_sha256.clone(),
        consumption_command_id: receipt.consumption_command_id.clone(),
        consumption_sequence: receipt.consumption_sequence,
        receipt_sha256: digest,
        outcome: receipt.outcome,
        outputs: receipt.outputs.clone(),
        checker_sha256: receipt.checker_sha256.clone(),
        cost_profile: receipt.cost_profile.clone(),
    }
}

fn verify_origin(
    receipt: &LocalReceipt,
    generation: &str,
    connection: &rusqlite::Connection,
) -> Result<(), LabError> {
    if receipt.authority_generation != generation
        || receipt.cost_profile != COST_PROFILE
    {
        return Err(conflict("local completion origin/profile differs"));
    }
    let consume = read_receipt(connection, &receipt.consumption_command_id)?
        .ok_or_else(|| conflict("consumed start receipt unavailable"))?;
    match receipt.schema_version {
        1 if receipt.supervised_no_start.is_none()
            && receipt.checker_sha256 == sagrada_lab::sha256(CHECKER_ID.as_bytes()) => (),
        2 => verify_supervised(receipt, &consume)?,
        _ => return Err(conflict("local completion origin/profile differs")),
    }
    if consume.sequence != receipt.consumption_sequence
        || consume.outcome.get("attempt_id").and_then(|v| v.as_str())
            != Some(receipt.attempt_id.as_str())
        || consume.outcome.get("worker_id").and_then(|v| v.as_str())
            != Some(receipt.worker_id.as_str())
        || consume.outcome.get("status").and_then(|v| v.as_str()) != Some("start_consumed")
    {
        return Err(conflict(
            "local completion does not bind the retained start consumption",
        ));
    }
    Ok(())
}

impl LocalCollectionSnapshot {
    /// Complete private publication precedes the short authoritative commit.
    /// Interrupted publication leaves unreferenced objects and an unresolved job.
    pub fn publish(self) -> Result<VerifiedExecutionCommand, LabError> {
        let bytes = receipt_bytes(&self.completion.receipt)?;
        let digest = sagrada_lab::sha256(&bytes);
        if let Some(publisher) = &self.publisher {
            let total = self.completion.outputs.iter().try_fold(bytes.len() as u64, |sum, output|
                sum.checked_add(output.bytes.len() as u64)
                    .ok_or_else(|| invalid("local publication batch overflow")))?;
            publisher.check_batch(total, self.completion.outputs.len() as u64 + 1)?;
        }
        for output in &self.completion.outputs {
            match &self.publisher {
                Some(publisher) => { publisher.put(&output.bytes)?; }
                None => { self.artifacts.put(&output.bytes).map_err(storage)?; }
            }
        }
        let reference = match &self.publisher {
            Some(publisher) => publisher.put(&bytes)?,
            None => self.artifacts.put(&bytes).map_err(storage)?,
        };
        if reference.sha256 != digest {
            return Err(storage("local receipt publication differs"));
        }
        let evidence = core::Evidence::LocalCollection {
            binding: binding(&self.completion.receipt, digest),
        };
        Ok(VerifiedExecutionCommand::from_local(
            self.command,
            self.completion.receipt.authority_generation,
            self.artifacts.root().to_path_buf(),
            evidence,
        ))
    }
}

impl Store {
    pub fn local_collection_admission(
        &self,
        command: &Envelope,
        completion: LocalCompletion,
    ) -> Result<LocalCollectionAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        if command.command_type != "attempt.collect_local" {
            return Err(invalid("not a local collection command"));
        }
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(conflict("command ID already binds a different request"));
            }
            return Ok(LocalCollectionAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|head| head != &info.head)
        {
            return Err(conflict("expected head changed"));
        }
        if self.artifacts.root() != completion.artifact_root {
            return Err(conflict("local completion belongs to another store"));
        }
        verify_origin(&completion.receipt, &info.generation, &self.connection)?;
        let receipt_hash = sagrada_lab::sha256(&receipt_bytes(&completion.receipt)?);
        core::decide(
            command,
            &SqlReader(&self.connection),
            &core::Evidence::LocalCollection {
                binding: binding(&completion.receipt, receipt_hash),
            },
        )?;
        Ok(LocalCollectionAdmission::Pending(LocalCollectionSnapshot {
            command: command.clone(),
            artifacts: self.artifacts.clone(),
            publisher: self.canonical_local_publisher(&completion.receipt.execution_id)?,
            completion,
        }))
    }
}

pub(crate) fn replay(
    command: &Envelope,
    writes: &[Entity],
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
) -> Result<lab_core::Transition, LabError> {
    let record = writes
        .iter()
        .find(|entity| entity.kind == "local_collection")
        .ok_or_else(|| storage("local collection record missing"))?;
    let data: core::LocalCollectionData =
        serde_json::from_value(record.data.clone()).map_err(storage)?;
    let verified = verify_retained_collection(&data, artifacts, connection, generation)?;
    core::decide(command, reader, &core::Evidence::LocalCollection { binding: verified })
}

/// Reconstructs every named output under its original instrument and consumed
/// start. Used both for historical replay and terminal public storage custody.
pub(crate) fn verify_retained_collection(
    data: &core::LocalCollectionData,
    artifacts: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
) -> Result<core::LocalCollectionBinding, LabError> {
    let bytes = artifacts
        .read(&data.binding.receipt_sha256)
        .map_err(storage)?;
    let receipt: LocalReceipt =
        serde_json::from_value(lab_core::decode_record_json(&bytes)?).map_err(storage)?;
    if receipt_bytes(&receipt)? != bytes {
        return Err(storage("local receipt codec differs"));
    }
    verify_origin(&receipt, generation, connection)?;
    if let Some(code) = &receipt.diagnostic_code {
        lab_core::validate_id(code)?;
    }
    let doc = output_contract(
        &artifacts
            .read(&receipt.instrument_sha256)
            .map_err(storage)?,
    )?;
    let mut outputs = Vec::new();
    for output in &receipt.outputs {
        let bytes = artifacts.read(&output.artifact_sha256).map_err(storage)?;
        if bytes.len() as u64 != output.size_bytes {
            return Err(storage("local output size differs"));
        }
        outputs.push(OwnedOutput {
            slot: output.slot.clone(),
            bytes,
        });
    }
    if check_outputs(&doc, receipt.outcome, &outputs)? != receipt.outputs {
        return Err(storage("local output contract differs"));
    }
    let verified = binding(&receipt, sagrada_lab::sha256(&bytes));
    if verified != data.binding { return Err(storage("retained local collection binding differs")); }
    Ok(verified)
}
