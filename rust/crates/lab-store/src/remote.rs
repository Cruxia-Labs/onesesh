//! Existing Rust start ownership extended to fixed remote dispatch metadata.
//! No SDK/network, production enrollment, provider authentication or billing.
//! Only a fresh committed start mints a process-local send permit. Its trusted
//! embedding report is explicitly unknown/unqualified and can never grant compute.
use crate::{
    execution::{StartTicket, VerifiedExecutionCommand},
    read_receipt, request_hash, storage, Receipt, SqlReader, Store,
};
use lab_artifacts::ArtifactStore;
use lab_core::{execution as ex, remote as core, Entity, Envelope, LabError, StateReader};
use serde::Serialize;
use std::path::PathBuf;
use std::time::Instant;

/// Configured trusted embedding only. This constructor makes NO production,
/// issuer, network or Modal qualification assertion. No daemon config loads it.
pub struct RemoteAdapterBinding {
    target: core::Target,
    sandbox: bool,
    sandbox_producer: Option<String>,
}
impl RemoteAdapterBinding {
    pub fn unqualified_embedding(instrument: &core::Instrument) -> Result<Self, LabError> {
        core::validate_instrument(instrument)?;
        Ok(Self {
            target: instrument.target.clone(),
            sandbox: false,
            sandbox_producer: None,
        })
    }
    pub(crate) fn check(&self, instrument: &core::Instrument) -> Result<(), LabError> {
        if self.sandbox {
            core::validate_sandbox_instrument(instrument)?;
        } else {
            core::validate_instrument(instrument)?;
        }
        if self.target != instrument.target {
            return Err(LabError::Conflict(
                "configured remote embedding target differs".into(),
            ));
        }
        Ok(())
    }
    pub(crate) fn qualified_sandbox(target: &core::Target,producer:&str) -> Self {
        Self {
            target: target.clone(),
            sandbox: true,
            sandbox_producer: Some(producer.into()),
        }
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_sandbox_fixture(target: &core::Target) -> Result<Self, LabError> {
        if target.sandbox.is_none() || !target.function_id.is_empty() {
            return Err(invalid("Sandbox fixture target kind"));
        }
        Ok(Self::qualified_sandbox(target,lab_core::sandbox::FIXTURE_SOURCE_PROFILE))
    }
    pub(crate) fn require_sandbox_producer(&self,producer:&str)->Result<(),LabError>{
        if !self.sandbox{return Err(invalid("configured Sandbox source producer differs from current enrollment"));}
        check_sandbox_producer(self.sandbox_producer.as_deref(),producer)
    }
}
pub struct OwnedDispatch {
    pub invocation: Vec<u8>,
    pub prepared_request: Vec<u8>,
}
pub struct RemoteInvocation {
    pub ticket: StartTicket,
    pub request_bytes: Vec<u8>,
    pub invocation_bytes: Vec<u8>,
    pub prepared_request_bytes: Vec<u8>,
    pub instrument: core::Instrument,
}
pub struct EmbeddingReport {
    pub raw_response: Vec<u8>,
    pub diagnostic_code: String,
}
pub enum RemoteStartAdmission {
    Retained(Receipt),
    Fresh {
        receipt: Receipt,
        permit: RemoteSendPermit,
    },
}
pub struct RemoteSendPermit {
    invocation: RemoteInvocation,
    deadline: Instant,
    private: ArtifactStore,
    sandbox_producer: Option<String>,
}
/// No public fields/constructor/Clone/Deserialize. Owner JSON cannot mint it.
pub struct RemoteObservation {
    pub(crate) private_root: PathBuf,
    pub(crate) binding: core::ObservationBinding,
    pub(crate) receipt: core::ObjectRef,
}
#[derive(Clone, Debug, Serialize)]
pub struct RemoteReconciliation {
    pub consumption: Receipt,
    pub dispatch: core::DispatchData,
}
fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn bytes_match(bytes: &[u8], reference: &core::ObjectRef) -> Result<(), LabError> {
    if bytes.len() as u64 != reference.size_bytes || sagrada_lab::sha256(bytes) != reference.sha256
    {
        return Err(invalid("owned remote bytes differ from the bound original"));
    }
    Ok(())
}
pub(crate) fn verify_inputs(
    inputs: &ex::Inputs,
    artifacts: &ArtifactStore,
    request: Option<&[u8]>,
) -> Result<Option<core::Instrument>, LabError> {
    let ex::Inputs::Objects {
        specification_sha256,
        instrument_sha256,
        request_sha256,
        resource_class,
        source_model,
        ..
    } = inputs
    else {
        return Ok(None);
    };
    let Some(instrument) =
        core::decode_instrument(&artifacts.read(instrument_sha256).map_err(storage)?)?
    else {
        return Ok(None);
    };
    if instrument.specification_sha256 != *specification_sha256
        || instrument.request_sha256 != *request_sha256
        || instrument.target.resource_class != *resource_class
        || source_model.is_some()
    {
        return Err(invalid(
            "remote source/request/resource or model binding is unsupported",
        ));
    }
    let request = request.ok_or_else(|| invalid("remote original request unavailable"))?;
    if request.is_empty()
        || request.len() as u64 > core::MAX_INVOCATION_BYTES
        || sagrada_lab::sha256(request) != *request_sha256
    {
        return Err(invalid(
            "remote original scientific request identity/byte bound",
        ));
    }
    Ok(Some(instrument))
}
pub(crate) fn bind_objects(
    evidence: ex::Evidence,
    remote: Option<&core::Instrument>,
) -> Result<ex::Evidence, LabError> {
    match (evidence, remote) {
        (ex::Evidence::Objects { objects }, Some(instrument)) => Ok(ex::Evidence::RemoteObjects {
            objects,
            instrument: instrument.clone(),
        }),
        (value, None) => Ok(value),
        _ => Err(invalid("remote object proof shape differs")),
    }
}
pub(crate) fn retain_dispatch(
    instrument: &core::Instrument,
    owned: &OwnedDispatch,
    private: &ArtifactStore,
) -> Result<(), LabError> {
    bytes_match(&owned.invocation, &instrument.invocation)?;
    bytes_match(&owned.prepared_request, &instrument.prepared_request)?;
    private.put(&owned.invocation).map_err(storage)?;
    private.put(&owned.prepared_request).map_err(storage)?;
    Ok(())
}
pub(crate) fn verify_private_dispatch(
    instrument: &core::Instrument,
    private: &ArtifactStore,
) -> Result<(), LabError> {
    for reference in [&instrument.invocation, &instrument.prepared_request] {
        bytes_match(
            &private.read(&reference.sha256).map_err(storage)?,
            reference,
        )?;
    }
    Ok(())
}
impl RemoteSendPermit {
    pub fn invoke_sandbox(
        self,
        runtime: &crate::sandbox::FixedSandboxRuntime,
    ) -> Result<crate::sandbox::SandboxObservation, LabError> {
        check_sandbox_producer(self.sandbox_producer.as_deref(),runtime.producer_profile())?;
        runtime.create(&self.invocation, self.deadline)
    }
    pub(crate) fn from_committed(
        ticket: StartTicket,
        request_bytes: Vec<u8>,
        instrument: core::Instrument,
        owned: OwnedDispatch,
        deadline: Instant,
        private: ArtifactStore,
    ) -> Self {
        Self::from_committed_with_sandbox_source(ticket,request_bytes,instrument,owned,deadline,private,None)
    }
    pub(crate) fn from_committed_with_sandbox_source(
        ticket: StartTicket,
        request_bytes: Vec<u8>,
        instrument: core::Instrument,
        owned: OwnedDispatch,
        deadline: Instant,
        private: ArtifactStore,
        sandbox_producer: Option<String>,
    ) -> Self {
        Self {
            invocation: RemoteInvocation {
                ticket,
                request_bytes,
                instrument,
                invocation_bytes: owned.invocation,
                prepared_request_bytes: owned.prepared_request,
            },
            deadline,
            private,
            sandbox_producer,
        }
    }
    /// One trusted callback, outside the writer. This does not prove an external
    /// provider accepted anything. Expiry/failure retains the consumed obligation.
    pub fn invoke(
        self,
        adapter: &RemoteAdapterBinding,
        callback: impl FnOnce(RemoteInvocation) -> Result<EmbeddingReport, LabError>,
    ) -> Result<RemoteObservation, LabError> {
        adapter.check(&self.invocation.instrument)?;
        if Instant::now() >= self.deadline {
            return Err(LabError::Conflict(
                "remote send permit expired; obligation retained".into(),
            ));
        }
        let ticket = self.invocation.ticket.clone();
        let instrument = self.invocation.instrument.clone();
        let report = callback(self.invocation)?;
        retain_observation(self.private, ticket, instrument, report)
    }
    /// Fixed, credential-scoped Unix adapter only. This consumes the existing
    /// fresh permit; reading a retained receipt cannot recreate it. Local peer
    /// authentication and an `accepted` JSON label do not authorize compute.
    pub fn invoke_modal_sidecar(
        self,
        adapter: &crate::modal_sidecar::FixedUnixSidecar,
    ) -> Result<RemoteObservation, LabError> {
        adapter.check(&self.invocation.instrument)?;
        if Instant::now() >= self.deadline {
            return Err(LabError::Conflict(
                "remote send permit expired; obligation retained".into(),
            ));
        }
        let report = adapter.exchange(&self.invocation, self.deadline, &self.private)?;
        retain_observation(
            self.private,
            self.invocation.ticket,
            self.invocation.instrument,
            report,
        )
    }
}
fn check_sandbox_producer(expected:Option<&str>,actual:&str)->Result<(),LabError>{
    if expected!=Some(actual){return Err(invalid("Sandbox source producer differs from captured enrollment"));}Ok(())
}
#[cfg(test)]
mod sandbox_source_tests {
    use super::*;
    #[test]
    fn same_target_bindings_and_consumed_source_cannot_cross_v1_v2_origins(){
        let target:core::Target=serde_json::from_value(serde_json::json!({"sender_config_sha256":"1".repeat(64),"deployment_sha256":"2".repeat(64),
            "sandbox":{"app_id":"ap-fixture","image_id":"im-fixture","definition_sha256":"3".repeat(64),"resource_profile_sha256":"4".repeat(64),"lifetime_seconds":60,"network_policy_sha256":"5".repeat(64)},
            "worker_release_sha256":"6".repeat(64),"image_manifest_sha256":"7".repeat(64),"resource_profile_sha256":"4".repeat(64),"output_checker_sha256":"8".repeat(64),"resource_class":"cpu","outputs":[]})).unwrap();
        let v1=lab_core::sandbox::SOURCE_PROFILE;let v2=lab_core::sandbox::SYSTEMD_SOURCE_PROFILE;
        let first=RemoteAdapterBinding::qualified_sandbox(&target,v1);let second=RemoteAdapterBinding::qualified_sandbox(&target,v2);
        first.require_sandbox_producer(v1).unwrap();second.require_sandbox_producer(v2).unwrap();
        assert!(first.require_sandbox_producer(v2).is_err());assert!(second.require_sandbox_producer(v1).is_err());
        assert!(check_sandbox_producer(Some(v1),v2).is_err());assert!(check_sandbox_producer(Some(v2),v1).is_err());
        assert!(check_sandbox_producer(None,v2).is_err());
        assert!(check_sandbox_producer(Some(lab_core::sandbox::FIXTURE_SOURCE_PROFILE),v1).is_err());
    }
}
fn retain_observation(
    private: ArtifactStore,
    ticket: StartTicket,
    instrument: core::Instrument,
    report: EmbeddingReport,
) -> Result<RemoteObservation, LabError> {
    lab_core::validate_id(&report.diagnostic_code)?;
    if report.raw_response.len() as u64 > core::MAX_OBSERVATION_BYTES {
        return Err(invalid(
            "remote embedding response exceeds observation bound",
        ));
    }
    let raw = private.put(&report.raw_response).map_err(storage)?;
    let binding = core::ObservationBinding {
        authority_generation: ticket.authority_generation,
        execution_id: ticket
            .execution
            .data
            .get("execution_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("remote consumed execution missing"))?
            .to_owned(),
        attempt_id: ticket.attempt_id,
        worker_id: ticket.worker_id,
        consumption_command_id: ticket.consumption_command_id,
        consumption_sequence: ticket.consumption_sequence,
        instrument_sha256: ticket
            .execution
            .data
            .get("instrument_sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("remote consumed instrument missing"))?
            .to_owned(),
        prepared_request_sha256: instrument.prepared_request.sha256,
        sender_config_sha256: instrument.target.sender_config_sha256,
        raw_response: core::ObjectRef {
            sha256: raw.sha256,
            size_bytes: raw.bytes,
        },
        diagnostic_code: report.diagnostic_code,
        transport_profile: core::TRANSPORT_PROFILE.into(),
        provider_origin_verified: false,
        accepted_ack: false,
        compute_start_authorized: false,
    };
    let original =
        lab_core::canonical_record_bytes(&serde_json::to_value(&binding).map_err(storage)?)?;
    let receipt = private.put(&original).map_err(storage)?;
    Ok(RemoteObservation {
        private_root: private.root().to_path_buf(),
        binding,
        receipt: core::ObjectRef {
            sha256: receipt.sha256,
            size_bytes: receipt.bytes,
        },
    })
}
pub(crate) fn verify_observation(
    observation: &core::ObservationData,
    dispatch: &core::DispatchData,
    private: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
) -> Result<(), LabError> {
    core::validate_observation(&observation.binding, dispatch)?;
    let binding = &observation.binding;
    if binding.authority_generation != generation {
        return Err(invalid("remote observation belongs to another generation"));
    }
    let consumed = read_receipt(connection, &binding.consumption_command_id)?
        .ok_or_else(|| invalid("remote consumed receipt missing"))?;
    if consumed.sequence != binding.consumption_sequence
        || consumed
            .outcome
            .get("attempt_id")
            .and_then(serde_json::Value::as_str)
            != Some(binding.attempt_id.as_str())
        || consumed
            .outcome
            .get("worker_id")
            .and_then(serde_json::Value::as_str)
            != Some(binding.worker_id.as_str())
        || consumed
            .outcome
            .get("status")
            .and_then(serde_json::Value::as_str)
            != Some("start_consumed")
    {
        return Err(invalid(
            "remote observation does not bind the original consumed receipt",
        ));
    }
    let receipt = private.read(&observation.receipt.sha256).map_err(storage)?;
    bytes_match(&receipt, &observation.receipt)?;
    let expected =
        lab_core::canonical_record_bytes(&serde_json::to_value(binding).map_err(storage)?)?;
    if receipt != expected {
        return Err(invalid("remote original observation metadata differs"));
    }
    let raw_response = private
        .read(&binding.raw_response.sha256)
        .map_err(storage)?;
    bytes_match(&raw_response, &binding.raw_response)?;
    verify_secondary_originals(observation, dispatch, private)?;
    verify_private_dispatch(&dispatch.instrument, private)
}
pub(crate) fn verify_secondary_originals(
    observation: &core::ObservationData,
    dispatch: &core::DispatchData,
    private: &ArtifactStore,
) -> Result<(), LabError> {
    // Historical None records keep their original opaque-byte semantics. In
    // particular, a legacy callback could have returned JSON whose profile
    // string happens to match a subsequently introduced recording format.
    if let Some(expected) = &observation.private_originals {
        if *expected != private_original_references(observation, dispatch, private)? {
            return Err(invalid("remote private original closure differs"));
        }
    }
    Ok(())
}
pub(crate) fn private_original_references(
    observation: &core::ObservationData,
    dispatch: &core::DispatchData,
    private: &ArtifactStore,
) -> Result<Vec<core::ObjectRef>, LabError> {
    let raw_response = private
        .read(&observation.binding.raw_response.sha256)
        .map_err(storage)?;
    let mut references = crate::modal_sidecar::original_references(
        &raw_response,
        &observation.binding,
        &dispatch.instrument,
        private,
    )?;
    references.extend([
        observation.binding.raw_response.clone(),
        observation.receipt.clone(),
        dispatch.instrument.prepared_request.clone(),
    ]);
    references.sort_by(|a, b| a.sha256.cmp(&b.sha256));
    for pair in references.windows(2) {
        if pair[0].sha256 == pair[1].sha256 && pair[0].size_bytes != pair[1].size_bytes {
            return Err(invalid("remote private reference size collision"));
        }
    }
    references.dedup_by(|a, b| a.sha256 == b.sha256);
    for reference in &references {
        bytes_match(
            &private.read(&reference.sha256).map_err(storage)?,
            reference,
        )?;
    }
    Ok(references)
}
impl Store {
    /// Consumed metadata only. No callback/bytes/permit recovery is available.
    pub fn remote_reconciliation(
        &self,
        consume: &Envelope,
    ) -> Result<RemoteReconciliation, LabError> {
        lab_core::validate_envelope(consume)?;
        if consume.command_type != "attempt.consume_start" {
            return Err(invalid("original start command required"));
        }
        let receipt = self
            .receipt(&consume.command_id)?
            .ok_or_else(|| invalid("remote start receipt unavailable"))?;
        if receipt.request_hash != request_hash(consume)? {
            return Err(invalid("original remote command differs"));
        }
        let id = consume
            .payload
            .get("attempt_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("original remote attempt missing"))?;
        let (_, dispatch) = core::dispatch(&SqlReader(&self.connection), id)?;
        if dispatch.consumption_command_id != consume.command_id {
            return Err(invalid("remote dispatch belongs to another consumption"));
        }
        Ok(RemoteReconciliation {
            consumption: receipt,
            dispatch,
        })
    }
    pub fn record_remote_observation(
        &mut self,
        command: &Envelope,
        owned: RemoteObservation,
    ) -> Result<Receipt, LabError> {
        lab_core::validate_envelope(command)?;
        let core::Command::Observe(request) = core::request(command)? else {
            return Err(invalid("remote observation command required"));
        };
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(invalid("observation command ID changed"));
            }
            return Ok(receipt);
        }
        if self.private_artifacts.root() != owned.private_root {
            return Err(invalid("remote observation store differs"));
        }
        let (_, dispatch) = core::dispatch(&SqlReader(&self.connection), &request.attempt_id)?;
        let mut observation = core::ObservationData {
            observation_id: request.observation_id,
            receipt: owned.receipt,
            binding: owned.binding,
            private_originals: None,
        };
        observation.private_originals = Some(private_original_references(
            &observation,
            &dispatch,
            &self.private_artifacts,
        )?);
        verify_observation(
            &observation,
            &dispatch,
            &self.private_artifacts,
            &self.connection,
            &self.info()?.generation,
        )?;
        self.execute_execution(VerifiedExecutionCommand::from_remote_observation(
            command.clone(),
            self.info()?.generation,
            self.artifacts.root().to_path_buf(),
            observation,
        ))
    }
    /// No qualified ACK verifier exists in this release. This always refuses a
    /// fresh compute start; the closed command still undergoes current-state gates.
    pub fn consume_remote_worker_start(&mut self, command: &Envelope) -> Result<Receipt, LabError> {
        if command.command_type != "remote.worker_start" {
            return Err(invalid("remote worker-start command required"));
        }
        match self.execution_admission(command)? {
            crate::execution::ExecutionAdmission::Retained(receipt) => Ok(receipt),
            crate::execution::ExecutionAdmission::Pending(snapshot) => {
                self.execute_execution(snapshot.verify()?)
            }
        }
    }
}
pub(crate) fn replay(
    command: &Envelope,
    writes: &[Entity],
    reader: &impl StateReader,
    private: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
) -> Result<lab_core::Transition, LabError> {
    let core::Command::Observe(request) = core::request(command)? else {
        return Err(invalid(
            "historical remote compute start lacks a qualified verifier",
        ));
    };
    let entity = writes
        .iter()
        .find(|e| e.key == format!("remote_observation:{}", request.observation_id))
        .ok_or_else(|| invalid("historical remote observation missing"))?;
    let observation: core::ObservationData =
        serde_json::from_value(entity.data.clone()).map_err(storage)?;
    let (_, dispatch) = core::dispatch(reader, &request.attempt_id)?;
    verify_observation(&observation, &dispatch, private, connection, generation)?;
    ex::decide(
        command,
        reader,
        &ex::Evidence::RemoteObservation { observation },
    )
}
