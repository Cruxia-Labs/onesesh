//! Closed operational admission over exact retained artifacts. This module
//! installs no real-world funds by itself and has no provider/worker transport.
//! Only a fresh committed consumption can yield a process-local start permit.
use crate::{read_info, request_hash, storage, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{execution as core, Entity, Envelope, LabError, StateReader};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[cfg(test)]
#[path = "capped_kimi_effect_tests.rs"]
mod capped_kimi_effect_tests;
#[cfg(test)]
pub(crate) use capped_kimi_effect_tests::check_kimi_owned_snapshot_fixture;
#[cfg(test)]
#[path = "transaction_freshness_tests.rs"]
pub(crate) mod transaction_freshness_tests;

pub(crate) mod calibration_start;

const START_LIFETIME: Duration = Duration::from_secs(30);

fn bounded_invocation_deadline(preparation: Instant, observation: Option<Instant>) -> Instant {
    observation.map_or(preparation, |observed| std::cmp::min(preparation, observed))
}

fn bounded_exposure_deadline(
    preparation: Instant,
    observation: Option<Instant>,
    exposure: Option<Instant>,
) -> Instant {
    let original = bounded_invocation_deadline(preparation, observation);
    exposure.map_or(original, |expires| original.min(expires))
}

pub(crate) type TinyArchiveInputs = BTreeMap<String, Vec<u8>>;
type OperationalScopeEntry = (core::ScopeEntry, core::Inputs, Option<String>, TinyArchiveInputs);

pub struct ExecutionSnapshot {
    tiny_archive_inputs: TinyArchiveInputs,
    fable_owned_request: Option<crate::fable_policy::OwnedRequest>,
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    private_artifacts: ArtifactStore,
    private_request_sha256: Option<String>,
    inputs: core::Inputs,
    operational_scope: Option<Vec<OperationalScopeEntry>>,
    operational_start: Option<(
        lab_core::activation::AdmittedEffect,
        lab_core::activation::ActivationData,
    )>,
    existing_host: Option<crate::existing_host::StartContext>,
    staged_existing_host: bool,
    remote_tiny_transport: Option<lab_core::remote::Instrument>,
}

/// Exact artifact custody, not caller-supplied approval or result-verification
/// flags. Operational approval is an explicit owner control command.
pub struct VerifiedExecutionCommand {
    fable_owned_request: Option<crate::fable_policy::OwnedRequest>,
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    evidence: core::Evidence,
    request_bytes: Option<Vec<u8>>,
    tiny: Option<TinyOwned>,
    provider_instrument: Option<lab_core::provider::ProviderInstrument>,
    provisioning: Option<lab_core::reserved_paid::Instrument>,
    remote_instrument: Option<lab_core::remote::Instrument>,
    remote_tiny_transport: Option<lab_core::remote::Instrument>,
    deadline: Instant,
    operational_start: Option<(
        lab_core::activation::AdmittedEffect,
        lab_core::activation::ActivationData,
    )>,
    fresh_start: Option<crate::activation::FreshStartProof>,
    existing_host: Option<crate::existing_host::StartContext>,
    staged_existing_host: bool,
    fresh_existing_host: Option<crate::existing_host::FreshUseProof>,
    policy_worker_observation: Option<crate::existing_host::resource_closure::ObservedPolicyWorker>,
    fresh_staged_existing_host:Option<crate::existing_host::staged_admission::FreshStagedUse>,
    provider_guard: Option<crate::provider::PaidStartGuard>,
}

/// Minted after checking the current immutable calibration packet and exact numerical input.
pub struct VerifiedOrderStart {
    verified: VerifiedExecutionCommand,
    config_sha256: String,
    source: (String,u64),
}

impl VerifiedExecutionCommand {
    pub fn verify_order_start(self, enrolled: &crate::catechism_order_start::Enrollment,
        artifacts: &ArtifactStore, source:(String,u64)) -> Result<VerifiedOrderStart,LabError> {
        let input=self.request_bytes.as_deref().ok_or_else(||invalid("Missing original ORDER request"))?;
        if self.command.command_type!="attempt.consume_start" || self.tiny.is_some() || self.remote_instrument.is_some()
            || self.remote_tiny_transport.is_some() || self.provisioning.is_some() || self.provider_instrument.is_some() {
            return Err(invalid("Different typed start cannot use an ORDER sender"));
        }
        let packet=artifacts.read(&source.0).map_err(storage)?;
        if packet.len() as u64!=source.1 {return Err(invalid("Different mounted evidence size"));}
        enrolled.verify_originals(&packet,input)?;
        Ok(VerifiedOrderStart{verified:self,config_sha256:enrolled.pin().into(),source})
    }
}

pub enum ExecutionAdmission {
    Retained(crate::Receipt),
    Pending(ExecutionSnapshot),
}

/// Visible metadata is not itself a send capability. There is deliberately no
/// serialized permit, token lookup or recovery constructor. Cloning this
/// metadata cannot clone the owning StartPermit.
#[derive(Clone, Debug, Serialize)]
pub struct StartTicket {
    pub schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operating_policy: Option<lab_core::operating_policy::Consumption>,
    pub authority_generation: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub attempt: Entity,
    pub execution: Entity,
}

pub struct StartInvocation {
    pub ticket: StartTicket,
    pub request_bytes: Vec<u8>,
}

pub(crate) struct TinyOwned {
    pub(crate) instrument: lab_core::tiny::TinyInstrument,
    pub(crate) input_blobs: BTreeMap<String, Vec<u8>>,
}

pub struct TinyInvocation {
    pub ticket: StartTicket,
    pub request_bytes: Vec<u8>,
    pub instrument: lab_core::tiny::TinyInstrument,
    pub input_blobs: BTreeMap<String, Vec<u8>>,
    /// Original consumed deadline; collection-only reconstruction has no start
    /// authority and supplies None. A sender must never renew this value.
    pub start_deadline: Option<Instant>,
    /// Concrete retained custody; collection-only invocations carry None.
    pub resource_guard: Option<std::sync::Arc<crate::existing_host::ResourceSendGuard>>,
}

pub struct StartPermit {
    invocation: StartInvocation,
    deadline: Instant,
    artifacts: ArtifactStore,
    tiny: Option<TinyOwned>,
    private_artifacts: ArtifactStore,
    provider_publication: Option<crate::provider_storage::ProviderPublisher>,
    provider: Option<crate::provider::ProviderOwned>,
    provider_instrument: Option<lab_core::provider::ProviderInstrument>,
    operational_sender: Option<String>,
    operational_observation: Option<crate::activation::CurrentAccessObservation>,
    role_observation:Option<crate::replacement_fence_wire::Verified>,
    resource_guard: Option<std::sync::Arc<crate::existing_host::ResourceSendGuard>>,
    provider_guard: Option<crate::provider::PaidStartGuard>,
}

impl StartPermit {
    #[cfg(feature="olmo-probe-rehearsal")]
    pub(crate) fn olmo_deadline(&self) -> Instant { self.deadline }

    #[cfg(target_os = "linux")]
    pub(crate) fn send_olmo_original(
        self, store: &mut Store, receiver: &crate::sandbox::native_socket::OlmoProbeSocket,
        selected: &serde_json::Value, wire: &[u8], command: Envelope, receipt: crate::Receipt,
    ) -> Result<lab_artifacts::ArtifactRef, LabError> {
        let t = self.ticket();
        let authority = t.operating_policy.as_ref()
            .ok_or_else(||invalid("A hosted OLMo probe requires current paid operating authority"))?;
        if self.operational_sender.as_deref() != Some(receiver.config_sha256())
            || (self.operational_observation.is_none() && self.role_observation.is_none()) || authority.execution_id != t.execution.data["execution_id"]
            || authority.consumption_command_id != t.consumption_command_id
            || t.authority_generation != selected["authority_generation"]
            || &t.execution.data["instrument_sha256"] != selected.get("instrument_sha256").unwrap_or(&selected["deployment_sha256"])
            || t.execution.data["request_sha256"] != selected["request_sha256"]
            || t.execution.data["resource_class"] != "gpu"
            || t.execution.data["execution_id"] != selected["execution_id"]
            || t.execution.data["reservation_nano_usd"] != selected["reservation_nano_usd"]
            || t.attempt_id != selected["attempt_id"] || t.worker_id != selected["worker_id"]
            || t.consumption_command_id != selected["consumption_command_id"]
            || receipt.command_id != t.consumption_command_id || receipt.sequence != t.consumption_sequence
            || receipt.request_hash != request_hash(&command)? {
            return Err(invalid("OLMo installed sender, original receipt or paid start differs"));
        }
        self.check_sender(receiver.config_sha256())?;
        let consumption = serde_json::json!({"command":command,"receipt":receipt});
        let (frame, deadline) = crate::sandbox::native_create::create_frame_for(
            if selected.get("role").is_some() {"olmo-gpu-numerical-sidecar-request/1"} else {"olmo-gpu-probe-sidecar-request/1"}, selected, wire, &consumption, self.deadline)?;
        let claim = selected["claim_command_id"].as_str().ok_or_else(||invalid("Probe claim missing"))?;
        store.retain_native_create_custody(claim,&t.attempt_id,&frame)?;
        self.check_sender(receiver.config_sha256())?;
        let journal = receiver.send(&self.private_artifacts,&frame,&t.attempt_id,t.consumption_sequence,deadline)?;
        store.retain_native_create_observation(&t.attempt_id,&journal)?;
        Ok(journal)
    }
    pub(crate) fn retain_olmo_original(
        self, effect: serde_json::Value, deployment: &str, request: &str, wire: &[u8],
    ) -> Result<lab_artifacts::ArtifactRef, LabError> {
        let ticket = self.ticket();
        if effect["authority_generation"] != ticket.authority_generation
            || effect["execution_id"] != ticket.execution.data["execution_id"]
            || effect["attempt_id"] != ticket.attempt_id || effect["worker_id"] != ticket.worker_id
            || effect["consumption_command_id"] != ticket.consumption_command_id
            || ticket.execution.data["instrument_sha256"] != deployment
            || ticket.execution.data["request_sha256"] != request
            || ticket.execution.data["resource_class"] != "gpu"
            || sagrada_lab::sha256(&self.invocation.request_bytes) != request
            || Instant::now() >= self.deadline {
            return Err(invalid("OLMo permit or retained original differs"));
        }
        self.private_artifacts.put(wire).map_err(storage)
    }
    /// Retained admission metadata. Inspecting or cloning it cannot mint a permit.
    pub fn ticket(&self) -> &StartTicket {
        &self.invocation.ticket
    }

    /// Retain the exact native create frame under the fresh Rust permit
    /// before releasing it to the trusted adapter.
    pub fn invoke_native_checkpoint_create<T>(
        self,
        store: &mut Store,
        claim_command_id: &str,
        deployment_sha256: &str,
        wire_sha256: &str,
        adapter: impl FnOnce(Vec<u8>) -> Result<T, LabError>,
    ) -> Result<T, LabError> {
        adapter(self.retain_native_checkpoint_create_frame(
            store, claim_command_id, deployment_sha256, wire_sha256,
        )?)
    }

    fn retain_native_checkpoint_create_frame(
        self,
        store: &mut Store,
        claim_command_id: &str,
        deployment_sha256: &str,
        wire_sha256: &str,
    ) -> Result<Vec<u8>, LabError> {
        let deadline = self.deadline;
        let attempt_id = self.ticket().attempt_id.clone();
        let frame = self.invoke(|invocation| {
            let issued = invocation.ticket;
            let (ticket, wire, original) =
                store.native_checkpoint_create_source(claim_command_id, &issued.attempt_id)?;
            if ticket["authority_generation"] != issued.authority_generation
                || ticket["worker_id"] != issued.worker_id
                || ticket["consumption_command_id"] != issued.consumption_command_id
                || original["receipt"]["sequence"] != issued.consumption_sequence
                || issued.execution.data["execution_id"] != ticket["execution_id"]
                || ticket["deployment_sha256"] != deployment_sha256
                || ticket["specification_sha256"] != sagrada_lab::sha256(&invocation.request_bytes)
                || sagrada_lab::sha256(&wire) != wire_sha256
            {
                return Err(invalid("Native start permit or pinned transport differs"));
            }
            crate::sandbox::native_create::create_frame(&ticket, &wire, &original, deadline)
        })?;
        store.retain_native_create_custody(claim_command_id, &attempt_id, &frame)?;
        if Instant::now() >= deadline {
            return Err(invalid("Native create permit expired during retention"));
        }
        Ok(frame)
    }

    #[cfg(target_os = "linux")]
    pub fn invoke_native_checkpoint_create_unix(
        self,
        store: &mut Store,
        claim_command_id: &str,
        transport: &crate::sandbox::native_socket::NativeCheckpointSocket,
    ) -> Result<lab_artifacts::ArtifactRef, LabError> {
        let attempt_id = self.ticket().attempt_id.clone();
        let frame = self.retain_native_checkpoint_create_frame(
            store, claim_command_id, &transport.deployment_sha256, transport.native_wire_sha256()?,
        )?;
        let observation = transport.exchange(store, &frame)?;
        store.retain_native_create_observation(&attempt_id, &observation)?;
        Ok(observation)
    }

    /// Invoke one trusted in-process adapter callback. This is not arbitrary
    /// investigator code and does not assert exactly-once behavior by a remote
    /// provider. A failed callback or expired permit retains the obligation.
    pub fn invoke<T>(
        self,
        adapter: impl FnOnce(StartInvocation) -> Result<T, LabError>,
    ) -> Result<T, LabError> {
        if self.tiny.is_some() || self.operational_sender.is_some() {
            return Err(invalid(
                "tiny execution requires the qualified tiny adapter boundary",
            ));
        }
        let execution: core::ExecutionData =
            serde_json::from_value(self.invocation.ticket.execution.data.clone())
                .map_err(storage)?;
        if execution.resource_class == core::ResourceClass::Investigator {
            return Err(invalid(
                "investigator execution requires the typed provider boundary",
            ));
        }
        if execution.provisioning.is_some() {
            return Err(invalid(
                "provisioning requires its fixed typed sender boundary",
            ));
        }
        if execution.admin_registry.is_some() {
            return Err(invalid(
                "administrative registry requires its fixed typed sender boundary",
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(LabError::Conflict(
                "start permit expired; obligation remains unresolved".into(),
            ));
        }
        adapter(self.invocation)
    }

    /// The sole provider-completion constructor is a fresh consumed permit
    /// invoking trusted embedding code. No serialized response or owner HTTP
    /// upload can recreate this capability. The configured bridge may use a
    /// fixture or live transport; completion itself makes no live qualification
    /// or billing assertion.
    pub fn invoke_provider(
        self,
        adapter: impl FnOnce(
            crate::provider::ProviderInvocation,
        ) -> Result<crate::provider::ProviderReport, LabError>,
    ) -> Result<crate::provider::ProviderCompletion, LabError> {
        if self.operational_sender.is_some() {
            return Err(invalid(
                "activated provider requires the bound configured sender",
            ));
        }
        self.invoke_provider_inner(adapter)
    }

    /// The fixed service passes the digest from the same loaded adapter whose
    /// callback is invoked. A selected operational target cannot be exchanged
    /// for another configured sender after start consumption.
    pub fn invoke_provider_bound(
        self,
        sender_config_sha256: &str,
        adapter: impl FnOnce(
            crate::provider::ProviderInvocation,
        ) -> Result<crate::provider::ProviderReport, LabError>,
    ) -> Result<crate::provider::ProviderCompletion, LabError> {
        self.check_sender(sender_config_sha256)?;
        self.invoke_provider_inner(adapter)
    }

    fn check_sender(&self, actual: &str) -> Result<(), LabError> {
        if self.role_observation.as_ref().is_some_and(|o|!o.is_fresh()){
            return Err(invalid("consumed role source proof expired before invocation"));
        }
        if let Some(guard) = &self.resource_guard { guard.check_current()?; }
        lab_core::validate_digest(actual)?;
        if self
            .operational_observation
            .as_ref()
            .is_some_and(|v| !v.is_fresh())
        {
            return Err(invalid(
                "consumed operational observation expired before invocation",
            ));
        }
        if self
            .operational_sender
            .as_deref()
            .is_some_and(|expected| expected != actual)
        {
            return Err(invalid(
                "configured sender differs from consumed operational proof",
            ));
        }
        Ok(())
    }

    fn invoke_provider_inner(
        self,
        adapter: impl FnOnce(
            crate::provider::ProviderInvocation,
        ) -> Result<crate::provider::ProviderReport, LabError>,
    ) -> Result<crate::provider::ProviderCompletion, LabError> {
        let owned = self
            .provider
            .ok_or_else(|| invalid("owned investigator request unavailable"))?;
        let execution: core::ExecutionData =
            serde_json::from_value(self.invocation.ticket.execution.data.clone())
                .map_err(storage)?;
        if self.tiny.is_some()
            || execution.resource_class != core::ResourceClass::Investigator
            || Instant::now() >= self.deadline
        {
            return Err(invalid(
                "provider entry requires a fresh investigator permit",
            ));
        }
        let invocation = crate::provider::ProviderInvocation {
            ticket: self.invocation.ticket,
            request_bytes: self.invocation.request_bytes,
            investigator_session: owned.investigator_session,
            investigator_request: owned.investigator_request,
            instrument: self.provider_instrument,
            start_deadline: Some(self.deadline),
            provider_guard: self.provider_guard,
        };
        crate::provider_storage::before_callback(&self.private_artifacts,self.provider_publication.as_ref(),&invocation)?;
        let report = adapter(invocation.clone())?;
        crate::provider::complete(&invocation, &self.private_artifacts, self.provider_publication.as_ref(), report)
    }

    /// Fixed local CPU completion profile. The callback is trusted embedding
    /// code, not an HTTP-supplied executable. Owned output bytes are checked
    /// here; a returned hash or success flag alone cannot create completion.
    pub fn invoke_local(
        self,
        adapter: impl FnOnce(StartInvocation) -> Result<crate::local::LocalReport, LabError>,
    ) -> Result<crate::local::LocalCompletion, LabError> {
        if self.tiny.is_some() {
            return Err(invalid("tiny execution requires its owned input closure"));
        }
        if self.operational_sender.is_some() {
            return Err(invalid(
                "activated effects require the fixed provider or tiny boundary",
            ));
        }
        let execution: core::ExecutionData =
            serde_json::from_value(self.invocation.ticket.execution.data.clone())
                .map_err(storage)?;
        if execution.resource_class != core::ResourceClass::Cpu {
            return Err(invalid("local completion profile requires a CPU execution"));
        }
        crate::local::instrument(
            &self
                .artifacts
                .read(&execution.instrument_sha256)
                .map_err(storage)?,
        )?;
        if Instant::now() >= self.deadline {
            return Err(LabError::Conflict(
                "start permit expired; obligation remains unresolved".into(),
            ));
        }
        let ticket = self.invocation.ticket.clone();
        let report = adapter(self.invocation)?;
        crate::local::complete(&ticket, &self.artifacts, report)
    }

    pub fn invoke_tiny(
        self,
        adapter: impl FnOnce(TinyInvocation) -> Result<crate::local::LocalReport, LabError>,
    ) -> Result<crate::local::LocalCompletion, LabError> {
        if self.operational_sender.is_some() {
            return Err(invalid(
                "activated tiny execution requires the bound configured sender",
            ));
        }
        self.invoke_tiny_inner(adapter)
    }

    pub fn invoke_tiny_bound(
        self,
        sender_config_sha256: &str,
        adapter: impl FnOnce(TinyInvocation) -> Result<crate::local::LocalReport, LabError>,
    ) -> Result<crate::local::LocalCompletion, LabError> {
        self.check_sender(sender_config_sha256)?;
        self.invoke_tiny_inner(adapter)
    }

    fn invoke_tiny_inner(
        self,
        adapter: impl FnOnce(TinyInvocation) -> Result<crate::local::LocalReport, LabError>,
    ) -> Result<crate::local::LocalCompletion, LabError> {
        let owned = self
            .tiny
            .ok_or_else(|| invalid("prepared tiny inputs unavailable"))?;
        let execution: core::ExecutionData =
            serde_json::from_value(self.invocation.ticket.execution.data.clone())
                .map_err(storage)?;
        if let Some(guard) = &self.resource_guard { guard.check_current()?; }
        if execution.resource_class != core::ResourceClass::Cpu || Instant::now() >= self.deadline {
            return Err(invalid("tiny entry requires a fresh CPU permit"));
        }
        let ticket = self.invocation.ticket.clone();
        let report = adapter(TinyInvocation {
            ticket: self.invocation.ticket,
            request_bytes: self.invocation.request_bytes,
            instrument: owned.instrument,
            input_blobs: owned.input_blobs,
            start_deadline: Some(self.deadline),
            resource_guard: self.resource_guard,
        })?;
        crate::local::complete(&ticket, &self.artifacts, report)
    }
}

pub enum StartAdmission {
    Retained(crate::Receipt),
    Fresh {
        receipt: crate::Receipt,
        permit: StartPermit,
    },
}

/// Staged owning boundary only. There is intentionally no callback/invoke,
/// deserializer or public constructor until the fixed SDK sender qualifies.
pub struct ProvisioningPermit {
    permit: StartPermit,
    instrument: lab_core::reserved_paid::Instrument,
}
impl ProvisioningPermit {
    pub fn ticket(&self) -> &StartTicket {
        &self.permit.invocation.ticket
    }
    pub fn instrument(&self) -> &lab_core::reserved_paid::Instrument {
        &self.instrument
    }
    /// The only positive provisioning entry. Fresh move-only permit and exact
    /// prepared source/connection are consumed together; no callback is accepted.
    pub fn send(
        self,
        prepared: crate::provisioning::PreparedProvisioning,
    ) -> Result<crate::provisioning::ProvisioningReport, LabError> {
        self.permit
            .check_sender(&self.instrument.purpose.sender_config_sha256)?;
        if Instant::now() >= self.permit.deadline {
            return Err(invalid("provisioning start permit expired"));
        }
        prepared.invoke(
            self.permit.invocation.ticket,
            self.permit.invocation.request_bytes,
            self.instrument,
            self.permit.deadline,
        )
    }
}
pub enum ProvisioningStartAdmission {
    Retained(crate::Receipt),
    Fresh {
        receipt: crate::Receipt,
        permit: ProvisioningPermit,
    },
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn string(command: &Envelope, name: &str) -> Result<String, LabError> {
    command
        .payload
        .get(name)
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| invalid("execution identity field unavailable"))
}

fn private_source(
    inputs: &core::Inputs,
    reader: &impl StateReader,
) -> Result<Option<String>, LabError> {
    if let core::Inputs::Objects {
        request_sha256,
        resource_class,
        ..
    } = inputs
    {
        if let Some(entity) =
            reader.entity(&format!("investigator_private_request:{request_sha256}"))?
        {
            if *resource_class != core::ResourceClass::Investigator {
                return Err(invalid(
                    "private provider requests require investigator resource",
                ));
            }
            let data: lab_core::investigator_tools::PrivateRequestData =
                serde_json::from_value(entity.data).map_err(storage)?;
            lab_core::investigator_tools::private_request_source(
                reader,
                &data.investigation_id,
                request_sha256,
            )?;
            return Ok(Some(request_sha256.clone()));
        }
    }
    Ok(None)
}

fn verify_inputs(
    inputs: &core::Inputs,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
    private_request_sha256: Option<&str>,
) -> Result<(core::Evidence, Option<Vec<u8>>), LabError> {
    match inputs {
        core::Inputs::AdminRegistry { .. } => Err(invalid(
            "administrative registry inputs require the qualified typed Store bridge",
        )),
        core::Inputs::LocalCollection { .. } => Err(invalid(
            "local collection requires an owned completion from the trusted adapter",
        )),
        core::Inputs::StateOnly => Ok((core::Evidence::StateOnly, None)),
        core::Inputs::Cost { artifact_sha256 } => {
            let bytes = artifacts.read(artifact_sha256).map_err(storage)?;
            Ok((
                core::Evidence::Cost {
                    artifact_sha256: artifact_sha256.clone(),
                    document: core::decode_cost(&bytes)?,
                },
                None,
            ))
        }
        core::Inputs::Conflict { artifact_sha256 } => {
            let bytes = artifacts.read(artifact_sha256).map_err(storage)?;
            Ok((
                core::Evidence::Conflict {
                    artifact_sha256: artifact_sha256.clone(),
                    size_bytes: bytes.len() as u64,
                },
                None,
            ))
        }
        core::Inputs::Approval { approval_sha256 } => {
            let bytes = artifacts.read(approval_sha256).map_err(storage)?;
            let document = core::decode_approval(&bytes)?;
            Ok((
                core::Evidence::Approval {
                    approval_sha256: approval_sha256.clone(),
                    document,
                },
                None,
            ))
        }
        core::Inputs::Scope { scope_sha256 } => {
            let bytes = artifacts.read(scope_sha256).map_err(storage)?;
            let document = core::decode_scope(&bytes)?;
            Ok((
                core::Evidence::Scope {
                    scope_sha256: scope_sha256.clone(),
                    document,
                },
                None,
            ))
        }
        core::Inputs::Objects {
            specification_sha256,
            instrument_sha256,
            request_sha256,
            ..
        } => {
            let ids: BTreeSet<&str> = [
                specification_sha256.as_str(),
                instrument_sha256.as_str(),
                request_sha256.as_str(),
            ]
            .into_iter()
            .collect();
            let mut objects = Vec::new();
            let mut request_bytes = None;
            for hash in ids {
                let bytes = (if private_request_sha256 == Some(hash) {
                    private_artifacts
                } else {
                    artifacts
                })
                .read(hash)
                .map_err(storage)?;
                objects.push(core::ObjectBinding {
                    artifact_sha256: hash.to_owned(),
                    size_bytes: bytes.len() as u64,
                });
                if hash == request_sha256 {
                    request_bytes = Some(bytes);
                }
            }
            Ok((core::Evidence::Objects { objects }, request_bytes))
        }
    }
}

impl VerifiedExecutionCommand {
    pub fn uses_policy_tiny_worker(&self) -> bool {
        use crate::tiny_release::{POLICY_DRAW, POLICY_TRAIN};
        self.tiny.as_ref().is_some_and(|tiny| matches!(
            tiny.instrument.adapter_release_sha256.as_str(), POLICY_TRAIN | POLICY_DRAW
        ))
    }

    pub fn prepare_policy_worker_observation(
        self,
        store: &Store,
        inspector: &crate::existing_host::ExistingHostStorageInspectorV3,
    ) -> Result<impl FnOnce() -> Result<Self, LabError> + Send, LabError> {
        if self.existing_host.is_some() || self.staged_existing_host {
            return Err(invalid("successor Tiny start cannot use predecessor resource admission"));
        }
        let attempt_id = string(&self.command, "attempt_id")?;
        let (_, attempt) = core::attempt(&SqlReader(&store.connection), &attempt_id)?;
        store.canonical_local_publisher(&attempt.execution_id)?
            .ok_or_else(|| invalid("policy Tiny start requires canonical publication capacity"))?
            .check_start_capacity()?;
        let selection = crate::existing_host::resource_closure::SelectedPolicyResources::capture(
            store, &self.command, inspector,
        )?;
        let collector = inspector.policy_collector()?;
        Ok(move || {
            let observed = self.observe_policy_worker(selection, collector)?;
            let mut prepared = self;
            prepared.policy_worker_observation = Some(observed);
            Ok(prepared)
        })
    }

    pub(crate) fn observe_policy_worker(
        &self,
        selection: crate::existing_host::resource_closure::SelectedPolicyResources,
        collector: std::sync::Arc<crate::tiny_host_observer::FixedTinyCollector>,
    ) -> Result<crate::existing_host::resource_closure::ObservedPolicyWorker, LabError> {
        use crate::tiny_release::{POLICY_DRAW, POLICY_TRAIN};
        let proof = self.fresh_start.as_ref()
            .ok_or_else(|| invalid("policy worker observation requires operational start verification"))?;
        if Instant::now() >= self.deadline
            || !self.tiny.as_ref().is_some_and(|tiny| matches!(
                tiny.instrument.adapter_release_sha256.as_str(), POLICY_TRAIN | POLICY_DRAW
            ))
        {
            return Err(invalid("policy worker observation requires a current successor Tiny start"));
        }
        let observed = crate::existing_host::resource_closure::ObservedPolicyWorker::acquire(
            collector, &self.command, &self.generation, &proof.activation.activation_id,
            &proof.activation.target_enrollment_sha256, selection,
        )?;
        observed.check_sender_configuration(&proof.sender_config_sha256)?;
        if Instant::now() >= self.deadline {
            return Err(invalid("policy worker observation outlived prepared start"));
        }
        Ok(observed)
    }

    pub(crate) fn staged_physical_start_selection(&self)->Result<(&Envelope,&str,&std::path::Path,Instant),LabError>{
 if self.command.command_type!="attempt.consume_start"||!self.staged_existing_host||self.tiny.is_none()||self.fresh_start.is_none()||Instant::now()>=self.deadline{return Err(invalid("current staged operational Tiny start required"));}
 Ok((&self.command,&self.generation,&self.artifact_root,self.deadline))
 }
 pub(crate) fn qualify_owned_staged_start(mut self,proof:crate::existing_host::staged_admission::FreshStagedUse)->Result<Self,LabError>{
 self.staged_physical_start_selection()?;if self.fresh_staged_existing_host.is_some(){return Err(invalid("staged start already qualified"));}
 proof.matches(&self.command,&self.generation)?;let operational=self.fresh_start.as_ref().unwrap();
 if operational.sender_config_sha256!=proof.data.sender_config_sha256||operational.activation!=proof.data.policy.activation{return Err(invalid("staged operational binding differs"));}
 self.deadline=self.deadline.min(proof.expires);self.evidence=core::Evidence::ExistingHostStagedUse{base:Box::new(self.evidence),use_data:proof.data.clone()};self.fresh_staged_existing_host=Some(proof);Ok(self)
 }
    /// Borrow the already verified start selection without creating authority.
    /// Store still reselects the current policy/attempt before physical capture.
    pub(crate) fn physical_start_selection(&self) -> Result<(&Envelope, &str, &std::path::Path,
        &crate::existing_host::StartContext, Instant), LabError> {
        if self.command.command_type != "attempt.consume_start" || self.tiny.is_none()
            || self.operational_start.is_none() || Instant::now() >= self.deadline {
            return Err(invalid("physical start capture requires a current verified operational Tiny start"));
        }
        Ok((&self.command, &self.generation, &self.artifact_root,
            self.existing_host.as_ref().ok_or_else(||invalid("physical start policy context missing"))?, self.deadline))
    }
    /// Request-bound storage inspection only. This does not satisfy either
    /// operational or resource proof, publish an original, or consume a permit.
    pub fn prepare_existing_host_storage_v3(&self, verifier: &crate::activation::FixedOperationalVerifier)
        -> Result<crate::existing_host::PreparedStorageAcquisitionV3, LabError> {
        self.existing_host.as_ref().ok_or_else(||invalid("existing-host storage context missing"))?
            .prepare_storage_v3(&self.command, &self.generation, verifier)
    }
    /// A separate current resource/effect proof is mandatory for the local
    /// assurance branch; the existing operational fence proof remains required.
    pub fn qualify_existing_host_start(
        mut self,
        verifier: &crate::existing_host::FixedExistingHostVerifier,
    ) -> Result<Self, LabError> {
        if let Some(context) = &self.existing_host {
            if self.fresh_existing_host.is_some() {
                return Err(invalid("existing-host start already qualified"));
            }
            let operational = self.fresh_start.as_ref().ok_or_else(|| {
                invalid("fresh operational proof must precede existing-host resource proof")
            })?;
            if operational.sender_config_sha256 != context.data.document.sender_config_sha256
                || operational.activation != context.policy.activation
            {
                return Err(invalid(
                    "existing-host current operational sender/activation differs",
                ));
            }
            let proof = verifier.start_proof(&self.command, &self.generation, context)?;
            proof.matches(&self.command, &self.generation)?;
            self.deadline = self.deadline.min(proof.expires);
            self.evidence = core::Evidence::ExistingHostUse {
                base: Box::new(self.evidence),
                use_data: proof.use_data.clone(),
            };
            self.fresh_existing_host = Some(proof);
        }
        Ok(self)
    }
    pub fn requires_operational_proof(&self) -> bool {
        self.operational_start.is_some()
    }
    pub fn requires_existing_host_proof(&self) -> bool {
        self.existing_host.is_some() || self.staged_existing_host
    }
    #[cfg(target_os="linux")]
    pub fn qualify_replacement_role_start(mut self,v:&crate::activation::FixedOperationalVerifier,
        witness:crate::replacement_storage::cloud_fence::RoleStartWitness)->Result<Self,LabError>{
        let (b,a)=self.operational_start.as_ref().ok_or_else(||invalid("missing current OLMo role start"))?;
        let (fresh,data)=v.role_start_proof(&self.command,&self.generation,b,a,witness)?;
        self.deadline=self.deadline.min(fresh.expires);
        self.evidence=core::Evidence::OlmoReplacementSource{base:Box::new(self.evidence),data};
        self.fresh_start=Some(fresh);
        Ok(self)
    }
    pub fn qualify_operational_start(
        mut self,
        verifier: &crate::activation::FixedOperationalVerifier,
        sender_config_sha256: &str,
    ) -> Result<Self, LabError> {
        if let Some((bound, data)) = &self.operational_start {
            let proof = verifier.start_proof(
                &self.command,
                &self.generation,
                bound,
                data,
                sender_config_sha256,
            )?;
            if proof.current_access.is_some() {
                // Only this new, authenticated pre-consumption observation
                // supplies a window after the bounded (up to50s) current check.
                // Copy its original anchored deadline; never refresh it now.
                self.deadline = self
                    .fresh_existing_host
                    .as_ref()
                    .map_or(proof.expires, |resource| {
                        proof.expires.min(resource.expires)
                    });
                if let Some(staged)=&self.fresh_staged_existing_host {self.deadline=self.deadline.min(staged.expires);}
            }
            if data.document.provenance_profile == "fixed_linux_retirement_v1"
                && matches!(
                    bound.effect.effect,
                    lab_core::activation::Effect::Provider { .. }
                )
            {
                let raw = self
                    .provider_request_bytes()
                    .ok_or_else(|| invalid("Fable owned request missing"))?;
                let policy = verifier.provider_start_guard(data, bound, raw, self.fable_owned_request.as_ref())?;
                self.deadline = self.deadline.min(policy.expires());
                self.provider_guard = Some(policy);
            }
            self.fresh_start = Some(proof);
        }
        Ok(self)
    }
    pub fn provider_instrument(&self) -> Option<&lab_core::provider::ProviderInstrument> {
        self.provider_instrument.as_ref()
    }
    pub fn remote_instrument(&self) -> Option<&lab_core::remote::Instrument> {
        self.remote_instrument.as_ref()
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub(crate) fn fixture_verified_request_bytes(&self) -> Option<&[u8]> {
        self.request_bytes.as_deref()
    }
    pub fn provider_request_bytes(&self) -> Option<&[u8]> {
        self.provider_instrument.as_ref()?;
        self.request_bytes.as_deref()
    }
    pub fn tiny_request(&self) -> Option<(&lab_core::tiny::TinyInstrument, &[u8])> {
        Some((
            &self.tiny.as_ref()?.instrument,
            self.request_bytes.as_deref()?,
        ))
    }
    pub fn tiny_release_sha256(&self) -> Option<&str> {
        self.tiny
            .as_ref()
            .map(|owned| owned.instrument.adapter_release_sha256.as_str())
    }
    pub(crate) fn from_local(
        command: Envelope,
        generation: String,
        artifact_root: PathBuf,
        evidence: core::Evidence,
    ) -> Self {
        Self {
            command,
            generation,
            artifact_root,
            evidence,
            request_bytes: None,
            tiny: None,
            provider_instrument: None,
            provisioning: None,
            remote_instrument: None,
            remote_tiny_transport: None,
            deadline: Instant::now() + START_LIFETIME,
            operational_start: None,
            fresh_start: None,
            existing_host: None,
            staged_existing_host:false,
            fresh_existing_host: None,
            policy_worker_observation: None,
            fresh_staged_existing_host:None,
            provider_guard: None,
            fable_owned_request: None,
        }
    }
    pub(crate) fn from_remote_observation(
        command: Envelope,
        generation: String,
        artifact_root: PathBuf,
        observation: lab_core::remote::ObservationData,
    ) -> Self {
        Self {
            command,
            generation,
            artifact_root,
            evidence: core::Evidence::RemoteObservation { observation },
            request_bytes: None,
            tiny: None,
            provider_instrument: None,
            provisioning: None,
            remote_instrument: None,
            remote_tiny_transport: None,
            deadline: Instant::now() + START_LIFETIME,
            operational_start: None,
            fresh_start: None,
            existing_host: None,
            staged_existing_host:false,
            fresh_existing_host: None,
            policy_worker_observation: None,
            fresh_staged_existing_host:None,
            provider_guard: None,
            fable_owned_request: None,
        }
    }
}

pub(crate) fn capture_collected_tiny_archive_inputs(
    execution: &Entity,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
) -> Result<TinyArchiveInputs, LabError> {
    let e: core::ExecutionData = serde_json::from_value(execution.data.clone()).map_err(storage)?;
    let inputs = core::Inputs::Objects {
        specification_sha256: e.specification_sha256,
        instrument_sha256: e.instrument_sha256,
        request_sha256: e.request_sha256,
        grant_bindings: e.grant_bindings,
        resource_class: e.resource_class,
        source_model: e.source_model,
    };
    capture_tiny_archive_inputs(&inputs, reader, artifacts, archives, false)
}

pub(crate) fn capture_tiny_archive_inputs(
    inputs: &core::Inputs,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
    collection_only: bool,
) -> Result<TinyArchiveInputs, LabError> {
    let core::Inputs::Objects { instrument_sha256, grant_bindings, resource_class, .. } = inputs
    else { return Ok(BTreeMap::new()); };
    let mut selected = BTreeMap::new();
    for binding in grant_bindings {
        if let Some((entity, grant)) = lab_core::tiny_input_grant::get(reader, &binding.grant_id)? {
            if *resource_class != core::ResourceClass::Cpu
                || if collection_only { entity.version < binding.version }
                    else { !grant.active || entity.version != binding.version }
                || grant.instrument_sha256 != *instrument_sha256
            {
                return Err(invalid("private Tiny execution scope differs"));
            }
            selected.insert(binding.grant_id.clone(), (binding, grant));
        }
    }
    if selected.is_empty() { return Ok(BTreeMap::new()); }
    let instrument = lab_core::tiny::decode_instrument(&artifacts.read(instrument_sha256).map_err(storage)?)?;
    let mut result = BTreeMap::new();
    for input in &instrument.inputs {
        if let Some((binding, grant)) = selected.remove(&input.grant_id) {
            if grant.input != *input {
                return Err(invalid("private Tiny instrument input differs"));
            }
            let raw = crate::tiny_private_inputs::read_archived_input(reader, archives, input, binding)?;
            result.insert(input.role.clone(), raw);
        }
    }
    if !selected.is_empty() {
        return Err(invalid("private Tiny grant has no matching numerical input"));
    }
    Ok(result)
}

fn scope_effect_inputs(
    command: &Envelope,
    inputs: &core::Inputs,
    reader: &impl lab_core::StateReader,
    artifacts: &ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
) -> Result<Option<Vec<OperationalScopeEntry>>, LabError> {
    if lab_core::handoff::current(reader)?.is_none() {
        return Ok(None);
    }
    let core::Inputs::Scope { scope_sha256 } = inputs else {
        return Ok(None);
    };
    let raw = artifacts.read(scope_sha256).map_err(storage)?;
    let document = core::decode_scope(&raw)?;
    let mut result = Vec::new();
    for entry in &document.entries {
        let mut grants = Vec::new();
        for id in &entry.grant_ids {
            if let Some((entity, grant)) = lab_core::tiny_input_grant::get(reader, id)? {
                if !grant.active
                    || grant.investigation_id != document.investigation_id
                    || grant.instrument_sha256 != entry.instrument_sha256
                    || entry.resource_class != core::ResourceClass::Cpu
                    || entry.remote_tiny_transport.is_some()
                {
                    return Err(invalid("private Tiny scope grant not current"));
                }
                grants.push(lab_core::science::GrantBinding {
                    grant_id: id.clone(),
                    artifact_sha256: grant.input.artifact_sha256,
                    version: entity.version,
                });
                continue;
            }
            let (entity, grant) = lab_core::science::scientific_grant(reader, id)?;
            if !grant.active || grant.investigation_id != document.investigation_id {
                return Err(invalid(
                    "operational scope grant not current in investigation",
                ));
            }
            let selected = command.payload["scope_id"].as_str().map(|id| (id, scope_sha256.as_str()));
            lab_core::catechism_calibration::custody::check_execution_custody(
                reader, selected, &document.investigation_id, entry, &entity, &grant,
            )?;
            reader.require_live_execution_source(&grant.artifact_sha256, entry.resource_class)?;
            grants.push(lab_core::science::GrantBinding {
                grant_id: id.clone(),
                artifact_sha256: grant.artifact_sha256,
                version: entity.version,
            });
        }
        grants.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
        for hash in [&entry.specification_sha256, &entry.instrument_sha256] {
            if !grants.iter().any(|g| &g.artifact_sha256 == hash) {
                return Err(invalid("operational scope object lacks exact source grant"));
            }
        }
        let source_model = entry
            .source_model_id
            .as_deref()
            .map(|id| lab_core::models::capture_source_binding(reader, id))
            .transpose()?;
        let owned = core::Inputs::Objects {
            specification_sha256: entry.specification_sha256.clone(),
            instrument_sha256: entry.instrument_sha256.clone(),
            request_sha256: entry.request_sha256.clone(),
            grant_bindings: grants.clone(),
            resource_class: entry.resource_class,
            source_model,
        };
        let private = private_source(&owned, reader)?;
        if private.is_none()
            && !grants
                .iter()
                .any(|g| g.artifact_sha256 == entry.request_sha256)
        {
            return Err(invalid(
                "operational request lacks grant or exact private owner",
            ));
        }
        let tiny_inputs = capture_tiny_archive_inputs(&owned, reader, artifacts, archives, false)?;
        result.push((entry.clone(), owned, private, tiny_inputs));
    }
    Ok(Some(result))
}
fn derive_effect(
    entry: &core::ScopeEntry,
    inputs: &core::Inputs,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
    private: Option<&str>,
    archived: &TinyArchiveInputs,
) -> Result<lab_core::activation::EffectBinding, LabError> {
    use lab_core::activation::{Effect, EffectBinding};
    let (_, raw) = verify_inputs(inputs, artifacts, private_artifacts, private)?;
    let raw = raw.ok_or_else(|| invalid("operational request bytes unavailable"))?;
    let role = match crate::sandbox::olmo_probe::find_fixed_role(inputs,artifacts,&raw)? {
        Some(role) => Some(role),
        None => crate::olmo_workload_roles::find_numerical_role(inputs,artifacts,&raw)?,
    };
    let calibration = entry.resource_class == core::ResourceClass::Cpu && raw.len() <= 2048
        && lab_core::decode_record_json(&raw).ok().is_some_and(|doc| doc["schema"] == "catechism-cloud-calibration/1");
    let effect = if calibration {
        if private.is_some() || entry.remote_tiny_transport.is_some() || entry.source_model_id.is_some()
            || entry.maximum_reservation_nano_usd.get() != lab_core::catechism_calibration::RESERVATION
        {
            return Err(invalid("unexpected calibration scope or transport"));
        }
        let spec = artifacts.read(&entry.specification_sha256).map_err(storage)?;
        let instrument = artifacts.read(&entry.instrument_sha256).map_err(storage)?;
        if !lab_core::catechism_calibration::recognizes(&spec, &instrument, &raw)? {
            return Err(invalid("calibration request lacks qualified instrument"));
        }
        Effect::CatechismCalibration { request_bytes: raw.len() as u64 }
    } else if let Some(role) = role {
        Effect::Olmo {role,request_bytes:raw.len() as u64}
    } else if let Some(instrument) =
        verify_provisioning_inputs(inputs, artifacts, Some(&raw))?
    {
        Effect::Provisioning {
            instrument,
            request_bytes: raw.len() as u64,
        }
    } else if let Some(tiny) = verify_tiny_inputs(inputs, artifacts, Some(&raw), archived)? {
        let request = lab_core::tiny::validate_request(&tiny.instrument, &raw)?;
        if let Some(transport) = entry
            .remote_tiny_transport
            .as_ref()
            .filter(|t| t.schema_version == 2)
        {
            lab_core::remote::validate_sandbox_instrument(transport)?;
            Effect::SandboxTiny {
                instrument: tiny.instrument,
                transport: transport.clone(),
                operation: request.operation,
                request_bytes: raw.len() as u64,
            }
        } else {
            Effect::Tiny {
                instrument: tiny.instrument,
                operation: request.operation,
                request_bytes: raw.len() as u64,
            }
        }
    } else if let Some(instrument) = verify_provider_inputs(inputs, artifacts)? {
        let maximum_output_tokens = if matches!(instrument.profile.as_str(),
            lab_core::provider::CAPPED_KIMI_FIRST_TURN | lab_core::provider::CAPPED_KIMI_SESSION)
        {
            if !matches!(inputs, core::Inputs::Objects { specification_sha256, instrument_sha256,
                request_sha256, resource_class, .. }
                if specification_sha256 == &entry.specification_sha256 && instrument_sha256 == &entry.instrument_sha256
                    && request_sha256 == &entry.request_sha256 && resource_class == &entry.resource_class)
            {
                return Err(invalid("capped Kimi scope differs from retained objects"));
            }
            if instrument.profile == lab_core::provider::CAPPED_KIMI_SESSION {
                crate::provider::capped_kimi_session_terms(&raw, entry.maximum_reservation_nano_usd)?
            } else {
                crate::provider::capped_kimi_terms(&raw, entry.maximum_reservation_nano_usd)?
            }
        } else {
            let request = crate::provider::private_json(&raw)?;
            if request.get("model").and_then(serde_json::Value::as_str)
                != Some(instrument.model.as_str())
                || request
                    .get("stream")
                    .is_some_and(|v| v != &serde_json::json!(false))
                || !request
                    .get("messages")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|v| !v.is_empty())
            {
                return Err(invalid(
                    "operational provider request differs from instrument",
                ));
            }
            if instrument.route == "openrouter_inferencenet"
                && request.get("provider")
                    != Some(
                        &serde_json::json!({"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny"}),
                    )
            {
                return Err(invalid("operational route forbids fallback"));
            }
            request
                .get("max_tokens")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| invalid("operational provider output bound missing"))?
        };
        Effect::Provider {
            instrument,
            request_bytes: raw.len() as u64,
            maximum_output_tokens,
        }
    } else {
        return Err(invalid(
            "operational handoff rejects unqualified effect profile",
        ));
    };
    Ok(EffectBinding {
        specification_sha256: entry.specification_sha256.clone(),
        instrument_sha256: entry.instrument_sha256.clone(),
        request_sha256: entry.request_sha256.clone(),
        resource_class: entry.resource_class,
        reservation_nano_usd: entry.maximum_reservation_nano_usd,
        effect,
    })
}

pub(crate) fn verify_provider_inputs(
    inputs: &core::Inputs,
    artifacts: &ArtifactStore,
) -> Result<Option<lab_core::provider::ProviderInstrument>, LabError> {
    let core::Inputs::Objects {
        instrument_sha256,
        resource_class,
        ..
    } = inputs
    else {
        return Ok(None);
    };
    let bytes = artifacts.read(instrument_sha256).map_err(storage)?;
    let fixed = lab_core::decode_record_json(&bytes)
        .ok()
        .is_some_and(|value| {
            value
                .get("profile")
                .and_then(serde_json::Value::as_str)
                .is_some_and(lab_core::provider::is_bridge_profile)
        });
    if !fixed {
        return Ok(None);
    }
    if *resource_class != core::ResourceClass::Investigator {
        return Err(invalid(
            "provider bridge requires investigator resource ownership",
        ));
    }
    lab_core::provider::decode_instrument(&bytes)
}

type OperationalStart = (
    lab_core::activation::AdmittedEffect,
    lab_core::activation::ActivationData,
);

pub(crate) fn capture_operational_start(
    command: &Envelope,
    reader: &impl StateReader,
) -> Result<Option<OperationalStart>, LabError> {
    if command.command_type != "attempt.consume_start" {
        return Ok(None);
    }
    let (_, attempt) = core::attempt(reader, &string(command, "attempt_id")?)?;
    let (_, execution) = core::execution(reader, &attempt.execution_id)?;
    let Some(binding) = lab_core::activation::execution_binding(reader, &execution)? else {
        return Ok(None);
    };
    let (_, active) = lab_core::activation::require_active(reader)?
        .ok_or_else(|| invalid("operational activation missing"))?;
    Ok(Some((binding, active)))
}

fn verify_provider_command(
    command: &Envelope,
    instrument: Option<&lab_core::provider::ProviderInstrument>,
    operational: Option<&OperationalStart>,
    owner: Option<&crate::fable_policy::OwnedRequest>,
    request: Option<&[u8]>,
) -> Result<(), LabError> {
    if command.command_type == "attempt.consume_start"
        && instrument.is_some_and(|i| i.profile == lab_core::provider::CAPPED_KIMI_SESSION)
    {
        let (bound, active) = operational.ok_or_else(|| {
            invalid("Kimi session start requires an owned operational activation")
        })?;
        if !lab_core::activation::is_kimi_session_composite(&active.document)
            || active.document.provenance_profile != "fixed_linux_retirement_v1"
            || !matches!(&bound.effect.effect, lab_core::activation::Effect::Provider {instrument: selected, ..} if Some(selected) == instrument)
        {
            return Err(invalid("Kimi session start activation or provider differs"));
        }
        let paid = owner
            .ok_or_else(|| invalid("Kimi session start owner missing"))?
            .kimi_session(
                request.ok_or_else(|| invalid("Kimi session request missing"))?,
                &bound.effect,
            )?;
        let lab_core::reserved_paid::Selection::KimiSessionProviderV1 {
            capability_id,
            target_enrollment_sha256,
            issuer_sha256,
            adapter_release_sha256,
            ..
        } = &paid.selection
        else {
            return Err(invalid("Kimi session selection missing"));
        };
        if active.activation_id != paid.activation_id || bound.activation.activation_id != active.activation_id
            || paid.generation != active.document.target_generation || paid.budget_id != active.document.budget_id
            || paid.handoff_id != active.document.handoff_id || &bound.activation.capability_id != capability_id
            || &bound.activation.target_enrollment_sha256 != target_enrollment_sha256
            || !active.document.capabilities.iter().any(|cap| matches!(cap,
                lab_core::activation::Capability::Provider {cost_bound_policy_sha256, ..}
                if cap.id() == capability_id && cap.target() == target_enrollment_sha256 && cost_bound_policy_sha256 == issuer_sha256))
            || !instrument.is_some_and(|i| &i.adapter_release_sha256 == adapter_release_sha256 && i.account_reference.as_ref() == Some(&paid.account_reference))
            || bound.effect.reservation_nano_usd != paid.maximum_reservation_nano_usd
        {
            return Err(invalid("Kimi owned enrollment differs from operational activation"));
        }
    }
    if command.command_type == "attempt.consume_start"
        && instrument
            .as_ref()
            .is_some_and(|i| i.profile == lab_core::provider::CAPPED_KIMI_FIRST_TURN)
    {
        return Err(invalid(
            "capped Kimi start requires a separately qualified sender and total cost policy",
        ));
    }
    Ok(())
}

pub(crate) fn verify_tiny_inputs(
    inputs: &core::Inputs,
    artifacts: &ArtifactStore,
    request: Option<&[u8]>,
    archived: &TinyArchiveInputs,
) -> Result<Option<TinyOwned>, LabError> {
    let core::Inputs::Objects {
        instrument_sha256,
        grant_bindings,
        resource_class,
        source_model,
        ..
    } = inputs
    else {
        return Ok(None);
    };
    let bytes = artifacts.read(instrument_sha256).map_err(storage)?;
    if !crate::local::is_tiny(&bytes) {
        if source_model.is_some() {
            return Err(invalid(
                "accepted input model requires qualified tiny instrument",
            ));
        }
        return Ok(None);
    }
    if *resource_class != core::ResourceClass::Cpu {
        return Err(invalid("tiny profile requires a CPU execution"));
    }
    let instrument = lab_core::tiny::decode_instrument(&bytes)?;
    lab_core::tiny::validate_grants(&instrument, grant_bindings)?;
    let request_info = lab_core::tiny::validate_request(
        &instrument,
        request.ok_or_else(|| invalid("tiny request unavailable"))?,
    )?;
    if let Some(source) = source_model {
        crate::models::verify_source_input(source, &instrument, &request_info, artifacts, archived)?;
    }
    let mut input_blobs = BTreeMap::new();
    for input in &instrument.inputs {
        let bytes = match archived.get(&input.role) {
            Some(raw) => raw.clone(),
            None => artifacts.read(&input.artifact_sha256).map_err(storage)?,
        };
        if bytes.len() as u64 != input.size_bytes {
            return Err(invalid("tiny owned input size differs"));
        }
        input_blobs.insert(input.role.clone(), bytes);
    }
    Ok(Some(TinyOwned {
        instrument,
        input_blobs,
    }))
}

fn verify_provisioning_inputs(
    inputs: &core::Inputs,
    artifacts: &ArtifactStore,
    request: Option<&[u8]>,
) -> Result<Option<lab_core::reserved_paid::Instrument>, LabError> {
    let core::Inputs::Objects {
        instrument_sha256,
        resource_class,
        source_model,
        ..
    } = inputs
    else {
        return Ok(None);
    };
    let bytes = artifacts.read(instrument_sha256).map_err(storage)?;
    let Some(instrument) = lab_core::reserved_paid::decode_instrument(&bytes)? else {
        return Ok(None);
    };
    if *resource_class != core::ResourceClass::Cpu || source_model.is_some() {
        return Err(invalid(
            "provisioning requires explicit CPU purpose without numerical model",
        ));
    }
    lab_core::reserved_paid::validate_request(
        &instrument,
        request.ok_or_else(|| invalid("provisioning request unavailable"))?,
    )?;
    Ok(Some(instrument))
}

impl ExecutionSnapshot {
    /// Artifact reads and decoding happen outside the writer transaction.
    pub fn verify(self) -> Result<VerifiedExecutionCommand, LabError> {
        let (evidence, request_bytes) = verify_inputs(
            &self.inputs,
            &self.artifacts,
            &self.private_artifacts,
            self.private_request_sha256.as_deref(),
        )?;
        let remote_instrument =
            crate::remote::verify_inputs(&self.inputs, &self.artifacts, request_bytes.as_deref())?;
        let tiny = if remote_instrument.is_none() {
            verify_tiny_inputs(&self.inputs, &self.artifacts, request_bytes.as_deref(), &self.tiny_archive_inputs)?
        } else {
            None
        };
        let evidence = with_tiny_evidence(evidence, tiny.as_ref())?;
        let evidence = crate::remote::bind_objects(evidence, remote_instrument.as_ref())?;
        let evidence = if let Some(transport) = &self.remote_tiny_transport {
            let core::Evidence::TinyObjects {
                objects,
                instrument,
            } = evidence
            else {
                return Err(invalid(
                    "remote Tiny requires unchanged qualified numerical proof",
                ));
            };
            core::Evidence::RemoteTinyObjects {
                objects,
                instrument,
                transport: transport.clone(),
            }
        } else {
            evidence
        };
        let evidence = if let Some(entries) = &self.operational_scope {
            let core::Evidence::Scope {
                scope_sha256,
                document,
            } = evidence
            else {
                return Err(invalid("operational scope proof shape differs"));
            };
            let mut effects = BTreeMap::new();
            for (entry, inputs, private, archived) in entries {
                let effect = derive_effect(
                    entry,
                    inputs,
                    &self.artifacts,
                    &self.private_artifacts,
                    private.as_deref(),
                    &archived,
                )?;
                effects.insert(entry.specification_sha256.clone(), effect);
            }
            core::Evidence::OperationalScope {
                scope_sha256,
                document,
                effects,
            }
        } else {
            evidence
        };
        let provider_instrument =
            verify_provider_inputs(&self.inputs, &self.artifacts)?;
        verify_provider_command(&self.command, provider_instrument.as_ref(), self.operational_start.as_ref(),
            self.fable_owned_request.as_ref(), request_bytes.as_deref())?;
        let provisioning =
            verify_provisioning_inputs(&self.inputs, &self.artifacts, request_bytes.as_deref())?;
        Ok(VerifiedExecutionCommand {
            fable_owned_request: self.fable_owned_request,
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().to_path_buf(),
            evidence,
            request_bytes,
            tiny,
            provider_instrument,
            provisioning,
            remote_instrument,
            remote_tiny_transport: self.remote_tiny_transport,
            deadline: Instant::now() + START_LIFETIME,
            operational_start: self.operational_start,
            fresh_start: None,
            existing_host: self.existing_host,
            staged_existing_host:self.staged_existing_host,
            fresh_existing_host: None,
            policy_worker_observation: None,
            fresh_staged_existing_host:None,
            provider_guard: None,
        })
    }
}

/// Enrich only after genuine numerical input verification. Caller JSON and
/// checkpoint-like grant labels cannot construct this Store commit proof.
fn with_tiny_evidence(
    evidence: core::Evidence,
    tiny: Option<&TinyOwned>,
) -> Result<core::Evidence, LabError> {
    match (evidence, tiny) {
        (core::Evidence::Objects { objects }, Some(owned)) => Ok(core::Evidence::TinyObjects {
            objects,
            instrument: owned.instrument.clone(),
        }),
        (evidence, None) => Ok(evidence),
        _ => Err(invalid(
            "numerical proof requires verified execution objects",
        )),
    }
}

/// Reuse the exact public numerical verification boundary for an experiment
/// permit. This admits no private provider requests or unqualified instruments.
pub(crate) fn verify_tiny_objects(
    inputs: &core::Inputs,
    artifacts: &ArtifactStore,
    archived: &TinyArchiveInputs,
) -> Result<core::Evidence, LabError> {
    if !matches!(
        inputs,
        core::Inputs::Objects {
            resource_class: core::ResourceClass::Cpu,
            ..
        }
    ) {
        return Err(invalid("experiment requires CPU numerical objects"));
    }
    // With no private request identity, verify_inputs reads every object from
    // public custody; the repeated store argument is never selected privately.
    let (evidence, request) = verify_inputs(inputs, artifacts, artifacts, None)?;
    let tiny = verify_tiny_inputs(inputs, artifacts, request.as_deref(), archived)?
        .ok_or_else(|| invalid("experiment requires the qualified tiny profile"))?;
    with_tiny_evidence(evidence, Some(&tiny))
}

impl Store {
    pub fn execution_admission(&self, command: &Envelope) -> Result<ExecutionAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        if !core::is_command(&command.command_type) {
            return Err(invalid("not an execution command"));
        }
        if lab_core::reserved_paid::is_command(&command.command_type) {
            return Err(invalid(
                "paid controls require the fixed qualified admission boundary",
            ));
        }
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(ExecutionAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|head| head != &info.head)
        {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        let reader = SqlReader(&self.connection);
        let inputs = crate::calibration_admission::capture_live(
            command, &reader, &info.generation, self.calibration_ticket.as_ref())?;
        let private_request_sha256 = private_source(&inputs, &reader)?;
        let operational_scope = scope_effect_inputs(command, &inputs, &reader, &self.artifacts, &self.private_archives)?;
        let operational_start = capture_operational_start(command, &reader)?;
        let existing_host = if command.command_type == "attempt.consume_start" {
            lab_core::existing_host::selected(command, &reader)?.map(|(policy, data)| {
                Ok::<_, LabError>(crate::existing_host::StartContext {
                    policy,
                    data,
                    archives: self.private_archives.clone(),
                    canonical_storage: crate::existing_host::capture_storage_v3(self)?,
                })
            }).transpose()?
        } else {
            None
        };
        Ok(ExecutionAdmission::Pending(ExecutionSnapshot {
            tiny_archive_inputs: capture_tiny_archive_inputs(&inputs, &reader, &self.artifacts, &self.private_archives, false)?,
            fable_owned_request: if operational_start.as_ref().is_some_and(|(bound, data)|
                data.document.provenance_profile == "fixed_linux_retirement_v1"
                && matches!(bound.effect.effect, lab_core::activation::Effect::Provider { .. })) {
                crate::fable_policy::OwnedRequest::capture(&reader, command)?
            } else { None },
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            private_artifacts: self.private_artifacts.clone(),
            private_request_sha256,
            inputs,
            operational_scope,
            operational_start,
            existing_host,
            staged_existing_host:command.command_type=="attempt.consume_start" && lab_core::existing_host::staged::runtime::selected(command,&reader)?.is_some(),
            remote_tiny_transport: crate::worker_gate::selected_transport(command, &reader)?,
        }))
    }

    fn check_execution_capability(
        &self,
        verified: &VerifiedExecutionCommand,
    ) -> Result<(), LabError> {
        if read_info(&self.connection)?.generation != verified.generation
            || self.artifacts.root() != verified.artifact_root
        {
            return Err(LabError::Conflict(
                "execution capability belongs to another store".into(),
            ));
        }
        Ok(())
    }

    pub fn execute_execution(
        &mut self,
        verified: VerifiedExecutionCommand,
    ) -> Result<crate::Receipt, LabError> {
        self.check_execution_capability(&verified)?;
        if verified.command.command_type == "attempt.consume_start" {
            return Err(invalid(
                "start consumption requires the trusted one-use adapter boundary",
            ));
        }
        if self.receipt(&verified.command.command_id)?.is_none() {
            if verified.command.command_type == "execution.scope_admit" {
                if let Some(value) = verified.command.payload.get("import_policy_selection") {
                    let selection = serde_json::from_value(value.clone()).map_err(storage)?;
                    self.check_selected_olmo_import(&selection)?;
                }
            } else if verified.command.command_type == "execution.submit" {
                let scope = string(&verified.command, "scope_id")?;
                self.check_kimi_reservation(&scope)?;
                if lab_core::olmo_import_policy::is_scope(&scope) {
                    let spec = string(&verified.command, "specification_sha256")?;
                    if let Some(lab_core::activation::PolicySelection::Import(selection)) =
                        lab_core::activation::selected(&SqlReader(&self.connection), &scope, &spec)?.and_then(|b| b.policy_selection) {
                        self.check_selected_olmo_import(&selection)?;
                    }
                }
            }
        }
        if verified.command.command_type == "execution.submit" && verified.uses_policy_tiny_worker() {
            if self.receipt(&verified.command.command_id)?.is_none() {
                let digest = string(&verified.command, "instrument_sha256")?;
                self.check_policy_tiny_publication(&digest)?;
            }
        }
        self.execute_bound(&verified.command, None, None, Some(&verified.evidence))
    }

    pub fn consume_start(
        &mut self,
        verified: VerifiedExecutionCommand,
    ) -> Result<StartAdmission, LabError> {
        if let Some(raw)=&verified.request_bytes {
            if serde_json::from_slice::<serde_json::Value>(raw).is_ok_and(|v|v["schema"]==lab_core::catechism_order::REQUEST_SCHEMA) {
                if let Some(r)=self.receipt(&verified.command.command_id)? {
                    if r.request_hash==request_hash(&verified.command)? {return Ok(StartAdmission::Retained(r));}
                }
                return Err(invalid("A supervised ORDER request requires its enrolled one-use sender"));
            }
            let pin=sagrada_lab::sha256(raw);
            let reader=pin!=lab_core::olmo::WRITER && raw.len()<=1024*1024 &&
                serde_json::from_slice::<serde_json::Value>(raw).is_ok_and(|v|v["schema"]=="language-checkpoint-reader/1" && v["route"]=="pinned_pretrained");
            if pin==lab_core::olmo::WRITER || reader {
                let r=SqlReader(&self.connection);
                let (_,a)=core::attempt(&r,&string(&verified.command,"attempt_id")?)?;
                let (_,e)=core::execution(&r,&a.execution_id)?;
                if e.resource_class==core::ResourceClass::Gpu && e.plan_sha256==lab_core::olmo::PLAN {return Err(invalid("Original supervised OLMo numerical sender required"));}
            }
        }
        if self.calibration_ticket.as_ref().is_some_and(|t|t.names_job(&verified.command))
            || verified.operational_start.as_ref().is_some_and(|(bound,_)|matches!(bound.effect.effect,lab_core::activation::Effect::CatechismCalibration{..})) {
            self.check_execution_capability(&verified)?;
            if let Some(receipt)=self.receipt(&verified.command.command_id)?{
                if receipt.request_hash!=request_hash(&verified.command)?{return Err(invalid("calibration command ID conflict"));}
                return Ok(StartAdmission::Retained(receipt));
            }
            return Err(invalid("calibration start requires its dedicated sender"));
        }
        if verified.operational_start.as_ref().is_some_and(|(bound,_)|matches!(bound.effect.effect,lab_core::activation::Effect::Olmo{..}))
            || verified.request_bytes.as_ref().is_some_and(|raw|crate::sandbox::olmo_probe::fixed_request(&sagrada_lab::sha256(raw)))
            || verified.provisioning.is_some()
            || verified.remote_instrument.is_some()
            || verified.remote_tiny_transport.is_some()
        {
            return Err(invalid(
                "remote start requires its configured typed adapter boundary",
            ));
        }
        self.consume_start_inner(verified)
    }

    /// Consume only the preparation for this exact claimed inspector. The fresh
    /// ticket can retain a private original. Network authority belongs to a
    /// separately installed sender and cannot be reconstructed from a receipt.
    pub fn consume_olmo_probe_start(
        &mut self, verified: VerifiedExecutionCommand, claim: &Envelope,
        selection: &crate::sandbox::olmo_probe::ProbeSelection,
    ) -> Result<crate::sandbox::olmo_probe::ProbeStart, LabError> {
        use crate::sandbox::olmo_probe::{ProbePermit, ProbeStart};
        self.check_execution_capability(&verified)?;
        if verified.command.command_type != "attempt.consume_start"
            || verified.command.payload != claim.payload || claim.command_type != "attempt.claim"
            || verified.command.command_id != format!("{}{}",crate::sandbox::olmo_probe::start_prefix(&selection.request_sha256)?, string(claim,"attempt_id")?) {
            return Err(invalid("Original OLMo probe consumption required"));
        }
        if let Some(receipt) = self.receipt(&verified.command.command_id)? {
            if receipt.request_hash != request_hash(&verified.command)? {
                return Err(invalid("OLMo probe command identity conflict"));
            }
            return Ok(ProbeStart::Retained(receipt));
        }
        let prep = self.prepare_olmo_fixed(claim, selection.deployment_sha256(),&selection.request_sha256)?;
        if !prep.matches_start(&verified.command, &verified.generation, selection)
            || verified.request_bytes.as_ref().is_none_or(|raw| sagrada_lab::sha256(raw)
                != selection.request_sha256) {
            return Err(invalid("Selected OLMo probe wire or request differs"));
        }
        if let Some(config) = &selection.config_sha256 {
            let selected_role=if selection.request_sha256==lab_core::olmo::PARENT {lab_core::olmo::Role::Parent} else {lab_core::olmo::Role::Inspector};
            let (_,active)=verified.operational_start.as_ref().ok_or_else(||invalid("OLMo operating admission required"))?;
            self.check_olmo_setup_deployment(active,selected_role,&string(&verified.command,"attempt_id")?)?;
            if verified.operational_start.as_ref().is_none_or(|(bound,_)| !matches!(bound.effect.effect,
                lab_core::activation::Effect::Olmo { role,.. } if role==selected_role))
                || verified.fresh_start.as_ref().is_none_or(|proof| {
                    proof.sender_config_sha256 != *config || Instant::now() >= proof.expires
                    || !self.olmo_source_matches(proof,&verified.command)
                })
                || lab_core::operating_policy::current(&SqlReader(&self.connection))?.is_none() {
                return Err(invalid("Current OLMo operating policy, sender or access proof missing"));
            }
        } else if !cfg!(feature="olmo-probe-rehearsal") || verified.generation != "local-olmo"
            || claim.command_id != "claim" || claim.payload["worker_id"] != "probe-fixture"
            || selection.deployment_sha256() != "81ee7e1b37b5495941c7769e877a9db6debd3de470d120e6436ee377cb1cc0d0" {
            return Err(invalid("A live OLMo consumption requires the installed sender"));
        }
        let command = verified.command.clone();
        match self.consume_start_inner(verified)? {
            StartAdmission::Retained(receipt) => Ok(ProbeStart::Retained(receipt)),
            StartAdmission::Fresh { receipt, permit } => {
                let permit = ProbePermit::from_start(permit, prep, command, receipt.clone());
                Ok(ProbeStart::Fresh { receipt, permit })
            }
        }
    }

    #[cfg(target_os="linux")]
    pub fn consume_olmo_numerical_start(&mut self,verified:VerifiedExecutionCommand,claim:&Envelope,
        socket:&crate::sandbox::native_socket::OlmoProbeSocket)->Result<crate::sandbox::olmo_numerical::NumericalStart,LabError>{
        use crate::sandbox::olmo_numerical::{NumericalPermit,NumericalStart};
        let role=socket.role();
        self.check_execution_capability(&verified)?;
        socket.check_current()?;
        let attempt=string(claim,"attempt_id")?;
        if verified.command.command_type!="attempt.consume_start" || claim.command_type!="attempt.claim" ||
            !matches!(role,lab_core::olmo::Role::Writer|lab_core::olmo::Role::ReadUpdate2|lab_core::olmo::Role::ReadUpdate3) ||
            verified.command.payload!=claim.payload || verified.command.command_id!=format!("olmo-{}-start-{attempt}",role.label()) {
            return Err(invalid("OLMo numerical start must own the selected original claim"));
        }
        if let Some(old)=self.receipt(&verified.command.command_id)?{
            if old.request_hash!=request_hash(&verified.command)?{return Err(invalid("Numerical start command conflicts"));}
            return Ok(NumericalStart::Retained(old));
        }
        let prepared=self.prepare_olmo_numerical(claim,role)?;
        let (ticket,wire)=prepared.transport()?;
        let (bound,active)=verified.operational_start.as_ref().ok_or_else(||invalid("Numerical operating admission missing"))?;
        let proof=verified.fresh_start.as_ref().ok_or_else(||invalid("Fresh numerical release proof missing"))?;
        if !matches!(bound.effect.effect,lab_core::activation::Effect::Olmo {role:r,..} if r==role) ||
            socket.config_sha256()!=proof.sender_config_sha256 || socket.generation()!=verified.generation ||
            ticket["deployment_sha256"]!=socket.deployment_sha256() || ticket["request_sha256"]!=bound.effect.request_sha256 ||
            !self.olmo_source_matches(proof,&verified.command) || Instant::now()>=proof.expires {
            return Err(invalid("OLMo numerical release, live access or purpose differs"));
        }
        self.check_olmo_setup_deployment(active,role,&string(&verified.command,"attempt_id")?)?;
        self.olmo_listener.as_ref().ok_or_else(||invalid("Numerical TLS reporting listener has not qualified its named socket"))?
            .for_admission(&active.activation_id,&verified.generation,ticket["publication_endpoint_sha256"].as_str().unwrap_or_default())?;
        let command=verified.command.clone();
        match self.consume_start_inner(verified)? {
            StartAdmission::Retained(old)=>Ok(NumericalStart::Retained(old)),
            StartAdmission::Fresh{receipt,permit}=>Ok(NumericalStart::Fresh{receipt:receipt.clone(),permit:NumericalPermit{start:permit,command,receipt,ticket,wire}})
        }
    }
    fn olmo_source_matches(&self,p:&crate::activation::FreshStartProof,c:&Envelope)->bool{
        #[cfg(target_os="linux")] let replacement=self.is_olmo_campaign_disk_clone();
        #[cfg(not(target_os="linux"))] let replacement=false;
        match (&p.current_access,&p.role_access,replacement) {
            (Some(a),None,false)=>a.is_fresh(),
            (None,Some(a),true)=>a.check(c).is_ok(),
            _=>false,
        }
    }

    pub fn consume_provisioning_start(
        &mut self,
        verified: VerifiedExecutionCommand,
    ) -> Result<ProvisioningStartAdmission, LabError> {
        self.check_execution_capability(&verified)?;
        if verified.command.command_type != "attempt.consume_start" {
            return Err(invalid("provisioning requires original consume command"));
        }
        if let Some(receipt) = self.receipt(&verified.command.command_id)? {
            if receipt.request_hash != request_hash(&verified.command)? {
                return Err(invalid("provisioning consumed identity changed"));
            }
            return Ok(ProvisioningStartAdmission::Retained(receipt));
        }
        let instrument = verified
            .provisioning
            .clone()
            .ok_or_else(|| invalid("verified provisioning instrument required"))?;
        if verified.remote_instrument.is_some()
            || verified.remote_tiny_transport.is_some()
            || verified.tiny.is_some()
            || verified.operational_start.is_none()
            || verified.fresh_start.is_none()
        {
            return Err(invalid(
                "provisioning requires exact fresh operational source proof",
            ));
        }
        match self.consume_start_inner(verified)? {
            StartAdmission::Retained(receipt) => Ok(ProvisioningStartAdmission::Retained(receipt)),
            StartAdmission::Fresh { receipt, permit } => Ok(ProvisioningStartAdmission::Fresh {
                receipt,
                permit: ProvisioningPermit { permit, instrument },
            }),
        }
    }

    pub fn consume_remote_tiny_start(
        &mut self,
        verified: VerifiedExecutionCommand,
        adapter: Option<&crate::remote::RemoteAdapterBinding>,
        owned: crate::remote::OwnedDispatch,
    ) -> Result<crate::remote::RemoteStartAdmission, LabError> {
        self.check_execution_capability(&verified)?;
        if verified.command.command_type != "attempt.consume_start" {
            return Err(invalid("original consumed-start command required"));
        }
        if let Some(receipt) = self.receipt(&verified.command.command_id)? {
            if receipt.request_hash != request_hash(&verified.command)? {
                return Err(invalid("remote Tiny consumed command changed"));
            }
            return Ok(crate::remote::RemoteStartAdmission::Retained(receipt));
        }
        let transport = verified
            .remote_tiny_transport
            .clone()
            .ok_or_else(|| invalid("explicit admitted remote Tiny transport required"))?;
        let adapter = adapter.ok_or_else(|| invalid("fixed remote Tiny adapter unavailable"))?;
        adapter.check(&transport)?;
        if lab_core::handoff::current(&SqlReader(&self.connection))?.is_some()
            && transport.schema_version != 2
        {
            return Err(invalid(
                "production remote Tiny dispatch qualification unavailable",
            ));
        }
        let sandbox_producer = if transport.schema_version == 2 {
            let enrollment = lab_core::sandbox::recheck(
                &SqlReader(&self.connection),
                &verified.command,
                &transport.target,
            )?;
            adapter.require_sandbox_producer(&enrollment.producer_profile)?;
            if verified.operational_start.is_some() && verified.fresh_start.is_none() {
                return Err(invalid("Sandbox start requires a fresh source fence proof"));
            }
            Some(enrollment.producer_profile)
        } else {
            None
        };
        crate::worker_gate::validate_launch(
            &owned.invocation,
            &verified.command,
            &SqlReader(&self.connection),
            &transport,
            &self.info()?.generation,
            &verified
                .tiny
                .as_ref()
                .ok_or_else(|| invalid("remote Tiny numerical release proof missing"))?
                .instrument
                .adapter_release_sha256,
        )?;
        crate::remote::retain_dispatch(&transport, &owned, &self.private_artifacts)?;
        match self.consume_start_inner(verified)? {
            StartAdmission::Retained(receipt) => {
                Ok(crate::remote::RemoteStartAdmission::Retained(receipt))
            }
            StartAdmission::Fresh { receipt, permit } => {
                Ok(crate::remote::RemoteStartAdmission::Fresh {
                    receipt,
                    permit: crate::remote::RemoteSendPermit::from_committed_with_sandbox_source(
                        permit.invocation.ticket,
                        permit.invocation.request_bytes,
                        transport,
                        owned,
                        permit.deadline,
                        permit.private_artifacts,
                        sandbox_producer,
                    ),
                })
            }
        }
    }

    /// Uses the unchanged legacy command/accounting gate, but never exports a
    /// generic StartPermit for a remote instrument. No adapter means no commit.
    pub fn consume_remote_start(
        &mut self,
        verified: VerifiedExecutionCommand,
        adapter: Option<&crate::remote::RemoteAdapterBinding>,
        owned: crate::remote::OwnedDispatch,
    ) -> Result<crate::remote::RemoteStartAdmission, LabError> {
        self.check_execution_capability(&verified)?;
        if verified.command.command_type != "attempt.consume_start" {
            return Err(invalid("original attempt.consume_start command required"));
        }
        if let Some(receipt) = self.receipt(&verified.command.command_id)? {
            if receipt.request_hash != request_hash(&verified.command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(crate::remote::RemoteStartAdmission::Retained(receipt));
        }
        let instrument = verified
            .remote_instrument
            .clone()
            .ok_or_else(|| invalid("verified remote instrument required"))?;
        let adapter = adapter
            .ok_or_else(|| invalid("remote adapter is not configured; no start consumed"))?;
        adapter.check(&instrument)?;
        if lab_core::handoff::current(&SqlReader(&self.connection))?.is_some() {
            return Err(LabError::Conflict(
                "remote production target/adapter activation is not qualified".into(),
            ));
        }
        crate::remote::retain_dispatch(&instrument, &owned, &self.private_artifacts)?;
        match self.consume_start_inner(verified)? {
            StartAdmission::Retained(receipt) => {
                Ok(crate::remote::RemoteStartAdmission::Retained(receipt))
            }
            StartAdmission::Fresh { receipt, permit } => {
                let permit = crate::remote::RemoteSendPermit::from_committed(
                    permit.invocation.ticket,
                    permit.invocation.request_bytes,
                    instrument,
                    owned,
                    permit.deadline,
                    permit.private_artifacts,
                );
                Ok(crate::remote::RemoteStartAdmission::Fresh { receipt, permit })
            }
        }
    }

    pub fn consume_order_start(&mut self, prepared:VerifiedOrderStart, enrolled:&crate::catechism_order_start::Enrollment,
        peer:crate::catechism_order_start::Peer)->Result<crate::catechism_order_start::Admission,LabError>{
        use crate::catechism_order_start::Admission;
        let command=prepared.verified.command.clone();
        if let Some(r)=self.receipt(&command.command_id)?{
            if r.request_hash!=request_hash(&command)? {return Err(invalid("Original ORDER start request differs"));}
            return Ok(Admission::Retained(r));
        }
        if !peer.matches(enrolled.pin()) || prepared.config_sha256!=enrolled.pin() || prepared.source!=enrolled.cold_artifact(self,&command)? ||
            prepared.verified.fresh_start.as_ref().is_some_and(|p|p.sender_config_sha256!=enrolled.pin()) {
            return Err(invalid("Changed ORDER release, calibration grant or operational sender"));
        }
        match self.consume_start_inner(prepared.verified)? {
            StartAdmission::Retained(r)=>Ok(Admission::Retained(r)),
            StartAdmission::Fresh{receipt,permit}=>{
                permit.check_sender(enrolled.pin())?;
                let handoff=enrolled.handoff(peer,permit.invocation,command,&receipt,permit.deadline)?;
                Ok(Admission::Fresh{receipt,handoff})
            }
        }
    }

    fn consume_start_inner(
        &mut self,
        verified: VerifiedExecutionCommand,
    ) -> Result<StartAdmission, LabError> {
        self.check_execution_capability(&verified)?;
        if verified.command.command_type != "attempt.consume_start" {
            return Err(invalid("not a start consumption"));
        }
        // Retained history remains readable after expiry and can never issue a
        // new permit. The transactional freshness flag is the final authority.
        if let Some(receipt) = self.receipt(&verified.command.command_id)? {
            if receipt.request_hash != request_hash(&verified.command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(StartAdmission::Retained(receipt));
        }
        if self.calibration_ticket.as_ref().is_some_and(|t|t.names_job(&verified.command))
            && !matches!(&verified.evidence,core::Evidence::CalibrationStartSource{..}) {
            return Err(invalid("a selected calibration requires its fresh authenticated source"));
        }
        if Instant::now() >= verified.deadline {
            return Err(LabError::Conflict(
                "start preparation expired; existing obligations are retained".into(),
            ));
        }
        if verified.existing_host.is_some() {
            let proof = verified
                .fresh_existing_host
                .as_ref()
                .ok_or_else(|| invalid("current existing-host resource proof required"))?;
            proof.matches(&verified.command, &verified.generation)?;
            let core::Evidence::ExistingHostUse { use_data, .. } = &verified.evidence else {
                return Err(invalid("existing-host use evidence missing"));
            };
            crate::existing_host::verify_use(
                &verified.command,
                use_data,
                &SqlReader(&self.connection),
                &self.private_archives,
                &verified.generation,
            )?;
        }
        if verified.staged_existing_host {
 let proof=verified.fresh_staged_existing_host.as_ref().ok_or_else(||invalid("current owned staged proof required"))?;proof.matches(&verified.command,&verified.generation)?;
 let core::Evidence::ExistingHostStagedUse{use_data,..}=&verified.evidence else{return Err(invalid("staged use evidence missing"));};
 crate::existing_host::staged_admission::verify_use(&verified.command,use_data,&SqlReader(&self.connection),&self.private_archives,&verified.generation)?;
 }
        let operational_sender = if let Some((bound, activation_data)) = &verified.operational_start {
            let proof = verified
                .fresh_start
                .as_ref()
                .ok_or_else(|| invalid("current operational fence proof required"))?;
            if let Some(regional)=&proof.role_access{
                let core::Evidence::OlmoReplacementSource{data,..}=&verified.evidence else{
                    return Err(invalid("replacement role start has no archived evidence"));
                };
                regional.check(&verified.command)?;
                let prior=crate::activation::prior_role_source_window(&self.private_artifacts,&self.private_archives,activation_data)?
                    .ok_or_else(||invalid("replacement role requires its active source original"))?;
                let campaign=crate::olmo_role_source::campaign_for_command(&SqlReader(&self.connection),&verified.command,activation_data,data.role)?;
                crate::olmo_role_source::verify_original_selected(&verified.command,&self.private_archives,&verified.generation,
                    data,&prior,activation_data,bound,data.role,Some(campaign.as_ref()))?;
            }
            if proof.request_hash != request_hash(&verified.command)?
                || proof.generation != verified.generation
                || proof.activation != bound.activation
                || Instant::now() >= proof.expires
                || proof.current_access.as_ref().is_some_and(|v| !v.is_fresh())
            {
                return Err(invalid(
                    "current operational fence proof is stale or misattributed",
                ));
            }
            let kimi = lab_core::activation::is_kimi_session_composite(&activation_data.document)
                && matches!(&bound.effect.effect, lab_core::activation::Effect::Provider { .. });
            let kimi_guard = match (&verified.provider_guard, kimi) {
                (Some(crate::provider::PaidStartGuard::Kimi { enrollment_sha256, request_sha256, custody }), true) => {
                    Some((enrollment_sha256, request_sha256, custody))
                }
                (Some(crate::provider::PaidStartGuard::Kimi { .. }), false) | (_, true) => {
                    return Err(invalid("Kimi consume requires its own freshly acquired guard"));
                }
                _ => None,
            };
            let paid = lab_core::reserved_paid::selected(&verified.command, &SqlReader(&self.connection))?;
            if paid.as_ref().is_some_and(|d| d.document.sender_config_sha256 != proof.sender_config_sha256) {
                return Err(invalid("reserved paid actual sender differs from qualified policy"));
            }
            if let Some((enrollment_sha256, request_sha256, custody)) = kimi_guard {
                let d = &paid.as_ref().ok_or_else(|| invalid("current Kimi paid enrollment missing"))?.document;
                if &lab_core::reserved_paid::digest(d)? != enrollment_sha256 || &bound.effect.request_sha256 != request_sha256
                    || Instant::now() >= custody.expires() {
                    return Err(invalid("Kimi issuer, current paid enrollment or request changed before consumption"));
                }
            }
            Some(proof.sender_config_sha256.clone())
        } else {
            None
        };
        let exposure_reader = SqlReader(&self.connection);
        let exposure_deadline = match crate::calibration_admission::funded(&exposure_reader,self.calibration_ticket.as_ref(),&verified.command) {
            Some(r) => crate::exposure::start_deadline(&r,&verified.command)?,
            None => crate::exposure::start_deadline(&exposure_reader,&verified.command)?,
        };
        let invocation_deadline = bounded_exposure_deadline(
            verified.deadline,
            verified.fresh_start.as_ref().map(|proof| proof.expires),
            exposure_deadline,
        );
        let attempt_id = string(&verified.command, "attempt_id")?;
        let worker_id = string(&verified.command, "worker_id")?;
        let policy_worker = verified.uses_policy_tiny_worker();
        let request_bytes = verified
            .request_bytes
            .ok_or_else(|| storage("start request bytes unavailable"))?;
        // The result's complete storage envelope must already be committed.
        // Refuse before consuming the one-shot start, and before any callback.
        let (_, pending_attempt) = core::attempt(&SqlReader(&self.connection), &attempt_id)?;
        let (_, pending_execution) = core::execution(&SqlReader(&self.connection), &pending_attempt.execution_id)?;
        let policy_guard = if policy_worker {
            if verified.existing_host.is_some() || verified.staged_existing_host {
                return Err(invalid("successor Tiny start cannot use predecessor resource admission"));
            }
            let observed = verified.policy_worker_observation
                .ok_or_else(|| invalid("policy Tiny start requires reusable host resource admission"))?;
            Some(std::sync::Arc::new(crate::existing_host::ResourceSendGuard::for_policy(observed)))
        } else {
            None
        };
        if verified.tiny.is_some() {
            match self.canonical_local_publisher(&pending_execution.execution_id)? {
                Some(publisher) => publisher.check_start_capacity()?,
                None if policy_worker => return Err(invalid("policy Tiny start requires canonical publication capacity")),
                None => {}
            }
        }
        let resource_guard = policy_guard
            .or_else(|| verified.fresh_staged_existing_host.map(|p| p.guard))
            .or_else(|| verified.fresh_existing_host.and_then(|proof| proof.guard));
        let provider_publication = if pending_execution.resource_class == core::ResourceClass::Investigator {
            self.provider_publication(&pending_execution.execution_id,
                operational_sender.is_some() || verified.provider_instrument.as_ref().is_some_and(|i|
                    i.transport_profile == lab_core::provider::LIVE_TRANSPORT_PROFILE))?
        } else { None };
        if let Some(publisher)=&provider_publication { publisher.check_start_capacity()?; }
        let serial=match verified.provider_guard.as_ref(){Some(crate::provider::PaidStartGuard::Kimi{custody,..})=>custody.serial.as_ref(),_=>None};
        let (receipt, fresh) = self.commit_start_with_serial_account(
            &verified.command,
            &verified.evidence,
            invocation_deadline,
            verified
                .fresh_start
                .as_ref()
                .and_then(|proof| proof.current_access.as_ref()),
            resource_guard.as_deref(), serial,verified.fresh_start.as_ref().and_then(|p|p.role_access.as_ref()),
        )?;
        if !fresh {
            return Ok(StartAdmission::Retained(receipt));
        }
        if self.calibration_ticket.as_ref().is_some_and(|t| t.names_job(&verified.command)) {
            // Recheck committed ownership before handing the one-shot permit to a
            // sender. Failure here preserves the consumption and its financial hold.
            self.recheck_private_calibration_start(&verified.command)?;
        }
        let (operational_observation,role_observation)=verified.fresh_start.map_or((None,None),|p|(p.current_access,p.role_access));
        let attempt = self
            .entity(&format!("attempt:{attempt_id}"))?
            .ok_or_else(|| storage("committed attempt unavailable"))?;
        let execution_id = attempt
            .data
            .get("execution_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| storage("committed execution identity unavailable"))?;
        let execution = self
            .entity(&format!("execution:{execution_id}"))?
            .ok_or_else(|| storage("committed execution unavailable"))?;
        let provider = crate::provider::capture_owned(
            &SqlReader(&self.connection),
            &serde_json::from_value(execution.data.clone()).map_err(storage)?,
            &serde_json::from_value(attempt.data.clone()).map_err(storage)?,
        )?;
        let ticket = StartTicket {
            schema_version: 1,
            operating_policy: lab_core::operating_policy::consumed(&SqlReader(&self.connection), &attempt_id)?,
            authority_generation: verified.generation,
            attempt_id,
            worker_id,
            consumption_command_id: verified.command.command_id,
            consumption_sequence: receipt.sequence,
            attempt,
            execution,
        };
        Ok(StartAdmission::Fresh {
            receipt,
            permit: StartPermit {
                invocation: StartInvocation {
                    ticket,
                    request_bytes,
                },
                deadline: invocation_deadline,
                artifacts: self.artifacts.clone(),
                tiny: verified.tiny,
                private_artifacts: self.private_artifacts.clone(),
                provider_publication,
                provider,
                provider_instrument: verified.provider_instrument,
                operational_sender,
                operational_observation,
                role_observation,
                resource_guard,
                provider_guard: verified.provider_guard,
            },
        })
    }
}

// Validate against the reader at the event being replayed. Never reacquire present-day credentials or billing.
fn verify_historical_provider(
    command: &Envelope,
    reader: &impl StateReader,
    inputs: &core::Inputs,
    artifacts: &ArtifactStore,
    request_bytes: Option<&[u8]>,
) -> Result<(), LabError> {
    let provider = verify_provider_inputs(inputs, artifacts)?;
    let is_kimi_start = command.command_type == "attempt.consume_start"
        && provider
            .as_ref()
            .is_some_and(|i| i.profile == lab_core::provider::CAPPED_KIMI_SESSION);
    let (bound, owner) = if is_kimi_start {
        let bound = capture_operational_start(command, reader)?.ok_or_else(|| {
            invalid("Kimi session start requires an owned operational activation")
        })?;
        (
            Some(bound),
            crate::fable_policy::OwnedRequest::capture(reader, command)?,
        )
    } else {
        (None, None)
    };
    verify_provider_command(
        command,
        provider.as_ref(),
        bound.as_ref(),
        owner.as_ref(),
        request_bytes,
    )
}

pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
    writes: &[Entity],
    archives: &lab_artifacts::ArchiveStore,
    generation: &str,
    prefix: &crate::StoreInfo,
    connection: &rusqlite::Connection,
) -> Result<lab_core::Transition, LabError> {
    if lab_core::reserved_paid::is_command(&command.command_type) {
        return crate::reserved_paid::replay(
            command, reader, artifacts, archives, generation, writes,
        );
    }
    let calibration = crate::calibration_admission::replay_ticket(command, writes, archives)?;
    let inputs = crate::calibration_admission::capture_live(command, reader, generation, calibration.as_ref())?;
    let private_request = private_source(&inputs, reader)?;
    let (evidence, request_bytes) = verify_inputs(
        &inputs,
        artifacts,
        private_artifacts,
        private_request.as_deref(),
    )?;
    verify_historical_provider(command, reader, &inputs, artifacts, request_bytes.as_deref())?;
    let remote_instrument =
        crate::remote::verify_inputs(&inputs, artifacts, request_bytes.as_deref())?;
    let tiny = if remote_instrument.is_none() {
        verify_tiny_inputs(&inputs, artifacts, request_bytes.as_deref(),
            &capture_tiny_archive_inputs(&inputs, reader, artifacts, archives, false)?)?
    } else {
        None
    };
    let evidence = with_tiny_evidence(evidence, tiny.as_ref())?;
    let evidence = crate::remote::bind_objects(evidence, remote_instrument.as_ref())?;
    let transport = crate::worker_gate::selected_transport(command, reader)?;
    let evidence = if let Some(transport) = transport {
        if command.command_type == "attempt.consume_start" {
            crate::remote::verify_private_dispatch(&transport, private_artifacts)?;
            crate::worker_gate::validate_launch(
                &private_artifacts
                    .read(&transport.invocation.sha256)
                    .map_err(storage)?,
                command,
                reader,
                &transport,
                generation,
                &tiny
                    .as_ref()
                    .ok_or_else(|| invalid("historical remote Tiny numerical release missing"))?
                    .instrument
                    .adapter_release_sha256,
            )?;
        }
        let core::Evidence::TinyObjects {
            objects,
            instrument,
        } = evidence
        else {
            return Err(invalid("historical remote Tiny numerical proof differs"));
        };
        core::Evidence::RemoteTinyObjects {
            objects,
            instrument,
            transport,
        }
    } else {
        evidence
    };
    if command.command_type == "attempt.consume_start" {
        if let Some(instrument) = &remote_instrument {
            crate::remote::verify_private_dispatch(instrument, private_artifacts)?;
        }
    }
    let evidence = if let Some(entries) = scope_effect_inputs(command, &inputs, reader, artifacts, archives)? {
        let core::Evidence::Scope {
            scope_sha256,
            document,
        } = evidence
        else {
            return Err(invalid("historical operational scope proof differs"));
        };
        let mut effects = BTreeMap::new();
        for (entry, inputs, private, archived) in entries {
            effects.insert(
                entry.specification_sha256.clone(),
                derive_effect(
                    &entry,
                    &inputs,
                    artifacts,
                    private_artifacts,
                    private.as_deref(),
                    &archived,
                )?,
            );
        }
        core::Evidence::OperationalScope {
            scope_sha256,
            document,
            effects,
        }
    } else {
        evidence
    };
    let evidence = if command.command_type == "attempt.consume_start"
        && lab_core::existing_host::selected(command, reader)?.is_some()
    {
        let e = writes
            .iter()
            .find(|e| e.key == format!("existing_host_use:{}", command.command_id))
            .ok_or_else(|| invalid("historical existing-host current-use proof missing"))?;
        let data: lab_core::existing_host::UseData =
            serde_json::from_value(e.data.clone()).map_err(storage)?;
        crate::existing_host::verify_use(command, &data, reader, archives, generation)?;
        core::Evidence::ExistingHostUse {
            base: Box::new(evidence),
            use_data: data,
        }
    } else {
        evidence
    };
    let evidence=if command.command_type=="attempt.consume_start" && lab_core::existing_host::staged::runtime::selected(command,reader)?.is_some(){
 let e=writes.iter().find(|e|e.key==format!("existing_host_staged_use:{}",command.command_id)).ok_or_else(||invalid("staged use history missing"))?;
 let data:lab_core::existing_host::staged::runtime::UseDataV1=serde_json::from_value(e.data.clone()).map_err(storage)?;
 crate::existing_host::staged_admission::verify_use(command,&data,reader,archives,generation)?;
 core::Evidence::ExistingHostStagedUse{base:Box::new(evidence),use_data:data}
 }else{evidence};
    let evidence=crate::olmo_role_source::replay(command,reader,writes,private_artifacts,archives,generation,evidence)?;
    let evidence=calibration_start::replay_source(command,reader,writes,private_artifacts,archives,prefix,connection,evidence)?;
    crate::calibration_admission::decide(command, reader, &evidence, generation, calibration.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_archive_input_capture_keeps_revoked_grants_collection_only() {
        struct Reader(BTreeMap<String, Entity>);
        impl StateReader for Reader {
            fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
                Ok(self.0.get(key).cloned())
            }
        }

        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        let artifacts = ArtifactStore::create(&root.join("objects")).unwrap();
        let archives = lab_artifacts::ArchiveStore::create(&root.join("archive")).unwrap();
        let raw = b"generated training data";
        let hash = archives.put(raw).unwrap().sha256;
        let input = lab_core::tiny::TinyInput {
            role: "training_data".into(), artifact_sha256: hash.clone(),
            size_bytes: raw.len() as u64, grant_id: "input".into(),
        };
        let instrument = serde_json::json!({
            "schema_version":1, "profile":lab_core::tiny::PROFILE,
            "adapter_release_sha256":"a".repeat(64), "timeout_seconds":30,
            "inputs":[input], "outputs":[{"slot":"adapter_result","maximum_bytes":1024,"required_on_success":true}]
        });
        let instrument_sha256 = artifacts.put(&serde_json::to_vec(&instrument).unwrap()).unwrap().sha256;
        let grant_key = "tiny_input_grant:input";
        let marker_key = format!("private_archive:{hash}");
        let mut reader = Reader(BTreeMap::from([
            (grant_key.into(), Entity {
                key: grant_key.into(), kind: "tiny_input_grant".into(), version: 1,
                data: serde_json::json!({"grant_id":"input","investigation_id":"test",
                    "instrument_sha256":instrument_sha256,"input":input,"active":true}),
            }),
            (marker_key.clone(), Entity {
                key: marker_key, kind: "private_archive".into(), version: 1,
                data: serde_json::json!({"sha256":hash,"bytes":raw.len(),"classification":"legacy_private_archive_v1"}),
            }),
        ]));
        let inputs = core::Inputs::Objects {
            specification_sha256:"b".repeat(64), instrument_sha256,
            request_sha256:"c".repeat(64), resource_class:core::ResourceClass::Cpu,
            source_model:None,
            grant_bindings:vec![lab_core::science::GrantBinding{
                grant_id:"input".into(),artifact_sha256:hash.clone(),version:1,
            }],
        };
        let select = |reader: &Reader, collection_only| {
            capture_tiny_archive_inputs(&inputs, reader, &artifacts, &archives, collection_only)
        };
        assert_eq!(select(&reader, false).unwrap()["training_data"], raw);
        assert!(artifacts.read(&hash).is_err());
        let grant = reader.0.get_mut(grant_key).unwrap();
        grant.version = 2;
        grant.data["active"] = false.into();
        assert!(select(&reader, false).is_err());
        assert_eq!(select(&reader, true).unwrap()["training_data"], raw);
    }

    fn bound_unit_permit(root: &std::path::Path) -> StartPermit {
        let entity = Entity {
            key: "attempt:unit".into(),
            kind: "attempt".into(),
            version: 1,
            data: serde_json::json!({}),
        };
        StartPermit {
            invocation: StartInvocation {
                ticket: StartTicket {
                    schema_version: 1,
                    operating_policy: None,
                    authority_generation: "unit".into(),
                    attempt_id: "unit".into(),
                    worker_id: "worker".into(),
                    consumption_command_id: "consumed".into(),
                    consumption_sequence: 1,
                    attempt: entity.clone(),
                    execution: entity,
                },
                request_bytes: vec![],
            },
            deadline: Instant::now() + START_LIFETIME,
            artifacts: ArtifactStore::create(&root.join("objects")).unwrap(),
            tiny: None,
            private_artifacts: ArtifactStore::create(&root.join("private")).unwrap(),
            provider_publication: None,
            provider: None,
            provider_instrument: None,
            operational_sender: Some("a".repeat(64)),
            operational_observation: None,
            role_observation:None,
            resource_guard: None,
            provider_guard: None,
        }
    }
    #[test]
    fn gpu_role_expiry_after_consumption_blocks_the_original_sender_and_commit_guard() {
        let root=tempfile::tempdir().unwrap();
        let mut permit=bound_unit_permit(root.path());
        let command=Envelope{schema_version:2,command_id:"olmo-writer-start-generated".into(),command_type:"attempt.consume_start".into(),
            expected_head:Some("b".repeat(64)),preconditions:[("attempt:generated".into(),2)].into(),
            payload:serde_json::json!({"attempt_id":"generated","worker_id":"worker"})};
        // Local expiry injection checks only the consumption and invocation gates.
        // It supplies no physical or controller observation and never dispatches.
        let expired=crate::replacement_fence_wire::Verified{window:vec![],challenge:vec![],response:vec![],
            request:request_hash(&command).unwrap(),head:"b".repeat(64),from:0,until:u64::MAX,
            expires:Instant::now()-Duration::from_secs(1)};
        let mut transaction=crate::TransactionFreshness::new(Instant::now()+START_LIFETIME,None);
        transaction.replacement_access=Some(&expired);
        assert!(transaction.check(&command,"unit").is_err());
        permit.role_observation=Some(expired);
        assert!(permit.check_sender(&"a".repeat(64)).is_err());
    }
    #[test]
    fn operational_sender_cannot_be_substituted_or_use_unbound_callbacks() {
        let root = tempfile::tempdir().unwrap();
        let mut called = false;
        assert!(bound_unit_permit(root.path())
            .invoke_provider_bound(&"b".repeat(64), |_| {
                called = true;
                Err(invalid("unexpected callback"))
            })
            .is_err());
        assert!(!called);
        assert!(bound_unit_permit(root.path())
            .invoke_tiny_bound(&"b".repeat(64), |_| {
                called = true;
                Err(invalid("unexpected callback"))
            })
            .is_err());
        assert!(!called);
        assert!(bound_unit_permit(root.path())
            .invoke_provider(|_| {
                called = true;
                Err(invalid("unexpected callback"))
            })
            .is_err());
        assert!(!called);
        assert!(bound_unit_permit(root.path())
            .invoke_tiny(|_| {
                called = true;
                Err(invalid("unexpected callback"))
            })
            .is_err());
        assert!(!called);
        assert!(bound_unit_permit(root.path())
            .invoke(|_| {
                called = true;
                Ok(())
            })
            .is_err());
        assert!(!called);
    }

    #[test]
    fn consumed_invocation_never_outlives_its_original_observation() {
        let now = Instant::now();
        let early = now + Duration::from_secs(1);
        let later = now + Duration::from_secs(30);
        assert_eq!(bounded_invocation_deadline(later, Some(early)), early);
        assert_eq!(bounded_invocation_deadline(early, Some(later)), early);
        assert_eq!(bounded_invocation_deadline(early, None), early);
        assert!(bounded_invocation_deadline(later, Some(now - Duration::from_secs(1))) < now);
    }
    #[test]
    fn correct_bound_tiny_sender_cannot_invoke_after_observation_deadline() {
        let root = tempfile::tempdir().unwrap();
        let mut permit = bound_unit_permit(root.path());
        // A generated CPU ticket models the already-consumed state; no real
        // observations or permits can be reconstructed from public metadata.
        permit.invocation.ticket.execution = Entity {
            key: "execution:unit".into(),
            kind: "execution".into(),
            version: 1,
            data: serde_json::json!({
                "execution_id":"unit","investigation_id":"unit","scope_id":"unit",
                "scope_sha256":"0".repeat(64),"plan_sha256":"0".repeat(64),"budget_id":"unit",
                "specification_sha256":"0".repeat(64),"instrument_sha256":"0".repeat(64),
                "request_sha256":"0".repeat(64),"resource_class":"cpu","reservation_nano_usd":0,
                "first_attempt_id":"unit","current_attempt_id":"unit","first_collection_id":null,
                "hard_conflict":false,"replication_of":null,"grant_bindings":[],
                "ledger":{"id":"unit","original_reservation_nano_usd":0,
                    "nominal_reservation_nano_usd":0,"settled_spend_nano_usd":0,"status":"running",
                    "attempts":[{"id":"unit","reservation_nano_usd":0,"status":"running",
                        "settled":false,"known_cost_nano_usd":null}],
                    "needs_reconciliation":false,"accepted_result_id":null}
            }),
        };
        permit.tiny = Some(TinyOwned {
            instrument: lab_core::tiny::TinyInstrument {
                schema_version: 1,
                profile: lab_core::tiny::PROFILE.into(),
                adapter_release_sha256: "c".repeat(64),
                timeout_seconds: 1,
                inputs: vec![],
                outputs: vec![lab_core::tiny::TinyOutput {
                    slot: "adapter_result".into(),
                    maximum_bytes: 1024,
                    required_on_success: true,
                }],
            },
            input_blobs: BTreeMap::new(),
        });
        let completed = Instant::now() - Duration::from_secs(31);
        let original_expiry = completed + Duration::from_secs(30);
        permit.deadline =
            bounded_invocation_deadline(Instant::now() + START_LIFETIME, Some(original_expiry));
        let mut called = false;
        let result = permit.invoke_tiny_bound(&"a".repeat(64), |_| {
            called = true;
            Err(invalid("unexpected callback"))
        });
        assert!(
            matches!(result,Err(LabError::Invalid(ref reason)) if reason=="tiny entry requires a fresh CPU permit")
        );
        assert!(!called);
    }
    #[test]
    fn correct_bound_tiny_sender_cannot_invoke_after_exposure_deadline() {
        let root = tempfile::tempdir().unwrap();
        let mut permit = bound_unit_permit(root.path());
        // A generated CPU ticket models the already-consumed state; no real
        // observations or permits can be reconstructed from public metadata.
        permit.invocation.ticket.execution = Entity {
            key: "execution:unit".into(),
            kind: "execution".into(),
            version: 1,
            data: serde_json::json!({
                "execution_id":"unit","investigation_id":"unit","scope_id":"unit",
                "scope_sha256":"0".repeat(64),"plan_sha256":"0".repeat(64),"budget_id":"unit",
                "specification_sha256":"0".repeat(64),"instrument_sha256":"0".repeat(64),
                "request_sha256":"0".repeat(64),"resource_class":"cpu","reservation_nano_usd":0,
                "first_attempt_id":"unit","current_attempt_id":"unit","first_collection_id":null,
                "hard_conflict":false,"replication_of":null,"grant_bindings":[],
                "ledger":{"id":"unit","original_reservation_nano_usd":0,
                    "nominal_reservation_nano_usd":0,"settled_spend_nano_usd":0,"status":"running",
                    "attempts":[{"id":"unit","reservation_nano_usd":0,"status":"running",
                        "settled":false,"known_cost_nano_usd":null}],
                    "needs_reconciliation":false,"accepted_result_id":null}
            }),
        };
        permit.tiny = Some(TinyOwned {
            instrument: lab_core::tiny::TinyInstrument {
                schema_version: 1,
                profile: lab_core::tiny::PROFILE.into(),
                adapter_release_sha256: "c".repeat(64),
                timeout_seconds: 1,
                inputs: vec![],
                outputs: vec![lab_core::tiny::TinyOutput {
                    slot: "adapter_result".into(),
                    maximum_bytes: 1024,
                    required_on_success: true,
                }],
            },
            input_blobs: BTreeMap::new(),
        });
        // The mapping expires after consumption, while both the preparation
        // and current-source proof remain fresh. No callback may be entered.
        let now = Instant::now();
        permit.deadline = bounded_exposure_deadline(
            now + START_LIFETIME,
            Some(now + Duration::from_secs(20)),
            Some(now - Duration::from_secs(1)),
        );
        let mut called = false;
        let result = permit.invoke_tiny_bound(&"a".repeat(64), |_| {
            called = true;
            Err(invalid("unexpected callback"))
        });
        assert!(
            matches!(result,Err(LabError::Invalid(ref reason)) if reason=="tiny entry requires a fresh CPU permit")
        );
        assert!(!called);
    }
    #[test]
    fn expired_permit_does_not_enter_adapter_callback() {
        // Unit coverage of expiry only; actual admission and custody are covered
        // by integration tests using committed stores and opaque verification.
        let entity = Entity {
            key: "attempt:unit".into(),
            version: 1,
            kind: "attempt".into(),
            data: serde_json::json!({}),
        };
        let execution = Entity {
            key: "execution:unit".into(),
            version: 1,
            kind: "execution".into(),
            data: serde_json::json!({
                "execution_id":"unit","investigation_id":"unit","scope_id":"unit",
                "scope_sha256":"0".repeat(64),"plan_sha256":"0".repeat(64),"budget_id":"unit",
                "specification_sha256":"0".repeat(64),"instrument_sha256":"0".repeat(64),
                "request_sha256":"0".repeat(64),"resource_class":"cpu","reservation_nano_usd":0,
                "first_attempt_id":"unit","current_attempt_id":"unit","first_collection_id":null,
                "hard_conflict":false,"replication_of":null,"grant_bindings":[],
                "ledger":{"id":"unit","original_reservation_nano_usd":0,
                    "nominal_reservation_nano_usd":0,"settled_spend_nano_usd":0,"status":"running",
                    "attempts":[{"id":"unit","reservation_nano_usd":0,"status":"running",
                        "settled":false,"known_cost_nano_usd":null}],
                    "needs_reconciliation":false,"accepted_result_id":null}
            }),
        };
        let invocation = StartInvocation {
            ticket: StartTicket {
                schema_version: 1,
                operating_policy: None,
                authority_generation: "unit".into(),
                attempt_id: "unit".into(),
                worker_id: "unit".into(),
                consumption_command_id: "unit".into(),
                consumption_sequence: 1,
                attempt: entity.clone(),
                execution,
            },
            request_bytes: vec![],
        };
        let temporary = tempfile::tempdir().unwrap();
        let permit = StartPermit {
            invocation,
            deadline: Instant::now() - Duration::from_secs(1),
            artifacts: ArtifactStore::create(&temporary.path().join("objects")).unwrap(),
            tiny: None,
            private_artifacts: ArtifactStore::create(&temporary.path().join("provider-private"))
                .unwrap(),
            provider_publication: None,
            provider: None,
            provider_instrument: None,
            operational_sender: None,
            operational_observation: None,
            role_observation:None,
            resource_guard: None,
            provider_guard: None,
        };
        let mut called = false;
        let result = permit.invoke(|_| {
            called = true;
            Ok(())
        });
        assert!(matches!(result, Err(LabError::Conflict(_))));
        assert!(!called);
    }
}
