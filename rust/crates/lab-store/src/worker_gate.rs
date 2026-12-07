//! Sealed remote Tiny ACK, worker preparation, one-use compute and full results.
//! Production channel enrollment remains unavailable. The explicitly named
//! fixture constructor exercises actual Store transitions without claiming a
//! provider issuer, live mTLS worker or a production target was qualified.
use crate::remote::RemoteObservation;
use crate::{read_receipt, request_hash, storage, Receipt, SqlReader, Store};
use lab_artifacts::ArtifactStore;
pub use lab_core::worker_gate::CHECKER_ID;
use lab_core::{execution as ex, remote, worker_gate as core, Envelope, LabError, StateReader};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn invalid(reason: &str) -> LabError {
    LabError::Invalid(reason.into())
}
fn conflict(reason: &str) -> LabError {
    LabError::Conflict(reason.into())
}
fn text(command: &Envelope, field: &str) -> Result<String, LabError> {
    command
        .payload
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid("remote Tiny command field missing"))
}
fn exact(private: &ArtifactStore, r: &remote::ObjectRef) -> Result<Vec<u8>, LabError> {
    let bytes = private.read(&r.sha256).map_err(storage)?;
    if bytes.len() as u64 != r.size_bytes || sagrada_lab::sha256(&bytes) != r.sha256 {
        return Err(invalid("remote Tiny original differs"));
    }
    Ok(bytes)
}
fn retain(private: &ArtifactStore, bytes: &[u8]) -> Result<remote::ObjectRef, LabError> {
    let r = private.put(bytes).map_err(storage)?;
    Ok(remote::ObjectRef {
        sha256: r.sha256,
        size_bytes: r.bytes,
    })
}
fn encoded<T: Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(storage)?)
}
fn nonce() -> Result<String, LabError> {
    let mut raw = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .map_err(|_| invalid("worker compute nonce unavailable"))?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn selected_transport(
    command: &Envelope,
    reader: &impl StateReader,
) -> Result<Option<remote::Instrument>, LabError> {
    let (scope_id, spec) = match command.command_type.as_str() {
        "execution.submit" => (
            text(command, "scope_id")?,
            text(command, "specification_sha256")?,
        ),
        "attempt.claim" | "attempt.consume_start" => {
            let (_, a) = ex::attempt(reader, &text(command, "attempt_id")?)?;
            let (_, e) = ex::execution(reader, &a.execution_id)?;
            (e.scope_id, e.specification_sha256)
        }
        "execution.recover" => {
            let (_, e) = ex::execution(reader, &text(command, "execution_id")?)?;
            (e.scope_id, e.specification_sha256)
        }
        _ => return Ok(None),
    };
    let (_, scope) = ex::scope(reader, &scope_id)?;
    Ok(scope
        .document
        .entries
        .iter()
        .find(|x| x.specification_sha256 == spec)
        .and_then(|x| x.remote_tiny_transport.clone()))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLaunch {
    pub schema_version: u32,
    pub profile: String,
    pub authority_generation: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub request_nonce: String,
    pub request_sha256: String,
    pub tiny_instrument_sha256: String,
    pub adapter_release_sha256: String,
    pub worker_release_sha256: String,
    pub image_manifest_sha256: String,
    pub capability: String,
}
fn parse_launch(raw: &[u8]) -> Result<WorkerLaunch, LabError> {
    serde_json::from_value(lab_core::decode_record_json(raw)?)
        .map_err(|_| invalid("fixed remote launch fields"))
}
pub(crate) fn validate_launch(
    raw: &[u8],
    command: &Envelope,
    reader: &impl StateReader,
    transport: &remote::Instrument,
    generation: &str,
    numerical_release: &str,
) -> Result<(), LabError> {
    let launch: WorkerLaunch = serde_json::from_value(lab_core::decode_record_json(raw)?)
        .map_err(|_| invalid("invalid fixed remote Tiny launch"))?;
    let (_, a) = ex::attempt(reader, &text(command, "attempt_id")?)?;
    let (_, e) = ex::execution(reader, &a.execution_id)?;
    let version = if transport.schema_version == 2 { 2 } else { 1 };
    if launch.schema_version != version
        || launch.profile
            != if version == 2 {
                "rust_remote_tiny_launch_v2"
            } else {
                "rust_remote_tiny_launch_v1"
            }
        || launch.authority_generation != generation
        || launch.execution_id != e.execution_id
        || launch.attempt_id != a.attempt_id
        || Some(launch.worker_id.as_str()) != a.worker_id.as_deref()
        || launch.request_sha256 != e.request_sha256
        || launch.tiny_instrument_sha256 != e.instrument_sha256
        || launch.adapter_release_sha256 != numerical_release
        || launch.worker_release_sha256 != transport.target.worker_release_sha256
        || launch.image_manifest_sha256 != transport.target.image_manifest_sha256
        || transport.invocation.sha256 != sagrada_lab::sha256(raw)
        || transport.invocation.size_bytes != raw.len() as u64
    {
        return Err(invalid("remote Tiny launch identity differs"));
    }
    lab_core::validate_id(&launch.authority_generation)?;
    lab_core::validate_digest(&launch.request_nonce)?;
    lab_core::validate_digest(&launch.capability)?;
    Ok(())
}

pub struct FixedWorkerVerifier {
    target: Option<remote::Target>,
    tiny_release: Option<String>,
    fixture: bool,
    sandbox_runtime: Option<Arc<crate::sandbox::FixedSandboxRuntime>>,
    sandbox_ingress: Option<crate::sandbox::SandboxIngressProof>,
}
impl FixedWorkerVerifier {
    pub fn unavailable() -> Self {
        Self {
            target: None,
            tiny_release: None,
            fixture: false,
            sandbox_runtime: None,
            sandbox_ingress: None,
        }
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_fixture(target: &remote::Target, tiny_release: &str) -> Result<Self, LabError> {
        lab_core::validate_digest(tiny_release)?;
        Ok(Self {
            target: Some(target.clone()),
            tiny_release: Some(tiny_release.into()),
            fixture: true,
            sandbox_runtime: None,
            sandbox_ingress: None,
        })
    }
    pub fn load_sandbox(path: &std::path::Path, store: &Store) -> Result<Self, LabError> {
        let runtime = Arc::new(crate::sandbox::FixedSandboxRuntime::inspect(path)?);
        Self::from_enrolled_sandbox(runtime, store)
    }
    /// Trusted startup may inspect once, commit its explicit enrollment through
    /// the sole Store, then share this exact opaque runtime with the verifier
    /// and owner driver. No JSON, fixture or request can construct this runtime.
    /// Actual TLS listener qualification remains separately required.
    pub fn from_enrolled_sandbox(
        runtime: Arc<crate::sandbox::FixedSandboxRuntime>,
        store: &Store,
    ) -> Result<Self, LabError> {
        runtime.require_enrolled(store)?;
        Ok(Self {
            target: Some(runtime.target().clone()),
            tiny_release: Some(runtime.numerical_release().into()),
            fixture: false,
            sandbox_runtime: Some(runtime),
            sandbox_ingress: None,
        })
    }
    pub fn require_qualified_sandbox(&self) -> Result<(), LabError> {
        if self.fixture || self.sandbox_runtime.is_none() || self.sandbox_ingress.is_none() {
            return Err(invalid(
                "production Sandbox ingress is not enrolled and attached",
            ));
        }
        Ok(())
    }
    /// Trusted composition shares the same configured runtime with the generic
    /// daemon driver. No credential or serializable transport capability is
    /// returned; all effects still require fresh Rust-owned phase permits.
    pub fn sandbox_runtime(&self) -> Result<Arc<crate::sandbox::FixedSandboxRuntime>, LabError> {
        self.require_qualified_sandbox()?;
        self.sandbox_runtime
            .clone()
            .ok_or_else(|| invalid("Sandbox runtime unavailable"))
    }
    pub fn qualify_sandbox_ingress(
        mut self,
        listener: std::os::fd::BorrowedFd<'_>,
        certificate_der: &[u8],
        private_key_sha256: &str,
        tls_config_sha256: &str,
    ) -> Result<Self, LabError> {
        if self.fixture || self.sandbox_ingress.is_some() {
            return Err(invalid(
                "Sandbox ingress cannot be rebound or fixture promoted",
            ));
        }
        let runtime = self
            .sandbox_runtime
            .as_ref()
            .ok_or_else(|| invalid("Sandbox target unavailable"))?;
        self.sandbox_ingress = Some(runtime.qualify_listener(
            listener,
            certificate_der,
            private_key_sha256,
            tls_config_sha256,
        )?);
        Ok(self)
    }
    /// The named TLS builder and runtime retain the identical sealed custody
    /// object. This check adds neither listener proof nor execution authority.
    pub fn require_named_tls_custody(
        &self,
        custody: &Arc<crate::systemd_inputs::NamedTlsCustody>,
    ) -> Result<(), LabError> {
        if self.fixture {
            return Err(invalid("fixture cannot qualify named TLS custody"));
        }
        self.sandbox_runtime
            .as_ref()
            .ok_or_else(|| invalid("Sandbox target unavailable"))?
            .require_named_tls_custody(custody)
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_sandbox_fixture(
        target: &remote::Target,
        tiny_release: &str,
    ) -> Result<Self, LabError> {
        if target.sandbox.is_none() || !target.function_id.is_empty() {
            return Err(invalid("Sandbox fixture target kind"));
        }
        lab_core::validate_digest(tiny_release)?;
        Ok(Self {
            target: Some(target.clone()),
            tiny_release: Some(tiny_release.into()),
            fixture: true,
            sandbox_runtime: None,
            sandbox_ingress: None,
        })
    }
    fn matches(&self, d: &core::DispatchData) -> Result<(), LabError> {
        if (!self.fixture && self.sandbox_runtime.is_none())
            || self.target.as_ref() != Some(&d.transport.target)
            || self.tiny_release.as_deref() != Some(d.tiny.adapter_release_sha256.as_str())
        {
            return Err(invalid(
                "fixed production remote worker verifier unavailable or mismatched",
            ));
        }
        Ok(())
    }
    /// Only an explicit fixture source exists in this release. A later genuine
    /// collector must be separately qualified; owner/worker JSON cannot select it.
    pub fn observe_worker(
        &self,
        identity: core::WorkerIdentity,
    ) -> Result<WorkerChannelObservation, LabError> {
        if !self.fixture || self.target.as_ref().is_some_and(|t| t.sandbox.is_some()) {
            return Err(invalid(
                "production authenticated worker channel unavailable",
            ));
        }
        core::validate_identity(&identity)?;
        Ok(WorkerChannelObservation {
            identity,
            target: self
                .target
                .clone()
                .ok_or_else(|| invalid("fixed worker target missing"))?,
            tiny_release: self.tiny_release.clone().unwrap(),
            expires: Instant::now() + Duration::from_secs(30),
            qualification_profile: core::FIXTURE_QUALIFICATION.into(),
            ingress_binding_sha256: None,
            capability_sha256: None,
        })
    }
    pub fn authenticate_sandbox_worker(
        &self,
        store: &Store,
        identity: core::WorkerIdentity,
        capability: &str,
    ) -> Result<WorkerChannelObservation, LabError> {
        core::validate_identity(&identity)?;
        if identity.schema_version != 2 {
            return Err(invalid("Sandbox authentication requires V2 identity"));
        }
        let (_, d) = core::dispatch(&SqlReader(&store.connection), &identity.attempt_id)?;
        self.matches(&d)?;
        remote::validate_sandbox_instrument(&d.transport)?;
        let expected = store.remote_tiny_capability_sha256(&identity.attempt_id)?;
        lab_core::validate_digest(capability)?;
        let actual = sagrada_lab::sha256(capability.as_bytes());
        let equal = actual
            .as_bytes()
            .iter()
            .zip(expected.as_bytes())
            .fold(0u8, |a, (x, y)| a | (x ^ y))
            == 0;
        if !equal {
            return Err(invalid("Sandbox attempt capability differs"));
        }
        let ready =
            lab_core::sandbox::ready_identity(&SqlReader(&store.connection), &identity.attempt_id)?
                .ok_or_else(|| conflict("Sandbox create/task/bootstrap pending"))?;
        if identity.sandbox.as_ref() != Some(&ready) {
            return Err(invalid(
                "Sandbox callback identity differs from authenticated provider joins",
            ));
        }
        let (qualification, ingress, expires) = if let Some(runtime) = &self.sandbox_runtime {
            self.require_qualified_sandbox()?;
            runtime.check_ingress(store)?;
            (
                core::SANDBOX_QUALIFICATION,
                Some(runtime.ingress_binding().to_owned()),
                runtime.fresh_deadline()?,
            )
        } else {
            if !self.fixture || lab_core::handoff::current(&SqlReader(&store.connection))?.is_some()
            {
                return Err(invalid("Sandbox fixture is not production"));
            }
            (
                core::SANDBOX_FIXTURE_QUALIFICATION,
                None,
                Instant::now() + Duration::from_secs(30),
            )
        };
        Ok(WorkerChannelObservation {
            identity,
            target: d.transport.target,
            tiny_release: d.tiny.adapter_release_sha256,
            expires,
            qualification_profile: qualification.into(),
            ingress_binding_sha256: ingress,
            capability_sha256: Some(actual),
        })
    }
}
pub struct WorkerChannelObservation {
    identity: core::WorkerIdentity,
    target: remote::Target,
    tiny_release: String,
    expires: Instant,
    qualification_profile: String,
    ingress_binding_sha256: Option<String>,
    capability_sha256: Option<String>,
}
impl WorkerChannelObservation {
    fn check(&self, d: &core::DispatchData, generation: &str) -> Result<(), LabError> {
        core::validate_identity(&self.identity)?;
        if Instant::now() >= self.expires
            || self.target != d.transport.target
            || self.tiny_release != d.tiny.adapter_release_sha256
            || self.identity.authority_generation != generation
            || self.identity.execution_id != d.execution_id
            || self.identity.attempt_id != d.attempt_id
            || self.identity.worker_id != d.worker_id
        {
            return Err(invalid(
                "fixed worker channel/source/identity expired or mismatched",
            ));
        }
        Ok(())
    }
    fn original(&self) -> Value {
        let mut value = json!({"schema_version":1,"profile":self.qualification_profile,"identity":self.identity,"target":self.target,"tiny_release_sha256":self.tiny_release});
        if self.identity.schema_version == 2 {
            value["ingress_binding_sha256"] = json!(self.ingress_binding_sha256);
            value["capability_sha256"] = json!(self.capability_sha256);
        }
        value
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkerContext {
    pub schema_version: u32,
    pub profile: String,
    pub request: remote::ObjectRef,
    pub tiny_instrument_sha256: String,
    pub tiny_instrument: lab_core::tiny::TinyInstrument,
    pub source_model: Option<lab_core::models::SourceModelBinding>,
    pub execution_binding: Value,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeGrant {
    pub schema_version: u32,
    pub profile: String,
    pub authority_generation: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub worker_instance_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub call_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub input_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<core::SandboxIdentityV1>,
    pub preparation_id: String,
    pub request_nonce: String,
    pub start_nonce: String,
    pub compute_nonce: String,
    pub request_sha256: String,
    pub tiny_instrument_sha256: String,
    pub adapter_release_sha256: String,
    pub lease_duration_ns: u64,
}
pub struct ComputePermit {
    data: core::ComputeData,
    dispatch: core::DispatchData,
    deadline: Instant,
}
impl ComputePermit {
    pub fn deliver(self) -> Result<ComputeGrant, LabError> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| conflict("consumed compute response expired; obligation retained"))?;
        let lease = (left.as_nanos().min(self.data.lease_duration_ns as u128)) as u64;
        if lease == 0 {
            return Err(conflict("compute lease elapsed; no response recreated"));
        }
        let i = self.data.identity;
        Ok(ComputeGrant {
            schema_version: i.schema_version,
            profile: if i.schema_version == 2 {
                "rust_remote_tiny_compute_grant_v2"
            } else {
                "rust_remote_tiny_compute_grant_v1"
            }
            .into(),
            authority_generation: i.authority_generation,
            execution_id: i.execution_id,
            attempt_id: i.attempt_id,
            worker_id: i.worker_id,
            worker_instance_id: i.worker_instance_id,
            call_id: i.call_id,
            input_id: i.input_id,
            sandbox: i.sandbox,
            preparation_id: self.data.preparation_id,
            request_nonce: i.request_nonce,
            start_nonce: self.data.start_nonce,
            compute_nonce: self.data.compute_nonce,
            request_sha256: self.dispatch.transport.request_sha256,
            tiny_instrument_sha256: self.dispatch.tiny_instrument_sha256,
            adapter_release_sha256: self.dispatch.tiny.adapter_release_sha256,
            lease_duration_ns: lease,
        })
    }
}
pub enum ComputeAdmission {
    Retained(Receipt),
    Fresh {
        receipt: Receipt,
        permit: ComputePermit,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResultManifest {
    pub schema_version: u32,
    pub profile: String,
    pub identity: core::WorkerIdentity,
    pub preparation_id: String,
    pub start_nonce: String,
    pub compute_nonce: String,
    pub request_sha256: String,
    pub tiny_instrument_sha256: String,
    pub adapter_release_sha256: String,
    pub outcome: ex::LocalOutcome,
    pub outputs: Vec<ex::OutputBinding>,
    pub diagnostic_code: Option<String>,
    pub numerical_report: remote::ObjectRef,
}
pub struct OwnedRemoteOutput {
    pub slot: String,
    pub bytes: Vec<u8>,
}
pub struct RemoteTinyCompletion {
    identity: core::WorkerIdentity,
    target: remote::Target,
    tiny_release: String,
    manifest: ResultManifest,
    manifest_bytes: Vec<u8>,
    numerical_report: Vec<u8>,
    outputs: Vec<OwnedRemoteOutput>,
}
impl FixedWorkerVerifier {
    pub fn receive_result(
        &self,
        channel: &WorkerChannelObservation,
        manifest_bytes: &[u8],
        numerical_report: Vec<u8>,
        outputs: Vec<OwnedRemoteOutput>,
    ) -> Result<RemoteTinyCompletion, LabError> {
        if (!self.fixture && self.sandbox_runtime.is_none())
            || channel.target
                != self
                    .target
                    .clone()
                    .ok_or_else(|| invalid("worker target missing"))?
            || channel.tiny_release != self.tiny_release.clone().unwrap_or_default()
        {
            return Err(invalid("fixed worker result channel unavailable"));
        }
        let manifest: ResultManifest =
            serde_json::from_value(lab_core::decode_record_json(manifest_bytes)?)
                .map_err(|_| invalid("remote Tiny result manifest fields"))?;
        if manifest.schema_version != channel.identity.schema_version
            || manifest.profile
                != if channel.identity.schema_version == 2 {
                    "rust_remote_tiny_result_v2"
                } else {
                    "rust_remote_tiny_result_v1"
                }
            || manifest.identity != channel.identity
            || manifest.adapter_release_sha256 != channel.tiny_release
        {
            return Err(invalid("remote Tiny result identity differs"));
        }
        if manifest_bytes.len() > 128 * 1024
            || numerical_report.len() > 128 * 1024
            || manifest.numerical_report.size_bytes != numerical_report.len() as u64
            || manifest.numerical_report.sha256 != sagrada_lab::sha256(&numerical_report)
        {
            return Err(invalid(
                "remote Tiny private numerical report identity or bound",
            ));
        }
        Ok(RemoteTinyCompletion {
            identity: channel.identity.clone(),
            target: channel.target.clone(),
            tiny_release: channel.tiny_release.clone(),
            manifest,
            manifest_bytes: manifest_bytes.to_vec(),
            numerical_report,
            outputs,
        })
    }
}

fn view(d: &core::DispatchData) -> remote::DispatchData {
    remote::DispatchData {
        schema_version: 1,
        execution_id: d.execution_id.clone(),
        attempt_id: d.attempt_id.clone(),
        worker_id: d.worker_id.clone(),
        consumption_command_id: d.consumption_command_id.clone(),
        instrument_sha256: d.tiny_instrument_sha256.clone(),
        instrument: d.transport.clone(),
        provider_origin_verified: false,
        compute_start_authorized: false,
    }
}
fn tiny_observation_references(
    o: &remote::ObservationData,
    d: &core::DispatchData,
    private: &ArtifactStore,
) -> Result<Vec<remote::ObjectRef>, LabError> {
    let mut refs = crate::remote::private_original_references(o, &view(d), private)?;
    exact(private, &d.transport.invocation)?;
    refs.push(d.transport.invocation.clone());
    refs.sort_by(|a, b| a.sha256.cmp(&b.sha256));
    for pair in refs.windows(2) {
        if pair[0].sha256 == pair[1].sha256 && pair[0].size_bytes != pair[1].size_bytes {
            return Err(invalid("remote Tiny private original size alias"));
        }
    }
    refs.dedup_by(|a, b| a.sha256 == b.sha256);
    Ok(refs)
}
fn verify_tiny_observation(
    o: &remote::ObservationData,
    d: &core::DispatchData,
    private: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
) -> Result<(), LabError> {
    let mut primary = o.clone();
    primary.private_originals = None;
    crate::remote::verify_observation(&primary, &view(d), private, connection, generation)?;
    if o.private_originals.as_ref() != Some(&tiny_observation_references(o, d, private)?) {
        return Err(invalid(
            "remote Tiny private capability/transport original closure differs",
        ));
    }
    Ok(())
}
fn current_grants(reader: &impl StateReader, e: &ex::ExecutionData) -> Result<(), LabError> {
    for binding in &e.grant_bindings {
        let (entity, data) = lab_core::science::scientific_grant(reader, &binding.grant_id)?;
        lab_core::provider::require_not_private(reader, &data.artifact_sha256)?;
        if entity.version != binding.version
            || !data.active
            || data.artifact_sha256 != binding.artifact_sha256
            || data.investigation_id != e.scientific_owner()?
        {
            return Err(conflict("remote Tiny input grant revoked or changed"));
        }
    }
    if let Some(source) = &e.source_model {
        lab_core::models::check_source_binding(reader, source)?;
    }
    Ok(())
}
fn context_for(store: &Store, d: &core::DispatchData) -> Result<WorkerContext, LabError> {
    let reader = SqlReader(&store.connection);
    let (_, e) = ex::execution(&reader, &d.execution_id)?;
    current_grants(&reader, &e)?;
    let inputs = ex::Inputs::Objects {
        specification_sha256: e.specification_sha256,
        instrument_sha256: e.instrument_sha256.clone(),
        request_sha256: e.request_sha256.clone(),
        grant_bindings: e.grant_bindings,
        resource_class: e.resource_class,
        source_model: e.source_model.clone(),
    };
    let request = store.artifacts.read(&e.request_sha256).map_err(storage)?;
    let verified = crate::execution::verify_tiny_inputs(&inputs, &store.artifacts, Some(&request), &BTreeMap::new())?
        .ok_or_else(|| invalid("exact Tiny numerical input proof required"))?;
    if verified.instrument != d.tiny {
        return Err(invalid("remote Tiny numerical/source contract changed"));
    }
    let consumed = read_receipt(&store.connection, &d.consumption_command_id)?
        .ok_or_else(|| invalid("original remote Tiny consumption receipt unavailable"))?;
    let execution_binding = json!({"schema_version":1,"authority_generation":store.info()?.generation,"execution_id":d.execution_id,"attempt_id":d.attempt_id,"worker_id":d.worker_id,
        "consumption_command_id":d.consumption_command_id,"consumption_sequence":consumed.sequence});
    Ok(WorkerContext {
        schema_version: 1,
        profile: "rust_remote_tiny_context_v1".into(),
        request: remote::ObjectRef {
            sha256: e.request_sha256,
            size_bytes: request.len() as u64,
        },
        tiny_instrument_sha256: e.instrument_sha256,
        tiny_instrument: verified.instrument,
        source_model: e.source_model,
        execution_binding,
    })
}
pub(crate) fn collection_view(
    entity: &lab_core::Entity,
) -> Result<ex::LocalCollectionData, LabError> {
    if entity.kind == "remote_tiny_collection" {
        let c: core::CollectionData =
            serde_json::from_value(entity.data.clone()).map_err(storage)?;
        Ok(ex::LocalCollectionData {
            collection_id: c.collection_id,
            binding: c.binding,
            model_acceptance: false,
            scientific_claim: false,
        })
    } else if entity.kind == "local_collection" {
        serde_json::from_value(entity.data.clone()).map_err(storage)
    } else {
        Err(invalid(
            "numerical collection has an unsupported authority type",
        ))
    }
}
fn retained(store: &Store, command: &Envelope) -> Result<Option<Receipt>, LabError> {
    lab_core::validate_envelope(command)?;
    let r = store.receipt(&command.command_id)?;
    if r.as_ref()
        .is_some_and(|r| request_hash(command).is_ok_and(|h| r.request_hash != h))
    {
        return Err(conflict("remote Tiny command identity changed"));
    }
    Ok(r)
}

fn verify_numerical_report(
    manifest: &ResultManifest,
    raw: &[u8],
    outputs: &[OwnedRemoteOutput],
    context: &WorkerContext,
) -> Result<(), LabError> {
    let report = lab_core::decode_record_json(raw)?;
    let expected: BTreeSet<_> = [
        "schema_version",
        "profile",
        "execution_binding",
        "request_sha256",
        "release_sha256",
        "manifest_sha256",
        "outcome",
        "diagnostic_code",
        "child_started",
        "child_reaped",
        "checker_started",
        "checker_reaped",
        "structural_load_verified",
        "output_manifest_verified",
        "model_accepted",
        "scientific_validity_established",
        "elapsed_ns",
        "external_cost_known",
        "artifacts",
    ]
    .into_iter()
    .collect();
    if report
        .as_object()
        .map(|v| v.keys().map(String::as_str).collect::<BTreeSet<_>>())
        != Some(expected)
        || report["schema_version"] != 1
        || report["profile"] != "rust_remote_tiny_numerical_report_v1"
        || report["execution_binding"] != context.execution_binding
        || report["request_sha256"] != context.request.sha256
        || report["release_sha256"] != context.tiny_instrument.adapter_release_sha256
        || report["outcome"] != serde_json::to_value(manifest.outcome).map_err(storage)?
        || report["diagnostic_code"]
            != serde_json::to_value(&manifest.diagnostic_code).map_err(storage)?
        || report["external_cost_known"] != false
        || report["model_accepted"] != false
        || report["scientific_validity_established"] != false
        || report["elapsed_ns"].as_u64().is_none()
    {
        return Err(invalid(
            "remote Tiny original numerical report/source identity differs",
        ));
    }
    for flag in [
        "child_started",
        "child_reaped",
        "checker_started",
        "checker_reaped",
        "structural_load_verified",
        "output_manifest_verified",
    ] {
        if report[flag].as_bool().is_none() {
            return Err(invalid("remote Tiny numerical observation must be boolean"));
        }
    }
    if (report["child_started"] == true && report["child_reaped"] != true)
        || (report["checker_started"] == true && report["checker_reaped"] != true)
    {
        return Err(invalid(
            "remote Tiny numerical child/checker remains unreaped",
        ));
    }
    let mut expected_adapter = report.clone();
    let map = expected_adapter.as_object_mut().unwrap();
    map.remove("profile");
    map.insert("kind".into(), json!("tiny_remote_adapter_result_v1"));
    map.insert(
        "original_result_sha256".into(),
        json!(sagrada_lab::sha256(raw)),
    );
    let adapter = outputs
        .iter()
        .find(|o| o.slot == "adapter_result")
        .ok_or_else(|| invalid("remote Tiny result lacks numerical adapter provenance"))?;
    if lab_core::decode_record_json(&adapter.bytes)? != expected_adapter {
        return Err(invalid(
            "remote Tiny adapter result does not bind exact original report",
        ));
    }
    let rows = report["artifacts"]
        .as_array()
        .ok_or_else(|| invalid("remote Tiny artifact observation list missing"))?;
    let mut names = BTreeSet::new();
    for row in rows {
        let fields: BTreeSet<_> = ["name", "sha256", "size_bytes", "media_type", "visibility"]
            .into_iter()
            .collect();
        if row
            .as_object()
            .map(|v| v.keys().map(String::as_str).collect::<BTreeSet<_>>())
            != Some(fields)
        {
            return Err(invalid("remote Tiny numerical artifact fields differ"));
        }
        let name = row["name"]
            .as_str()
            .ok_or_else(|| invalid("remote Tiny numerical artifact name"))?;
        if name == "adapter_result" || !names.insert(name) {
            return Err(invalid(
                "remote Tiny numerical artifact duplicate/self-reference",
            ));
        }
        let actual = outputs
            .iter()
            .find(|o| o.slot == name)
            .ok_or_else(|| invalid("remote Tiny observed artifact body missing"))?;
        if row["sha256"] != sagrada_lab::sha256(&actual.bytes)
            || row["size_bytes"].as_u64() != Some(actual.bytes.len() as u64)
            || row["media_type"]
                .as_str()
                .is_none_or(|v| v.is_empty() || v.len() > 200)
            || row["visibility"]
                .as_str()
                .is_none_or(|v| v.is_empty() || v.len() > 200)
        {
            return Err(invalid(
                "remote Tiny observed artifact identity differs from full bytes",
            ));
        }
    }
    if names.len() + 1 != outputs.len() {
        return Err(invalid(
            "remote Tiny output omitted from original numerical observations",
        ));
    }
    if let Some(hash) = report["manifest_sha256"].as_str() {
        let actual = outputs
            .iter()
            .find(|o| o.slot == "manifest")
            .ok_or_else(|| invalid("remote Tiny numerical manifest body missing"))?;
        if hash != sagrada_lab::sha256(&actual.bytes) {
            return Err(invalid("remote Tiny numerical manifest hash differs"));
        }
    } else if !report["manifest_sha256"].is_null() {
        return Err(invalid(
            "remote Tiny manifest identity must be digest or null",
        ));
    }
    if manifest.outcome == ex::LocalOutcome::Completed {
        if report["manifest_sha256"].as_str().is_none() {
            return Err(invalid(
                "remote Tiny success lacks original manifest digest",
            ));
        }
        for flag in [
            "child_started",
            "child_reaped",
            "checker_started",
            "checker_reaped",
            "output_manifest_verified",
        ] {
            if report[flag] != true {
                return Err(invalid(
                    "remote Tiny success lacks fixed checker completion",
                ));
            }
        }
    }
    Ok(())
}

impl Store {
    pub fn record_remote_tiny_observation(
        &mut self,
        command: &Envelope,
        owned: RemoteObservation,
    ) -> Result<Receipt, LabError> {
        if let Some(r) = retained(self, command)? {
            return Ok(r);
        }
        let core::Command::Observe(p) = core::request(command)? else {
            return Err(invalid("remote Tiny observation command required"));
        };
        if owned.private_root != self.private_artifacts.root() {
            return Err(invalid("remote Tiny observation belongs to another store"));
        }
        let (_, d) = core::dispatch(&SqlReader(&self.connection), &p.attempt_id)?;
        let mut o = remote::ObservationData {
            observation_id: p.observation_id,
            receipt: owned.receipt,
            binding: owned.binding,
            private_originals: None,
        };
        o.private_originals = Some(tiny_observation_references(
            &o,
            &d,
            &self.private_artifacts,
        )?);
        verify_tiny_observation(
            &o,
            &d,
            &self.private_artifacts,
            &self.connection,
            &self.info()?.generation,
        )?;
        self.execute_bound(
            command,
            None,
            None,
            Some(&ex::Evidence::RemoteTiny {
                evidence: core::Evidence::Observe { observation: o },
            }),
        )
    }
    pub fn bind_remote_tiny_ack(
        &mut self,
        command: &Envelope,
        verifier: &FixedWorkerVerifier,
    ) -> Result<Receipt, LabError> {
        if let Some(r) = retained(self, command)? {
            return Ok(r);
        }
        let core::Command::Ack(p) = core::request(command)? else {
            return Err(invalid("remote Tiny ACK command required"));
        };
        let reader = SqlReader(&self.connection);
        let (_, d) = core::dispatch(&reader, &p.attempt_id)?;
        verifier.matches(&d)?;
        if d.transport.schema_version == 2 {
            let qualification = if verifier.fixture {
                core::SANDBOX_FIXTURE_QUALIFICATION
            } else {
                verifier.require_qualified_sandbox()?;
                core::SANDBOX_QUALIFICATION
            };
            let (identity, raw_ack, bytes) = crate::sandbox::ack_source(
                &reader,
                &self.private_artifacts,
                &self.info()?.generation,
                &d,
                qualification,
            )?;
            let source_original = retain(&self.private_artifacts, &bytes)?;
            let ack = core::AckData {
                attempt_id: p.attempt_id,
                observation_id: p.observation_id,
                qualification_profile: qualification.into(),
                call_id: String::new(),
                input_id: String::new(),
                sandbox: Some(identity),
                raw_ack,
                source_original,
            };
            return self.execute_bound(
                command,
                None,
                None,
                Some(&ex::Evidence::RemoteTiny {
                    evidence: core::Evidence::Ack { ack },
                }),
            );
        }
        let (_, o) = core::observation(&reader, &p.observation_id)?;
        verify_tiny_observation(
            &o,
            &d,
            &self.private_artifacts,
            &self.connection,
            &self.info()?.generation,
        )?;
        let candidate = crate::modal_sidecar::accepted_ack_candidate(
            &o.binding,
            &d.transport,
            &self.private_artifacts,
        )?;
        let source = retain(
            &self.private_artifacts,
            &encoded(
                &json!({"schema_version":1,"profile":core::FIXTURE_QUALIFICATION,"observation_receipt":o.receipt,
            "raw_ack":candidate.raw_ack,"sender_config_sha256":d.transport.target.sender_config_sha256,"call_id":candidate.call_id,"input_id":candidate.input_id}),
            )?,
        )?;
        let ack = core::AckData {
            attempt_id: p.attempt_id,
            observation_id: p.observation_id,
            qualification_profile: core::FIXTURE_QUALIFICATION.into(),
            call_id: candidate.call_id,
            input_id: candidate.input_id,
            sandbox: None,
            raw_ack: candidate.raw_ack,
            source_original: source,
        };
        self.execute_bound(
            command,
            None,
            None,
            Some(&ex::Evidence::RemoteTiny {
                evidence: core::Evidence::Ack { ack },
            }),
        )
    }
    /// Pure readiness: no registration, repair, exposure mutation or start.
    pub fn remote_tiny_readiness(
        &self,
        identity: &core::WorkerIdentity,
    ) -> Result<Value, LabError> {
        core::validate_identity(identity)?;
        let reader = SqlReader(&self.connection);
        let (_, d) = core::dispatch(&reader, &identity.attempt_id)?;
        if identity.authority_generation != self.info()?.generation
            || identity.execution_id != d.execution_id
            || identity.worker_id != d.worker_id
        {
            return Err(invalid("remote Tiny ready identity differs"));
        }
        if reader
            .entity(&format!("remote_tiny_compute:{}", identity.attempt_id))?
            .is_some()
        {
            return Ok(json!({"state":"consumed","compute_start_authorized":false}));
        }
        let Some(_) = reader.entity(&format!("remote_tiny_ack:{}", identity.attempt_id))? else {
            return Ok(
                json!({"state":"pending","reason":"ack_not_bound","compute_start_authorized":false}),
            );
        };
        let (_, ack) = core::ack(&reader, &identity.attempt_id)?;
        if !core::ack_matches(&ack, identity) {
            return Err(invalid("worker does not belong to bound Modal input"));
        }
        Ok(json!({"state":"ready","compute_start_authorized":false}))
    }
    pub fn prepare_remote_tiny_worker(
        &mut self,
        command: &Envelope,
        channel: WorkerChannelObservation,
    ) -> Result<Receipt, LabError> {
        if let Some(r) = retained(self, command)? {
            return Ok(r);
        }
        let core::Command::Prepare(p) = core::request(command)? else {
            return Err(invalid("worker preparation command required"));
        };
        let reader = SqlReader(&self.connection);
        let (_, d) = core::dispatch(&reader, &p.identity.attempt_id)?;
        channel.check(&d, &self.info()?.generation)?;
        if channel.identity != p.identity {
            return Err(invalid("prepared worker channel differs"));
        }
        let launch: WorkerLaunch = serde_json::from_value(lab_core::decode_record_json(&exact(
            &self.private_artifacts,
            &d.transport.invocation,
        )?)?)
        .map_err(storage)?;
        if launch.request_nonce != p.identity.request_nonce
            || launch.authority_generation != p.identity.authority_generation
            || launch.execution_id != p.identity.execution_id
            || launch.attempt_id != p.identity.attempt_id
            || launch.worker_id != p.identity.worker_id
        {
            return Err(invalid(
                "worker identity differs from exact frozen dispatch launch",
            ));
        }
        let context = context_for(self, &d)?;
        let context_ref = retain(&self.private_artifacts, &encoded(&context)?)?;
        let original = retain(&self.private_artifacts, &encoded(&channel.original())?)?;
        let (_, execution) = ex::execution(&reader, &d.execution_id)?;
        let data = core::PreparedData {
            preparation_id: p.preparation_id,
            identity: p.identity,
            context: context_ref,
            channel_original: original,
            qualification_profile: channel.qualification_profile.clone(),
            grant_bindings: execution.grant_bindings,
            permitted_inputs: d
                .tiny
                .inputs
                .iter()
                .map(|i| ex::OutputBinding {
                    slot: i.role.clone(),
                    artifact_sha256: i.artifact_sha256.clone(),
                    size_bytes: i.size_bytes,
                })
                .collect(),
            exposure: "permitted_not_delivery".into(),
        };
        self.commit_start_bound(
            command,
            &ex::Evidence::RemoteTiny {
                evidence: core::Evidence::Prepare { prepared: data },
            },
            channel.expires,
            None,
        )
        .map(|(r, _)| r)
    }
    pub fn remote_tiny_context(
        &self,
        preparation_id: &str,
        identity: &core::WorkerIdentity,
    ) -> Result<Vec<u8>, LabError> {
        let reader = SqlReader(&self.connection);
        let (_, p) = core::preparation(&reader, preparation_id)?;
        if &p.identity != identity || identity.authority_generation != self.info()?.generation {
            return Err(invalid("worker context identity differs"));
        }
        let (_, d) = core::dispatch(&reader, &identity.attempt_id)?;
        let current = context_for(self, &d)?;
        let raw = exact(&self.private_artifacts, &p.context)?;
        if raw != encoded(&current)? {
            return Err(invalid("prepared context source changed"));
        }
        Ok(raw)
    }
    pub fn remote_tiny_input(
        &self,
        preparation_id: &str,
        identity: &core::WorkerIdentity,
        role: &str,
    ) -> Result<Vec<u8>, LabError> {
        let context: WorkerContext =
            serde_json::from_slice(&self.remote_tiny_context(preparation_id, identity)?)
                .map_err(storage)?;
        let reference = if role == "request" {
            context.request
        } else {
            let input = context
                .tiny_instrument
                .inputs
                .iter()
                .find(|x| x.role == role)
                .ok_or_else(|| invalid("worker input role is outside prepared context"))?;
            remote::ObjectRef {
                sha256: input.artifact_sha256.clone(),
                size_bytes: input.size_bytes,
            }
        };
        exact(&self.artifacts, &reference)
    }
    pub fn consume_remote_tiny_compute(
        &mut self,
        command: &Envelope,
        channel: WorkerChannelObservation,
    ) -> Result<ComputeAdmission, LabError> {
        if let Some(r) = retained(self, command)? {
            return Ok(ComputeAdmission::Retained(r));
        }
        let core::Command::Compute(p) = core::request(command)? else {
            return Err(invalid("worker compute command required"));
        };
        let reader = SqlReader(&self.connection);
        let (_, d) = core::dispatch(&reader, &p.attempt_id)?;
        channel.check(&d, &self.info()?.generation)?;
        let (_, prepared) = core::preparation(&reader, &p.preparation_id)?;
        if channel.identity != prepared.identity {
            return Err(invalid("compute channel does not own prepared worker"));
        }
        let _ = self.remote_tiny_context(&p.preparation_id, &channel.identity)?;
        let deadline = channel.expires;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| conflict("worker proof expired"))?;
        let lease = remaining.as_nanos().min(core::MAX_START_LEASE_NS as u128) as u64;
        let original = retain(&self.private_artifacts, &encoded(&channel.original())?)?;
        let data = core::ComputeData {
            attempt_id: p.attempt_id,
            preparation_id: p.preparation_id,
            identity: channel.identity,
            start_nonce: p.start_nonce,
            compute_nonce: nonce()?,
            qualification_profile: channel.qualification_profile.clone(),
            channel_original: original,
            lease_duration_ns: lease,
            consumed_command_id: command.command_id.clone(),
        };
        let (receipt, fresh) = self.commit_start_bound(
            command,
            &ex::Evidence::RemoteTiny {
                evidence: core::Evidence::Compute {
                    compute: data.clone(),
                },
            },
            deadline,
            None,
        )?;
        if !fresh {
            return Ok(ComputeAdmission::Retained(receipt));
        }
        Ok(ComputeAdmission::Fresh {
            receipt,
            permit: ComputePermit {
                data,
                dispatch: d,
                deadline,
            },
        })
    }
    pub fn collect_remote_tiny(
        &mut self,
        command: &Envelope,
        completion: RemoteTinyCompletion,
    ) -> Result<Receipt, LabError> {
        if let Some(r) = retained(self, command)? {
            return Ok(r);
        }
        let core::Command::Collect(p) = core::request(command)? else {
            return Err(invalid("remote Tiny collection command required"));
        };
        let reader = SqlReader(&self.connection);
        let (_, d) = core::dispatch(&reader, &p.attempt_id)?;
        let (_, compute) = core::compute(&reader, &p.attempt_id)?;
        if completion.identity != compute.identity
            || completion.target != d.transport.target
            || completion.tiny_release != d.tiny.adapter_release_sha256
        {
            return Err(invalid("remote Tiny completion channel differs"));
        }
        let manifest = completion.manifest;
        if manifest.preparation_id != compute.preparation_id
            || manifest.start_nonce != compute.start_nonce
            || manifest.compute_nonce != compute.compute_nonce
            || manifest.request_sha256 != d.transport.request_sha256
            || manifest.tiny_instrument_sha256 != d.tiny_instrument_sha256
        {
            return Err(invalid(
                "remote Tiny manifest differs from consumed compute",
            ));
        }
        if let Some(code) = &manifest.diagnostic_code {
            lab_core::validate_id(code)?;
        }
        let allowed: BTreeMap<_, _> = d
            .tiny
            .outputs
            .iter()
            .map(|x| (x.slot.as_str(), x))
            .collect();
        let mut seen = BTreeSet::new();
        let mut outputs = Vec::new();
        let mut total = 0u64;
        for output in &completion.outputs {
            let slot = allowed
                .get(output.slot.as_str())
                .ok_or_else(|| invalid("undeclared remote Tiny output"))?;
            total = total
                .checked_add(output.bytes.len() as u64)
                .ok_or_else(|| invalid("remote output aggregate overflow"))?;
            if !seen.insert(output.slot.as_str())
                || output.bytes.len() as u64 > slot.maximum_bytes
                || total > ex::MAX_OBJECT_BYTES
            {
                return Err(invalid("remote Tiny output bounds"));
            }
            outputs.push(ex::OutputBinding {
                slot: output.slot.clone(),
                artifact_sha256: sagrada_lab::sha256(&output.bytes),
                size_bytes: output.bytes.len() as u64,
            });
        }
        outputs.sort_by(|a, b| a.slot.cmp(&b.slot));
        if outputs != manifest.outputs
            || manifest.outcome == ex::LocalOutcome::Completed
                && d.tiny
                    .outputs
                    .iter()
                    .any(|x| x.required_on_success && !seen.contains(x.slot.as_str()))
        {
            return Err(invalid("complete remote Tiny output closure differs"));
        }
        // Collection preserves already-consumed work even after pause or grant
        // revocation. Validate its frozen preparation; model/science adoption
        // separately rechecks current permissions and source-model state.
        let (_, prepared) = core::preparation(&reader, &compute.preparation_id)?;
        let context: WorkerContext =
            serde_json::from_slice(&exact(&self.private_artifacts, &prepared.context)?)
                .map_err(storage)?;
        if context.tiny_instrument != d.tiny
            || context.request.sha256 != d.transport.request_sha256
            || context.tiny_instrument_sha256 != d.tiny_instrument_sha256
        {
            return Err(invalid(
                "collected remote Tiny context differs from original preparation",
            ));
        }
        verify_numerical_report(
            &manifest,
            &completion.numerical_report,
            &completion.outputs,
            &context,
        )?;
        let (_, e) = ex::execution(&reader, &d.execution_id)?;
        let consumed = read_receipt(&self.connection, &d.consumption_command_id)?
            .ok_or_else(|| invalid("original Tiny consumed receipt missing"))?;
        let checker = sagrada_lab::sha256(core::CHECKER_ID.as_bytes());
        let manifest_ref = retain(&self.private_artifacts, &completion.manifest_bytes)?;
        let numerical_report = retain(&self.private_artifacts, &completion.numerical_report)?;
        for output in &completion.outputs {
            self.artifacts.put(&output.bytes).map_err(storage)?;
        }
        let receipt_bytes = encoded(
            &json!({"schema_version":manifest.identity.schema_version,"profile":if manifest.identity.schema_version==2 {"rust_remote_tiny_collection_receipt_v2"}else{"rust_remote_tiny_collection_receipt_v1"},"authority_generation":self.info()?.generation,
            "execution_id":d.execution_id,"attempt_id":d.attempt_id,"worker_id":d.worker_id,"specification_sha256":e.specification_sha256,"instrument_sha256":e.instrument_sha256,
            "request_sha256":e.request_sha256,"consumption_command_id":d.consumption_command_id,"consumption_sequence":consumed.sequence,"outcome":manifest.outcome,
            "outputs":outputs,"checker_sha256":checker,"cost_profile":core::COST_PROFILE,"manifest":manifest_ref,"compute_nonce":compute.compute_nonce}),
        )?;
        let receipt = self.artifacts.put(&receipt_bytes).map_err(storage)?;
        let binding = ex::LocalCollectionBinding {
            execution_id: e.execution_id,
            attempt_id: p.attempt_id,
            worker_id: d.worker_id,
            specification_sha256: e.specification_sha256,
            instrument_sha256: e.instrument_sha256,
            request_sha256: e.request_sha256,
            consumption_command_id: d.consumption_command_id,
            consumption_sequence: consumed.sequence,
            receipt_sha256: receipt.sha256,
            outcome: manifest.outcome,
            outputs,
            checker_sha256: checker,
            cost_profile: core::COST_PROFILE.into(),
        };
        let collection = core::CollectionData {
            collection_id: p.collection_id,
            binding,
            preparation_id: compute.preparation_id,
            worker_instance_id: compute.identity.worker_instance_id,
            compute_nonce: compute.compute_nonce,
            qualification_profile: compute.qualification_profile.clone(),
            manifest: manifest_ref,
            numerical_report,
        };
        self.execute_bound(
            command,
            None,
            None,
            Some(&ex::Evidence::RemoteTiny {
                evidence: core::Evidence::Collect { collection },
            }),
        )
    }
    pub fn stage_remote_tiny_output(
        &mut self,
        command: &Envelope,
        channel: WorkerChannelObservation,
        bytes: Vec<u8>,
    ) -> Result<Receipt, LabError> {
        let core::Command::Stage(p) = core::request(command)? else {
            return Err(invalid("remote Tiny output stage command required"));
        };
        if p.artifact_sha256 != sagrada_lab::sha256(&bytes) || p.size_bytes != bytes.len() as u64 {
            return Err(invalid(
                "owned remote Tiny output differs from request identity",
            ));
        }
        if let Some(r) = retained(self, command)? {
            return Ok(r);
        }
        let reader = SqlReader(&self.connection);
        let (_, d) = core::dispatch(&reader, &p.attempt_id)?;
        channel.check(&d, &self.info()?.generation)?;
        let (_, compute) = core::compute(&reader, &p.attempt_id)?;
        if channel.identity != compute.identity
            || p.compute_nonce != compute.compute_nonce
            || p.preparation_id != compute.preparation_id
        {
            return Err(invalid(
                "remote Tiny output channel does not own consumed compute",
            ));
        }
        let slot = d
            .tiny
            .outputs
            .iter()
            .find(|x| x.slot == p.slot)
            .ok_or_else(|| invalid("remote Tiny output slot outside admitted contract"))?;
        if p.size_bytes > slot.maximum_bytes {
            return Err(invalid("remote Tiny output exceeds pinned slot bound"));
        }
        if core::output_stage(&reader, &p.attempt_id, &p.slot)?.is_some() {
            return Err(conflict(
                "remote Tiny slot already staged; reconcile its original command",
            ));
        }
        let mut total = p.size_bytes;
        for slot in &d.tiny.outputs {
            if let Some((_, x)) = core::output_stage(&reader, &p.attempt_id, &slot.slot)? {
                total = total
                    .checked_add(x.output.size_bytes)
                    .ok_or_else(|| invalid("remote Tiny stage aggregate overflow"))?;
            }
        }
        if total > ex::MAX_OBJECT_BYTES {
            return Err(invalid("remote Tiny staged output aggregate bound"));
        }
        self.artifacts.put(&bytes).map_err(storage)?;
        let original = retain(&self.private_artifacts, &encoded(&channel.original())?)?;
        let stage = core::OutputStageData {
            identity: channel.identity,
            preparation_id: p.preparation_id,
            compute_nonce: p.compute_nonce,
            output: ex::OutputBinding {
                slot: p.slot,
                artifact_sha256: p.artifact_sha256,
                size_bytes: p.size_bytes,
            },
            channel_original: original,
            qualification_profile: channel.qualification_profile.clone(),
        };
        self.execute_bound(
            command,
            None,
            None,
            Some(&ex::Evidence::RemoteTiny {
                evidence: core::Evidence::Stage { stage },
            }),
        )
    }
    pub fn remote_tiny_output_status(
        &self,
        identity: &core::WorkerIdentity,
        preparation_id: &str,
        compute_nonce: &str,
        slot: &str,
    ) -> Result<Option<core::OutputStageData>, LabError> {
        let reader = SqlReader(&self.connection);
        let (_, compute) = core::compute(&reader, &identity.attempt_id)?;
        if identity != &compute.identity
            || preparation_id != compute.preparation_id
            || compute_nonce != compute.compute_nonce
            || identity.authority_generation != self.info()?.generation
        {
            return Err(invalid("remote Tiny output query identity differs"));
        }
        let (_, d) = core::dispatch(&reader, &identity.attempt_id)?;
        if !d.tiny.outputs.iter().any(|x| x.slot == slot) {
            return Err(invalid("remote Tiny output query slot not declared"));
        }
        let Some((_, stage)) = core::output_stage(&reader, &identity.attempt_id, slot)? else {
            return Ok(None);
        };
        if stage.identity != *identity
            || stage.preparation_id != preparation_id
            || stage.compute_nonce != compute_nonce
        {
            return Err(invalid("remote Tiny retained output owner differs"));
        }
        exact(
            &self.artifacts,
            &remote::ObjectRef {
                sha256: stage.output.artifact_sha256.clone(),
                size_bytes: stage.output.size_bytes,
            },
        )?;
        Ok(Some(stage))
    }
    pub fn remote_tiny_staged_outputs(
        &self,
        identity: &core::WorkerIdentity,
        preparation_id: &str,
        compute_nonce: &str,
        expected: &[ex::OutputBinding],
    ) -> Result<Vec<OwnedRemoteOutput>, LabError> {
        if expected.len() > lab_core::tiny::MAX_OUTPUTS {
            return Err(invalid("remote Tiny requested staged output count"));
        }
        let mut seen = BTreeSet::new();
        let mut total = 0u64;
        let mut outputs = Vec::new();
        for item in expected {
            if !seen.insert(&item.slot) {
                return Err(invalid("remote Tiny staged output repeated"));
            }
            total = total
                .checked_add(item.size_bytes)
                .ok_or_else(|| invalid("remote Tiny staged read aggregate overflow"))?;
            if total > ex::MAX_OBJECT_BYTES {
                return Err(invalid("remote Tiny staged read aggregate bound"));
            }
            let stored = self
                .remote_tiny_output_status(identity, preparation_id, compute_nonce, &item.slot)?
                .ok_or_else(|| invalid("remote Tiny output is not durably staged"))?;
            if stored.output != *item {
                return Err(invalid(
                    "remote Tiny staged output differs from completion manifest",
                ));
            }
            outputs.push(OwnedRemoteOutput {
                slot: item.slot.clone(),
                bytes: exact(
                    &self.artifacts,
                    &remote::ObjectRef {
                        sha256: item.artifact_sha256.clone(),
                        size_bytes: item.size_bytes,
                    },
                )?,
            });
        }
        Ok(outputs)
    }
    pub fn remote_tiny_completion_status(
        &self,
        identity: &core::WorkerIdentity,
        manifest_sha256: &str,
    ) -> Result<Option<core::CollectionData>, LabError> {
        lab_core::validate_digest(manifest_sha256)?;
        let reader = SqlReader(&self.connection);
        let (_, compute) = core::compute(&reader, &identity.attempt_id)?;
        if identity != &compute.identity || identity.authority_generation != self.info()?.generation
        {
            return Err(invalid("remote Tiny completion query identity differs"));
        }
        let (_, attempt) = ex::attempt(&reader, &identity.attempt_id)?;
        let Some(id) = attempt.collection_id else {
            return Ok(None);
        };
        let entity = reader
            .entity(&format!("remote_tiny_collection:{id}"))?
            .ok_or_else(|| invalid("remote Tiny completed attempt lacks its typed collection"))?;
        let collection: core::CollectionData =
            serde_json::from_value(entity.data).map_err(storage)?;
        if collection.manifest.sha256 != manifest_sha256 {
            return Err(conflict("remote Tiny completion query manifest differs"));
        }
        verify_collection_originals(
            &reader,
            &self.artifacts,
            &self.private_artifacts,
            &self.connection,
            &self.info()?.generation,
            &collection,
        )?;
        Ok(Some(collection))
    }
    /// Read-only current completion lookup. It cannot synthesize a compute
    /// response or repair missing custody after an uncertain POST.
    pub fn remote_tiny_completion_status_current(
        &self,
        identity: &core::WorkerIdentity,
        preparation_id: &str,
        compute_nonce: &str,
    ) -> Result<Option<core::CollectionData>, LabError> {
        let reader = SqlReader(&self.connection);
        let (_, compute) = core::compute(&reader, &identity.attempt_id)?;
        if identity != &compute.identity
            || preparation_id != compute.preparation_id
            || compute_nonce != compute.compute_nonce
            || identity.authority_generation != self.info()?.generation
        {
            return Err(invalid("remote Tiny current completion identity differs"));
        }
        let (_, attempt) = ex::attempt(&reader, &identity.attempt_id)?;
        let Some(id) = attempt.collection_id else {
            return Ok(None);
        };
        let row = reader
            .entity(&format!("remote_tiny_collection:{id}"))?
            .ok_or_else(|| invalid("remote Tiny current completion lacks typed custody"))?;
        let c: core::CollectionData = serde_json::from_value(row.data).map_err(storage)?;
        self.remote_tiny_completion_status(identity, &c.manifest.sha256)
    }
    /// A verifier may compare this digest with a scoped presented capability.
    /// The original secret stays in private dispatch custody and never appears
    /// in the context supplied to investigators or numerical input readers.
    pub fn remote_tiny_capability_sha256(&self, attempt_id: &str) -> Result<String, LabError> {
        let (_, d) = core::dispatch(&SqlReader(&self.connection), attempt_id)?;
        let launch: WorkerLaunch = serde_json::from_value(lab_core::decode_record_json(&exact(
            &self.private_artifacts,
            &d.transport.invocation,
        )?)?)
        .map_err(storage)?;
        lab_core::validate_digest(&launch.capability)?;
        let version = if d.transport.schema_version == 2 {
            2
        } else {
            1
        };
        if launch.schema_version != version
            || launch.profile
                != if version == 2 {
                    "rust_remote_tiny_launch_v2"
                } else {
                    "rust_remote_tiny_launch_v1"
                }
            || launch.authority_generation != self.info()?.generation
            || launch.execution_id != d.execution_id
            || launch.attempt_id != d.attempt_id
            || launch.worker_id != d.worker_id
            || launch.tiny_instrument_sha256 != d.tiny_instrument_sha256
            || launch.request_sha256 != d.transport.request_sha256
            || launch.adapter_release_sha256 != d.tiny.adapter_release_sha256
            || launch.worker_release_sha256 != d.transport.target.worker_release_sha256
            || launch.image_manifest_sha256 != d.transport.target.image_manifest_sha256
        {
            return Err(invalid("remote Tiny credential source identity differs"));
        }
        Ok(sagrada_lab::sha256(launch.capability.as_bytes()))
    }
}

fn stored_context(
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
    d: &core::DispatchData,
) -> Result<WorkerContext, LabError> {
    let (_, e) = ex::execution(reader, &d.execution_id)?;
    let request = artifacts.read(&e.request_sha256).map_err(storage)?;
    let inputs = ex::Inputs::Objects {
        specification_sha256: e.specification_sha256,
        instrument_sha256: e.instrument_sha256.clone(),
        request_sha256: e.request_sha256.clone(),
        grant_bindings: e.grant_bindings,
        resource_class: e.resource_class,
        source_model: e.source_model.clone(),
    };
    let tiny = crate::execution::verify_tiny_inputs(&inputs, artifacts, Some(&request), &BTreeMap::new())?
        .ok_or_else(|| invalid("remote Tiny historical numerical/source input proof missing"))?;
    if tiny.instrument != d.tiny {
        return Err(invalid("remote Tiny historical numerical contract differs"));
    }
    let consumed = read_receipt(connection, &d.consumption_command_id)?
        .ok_or_else(|| invalid("remote Tiny historical original consumption unavailable"))?;
    Ok(WorkerContext {
        schema_version: 1,
        profile: "rust_remote_tiny_context_v1".into(),
        request: remote::ObjectRef {
            sha256: e.request_sha256,
            size_bytes: request.len() as u64,
        },
        tiny_instrument_sha256: e.instrument_sha256,
        tiny_instrument: tiny.instrument,
        source_model: e.source_model,
        execution_binding: json!({"schema_version":1,"authority_generation":generation,"execution_id":d.execution_id,"attempt_id":d.attempt_id,
            "worker_id":d.worker_id,"consumption_command_id":d.consumption_command_id,"consumption_sequence":consumed.sequence}),
    })
}
fn verify_channel_original(
    reference: &remote::ObjectRef,
    identity: &core::WorkerIdentity,
    d: &core::DispatchData,
    private: &ArtifactStore,
    reader: &impl StateReader,
    qualification: &str,
) -> Result<(), LabError> {
    let mut value = json!({"schema_version":1,"profile":qualification,"identity":identity,"target":d.transport.target,"tiny_release_sha256":d.tiny.adapter_release_sha256});
    if identity.schema_version == 2 {
        let (_, e) = lab_core::sandbox::enrollment(reader, &d.transport.target)?;
        let launch: WorkerLaunch = parse_launch(&exact(private, &d.transport.invocation)?)?;
        value["capability_sha256"] = json!(sagrada_lab::sha256(launch.capability.as_bytes()));
        value["ingress_binding_sha256"] = if qualification == core::SANDBOX_QUALIFICATION {
            json!(e.document.ingress_binding_sha256)
        } else {
            Value::Null
        };
    }
    let expected = encoded(&value)?;
    if exact(private, reference)? != expected {
        return Err(invalid("fixed worker channel original differs"));
    }
    Ok(())
}
fn verify_collection_originals(
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
    c: &core::CollectionData,
) -> Result<(), LabError> {
    let (_, d) = core::dispatch(reader, &c.binding.attempt_id)?;
    let (_, compute) = core::compute(reader, &c.binding.attempt_id)?;
    let (_, prepared) = core::preparation(reader, &c.preparation_id)?;
    verify_channel_original(
        &prepared.channel_original,
        &prepared.identity,
        &d,
        private,
        reader,
        &prepared.qualification_profile,
    )?;
    verify_channel_original(
        &compute.channel_original,
        &compute.identity,
        &d,
        private,
        reader,
        &compute.qualification_profile,
    )?;
    let manifest: ResultManifest =
        serde_json::from_value(lab_core::decode_record_json(&exact(private, &c.manifest)?)?)
            .map_err(storage)?;
    if manifest.schema_version != compute.identity.schema_version
        || manifest.profile
            != if compute.identity.schema_version == 2 {
                "rust_remote_tiny_result_v2"
            } else {
                "rust_remote_tiny_result_v1"
            }
        || manifest.identity != compute.identity
        || manifest.preparation_id != compute.preparation_id
        || manifest.start_nonce != compute.start_nonce
        || manifest.compute_nonce != compute.compute_nonce
        || manifest.request_sha256 != d.transport.request_sha256
        || manifest.tiny_instrument_sha256 != d.tiny_instrument_sha256
        || manifest.adapter_release_sha256 != d.tiny.adapter_release_sha256
        || manifest.numerical_report != c.numerical_report
        || manifest.outcome != c.binding.outcome
        || manifest.outputs != c.binding.outputs
    {
        return Err(invalid("remote Tiny original completion manifest differs"));
    }
    let context: WorkerContext = serde_json::from_value(lab_core::decode_record_json(&exact(
        private,
        &prepared.context,
    )?)?)
    .map_err(storage)?;
    let expected_context = stored_context(reader, artifacts, connection, generation, &d)?;
    if context != expected_context {
        return Err(invalid(
            "remote Tiny retained context differs from immutable original numerical inputs",
        ));
    }
    let mut outputs = Vec::new();
    let mut total = 0u64;
    let allowed: BTreeMap<_, _> = d
        .tiny
        .outputs
        .iter()
        .map(|x| (x.slot.as_str(), x))
        .collect();
    let mut seen = BTreeSet::new();
    for o in &c.binding.outputs {
        let slot = allowed
            .get(o.slot.as_str())
            .ok_or_else(|| invalid("remote Tiny collected undeclared output"))?;
        let bytes = exact(
            artifacts,
            &remote::ObjectRef {
                sha256: o.artifact_sha256.clone(),
                size_bytes: o.size_bytes,
            },
        )?;
        total = total
            .checked_add(o.size_bytes)
            .ok_or_else(|| invalid("remote Tiny collected size overflow"))?;
        if !seen.insert(o.slot.as_str())
            || o.size_bytes > slot.maximum_bytes
            || total > ex::MAX_OBJECT_BYTES
        {
            return Err(invalid(
                "remote Tiny collected output exceeds original bound",
            ));
        }
        outputs.push(OwnedRemoteOutput {
            slot: o.slot.clone(),
            bytes,
        });
    }
    if manifest.outcome == ex::LocalOutcome::Completed
        && d.tiny
            .outputs
            .iter()
            .any(|x| x.required_on_success && !seen.contains(x.slot.as_str()))
    {
        return Err(invalid("remote Tiny collected success is incomplete"));
    }
    verify_numerical_report(
        &manifest,
        &exact(private, &c.numerical_report)?,
        &outputs,
        &context,
    )?;
    let consumed = read_receipt(connection, &d.consumption_command_id)?
        .ok_or_else(|| invalid("remote Tiny consumed original missing"))?;
    let (_, execution) = ex::execution(reader, &d.execution_id)?;
    let expected_receipt = json!({"schema_version":compute.identity.schema_version,"profile":if compute.identity.schema_version==2 {"rust_remote_tiny_collection_receipt_v2"}else{"rust_remote_tiny_collection_receipt_v1"},"authority_generation":generation,"execution_id":d.execution_id,
        "attempt_id":d.attempt_id,"worker_id":d.worker_id,"specification_sha256":execution.specification_sha256,"instrument_sha256":execution.instrument_sha256,"request_sha256":execution.request_sha256,
        "consumption_command_id":d.consumption_command_id,"consumption_sequence":consumed.sequence,"outcome":manifest.outcome,"outputs":manifest.outputs,
        "checker_sha256":sagrada_lab::sha256(core::CHECKER_ID.as_bytes()),"cost_profile":core::COST_PROFILE,"manifest":c.manifest,"compute_nonce":compute.compute_nonce});
    if lab_core::decode_record_json(&artifacts.read(&c.binding.receipt_sha256).map_err(storage)?)?
        != expected_receipt
    {
        return Err(invalid(
            "remote Tiny collection receipt differs from full originals",
        ));
    }
    Ok(())
}
pub(crate) fn verify_accepted_collection(
    store: &Store,
    entity: &lab_core::Entity,
) -> Result<(), LabError> {
    if entity.kind != "remote_tiny_collection" {
        return Ok(());
    }
    let c: core::CollectionData = serde_json::from_value(entity.data.clone()).map_err(storage)?;
    verify_collection_originals(
        &SqlReader(&store.connection),
        &store.artifacts,
        &store.private_artifacts,
        &store.connection,
        &store.info()?.generation,
        &c,
    )
}
pub(crate) fn replay(
    command: &Envelope,
    writes: &[lab_core::Entity],
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
) -> Result<lab_core::Transition, LabError> {
    let find = |kind: &str, id: &str| -> Result<Value, LabError> {
        writes
            .iter()
            .find(|e| e.key == format!("{kind}:{id}"))
            .map(|e| e.data.clone())
            .ok_or_else(|| invalid("remote Tiny historical typed write missing"))
    };
    let evidence = match core::request(command)? {
        core::Command::Observe(p) => {
            let o: remote::ObservationData =
                serde_json::from_value(find("remote_tiny_observation", &p.observation_id)?)
                    .map_err(storage)?;
            let (_, d) = core::dispatch(reader, &p.attempt_id)?;
            verify_tiny_observation(&o, &d, private, connection, generation)?;
            core::Evidence::Observe { observation: o }
        }
        core::Command::Ack(p) => {
            let a: core::AckData =
                serde_json::from_value(find("remote_tiny_ack", &p.attempt_id)?).map_err(storage)?;
            let (_, d) = core::dispatch(reader, &p.attempt_id)?;
            if d.transport.schema_version == 2 {
                let (identity, raw_ack, original) = crate::sandbox::ack_source(
                    reader,
                    private,
                    generation,
                    &d,
                    &a.qualification_profile,
                )?;
                if a.sandbox.as_ref() != Some(&identity)
                    || !a.call_id.is_empty()
                    || !a.input_id.is_empty()
                    || a.raw_ack != raw_ack
                    || exact(private, &a.source_original)? != original
                {
                    return Err(invalid("Sandbox historical ACK joins differ"));
                }
                return lab_core::execution::decide(
                    command,
                    reader,
                    &ex::Evidence::RemoteTiny {
                        evidence: core::Evidence::Ack { ack: a },
                    },
                );
            }
            let (_, o) = core::observation(reader, &p.observation_id)?;
            verify_tiny_observation(&o, &d, private, connection, generation)?;
            let candidate =
                crate::modal_sidecar::accepted_ack_candidate(&o.binding, &d.transport, private)?;
            let original = encoded(
                &json!({"schema_version":1,"profile":core::FIXTURE_QUALIFICATION,"observation_receipt":o.receipt,"raw_ack":candidate.raw_ack,
                "sender_config_sha256":d.transport.target.sender_config_sha256,"call_id":candidate.call_id,"input_id":candidate.input_id}),
            )?;
            if a.call_id != candidate.call_id
                || a.input_id != candidate.input_id
                || a.raw_ack != candidate.raw_ack
                || exact(private, &a.source_original)? != original
            {
                return Err(invalid("remote Tiny historical fixed ACK source differs"));
            }
            core::Evidence::Ack { ack: a }
        }
        core::Command::Prepare(p) => {
            let x: core::PreparedData =
                serde_json::from_value(find("remote_tiny_preparation", &p.preparation_id)?)
                    .map_err(storage)?;
            let (_, d) = core::dispatch(reader, &p.identity.attempt_id)?;
            verify_channel_original(
                &x.channel_original,
                &x.identity,
                &d,
                private,
                reader,
                &x.qualification_profile,
            )?;
            if exact(private, &x.context)?
                != encoded(&stored_context(
                    reader, artifacts, connection, generation, &d,
                )?)?
            {
                return Err(invalid("remote Tiny historical prepared context differs"));
            }
            let launch: WorkerLaunch = serde_json::from_value(lab_core::decode_record_json(
                &exact(private, &d.transport.invocation)?,
            )?)
            .map_err(storage)?;
            if launch.request_nonce != x.identity.request_nonce
                || launch.authority_generation != generation
            {
                return Err(invalid("remote Tiny historical worker launch differs"));
            }
            core::Evidence::Prepare { prepared: x }
        }
        core::Command::Compute(p) => {
            let x: core::ComputeData =
                serde_json::from_value(find("remote_tiny_compute", &p.attempt_id)?)
                    .map_err(storage)?;
            let (_, d) = core::dispatch(reader, &p.attempt_id)?;
            verify_channel_original(
                &x.channel_original,
                &x.identity,
                &d,
                private,
                reader,
                &x.qualification_profile,
            )?;
            core::Evidence::Compute { compute: x }
        }
        core::Command::Collect(p) => {
            let c: core::CollectionData =
                serde_json::from_value(find("remote_tiny_collection", &p.collection_id)?)
                    .map_err(storage)?;
            verify_collection_originals(reader, artifacts, private, connection, generation, &c)?;
            core::Evidence::Collect { collection: c }
        }
        core::Command::Stage(p) => {
            let key = core::output_key(&p.attempt_id, &p.slot)?;
            let value = writes
                .iter()
                .find(|x| x.key == key)
                .ok_or_else(|| invalid("remote Tiny staged historical write missing"))?;
            let stage: core::OutputStageData =
                serde_json::from_value(value.data.clone()).map_err(storage)?;
            let (_, d) = core::dispatch(reader, &p.attempt_id)?;
            verify_channel_original(
                &stage.channel_original,
                &stage.identity,
                &d,
                private,
                reader,
                &stage.qualification_profile,
            )?;
            exact(
                artifacts,
                &remote::ObjectRef {
                    sha256: stage.output.artifact_sha256.clone(),
                    size_bytes: stage.output.size_bytes,
                },
            )?;
            core::Evidence::Stage { stage }
        }
    };
    ex::decide(command, reader, &ex::Evidence::RemoteTiny { evidence })
}
