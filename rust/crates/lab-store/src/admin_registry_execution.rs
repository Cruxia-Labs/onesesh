//! Typed administrative admission over the original Store/ledger. No sender,
//! root launch, password, callback or production eligibility issuer lives here.
use crate::{activation::{self, CurrentAccessObservation}, admin_registry_source::{self, AdministrativeRuntime},
    registry_policy::{self, QualifiedRegistryPolicy}, request_hash, storage, SqlReader, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{admin_registry as ar, execution as ex, reserved_paid as paid,
    activation as ac, Entity, Envelope, LabError, StateReader, Transition};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::PathBuf, sync::Arc, time::{Duration, Instant}};
#[path="registry_channel.rs"]
mod registry_channel;
#[cfg(target_os="linux")]
#[path="registry_read_channel.rs"]
mod registry_read_channel;
#[path="registry_oci_channel.rs"]
mod registry_oci_channel;
#[path="registry_oci_wire.rs"]
pub(crate) mod registry_oci_wire;
#[path="admin_registry_oci_readback.rs"]
pub mod oci_readback;

#[cfg(target_os="linux")]
enum StartLease {
    Docker(registry_channel::StartLease),
    Oci(Arc<registry_policy::QualifiedOciPublication>),
}
#[cfg(target_os="linux")]
impl StartLease {
    fn check(&self) -> Result<(),LabError> {
        match self { Self::Docker(l) => l.check(), Self::Oci(q) => q.check_current() }
    }
}
#[cfg(target_os="linux")]
enum Sender { Docker(registry_channel::Prepared), Oci(registry_oci_channel::Prepared) }
#[cfg(target_os="linux")]
impl Sender {
    fn release(self, consumed: &crate::Receipt, archives: &ArchiveStore, command: &VerifiedRegistryCommand)
        -> Result<Reference,LabError> {
        match self { Self::Docker(c)=>c.release(consumed,archives,command), Self::Oci(c)=>c.release(consumed,archives,command) }
    }
}

const PROFILE: &str = "owned_administrative_registry_origin_v1";
const LOSS: &str = "administrative_registry_owner_result_unavailable_v1";
const MAX: usize = 1024 * 1024;
fn refused() -> LabError { LabError::Invalid("typed administrative registry admission refused".into()) }
fn need(v: bool) -> Result<(), LabError> { if v { Ok(()) } else { Err(refused()) } }
fn record<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> { registry_policy::record(v) }
type Reference = lab_core::remote::ObjectRef;
fn retain(a: &ArchiveStore, raw: &[u8]) -> Result<Reference, LabError> {
    need(!raw.is_empty() && raw.len() <= MAX)?; let stored = a.put(raw).map_err(storage)?;
    Ok(Reference { sha256:stored.sha256,size_bytes:stored.bytes })
}
fn original(a: &ArchiveStore, r: &Reference) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&r.sha256)?; need(r.size_bytes > 0 && r.size_bytes <= MAX as u64)?;
    let raw = a.read(&r.sha256).map_err(storage)?;
    need(raw.len() as u64 == r.size_bytes && registry_policy::hash(&raw) == r.sha256)?; Ok(raw)
}
fn object<T: Serialize + for<'a> Deserialize<'a>>(raw: &[u8]) -> Result<T, LabError> {
    need(!raw.is_empty() && raw.len() <= MAX)?;
    let out = serde_json::from_value(lab_core::decode_record_json(raw)?).map_err(storage)?;
    need(record(&out)? == raw)?; Ok(out)
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Active { pointer: Entity, data: ac::ActivationData }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checker { client: Reference, response: Reference }
/// Persisted comparison data. It is NOT a constructor for a consumed permit.
/// The future typed sender must append it only in the fresh consumption txn.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartOriginBinding {
    pub(crate) operation_id: String, pub(crate) selection_sha256: String,
    pub(crate) preparation: Reference, pub(crate) preparation_sha256: String,
    pub(crate) execution_id: String, pub(crate) attempt_id: String, pub(crate) worker_id: String,
    pub(crate) request_sha256: String, pub(crate) enrollment_id: String,
    pub(crate) owner_session_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    schema_version: u32, profile: String, producer_profile: String, generation: String,
    command: Envelope, source: Reference, pause_intent_epoch: Option<u64>,
    active: Option<Active>, checker: Option<Checker>, policy: Option<Reference>,
    evidence: ex::Evidence, start: Option<StartOriginBinding>,
    physical_fixture: bool,
}
enum Source {
    Loaded(Arc<AdministrativeRuntime>),
    #[cfg(test)] Fixture { original: Reference, session_sha256: String },
}
impl Source {
    fn session(&self)->&str{match self{
        Self::Loaded(r)=>r.session_sha256(),
        #[cfg(test)]Self::Fixture{session_sha256,..}=>session_sha256,
    }}
    fn producer(&self) -> &'static str { match self {
        Self::Loaded(_) => ar::SOURCE,
        #[cfg(test)] Self::Fixture { .. } => ar::SOURCE,
    }}
    fn check(&self) -> Result<(), LabError> { match self {
        Self::Loaded(r) => r.check_held(),
        #[cfg(test)] Self::Fixture { .. } => Ok(()),
    }}
    fn retain(&self, a: &ArchiveStore) -> Result<Reference, LabError> { match self {
        Self::Loaded(r) => retain(a,&r.retained_original()?),
        #[cfg(test)] Self::Fixture { original,.. } => Ok(original.clone()),
    }}
}
pub enum RegistryAdmission {
    Retained(crate::Receipt), Pending(RegistrySnapshot),
    AlreadyObserved { observation:ar::Observation, receipt:crate::Receipt },
}
pub enum RegistryObservationCommit {
    Receipt(crate::Receipt), AlreadyObserved { observation:ar::Observation, receipt:crate::Receipt },
}
/// Called once by the actual AdministrativeRuntime open, never by capture.
pub(crate) fn fresh_session_nonce()->Result<String,LabError>{
    #[cfg(not(target_os="linux"))]{return Err(refused());}
    #[cfg(target_os="linux")]{
    let mut bytes=[0u8;32];let mut offset=0;
    while offset<bytes.len(){
        let n=unsafe{libc::getrandom(bytes[offset..].as_mut_ptr().cast(),bytes.len()-offset,0)};
        if n<0 {if std::io::Error::last_os_error().kind()==std::io::ErrorKind::Interrupted{continue;}return Err(refused());}
        need(n>0)?;offset+=n as usize;
    }
    Ok(bytes.iter().map(|v|format!("{v:02x}")).collect())
    }
}
pub struct RegistrySnapshot {
    command: Envelope, generation: String, source: Source,
    artifacts: ArtifactStore, archives: ArchiveStore, inputs: ex::Inputs,
    active: Option<Active>, pause_intent_epoch: Option<u64>, archive_root: PathBuf,
    report: Option<RegistryReport>,
}
/// The only commit input. Evidence/origins never deserialize into this type.
pub struct VerifiedRegistryCommand {
    pub(crate) command: Envelope, generation: String, source: Source,
    archive_root: PathBuf, origin: Reference, deadline: Instant,
    pause_intent_epoch: Option<u64>, current_access: Option<CurrentAccessObservation>,
    active: Option<Active>,
    evidence: ex::Evidence,
    policy_lease:Option<registry_policy::RegistryPolicyLease>,
    #[cfg(target_os="linux")]
    start_lease:Option<StartLease>,
}
/// Only this typed capture/verification module constructs the checker request.
pub(crate) struct RegistrySourceRequest { command: Envelope, generation: String }
impl RegistrySourceRequest {
    pub(crate) fn command(&self)->&Envelope{&self.command}
    pub(crate) fn generation(&self)->&str{&self.generation}
}
fn core_context(producer: &str, generation: &str) -> Result<ar::AdministrativeCoreContext, LabError> {
    need(producer == ar::SOURCE)?; ar::AdministrativeCoreContext::production(generation.into())
}
fn needs_upload(c: &Envelope) -> bool { matches!(c.command_type.as_str(),
    "reserved_paid.enroll" | "admin_registry.scope_admit" | "execution.submit" | "attempt.claim" | "attempt.consume_start") }
impl Store {
    pub fn capture_registry_policy(&self) -> Result<registry_policy::RegistryPolicyContext, LabError> {
        let runtime = self.administrative_runtime.as_ref().ok_or_else(refused)?.clone(); runtime.check_store(self)?;
        Ok(registry_policy::RegistryPolicyContext { generation:self.info()?.generation,
            archives:self.private_archives.clone(),runtime })
    }
    pub fn administrative_registry_admission(&self, command: &Envelope) -> Result<RegistryAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        let runtime = self.administrative_runtime.as_ref().ok_or_else(refused)?.clone(); runtime.check_store(self)?;
        if let Some(r) = self.receipt(&command.command_id)? {
            need(r.request_hash == request_hash(command)?)?; return Ok(RegistryAdmission::Retained(r));
        }
        // No generic consumption or caller observation can enter this slice.
        need(!matches!(command.command_type.as_str(),"attempt.consume_start"|"admin_registry.observe"|"admin_registry.read_admit"|"admin_registry.retire_partial"|"admin_registry.reconcile_publication"))?;
        let info = self.info()?; let reader = SqlReader(&self.connection);
        let context = ar::AdministrativeCoreContext::production(info.generation.clone())?;
        let inputs = ex::capture_administrative(command,&reader,&context)?;
        let active = if needs_upload(command) {
            let (pointer,data) = ac::require_active(&reader)?.ok_or_else(refused)?;
            need(runtime.operational_verifier().document_sha256() == data.activation_id)?; Some(Active { pointer,data })
        } else { None };
        let epoch = self.operating_mode.pause_intent_epoch(); need(!needs_upload(command) || epoch.is_some())?;
        Ok(RegistryAdmission::Pending(RegistrySnapshot { command:command.clone(),generation:info.generation,
            source:Source::Loaded(runtime),artifacts:self.artifacts.clone(),archives:self.private_archives.clone(),
            inputs,active,pause_intent_epoch:epoch,archive_root:self.private_archives.root().into(),report:None }))
    }
    pub fn execute_administrative_registry(&mut self, command: VerifiedRegistryCommand) -> Result<crate::Receipt, LabError> {
        need(command.command.command_type!="admin_registry.observe")?;
        command.check_store(self)?; self.commit_administrative_registry(&command)
    }
}
fn owned_objects(inputs: &ex::Inputs, artifacts: &ArtifactStore, policy: &QualifiedRegistryPolicy)
    -> Result<(ex::Evidence, ac::EffectBinding), LabError> {
    let ex::Inputs::Objects { specification_sha256, instrument_sha256, request_sha256,
        grant_bindings,resource_class,source_model } = inputs else { return Err(refused()); };
    need(grant_bindings.is_empty() && source_model.is_none() && *resource_class == ex::ResourceClass::Cpu)?;
    let spec = artifacts.read(specification_sha256).map_err(storage)?;
    let raw_i = artifacts.read(instrument_sha256).map_err(storage)?;
    let request = artifacts.read(request_sha256).map_err(storage)?;
    let i: ar::Instrument = object(&raw_i)?; ar::validate_request(&i,&request)?;
    need(i.purpose.enrollment_id == paid::digest(&policy.document)? && i.purpose.declaration == policy.declaration
        && i.purpose.sender_config_sha256 == policy.document.sender_config_sha256
        && i.purpose.cost_policy_sha256 == policy.document.cost_policy_sha256
        && ar::specification_sha256(&i.purpose)? == *specification_sha256
        && registry_policy::hash(&spec) == *specification_sha256
        && record(&ar::specification(&i.purpose)?)? == spec)?;
    let mut objects = Vec::new();
    for id in BTreeSet::from([specification_sha256,instrument_sha256,request_sha256]) {
        let raw = artifacts.read(id).map_err(storage)?; objects.push(ex::ObjectBinding {artifact_sha256:id.clone(),size_bytes:raw.len() as u64});
    }
    Ok((ex::Evidence::Objects {objects},ac::EffectBinding { specification_sha256:specification_sha256.clone(),
        instrument_sha256:instrument_sha256.clone(),request_sha256:request_sha256.clone(),resource_class:*resource_class,
        reservation_nano_usd:policy.document.maximum_reservation_nano_usd,
        effect:ac::Effect::AdminRegistry {instrument:i,request_bytes:request.len() as u64} }))
}
impl RegistrySnapshot {
    /// All source/checker/artifact/archive work runs without a Store borrow.
    pub fn verify(self, policy: &QualifiedRegistryPolicy) -> Result<VerifiedRegistryCommand, LabError> {
        self.verify_upload(policy,false)
    }
    fn verify_upload(self, policy:&QualifiedRegistryPolicy,allow_start:bool)->Result<VerifiedRegistryCommand,LabError>{
        need(needs_upload(&self.command) && (self.command.command_type != "attempt.consume_start" || allow_start)
            && policy.document.generation == self.generation && Instant::now() < policy.deadline)?;
        let lease=policy.capture_live_lease()?;
        self.source.check()?; let source = self.source.retain(&self.archives)?;
        need(source.sha256 == policy.owner_source_sha256)?;
        let policy_raw = original(&self.archives,&policy.origin)?; registry_policy::verify_original(&policy_raw,&policy.document)?;
        let evidence = match self.command.command_type.as_str() {
            "reserved_paid.enroll" => {
                need(self.command.payload == serde_json::json!({"enrollment_sha256":paid::digest(&policy.document)?}))?;
                let raw = self.artifacts.read(&paid::digest(&policy.document)?).map_err(storage)?;
                need(raw == record(&policy.document)?)?;
                ex::Evidence::ReservedPaid { evidence:paid::Evidence::Enroll { data:paid::EnrollmentData {
                    enrollment_id:paid::digest(&policy.document)?,document:policy.document.clone(),
                    producer_profile:self.source.producer().into(),origin:policy.origin.clone(),legacy_finality_established:false } } }
            }
            "admin_registry.scope_admit" => {
                let ex::Inputs::AdminRegistry {scope_sha256:Some(id)} = &self.inputs else { return Err(refused()); };
                let raw = self.artifacts.read(id).map_err(storage)?; let scope: ar::AdministrativeScopeDocument = object(&raw)?;
                let entry = &scope.entry; let inputs = ex::Inputs::Objects {specification_sha256:entry.specification_sha256.clone(),
                    instrument_sha256:entry.instrument_sha256.clone(),request_sha256:entry.request_sha256.clone(),
                    grant_bindings:vec![],resource_class:entry.resource_class,source_model:None};
                let (_,effect) = owned_objects(&inputs,&self.artifacts,policy)?;
                need(scope.owner_id == policy.declaration.owner_id && scope.implementation_directive == policy.declaration.implementation_directive
                    && scope.enrollment_id == paid::digest(&policy.document)? && scope.budget_id == policy.document.budget_id)?;
                let directive = self.artifacts.read(&scope.implementation_directive.sha256).map_err(storage)?;
                need(directive.len() as u64 == scope.implementation_directive.size_bytes)?;
                ex::Evidence::AdminRegistry { evidence:ar::Evidence::Scope {scope_sha256:id.clone(),document:scope.clone(),
                    owner:ar::OwnerData {owner_id:scope.owner_id,generation:self.generation.clone(),
                        implementation_directive:scope.implementation_directive,producer_profile:self.source.producer().into(),origin:policy.origin.clone()},effect} }
            }
            "execution.submit" | "attempt.claim" | "attempt.consume_start" => owned_objects(&self.inputs,&self.artifacts,policy)?.0,
            _ => return Err(refused()),
        };
        let active = self.active.as_ref().ok_or_else(refused)?;
        need(active.data.activation_id == policy.document.activation_id && active.pointer.version == policy.document.activation_current_version
            && active.data.fence.source_fence_fingerprint_sha256 == policy.source_fence_sha256)?;
        let (access,checker) = match &self.source {
            Source::Loaded(runtime) => {
                let request=RegistrySourceRequest {command:self.command.clone(),generation:self.generation.clone()};
                let access = runtime.operational_verifier().observe_administrative_registry(&request,&active.data)?;
                let (client,response) = runtime.operational_verifier().administrative_control_originals(&access)?;
                (Some(access),Some(Checker {client:retain(&self.archives,&client)?,response:retain(&self.archives,&response)?}))
            }
            #[cfg(test)] Source::Fixture { .. } => (None,None),
        };
        let deadline = access.as_ref().map_or(policy.deadline,|v| policy.deadline.min(v.expires_at()));
        lease.check()?;
        let mut verified=self.finish(evidence,source,Some(policy.origin.clone()),checker,access,deadline)?;
        lease.check()?;
        verified.policy_lease=Some(lease);
        Ok(verified)
    }
    pub fn verify_revocation(self) -> Result<VerifiedRegistryCommand, LabError> {
        need(self.command.command_type == "reserved_paid.revoke")?; self.source.check()?;
        let source = self.source.retain(&self.archives)?;
        self.finish(ex::Evidence::StateOnly,source,None,None,None,Instant::now()+Duration::from_secs(30))
    }
    fn finish(self, evidence: ex::Evidence, source: Reference, policy: Option<Reference>, checker: Option<Checker>,
        access: Option<CurrentAccessObservation>, deadline: Instant) -> Result<VerifiedRegistryCommand, LabError> {
        self.source.check()?;
        let active = self.active.clone();
        let physical_fixture = match &self.source { Source::Loaded(_) => false, #[cfg(test)] Source::Fixture {..} => true };
        let checked_evidence=evidence.clone();
        let body = Origin {schema_version:1,profile:PROFILE.into(),producer_profile:self.source.producer().into(),
            generation:self.generation.clone(),command:self.command.clone(),source,pause_intent_epoch:self.pause_intent_epoch,
            active:self.active,checker,policy,evidence,start:None,physical_fixture};
        let origin = retain(&self.archives,&record(&body)?)?;
        Ok(VerifiedRegistryCommand {command:self.command,generation:self.generation,source:self.source,
            archive_root:self.archive_root,origin,deadline,pause_intent_epoch:self.pause_intent_epoch,current_access:access,active,
            evidence:checked_evidence,policy_lease:None,
            #[cfg(target_os="linux")] start_lease:None})
    }
}
impl VerifiedRegistryCommand {
    // This private typed guard is borrowed only from the fresh owning permit.
    // It neither captures new authority nor reads Store/SQL after consumption.
    #[cfg(target_os="linux")]
    fn check_before_release(&self)->Result<(),LabError>{
        need(self.command.command_type=="attempt.consume_start")?;
        self.source.check()?;
        self.policy_lease.as_ref().ok_or_else(refused)?.check()?;
        match &self.start_lease{
            Some(lease)=>lease.check()?,
            None=>{#[cfg(test)]{need(matches!(&self.source,Source::Fixture{..}))?;}
                #[cfg(not(test))]{return Err(refused());}}
        }
        need(Instant::now()<self.deadline)
    }
    pub(crate) fn execution_evidence(&self)->&ex::Evidence{&self.evidence}
    pub(crate) fn check_store(&self, store: &Store) -> Result<(), LabError> {
        need(self.archive_root == store.private_archives.root() && self.generation == store.info()?.generation)?;
        match &self.source {
            Source::Loaded(runtime) => { need(store.administrative_runtime.as_ref().is_some_and(|r| Arc::ptr_eq(r,runtime)))?; runtime.check_store(store) }
            #[cfg(test)] Source::Fixture { .. } => Ok(()),
        }
    }
    pub(crate) fn check_transaction(&self, command: &Envelope, generation: &str, reader: &impl StateReader,
        connection: &rusqlite::Connection, epoch: Option<u64>) -> Result<(), LabError> {
        need(command == &self.command && generation == self.generation && Instant::now() < self.deadline)?;
        if needs_upload(command) {
            need(self.pause_intent_epoch.is_some() && self.pause_intent_epoch == epoch)?;
            self.policy_lease.as_ref().ok_or_else(refused)?.check()?;
        }
        #[cfg(target_os="linux")]
        if command.command_type=="attempt.consume_start"{
            match &self.start_lease{
                Some(lease)=>lease.check()?,
                None=>{#[cfg(test)]{need(matches!(&self.source,Source::Fixture{..}))?;}
                    #[cfg(not(test))]{return Err(refused());}}
            }
        }
        self.source.check()?;
        match &self.source { Source::Loaded(runtime)=>runtime.check_connection(connection)?,
            #[cfg(test)]Source::Fixture{..}=>{} }
        if let Some(access) = &self.current_access { access.matches(command,generation)?; }
        if needs_upload(command) {
            let expected = self.active.as_ref().ok_or_else(refused)?;
            let (pointer,data) = ac::require_active(reader)?.ok_or_else(refused)?; need(pointer == expected.pointer && data == expected.data)?;
        }
        Ok(())
    }
    pub(crate) fn origin_sha256(&self) -> &str { &self.origin.sha256 }
    pub(crate) fn transition(&self, command: &Envelope, generation: &str, reader: &impl StateReader,
        artifacts: &ArtifactStore, archives: &ArchiveStore) -> Result<Transition, LabError> {
        replay_registry(command,reader,artifacts,archives,generation,&self.origin.sha256)
    }
}
fn source_identity(body: &Origin, archives: &ArchiveStore) -> Result<String, LabError> {
    let source = original(archives,&body.source)?;
    need(body.producer_profile == ar::SOURCE)?;
    if !body.physical_fixture {
        Ok(admin_registry_source::verify_retained_original(&source,&body.generation)?.executable_sha256)
    } else {
        #[cfg(test)] { Ok(registry_policy::hash(&source)) }
        #[cfg(not(test))] { Err(refused()) }
    }
}
fn verify_origin(body: &Origin, archives: &ArchiveStore) -> Result<(), LabError> {
    need(body.schema_version == 1 && body.profile == PROFILE)?; lab_core::validate_envelope(&body.command)?;
    let executable = source_identity(body,archives)?;
    if needs_upload(&body.command) {
        need(body.pause_intent_epoch.is_some())?;
        let active = body.active.as_ref().ok_or_else(refused)?;
        match &body.checker {
            Some(checker) => {
                let client = original(archives,&checker.client)?; let raw = original(archives,&checker.response)?;
                let response = crate::retired_source_checker::verify_retained_response(&client,&raw,&request_hash(&body.command)?)?;
                need(response.activation_sha256 == active.data.activation_id && response.target_generation == body.generation
                    && response.target_release_sha256 == active.data.document.target_release_sha256
                    && response.daemon_executable_sha256 == executable && response.boot_id == active.data.fence.boot_id
                    && response.source_fence_fingerprint_sha256 == active.data.fence.source_fence_fingerprint_sha256
                    && response.retirement_plan_sha256 == active.data.fence.retirement_plan_sha256)?;
            }
            None => {
                #[cfg(test)] { need(body.physical_fixture)?; }
                #[cfg(not(test))] { return Err(refused()); }
            }
        }
    } else { need(body.active.is_none() && body.checker.is_none() && body.start.is_none())?; }
    Ok(())
}
fn verify_evidence(command: &Envelope, evidence: &ex::Evidence, artifacts: &ArtifactStore,
    archives: &ArchiveStore, policy: Option<&Reference>, reader:&impl StateReader, source_sha256:&str) -> Result<(), LabError> {
    match evidence {
        ex::Evidence::ReservedPaid {evidence:paid::Evidence::Enroll {data}} => {
            need(command.command_type == "reserved_paid.enroll" && policy == Some(&data.origin))?;
            need(data.producer_profile==ar::SOURCE)?;
            registry_policy::verify_for_owner(&original(archives,&data.origin)?,&data.document,source_sha256)?;
            need(data.enrollment_id == paid::digest(&data.document)? && artifacts.read(&data.enrollment_id).map_err(storage)? == record(&data.document)?)?;
        }
        ex::Evidence::AdminRegistry {evidence:ar::Evidence::Scope {scope_sha256,document,owner,effect}} => {
            need(command.command_type == "admin_registry.scope_admit" && artifacts.read(scope_sha256).map_err(storage)? == record(document)?
                && policy == Some(&owner.origin))?;
            for id in [&effect.specification_sha256,&effect.instrument_sha256,&effect.request_sha256] { artifacts.read(id).map_err(storage)?; }
            let d = &document.implementation_directive; need(artifacts.read(&d.sha256).map_err(storage)?.len() as u64 == d.size_bytes)?;
            let (_,enrollment)=paid::enrollment(reader,&document.enrollment_id)?;
            need(enrollment.producer_profile==ar::SOURCE)?;
            registry_policy::verify_for_owner(&original(archives,policy.ok_or_else(refused)?)?,&enrollment.document,source_sha256)?;
        }
        ex::Evidence::Objects {objects} => {
            need(matches!(command.command_type.as_str(),"execution.submit"|"attempt.claim"|"attempt.consume_start"))?;
            for o in objects { need(artifacts.read(&o.artifact_sha256).map_err(storage)?.len() as u64 == o.size_bytes)?; }
            let enrollment=if command.command_type=="execution.submit"{
                let id=command.payload.get("scope_id").and_then(serde_json::Value::as_str).ok_or_else(refused)?;
                ar::scope(reader,id)?.ok_or_else(refused)?.1.document.enrollment_id
            }else{
                let id=command.payload.get("attempt_id").and_then(serde_json::Value::as_str).ok_or_else(refused)?;
                let(_,a)=ex::attempt(reader,id)?;let(_,e)=ex::execution(reader,&a.execution_id)?;
                e.admin_registry.ok_or_else(refused)?.enrollment_id
            };
            let(_,enrollment)=paid::enrollment(reader,&enrollment)?;need(enrollment.producer_profile==ar::SOURCE)?;
            registry_policy::verify_for_owner(&original(archives,policy.ok_or_else(refused)?)?,&enrollment.document,source_sha256)?;
        }
        ex::Evidence::StateOnly => need(command.command_type == "reserved_paid.revoke")?,
        ex::Evidence::AdminRegistry {evidence:ar::Evidence::RetirePartial {original_observation_id,receipt}} =>
            oci_readback::verify_retirement(command,original_observation_id,receipt,archives,artifacts,reader)?,
        ex::Evidence::AdminRegistry {evidence:ar::Evidence::ReconcilePublication {original_observation_id,receipt,readback_manifest}} =>
            oci_readback::verify_reconciliation(command,original_observation_id,receipt,readback_manifest,archives,artifacts,reader)?,
        ex::Evidence::AdminRegistry {evidence:ar::Evidence::Observe {observation,readback_manifest}} => {
            need(command.command_type == "admin_registry.observe")?;
            if observation.outcome==ar::Outcome::Published {
                return oci_readback::verify_retained(observation,readback_manifest.as_deref(),archives,artifacts,reader);
            }
            verify_loss_observation(observation,archives,artifacts,reader)?;
        }
        _ => return Err(refused()),
    }
    Ok(())
}
fn mark(reader: &impl StateReader, r: &Reference) -> Result<Option<Entity>, LabError> {
    let key = format!("private_archive:{}",r.sha256);
    let data = serde_json::json!({"sha256":r.sha256,"bytes":r.size_bytes,"classification":"legacy_private_archive_v1"});
    match reader.entity(&key)? { Some(e) => {need(e.data == data)?;Ok(None)},None => Ok(Some(Entity{key,kind:"private_archive".into(),version:1,data})) }
}
pub(crate) fn replay_registry(command: &Envelope, reader: &impl StateReader, artifacts: &ArtifactStore,
    archives: &ArchiveStore, generation: &str, origin_sha256: &str) -> Result<Transition, LabError> {
    lab_core::validate_digest(origin_sha256)?; let raw = archives.read(origin_sha256).map_err(storage)?;
    need(registry_policy::hash(&raw) == origin_sha256)?; let body: Origin = object(&raw)?;
    need(body.command == *command && body.generation == generation)?; verify_origin(&body,archives)?;
    verify_evidence(command,&body.evidence,artifacts,archives,body.policy.as_ref(),reader,&body.source.sha256)?;
    if body.command.command_type=="attempt.consume_start"&&!body.physical_fixture{
        verify_native_start_original(&body,reader,artifacts,archives)?;
    }
    let context = core_context(&body.producer_profile,generation)?;
    let mut result = ex::decide_administrative(command,reader,&body.evidence,&context)?;
    for r in [&body.source,&Reference{sha256:origin_sha256.into(),size_bytes:raw.len() as u64}] {
        if let Some(e) = mark(reader,r)? { result.writes.push(e); }
    }
    Ok(result)
}

pub enum RegistryReconciliation {
    AlreadyObserved(ar::Observation),
    ConsumedWithoutOriginal(RegistryLossSnapshot),
}
/// Authenticated canonical loss context only; never a worker result/permit.
pub struct RegistryLossSnapshot {
    generation: String, source: Source, archives: ArchiveStore, artifacts: ArtifactStore,
    archive_root: PathBuf, execution: ex::ExecutionData, attempt: ex::AttemptData,
    consumed: crate::Receipt, consumed_origin: Reference, start: StartOriginBinding,
}
/// Immutable, privately constructed Unknown report. Future authenticated channel
/// constructors must preserve this private boundary, not accept caller JSON.
pub struct RegistryReport {
    observation: ar::Observation, consumed_origin: Reference, consumed: crate::Receipt,
    generation: String,
    archive_root: PathBuf,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct LossManifest{
    schema_version:u32,profile:String,generation:String,consumed_receipt:crate::Receipt,consumed_origin:Reference,
    execution_id:String,attempt_id:String,worker_id:String,request_sha256:String,enrollment_id:String,
    owner_result:String,outcome:String,external_acceptance:String,effect_absence:String,
}
fn loss_identity(generation:&str,receipt:&crate::Receipt,origin:&Reference)->Result<String,LabError>{
    Ok(registry_policy::hash(&record(&serde_json::json!({"profile":LOSS,"generation":generation,
        "consumption_command_id":receipt.command_id,"consumption_request_hash":receipt.request_hash,
        "consumption_head":receipt.head,"origin_sha256":origin.sha256}))?))
}
fn verify_loss_observation(o:&ar::Observation,archives:&ArchiveStore,artifacts:&ArtifactStore,reader:&impl StateReader)->Result<(),LabError>{
    need(o.outcome==ar::Outcome::Unknown && o.read_id.is_none())?;
    let raw=original(archives,&o.receipt)?;
    if lab_core::decode_record_json(&raw)?.get("profile").and_then(serde_json::Value::as_str)==Some(NATIVE_RESULT){
        return verify_native_observation(o,&raw,archives,artifacts,reader);
    }
    let manifest:LossManifest=serde_json::from_value(lab_core::decode_artifact_record_json_v1(&raw)?).map_err(storage)?;
    need(lab_core::canonical_artifact_record_bytes_v1(&serde_json::to_value(&manifest).map_err(storage)?)?==raw
        && manifest.schema_version==1 && manifest.profile==LOSS && manifest.owner_result=="unavailable"
        && manifest.outcome=="unknown" && manifest.external_acceptance=="unobserved" && manifest.effect_absence=="unproved"
        && manifest.execution_id==o.execution_id && manifest.attempt_id==o.attempt_id && manifest.worker_id==o.worker_id
        && manifest.request_sha256==o.request_sha256 && manifest.enrollment_id==o.enrollment_id
        && manifest.consumed_receipt.command_id==o.consumption_command_id
        && o.observation_id==format!("registry-loss-{}",&loss_identity(&manifest.generation,&manifest.consumed_receipt,&manifest.consumed_origin)?[..32]))?;
    let consumed:Origin=object(&original(archives,&manifest.consumed_origin)?)?;verify_origin(&consumed,archives)?;
    need(consumed.generation==manifest.generation && consumed.command.command_type=="attempt.consume_start"
        && consumed.command.command_id==o.consumption_command_id && request_hash(&consumed.command)?==manifest.consumed_receipt.request_hash)?;
    verify_evidence(&consumed.command,&consumed.evidence,artifacts,archives,consumed.policy.as_ref(),reader,&consumed.source.sha256)?;
    let(_,attempt)=ex::attempt(reader,&o.attempt_id)?;let(_,execution)=ex::execution(reader,&attempt.execution_id)?;
    check_start_binding(consumed.start.as_ref().ok_or_else(refused)?,&execution,&attempt)?;
    Ok(())
}
impl Store {
    pub fn capture_registry_reconciliation(&self, attempt_id: &str) -> Result<RegistryReconciliation, LabError> {
        let runtime = self.administrative_runtime.as_ref().ok_or_else(refused)?.clone(); runtime.check_store(self)?;
        self.capture_registry_reconciliation_bound(attempt_id,Source::Loaded(runtime))
    }
    fn capture_registry_reconciliation_bound(&self,attempt_id:&str,source:Source)->Result<RegistryReconciliation,LabError>{
        lab_core::validate_id(attempt_id)?;source.check()?;
        let reader = SqlReader(&self.connection);
        if let Some(e) = reader.entity(&ar::original_observation_key(attempt_id)?)? {
            let observation: ar::Observation = serde_json::from_value(e.data).map_err(storage)?;
            need(observation.attempt_id == attempt_id && observation.read_id.is_none())?;
            need(ar::observation(&reader,&observation.observation_id)? == observation)?;
            return Ok(RegistryReconciliation::AlreadyObserved(observation));
        }
        let (_,attempt) = ex::attempt(&reader,attempt_id)?; let (_,execution) = ex::execution(&reader,&attempt.execution_id)?;
        ar::validate_execution(&execution)?;
        need(attempt.status == ex::AttemptStatus::StartConsumed && execution.current_attempt_id == attempt_id)?;
        let command_id = attempt.consumption_command_id.as_ref().ok_or_else(refused)?;
        let consumed = self.receipt(command_id)?.ok_or_else(refused)?;
        let raw: String = self.connection.query_row("SELECT event_json FROM events WHERE command_id=?1",[command_id],|row|row.get(0)).map_err(storage)?;
        need(crate::event_hash(raw.as_bytes()) == consumed.head)?;
        let event = lab_core::decode_record_json(raw.as_bytes())?;
        need(event.get("sequence").and_then(serde_json::Value::as_u64) == Some(consumed.sequence)
            && event.get("request_hash").and_then(serde_json::Value::as_str) == Some(consumed.request_hash.as_str()))?;
        let hash = event.get("administrative_registry_origin_sha256").and_then(serde_json::Value::as_str).ok_or_else(refused)?;
        lab_core::validate_digest(hash)?;
        let bytes = self.private_archives.read(hash).map_err(storage)?;
        need(registry_policy::hash(&bytes) == hash)?;
        let origin: Origin = object(&bytes)?;
        verify_origin(&origin,&self.private_archives)?;
        verify_evidence(&origin.command,&origin.evidence,&self.artifacts,&self.private_archives,
            origin.policy.as_ref(),&reader,&origin.source.sha256)?;
        need(origin.command.command_type == "attempt.consume_start" && origin.command.command_id == *command_id
            && request_hash(&origin.command)? == consumed.request_hash && origin.generation == self.info()?.generation
            && event.get("command") == Some(&serde_json::to_value(&origin.command).map_err(storage)?))?;
        let start = origin.start.ok_or_else(refused)?;
        check_start_binding(&start,&execution,&attempt)?;
        // Missing indexed output is not itself loss. Only a new qualified open
        // with another actual session can use this slice's loss constructor.
        need(start.owner_session_sha256 != source.session())?;
        // Preparation original must be retained. Its future source/peer codec is
        // authenticated by the fresh-only consumption origin, never a new send.
        need(registry_policy::hash(&original(&self.private_archives,&start.preparation)?) == start.preparation_sha256)?;
        Ok(RegistryReconciliation::ConsumedWithoutOriginal(RegistryLossSnapshot {generation:origin.generation,
            source,archives:self.private_archives.clone(),artifacts:self.artifacts.clone(),
            archive_root:self.private_archives.root().into(),execution,attempt,consumed,
            consumed_origin:Reference {sha256:hash.into(),size_bytes:bytes.len() as u64},start}))
    }
    /// Capture only; report bytes/original hashing run on the detached snapshot.
    pub fn registry_report_admission(&self, command: &Envelope, report: &RegistryReport) -> Result<RegistryAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        let runtime=self.administrative_runtime.as_ref().ok_or_else(refused)?.clone();runtime.check_store(self)?;
        need(command.command_type=="admin_registry.observe" && report.generation==self.info()?.generation
            && command.payload==serde_json::json!({"attempt_id":report.observation.attempt_id,"observation_id":report.observation.observation_id}))?;
        need(report.archive_root == self.private_archives.root()
            && self.receipt(&report.consumed.command_id)?.as_ref()==Some(&report.consumed))?;
        if let Some(r)=self.receipt(&command.command_id)?{
            need(r.request_hash==request_hash(command)?
                && ar::observation(&SqlReader(&self.connection),&report.observation.observation_id)?==report.observation)?;
            return Ok(RegistryAdmission::Retained(r));
        }
        if let Some((observation,receipt))=self.registry_original_receipt(&report.observation.attempt_id)?{
            return Ok(RegistryAdmission::AlreadyObserved {observation,receipt});
        }
        // No public raw-report route. This variant is populated only from this
        // opaque owned report, not from a deserialized ex::Evidence.
        let snapshot=RegistrySnapshot {command:command.clone(),generation:report.generation.clone(),source:Source::Loaded(runtime),
            artifacts:self.artifacts.clone(),archives:self.private_archives.clone(),inputs:ex::Inputs::StateOnly,
            active:None,pause_intent_epoch:self.operating_mode.pause_intent_epoch(),archive_root:self.private_archives.root().into(),report:None};
        Ok(RegistryAdmission::Pending(snapshot.with_report(report)?))
    }
    fn registry_original_receipt(&self,attempt_id:&str)->Result<Option<(ar::Observation,crate::Receipt)>,LabError>{
        let key=ar::original_observation_key(attempt_id)?;
        let Some(index)=self.entity(&key)?else{return Ok(None)};
        let observation:ar::Observation=serde_json::from_value(index.data).map_err(storage)?;
        need(observation.attempt_id==attempt_id && observation.read_id.is_none()
            && ar::observation(&SqlReader(&self.connection),&observation.observation_id)?==observation)?;
        let command_id:String=self.connection.query_row("SELECT events.command_id FROM entities JOIN events ON events.sequence=entities.updated_sequence WHERE entities.key=?1",[key],|r|r.get(0)).map_err(storage)?;
        let receipt=self.receipt(&command_id)?.ok_or_else(refused)?;Ok(Some((observation,receipt)))
    }
    pub fn execute_registry_observation(&mut self,verified:VerifiedRegistryCommand)->Result<RegistryObservationCommit,LabError>{
        need(verified.command.command_type=="admin_registry.observe")?;verified.check_store(self)?;
        let ex::Evidence::AdminRegistry{evidence:ar::Evidence::Observe{observation,..}}=&verified.evidence else{return Err(refused())};
        if let Some(r)=self.receipt(&verified.command.command_id)?{
            need(r.request_hash==request_hash(&verified.command)?
                && ar::observation(&SqlReader(&self.connection),&observation.observation_id)?==*observation)?;
            return Ok(RegistryObservationCommit::Receipt(r));
        }
        if let Some((observation,receipt))=self.registry_original_receipt(&observation.attempt_id)?{
            return Ok(RegistryObservationCommit::AlreadyObserved{observation,receipt});
        }
        // The core rechecks the point index again inside BEGIN IMMEDIATE. No
        // late first-final can be overwritten or become a second bare result.
        self.commit_administrative_registry(&verified).map(RegistryObservationCommit::Receipt)
    }
}
fn check_start_binding(s:&StartOriginBinding,e:&ex::ExecutionData,a:&ex::AttemptData)->Result<(),LabError>{
    for h in [&s.operation_id,&s.selection_sha256,&s.preparation_sha256,&s.request_sha256,&s.enrollment_id,&s.owner_session_sha256]{lab_core::validate_digest(h)?;}
    need(s.execution_id==e.execution_id && s.attempt_id==a.attempt_id && a.worker_id.as_deref()==Some(s.worker_id.as_str())
        && s.request_sha256==e.request_sha256 && e.admin_registry.as_ref().is_some_and(|b|b.enrollment_id==s.enrollment_id))
}
impl RegistryLossSnapshot {
    pub fn verify_owner_result_unavailable(self)->Result<RegistryReport,LabError>{
        self.source.check()?;
        let binding=self.execution.admin_registry.as_ref().ok_or_else(refused)?;
        let identity=loss_identity(&self.generation,&self.consumed,&self.consumed_origin)?;
        let manifest=LossManifest{schema_version:1,profile:LOSS.into(),generation:self.generation.clone(),consumed_receipt:self.consumed.clone(),
            consumed_origin:self.consumed_origin.clone(),execution_id:self.execution.execution_id.clone(),attempt_id:self.attempt.attempt_id.clone(),
            worker_id:self.start.worker_id.clone(),request_sha256:self.execution.request_sha256.clone(),enrollment_id:binding.enrollment_id.clone(),
            owner_result:"unavailable".into(),outcome:"unknown".into(),external_acceptance:"unobserved".into(),effect_absence:"unproved".into()};
        let raw=lab_core::canonical_artifact_record_bytes_v1(&serde_json::to_value(manifest).map_err(storage)?)?;
        // The bound is captured from the original instrument artifact rather
        // than a new policy/token. Collection does not refresh upload authority.
        let i:ar::Instrument=object(&self.artifacts.read(&self.execution.instrument_sha256).map_err(storage)?)?;
        need(raw.len() as u64<=i.maximum_response_bytes && raw.len()<=4*1024*1024)?;
        let stored=self.archives.put(&raw).map_err(storage)?;
        let observation=ar::Observation {observation_id:format!("registry-loss-{}",&identity[..32]),execution_id:self.execution.execution_id,
            attempt_id:self.attempt.attempt_id,worker_id:self.start.worker_id,consumption_command_id:self.consumed.command_id.clone(),
            request_sha256:self.execution.request_sha256,enrollment_id:binding.enrollment_id.clone(),receipt:Reference {sha256:stored.sha256,size_bytes:stored.bytes},
            outcome:ar::Outcome::Unknown,read_id:None};
        self.source.check()?;
        Ok(RegistryReport {observation,consumed_origin:self.consumed_origin,consumed:self.consumed,generation:self.generation,
            archive_root:self.archive_root})
    }
}
impl RegistrySnapshot {
    fn with_report(mut self, report:&RegistryReport)->Result<Self,LabError>{
        need(self.report.is_none())?;
        self.report=Some(RegistryReport {observation:report.observation.clone(),consumed_origin:report.consumed_origin.clone(),
            consumed:report.consumed.clone(),generation:report.generation.clone(),archive_root:report.archive_root.clone()});
        Ok(self)
    }
    pub fn verify_report(mut self)->Result<VerifiedRegistryCommand,LabError>{
        let report=self.report.take().ok_or_else(refused)?;
        #[cfg(target_os="linux")]
        if report.observation.outcome==ar::Outcome::Published { return oci_readback::finish(self,report); }
        need(report.generation==self.generation && report.archive_root==self.archive_root
            && report.observation.outcome==ar::Outcome::Unknown && report.observation.read_id.is_none())?;
        let raw=original(&self.archives,&report.observation.receipt)?;
        let value=lab_core::decode_artifact_record_json_v1(&raw)?;
        need(matches!(value.get("profile").and_then(serde_json::Value::as_str),Some(LOSS)|Some("administrative_registry_native_result_observation_v1"))
            && value.get("outcome").and_then(serde_json::Value::as_str)==Some("unknown")
            && value.get("consumed_receipt")==Some(&serde_json::to_value(&report.consumed).map_err(storage)?)
            && value.get("consumed_origin")==Some(&serde_json::to_value(&report.consumed_origin).map_err(storage)?))?;
        let consumed:Origin=object(&original(&self.archives,&report.consumed_origin)?)?;verify_origin(&consumed,&self.archives)?;
        need(consumed.command.command_type=="attempt.consume_start" && consumed.command.command_id==report.consumed.command_id
            && request_hash(&consumed.command)?==report.consumed.request_hash && consumed.generation==self.generation
            && consumed.start.as_ref().is_some_and(|s|s.execution_id==report.observation.execution_id
                && s.attempt_id==report.observation.attempt_id && s.worker_id==report.observation.worker_id
                && s.request_sha256==report.observation.request_sha256 && s.enrollment_id==report.observation.enrollment_id))?;
        self.source.check()?;let source=self.source.retain(&self.archives)?;
        self.finish(ex::Evidence::AdminRegistry {evidence:ar::Evidence::Observe {observation:report.observation,readback_manifest:None}},
            source,None,None,None,Instant::now()+Duration::from_secs(30))
    }
}
impl RegistryReport { pub fn observation_id(&self)->&str{&self.observation.observation_id} }

impl Store {
    /// Prepare the exact compare-and-set versions needed for collection from
    /// the opaque result. No operator retypes an outcome or a provider receipt.
    pub fn registry_observation_command(&self, report: &RegistryReport) -> Result<Envelope, LabError> {
        let o=&report.observation;
        let reader=SqlReader(&self.connection);
        let (_,e)=ex::execution(&reader,&o.execution_id)?;
        let mut versions=std::collections::BTreeMap::new();
        let keys=[format!("attempt:{}",o.attempt_id),format!("execution:{}",o.execution_id),
            format!("budget:{}",e.budget_id),"resource_capacity:cpu".to_owned(),format!("worker:{}",o.worker_id),
            format!("admin_registry_observation:{}",o.observation_id),ar::original_observation_key(&o.attempt_id)?,
            ar::slot_key()?];
        for key in keys {
            let version=reader.entity(&key)?.map_or(0,|e|e.version);
            versions.insert(key,version);
        }
        let c=Envelope{schema_version:2,command_id:format!("observe-{}",o.observation_id),
            expected_head:None,preconditions:versions,command_type:"admin_registry.observe".into(),
            payload:serde_json::json!({"attempt_id":o.attempt_id,"observation_id":o.observation_id})};
        lab_core::validate_envelope(&c)?;
        Ok(c)
    }
}

const NATIVE_RESULT:&str="administrative_registry_native_result_observation_v1";
/// Capture only. Retained admission has no stream, preparation or permit.
#[cfg(target_os="linux")]
pub enum RegistryStartAdmission{Retained(crate::Receipt),Pending(RegistryStartSnapshot)}
#[cfg(target_os="linux")]
pub struct RegistryStartSnapshot{snapshot:RegistrySnapshot,execution:ex::ExecutionData,attempt:ex::AttemptData}
#[cfg(target_os="linux")]
pub struct VerifiedRegistryStart{verified:VerifiedRegistryCommand,channel:Sender,
    archives:ArchiveStore,start:StartOriginBinding}
#[cfg(target_os="linux")]
pub enum RegistryStartCommit{Retained(crate::Receipt),Fresh{receipt:crate::Receipt,permit:RegistrySendPermit}}
/// Non-serde, non-Clone and single-use. Only the fresh commit branch constructs
/// this object. Dropping it never resends; a committed obligation stays held.
#[cfg(target_os="linux")]
pub struct RegistrySendPermit{verified:VerifiedRegistryCommand,channel:Sender,
    archives:ArchiveStore,consumed:crate::Receipt,start:StartOriginBinding}
fn native_target(i:&ar::Instrument)->crate::registry_protocol::Target{
    let t=&i.purpose.declaration.target;crate::registry_protocol::Target{source_image_id:t.local_image_id.clone(),
        manifest_digest:t.manifest_digest.clone(),config_digest:t.config_digest.clone(),
        destination:format!("{}.dkr.ecr.{}.amazonaws.com/{}:{}",t.account_id,t.region,t.repository,t.destination_tag),platform:t.platform.clone()}
}
fn native_context(generation:&str,s:&StartOriginBinding,i:&ar::Instrument)->Result<crate::registry_protocol::Context,LabError>{
    let b=&i.purpose;Ok(crate::registry_protocol::Context{generation:generation.into(),session_sha256:s.owner_session_sha256.clone(),
        execution_id:s.execution_id.clone(),attempt_id:s.attempt_id.clone(),worker_id:s.worker_id.clone(),
        specification_id:ar::specification_sha256(b)?,request_sha256:s.request_sha256.clone(),
        declaration_sha256:paid::digest(&b.declaration)?,instrument_sha256:registry_policy::hash(&record(i)?),
        enrollment_id:s.enrollment_id.clone(),cost_policy_sha256:b.cost_policy_sha256.clone(),owner_id:b.declaration.owner_id.clone(),
        directive_sha256:b.declaration.implementation_directive.sha256.clone()})
}
#[cfg(target_os="linux")]
impl Store{
    pub fn registry_start_admission(&self,c:&Envelope)->Result<RegistryStartAdmission,LabError>{
        lab_core::validate_envelope(c)?;need(c.command_type=="attempt.consume_start")?;
        let runtime=self.administrative_runtime.as_ref().ok_or_else(refused)?.clone();runtime.check_store(self)?;
        if let Some(r)=self.receipt(&c.command_id)?{need(r.request_hash==request_hash(c)?)?;return Ok(RegistryStartAdmission::Retained(r));}
        let info=self.info()?;let reader=SqlReader(&self.connection);let context=ar::AdministrativeCoreContext::production(info.generation.clone())?;
        need(ar::classify(c,&reader,None)?==Some(ar::AdministrativeFamily::ConsumeStart))?;
        let inputs=ex::capture_administrative(c,&reader,&context)?;
        let id=c.payload.get("attempt_id").and_then(serde_json::Value::as_str).ok_or_else(refused)?;
        let(_,attempt)=ex::attempt(&reader,id)?;let(_,execution)=ex::execution(&reader,&attempt.execution_id)?;
        ar::validate_execution(&execution)?;need(attempt.status==ex::AttemptStatus::Dispatching
            &&execution.current_attempt_id==attempt.attempt_id&&attempt.worker_id.as_deref()==c.payload.get("worker_id").and_then(serde_json::Value::as_str))?;
        let(pointer,data)=ac::require_active(&reader)?.ok_or_else(refused)?;
        need(runtime.operational_verifier().document_sha256()==data.activation_id)?;
        let epoch=self.operating_mode.pause_intent_epoch();need(epoch.is_some())?;
        Ok(RegistryStartAdmission::Pending(RegistryStartSnapshot{snapshot:RegistrySnapshot{command:c.clone(),generation:info.generation,
            source:Source::Loaded(runtime),artifacts:self.artifacts.clone(),archives:self.private_archives.clone(),inputs,
            active:Some(Active{pointer,data}),pause_intent_epoch:epoch,archive_root:self.private_archives.root().into(),report:None},execution,attempt}))
    }
    pub fn consume_registry_start(&mut self,start:VerifiedRegistryStart)->Result<RegistryStartCommit,LabError>{
        let VerifiedRegistryStart{verified,channel,archives,start}=start;
        need(verified.command.command_type=="attempt.consume_start")?;verified.check_store(self)?;
        // Exact receipt lookup precedes fresh lease/source/checker checks. A
        // duplicate discards its prepared stream and returns no send ability.
        if let Some(r)=self.receipt(&verified.command.command_id)?{need(r.request_hash==request_hash(&verified.command)?)?;
            return Ok(RegistryStartCommit::Retained(r));}
        let(receipt,fresh)=self.commit_administrative_registry_fresh(&verified)?;
        if !fresh{return Ok(RegistryStartCommit::Retained(receipt));}
        Ok(RegistryStartCommit::Fresh{receipt:receipt.clone(),permit:RegistrySendPermit{verified,channel,archives,consumed:receipt,start}})
    }
}
#[cfg(target_os="linux")]
impl RegistryStartSnapshot{
    /// Consumes the snapshot and performs the sole connection/preparation
    /// outside the Store mutex. No external transfer is invoked by prepare.
    pub fn prepare(self,policy:&QualifiedRegistryPolicy)->Result<VerifiedRegistryStart,LabError>{
        let Self{snapshot,execution,attempt}=self;let archives=snapshot.archives.clone();
        let instrument:ar::Instrument=object(&snapshot.artifacts.read(&execution.instrument_sha256).map_err(storage)?)?;
        need(instrument.schema_version == 1)?;
        let session=snapshot.source.session().to_owned();let source=snapshot.source.retain(&archives)?;
        let owner_executable=admin_registry_source::verify_retained_original(&original(&archives,&source)?,&snapshot.generation)?.executable_sha256;
        let mut verified=snapshot.verify_upload(policy,true)?;
        let mut start=StartOriginBinding{operation_id:String::new(),selection_sha256:String::new(),
            preparation:Reference{sha256:"00".repeat(32),size_bytes:0},preparation_sha256:String::new(),
            execution_id:execution.execution_id.clone(),attempt_id:attempt.attempt_id.clone(),
            worker_id:attempt.worker_id.clone().ok_or_else(refused)?,request_sha256:execution.request_sha256.clone(),
            enrollment_id:instrument.purpose.enrollment_id.clone(),owner_session_sha256:session};
        let context=native_context(&verified.generation,&start,&instrument)?;
        need(context.specification_id==execution.specification_sha256&&context.instrument_sha256==execution.instrument_sha256)?;
        let channel=registry_channel::Prepared::connect(context,&instrument.purpose.sender_config_sha256,
            &instrument.purpose.declaration.sender_source_sha256,&native_target(&instrument),&instrument.purpose.declaration,
            instrument.timeout_seconds,&owner_executable,
            verified.deadline,instrument.maximum_response_bytes)?;
        start.operation_id=channel.operation().into();start.selection_sha256=channel.selection_sha256().into();
        start.preparation=retain(&archives,channel.original())?;start.preparation_sha256=start.preparation.sha256.clone();
        check_start_binding(&start,&execution,&attempt)?;channel.check()?;
        let mut body:Origin=object(&original(&archives,&verified.origin)?)?;
        need(body.start.is_none())?;body.start=Some(start.clone());
        verified.origin=retain(&archives,&record(&body)?)?;verified.start_lease=Some(StartLease::Docker(channel.lease()));
        verified.source.check()?;verified.policy_lease.as_ref().ok_or_else(refused)?.check()?;channel.check()?;
        Ok(VerifiedRegistryStart{verified,channel:Sender::Docker(channel),archives,start})
    }

    pub fn prepare_oci(self, selected: Arc<registry_policy::QualifiedOciPublication>) -> Result<VerifiedRegistryStart,LabError> {
        let Self {snapshot,execution,attempt}=self;
        let archives=snapshot.archives.clone();
        let instrument: ar::Instrument=object(&snapshot.artifacts.read(&execution.instrument_sha256).map_err(storage)?)?;
        let policy=selected.enrollment_policy()?;
        let reservation=u64::try_from(policy.document.maximum_reservation_nano_usd.get()).map_err(|_|refused())?;
        let sender_config = registry_policy::oci_sender_config_sha256_for(
            &instrument.purpose.declaration.sender_source_sha256,
        )?;
        need(instrument.schema_version == 2 && policy.document.sender_config_sha256 == sender_config
            && instrument.purpose.enrollment_id == paid::digest(&policy.document)?)?;
        let mut start=StartOriginBinding{operation_id:String::new(),selection_sha256:selected.view().mandate_sha256.clone(),
            preparation:Reference{sha256:String::new(),size_bytes:0},preparation_sha256:String::new(),
            execution_id:execution.execution_id.clone(),attempt_id:attempt.attempt_id.clone(),
            worker_id:attempt.worker_id.clone().ok_or_else(refused)?,request_sha256:execution.request_sha256.clone(),
            enrollment_id:instrument.purpose.enrollment_id.clone(),owner_session_sha256:snapshot.source.session().into()};
        let context=native_context(&snapshot.generation,&start,&instrument)?;
        need(context.specification_id==execution.specification_sha256 && context.instrument_sha256==execution.instrument_sha256)?;
        // The child hashes the full archive before acknowledging. Obtain the
        // short-lived transactional fence observation only after that work.
        let channel=registry_oci_channel::Prepared::connect(context,&instrument,selected.clone(),reservation)?;
        let mut verified=snapshot.verify_upload(&policy,true)?;
        start.operation_id=channel.operation.clone();
        start.preparation=retain(&archives,&channel.original)?;
        start.preparation_sha256=start.preparation.sha256.clone();
        check_start_binding(&start,&execution,&attempt)?;
        let mut body:Origin=object(&original(&archives,&verified.origin)?)?;
        need(body.start.is_none())?;
        body.start=Some(start.clone());
        verified.origin=retain(&archives,&record(&body)?)?;
        verified.start_lease=Some(StartLease::Oci(selected));
        channel.check()?;
        Ok(VerifiedRegistryStart{verified,channel:Sender::Oci(channel),archives,start})
    }
}
fn verify_native_start_original(body:&Origin,reader:&impl StateReader,artifacts:&ArtifactStore,archives:&ArchiveStore)->Result<(),LabError>{
    let s=body.start.as_ref().ok_or_else(refused)?;
    let(_,attempt)=ex::attempt(reader,&s.attempt_id)?;let(_,execution)=ex::execution(reader,&attempt.execution_id)?;
    check_start_binding(s,&execution,&attempt)?;
    let i:ar::Instrument=object(&artifacts.read(&execution.instrument_sha256).map_err(storage)?)?;
    let raw=original(archives,&s.preparation)?;need(registry_policy::hash(&raw)==s.preparation_sha256)?;
    if i.schema_version == 2 {
        let protocol = registry_oci_wire::check_declaration(&i.purpose.declaration)?;
        let prep=registry_oci_wire::Prepared::parse(&raw)?;
        let expected=native_context(&body.generation,s,&i)?;
        need(prep.protocol()? == protocol && prep.prepare.context==expected && protocol.operation(&expected)?==s.operation_id
            && prep.prepare.selection_sha256==s.selection_sha256 && i.purpose.cost_policy_sha256==s.selection_sha256)?;
        let (_,enrollment)=paid::enrollment(reader,&s.enrollment_id)?;
        let allowance=u64::try_from(enrollment.document.maximum_reservation_nano_usd.get()).map_err(|_|refused())?;
        need(prep.prepare.reservation_nano_usd == allowance)?;
        return registry_policy::verify_oci_start_bindings(&original(archives,&enrollment.origin)?,
            &enrollment.document, &prep.prepare.selection_sha256,&prep.prepare.credential_sha256,
            prep.prepare.expires_unix_seconds);
    }
    let(op,selection,context)=registry_channel::preparation_bindings(&raw)?;
    need(op==s.operation_id&&selection==s.selection_sha256&&context==native_context(&body.generation,s,&i)?)?;
    registry_channel::verify_preparation(&raw,&context,&i.purpose.sender_config_sha256,&i.purpose.declaration.sender_source_sha256,
        &source_identity(body,archives)?,&native_target(&i),&i.purpose.declaration,i.timeout_seconds)
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeObservation{schema_version:u32,profile:String,generation:String,consumed_receipt:crate::Receipt,consumed_origin:Reference,
    channel_result:Reference,outcome:String,external_acceptance:String,effect_absence:String}
#[cfg(target_os="linux")]
impl RegistrySendPermit{
    /// One owned release; even a partial write spends this value. Any valid
    /// transport final remains Unknown until a separate owned manifest read.
    pub fn send(self)->Result<RegistryReport,LabError>{
        let Self{verified,channel,archives,consumed,start}=self;
        // Pre-write source/policy/deadline failure is also an owned Unknown
        // after consumption; it cannot erase the hold or create a second send.
        let result=channel.release(&consumed,&archives,&verified)?;
        let manifest=NativeObservation{schema_version:1,profile:NATIVE_RESULT.into(),generation:verified.generation.clone(),
            consumed_receipt:consumed.clone(),consumed_origin:verified.origin.clone(),channel_result:result,
            outcome:"unknown".into(),external_acceptance:"unobserved".into(),effect_absence:"unproved".into()};
        let receipt=retain(&archives,&record(&manifest)?)?;
        let identity=loss_identity(&verified.generation,&consumed,&verified.origin)?;
        let observation=ar::Observation{observation_id:format!("registry-native-{}",&identity[..32]),execution_id:start.execution_id,
            attempt_id:start.attempt_id,worker_id:start.worker_id,consumption_command_id:consumed.command_id.clone(),
            request_sha256:start.request_sha256,enrollment_id:start.enrollment_id,receipt,outcome:ar::Outcome::Unknown,read_id:None};
        Ok(RegistryReport{observation,consumed_origin:verified.origin,consumed,generation:verified.generation,archive_root:verified.archive_root})
    }
}
fn verify_native_observation(o:&ar::Observation,raw:&[u8],archives:&ArchiveStore,artifacts:&ArtifactStore,reader:&impl StateReader)->Result<(),LabError>{
    let m:NativeObservation=object(raw)?;
    need(m.schema_version==1&&m.profile==NATIVE_RESULT&&m.outcome=="unknown"&&m.external_acceptance=="unobserved"&&m.effect_absence=="unproved"
        &&m.consumed_receipt.command_id==o.consumption_command_id
        &&o.observation_id==format!("registry-native-{}",&loss_identity(&m.generation,&m.consumed_receipt,&m.consumed_origin)?[..32]))?;
    let body:Origin=object(&original(archives,&m.consumed_origin)?)?;verify_origin(&body,archives)?;
    need(!body.physical_fixture&&body.generation==m.generation&&body.command.command_type=="attempt.consume_start"
        &&body.command.command_id==o.consumption_command_id&&request_hash(&body.command)?==m.consumed_receipt.request_hash)?;
    verify_evidence(&body.command,&body.evidence,artifacts,archives,body.policy.as_ref(),reader,&body.source.sha256)?;
    verify_native_start_original(&body,reader,artifacts,archives)?;
    let s=body.start.as_ref().ok_or_else(refused)?;
    need(s.execution_id==o.execution_id&&s.attempt_id==o.attempt_id&&s.worker_id==o.worker_id
        &&s.request_sha256==o.request_sha256&&s.enrollment_id==o.enrollment_id)?;
    let(_,attempt)=ex::attempt(reader,&o.attempt_id)?;let(_,execution)=ex::execution(reader,&attempt.execution_id)?;
    let i:ar::Instrument=object(&artifacts.read(&execution.instrument_sha256).map_err(storage)?)?;
    let result=original(archives,&m.channel_result)?;
    let prepared=original(archives,&s.preparation)?;
    if i.schema_version == 2 {
        registry_oci_channel::verify_result(&result,&prepared,&m.consumed_receipt,archives,i.maximum_response_bytes)
    } else {
        registry_channel::verify_result(&result,&prepared,&m.consumed_receipt,archives,i.maximum_response_bytes)
    }
}

#[cfg(test)]
#[path = "admin_registry_execution_tests.rs"]
mod tests;
