//! Privately verified administrative owner controls over the one Rust Store.
//! This module has no registry sender, credential issuer or dispatch capability.
use crate::{activation::CurrentAccessObservation, admin_registry_source::{self, AdministrativeRuntime},
    request_hash, storage, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::ArchiveStore;
use lab_core::{activation, Entity, Envelope, LabError, StateReader, Transition};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{path::PathBuf, sync::Arc, time::{Duration, Instant}};

const PROFILE: &str = "owned_administrative_control_origin_v1";
const MAX_ORIGINAL: usize = 8 * 1024 * 1024;

fn refused() -> LabError { LabError::Invalid("administrative owner control refused".into()) }
fn need(value: bool) -> Result<(), LabError> { if value { Ok(()) } else { Err(refused()) } }
fn record(value: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(storage)?)
}
fn paused(command: &Envelope) -> Result<bool, LabError> {
    lab_core::validate_envelope(command)?;
    need(command.command_type == "lab.pause" && command.preconditions.contains_key("lab:control"))?;
    let fields = command.payload.as_object().filter(|fields| fields.len() == 1).ok_or_else(refused)?;
    fields.get("paused").and_then(serde_json::Value::as_bool).ok_or_else(refused)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Reference { sha256: String, size_bytes: u64 }
fn retain(archives: &ArchiveStore, raw: &[u8]) -> Result<Reference, LabError> {
    need(!raw.is_empty() && raw.len() <= MAX_ORIGINAL)?;
    let stored = archives.put(raw).map_err(storage)?;
    Ok(Reference { sha256: stored.sha256, size_bytes: stored.bytes })
}
fn original(archives: &ArchiveStore, reference: &Reference) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&reference.sha256)?;
    need(reference.size_bytes > 0 && reference.size_bytes <= MAX_ORIGINAL as u64)?;
    let raw = archives.read(&reference.sha256).map_err(storage)?;
    need(raw.len() as u64 == reference.size_bytes && sagrada_lab::sha256(&raw) == reference.sha256)?;
    Ok(raw)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw { base64: String, sha256: String, size_bytes: u64 }
impl Raw {
    fn new(raw: &[u8]) -> Self {
        Self { base64: STANDARD.encode(raw), sha256: sagrada_lab::sha256(raw), size_bytes: raw.len() as u64 }
    }
    fn bytes(&self) -> Result<Vec<u8>, LabError> {
        lab_core::validate_digest(&self.sha256)?;
        need(self.size_bytes > 0 && self.size_bytes <= 1024 * 1024
            && self.base64.len() <= (1024usize * 1024).div_ceil(3) * 4)?;
        let raw = STANDARD.decode(&self.base64).map_err(|_|refused())?;
        need(raw.len() as u64 == self.size_bytes && sagrada_lab::sha256(&raw) == self.sha256
            && STANDARD.encode(&raw) == self.base64)?;
        Ok(raw)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ActivationBinding { pointer: Entity, active: activation::ActivationData }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckerOriginal { client: Raw, response: Raw }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlOrigin {
    schema_version: u32,
    profile: String,
    generation: String,
    command: Envelope,
    source: Reference,
    pause_intent_epoch: Option<u64>,
    activation: Option<ActivationBinding>,
    checker: Option<CheckerOriginal>,
}

pub enum ControlAdmission { Retained(crate::Receipt), Pending(ControlSnapshot) }
/// Detached verification owns the actual Store runtime identity; not serde.
pub struct ControlSnapshot {
    command: Envelope,
    generation: String,
    runtime: Arc<AdministrativeRuntime>,
    archives: ArchiveStore,
    activation: Option<ActivationBinding>,
    pause_intent_epoch: Option<u64>,
}
/// Only the actual fixed source verification constructs this owning command.
pub struct VerifiedControl {
    pub(crate) command: Envelope,
    generation: String,
    runtime: Arc<AdministrativeRuntime>,
    archive_root: PathBuf,
    origin: Reference,
    source: Reference,
    activation: Option<ActivationBinding>,
    current_access: Option<CurrentAccessObservation>,
    deadline: Instant,
    pause_intent_epoch: Option<u64>,
}

impl ControlSnapshot {
    /// Source/manager/checker work runs with no SQLite transaction or Store lock.
    pub fn verify(self) -> Result<VerifiedControl, LabError> {
        let stop = paused(&self.command)?;
        need(stop || self.pause_intent_epoch.is_some())?;
        self.runtime.check_held()?;
        let current_access = match &self.activation {
            Some(binding) => Some(self.runtime.operational_verifier()
                .observe_administrative_control(&self.command, &self.generation, &binding.active)?),
            None => { need(stop)?; None }
        };
        let checker = match &current_access {
            Some(observed) => {
                need(!stop)?;
                let (client, response) = self.runtime.operational_verifier()
                    .administrative_control_originals(observed)?;
                Some(CheckerOriginal { client: Raw::new(&client), response: Raw::new(&response) })
            }
            None => None,
        };
        self.runtime.check_held()?;
        let source_raw = self.runtime.retained_original()?;
        let identity = admin_registry_source::verify_retained_original(&source_raw, &self.generation)?;
        need(identity.executable_sha256 == self.runtime.executable_sha256())?;
        let source = retain(&self.archives, &source_raw)?;
        let body = ControlOrigin { schema_version: 1, profile: PROFILE.into(), generation: self.generation.clone(),
            command: self.command.clone(), source: source.clone(), pause_intent_epoch: self.pause_intent_epoch,
            activation: self.activation.clone(), checker };
        let origin = retain(&self.archives, &record(&body)?)?;
        let deadline = current_access.as_ref().map_or_else(
            || Instant::now() + Duration::from_secs(30), CurrentAccessObservation::expires_at,
        );
        Ok(VerifiedControl { command: self.command, generation: self.generation, runtime: self.runtime,
            archive_root: self.archives.root().into(), origin, source, activation: self.activation,
            current_access, deadline, pause_intent_epoch: self.pause_intent_epoch })
    }
}

impl VerifiedControl {
    pub(crate) fn check_resume_epoch(&self, current: Option<u64>) -> Result<(), LabError> {
        check_pause_epoch(paused(&self.command)?, self.pause_intent_epoch, current)
    }
    pub(crate) fn check_store(&self, store: &Store) -> Result<(), LabError> {
        let runtime = store.administrative_runtime.as_ref().ok_or_else(refused)?;
        need(Arc::ptr_eq(runtime, &self.runtime) && self.archive_root == store.private_archives.root()
            && self.generation == store.info()?.generation)?;
        self.runtime.check_store(store)
    }
    pub(crate) fn check_transaction(&self, command: &Envelope, generation: &str,
        reader: &impl StateReader, connection: &rusqlite::Connection) -> Result<(), LabError> {
        need(command == &self.command && generation == self.generation && Instant::now() < self.deadline)?;
        self.runtime.check_held()?;
        self.runtime.check_connection(connection)?;
        if let Some(observed) = &self.current_access { observed.matches(command, generation)?; }
        match (&self.activation, &self.current_access) {
            (Some(expected), Some(_)) => {
                let (pointer, active) = activation::require_active(reader)?.ok_or_else(refused)?;
                need(pointer == expected.pointer && active == expected.active && !paused(command)?)?;
            }
            (None, None) => need(paused(command)?)?,
            _ => return Err(refused()),
        }
        Ok(())
    }
    pub(crate) fn origin_sha256(&self) -> &str { &self.origin.sha256 }
    pub(crate) fn transition(&self, command: &Envelope, generation: &str, reader: &impl StateReader,
        archives: &ArchiveStore) -> Result<Transition, LabError> {
        let raw = original(archives, &self.origin)?;
        let body = decode_origin(&raw)?;
        need(body.source == self.source && body.pause_intent_epoch == self.pause_intent_epoch)?;
        verified_transition(command, generation, reader, archives, &self.origin, &body)
    }
}

impl Store {
    /// Local held-instance assertion only: no manager call, repair or arming.
    pub fn check_administrative_registry_mode(&self) -> Result<(), LabError> {
        need(self.operating_mode.is_administrative())?;
        self.administrative_runtime.as_ref().ok_or_else(refused)?.check_store(self)
    }

    pub fn administrative_control_admission(&mut self, command: &Envelope) -> Result<ControlAdmission, LabError> {
        paused(command)?;
        // A pause intention can only remove this process's permission. Its
        // canonical outcome remains the exact returned/retained receipt.
        self.operating_mode.disarm_valid_pause_intent(command);
        let runtime = self.administrative_runtime.as_ref().ok_or_else(refused)?.clone();
        runtime.check_store(self)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            need(receipt.request_hash == request_hash(command)?)?;
            return Ok(ControlAdmission::Retained(receipt));
        }
        let info = self.info()?;
        need(command.expected_head.as_ref().is_none_or(|head| head == &info.head))?;
        let activation = if paused(command)? { None } else {
            let (pointer, active) = activation::require_active(&crate::SqlReader(&self.connection))?
                .ok_or_else(refused)?;
            need(runtime.operational_verifier().document_sha256() == active.activation_id)?;
            Some(ActivationBinding { pointer, active })
        };
        let pause_intent_epoch = self.operating_mode.pause_intent_epoch();
        need(paused(command)? || pause_intent_epoch.is_some())?;
        Ok(ControlAdmission::Pending(ControlSnapshot { command: command.clone(), generation: info.generation,
            runtime, archives: self.private_archives.clone(), activation, pause_intent_epoch }))
    }

    pub fn execute_administrative_control(&mut self, verified: VerifiedControl) -> Result<crate::Receipt, LabError> {
        verified.check_store(self)?;
        self.commit_administrative_control(&verified)
    }
}

fn decode_origin(raw: &[u8]) -> Result<ControlOrigin, LabError> {
    need(!raw.is_empty() && raw.len() <= MAX_ORIGINAL)?;
    let body: ControlOrigin = serde_json::from_value(lab_core::decode_record_json(raw)?).map_err(|_|refused())?;
    need(record(&body)? == raw && body.schema_version == 1 && body.profile == PROFILE)?;
    Ok(body)
}
fn check_pause_epoch(stop: bool, captured: Option<u64>, current: Option<u64>) -> Result<(), LabError> {
    need(stop || captured.is_some() && captured == current)
}
fn mark(reader: &impl StateReader, reference: &Reference) -> Result<Option<Entity>, LabError> {
    let key = format!("private_archive:{}", reference.sha256);
    let value = json!({"sha256":reference.sha256,"bytes":reference.size_bytes,"classification":"legacy_private_archive_v1"});
    match reader.entity(&key)? {
        Some(old) => { need(old.data == value)?; Ok(None) }
        None => Ok(Some(Entity { key, kind: "private_archive".into(), version: 1, data: value })),
    }
}
fn verified_transition(command: &Envelope, generation: &str, reader: &impl StateReader,
    archives: &ArchiveStore, reference: &Reference, body: &ControlOrigin) -> Result<Transition, LabError> {
    need(body.command == *command && body.generation == generation)?;
    let stop = paused(command)?;
    let source = original(archives, &body.source)?;
    let identity = admin_registry_source::verify_retained_original(&source, generation)?;
    need(identity.generation == generation)?;
    match (&body.activation, &body.checker) {
        (Some(expected), Some(checker)) => {
            need(!stop && body.pause_intent_epoch.is_some())?;
            let (pointer, active) = activation::require_active(reader)?.ok_or_else(refused)?;
            need(pointer == expected.pointer && active == expected.active)?;
            let response = crate::retired_source_checker::verify_retained_response(
                &checker.client.bytes()?, &checker.response.bytes()?, &request_hash(command)?,
            )?;
            need(response.activation_sha256 == active.activation_id
                && response.target_generation == generation
                && response.target_release_sha256 == active.document.target_release_sha256
                && response.daemon_executable_sha256 == identity.executable_sha256
                && response.boot_id == active.fence.boot_id
                && response.source_fence_fingerprint_sha256 == active.fence.source_fence_fingerprint_sha256
                && response.retirement_plan_sha256 == active.fence.retirement_plan_sha256)?;
        }
        (None, None) => need(stop)?,
        _ => return Err(refused()),
    }
    let mut transition = lab_core::decide(command, reader)?;
    for reference in [&body.source, reference] {
        if let Some(entity) = mark(reader, reference)? { transition.writes.push(entity); }
    }
    Ok(transition)
}

/// Replays retained byte attribution only, without source queries or capabilities.
pub(crate) fn replay_control(command: &Envelope, reader: &impl StateReader, archives: &ArchiveStore,
    generation: &str, origin_sha256: &str) -> Result<Transition, LabError> {
    lab_core::validate_digest(origin_sha256)?;
    let raw = archives.read(origin_sha256).map_err(storage)?;
    need(sagrada_lab::sha256(&raw) == origin_sha256)?;
    let body = decode_origin(&raw)?;
    verified_transition(command, generation, reader, archives,
        &Reference { sha256: origin_sha256.into(), size_bytes: raw.len() as u64 }, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    fn control(value: serde_json::Value) -> Envelope {
        Envelope { schema_version: 2, command_id: "control".into(), expected_head: None,
            preconditions: BTreeMap::from([("lab:control".into(),0)]), command_type:"lab.pause".into(), payload:value }
    }
    #[test]
    fn unbound_normal_store_cannot_issue_control_proof_or_change_its_head() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Store::create(&root.path().join("lab.db"), "generation").unwrap();
        let before = store.info().unwrap();
        assert!(store.check_administrative_registry_mode().is_err());
        for stop in [true, false] {
            assert!(store.administrative_control_admission(&control(json!({"paused":stop}))).is_err());
            assert_eq!(store.info().unwrap(),before);
            assert!(store.receipt("control").unwrap().is_none());
        }
        store.verify().unwrap();
    }
    #[test]
    fn controls_are_closed_and_json_cannot_supply_runtime_or_proof() {
        for value in [json!({}),json!({"paused":0}),json!({"paused":false,"runtime":{"qualified":true}})] {
            assert!(paused(&control(value)).is_err());
        }
        let mut missing = control(json!({"paused":false})); missing.preconditions.clear();
        assert!(paused(&missing).is_err());
        assert_eq!(paused(&control(json!({"paused":true}))).unwrap(),true);
    }
    #[test]
    fn origin_json_alone_never_recreates_runtime_and_bad_originals_refuse() {
        let root=tempfile::tempdir().unwrap();
        let archives=ArchiveStore::create(&root.path().join("archive")).unwrap();
        let source=retain(&archives,b"generated invalid source proof").unwrap();
        let body=ControlOrigin{schema_version:1,profile:PROFILE.into(),generation:"generation".into(),
            command:control(json!({"paused":true})),source,pause_intent_epoch:None,activation:None,checker:None};
        let raw=record(&body).unwrap();let origin=retain(&archives,&raw).unwrap();
        let store=Store::create(&root.path().join("lab.db"),"generation").unwrap();
        assert!(replay_control(&body.command,&crate::SqlReader(&store.connection),&archives,"generation",&origin.sha256).is_err());
        assert_eq!(store.info().unwrap().sequence,0);
    }
    #[test]
    fn later_pause_intention_invalidates_older_resume_even_without_a_canonical_version_change() {
        check_pause_epoch(false,Some(1),Some(1)).unwrap();
        assert!(check_pause_epoch(false,Some(1),Some(2)).is_err());
        assert!(check_pause_epoch(false,Some(u64::MAX),None).is_err());
        assert!(check_pause_epoch(false,None,None).is_err());
        check_pause_epoch(true,None,None).unwrap();
        check_pause_epoch(true,Some(1),Some(2)).unwrap();
    }
}
