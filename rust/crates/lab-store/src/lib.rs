//! Development authority with fixed local tiny execution and versioned provider
//! transport, private collection and separately verified financial records.
//! Source capability does not establish live-route or cloud qualification.
//! Normal commands read indexed current state; only explicit startup/audit
//! verification reconstructs the append-only event history.

pub mod activation;
mod development_draw;
mod sealed_restore;
#[cfg(target_os = "linux")]
pub mod replacement_storage;
pub mod replacement_fence_wire;
pub mod calibration_episode;
pub mod qwen_volume;
pub mod qwen_mounted;
pub mod calibration_controller;
pub use sandbox::calibration_phases::{PhaseRecovery,named_mac::{MacTerminalSelection,NamedMacTerminal}};
pub mod calibration_disposition;
mod calibration_replacement;
mod olmo_role_source;
pub mod admin_registry;
pub mod admin_registry_execution;
pub mod registry_policy;
pub mod admin_registry_source;
mod held_self_image;
mod activation_provenance;
mod activation_replacement_targets;
mod replacement_store_anchor;
mod activation_targets;
pub mod archive_preparation;
pub mod billing;
pub mod context;
pub mod canonical_storage;
pub mod database_capacity;
pub mod evaluation;
pub mod episode_progress;
mod session_investigations;
mod session_message_history;
mod message_topic;
pub mod director_proposal;
mod episode_contexts;
mod episode_command;
pub mod olmo_setup;
pub mod olmo_path_supervisor;
pub mod olmo_setup_progress;
pub mod olmo_storage_readiness;
mod olmo_workload_roles;
#[cfg(any(target_os = "linux", test))]
mod olmo_lightsail_ports;
mod olmo_scope_packet;
pub(crate) mod olmo_recovery_selection;
#[cfg(feature="olmo-probe-rehearsal")]
pub mod olmo_report_fixture;
pub mod execution;
pub mod catechism_order_start;
pub(crate) mod calibration_admission;
pub(crate) mod calibration_source;
mod tiny_private_inputs;
pub mod existing_host;
pub mod experiments;
pub mod exposure;
pub mod handoff;
pub mod investigator;
pub mod investigator_tools;
pub mod local;
pub mod modal_sidecar;
pub mod models;
mod operating_mode;
pub mod provider;
pub mod provider_storage;
pub mod provider_workspace;
pub mod reconciliation_observation;
pub mod provider_release;
pub mod fable_policy;
pub(crate) mod kimi_issuer;
pub mod provider_recovery;
mod provider_unsent;
mod provider_correction;
pub mod provisioning;
pub mod provisioning_cost;
pub mod records;
mod registry_protocol;
mod registry_read_protocol;
pub mod remote;
pub mod reserved_paid;
mod kimi_reentry;
pub mod retired_source_checker;
#[cfg(target_os = "linux")]
mod root_observation;
pub mod tiny_host_observer;
pub mod sandbox;
pub use sandbox::olmo_readback::{InspectorCaptureOrigin,PagedReader};
pub mod post_campaign_episode;
pub mod scientific;
pub mod startup_retention;
pub mod systemd_inputs;
pub mod systemd_identity;
pub mod systemd_selector;
pub mod tiny_recovery;
pub mod tiny_release;
pub mod worker_gate;

#[cfg(test)]
mod database_capacity_store_tests;

use fs2::FileExt;
use lab_core::{
    canonical_bytes, canonical_record_bytes, decide, decode_record_json, request_hash,
    validate_envelope, Entity, Envelope, LabError, StateReader,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
#[cfg(target_os = "linux")]
use replacement_storage::RecoveredStoreFiles;
#[cfg(not(target_os = "linux"))]
type RecoveredStoreFiles = std::convert::Infallible;

/// A borrowed, process-local gate used only by activation and start consumption.
/// The observation remains owned by the verified command until commit returns;
/// this never reconstructs or extends its original deadline.
struct TransactionFreshness<'a> {
    expires: Instant,
    current_access: Option<&'a activation::CurrentAccessObservation>,
    replacement_access: Option<&'a replacement_fence_wire::Verified>,
    calibration_wall: Option<(u64,u64)>,
    resource_guard: Option<&'a existing_host::ResourceSendGuard>,
    serial_kimi: Option<&'a kimi_issuer::SerialBalance>,
    #[cfg(test)]
    clock: Option<&'a execution::transaction_freshness_tests::ScriptedClock>,
}
impl<'a> TransactionFreshness<'a> {
    fn new(
        expires: Instant,
        current_access: Option<&'a activation::CurrentAccessObservation>,
    ) -> Self {
        Self {
            expires,
            current_access,
            replacement_access: None,
            calibration_wall: None,
            resource_guard: None,
            serial_kimi: None,
            #[cfg(test)]
            clock: None,
        }
    }

    fn check(&self, command: &Envelope, generation: &str) -> Result<(), LabError> {
        if let Some((observed,until))=self.calibration_wall{
            let now=replacement_fence_wire::utc()?;
            if now<observed || now>=until{return Err(LabError::Conflict("calibration source interval expired".into()));}
        }
        if let Some(observation)=self.replacement_access { observation.check(command)?; }
        if let Some(guard) = self.resource_guard { guard.check_current()?; }
        if let Some(observation) = self.current_access {
            observation.matches(command, generation)?;
        }
        #[cfg(test)]
        let now = self.clock.map_or_else(Instant::now, |clock| clock.now());
        #[cfg(not(test))]
        let now = Instant::now();
        if now >= self.expires {
            return Err(LabError::Conflict(
                "transaction preparation expired; no authoritative changes committed".into(),
            ));
        }
        Ok(())
    }
}

const SCHEMA_VERSION: u32 = 22;
const APPLICATION_ID: i32 = 0x31534553;
const SCHEMA: &str = r#"
CREATE TABLE store_meta (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  schema_version INTEGER NOT NULL, generation TEXT NOT NULL,
  sequence INTEGER NOT NULL CHECK(sequence>=0), head TEXT NOT NULL
);
CREATE TABLE events (
  sequence INTEGER PRIMARY KEY CHECK(sequence>0),
  command_id TEXT NOT NULL UNIQUE, request_hash TEXT NOT NULL,
  previous_head TEXT NOT NULL, event_json TEXT NOT NULL, head TEXT NOT NULL UNIQUE
);
CREATE TABLE entities (
  key TEXT PRIMARY KEY, kind TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
  data_json TEXT NOT NULL, updated_sequence INTEGER NOT NULL REFERENCES events(sequence)
);
CREATE TABLE command_receipts (
  command_id TEXT PRIMARY KEY REFERENCES events(command_id),
  request_hash TEXT NOT NULL, sequence INTEGER NOT NULL UNIQUE REFERENCES events(sequence),
  head TEXT NOT NULL, outcome_json TEXT NOT NULL
);
CREATE TABLE investigation_current (
  key TEXT PRIMARY KEY REFERENCES entities(key), mode TEXT NOT NULL,
  accepted_plan_sha256 TEXT
);
CREATE TABLE lab_control (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  key TEXT NOT NULL UNIQUE REFERENCES entities(key), paused INTEGER NOT NULL CHECK(paused IN (0,1))
);
CREATE TABLE queue_current (
  key TEXT PRIMARY KEY REFERENCES entities(key),
  investigation_key TEXT NOT NULL REFERENCES investigation_current(key),
  status TEXT NOT NULL, created_sequence INTEGER NOT NULL REFERENCES events(sequence),
  unresolved_dependencies INTEGER NOT NULL CHECK(unresolved_dependencies>=0)
);
CREATE INDEX queue_ready ON queue_current(status,unresolved_dependencies,created_sequence);
CREATE INDEX queue_investigation ON queue_current(investigation_key,status);
CREATE TABLE queue_dependencies (
  item_key TEXT NOT NULL REFERENCES queue_current(key),
  dependency_key TEXT NOT NULL REFERENCES queue_current(key),
  PRIMARY KEY(item_key,dependency_key), CHECK(item_key<>dependency_key)
);
CREATE INDEX queue_dependents ON queue_dependencies(dependency_key,item_key);
CREATE TABLE message_index (
  message_key TEXT PRIMARY KEY REFERENCES entities(key),
  session_key TEXT NOT NULL REFERENCES entities(key),
  created_sequence INTEGER NOT NULL UNIQUE REFERENCES events(sequence)
);
CREATE INDEX session_messages ON message_index(session_key,created_sequence);
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN
  SELECT RAISE(ABORT,'events are append-only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN
  SELECT RAISE(ABORT,'events are append-only'); END;
CREATE TRIGGER receipts_no_update BEFORE UPDATE ON command_receipts BEGIN
  SELECT RAISE(ABORT,'receipts are append-only'); END;
CREATE TRIGGER receipts_no_delete BEFORE DELETE ON command_receipts BEGIN
  SELECT RAISE(ABORT,'receipts are append-only'); END;
"#;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub command_id: String,
    pub request_hash: String,
    pub sequence: u64,
    pub head: String,
    pub outcome: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoreInfo {
    pub schema_version: u32,
    pub generation: String,
    pub sequence: u64,
    pub head: String,
}

/// A paused operator can query the canonical cut without obtaining a Store
/// handle capable of publishing an artifact or accepting a command.
pub struct PausedCutQueries(Store);

impl PausedCutQueries {
    pub fn from_paused_store(store: Store) -> Result<Self, LabError> {
        if !store.entity("lab:control")?.is_some_and(|row| row.kind == "lab" && row.data == json!({"paused":true})) {
            return Err(LabError::Conflict("recovery queries require paused admission".into()));
        }
        store.connection.pragma_update(None, "query_only", true).map_err(storage)?;
        Ok(Self(store))
    }
    pub fn info(&self) -> Result<StoreInfo, LabError> { self.0.info() }
    pub fn receipt(&self, id: &str) -> Result<Option<Receipt>, LabError> { self.0.receipt(id) }
    pub fn episode_return(&self, session: &str, investigation: &str) -> Result<Value, LabError> {
        self.0.episode_return(session, investigation)
    }
    pub fn olmo_setup_progress(&mut self) -> Result<Value, LabError> { self.0.olmo_setup_progress() }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessagePage {
    pub items: Vec<Entity>,
    pub next_cursor: u64,
    pub has_more: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    schema_version: u32,
    generation: String,
    sequence: u64,
    previous_head: String,
    request_hash: String,
    command: Envelope,
    writes: Vec<Entity>,
    outcome: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handoff_origin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activation_origin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exposure_origin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exposure_checked_at_unix_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    olmo_gpu_funding_opening: Option<lab_core::olmo_funding::Opening>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    administrative_control_origin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    administrative_registry_origin_sha256: Option<String>,
}

enum ProviderCommitEvidence<'a> {
    Collection(&'a lab_core::provider::Evidence),
    Unsent(&'a [u8]),
    Correction(&'a lab_core::provider::ProviderCollectionBinding),
}

#[derive(Clone, Copy)]
enum StorageCommitEvidence<'a> {
    QwenVolume(&'a qwen_volume::Source),
    QwenMounted(&'a qwen_mounted::Source),
    CalibrationDisposition(&'a calibration_disposition::VerifiedCommand),
    CalibrationReplacement(&'a calibration_replacement::Verified),
    CalibrationPhase(&'a sandbox::calibration_phases::VerifiedPhases),
    Calibration(&'a sandbox::calibration_collection::VerifiedCollection),
    Provider(&'a provider_storage::VerifiedProviderStorageCommand),
    TinyTerminal,
    OlmoPath(&'a olmo_path_supervisor::Verified<'a>),
}

enum AdministrativeCommitEvidence<'a> {
    Control(&'a admin_registry::VerifiedControl),
    Registry(&'a admin_registry_execution::VerifiedRegistryCommand),
}

/// Elapsed application intervals around a successful SQLite write transaction.
/// Only the optional local profiling build samples these clocks.
#[cfg(feature = "writer-profile")]
pub struct TransactionIntervals {
    pub begin: std::time::Duration,
    pub body: std::time::Duration,
    pub commit: std::time::Duration,
}

pub struct Store {
    calibration_ticket: Option<calibration_admission::SelectedTicket>,
    post_campaign_episode: Option<post_campaign_episode::PostCampaignEpisode>,
    calibration_episode: Option<calibration_episode::CalibrationScope>,
    #[cfg(target_os="linux")]
    gpu_activation_gate: Option<replacement_storage::GpuActivationEnrollment>,
    #[cfg(target_os = "linux")]
    gpu_policy_storage_epoch: Option<(String, String)>,
    #[cfg(target_os = "linux")]
    gpu_campaign_gate: Option<replacement_storage::GpuCampaignGate>,
    #[cfg(target_os = "linux")]
    gpu_fence_origin: Option<replacement_storage::PausedDiskEnrollment>,
    #[cfg(target_os = "linux")]
    gpu_store_anchor: Option<replacement_store_anchor::StoreAnchor>,
    #[cfg(target_os="linux")]
    olmo_listener:Option<sandbox::olmo_listener::Qualified>,
    connection: Connection,
    _writer_lock: std::sync::Arc<File>,
    operating_mode: operating_mode::OperatingMode,
    administrative_runtime: Option<std::sync::Arc<admin_registry_source::AdministrativeRuntime>>,
    artifacts: lab_artifacts::ArtifactStore,
    private_artifacts: lab_artifacts::ArtifactStore,
    private_archives: lab_artifacts::ArchiveStore,
    database_capacity: Option<database_capacity::Guard>,
    #[cfg(feature = "writer-profile")]
    profiled_commit: Option<TransactionIntervals>,
}

fn storage(error: impl std::fmt::Display) -> LabError {
    LabError::Storage(error.to_string())
}

fn integer(value: u64) -> Result<i64, LabError> {
    i64::try_from(value).map_err(|_| LabError::Invalid("integer exceeds storage range".into()))
}

fn unsigned(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 120
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn encoded<T: Serialize>(value: &T) -> Result<String, LabError> {
    let value = serde_json::to_value(value).map_err(storage)?;
    String::from_utf8(canonical_record_bytes(&value)?).map_err(storage)
}

fn genesis(generation: &str) -> Result<String, LabError> {
    let bytes =
        canonical_bytes(&json!({"schema":"onesesh.rust.genesis.v1","generation":generation}))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn event_hash(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"onesesh.rust.event.v1\0");
    hash.update(bytes);
    format!("{:x}", hash.finalize())
}

fn reject_symlink(path: &Path, allow_missing: bool) -> Result<(), LabError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(LabError::Invalid(
            "expected a regular non-symlink file".into(),
        )),
        Ok(metadata) => {
            // An alias with a separate lock-file name must not acquire a
            // second writer for the same database inode.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() != 1 {
                    return Err(LabError::Invalid(
                        "hard-linked store files are unsupported".into(),
                    ));
                }
            }
            #[cfg(not(unix))]
            let _ = metadata;
            Ok(())
        }
        Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(storage(e)),
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".writer.lock");
    PathBuf::from(name)
}

fn artifact_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".artifacts");
    PathBuf::from(name)
}

fn provider_private_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".provider-private");
    PathBuf::from(name)
}
fn private_archive_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".legacy-private");
    PathBuf::from(name)
}

fn resolved_parent(path: &Path) -> Result<PathBuf, LabError> {
    let name = path
        .file_name()
        .ok_or_else(|| LabError::Invalid("database filename required".into()))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // SQLite's NOFOLLOW rejects all path-component symlinks. Resolve only the
    // administrator-selected parent (including macOS /var -> /private/var),
    // retaining the unresolved final filename for the checks below.
    Ok(fs::canonicalize(parent).map_err(storage)?.join(name))
}

fn check_header(path: &Path) -> Result<(), LabError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut header = [0u8; 100];
    options
        .open(path)
        .map_err(storage)?
        .read_exact(&mut header)
        .map_err(storage)?;
    let version = u32::from_be_bytes(header[60..64].try_into().unwrap());
    let application = i32::from_be_bytes(header[68..72].try_into().unwrap());
    if &header[..16] != b"SQLite format 3\0"
        || application != APPLICATION_ID
        || version != SCHEMA_VERSION
    {
        return Err(storage("foreign or unsupported database header"));
    }
    Ok(())
}

fn check_store_paths(path: &Path, allow_missing: bool) -> Result<(), LabError> {
    reject_symlink(path, allow_missing)?;
    // SQLite may open these independently of the primary database flags.
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        reject_symlink(Path::new(&sidecar), true)?;
    }
    Ok(())
}

fn writer_lock(path: &Path) -> Result<File, LabError> {
    let path = lock_path(path);
    reject_symlink(&path, true)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(storage)?;
    FileExt::try_lock_exclusive(&file).map_err(writer_lock_error)?;
    Ok(file)
}

fn writer_lock_error(error: std::io::Error) -> LabError {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        LabError::Conflict("another process owns the writer".into())
    } else {
        // Retain the actual numeric cause without paths or private OS text.
        storage(format!(
            "writer lock acquisition failed; OS code {:?}",
            error.raw_os_error()
        ))
    }
}

fn flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

fn configure(connection: &Connection) -> Result<(), LabError> {
    connection
        .busy_timeout(Duration::from_millis(250))
        .map_err(storage)?;
    let mode: String = connection
        .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
        .map_err(storage)?;
    if mode.to_ascii_lowercase() != "wal" {
        return Err(storage("WAL unavailable"));
    }
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(storage)?;
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(storage)?;
    Ok(())
}

// Reserve the larger page ceiling for closed, privately verified result/cost
// paths. A command name or owner-supplied JSON flag never selects that ceiling.
// The ordinary reducers still verify ownership, state and uniqueness before DML.
fn database_capacity_access(
    command: &Envelope,
    execution: Option<&lab_core::execution::Evidence>,
    provider: Option<&ProviderCommitEvidence<'_>>,
    billing: Option<&lab_core::billing::BillingEvidence>,
) -> database_capacity::Access {
    use lab_core::execution::Evidence;
    let protected = match (command.command_type.as_str(), execution) {
        ("attempt.collect_local", Some(Evidence::LocalCollection { .. }))
        | ("remote.observe", Some(Evidence::RemoteObservation { .. }))
        | ("observation.cost", Some(Evidence::Cost { .. }))
        | ("execution.settle_local", Some(Evidence::StateOnly)) => true,
        _ => matches!((provider,command.command_type.as_str()),
            (Some(ProviderCommitEvidence::Collection(_)), "attempt.collect_provider")
            | (Some(ProviderCommitEvidence::Unsent(_)), lab_core::provider::CANCEL_UNSENT)
            | (Some(ProviderCommitEvidence::Correction(_)), lab_core::provider::CORRECT_COLLECTION))
            || billing.is_some() && lab_core::billing::is_command(&command.command_type),
    };
    if protected { database_capacity::Access::Protected }
    else { database_capacity::Access::Ordinary }
}

// The sole owner-control exception is a bounded restrictive transition. Once
// it commits, another pause (or any resume) uses Ordinary again. Extra CAS rows
// cannot turn protected collection space into an unbounded control log.
fn restrictive_pause_database_capacity(
    command: &Envelope,
    reader: &impl StateReader,
) -> Result<bool, LabError> {
    if command.command_type != "lab.pause"
        || command.payload != serde_json::json!({"paused":true})
        || command.preconditions.len() != 1
    {
        return Ok(false);
    }
    let Some(expected) = command.preconditions.get("lab:control") else { return Ok(false); };
    let Some(current) = reader.entity("lab:control")? else { return Ok(false); };
    Ok(current.key == "lab:control" && current.kind == "lab" && current.version > 0
        && current.version == *expected && current.data == serde_json::json!({"paused":false}))
}

fn schema_signature(connection: &Connection) -> Result<Vec<(String, String, String)>, LabError> {
    let mut stmt = connection.prepare(
        "SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name"
    ).map_err(storage)?;
    let result = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(storage)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage);
    result
}

fn check_schema(connection: &Connection) -> Result<(), LabError> {
    let application: i32 = connection
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(storage)?;
    let version: u32 = connection
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(storage)?;
    if application != APPLICATION_ID || version != SCHEMA_VERSION {
        return Err(storage("foreign or unsupported database"));
    }
    let expected = Connection::open_in_memory().map_err(storage)?;
    expected.execute_batch(SCHEMA).map_err(storage)?;
    if schema_signature(connection)? != schema_signature(&expected)? {
        return Err(storage("unexpected storage schema"));
    }
    Ok(())
}

fn read_info(connection: &Connection) -> Result<StoreInfo, LabError> {
    let result = connection
        .query_row(
            "SELECT schema_version,generation,sequence,head FROM store_meta WHERE singleton=1",
            [],
            |r| {
                Ok(StoreInfo {
                    schema_version: r.get(0)?,
                    generation: r.get(1)?,
                    sequence: unsigned(r, 2)?,
                    head: r.get(3)?,
                })
            },
        )
        .map_err(storage)?;
    if result.schema_version != SCHEMA_VERSION
        || !valid_id(&result.generation)
        || !valid_digest(&result.head)
    {
        return Err(storage("invalid authority metadata"));
    }
    Ok(result)
}

fn read_entity(connection: &Connection, key: &str) -> Result<Option<Entity>, LabError> {
    let row: Option<(String, String, u64, String)> = connection
        .query_row(
            "SELECT key,kind,version,data_json FROM entities WHERE key=?1",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?, unsigned(r, 2)?, r.get(3)?)),
        )
        .optional()
        .map_err(storage)?;
    row.map(|(key, kind, version, data)| {
        Ok(Entity {
            key,
            kind,
            version,
            data: decode_record_json(data.as_bytes()).map_err(storage)?,
        })
    })
    .transpose()
}

fn read_receipt(connection: &Connection, id: &str) -> Result<Option<Receipt>, LabError> {
    let row: Option<(String,String,u64,String,String)> = connection.query_row(
        "SELECT command_id,request_hash,sequence,head,outcome_json FROM command_receipts WHERE command_id=?1", [id],
        |r| Ok((r.get(0)?,r.get(1)?,unsigned(r,2)?,r.get(3)?,r.get(4)?))
    ).optional().map_err(storage)?;
    row.map(|(command_id, request_hash, sequence, head, outcome)| {
        let value: Value = decode_record_json(outcome.as_bytes()).map_err(storage)?;
        if encoded(&value)? != outcome {
            return Err(storage("noncanonical receipt outcome"));
        }
        Ok(Receipt {
            command_id,
            request_hash,
            sequence,
            head,
            outcome: value,
        })
    })
    .transpose()
}

struct SqlReader<'a>(&'a Connection);
impl StateReader for SqlReader<'_> {
    fn last_write_precedes(&self, earlier: &str, later: &str) -> Result<bool, LabError> {
        self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM entities a JOIN entities b ON b.key=?2
             WHERE a.key=?1 AND a.updated_sequence < b.updated_sequence)",
            params![earlier, later], |row| row.get(0),
        ).map_err(storage)
    }
    fn olmo_funding_opening(&self) -> Result<Option<lab_core::olmo_funding::Opening>,LabError> {
        let raw:Option<String>=self.0.query_row("SELECT e.event_json FROM entities s JOIN events e ON e.sequence=s.updated_sequence
            WHERE s.key='lab:control' AND json_type(e.event_json,'$.olmo_gpu_funding_opening') IS NOT NULL",[],|r|r.get(0)).optional().map_err(storage)?;
        let Some(raw)=raw else {return Ok(None)};
        let ev:Event=serde_json::from_str(&raw).map_err(storage)?;
        if let Some(marker)=&ev.olmo_gpu_funding_opening { marker.check_open(&ev.command,ev.sequence,&ev.previous_head)?; }
        Ok(ev.olmo_gpu_funding_opening)
    }
    fn entity_source_head(&self,entity_key:&str,command_type:&str)->Result<Option<String>,LabError>{
        self.0.query_row("SELECT e.head FROM entities s JOIN events e ON e.sequence=s.updated_sequence
            WHERE s.key=?1 AND json_extract(e.event_json,'$.command.type')=?2",params![entity_key,command_type],|r|r.get(0))
            .optional().map_err(storage)
    }
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        read_entity(self.0, key)
    }
}

fn field<'a>(entity: &'a Entity, name: &str) -> Result<&'a str, LabError> {
    entity
        .data
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| storage("invalid current-state field"))
}

fn dependencies(entity: &Entity) -> Result<Vec<String>, LabError> {
    entity
        .data
        .get("after")
        .and_then(Value::as_array)
        .ok_or_else(|| storage("invalid queue dependencies"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(|s| format!("queue:{s}"))
                .ok_or_else(|| storage("invalid dependency identity"))
        })
        .collect()
}

fn project(connection: &Connection, entity: &Entity, sequence: u64) -> Result<(), LabError> {
    match entity.kind.as_str() {
        "session" | "session_focus" | "episode_action" | "episode_followup" => {}
        "scientific_head" | "scientific_grant" | "scientific_preparation" | "research_context"
        | lab_core::instrument_profile::KIND | lab_core::tiny_input_grant::KIND => {}
        "budget" | "execution_scope" | "execution" | "attempt" | "worker" | "resource_capacity"
        | "execution_spec" | "calibration_ticket_use" | lab_core::calibration_disposition::KIND | lab_core::calibration_replacement::KIND | lab_core::calibration_collection::KIND => {}
        lab_core::qwen_volume::KIND | lab_core::qwen_volume::CONSUMER | lab_core::qwen_mounted_cpu::REPORT | lab_core::qwen_mounted_cpu::channel::SOURCE | lab_core::qwen_mounted_cpu::channel::TERMINAL => {}
        "local_collection" | "cost_observation" | "execution_conflict" => {}
        "remote_dispatch"
        | "remote_observation"
        | "remote_tiny_dispatch"
        | "remote_tiny_observation"
        | "remote_tiny_ack"
        | "remote_tiny_preparation"
        | "remote_tiny_instance"
        | "remote_tiny_compute"
        | "remote_tiny_collection"
        | "remote_tiny_output"
        | "sandbox_enrollment"
        | "sandbox_bootstrap_intent"
        | "native_checkpoint_bootstrap"
        | "native_checkpoint_create_custody"
        | "native_checkpoint_create_observation"
        | "olmo_path_management" | "olmo_path_cpu" | "olmo_stage_failure" | "olmo_recovery_enrollment" | "olmo_recovery_campaign" | "olmo_parent_recovery" | "olmo_recovery_cpu_start" | "olmo_recovery_cpu_ready" | "olmo_path_gpu_window" | "olmo_stage_use" | "olmo_stage_readback" | "olmo_native_task" | "olmo_role_source" | "olmo_stdin_source"
        | "olmo_stdin_observation" | "olmo_publication_grant" | "olmo_publication_binding" | "olmo_publication_receipt"
        | "olmo_fixture_stage"
        | "sandbox_phase"
        | "sandbox_observation"
        | "sandbox_usage"
        | "reserved_paid_enrollment"
        | "reserved_paid_revocation"
        | "reserved_paid_scope"
        | "reserved_paid_usage"
        | "reserved_paid_issuer_usage"
            | "reserved_paid_fable_window_owner"
            | "reserved_paid_kimi_window_owner"
            | "reserved_paid_kimi_window_slot"
        | "reserved_paid_owned_request"
        | "reserved_paid_observation"
        | "reserved_paid_image_read" | "reserved_paid_read_usage"
        | "admin_registry_owner"
        | "admin_registry_scope"
        | "admin_registry_active"
        | "admin_registry_observation"
        | "admin_registry_original_observation"
        | "admin_registry_retirement"
        | "admin_registry_read"
        | "admin_registry_read_usage"
        | "existing_host_policy"
        | "existing_host_policy_current"
        | "existing_host_storage"
        | "existing_host_window_starts"
        | "existing_host_allocation"
        | lab_core::olmo_import_status::KIND | lab_core::olmo_import_archive::KIND | lab_core::olmo_image_cpu::KIND
        | lab_core::olmo_setup::KIND
        | "existing_host_use"
        | "existing_host_staged_policy" | "existing_host_staged_policy_current" | "existing_host_staged_use" => {}
        "inherited_exposure"
        | "inherited_exposure_current"
        | "authority_activation"
        | "authority_activation_current"
        | "operating_policy"
        | "operating_policy_current"
        | "policy_tiny_result_allocation"
        | lab_core::operating_policy::RECOVERY_RESULT_ALLOCATION
        | lab_core::operating_policy::result_storage::MIGRATION
        | "policy_tiny_result_usage"
        | lab_core::operating_policy::result_storage::closure::KIND
        | "operating_policy_use"
        | "authority_activation_revocation"
        | "operational_scope"
        | "operational_execution"
        | "imported_observation" => {}
        "authority_handoff"
        | "authority_handoff_current"
        | "authority_source"
        | "imported_obligation"
        | "imported_capacity"
        | "handoff_restrictions"
        | "private_archive" => {}
        "startup_failure" => {}
        "accepted_model" | "model_source" | "accepted_evaluation" | "evaluation_source" => {}
        "scientific_registry"
        | "scientific_record"
        | "scientific_assessment"
        | "scientific_review"
        | "scientific_review_state"
        | "derived_artifact_requirements" => {}
        "investigator_session" | "investigator_request" => {}
        "provider_collection"
        | "provider_unsent"
        | "provider_collection_correction"
        | "private_artifact"
        | "provider_restricted_artifact"
        | "provider_billing"
        | "provider_storage_plan"
        | "provider_storage_allocation"
        | "provider_storage_usage"
        | "provider_storage_closure"
        | "reconciliation_observation_allocation"
        | "reconciliation_observation_usage"
        | "reconciliation_observation_record"
        | "provider_charge" => {}
        "experiment_permit" | "experiment_permit_use" | "experiment_recipient" => {}
        "investigator_tool_batch"
        | "investigator_tool_result"
        | "investigation_prediction"
        | "round_prediction"
        | "round_draw"
        | "development_draw"
        | "development_draw_target"
        | "development_draw_seed"
        | "investigator_prepared_turn"
        | "investigator_followup_cursor"
        | "study_outcome_packet"
            | "structured_study"
        | "study_recording_scope"
        | "codex_capture_stream" | "codex_capture_page" | "codex_capture_item" | "codex_item_preparation"
        | "study_forecast_commitment"
        | "study_notebook_entry"
        | "study_guard_execution"
        | "study_guard_scope"
        | "study_guard_spec"
        | "investigator_private_request" => {}
        "message_topic" => {}
        "message" => {
            connection.execute("INSERT INTO message_index(message_key,session_key,created_sequence) VALUES(?1,?2,?3)",
                params![entity.key,format!("session:{}",field(entity,"session_id")?),integer(sequence)?]).map_err(storage)?;
        }
        "investigation" => {
            let plan = entity
                .data
                .get("accepted_plan_sha256")
                .and_then(Value::as_str);
            connection.execute("INSERT INTO investigation_current(key,mode,accepted_plan_sha256) VALUES(?1,?2,?3) ON CONFLICT(key) DO UPDATE SET mode=excluded.mode,accepted_plan_sha256=excluded.accepted_plan_sha256",
                params![entity.key,field(entity,"mode")?,plan]).map_err(storage)?;
        }
        "lab" => {
            if entity.key != "lab:control" {
                return Err(storage("unknown control key"));
            }
            let paused = entity
                .data
                .get("paused")
                .and_then(Value::as_bool)
                .ok_or_else(|| storage("invalid pause state"))?;
            connection.execute("INSERT INTO lab_control(singleton,key,paused) VALUES(1,?1,?2) ON CONFLICT(singleton) DO UPDATE SET paused=excluded.paused",
                params![entity.key,paused]).map_err(storage)?;
        }
        "queue" => {
            let status = field(entity, "status")?;
            let old: Option<String> = connection
                .query_row(
                    "SELECT status FROM queue_current WHERE key=?1",
                    [&entity.key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?;
            if old.is_none() {
                let deps = dependencies(entity)?;
                let mut unresolved = 0i64;
                for dep in &deps {
                    let state: String = connection
                        .query_row(
                            "SELECT status FROM queue_current WHERE key=?1",
                            [dep],
                            |r| r.get(0),
                        )
                        .map_err(storage)?;
                    if state != "returned" {
                        unresolved += 1;
                    }
                }
                connection.execute("INSERT INTO queue_current(key,investigation_key,status,created_sequence,unresolved_dependencies) VALUES(?1,?2,?3,?4,?5)",
                    params![entity.key,format!("investigation:{}",field(entity,"investigation_id")?),status,integer(sequence)?,unresolved]).map_err(storage)?;
                for dep in deps {
                    connection
                        .execute(
                            "INSERT INTO queue_dependencies(item_key,dependency_key) VALUES(?1,?2)",
                            params![entity.key, dep],
                        )
                        .map_err(storage)?;
                }
            } else {
                connection
                    .execute(
                        "UPDATE queue_current SET status=?2 WHERE key=?1",
                        params![entity.key, status],
                    )
                    .map_err(storage)?;
                if status == "returned" && old.as_deref() != Some("returned") {
                    connection.execute("UPDATE queue_current SET unresolved_dependencies=unresolved_dependencies-1 WHERE key IN (SELECT item_key FROM queue_dependencies WHERE dependency_key=?1)",[&entity.key]).map_err(storage)?;
                }
            }
        }
        _ => return Err(storage("unsupported entity projection")),
    }
    Ok(())
}

#[cfg(test)]
#[path = "existing_host_window_projection_tests.rs"]
mod existing_host_window_projection_tests;

#[cfg(test)]
mod administrative_registry_projection_tests {
    use super::*;
    const KINDS:[&str;8]=[
        "admin_registry_owner","admin_registry_scope","admin_registry_active",
        "admin_registry_observation","admin_registry_original_observation","admin_registry_retirement",
        "admin_registry_read","admin_registry_read_usage",
    ];
    fn projection_fixture()->(Connection,MemoryState){
        // Projection-dispatch fixture only, not an admitted administrative
        // state, financial opening, source or canonical Store. Real canonical
        // lifecycle/replay is exercised by the existing Store bridge tests.
        let connection=Connection::open_in_memory().unwrap();
        connection.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        let mut state=MemoryState::default();
        for (index,kind) in KINDS.into_iter().enumerate(){
            let entity=Entity{key:format!("{kind}:projection-case"),kind:kind.into(),version:1,
                data:serde_json::json!({"projection_fixture":true})};
            lab_core::validate_entity_key(&entity.key).unwrap();
            let sequence=index as u64+1;
            project(&connection,&entity,sequence).unwrap();
            state.created.insert(entity.key.clone(),sequence);
            state.updated.insert(entity.key.clone(),sequence);
            state.entities.insert(entity.key.clone(),entity);
        }
        (connection,state)
    }
    #[test]
    fn exact_administrative_kinds_use_entity_only_projection_in_commit_and_rebuild(){
        let(connection,state)=projection_fixture();
        // All administrative data/indexes remain canonical entities(key PK).
        // These kinds must not fabricate science/queue/message projections.
        for table in ["investigation_current","lab_control","queue_current","queue_dependencies","message_index"]{
            let count:i64=connection.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get(0)).unwrap();
            assert_eq!(count,0,"{table}");
        }
        verify_projections(&connection,&state).unwrap();
        let unknown=Entity{key:"admin_registry_report:projection-case".into(),kind:"admin_registry_report".into(),version:1,data:Value::Null};
        assert!(matches!(project(&connection,&unknown,8),Err(LabError::Storage(message))
            if message=="unsupported entity projection"));
    }
    #[test]
    fn administrative_registration_keeps_existing_projection_tamper_checks(){
        let(connection,mut state)=projection_fixture();
        let entity=Entity{key:"lab:control".into(),kind:"lab".into(),version:1,data:serde_json::json!({"paused":true})};
        project(&connection,&entity,8).unwrap();
        state.created.insert(entity.key.clone(),8);state.updated.insert(entity.key.clone(),8);
        state.entities.insert(entity.key.clone(),entity);
        verify_projections(&connection,&state).unwrap();
        connection.execute("UPDATE lab_control SET paused=0 WHERE singleton=1",[]).unwrap();
        assert!(matches!(verify_projections(&connection,&state),Err(LabError::Storage(message))
            if message=="lab_control projection mismatch"));
    }
}

impl Store {
    pub fn create(path: &Path, generation: &str) -> Result<Self, LabError> {
        if !valid_id(generation) {
            return Err(LabError::Invalid("invalid generation".into()));
        }
        let path = resolved_parent(path)?;
        check_store_paths(&path, true)?;
        let lock = writer_lock(&path)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let created = options.open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                LabError::Conflict("database already exists".into())
            } else {
                storage(e)
            }
        })?;
        created.sync_all().map_err(storage)?;
        drop(created);
        let mut connection = Connection::open_with_flags(&path, flags()).map_err(storage)?;
        // Persist this store's identifying header in the primary database
        // before enabling WAL. A later crash must not require opening a
        // foreign-looking database merely to discover our identity in WAL.
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(storage)?;
        connection
            .pragma_update(None, "foreign_keys", "ON")
            .map_err(storage)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        transaction.execute_batch(SCHEMA).map_err(storage)?;
        transaction
            .pragma_update(None, "application_id", APPLICATION_ID)
            .map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(storage)?;
        transaction.execute("INSERT INTO store_meta(singleton,schema_version,generation,sequence,head) VALUES(1,?1,?2,0,?3)",
            params![SCHEMA_VERSION,generation,genesis(generation)?]).map_err(storage)?;
        transaction.commit().map_err(storage)?;
        configure(&connection)?;
        let artifacts =
            lab_artifacts::ArtifactStore::create(&artifact_path(&path)).map_err(storage)?;
        let private_artifacts =
            lab_artifacts::ArtifactStore::create(&provider_private_path(&path)).map_err(storage)?;
        let private_archives =
            lab_artifacts::ArchiveStore::create(&private_archive_path(&path)).map_err(storage)?;
        episode_progress::install_index(&connection)?;
        Ok(Self {
            connection,
            _writer_lock: std::sync::Arc::new(lock),
            #[cfg(target_os="linux")]
            gpu_activation_gate: None,
            #[cfg(target_os = "linux")]
            gpu_policy_storage_epoch: None,
            #[cfg(target_os = "linux")]
            gpu_campaign_gate: None,
            #[cfg(target_os = "linux")]
            gpu_fence_origin: None,
            #[cfg(target_os = "linux")]
            gpu_store_anchor: None,
            post_campaign_episode: None,
            calibration_episode: None,
            calibration_ticket: None,
            operating_mode: operating_mode::OperatingMode::normal(),
            administrative_runtime: None,
            #[cfg(target_os="linux")]
            olmo_listener:None,
            artifacts,
            private_artifacts,
            private_archives,
            database_capacity: None,
            #[cfg(feature = "writer-profile")]
            profiled_commit: None,
        })
    }

    pub fn open(path: &Path, generation: &str) -> Result<Self, LabError> {
        Self::open_existing(path, generation, None)
    }

    fn open_existing(
        path: &Path,
        generation: &str,
        recovered: Option<RecoveredStoreFiles>,
    ) -> Result<Self, LabError> {
        if !valid_id(generation) {
            return Err(LabError::Invalid("invalid generation".into()));
        }
        let path = resolved_parent(path)?;
        check_store_paths(&path, false)?;
        check_header(&path)?;
        let lock = writer_lock(&path)?;
        #[cfg(target_os = "linux")]
        if let Some(files) = &recovered {
            files.verify_stopped_database(&path)?;
        }
        let connection = Connection::open_with_flags(&path, flags()).map_err(storage)?;
        check_schema(&connection)?;
        if read_info(&connection)?.generation != generation {
            return Err(LabError::Conflict("authority generation mismatch".into()));
        }
        configure(&connection)?;
        let (artifacts, private_artifacts, private_archives, database_capacity) = match recovered {
            #[cfg(target_os = "linux")]
            Some(files) => files.open(&path, &connection, generation)?,
            #[cfg(not(target_os = "linux"))]
            Some(uninhabited) => match uninhabited {},
            None => (
                lab_artifacts::ArtifactStore::open(&artifact_path(&path)).map_err(storage)?,
                lab_artifacts::ArtifactStore::open(&provider_private_path(&path)).map_err(storage)?,
                lab_artifacts::ArchiveStore::open(&private_archive_path(&path)).map_err(storage)?,
                database_capacity::Guard::open(&path, &connection, generation)?,
            ),
        };
        let store = Self {
            connection,
            _writer_lock: std::sync::Arc::new(lock),
            #[cfg(target_os="linux")]
            gpu_activation_gate: None,
            #[cfg(target_os = "linux")]
            gpu_policy_storage_epoch: None,
            #[cfg(target_os = "linux")]
            gpu_campaign_gate: None,
            #[cfg(target_os = "linux")]
            gpu_fence_origin: None,
            #[cfg(target_os = "linux")]
            gpu_store_anchor: None,
            post_campaign_episode: None,
            calibration_episode: None,
            calibration_ticket: None,
            operating_mode: operating_mode::OperatingMode::normal(),
            administrative_runtime: None,
            #[cfg(target_os="linux")]
            olmo_listener:None,
            artifacts,
            private_artifacts,
            private_archives,
            database_capacity,
            #[cfg(feature = "writer-profile")]
            profiled_commit: None,
        };
        // Rebuild only at startup, after the authoritative history and current
        // projections have passed their existing verification.
        verify_connection(&store.connection, &store.artifacts, &store.private_artifacts, &store.private_archives)?;
        store.audit_olmo_setup_origin()?;
        episode_progress::install_index(&store.connection)?;
        Ok(store)
    }

    /// Execute the normal admission and commit path. A retained receipt has no new transaction.
    #[cfg(feature = "writer-profile")]
    pub fn profile_message_append(&mut self, command: &Envelope) -> Result<(Receipt, Option<TransactionIntervals>), LabError> {
        if command.command_type != "message.append" {
            return Err(LabError::Invalid("expected message.append for this profile".into()));
        }
        self.profiled_commit = None;
        let receipt = self.execute(command)?;
        Ok((receipt, self.profiled_commit.take()))
    }

    pub fn execute(&mut self, command: &Envelope) -> Result<Receipt, LabError> {
        if command.command_type==lab_core::olmo_path_command::TYPE || lab_core::olmo_image_cpu::is_command(&command.command_type)
            || lab_core::olmo_import_archive::is_command(&command.command_type)
            || lab_core::olmo_import_status::is_command(&command.command_type)
            || lab_core::reconciliation_observation::is_command(&command.command_type)
            || command.command_type == lab_core::operating_policy::result_storage::closure::COMMAND
            || lab_core::provider_storage::is_command(&command.command_type)
            || command.command_type == lab_core::provider_storage::CLOSE_COMMAND
            || lab_core::startup_retention::is_command(&command.command_type)
            || lab_core::exposure::is_command(&command.command_type)
            || lab_core::activation::is_command(&command.command_type)
            || lab_core::handoff::is_command(&command.command_type)
            || lab_core::billing::is_command(&command.command_type)
            || lab_core::science::is_command(&command.command_type)
            || lab_core::context::is_command(&command.command_type)
            || lab_core::execution::is_command(&command.command_type)
            || lab_core::models::is_command(&command.command_type)
            || lab_core::evaluation::is_command(&command.command_type)
            || lab_core::records::is_command(&command.command_type)
            || lab_core::investigator::is_command(&command.command_type)
            || lab_core::provider::is_command(&command.command_type)
            || command.command_type == lab_core::provider::CANCEL_UNSENT
            || command.command_type == lab_core::provider::CORRECT_COLLECTION
            || lab_core::experiments::is_command(&command.command_type)
            || lab_core::investigator_tools::is_command(&command.command_type)
        {
            return Err(LabError::Invalid(
                "command requires privately verified admission".into(),
            ));
        }
        self.execute_bound(command, None, None, None)
    }

    fn execute_bound(
        &mut self,
        command: &Envelope,
        scientific: Option<&lab_core::science::Evidence>,
        context: Option<&lab_core::context::VerifiedContextEvidence>,
        execution: Option<&lab_core::execution::Evidence>,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command, scientific, context, execution, None, None, None, None, None, None, None, None,
        )
        .map(|(receipt, _)| receipt)
    }

    fn execute_model_bound(
        &mut self,
        command: &Envelope,
        model: &lab_core::models::Evidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command,
            None,
            None,
            None,
            Some(model),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .map(|(receipt, _)| receipt)
    }

    fn execute_investigator_bound(
        &mut self,
        command: &Envelope,
        evidence: &lab_core::investigator::Evidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command,
            None,
            None,
            None,
            None,
            Some(evidence),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .map(|(receipt, _)| receipt)
    }

    fn execute_provider_bound(
        &mut self,
        command: &Envelope,
        evidence: &lab_core::provider::Evidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command,
            None,
            None,
            None,
            None,
            None,
            Some(ProviderCommitEvidence::Collection(evidence)),
            None,
            None,
            None,
            None,
            None,
        )
        .map(|(receipt, _)| receipt)
    }

    #[cfg(target_os = "linux")]
    fn execute_provider_unsent_bound(
        &mut self,
        command: &Envelope,
        proof: &[u8],
    ) -> Result<Receipt, LabError> {
        validate_envelope(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict("command ID already binds a different request".into()));
            }
            return Ok(receipt);
        }
        let info = self.info()?;
        if command.expected_head.as_deref() != Some(info.head.as_str()) {
            return Err(LabError::Conflict("unsent closure ledger head changed".into()));
        }
        provider_unsent::transition(proof, command, &SqlReader(&self.connection),
            &info.generation, &self.connection, &self.artifacts)?;
        self.private_archives.put(proof).map_err(storage)?;
        self.commit_bound_model(command, None, None, None, None, None,
            Some(ProviderCommitEvidence::Unsent(proof)), None, None, None, None, None)
            .map(|(receipt, _)| receipt)
    }

    #[cfg(target_os = "linux")]
    fn execute_provider_correction_bound(
        &mut self, command: &Envelope, binding: &lab_core::provider::ProviderCollectionBinding,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(command, None, None, None, None, None,
            Some(ProviderCommitEvidence::Correction(binding)), None, None, None, None, None)
            .map(|(receipt, _)| receipt)
    }

    fn execute_investigator_tools_bound(
        &mut self,
        command: &Envelope,
        evidence: &lab_core::investigator_tools::Evidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(evidence),
            None,
            None,
            None,
            None,
        )
        .map(|(receipt, _)| receipt)
    }

    fn execute_experiment_bound(
        &mut self,
        command: &Envelope,
        evidence: &lab_core::experiments::Evidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(evidence),
            None,
            None,
            None,
        )
        .map(|(receipt, _)| receipt)
    }

    fn execute_evaluation_bound(
        &mut self,
        command: &Envelope,
        evidence: &lab_core::evaluation::Evidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(evidence),
            None,
            None,
        )
        .map(|(receipt, _)| receipt)
    }

    fn execute_record_bound(
        &mut self,
        command: &Envelope,
        evidence: &lab_core::records::Evidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(evidence),
            None,
        )
        .map(|(receipt, _)| receipt)
    }

    fn execute_billing_bound(
        &mut self,
        command: &Envelope,
        evidence: &lab_core::billing::BillingEvidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_model(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(evidence),
        )
        .map(|(receipt, _)| receipt)
    }

    fn commit_bound_model(
        &mut self,
        command: &Envelope,
        scientific: Option<&lab_core::science::Evidence>,
        context: Option<&lab_core::context::VerifiedContextEvidence>,
        execution: Option<&lab_core::execution::Evidence>,
        model: Option<&lab_core::models::Evidence>,
        investigator: Option<&lab_core::investigator::Evidence>,
        provider: Option<ProviderCommitEvidence<'_>>,
        tools: Option<&lab_core::investigator_tools::Evidence>,
        experiments: Option<&lab_core::experiments::Evidence>,
        evaluation: Option<&lab_core::evaluation::Evidence>,
        records: Option<&lab_core::records::Evidence>,
        billing: Option<&lab_core::billing::BillingEvidence>,
    ) -> Result<(Receipt, bool), LabError> {
        self.commit_bound_all(
            command,
            scientific,
            context,
            execution,
            model,
            investigator,
            provider,
            tools,
            experiments,
            evaluation,
            records,
            billing,
            None,
            None,
            None,
            None,
        )
    }

    fn execute_handoff_bound(
        &mut self,
        command: &Envelope,
        evidence: &handoff::CommitEvidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_all(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(evidence),
            None,
            None,
            None,
        )
        .map(|(receipt, _)| receipt)
    }

    fn execute_activation_bound(
        &mut self,
        command: &Envelope,
        evidence: &activation::CommitEvidence,
        current_access: Option<&activation::CurrentAccessObservation>,
        replacement_access: Option<&replacement_fence_wire::Verified>,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_all(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(evidence),
            None,
            current_access.map(|observation| {
                TransactionFreshness::new(observation.expires_at(), Some(observation))
            }).or_else(||replacement_access.map(|observation|{
                let mut deadline=TransactionFreshness::new(observation.expires(),None);
                deadline.replacement_access=Some(observation);
                deadline
            })),
        )
        .map(|(r, _)| r)
    }

    fn execute_exposure_bound(
        &mut self,
        command: &Envelope,
        evidence: &exposure::CommitEvidence,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_all(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(evidence),
            None,
        )
        .map(|(r, _)| r)
    }

    fn commit_start_bound(
        &mut self,
        command: &Envelope,
        evidence: &lab_core::execution::Evidence,
        expires: Instant,
        current_access: Option<&activation::CurrentAccessObservation>,
    ) -> Result<(Receipt, bool), LabError> {
        self.commit_start_bound_guarded(command, evidence, expires, current_access, None)
    }
    fn commit_start_bound_guarded(
        &mut self, command: &Envelope, evidence: &lab_core::execution::Evidence,
        expires: Instant, current_access: Option<&activation::CurrentAccessObservation>,
        resource_guard: Option<&existing_host::ResourceSendGuard>,
    ) -> Result<(Receipt, bool), LabError> {
        self.commit_start_with_serial_account(command,evidence,expires,current_access,resource_guard,None,None)
    }
    fn commit_start_with_serial_account(
        &mut self, command:&Envelope,evidence:&lab_core::execution::Evidence,expires:Instant,
        current_access:Option<&activation::CurrentAccessObservation>,resource_guard:Option<&existing_host::ResourceSendGuard>,
        balance:Option<&kimi_issuer::SerialBalance>,
        role_source:Option<&replacement_fence_wire::Verified>,
    ) -> Result<(Receipt,bool),LabError> {
        let mut gate = TransactionFreshness::new(expires, current_access);
        gate.replacement_access=role_source;
        if let lab_core::execution::Evidence::CalibrationStartSource{observed,until,..}=evidence{
            gate.calibration_wall=Some((*observed,*until));
        }
        gate.resource_guard = resource_guard;
        gate.serial_kimi=balance;
        self.commit_bound_all(
            command,
            None,
            None,
            Some(evidence),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(gate),
        )
    }

    fn commit_bound_all(
        &mut self,
        command: &Envelope,
        scientific: Option<&lab_core::science::Evidence>,
        context: Option<&lab_core::context::VerifiedContextEvidence>,
        execution: Option<&lab_core::execution::Evidence>,
        model: Option<&lab_core::models::Evidence>,
        investigator: Option<&lab_core::investigator::Evidence>,
        provider: Option<ProviderCommitEvidence<'_>>,
        tools: Option<&lab_core::investigator_tools::Evidence>,
        experiments: Option<&lab_core::experiments::Evidence>,
        evaluation: Option<&lab_core::evaluation::Evidence>,
        records: Option<&lab_core::records::Evidence>,
        billing: Option<&lab_core::billing::BillingEvidence>,
        handoff: Option<&handoff::CommitEvidence>,
        activation: Option<&activation::CommitEvidence>,
        exposure: Option<&exposure::CommitEvidence>,
        freshness: Option<TransactionFreshness<'_>>,
    ) -> Result<(Receipt, bool), LabError> {
        self.commit_bound_all_with_startup(command, scientific, context, execution, model,
            investigator, provider, tools, experiments, evaluation, records, billing,
            handoff, activation, exposure, freshness, None)
    }

    fn commit_bound_all_with_startup(
        &mut self,
        command: &Envelope,
        scientific: Option<&lab_core::science::Evidence>,
        context: Option<&lab_core::context::VerifiedContextEvidence>,
        execution: Option<&lab_core::execution::Evidence>,
        model: Option<&lab_core::models::Evidence>,
        investigator: Option<&lab_core::investigator::Evidence>,
        provider: Option<ProviderCommitEvidence<'_>>,
        tools: Option<&lab_core::investigator_tools::Evidence>,
        experiments: Option<&lab_core::experiments::Evidence>,
        evaluation: Option<&lab_core::evaluation::Evidence>,
        records: Option<&lab_core::records::Evidence>,
        billing: Option<&lab_core::billing::BillingEvidence>,
        handoff: Option<&handoff::CommitEvidence>,
        activation: Option<&activation::CommitEvidence>,
        exposure: Option<&exposure::CommitEvidence>,
        freshness: Option<TransactionFreshness<'_>>,
        startup: Option<&lab_core::startup_retention::Evidence>,
    ) -> Result<(Receipt, bool), LabError> {
        self.commit_bound_all_with_administrative(command, scientific, context,
            execution, model, investigator, provider, tools, experiments,
            evaluation, records, billing, handoff, activation, exposure,
            freshness, startup, None, None, None)
    }

    fn commit_administrative_control(
        &mut self,
        verified: &admin_registry::VerifiedControl,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_all_with_administrative(
            &verified.command, None, None, None, None, None, None, None, None,
            None, None, None, None, None, None, None, None,
            Some(AdministrativeCommitEvidence::Control(verified)),
            None, None,
        ).map(|(receipt, _)|receipt)
    }

    fn commit_administrative_registry(
        &mut self, verified: &admin_registry_execution::VerifiedRegistryCommand,
    ) -> Result<Receipt, LabError> {
        self.commit_administrative_registry_fresh(verified).map(|(receipt,_)|receipt)
    }

    // Fresh/retained is produced by the same transaction, never caller JSON.
    // The private typed registry start path alone uses it to mint a permit.
    fn commit_administrative_registry_fresh(
        &mut self, verified:&admin_registry_execution::VerifiedRegistryCommand,
    )->Result<(Receipt,bool),LabError>{
        self.commit_bound_all_with_administrative(
            &verified.command, None, None, None, None, None, None, None, None,
            None, None, None, None, None, None, None, None,
            Some(AdministrativeCommitEvidence::Registry(verified)),
            None, None,
        )
    }

    fn commit_provider_storage(
        &mut self,
        verified: &provider_storage::VerifiedProviderStorageCommand,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_all_with_administrative(
            verified.command(), None, None, None, None, None, None, None, None,
            None, None, None, None, None, None, None, None, None, Some(StorageCommitEvidence::Provider(verified)), None,
        ).map(|(receipt, _)| receipt)
    }

    fn commit_reconciliation_observation(
        &mut self, verified: &reconciliation_observation::VerifiedCommand,
    ) -> Result<Receipt, LabError> {
        self.commit_bound_all_with_administrative(
            verified.command(), None, None, None, None, None, None, None, None,
            None, None, None, None, None, None, None, None, None, None, Some(verified),
        ).map(|(receipt, _)| receipt)
    }

    fn commit_bound_all_with_administrative(
        &mut self,
        command: &Envelope,
        scientific: Option<&lab_core::science::Evidence>,
        context: Option<&lab_core::context::VerifiedContextEvidence>,
        execution: Option<&lab_core::execution::Evidence>,
        model: Option<&lab_core::models::Evidence>,
        investigator: Option<&lab_core::investigator::Evidence>,
        provider: Option<ProviderCommitEvidence<'_>>,
        tools: Option<&lab_core::investigator_tools::Evidence>,
        experiments: Option<&lab_core::experiments::Evidence>,
        evaluation: Option<&lab_core::evaluation::Evidence>,
        records: Option<&lab_core::records::Evidence>,
        billing: Option<&lab_core::billing::BillingEvidence>,
        handoff: Option<&handoff::CommitEvidence>,
        activation: Option<&activation::CommitEvidence>,
        exposure: Option<&exposure::CommitEvidence>,
        freshness: Option<TransactionFreshness<'_>>,
        startup: Option<&lab_core::startup_retention::Evidence>,
        administrative: Option<AdministrativeCommitEvidence<'_>>,
        storage_allocation: Option<StorageCommitEvidence<'_>>,
        reconciliation: Option<&reconciliation_observation::VerifiedCommand>,
    ) -> Result<(Receipt, bool), LabError> {
        validate_envelope(command)?;
        let hash = request_hash(command)?;
        if let Some(scope) = &self.calibration_episode {
            scope.check_authoritative_command(command)?;
            if lab_core::calibration_admission::Stage::from_command(command).is_ok() && self.calibration_ticket.is_none() {
                return Err(LabError::Conflict("private calibration ticket has not been bound".into()));
            }
        }
        if let Some(episode) = &self.post_campaign_episode {
            episode.check_command(command)?;
        }
        #[cfg(target_os="linux")]
        if let Some(gate) = &self.gpu_activation_gate {
            gate.validate_command(command)?;
        }
        #[cfg(target_os = "linux")]
        if let Some(gate) = self.gpu_campaign_gate.as_ref().filter(|_| self.post_campaign_episode.is_none() && self.calibration_episode.is_none()) {
            gate.validate_command(command)?;
        }
        if matches!(command.command_type.as_str(),lab_core::olmo_path_window::OPEN|lab_core::olmo_path_window::CLOSE){
            #[cfg(target_os="linux")]
            if self.path_window().is_none(){return Err(LabError::Invalid("GPU path command requires selected physical manager".into()));}
            #[cfg(not(target_os="linux"))]
            return Err(LabError::Invalid("GPU path command requires Linux".into()));
        }
        self.operating_mode.disarm_valid_pause_intent(command);
        // Retained commands never checkpoint or spend another storage allowance.
        // The sole writer lock prevents a different writer changing this receipt
        // between this read and the subsequent transaction.
        if let Some(receipt) = read_receipt(&self.connection, &command.command_id)? {
            if receipt.request_hash != hash {
                return Err(LabError::Conflict("command ID already binds a different request".into()));
            }
            return Ok((receipt, false));
        }
        #[cfg(target_os = "linux")]
        if command.command_type == lab_core::olmo_path_window::OPEN {
            let w=self.path_window().ok_or_else(||storage("missing manager-selected GPU window"))?;
            w.check_fresh_open(command,crate::replacement_fence_wire::utc()?)?;
        }
        // Artifacts are immutable and this Store owns the writer lock. Check bounded
        // scientific inputs before taking SQLite's writer transaction.
        #[cfg(target_os = "linux")]
        if let Some(gate) = self.gpu_campaign_gate.as_ref().filter(|_| self.post_campaign_episode.is_none() && self.calibration_episode.is_none()) {
            gate.check_materials(command, &self.connection, &self.artifacts)?;
        }
        #[cfg(target_os = "linux")]
        self.check_funded_episode_grant(command)?;
        let serial_head=kimi_issuer::serial::prepare_ledger_check(self,command,
            freshness.as_ref().and_then(|f|f.serial_kimi))?;
        match &administrative {
            Some(AdministrativeCommitEvidence::Control(proof)) => proof.check_store(self)?,
            Some(AdministrativeCommitEvidence::Registry(proof)) => proof.check_store(self)?,
            None => {},
        }
        match storage_allocation {
            Some(StorageCommitEvidence::QwenMounted(_))=>{if !lab_core::qwen_mounted_cpu::channel::is_command(&command.command_type){return Err(storage("unexpected mounted CPU capability"));}}
            Some(StorageCommitEvidence::QwenVolume(_))=>{if !lab_core::qwen_volume::is_command(&command.command_type){return Err(storage("unexpected Qwen capability"));}}
            Some(StorageCommitEvidence::CalibrationPhase(proof)) => proof.check_store(self)?,
            Some(StorageCommitEvidence::Provider(proof)) => proof.check_store(self)?,
            Some(StorageCommitEvidence::CalibrationDisposition(proof)) => proof.check_store(self)?,
            Some(StorageCommitEvidence::CalibrationReplacement(proof)) => proof.check_store(self)?,
            Some(StorageCommitEvidence::Calibration(proof)) => proof.check_store(self)?,
            Some(StorageCommitEvidence::OlmoPath(_)) => { if command.command_type!=lab_core::olmo_path_command::TYPE {return Err(storage("Foreign CPU capability"));} }
            Some(StorageCommitEvidence::TinyTerminal) => {
                if std::sync::Arc::strong_count(&self._writer_lock) != 1 {
                    return Err(storage("outstanding publisher prevents Tiny terminal storage closure"));
                }
                let policy = self.operating_policy()?.ok_or_else(|| storage("Tiny storage closure requires selected policy"))?;
                Self::check_policy_result_storage(&self.private_archives,&self.canonical_storage_status()?,&policy)?;
            }
            None => (),
        }
        if let Some(proof) = reconciliation { proof.check_store(self)?; }
        let administrative_mode = self.administrative_runtime.is_some();
        let mut capacity_access = database_capacity_access(command, execution, provider.as_ref(), billing);
        if reconciliation.is_some_and(|proof| proof.is_completion()) {
            capacity_access = database_capacity::Access::Protected;
        }
        if capacity_access == database_capacity::Access::Ordinary
            && restrictive_pause_database_capacity(command, &SqlReader(&self.connection))?
        {
            capacity_access = database_capacity::Access::Protected;
        }
        let capacity_prepared = self.database_capacity.as_ref()
            .map(|guard| guard.prepare_write(&self.connection, capacity_access)).transpose()?;
        #[cfg(feature = "writer-profile")]
        let before_begin = std::time::Instant::now();
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        #[cfg(feature = "writer-profile")]
        let acquired = std::time::Instant::now();
        if let Some(receipt) = read_receipt(&transaction, &command.command_id)? {
            if receipt.request_hash != hash {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok((receipt, false));
        }
        if administrative_mode && administrative.is_none()
            || administrative.is_some() && !self.operating_mode.is_administrative() {
            return Err(LabError::Invalid(
                "administrative Store requires its privately verified control path".into(),
            ));
        }
        if administrative.is_some() {
            if [scientific.is_some(), context.is_some(), execution.is_some(), model.is_some(),
                investigator.is_some(), provider.is_some(), tools.is_some(), experiments.is_some(),
                evaluation.is_some(), records.is_some(), billing.is_some(), handoff.is_some(),
                activation.is_some(), exposure.is_some(), freshness.is_some(), startup.is_some(),
                storage_allocation.is_some(), reconciliation.is_some()].contains(&true)
            { return Err(storage("ambiguous administrative control capability")); }
            match &administrative {
                Some(AdministrativeCommitEvidence::Control(proof)) => {
                    proof.check_resume_epoch(self.operating_mode.pause_intent_epoch())?;
                    proof.check_transaction(command, &read_info(&transaction)?.generation,
                        &SqlReader(&transaction), &transaction)?;
                }
                Some(AdministrativeCommitEvidence::Registry(proof)) => {
                    proof.check_transaction(command, &read_info(&transaction)?.generation,
                        &SqlReader(&transaction), &transaction,
                        self.operating_mode.pause_intent_epoch())?;
                }
                None => unreachable!(),
            }
        }
        // A mode restriction is not a runtime/source capability. It only
        // excludes unrelated new writes; actual typed admissions still own
        // all evidence and the reducers retain their existing authority gates.
        let mode_commit = self.operating_mode.check(
            command,
            &SqlReader(&transaction),
            match &administrative {
                Some(AdministrativeCommitEvidence::Registry(proof)) => Some(proof.execution_evidence()),
                _ => execution,
            },
            [scientific.is_some(), context.is_some(), model.is_some(),
                investigator.is_some(), provider.is_some(), tools.is_some(),
                experiments.is_some(), evaluation.is_some(), records.is_some(),
                billing.is_some(), handoff.is_some(), activation.is_some(),
                exposure.is_some(), startup.is_some(), storage_allocation.is_some(), reconciliation.is_some()].contains(&true),
        )?;
        let info = read_info(&transaction)?;
        if let Some(lab_core::execution::Evidence::CalibrationStartSource{source_head,source_sequence,..})=execution {
            if info.head!=*source_head || info.sequence!=*source_sequence {
                return Err(LabError::Conflict("calibration source observed a different ledger prefix".into()));
            }
        }
        if let Some(scope) = &self.calibration_episode {
            scope.check_new(command, &transaction, &info)?;
        }
        if let Some(episode) = &self.post_campaign_episode {
            episode.check_next(command, &transaction, &info)?;
            if command.command_type == "science.grant" {episode.check_grant_evidence(scientific)?;}
        }
        // BEGIN IMMEDIATE may have waited for a writer. Retained receipts above
        #[cfg(target_os="linux")]
        if let Some(gate) = &self.gpu_activation_gate {
            gate.check_next(command, &info)?;
        }
        #[cfg(target_os = "linux")]
        if let Some(gate) = self.gpu_campaign_gate.as_ref().filter(|_| self.post_campaign_episode.is_none() && self.calibration_episode.is_none()) {
            gate.check_next(command, &transaction, &info)?;
        }
        // stay readable after expiry, but a new transition must still be fresh.
        if serial_head.as_ref().is_some_and(|expected|expected!=&info.head) {
            return Err(LabError::Conflict("Kimi ledger changed before admission; prepare again".into()));
        }
        if let Some(gate) = &freshness {
            gate.check(command, &info.generation)?;
            if let Some(guard)=gate.resource_guard {guard.check_reader(&SqlReader(&transaction),&info.generation,command)?;}
        }
        if command
            .expected_head
            .as_ref()
            .is_some_and(|head| head != &info.head)
        {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        let exposure_reader = SqlReader(&transaction);
        let exposure_checked_at_unix_seconds = match calibration_admission::funded(&exposure_reader,self.calibration_ticket.as_ref(),command) {
            Some(r) => exposure::checked_now(&r, command)?,
            None => exposure::checked_now(&exposure_reader, command)?,
        };
        investigator::check_extension_window(command, &SqlReader(&transaction))?;
        if lab_core::operating_policy::is_command(&command.command_type) {
            let policy: lab_core::operating_policy::Document =
                serde_json::from_value(command.payload.clone()).map_err(storage)?;
            if policy.result_storage.is_some() {
                let status = canonical_storage::status(
                    &self.artifacts, &self.private_artifacts, &self.private_archives, &info.generation,
                )?;
                Self::check_policy_result_storage(&self.private_archives, &status, &policy)?;
                canonical_storage::migration::verify_opening(&transaction, &self.artifacts, &status, &policy)?;
                #[cfg(target_os = "linux")]
                let gpu_storage_epoch = self.gpu_policy_storage_epoch.as_ref()
                    .map(|(before, after)| (before.as_str(), after.as_str()));
                #[cfg(not(target_os = "linux"))]
                let gpu_storage_epoch = None;
                existing_host::resource_closure::validate_retained_policy_allowance(
                    &self.private_archives, &policy, &status.plan, gpu_storage_epoch,
                )?;
            }
        }
        let transition = if let Some(proof) = reconciliation {
            if [scientific.is_some(), context.is_some(), execution.is_some(), model.is_some(),
                investigator.is_some(), provider.is_some(), tools.is_some(), experiments.is_some(),
                evaluation.is_some(), records.is_some(), billing.is_some(), handoff.is_some(),
                activation.is_some(), exposure.is_some(), freshness.is_some(), startup.is_some(),
                administrative.is_some(), storage_allocation.is_some()].contains(&true) {
                return Err(storage("ambiguous finite observation capability"));
            }
            proof.transition(command, &SqlReader(&transaction), &info.generation)?
        } else if let Some(proof) = storage_allocation {
            if [scientific.is_some(), context.is_some(), execution.is_some(), model.is_some(),
                investigator.is_some(), provider.is_some(), tools.is_some(), experiments.is_some(),
                evaluation.is_some(), records.is_some(), billing.is_some(), handoff.is_some(),
                activation.is_some(), exposure.is_some(), freshness.is_some(), startup.is_some(),
                administrative.is_some()].contains(&true) {
                return Err(storage("ambiguous provider storage capability"));
            }
            match proof {
                StorageCommitEvidence::OlmoPath(proof) => proof.transition(command,&SqlReader(&transaction),&info.generation)?,
                StorageCommitEvidence::Provider(proof) => proof.transition(command,&SqlReader(&transaction),&info.generation)?,
                StorageCommitEvidence::QwenMounted(source)=>qwen_mounted::commit(command,source,&transaction,&self.private_archives,&info)?,
                StorageCommitEvidence::QwenVolume(source)=>qwen_volume::commit(command,source,&transaction,&info)?,
                StorageCommitEvidence::CalibrationPhase(proof) => proof.transition(command,&SqlReader(&transaction),&info.generation)?,
                StorageCommitEvidence::CalibrationDisposition(proof) => proof.transition(command,&SqlReader(&transaction),&info.generation)?,
                StorageCommitEvidence::CalibrationReplacement(proof) => proof.transition(command,&SqlReader(&transaction),&info.generation)?,
                StorageCommitEvidence::Calibration(proof) => proof.transition(command,&SqlReader(&transaction),&info.generation)?,
                StorageCommitEvidence::TinyTerminal => canonical_storage::terminal::transition(command,&SqlReader(&transaction),
                    &self.artifacts,&transaction,&info.generation,None)?,
            }
        } else if let Some(proof) = &administrative {
            match proof {
                AdministrativeCommitEvidence::Control(proof) =>
                    proof.transition(command, &info.generation, &SqlReader(&transaction), &self.private_archives)?,
                AdministrativeCommitEvidence::Registry(proof) =>
                    proof.transition(command, &info.generation, &SqlReader(&transaction), &self.artifacts, &self.private_archives)?,
            }
        } else if let Some(evidence) = startup {
            if [scientific.is_some(), context.is_some(), execution.is_some(), model.is_some(),
                investigator.is_some(), provider.is_some(), tools.is_some(), experiments.is_some(),
                evaluation.is_some(), records.is_some(), billing.is_some(), handoff.is_some(),
                activation.is_some(), exposure.is_some(), freshness.is_some()].contains(&true) {
                return Err(storage("ambiguous startup custody capability"));
            }
            if evidence.retained.document.generation != info.generation
                || evidence.retained.document.observed_sequence > info.sequence {
                return Err(storage("startup custody generation or context differs"));
            }
            lab_core::startup_retention::decide(command, &SqlReader(&transaction), evidence)?
        } else if let Some(evidence) = exposure {
            if [
                scientific.is_some(),
                context.is_some(),
                execution.is_some(),
                model.is_some(),
                investigator.is_some(),
                provider.is_some(),
                tools.is_some(),
                experiments.is_some(),
                evaluation.is_some(),
                records.is_some(),
                billing.is_some(),
                handoff.is_some(),
                activation.is_some(),
            ]
            .contains(&true)
            {
                return Err(storage("ambiguous exposure verification capability"));
            }
            lab_core::exposure::decide(command, &SqlReader(&transaction), &evidence.evidence)?
        } else if let Some(evidence) = activation {
            if [
                scientific.is_some(),
                context.is_some(),
                execution.is_some(),
                model.is_some(),
                investigator.is_some(),
                provider.is_some(),
                tools.is_some(),
                experiments.is_some(),
                evaluation.is_some(),
                records.is_some(),
                billing.is_some(),
                handoff.is_some(),
            ]
            .contains(&true)
            {
                return Err(storage("ambiguous operational capability"));
            }
            lab_core::activation::decide(command, &SqlReader(&transaction), &evidence.evidence)?
        } else if let Some(evidence) = handoff {
            if info.sequence != 0
                || info.head != genesis(&info.generation)?
                || evidence.evidence.document.target_generation != info.generation
                || [
                    scientific.is_some(),
                    context.is_some(),
                    execution.is_some(),
                    model.is_some(),
                    investigator.is_some(),
                    provider.is_some(),
                    tools.is_some(),
                    experiments.is_some(),
                    evaluation.is_some(),
                    records.is_some(),
                    billing.is_some(),
                ]
                .contains(&true)
            {
                return Err(LabError::Conflict(
                    "handoff requires exclusive empty target generation".into(),
                ));
            }
            handoff::transition(command, &SqlReader(&transaction), evidence)?
        } else {
            match (
                scientific,
                context,
                execution,
                model,
                investigator,
                provider,
                tools,
                experiments,
                evaluation,
                records,
                billing,
            ) {
                (Some(evidence), None, None, None, None, None, None, None, None, None, None) => {
                    lab_core::science::decide(command, &SqlReader(&transaction), evidence)?
                }
                (None, Some(evidence), None, None, None, None, None, None, None, None, None) => {
                    context::verify_director_sources(&transaction, command, &evidence.bindings)?;
                    lab_core::context::decide(command, &SqlReader(&transaction), evidence)?
                }
                (None, None, Some(evidence), None, None, None, None, None, None, None, None) => {
                    let reader = SqlReader(&transaction);
                    // Check new admissions without changing replay of retained events.
                    if let lab_core::execution::Evidence::Cost { document, .. } = evidence {
                        use lab_core::execution::AttemptStatus;
                        let (_, attempt) = lab_core::execution::attempt(&reader, &document.attempt_id)?;
                        if matches!(attempt.status, AttemptStatus::Queued | AttemptStatus::Dispatching) {
                            return Err(LabError::Conflict(
                                "cost observation requires a consumed attempt".into(),
                            ));
                        }
                    }
                    calibration_admission::decide(command, &reader, evidence, &info.generation, self.calibration_ticket.as_ref())?
                }
                (None, None, None, Some(evidence), None, None, None, None, None, None, None) => {
                    lab_core::models::decide(command, &SqlReader(&transaction), evidence)?
                }
                (None, None, None, None, Some(evidence), None, None, None, None, None, None) => {
                    lab_core::investigator::decide(command, &SqlReader(&transaction), evidence)?
                }
                (None, None, None, None, None, Some(evidence), None, None, None, None, None) => {
                    match evidence {
                        ProviderCommitEvidence::Collection(evidence) =>
                            lab_core::provider::decide(command, &SqlReader(&transaction), evidence)?,
                        ProviderCommitEvidence::Unsent(proof) =>
                            provider_unsent::transition(proof, command, &SqlReader(&transaction),
                                &info.generation, &transaction, &self.artifacts)?,
                        ProviderCommitEvidence::Correction(binding) =>
                            provider_correction::transition(command, &SqlReader(&transaction), binding,
                                &self.private_artifacts, &self.artifacts, &info.generation, &transaction)?,
                    }
                }
                (None, None, None, None, None, None, Some(evidence), None, None, None, None) => {
                    lab_core::investigator_tools::decide(
                        command,
                        &SqlReader(&transaction),
                        evidence,
                    )?
                }
                (None, None, None, None, None, None, None, Some(evidence), None, None, None) => {
                    lab_core::experiments::decide(command, &SqlReader(&transaction), evidence)?
                }
                (None, None, None, None, None, None, None, None, None, None, None) => {
                    if command.command_type == lab_core::development_draw::COMMAND {
                        development_draw::allocate(command, &SqlReader(&transaction), &transaction, &info.generation, info.sequence)?
                    } else {
                        if command.command_type == "message.set_topic" {
                            if let (Some(session), Some(message)) = (command.payload["session_id"].as_str(), command.payload["message_id"].as_str()) {
                                message_topic::source(&transaction, session, message)?;
                            }
                        }
                        if command.command_type == "queue.return" {
                            if let Some(item) = command.payload["item_id"].as_str() {
                                episode_progress::check_local_order_return(&transaction, item)?;
                            }
                        }
                        decide(command, &SqlReader(&transaction))?
                    }
                }
                (None, None, None, None, None, None, None, None, Some(evidence), None, None) => {
                    lab_core::evaluation::decide(command, &SqlReader(&transaction), evidence)?
                }
                (None, None, None, None, None, None, None, None, None, Some(evidence), None) => {
                    lab_core::records::decide(command, &SqlReader(&transaction), evidence)?
                }
                (None, None, None, None, None, None, None, None, None, None, Some(evidence)) => {
                    lab_core::billing::decide(command, &SqlReader(&transaction), evidence)?
                }
                _ => return Err(storage("ambiguous verification capability")),
            }
        };
        development_draw::check_transition(&SqlReader(&transaction), &self.artifacts, &transition)?;
        let sequence = info
            .sequence
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| storage("sequence exhausted"))?;
        #[cfg(target_os="linux")]
        let olmo_gpu_funding_opening=self.gpu_campaign_gate.as_ref().and_then(|g|g.finance_opening(command));
        #[cfg(not(target_os="linux"))]
        let olmo_gpu_funding_opening:Option<lab_core::olmo_funding::Opening>=None;
        if let Some(marker)=&olmo_gpu_funding_opening { marker.check_open(command,sequence,&info.head)?; }
        let event = Event {
            schema_version: SCHEMA_VERSION,
            generation: info.generation,
            sequence,
            previous_head: info.head,
            request_hash: hash.clone(),
            command: command.clone(),
            writes: transition.writes,
            outcome: transition.outcome,
            handoff_origin_sha256: handoff.map(|evidence| evidence.origin_sha256.clone()),
            activation_origin_sha256: activation.map(|evidence| evidence.origin_sha256.clone()),
            exposure_origin_sha256: exposure.map(|evidence| evidence.origin_sha256.clone()),
            exposure_checked_at_unix_seconds,
            olmo_gpu_funding_opening,
            administrative_control_origin_sha256: match &administrative {
                Some(AdministrativeCommitEvidence::Control(p)) => Some(p.origin_sha256().into()), _ => None,
            },
            administrative_registry_origin_sha256: match &administrative {
                Some(AdministrativeCommitEvidence::Registry(p)) => Some(p.origin_sha256().into()), _ => None,
            },
        };
        let event_json = encoded(&event)?;
        let head = event_hash(event_json.as_bytes());
        transaction.execute("INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head) VALUES(?1,?2,?3,?4,?5,?6)",
            params![integer(sequence)?,command.command_id,hash,event.previous_head,event_json,head]).map_err(storage)?;
        let mut seen = BTreeSet::new();
        for entity in &event.writes {
            if !seen.insert(&entity.key) {
                return Err(storage("duplicate transition write"));
            }
            let previous = read_entity(&transaction, &entity.key)?;
            let expected = previous.as_ref().map_or(Ok(1), |p| {
                p.version
                    .checked_add(1)
                    .ok_or_else(|| storage("version exhausted"))
            })?;
            if entity.version != expected {
                return Err(storage("invalid transition version"));
            }
            transaction.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(key) DO UPDATE SET kind=excluded.kind,version=excluded.version,data_json=excluded.data_json,updated_sequence=excluded.updated_sequence",
                params![entity.key,entity.kind,integer(entity.version)?,encoded(&entity.data)?,integer(sequence)?]).map_err(storage)?;
            project(&transaction, entity, sequence)?;
            episode_progress::project_index(&transaction, entity, sequence)?;
        }
        let receipt = Receipt {
            command_id: command.command_id.clone(),
            request_hash: hash,
            sequence,
            head: head.clone(),
            outcome: event.outcome,
        };
        transaction.execute("INSERT INTO command_receipts(command_id,request_hash,sequence,head,outcome_json) VALUES(?1,?2,?3,?4,?5)",
            params![receipt.command_id,receipt.request_hash,integer(sequence)?,receipt.head,encoded(&receipt.outcome)?]).map_err(storage)?;
        transaction
            .execute(
                "UPDATE store_meta SET sequence=?1,head=?2 WHERE singleton=1",
                params![integer(sequence)?, head],
            )
            .map_err(storage)?;
        episode_progress::advance_index(&transaction, &head)?;
        // Any expiry after acquisition/reduction/writes drops this transaction
        // without committing its event, projections, receipt or head.
        if let Some(gate) = &freshness {
            gate.check(command, &event.generation)?; if let Some(guard)=gate.resource_guard {guard.check_reader(&SqlReader(&transaction),&event.generation,command)?;}
        }
        if let Some(proof) = &administrative {
            match proof {
                AdministrativeCommitEvidence::Control(proof) => {
                    proof.check_resume_epoch(self.operating_mode.pause_intent_epoch())?;
                    proof.check_transaction(command, &event.generation, &SqlReader(&transaction), &transaction)?;
                }
                AdministrativeCommitEvidence::Registry(proof) => {
                    proof.check_transaction(command, &event.generation, &SqlReader(&transaction), &transaction,
                        self.operating_mode.pause_intent_epoch())?;
                }
            }
        }
        if let (Some(guard), Some(prepared)) = (&self.database_capacity, &capacity_prepared) {
            guard.check_before_commit(&transaction, prepared)?;
        }
        // Capacity checks may read storage; recheck owned guards and sample time
        // once more immediately before the authoritative commit.
        if let Some(gate) = &freshness { gate.check(command, &event.generation)?; if let Some(guard)=gate.resource_guard {guard.check_reader(&SqlReader(&transaction),&event.generation,command)?;} }
        #[cfg(feature = "writer-profile")]
        let before_commit = std::time::Instant::now();
        transaction.commit().map_err(storage)?;
        #[cfg(feature = "writer-profile")]
        {
            let committed = std::time::Instant::now();
            self.profiled_commit = Some(TransactionIntervals {
                begin: acquired - before_begin,
                body: before_commit - acquired,
                commit: committed - before_commit,
            });
        }
        // Only a fresh acknowledged canonical commit updates this process's
        // restrictive latch. Retained receipts and every failure return above.
        self.operating_mode.committed(mode_commit);
        Ok((receipt, true))
    }

    pub fn info(&self) -> Result<StoreInfo, LabError> {
        read_info(&self.connection)
    }

    /// Explicit mechanical capacity installation under the existing sole writer.
    /// This neither grants dispatch nor claims physically reserved disk space.
    pub fn install_database_capacity(
        &mut self, profile: &database_capacity::Profile,
    ) -> Result<database_capacity::Status, LabError> {
        if self.database_capacity.is_some() {
            return Err(LabError::Conflict("database capacity already installed".into()));
        }
        let info = self.info()?;
        let paused = self.entity("lab:control")?
            .is_some_and(|value| value.data.get("paused").and_then(Value::as_bool) == Some(true));
        let path = PathBuf::from(self.connection.path()
            .ok_or_else(|| storage("database path unavailable"))?);
        let guard = database_capacity::Guard::install(&path, &self.connection, profile,
            &info.generation, &info.head, paused)?;
        let status = guard.status(&self.connection)?;
        self.database_capacity = Some(guard);
        Ok(status)
    }

    /// Read-only: no checkpoint, installation, page-limit change or repair.
    pub fn database_capacity_status(&self) -> Result<Option<database_capacity::Status>, LabError> {
        self.database_capacity.as_ref().map(|guard| guard.status(&self.connection)).transpose()
    }
    /// Current policy and activation binding only; this read grants no start.
    pub fn operating_policy(&self) -> Result<Option<lab_core::operating_policy::Document>, LabError> {
        lab_core::operating_policy::current(&SqlReader(&self.connection))
    }
    pub fn operating_policy_inspection(&self) -> Result<Value, LabError> {
        lab_core::operating_policy::inspect(&SqlReader(&self.connection))
    }

    pub fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        // Episode instructions may cite revoked evidence. Only the scoped view
        // can disclose them after it rechecks the current source grants.
        if key.starts_with("episode_action:") || key.starts_with("episode_followup:") {
            return Ok(None);
        }
        read_entity(&self.connection, key)
    }
    /// Bounded version lookup for administrative registry CAS. No scientific
    /// contents or existence information from other record families is exposed.
    pub fn registry_entity_version(&self, key: &str) -> Result<u64, LabError> {
        let (kind,id)=key.split_once(':').ok_or_else(||LabError::Invalid("invalid administrative key".into()))?;
        lab_core::validate_id(id)?;
        if !matches!(kind,"lab"|"authority_handoff_current"|"authority_handoff"|"authority_activation_current"
            |"inherited_exposure_current"|"inherited_exposure"|"budget"|"reserved_paid_enrollment"|"reserved_paid_revocation"
            |"reserved_paid_usage"|"admin_registry_owner"|"admin_registry_scope"|"reserved_paid_scope"|"execution_scope"
            |"operational_scope"|"execution_spec"|"execution"|"operational_execution"|"attempt"|"resource_capacity"
            |"worker"|"admin_registry_active"|"admin_registry_observation"|"admin_registry_original_observation"
            |"admin_registry_retirement") {
            return Err(LabError::Invalid("unavailable administrative record kind".into()));
        }
        let version:Option<i64>=self.connection.query_row("SELECT version FROM entities WHERE key=?1",[key],|row|row.get(0))
            .optional().map_err(storage)?;
        u64::try_from(version.unwrap_or(0)).map_err(|_|LabError::Storage("invalid administrative record version".into()))
    }
    /// Owner HTTP reads check current access to derived scientific records.
    pub fn visible_entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        let Some(entity) = self.entity(key)? else { return Ok(None) };
        if entity.kind == "investigator_tool_batch" && entity.data["calls"].as_array().is_some_and(|calls|
            calls.iter().any(|call| call["action"]["kind"] == "propose_message_topic")) {
            // The proposal depends on current access to the initial request's context.
            return Ok(None);
        }
        if matches!(entity.kind.as_str(), "investigation_prediction" | "development_draw" | "round_prediction" | "round_draw"
            | "development_draw_target" | "development_draw_seed")
            && !lab_core::episode::forecast::visible(&SqlReader(&self.connection), &entity)?
        {
            return Ok(None);
        }
        Ok(Some(entity))
    }
    pub fn episode_followup(&self, session: &str, inv: &str, id: &str) -> Result<Entity, LabError> {
        lab_core::episode::followup(&SqlReader(&self.connection), session, inv, id)
    }
    pub fn episode_evidence(
        &self, generation: &str, session: &str, inv: &str, grant: &str, version: u64,
    ) -> Result<lab_core::science::GrantData, LabError> {
        if self.info()?.generation != generation {
            return Err(LabError::Conflict("episode belongs to another authority generation".into()));
        }
        lab_core::episode::evidence(&SqlReader(&self.connection), session, inv, grant, version)
    }
    /// Read under the owner router's shared Store lock, without a command or receipt.
    pub fn episode_return(&self, session: &str, investigation: &str) -> Result<Value, LabError> {
        let info = self.info()?;
        let episode = lab_core::episode::view(&SqlReader(&self.connection), session, investigation)?;
        let source = episode["authored_next_action"]["record"]["source_record_id"]
            .as_str()
            .map(|id| self.record_view(id))
            .transpose()?;
        Ok(json!({"schema": "episode-return/1", "generation": info.generation, "head": info.head,
                  "read_only": true, "episode": episode, "source_record": source,
                  "progress": self.episode_progress(session, investigation, None)?}))
    }
    pub fn receipt(&self, id: &str) -> Result<Option<Receipt>, LabError> {
        read_receipt(&self.connection, id)
    }

    pub fn next_ready(&self, limit: usize) -> Result<Vec<Entity>, LabError> {
        check_limit(limit)?;
        let mut stmt = self
            .connection
            .prepare(
                "SELECT e.key,e.kind,e.version,e.data_json FROM queue_current q
             JOIN investigation_current i ON i.key=q.investigation_key
             JOIN entities e ON e.key=q.key
             WHERE q.status IN ('queued','prepared') AND q.unresolved_dependencies=0
               AND i.mode='execution' AND i.accepted_plan_sha256 IS NOT NULL
               AND COALESCE((SELECT paused FROM lab_control WHERE singleton=1),0)=0
             ORDER BY q.created_sequence LIMIT ?1",
            )
            .map_err(storage)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    unsigned(r, 2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(storage)?;
        rows.map(|r| {
            let (key, kind, version, data) = r.map_err(storage)?;
            Ok(Entity {
                key,
                kind,
                version,
                data: decode_record_json(data.as_bytes()).map_err(storage)?,
            })
        })
        .collect()
    }

    pub fn messages(
        &self,
        session_id: &str,
        after: u64,
        limit: usize,
    ) -> Result<Vec<Entity>, LabError> {
        Ok(self.messages_page(session_id, after, limit)?.items)
    }

    pub fn messages_page(
        &self,
        session_id: &str,
        after: u64,
        limit: usize,
    ) -> Result<MessagePage, LabError> {
        check_limit(limit)?;
        if !valid_id(session_id) {
            return Err(LabError::Invalid("invalid session ID".into()));
        }
        let session_key = format!("session:{session_id}");
        if read_entity(&self.connection, &session_key)?.is_none() {
            return Err(LabError::NotFound("session not found".into()));
        }
        let mut stmt = self
            .connection
            .prepare(
                "SELECT e.key,e.kind,e.version,e.data_json,m.created_sequence FROM message_index m
             JOIN entities e ON e.key=m.message_key WHERE m.session_key=?1 AND m.created_sequence>?2
             ORDER BY m.created_sequence LIMIT ?3",
            )
            .map_err(storage)?;
        let rows = stmt
            .query_map(
                params![session_key, integer(after)?, (limit + 1) as i64],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        unsigned(r, 2)?,
                        r.get::<_, String>(3)?,
                        unsigned(r, 4)?,
                    ))
                },
            )
            .map_err(storage)?;
        let mut items = Vec::new();
        let mut next_cursor = after;
        let mut has_more = false;
        for row in rows {
            let (key, kind, version, data, sequence) = row.map_err(storage)?;
            if items.len() == limit {
                has_more = true;
                break;
            }
            items.push(Entity {
                key,
                kind,
                version,
                data: decode_record_json(data.as_bytes()).map_err(storage)?,
            });
            next_cursor = sequence;
        }
        Ok(MessagePage {
            items,
            next_cursor,
            has_more,
        })
    }

    pub fn verify(&self) -> Result<(), LabError> {
        verify_connection(
            &self.connection,
            &self.artifacts,
            &self.private_artifacts,
            &self.private_archives,
        )?;
        self.audit_olmo_setup_origin()?;
        episode_progress::verify_index(&self.connection)
    }

    /// Classification is checked independently of physical custody: uploading
    /// a second copy cannot make a known private provider artifact public.
    pub fn require_public_artifact(&self, sha256: &str) -> Result<(), LabError> {
        lab_core::validate_digest(sha256)?;
        lab_core::provider::require_not_private(&SqlReader(&self.connection), sha256)
    }

    pub fn require_artifact_upload(&self, sha256: &str, size_bytes: u64) -> Result<(), LabError> {
        if let Some(scope) = &self.calibration_episode {
            scope.check_upload(sha256, size_bytes)?;
        }
        if let Some(episode) = &self.post_campaign_episode {
            episode.check_upload(&self.connection, sha256, size_bytes)?;
        }
        self.require_public_artifact(sha256)?;
        if let Some(marker) = self.entity(&format!("provider_restricted_artifact:{sha256}"))? {
            if marker.data["size_bytes"] != size_bytes {
                return Err(LabError::Conflict("artifact size differs from the retained classification".into()));
            }
        }
        Ok(())
    }

    /// Owner custody of bytes does not override a derived artifact's source grants.
    pub fn require_readable_artifact(&self, sha256: &str) -> Result<(), LabError> {
        lab_core::disclosure::require_unscoped_owner_read(&SqlReader(&self.connection), sha256)
    }
}

fn check_limit(limit: usize) -> Result<(), LabError> {
    if !(1..=100).contains(&limit) {
        return Err(LabError::Invalid("limit must be 1..100".into()));
    }
    Ok(())
}

// Full verification is implemented below; it is never called by a normal read.
fn verify_connection(
    connection: &Connection,
    artifacts: &lab_artifacts::ArtifactStore,
    private_artifacts: &lab_artifacts::ArtifactStore,
    private_archives: &lab_artifacts::ArchiveStore,
) -> Result<(), LabError> {
    verify_connection_with_progress(connection, artifacts, private_artifacts, private_archives, None, |_, _| {})
}

fn verify_connection_with_progress(
    connection: &Connection,
    artifacts: &lab_artifacts::ArtifactStore,
    private_artifacts: &lab_artifacts::ArtifactStore,
    private_archives: &lab_artifacts::ArchiveStore,
    sealed: Option<&canonical_storage::SealedStorage>,
    mut progress: impl FnMut(&'static str, Option<u64>),
) -> Result<(), LabError> {
    progress("sqlite_integrity", None);
    check_schema(connection)?;
    let transaction = connection.unchecked_transaction().map_err(storage)?;
    let integrity: String = transaction
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(storage)?;
    if integrity != "ok" {
        return Err(storage("SQLite integrity failure"));
    }
    let has_fk_failure = transaction
        .prepare("PRAGMA foreign_key_check")
        .map_err(storage)?
        .query([])
        .map_err(storage)?
        .next()
        .map_err(storage)?
        .is_some();
    if has_fk_failure {
        return Err(storage("foreign-key integrity failure"));
    }
    let info = read_info(&transaction)?;
    let mut state = MemoryState {
        operator_profile: transaction
            .query_row(
                "SELECT json_extract(event_json, '$.command.payload.original.workspace_name') FROM events WHERE json_extract(event_json, '$.command.type')='olmo_setup.observe' LIMIT 1",
                [],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(storage)?
            .flatten(),
        ..MemoryState::default()
    };
    let mut expected_head = genesis(&info.generation)?;
    let mut sequence = 0u64;
    let mut stmt=transaction.prepare("SELECT sequence,command_id,request_hash,previous_head,event_json,head FROM events ORDER BY sequence").map_err(storage)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                unsigned(r, 0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })
        .map_err(storage)?;
    for row in rows {
        progress("history_event", sequence.checked_add(1));
        let (stored_sequence, id, hash, previous_head, bytes, head) = row.map_err(storage)?;
        let event: Event =
            serde_json::from_value(decode_record_json(bytes.as_bytes()).map_err(storage)?)
                .map_err(storage)?;
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| storage("invalid sequence"))?;
        if event.schema_version != SCHEMA_VERSION
            || event.generation != info.generation
            || event.sequence != sequence
            || stored_sequence != sequence
            || event.command.command_id != id
            || event.request_hash != hash
            || event.previous_head != expected_head
            || previous_head != expected_head
            || encoded(&event)? != bytes
            || event_hash(bytes.as_bytes()) != head
            || request_hash(&event.command)? != hash
        {
            return Err(storage("event chain mismatch"));
        }
        if event
            .command
            .expected_head
            .as_ref()
            .is_some_and(|h| h != &expected_head)
        {
            return Err(storage("historical head precondition failed"));
        }
        if event.handoff_origin_sha256.is_some()
            != lab_core::handoff::is_command(&event.command.command_type)
        {
            return Err(storage("handoff origin attribution differs from command"));
        }
        if event.activation_origin_sha256.is_some()
            != lab_core::activation::is_command(&event.command.command_type)
        {
            return Err(storage("operational origin attribution differs"));
        }
        if event.exposure_origin_sha256.is_some()
            != lab_core::exposure::is_command(&event.command.command_type)
        {
            return Err(storage("exposure origin attribution differs"));
        }
        if event.administrative_control_origin_sha256.is_some()
            && event.command.command_type != "lab.pause"
        {
            return Err(storage("administrative control origin attribution differs"));
        }
        if event.administrative_control_origin_sha256.is_some()
            && event.administrative_registry_origin_sha256.is_some() {
            return Err(storage("ambiguous administrative origin attribution"));
        }
        if let Some(marker)=&event.olmo_gpu_funding_opening {
            marker.check_open(&event.command,sequence,&event.previous_head)?;
        }
        exposure::replay_time(
            &state,
            &event.command,
            event.exposure_checked_at_unix_seconds,
        )?;
        let decided = if let Some(origin) = &event.administrative_control_origin_sha256 {
            admin_registry::replay_control(&event.command, &state, private_archives,
                &info.generation, origin)
        } else if let Some(origin) = &event.administrative_registry_origin_sha256 {
            admin_registry_execution::replay_registry(&event.command, &state, artifacts,
                private_archives, &info.generation, origin)
        } else if lab_core::qwen_mounted_cpu::channel::is_command(&event.command.command_type){
            qwen_mounted::replay(&event,&state,&transaction,private_archives)
        } else if lab_core::qwen_volume::is_command(&event.command.command_type){
            qwen_volume::replay(&event,&state,&transaction,private_archives)
        } else if event.command.command_type==lab_core::olmo_path_command::TYPE {
            olmo_path_supervisor::replay(&event.command,&state,private_archives,&transaction,&info.generation)
        } else if lab_core::olmo_image_cpu::is_command(&event.command.command_type) {
            provisioning::olmo_status::cpu::replay(&event.command, &state, private_archives, &transaction, &event.writes)
        } else if lab_core::olmo_import_archive::is_command(&event.command.command_type) {
            provisioning::olmo_status::archive::replay(&event.command, &state, private_archives, &transaction, &event.writes)
        } else if lab_core::olmo_import_status::is_command(&event.command.command_type) {
            provisioning::olmo_status::replay(&event.command, &state, private_archives, &transaction, &event.writes)
        } else if lab_core::olmo_setup::is_command(&event.command.command_type) {
            lab_core::olmo_setup::decide(&event.command,&state)
        } else if lab_core::reconciliation_observation::is_command(&event.command.command_type) {
            reconciliation_observation::replay(&event.command, &state, artifacts, private_artifacts,
                private_archives, &info.generation, sealed)
        } else if event.command.command_type == lab_core::operating_policy::result_storage::closure::COMMAND {
            canonical_storage::terminal::transition(&event.command,&state,artifacts,&transaction,&info.generation,
                sealed.map(|storage| &storage.artifacts))
        } else if lab_core::provider_storage::is_command(&event.command.command_type)
            || event.command.command_type == lab_core::provider_storage::CLOSE_COMMAND {
            provider_storage::replay(&event.command, &state, artifacts, private_artifacts,
                private_archives, &info.generation, sealed)
        } else if lab_core::startup_retention::is_command(&event.command.command_type) {
            startup_retention::replay(&event.command, &state, private_archives,
                &transaction, &info.generation, sequence - 1)
        } else if lab_core::exposure::is_command(&event.command.command_type) {
            exposure::replay(
                &event.command,
                &state,
                &info.generation,
                event
                    .exposure_origin_sha256
                    .as_deref()
                    .ok_or_else(|| storage("exposure origin missing"))?,
                private_archives,
            )
        } else if lab_core::activation::is_command(&event.command.command_type) {
            activation::replay(
                &event.command,
                &state,
                &info.generation,
                event
                    .activation_origin_sha256
                    .as_deref()
                    .ok_or_else(|| storage("operational origin missing"))?,
                private_artifacts,
                private_archives,
            )
        } else if lab_core::handoff::is_command(&event.command.command_type) {
            if sequence != 1 {
                return Err(storage("handoff was not first event"));
            }
            handoff::replay(
                &event.command,
                &state,
                &info.generation,
                event
                    .handoff_origin_sha256
                    .as_deref()
                    .ok_or_else(|| storage("handoff origin missing"))?,
                private_artifacts,
                private_archives,
            )
        } else if lab_core::billing::is_command(&event.command.command_type) {
            billing::replay(
                &event.command,
                &state,
                artifacts,
                private_artifacts,
                &transaction,
                &info.generation,
            )
        } else if lab_core::science::is_command(&event.command.command_type) {
            scientific::replay(&event.command, &state, artifacts)
        } else if lab_core::context::is_command(&event.command.command_type) {
            context::replay(&event.command, &event.writes, &state, artifacts)
        } else if lab_core::records::is_command(&event.command.command_type) {
            records::replay(&event.command, &state, artifacts)
        } else if event.command.command_type == sandbox::calibration_phases::COMMAND {
            sandbox::calibration_phases::replay(&event,&state,&transaction,artifacts,private_artifacts,private_archives)
        } else if event.command.command_type==lab_core::calibration_replacement::COMMAND{
            calibration_replacement::replay(&event,&state,artifacts,private_artifacts,private_archives)
        } else if lab_core::calibration_disposition::is_command(&event.command.command_type){
            calibration_disposition::replay(&event,&state,&transaction,private_archives)
        } else if event.command.command_type == lab_core::calibration_collection::COMMAND {
            sandbox::calibration_collection::replay(&event,&state,&transaction,artifacts,private_artifacts,private_archives)
        } else if lab_core::evaluation::is_command(&event.command.command_type) {
            evaluation::replay(&event.command, &state, artifacts, private_archives)
        } else if lab_core::models::is_command(&event.command.command_type) {
            models::replay(&event.command, &state, artifacts, private_archives)
        } else if lab_core::investigator::is_command(&event.command.command_type) {
            investigator::replay(&event.command, &state, artifacts, private_artifacts)
        } else if lab_core::experiments::is_command(&event.command.command_type) {
            experiments::replay(&event.command, &state, artifacts, private_archives)
        } else if lab_core::investigator_tools::is_command(&event.command.command_type) {
            investigator_tools::replay(&event.command, &state, artifacts, private_artifacts, private_archives)
        } else if event.command.command_type == lab_core::provider::CANCEL_UNSENT {
            let request = lab_core::provider::cancel_unsent_request(&event.command)?;
            let proof = private_archives.read(&request.proof_sha256).map_err(storage)?;
            provider_unsent::transition(&proof, &event.command, &state, &info.generation,
                &transaction, artifacts)
        } else if event.command.command_type == lab_core::provider::CORRECT_COLLECTION {
            let request = lab_core::provider::correct_collection_request(&event.command)?;
            let entity = event.writes.iter()
                .find(|e| e.key == format!("provider_collection:{}", request.collection_id))
                .ok_or_else(|| storage("corrected provider collection missing"))?;
            let corrected: lab_core::provider::CollectionData = serde_json::from_value(entity.data.clone()).map_err(storage)?;
            provider_correction::transition(&event.command, &state, &corrected.binding,
                private_artifacts, artifacts, &info.generation, &transaction)
        } else if lab_core::provider::is_command(&event.command.command_type) {
            provider::replay(
                &event.command,
                &event.writes,
                &state,
                artifacts,
                private_artifacts,
                &transaction,
                &info.generation,
            )
        } else if lab_core::execution::is_command(&event.command.command_type) {
            if event.command.command_type == lab_core::sandbox::NATIVE_BOOTSTRAP_PREPARE {
                sandbox::native_create::replay_preparation(&event.command, &state, &transaction,
                    artifacts, private_artifacts, &info.generation, sequence - 1)
            } else if event.command.command_type == lab_core::sandbox::NATIVE_CREATE_CUSTODY {
                sandbox::native_create::replay_create_custody(&event.command, &state, &transaction,
                    artifacts, private_artifacts,private_archives, &info.generation, sequence - 1)
            } else if event.command.command_type=="olmo_fixture.report_scope" {
                #[cfg(feature="olmo-probe-rehearsal")]
                {olmo_report_fixture::replay(&event.command,&state,private_artifacts,&info.generation)}
                #[cfg(not(feature="olmo-probe-rehearsal"))]
                {Err(LabError::Invalid("Generated rehearsal unavailable".into()))}
            } else if event.command.command_type==lab_core::sandbox::OLMO_SCOPE {
                sandbox::olmo_scope::replay(&event.command,&state,&transaction,artifacts,private_artifacts,private_archives)
            } else if event.command.command_type==lab_core::sandbox::OLMO_REPORT {
                sandbox::olmo_publication::replay(&event.command,&state,private_artifacts)
            } else if event.command.command_type==lab_core::sandbox::OLMO_STDIN_OBSERVE {
                sandbox::olmo_bootstrap::replay_observation(&event.command,&state,&transaction,private_artifacts,private_archives)
            } else if event.command.command_type == lab_core::sandbox::OLMO_TASK {
                sandbox::olmo_readback::replay_task(&event.command,&state,private_artifacts,private_archives)
            } else if event.command.command_type == lab_core::sandbox::OLMO_READBACK {
                sandbox::olmo_readback::replay(&event.command,&state,artifacts,private_artifacts,private_archives)
            } else if event.command.command_type == lab_core::sandbox::NATIVE_CREATE_OBSERVE {
                sandbox::native_create_observation::replay(&event.command, &state, private_artifacts)
            } else if event.command.command_type=="remote_sandbox.bootstrap_consume" && state.entity(&format!("olmo_native_task:{}", event.command.payload["attempt_id"].as_str().unwrap_or_default()))?.is_some() {
                sandbox::olmo_bootstrap::replay(&event.command,&state,private_artifacts,private_archives,&event.writes)
            } else if lab_core::sandbox::is_command(&event.command.command_type) {
                sandbox::replay(
                    &event.command,
                    &event.writes,
                    &state,
                    private_artifacts,
                    &info.generation,
                )
            } else if lab_core::existing_host::staged::runtime::is_command(&event.command.command_type) {
 existing_host::staged_admission::enrollment_replay(&event.command,&event.writes,&state,private_archives,&info.generation)
 } else if lab_core::existing_host::is_command(&event.command.command_type) {
                existing_host::enrollment_replay(
                    &event.command,
                    &event.writes,
                    &state,
                    private_archives,
                    &info.generation,
                )
            } else if lab_core::remote::is_command(&event.command.command_type) {
                remote::replay(
                    &event.command,
                    &event.writes,
                    &state,
                    private_artifacts,
                    &transaction,
                    &info.generation,
                )
            } else if lab_core::worker_gate::is_command(&event.command.command_type) {
                worker_gate::replay(
                    &event.command,
                    &event.writes,
                    &state,
                    artifacts,
                    private_artifacts,
                    &transaction,
                    &info.generation,
                )
            } else if event.command.command_type == "attempt.collect_local" {
                local::replay(
                    &event.command,
                    &event.writes,
                    &state,
                    artifacts,
                    &transaction,
                    &info.generation,
                )
            } else {
                execution::replay(
                    &event.command,
                    &state,
                    artifacts,
                    private_artifacts,
                    &event.writes,
                    private_archives,
                    &info.generation,
                    &StoreInfo{generation:info.generation.clone(),schema_version:info.schema_version,
                        sequence:sequence-1,head:event.previous_head.clone()},
                    &transaction,
                )
            }
        } else if event.command.command_type == lab_core::development_draw::COMMAND {
            development_draw::allocate(&event.command, &state, &transaction, &info.generation, sequence - 1)
        } else {
            decide(&event.command, &state)
        }
        .map_err(|_| storage("invalid historical transition or retained scientific artifacts"))?;
        development_draw::check_transition(&state, artifacts, &decided)?;
        if encoded(&decided.writes)? != encoded(&event.writes)? || decided.outcome != event.outcome
        {
            return Err(storage("historical transition mismatch"));
        }
        for entity in &event.writes {
            state.updated.insert(entity.key.clone(), sequence);
            state.created.entry(entity.key.clone()).or_insert(sequence);
            state.entities.insert(entity.key.clone(), entity.clone());
        }
        let receipt =
            read_receipt(&transaction, &id)?.ok_or_else(|| storage("missing command receipt"))?;
        if receipt.request_hash != hash
            || receipt.sequence != sequence
            || receipt.head != head
            || receipt.outcome != event.outcome
        {
            return Err(storage("receipt mismatch"));
        }
        for row in &event.writes {
            if row.kind == "authority_activation_current" {
                state.calibration_funding = replay_calibration_funding(&state, row, private_artifacts, private_archives)?;
            }
            state.track_source(row, &event.command.command_type, &head);
            if row.key=="lab:control" { state.olmo_funding=event.olmo_gpu_funding_opening.clone(); }
        }
        expected_head = head;
    }
    progress("current_projection", None);
    if sequence != info.sequence || expected_head != info.head {
        return Err(storage("authority head mismatch"));
    }
    let count: u64 = transaction
        .query_row("SELECT count(*) FROM command_receipts", [], |r| {
            unsigned(r, 0)
        })
        .map_err(storage)?;
    if count != sequence {
        return Err(storage("receipt cardinality mismatch"));
    }
    verify_current_state(&transaction, &state)?;
    handoff::audit_index(&state, &state.entities)?;
    Ok(())
}

#[derive(Default)]
struct MemoryState {
    operator_profile: Option<String>,
    calibration_funding: Option<lab_core::calibration_funding::FundingBasis>,
    olmo_funding: Option<lab_core::olmo_funding::Opening>,
    source_heads: BTreeMap<String,(String,String)>,
    entities: BTreeMap<String, Entity>,
    created: BTreeMap<String, u64>,
    updated: BTreeMap<String, u64>,
}
fn replay_calibration_funding(
    state: &MemoryState,
    pointer: &Entity,
    private: &lab_artifacts::ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
) -> Result<Option<lab_core::calibration_funding::FundingBasis>, LabError> {
    if pointer.data["active"] != true { return Ok(None); }
    let id = pointer.data["activation_id"].as_str().ok_or_else(|| storage("missing activation ID"))?;
    let row = state.entities.get(&format!("authority_activation:{id}")).ok_or_else(||storage("activation receipt lacks its row"))?;
    if row.data["document"]["profile"] != lab_core::activation::CALIBRATION_PROFILE { return Ok(None); }
    let entry = serde_json::from_value(row.data.clone()).map_err(storage)?;
    activation::calibration_operating::funding::retained(&entry, private, archives).map(Some)
}
impl MemoryState {
    // Retain only heads needed by deterministic decisions. Replay must use the
    // original immediately preceding entity write, even as later events arrive.
    fn track_source(&mut self, row: &Entity, command: &str, head: &str) {
        let source = match (row.kind.as_str(),command) {
            ("private_archive", "authority.handoff_revoke") if row.data["sha256"].as_str()
                .is_some_and(lab_core::catechism_calibration::custody::is_enrolled_input) => Some("authority.handoff_revoke"),
            ("scientific_grant", "science.grant") if row.data["artifact_sha256"].as_str()
                .is_some_and(lab_core::catechism_calibration::custody::is_enrolled_input) => Some("science.grant"),
            (lab_core::qwen_mounted_cpu::REPORT,lab_core::qwen_mounted_cpu::channel::COLLECT)=>Some(command),
            ("investigation","plan.accept") => Some("plan.accept"),
            ("execution","execution.settle_local") => Some("execution.settle_local"),
            ("accepted_evaluation","evaluation.accept_tiny") => Some("evaluation.accept_tiny"),
            ("lab","lab.pause") if row.key=="lab:control" => Some("lab.pause"),
            ("lab",lab_core::olmo_path_window::OPEN) if row.key=="lab:control" => Some(command),
            (lab_core::olmo_path_window::KIND,lab_core::olmo_path_window::OPEN)
                if row.key==format!("{}:{}",lab_core::olmo_path_window::KIND,lab_core::olmo_funding::ACT) => Some(command),
            // This single entity has several independently versioned setup contracts.
            // Match the SQL reader: only its most recent command can own its head.
            (lab_core::olmo_setup::KIND, kind) if row.key == lab_core::olmo_setup::KEY => Some(kind),
            _ => None,
        };
        if let Some(kind)=source {
            self.source_heads.insert(row.key.clone(),(kind.to_owned(),head.into()));
        } else {
            self.source_heads.remove(&row.key);
        }
    }
}

impl StateReader for MemoryState {
    fn operator_profile(&self) -> &str {
        self.operator_profile
            .as_deref()
            .unwrap_or(lab_core::operator_identity::FIXTURE_PROFILE)
    }
    fn calibration_funding(&self)->Option<&lab_core::calibration_funding::FundingBasis>{ self.calibration_funding.as_ref() }
    fn last_write_precedes(&self, earlier: &str, later: &str) -> Result<bool, LabError> {
        Ok(matches!((self.updated.get(earlier), self.updated.get(later)), (Some(a), Some(b)) if a < b))
    }
    fn olmo_funding_opening(&self)->Result<Option<lab_core::olmo_funding::Opening>,LabError> {
        Ok(self.olmo_funding.clone())
    }
    // Historical audit cannot issue work. Older releases checked only the direct
    // execution grant, and their exact commands and receipts remain verifiable.
    fn require_live_execution_source(&self, _digest: &str, _resource: lab_core::execution::ResourceClass) -> Result<(), LabError> {
        Ok(())
    }
    fn entity_source_head(&self,entity_key:&str,command_type:&str)->Result<Option<String>,LabError>{
        Ok(self.source_heads.get(entity_key).filter(|(kind,_)|*kind==command_type).map(|(_,head)|head.clone()))
    }
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        Ok(self.entities.get(key).cloned())
    }
}

fn verify_current_state(connection: &Connection, state: &MemoryState) -> Result<(), LabError> {
    let mut stmt = connection
        .prepare("SELECT key,kind,version,data_json,updated_sequence FROM entities ORDER BY key")
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                unsigned(r, 2)?,
                r.get::<_, String>(3)?,
                unsigned(r, 4)?,
            ))
        })
        .map_err(storage)?;
    let mut count = 0;
    for row in rows {
        let (key, kind, version, data, updated) = row.map_err(storage)?;
        let expected = state
            .entities
            .get(&key)
            .ok_or_else(|| storage("unexpected current entity"))?;
        if kind != expected.kind
            || version != expected.version
            || data != encoded(&expected.data)?
            || state.updated.get(&key) != Some(&updated)
        {
            return Err(storage("current entity mismatch"));
        }
        count += 1;
    }
    if count != state.entities.len() {
        return Err(storage("missing current entity"));
    }
    verify_projections(connection, state)
}

fn verify_projections(connection: &Connection, state: &MemoryState) -> Result<(), LabError> {
    let expected = Connection::open_in_memory().map_err(storage)?;
    expected
        .execute_batch("PRAGMA foreign_keys=OFF;")
        .map_err(storage)?;
    expected.execute_batch(SCHEMA).map_err(storage)?;
    // Project final entities in creation order. Queue readiness counters are
    // calculated from final dependency status, not replayed decrements.
    let mut ordered: Vec<_> = state.entities.values().collect();
    ordered.sort_by_key(|e| state.created[&e.key]);
    for entity in ordered {
        project(&expected, entity, state.created[&entity.key])?;
    }
    for (table, columns) in [
        ("investigation_current", "key,mode,accepted_plan_sha256"),
        ("lab_control", "singleton,key,paused"),
        (
            "queue_current",
            "key,investigation_key,status,created_sequence,unresolved_dependencies",
        ),
        ("queue_dependencies", "item_key,dependency_key"),
        ("message_index", "message_key,session_key,created_sequence"),
    ] {
        let sql = format!("SELECT {columns} FROM {table} ORDER BY 1,2");
        if raw_rows(connection, &sql)? != raw_rows(&expected, &sql)? {
            return Err(storage(format!("{table} projection mismatch")));
        }
    }
    Ok(())
}

fn raw_rows(
    connection: &Connection,
    sql: &str,
) -> Result<Vec<Vec<rusqlite::types::Value>>, LabError> {
    let mut statement = connection.prepare(sql).map_err(storage)?;
    let columns = statement.column_count();
    let result = statement
        .query_map([], |row| {
            (0..columns)
                .map(|i| row.get(i))
                .collect::<Result<Vec<rusqlite::types::Value>, _>>()
        })
        .map_err(storage)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn writer_lock_errors_distinguish_contention_from_io_failure() {
        assert!(matches!(
            writer_lock_error(std::io::Error::from_raw_os_error(libc::EWOULDBLOCK)),
            LabError::Conflict(_)
        ));
        for code in [libc::EIO, libc::EINTR, libc::EBADF] {
            let error = writer_lock_error(std::io::Error::from_raw_os_error(code));
            assert!(
                matches!(&error, LabError::Storage(message) if message.contains(&format!("Some({code})")))
            );
        }
    }
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn command(id: &str, kind: &str, payload: Value) -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: id.into(),
            expected_head: None,
            preconditions: BTreeMap::new(),
            command_type: kind.into(),
            payload,
        }
    }

    fn existing(store: &Store, id: &str, kind: &str, payload: Value, key: &str) -> Envelope {
        let mut c = command(id, kind, payload);
        c.preconditions.insert(
            key.into(),
            store.entity(key).unwrap().map_or(0, |e| e.version),
        );
        c
    }

    fn setup(store: &mut Store) {
        store
            .execute(&command("s", "session.create", json!({"session_id":"s"})))
            .unwrap();
        store.execute(&command("i","investigation.create",json!({"investigation_id":"i","session_id":"s","question":"Does the candidate help?"}))).unwrap();
        let c = existing(
            store,
            "plan",
            "plan.accept",
            json!({"investigation_id":"i","plan_sha256":"a".repeat(64)}),
            "investigation:i",
        );
        store.execute(&c).unwrap();
        let c = existing(
            store,
            "mode",
            "investigation.mode",
            json!({"investigation_id":"i","mode":"execution"}),
            "investigation:i",
        );
        store.execute(&c).unwrap();
    }

    fn enqueue(store: &mut Store, id: &str, after: Vec<&str>) {
        store.execute(&command(&format!("enqueue_{id}"),"queue.enqueue",json!({
            "item_id":id,"investigation_id":"i","operation":"local_fixture","arguments":{},"after":after
        }))).unwrap();
    }

    fn advance(store: &mut Store, id: &str, kind: &str) {
        let c = existing(
            store,
            &format!("{kind}_{id}"),
            &format!("queue.{kind}"),
            json!({"item_id":id}),
            &format!("queue:{id}"),
        );
        store.execute(&c).unwrap();
    }

    fn returned(store: &mut Store, id: &str, status: &str) {
        let c = existing(
            store,
            &format!("return_{id}"),
            "queue.return",
            json!({"item_id":id,"status":status,"result":{"observed":true}}),
            &format!("queue:{id}"),
        );
        store.execute(&c).unwrap();
    }

    #[test]
    fn new_store_reopen_and_configuration() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let mut store = Store::create(&path, "g1").unwrap();
        for (pragma, expected) in [("PRAGMA foreign_keys", 1), ("PRAGMA synchronous", 2)] {
            let actual: i64 = store
                .connection
                .query_row(pragma, [], |r| r.get(0))
                .unwrap();
            assert_eq!(actual, expected);
        }
        assert_eq!(store.info().unwrap().sequence, 0);
        let r = store
            .execute(&command("s", "session.create", json!({"session_id":"s"})))
            .unwrap();
        store.verify().unwrap();
        drop(store);
        let reopened = Store::open(&path, "g1").unwrap();
        assert_eq!(reopened.receipt("s").unwrap(), Some(r));
        assert_eq!(reopened.entity("session:s").unwrap().unwrap().version, 1);
    }

    #[test]
    fn rejects_existing_missing_foreign_generation_and_schema() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        assert!(Store::open(&path, "g1").is_err());
        assert!(!path.exists());
        let store = Store::create(&path, "g1").unwrap();
        drop(store);
        assert!(Store::create(&path, "g1").is_err());
        assert!(matches!(
            Store::open(&path, "g2"),
            Err(LabError::Conflict(_))
        ));
        let foreign = temp.path().join("foreign.db");
        let c = Connection::open(&foreign).unwrap();
        c.execute_batch("CREATE TABLE private(value TEXT); INSERT INTO private VALUES('retain');")
            .unwrap();
        drop(c);
        let before = fs::read(&foreign).unwrap();
        assert!(Store::open(&foreign, "g1").is_err());
        assert_eq!(fs::read(&foreign).unwrap(), before);
        let c = Connection::open(&path).unwrap();
        c.execute_batch("CREATE TRIGGER unqualified AFTER INSERT ON entities BEGIN SELECT 1; END;")
            .unwrap();
        drop(c);
        assert!(Store::open(&path, "g1").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_database_and_writer_lock_symlinks() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        fs::write(&target, b"untouched").unwrap();
        let path = temp.path().join("alias.db");
        symlink(&target, &path).unwrap();
        assert!(Store::create(&path, "g1").is_err());
        assert!(Store::open(&path, "g1").is_err());
        let fresh = temp.path().join("fresh.db");
        symlink(&target, lock_path(&fresh)).unwrap();
        assert!(Store::create(&fresh, "g1").is_err());
        assert!(!fresh.exists());
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
    }

    #[test]
    fn duplicate_receipt_precedes_stale_preconditions_and_changed_request_conflicts() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let mut store = Store::create(&path, "g1").unwrap();
        let mut original = command("s", "session.create", json!({"session_id":"s"}));
        original.expected_head = Some(store.info().unwrap().head);
        original.preconditions.insert("session:s".into(), 0);
        let receipt = store.execute(&original).unwrap();
        store
            .execute(&command(
                "m",
                "message.append",
                json!({"session_id":"s","message_id":"m","content":"hello"}),
            ))
            .unwrap();
        let before = store.info().unwrap();
        assert_eq!(store.execute(&original).unwrap(), receipt);
        assert_eq!(store.info().unwrap(), before);
        let mut changed = original.clone();
        changed.payload = json!({"session_id":"other"});
        assert!(matches!(
            store.execute(&changed),
            Err(LabError::Conflict(_))
        ));
        assert_eq!(store.info().unwrap(), before);
        assert!(store.entity("session:other").unwrap().is_none());
        store.verify().unwrap();
    }

    #[test]
    fn stale_fresh_command_and_failed_transaction_leave_no_authoritative_rows() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let mut store = Store::create(&path, "g1").unwrap();
        let before = store.info().unwrap();
        let mut stale = command("s", "session.create", json!({"session_id":"s"}));
        stale.expected_head = Some("0".repeat(64));
        assert!(matches!(store.execute(&stale), Err(LabError::Conflict(_))));
        assert_eq!(store.info().unwrap(), before);
        store.connection.execute_batch("CREATE TEMP TRIGGER simulated_write_fault BEFORE INSERT ON entities BEGIN SELECT RAISE(ABORT,'injected disk failure'); END;").unwrap();
        assert!(store
            .execute(&command("s", "session.create", json!({"session_id":"s"})))
            .is_err());
        assert_eq!(store.info().unwrap(), before);
        assert!(store.receipt("s").unwrap().is_none());
        assert!(store.entity("session:s").unwrap().is_none());
        let count: i64 = store
            .connection
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        store
            .connection
            .execute_batch("DROP TRIGGER simulated_write_fault;")
            .unwrap();
        store.verify().unwrap();
    }

    #[test]
    fn indexed_queue_respects_current_gates_dependencies_and_held_terminal_state() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let mut store = Store::create(&path, "g1").unwrap();
        setup(&mut store);
        enqueue(&mut store, "a", vec![]);
        enqueue(&mut store, "b", vec!["a"]);
        enqueue(&mut store, "c", vec!["b"]);
        assert_eq!(
            store
                .next_ready(100)
                .unwrap()
                .iter()
                .map(|e| e.key.as_str())
                .collect::<Vec<_>>(),
            vec!["queue:a"]
        );
        advance(&mut store, "a", "prepare");
        advance(&mut store, "a", "consume");
        let pause = existing(
            &store,
            "pause",
            "lab.pause",
            json!({"paused":true}),
            "lab:control",
        );
        store.execute(&pause).unwrap();
        returned(&mut store, "a", "returned");
        assert!(store.next_ready(100).unwrap().is_empty());
        let paused_prepare = existing(
            &store,
            "prepare_b_paused",
            "queue.prepare",
            json!({"item_id":"b"}),
            "queue:b",
        );
        assert!(store.execute(&paused_prepare).is_err());
        let unpause = existing(
            &store,
            "unpause",
            "lab.pause",
            json!({"paused":false}),
            "lab:control",
        );
        store.execute(&unpause).unwrap();
        assert_eq!(store.next_ready(1).unwrap()[0].key, "queue:b");
        advance(&mut store, "b", "prepare");
        advance(&mut store, "b", "consume");
        returned(&mut store, "b", "held");
        assert!(store.next_ready(100).unwrap().is_empty());
        let repeat = existing(
            &store,
            "again",
            "queue.prepare",
            json!({"item_id":"b"}),
            "queue:b",
        );
        assert!(store.execute(&repeat).is_err());
        enqueue(&mut store, "d", vec![]);
        let planning = existing(
            &store,
            "planning",
            "investigation.mode",
            json!({"investigation_id":"i","mode":"planning"}),
            "investigation:i",
        );
        store.execute(&planning).unwrap();
        assert!(store.next_ready(100).unwrap().is_empty());
        store.verify().unwrap();
        drop(store);
        Store::open(&path, "g1").unwrap().verify().unwrap();
    }

    #[test]
    fn pagination_does_not_skip_messages_or_write_state() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let mut store = Store::create(&path, "g1").unwrap();
        store
            .execute(&command("s", "session.create", json!({"session_id":"s"})))
            .unwrap();
        for n in 0..5 {
            let id = format!("m{n}");
            store
                .execute(&command(
                    &id,
                    "message.append",
                    json!({"session_id":"s","message_id":id,"content":format!("message {n}")}),
                ))
                .unwrap();
        }
        let before = store.info().unwrap();
        let first = store.messages_page("s", 0, 2).unwrap();
        assert!(first.has_more);
        assert_eq!(first.next_cursor, 3);
        assert_eq!(first.items.len(), 2);
        let second = store.messages_page("s", first.next_cursor, 2).unwrap();
        assert!(second.has_more);
        assert_eq!(second.next_cursor, 5);
        let third = store.messages_page("s", second.next_cursor, 2).unwrap();
        assert!(!third.has_more);
        assert_eq!(third.items[0].key, "message:m4");
        assert_eq!(third.next_cursor, 6);
        let empty = store.messages_page("s", third.next_cursor, 2).unwrap();
        assert!(!empty.has_more);
        assert_eq!(empty.next_cursor, 6);
        assert!(empty.items.is_empty());
        assert_eq!(store.info().unwrap(), before);
        assert!(store.next_ready(0).is_err());
        assert!(store.messages("s", 0, 101).is_err());
        store.verify().unwrap();
    }

    #[test]
    fn concurrent_duplicate_submissions_commit_once() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let store = Arc::new(Mutex::new(Store::create(&path, "g1").unwrap()));
        let mut handles = Vec::new();
        for _ in 0..12 {
            let shared = store.clone();
            handles.push(thread::spawn(move || {
                shared
                    .lock()
                    .unwrap()
                    .execute(&command("s", "session.create", json!({"session_id":"s"})))
                    .unwrap()
            }));
        }
        let receipts: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(receipts.iter().all(|r| r == &receipts[0]));
        let locked = store.lock().unwrap();
        assert_eq!(locked.info().unwrap().sequence, 1);
        locked.verify().unwrap();
    }

    #[test]
    fn writer_lock_excludes_second_store() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let first = Store::create(&path, "g1").unwrap();
        assert!(matches!(
            Store::open(&path, "g1"),
            Err(LabError::Conflict(_))
        ));
        drop(first);
        assert!(Store::open(&path, "g1").is_ok());
    }

    #[test]
    fn foreign_header_is_rejected_before_lock_or_journal_recovery() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("foreign.db");
        let foreign = Connection::open(&path).unwrap();
        foreign
            .execute_batch("CREATE TABLE historical(value TEXT);")
            .unwrap();
        drop(foreign);
        let journal = temp.path().join("foreign.db-journal");
        fs::write(&journal, b"unrelated journal must remain untouched").unwrap();
        let database_before = fs::read(&path).unwrap();
        let journal_before = fs::read(&journal).unwrap();
        assert!(Store::open(&path, "g1").is_err());
        assert!(!lock_path(&path).exists());
        assert_eq!(fs::read(&path).unwrap(), database_before);
        assert_eq!(fs::read(&journal).unwrap(), journal_before);
    }

    #[test]
    fn sqlite_similar_schema_name_cannot_hide_a_trigger() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        drop(Store::create(&path, "g1").unwrap());
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER sqliteXunexpected AFTER INSERT ON entities BEGIN SELECT 1; END;",
            )
            .unwrap();
        drop(connection);
        assert!(Store::open(&path, "g1").is_err());
    }

    #[test]
    fn integer_boundaries_fail_without_unsigned_wrapping() {
        let connection = Connection::open_in_memory().unwrap();
        assert!(connection
            .query_row("SELECT -1", [], |row| unsigned(row, 0))
            .is_err());
        assert!(connection
            .query_row("SELECT 1e40", [], |row| unsigned(row, 0))
            .is_err());
        assert_eq!(
            connection
                .query_row("SELECT 9223372036854775807", [], |row| unsigned(row, 0))
                .unwrap(),
            i64::MAX as u64
        );
        assert!(integer(u64::MAX).is_err());
    }

    fn nested_value(depth: usize, object: bool) -> Value {
        let mut value = Value::Null;
        for _ in 0..depth {
            value = if object {
                json!({"nested": value})
            } else {
                json!([value])
            };
        }
        value
    }

    #[test]
    fn maximum_wire_depth_queue_survives_commit_verification_and_reopen() {
        for depth in [124, 126] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("lab.db");
            let mut store = Store::create(&path, "g1").unwrap();
            setup(&mut store);
            // Envelope root0/payload1/arguments2 plus126 nested containers puts
            // the leaf at the exact wire depth128. Event and Entity wrappers add
            // depth, so persistent records need their distinct internal limit.
            let arguments = nested_value(depth, true);
            let enqueue = command(
                "deep_enqueue",
                "queue.enqueue",
                json!({
                    "item_id":"deep", "investigation_id":"i", "operation":"fixture",
                    "arguments":arguments, "after":[]
                }),
            );
            let wire = canonical_bytes(&serde_json::to_value(&enqueue).unwrap()).unwrap();
            let decoded = lab_core::decode_envelope(&wire).unwrap();
            let enqueue_receipt = store.execute(&decoded).unwrap();
            assert_eq!(store.next_ready(1).unwrap()[0].data["arguments"], arguments);
            store.verify().unwrap();
            advance(&mut store, "deep", "prepare");
            advance(&mut store, "deep", "consume");
            let result = nested_value(depth, false);
            let returned = existing(
                &store,
                "deep_return",
                "queue.return",
                json!({
                    "item_id":"deep", "status":"returned", "result":result
                }),
                "queue:deep",
            );
            let wire = canonical_bytes(&serde_json::to_value(&returned).unwrap()).unwrap();
            let decoded = lab_core::decode_envelope(&wire).unwrap();
            let return_receipt = store.execute(&decoded).unwrap();
            store.verify().unwrap();
            let expected = store.entity("queue:deep").unwrap().unwrap();
            assert_eq!(expected.data["arguments"], arguments);
            assert_eq!(expected.data["result"], result);
            let before = store.info().unwrap();
            drop(store);
            let reopened = Store::open(&path, "g1").unwrap();
            assert_eq!(
                encoded(&reopened.entity("queue:deep").unwrap()).unwrap(),
                encoded(&Some(expected)).unwrap()
            );
            assert_eq!(
                reopened.receipt("deep_enqueue").unwrap(),
                Some(enqueue_receipt)
            );
            assert_eq!(
                reopened.receipt("deep_return").unwrap(),
                Some(return_receipt)
            );
            assert!(reopened.next_ready(100).unwrap().is_empty());
            reopened.verify().unwrap();
            assert_eq!(reopened.info().unwrap(), before);
        }
    }

    #[test]
    fn excessive_wire_depth_and_size_leave_no_committed_effect() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let mut store = Store::create(&path, "g1").unwrap();
        setup(&mut store);
        for arguments in [
            nested_value(127, true),
            json!({"large":"x".repeat(256 * 1024)}),
        ] {
            let before = store.info().unwrap();
            let invalid = command(
                "excess",
                "queue.enqueue",
                json!({
                    "item_id":"excess", "investigation_id":"i", "operation":"fixture",
                    "arguments":arguments, "after":[]
                }),
            );
            assert!(matches!(store.execute(&invalid), Err(LabError::Invalid(_))));
            assert_eq!(store.info().unwrap(), before);
            assert!(store.receipt("excess").unwrap().is_none());
            assert!(store.entity("queue:excess").unwrap().is_none());
            store.verify().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_sidecar_symlinks_and_hardlinked_store_aliases() {
        use std::os::unix::fs::symlink;
        for suffix in ["-wal", "-shm", "-journal"] {
            let temp = tempfile::tempdir().unwrap();
            let target = temp.path().join("unrelated");
            fs::write(&target, b"untouched").unwrap();
            let path = temp.path().join("lab.db");
            symlink(&target, temp.path().join(format!("lab.db{suffix}"))).unwrap();
            assert!(Store::create(&path, "g1").is_err());
            assert!(!path.exists());
            assert_eq!(fs::read(&target).unwrap(), b"untouched");
        }
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        drop(Store::create(&path, "g1").unwrap());
        let alias = temp.path().join("alias.db");
        fs::hard_link(&path, &alias).unwrap();
        assert!(Store::open(&path, "g1").is_err());
        assert!(Store::open(&alias, "g1").is_err());
        fs::remove_file(&alias).unwrap();
        let lock_alias = temp.path().join("lock-alias");
        fs::hard_link(lock_path(&path), &lock_alias).unwrap();
        assert!(Store::open(&path, "g1").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn canonical_parent_alias_retains_same_writer_lock() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real");
        let alias = temp.path().join("alias");
        fs::create_dir(&real).unwrap();
        symlink(&real, &alias).unwrap();
        let store = Store::create(&alias.join("lab.db"), "g1").unwrap();
        assert!(matches!(
            Store::open(&real.join("lab.db"), "g1"),
            Err(LabError::Conflict(_))
        ));
        drop(store);
        Store::open(&real.join("lab.db"), "g1")
            .unwrap()
            .verify()
            .unwrap();
    }

    #[test]
    fn startup_rejects_tampered_current_and_projection_state() {
        for target in ["entity", "projection", "head"] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("lab.db");
            let mut store = Store::create(&path, "g1").unwrap();
            setup(&mut store);
            enqueue(&mut store, "a", vec![]);
            drop(store);
            let c = Connection::open(&path).unwrap();
            match target {
                "entity" => c
                    .execute(
                        "UPDATE entities SET data_json='{}' WHERE key='session:s'",
                        [],
                    )
                    .unwrap(),
                "projection" => c
                    .execute(
                        "UPDATE queue_current SET unresolved_dependencies=1 WHERE key='queue:a'",
                        [],
                    )
                    .unwrap(),
                _ => c
                    .execute("UPDATE store_meta SET head=?1", ["0".repeat(64)])
                    .unwrap(),
            };
            drop(c);
            assert!(Store::open(&path, "g1").is_err(), "{target}");
        }
    }

    #[test]
    fn journal_and_receipts_are_append_only() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let mut store = Store::create(&path, "g1").unwrap();
        store
            .execute(&command("s", "session.create", json!({"session_id":"s"})))
            .unwrap();
        for sql in [
            "DELETE FROM events",
            "UPDATE events SET head='bad'",
            "DELETE FROM command_receipts",
            "UPDATE command_receipts SET head='bad'",
        ] {
            assert!(store.connection.execute(sql, []).is_err());
        }
        store.verify().unwrap();
    }
}

pub mod mixed_source_import;

#[cfg(test)]
mod recovery_allocation_projection_tests {
    use super::*;

    #[test]
    fn recovery_allocation_can_be_projected_and_rebuilt() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let kind = lab_core::operating_policy::RECOVERY_RESULT_ALLOCATION;
        let entity = Entity {
            key: format!("{kind}:recovered-attempt"),
            kind: kind.into(),
            version: 1,
            data: serde_json::json!({}),
        };
        lab_core::validate_entity_key(&entity.key).unwrap();
        project(&db, &entity, 1).unwrap();
        let mut state = MemoryState::default();
        state.created.insert(entity.key.clone(), 1);
        state.updated.insert(entity.key.clone(), 1);
        state.entities.insert(entity.key.clone(), entity);
        verify_projections(&db, &state).unwrap();
    }
}
