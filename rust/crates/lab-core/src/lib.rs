//! Pure transitions for the first isolated Rust authority increment.
//!
//! This crate has no dispatcher, SQL, filesystem, clock or randomness. Queue
//! consumption represents an internal invocation only, never remote authority.

use serde::{
    de::{DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

pub mod activation;
pub mod admin_registry;
pub mod admin_registry_policy;
pub mod billing;
pub mod calibration_admission;
pub mod calibration_collection;
pub mod qwen_volume;
pub mod qwen_mounted_cpu;
pub mod calibration_phase;
pub mod calibration_disposition;
pub mod calibration_funding;
pub mod calibration_replacement;
pub mod catechism_calibration;
pub mod catechism_order;
mod codex_capture;
pub mod context;
pub mod disclosure;
pub mod development_draw;
pub mod development_round;
pub mod episode;
pub mod evaluation;
pub mod execution;
pub mod existing_host;
pub mod experiments;
pub mod exposure;
pub mod olmo_funding;
pub mod olmo_path_window;
pub mod olmo_tranche;
pub mod handoff;
pub mod collision;
pub mod instrument_profile;
pub mod investigator;
pub mod investigator_tools;
pub mod models;
pub mod message_topic;
pub mod native_checkpoint_result;
pub mod olmo;
pub mod operator_identity;
pub mod olmo_recovery;
pub mod olmo_path_command;
pub mod olmo_path_operation;
mod parent_failure;
pub mod operating_policy;
pub mod provider;
pub mod provider_storage;
pub mod records;
pub mod reconciliation_observation;
pub mod remote;
pub mod olmo_import_policy;
pub mod olmo_import_status;
pub mod olmo_import_archive;
pub mod olmo_image_cpu;
pub mod olmo_setup;
pub mod olmo_setup_effect;
pub mod reserved_paid;
pub mod sandbox;
pub mod science;
pub mod startup_retention;
pub mod tiny;
pub mod tiny_input_grant;
pub mod worker_gate;

#[derive(Clone, Copy)]
struct JsonLimits {
    depth: usize,
    bytes: usize,
}

const REQUEST_LIMITS: JsonLimits = JsonLimits {
    depth: 128,
    bytes: 256 * 1024,
};
const RECORD_LIMITS: JsonLimits = JsonLimits {
    depth: 132,
    bytes: 1024 * 1024,
};
// A separate, versioned artifact profile for complete bounded worker reports.
// Command admission and existing persisted-record limits do not use this profile.
const ARTIFACT_RECORD_V1_LIMITS: JsonLimits = JsonLimits {
    depth: 132,
    bytes: 4 * 1024 * 1024,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub schema_version: u32,
    pub command_id: String,
    #[serde(default)]
    pub expected_head: Option<String>,
    #[serde(default)]
    pub preconditions: BTreeMap<String, u64>,
    #[serde(rename = "type")]
    pub command_type: String,
    pub payload: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub key: String,
    pub version: u64,
    pub kind: String,
    pub data: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub writes: Vec<Entity>,
    pub outcome: Value,
}

pub trait StateReader {
    fn operator_profile(&self) -> &str {
        operator_identity::FIXTURE_PROFILE
    }
    fn calibration_funding(&self) -> Option<&calibration_funding::FundingBasis> { None }
    /// True only when the original writes can be ordered in this generation's ledger.
    /// Readers without this provenance cannot qualify earlier public custody.
    fn last_write_precedes(&self, _earlier: &str, _later: &str) -> Result<bool, LabError> { Ok(false) }
    /// Only the coordinator's enrolled campaign opening can issue this marker.
    fn olmo_funding_opening(&self) -> Result<Option<olmo_funding::Opening>,LabError> { Ok(None) }
    /// Ordinary scientific inputs inherit the grants of their source artifacts.
    /// The canonical historical replay reader preserves previously issued receipts.
    fn require_live_execution_source(&self, digest: &str, resource: execution::ResourceClass) -> Result<(), LabError>
    where
        Self: Sized,
    {
        disclosure::require_execution_sources(self, digest, resource)
    }
    /// The immutable event that last wrote this entity, when it has the required command type.
    /// Readers that do not retain historical source heads cannot qualify a study citation.
    fn entity_source_head(&self, _entity_key:&str, _command_type:&str)->Result<Option<String>,LabError>{Ok(None)}
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError>;
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum LabError {
    #[error("invalid command: {0}")]
    Invalid(String),
    #[error("state conflict: {0}")]
    Conflict(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("storage failure: {0}")]
    Storage(String),
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn conflict(message: &str) -> LabError {
    LabError::Conflict(message.into())
}
fn corrupt(message: &str) -> LabError {
    LabError::Storage(message.into())
}

/// Decode the wire envelope without losing duplicate object keys. This bound
/// applies before allocating the parsed tree; the visitor independently bounds
/// nesting before descending. This function does not execute or inspect state.
pub fn decode_envelope(bytes: &[u8]) -> Result<Envelope, LabError> {
    let value = decode_json(bytes, REQUEST_LIMITS)?;
    let envelope: Envelope = serde_json::from_value(value)
        .map_err(|_| invalid("command envelope fields or types are invalid"))?;
    validate_envelope(&envelope)?;
    Ok(envelope)
}

/// Internal persisted records can add four wrapper levels around a maximum
/// depth request. This is not a wider command admission limit.
pub fn decode_record_json(bytes: &[u8]) -> Result<Value, LabError> {
    decode_json(bytes, RECORD_LIMITS)
}

/// Decode a version-1 artifact record with the same unique-key, signed-i64 and
/// nesting rules as internal records, bounded to 4 MiB. This parses untrusted
/// content only; it grants no command, execution or artifact acceptance authority.
pub fn decode_artifact_record_json_v1(bytes: &[u8]) -> Result<Value, LabError> {
    decode_json(bytes, ARTIFACT_RECORD_V1_LIMITS)
}

fn decode_json(bytes: &[u8], limits: JsonLimits) -> Result<Value, LabError> {
    if bytes.len() > limits.bytes {
        return Err(invalid("JSON exceeds the codec byte limit"));
    }
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    // Our depth-aware seed enforces the same explicit bound for all input. The
    // decoder's built-in limit counts containers differently from this codec.
    decoder.disable_recursion_limit();
    let value = UniqueValue { depth: 0, limits }
        .deserialize(&mut decoder)
        .map_err(|_| invalid("command must be supported JSON with unique object keys"))?;
    decoder
        .end()
        .map_err(|_| invalid("command has trailing data"))?;
    Ok(value)
}

struct UniqueValue {
    depth: usize,
    limits: JsonLimits,
}

impl<'de> DeserializeSeed<'de> for UniqueValue {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > self.limits.depth {
            return Err(serde::de::Error::custom(
                "JSON nesting exceeds the codec limit",
            ));
        }
        deserializer.deserialize_any(UniqueVisitor(self))
    }
}

struct UniqueVisitor(UniqueValue);

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("bounded JSON with unique keys and signed 64-bit integers")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Value, E> {
        let value =
            i64::try_from(value).map_err(|_| E::custom("integer exceeds signed 64-bit range"))?;
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Value, E> {
        Err(E::custom("floating point JSON is not supported"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(UniqueValue {
            depth: self.0.depth + 1,
            limits: self.0.limits,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate JSON object key"));
            }
            let value = map.next_value_seed(UniqueValue {
                depth: self.0.depth + 1,
                limits: self.0.limits,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

pub fn validate_id(id: &str) -> Result<(), LabError> {
    if id.is_empty()
        || id.len() > 120
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return Err(invalid(
            "IDs must be 1..120 ASCII letters, digits, underscores or hyphens",
        ));
    }
    Ok(())
}

pub fn validate_digest(digest: &str) -> Result<(), LabError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(invalid("expected a lowercase SHA-256 digest"));
    }
    Ok(())
}

pub fn validate_entity_key(key: &str) -> Result<(), LabError> {
    if key == "lab:control" {
        return Ok(());
    }
    let (kind, id) = key
        .split_once(':')
        .ok_or_else(|| invalid("invalid entity key"))?;
    #[cfg(feature="olmo-probe-rehearsal")]
    if kind=="olmo_fixture_stage"{return validate_id(id);}
    if !matches!(
        kind,
        "session"
            | "session_focus"
            | "message_topic"
            | "message"
            | "codex_capture_stream"
            | "codex_capture_page"
            | "codex_capture_item"
            | "codex_item_preparation"
            | "investigation"
            | "episode_action"
            | "episode_followup"
            | "queue"
            | "scientific_head"
            | "scientific_grant"
            | instrument_profile::KIND
            | collision::KIND
            | tiny_input_grant::KIND
            | "scientific_preparation"
            | "research_context"
            | "investigator_session"
            | "investigator_request"
            | "experiment_permit"
            | "experiment_permit_use"
            | "experiment_recipient"
            | "investigator_tool_batch"
            | "investigator_tool_result"
            | "investigation_prediction"
            | "round_prediction"
            | "round_draw"
            | "development_draw"
            | "development_draw_target"
            | "development_draw_seed"
            | "investigator_prepared_turn"
            | "investigator_private_request"
            | "investigator_followup_cursor"
            | "study_outcome_packet"
            | "structured_study"
            | "study_recording_scope"
            | "study_forecast_commitment"
            | "study_notebook_entry"
            | "study_guard_execution"
            | "study_guard_scope"
            | "study_guard_spec"
            | "provider_collection"
            | "provider_unsent"
            | "provider_collection_correction"
            | "provider_billing"
            | "provider_charge"
            | "provider_storage_plan"
            | "provider_storage_allocation"
            | "provider_storage_closure"
            | "provider_storage_usage"
            | "reconciliation_observation_allocation"
            | "reconciliation_observation_usage"
            | "reconciliation_observation_record"
            | "private_artifact"
            | "private_archive"
            | "startup_failure"
            | "provider_restricted_artifact"
            | olmo_import_status::KIND
            | olmo_import_archive::KIND
            | olmo_image_cpu::KIND
            | olmo_setup::KIND
            | "budget"
            | "inherited_exposure"
            | "inherited_exposure_current"
            | "authority_activation"
            | "authority_activation_current"
            | "operating_policy"
            | "operating_policy_current"
            | "operating_policy_use"
            | "calibration_ticket_use"
            | calibration_disposition::KIND
            | calibration_replacement::KIND
            | qwen_mounted_cpu::REPORT | qwen_mounted_cpu::channel::SOURCE | qwen_mounted_cpu::channel::TERMINAL
            | qwen_volume::KIND
            | qwen_volume::CONSUMER
            | calibration_collection::KIND
            | operating_policy::result_storage::MIGRATION
            | operating_policy::RESULT_USAGE
            | operating_policy::RESULT_ALLOCATION
            | operating_policy::RECOVERY_RESULT_ALLOCATION
            | operating_policy::result_storage::closure::KIND
            | "authority_activation_revocation"
            | "imported_observation"
            | "operational_scope"
            | "operational_execution"
            | "authority_handoff"
            | "authority_source"
            | "authority_handoff_current"
            | "imported_obligation"
            | "imported_capacity"
            | "handoff_restrictions"
            | "execution_scope"
            | "execution"
            | "attempt"
            | "worker"
            | "resource_capacity"
            | "execution_spec"
            | "local_collection"
            | "remote_dispatch"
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
            | "existing_host_staged_policy"
            | "existing_host_staged_policy_current"
            | "existing_host_staged_use"
            | "existing_host_policy"
            | "existing_host_policy_current"
            | "existing_host_storage"
            | "existing_host_window_starts"
            | "existing_host_allocation"
            | "existing_host_use"
            | "cost_observation"
            | "execution_conflict"
            | "accepted_model"
            | "model_source"
            | "accepted_evaluation"
            | "evaluation_source"
            | "scientific_registry"
            | "scientific_record"
            | "scientific_assessment"
            | "scientific_review"
            | "scientific_review_state"
            | "derived_artifact_requirements"
    ) {
        return Err(invalid("unknown entity kind"));
    }
    validate_id(id)
}

#[cfg(test)]
mod administrative_registry_entity_key_tests {
    use super::*;
    const KINDS:[&str;8]=[
        "admin_registry_owner","admin_registry_scope","admin_registry_active",
        "admin_registry_observation","admin_registry_original_observation","admin_registry_retirement",
        "admin_registry_read","admin_registry_read_usage",
    ];
    #[test]
    fn produced_administrative_kinds_are_valid_schema2_precondition_keys() {
        let preconditions=KINDS.into_iter().map(|kind| {
            let key=format!("{kind}:owned");validate_entity_key(&key).unwrap();(key,0)
        }).collect();
        let envelope=Envelope {schema_version:2,command_id:"registry-key-registration".into(),expected_head:None,
            preconditions,command_type:"admin_registry.read_admit".into(),
            payload:json!({"attempt_id":"attempt","read_id":"read","original_observation_id":"original"})};
        validate_envelope(&envelope).unwrap();
        let raw=canonical_record_bytes(&serde_json::to_value(&envelope).unwrap()).unwrap();
        assert_eq!(decode_envelope(&raw).unwrap(),envelope);
    }
    #[test]
    fn registration_does_not_admit_other_administrative_prefix_or_suffix_kinds() {
        for kind in ["admin_registry","admin_registry_report","admin_registry_permission",
            "admin_registry_owner_extra","admin_registry_read_usage_extra","admin_registry_anything"] {
            assert!(matches!(validate_entity_key(&format!("{kind}:owned")),
                Err(LabError::Invalid(message)) if message=="unknown entity kind"),"{kind}");
        }
    }
    #[test]
    fn registered_administrative_keys_keep_existing_id_and_version_guards() {
        for kind in KINDS {
            for id in ["","bad/name","bad:extra","nonascii-é"] {
                assert!(validate_entity_key(&format!("{kind}:{id}")).is_err(),"{kind}:{id}");
            }
        }
        let envelope=Envelope {schema_version:2,command_id:"registry-version-bound".into(),expected_head:None,
            preconditions:BTreeMap::from([("admin_registry_scope:owned".into(),i64::MAX as u64+1)]),
            command_type:"admin_registry.scope_admit".into(),payload:json!({"scope_id":"owned","scope_sha256":"a".repeat(64)})};
        assert!(matches!(validate_envelope(&envelope),Err(LabError::Invalid(message))
            if message=="entity version exceeds signed 64-bit range"));
    }
}

fn validate_content(content: &str) -> Result<(), LabError> {
    if content.is_empty() || content.len() > 65_536 {
        return Err(invalid("content must contain 1..65536 UTF-8 bytes"));
    }
    Ok(())
}

/// New versioned codec: compact JSON, recursively sorted keys, signed-i64
/// integers, no floating point or Unicode normalization. Not a legacy verifier.
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, LabError> {
    encode_json(value, REQUEST_LIMITS)
}

/// Canonical bytes for bounded internal record wrappers. Rules and bytes are
/// identical to the request codec where both apply; only limits differ.
pub fn canonical_record_bytes(value: &Value) -> Result<Vec<u8>, LabError> {
    encode_json(value, RECORD_LIMITS)
}

/// Canonical version-1 artifact bytes, bounded to 4 MiB. Encoding rules and bytes
/// match the existing record codec wherever both apply. Existing record and
/// request profiles retain their original limits and historical byte meanings.
pub fn canonical_artifact_record_bytes_v1(value: &Value) -> Result<Vec<u8>, LabError> {
    encode_json(value, ARTIFACT_RECORD_V1_LIMITS)
}

struct BoundedBytes {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("JSON exceeds the codec byte limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl BoundedBytes {
    fn append(&mut self, bytes: &[u8]) -> Result<(), LabError> {
        self.write_all(bytes)
            .map_err(|_| invalid("JSON exceeds the codec byte limit"))
    }
}

fn encode_json(value: &Value, limits: JsonLimits) -> Result<Vec<u8>, LabError> {
    fn encode(
        value: &Value,
        out: &mut BoundedBytes,
        depth: usize,
        limits: JsonLimits,
    ) -> Result<(), LabError> {
        if depth > limits.depth {
            return Err(invalid("JSON nesting exceeds the codec limit"));
        }
        match value {
            Value::Null => out.append(b"null")?,
            Value::Bool(true) => out.append(b"true")?,
            Value::Bool(false) => out.append(b"false")?,
            Value::Number(number) => {
                let number = number
                    .as_i64()
                    .ok_or_else(|| invalid("only signed 64-bit JSON integers are supported"))?;
                out.append(number.to_string().as_bytes())?;
            }
            Value::String(s) => {
                serde_json::to_writer(out, s).map_err(|_| invalid("string encoding failed"))?
            }
            Value::Array(values) => {
                out.append(b"[")?;
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.append(b",")?;
                    }
                    encode(value, out, depth + 1, limits)?;
                }
                out.append(b"]")?;
            }
            Value::Object(values) => {
                out.append(b"{")?;
                let ordered: BTreeMap<&str, &Value> =
                    values.iter().map(|(k, v)| (k.as_str(), v)).collect();
                for (index, (key, value)) in ordered.iter().enumerate() {
                    if index > 0 {
                        out.append(b",")?;
                    }
                    serde_json::to_writer(&mut *out, key)
                        .map_err(|_| invalid("key encoding failed"))?;
                    out.append(b":")?;
                    encode(value, out, depth + 1, limits)?;
                }
                out.append(b"}")?;
            }
        }
        Ok(())
    }
    let mut out = BoundedBytes {
        bytes: Vec::new(),
        limit: limits.bytes,
    };
    encode(value, &mut out, 0, limits)?;
    Ok(out.bytes)
}

pub fn request_hash(envelope: &Envelope) -> Result<String, LabError> {
    validate_envelope(envelope)?;
    let value = serde_json::to_value(envelope).map_err(|_| invalid("request encoding failed"))?;
    Ok(format!("{:x}", Sha256::digest(canonical_bytes(&value)?)))
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Exploration,
    Planning,
    Execution,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum QueueStatus {
    Queued,
    Prepared,
    Consumed,
    Returned,
    Held,
    Rejected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCreate {
    session_id: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionFocus {
    session_id: String,
    // An explicit null clears focus. An omitted field is a malformed command.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    investigation_id: Option<String>,
}

fn supplied_focus_version<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(de).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageAppend {
    session_id: String,
    message_id: String,
    content: String,
    #[serde(default, deserialize_with = "supplied_focus_version")]
    routing_focus_version: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvestigationCreate {
    investigation_id: String,
    session_id: String,
    question: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvestigationMode {
    investigation_id: String,
    mode: Mode,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanAccept {
    investigation_id: String,
    plan_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabPause {
    paused: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueueEnqueue {
    item_id: String,
    investigation_id: String,
    operation: String,
    arguments: Value,
    after: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueueItem {
    item_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueueReturn {
    item_id: String,
    status: QueueStatus,
    result: Value,
}

enum Command {
    SessionCreate(SessionCreate),
    SessionSetFocus(SessionFocus),
    SetMessageTopic(message_topic::Set),
    CodexCapture(codex_capture::Page),
    CodexPrepare(codex_capture::Preparation),
    MessageAppend(MessageAppend),
    InvestigationCreate(InvestigationCreate),
    InvestigationMode(InvestigationMode),
    PlanAccept(PlanAccept),
    StudyBind(investigator_tools::study::Bind),
    CorrectedPathWindow,
    LabPause(LabPause),
    TinyInputGrant(tiny_input_grant::Grant),
    QueueEnqueue(QueueEnqueue),
    QueuePrepare(QueueItem),
    QueueConsume(QueueItem),
    QueueReturn(QueueReturn),
}

fn payload<T: DeserializeOwned>(value: &Value) -> Result<T, LabError> {
    serde_json::from_value(value.clone())
        .map_err(|_| invalid("payload fields or types do not match the command"))
}

fn parse_command(envelope: &Envelope) -> Result<Command, LabError> {
    Ok(match envelope.command_type.as_str() {
        "codex.capture_page" => Command::CodexCapture(codex_capture::page(envelope)?),
        "codex.prepare_selected_item" => Command::CodexPrepare(codex_capture::preparation(envelope)?),
        "session.create" => {
            let p: SessionCreate = payload(&envelope.payload)?;
            validate_id(&p.session_id)?;
            Command::SessionCreate(p)
        }
        "message.set_topic" => Command::SetMessageTopic(message_topic::parse(envelope)?),
        "session.set_focus" => {
            let p: SessionFocus = payload(&envelope.payload)?;
            validate_id(&p.session_id)?;
            if let Some(id) = &p.investigation_id { validate_id(id)?; }
            require_precondition(envelope, &key("session_focus", &p.session_id))?;
            Command::SessionSetFocus(p)
        }
        "message.append" => {
            let p: MessageAppend = payload(&envelope.payload)?;
            validate_id(&p.session_id)?;
            validate_id(&p.message_id)?;
            validate_content(&p.content)?;
            if p.routing_focus_version.is_some_and(|v| v > i64::MAX as u64) {
                return Err(invalid("routing focus version exceeds signed 64-bit range"));
            }
            Command::MessageAppend(p)
        }
        "investigation.create" => {
            let p: InvestigationCreate = payload(&envelope.payload)?;
            validate_id(&p.investigation_id)?;
            validate_id(&p.session_id)?;
            validate_content(&p.question)?;
            Command::InvestigationCreate(p)
        }
        "investigation.mode" => {
            let p: InvestigationMode = payload(&envelope.payload)?;
            validate_id(&p.investigation_id)?;
            Command::InvestigationMode(p)
        }
        investigator_tools::study::BIND => Command::StudyBind(payload(&envelope.payload)?),
        "plan.accept" => {
            let p: PlanAccept = payload(&envelope.payload)?;
            validate_id(&p.investigation_id)?;
            validate_digest(&p.plan_sha256)?;
            Command::PlanAccept(p)
        }
        olmo_path_window::OPEN | olmo_path_window::CLOSE => Command::CorrectedPathWindow,
        "lab.pause" => Command::LabPause(payload(&envelope.payload)?),
        tiny_input_grant::COMMAND => Command::TinyInputGrant(tiny_input_grant::request(envelope)?),
        "queue.enqueue" => {
            let p: QueueEnqueue = payload(&envelope.payload)?;
            validate_id(&p.item_id)?;
            validate_id(&p.investigation_id)?;
            validate_id(&p.operation)?;
            if !p.arguments.is_object() {
                return Err(invalid("queue arguments must be an object"));
            }
            if p.after.len() > 32 {
                return Err(invalid("queue dependencies exceed 32"));
            }
            let mut seen = BTreeSet::new();
            for dependency in &p.after {
                validate_id(dependency)?;
                if dependency == &p.item_id || !seen.insert(dependency) {
                    return Err(invalid(
                        "queue dependencies must be unique and cannot include self",
                    ));
                }
            }
            Command::QueueEnqueue(p)
        }
        "queue.prepare" => {
            let p: QueueItem = payload(&envelope.payload)?;
            validate_id(&p.item_id)?;
            Command::QueuePrepare(p)
        }
        "queue.consume" => {
            let p: QueueItem = payload(&envelope.payload)?;
            validate_id(&p.item_id)?;
            Command::QueueConsume(p)
        }
        "queue.return" => {
            let p: QueueReturn = payload(&envelope.payload)?;
            validate_id(&p.item_id)?;
            if !matches!(
                p.status,
                QueueStatus::Returned | QueueStatus::Held | QueueStatus::Rejected
            ) {
                return Err(invalid(
                    "invocation return must be returned, held or rejected",
                ));
            }
            Command::QueueReturn(p)
        }
        _ => return Err(invalid("unsupported command type")),
    })
}

pub fn validate_envelope(envelope: &Envelope) -> Result<(), LabError> {
    if envelope.schema_version != 2 {
        return Err(invalid("unsupported command schema version"));
    }
    validate_id(&envelope.command_id)?;
    if let Some(head) = &envelope.expected_head {
        validate_digest(head)?;
    }
    for (key, version) in &envelope.preconditions {
        validate_entity_key(key)?;
        if *version > i64::MAX as u64 {
            return Err(invalid("entity version exceeds signed 64-bit range"));
        }
    }
    let normalized =
        serde_json::to_value(envelope).map_err(|_| invalid("request encoding failed"))?;
    canonical_bytes(&normalized)?;
    if qwen_mounted_cpu::channel::is_command(&envelope.command_type){qwen_mounted_cpu::channel::request(envelope)?;}else if qwen_volume::is_command(&envelope.command_type){qwen_volume::request(envelope)?;} else if envelope.command_type == calibration_replacement::COMMAND {
        calibration_replacement::request(envelope)?;
    } else if calibration_disposition::is_command(&envelope.command_type){
        calibration_disposition::request(envelope)?;
    } else if envelope.command_type == calibration_phase::COMMAND {
        calibration_phase::validate(envelope)?;
    } else if envelope.command_type == calibration_collection::COMMAND {
        calibration_collection::request(envelope)?;
    } else if envelope.command_type==olmo_path_command::TYPE {
        olmo_path_command::validate(envelope)?;
    } else if olmo_image_cpu::is_command(&envelope.command_type) {
        olmo_image_cpu::validate(envelope)?;
    } else if olmo_import_archive::is_command(&envelope.command_type) {
        olmo_import_archive::validate(envelope)?;
    } else if olmo_import_status::is_command(&envelope.command_type) {
        olmo_import_status::validate(envelope)?;
    } else if olmo_setup::is_command(&envelope.command_type) {
        olmo_setup::validate(envelope)?;
    } else if reconciliation_observation::is_command(&envelope.command_type) {
        reconciliation_observation::validate(envelope)?;
    } else if envelope.command_type == operating_policy::result_storage::closure::COMMAND {
        operating_policy::result_storage::closure::request(envelope)?;
    } else if envelope.command_type == provider_storage::CLOSE_COMMAND {
        let request: provider_storage::CloseRequest = payload(&envelope.payload)?;
        validate_id(&request.execution_id)?;
    } else if provider_storage::is_command(&envelope.command_type) {
        provider_storage::validate(envelope)?;
    } else if startup_retention::is_command(&envelope.command_type) {
        startup_retention::validate(envelope)?;
    } else if exposure::is_command(&envelope.command_type) {
        exposure::validate(envelope)?;
    } else if operating_policy::is_command(&envelope.command_type) {
        operating_policy::validate_command(envelope)?;
    } else if activation::is_command(&envelope.command_type) {
        activation::validate(envelope)?;
    } else if handoff::is_command(&envelope.command_type) {
        handoff::validate(envelope)?;
    } else if billing::is_command(&envelope.command_type) {
        billing::validate(envelope)?;
    } else if science::is_command(&envelope.command_type) {
        science::validate(envelope)?;
    } else if context::is_command(&envelope.command_type) {
        context::validate(envelope)?;
    } else if execution::is_command(&envelope.command_type) {
        execution::validate(envelope)?;
    } else if records::is_command(&envelope.command_type) {
        records::validate(envelope)?;
    } else if evaluation::is_command(&envelope.command_type) {
        evaluation::validate(envelope)?;
    } else if models::is_command(&envelope.command_type) {
        models::validate(envelope)?;
    } else if investigator::is_command(&envelope.command_type) {
        investigator::validate(envelope)?;
    } else if experiments::is_command(&envelope.command_type) {
        experiments::validate(envelope)?;
    } else if investigator_tools::is_command(&envelope.command_type) {
        investigator_tools::validate(envelope)?;
    } else if envelope.command_type == development_draw::COMMAND {
        development_draw::request(envelope)?;
    } else if episode::is_command(&envelope.command_type) {
        episode::validate(envelope)?;
    } else if instrument_profile::is_command(&envelope.command_type) {
        instrument_profile::validate(envelope)?;
    } else if collision::is_command(&envelope.command_type) {
        collision::validate(envelope)?;
    } else if provider::is_command(&envelope.command_type) {
        provider::validate(envelope)?;
    } else if envelope.command_type == provider::CANCEL_UNSENT {
        provider::cancel_unsent_request(envelope)?;
    } else if envelope.command_type == provider::CORRECT_COLLECTION {
        provider::correct_collection_request(envelope)?;
    } else {
        parse_command(envelope)?;
    }
    Ok(())
}

fn key(kind: &str, id: &str) -> String {
    format!("{kind}:{id}")
}

fn read(reader: &impl StateReader, key: &str) -> Result<Option<Entity>, LabError> {
    let entity = reader.entity(key)?;
    if let Some(e) = &entity {
        let kind = key
            .split_once(':')
            .ok_or_else(|| corrupt("invalid stored entity key"))?
            .0;
        if e.key != key
            || e.kind != kind
            || e.version == 0
            || e.version > i64::MAX as u64
            || !e.data.is_object()
        {
            return Err(corrupt(
                "stored entity does not match its identity or version",
            ));
        }
    }
    Ok(entity)
}

fn required(reader: &impl StateReader, key: &str) -> Result<Entity, LabError> {
    read(reader, key)?.ok_or_else(|| LabError::NotFound("required entity is absent".into()))
}

fn absent(reader: &impl StateReader, key: &str) -> Result<(), LabError> {
    if read(reader, key)?.is_some() {
        return Err(conflict("entity already exists"));
    }
    Ok(())
}

fn require_precondition(envelope: &Envelope, entity_key: &str) -> Result<(), LabError> {
    if !envelope.preconditions.contains_key(entity_key) {
        return Err(invalid("current entity-version precondition is required"));
    }
    Ok(())
}

fn parse_stored<T: DeserializeOwned>(value: &Value) -> Result<T, LabError> {
    serde_json::from_value(value.clone())
        .map_err(|_| corrupt("stored entity data is incompatible with this release"))
}

fn changed(entity: Entity, data: Value) -> Result<Entity, LabError> {
    let version = entity
        .version
        .checked_add(1)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or_else(|| corrupt("entity version is exhausted"))?;
    Ok(Entity {
        version,
        data,
        ..entity
    })
}

fn created(kind: &str, id: &str, data: Value) -> Entity {
    Entity {
        key: key(kind, id),
        version: 1,
        kind: kind.into(),
        data,
    }
}

fn one(entity: Entity) -> Transition {
    Transition {
        outcome: json!({"entity_key":entity.key,"version":entity.version}),
        writes: vec![entity],
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvestigationData {
    investigation_id: String,
    session_id: String,
    question: String,
    mode: Mode,
    accepted_plan_sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QueueData {
    item_id: String,
    investigation_id: String,
    operation: String,
    arguments: Value,
    after: Vec<String>,
    status: QueueStatus,
    result: Value,
}

fn investigation(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, InvestigationData), LabError> {
    let entity = required(reader, &key("investigation", id))?;
    let data: InvestigationData = parse_stored(&entity.data)?;
    if data.investigation_id != id
        || validate_id(&data.session_id).is_err()
        || validate_content(&data.question).is_err()
        || data
            .accepted_plan_sha256
            .as_ref()
            .is_some_and(|v| validate_digest(v).is_err())
    {
        return Err(corrupt("stored investigation is inconsistent"));
    }
    Ok((entity, data))
}

fn current_focus(reader: &impl StateReader, session_id: &str) -> Result<(Option<Entity>, Option<String>), LabError> {
    let entity = read(reader, &key("session_focus", session_id))?;
    let Some(row) = &entity else { return Ok((None, None)); };
    let focus: SessionFocus = parse_stored(&row.data)?;
    if focus.session_id != session_id {
        return Err(corrupt("stored focus belongs to another session"));
    }
    Ok((entity, focus.investigation_id))
}

fn queue(reader: &impl StateReader, id: &str) -> Result<(Entity, QueueData), LabError> {
    let entity = required(reader, &key("queue", id))?;
    let data: QueueData = parse_stored(&entity.data)?;
    if data.item_id != id
        || validate_id(&data.investigation_id).is_err()
        || validate_id(&data.operation).is_err()
        || !data.arguments.is_object()
        || data.after.len() > 32
    {
        return Err(corrupt("stored queue item is inconsistent"));
    }
    let mut seen = BTreeSet::new();
    for dependency in &data.after {
        if dependency == id || validate_id(dependency).is_err() || !seen.insert(dependency) {
            return Err(corrupt("stored queue dependencies are inconsistent"));
        }
    }
    Ok((entity, data))
}

fn execution_gate(reader: &impl StateReader, id: &str) -> Result<(), LabError> {
    handoff::check_global_new_effect(reader)?;
    let (_, data) = investigation(reader, id)?;
    if data.mode != Mode::Execution || data.accepted_plan_sha256.is_none() {
        return Err(conflict("investigation is not executing an accepted plan"));
    }
    if let Some(control) = read(reader, "lab:control")? {
        let data: LabPause = parse_stored(&control.data)?;
        if data.paused {
            return Err(conflict("lab is paused"));
        }
    }
    Ok(())
}

fn completed_dependencies(reader: &impl StateReader, item: &QueueData) -> Result<(), LabError> {
    for dependency in &item.after {
        let (_, data) = queue(reader, dependency)?;
        if data.investigation_id != item.investigation_id || data.status != QueueStatus::Returned {
            return Err(conflict(
                "queue dependency has not returned in this investigation",
            ));
        }
    }
    Ok(())
}

fn to_value<T: Serialize>(value: T) -> Result<Value, LabError> {
    serde_json::to_value(value).map_err(|_| corrupt("state encoding failed"))
}

/// Decide writes from current point reads. Caller commits all writes atomically.
/// Global-head checks and idempotent replay belong to the store, not the reducer.
pub fn decide(envelope: &Envelope, reader: &impl StateReader) -> Result<Transition, LabError> {
    validate_envelope(envelope)?;
    if qwen_mounted_cpu::channel::is_command(&envelope.command_type){return Err(invalid("mounted CPU requires supervised execution evidence"));}
    if qwen_volume::is_command(&envelope.command_type){return Err(invalid("Qwen volume requires supervised source custody"));}
    if envelope.command_type==olmo_path_command::TYPE{return Err(invalid("OLMo path requires its authenticated administrative issuer"));}
    if olmo_import_status::is_command(&envelope.command_type) || olmo_import_archive::is_command(&envelope.command_type) || olmo_image_cpu::is_command(&envelope.command_type) {
        return Err(invalid("image status requires the selected provisioning owner"));
    }
    if calibration_disposition::is_command(&envelope.command_type) {
        return Err(invalid("CPU disposition requires a qualified physical observation"));
    }
    if envelope.command_type == calibration_replacement::COMMAND {
        return Err(invalid("replacement requires privately selected tickets and reconciled disposition"));
    }
    if envelope.command_type == calibration_phase::COMMAND {
        return Err(invalid("calibration phase requires verified provider originals"));
    }
    if envelope.command_type == calibration_collection::COMMAND {
        return Err(invalid("paid calibration collection requires verified provider originals"));
    }
    if olmo_setup::is_command(&envelope.command_type) {
        return Err(invalid("setup requires the explicitly selected supervised owner"));
    }
    if operating_policy::is_command(&envelope.command_type) {
        return operating_policy::decide(envelope, reader);
    }
    if reconciliation_observation::is_command(&envelope.command_type) {
        return Err(invalid("finite observation requires verified private custody"));
    }
    if envelope.command_type == operating_policy::result_storage::closure::COMMAND {
        return Err(invalid("Tiny closure requires verified physical publication"));
    }
    if provider_storage::is_command(&envelope.command_type)
        || envelope.command_type == provider_storage::CLOSE_COMMAND {
        return Err(invalid("provider storage requires verified private allocation"));
    }
    if startup_retention::is_command(&envelope.command_type) {
        return Err(invalid("startup custody requires verified private originals"));
    }
    if exposure::is_command(&envelope.command_type) {
        return Err(invalid("exposure requires fixed private verification"));
    }
    if activation::is_command(&envelope.command_type) {
        return Err(invalid(
            "activation requires fixed privately verified evidence",
        ));
    }
    if handoff::is_command(&envelope.command_type) {
        return Err(invalid(
            "handoff installation requires privately verified snapshot evidence",
        ));
    }
    if billing::is_command(&envelope.command_type) {
        return Err(invalid(
            "billing commands require privately verified evidence",
        ));
    }
    if execution::is_command(&envelope.command_type) {
        return Err(invalid(
            "execution commands require privately verified admission",
        ));
    }
    if science::is_command(&envelope.command_type) {
        return Err(invalid(
            "scientific commands require privately verified evidence",
        ));
    }
    if context::is_command(&envelope.command_type) {
        return Err(invalid(
            "context retention requires privately verified compilation",
        ));
    }
    for (entity_key, expected) in &envelope.preconditions {
        let actual = read(reader, entity_key)?.map(|e| e.version).unwrap_or(0);
        if actual != *expected {
            return Err(conflict("entity-version precondition failed"));
        }
    }
    if episode::is_command(&envelope.command_type) {
        return episode::decide(envelope, reader);
    }
    if instrument_profile::is_command(&envelope.command_type) {
        return instrument_profile::decide(envelope, reader);
    }
    if collision::is_command(&envelope.command_type) {
        return collision::decide(envelope, reader);
    }
    match parse_command(envelope)? {
        Command::CodexCapture(p) => codex_capture::decide(envelope, reader, p),
        Command::CodexPrepare(p) => codex_capture::prepare(reader, p),
        Command::SessionCreate(p) => {
            absent(reader, &key("session", &p.session_id))?;
            Ok(one(created(
                "session",
                &p.session_id,
                json!({"session_id":p.session_id}),
            )))
        }
        Command::SetMessageTopic(p) => message_topic::decide(reader,envelope,p),
        Command::SessionSetFocus(p) => {
            let session = required(reader, &key("session", &p.session_id))?;
            let data: SessionCreate = parse_stored(&session.data)?;
            if data.session_id != p.session_id {
                return Err(corrupt("session identity is inconsistent"));
            }
            if let Some(id) = &p.investigation_id {
                if investigation(reader, id)?.1.session_id != p.session_id {
                    return Err(invalid("focus investigation does not belong to this session"));
                }
            }
            let (prior, previous_id) = current_focus(reader, &p.session_id)?;
            let data = to_value(&p)?;
            let entity = match prior {
                Some(previous) => changed(previous, data)?,
                None => created("session_focus", &p.session_id, data),
            };
            let outcome = json!({"entity_key":entity.key,"version":entity.version,"session_id":p.session_id,
                "investigation_id":p.investigation_id,"previous_investigation_id":previous_id});
            Ok(Transition {writes:vec![entity], outcome})
        }
        Command::MessageAppend(p) => {
            let session = required(reader, &key("session", &p.session_id))?;
            let data: SessionCreate = parse_stored(&session.data)?;
            if data.session_id != p.session_id {
                return Err(corrupt("session identity is inconsistent"));
            }
            absent(reader, &key("message", &p.message_id))?;
            let session = changed(session.clone(), session.data)?;
            let mut message = created(
                "message",
                &p.message_id,
                json!({"session_id":p.session_id,"message_id":p.message_id,"content":p.content,
                    "insertion_session_version":session.version}),
            );
            let mut outcome = json!({"entity_key":message.key,"version":message.version,
                "session_version":session.version});
            if let Some(expected) = p.routing_focus_version {
                let (row, investigation) = current_focus(reader, &p.session_id)?;
                if row.map_or(0, |e| e.version) != expected {
                    return Err(conflict("session routing focus changed"));
                }
                for record in [&mut message.data, &mut outcome] {
                    record["routing_focus_version"] = json!(expected);
                    record["routing_investigation_id"] = json!(investigation);
                }
            }
            Ok(Transition {writes: vec![session, message], outcome})
        }
        Command::InvestigationCreate(p) => {
            let parent = required(reader, &key("session", &p.session_id))?;
            let parent_data: SessionCreate = parse_stored(&parent.data)?;
            if parent_data.session_id != p.session_id {
                return Err(corrupt("session identity is inconsistent"));
            }
            absent(reader, &key("investigation", &p.investigation_id))?;
            let id = p.investigation_id.clone();
            let data = InvestigationData {
                investigation_id: p.investigation_id,
                session_id: p.session_id,
                question: p.question,
                mode: Mode::Exploration,
                accepted_plan_sha256: None,
            };
            Ok(one(created("investigation", &id, to_value(data)?)))
        }
        Command::InvestigationMode(p) => {
            let (entity, mut data) = investigation(reader, &p.investigation_id)?;
            require_precondition(envelope, &entity.key)?;
            if p.mode == Mode::Execution && data.accepted_plan_sha256.is_none() {
                return Err(conflict("execution requires an accepted plan"));
            }
            data.mode = p.mode;
            Ok(one(changed(entity, to_value(data)?)?))
        }
        Command::StudyBind(p) => investigator_tools::study::bind(envelope,reader,p),
        Command::PlanAccept(p) => {
            let (entity, mut data) = investigation(reader, &p.investigation_id)?;
            require_precondition(envelope, &entity.key)?;
            data.accepted_plan_sha256 = Some(p.plan_sha256);
            Ok(one(changed(entity, to_value(data)?)?))
        }
        Command::TinyInputGrant(grant) => tiny_input_grant::decide(envelope, reader, grant),
        Command::CorrectedPathWindow => olmo_path_window::decide(envelope,reader),
        Command::LabPause(p) => {
            require_precondition(envelope, "lab:control")?;
            let data = json!({"paused":p.paused});
            let entity = match read(reader, "lab:control")? {
                Some(entity) => {
                    let _: LabPause = parse_stored(&entity.data)?;
                    changed(entity, data)?
                }
                None => created("lab", "control", data),
            };
            Ok(one(entity))
        }
        Command::QueueEnqueue(p) => {
            investigation(reader, &p.investigation_id)?;
            absent(reader, &key("queue", &p.item_id))?;
            for dependency in &p.after {
                let (_, data) = queue(reader, dependency)?;
                if data.investigation_id != p.investigation_id {
                    return Err(conflict("dependency belongs to another investigation"));
                }
            }
            let id = p.item_id.clone();
            let data = QueueData {
                item_id: p.item_id,
                investigation_id: p.investigation_id,
                operation: p.operation,
                arguments: p.arguments,
                after: p.after,
                status: QueueStatus::Queued,
                result: Value::Null,
            };
            Ok(one(created("queue", &id, to_value(data)?)))
        }
        Command::QueuePrepare(p) => {
            let (entity, mut data) = queue(reader, &p.item_id)?;
            require_precondition(envelope, &entity.key)?;
            if data.status != QueueStatus::Queued {
                return Err(conflict("queue item is not queued"));
            }
            execution_gate(reader, &data.investigation_id)?;
            completed_dependencies(reader, &data)?;
            data.status = QueueStatus::Prepared;
            let entity = changed(entity, to_value(data)?)?;
            Ok(Transition {
                outcome: json!({"entity_key":entity.key,"version":entity.version,
                "status":"prepared","external_dispatch_authorized":false}),
                writes: vec![entity],
            })
        }
        Command::QueueConsume(p) => {
            let (entity, mut data) = queue(reader, &p.item_id)?;
            require_precondition(envelope, &entity.key)?;
            if data.status != QueueStatus::Prepared {
                return Err(conflict("queue item is not prepared"));
            }
            execution_gate(reader, &data.investigation_id)?;
            completed_dependencies(reader, &data)?;
            data.status = QueueStatus::Consumed;
            let entity = changed(entity, to_value(data)?)?;
            Ok(Transition {
                outcome: json!({"entity_key":entity.key,"version":entity.version,
                "status":"consumed","external_dispatch_authorized":false}),
                writes: vec![entity],
            })
        }
        Command::QueueReturn(p) => {
            let (entity, mut data) = queue(reader, &p.item_id)?;
            require_precondition(envelope, &entity.key)?;
            if data.status != QueueStatus::Consumed {
                return Err(conflict(
                    "queue item has no outstanding consumed invocation",
                ));
            }
            data.status = p.status;
            data.result = p.result;
            let entity = changed(entity, to_value(data)?)?;
            Ok(Transition {
                outcome: json!({"entity_key":entity.key,"version":entity.version,
                "status":p.status,"external_dispatch_authorized":false}),
                writes: vec![entity],
            })
        }
    }
}
