//! Closed paid-operation admission over the original budget and execution ledger.
//! Qualification is supplied by the fixed Store source, never inferred from a
//! request, a timeout, a price estimate, or retained inherited Unsupported rows.
use crate::{activation as a, execution as ex, *};
use lab_accounting::{self as accounting, Money, Total};

#[path = "reserved_paid_owned.rs"]
mod owned;
#[path = "reserved_paid_kimi_window.rs"]
pub(crate) mod kimi_window;
pub use kimi_window::{KimiWindow,KIMI_WINDOW};
pub const PROFILE: &str = "reserved_paid_operation_enrollment_v1";
pub const SOURCE: &str = "qualified_fixed_reserved_paid_operations_v1";
pub const FIXTURE_SOURCE: &str = "reserved_paid_operations_test_fixture_v1";
pub const INSTRUMENT: &str = "fixed_image_provisioning_v1";

// The archived proof contains the exact request and account originals in base64.
// Command documents, ledger rows and nested issuer terms keep their own codecs.
const QUALIFICATION_ORIGINAL_V1_LIMITS: JsonLimits = JsonLimits {
    depth: RECORD_LIMITS.depth,
    bytes: ex::MAX_OBJECT_BYTES as usize,
};

/// Canonical JSON for the bounded external qualification object referenced by
/// paid enrollment. Within the old record limit the bytes are identical.
pub fn qualification_original_bytes_v1<T: Serialize>(original: &T) -> Result<Vec<u8>, LabError> {
    let value = serde_json::to_value(original).map_err(|_| invalid("paid qualification encoding failed"))?;
    encode_json(&value, QUALIFICATION_ORIGINAL_V1_LIMITS)
}

pub fn decode_qualification_original_v1(raw: &[u8]) -> Result<Value, LabError> {
    decode_json(raw, QUALIFICATION_ORIGINAL_V1_LIMITS)
}

#[cfg(test)]
#[path = "reserved_paid_selection_tests.rs"]
mod selection_tests;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Operation { AppCreate, ImageBuildImport, RegistrySecretEnroll }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImageReadAllowance {pub maximum_reads:u32,pub aggregate_response_bytes:u64,pub maximum_response_bytes:u64,pub maximum_timeout_seconds:u32}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Selection {
    AdminRegistry { declaration_sha256: String },
    Provisioning { operation: Operation, declaration_sha256: String },
    Provider { capability_id: String, target_enrollment_sha256: String,
        adapter_release_sha256: String, maximum_output_tokens: u32,
        #[serde(default,skip_serializing_if="Option::is_none")]
        request_sha256:Option<String> },
    OwnedProvider { capability_id: String, target_enrollment_sha256: String,
        adapter_release_sha256: String, maximum_output_tokens: u32,
        investigator_id: String, context_id: String, initial_request_sha256: String,
        maximum_turns: u32 },
    SessionProvider { capability_id: String, target_enrollment_sha256: String,
        adapter_release_sha256: String, maximum_output_tokens: u32,
        issuer_sha256: String, issuer_aggregate_reservation_nano_usd: Money, investigator_id: String, context_id: String,
        initial_request_sha256: String, maximum_turns: u32 },
    KimiSessionProviderV1 { capability_id: String, target_enrollment_sha256: String,
        adapter_release_sha256: String, maximum_output_tokens: u32,
        issuer_sha256: String, issuer_aggregate_reservation_nano_usd: Money, investigator_id: String, context_id: String,
        initial_request_sha256: String, maximum_turns: u32 },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FableWindow {
    pub prepared_request_sha256: String,
    pub first_turn_index: u32,
}

pub const FABLE_WINDOW: &str = "reserved_paid_fable_session_window_v2";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentDocument {
    pub schema_version: u32,
    pub profile: String,
    pub generation: String,
    pub handoff_id: String,
    pub activation_id: String,
    pub activation_current_version: u64,
    pub budget_id: String,
    pub released_authority_nano_usd: Money,
    pub retained_spent_floor_nano_usd: Total,
    pub retained_hold_floor_nano_usd: Total,
    pub exposure_mapping_sha256: String,
    pub source_inventory_sha256: String,
    pub account_reference: String,
    pub workspace_id: Option<String>,
    pub sender_config_sha256: String,
    pub cost_policy_sha256: String,
    pub selection: Selection,
    pub maximum_reservation_nano_usd: Money,
    pub aggregate_reservation_nano_usd: Money,
    pub maximum_timeout_seconds: u32,
    pub maximum_request_bytes: u64,
    pub maximum_response_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_read_allowance: Option<ImageReadAllowance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fable_window: Option<FableWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kimi_window: Option<KimiWindow>,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
}

impl EnrollmentDocument {
    /// Check the incremental window against the investigator's absolute turn index.
    pub fn fable_window_offset(&self, turn_index: u32, request_sha256: &str) -> Result<Option<u32>, LabError> {
        let Some(window) = &self.fable_window else { return Ok(None) };
        let per_call = self.maximum_reservation_nano_usd.get();
        let calls = self.aggregate_reservation_nano_usd.get().checked_div(per_call)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| invalid("invalid Fable window bound"))?;
        let offset = turn_index.checked_sub(window.first_turn_index)
            .filter(|offset| *offset < calls && (*offset == 0) == (request_sha256 == window.prepared_request_sha256))
            .ok_or_else(|| conflict("request exceeds the prepared Fable continuation window"))?;
        Ok(Some(offset))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentData {
    pub enrollment_id: String,
    pub document: EnrollmentDocument,
    pub producer_profile: String,
    pub origin: remote::ObjectRef,
    pub legacy_finality_established: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeBinding { pub scope_id: String, pub enrollment_id: String }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningBinding {
    pub enrollment_id: String,
    pub operation: Operation,
    pub declaration_sha256: String,
    pub account_reference: String,
    pub workspace_id: String,
    pub sender_config_sha256: String,
    pub cost_policy_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Instrument {
    pub schema_version: u32,
    pub profile: String,
    pub purpose: ProvisioningBinding,
    pub timeout_seconds: u32,
    pub maximum_request_bytes: u64,
    pub maximum_response_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_expiry_unix_seconds: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ImageSource {
    Registry { repository_digest: String },
    Context { context_sha256: String, base_repository_digest: String },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Declaration {
    AppCreate { app_name: String, environment_name: String },
    ImageBuildImport { app_id: String, source: ImageSource,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registry_secret_enrollment_sha256: Option<String> },
    RegistrySecretEnroll { app_id: String, registry_domain: String,
        principal_sha256: String, credential_enrollment_sha256: String, expires_unix_seconds: u64 },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request { pub schema_version: u32, pub declaration: Declaration }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Usage { pub enrollment_id: String, pub allocated_nano_usd: Total }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub observation_id: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
    pub request_sha256: String,
    pub enrollment_id: String,
    pub receipt: remote::ObjectRef,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_id: Option<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome { Completed, Failed, Refused, Uncertain }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Evidence { Enroll { data: EnrollmentData }, Observe { observation: Observation }, ImageRead {data:ImageReadData} }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImageReadData {pub read_id:String,pub execution_id:String,pub attempt_id:String,pub worker_id:String,
    pub consumption_command_id:String,pub request_sha256:String,pub enrollment_id:String,pub original_observation_id:String,
    pub original_receipt:remote::ObjectRef,pub maximum_response_bytes:u64,pub timeout_seconds:u32,pub observation_id:Option<String>}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImageReadUsage {pub execution_id:String,pub reads:u32,pub response_bytes:u64}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageReadRequest {attempt_id:String,read_id:String,original_observation_id:String}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control { enrollment_sha256: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveRequest { attempt_id: String, observation_id: String }

pub fn digest(value: &impl Serialize) -> Result<String, LabError> {
    Ok(format!("{:x}", Sha256::digest(canonical_record_bytes(&to_value(value)?)?)))
}
pub fn validate_binding(b: &ProvisioningBinding) -> Result<(), LabError> {
    validate_id(&b.account_reference)?;
    validate_id(&b.workspace_id)?;
    for h in [&b.enrollment_id, &b.declaration_sha256, &b.sender_config_sha256, &b.cost_policy_sha256] {
        validate_digest(h)?;
    }
    Ok(())
}
pub fn validate_document(d: &EnrollmentDocument) -> Result<(), LabError> {
    let profile_ok = if let Some(window) = &d.kimi_window {
        kimi_window::validate(d, window)?;
        d.fable_window.is_none() && d.schema_version == 3 && d.profile == KIMI_WINDOW
    } else if let Some(window) = &d.fable_window {
        validate_digest(&window.prepared_request_sha256)?;
        window.first_turn_index > 0 && d.schema_version == 2 && d.profile == FABLE_WINDOW
            && matches!(d.selection, Selection::SessionProvider { .. })
    } else { d.schema_version == 1 && d.profile == PROFILE };
    if !profile_ok || d.activation_current_version == 0
        || d.maximum_reservation_nano_usd == Money::ZERO
        || d.maximum_reservation_nano_usd > d.aggregate_reservation_nano_usd
        || d.retained_spent_floor_nano_usd.get() < 0 || d.retained_hold_floor_nano_usd.get() < 0
        || d.valid_from_unix_seconds >= d.valid_until_unix_seconds
        || !(1..=3600).contains(&d.maximum_timeout_seconds)
        || !(1..=ex::MAX_OBJECT_BYTES).contains(&d.maximum_request_bytes) {
        return Err(invalid("reserved paid operation bounds"));
    }
    for id in [&d.generation, &d.handoff_id, &d.activation_id, &d.budget_id, &d.account_reference] { validate_id(id)?; }
    for h in [&d.exposure_mapping_sha256, &d.source_inventory_sha256,
        &d.sender_config_sha256, &d.cost_policy_sha256] { validate_digest(h)?; }
    match &d.selection {
        Selection::AdminRegistry { declaration_sha256 } => {
            validate_digest(declaration_sha256)?;
            if d.account_reference != crate::admin_registry::ACCOUNT || d.workspace_id.is_some()
                || d.maximum_response_bytes.is_none_or(|n| !(1..=ex::MAX_OBJECT_BYTES).contains(&n)) {
                return Err(invalid("administrative registry account/response bounds"));
            }
        }
        Selection::Provisioning { declaration_sha256, .. } => {
            validate_digest(declaration_sha256)?;
            validate_id(d.workspace_id.as_deref().ok_or_else(|| invalid("provisioning workspace identity required"))?)?;
            if d.maximum_response_bytes.is_none_or(|n| !(1..=ex::MAX_OBJECT_BYTES).contains(&n)) {
                return Err(invalid("provisioning response bound required"));
            }
        }
        Selection::Provider { capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens, .. }
        | Selection::OwnedProvider { capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens, .. }
        | Selection::KimiSessionProviderV1 { capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens, .. }
        | Selection::SessionProvider { capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens, .. } => {
            if d.workspace_id.is_some() || d.maximum_response_bytes.is_some() || *maximum_output_tokens == 0 || *maximum_output_tokens > 1_000_000 {
                return Err(invalid("Provider admission uses original token bounds, not Modal workspace or invented byte conversion"));
            }
            validate_id(capability_id)?; validate_digest(target_enrollment_sha256)?; validate_digest(adapter_release_sha256)?;
            if let Selection::Provider { request_sha256: Some(sha), .. } = &d.selection { validate_digest(sha)?; }
            owned::validate(&d.selection)?;
            if let Selection::SessionProvider { issuer_aggregate_reservation_nano_usd, .. } | Selection::KimiSessionProviderV1 { issuer_aggregate_reservation_nano_usd, .. } = &d.selection {
                if d.aggregate_reservation_nano_usd > *issuer_aggregate_reservation_nano_usd {return Err(invalid("session allocation exceeds issuer aggregate"));}
            }
            if let Selection::OwnedProvider { maximum_turns, .. } | Selection::SessionProvider { maximum_turns, .. } | Selection::KimiSessionProviderV1 { maximum_turns, .. } = &d.selection {
                let calls = if let Some(window) = &d.fable_window {
                    let per = d.maximum_reservation_nano_usd.get();
                    let gross = d.aggregate_reservation_nano_usd.get();
                    let calls = u32::try_from(gross / per).map_err(|_| invalid("invalid Fable window size"))?;
                    if gross % per != 0 || calls == 0 || window.first_turn_index.checked_add(calls).is_none_or(|end| end > *maximum_turns) {
                        return Err(invalid("Fable window exceeds original session"));
                    }
                    calls
                } else { *maximum_turns };
                if d.maximum_reservation_nano_usd.get().checked_mul(i64::from(calls)) != Some(d.aggregate_reservation_nano_usd.get()) {
                    return Err(invalid("owned Provider aggregate differs from finite turns"));
                }
            }
        }
    }
    if let Some(a)=&d.image_read_allowance {
        if !matches!(d.selection,Selection::Provisioning {operation:Operation::ImageBuildImport,..}|Selection::AdminRegistry{..})
            || !(1..=64).contains(&a.maximum_reads)||a.maximum_response_bytes==0||a.maximum_response_bytes>16*1024*1024
            ||a.aggregate_response_bytes<a.maximum_response_bytes||a.aggregate_response_bytes>1024*1024*1024
            ||!(1..=60).contains(&a.maximum_timeout_seconds) {return Err(invalid("image read allowance is not a finite selected tail"));}
    }
    Ok(())
}
fn repository(value: &str) -> Result<(), LabError> {
    let Some((name, sha)) = value.rsplit_once("@sha256:") else { return Err(invalid("digest-pinned image required")); };
    validate_digest(sha)?;
    if name.is_empty() || name.len() > 380 || !name.contains('/') || name.contains("..")
        || name.contains("//") || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./:_-".contains(&b)) {
        return Err(invalid("image repository differs"));
    }
    Ok(())
}
pub fn validate_instrument(i: &Instrument) -> Result<(), LabError> {
    validate_binding(&i.purpose)?;
    if i.schema_version != 1 || i.profile != INSTRUMENT || !(1..=3600).contains(&i.timeout_seconds)
        || !(1..=ex::MAX_OBJECT_BYTES).contains(&i.maximum_request_bytes)
        || !(1..=ex::MAX_OBJECT_BYTES).contains(&i.maximum_response_bytes)
        || match i.purpose.operation {
            Operation::RegistrySecretEnroll => i.credential_expiry_unix_seconds.is_none_or(|t| t == 0),
            _ => i.credential_expiry_unix_seconds.is_some(),
        } {
        return Err(invalid("provisioning instrument bounds"));
    }
    Ok(())
}
pub fn decode_instrument(raw: &[u8]) -> Result<Option<Instrument>, LabError> {
    // Historical generic local instruments may be opaque non-JSON bytes. Only
    // the exact recognized new profile claims this decoder; old bytes retain
    // their original path and malformed recognized fields still refuse.
    let value = match decode_record_json(raw) { Ok(v) => v, Err(_) => return Ok(None) };
    if value.get("profile").and_then(Value::as_str) != Some(INSTRUMENT) { return Ok(None); }
    let i: Instrument = payload(&value)?; validate_instrument(&i)?; Ok(Some(i))
}
pub fn specification_sha256(b: &ProvisioningBinding) -> Result<String, LabError> {
    digest(&json!({"schema_version":1,"profile":"image_provisioning_specification_v1",
        "account_reference":b.account_reference,"workspace_id":b.workspace_id,
        "operation":b.operation,"declaration_sha256":b.declaration_sha256}))
}
pub fn validate_request(i: &Instrument, raw: &[u8]) -> Result<(), LabError> {
    validate_instrument(i)?;
    if raw.is_empty() || raw.len() as u64 > i.maximum_request_bytes { return Err(invalid("provisioning request bound")); }
    let q: Request = payload(&decode_record_json(raw)?)?;
    let operation = match &q.declaration {
        Declaration::AppCreate { app_name, environment_name } => {
            validate_id(app_name)?;
            if environment_name != "main" { return Err(invalid("provisioning uses the existing authenticated main environment")); }
            Operation::AppCreate
        }
        Declaration::ImageBuildImport { app_id, source, registry_secret_enrollment_sha256 } => {
            validate_id(app_id)?;
            if !app_id.starts_with("ap-") || app_id.len() <= 3 { return Err(invalid("provisioning app identity")); }
            if let Some(secret) = registry_secret_enrollment_sha256 { validate_digest(secret)?; }
            let repository_name = match source {
                ImageSource::Registry { repository_digest } => repository_digest,
                ImageSource::Context { base_repository_digest, .. } => base_repository_digest,
            };
            if repository_name.contains(".dkr.ecr.") && registry_secret_enrollment_sha256.is_none() {
                return Err(invalid("private ECR requires an explicit qualified registry secret enrollment"));
            }
            match source {
                ImageSource::Registry { repository_digest } => repository(repository_digest)?,
                ImageSource::Context { context_sha256, base_repository_digest } => {
                    validate_digest(context_sha256)?; repository(base_repository_digest)?;
                }
            }
            Operation::ImageBuildImport
        }
        Declaration::RegistrySecretEnroll { app_id, registry_domain, principal_sha256, credential_enrollment_sha256, expires_unix_seconds } => {
            validate_id(app_id)?; validate_digest(principal_sha256)?; validate_digest(credential_enrollment_sha256)?;
            let account = registry_domain.split('.').next().unwrap_or("");
            if !app_id.starts_with("ap-") || app_id.len() <= 3 || registry_domain.len() > 253
                || account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit())
                || registry_domain != &format!("{account}.dkr.ecr.us-east-2.amazonaws.com")
                || i.credential_expiry_unix_seconds != Some(*expires_unix_seconds) {
                return Err(invalid("registry enrollment is not the selected fixed ECR credential reference"));
            }
            Operation::RegistrySecretEnroll
        }
    };
    if q.schema_version != 1 || operation != i.purpose.operation || digest(&q.declaration)? != i.purpose.declaration_sha256 {
        return Err(conflict("provisioning declaration differs from exact instrument"));
    }
    Ok(())
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, "reserved_paid.enroll" | "reserved_paid.revoke" | "reserved_paid.observe" | "reserved_paid.image_read_admit")
}
pub fn validate(c: &Envelope) -> Result<(), LabError> {
    match c.command_type.as_str() {
        "reserved_paid.enroll" | "reserved_paid.revoke" => {
            let q: Control = payload(&c.payload)?; validate_digest(&q.enrollment_sha256)
        }
        "reserved_paid.observe" => { let q: ObserveRequest = payload(&c.payload)?; validate_id(&q.attempt_id)?; validate_id(&q.observation_id) }
        "reserved_paid.image_read_admit" => {let q:ImageReadRequest=payload(&c.payload)?;validate_id(&q.attempt_id)?;validate_id(&q.read_id)?;validate_id(&q.original_observation_id)}
        _ => Err(invalid("unsupported reserved paid command")),
    }
}
fn valid_producer(d:&EnrollmentData)->bool {
    match d.document.selection {
        Selection::AdminRegistry{..} => matches!(d.producer_profile.as_str(),crate::admin_registry::SOURCE|crate::admin_registry::FIXTURE_SOURCE),
        _ => matches!(d.producer_profile.as_str(),SOURCE|FIXTURE_SOURCE),
    }
}
/// Read a validated enrollment through the existing point-read validator.
/// Returned records convey no freshness, issuer or dispatch capability.
pub fn enrollment(r: &impl StateReader, id: &str) -> Result<(Entity, EnrollmentData), LabError> {
    data(r, id)
}

pub(crate) fn data(r: &impl StateReader, id: &str) -> Result<(Entity, EnrollmentData), LabError> {
    validate_digest(id)?;
    let e = required(r, &key("reserved_paid_enrollment", id))?;
    let d: EnrollmentData = parse_stored(&e.data)?;
    validate_document(&d.document)?;
    if e.version != 1 || d.enrollment_id != id || digest(&d.document)? != id
        || d.legacy_finality_established || !valid_producer(&d)
        || d.origin.size_bytes == 0 || d.origin.size_bytes > ex::MAX_OBJECT_BYTES {
        return Err(corrupt("reserved paid enrollment identity"));
    }
    validate_digest(&d.origin.sha256)?;
    Ok((e, d))
}
fn check_current(c: &Envelope, r: &impl StateReader, d: &EnrollmentData, initial: bool) -> Result<(), LabError> {
    let (hp, h) = handoff::current(r)?.ok_or_else(|| conflict("reserved paid requires imported authority"))?;
    let hc = required(r, handoff::CURRENT_KEY)?;
    let (ap, active) = a::require_active(r)?.ok_or_else(|| conflict("reserved paid requires active authority"))?;
    let (ep, ee, exposure) = exposure::current(r)?.ok_or_else(|| conflict("complete exposure required"))?;
    let (be, b) = ex::budget(r, &d.document.budget_id)?;
    for e in [&hc, &hp, &ap, &ep, &ee, &be] { require_precondition(c, &e.key)?; }
    let doc = &d.document;
    if let Selection::KimiSessionProviderV1 { capability_id, target_enrollment_sha256, adapter_release_sha256,
        maximum_output_tokens, issuer_sha256, .. } = &doc.selection {
        if !a::is_kimi_session_composite(&active.document) || !active.document.capabilities.iter().any(|cap|
            matches!(cap, a::Capability::Provider { capability_id: id, target_enrollment_sha256: target, adapter_release_sha256: release,
                account_reference, cost_bound_policy_sha256, maximum_output_tokens: output, maximum_request_bytes, maximum_timeout_seconds,
                minimum_reservation_nano_usd, maximum_reservation_nano_usd, .. }
            if id == capability_id && target == target_enrollment_sha256 && release == adapter_release_sha256
                && account_reference == &doc.account_reference && cost_bound_policy_sha256 == issuer_sha256
                && output == maximum_output_tokens && doc.maximum_request_bytes <= *maximum_request_bytes
                && doc.maximum_timeout_seconds <= *maximum_timeout_seconds
                && (*minimum_reservation_nano_usd..=*maximum_reservation_nano_usd).contains(&doc.maximum_reservation_nano_usd))) {
            return Err(conflict("Kimi session enrollment differs from its activated issuer and bounds"));
        }
    }
    if doc.handoff_id != h.handoff_id || doc.budget_id != h.document.budget_id
        || doc.generation != h.document.target_generation
        || doc.activation_id != active.activation_id || doc.activation_current_version != ap.version
        || doc.exposure_mapping_sha256 != exposure.mapping_sha256
        || doc.source_inventory_sha256 != exposure::digest(&exposure.source)?
        || b.authority.released() != doc.released_authority_nano_usd
        || b.totals.spent_nano_usd < doc.retained_spent_floor_nano_usd
        || b.totals.reserved_nano_usd < doc.retained_hold_floor_nano_usd
        || initial && (b.totals.spent_nano_usd != doc.retained_spent_floor_nano_usd
            || b.totals.reserved_nano_usd != doc.retained_hold_floor_nano_usd)
        || !matches!(d.producer_profile.as_str(),SOURCE|crate::admin_registry::SOURCE)
            && active.document.provenance_profile != "test_fixture_only_v1" {
        return Err(conflict("reserved paid current authority or retained floors changed"));
    }
    accounting::indexed_budget_totals(&b.authority, &b.totals).map_err(|_| conflict("reserved paid budget invalid"))?;
    if read(r, &key("reserved_paid_revocation", &d.enrollment_id))?.is_some() { return Err(conflict("reserved paid enrollment revoked")); }
    require_precondition(c, &key("reserved_paid_revocation", &d.enrollment_id))?;
    Ok(())
}
pub fn recheck(c: &Envelope, r: &impl StateReader, id: &str) -> Result<EnrollmentData, LabError> {
    for (key, expected) in &c.preconditions {
        if read(r, key)?.map_or(0, |e| e.version) != *expected { return Err(conflict("paid entity version changed")); }
    }
    let (e, d) = data(r, id)?; require_precondition(c, &e.key)?; check_current(c, r, &d, false)?; Ok(d)
}
fn scope_id(c: &Envelope, r: &impl StateReader) -> Result<Option<String>, LabError> {
    match c.command_type.as_str() {
        "execution.submit" => Ok(c.payload.get("scope_id").and_then(Value::as_str).map(str::to_owned)),
        "attempt.claim" | "attempt.consume_start" => {
            let Some(id) = c.payload.get("attempt_id").and_then(Value::as_str) else { return Ok(None); };
            let (_, attempt) = ex::attempt(r, id)?; let (_, e) = ex::execution(r, &attempt.execution_id)?; Ok(Some(e.scope_id))
        }
        _ => Ok(None),
    }
}
pub fn scope_binding(r: &impl StateReader, id: &str) -> Result<Option<ScopeBinding>, LabError> {
    let Some(e) = read(r, &key("reserved_paid_scope", id))? else { return Ok(None); };
    let b: ScopeBinding = parse_stored(&e.data)?;
    if e.version != 1 || b.scope_id != id { return Err(corrupt("reserved paid scope identity")); }
    validate_digest(&b.enrollment_id)?; Ok(Some(b))
}
pub fn selected(c: &Envelope, r: &impl StateReader) -> Result<Option<EnrollmentData>, LabError> {
    if matches!(c.command_type.as_str(),"execution.scope_admit"|"admin_registry.scope_admit") {
        let ids: Vec<_> = c.preconditions.keys().filter_map(|k| k.strip_prefix("reserved_paid_enrollment:")).collect();
        if ids.len() > 1 { return Err(invalid("mixed reserved paid enrollments")); }
        return ids.first().map(|id| recheck(c, r, id)).transpose();
    }
    let Some(id) = scope_id(c, r)? else { return Ok(None); };
    let Some(binding) = scope_binding(r, &id)? else {
        if c.preconditions.keys().any(|k| k.starts_with("reserved_paid_enrollment:")) { return Err(conflict("scope lacks reserved paid selection")); }
        return Ok(None);
    };
    require_precondition(c, &key("reserved_paid_scope", &id))?;
    Ok(Some(recheck(c, r, &binding.enrollment_id)?))
}
pub(crate) fn match_effect(d: &EnrollmentData, effect: &a::EffectBinding, r: &impl StateReader) -> Result<(), LabError> {
    let doc = &d.document;
    if effect.reservation_nano_usd != doc.maximum_reservation_nano_usd { return Err(conflict("exact paid reservation required")); }
    match (&doc.selection, &effect.effect) {
        (Selection::AdminRegistry{..},a::Effect::AdminRegistry{instrument,request_bytes}) => {
            crate::admin_registry::match_enrollment(d,effect,instrument,*request_bytes)?;
        }
        (Selection::Provisioning { operation, declaration_sha256 }, a::Effect::Provisioning { instrument, request_bytes }) => {
            validate_instrument(instrument)?;
            let b = &instrument.purpose;
            if effect.resource_class != ex::ResourceClass::Cpu || b.enrollment_id != d.enrollment_id
                || effect.specification_sha256 != specification_sha256(b)?
                || &b.operation != operation || &b.declaration_sha256 != declaration_sha256
                || b.account_reference != doc.account_reference || b.sender_config_sha256 != doc.sender_config_sha256
                || doc.workspace_id.as_deref() != Some(b.workspace_id.as_str())
                || b.cost_policy_sha256 != doc.cost_policy_sha256 || instrument.timeout_seconds > doc.maximum_timeout_seconds
                || instrument.maximum_request_bytes > doc.maximum_request_bytes
                || Some(instrument.maximum_response_bytes) > doc.maximum_response_bytes || *request_bytes == 0
                || instrument.credential_expiry_unix_seconds.is_some_and(|expiry| doc.valid_until_unix_seconds > expiry)
                || *request_bytes > instrument.maximum_request_bytes { return Err(conflict("provisioning exceeds exact paid enrollment")); }
        }
        (Selection::Provider { capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens, .. }
        | Selection::OwnedProvider { capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens, .. }
        | Selection::KimiSessionProviderV1 { capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens, .. }
        | Selection::SessionProvider { capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens, .. }, a::Effect::Provider { instrument, request_bytes, maximum_output_tokens: actual_output }) => {
            let bound = a::check_effect(r, effect)?;
            let (_, active) = a::require_active(r)?.ok_or_else(|| conflict("provider activation unavailable"))?;
            let cap = active.document.capabilities.iter().find(|v| v.id() == capability_id).ok_or_else(|| conflict("provider capability unavailable"))?;
            let a::Capability::Provider { account_reference, cost_bound_policy_sha256, maximum_output_tokens: capability_output, .. } = cap else { return Err(conflict("paid selection is not Provider")); };
            let kimi_session = matches!(doc.selection, Selection::KimiSessionProviderV1 { .. });
            if kimi_session != (instrument.profile == crate::provider::CAPPED_KIMI_SESSION) {
                return Err(conflict("capped Kimi session selection and instrument differ"));
            }
            let expected_issuer = if let Selection::KimiSessionProviderV1 { issuer_sha256, .. } = &doc.selection {
                if !a::is_kimi_session_composite(&active.document) { return Err(conflict("Kimi session issuer activation required")); }
                issuer_sha256
            } else if let Selection::SessionProvider { issuer_sha256, .. } = &doc.selection {
                if !a::is_composite(&active.document) { return Err(conflict("session Provider requires composite issuer activation")); }
                issuer_sha256
            } else { &doc.cost_policy_sha256 };
            if bound.capability_id != *capability_id || bound.target_enrollment_sha256 != *target_enrollment_sha256
                || instrument.adapter_release_sha256 != *adapter_release_sha256 || account_reference != &doc.account_reference
                || cost_bound_policy_sha256 != expected_issuer || instrument.timeout_seconds > doc.maximum_timeout_seconds
                || maximum_output_tokens != capability_output
                || matches!(&doc.selection, Selection::Provider { request_sha256: Some(sha), .. } if sha != &effect.request_sha256)
                || actual_output > maximum_output_tokens
                || *request_bytes > doc.maximum_request_bytes { return Err(conflict("paid Provider selection differs")); }
        }
        _ => return Err(conflict("reserved paid selection excludes unrelated effects")),
    }
    Ok(())
}
/// Pure current ownership check; it issues no cost or dispatch capability.
/// Called before scope/charge writes and current start; never by collection replay.
pub fn check_owned_provider_current(selection: &Selection, reader: &impl StateReader,
    investigation: &str, request: &str, new_execution: bool) -> Result<(), LabError> {
    owned::check(selection, reader, investigation, request, new_execution)
}
/// Stable shared high-water key. Revoking a session never changes this identity.
pub fn owned_request_allocation_key(d:&EnrollmentDocument,request:&str)->Result<Option<String>,LabError>{owned::request_key(d,request)}
pub fn issuer_usage_key(d:&EnrollmentDocument)->Result<Option<String>,LabError>{owned::issuer_key(d)}
pub fn provisioning_activation(r: &impl StateReader, effect: &a::EffectBinding, i: &Instrument, request_bytes: u64) -> Result<a::ActiveBinding, LabError> {
    let (_, d) = data(r, &i.purpose.enrollment_id)?;
    // Current budget/exposure/time/CAS are checked by the selected command window;
    // this separate effect check cannot issue a financial or external permit.
    let (pointer, active) = a::require_active(r)?.ok_or_else(|| conflict("provisioning activation absent"))?;
    let proposal = a::EffectBinding { effect: a::Effect::Provisioning { instrument: i.clone(), request_bytes }, ..effect.clone() };
    match_effect(&d, &proposal, r)?;
    if d.document.activation_id != active.activation_id || pointer.version != d.document.activation_current_version {
        return Err(conflict("provisioning activation changed"));
    }
    Ok(a::ActiveBinding { handoff_id: d.document.handoff_id, activation_id: active.activation_id,
        current_version: pointer.version, capability_id: format!("provisioning-{}", &d.enrollment_id[..32]),
        target_enrollment_sha256: d.enrollment_id, source_fence_fingerprint_sha256: active.fence.source_fence_fingerprint_sha256 })
}
pub fn check_scope(c: &Envelope, r: &impl StateReader, scope: &ex::ScopeDocument,
    effects: Option<&BTreeMap<String, a::EffectBinding>>) -> Result<Vec<Entity>, LabError> {
    if effects.is_some_and(|values|values.values().any(|e|matches!(&e.effect,a::Effect::AdminRegistry{..}))){
        return Err(conflict("administrative registry cannot borrow a scientific scope"));
    }
    let Some(d) = selected(c, r)? else {
        if effects.is_some_and(|values| values.values().any(|e| matches!(&e.effect,
            a::Effect::Provider { instrument, .. } if instrument.profile == crate::provider::CAPPED_KIMI_SESSION))) {
            return Err(conflict("capped Kimi scope requires an owned session enrollment"));
        }
        if effects.is_some_and(|values| values.values().any(|e| matches!(&e.effect, a::Effect::Provisioning { .. }))) {
            return Err(conflict("provisioning scope requires explicit paid enrollment selection"));
        }
        if effects.is_some_and(|values|values.values().any(|e|matches!(&e.effect,a::Effect::Provider{..})))
            &&a::require_active(r)?.is_some_and(|(_,active)|active.document.provenance_profile=="fixed_linux_retirement_v1"){
            return Err(conflict("production Provider scope requires explicit paid enrollment selection"));
        }
        return Ok(Vec::new());
    };
    if matches!(d.document.selection,Selection::AdminRegistry{..}) { return Err(conflict("administrative registry requires its distinct owner/scope command")); }
    if c.payload.get("sandbox_enrollment_sha256").is_some_and(|v| !v.is_null())
        || scope.budget_id != d.document.budget_id || scope.entries.is_empty() {
        return Err(conflict("reserved paid scope cannot mix admission families"));
    }
    let effects = effects.ok_or_else(|| invalid("reserved paid owned effects required"))?;
    for entry in &scope.entries {
        if entry.remote_tiny_transport.is_some() || entry.source_model_id.is_some() { return Err(conflict("reserved paid scope excludes numerical/model transport")); }
        let effect = effects.get(&entry.specification_sha256).ok_or_else(|| invalid("paid scope effect missing"))?;
        match_effect(&d, effect, r)?;
        owned::check_document(&d.document, r, &scope.investigation_id, &effect.request_sha256, true)?;
    }
    let id = c.payload.get("scope_id").and_then(Value::as_str).ok_or_else(|| invalid("paid scope identity"))?;
    let k = key("reserved_paid_scope", id); require_precondition(c, &k)?; absent(r, &k)?;
    Ok(vec![created("reserved_paid_scope", id, to_value(ScopeBinding { scope_id: id.into(), enrollment_id: d.enrollment_id })?)])
}
pub fn check_execution(c: &Envelope, r: &impl StateReader, e: &ex::ExecutionData) -> Result<(), LabError> {
    let Some(binding) = scope_binding(r, &e.scope_id)? else {
        if e.provisioning.is_some()||e.admin_registry.is_some() { return Err(corrupt("administrative purpose lost paid scope")); } return Ok(());
    };
    let d = recheck(c, r, &binding.enrollment_id)?;
    require_precondition(c, &key("execution", &e.execution_id))?;
    require_precondition(c, &key("resource_capacity", e.resource_class.as_str()))?;
    let worker = c.payload.get("worker_id").and_then(Value::as_str).ok_or_else(|| invalid("paid start worker identity required"))?;
    require_precondition(c, &key("worker", worker))?;
    let effect = a::execution_binding(r, e)?.ok_or_else(|| invalid("paid execution requires operational effect"))?;
    match_effect(&d, &effect.effect, r)?;
    if matches!(d.document.selection, Selection::OwnedProvider { .. } | Selection::SessionProvider { .. } | Selection::KimiSessionProviderV1 { .. }) { owned::check_document(&d.document, r, e.scientific_owner()?, &e.request_sha256, false)?; }
    let expected = match &effect.effect.effect { a::Effect::Provisioning { instrument, .. } => Some(&instrument.purpose), _ => None };
    if e.provisioning.as_ref() != expected { return Err(corrupt("explicit provisioning purpose changed")); }
    let admin=match &effect.effect.effect{a::Effect::AdminRegistry{instrument,..}=>Some(&instrument.purpose),_=>None};
    if e.admin_registry.as_ref()!=admin{return Err(corrupt("explicit administrative registry purpose changed"));}
    if admin.is_some(){crate::admin_registry::check_execution_command(c,r,e)?;}
    Ok(())
}
pub fn check_execution_without_command(r: &impl StateReader, e: &ex::ExecutionData) -> Result<(), LabError> {
    let Some(binding) = scope_binding(r, &e.scope_id)? else {
        if e.provisioning.is_some()||e.admin_registry.is_some() { return Err(corrupt("administrative purpose lost paid scope")); } return Ok(());
    };
    let (_, d) = data(r, &binding.enrollment_id)?;
    let effect = a::execution_binding(r, e)?.ok_or_else(|| invalid("paid execution requires operational effect"))?;
    match_effect(&d, &effect.effect, r)?;
    let expected = match &effect.effect.effect { a::Effect::Provisioning { instrument, .. } => Some(&instrument.purpose), _ => None };
    if e.provisioning.as_ref() != expected { return Err(corrupt("explicit provisioning purpose changed")); }
    let admin=match &effect.effect.effect{a::Effect::AdminRegistry{instrument,..}=>Some(&instrument.purpose),_=>None};
    if e.admin_registry.as_ref()!=admin{return Err(corrupt("explicit administrative registry purpose changed"));}
    Ok(())
}
pub fn check_provisioning_capacity(r: &impl StateReader, active: &[String]) -> Result<(), LabError> {
    for id in active { let (_, a) = ex::attempt(r, id)?; let (_, e) = ex::execution(r, &a.execution_id)?;
        if e.provisioning.is_some()||e.admin_registry.is_some() { return Err(conflict("administrative work already holds the CPU subset")); } }
    Ok(())
}
pub fn charge(c: &Envelope, r: &impl StateReader, proposed: &[Entity]) -> Result<Vec<Entity>, LabError> {
    if c.command_type != "execution.submit" { return Ok(Vec::new()); }
    let Some(e) = proposed.iter().find(|v| v.kind == "execution") else { return Ok(Vec::new()); };
    let x: ex::ExecutionData = parse_stored(&e.data)?;
    let Some(binding) = scope_binding(r, &x.scope_id)? else { return Ok(Vec::new()); };
    let d = recheck(c, r, &binding.enrollment_id)?;
    if x.budget_id != d.document.budget_id || x.reservation_nano_usd != d.document.maximum_reservation_nano_usd {
        return Err(conflict("paid execution reservation differs"));
    }
    if matches!(d.document.selection, Selection::OwnedProvider { .. } | Selection::SessionProvider { .. } | Selection::KimiSessionProviderV1 { .. }) { owned::check_document(&d.document, r, x.scientific_owner()?, &x.request_sha256, true)?; }
    let owned_request_write=owned::bind_request(c,r,&d.document,&x.request_sha256,&x.execution_id)?;
    let k = key("reserved_paid_usage", &d.enrollment_id); require_precondition(c, &k)?;
    let old = read(r, &k)?;
    let amount = match &old { Some(e) => { let u: Usage = parse_stored(&e.data)?;
        if u.enrollment_id != d.enrollment_id { return Err(corrupt("paid allocation owner differs")); } u.allocated_nano_usd.get() }, None => 0 };
    let next = amount.checked_add(i128::from(x.reservation_nano_usd.get())).ok_or_else(|| invalid("paid allocation overflow"))?;
    if amount < 0 || next > i128::from(d.document.aggregate_reservation_nano_usd.get()) { return Err(conflict("paid aggregate allocation exhausted")); }
    let value = to_value(Usage { enrollment_id: d.enrollment_id.clone(), allocated_nano_usd: Total::try_from(next.to_string()).map_err(|_| invalid("paid allocation amount"))? })?;
    let mut writes=vec![match old { Some(e) => changed(e, value)?, None => created("reserved_paid_usage", &d.enrollment_id, value) }];
    writes.extend(owned::charge_issuer(c,r,&d.document,x.reservation_nano_usd)?);
    writes.extend(owned_request_write);
    writes.extend(kimi_window::reserve_slot(r,&d.document,&x)?);
    Ok(writes)
}
pub(crate) fn private_mark(r: &impl StateReader, original: &remote::ObjectRef) -> Result<Option<Entity>, LabError> {
    validate_digest(&original.sha256)?;
    if original.size_bytes == 0 || original.size_bytes > ex::MAX_OBJECT_BYTES { return Err(invalid("paid private original bound")); }
    let k = key("private_archive", &original.sha256);
    let value = json!({"sha256":original.sha256,"bytes":original.size_bytes,"classification":"legacy_private_archive_v1"});
    if let Some(old) = read(r, &k)? {
        if old.data != value { return Err(conflict("paid private original classification differs")); }
        Ok(None)
    } else { Ok(Some(created("private_archive", &original.sha256, value))) }
}

pub fn decide(c: &Envelope, r: &impl StateReader, evidence: Option<&Evidence>) -> Result<Transition, LabError> {
    decide_impl(c,r,evidence,None)
}
pub fn decide_administrative(c:&Envelope,r:&impl StateReader,evidence:Option<&Evidence>,runtime:&crate::admin_registry::AdministrativeCoreContext)->Result<Transition,LabError>{
    if crate::admin_registry::paid_family(c,r,evidence)?.is_none(){return Err(invalid("paid command is outside administrative registry family"));}
    crate::admin_registry::require_context(r,runtime)?;
    decide_impl(c,r,evidence,Some(runtime))
}
fn decide_impl(c:&Envelope,r:&impl StateReader,evidence:Option<&Evidence>,runtime:Option<&crate::admin_registry::AdministrativeCoreContext>)->Result<Transition,LabError>{
    validate(c)?;
    for (k, v) in &c.preconditions { if read(r, k)?.map_or(0, |e| e.version) != *v { return Err(conflict("reserved paid precondition changed")); } }
    match c.command_type.as_str() {
        "reserved_paid.enroll" => {
            let q: Control = payload(&c.payload)?;
            let Some(Evidence::Enroll { data: d }) = evidence else { return Err(invalid("qualified fixed paid enrollment evidence required")); };
            validate_document(&d.document)?;
            if digest(&d.document)? != q.enrollment_sha256 || d.enrollment_id != q.enrollment_sha256
                || d.legacy_finality_established || !valid_producer(d)
                || d.origin.size_bytes == 0 || d.origin.size_bytes > ex::MAX_OBJECT_BYTES { return Err(invalid("paid enrollment source differs")); }
            validate_digest(&d.origin.sha256)?;
            if matches!(d.document.selection,Selection::AdminRegistry{..}) {
                crate::admin_registry::check_enrollment_context(runtime.ok_or_else(||invalid("administrative enrollment requires explicit core context"))?,d)?;
            }
            check_current(c, r, d, true)?;
            if let Some(window) = &d.document.fable_window {
                let Selection::SessionProvider { investigator_id, .. } = &d.document.selection else { return Err(invalid("invalid Fable window route")); };
                let (_,session) = crate::investigator::session(r, investigator_id)?;
                if session.consumed_responses != window.first_turn_index { return Err(conflict("Fable renewal boundary already advanced")); }
                owned::check_document(&d.document,r,&session.investigation_id,&window.prepared_request_sha256,true)?;
            }
            let k = key("reserved_paid_enrollment", &d.enrollment_id); require_precondition(c, &k)?; absent(r, &k)?;
            let (_, budget) = ex::budget(r, &d.document.budget_id)?;
            accounting::indexed_budget_totals(&budget.authority, &budget.totals).map_err(|_| conflict("paid budget invalid"))?
                .check_reservation(d.document.maximum_reservation_nano_usd).map_err(|_| conflict("paid reservation exceeds released funds"))?;
            let mut writes = vec![created("reserved_paid_enrollment", &d.enrollment_id, to_value(d)?)];
            writes.extend(owned::window_owner_claim(c,r,&d.document,&d.enrollment_id)?);
            writes.extend(kimi_window::enroll(r,&d.document)?);
            writes.extend(private_mark(r, &d.origin)?);
            Ok(Transition { writes,
                outcome: json!({"enrollment_id":d.enrollment_id,"legacy_finality_established":false,"dispatch_authorized":false,"sender_enabled":false}) })
        }
        "reserved_paid.revoke" => {
            let q: Control = payload(&c.payload)?; let (_, d) = data(r, &q.enrollment_sha256)?;
            if matches!(d.document.selection,Selection::AdminRegistry{..}){
                crate::admin_registry::check_enrollment_context(runtime.ok_or_else(||invalid("administrative revocation requires explicit core context"))?,&d)?;
            }
            let (pointer, active) = a::require_active(r)?.ok_or_else(|| conflict("paid revocation activation absent"))?;
            require_precondition(c, &pointer.key)?;
            if active.activation_id != d.document.activation_id { return Err(conflict("paid revocation activation changed")); }
            let k = key("reserved_paid_revocation", &d.enrollment_id); require_precondition(c, &k)?; absent(r, &k)?;
            Ok(Transition { writes: vec![created("reserved_paid_revocation", &d.enrollment_id, json!({"enrollment_id":d.enrollment_id,"consumed_work_cancelled":false,"holds_released":false}))],
                outcome: json!({"revoked":true,"holds_released":false,"dispatch_authorized":false}) })
        }
        "reserved_paid.observe" => observe(c, r, evidence),
        "reserved_paid.image_read_admit" => image_read(c,r,evidence),
        _ => Err(invalid("unsupported paid operation")),
    }
}

fn image_read(c:&Envelope,r:&impl StateReader,evidence:Option<&Evidence>)->Result<Transition,LabError>{
    let q:ImageReadRequest=payload(&c.payload)?;let Some(Evidence::ImageRead{data:d})=evidence else{return Err(invalid("authenticated original image ACK required"));};
    let (ae,attempt)=ex::attempt(r,&q.attempt_id)?;let (ee,e)=ex::execution(r,&attempt.execution_id)?;
    let b=e.provisioning.as_ref().ok_or_else(||invalid("image read requires original provisioning purpose"))?;let (_,enrollment)=data(r,&b.enrollment_id)?;
    let allowance=enrollment.document.image_read_allowance.as_ref().ok_or_else(||conflict("original paid policy grants no read tail"))?;
    let original=observation(r,&q.original_observation_id)?;let (be,budget)=ex::budget(r,&e.budget_id)?;
    let uk=key("reserved_paid_read_usage",&e.execution_id);let old=read(r,&uk)?;let rk=key("reserved_paid_image_read",&q.read_id);
    for k in [&ae.key,&ee.key,&be.key,&uk,&rk]{require_precondition(c,k)?;}absent(r,&rk)?;
    if b.operation!=Operation::ImageBuildImport||e.current_attempt_id!=attempt.attempt_id||attempt.status!=ex::AttemptStatus::StartConsumed
        ||e.reservation_nano_usd==Money::ZERO||e.ledger.attempts().last().is_none_or(|a|a.known_cost().is_some())
        ||budget.totals.reserved_nano_usd.get()<i128::from(e.reservation_nano_usd.get())
        ||d.read_id!=q.read_id||d.attempt_id!=q.attempt_id||d.execution_id!=e.execution_id||d.enrollment_id!=b.enrollment_id
        ||d.worker_id!=attempt.worker_id.clone().unwrap_or_default()||Some(d.consumption_command_id.as_str())!=attempt.consumption_command_id.as_deref()
        ||d.request_sha256!=e.request_sha256||d.original_observation_id!=q.original_observation_id||d.original_receipt!=original.receipt
        ||original.execution_id!=e.execution_id||original.attempt_id!=attempt.attempt_id||original.request_sha256!=e.request_sha256
        ||original.enrollment_id!=b.enrollment_id||original.consumption_command_id!=d.consumption_command_id||original.outcome!=Outcome::Uncertain
        ||original.read_id.is_some()||d.observation_id.is_some()||d.maximum_response_bytes!=allowance.maximum_response_bytes||d.timeout_seconds!=allowance.maximum_timeout_seconds {
        return Err(conflict("image read is not the original consumed held effect"));
    }
    let mut usage=match &old {Some(v)=>{let u:ImageReadUsage=parse_stored(&v.data)?;if u.execution_id!=e.execution_id{return Err(corrupt("image read usage owner differs"));}u},None=>ImageReadUsage{execution_id:e.execution_id.clone(),reads:0,response_bytes:0}};
    usage.reads=usage.reads.checked_add(1).ok_or_else(||conflict("image read count overflow"))?;usage.response_bytes=usage.response_bytes.checked_add(d.maximum_response_bytes).ok_or_else(||conflict("image read bytes overflow"))?;
    if usage.reads>allowance.maximum_reads||usage.response_bytes>allowance.aggregate_response_bytes{return Err(conflict("image read tail exhausted"));}
    Ok(Transition{writes:vec![match old{Some(v)=>changed(v,to_value(usage)?)?,None=>created("reserved_paid_read_usage",&e.execution_id,to_value(usage)?)},created("reserved_paid_image_read",&d.read_id,to_value(d)?)],outcome:json!({"read_id":d.read_id,"allocation_debited":true,"holds_released":false,"settled":false,"dispatch_authorized":false})})
}
pub fn observation(r: &impl StateReader, id: &str) -> Result<Observation, LabError> {
    validate_id(id)?;
    let e = required(r, &key("reserved_paid_observation", id))?;
    let o: Observation = parse_stored(&e.data)?;
    if e.version != 1 || o.observation_id != id { return Err(corrupt("provisioning observation identity")); }
    for value in [&o.execution_id, &o.attempt_id, &o.worker_id, &o.consumption_command_id] { validate_id(value)?; }
    for hash in [&o.request_sha256, &o.enrollment_id, &o.receipt.sha256] { validate_digest(hash)?; }
    if o.receipt.size_bytes == 0 || o.receipt.size_bytes > ex::MAX_OBJECT_BYTES { return Err(corrupt("provisioning receipt bound")); }
    Ok(o)
}
fn observe(c: &Envelope, r: &impl StateReader, evidence: Option<&Evidence>) -> Result<Transition, LabError> {
    let q: ObserveRequest = payload(&c.payload)?;
    let Some(Evidence::Observe { observation: o }) = evidence else { return Err(invalid("owned provisioning receipt required")); };
    let (ae, mut attempt) = ex::attempt(r, &q.attempt_id)?;
    let (ee, mut execution) = ex::execution(r, &attempt.execution_id)?;
    let purpose = execution.provisioning.as_ref().ok_or_else(|| invalid("observation requires provisioning purpose"))?;
    let (_, retained) = data(r, &purpose.enrollment_id)?; // Deliberately no current/expiry/new-effect check.
    if retained.document.account_reference != purpose.account_reference
        || retained.document.workspace_id.as_deref() != Some(purpose.workspace_id.as_str())
        || retained.document.sender_config_sha256 != purpose.sender_config_sha256
        || retained.document.cost_policy_sha256 != purpose.cost_policy_sha256
        || retained.document.selection != (Selection::Provisioning {
            operation: purpose.operation, declaration_sha256: purpose.declaration_sha256.clone(),
        }) {
        return Err(corrupt("provisioning original purpose/enrollment differs"));
    }
    let (be, mut budget) = ex::budget(r, &execution.budget_id)?;
    let ce = required(r, &key("resource_capacity", "cpu"))?;
    let mut capacity: ex::CapacityData = parse_stored(&ce.data)?;
    let we = required(r, &key("worker", &o.worker_id))?;
    let mut worker: ex::WorkerData = parse_stored(&we.data)?;
    let ok = key("reserved_paid_observation", &q.observation_id);
    for k in [&ae.key, &ee.key, &be.key, &ce.key, &we.key, &ok] { require_precondition(c, k)?; }
    absent(r, &ok)?;
    for id in [&o.observation_id, &o.execution_id, &o.attempt_id, &o.worker_id, &o.consumption_command_id] { validate_id(id)?; }
    validate_digest(&o.request_sha256)?; validate_digest(&o.receipt.sha256)?;
    if o.observation_id != q.observation_id || o.attempt_id != q.attempt_id || o.execution_id != execution.execution_id
        || execution.current_attempt_id != attempt.attempt_id || attempt.status != ex::AttemptStatus::StartConsumed
        || attempt.worker_id.as_deref() != Some(o.worker_id.as_str())
        || attempt.consumption_command_id.as_deref() != Some(o.consumption_command_id.as_str())
        || o.request_sha256 != execution.request_sha256 || o.enrollment_id != retained.enrollment_id
        || o.receipt.size_bytes == 0 || Some(o.receipt.size_bytes) > retained.document.maximum_response_bytes
        || worker.active_attempt_id.as_deref() != Some(o.attempt_id.as_str())
        || capacity.resource_class != ex::ResourceClass::Cpu || !capacity.active_attempt_ids.contains(&o.attempt_id) {
        return Err(conflict("provisioning receipt is not the exact consumed operation"));
    }
    let read_record=if let Some(id)=&o.read_id {
        let re=required(r,&key("reserved_paid_image_read",id))?;require_precondition(c,&re.key)?;let mut d:ImageReadData=parse_stored(&re.data)?;
        if d.execution_id!=o.execution_id||d.attempt_id!=o.attempt_id||d.worker_id!=o.worker_id||d.consumption_command_id!=o.consumption_command_id||d.request_sha256!=o.request_sha256||d.enrollment_id!=o.enrollment_id||d.observation_id.is_some(){return Err(conflict("image read observation correlation differs"));}
        d.observation_id=Some(o.observation_id.clone());Some(changed(re,to_value(d)?)?)
    }else{None};
    let old = accounting::execution_contribution(&execution.ledger).map_err(|_| invalid("paid contribution invalid"))?;
    let status = match o.outcome { Outcome::Completed => accounting::Status::Completed,
        Outcome::Failed => accounting::Status::Failed, Outcome::Refused => accounting::Status::Refused,
        Outcome::Uncertain => accounting::Status::Uncertain };
    execution.ledger = accounting::project_remote_collection(&execution.ledger, &attempt.attempt_id, status, execution.hard_conflict)
        .map_err(|_| conflict("paid observation transition refused"))?;
    if o.outcome != Outcome::Uncertain {
        attempt.status = match o.outcome {
            Outcome::Completed => ex::AttemptStatus::Completed,
            Outcome::Failed => ex::AttemptStatus::Failed,
            Outcome::Refused => ex::AttemptStatus::Refused,
            Outcome::Uncertain => unreachable!("uncertain observation is not terminal"),
        };
        attempt.collection_id = Some(o.observation_id.clone());
        if execution.first_collection_id.is_none() { execution.first_collection_id = Some(o.observation_id.clone()); }
        capacity.active_attempt_ids.retain(|v| v != &o.attempt_id); worker.active_attempt_id = None;
    }
    let new = accounting::execution_contribution(&execution.ledger).map_err(|_| invalid("paid contribution invalid"))?;
    budget.totals = accounting::replace_contribution(&budget.totals, Some(&old), Some(&new)).map_err(|_| invalid("paid budget delta invalid"))?;
    let mut writes = vec![changed(ae, to_value(attempt)?)?, changed(ee, to_value(execution)?)?,
        changed(be, to_value(budget)?)?, changed(ce, to_value(capacity)?)?, changed(we, to_value(worker)?)?,
        created("reserved_paid_observation", &q.observation_id, to_value(o)?)];
    writes.extend(private_mark(r, &o.receipt)?);
    writes.extend(read_record);
    Ok(Transition { writes,
        outcome: json!({"observation_id":q.observation_id,"cost_known":false,"holds_released":false,"settled":false,"scientific_claim":false,"dispatch_authorized":false}) })
}
