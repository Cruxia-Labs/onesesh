//! Fixed root-installed forecast policies and explicit composite issuer/session
//! qualification. Parsing owner JSON never issues
//! this capability. Installation selects reviewed acquisition/applicability and
//! tariff originals; current credential use and sender bytes are checked here.
//! This is a conservative pre-send obligation, never a settled provider charge.
use crate::{
    provider_release, storage,
    systemd_identity::{FilePin, RootFile},
    Store,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_accounting::Money;
use lab_core::{activation as a, reserved_paid as paid, LabError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const POLICY_PATH: &str = "/etc/research-lab/fable-first-turn-policy-v1.json";
pub(crate) const ROOT: &str = "/etc/research-lab/fable-first-turn-policy-v1";
const PROFILE: &str = "fixed_direct_fable_first_forecast_policy_v1";
const SESSION_PROFILE: &str = "fixed_direct_fable_owned_session_policy_v2";
const ORIGINAL: &str = "qualified_direct_fable_first_forecast_original_v1";
const SESSION_ORIGINAL: &str = "qualified_direct_fable_owned_session_original_v2";
const MAX: usize = 4 * 1024 * 1024;
const ROLES: [&str; 10] = [
    "account",
    "model",
    "collector",
    "credential_reader",
    "terminal",
    "tariff",
    "applicability",
    "review",
    "service_tier",
    "request",
];
fn error(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn need(v: bool, s: &str) -> Result<(), LabError> {
    if v {
        Ok(())
    } else {
        Err(error(s))
    }
}
fn sha(b: &[u8]) -> String {
    sagrada_lab::sha256(b)
}
fn record(v: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn parse<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, LabError> {
    need(
        !b.is_empty() && b.len() <= MAX,
        "Fable policy original byte bound",
    )?;
    serde_json::from_value(lab_core::decode_record_json(b)?)
        .map_err(|_| error("Fable policy original schema differs"))
}
fn now() -> Result<u64, LabError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(storage)?
        .as_secs())
}

/// Installation data, not a public eligibility constructor. The fixed loader
/// requires immutable root custody for this document and every selected original.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema_version: u32,
    profile: String,
    generation: String,
    handoff_id: String,
    budget_id: String,
    capability_id: String,
    target_enrollment_sha256: String,
    sender_config_sha256: String,
    adapter_release_sha256: String,
    account_reference: String,
    organization_id: String,
    workspace_id: String,
    request_sha256: String,
    maximum_output_tokens: u32,
    maximum_request_bytes: u64,
    maximum_timeout_seconds: u32,
    reservation_nano_usd: Money,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
    enrollment_template: Value,
    originals: BTreeMap<String, String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_owned_session"
    )]
    owned_session: Option<OwnedSessionSelection>,
}
/// Explicit successor selection; v1 bytes omit this field entirely.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedSessionSelection {
    investigator_id: String,
    context_id: String,
    maximum_turns: u32,
}
fn present_owned_session<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<OwnedSessionSelection>, D::Error> {
    OwnedSessionSelection::deserialize(d).map(Some)
}
impl Policy {
    fn aggregate(&self) -> Result<Money, LabError> {
        let turns = self.owned_session.as_ref().map_or(1, |s| s.maximum_turns);
        Money::try_from(
            self.reservation_nano_usd
                .get()
                .checked_mul(i64::from(turns))
                .ok_or_else(|| error("Fable aggregate overflow"))?,
        )
        .map_err(storage)
    }
}
#[path = "fable_issuer.rs"]
mod issuer;
pub(crate) use issuer::verify_activation as verify_issuer_activation_original;
pub(crate) use issuer::{InstalledIssuer, ISSUER_PATH, ISSUER_ROOT, SESSIONS_ROOT};
#[path = "fable_owned_request.rs"]
mod owned;
pub(crate) use owned::OwnedRequest;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Applicability {
    schema_version: u32,
    profile: String,
    reviewer_principal: String,
    review_record_sha256: String,
    organization_id: String,
    workspace_id: String,
    account_original_sha256: String,
    tariff_original_sha256: String,
    model: String,
    service_tier: String,
    request_service_tier: String,
    service_tier_basis: String,
    service_tier_original_sha256: String,
    metadata_api_version: String,
    message_api_version: String,
    inference_geography: String,
    geography_basis: String,
    input_nano_usd_per_token: u64,
    output_nano_usd_per_token: u64,
    input_token_window: u64,
    output_token_limit: u32,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    schema_version: u32,
    profile: String,
    acquisition_id: String,
    started_utc: String,
    completed_utc: String,
    host: String,
    path: String,
    method: String,
    version: String,
    model: String,
    collector_sha256: String,
    credential_reader_sha256: String,
    maximum_response_bytes: u64,
    io_timeout_seconds: u32,
    retries: u32,
    redirects: u32,
    inference_calls: u32,
    http_status: u16,
    selected_response_headers: Vec<(String, String)>,
    response: Response,
    credential_use: CredentialUse,
    transport: Transport,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    filename: String,
    sha256: String,
    bytes: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialUse {
    scheme: String,
    sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transport {
    tls_default_verification: bool,
    host: String,
    redirects: u32,
    http_requests: u32,
}

fn terms(policy: &Policy, objects: &BTreeMap<String, Vec<u8>>) -> Result<String, LabError> {
    need(
        ((policy.schema_version == 1
            && policy.profile == PROFILE
            && policy.owned_session.is_none())
            || (policy.schema_version == 2
                && policy.profile == SESSION_PROFILE
                && policy.owned_session.is_some()))
            && policy.originals.len() == ROLES.len()
            && objects.len() == ROLES.len()
            && ROLES
                .iter()
                .all(|r| policy.originals.contains_key(*r) && objects.contains_key(*r)),
        "Fable installed original selection incomplete",
    )?;
    if let Some(selection) = &policy.owned_session {
        lab_core::validate_id(&selection.investigator_id)?;
        lab_core::validate_id(&selection.context_id)?;
        need(
            (2..=lab_core::investigator::MAX_ALLOWANCE).contains(&selection.maximum_turns),
            "Fable owned turn bound",
        )?;
    }
    policy.aggregate()?;
    for (name, raw) in objects {
        need(
            sha(raw) == policy.originals[name],
            "Fable original differs from installed selection",
        )?;
    }
    for id in [
        &policy.generation,
        &policy.handoff_id,
        &policy.budget_id,
        &policy.capability_id,
        &policy.account_reference,
        &policy.organization_id,
        &policy.workspace_id,
    ] {
        lab_core::validate_id(id)?;
    }
    for digest in [
        &policy.target_enrollment_sha256,
        &policy.sender_config_sha256,
        &policy.adapter_release_sha256,
        &policy.request_sha256,
    ] {
        lab_core::validate_digest(digest)?;
    }
    need(
        policy.valid_from_unix_seconds < policy.valid_until_unix_seconds
            && policy.valid_until_unix_seconds - policy.valid_from_unix_seconds <= 86400
            && (1..=65536).contains(&policy.maximum_output_tokens)
            && (1..=4 * 1024 * 1024).contains(&policy.maximum_request_bytes)
            && (1..=3600).contains(&policy.maximum_timeout_seconds),
        "Fable policy time/token/byte bounds",
    )?;
    let credential_sha256 = account_terms(
        objects,
        &policy.originals,
        &policy.organization_id,
        &policy.workspace_id,
        policy.valid_from_unix_seconds,
        policy.valid_until_unix_seconds,
    )?;
    let minimum = forecast(
        &objects["request"],
        &policy.request_sha256,
        policy.maximum_output_tokens,
    )?;
    need(
        (if policy.owned_session.is_some() {
            objects["request"].len() as u64 <= policy.maximum_request_bytes
        } else {
            objects["request"].len() as u64 == policy.maximum_request_bytes
        }) && policy.reservation_nano_usd >= minimum,
        "Fable exact request or worst-case reservation differs",
    )?;
    Ok(credential_sha256)
}

fn account_terms(
    objects: &BTreeMap<String, Vec<u8>>,
    originals: &BTreeMap<String, String>,
    organization_id: &str,
    workspace_id: &str,
    valid_from: u64,
    valid_until: u64,
) -> Result<String, LabError> {
    let account: Account = parse(&objects["account"])?;
    need(
        account.schema_version == 2
            && account.profile == "direct_anthropic_model_account_origin_v2"
            && account.host == "api.anthropic.com"
            && account.path == "/v1/models/claude-fable-5-1"
            && account.method == "GET"
            && account.version == "2026-10-21"
            && account.model == "claude-fable-5-1"
            && account.http_status == 200
            && account.maximum_response_bytes == 65536
            && account.io_timeout_seconds == 20
            && account.retries == 0
            && account.redirects == 0
            && account.inference_calls == 0
            && account.transport.tls_default_verification
            && account.transport.host == account.host
            && account.transport.redirects == 0
            && account.transport.http_requests == 1
            && account.response.filename == "response.body"
            && account.response.sha256 == sha(&objects["model"])
            && account.response.bytes == objects["model"].len() as u64
            && account.response.bytes <= 65536
            && account.collector_sha256 == sha(&objects["collector"])
            && account.credential_reader_sha256 == sha(&objects["credential_reader"])
            && account.credential_use.scheme == "sha256_utf8_token_v1",
        "Fable authenticated acquisition originals differ",
    )?;
    lab_core::validate_digest(&account.credential_use.sha256)?;
    need(
        account.acquisition_id.len() == 32
            && account
                .acquisition_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && account.started_utc.len() <= 40
            && account.completed_utc.len() <= 40
            && !account.started_utc.is_empty()
            && account.started_utc <= account.completed_utc,
        "Fable acquisition identity/time shape",
    )?;
    let mut headers = BTreeMap::new();
    for (k, v) in &account.selected_response_headers {
        let k = k.to_ascii_lowercase();
        need(
            [
                "request-id",
                "anthropic-organization-id",
                "anthropic-workspace-id",
            ]
            .contains(&k.as_str())
                && v.len() <= 150
                && !v.is_empty()
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                && headers.insert(k, v).is_none(),
            "Fable account header ambiguity",
        )?;
    }
    need(
        headers.len() == 3
            && headers.get("anthropic-organization-id").map(|v| v.as_str()) == Some(organization_id)
            && headers.get("anthropic-workspace-id").map(|v| v.as_str()) == Some(workspace_id),
        "Fable account/workspace binding differs",
    )?;
    let model: Value = crate::provider::private_json(&objects["model"])?;
    need(
        model.get("id") == Some(&json!(account.model))
            && model.get("max_input_tokens") == Some(&json!(1_000_000))
            && model.get("max_tokens") == Some(&json!(128000)),
        "Fable model token capacities changed",
    )?;
    let terminal: Value = parse(&objects["terminal"])?;
    need(
        terminal.get("profile") == Some(&json!("direct_anthropic_model_account_read_v2"))
            && terminal.get("outcome") == Some(&json!("original_retained"))
            && terminal.get("acquisition_id") == Some(&json!(account.acquisition_id))
            && terminal.get("collector_sha256") == Some(&json!(account.collector_sha256))
            && terminal.get("response_sha256") == Some(&json!(account.response.sha256))
            && terminal.get("schema_version") == Some(&json!(2))
            && terminal.get("response_bytes") == Some(&json!(account.response.bytes))
            && terminal.get("provider_request_id") == Some(&json!(headers["request-id"]))
            && terminal.get("model_id") == Some(&json!(account.model))
            && terminal.get("max_input_tokens") == Some(&json!(1_000_000))
            && terminal.get("max_tokens") == Some(&json!(128000))
            && terminal.get("inference_calls") == Some(&json!(0))
            && terminal.get("retries") == Some(&json!(0))
            && terminal.get("started_utc") == Some(&json!(account.started_utc))
            && terminal.get("http_status") == Some(&json!(200))
            && terminal.get("organization_id") == Some(&json!(organization_id))
            && terminal.get("workspace_id") == Some(&json!(workspace_id)),
        "Fable acquisition terminal differs",
    )?;
    let applicable: Applicability = parse(&objects["applicability"])?;
    lab_core::validate_id(&applicable.reviewer_principal)?;
    lab_core::validate_digest(&applicable.review_record_sha256)?;
    need(
        applicable.schema_version == 1
            && applicable.profile == "reviewed_direct_fable_account_terms_v1"
            && applicable.organization_id == organization_id
            && applicable.workspace_id == workspace_id
            && applicable.account_original_sha256 == originals["account"]
            && applicable.tariff_original_sha256 == originals["tariff"]
            && applicable.review_record_sha256 == originals["review"]
            && applicable.model == account.model
            && applicable.service_tier == "standard"
            && applicable.request_service_tier == "omitted"
            && applicable.service_tier_basis
                == "model_excluded_from_priority_by_provider_documentation"
            && applicable.service_tier_original_sha256 == originals["service_tier"]
            && applicable.metadata_api_version == "2026-10-21"
            && applicable.message_api_version == "2023-06-01"
            && applicable.inference_geography == "global_or_us_ceiling"
            && applicable.geography_basis == "documented_supported_geography_ceiling"
            && applicable.input_nano_usd_per_token == 11000
            && applicable.output_nano_usd_per_token == 55000
            && applicable.input_token_window == 1_000_000
            && applicable.output_token_limit == 128000
            && applicable.valid_from_unix_seconds <= valid_from
            && applicable.valid_until_unix_seconds >= valid_until
            && !objects["tariff"].is_empty(),
        "Fable account-applicable standard/global-or-US ceiling review missing or changed",
    )?;
    Ok(account.credential_use.sha256)
}

fn forecast(raw: &[u8], expected: &str, tokens: u32) -> Result<Money, LabError> {
    need(sha(raw) == expected, "Fable original request changed")?;
    provider_release::validate_live_request("anthropic_direct", raw)?;
    let value = crate::provider::private_json(raw)?;
    let d = value
        .as_object()
        .ok_or_else(|| error("Fable request object"))?;
    need(
        d.len() == 6
            && [
                "model",
                "stream",
                "max_tokens",
                "system",
                "messages",
                "tools",
            ]
            .iter()
            .all(|k| d.contains_key(*k))
            && value["max_tokens"] == json!(tokens)
            && value["system"].as_str().is_some_and(|s| !s.is_empty()),
        "Fable first-turn fields changed",
    )?;
    let m = value["messages"]
        .as_array()
        .ok_or_else(|| error("Fable text message"))?;
    need(
        m.len() == 1
            && m[0].as_object().is_some_and(|v| {
                v.len() == 2 && v.contains_key("role") && v.contains_key("content")
            })
            && m[0]["role"] == "user"
            && m[0]["content"].as_str().is_some_and(|s| !s.is_empty()),
        "Fable first-turn text required",
    )?;
    let tools = value["tools"]
        .as_array()
        .ok_or_else(|| error("Fable client declarations"))?;
    if tools.len() == 1 || tools.len() == 3 {
        // The single-tool and structured contracts both expose a bounded lookup.
        // Rebuild the complete native catalog, including order and argument schema.
        use lab_core::investigator_tools::{self, ToolPolicy};
        let structured = tools.len() == 3;
        let grants = tools[0].pointer("/input_schema/properties/grant_id/enum")
            .and_then(Value::as_array)
            .filter(|ids| (1..=32).contains(&ids.len()))
            .ok_or_else(|| error("Fable forecast requires bounded evidence grants"))?;
        let policy = ToolPolicy {
            schema_version: if structured { 5 } else { 1 },
            profile: if structured { investigator_tools::study::PROFILE } else { investigator_tools::PROFILE }.into(),
            evidence_grant_ids: grants.iter().map(|v| v.as_str().map(str::to_owned)
                .ok_or_else(|| error("Fable evidence grant identity"))).collect::<Result<_, _>>()?,
            executions: Vec::new(),
            experiment_permit_ids: Vec::new(),
            record_ids: Vec::new(),
            // The result bound is store-owned and does not appear in the tool declaration.
            max_result_bytes: investigator_tools::MAX_RESULT_BYTES,
        };
        let expected = lab_context::continuation::catalog(&policy, "anthropic_direct").map_err(storage)?;
        need(value["tools"] == expected, "Fable forecast differs from native catalog")?;
    } else {
        need(tools.len() == 2, "Fable forecast tool count")?;
        for (tool, name) in tools.iter().zip(["evidence_lookup", "record_prediction"]) {
            need(
                tool.as_object().is_some_and(|t| {
                    t.len() == 3
                        && ["name", "description", "input_schema"]
                            .iter()
                            .all(|k| t.contains_key(*k))
                }) && tool["name"] == name
                    && tool["description"].is_string()
                    && tool["input_schema"].is_object()
                    && tool["input_schema"]["type"] == "object",
                "Fable client declaration changed",
            )?;
        }
    }
    Money::try_from(11_000_000_000_i64 + 55_000 * i64::from(tokens)).map_err(storage)
}

struct Held {
    file: RootFile,
    raw: Vec<u8>,
}
fn held(path: &Path, digest: &str, private: bool) -> Result<Held, LabError> {
    let file = RootFile::inspect_immutable_source(FilePin::new(path, digest)?, MAX as u64)?;
    let m = file.checked_metadata()?;
    need(
        m.len() > 0 && (!private || m.mode() & 0o007 == 0),
        "Fable private installed original permissions",
    )?;
    let raw = file.original(MAX)?;
    Ok(Held { file, raw })
}
pub(crate) fn token_digest(path: &Path) -> Result<String, LabError> {
    provider_release::resolved(path)?;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| error("Fable credential unavailable"))?;
    let before = file.metadata().map_err(storage)?;
    need(
        before.is_file()
            && before.nlink() == 1
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o7777 == 0o600
            && before.len() > 0
            && before.len() <= 4096,
        "Fable private credential custody",
    )?;
    let mut token = vec![];
    file.by_ref()
        .take(4097)
        .read_to_end(&mut token)
        .map_err(storage)?;
    let after = file.metadata().map_err(storage)?;
    let named = fs::symlink_metadata(path).map_err(storage)?;
    let same = |a: &fs::Metadata, b: &fs::Metadata| {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.len() == b.len()
            && a.mode() == b.mode()
            && a.uid() == b.uid()
            && a.gid() == b.gid()
            && a.nlink() == b.nlink()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
            && a.ctime() == b.ctime()
            && a.ctime_nsec() == b.ctime_nsec()
    };
    let valid = same(&before, &after) && same(&after, &named) && token.len() as u64 == before.len();
    if token.ends_with(b"\n") {
        token.pop();
        if token.ends_with(b"\r") {
            token.pop();
        }
    }
    let shape = !token.is_empty() && token.iter().all(|b| (0x21..=0x7e).contains(b));
    let result = sha(&token);
    token.fill(0);
    need(
        valid && shape,
        "Fable current credential changed or malformed",
    )?;
    Ok(result)
}

pub struct InstalledPolicy {
    policy: Policy,
    selection: Held,
    objects: BTreeMap<String, Held>,
    credential: PathBuf,
    credential_sha256: String,
    sender: Vec<u8>,
}
impl InstalledPolicy {
    pub(crate) fn load(
        capability: &a::Capability,
        sender: &provider_release::LoadedRelease,
    ) -> Result<Self, LabError> {
        need(
            cfg!(target_os = "linux") && unsafe { libc::geteuid() } != 0,
            "Fable policy requires the nonroot Linux service",
        )?;
        let a::Capability::Provider {
            cost_bound_policy_sha256,
            ..
        } = capability
        else {
            return Err(error("Fable Provider capability required"));
        };
        let selection = held(Path::new(POLICY_PATH), cost_bound_policy_sha256, true)?;
        let policy: Policy = parse(&selection.raw)?;
        let mut objects: BTreeMap<String, Held> = BTreeMap::new();
        for role in ROLES {
            let digest = policy
                .originals
                .get(role)
                .ok_or_else(|| error("Fable original selection missing"))?;
            objects.insert(
                role.into(),
                held(&Path::new(ROOT).join(role), digest, true)?,
            );
        }
        let raw = objects
            .iter()
            .map(|(k, v)| (k.clone(), v.raw.clone()))
            .collect();
        let credential_sha256 = terms(&policy, &raw)?;
        let a::Capability::Provider {
            capability_id,
            route,
            model,
            continuation_format,
            adapter_release_sha256,
            account_reference,
            target_enrollment_sha256,
            maximum_output_tokens,
            maximum_request_bytes,
            maximum_timeout_seconds,
            minimum_reservation_nano_usd,
            maximum_reservation_nano_usd,
            ..
        } = capability
        else {
            unreachable!()
        };
        need(
            route == "anthropic_direct"
                && model == "claude-fable-5-1"
                && continuation_format == "anthropic_messages_v1"
                && capability_id == &policy.capability_id
                && adapter_release_sha256 == &policy.adapter_release_sha256
                && account_reference == &policy.account_reference
                && target_enrollment_sha256 == &policy.target_enrollment_sha256
                && maximum_output_tokens == &policy.maximum_output_tokens
                && maximum_request_bytes == &policy.maximum_request_bytes
                && maximum_timeout_seconds == &policy.maximum_timeout_seconds
                && minimum_reservation_nano_usd == &policy.reservation_nano_usd
                && maximum_reservation_nano_usd == &policy.reservation_nano_usd
                && sender.config_sha256() == policy.sender_config_sha256
                && sender.config().release.release_sha256 == policy.adapter_release_sha256,
            "Fable capability and installed policy differ",
        )?;
        let c = sender
            .config()
            .credentials
            .get("anthropic_direct")
            .ok_or_else(|| error("Fable credential route missing"))?;
        need(
            c.account_reference == policy.account_reference,
            "Fable sender account differs",
        )?;
        let out = Self {
            policy,
            selection,
            objects,
            credential: c.credential_file.clone().into(),
            credential_sha256,
            sender: sender.config_bytes().to_vec(),
        };
        out.check()?;
        Ok(out)
    }
    pub(crate) fn check(&self) -> Result<(), LabError> {
        self.selection.file.check()?;
        for h in self.objects.values() {
            h.file.check()?;
        }
        let time = now()?;
        need(
            time >= self.policy.valid_from_unix_seconds
                && time < self.policy.valid_until_unix_seconds,
            "Fable installed policy expired or not yet valid",
        )?;
        need(
            token_digest(&self.credential)? == self.credential_sha256,
            "Fable installed credential differs from authenticated acquisition",
        )
    }
    pub(crate) fn matches_activation(&self, doc: &a::ActivationDocument) -> Result<(), LabError> {
        need(
            self.policy.generation == doc.target_generation
                && self.policy.handoff_id == doc.handoff_id
                && self.policy.budget_id == doc.budget_id,
            "Fable policy belongs to another authority generation or budget",
        )
    }
    pub(crate) fn start(
        self,
        raw: &[u8],
        effect: &a::EffectBinding,
        owned: Option<&OwnedRequest>,
    ) -> Result<Arc<StartGuard>, LabError> {
        let observed = Instant::now();
        if self.policy.owned_session.is_some() {
            owned
                .ok_or_else(|| error("Fable owned request selection missing"))?
                .verify(&self.policy, raw, effect)?;
        } else {
            forecast(
                raw,
                &self.policy.request_sha256,
                self.policy.maximum_output_tokens,
            )?;
        }
        need(
            (self.policy.owned_session.is_some()
                || effect.request_sha256 == self.policy.request_sha256)
                && effect.reservation_nano_usd == self.policy.reservation_nano_usd,
            "Fable start differs from frozen paid request",
        )?;
        self.check()?;
        let left = self
            .policy
            .valid_until_unix_seconds
            .checked_sub(now()?)
            .filter(|v| *v > 0)
            .ok_or_else(|| error("Fable policy expired before start"))?;
        // The entire local dispatch margin and bounded request timeout fit the
        // applicability window. This never claims cancellation of remote work.
        need(
            left >= u64::from(self.policy.maximum_timeout_seconds) + 6,
            "Fable policy validity does not cover dispatch and request timeout",
        )?;
        let expires = observed + Duration::from_secs(5);
        need(
            Instant::now() < expires,
            "Fable start observation expired during validation",
        )?;
        Ok(Arc::new(StartGuard {
            custody: StartCustody::Policy(Box::new(self)),
            expires,
        }))
    }
}
/// Opaque consumed-token guard; no serialization, Debug, or caller constructor.
pub struct StartGuard {
    custody: StartCustody,
    expires: Instant,
}
enum StartCustody {
    Policy(Box<InstalledPolicy>),
    Session(Box<issuer::InstalledSession>),
}

impl StartGuard {
    pub(crate) fn expires(&self) -> Instant {
        self.expires
    }
    pub fn check_token(&self, token: &[u8]) -> Result<(), LabError> {
        need(
            Instant::now() < self.expires,
            "Fable policy start guard expired",
        )?;
        let StartCustody::Policy(installed) = &self.custody else {
            let StartCustody::Session(session) = &self.custody else {
                unreachable!()
            };
            return session.check_token(token);
        };
        installed.selection.file.check()?;
        for h in installed.objects.values() {
            h.file.check()?;
        }
        let wall = now()?;
        need(
            wall >= installed.policy.valid_from_unix_seconds
                && wall < installed.policy.valid_until_unix_seconds
                && sha(token) == installed.credential_sha256,
            "Fable actual send credential differs from admitted account",
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    base64: String,
    sha256: String,
    size_bytes: u64,
}
impl Raw {
    fn new(b: &[u8]) -> Self {
        Self {
            base64: STANDARD.encode(b),
            sha256: sha(b),
            size_bytes: b.len() as u64,
        }
    }
    fn bytes(&self) -> Result<Vec<u8>, LabError> {
        need(
            self.size_bytes > 0
                && self.size_bytes <= MAX as u64
                && self.base64.len() <= MAX.div_ceil(3) * 4,
            "Fable retained original bound",
        )?;
        let b = STANDARD
            .decode(&self.base64)
            .map_err(|_| error("Fable retained original encoding"))?;
        need(
            b.len() as u64 == self.size_bytes
                && sha(&b) == self.sha256
                && STANDARD.encode(&b) == self.base64,
            "Fable retained original identity",
        )?;
        Ok(b)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    uid: u32,
    mode: u32,
    links: u64,
    device: u64,
    inode: u64,
    bytes: u64,
}
impl Stamp {
    fn new(h: &Held) -> Result<Self, LabError> {
        let m = h.file.checked_metadata()?;
        Ok(Self {
            uid: m.uid(),
            mode: m.mode(),
            links: m.nlink(),
            device: m.dev(),
            inode: m.ino(),
            bytes: m.len(),
        })
    }
    fn verify(&self, b: &[u8]) -> Result<(), LabError> {
        need(
            self.uid == 0
                && self.mode & u32::from(libc::S_IFMT) == u32::from(libc::S_IFREG)
                && self.mode & 0o222 == 0
                && self.mode & 0o007 == 0
                && self.links == 1
                && self.inode > 0
                && self.bytes == b.len() as u64,
            "Fable retained root-private immutable custody differs",
        )
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Original {
    schema_version: u32,
    profile: String,
    policy: Raw,
    policy_stamp: Stamp,
    objects: BTreeMap<String, Raw>,
    stamps: BTreeMap<String, Stamp>,
    sender: Raw,
    observed_unix_seconds: u64,
    observed_monotonic_ns: u64,
    deadline_monotonic_ns: u64,
}

fn monotonic() -> Result<u64, LabError> {
    #[cfg(target_os = "linux")]
    {
        crate::modal_sidecar::monotonic_ns()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(error("Fable production policy requires Linux"))
    }
}
impl InstalledPolicy {
    pub(crate) fn original(&self) -> Result<Vec<u8>, LabError> {
        self.check()?;
        let observed = monotonic()?;
        let wall = now()?;
        let remaining = self
            .policy
            .valid_until_unix_seconds
            .checked_sub(wall)
            .filter(|v| *v > 0)
            .ok_or_else(|| error("Fable policy expired"))?;
        record(&Original {
            schema_version: self.policy.schema_version,
            profile: if self.policy.owned_session.is_some() {
                SESSION_ORIGINAL
            } else {
                ORIGINAL
            }
            .into(),
            policy: Raw::new(&self.selection.raw),
            policy_stamp: Stamp::new(&self.selection)?,
            objects: self
                .objects
                .iter()
                .map(|(n, h)| (n.clone(), Raw::new(&h.raw)))
                .collect(),
            stamps: self
                .objects
                .iter()
                .map(|(n, h)| Ok((n.clone(), Stamp::new(h)?)))
                .collect::<Result<_, LabError>>()?,
            sender: Raw::new(&self.sender),
            observed_unix_seconds: wall,
            observed_monotonic_ns: observed,
            deadline_monotonic_ns: observed
                .checked_add(remaining.min(5) * 1_000_000_000)
                .ok_or_else(|| error("Fable policy deadline overflow"))?,
        })
    }
    fn matches_enrollment(&self, d: &paid::EnrollmentDocument) -> Result<(), LabError> {
        enrollment(&self.policy, &self.selection.raw, d)
    }
}
fn enrollment(p: &Policy, raw: &[u8], d: &paid::EnrollmentDocument) -> Result<(), LabError> {
    paid::validate_document(d)?;
    let (capability_id, target_enrollment_sha256, adapter_release_sha256, maximum_output_tokens) =
        match (&d.selection, &p.owned_session) {
            (
                paid::Selection::Provider {
                    capability_id,
                    target_enrollment_sha256,
                    adapter_release_sha256,
                    maximum_output_tokens,
                    request_sha256,
                },
                None,
            ) if request_sha256.as_ref() == Some(&p.request_sha256) => (
                capability_id,
                target_enrollment_sha256,
                adapter_release_sha256,
                maximum_output_tokens,
            ),
            (
                paid::Selection::OwnedProvider {
                    capability_id,
                    target_enrollment_sha256,
                    adapter_release_sha256,
                    maximum_output_tokens,
                    investigator_id,
                    context_id,
                    initial_request_sha256,
                    maximum_turns,
                },
                Some(selected),
            ) if investigator_id == &selected.investigator_id
                && context_id == &selected.context_id
                && initial_request_sha256 == &p.request_sha256
                && maximum_turns == &selected.maximum_turns =>
            {
                (
                    capability_id,
                    target_enrollment_sha256,
                    adapter_release_sha256,
                    maximum_output_tokens,
                )
            }
            _ => return Err(error("Fable exact paid request/session selection required")),
        };
    need(
        d.generation == p.generation
            && d.handoff_id == p.handoff_id
            && d.budget_id == p.budget_id
            && d.account_reference == p.account_reference
            && d.cost_policy_sha256 == sha(raw)
            && d.sender_config_sha256 == p.sender_config_sha256
            && capability_id == &p.capability_id
            && target_enrollment_sha256 == &p.target_enrollment_sha256
            && adapter_release_sha256 == &p.adapter_release_sha256
            && maximum_output_tokens == &p.maximum_output_tokens
            && d.maximum_request_bytes == p.maximum_request_bytes
            && d.maximum_timeout_seconds == p.maximum_timeout_seconds
            && d.maximum_reservation_nano_usd == p.reservation_nano_usd
            && d.aggregate_reservation_nano_usd == p.aggregate()?
            && d.valid_from_unix_seconds == p.valid_from_unix_seconds
            && d.valid_until_unix_seconds == p.valid_until_unix_seconds,
        "Fable paid selection scope, time or single reservation differs",
    )?;
    let mut template = p.enrollment_template.clone();
    let fields = template
        .as_object_mut()
        .ok_or_else(|| error("Fable enrollment template"))?;
    need(
        !fields.contains_key("cost_policy_sha256") && !fields.contains_key("activation_id"),
        "Fable enrollment template contains circular fields",
    )?;
    fields.insert("cost_policy_sha256".into(), json!(sha(raw)));
    fields.insert("activation_id".into(), json!(d.activation_id));
    need(
        template == serde_json::to_value(d).map_err(storage)?,
        "Fable exact installed enrollment template differs",
    )
}
fn retained_original(
    raw: &[u8],
) -> Result<(Original, Policy, BTreeMap<String, Vec<u8>>), LabError> {
    need(
        !raw.is_empty() && raw.len() <= 16 * MAX,
        "Fable retained bundle bound",
    )?;
    let original: Original = serde_json::from_value(lab_core::decode_record_json(raw)?)
        .map_err(|_| error("Fable retained bundle schema"))?;
    let policy_raw = original.policy.bytes()?;
    let policy: Policy = parse(&policy_raw)?;
    let objects = original
        .objects
        .iter()
        .map(|(n, r)| Ok((n.clone(), r.bytes()?)))
        .collect::<Result<BTreeMap<_, _>, LabError>>()?;
    terms(&policy, &objects)?;
    original.policy_stamp.verify(&policy_raw)?;
    need(
        original.schema_version == policy.schema_version
            && original.profile
                == if policy.owned_session.is_some() {
                    SESSION_ORIGINAL
                } else {
                    ORIGINAL
                }
            && original.stamps.len() == objects.len()
            && original.observed_unix_seconds >= policy.valid_from_unix_seconds
            && original.observed_unix_seconds < policy.valid_until_unix_seconds
            && original.observed_monotonic_ns > 0
            && original.deadline_monotonic_ns > original.observed_monotonic_ns
            && original.deadline_monotonic_ns - original.observed_monotonic_ns <= 5_000_000_000,
        "Fable retained issuer time/profile differs",
    )?;
    for (n, b) in &objects {
        original
            .stamps
            .get(n)
            .ok_or_else(|| error("Fable retained custody stamp missing"))?
            .verify(b)?;
    }
    let sender = original.sender.bytes()?;
    let cfg = provider_release::config_document(&sender)?;
    need(
        sha(&sender) == policy.sender_config_sha256
            && cfg.schema_version == 2
            && cfg.release.release_sha256 == policy.adapter_release_sha256
            && cfg.release.account_references.len() == 1
            && cfg.release.account_references.get("anthropic_direct")
                == Some(&policy.account_reference)
            && cfg.credentials.len() == 1
            && cfg
                .credentials
                .get("anthropic_direct")
                .is_some_and(|c| c.account_reference == policy.account_reference),
        "Fable retained sender source/account differs",
    )?;
    Ok((original, policy, objects))
}
/// Retained consistency only, without reading current credentials or clock.
pub(crate) fn verify_original(raw: &[u8], d: &paid::EnrollmentDocument) -> Result<(), LabError> {
    if matches!(d.selection, paid::Selection::SessionProvider { .. }) {
        return issuer::verify_session(raw, d);
    }
    let (original, policy, _) = retained_original(raw)?;
    enrollment(&policy, &original.policy.bytes()?, d)
}
pub(crate) fn live_deadline(raw: &[u8], d: &paid::EnrollmentDocument) -> Result<Instant, LabError> {
    if matches!(d.selection, paid::Selection::SessionProvider { .. }) {
        return issuer::session_deadline(raw, d);
    }
    verify_original(raw, d)?;
    let (original, policy, _) = retained_original(raw)?;
    let wall = now()?;
    need(
        wall >= policy.valid_from_unix_seconds && wall < policy.valid_until_unix_seconds,
        "Fable policy outside current validity",
    )?;
    let anchor = Instant::now();
    let left = original
        .deadline_monotonic_ns
        .checked_sub(monotonic()?)
        .filter(|v| *v > 0 && *v <= 5_000_000_000)
        .ok_or_else(|| error("Fable original qualification expired"))?;
    anchor
        .checked_add(Duration::from_nanos(left))
        .ok_or_else(|| error("Fable qualification deadline"))
}
pub(crate) fn verify_activation_original(
    raw: &[u8],
    doc: &a::ActivationDocument,
    cap: &a::Capability,
    sender: &[u8],
) -> Result<(), LabError> {
    let (original, p, _) = retained_original(raw)?;
    let a::Capability::Provider {
        cost_bound_policy_sha256,
        capability_id,
        target_enrollment_sha256,
        adapter_release_sha256,
        account_reference,
        maximum_output_tokens,
        maximum_request_bytes,
        maximum_timeout_seconds,
        minimum_reservation_nano_usd,
        maximum_reservation_nano_usd,
        ..
    } = cap
    else {
        return Err(error("Fable retained activation type"));
    };
    need(
        p.generation == doc.target_generation
            && p.handoff_id == doc.handoff_id
            && p.budget_id == doc.budget_id
            && sha(&original.policy.bytes()?) == *cost_bound_policy_sha256
            && original.sender.bytes()? == sender
            && capability_id == &p.capability_id
            && target_enrollment_sha256 == &p.target_enrollment_sha256
            && adapter_release_sha256 == &p.adapter_release_sha256
            && account_reference == &p.account_reference
            && maximum_output_tokens == &p.maximum_output_tokens
            && maximum_request_bytes == &p.maximum_request_bytes
            && maximum_timeout_seconds == &p.maximum_timeout_seconds
            && minimum_reservation_nano_usd == &p.reservation_nano_usd
            && maximum_reservation_nano_usd == &p.reservation_nano_usd,
        "Fable retained activation policy differs",
    )
}

pub struct QualificationContext {
    generation: String,
    active: a::ActivationData,
    archives: lab_artifacts::ArchiveStore,
    initial_request: Option<(String, u64, lab_artifacts::ArtifactStore)>,
}
impl Store {
    pub fn capture_fable_cost_qualification_for(
        &self,
        d: &paid::EnrollmentDocument,
    ) -> Result<QualificationContext, LabError> {
        paid::validate_document(d)?;
        let mut captured = self.capture_fable_cost_qualification()?;
        if let Some((context, _)) = self.kimi_enrollment_anchor(d)? {
            captured.initial_request = Some((context.request_sha256, context.request_bytes, self.artifacts.clone()));
        }
        if let paid::Selection::SessionProvider {
            investigator_id,
            context_id,
            initial_request_sha256,
            maximum_turns,
            ..
        } = &d.selection
        {
            let reader = crate::SqlReader(&self.connection);
            let (_, session) = lab_core::investigator::session(&reader, investigator_id)?;
            let (context_entity, context) = lab_core::investigator::retained_context(&reader, context_id)?;
            if session.consumed_responses == 0 {
                paid::check_owned_provider_current(
                    &d.selection, &reader, &session.investigation_id, initial_request_sha256, true,
                )?;
            } else {
                // Enrollment anchors the original bytes. A subsequent request
                // still needs its own current-turn admission and reservation.
                need(
                    &session.context_id == context_id
                        && session.context_version == context_entity.version
                        && session.investigation_id == context.bindings.investigation_id
                        && session.human_session_id == context.bindings.human_session_id
                        && &context.request_sha256 == initial_request_sha256
                        && session.route == "anthropic_direct"
                        && session.model == "claude-fable-5-1"
                        && session.continuation_format == "anthropic_messages_v1"
                        && session.allowance <= *maximum_turns
                        && session.consumed_responses < *maximum_turns
                        && session.pending_request.is_none()
                        && matches!(
                            session.response_state,
                            Some(lab_core::investigator::ProviderResponseState::ResponseCollected
                                | lab_core::investigator::ProviderResponseState::Blocked)
                        ),
                    "Fable successor enrollment differs from retained investigator anchor",
                )?;
            }
            captured.initial_request = Some((
                context.request_sha256,
                context.request_bytes,
                self.artifacts.clone(),
            ));
        }
        Ok(captured)
    }
    pub fn capture_fable_cost_qualification(&self) -> Result<QualificationContext, LabError> {
        let (_, active) = a::require_active(&crate::SqlReader(&self.connection))?
            .ok_or_else(|| error("Fable activation unavailable"))?;
        Ok(QualificationContext {
            generation: self.info()?.generation,
            active,
            archives: self.private_archives.clone(),
            initial_request: None,
        })
    }
}
/// The only live cost issuer: actual fixed root custody, actual loaded sender,
/// current private token match, existing active authority and exact enrollment.
pub fn qualify_captured(
    d: &paid::EnrollmentDocument,
    context: QualificationContext,
    sender: &provider_release::LoadedRelease,
) -> Result<crate::reserved_paid::QualifiedCostPolicy, LabError> {
    need(
        context.generation == d.generation
            && context.active.activation_id == d.activation_id
            && context.active.document.provenance_profile == "fixed_linux_retirement_v1",
        "Fable enrollment authority changed",
    )?;
    if matches!(d.selection,paid::Selection::KimiSessionProviderV1{..}){
        need(a::is_kimi_session_composite(&context.active.document),"Kimi paired authority required")?;
        let (id,n,artifacts)=context.initial_request.ok_or_else(||error("Kimi initial request was not captured"))?;
        let bytes=artifacts.read(&id).map_err(storage)?;
        need(bytes.len() as u64==n && sha(&bytes)==id,"Kimi initial context changed")?;
        return crate::kimi_issuer::qualify(d,sender,&bytes,&context.archives);
    }
    if matches!(d.selection, paid::Selection::SessionProvider { .. }) {
        return issuer::qualify(d, context, sender);
    }
    let [cap] = context.active.document.capabilities.as_slice() else {
        return Err(error("Fable sole provider capability required"));
    };
    let installed = InstalledPolicy::load(cap, sender)?;
    installed.matches_activation(&context.active.document)?;
    installed.matches_enrollment(d)?;
    let original = installed.original()?;
    verify_original(&original, d)?;
    live_deadline(&original, d)?;
    installed.check()?;
    let saved = context.archives.put(&original).map_err(storage)?;
    crate::reserved_paid::qualified_cost_policy(
        d,
        lab_core::remote::ObjectRef {
            sha256: saved.sha256,
            size_bytes: saved.bytes,
        },
    )
}

#[cfg(test)]
#[path = "fable_policy_tests.rs"]
mod tests;

pub(crate) fn start_owned_session(
    issuer: InstalledIssuer,
    raw: &[u8],
    effect: &a::EffectBinding,
    owned: Option<&OwnedRequest>,
) -> Result<Arc<StartGuard>, LabError> {
    issuer::start(
        issuer,
        raw,
        effect,
        owned.ok_or_else(|| error("Fable session owned request absent"))?,
    )
}

#[cfg(test)]
pub(crate) use issuer::generated_fixture as generated_issuer_fixture;
