//! Shared byte-custody loader for the existing provider subprocess.
//! No credential is opened, no process/network call is made, and loading is not
//! account, tariff, activation or spending qualification. Both normal sender
//! loading and production target acquisition use this same closed release codec.
use lab_core::{
    provider::{FIXED_TRANSPORT_PROFILE, LIVE_TRANSPORT_PROFILE},
    LabError,
};
use serde::{
    de::{DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
pub const MAX_CONFIG: usize = 128 * 1024;
pub const MAX_SOURCE: usize = 4 * 1024 * 1024;
pub const MAX_INTERPRETER: usize = 64 * 1024 * 1024;
fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn unavailable(s: &str) -> LabError {
    LabError::Storage(s.into())
}
fn need(ok: bool, s: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(s))
    }
}
fn sha(b: &[u8]) -> String {
    sagrada_lab::sha256(b)
}
pub const SOURCE_FILES: [&str; 4] = [
    "__init__.py",
    "contracts.py",
    "providers.py",
    "rust_provider_bridge_v1.py",
];
const KIMI_SOURCES: [&str; 6] = [
    "__init__.py",
    "contracts.py",
    "providers.py",
    "rust_provider_bridge_v1.py",
    "kimi_capped_request_v1.py",
    "rust_kimi_session_bridge_v1.py",
];
const KIMI_ROUTE: &str = "openrouter_inferencenet";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema_version: u32,
    pub adapter: String,
    pub executable: String,
    pub python: String,
    pub interpreter_sha256: String,
    pub source_sha256: BTreeMap<String, String>,
    pub transport_profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub account_references: BTreeMap<String, String>,
    pub release_sha256: String,
}
impl Release {
    pub fn is_kimi_session(&self) -> bool {
        self.schema_version == 3 && self.adapter == "rust_kimi_session_bridge_v1"
    }

    fn sources(&self) -> &'static [&'static str] {
        if self.is_kimi_session() { &KIMI_SOURCES } else { &SOURCE_FILES }
    }

    pub fn workspace_profile(&self) -> &'static str {
        use crate::existing_host::physical_capacity::{KIMI_SESSION_WORKSPACE_PROFILE, PROVIDER_WORKSPACE_PROFILE};
        if self.is_kimi_session() { KIMI_SESSION_WORKSPACE_PROFILE } else { PROVIDER_WORKSPACE_PROFILE }
    }

    pub fn accepts_instrument(&self, instrument: &lab_core::provider::ProviderInstrument) -> bool {
        let profile_matches = if self.is_kimi_session() {
            instrument.schema_version == 4 && instrument.profile == lab_core::provider::CAPPED_KIMI_SESSION
                && instrument.route == KIMI_ROUTE
        } else {
            instrument.schema_version == self.schema_version && instrument.profile == lab_core::provider::BRIDGE_PROFILE
        };
        profile_matches && instrument.adapter_release_sha256 == self.release_sha256
            && instrument.transport_profile == self.transport_profile
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub source_root: String,
    pub work_root: String,
    #[serde(default)]
    pub fixture_file: Option<String>,
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialSource>,
    pub release: Release,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSource {
    pub account_reference: String,
    pub credential_file: String,
}
// The packet is larger than the command codec's bound. Its metadata is still
// unique-key, integer-only JSON. Raw request/response bodies remain byte strings.
struct Unique(usize, bool);
impl<'de> DeserializeSeed<'de> for Unique {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        if self.0 > if self.1 { 64 } else { 32 } {
            return Err(serde::de::Error::custom("provider packet depth"));
        }
        decoder.deserialize_any(UniqueVisitor(self.0, self.1))
    }
}
struct UniqueVisitor(usize, bool);
impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("unique-key integer provider metadata")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Value, E> {
        if !self.1 && v > i64::MAX as u64 {
            return Err(E::custom("provider integer bound"));
        }
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        if !self.1 || !v.is_finite() {
            return Err(E::custom("non-finite or forbidden numeric metadata"));
        }
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid finite request number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(Unique(self.0 + 1, self.1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate provider metadata key"));
            }
            values.insert(key, map.next_value_seed(Unique(self.0 + 1, self.1))?);
        }
        Ok(Value::Object(values))
    }
}
fn decode<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T, LabError> {
    need(
        !bytes.is_empty() && bytes.len() <= limit,
        "provider metadata byte bound",
    )?;
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = Unique(0, false)
        .deserialize(&mut decoder)
        .map_err(|_| invalid("provider metadata is not bounded unique-key integer JSON"))?;
    decoder
        .end()
        .map_err(|_| invalid("provider metadata has trailing bytes"))?;
    serde_json::from_value(value).map_err(|_| invalid("provider metadata fields differ"))
}
pub(crate) fn resolved(path: &Path) -> Result<(), LabError> {
    need(
        path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "provider path must be absolute and resolved",
    )?;
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part.as_os_str());
        let metadata =
            fs::symlink_metadata(&current).map_err(|_| unavailable("provider path unavailable"))?;
        need(
            !metadata.file_type().is_symlink(),
            "provider path contains symlink",
        )?;
    }
    Ok(())
}
fn private_dir(path: &Path) -> Result<(), LabError> {
    resolved(path)?;
    let info =
        fs::symlink_metadata(path).map_err(|_| unavailable("provider directory unavailable"))?;
    need(
        info.is_dir()
            && info.uid() == unsafe { libc::geteuid() }
            && info.permissions().mode() & 0o777 == 0o700,
        "provider directory must be owner-private 0700",
    )
}
fn regular(path: &Path, limit: usize, private: bool) -> Result<Vec<u8>, LabError> {
    resolved(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| unavailable("provider file unavailable"))?;
    let info = file
        .metadata()
        .map_err(|_| unavailable("provider file metadata unavailable"))?;
    let owner = unsafe { libc::geteuid() };
    let mode = info.permissions().mode() & 0o777;
    need(
        info.is_file()
            && info.nlink() == 1
            && info.len() <= limit as u64
            && if private {
                info.uid() == owner && mode == 0o600
            } else {
                (info.uid() == owner || info.uid() == 0) && mode & 0o022 == 0
            },
        "provider file is not bounded owned regular bytes",
    )?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable("provider file read failed"))?;
    need(
        bytes.len() <= limit && bytes.len() as u64 == info.len(),
        "provider file changed while read",
    )?;
    let after = file
        .metadata()
        .map_err(|_| unavailable("provider file metadata unavailable"))?;
    let named =
        fs::symlink_metadata(path).map_err(|_| unavailable("provider named file unavailable"))?;
    need(
        info.dev() == after.dev()
            && info.ino() == after.ino()
            && info.mode() == after.mode()
            && info.uid() == after.uid()
            && info.gid() == after.gid()
            && info.nlink() == after.nlink()
            && info.len() == after.len()
            && info.mtime() == after.mtime()
            && info.mtime_nsec() == after.mtime_nsec()
            && info.ctime() == after.ctime()
            && info.ctime_nsec() == after.ctime_nsec()
            && named.dev() == after.dev()
            && named.ino() == after.ino()
            && named.mode() == after.mode()
            && named.ctime() == after.ctime()
            && named.ctime_nsec() == after.ctime_nsec(),
        "provider file identity changed during read",
    )?;
    Ok(bytes)
}
pub fn validate_release(release: &Release) -> Result<(), LabError> {
    need(
        (release.adapter == "rust_provider_bridge_v1"
            && ((release.schema_version == 1
                && release.transport_profile == FIXED_TRANSPORT_PROFILE
                && release.fixture_sha256.is_some()
                && release.account_references.is_empty())
                || (release.schema_version == 2
                    && release.transport_profile == LIVE_TRANSPORT_PROFILE
                    && release.fixture_sha256.is_none()
                    && !release.account_references.is_empty()
                    && release.account_references.len() <= 2)))
            || (release.is_kimi_session() && release.transport_profile == LIVE_TRANSPORT_PROFILE
                && release.fixture_sha256.is_none() && release.account_references.len() == 1
                && release.account_references.contains_key(KIMI_ROUTE)),
        "unsupported provider adapter release",
    )?;
    need(
        !release.executable.is_empty()
            && release.executable.len() <= 4096
            && !release.executable.contains('\0')
            && !release.python.is_empty()
            && release.python.len() <= 2000
            && !release.python.contains('\0'),
        "provider release text bound",
    )?;
    for hash in [&release.interpreter_sha256, &release.release_sha256] {
        lab_core::validate_digest(hash)?;
    }
    if let Some(hash) = &release.fixture_sha256 {
        lab_core::validate_digest(hash)?;
    }
    for (route, account) in &release.account_references {
        lab_core::investigator::route_identity(route)?;
        lab_core::validate_id(account)?;
    }
    need(
        release
            .source_sha256
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            == release.sources().iter().copied().collect(),
        "provider source closure differs",
    )?;
    for hash in release.source_sha256.values() {
        lab_core::validate_digest(hash)?;
    }
    let mut metadata =
        serde_json::to_value(release).map_err(|_| invalid("provider release encoding failed"))?;
    metadata.as_object_mut().unwrap().remove("release_sha256");
    need(
        sha(&lab_core::canonical_record_bytes(&metadata)?) == release.release_sha256,
        "provider release hash differs",
    )
}

fn exact_fields(value: &Value, expected: &[&str], code: &str) -> Result<(), LabError> {
    let object = value.as_object().ok_or_else(|| invalid(code))?;
    need(
        object.keys().map(String::as_str).collect::<BTreeSet<_>>()
            == expected.iter().copied().collect(),
        code,
    )
}
pub fn config_document(bytes: &[u8]) -> Result<Config, LabError> {
    let value: Value = decode(bytes, MAX_CONFIG)?;
    let schema = value.get("schema_version").and_then(Value::as_u64);
    let release = value
        .get("release")
        .ok_or_else(|| invalid("provider release missing"))?;
    match schema {
        Some(1) => {
            exact_fields(
                &value,
                &[
                    "schema_version",
                    "source_root",
                    "work_root",
                    "fixture_file",
                    "release",
                ],
                "fixture configuration fields differ",
            )?;
            exact_fields(
                release,
                &[
                    "schema_version",
                    "adapter",
                    "executable",
                    "python",
                    "interpreter_sha256",
                    "source_sha256",
                    "transport_profile",
                    "fixture_sha256",
                    "release_sha256",
                ],
                "fixture release fields differ",
            )?;
        }
        Some(2 | 3) => {
            exact_fields(
                &value,
                &[
                    "schema_version",
                    "source_root",
                    "work_root",
                    "credentials",
                    "release",
                ],
                "live configuration fields differ",
            )?;
            exact_fields(
                release,
                &[
                    "schema_version",
                    "adapter",
                    "executable",
                    "python",
                    "interpreter_sha256",
                    "source_sha256",
                    "transport_profile",
                    "account_references",
                    "release_sha256",
                ],
                "live release fields differ",
            )?;
        }
        _ => return Err(invalid("unsupported provider configuration")),
    }
    let config: Config = serde_json::from_value(value)
        .map_err(|_| invalid("provider configuration fields differ"))?;
    need(
        config.schema_version == config.release.schema_version,
        "provider configuration/release schema differs",
    )?;
    validate_release(&config.release)?;
    if matches!(config.schema_version, 2 | 3) {
        need(
            config.credentials.keys().collect::<Vec<_>>()
                == config.release.account_references.keys().collect::<Vec<_>>(),
            "live credential routes differ",
        )?;
        for (route, source) in &config.credentials {
            need(
                config.release.account_references.get(route) == Some(&source.account_reference),
                "live credential account reference differs",
            )?;
            lab_core::validate_id(&source.account_reference)?;
            let path = Path::new(&source.credential_file);
            need(
                source.credential_file.len() <= 4096
                    && !source.credential_file.contains('\0')
                    && path.is_absolute()
                    && path
                        .components()
                        .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
                "credential reference must be absolute and resolved",
            )?;
        }
    }
    Ok(config)
}
/// Join the exact prepared sender, geometry, instrument and paid enrollment.
/// This reads bytes only. Activation, current authority and request ownership
/// are still verified by their existing transactional handlers.
pub fn validate_live_selection(
    config_bytes: &[u8],
    geometry: &crate::existing_host::physical_capacity::Profile,
    instrument: &lab_core::provider::ProviderInstrument,
    enrollment: &lab_core::reserved_paid::EnrollmentDocument,
) -> Result<(), LabError> {
    live_selection_release(config_bytes, geometry, instrument, enrollment).map(|_| ())
}

pub fn live_selection_release(
    config_bytes: &[u8],
    geometry: &crate::existing_host::physical_capacity::Profile,
    instrument: &lab_core::provider::ProviderInstrument,
    enrollment: &lab_core::reserved_paid::EnrollmentDocument,
) -> Result<Release, LabError> {
    use lab_core::reserved_paid::Selection;

    let config = config_document(config_bytes)?;
    instrument.validate()?;
    lab_core::reserved_paid::validate_document(enrollment)?;
    let selected_release = match &enrollment.selection {
        Selection::Provider { adapter_release_sha256, .. }
        | Selection::OwnedProvider { adapter_release_sha256, .. }
        | Selection::SessionProvider { adapter_release_sha256, .. } if !config.release.is_kimi_session() => adapter_release_sha256,
        Selection::KimiSessionProviderV1 { adapter_release_sha256, .. } if config.release.is_kimi_session() => adapter_release_sha256,
        _ => return Err(invalid("selection is not a provider enrollment")),
    };
    let release = &config.release.release_sha256;
    need(
        config.release.transport_profile == LIVE_TRANSPORT_PROFILE
            && config.release.accepts_instrument(instrument)
            && config.release.workspace_profile() == geometry.provider_workspaces.source_bound_profile
            && release == &geometry.provider_workspaces.adapter_release_sha256
            && release == &instrument.adapter_release_sha256
            && release == selected_release
            && sha(config_bytes) == enrollment.sender_config_sha256
            && geometry.generation == enrollment.generation,
        "candidate provider release or configuration binding differs",
    )?;
    need(
        config.release.account_references.get(&instrument.route)
            == Some(&enrollment.account_reference)
            && instrument.account_reference.as_ref() == Some(&enrollment.account_reference)
            && instrument.timeout_seconds <= enrollment.maximum_timeout_seconds,
        "candidate provider route, account or timeout differs",
    )?;
    Ok(config.release)
}

pub fn validate_live_request(route: &str, bytes: &[u8]) -> Result<(), LabError> {
    need(
        !bytes.is_empty() && bytes.len() <= 4 * 1024 * 1024,
        "provider request byte bound",
    )?;
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = Unique(0, true)
        .deserialize(&mut decoder)
        .map_err(|_| invalid("live request is not bounded unique finite JSON"))?;
    decoder
        .end()
        .map_err(|_| invalid("live request trailing bytes"))?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid("live request must be object"))?;
    let allowed: BTreeSet<_> = [
        "model",
        "max_tokens",
        "messages",
        "stream",
        "provider",
        "tools",
        "system",
    ]
    .into_iter()
    .collect();
    let (model, _) = lab_core::investigator::route_identity(route)?;
    need(
        object.keys().all(|k| allowed.contains(k.as_str()))
            && value.get("model").and_then(Value::as_str) == Some(model)
            && value
                .get("max_tokens")
                .and_then(Value::as_u64)
                .is_some_and(|n| (1..=65536).contains(&n))
            && value.get("stream") == Some(&Value::Bool(false))
            && value
                .get("messages")
                .and_then(Value::as_array)
                .is_some_and(|m| !m.is_empty()),
        "live prepared request fields differ",
    )?;
    match route {
        "anthropic_direct" => need(
            !object.contains_key("provider"),
            "direct route has provider override",
        ),
        "openrouter_inferencenet" => need(
            value.get("provider")
                == Some(
                    &serde_json::json!({"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny"}),
                ),
            "live routing restrictions changed",
        ),
        _ => Err(invalid("unsupported live route")),
    }
}

pub fn validate_live_instrument_request(
    instrument: &lab_core::provider::ProviderInstrument, bytes: &[u8],
) -> Result<(), LabError> {
    instrument.validate()?;
    match instrument.profile.as_str() {
        lab_core::provider::CAPPED_KIMI_SESSION => lab_context::kimi_capped::maximum_session_completion_tokens(bytes)
            .map(|_| ())
            .map_err(|_| invalid("capped Kimi session request differs from its instrument")),
        lab_core::provider::BRIDGE_PROFILE if instrument.schema_version == 2 => validate_live_request(&instrument.route, bytes),
        _ => Err(invalid("instrument does not select a released live sender")),
    }
}

/// Actual original bytes from the selected local files. No serde constructor.
/// It authenticates the configured release, not the provider account or tariff.
pub struct LoadedRelease {
    config_bytes: Vec<u8>,
    config: Config,
    interpreter: Vec<u8>,
    sources: BTreeMap<String, Vec<u8>>,
}
impl LoadedRelease {
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn config_bytes(&self) -> &[u8] {
        &self.config_bytes
    }
    pub fn config_sha256(&self) -> String {
        sha(&self.config_bytes)
    }
    pub fn interpreter(&self) -> &[u8] {
        &self.interpreter
    }
    pub fn sources(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.sources
    }
    pub fn into_parts(self) -> (String, Config, BTreeMap<String, Vec<u8>>) {
        (sha(&self.config_bytes), self.config, self.sources)
    }
    pub fn load(path: &Path) -> Result<Self, LabError> {
        let config_bytes = regular(path, MAX_CONFIG, true)?;
        let config = config_document(&config_bytes)?;
        let source = Path::new(&config.source_root);
        resolved(source)?;
        need(source.is_dir(), "provider source root not directory")?;
        private_dir(Path::new(&config.work_root))?;
        let interpreter = regular(
            Path::new(&config.release.executable),
            MAX_INTERPRETER,
            false,
        )?;
        need(
            sha(&interpreter) == config.release.interpreter_sha256,
            "provider interpreter hash differs",
        )?;
        let mut sources = BTreeMap::new();
        let mut source_bytes = 0;
        for &name in config.release.sources() {
            let raw = regular(&source.join("research_lab").join(name), MAX_SOURCE, false)?;
            source_bytes += raw.len();
            need(source_bytes <= crate::existing_host::physical_capacity::PROVIDER_SOURCE_BYTES,
                "provider sources exceed workspace payload provision")?;
            need(
                sha(&raw) == config.release.source_sha256[name],
                "provider source release hash differs",
            )?;
            sources.insert(name.into(), raw);
        }
        need(
            regular(path, MAX_CONFIG, true)? == config_bytes,
            "provider configuration changed during load",
        )?;
        Ok(Self {
            config_bytes,
            config,
            interpreter,
            sources,
        })
    }
}

#[cfg(test)]
#[path = "provider_release_tests.rs"]
pub(crate) mod tests;
