//! Administrator-configured one-shot provider subprocess with separate fixture
//! and live transport profiles. This is a trusted local process boundary, not OS
//! isolation, route qualification or a reusable dispatch capability.
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{
    execution::{AttemptData, ExecutionData, ResourceClass},
    investigator::{InvestigatorRequestData, InvestigatorSessionData},
    provider::{ProviderInstrument, FIXED_TRANSPORT_PROFILE, LIVE_TRANSPORT_PROFILE},
    LabError,
};
use lab_store::provider::{ProviderInvocation, ProviderReport, TransportAcknowledgement};
#[cfg(test)]
use lab_store::provider_release::{config_document, validate_live_request, validate_release, SOURCE_FILES};
use lab_store::provider_release::{
    CredentialSource, Release, MAX_CONFIG, MAX_INTERPRETER, MAX_SOURCE,
};
use serde::de::{DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_METADATA: usize = 64 * 1024;
const MAX_INPUT: usize = 32 * 1024 * 1024;
const MAX_REQUEST: usize = 4 * 1024 * 1024;
const MAX_PRIVATE: usize = 16 * 1024 * 1024;
const MAX_LOG: usize = 1024 * 1024;
const CHILD_FILE_LIMIT: libc::rlim_t = 32 * 1024 * 1024;
const NORMALIZE_FD: i32 = 198;
const CREDENTIAL_FD: i32 = 197;
const MAX_CREDENTIAL: usize = 4096;
const BOOTSTRAP: &str = "import resource,sys\nresource.setrlimit(resource.RLIMIT_FSIZE,(33554432,33554432))\nsys.path.insert(0,sys.argv.pop(1))\nfrom research_lab.rust_provider_bridge_v1 import main\nraise SystemExit(main(sys.argv[1:]))\n";
const KIMI_BOOTSTRAP: &str = "import resource,sys\nresource.setrlimit(resource.RLIMIT_FSIZE,(33554432,33554432))\nsys.path.insert(0,sys.argv.pop(1))\nfrom research_lab.rust_kimi_session_bridge_v1 import main\nraise SystemExit(main(sys.argv[1:]))\n";

/// Establish the existing per-file ceiling before interpreter startup. This
/// does not reserve disk space or bound aggregate workspace growth; the finite
/// launch/reconciliation count and physical allocation remain separate.
unsafe fn install_child_file_limit() -> std::io::Result<()> {
    let limit = libc::rlimit { rlim_cur: CHILD_FILE_LIMIT, rlim_max: CHILD_FILE_LIMIT };
    if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn invalid(code: &str) -> LabError {
    LabError::Invalid(code.into())
}
fn uncertain(code: &str) -> LabError {
    LabError::Conflict(code.into())
}
fn unavailable(code: &str) -> LabError {
    LabError::Storage(code.into())
}
fn sha(bytes: &[u8]) -> String {
    sagrada_lab::sha256(bytes)
}
fn need(ok: bool, code: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(code))
    }
}
fn record(value: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(
        &serde_json::to_value(value).map_err(|_| invalid("provider metadata cannot encode"))?,
    )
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
fn base64_bytes(encoded: &str, limit: usize) -> Result<Vec<u8>, LabError> {
    need(
        encoded.len() <= (limit + 2) / 3 * 4,
        "provider encoded bytes exceed bound",
    )?;
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| invalid("provider base64 invalid"))?;
    need(
        bytes.len() <= limit && STANDARD.encode(&bytes) == encoded,
        "provider base64 identity differs",
    )?;
    Ok(bytes)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema_version: u32,
    route: String,
    request_sha256: String,
    status: u16,
    headers: BTreeMap<String, String>,
    body_base64: String,
    delay_before_send_ms: u32,
    delay_after_ack_ms: u32,
}
#[derive(Clone)]
pub struct ProviderAdapter {
    config_path: PathBuf,
    config_sha256: String,
    release: Release,
    work_root: PathBuf,
    sources: Arc<BTreeMap<String, Vec<u8>>>,
    transport: TransportConfig,
    workspace_capacity: Option<crate::provider_workspace::Capacity>,
}
#[derive(Clone)]
enum TransportConfig {
    Fixture {
        bytes: Arc<Vec<u8>>,
        fixture: Fixture,
        body: Arc<Vec<u8>>,
    },
    Live {
        credentials: BTreeMap<String, CredentialSource>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionBinding {
    schema_version: u32,
    authority_generation: String,
    execution_id: String,
    attempt_id: String,
    worker_id: String,
    consumption_command_id: String,
    consumption_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operating_policy_sha256: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    schema_version: u32,
    execution_binding: ExecutionBinding,
    investigator_id: String,
    investigator_request_version: u64,
    route: String,
    request_base64: String,
    request_sha256: String,
    release: Release,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fixture_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_reference: Option<String>,
    timeout_seconds: u32,
    start_deadline_monotonic_ns: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attribution {
    schema_version: u32,
    execution_binding: ExecutionBinding,
    request_sha256: String,
    release_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    schema_version: u32,
    execution_binding: ExecutionBinding,
    request_sha256: String,
    release_sha256: String,
    input_sha256: String,
    process_id: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileReference {
    sha256: String,
    size_bytes: u64,
}
impl FileReference {
    fn matches(&self, bytes: &[u8], maximum: usize) -> bool {
        bytes.len() <= maximum && self.size_bytes == bytes.len() as u64 && self.sha256 == sha(bytes)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Acknowledgement {
    schema_version: u32,
    execution_binding: ExecutionBinding,
    request_sha256: String,
    release_sha256: String,
    body: FileReference,
    transport: FileReference,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeResult {
    schema_version: u32,
    execution_binding: ExecutionBinding,
    request_sha256: String,
    release_sha256: String,
    ack_sha256: String,
    report: FileReference,
    continuation: Option<FileReference>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transport {
    schema_version: u32,
    status: u16,
    headers: BTreeMap<String, String>,
}

fn resolved(path: &Path) -> Result<(), LabError> {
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
    Ok(bytes)
}
fn new_dir(path: &Path) -> Result<(), LabError> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| uncertain("provider attempt workspace exists or cannot be created"))?;
    private_dir(path)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<File, LabError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| unavailable("provider private staging failed"))?;
    file.write_all(bytes)
        .map_err(|_| unavailable("provider private write failed"))?;
    file.sync_all()
        .map_err(|_| uncertain("provider file durability uncertain"))?;
    Ok(file)
}
fn sync_dir(path: &Path) -> Result<(), LabError> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| uncertain("provider directory durability uncertain"))
}
fn exists(path: &Path) -> Result<bool, LabError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(unavailable("provider file existence unknown")),
    }
}
#[cfg(test)]
thread_local! { static LOCK_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
fn inactive_lock(path: &Path) -> Result<File, LabError> {
    #[cfg(test)]
    LOCK_ATTEMPTS.with(|value| value.set(value.get() + 1));
    resolved(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| unavailable("provider activity lock unavailable"))?;
    let info = file
        .metadata()
        .map_err(|_| unavailable("provider lock metadata unavailable"))?;
    need(
        info.is_file()
            && info.nlink() == 1
            && info.len() == 0
            && info.uid() == unsafe { libc::geteuid() }
            && info.permissions().mode() & 0o777 == 0o600,
        "provider activity lock identity invalid",
    )?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(uncertain("provider bridge may still be active"));
    }
    let current = fs::symlink_metadata(path).map_err(|_| unavailable("provider lock vanished"))?;
    need(
        current.dev() == info.dev()
            && current.ino() == info.ino()
            && current.nlink() == 1
            && !current.file_type().is_symlink(),
        "provider lock changed",
    )?;
    // Close only. An inherited child descriptor must retain the shared flock
    // if this daemon dies while normalize-only work is running.
    Ok(file)
}
fn attempt_name(generation: &str, attempt: &str) -> Result<String, LabError> {
    lab_core::validate_id(generation)?;
    lab_core::validate_id(attempt)?;
    let mut bytes = generation.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend_from_slice(attempt.as_bytes());
    Ok(sha(&bytes))
}
fn inspect_inactive_pre_claim_inventory(bridge: &Path) -> Result<(), LabError> {
    let _lock = inactive_lock(&bridge.join("activity.lock"))?;
    let entries = fs::read_dir(bridge).map_err(|_| unavailable("bridge inventory unavailable"))?;
    let mut expected = BTreeSet::from(["input.json", "activity.lock"]);
    for entry in entries {
        let name = entry.map_err(|_| unavailable("bridge entry unavailable"))?.file_name();
        if !name.to_str().is_some_and(|name| expected.remove(name)) {
            return Err(uncertain("pre-claim bridge inventory differs"));
        }
    }
    need(expected.is_empty(), "pre-claim bridge inventory incomplete")
}

fn monotonic_sample() -> Result<libc::timespec, LabError> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Sample the OS clock first; adding the subsequently measured remaining
    // lifetime is conservative and never extends the original permit.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0
        || now.tv_sec < 0
        || now.tv_nsec < 0
    {
        return Err(unavailable("provider monotonic clock unavailable"));
    }
    Ok(now)
}

fn monotonic_deadline(deadline: Instant) -> Result<u64, LabError> {
    let now = monotonic_sample()?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or_else(|| uncertain("provider start permit expired"))?;
    let ns = (now.tv_sec as u128)
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(now.tv_nsec as u128))
        .and_then(|value| value.checked_add(remaining.as_nanos()))
        .filter(|value| *value > 0 && *value <= i64::MAX as u128)
        .ok_or_else(|| invalid("provider monotonic deadline bound"))?;
    Ok(ns as u64)
}

fn validate_live_headers(headers: &BTreeMap<String, String>) -> Result<(), LabError> {
    const ALLOWED: [&str; 6] = [
        "content-type",
        "date",
        "request-id",
        "x-request-id",
        "x-amzn-requestid",
        "retry-after",
    ];
    need(
        headers.len() <= ALLOWED.len()
            && headers.iter().all(|(key, value)| {
                ALLOWED.contains(&key.as_str())
                    && value.len() <= 4096
                    && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            }),
        "live response headers exceed allowed metadata",
    )
}

#[cfg(test)]
thread_local! { static CREDENTIAL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
// Never Debug/Serialize: this value exists only between qualified fresh start and
// spawn. Clearing on drop is best effort, not a memory-erasure guarantee.
struct CredentialToken(Vec<u8>);
impl Drop for CredentialToken {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
fn credential_token(path: &Path, deadline: Instant) -> Result<CredentialToken, LabError> {
    monotonic_deadline(deadline)?;
    resolved(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| unavailable("provider credential unavailable"))?;
    let before = file
        .metadata()
        .map_err(|_| unavailable("provider credential metadata unavailable"))?;
    need(
        before.is_file()
            && before.nlink() == 1
            && before.uid() == unsafe { libc::geteuid() }
            && before.permissions().mode() & 0o7777 == 0o600
            && before.len() > 0
            && before.len() <= MAX_CREDENTIAL as u64,
        "provider credential must be bounded owner-private regular file",
    )?;
    monotonic_deadline(deadline)?;
    #[cfg(test)]
    CREDENTIAL_READS.with(|count| count.set(count.get() + 1));
    let mut token = CredentialToken(Vec::new());
    let bytes = &mut token.0;
    Read::by_ref(&mut file)
        .take(MAX_CREDENTIAL as u64 + 1)
        .read_to_end(bytes)
        .map_err(|_| unavailable("provider credential read unavailable"))?;
    let after = file
        .metadata()
        .map_err(|_| unavailable("provider credential metadata unavailable"))?;
    let named = fs::symlink_metadata(path)
        .map_err(|_| unavailable("provider credential path unavailable"))?;
    need(
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.size() == after.size()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && before.mode() == after.mode()
            && before.uid() == after.uid()
            && after.nlink() == 1
            && named.dev() == after.dev()
            && named.ino() == after.ino()
            && !named.file_type().is_symlink()
            && named.uid() == after.uid()
            && named.mode() == after.mode()
            && named.nlink() == 1
            && named.size() == after.size()
            && named.mtime() == after.mtime()
            && named.mtime_nsec() == after.mtime_nsec()
            && named.ctime() == after.ctime()
            && named.ctime_nsec() == after.ctime_nsec()
            && bytes.len() as u64 == before.len()
            && bytes.len() <= MAX_CREDENTIAL,
        "provider credential changed during read",
    )?;
    if bytes.ends_with(b"\n") {
        bytes.pop();
        if bytes.ends_with(b"\r") {
            bytes.pop();
        }
    }
    need(
        !bytes.is_empty() && bytes.iter().all(|byte| (0x21..=0x7e).contains(byte)),
        "provider credential token shape invalid",
    )?;
    monotonic_deadline(deadline)?;
    Ok(token)
}

// Called only after fork in the fresh bridge child. The multithreaded daemon
// never owns a secret-bearing pipe that another concurrent spawn can inherit.
// The write is nonblocking, bounded, and retries only interrupted syscalls; this
// is not a provider retry. No allocator, locks, filesystem reads or formatting.
unsafe fn install_credential_pipe(bytes: &[u8]) -> std::io::Result<()> {
    let mut descriptors = [-1; 2];
    if libc::pipe(descriptors.as_mut_ptr()) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let reader = descriptors[0];
    let writer = descriptors[1];
    let operation = (|| {
        let flags = libc::fcntl(writer, libc::F_GETFL);
        if flags < 0 || libc::fcntl(writer, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut offset = 0;
        while offset < bytes.len() {
            let written = libc::write(
                writer,
                bytes.as_ptr().add(offset).cast(),
                bytes.len() - offset,
            );
            if written > 0 {
                offset += written as usize;
            } else if written < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EINTR) {
                    return Err(error);
                }
            } else {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
        }
        Ok(())
    })();
    // Close the writer before dup2: writer may itself have descriptor 197.
    libc::close(writer);
    if let Err(error) = operation {
        libc::close(reader);
        return Err(error);
    }
    if libc::dup2(reader, CREDENTIAL_FD) < 0 {
        let error = std::io::Error::last_os_error();
        libc::close(reader);
        return Err(error);
    }
    if reader != CREDENTIAL_FD {
        libc::close(reader);
    }
    let flags = libc::fcntl(CREDENTIAL_FD, libc::F_GETFD);
    if flags < 0 || libc::fcntl(CREDENTIAL_FD, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
        let error = std::io::Error::last_os_error();
        libc::close(CREDENTIAL_FD);
        return Err(error);
    }
    Ok(())
}

// Child-only fixed descriptors. In normalization, duplicate before clearing197
// because the inherited activity-lock source may itself equal197.
unsafe fn install_child_descriptors(
    lock: Option<i32>,
    credential: Option<&CredentialToken>,
) -> std::io::Result<()> {
    if let Some(source) = lock {
        if libc::dup2(source, NORMALIZE_FD) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let flags = libc::fcntl(NORMALIZE_FD, libc::F_GETFD);
        if flags < 0 || libc::fcntl(NORMALIZE_FD, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    } else {
        libc::close(NORMALIZE_FD);
    }
    libc::close(CREDENTIAL_FD);
    if let Some(token) = credential {
        install_credential_pipe(&token.0)?;
    }
    Ok(())
}

fn invocation_binding(
    invocation: &ProviderInvocation,
) -> Result<(ExecutionBinding, InvestigatorRequestData), LabError> {
    let ticket = &invocation.ticket;
    let execution: ExecutionData = serde_json::from_value(ticket.execution.data.clone())
        .map_err(|_| invalid("provider execution binding invalid"))?;
    let attempt: AttemptData = serde_json::from_value(ticket.attempt.data.clone())
        .map_err(|_| invalid("provider attempt binding invalid"))?;
    let request: InvestigatorRequestData =
        serde_json::from_value(invocation.investigator_request.data.clone())
            .map_err(|_| invalid("provider request ownership invalid"))?;
    let session: InvestigatorSessionData =
        serde_json::from_value(invocation.investigator_session.data.clone())
            .map_err(|_| invalid("provider session ownership invalid"))?;
    need(
        ticket.schema_version == 1
            && ticket.consumption_sequence > 0
            && ticket.consumption_sequence <= i64::MAX as u64
            && execution.resource_class == ResourceClass::Investigator
            && execution.current_attempt_id == ticket.attempt_id
            && attempt.attempt_id == ticket.attempt_id
            && ticket.execution.key == format!("execution:{}", execution.execution_id)
            && ticket.attempt.key == format!("attempt:{}", ticket.attempt_id)
            && attempt.execution_id == execution.execution_id
            && attempt.worker_id.as_deref() == Some(ticket.worker_id.as_str())
            && attempt.consumption_command_id.as_deref()
                == Some(ticket.consumption_command_id.as_str())
            && request.execution_id == execution.execution_id
            && request.attempt_id == ticket.attempt_id
            && request.request_sha256 == execution.request_sha256
            && sha(&invocation.request_bytes) == execution.request_sha256
            && request.request_bytes == invocation.request_bytes.len() as u64
            && request.specification_sha256 == execution.specification_sha256
            && request.instrument_sha256 == execution.instrument_sha256
            && request.investigation_id == execution.scientific_owner()?
            && request.investigator_id == session.investigator_id
            && request.route == session.route
            && request.model == session.model
            && request.continuation_format == session.continuation_format
            && invocation.investigator_session.key
                == format!("investigator_session:{}", request.investigator_id)
            && invocation.investigator_request.key
                == format!("investigator_request:{}", execution.execution_id)
            && invocation.investigator_request.version > 0
            && invocation.investigator_request.version <= i64::MAX as u64,
        "provider consumed execution and investigator attribution differ",
    )?;
    for id in [
        &ticket.authority_generation,
        &execution.execution_id,
        &ticket.attempt_id,
        &ticket.worker_id,
        &ticket.consumption_command_id,
        &request.investigator_id,
    ] {
        lab_core::validate_id(id)?;
    }
    Ok((
        ExecutionBinding {
            schema_version: 1,
            authority_generation: ticket.authority_generation.clone(),
            execution_id: execution.execution_id,
            attempt_id: ticket.attempt_id.clone(),
            worker_id: ticket.worker_id.clone(),
            consumption_command_id: ticket.consumption_command_id.clone(),
            consumption_sequence: ticket.consumption_sequence,
            operating_policy_sha256: ticket
                .operating_policy
                .as_ref()
                .map(|policy| policy.policy_sha256.clone()),
        },
        request,
    ))
}
fn attribution(binding: &ExecutionBinding, request: &str, release: &str) -> Attribution {
    Attribution {
        schema_version: 1,
        execution_binding: binding.clone(),
        request_sha256: request.into(),
        release_sha256: release.into(),
    }
}
fn launch_journal(
    invocation: &ProviderInvocation,
    binding: &ExecutionBinding,
    packet: &[u8],
) -> Result<Vec<u8>, LabError> {
    let execution: ExecutionData = serde_json::from_value(invocation.ticket.execution.data.clone())
        .map_err(|_| invalid("provider journal execution invalid"))?;
    // Only immutable identities; collection can change status, costs and entity
    // versions while retaining the same consumed request and source exposure.
    record(
        &json!({"schema_version":1,"kind":"provider_launch_journal_v1","execution_binding":binding,
        "investigation_id":execution.scientific_owner()?,"scope_id":execution.scope_id,"scope_sha256":execution.scope_sha256,
        "plan_sha256":execution.plan_sha256,"budget_id":execution.budget_id,"specification_sha256":execution.specification_sha256,
        "instrument_sha256":execution.instrument_sha256,"request_sha256":execution.request_sha256,
        "resource_class":execution.resource_class,"first_attempt_id":execution.first_attempt_id,"replication_of":execution.replication_of,
        "grant_bindings":execution.grant_bindings,"investigator_request":invocation.investigator_request,
        "instrument":invocation.instrument,"input_packet_sha256":sha(packet),"input_packet_bytes":packet.len()}),
    )
}

impl ProviderAdapter {
    pub fn load(config_path: &Path) -> Result<Self, LabError> {
        let loaded = lab_store::provider_release::LoadedRelease::load(config_path)?;
        let (config_sha256, config, sources) = loaded.into_parts();
        let work_root = PathBuf::from(config.work_root);
        let transport = if config.schema_version == 1 {
            let fixture_path = config
                .fixture_file
                .as_deref()
                .ok_or_else(|| invalid("fixture reference missing"))?;
            let fixture_bytes = regular(Path::new(fixture_path), MAX_INPUT, true)?;
            need(
                Some(sha(&fixture_bytes)).as_ref() == config.release.fixture_sha256.as_ref(),
                "provider fixture release hash differs",
            )?;
            let fixture: Fixture = decode(&fixture_bytes, MAX_INPUT)?;
            need(
                fixture.schema_version == 1
                    && (100..=599).contains(&fixture.status)
                    && fixture.headers.len() <= 256
                    && fixture.delay_before_send_ms <= 30000
                    && fixture.delay_after_ack_ms <= 30000,
                "provider fixture bounds invalid",
            )?;
            lab_core::investigator::route_identity(&fixture.route)?;
            lab_core::validate_digest(&fixture.request_sha256)?;
            need(
                record(&Transport {
                    schema_version: 1,
                    status: fixture.status,
                    headers: fixture.headers.clone(),
                })?
                .len()
                    <= MAX_METADATA,
                "provider fixture headers exceed metadata bound",
            )?;
            let fixture_body = base64_bytes(&fixture.body_base64, MAX_PRIVATE)?;
            TransportConfig::Fixture {
                bytes: Arc::new(fixture_bytes),
                fixture,
                body: Arc::new(fixture_body),
            }
        } else {
            // Deliberately no open/stat/read of credential files at startup.
            TransportConfig::Live {
                credentials: config.credentials,
            }
        };
        Ok(Self {
            config_path: config_path.into(),
            config_sha256,
            release: config.release,
            work_root,
            sources: Arc::new(sources),
            transport,
            workspace_capacity: None,
        })
    }
    fn attach_workspace(mut self, capacity: crate::provider_workspace::Capacity) -> Result<Self, LabError> {
        need(capacity.source_bound_profile() == self.release.workspace_profile(),
            "provider release differs from held workspace source profile")?;
        self.workspace_capacity = Some(capacity);
        Ok(self)
    }
    pub fn with_workspace_capacity(self, geometry: &Path, expected_hash: &str, generation: &str) -> Result<Self, LabError> {
        let capacity = crate::provider_workspace::Capacity::load(
            &self.work_root,geometry,expected_hash,generation,&self.release.release_sha256)?;
        self.attach_workspace(capacity)
    }
    pub fn with_workspace_capacity_and_verifier(self,geometry:&Path,expected_hash:&str,generation:&str,verifier:&lab_store::activation::FixedOperationalVerifier)->Result<Self,LabError>{
        let capacity = crate::provider_workspace::Capacity::load_with_verifier(
            &self.work_root,geometry,expected_hash,generation,&self.release.release_sha256,verifier)?;
        self.attach_workspace(capacity)
    }
    pub fn requires_workspace_capacity(&self) -> bool {
        matches!(self.transport, TransportConfig::Live{..})
    }
    /// Share the same held finite-slot guard with preactivation inspection;
    /// inspection never constructs a second counter or consumes a slot.
    pub fn workspace_capacity(&self) -> Option<crate::provider_workspace::Capacity> {
        self.workspace_capacity.clone()
    }
    pub fn release_sha256(&self) -> &str {
        &self.release.release_sha256
    }
    pub fn config_sha256(&self) -> &str {
        &self.config_sha256
    }
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }
    pub fn validate_instrument(&self, instrument: &ProviderInstrument) -> Result<(), LabError> {
        instrument.validate()?;
        need(
            self.release.accepts_instrument(instrument),
            "provider instrument does not match configured release",
        )?;
        match &self.transport {
            TransportConfig::Fixture { fixture, .. } => need(
                instrument.route == fixture.route && instrument.account_reference.is_none(),
                "provider fixture route differs",
            ),
            TransportConfig::Live { credentials } => {
                let source = credentials
                    .get(&instrument.route)
                    .ok_or_else(|| invalid("live route is not configured"))?;
                need(
                    instrument.account_reference.as_ref() == Some(&source.account_reference)
                        && self.release.account_references.get(&instrument.route)
                            == Some(&source.account_reference),
                    "live route/account reference differs",
                )
            }
        }
    }
    pub fn validate_request(
        &self,
        instrument: &ProviderInstrument,
        bytes: &[u8],
    ) -> Result<(), LabError> {
        self.validate_instrument(instrument)?;
        need(
            !bytes.is_empty() && bytes.len() <= MAX_REQUEST,
            "provider request byte bound",
        )?;
        let fixture_size = match &self.transport {
            TransportConfig::Fixture {
                bytes: fixture_bytes,
                fixture,
                ..
            } => {
                need(
                    sha(bytes) == fixture.request_sha256,
                    "provider request does not match configured fixture",
                )?;
                STANDARD.encode(fixture_bytes.as_slice()).len()
            }
            TransportConfig::Live { .. } => {
                lab_store::provider_release::validate_live_instrument_request(instrument, bytes)?;
                0
            }
        };
        let envelope_bound = STANDARD
            .encode(bytes)
            .len()
            .checked_add(fixture_size)
            .and_then(|size| size.checked_add(record(&self.release).ok()?.len()))
            .and_then(|size| size.checked_add(8192))
            .ok_or_else(|| invalid("provider input size overflow"))?;
        need(
            envelope_bound <= MAX_INPUT,
            "provider input exceeds packet bound",
        )
    }
    fn validate_invocation(
        &self,
        invocation: &ProviderInvocation,
    ) -> Result<(ExecutionBinding, InvestigatorRequestData), LabError> {
        let instrument = invocation
            .instrument
            .as_ref()
            .ok_or_else(|| invalid("provider instrument missing"))?;
        self.validate_request(instrument, &invocation.request_bytes)?;
        let (binding, request) = invocation_binding(invocation)?;
        if self.release.is_kimi_session() {
            let policy = binding.operating_policy_sha256.as_deref()
                .ok_or_else(|| invalid("capped Kimi requires consumed policy attribution"))?;
            lab_core::validate_digest(policy)?;
        }
        need(
            request.route == instrument.route
                && request.model == instrument.model
                && request.continuation_format == instrument.continuation_format,
            "provider instrument and owned request route differ",
        )?;
        Ok((binding, request))
    }
    fn packet(
        &self,
        invocation: &ProviderInvocation,
        binding: &ExecutionBinding,
        request: &InvestigatorRequestData,
        deadline: u64,
    ) -> Result<Vec<u8>, LabError> {
        let packet = Packet {
            schema_version: if matches!(self.transport, TransportConfig::Live{..}) { 2 } else { 1 },
            execution_binding: binding.clone(),
            investigator_id: request.investigator_id.clone(),
            investigator_request_version: invocation.investigator_request.version,
            route: request.route.clone(),
            request_base64: STANDARD.encode(&invocation.request_bytes),
            request_sha256: sha(&invocation.request_bytes),
            release: self.release.clone(),
            fixture_base64: match &self.transport {
                TransportConfig::Fixture { bytes, .. } => Some(STANDARD.encode(bytes.as_slice())),
                TransportConfig::Live { .. } => None,
            },
            account_reference: invocation
                .instrument
                .as_ref()
                .unwrap()
                .account_reference
                .clone(),
            timeout_seconds: invocation.instrument.as_ref().unwrap().timeout_seconds,
            start_deadline_monotonic_ns: deadline,
        };
        let bytes = serde_json::to_vec(
            &serde_json::to_value(packet)
                .map_err(|_| invalid("provider packet encoding failed"))?,
        )
        .map_err(|_| invalid("provider packet encoding failed"))?;
        need(bytes.len() <= MAX_INPUT, "provider packet byte bound")?;
        Ok(bytes)
    }
    fn interpreter_current(&self) -> Result<(), LabError> {
        need(
            sha(&regular(
                Path::new(&self.release.executable),
                MAX_INTERPRETER,
                false,
            )?) == self.release.interpreter_sha256,
            "provider interpreter changed",
        )
    }
    fn workspace(&self, binding: &ExecutionBinding) -> Result<PathBuf, LabError> {
        private_dir(&self.work_root)?;
        Ok(self.work_root.join(attempt_name(
            &binding.authority_generation,
            &binding.attempt_id,
        )?))
    }
    pub fn run(&self, invocation: ProviderInvocation) -> Result<ProviderReport, LabError> {
        let (binding, request) = self.validate_invocation(&invocation)?;
        let deadline = invocation
            .start_deadline
            .ok_or_else(|| invalid("provider recovery has no start permission"))?;
        let deadline_ns = monotonic_deadline(deadline)?;
        self.interpreter_current()?;
        let root = self.workspace(&binding)?;
        if let Some(capacity)=&self.workspace_capacity {
            capacity.reserve(&binding.authority_generation,
                root.file_name().and_then(|n|n.to_str()).ok_or_else(||invalid("workspace name differs"))?)?;
        } else {
            need(!self.requires_workspace_capacity(),"live provider workspace capacity is not installed")?;
            new_dir(&root)?;
        }
        sync_dir(&self.work_root)?;
        for name in ["source", "home", "tmp", "bridge"] {
            new_dir(&root.join(name))?;
        }
        let package = root.join("source").join("research_lab");
        new_dir(&package)?;
        for (name, bytes) in self.sources.iter() {
            drop(write_new(&package.join(name), bytes)?);
        }
        sync_dir(&package)?;
        sync_dir(&root.join("source"))?;
        let packet = self.packet(&invocation, &binding, &request, deadline_ns)?;
        let bridge = root.join("bridge");
        drop(write_new(&bridge.join("input.json"), &packet)?);
        drop(write_new(&bridge.join("activity.lock"), &[])?);
        sync_dir(&bridge)?;
        drop(write_new(
            &root.join("launch.json"),
            &launch_journal(&invocation, &binding, &packet)?,
        )?);
        sync_dir(&root)?;
        // Stage once; expiration leaves this workspace and the obligation. It
        // never permits a fresh request identity or automatic transport retry.
        monotonic_deadline(deadline)?;
        let credential = match &self.transport {
            TransportConfig::Fixture { .. } => None,
            TransportConfig::Live { credentials } => {
                let source = credentials
                    .get(&request.route)
                    .ok_or_else(|| invalid("live credential route missing"))?;
                Some(credential_token(
                    Path::new(&source.credential_file),
                    deadline,
                )?)
            }
        };
        invocation.check_admitted_credential(credential.as_ref().map(|v| v.0.as_slice()))?;
        monotonic_deadline(deadline)?;
        self.child(
            &root,
            "run",
            None,
            credential,
            Some(deadline),
            invocation.instrument.as_ref().unwrap().timeout_seconds,
        )?;
        self.reconcile(invocation)
    }
    /// Validate a retained pre-claim workspace for diagnostics. This is not a
    /// settlement proof: an authority must separately fence the original sender.
    pub(crate) fn inspect_pre_claim_workspace(
        &self,
        invocation: &ProviderInvocation,
    ) -> Result<(), LabError> {
        need(invocation.start_deadline.is_none(), "inspection requires collection-only invocation")?;
        let (binding, request) = self.validate_invocation(invocation)?;
        let root = self.workspace(&binding)?;
        let capacity = self.workspace_capacity.as_ref()
            .ok_or_else(|| invalid("inspection requires qualified workspace custody"))?;
        capacity.retained(&binding.authority_generation,
            root.file_name().and_then(|name| name.to_str()).ok_or_else(|| invalid("workspace name differs"))?)?;
        private_dir(&root)?;
        let bridge = root.join("bridge");
        private_dir(&bridge)?;
        let (packet, _) = self.verify_staged_launch(&root, invocation, &binding, &request)?;
        let now = monotonic_sample()?;
        let now_ns = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        need(now_ns >= packet.start_deadline_monotonic_ns as u128,
            "retained start deadline has not elapsed")?;
        inspect_inactive_pre_claim_inventory(&bridge)
    }

    /// Collection of an existing acknowledgement. It may run the pinned pure
    /// normalizer under an inherited lock; it has no route to the send mode.
    pub fn reconcile(&self, invocation: ProviderInvocation) -> Result<ProviderReport, LabError> {
        let (binding, request) = self.validate_invocation(&invocation)?;
        let root = self.workspace(&binding)?;
        if let Some(capacity)=&self.workspace_capacity {
            capacity.retained(&binding.authority_generation,
                root.file_name().and_then(|n|n.to_str()).ok_or_else(||invalid("workspace name differs"))?)?;
        } else {
            need(!self.requires_workspace_capacity(),"live provider workspace capacity is not installed")?;
        }
        private_dir(&root)?;
        let bridge = root.join("bridge");
        private_dir(&bridge)?;
        let attr = attribution(
            &binding,
            &request.request_sha256,
            &self.release.release_sha256,
        );
        // The pre-claim diagnostic checks lease expiry before opening the lock.
        // Normal recovery still requires the durable acknowledgement.
        if invocation.start_deadline.is_none()
            && !exists(&bridge.join("ack.json"))?
            && self.inspect_pre_claim_workspace(&invocation).is_ok()
        {
            return Err(uncertain("retained workspace has no bridge claim; hold retained"));
        }
        let preliminary = self.acknowledgement(&bridge, &attr)?;
        let preliminary_result = if exists(&bridge.join("result.json"))? {
            Some(self.result_marker(&bridge, &attr, &preliminary.0)?)
        } else {
            None
        };
        let guard = inactive_lock(&bridge.join("activity.lock"))?;
        let current = self.acknowledgement(&bridge, &attr)?;
        need(
            current.0 == preliminary.0,
            "provider acknowledgement changed during lock",
        )?;
        self.verify_workspace(&root, &invocation, &binding, &request, &attr)?;
        match preliminary_result {
            Some(bytes) => need(
                self.result_marker(&bridge, &attr, &current.0)? == bytes,
                "provider result changed during lock",
            )?,
            None if !exists(&bridge.join("result.json"))? => {
                self.interpreter_current()?;
                self.child(
                    &root,
                    "normalize",
                    Some(&guard),
                    None,
                    None,
                    invocation.instrument.as_ref().unwrap().timeout_seconds,
                )?;
            }
            None => {
                self.result_marker(&bridge, &attr, &current.0)?;
            }
        }
        let result_bytes = self.result_marker(&bridge, &attr, &current.0)?;
        let result: BridgeResult = decode(&result_bytes, MAX_METADATA)?;
        let normalized_report = regular(&bridge.join("normalized.json"), MAX_PRIVATE, true)?;
        need(
            !normalized_report.is_empty() && result.report.matches(&normalized_report, MAX_PRIVATE),
            "provider normalized report bytes differ",
        )?;
        let private_continuation = match result.continuation {
            Some(reference) => {
                let bytes = regular(&bridge.join("continuation.json"), MAX_PRIVATE, true)?;
                need(
                    !bytes.is_empty() && reference.matches(&bytes, MAX_PRIVATE),
                    "provider continuation bytes differ",
                )?;
                Some(bytes)
            }
            None => {
                need(
                    !exists(&bridge.join("continuation.json"))?,
                    "provider result omits retained continuation",
                )?;
                None
            }
        };
        // Store independently validates report fields/route/content and retains
        // raw acknowledgement even if normalization cannot be accepted.
        Ok(ProviderReport {
            transport: current.1,
            normalized_report,
            private_continuation,
            adapter_release_sha256: self.release.release_sha256.clone(),
            transport_profile: self.release.transport_profile.clone(),
            account_reference: invocation
                .instrument
                .as_ref()
                .and_then(|v| v.account_reference.clone()),
        })
    }
    fn acknowledgement(
        &self,
        bridge: &Path,
        attr: &Attribution,
    ) -> Result<(Vec<u8>, TransportAcknowledgement), LabError> {
        let bytes = regular(&bridge.join("ack.json"), MAX_METADATA, true)?;
        let ack: Acknowledgement = decode(&bytes, MAX_METADATA)?;
        need(
            ack.schema_version == 1
                && ack.execution_binding == attr.execution_binding
                && ack.request_sha256 == attr.request_sha256
                && ack.release_sha256 == attr.release_sha256
                && record(&ack)? == bytes,
            "provider acknowledgement attribution differs",
        )?;
        let body = regular(&bridge.join("response.body"), MAX_PRIVATE, true)?;
        let transport_bytes = regular(&bridge.join("transport.json"), MAX_METADATA, true)?;
        let transport: Transport = decode(&transport_bytes, MAX_METADATA)?;
        need(
            ack.body.matches(&body, MAX_PRIVATE)
                && ack.transport.matches(&transport_bytes, MAX_METADATA)
                && transport.schema_version == 1
                && (100..=599).contains(&transport.status)
                && record(&transport)? == transport_bytes,
            "provider acknowledgement byte identities differ",
        )?;
        match &self.transport {
            TransportConfig::Fixture {
                fixture,
                body: expected,
                ..
            } => need(
                body == **expected
                    && transport.status == fixture.status
                    && transport.headers == fixture.headers,
                "provider acknowledgement does not match pinned transport bytes",
            )?,
            TransportConfig::Live { .. } => validate_live_headers(&transport.headers)?,
        }
        Ok((
            bytes,
            TransportAcknowledgement {
                status: transport.status,
                headers: transport.headers,
                body,
            },
        ))
    }
    fn result_marker(
        &self,
        bridge: &Path,
        attr: &Attribution,
        ack: &[u8],
    ) -> Result<Vec<u8>, LabError> {
        let bytes = regular(&bridge.join("result.json"), MAX_METADATA, true)?;
        let result: BridgeResult = decode(&bytes, MAX_METADATA)?;
        need(
            result.schema_version == 1
                && result.execution_binding == attr.execution_binding
                && result.request_sha256 == attr.request_sha256
                && result.release_sha256 == attr.release_sha256
                && result.ack_sha256 == sha(ack)
                && result.report.size_bytes > 0
                && result.report.size_bytes <= MAX_PRIVATE as u64
                && result
                    .continuation
                    .as_ref()
                    .is_none_or(|v| v.size_bytes > 0 && v.size_bytes <= MAX_PRIVATE as u64)
                && record(&result)? == bytes,
            "provider result marker attribution differs",
        )?;
        lab_core::validate_digest(&result.report.sha256)?;
        if let Some(value) = result.continuation {
            lab_core::validate_digest(&value.sha256)?;
        }
        Ok(bytes)
    }
    fn verify_workspace(
        &self,
        root: &Path,
        invocation: &ProviderInvocation,
        binding: &ExecutionBinding,
        request: &InvestigatorRequestData,
        attr: &Attribution,
    ) -> Result<(), LabError> {
        let bridge = root.join("bridge");
        let (_, packet_bytes) = self.verify_staged_launch(root, invocation, binding, request)?;
        let claim_bytes = regular(&bridge.join("claim.json"), MAX_METADATA, true)?;
        let claim: Claim = decode(&claim_bytes, MAX_METADATA)?;
        need(
            claim.schema_version == 1
                && claim.execution_binding == *binding
                && claim.request_sha256 == attr.request_sha256
                && claim.release_sha256 == attr.release_sha256
                && claim.input_sha256 == sha(&packet_bytes)
                && claim.process_id > 0
                && claim.process_id <= i32::MAX as u32,
            "provider retained claim differs",
        )?;
        need(
            claim_bytes
                == record(
                    &json!({"schema_version":1,"execution_binding":binding,"request_sha256":attr.request_sha256,
            "release_sha256":attr.release_sha256,"input_sha256":sha(&packet_bytes),"process_id":claim.process_id}),
                )?,
            "provider claim bytes are not canonical",
        )?;
        need(
            regular(&bridge.join("transport-entered.json"), MAX_METADATA, true)? == record(attr)?,
            "provider retained transport entry differs",
        )?;
        let _ = regular(&root.join("bridge.stdout"), MAX_LOG, true)?;
        let _ = regular(&root.join("bridge.stderr"), MAX_LOG, true)?;
        Ok(())
    }

    fn verify_staged_launch(
        &self,
        root: &Path,
        invocation: &ProviderInvocation,
        binding: &ExecutionBinding,
        request: &InvestigatorRequestData,
    ) -> Result<(Packet, Vec<u8>), LabError> {
        let bridge = root.join("bridge");
        let packet_bytes = regular(&bridge.join("input.json"), MAX_INPUT, true)?;
        let packet: Packet = decode(&packet_bytes, MAX_INPUT)?;
        need(
            packet.start_deadline_monotonic_ns > 0
                && packet.start_deadline_monotonic_ns <= i64::MAX as u64,
            "provider retained deadline invalid",
        )?;
        // Preserve the original deadline; recovery cannot issue a new one.
        need(
            packet_bytes
                == self.packet(
                    invocation,
                    binding,
                    request,
                    packet.start_deadline_monotonic_ns,
                )?,
            "provider retained input packet differs",
        )?;
        need(
            regular(&root.join("launch.json"), MAX_CONFIG, true)?
                == launch_journal(invocation, binding, &packet_bytes)?,
            "provider retained launch journal differs",
        )?;
        for (name, expected) in self.sources.iter() {
            need(
                regular(
                    &root.join("source").join("research_lab").join(name),
                    MAX_SOURCE,
                    true,
                )? == *expected,
                "provider retained source capsule differs",
            )?;
        }
        private_dir(&root.join("source"))?;
        private_dir(&root.join("source").join("research_lab"))?;
        private_dir(&root.join("home"))?;
        private_dir(&root.join("tmp"))?;
        Ok((packet, packet_bytes))
    }

    fn child(
        &self,
        root: &Path,
        mode: &str,
        lock: Option<&File>,
        credential: Option<CredentialToken>,
        start_deadline: Option<Instant>,
        timeout_seconds: u32,
    ) -> Result<(), LabError> {
        need(
            (mode == "run"
                && lock.is_none()
                && start_deadline.is_some()
                && credential.is_some() == matches!(&self.transport, TransportConfig::Live { .. }))
                || (mode == "normalize"
                    && lock.is_some()
                    && credential.is_none()
                    && start_deadline.is_none()),
            "provider child mode/lock mismatch",
        )?;
        let log_prefix = if mode == "run" {
            "bridge".to_owned()
        } else {
            let mut selected = None;
            for index in 0..32 {
                let prefix = format!("normalize-{index}");
                if !exists(&root.join(format!("{prefix}.stdout")))?
                    && !exists(&root.join(format!("{prefix}.stderr")))?
                {
                    selected = Some(prefix);
                    break;
                }
            }
            selected
                .ok_or_else(|| uncertain("provider explicit normalization attempts exhausted"))?
        };
        let stdout = write_new(&root.join(format!("{log_prefix}.stdout")), &[])?;
        let stderr = write_new(&root.join(format!("{log_prefix}.stderr")), &[])?;
        sync_dir(root)?;
        let executable = Path::new(&self.release.executable);
        let parent = executable
            .parent()
            .ok_or_else(|| invalid("provider executable parent unavailable"))?;
        let mut command = Command::new(executable);
        command
            .args(["-I", "-B", "-c", if self.release.is_kimi_session() { KIMI_BOOTSTRAP } else { BOOTSTRAP }])
            .arg(root.join("source"))
            .arg(mode)
            .arg(root.join("bridge"))
            .current_dir(root)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", parent.display()))
            .env("HOME", root.join("home"))
            .env("TMPDIR", root.join("tmp"))
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        let lock_descriptor = lock.map(AsRawFd::as_raw_fd);
        // SAFETY: fixed resource-limit and descriptor syscalls only after fork.
        // Destinations are cleared even when no capability is supplied.
        unsafe {
            command.pre_exec(move || {
                install_child_file_limit()?;
                install_child_descriptors(lock_descriptor, credential.as_ref())
            });
        }

        if let Some(deadline) = start_deadline {
            monotonic_deadline(deadline)?;
        }
        let spawned = command.spawn();
        drop(command); // Clears this parent's private token object after spawn.
        let mut child =
            spawned.map_err(|_| uncertain("provider bridge spawn failed; obligation retained"))?;
        let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_seconds) + 10);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(uncertain("provider bridge wait failed; outcome unresolved"));
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(uncertain(
                    "provider bridge timed out; acknowledgement may require explicit recovery",
                ));
            }
            thread::sleep(Duration::from_millis(25));
        };
        let _ = regular(&root.join(format!("{log_prefix}.stdout")), MAX_LOG, true)?;
        let _ = regular(&root.join(format!("{log_prefix}.stderr")), MAX_LOG, true)?;
        need(
            status.success(),
            "provider bridge exited without qualified result",
        )
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pre_claim_inventory_requires_inactivity_and_rejects_transport_evidence() {
        let workspace = tempfile::tempdir().unwrap();
        let bridge = workspace.path().canonicalize().unwrap();
        let activity = bridge.join("activity.lock");
        drop(write_new(&activity, &[]).unwrap());
        drop(write_new(&bridge.join("input.json"), b"inert fixture").unwrap());

        let sender = inactive_lock(&activity).unwrap();
        assert!(inspect_inactive_pre_claim_inventory(&bridge).is_err());
        drop(sender);
        assert!(inspect_inactive_pre_claim_inventory(&bridge).is_ok());

        for name in ["claim.json", "transport-entered.json", "response.body", "ack.json"] {
            let marker = bridge.join(name);
            drop(write_new(&marker, &[]).unwrap());
            assert!(inspect_inactive_pre_claim_inventory(&bridge).is_err(), "{name}");
            fs::remove_file(marker).unwrap();
        }
        fs::remove_file(bridge.join("input.json")).unwrap();
        assert!(inspect_inactive_pre_claim_inventory(&bridge).is_err());
    }

    use super::*;

    #[test]
    fn isolated_file_limit_probe() {
        let Ok(path) = std::env::var("LAB_PROVIDER_FILE_LIMIT_PROBE") else { return; };
        let mut actual = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut actual), 0);
            // Test-only: return EFBIG rather than terminating this probe when it
            // deliberately exceeds the inherited limit. The daemon is untouched.
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
        assert_eq!(actual.rlim_cur, CHILD_FILE_LIMIT);
        assert_eq!(actual.rlim_max, CHILD_FILE_LIMIT);
        let mut output = File::create(&path).unwrap();
        let block = vec![0u8; 1024 * 1024];
        for _ in 0..32 { output.write_all(&block).unwrap(); }
        assert!(output.write_all(&[1]).is_err());
        assert_eq!(output.metadata().unwrap().len(), CHILD_FILE_LIMIT as u64);
    }

    #[test]
    fn provider_child_file_limit_is_inherited_at_exec_before_bootstrap() {
        let current_limit = || {
            let mut value = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut value) }, 0);
            (value.rlim_cur, value.rlim_max)
        };
        let parent_limit = current_limit();
        let temporary = tempfile::tempdir().unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "provider_adapter::tests::isolated_file_limit_probe", "--test-threads=1"])
            .env_clear().env("LAB_PROVIDER_FILE_LIMIT_PROBE", temporary.path().join("bounded-output"))
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        unsafe { command.pre_exec(|| install_child_file_limit()); }
        assert!(command.status().unwrap().success());
        assert_eq!(current_limit(), parent_limit);
        assert_eq!(fs::metadata(temporary.path().join("bounded-output")).unwrap().len(), CHILD_FILE_LIMIT as u64);
    }

    fn fixture_adapter(request: &[u8], body: &[u8]) -> (ProviderAdapter, ProviderInstrument) {
        let fixture_bytes = serde_json::to_vec(&json!({"schema_version":1,"route":"anthropic_direct",
            "request_sha256":sha(request),"status":200,"headers":{},"body_base64":STANDARD.encode(body),
            "delay_before_send_ms":0,"delay_after_ack_ms":0})).unwrap();
        let release = Release {
            schema_version: 1,
            adapter: "rust_provider_bridge_v1".into(),
            executable: "/fixed/python".into(),
            python: "fixture".into(),
            interpreter_sha256: "a".repeat(64),
            source_sha256: SOURCE_FILES
                .into_iter()
                .map(|name| (name.into(), "b".repeat(64)))
                .collect(),
            transport_profile: FIXED_TRANSPORT_PROFILE.into(),
            fixture_sha256: Some(sha(&fixture_bytes)),
            account_references: BTreeMap::new(),
            release_sha256: "c".repeat(64),
        };
        let instrument = ProviderInstrument {
            schema_version: 1,
            profile: lab_core::provider::BRIDGE_PROFILE.into(),
            route: "anthropic_direct".into(),
            model: "claude-fable-5-1".into(),
            continuation_format: "anthropic_messages_v1".into(),
            adapter_release_sha256: release.release_sha256.clone(),
            transport_profile: FIXED_TRANSPORT_PROFILE.into(),
            account_reference: None,
            timeout_seconds: 10,
        };
        (
            ProviderAdapter {
                config_path: PathBuf::from("/unused"),
                config_sha256: "f".repeat(64),
                release,
                work_root: PathBuf::from("/unused"),
                sources: Arc::new(BTreeMap::new()),
                transport: TransportConfig::Fixture {
                    fixture: decode(&fixture_bytes, MAX_INPUT).unwrap(),
                    bytes: Arc::new(fixture_bytes),
                    body: Arc::new(body.to_vec()),
                },
                workspace_capacity: None,
            },
            instrument,
        )
    }

    fn test_binding() -> ExecutionBinding {
        ExecutionBinding {
            schema_version: 1,
            authority_generation: "generation".into(),
            execution_id: "execution".into(),
            attempt_id: "attempt".into(),
            worker_id: "worker".into(),
            consumption_command_id: "consume".into(),
            consumption_sequence: 7,
            operating_policy_sha256: None,
        }
    }
    #[test]
    fn duplicate_fields_and_float_metadata_rejected() {
        assert!(decode::<Value>(br#"{"a":1,"a":2}"#, 100).is_err());
        assert!(decode::<Value>(br#"{"a":1.0}"#, 100).is_err());
        assert!(decode::<Value>(br#"{"a":9223372036854775808}"#, 100).is_err());
    }
    #[test]
    fn attempt_identity_is_generation_and_attempt_not_concatenation() {
        assert_ne!(
            attempt_name("a", "bc").unwrap(),
            attempt_name("ab", "c").unwrap()
        );
        assert_ne!(
            attempt_name("generation1", "same").unwrap(),
            attempt_name("generation2", "same").unwrap()
        );
        assert!(attempt_name("../escape", "attempt").is_err());
    }
    #[test]
    fn expired_deadline_cannot_be_reminted() {
        assert!(monotonic_deadline(Instant::now() - Duration::from_secs(1)).is_err());
        assert!(monotonic_deadline(Instant::now() + Duration::from_secs(1)).unwrap() > 0);
    }
    #[test]
    fn base64_is_exact_and_bounded() {
        assert_eq!(base64_bytes("YQ==", 1).unwrap(), b"a");
        assert!(base64_bytes("YR==", 1).is_err());
        assert!(base64_bytes("YQ==", 0).is_err());
    }

    #[test]
    fn route_release_and_nested_packet_size_rejected_before_consumption() {
        let request = b"exact request";
        let (adapter, mut instrument) = fixture_adapter(request, b"response");
        adapter.validate_request(&instrument, request).unwrap();
        assert!(adapter
            .validate_request(&instrument, b"changed request")
            .is_err());
        instrument.adapter_release_sha256 = "d".repeat(64);
        assert!(adapter.validate_request(&instrument, request).is_err());
        let request = vec![b'x'; MAX_REQUEST];
        let body = vec![b'y'; MAX_PRIVATE];
        let (large, instrument) = fixture_adapter(&request, &body);
        // Both bodies satisfy their individual bounds; their nested transport
        // encoding does not fit the input packet and must fail pre-consume.
        assert!(large.validate_request(&instrument, &request).is_err());
    }

    #[test]
    fn acknowledgement_and_result_are_exact_attempt_and_byte_bound() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let (adapter, _) = fixture_adapter(b"request", b"response");
        let attr = attribution(&test_binding(), &sha(b"request"), adapter.release_sha256());
        assert!(adapter.acknowledgement(&root, &attr).is_err());
        let transport = record(&Transport {
            schema_version: 1,
            status: 200,
            headers: BTreeMap::new(),
        })
        .unwrap();
        drop(write_new(&root.join("response.body"), b"response").unwrap());
        drop(write_new(&root.join("transport.json"), &transport).unwrap());
        let ack = Acknowledgement {
            schema_version: 1,
            execution_binding: attr.execution_binding.clone(),
            request_sha256: attr.request_sha256.clone(),
            release_sha256: attr.release_sha256.clone(),
            body: FileReference {
                sha256: sha(b"response"),
                size_bytes: 8,
            },
            transport: FileReference {
                sha256: sha(&transport),
                size_bytes: transport.len() as u64,
            },
        };
        let ack_bytes = record(&ack).unwrap();
        drop(write_new(&root.join("ack.json"), &ack_bytes).unwrap());
        adapter.acknowledgement(&root, &attr).unwrap();
        let mut other = attr.clone();
        other.execution_binding.attempt_id = "different_attempt".into();
        assert!(adapter.acknowledgement(&root, &other).is_err());
        let result = BridgeResult {
            schema_version: 1,
            execution_binding: attr.execution_binding.clone(),
            request_sha256: attr.request_sha256.clone(),
            release_sha256: attr.release_sha256.clone(),
            ack_sha256: sha(&ack_bytes),
            report: FileReference {
                sha256: sha(b"{}"),
                size_bytes: 2,
            },
            continuation: None,
        };
        drop(write_new(&root.join("result.json"), &record(&result).unwrap()).unwrap());
        adapter.result_marker(&root, &attr, &ack_bytes).unwrap();
        assert!(adapter
            .result_marker(&root, &attr, b"other acknowledgement")
            .is_err());
        assert!(adapter.result_marker(&root, &other, &ack_bytes).is_err());
    }

    fn rehash_release(release: &mut Release) {
        let mut value = serde_json::to_value(&*release).unwrap();
        value.as_object_mut().unwrap().remove("release_sha256");
        release.release_sha256 = sha(&lab_core::canonical_record_bytes(&value).unwrap());
    }
    fn live_adapter(route: &str, path: &Path) -> (ProviderAdapter, ProviderInstrument) {
        let (mut adapter, mut instrument) = fixture_adapter(b"request", b"response");
        let account = "generated-test-account".to_owned();
        adapter.release.schema_version = 2;
        adapter.release.transport_profile = LIVE_TRANSPORT_PROFILE.into();
        adapter.release.fixture_sha256 = None;
        adapter.release.account_references = BTreeMap::from([(route.into(), account.clone())]);
        rehash_release(&mut adapter.release);
        adapter.transport = TransportConfig::Live {
            credentials: BTreeMap::from([(
                route.into(),
                CredentialSource {
                    account_reference: account.clone(),
                    credential_file: path.to_string_lossy().into_owned(),
                },
            )]),
        };
        let (model, format) = lab_core::investigator::route_identity(route).unwrap();
        instrument.schema_version = 2;
        instrument.route = route.into();
        instrument.model = model.into();
        instrument.continuation_format = format.into();
        instrument.account_reference = Some(account);
        instrument.transport_profile = LIVE_TRANSPORT_PROFILE.into();
        instrument.adapter_release_sha256 = adapter.release.release_sha256.clone();
        (adapter, instrument)
    }
    fn live_request(route: &str) -> Value {
        let (model, _) = lab_core::investigator::route_identity(route).unwrap();
        let mut value = json!({"model":model,"max_tokens":1024,"stream":false,
            "messages":[{"role":"user","content":"generated evidence: λ🦀; full text"}]});
        if route == "openrouter_inferencenet" {
            value["provider"] = json!({"only":["InferenceNet"],"allow_fallbacks":false,
                "require_parameters":true,"data_collection":"deny"});
        }
        value
    }
    fn temporary_root() -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        (temporary, root)
    }
    #[test]
    fn live_load_and_prepare_never_open_missing_credential_source() {
        live_loader_case("anthropic_direct", false);
    }
    #[test]
    fn kimi_session_load_and_prepare_require_exact_cap_without_opening_credentials() {
        live_loader_case("openrouter_inferencenet", true);
    }
    fn live_loader_case(route: &str, kimi_session: bool) {
        let (_temporary, root) = temporary_root();
        let missing = root.join("intentionally-missing-token");
        let (mut adapter, mut instrument) = live_adapter(route, &missing);
        let mut names = SOURCE_FILES.to_vec();
        if kimi_session {
            adapter.release.schema_version = 3;
            adapter.release.adapter = "rust_kimi_session_bridge_v1".into();
            instrument.schema_version = 4;
            instrument.profile = lab_core::provider::CAPPED_KIMI_SESSION.into();
            names.extend(["kimi_capped_request_v1.py", "rust_kimi_session_bridge_v1.py"]);
        }
        let source = root.join("source");
        new_dir(&source).unwrap();
        new_dir(&source.join("research_lab")).unwrap();
        for name in names {
            let bytes = format!("# generated source fixture {name}\n").into_bytes();
            drop(write_new(&source.join("research_lab").join(name), &bytes).unwrap());
            adapter
                .release
                .source_sha256
                .insert(name.into(), sha(&bytes));
        }
        let interpreter = root.join("generated-interpreter-never-executed");
        drop(write_new(&interpreter, b"generated inert bytes").unwrap());
        adapter.release.executable = interpreter.to_string_lossy().into_owned();
        adapter.release.interpreter_sha256 = sha(b"generated inert bytes");
        rehash_release(&mut adapter.release);
        instrument.adapter_release_sha256 = adapter.release.release_sha256.clone();
        let work = root.join("work");
        new_dir(&work).unwrap();
        let config = json!({"schema_version":adapter.release.schema_version,"source_root":source,"work_root":work,
            "release":adapter.release,"credentials":{(route):{
            "account_reference":"generated-test-account","credential_file":missing}}});
        let path = root.join("config.json");
        drop(write_new(&path, &record(&config).unwrap()).unwrap());
        CREDENTIAL_READS.with(|count| count.set(0));
        let loaded = ProviderAdapter::load(&path).unwrap();
        let mut request = live_request(route);
        if kimi_session {
            assert!(loaded.validate_request(&instrument, &serde_json::to_vec(&request).unwrap()).is_err());
            request["provider"]["max_price"] = json!({"prompt":0.5,"completion":22});
        }
        loaded.validate_request(&instrument, &serde_json::to_vec(&request).unwrap()).unwrap();
        assert!(!missing.exists());
        assert_eq!(CREDENTIAL_READS.with(|count| count.get()), 0);
        assert!(fs::read_dir(&work).unwrap().next().is_none());
        let mut extra = config.clone();
        extra["fixture_file"] = Value::Null;
        assert!(config_document(&record(&extra).unwrap()).is_err());
        let mut wrong = config;
        wrong["credentials"][route]["account_reference"] = json!("other-account");
        assert!(config_document(&record(&wrong).unwrap()).is_err());
    }
    #[test]
    fn fixture_release_bytes_preserve_original_shape_and_live_release_is_distinct() {
        let (mut fixture, _) = fixture_adapter(b"request", b"response");
        rehash_release(&mut fixture.release);
        validate_release(&fixture.release).unwrap();
        let value = serde_json::to_value(&fixture.release).unwrap();
        assert!(value.get("fixture_sha256").is_some());
        assert!(value.get("account_references").is_none());
        let (live, _) = live_adapter("anthropic_direct", Path::new("/missing/generated-token"));
        validate_release(&live.release).unwrap();
        let value = serde_json::to_value(&live.release).unwrap();
        assert!(value.get("fixture_sha256").is_none());
        assert!(value.get("account_references").is_some());
        let mut wrong = live.release.clone();
        wrong.transport_profile = FIXED_TRANSPORT_PROFILE.into();
        rehash_release(&mut wrong);
        assert!(validate_release(&wrong).is_err());
    }
    #[test]
    fn live_request_validation_matches_fixed_routes_without_fetching_credentials() {
        for route in ["anthropic_direct", "openrouter_inferencenet"] {
            let (adapter, mut instrument) =
                live_adapter(route, Path::new("/missing/generated-token"));
            CREDENTIAL_READS.with(|count| count.set(0));
            let value = live_request(route);
            let bytes = serde_json::to_vec(&value).unwrap();
            adapter.validate_request(&instrument, &bytes).unwrap();
            let mut finite = value.clone();
            finite["messages"][0]["content"] = json!([{"type":"tool_use","input":{"rate":0.0005}}]);
            adapter
                .validate_request(&instrument, &serde_json::to_vec(&finite).unwrap())
                .unwrap();
            let mut wrong = value.clone();
            wrong["model"] = json!("substituted-model");
            assert!(adapter
                .validate_request(&instrument, &serde_json::to_vec(&wrong).unwrap())
                .is_err());
            let mut wrong = value.clone();
            wrong["stream"] = json!(0);
            assert!(adapter
                .validate_request(&instrument, &serde_json::to_vec(&wrong).unwrap())
                .is_err());
            let mut wrong = value.clone();
            wrong["max_tokens"] = json!(1024.0);
            assert!(adapter
                .validate_request(&instrument, &serde_json::to_vec(&wrong).unwrap())
                .is_err());
            let mut wrong = value.clone();
            wrong["arbitrary_endpoint"] = json!("not allowed");
            assert!(adapter
                .validate_request(&instrument, &serde_json::to_vec(&wrong).unwrap())
                .is_err());
            if route == "openrouter_inferencenet" {
                for (field, replacement) in [
                    ("allow_fallbacks", json!(true)),
                    ("allow_fallbacks", json!(0)),
                    ("require_parameters", json!(1)),
                ] {
                    let mut wrong = value.clone();
                    wrong["provider"][field] = replacement;
                    assert!(adapter
                        .validate_request(&instrument, &serde_json::to_vec(&wrong).unwrap())
                        .is_err());
                }
            }
            instrument.account_reference = Some("different-account".into());
            assert!(adapter.validate_request(&instrument, &bytes).is_err());
            assert_eq!(CREDENTIAL_READS.with(|count| count.get()), 0);
        }
        assert!(validate_live_request(
            "anthropic_direct",
            br#"{"model":"x","model":"claude-fable-5-1"}"#
        )
        .is_err());
        assert!(validate_live_request(
            "anthropic_direct",
            br#"{"model":"claude-fable-5-1","max_tokens":1,"messages":[1e999],"stream":false}"#
        )
        .is_err());
    }
    #[test]
    fn raw_token_is_bounded_private_and_never_read_after_expiry() {
        let (_temporary, root) = temporary_root();
        for (index, suffix) in [b"".as_slice(), b"\n", b"\r\n"].into_iter().enumerate() {
            let path = root.join(format!("token-{index}"));
            let mut bytes = b"generated-SYNTHETIC-test-token".to_vec();
            bytes.extend(suffix);
            drop(write_new(&path, &bytes).unwrap());
            let token = credential_token(&path, Instant::now() + Duration::from_secs(10)).unwrap();
            assert_eq!(token.0, b"generated-SYNTHETIC-test-token");
        }
        for (index, bytes) in [
            b"".to_vec(),
            b"bad token".to_vec(),
            b"bad\r".to_vec(),
            b"bad\n\n".to_vec(),
            vec![255],
            vec![b'x'; MAX_CREDENTIAL + 1],
        ]
        .into_iter()
        .enumerate()
        {
            let path = root.join(format!("invalid-{index}"));
            drop(write_new(&path, &bytes).unwrap());
            assert!(credential_token(&path, Instant::now() + Duration::from_secs(10)).is_err());
        }
        let path = root.join("permissions");
        drop(write_new(&path, b"generated-test-token").unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(credential_token(&path, Instant::now() + Duration::from_secs(10)).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let hardlink = root.join("hardlink");
        fs::hard_link(&path, &hardlink).unwrap();
        assert!(credential_token(&hardlink, Instant::now() + Duration::from_secs(10)).is_err());
        fs::remove_file(&hardlink).unwrap();
        let symlink = root.join("symlink");
        std::os::unix::fs::symlink(&path, &symlink).unwrap();
        assert!(credential_token(&symlink, Instant::now() + Duration::from_secs(10)).is_err());
        CREDENTIAL_READS.with(|count| count.set(0));
        assert!(credential_token(
            &root.join("does-not-exist"),
            Instant::now() - Duration::from_secs(1)
        )
        .is_err());
        assert_eq!(CREDENTIAL_READS.with(|count| count.get()), 0);
    }
    #[test]
    fn live_acknowledgement_requires_complete_exact_bytes_and_allowlisted_headers() {
        let (_temporary, root) = temporary_root();
        let (adapter, _) = live_adapter("anthropic_direct", &root.join("missing-token"));
        let attr = attribution(&test_binding(), &sha(b"request"), adapter.release_sha256());
        let transport = record(&Transport {
            schema_version: 1,
            status: 429,
            headers: BTreeMap::from([
                ("request-id".into(), "generated-request".into()),
                ("retry-after".into(), "1".into()),
            ]),
        })
        .unwrap();
        drop(write_new(&root.join("response.body"), b"generated-full-http-body").unwrap());
        drop(write_new(&root.join("transport.json"), &transport).unwrap());
        CREDENTIAL_READS.with(|count| count.set(0));
        assert!(adapter.acknowledgement(&root, &attr).is_err());
        assert!(!root.join("ack.json").exists());
        let ack = Acknowledgement {
            schema_version: 1,
            execution_binding: attr.execution_binding.clone(),
            request_sha256: attr.request_sha256.clone(),
            release_sha256: attr.release_sha256.clone(),
            body: FileReference {
                sha256: sha(b"generated-full-http-body"),
                size_bytes: b"generated-full-http-body".len() as u64,
            },
            transport: FileReference {
                sha256: sha(&transport),
                size_bytes: transport.len() as u64,
            },
        };
        drop(write_new(&root.join("ack.json"), &record(&ack).unwrap()).unwrap());
        let (_, observed) = adapter.acknowledgement(&root, &attr).unwrap();
        assert_eq!(observed.status, 429);
        assert_eq!(observed.body, b"generated-full-http-body");
        fs::write(root.join("response.body"), b"corrupted").unwrap();
        assert!(adapter.acknowledgement(&root, &attr).is_err());
        assert_eq!(CREDENTIAL_READS.with(|count| count.get()), 0);
        for (key, value) in [
            ("authorization", "forbidden"),
            ("set-cookie", "forbidden"),
            ("Request-Id", "mixed-case"),
            ("date", "bad\nvalue"),
        ] {
            assert!(validate_live_headers(&BTreeMap::from([(key.into(), value.into())])).is_err());
        }
        assert!(
            validate_live_headers(&BTreeMap::from([("date".into(), "x".repeat(4097))])).is_err()
        );
    }

    // Helper runs only as a separate test binary process. Descriptor changes
    // never affect parallel tests or the daemon; tokens are generated fixtures.
    #[test]
    fn isolated_descriptor_probe() {
        use std::os::fd::FromRawFd;
        let Ok(mode) = std::env::var("LAB_PROVIDER_DESCRIPTOR_PROBE") else {
            return;
        };
        if mode == "reader197" || mode == "writer197" {
            let null = File::open("/dev/null").unwrap();
            let last = if mode == "reader197" { 196 } else { 195 };
            for fd in 3..=last {
                assert_eq!(unsafe { libc::dup2(null.as_raw_fd(), fd) }, fd);
            }
            // Retain one low owned descriptor; only free the next exact slots.
            for fd in (last + 1)..=198 {
                unsafe {
                    libc::close(fd);
                }
            }
            let token = CredentialToken(b"generated-pipe-fixture".to_vec());
            unsafe { install_child_descriptors(None, Some(&token)) }.unwrap();
        } else if mode == "normalize197" || mode == "normalize198" {
            let null = File::open("/dev/null").unwrap();
            let source = if mode == "normalize197" { 197 } else { 198 };
            assert_eq!(unsafe { libc::dup2(null.as_raw_fd(), source) }, source);
            unsafe { install_child_descriptors(Some(source), None) }.unwrap();
            assert_eq!(unsafe { libc::fcntl(197, libc::F_GETFD) }, -1);
            assert_eq!(
                unsafe { libc::fcntl(198, libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
            std::process::exit(0);
        } else {
            assert_eq!(mode, "fresh");
        }
        let mut reader = unsafe { File::from_raw_fd(197) };
        let mut token = Vec::new();
        reader.read_to_end(&mut token).unwrap();
        assert_eq!(token, b"generated-pipe-fixture");
        assert_eq!(
            unsafe { libc::fcntl(197, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        assert_eq!(unsafe { libc::fcntl(198, libc::F_GETFD) }, -1);
        std::process::exit(0);
    }
    #[test]
    fn child_only_pipe_and_normalization_descriptor_collisions_are_isolated() {
        for mode in [
            "fresh",
            "reader197",
            "writer197",
            "normalize197",
            "normalize198",
        ] {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "provider_adapter::tests::isolated_descriptor_probe",
                    "--nocapture",
                ])
                .env_clear()
                .env("LAB_PROVIDER_DESCRIPTOR_PROBE", mode)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            if mode == "fresh" {
                let token = CredentialToken(b"generated-pipe-fixture".to_vec());
                unsafe {
                    command.pre_exec(move || install_child_descriptors(None, Some(&token)));
                }
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "isolated descriptor fixture failed: {mode}"
            );
            assert!(output.stderr.is_empty());
        }
    }
}
