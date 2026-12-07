//! Fixed installed Sandbox SDK source and one-use phase capabilities.
//! There is no public receipt/JSON-to-authenticated-observation constructor.
#[path = "sandbox_qwen_mounted_original.rs"]
pub(crate) mod qwen_mounted_original;
#[path = "sandbox_systemd.rs"]
pub mod systemd_v2;
#[path = "sandbox_calibration_observer_peer.rs"]
pub(crate) mod calibration_observer_peer;
#[path = "sandbox_calibration_staging.rs"]
pub(crate) mod calibration_staging;
#[path = "sandbox_calibration_phases.rs"]
pub(crate) mod calibration_phases;
#[path = "sandbox_calibration_collection.rs"]
pub(crate) mod calibration_collection;
#[path = "sandbox_calibration_timeout.rs"]
pub(crate) mod calibration_timeout;
#[path = "sandbox_calibration_readback.rs"]
pub(crate) mod calibration_readback;
#[path = "sandbox_stdout.rs"]
pub(crate) mod stdout;
#[path = "sandbox_calibration_result.rs"]
pub(crate) mod calibration_result;
#[path = "sandbox_native_create.rs"]
pub(crate) mod native_create;
#[cfg(target_os="linux")]
#[path="sandbox_olmo_listener.rs"]
pub mod olmo_listener;
#[path = "sandbox_olmo_scope.rs"]
pub(crate) mod olmo_scope;
#[path = "sandbox_olmo_publication.rs"]
pub(crate) mod olmo_publication;
#[path = "sandbox_olmo_bootstrap.rs"]
pub(crate) mod olmo_bootstrap;
#[path = "sandbox_olmo_numerical.rs"]
pub mod olmo_numerical;
#[path = "sandbox_olmo_readback.rs"]
pub(crate) mod olmo_readback;
#[path = "sandbox_olmo_probe.rs"]
pub mod olmo_probe;
#[path = "staged_transport.rs"]
pub(crate) mod staged_transport;
#[path = "sandbox_native_create_observation.rs"]
pub(crate) mod native_create_observation;
pub use native_create_observation::{NativeTaskPreview, VerifiedCreateBytes};
#[cfg(target_os = "linux")]
#[path = "sandbox_native_socket.rs"]
pub mod native_socket;
use crate::{read_receipt, request_hash, storage, Receipt, SqlReader, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::ArtifactStore;
use lab_core::{
    execution as ex, remote, sandbox as core, worker_gate as gate, Envelope, LabError, StateReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAX_FRAME: usize = 3 * 1024 * 1024;
// Numerical SandboxCreate embeds a 6 KiB fixed guest twice through Base64 framing.
const MAX_OLMO_CREATE_CUSTODY:usize=64*1024;
const MAX_JSON: usize = 1024 * 1024;
const PROTO: &str = "1b01ed5381f4d7bb510afb2299bce63f641af781a02ed220bc968a4b8a372e5a";
fn monotonic_ns() -> Result<u64, LabError> {
    #[cfg(target_os = "linux")]
    {
        crate::modal_sidecar::monotonic_ns()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(invalid("Sandbox monotonic source requires Linux"))
    }
}
fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn conflict(s: &str) -> LabError {
    LabError::Conflict(s.into())
}
fn encoded<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn object(store: &ArtifactStore, b: &[u8]) -> Result<remote::ObjectRef, LabError> {
    let o = store.put(b).map_err(storage)?;
    Ok(remote::ObjectRef {
        sha256: o.sha256,
        size_bytes: o.bytes,
    })
}
fn exact(store: &ArtifactStore, r: &remote::ObjectRef) -> Result<Vec<u8>, LabError> {
    let b = store.read(&r.sha256).map_err(storage)?;
    if b.len() as u64 != r.size_bytes || sagrada_lab::sha256(&b) != r.sha256 {
        return Err(invalid("Sandbox private original differs"));
    }
    Ok(b)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FilePin {
    pub path: PathBuf,
    pub sha256: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub schema_version: u32,
    pub profile: String,
    pub sidecar_config: FilePin,
    pub definition: FilePin,
    pub enrollment: FilePin,
    pub allocation_record: FilePin,
    pub sidecar_executable: FilePin,
    pub sidecar_pid: i32,
    pub sidecar_uid: u32,
    pub sidecar_gid: u32,
    pub sidecar_start_ticks: u64,
    pub boot_id: String,
    pub command_sha256: String,
    pub release_files: Vec<FilePin>,
    pub ingress_files: Vec<FilePin>,
    pub ingress_listener: String,
    pub ingress_certificate_sha256: String,
    pub ingress_key_sha256: String,
    pub ingress_tls_config_sha256: String,
    pub operational_verifier: Option<FilePin>,
    pub source_directory: PathBuf,
    pub dependencies_directory: PathBuf,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SidecarConfig {
    schema_version: u32,
    profile: String,
    socket_path: PathBuf,
    daemon_pid: i32,
    daemon_uid: u32,
    daemon_gid: u32,
    rpc: Value,
}
fn file(pin: &FilePin, max: usize, immutable: bool) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&pin.sha256)?;
    if !pin.path.is_absolute() {
        return Err(invalid("Sandbox installed path is not absolute"));
    }
    let mut parent = PathBuf::from("/");
    for c in pin.path.components().skip(1) {
        match c {
            std::path::Component::Normal(x) => parent.push(x),
            _ => return Err(invalid("Sandbox installed path component")),
        };
        let m = fs::symlink_metadata(&parent).map_err(storage)?;
        if m.file_type().is_symlink() {
            return Err(invalid("Sandbox installed symlink refused"));
        }
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&pin.path)
        .map_err(storage)?;
    let a = f.metadata().map_err(storage)?;
    if !a.is_file()
        || a.nlink() != 1
        || a.uid() != 0
        || a.mode() & 0o022 != 0
        || a.len() > max as u64
        || (immutable && a.mode() & 0o222 != 0)
    {
        return Err(invalid("Sandbox installed file ownership/mode/bounds"));
    }
    let mut b = Vec::new();
    f.by_ref()
        .take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(storage)?;
    let z = f.metadata().map_err(storage)?;
    if b.len() as u64 != a.len()
        || (
            a.dev(),
            a.ino(),
            a.len(),
            a.mtime(),
            a.mtime_nsec(),
            a.ctime(),
            a.ctime_nsec(),
        ) != (
            z.dev(),
            z.ino(),
            z.len(),
            z.mtime(),
            z.mtime_nsec(),
            z.ctime(),
            z.ctime_nsec(),
        )
        || sagrada_lab::sha256(&b) != pin.sha256
    {
        return Err(invalid("Sandbox installed file changed"));
    }
    Ok(b)
}
fn parse<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, LabError> {
    serde_json::from_value(lab_core::decode_record_json(b)?)
        .map_err(|_| invalid("Sandbox installed document shape"))
}
fn rpc_text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    v[k].as_str()
        .ok_or_else(|| invalid("Sandbox RPC config field"))
}
struct ProcSandboxRuntime {
    config_path: FilePin,
    config: RuntimeConfig,
    sidecar: SidecarConfig,
    document: core::EnrollmentDocument,
    definition: Vec<u8>,
    identity_original: Vec<u8>,
    source_original: Vec<u8>,
    immutable_files: Vec<FileIdentity>,
    identity_deadline: Instant,
}
struct FileIdentity {
    path: PathBuf,
    device: u64,
    inode: u64,
    size: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}
impl FileIdentity {
    fn capture(pin: &FilePin) -> Result<Self, LabError> {
        let m = fs::symlink_metadata(&pin.path).map_err(storage)?;
        Ok(Self {
            path: pin.path.clone(),
            device: m.dev(),
            inode: m.ino(),
            size: m.len(),
            mtime: m.mtime(),
            mtime_ns: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_ns: m.ctime_nsec(),
        })
    }
    fn check(&self) -> Result<(), LabError> {
        let m = fs::symlink_metadata(&self.path).map_err(storage)?;
        if !m.is_file()
            || m.file_type().is_symlink()
            || m.uid() != 0
            || m.nlink() != 1
            || m.mode() & 0o222 != 0
            || (
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            ) != (
                self.device,
                self.inode,
                self.size,
                self.mtime,
                self.mtime_ns,
                self.ctime,
                self.ctime_ns,
            )
        {
            return Err(invalid("Sandbox immutable release identity changed"));
        }
        Ok(())
    }
}
impl ProcSandboxRuntime {
    /// Explicit read-only preflight. This actually contacts the enrolled fixed
    /// Unix peer and obtains its fresh same-client TokenInfoGet original.
    pub fn inspect(path: &Path) -> Result<Self, LabError> {
        if !cfg!(target_os = "linux") {
            return Err(invalid(
                "Sandbox runtime requires Linux source/peer qualification",
            ));
        }
        let m = fs::symlink_metadata(path).map_err(storage)?;
        if !m.is_file()
            || m.uid() != 0
            || m.nlink() != 1
            || m.mode() & 0o077 != 0
            || m.len() > MAX_JSON as u64
        {
            return Err(invalid("Sandbox runtime config custody"));
        }
        let bytes = fs::read(path).map_err(storage)?;
        let config_path = FilePin {
            path: path.to_owned(),
            sha256: sagrada_lab::sha256(&bytes),
        };
        let config: RuntimeConfig = parse(&file(&config_path, MAX_JSON, false)?)?;
        if config.schema_version != 1
            || config.profile != "fixed_modal_sandbox_runtime_v1"
            || config.release_files.is_empty()
            || config.release_files.len() > 64
            || config.ingress_files.is_empty()
            || config.ingress_files.len() > 32
            || config.sidecar_pid <= 0
            || config.sidecar_start_ticks == 0
        {
            return Err(invalid("Sandbox runtime profile/bounds"));
        }
        let sidecar_bytes = file(&config.sidecar_config, MAX_JSON, false)?;
        let sidecar: SidecarConfig = parse(&sidecar_bytes)?;
        if encoded(&sidecar)? != sidecar_bytes
            || sidecar.schema_version != 1
            || sidecar.profile != "rust_modal_sandbox_sidecar_config_v1"
            || sidecar.daemon_pid != std::process::id() as i32
            || sidecar.daemon_uid != unsafe { libc::geteuid() }
            || sidecar.daemon_gid != config.sidecar_gid
            || sidecar.daemon_uid == config.sidecar_uid
            || config.sidecar_uid == 0
            || !sidecar.socket_path.is_absolute()
            || sidecar.socket_path.as_os_str().len() >= 100
        {
            return Err(invalid("Sandbox fixed process/socket config differs"));
        }
        let document: core::EnrollmentDocument =
            parse(&file(&config.enrollment, MAX_JSON, false)?)?;
        core::validate_document(&document)?;
        let definition = file(&config.definition, MAX_JSON, true)?;
        let s = document
            .target
            .sandbox
            .as_ref()
            .ok_or_else(|| invalid("Sandbox target absent"))?;
        if s.definition_sha256 != sagrada_lab::sha256(&definition)
            || rpc_text(&sidecar.rpc, "app_id")? != s.app_id
            || rpc_text(&sidecar.rpc, "image_id")? != s.image_id
            || rpc_text(&sidecar.rpc, "definition_sha256")? != s.definition_sha256
            || rpc_text(&sidecar.rpc, "resource_profile_sha256")? != s.resource_profile_sha256
            || rpc_text(&sidecar.rpc, "network_policy_sha256")? != s.network_policy_sha256
            || sidecar.rpc["lifetime_seconds"].as_u64() != Some(s.lifetime_seconds as u64)
            || rpc_text(&sidecar.rpc, "adapter_release_sha256")?
                != document.numerical_release_sha256
            || rpc_text(&sidecar.rpc, "worker_release_sha256")?
                != document.target.worker_release_sha256
            || rpc_text(&sidecar.rpc, "image_manifest_sha256")?
                != document.target.image_manifest_sha256
            || sidecar.rpc["expected_workspace_id"].as_str()
                != Some(document.account_workspace_id.as_str())
            || rpc_text(&sidecar.rpc, "expected_client_reference_sha256")?
                != document.client_reference_sha256
            || sagrada_lab::sha256(&lab_core::canonical_record_bytes(&sidecar.rpc)?)
                != document.target.sender_config_sha256
            || document.installed_config_sha256 != document.target.sender_config_sha256
            || config.allocation_record.sha256 != document.allocation_record_sha256
        {
            return Err(invalid(
                "Sandbox fixed target/account/resource/release binding differs",
            ));
        }
        file(&config.allocation_record, MAX_JSON, false)?;
        let mut immutable_files = Vec::new();
        for p in config
            .release_files
            .iter()
            .chain(config.ingress_files.iter())
            .chain(std::iter::once(&config.sidecar_executable))
        {
            file(p, 128 * 1024 * 1024, true)?;
            immutable_files.push(FileIdentity::capture(p)?);
        }
        let required_sources = [
            "rust_modal_sandbox_rpc_v1.py",
            "rust_modal_sandbox_sidecar_v1.py",
            "rust_modal_sidecar_v1.py",
            "modal_rpc.py",
        ];
        for name in required_sources {
            if !config
                .release_files
                .iter()
                .any(|p| p.path == config.source_directory.join(name))
            {
                return Err(invalid("Sandbox fixed source closure omitted"));
            }
        }
        for name in [
            "modal/client.py",
            "modal/_grpc_client.py",
            "modal/_utils/grpc_utils.py",
            "modal_proto/api_pb2.py",
            "grpclib/client.py",
            "certifi/__init__.py",
            "certifi/core.py",
            "certifi/cacert.pem",
        ] {
            if !config
                .release_files
                .iter()
                .any(|p| p.path == config.dependencies_directory.join(name))
            {
                return Err(invalid(
                    "Sandbox selected SDK/TLS dependency closure omitted",
                ));
            }
        }
        let mut runtime = Self {
            config_path,
            config,
            sidecar,
            document,
            definition,
            identity_original: Vec::new(),
            source_original: Vec::new(),
            immutable_files,
            identity_deadline: Instant::now(),
        };
        runtime.check_installed(true)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        runtime.identity_deadline = deadline;
        let exchange = runtime.exchange(
            "identity",
            &runtime.document.generation,
            "",
            "",
            "",
            0,
            b"",
            deadline,
        )?;
        let reply = runtime.checked_reply(&exchange)?;
        if reply.state != "identity_observed" || !exchange.on_time {
            return Err(conflict(
                "Sandbox authenticated identity preflight unavailable",
            ));
        }
        runtime.identity_original = exchange.record_bytes()?;
        runtime.source_original = encoded(
            &json!({"schema_version":1,"profile":"fixed_modal_sandbox_source_v1",
            "runtime_config":runtime.config_path,"sidecar_config":runtime.config.sidecar_config,"enrollment":runtime.config.enrollment,
            "definition":runtime.config.definition,"allocation_record":runtime.config.allocation_record,
            "boot_id":runtime.config.boot_id,"sidecar_pid":runtime.config.sidecar_pid,"sidecar_start_ticks":runtime.config.sidecar_start_ticks,
            "release_files":runtime.config.release_files,"ingress_files":runtime.config.ingress_files}),
        )?;
        Ok(runtime)
    }
    pub fn load(path: &Path, store: &Store) -> Result<Self, LabError> {
        let x = Self::inspect(path)?;
        x.require_enrolled(store)?;
        Ok(x)
    }
    /// Reuse an already inspected sealed runtime after its enrollment commits
    /// in this process. This performs no identity RPC, reconstruction or second
    /// Store admission, and does not attach the separate actual TLS proof.
    pub(crate) fn require_enrolled(&self, store: &Store) -> Result<(), LabError> {
        self.check_installed(true)?;
        let (_, e) = core::enrollment(&SqlReader(&store.connection), &self.document.target)?;
        if e.document != self.document
            || e.producer_profile != core::SOURCE_PROFILE
            || store.info()?.generation != self.document.generation
        {
            return Err(invalid(
                "Sandbox installed enrollment differs from authority",
            ));
        }
        Ok(())
    }
    pub fn target(&self) -> &remote::Target {
        &self.document.target
    }
    pub fn numerical_release(&self) -> &str {
        &self.document.numerical_release_sha256
    }
    pub fn adapter_binding(&self) -> Result<crate::remote::RemoteAdapterBinding, LabError> {
        self.check_installed(true)?;
        Ok(crate::remote::RemoteAdapterBinding::qualified_sandbox(
            self.target(),
            core::SOURCE_PROFILE,
        ))
    }
    pub fn ingress_binding(&self) -> &str {
        &self.document.ingress_binding_sha256
    }
    pub(crate) fn qualify_listener(
        &self,
        fd: std::os::fd::BorrowedFd<'_>,
        certificate_der: &[u8],
        key_sha256: &str,
        tls_config_sha256: &str,
    ) -> Result<SandboxIngressProof, LabError> {
        self.check_installed(false)?;
        if sagrada_lab::sha256(certificate_der) != self.config.ingress_certificate_sha256
            || key_sha256 != self.config.ingress_key_sha256
            || tls_config_sha256 != self.config.ingress_tls_config_sha256
        {return Err(invalid("Sandbox actual loaded TLS identity differs"));}
        let expected:std::net::SocketAddr=self.config.ingress_listener.parse().map_err(|_|invalid("Sandbox enrolled listener address"))?;
        qualify_listener_socket(fd,expected,self.ingress_binding())
    }
    pub fn fresh_deadline(&self) -> Result<Instant, LabError> {
        self.check_installed(false)?;
        Ok(Instant::now() + Duration::from_secs(30))
    }
    pub fn check_ingress(&self, store: &Store) -> Result<(), LabError> {
        self.check_installed(false)?;
        let (_, d) = core::enrollment(&SqlReader(&store.connection), self.target())?;
        if d.document != self.document || store.info()?.generation != self.document.generation {
            return Err(invalid("Sandbox ingress enrollment changed"));
        }
        Ok(())
    }
    fn check_installed(&self, sender: bool) -> Result<(), LabError> {
        file(&self.config_path, MAX_JSON, false)?;
        file(&self.config.enrollment, MAX_JSON, false)?;
        let mut sources = BTreeMap::new();
        for identity in &self.immutable_files {
            identity.check()?;
        }
        for p in &self.config.release_files {
            if let Some(name) = p.path.file_name().and_then(|s| s.to_str()) {
                if self.sidecar.rpc["source_sha256"].get(name).is_some() {
                    if p.path != self.config.source_directory.join(name)
                        || sources.insert(name.to_owned(), p.sha256.clone()).is_some()
                    {
                        return Err(invalid("Sandbox source namespace is ambiguous"));
                    }
                }
            }
        }
        let source_value = serde_json::to_value(sources).map_err(storage)?;
        if source_value != self.sidecar.rpc["source_sha256"] {
            return Err(invalid("Sandbox actual source closure differs"));
        }
        if sagrada_lab::sha256(&encoded(
            &json!({"files":self.config.ingress_files,"listener":self.config.ingress_listener,
            "certificate_sha256":self.config.ingress_certificate_sha256,"key_sha256":self.config.ingress_key_sha256,
            "tls_config_sha256":self.config.ingress_tls_config_sha256}),
        )?) != self.document.ingress_binding_sha256
        {
            return Err(invalid("Sandbox installed ingress binding differs"));
        }
        if sender {
            self.check_sender()?;
        }
        Ok(())
    }
    fn check_sender(&self) -> Result<(), LabError> {
        file(&self.config.sidecar_config, MAX_JSON, false)?;
        self.immutable_files
            .iter()
            .find(|p| p.path == self.config.sidecar_executable.path)
            .ok_or_else(|| invalid("Sandbox executable qualification absent"))?
            .check()?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(storage)?;
        if boot.trim() != self.config.boot_id {
            return Err(invalid("Sandbox sender boot changed"));
        }
        let base = PathBuf::from(format!("/proc/{}", self.config.sidecar_pid));
        let exe = fs::metadata(base.join("exe")).map_err(storage)?;
        let wanted = fs::metadata(&self.config.sidecar_executable.path).map_err(storage)?;
        let stat = fs::read_to_string(base.join("stat")).map_err(storage)?;
        let tail = stat
            .rsplit_once(") ")
            .ok_or_else(|| invalid("Sandbox process stat"))?
            .1;
        let ticks = tail
            .split_whitespace()
            .nth(19)
            .and_then(|x| x.parse::<u64>().ok());
        let command = fs::read(base.join("cmdline")).map_err(storage)?;
        let status = fs::read_to_string(base.join("status")).map_err(storage)?;
        let uid = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|v| v.parse::<u32>().ok());
        let gid = status
            .lines()
            .find_map(|l| l.strip_prefix("Gid:"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|v| v.parse::<u32>().ok());
        if ticks != Some(self.config.sidecar_start_ticks)
            || (exe.dev(), exe.ino()) != (wanted.dev(), wanted.ino())
            || uid != Some(self.config.sidecar_uid)
            || gid != Some(self.config.sidecar_gid)
            || sagrada_lab::sha256(&command) != self.config.command_sha256
        {
            return Err(invalid("Sandbox actual sender process identity changed"));
        }
        Ok(())
    }
    pub fn prepare_create(&self) -> Result<Vec<u8>, LabError> {
        let s = self
            .target()
            .sandbox
            .as_ref()
            .ok_or_else(|| invalid("Sandbox target missing"))?;
        let mut out = Vec::new();
        proto_bytes(&mut out, 1, s.app_id.as_bytes());
        proto_bytes(&mut out, 2, &self.definition);
        Ok(out)
    }
    pub fn qualify_start(
        &self,
        verified: crate::execution::VerifiedExecutionCommand,
    ) -> Result<crate::execution::VerifiedExecutionCommand, LabError> {
        self.check_installed(true)?;
        if verified.requires_operational_proof() {
            let pin = self
                .config
                .operational_verifier
                .as_ref()
                .ok_or_else(|| invalid("Sandbox current source verifier is required"))?;
            file(pin, MAX_JSON, false)?;
            verified.qualify_operational_start(
                &crate::activation::FixedOperationalVerifier::load(&pin.path)?,
                &self.target().sender_config_sha256,
            )
        } else {
            Ok(verified)
        }
    }
    fn bootstrap_source(
        &self,
        command: &Envelope,
        generation: &str,
        operational: Option<&(
            lab_core::activation::AdmittedEffect,
            lab_core::activation::ActivationData,
        )>,
    ) -> Result<Option<crate::activation::FreshStartProof>, LabError> {
        let Some((bound, active)) = operational else {
            return Ok(None);
        };
        let pin = self
            .config
            .operational_verifier
            .as_ref()
            .ok_or_else(|| invalid("Sandbox current source verifier required"))?;
        file(pin, MAX_JSON, false)?;
        let verifier = crate::activation::FixedOperationalVerifier::load(&pin.path)?;
        Ok(Some(verifier.start_proof(
            command,
            generation,
            bound,
            active,
            &self.target().sender_config_sha256,
        )?))
    }
    /// Copy an inert indexed read request. No SDK, socket or source refresh
    /// occurs while the caller borrows Store. Invoke the returned probe only
    /// after releasing the coordinator's Store guard.
    pub fn prepare_task_read(
        &self,
        store: &Store,
        attempt: &str,
    ) -> Result<SandboxReadProbe, LabError> {
        let probe = store.prepare_sandbox_task_read(attempt)?;
        if probe.target != *self.target() {
            return Err(invalid("Sandbox read target differs"));
        }
        Ok(probe)
    }
    pub fn prepare_status_read(
        &self,
        store: &Store,
        attempt: &str,
    ) -> Result<SandboxReadProbe, LabError> {
        let probe = store.prepare_sandbox_status_read(attempt)?;
        if probe.target != *self.target() {
            return Err(invalid("Sandbox read target differs"));
        }
        Ok(probe)
    }
    pub(crate) fn create(
        &self,
        invocation: &crate::remote::RemoteInvocation,
        deadline: Instant,
    ) -> Result<SandboxObservation, LabError> {
        if invocation.instrument.target != *self.target()
            || self.prepare_create()? != invocation.prepared_request_bytes
        {
            return Err(invalid(
                "Sandbox prepared create differs from fixed definition",
            ));
        }
        let t = &invocation.ticket;
        self.exchange(
            "create",
            &t.authority_generation,
            &t.attempt_id,
            &t.worker_id,
            &t.consumption_command_id,
            t.consumption_sequence,
            &invocation.prepared_request_bytes,
            deadline,
        )
    }
    fn checked_reply(&self, o: &SandboxObservation) -> Result<Reply, LabError> {
        let ObservationSource::ProcV1(source)=&o.source_binding else{return Err(invalid("Sandbox proc source profile differs"));};
        if source.sidecar_config_sha256 != self.config.sidecar_config.sha256
            || source.source_sha256 != self.sidecar.rpc["source_sha256"]
            || source.process.pid != self.config.sidecar_pid
            || source.process.uid != self.config.sidecar_uid
            || source.process.gid != self.config.sidecar_gid
        {
            return Err(invalid("Sandbox measured source binding differs"));
        }
        checked_reply_for(&self.document, o)
    }
    fn exchange(
        &self,
        phase: &str,
        generation: &str,
        attempt: &str,
        worker: &str,
        command: &str,
        sequence: u64,
        prepared: &[u8],
        deadline: Instant,
    ) -> Result<SandboxObservation, LabError> {
        self.check_installed(true)?;
        let clock = monotonic_ns()?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| conflict("Sandbox phase permit expired"))?;
        let absolute = clock
            .checked_add(remaining.as_nanos().min(30_000_000_000) as u64)
            .ok_or_else(|| invalid("Sandbox deadline overflow"))?;
        let mut random = [0u8; 32];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(storage)?;
        let request = WireRequest {
            schema_version: 1,
            profile: "rust_modal_sandbox_ipc_v1".into(),
            phase: phase.into(),
            exchange_nonce: random.iter().map(|b| format!("{b:02x}")).collect(),
            authority_generation: generation.into(),
            attempt_id: attempt.into(),
            worker_id: worker.into(),
            consumption_command_id: command.into(),
            consumption_sequence: sequence,
            deadline_monotonic_ns: absolute,
            prepared_proto_base64: STANDARD.encode(prepared),
            prepared_proto_sha256: sagrada_lab::sha256(prepared),
        };
        let body = encoded(&request)?;
        let mut outbound = (body.len() as u32).to_be_bytes().to_vec();
        outbound.extend(&body);
        let source_binding = SourceBinding {
            recipe_sha256: self.target().deployment_sha256.clone(),
            config_sha256: self.target().sender_config_sha256.clone(),
            sidecar_config_sha256: self.config.sidecar_config.sha256.clone(),
            source_sha256: self.sidecar.rpc["source_sha256"].clone(),
            workspace_name: rpc_text(&self.sidecar.rpc, "expected_workspace_name")?.into(),
            process: Process {
                pid: self.config.sidecar_pid,
                uid: self.config.sidecar_uid,
                gid: self.config.sidecar_gid,
            },
            boot_id: self.config.boot_id.clone(),
            start_ticks: self.config.sidecar_start_ticks,
        };
        let mut o = SandboxObservation {
            request,
            source_binding:ObservationSource::ProcV1(source_binding),
            frame: Vec::new(),
            sent_bytes: 0,
            io_outcome: "not_connected".into(),
            on_time: false,
            observed_monotonic_ns: Some(clock),
            source_fault: None,
        };
        #[cfg(target_os = "linux")]
        {
            if let Ok(socket) =
                crate::modal_sidecar::Socket::connect(&self.sidecar.socket_path, absolute)
            {
                let peer = socket
                    .peer()
                    .map_err(|_| invalid("Sandbox socket peer unavailable"))?;
                if peer.pid != self.config.sidecar_pid
                    || peer.uid != self.config.sidecar_uid
                    || peer.gid != self.config.sidecar_gid
                {
                    return Err(invalid("Sandbox fixed socket peer differs"));
                }
                self.check_sender()?;
                o.sent_bytes = socket.write(&outbound, absolute);
                o.io_outcome = "request_partial".into();
                if o.sent_bytes == outbound.len() {
                    let receive = absolute
                        .checked_add(2_000_000_000)
                        .ok_or_else(|| invalid("Sandbox receive bound"))?;
                    o.io_outcome = "response_partial".into();
                    if socket.read_to(&mut o.frame, 4, receive) {
                        let size = u32::from_be_bytes(
                            o.frame[..4]
                                .try_into()
                                .map_err(|_| invalid("Sandbox header"))?,
                        ) as usize;
                        if size > 0
                            && size <= MAX_FRAME
                            && socket.read_to(&mut o.frame, size + 4, receive)
                        {
                            o.io_outcome = match socket.read_end(&mut o.frame, receive) {
                                crate::modal_sidecar::IoOutcome::ResponseComplete => "complete",
                                crate::modal_sidecar::IoOutcome::ResponseTrailing => "trailing",
                                _ => "unterminated",
                            }
                            .into();
                        } else if size > MAX_FRAME {
                            o.io_outcome = "oversized".into();
                        }
                    }
                }
            }
        }
        o.observed_monotonic_ns = Some(monotonic_ns()?);
        o.on_time = o.io_outcome == "complete" && o.observed_monotonic_ns.is_some_and(|time|time < absolute);
        Ok(o)
    }
}
// The origin choice is private and cannot be supplied as an HTTP/JSON flag.
// Common retained data is copied from the corresponding acquired origin only;
// a systemd origin never manufactures a proc-based config or start tick.
enum RuntimeOrigin {
    ProcV1(ProcSandboxRuntime),
    SystemdV2(Box<systemd_v2::SystemdRuntime>),
}
pub struct FixedSandboxRuntime {
    origin: RuntimeOrigin,
    document: core::EnrollmentDocument,
    identity_original: Vec<u8>,
    source_original: Vec<u8>,
    identity_deadline: Instant,
}
impl FixedSandboxRuntime {
    pub fn inspect(path: &Path) -> Result<Self, LabError> {
        let legacy = ProcSandboxRuntime::inspect(path)?;
        Ok(Self {document:legacy.document.clone(),identity_original:legacy.identity_original.clone(),
            source_original:legacy.source_original.clone(),identity_deadline:legacy.identity_deadline,
            origin:RuntimeOrigin::ProcV1(legacy)})
    }
    /// Real read-only systemd/peer/account acquisition from opaque startup
    /// custody. Candidate JSON, a receipt or a saved failure cannot call this
    /// without the independently captured selector and exact named inputs.
    pub fn inspect_systemd_v2(
        selector: crate::systemd_selector::FixedBootstrapSelector,
        inputs: &mut crate::systemd_inputs::NamedSystemdInputs,
        cancellation: &crate::systemd_identity::Cancellation,
    ) -> Result<Self, systemd_v2::SystemdInspectFailure> {
        let systemd=systemd_v2::SystemdRuntime::inspect(selector,inputs,cancellation)?;
        Ok(Self {document:systemd.document().clone(),identity_original:systemd.identity_original().to_vec(),
            source_original:systemd.source_original().to_vec(),identity_deadline:systemd.identity_deadline(),
            origin:RuntimeOrigin::SystemdV2(Box::new(systemd))})
    }
    pub fn named_tls_expectations(&self)->Result<systemd_v2::NamedTlsExpectations,LabError>{match &self.origin{
        RuntimeOrigin::ProcV1(_)=>Err(invalid("named TLS custody requires systemd Sandbox V2")),RuntimeOrigin::SystemdV2(s)=>s.tls_expectations(),
    }}
    /// Preserve already acquired private originals after a later startup
    /// failure. This borrows cached bytes only: no source/lifetime/TLS check,
    /// manager/account query, cleanup or authority reconstruction occurs.
    pub fn private_startup_parts(&self)->Result<Vec<systemd_v2::PrivateInspectionPart>,LabError>{match &self.origin{
        RuntimeOrigin::ProcV1(_)=>Err(invalid("private systemd startup retention requires V2")),
        RuntimeOrigin::SystemdV2(_)=>systemd_v2::retained_startup_parts(&self.source_original,&self.identity_original),
    }}
    /// Explicit bounded cleanup of the same startup-owned manager child slot.
    /// This performs no source/lifetime/TLS check, manager query or SDK call.
    pub fn cleanup_pending_manager(&self)->Result<crate::systemd_identity::CleanupStatus,LabError>{match &self.origin{
        RuntimeOrigin::ProcV1(_)=>Err(invalid("systemd manager cleanup requires V2")),
        RuntimeOrigin::SystemdV2(s)=>s.cleanup_pending_manager(),
    }}
    pub fn with_named_tls_custody(mut self,custody:std::sync::Arc<crate::systemd_inputs::NamedTlsCustody>)->Result<Self,systemd_v2::NamedTlsAttachFailure>{
        let result=match &mut self.origin{RuntimeOrigin::ProcV1(_)=>Err(invalid("named TLS custody requires systemd Sandbox V2")),RuntimeOrigin::SystemdV2(s)=>s.attach_tls(custody.clone())};
        match result{Ok(())=>Ok(self),Err(_)=>Err(systemd_v2::NamedTlsAttachFailure{runtime:Box::new(self),custody})}
    }
    pub(crate) fn require_named_tls_custody(&self,custody:&std::sync::Arc<crate::systemd_inputs::NamedTlsCustody>)->Result<(),LabError>{match &self.origin{
        RuntimeOrigin::ProcV1(_)=>Err(invalid("named TLS custody requires systemd Sandbox V2")),RuntimeOrigin::SystemdV2(s)=>s.require_named_tls_custody(custody),
    }}
    fn require_effect_source(&self)->Result<(),LabError>{match &self.origin{
        RuntimeOrigin::ProcV1(_)=>Ok(()),RuntimeOrigin::SystemdV2(s)=>s.check_installed(true),
    }}
    pub fn load(path:&Path,store:&Store)->Result<Self,LabError>{let runtime=Self::inspect(path)?;runtime.require_enrolled(store)?;Ok(runtime)}
    pub(crate) fn require_enrolled(&self,store:&Store)->Result<(),LabError>{match &self.origin{
        RuntimeOrigin::ProcV1(p)=>p.require_enrolled(store),
        RuntimeOrigin::SystemdV2(s)=>{
            s.check_installed(true)?;let (_,enrolled)=core::enrollment(&SqlReader(&store.connection),self.target())?;
            if enrolled.document!=self.document||enrolled.producer_profile!=core::SYSTEMD_SOURCE_PROFILE||store.info()?.generation!=self.document.generation{return Err(invalid("Sandbox installed enrollment differs from authority"));}
            Ok(())
        },
    }}
    pub(crate) fn producer_profile(&self)->&'static str{match &self.origin{RuntimeOrigin::ProcV1(_)=>core::SOURCE_PROFILE,RuntimeOrigin::SystemdV2(_)=>core::SYSTEMD_SOURCE_PROFILE}}
    pub fn target(&self)->&remote::Target{&self.document.target}
    pub fn numerical_release(&self)->&str{&self.document.numerical_release_sha256}
    pub fn ingress_binding(&self)->&str{&self.document.ingress_binding_sha256}
    pub fn adapter_binding(&self)->Result<crate::remote::RemoteAdapterBinding,LabError>{self.check_installed(true)?;self.require_effect_source()?;Ok(crate::remote::RemoteAdapterBinding::qualified_sandbox(self.target(),self.producer_profile()))}
    pub(crate) fn qualify_listener(&self,fd:std::os::fd::BorrowedFd<'_>,certificate_der:&[u8],key_sha256:&str,tls_config_sha256:&str)->Result<SandboxIngressProof,LabError>{match &self.origin{
        RuntimeOrigin::ProcV1(p)=>p.qualify_listener(fd,certificate_der,key_sha256,tls_config_sha256),
        RuntimeOrigin::SystemdV2(s)=>s.qualify_listener(fd,certificate_der,key_sha256,tls_config_sha256),
    }}
    pub fn fresh_deadline(&self)->Result<Instant,LabError>{self.check_installed(false)?;Ok(Instant::now()+Duration::from_secs(30))}
    pub fn check_ingress(&self,store:&Store)->Result<(),LabError>{self.check_installed(false)?;self.require_effect_source()?;let (_,d)=core::enrollment(&SqlReader(&store.connection),self.target())?;
        if d.document!=self.document||d.producer_profile!=self.producer_profile()||store.info()?.generation!=self.document.generation{return Err(invalid("Sandbox ingress enrollment changed"));}Ok(())}
    fn check_installed(&self,sender:bool)->Result<(),LabError>{match &self.origin{RuntimeOrigin::ProcV1(p)=>p.check_installed(sender),RuntimeOrigin::SystemdV2(s)=>s.check_installed(sender)}}
    pub fn prepare_create(&self)->Result<Vec<u8>,LabError>{match &self.origin{RuntimeOrigin::ProcV1(p)=>p.prepare_create(),RuntimeOrigin::SystemdV2(s)=>s.prepare_create()}}
    pub fn qualify_start(&self,v:crate::execution::VerifiedExecutionCommand)->Result<crate::execution::VerifiedExecutionCommand,LabError>{self.require_effect_source()?;match &self.origin{
        RuntimeOrigin::ProcV1(p)=>p.qualify_start(v),RuntimeOrigin::SystemdV2(s)=>s.qualify_start(v),
    }}
    fn bootstrap_source(&self,c:&Envelope,g:&str,op:Option<&(lab_core::activation::AdmittedEffect,lab_core::activation::ActivationData)>)->Result<Option<crate::activation::FreshStartProof>,LabError>{self.require_effect_source()?;match &self.origin{
        RuntimeOrigin::ProcV1(p)=>p.bootstrap_source(c,g,op),RuntimeOrigin::SystemdV2(s)=>s.bootstrap_source(c,g,op),
    }}
    pub fn prepare_task_read(&self,store:&Store,attempt:&str)->Result<SandboxReadProbe,LabError>{let p=store.prepare_sandbox_task_read(attempt)?;if p.target!=*self.target(){return Err(invalid("Sandbox read target differs"));}Ok(p)}
    pub fn prepare_status_read(&self,store:&Store,attempt:&str)->Result<SandboxReadProbe,LabError>{let p=store.prepare_sandbox_status_read(attempt)?;if p.target!=*self.target(){return Err(invalid("Sandbox read target differs"));}Ok(p)}
    pub(crate) fn create(&self,invocation:&crate::remote::RemoteInvocation,deadline:Instant)->Result<SandboxObservation,LabError>{self.require_effect_source()?;match &self.origin{
        RuntimeOrigin::ProcV1(p)=>p.create(invocation,deadline),RuntimeOrigin::SystemdV2(s)=>s.create(invocation,deadline),
    }}
    fn checked_reply(&self,o:&SandboxObservation)->Result<Reply,LabError>{match &self.origin{RuntimeOrigin::ProcV1(p)=>p.checked_reply(o),RuntimeOrigin::SystemdV2(s)=>s.checked_reply(o)}}
    fn exchange(&self,phase:&str,g:&str,a:&str,w:&str,c:&str,seq:u64,prepared:&[u8],deadline:Instant)->Result<SandboxObservation,LabError>{self.require_effect_source()?;match &self.origin{
        RuntimeOrigin::ProcV1(p)=>p.exchange(phase,g,a,w,c,seq,prepared,deadline),RuntimeOrigin::SystemdV2(s)=>s.exchange(phase,g,a,w,c,seq,prepared,deadline),
    }}
}
pub(crate) struct SandboxIngressProof {
    pub(crate) binding: String,
    device: u64,
    inode: u64,
    listener: std::net::SocketAddr,
}
// The shared fixed socket checks retain the original V1 meaning. Origin-
// specific callers must first verify their actual loaded certificate/key/
// config and current source; a matching address alone is no TLS proof.
fn qualify_listener_socket(fd:std::os::fd::BorrowedFd<'_>,expected:std::net::SocketAddr,binding:&str)->Result<SandboxIngressProof,LabError>{
    use std::os::fd::AsRawFd;
    let mut kind:libc::c_int=0;let mut accept:libc::c_int=0;
    let mut len=std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe{libc::getsockopt(fd.as_raw_fd(),libc::SOL_SOCKET,libc::SO_TYPE,(&mut kind as *mut libc::c_int).cast(),&mut len)}!=0||kind!=libc::SOCK_STREAM{
        return Err(invalid("Sandbox inherited FD is not a stream socket"));
    }
    len=std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe{libc::getsockopt(fd.as_raw_fd(),libc::SOL_SOCKET,libc::SO_ACCEPTCONN,(&mut accept as *mut libc::c_int).cast(),&mut len)}!=0||accept!=1{
        return Err(invalid("Sandbox inherited FD is not listening"));
    }
    let mut addr:libc::sockaddr_storage=unsafe{std::mem::zeroed()};let mut size=std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe{libc::getsockname(fd.as_raw_fd(),(&mut addr as *mut libc::sockaddr_storage).cast(),&mut size)}!=0{return Err(invalid("Sandbox listener address unavailable"));}
    let actual=match addr.ss_family as libc::c_int{
        libc::AF_INET if size as usize==std::mem::size_of::<libc::sockaddr_in>()=>{
            let a=unsafe{&*((&addr as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>())};
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes())),u16::from_be(a.sin_port))
        },
        libc::AF_INET6 if size as usize==std::mem::size_of::<libc::sockaddr_in6>()=>{
            let a=unsafe{&*((&addr as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>())};
            std::net::SocketAddr::V6(std::net::SocketAddrV6::new(std::net::Ipv6Addr::from(a.sin6_addr.s6_addr),u16::from_be(a.sin6_port),a.sin6_flowinfo,a.sin6_scope_id))
        },_=>return Err(invalid("Sandbox inherited listener family differs")),
    };
    if actual!=expected{return Err(invalid("Sandbox inherited listener address differs"));}
    let mut metadata:libc::stat=unsafe{std::mem::zeroed()};
    if unsafe{libc::fstat(fd.as_raw_fd(),&mut metadata)}!=0||metadata.st_mode&libc::S_IFMT!=libc::S_IFSOCK{return Err(invalid("Sandbox inherited FD custody"));}
    Ok(SandboxIngressProof{binding:binding.into(),device:metadata.st_dev as u64,inode:metadata.st_ino as u64,listener:actual})
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    schema_version: u32,
    profile: String,
    phase: String,
    exchange_nonce: String,
    authority_generation: String,
    attempt_id: String,
    worker_id: String,
    consumption_command_id: String,
    consumption_sequence: u64,
    deadline_monotonic_ns: u64,
    prepared_proto_base64: String,
    prepared_proto_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawObject {
    raw_base64: String,
    sha256: String,
    size_bytes: u64,
}
impl RawObject {
    fn bytes(&self, max: usize) -> Result<Vec<u8>, LabError> {
        if self.size_bytes > max as u64 || self.raw_base64.len() > 4 * ((max + 2) / 3) {
            return Err(invalid("Sandbox raw object bound"));
        }
        let b = STANDARD
            .decode(&self.raw_base64)
            .map_err(|_| invalid("Sandbox raw object base64"))?;
        if STANDARD.encode(&b) != self.raw_base64
            || b.len() as u64 != self.size_bytes
            || sagrada_lab::sha256(&b) != self.sha256
        {
            return Err(invalid("Sandbox raw object identity"));
        }
        Ok(b)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenInfo {
    request: RawObject,
    response: Option<RawObject>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    method: String,
    request: RawObject,
    response: Option<RawObject>,
    rpc_entered: bool,
    response_size: Option<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Process {
    pid: i32,
    uid: u32,
    gid: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceBinding {
    recipe_sha256: String,
    config_sha256: String,
    sidecar_config_sha256: String,
    source_sha256: Value,
    workspace_name: String,
    process: Process,
    boot_id: String,
    start_ticks: u64,
}
enum ObservationSource {
    ProcV1(SourceBinding),
    SystemdV2(systemd_v2::SystemdSourceBindingV2),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Original {
    schema_version: u32,
    profile: String,
    frame_sha256: String,
    source_sha256: Value,
    endpoint: String,
    sdk_version: String,
    config_sha256: Option<String>,
    sidecar_config_sha256: Option<String>,
    descriptor_sha256: String,
    client_reference_sha256: Option<String>,
    workspace_id: Option<String>,
    workspace_name: Option<String>,
    process: Process,
    started_monotonic_ns: u64,
    deadline_monotonic_ns: u64,
    completed_monotonic_ns: Option<u64>,
    token_info: Option<TokenInfo>,
    operation: Option<Operation>,
    outcome: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    schema_version: u32,
    profile: String,
    exchange_nonce: String,
    phase: String,
    prepared_proto_sha256: String,
    state: String,
    reason: String,
    sandbox_id: Option<String>,
    task_id: Option<String>,
    provider_status: Option<i32>,
    exit_code: Option<i32>,
    private_original: Original,
}
fn checked_reply_for(
    d: &core::EnrollmentDocument,
    o: &SandboxObservation,
) -> Result<Reply, LabError> {
    if o.source_fault.is_some(){return Err(invalid("Sandbox source/timing outcome uncertain"));}
    if o.io_outcome != "complete"
        || o.frame.len() < 4
        || o.frame.len() > MAX_JSON
        || u32::from_be_bytes(
            o.frame[..4]
                .try_into()
                .map_err(|_| invalid("Sandbox frame header"))?,
        ) as usize
            != o.frame.len() - 4
    {
        return Err(invalid("Sandbox response framing/JSON bound"));
    }
    let body = &o.frame[4..];
    let reply: Reply = parse(body)?;
    if encoded(&reply)? != body
        || reply.schema_version != 1
        || reply.profile != "rust_modal_sandbox_result_ipc_v1"
        || reply.exchange_nonce != o.request.exchange_nonce
        || reply.phase != o.request.phase
        || reply.prepared_proto_sha256 != o.request.prepared_proto_sha256
        || !matches!(
            reply.state.as_str(),
            "identity_observed"
                | "created"
                | "bootstrapped"
                | "pending"
                | "terminal"
                | "task_observed"
                | "unknown"
        )
    {
        return Err(invalid("Sandbox exact response/nonce/state binding"));
    }
    let p = &reply.private_original;
    let (recipe,config,sidecar,sources,workspace,process)=match &o.source_binding {
        ObservationSource::ProcV1(s)=>{
            if s.start_ticks==0{return Err(invalid("Sandbox proc source binding differs"));}
            (&s.recipe_sha256,&s.config_sha256,&s.sidecar_config_sha256,s.source_sha256.clone(),&s.workspace_name,s.process.clone())
        },
        ObservationSource::SystemdV2(s)=>(
            &s.recipe_sha256,&s.config_sha256,&s.sidecar_config_sha256,serde_json::to_value(&s.rpc_source_sha256).map_err(storage)?,&s.workspace_name,
            Process{pid:s.process.pid,uid:s.process.uid,gid:s.process.gid}),
    };
    if recipe != &d.target.deployment_sha256
        || config != &d.target.sender_config_sha256
        || process.pid <= 0
        || process.uid == 0
        || p.schema_version != 1
        || p.profile != "rust_modal_sandbox_original_v1"
        || p.frame_sha256 != sagrada_lab::sha256(&encoded(&o.request)?)
        || p.endpoint != "https://api.modal.com"
        || p.sdk_version != "1.4.2"
        || p.descriptor_sha256 != PROTO
        || p.config_sha256.as_deref() != Some(config.as_str())
        || p.sidecar_config_sha256.as_deref() != Some(sidecar.as_str())
        || p.source_sha256 != sources
        || p.client_reference_sha256.as_deref() != Some(d.client_reference_sha256.as_str())
        || p.workspace_id.as_deref() != Some(d.account_workspace_id.as_str())
        || p.workspace_name.as_deref() != Some(workspace.as_str())
        || p.process.pid != process.pid
        || p.process.uid != process.uid
        || p.process.gid != process.gid
        || p.deadline_monotonic_ns != o.request.deadline_monotonic_ns
        || p.completed_monotonic_ns.is_none()
        || p.outcome != reply.reason
    {
        return Err(invalid(
            "Sandbox actual SDK/source/account original differs",
        ));
    }
    let token = p
        .token_info
        .as_ref()
        .ok_or_else(|| invalid("Sandbox same-client identity original absent"))?;
    if !token.request.bytes(0)?.is_empty()
        || token
            .response
            .as_ref()
            .ok_or_else(|| invalid("Sandbox account response absent"))?
            .bytes(MAX_JSON)?
            .is_empty()
    {
        return Err(invalid("Sandbox account original bound"));
    }
    if o.request.phase != "identity" {
        let op = p
            .operation
            .as_ref()
            .ok_or_else(|| invalid("Sandbox operation original absent"))?;
        if op.method
            != match o.request.phase.as_str() {
                "create" => "SandboxCreate",
                "bootstrap" => "SandboxStdinWrite",
                "task" => "SandboxGetTaskId",
                "status" => "SandboxWait",
                _ => return Err(invalid("Sandbox phase")),
            }
            || op.request.bytes(MAX_JSON)?
                != STANDARD
                    .decode(&o.request.prepared_proto_base64)
                    .map_err(|_| invalid("Sandbox prepared base64"))?
        {
            return Err(invalid("Sandbox actual operation request differs"));
        }
        if let Some(raw) = &op.response {
            raw.bytes(MAX_JSON)?;
        }
    }
    Ok(reply)
}

pub struct SandboxObservation {
    request: WireRequest,
    source_binding: ObservationSource,
    frame: Vec<u8>,
    sent_bytes: usize,
    io_outcome: String,
    on_time: bool,
    observed_monotonic_ns: Option<u64>,
    source_fault: Option<String>,
}
/// An owned read-only selection, not a create/bootstrap/compute permit. No
/// database handle, borrowed Store, Clone, Deserialize or receipt constructor.
pub struct SandboxReadProbe {
    generation: String,
    attempt_id: String,
    worker_id: String,
    command_id: String,
    sequence: u64,
    phase: String,
    prepared: Vec<u8>,
    target: remote::Target,
    producer_profile: String,
    deadline: Instant,
}
impl SandboxReadProbe {
    pub fn phase(&self) -> &str {
        &self.phase
    }
    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }
    pub fn prepared_reference(&self) -> remote::ObjectRef {
        remote::ObjectRef {
            sha256: sagrada_lab::sha256(&self.prepared),
            size_bytes: self.prepared.len() as u64,
        }
    }
    /// This is the only network step. The original preparation deadline is
    /// retained; scheduling, restart or a saved receipt cannot renew it.
    pub fn invoke(self, runtime: &FixedSandboxRuntime) -> Result<SandboxObservation, LabError> {
        if runtime.target() != &self.target || !core::is_production_source(&self.producer_profile)||self.producer_profile!=runtime.producer_profile() {
            return Err(invalid(
                "Sandbox read probe does not match qualified production target",
            ));
        }
        runtime.exchange(
            &self.phase,
            &self.generation,
            &self.attempt_id,
            &self.worker_id,
            &self.command_id,
            self.sequence,
            &self.prepared,
            self.deadline,
        )
    }
}
pub enum SandboxBootstrapAdmission {
    Retained(Receipt),
    Fresh {
        receipt: Receipt,
        permit: SandboxBootstrapPermit,
    },
}
/// An indexed immutable selection. It cannot authorize a send or access the
/// Store during the external current-source check.
pub enum SandboxBootstrapPreparation {
    Retained(Receipt),
    Pending(SandboxBootstrapSnapshot),
}
pub struct SandboxBootstrapSnapshot {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    private_artifact_root: PathBuf,
    target: remote::Target,
    producer_profile: String,
    enrollment_document: core::EnrollmentDocument,
    worker_id: String,
    packet: Vec<u8>,
    prepared: Vec<u8>,
    intent: core::PhaseIntent,
    operational_start: Option<(
        lab_core::activation::AdmittedEffect,
        lab_core::activation::ActivationData,
    )>,
}
/// No public constructor, serialization, Clone or owner-JSON conversion. Only
/// the fixed runtime's current source checker can complete this preparation.
pub struct VerifiedSandboxBootstrap {
    snapshot: SandboxBootstrapSnapshot,
    source: Option<crate::activation::FreshStartProof>,
    deadline: Instant,
}
impl SandboxBootstrapSnapshot {
    pub fn attempt_id(&self) -> &str {
        &self.intent.attempt_id
    }
    pub fn verify(
        self,
        runtime: &FixedSandboxRuntime,
    ) -> Result<VerifiedSandboxBootstrap, LabError> {
        if runtime.target() != &self.target
            || runtime.document != self.enrollment_document
            || runtime.document.generation != self.generation
            || !core::is_production_source(&self.producer_profile)
            || self.producer_profile != runtime.producer_profile()
        {
            return Err(invalid("Sandbox bootstrap preparation target differs"));
        }
        runtime.check_installed(true)?;
        let preparation_deadline = Instant::now() + Duration::from_secs(30);
        // This may wait for the privileged checker, but self contains no Store
        // or borrowed reader. Its authentic observation supplies its original
        // expiry, including time already consumed; it is never renewed later.
        let source = runtime.bootstrap_source(
            &self.command,
            &self.generation,
            self.operational_start.as_ref(),
        )?;
        let deadline = source.as_ref().map_or(preparation_deadline, |proof| {
            if proof.current_access.is_some() {
                proof.expires
            } else {
                preparation_deadline.min(proof.expires)
            }
        });
        runtime.check_installed(true)?;
        if Instant::now() >= deadline {
            return Err(conflict("Sandbox bootstrap source preparation expired"));
        }
        Ok(VerifiedSandboxBootstrap {
            snapshot: self,
            source,
            deadline,
        })
    }
}
pub struct SandboxBootstrapPermit {
    generation: String,
    attempt_id: String,
    worker_id: String,
    command_id: String,
    sequence: u64,
    prepared: Vec<u8>,
    target: remote::Target,
    producer_profile: String,
    deadline: Instant,
}
impl SandboxBootstrapPermit {
    pub fn invoke(self, runtime: &FixedSandboxRuntime) -> Result<SandboxObservation, LabError> {
        if runtime.target() != &self.target || self.producer_profile!=runtime.producer_profile() {
            return Err(invalid("Sandbox bootstrap target changed"));
        }
        runtime.exchange(
            "bootstrap",
            &self.generation,
            &self.attempt_id,
            &self.worker_id,
            &self.command_id,
            self.sequence,
            &self.prepared,
            self.deadline,
        )
    }
}
impl SandboxObservation {
    fn record_bytes(&self) -> Result<Vec<u8>, LabError> {
        if self.frame.len() > MAX_FRAME + 5 {
            return Err(invalid("Sandbox retained frame bound"));
        }
        // Full private wire custody is larger than the ordinary record codec.
        // This distinct opaque journal never reinterprets historical records.
        match &self.source_binding {
            ObservationSource::ProcV1(source)=>{
                if self.observed_monotonic_ns.is_none()||self.source_fault.is_some(){return Err(invalid("Sandbox V1 timing shape differs"));}
                serde_json::to_vec(&json!({"schema_version":1,"profile":"rust_owned_sandbox_exchange_v1","request":self.request,"source_binding":source,
                "frame_base64":STANDARD.encode(&self.frame),"frame_sha256":sagrada_lab::sha256(&self.frame),"sent_bytes":self.sent_bytes,"io_outcome":self.io_outcome,
                "on_time":self.on_time,"observed_monotonic_ns":self.observed_monotonic_ns})).map_err(storage)
            },
            ObservationSource::SystemdV2(source)=>systemd_v2::encode_exchange(self,source),
        }
    }
}
pub(crate) fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        out.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}
pub(crate) fn proto_bytes(out: &mut Vec<u8>, field: u64, b: &[u8]) {
    varint(out, field << 3 | 2);
    varint(out, b.len() as u64);
    out.extend_from_slice(b);
}
fn prepare_bootstrap(sandbox: &str, packet: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    proto_bytes(&mut b, 1, sandbox.as_bytes());
    proto_bytes(&mut b, 2, packet);
    b.extend_from_slice(&[0x18, 1, 0x20, 1]);
    b
}
fn prepare_read(phase: &str, sandbox: &str) -> Result<Vec<u8>, LabError> {
    let mut b = Vec::new();
    proto_bytes(&mut b, 1, sandbox.as_bytes());
    if phase == "task" {
        b.push(0x15);
        b.extend_from_slice(&1f32.to_le_bytes());
    } else if phase != "status" {
        return Err(invalid("Sandbox read phase"));
    }
    Ok(b)
}

fn bootstrap_operational(
    reader: &impl StateReader,
    attempt: &str,
) -> Result<
    Option<(
        lab_core::activation::AdmittedEffect,
        lab_core::activation::ActivationData,
    )>,
    LabError,
> {
    let Some((_, active)) = lab_core::activation::require_active(reader)? else {
        return Ok(None);
    };
    let (_, a) = ex::attempt(reader, attempt)?;
    let (_, e) = ex::execution(reader, &a.execution_id)?;
    let bound = lab_core::activation::execution_binding(reader, &e)?
        .ok_or_else(|| invalid("Sandbox operational binding absent"))?;
    Ok(Some((bound, active)))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeRecord {
    schema_version: u32,
    profile: String,
    request: WireRequest,
    source_binding: SourceBinding,
    frame_base64: String,
    frame_sha256: String,
    sent_bytes: usize,
    io_outcome: String,
    on_time: bool,
    observed_monotonic_ns: u64,
}
fn restored_exchange(raw: &[u8]) -> Result<SandboxObservation, LabError> {
    if raw.len() > 5 * 1024 * 1024 {
        return Err(invalid("Sandbox private journal bound"));
    }
    let v: ExchangeRecord =
        serde_json::from_slice(raw).map_err(|_| invalid("Sandbox private journal shape"))?;
    if serde_json::to_vec(&serde_json::to_value(&v).map_err(storage)?).map_err(storage)? != raw
        || v.schema_version != 1
        || v.profile != "rust_owned_sandbox_exchange_v1"
    {
        return Err(invalid("Sandbox private journal canonical codec"));
    }
    let frame = STANDARD
        .decode(&v.frame_base64)
        .map_err(|_| invalid("Sandbox journal base64"))?;
    if frame.len() > MAX_FRAME + 5
        || STANDARD.encode(&frame) != v.frame_base64
        || sagrada_lab::sha256(&frame) != v.frame_sha256
        || v.on_time
            != (v.io_outcome == "complete"
                && v.observed_monotonic_ns < v.request.deadline_monotonic_ns)
    {
        return Err(invalid("Sandbox journal custody/timing"));
    }
    Ok(SandboxObservation {
        request: v.request,
        source_binding: ObservationSource::ProcV1(v.source_binding),
        frame,
        sent_bytes: v.sent_bytes,
        io_outcome: v.io_outcome,
        on_time: v.on_time,
        observed_monotonic_ns: Some(v.observed_monotonic_ns),
        source_fault: None,
    })
}
pub(crate) fn verify_phase(
    r: &impl StateReader,
    private: &ArtifactStore,
    generation: &str,
    d: &gate::DispatchData,
    o: &core::PhaseObservation,
) -> Result<(), LabError> {
    let raw = exact(private, &o.source_original)?;
    if let Some(response) = &o.raw_response {
        exact(private, response)?;
    }
    let (_, enrolled) = core::enrollment(r, &d.transport.target)?;
    if enrolled.producer_profile == core::FIXTURE_SOURCE_PROFILE {
        if lab_core::handoff::current(r)?.is_some() {
            return Err(invalid("Sandbox fixture cannot replay in production"));
        }
        let v: Value = parse(&raw)?;
        if v != json!({"schema_version":1,"profile":"sandbox_fixture_phase_v1","generation":generation,"attempt_id":o.attempt_id,"phase":o.phase,"state":o.state,"sandbox_id":o.sandbox_id,"task_id":o.task_id,
            "prepared":o.prepared,"raw_response":o.raw_response,"consumption_command_id":o.consumption_command_id,"consumption_sequence":o.consumption_sequence,"on_time":o.on_time})
        {
            return Err(invalid("Sandbox fixture original differs"));
        }
        return Ok(());
    }
    if !core::is_production_source(&enrolled.producer_profile) {
        return Err(invalid("Sandbox source producer unavailable"));
    }
    let exchange=if enrolled.producer_profile==core::SOURCE_PROFILE{restored_exchange(&raw)?}
        else{systemd_v2::restore_exchange(&raw,&enrolled.document)?};
    let p = &exchange.request;
    if p.authority_generation != generation
        || p.attempt_id != d.attempt_id
        || p.worker_id != d.worker_id
        || p.phase != o.phase
        || p.consumption_command_id != o.consumption_command_id
        || p.consumption_sequence != o.consumption_sequence
        || exchange.on_time != o.on_time
    {
        return Err(invalid("Sandbox retained phase ticket/nonce differs"));
    }
    let prepared = STANDARD
        .decode(&p.prepared_proto_base64)
        .map_err(|_| invalid("Sandbox prepared bytes"))?;
    if o.prepared.sha256 != p.prepared_proto_sha256
        || o.prepared.size_bytes != prepared.len() as u64
        || sagrada_lab::sha256(&prepared) != p.prepared_proto_sha256
    {
        return Err(invalid("Sandbox prepared original differs"));
    }
    let expected = match o.phase.as_str() {
        "create" => exact(private, &d.transport.prepared_request)?,
        "bootstrap" => {
            let i: core::PhaseIntent = serde_json::from_value(
                r.entity(&format!("sandbox_bootstrap_intent:{}", d.attempt_id))?
                    .ok_or_else(|| invalid("Sandbox bootstrap intent missing"))?
                    .data,
            )
            .map_err(storage)?;
            exact(private, &i.prepared)?
        }
        "task" | "status" => {
            let (_, created) = core::phase(r, &d.attempt_id, "create")?
                .ok_or_else(|| invalid("Sandbox create ownership missing"))?;
            prepare_read(
                &o.phase,
                created
                    .sandbox_id
                    .as_deref()
                    .ok_or_else(|| invalid("Sandbox read target missing"))?,
            )?
        }
        _ => return Err(invalid("Sandbox retained phase unknown")),
    };
    if expected != prepared {
        return Err(invalid("Sandbox original selected another request"));
    }
    match checked_reply_for(&enrolled.document, &exchange) {
        Ok(reply) => {
            let response = reply
                .private_original
                .operation
                .as_ref()
                .and_then(|x| x.response.as_ref())
                .map(|x| x.bytes(MAX_JSON))
                .transpose()?;
            if o.state != reply.state
                || o.sandbox_id != reply.sandbox_id
                || o.task_id != reply.task_id
            {
                return Err(invalid("Sandbox interpreted original differs"));
            }
            match (&o.raw_response, response) {
                (Some(reference), Some(b)) if exact(private, reference)? == b => {}
                (None, None) => {}
                _ => return Err(invalid("Sandbox raw API original differs")),
            }
        }
        Err(_) => {
            if o.state != "unknown"
                || o.sandbox_id.is_some()
                || o.task_id.is_some()
                || o.raw_response.is_some()
            {
                return Err(invalid(
                    "Sandbox malformed original cannot establish outcome",
                ));
            }
        }
    }
    Ok(())
}
pub(crate) fn ack_source(
    r: &impl StateReader,
    private: &ArtifactStore,
    generation: &str,
    d: &gate::DispatchData,
    qualification: &str,
) -> Result<(gate::SandboxIdentityV1, remote::ObjectRef, Vec<u8>), LabError> {
    let identity = core::ready_identity(r, &d.attempt_id)?
        .ok_or_else(|| conflict("Sandbox qualified create/task/bootstrap pending"))?;
    let mut joins = BTreeMap::new();
    for name in ["create", "task", "bootstrap"] {
        let (_, o) =
            core::phase(r, &d.attempt_id, name)?.ok_or_else(|| invalid("Sandbox phase absent"))?;
        verify_phase(r, private, generation, d, &o)?;
        joins.insert(name, o);
    }
    let raw = joins["create"]
        .raw_response
        .clone()
        .ok_or_else(|| invalid("Sandbox create API ACK absent"))?;
    let bytes = encoded(
        &json!({"schema_version":1,"profile":"rust_owned_sandbox_ack_join_v1","generation":generation,"qualification_profile":qualification,
        "attempt_id":d.attempt_id,"target":d.transport.target,"identity":identity,"phases":joins}),
    )?;
    Ok((identity, raw, bytes))
}
pub(crate) fn replay(
    command: &Envelope,
    writes: &[lab_core::Entity],
    reader: &impl StateReader,
    private: &ArtifactStore,
    generation: &str,
) -> Result<lab_core::Transition, LabError> {
    let find = |kind: &str, id: &str| -> Result<Value, LabError> {
        writes
            .iter()
            .find(|x| x.key == format!("{kind}:{id}"))
            .map(|x| x.data.clone())
            .ok_or_else(|| invalid("Sandbox historical typed write missing"))
    };
    let evidence = match command.command_type.as_str() {
        "remote_sandbox.enroll" => {
            let recipe = command.payload["recipe_sha256"]
                .as_str()
                .ok_or_else(|| invalid("Sandbox recipe missing"))?;
            let d: core::EnrollmentData =
                serde_json::from_value(find("sandbox_enrollment", recipe)?).map_err(storage)?;
            if d.document.generation != generation {
                return Err(invalid("Sandbox historical enrollment generation"));
            }
            let identity = exact(private, &d.identity_original)?;
            let source = exact(private, &d.source_original)?;
            if d.producer_profile == core::SOURCE_PROFILE {
                let observation = restored_exchange(&identity)?;
                let reply = checked_reply_for(&d.document, &observation)?;
                if observation.request.phase != "identity"
                    || !observation.on_time
                    || reply.state != "identity_observed"
                {
                    return Err(invalid("Sandbox historical account origin"));
                }
                let s: Value = parse(&source)?;
                if s["profile"] != "fixed_modal_sandbox_source_v1" {
                    return Err(invalid("Sandbox historical fixed source"));
                }
            } else if d.producer_profile == core::SYSTEMD_SOURCE_PROFILE {
                systemd_v2::verify_enrollment_originals(&identity,&source,&d.document)?;
            } else if d.producer_profile == core::FIXTURE_SOURCE_PROFILE
                && lab_core::handoff::current(reader)?.is_none()
            {
                if identity != b"sandbox-fixture-identity" || source != b"sandbox-fixture-source" {
                    return Err(invalid("Sandbox fixture source custody"));
                }
            } else {
                return Err(invalid("Sandbox historical producer profile"));
            }
            core::Evidence::Enroll { enrollment: d }
        }
        "remote_sandbox.bootstrap_consume" => {
            let attempt = command.payload["attempt_id"]
                .as_str()
                .ok_or_else(|| invalid("Sandbox attempt"))?;
            let i: core::PhaseIntent =
                serde_json::from_value(find("sandbox_bootstrap_intent", attempt)?)
                    .map_err(storage)?;
            let (_, d) = gate::dispatch(reader, attempt)?;
            let binding = core::created_task_identity(reader, attempt)?
                .ok_or_else(|| invalid("Sandbox bootstrap identity missing"))?;
            let launch = lab_core::decode_record_json(&exact(private, &d.transport.invocation)?)?;
            let packet = encoded(
                &json!({"schema_version":2,"profile":"rust_remote_tiny_sandbox_bootstrap_v2","launch":launch,"sandbox":binding}),
            )?;
            if exact(private, &i.payload)? != packet
                || exact(private, &i.prepared)? != prepare_bootstrap(&binding.sandbox_id, &packet)
            {
                return Err(invalid("Sandbox historical bootstrap original differs"));
            }
            core::Evidence::Bootstrap { intent: i }
        }
        "remote_sandbox.observe" => {
            let id = command.payload["observation_id"]
                .as_str()
                .ok_or_else(|| invalid("Sandbox observation"))?;
            let o: core::PhaseObservation =
                serde_json::from_value(find("sandbox_observation", id)?).map_err(storage)?;
            let (_, d) = gate::dispatch(reader, &o.attempt_id)?;
            verify_phase(reader, private, generation, &d, &o)?;
            core::Evidence::Observe { observation: o }
        }
        _ => return Err(invalid("Sandbox historical command")),
    };
    lab_core::execution::decide(command, reader, &ex::Evidence::Sandbox { evidence })
}

/// Private, read-only input to a collector. A terminal observation does not prove
/// a successful exit, complete output, or that costs can be settled.
pub struct SandboxTerminalOriginals {
    pub identity: gate::SandboxIdentityV1,
    pub bootstrap: core::PhaseObservation,
    pub terminal: core::PhaseObservation,
    pub stdin: Vec<u8>,
    pub wait: Vec<u8>,
}

impl SandboxTerminalOriginals {
    /// Trusted collector IPC only. Keep these provider originals out of public projections.
    pub fn private_collection_bytes(&self) -> Result<Vec<u8>, LabError> {
        encoded(&json!({
            "schema": "sandbox-terminal-originals/1",
            "identity": self.identity,
            "bootstrap": self.bootstrap,
            "terminal": self.terminal,
            "stdin_base64": STANDARD.encode(&self.stdin),
            "wait_base64": STANDARD.encode(&self.wait),
        }))
    }
}

impl Store {
    /// Validate the original stream from a trusted collector. This read does
    /// not establish provider provenance, record collection, or settle funds.
    pub fn check_native_checkpoint_stdout(
        &self,
        attempt: &str,
        request: &[u8],
        frames: &[Vec<u8>],
    ) -> Result<remote::ObjectRef, LabError> {
        let before = self.info()?;
        let originals = self.sandbox_terminal_originals(attempt)?;
        stdout::successful_wait(&originals.wait)?;
        let result = stdout::read(&originals.identity, request, frames)?;
        let reader = SqlReader(&self.connection);
        let (_, attempt_data) = ex::attempt(&reader, attempt)?;
        let (_, execution) = ex::execution(&reader, &attempt_data.execution_id)?;
        let intent: core::PhaseIntent = serde_json::from_value(
            self.entity(&format!("sandbox_bootstrap_intent:{attempt}"))?
                .ok_or_else(|| conflict("Sandbox bootstrap intent unavailable"))?
                .data,
        ).map_err(storage)?;
        exact(&self.private_artifacts, &intent.payload)?;
        let spec = self.artifacts.read(&execution.specification_sha256).map_err(storage)?;
        let verified = lab_core::native_checkpoint_result::verify(
            &spec, &execution.specification_sha256, &intent.payload.sha256, &result,
        )?;
        if self.info()? != before {
            return Err(conflict("Authority changed while verifying native checkpoint result"));
        }
        Ok(verified)
    }

    pub fn sandbox_terminal_originals(
        &self,
        attempt: &str,
    ) -> Result<SandboxTerminalOriginals, LabError> {
        let before = self.info()?;
        let reader = SqlReader(&self.connection);
        let pending = || conflict("Sandbox bootstrap or terminal custody is incomplete");
        let identity = core::ready_identity(&reader, attempt)?.ok_or_else(pending)?;
        let (_, create) = core::phase(&reader, attempt, "create")?.ok_or_else(pending)?;
        let (_, bootstrap) = core::phase(&reader, attempt, "bootstrap")?.ok_or_else(pending)?;
        let (_, terminal) = core::phase(&reader, attempt, "status")?.ok_or_else(pending)?;
        let intent: core::PhaseIntent = serde_json::from_value(
            self.entity(&format!("sandbox_bootstrap_intent:{attempt}"))?
                .ok_or_else(pending)?
                .data,
        )
        .map_err(storage)?;
        if terminal.state != "terminal"
            || !terminal.on_time
            || terminal.sandbox_id.as_deref() != Some(identity.sandbox_id.as_str())
            || terminal.consumption_command_id != create.consumption_command_id
            || terminal.consumption_sequence != create.consumption_sequence
            || intent.attempt_id != attempt
            || intent.phase != "bootstrap"
            || intent.prepared != bootstrap.prepared
            || intent.consumption_command_id != bootstrap.consumption_command_id
            || bootstrap.consumption_sequence <= terminal.consumption_sequence
            || bootstrap.consumption_command_id == terminal.consumption_command_id
        {
            return Err(pending());
        }
        for phase in [&create, &bootstrap] {
            let receipt = self.receipt(&phase.consumption_command_id)?.ok_or_else(pending)?;
            if receipt.sequence != phase.consumption_sequence {
                return Err(pending());
            }
        }
        let stdin = exact(&self.private_artifacts, &intent.prepared)?;
        let wait = exact(
            &self.private_artifacts,
            terminal.raw_response.as_ref().ok_or_else(pending)?,
        )?;
        if wait.is_empty() || self.info()? != before {
            return Err(pending());
        }
        Ok(SandboxTerminalOriginals { identity, bootstrap, terminal, stdin, wait })
    }

    pub fn prepare_sandbox_task_read(&self, attempt: &str) -> Result<SandboxReadProbe, LabError> {
        self.prepare_sandbox_read(attempt, "task")
    }
    pub fn prepare_sandbox_status_read(&self, attempt: &str) -> Result<SandboxReadProbe, LabError> {
        self.prepare_sandbox_read(attempt, "status")
    }
    fn prepare_sandbox_read(
        &self,
        attempt: &str,
        phase: &str,
    ) -> Result<SandboxReadProbe, LabError> {
        let reader = SqlReader(&self.connection);
        let (_, d) = gate::dispatch(&reader, attempt)?;
        remote::validate_sandbox_instrument(&d.transport)?;
        let (_, enrolled) = core::enrollment(&reader, &d.transport.target)?;
        let (_, created) = core::phase(&reader, attempt, "create")?.ok_or_else(|| {
            conflict("Sandbox creation ID unavailable; reconcile retained attempt")
        })?;
        let id = created
            .sandbox_id
            .as_deref()
            .ok_or_else(|| conflict("Sandbox creation outcome uncertain"))?;
        let consumed = read_receipt(&self.connection, &d.consumption_command_id)?
            .ok_or_else(|| invalid("Sandbox consumed receipt absent"))?;
        Ok(SandboxReadProbe {
            generation: self.info()?.generation,
            attempt_id: attempt.into(),
            worker_id: d.worker_id,
            command_id: d.consumption_command_id,
            sequence: consumed.sequence,
            phase: phase.into(),
            prepared: prepare_read(phase, id)?,
            target: d.transport.target,
            producer_profile: enrolled.producer_profile,
            deadline: Instant::now() + Duration::from_secs(30),
        })
    }
    pub fn remote_sandbox_precondition_keys(&self, attempt: &str) -> Result<Vec<String>, LabError> {
        let r = SqlReader(&self.connection);
        let (_, d) = gate::dispatch(&r, attempt)?;
        remote::validate_sandbox_instrument(&d.transport)?;
        let (e, policy) = core::enrollment(&r, &d.transport.target)?;
        let (budget, _) = ex::budget(&r, &policy.document.budget_id)?;
        let mut keys = vec![e.key, budget.key];
        if let Some((current, _)) = lab_core::activation::require_active(&r)? {
            keys.push(current.key);
        }
        keys.sort();
        keys.dedup();
        Ok(keys)
    }
    pub fn enroll_sandbox(
        &mut self,
        command: &Envelope,
        runtime: &FixedSandboxRuntime,
    ) -> Result<Receipt, LabError> {
        if let Some(r) = self.receipt(&command.command_id)? {
            if r.request_hash != request_hash(command)? {
                return Err(conflict("Sandbox command ID changed"));
            }
            return Ok(r);
        }
        runtime.check_installed(true)?;
        if Instant::now() >= runtime.identity_deadline {
            return Err(conflict(
                "Sandbox identity preflight expired; no enrollment committed",
            ));
        }
        if self.info()?.generation != runtime.document.generation {
            return Err(invalid("Sandbox enrollment generation differs"));
        }
        if runtime.producer_profile()==core::SYSTEMD_SOURCE_PROFILE {
            systemd_v2::verify_enrollment_originals(&runtime.identity_original,&runtime.source_original,&runtime.document)?;
        }
        let identity_original = object(&self.private_artifacts, &runtime.identity_original)?;
        let source_original = object(&self.private_artifacts, &runtime.source_original)?;
        let data = core::EnrollmentData {
            enrollment_id: runtime.target().deployment_sha256.clone(),
            document: runtime.document.clone(),
            identity_original,
            source_original,
            assurance: core::ASSURANCE.into(),
            producer_profile: runtime.producer_profile().into(),
            legacy_finality_established: false,
        };
        self.commit_start_bound(
            command,
            &ex::Evidence::Sandbox {
                evidence: core::Evidence::Enroll { enrollment: data },
            },
            runtime.identity_deadline,
            None,
        )
        .map(|(receipt, _)| receipt)
    }
    /// A commit conflict does not consume the authentic candidate. The caller
    /// may retain it and retry only this commit after refreshing preconditions;
    /// no SDK exchange is repeated. This does not promise recovery of a reply
    /// lost in a process crash before its private original is durably retained.
    pub fn record_sandbox_observation(
        &mut self,
        command: &Envelope,
        runtime: &FixedSandboxRuntime,
        observation: &SandboxObservation,
    ) -> Result<Receipt, LabError> {
        if let Some(r) = self.receipt(&command.command_id)? {
            if r.request_hash != request_hash(command)? {
                return Err(conflict("Sandbox command ID changed"));
            }
            return Ok(r);
        }
        let raw = observation.record_bytes()?;
        let original = object(&self.private_artifacts, &raw)?;
        let reply = runtime.checked_reply(observation);
        let (state, sb, task, response) = match reply {
            Ok(r) => {
                let response = r
                    .private_original
                    .operation
                    .as_ref()
                    .and_then(|x| x.response.as_ref())
                    .map(|x| x.bytes(MAX_JSON))
                    .transpose()?
                    .map(|b| object(&self.private_artifacts, &b))
                    .transpose()?;
                (r.state, r.sandbox_id, r.task_id, response)
            }
            Err(_) => ("unknown".into(), None, None, None),
        };
        let p = &observation.request;
        if p.authority_generation != self.info()?.generation || p.phase == "identity" {
            return Err(invalid("Sandbox observation context"));
        }
        let (_, d) = gate::dispatch(&SqlReader(&self.connection), &p.attempt_id)?;
        if d.transport.target != *runtime.target() || d.worker_id != p.worker_id {
            return Err(invalid("Sandbox observation target/worker differs"));
        }
        let (_,enrolled)=core::enrollment(&SqlReader(&self.connection),&d.transport.target)?;
        if enrolled.document!=runtime.document||enrolled.producer_profile!=runtime.producer_profile(){return Err(invalid("Sandbox observed source producer differs from enrollment"));}
        let consumed = read_receipt(&self.connection, &p.consumption_command_id)?
            .ok_or_else(|| invalid("Sandbox phase consumption absent"))?;
        if consumed.sequence != p.consumption_sequence {
            return Err(invalid("Sandbox phase consumption sequence differs"));
        }
        let data = core::PhaseObservation {
            attempt_id: p.attempt_id.clone(),
            observation_id: command.payload["observation_id"]
                .as_str()
                .ok_or_else(|| invalid("Sandbox observation ID"))?
                .into(),
            phase: p.phase.clone(),
            state,
            sandbox_id: sb,
            task_id: task,
            prepared: remote::ObjectRef {
                sha256: p.prepared_proto_sha256.clone(),
                size_bytes: STANDARD
                    .decode(&p.prepared_proto_base64)
                    .map_err(storage)?
                    .len() as u64,
            },
            source_original: original,
            raw_response: response,
            consumption_command_id: p.consumption_command_id.clone(),
            consumption_sequence: p.consumption_sequence,
            on_time: observation.on_time,
        };
        self.execute_bound(
            command,
            None,
            None,
            Some(&ex::Evidence::Sandbox {
                evidence: core::Evidence::Observe { observation: data },
            }),
        )
    }
    pub fn prepare_sandbox_bootstrap(
        &self,
        runtime: &FixedSandboxRuntime,
        attempt: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), LabError> {
        self.bootstrap_for_target(runtime.target(), attempt)
    }
    fn bootstrap_for_target(
        &self,
        target: &remote::Target,
        attempt: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), LabError> {
        let reader = SqlReader(&self.connection);
        let (_, d) = gate::dispatch(&reader, attempt)?;
        if d.transport.target != *target {
            return Err(invalid("Sandbox bootstrap target differs"));
        }
        let binding = core::created_task_identity(&reader, attempt)?
            .ok_or_else(|| conflict("Sandbox create/task pending"))?;
        let launch = lab_core::decode_record_json(&exact(
            &self.private_artifacts,
            &d.transport.invocation,
        )?)?;
        if launch["schema_version"] != 2 || launch["profile"] != "rust_remote_tiny_launch_v2" {
            return Err(invalid(
                "Sandbox bootstrap requires the exact V2 private launch",
            ));
        }
        let packet = encoded(
            &json!({"schema_version":2,"profile":"rust_remote_tiny_sandbox_bootstrap_v2","launch":launch,"sandbox":binding}),
        )?;
        let proto = prepare_bootstrap(&binding.sandbox_id, &packet);
        Ok((packet, proto))
    }
    /// Capture only indexed authority and the bounded existing private launch.
    /// This does not inspect an SDK/process or call the current-access checker.
    /// Release Store before invoking Pending(snapshot).verify(runtime).
    pub fn sandbox_bootstrap_preparation(
        &self,
        command: &Envelope,
    ) -> Result<SandboxBootstrapPreparation, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if command.command_type != "remote_sandbox.bootstrap_consume" {
            return Err(invalid("Sandbox bootstrap command required"));
        }
        if let Some(r) = self.receipt(&command.command_id)? {
            if r.request_hash != request_hash(command)? {
                return Err(conflict("Sandbox bootstrap command changed"));
            }
            return Ok(SandboxBootstrapPreparation::Retained(r));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|head| head != &info.head)
        {
            return Err(conflict("Sandbox bootstrap expected head changed"));
        }
        let attempt = command.payload["attempt_id"]
            .as_str()
            .ok_or_else(|| invalid("Sandbox attempt required"))?;
        let reader = SqlReader(&self.connection);
        let (_, d) = gate::dispatch(&reader, attempt)?;
        remote::validate_sandbox_instrument(&d.transport)?;
        let (_, enrollment) = core::enrollment(&reader, &d.transport.target)?;
        let (packet, prepared) = self.bootstrap_for_target(&d.transport.target, attempt)?;
        let intent = core::PhaseIntent {
            attempt_id: attempt.into(),
            phase: "bootstrap".into(),
            prepared: remote::ObjectRef {
                sha256: sagrada_lab::sha256(&prepared),
                size_bytes: prepared.len() as u64,
            },
            payload: remote::ObjectRef {
                sha256: sagrada_lab::sha256(&packet),
                size_bytes: packet.len() as u64,
            },
            consumption_command_id: command.command_id.clone(),
        };
        // Reuse the exact pure transition gates before any external observation;
        // these are evaluated again by the final current-state transaction.
        lab_core::execution::decide(
            command,
            &reader,
            &ex::Evidence::Sandbox {
                evidence: core::Evidence::Bootstrap {
                    intent: intent.clone(),
                },
            },
        )?;
        let operational_start = bootstrap_operational(&reader, attempt)?;
        Ok(SandboxBootstrapPreparation::Pending(
            SandboxBootstrapSnapshot {
                command: command.clone(),
                generation: info.generation,
                artifact_root: self.artifacts.root().to_owned(),
                private_artifact_root: self.private_artifacts.root().to_owned(),
                target: d.transport.target,
                producer_profile: enrollment.producer_profile,
                enrollment_document: enrollment.document,
                worker_id: d.worker_id,
                packet,
                prepared,
                intent,
                operational_start,
            },
        ))
    }
    /// Consume only a fixed-runtime-verified preparation. All external checker
    /// I/O has completed before this method can be called; fresh Store gates
    /// and the original observation deadline still govern the short commit.
    pub fn consume_sandbox_bootstrap(
        &mut self,
        verified: VerifiedSandboxBootstrap,
    ) -> Result<SandboxBootstrapAdmission, LabError> {
        let snapshot = verified.snapshot;
        let command = &snapshot.command;
        if let Some(r) = self.receipt(&command.command_id)? {
            if r.request_hash != request_hash(command)? {
                return Err(conflict("Sandbox bootstrap command changed"));
            }
            return Ok(SandboxBootstrapAdmission::Retained(r));
        }
        if self.info()?.generation != snapshot.generation
            || self.artifacts.root() != snapshot.artifact_root
            || self.private_artifacts.root() != snapshot.private_artifact_root
            || Instant::now() >= verified.deadline
        {
            return Err(conflict(
                "Sandbox bootstrap preparation expired or belongs to another Store",
            ));
        }
        let reader = SqlReader(&self.connection);
        let (_, dispatch) = gate::dispatch(&reader, &snapshot.intent.attempt_id)?;
        if dispatch.transport.target != snapshot.target
            || dispatch.worker_id != snapshot.worker_id
            || bootstrap_operational(&reader, &snapshot.intent.attempt_id)?
                != snapshot.operational_start
        {
            return Err(conflict(
                "Sandbox bootstrap authority changed during source check",
            ));
        }
        match (&snapshot.operational_start, &verified.source) {
            (Some((bound, _)), Some(proof)) => {
                if proof.request_hash != request_hash(command)?
                    || proof.generation != snapshot.generation
                    || proof.activation != bound.activation
                    || proof.sender_config_sha256 != snapshot.target.sender_config_sha256
                    || Instant::now() >= proof.expires
                    || proof.current_access.as_ref().is_some_and(|v| !v.is_fresh())
                {
                    return Err(conflict(
                        "Sandbox bootstrap source proof is stale or misattributed",
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(invalid(
                    "Sandbox bootstrap requires its exact fresh source proof",
                ))
            }
        }
        let payload = object(&self.private_artifacts, &snapshot.packet)?;
        let prepared_ref = object(&self.private_artifacts, &snapshot.prepared)?;
        if payload != snapshot.intent.payload || prepared_ref != snapshot.intent.prepared {
            return Err(invalid("Sandbox bootstrap retained preparation differs"));
        }
        let (receipt, fresh) = self.commit_start_bound(
            command,
            &ex::Evidence::Sandbox {
                evidence: core::Evidence::Bootstrap {
                    intent: snapshot.intent.clone(),
                },
            },
            verified.deadline,
            verified
                .source
                .as_ref()
                .and_then(|p| p.current_access.as_ref()),
        )?;
        if !fresh {
            return Ok(SandboxBootstrapAdmission::Retained(receipt));
        }
        Ok(SandboxBootstrapAdmission::Fresh {
            permit: SandboxBootstrapPermit {
                generation: snapshot.generation,
                attempt_id: snapshot.intent.attempt_id,
                worker_id: snapshot.worker_id,
                command_id: command.command_id.clone(),
                sequence: receipt.sequence,
                prepared: snapshot.prepared,
                target: snapshot.target,
                producer_profile: snapshot.producer_profile,
                deadline: verified.deadline,
            },
            receipt,
        })
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn enroll_sandbox_fixture(
        &mut self,
        command: &Envelope,
        document: core::EnrollmentDocument,
    ) -> Result<Receipt, LabError> {
        if lab_core::handoff::current(&SqlReader(&self.connection))?.is_some()
            || document.generation != self.info()?.generation
        {
            return Err(invalid("Sandbox fixture opening/generation"));
        }
        let data = core::EnrollmentData {
            enrollment_id: document.target.deployment_sha256.clone(),
            document,
            identity_original: object(&self.private_artifacts, b"sandbox-fixture-identity")?,
            source_original: object(&self.private_artifacts, b"sandbox-fixture-source")?,
            assurance: core::ASSURANCE.into(),
            producer_profile: core::FIXTURE_SOURCE_PROFILE.into(),
            legacy_finality_established: false,
        };
        self.execute_bound(
            command,
            None,
            None,
            Some(&ex::Evidence::Sandbox {
                evidence: core::Evidence::Enroll { enrollment: data },
            }),
        )
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn record_sandbox_fixture_phase(
        &mut self,
        command: &Envelope,
        mut observation: core::PhaseObservation,
        response: Option<Vec<u8>>,
    ) -> Result<Receipt, LabError> {
        let reader = SqlReader(&self.connection);
        let (_, d) = gate::dispatch(&reader, &observation.attempt_id)?;
        let (_, enrolled) = core::enrollment(&reader, &d.transport.target)?;
        if lab_core::handoff::current(&reader)?.is_some()
            || enrolled.producer_profile != core::FIXTURE_SOURCE_PROFILE
        {
            return Err(invalid("Sandbox fixture cannot qualify production origin"));
        }
        observation.raw_response = response
            .map(|b| object(&self.private_artifacts, &b))
            .transpose()?;
        observation.source_original = object(
            &self.private_artifacts,
            &encoded(
                &json!({"schema_version":1,"profile":"sandbox_fixture_phase_v1","generation":self.info()?.generation,
            "attempt_id":observation.attempt_id,"phase":observation.phase,"state":observation.state,"sandbox_id":observation.sandbox_id,"task_id":observation.task_id,"prepared":observation.prepared,"raw_response":observation.raw_response,
            "consumption_command_id":observation.consumption_command_id,"consumption_sequence":observation.consumption_sequence,"on_time":observation.on_time}),
            )?,
        )?;
        self.execute_bound(
            command,
            None,
            None,
            Some(&ex::Evidence::Sandbox {
                evidence: core::Evidence::Observe { observation },
            }),
        )
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn consume_sandbox_fixture_bootstrap(
        &mut self,
        command: &Envelope,
    ) -> Result<Receipt, LabError> {
        let reader = SqlReader(&self.connection);
        if lab_core::handoff::current(&reader)?.is_some() {
            return Err(invalid("Sandbox fixture is not a production ticket"));
        }
        let attempt = command.payload["attempt_id"]
            .as_str()
            .ok_or_else(|| invalid("Sandbox fixture attempt"))?;
        let (_, d) = gate::dispatch(&reader, attempt)?;
        let (_, e) = core::enrollment(&reader, &d.transport.target)?;
        if e.producer_profile != core::FIXTURE_SOURCE_PROFILE {
            return Err(invalid("Sandbox fixture source profile"));
        }
        let (packet, proto) = self.bootstrap_for_target(&d.transport.target, attempt)?;
        let intent = core::PhaseIntent {
            attempt_id: attempt.into(),
            phase: "bootstrap".into(),
            prepared: object(&self.private_artifacts, &proto)?,
            payload: object(&self.private_artifacts, &packet)?,
            consumption_command_id: command.command_id.clone(),
        };
        self.commit_start_bound(
            command,
            &ex::Evidence::Sandbox {
                evidence: core::Evidence::Bootstrap { intent },
            },
            Instant::now() + Duration::from_secs(30),
            None,
        )
        .map(|(r, _)| r)
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn sandbox_fixture_bootstrap_bytes(
        &self,
        attempt: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), LabError> {
        let (_, d) = gate::dispatch(&SqlReader(&self.connection), attempt)?;
        self.bootstrap_for_target(&d.transport.target, attempt)
    }
}
