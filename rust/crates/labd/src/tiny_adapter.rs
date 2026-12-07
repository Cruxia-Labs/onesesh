//! Trusted-local Python and fixed, isolated host-worker senders.
//! Configuration and source release are administrator-owned; HTTP supplies no
//! executable, environment, source path or reusable launch capability.
mod fixed;
#[cfg(test)]
mod retained_initialization;

use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{
    execution::{AttemptData, ExecutionData, LocalOutcome, ResourceClass},
    tiny, LabError,
};
use lab_store::tiny_release::Release;
#[cfg(test)]
use lab_store::tiny_release::{validate_release, SOURCE_FILES};
use lab_store::{
    execution::TinyInvocation,
    local::{LocalReport, OwnedOutput},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_CONFIG: usize = 128 * 1024;
const MAX_SOURCE: usize = 1024 * 1024;
const MAX_INTERPRETER: usize = 64 * 1024 * 1024;
const MAX_RESULT: usize = 24 * 1024 * 1024;
const MAX_OWNED: usize = 16 * 1024 * 1024;
const MAX_LOG: usize = 1024 * 1024;
const BOOTSTRAP:&str="import resource,sys\nresource.setrlimit(resource.RLIMIT_FSIZE,(25165824,25165824))\nsys.path.insert(0,sys.argv.pop(1))\nfrom research_lab.rust_tiny_bridge_v1 import main\nraise SystemExit(main(sys.argv[1:]))\n";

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

#[derive(Clone)]
pub struct TinyAdapter {
    config_sha256: String,
    release: Release,
    work_root: PathBuf,
    target: TinyTarget,
}

#[derive(Clone)]
enum TinyTarget {
    Local(Arc<BTreeMap<String, Vec<u8>>>),
    FixedHost { supervisor_sha256: String, host: fixed::Host },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum BridgeOutcome {
    Completed,
    Failed,
    Refused,
    Uncertain,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeArtifact {
    name: String,
    sha256: String,
    size_bytes: u64,
    media_type: String,
    visibility: String,
    content_base64: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeResult {
    schema_version: u32,
    execution_binding: ExecutionBinding,
    request_sha256: String,
    release_sha256: String,
    manifest_sha256: Option<String>,
    outcome: BridgeOutcome,
    diagnostic_code: Option<String>,
    child_started: bool,
    child_reaped: bool,
    checker_started: bool,
    checker_reaped: bool,
    structural_load_verified: bool,
    output_manifest_verified: bool,
    model_accepted: bool,
    scientific_validity_established: bool,
    elapsed_ns: u64,
    local_cost_nano_usd: i64,
    artifacts: Vec<BridgeArtifact>,
}

/// Immutable attribution shared by the durable launch journal, bridge claim
/// and terminal result. It is evidence, never a dispatch capability.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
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

fn execution_binding(invocation: &TinyInvocation) -> Result<ExecutionBinding, LabError> {
    let ticket = &invocation.ticket;
    let execution: ExecutionData = serde_json::from_value(ticket.execution.data.clone())
        .map_err(|_| invalid("tiny invocation execution binding invalid"))?;
    let attempt: AttemptData = serde_json::from_value(ticket.attempt.data.clone())
        .map_err(|_| invalid("tiny invocation attempt binding invalid"))?;
    if ticket.schema_version != 1
        || ticket.consumption_sequence == 0
        || ticket.consumption_sequence > i64::MAX as u64
        || execution.resource_class != ResourceClass::Cpu
        || execution.current_attempt_id != ticket.attempt_id
        || ticket.execution.key != format!("execution:{}", execution.execution_id)
        || ticket.attempt.key != format!("attempt:{}", ticket.attempt_id)
        || attempt.attempt_id != ticket.attempt_id
        || attempt.execution_id != execution.execution_id
        || attempt.worker_id.as_deref() != Some(ticket.worker_id.as_str())
        || attempt.consumption_command_id.as_deref() != Some(ticket.consumption_command_id.as_str())
    {
        return Err(invalid(
            "tiny launcher requires an exact consumed CPU attempt",
        ));
    }
    for id in [
        &ticket.authority_generation,
        &execution.execution_id,
        &ticket.attempt_id,
        &ticket.worker_id,
        &ticket.consumption_command_id,
    ] {
        lab_core::validate_id(id)?;
    }
    Ok(ExecutionBinding {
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
    })
}

fn input_packet(
    invocation: &TinyInvocation,
    release: &Release,
    binding: &ExecutionBinding,
) -> Result<Vec<u8>, LabError> {
    let description = serde_json::to_vec(release).map_err(|_| invalid("tiny release cannot encode"))?;
    tiny::validate_request_for_release(&invocation.instrument, &invocation.request_bytes, &description)?;
    let input = json!({"schema_version":1,"execution_binding":binding,"release":release,
        "request_base64":STANDARD.encode(&invocation.request_bytes),"expected_request_sha256":sha(&invocation.request_bytes),
        "input_blobs":invocation.input_blobs.iter().map(|(role,bytes)|(role.clone(),STANDARD.encode(bytes))).collect::<BTreeMap<_,_>>(),
        "timeout_seconds":invocation.instrument.timeout_seconds});
    // Transport bytes have their own 24 MiB bound; the daemon record codec's
    // 1 MiB ceiling does not apply to the encoded owned-input packet. The small
    // canonical journal below binds these original bytes by hash and size.
    let bytes =
        serde_json::to_vec(&input).map_err(|_| invalid("tiny bridge input cannot encode"))?;
    if bytes.len() > MAX_RESULT {
        return Err(invalid("tiny bridge input document exceeds bound"));
    }
    Ok(bytes)
}

fn launch_journal(
    invocation: &TinyInvocation,
    binding: &ExecutionBinding,
    packet: &[u8],
) -> Result<Vec<u8>, LabError> {
    let execution: ExecutionData = serde_json::from_value(invocation.ticket.execution.data.clone())
        .map_err(|_| invalid("tiny journal execution binding invalid"))?;
    let attempt: AttemptData = serde_json::from_value(invocation.ticket.attempt.data.clone())
        .map_err(|_| invalid("tiny journal attempt binding invalid"))?;
    // Deliberately omit mutable attempt status, collection, ledger and entity
    // versions. Collection-only reconstruction retains the same immutable facts.
    lab_core::canonical_record_bytes(&json!({"schema_version":1,"kind":"tiny_launch_journal_v1",
        "execution_binding":binding,"investigation_id":execution.scientific_owner()?,"scope_id":execution.scope_id,
        "scope_sha256":execution.scope_sha256,"plan_sha256":execution.plan_sha256,"budget_id":execution.budget_id,
        "specification_sha256":execution.specification_sha256,"instrument_sha256":execution.instrument_sha256,
        "request_sha256":execution.request_sha256,"resource_class":execution.resource_class,
        "first_attempt_id":execution.first_attempt_id,"replication_of":execution.replication_of,
        "grant_bindings":execution.grant_bindings,"recovery_reason":attempt.recovery_reason,
        "adapter_release_sha256":invocation.instrument.adapter_release_sha256,
        "instrument":invocation.instrument,"input_packet_sha256":sha(packet),"input_packet_bytes":packet.len()}))
}

#[cfg(test)]
thread_local! {
    static ACTIVITY_LOCK_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // Deterministic clock substitute at the final spawn gate, test build only.
    static EXPIRE_BEFORE_SPAWN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn require_fresh_start(deadline: Instant, now: Instant) -> Result<(), LabError> {
    if now >= deadline {
        return Err(uncertain(
            "tiny start deadline expired; consumed obligation remains unresolved",
        ));
    }
    Ok(())
}

fn check_before_spawn(deadline: Instant) -> Result<(), LabError> {
    let now = Instant::now();
    #[cfg(test)]
    let now = EXPIRE_BEFORE_SPAWN.with(|expired| if expired.get() { deadline } else { now });
    require_fresh_start(deadline, now)
}

/// Held until verification finishes. Never create or alter the lock file on a
/// read/reconciliation path. Python and its children share the same flock.
fn inactive_lock(path: &Path) -> Result<File, LabError> {
    #[cfg(test)]
    ACTIVITY_LOCK_ATTEMPTS.with(|count| count.set(count.get() + 1));
    resolved(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| unavailable("tiny activity lock unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| unavailable("tiny activity lock metadata unavailable"))?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.len() != 0
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(uncertain("tiny activity lock is not the owned empty lock"));
    }
    // SAFETY: file owns an open descriptor throughout this operation.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(uncertain("tiny bridge or descendant may still be active"));
    }
    let current =
        fs::symlink_metadata(path).map_err(|_| unavailable("tiny activity lock vanished"))?;
    if current.dev() != metadata.dev()
        || current.ino() != metadata.ino()
        || current.nlink() != 1
        || current.file_type().is_symlink()
    {
        return Err(uncertain("tiny activity lock identity changed"));
    }
    Ok(file)
}

fn bounded_text(value: &str, max: usize) -> Result<(), LabError> {
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(invalid("tiny adapter metadata text is invalid"));
    }
    Ok(())
}
fn resolved(path: &Path) -> Result<(), LabError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid("tiny adapter path must be absolute and resolved"));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)
            .map_err(|_| unavailable("tiny adapter path unavailable"))?;
        if metadata.file_type().is_symlink() {
            return Err(invalid("tiny adapter path contains a symbolic link"));
        }
    }
    Ok(())
}
fn private_dir(path: &Path) -> Result<(), LabError> {
    resolved(path)?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| unavailable("tiny work directory unavailable"))?;
    // SAFETY: geteuid has no arguments or memory effects.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err(invalid("tiny work directory must be owner-private 0700"));
    }
    Ok(())
}
fn regular(path: &Path, limit: usize, private: bool) -> Result<Vec<u8>, LabError> {
    resolved(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| unavailable("tiny adapter file unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| unavailable("tiny adapter metadata unavailable"))?;
    let owner = unsafe { libc::geteuid() };
    let mode = metadata.permissions().mode() & 0o777;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.len() > limit as u64
        || (private && (metadata.uid() != owner || mode != 0o600))
        || (!private && ((metadata.uid() != owner && metadata.uid() != 0) || mode & 0o022 != 0))
    {
        return Err(invalid(
            "tiny adapter file is not a bounded owned regular file",
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable("tiny adapter read failed"))?;
    if bytes.len() > limit || bytes.len() as u64 != metadata.len() {
        return Err(invalid("tiny adapter file changed or exceeded bound"));
    }
    Ok(bytes)
}
fn new_dir(path: &Path) -> Result<(), LabError> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| uncertain("tiny attempt workspace already exists or cannot be created"))?;
    private_dir(path)?;
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<File, LabError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| unavailable("tiny private staging failed"))?;
    file.write_all(bytes)
        .map_err(|_| unavailable("tiny private staging write failed"))?;
    file.sync_all()
        .map_err(|_| uncertain("tiny staging durability is uncertain"))?;
    Ok(file)
}
fn sync_dir(path: &Path) -> Result<(), LabError> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| uncertain("tiny workspace durability is uncertain"))
}
fn attempt_name(generation: &str, command_id: &str) -> Result<String, LabError> {
    lab_core::validate_id(generation)?;
    lab_core::validate_id(command_id)?;
    Ok(sha(&lab_core::canonical_record_bytes(
        &json!({"schema_version":1,"domain":"1sesh.tiny.local-attempt.v1","authority_generation":generation,"consumption_command_id":command_id}),
    )?))
}

impl TinyAdapter {
    pub fn load(config_path: &Path) -> Result<Self, LabError> {
        let loaded = lab_store::tiny_release::LoadedRelease::load(config_path)?;
        let (config_sha256, release, work_root, sources) = loaded.into_parts();
        Ok(Self {
            config_sha256,
            release,
            work_root,
            target: TinyTarget::Local(Arc::new(sources)),
        })
    }
    #[cfg(test)]
    fn local_test_sources(&self) -> &BTreeMap<String, Vec<u8>> {
        match &self.target {
            TinyTarget::Local(sources) => sources,
            _ => panic!("expected local fixture"),
        }
    }

    pub(crate) fn is_fixed_host(&self) -> bool {
        matches!(self.target, TinyTarget::FixedHost { .. })
    }

    /// Primary model/training release; the prospective evaluator cannot produce a model.
    pub fn release_sha256(&self) -> &str {
        &self.release.release_sha256
    }

    pub(super) fn evaluation_release_sha256(&self) -> &str {
        if let TinyTarget::FixedHost { host: fixed::Host::Mixed { draw_release, .. }, .. } = &self.target {
            return &draw_release.release_sha256;
        }
        self.release_sha256()
    }

    pub(super) fn release_for(&self, digest: &str) -> Result<&Release, LabError> {
        if self.release.release_sha256 == digest {
            return Ok(&self.release);
        }
        if let TinyTarget::FixedHost {host: fixed::Host::Mixed {draw_release, ..}, ..} = &self.target {
            if draw_release.release_sha256 == digest {
                return Ok(draw_release);
            }
        }
        Err(uncertain("tiny instrument does not bind a configured adapter release"))
    }

    pub(super) fn check_selection(&self, instrument: &tiny::TinyInstrument, raw: &[u8])
        -> Result<(), LabError> {
        let release = self.release_for(&instrument.adapter_release_sha256)?;
        if let TinyTarget::FixedHost {host: fixed::Host::Mixed { .. }, ..} = &self.target {
            let document = serde_json::to_vec(release).map_err(|_| invalid("tiny release cannot encode"))?;
            let info = tiny::validate_request_for_release(instrument, raw, &document)?;
            let limit = match (release.schema_version, info.operation.as_str()) {
                (1, "initialize" | "train" | "fork") => 180,
                (2, "evaluate") => 60,
                _ => return Err(invalid("operation is outside the mixed sender profile")),
            };
            if instrument.timeout_seconds > limit {
                return Err(invalid("timeout exceeds mixed sender profile"));
            }
        }
        Ok(())
    }

    pub fn config_sha256(&self) -> &str {
        &self.config_sha256
    }

    fn validate_invocation(
        &self,
        invocation: &TinyInvocation,
    ) -> Result<ExecutionBinding, LabError> {
        self.check_selection(&invocation.instrument, &invocation.request_bytes)?;
        let binding = execution_binding(invocation)?;
        let execution: ExecutionData =
            serde_json::from_value(invocation.ticket.execution.data.clone())
                .map_err(|_| invalid("tiny invocation execution binding invalid"))?;
        let request = tiny::validate_request(&invocation.instrument, &invocation.request_bytes)?;
        if request.request_sha256 != execution.request_sha256 {
            return Err(invalid("tiny invocation request identity differs"));
        }
        if !invocation
            .instrument
            .outputs
            .iter()
            .any(|slot| slot.slot == "adapter_result" && slot.required_on_success)
        {
            return Err(invalid(
                "tiny instrument must retain adapter_result provenance",
            ));
        }
        let expected: BTreeSet<_> = invocation
            .instrument
            .inputs
            .iter()
            .map(|input| input.role.as_str())
            .collect();
        if expected != invocation.input_blobs.keys().map(String::as_str).collect() {
            return Err(invalid("tiny input role closure differs"));
        }
        let mut total = invocation.request_bytes.len();
        for input in &invocation.instrument.inputs {
            let bytes = &invocation.input_blobs[&input.role];
            if bytes.len() as u64 != input.size_bytes || sha(bytes) != input.artifact_sha256 {
                return Err(invalid("tiny owned input identity differs"));
            }
            total = total
                .checked_add(bytes.len())
                .ok_or_else(|| invalid("tiny decoded input bound exceeded"))?;
        }
        if total > MAX_OWNED {
            return Err(invalid("tiny request and inputs exceed bridge bound"));
        }
        Ok(binding)
    }

    pub fn run(&self, invocation: TinyInvocation) -> Result<LocalReport, LabError> {
        let start_deadline = invocation
            .start_deadline
            .ok_or_else(|| invalid("tiny launch requires the original consumed start deadline"))?;
        require_fresh_start(start_deadline, Instant::now())?;
        let binding = self.validate_invocation(&invocation)?;
        let sources = match &self.target {
            TinyTarget::FixedHost { supervisor_sha256, host } => {
                return self.fixed_exchange(&invocation, &binding, supervisor_sha256, host, Some(start_deadline));
            }
            TinyTarget::Local(sources) => sources,
        };
        private_dir(&self.work_root)?;
        if sha(&regular(
            Path::new(&self.release.executable),
            MAX_INTERPRETER,
            false,
        )?) != self.release.interpreter_sha256
        {
            return Err(uncertain("tiny interpreter changed before launch"));
        }
        let root = self.work_root.join(attempt_name(
            &invocation.ticket.authority_generation,
            &invocation.ticket.consumption_command_id,
        )?);
        new_dir(&root)?;
        sync_dir(&self.work_root)?;
        for name in ["source", "home", "tmp", "bridge"] {
            new_dir(&root.join(name))?;
        }
        let source = root.join("source");
        let package = source.join("research_lab");
        new_dir(&package)?;
        new_dir(&package.join("backends"))?;
        for (name, bytes) in sources.iter() {
            drop(write_new(&package.join(name), bytes)?);
        }
        sync_dir(&package.join("backends"))?;
        sync_dir(&package)?;
        sync_dir(&source)?;
        let bytes = input_packet(&invocation, &self.release, &binding)?;
        let bridge = root.join("bridge");
        drop(write_new(&bridge.join("input.json"), &bytes)?);
        drop(write_new(&bridge.join("activity.lock"), &[])?);
        sync_dir(&bridge)?;
        // Write once and fsync before any process is spawned. A partial or
        // missing journal is never repaired or treated as proof of no effect.
        drop(write_new(
            &root.join("launch.json"),
            &launch_journal(&invocation, &binding, &bytes)?,
        )?);
        let stdout = write_new(&root.join("bridge.stdout"), &[])?;
        let stderr = write_new(&root.join("bridge.stderr"), &[])?;
        sync_dir(&root)?;
        let executable = Path::new(&self.release.executable);
        let executable_parent = executable
            .parent()
            .ok_or_else(|| invalid("tiny executable parent unavailable"))?;
        let mut process = Command::new(executable);
        process
            .args(["-I", "-B", "-c", BOOTSTRAP])
            .arg(&source)
            .arg("run")
            .arg(&bridge)
            .current_dir(&root)
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", executable_parent.display()),
            )
            .env("HOME", root.join("home"))
            .env("TMPDIR", root.join("tmp"))
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("OMP_NUM_THREADS", "2")
            .env("MKL_NUM_THREADS", "2")
            .env("OPENBLAS_NUM_THREADS", "2")
            .env("NUMEXPR_NUM_THREADS", "2")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        // Copying and syncing inputs does not renew the consumed permission.
        // Failure here retains the staged journal and the unresolved obligation.
        check_before_spawn(start_deadline)?;
        let mut child = process
            .spawn()
            .map_err(|_| uncertain("tiny bridge launch failed; workspace retained"))?;
        let deadline = Instant::now()
            + Duration::from_secs(u64::from(invocation.instrument.timeout_seconds) + 10);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(uncertain(
                        "tiny bridge wait failed; external outcome unresolved",
                    ));
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(uncertain(
                    "tiny bridge timed out; descendant outcome unresolved",
                ));
            }
            thread::sleep(Duration::from_millis(25));
        };
        if !status.success() {
            return Err(uncertain("tiny bridge exited without qualified completion"));
        }
        self.reconcile(invocation)
    }

    /// Read-only collection of an already consumed attempt. This cannot create
    /// a workspace, launch a process, acquire dispatch authority or repair files.
    pub fn reconcile(&self, invocation: TinyInvocation) -> Result<LocalReport, LabError> {
        let binding = self.validate_invocation(&invocation)?;
        let sources = match &self.target {
            TinyTarget::FixedHost { supervisor_sha256, host } => {
                return self.fixed_exchange(&invocation, &binding, supervisor_sha256, host, None);
            }
            TinyTarget::Local(sources) => sources,
        };
        private_dir(&self.work_root)?;
        let root = self.work_root.join(attempt_name(
            &binding.authority_generation,
            &binding.consumption_command_id,
        )?);
        private_dir(&root)?;
        let bridge = root.join("bridge");
        private_dir(&bridge)?;
        // The bridge itself acquires this lock nonblocking during startup.
        // Never compete with it until its durable write-once terminal result
        // already exists and qualifies for this exact consumed attempt.
        let result_path = bridge.join("result.json");
        let preliminary = regular(&result_path, MAX_RESULT, true)?;
        result_report(
            &preliminary,
            &binding,
            &sha(&invocation.request_bytes),
            &self.release.release_sha256,
            &invocation.instrument,
        )?;
        let _inactive = inactive_lock(&bridge.join("activity.lock"))?;
        let packet = input_packet(&invocation, &self.release, &binding)?;
        if regular(&root.join("launch.json"), MAX_CONFIG, true)?
            != launch_journal(&invocation, &binding, &packet)?
        {
            return Err(uncertain("tiny retained launch journal differs"));
        }
        if regular(&bridge.join("input.json"), MAX_RESULT, true)? != packet {
            return Err(uncertain("tiny retained input packet differs"));
        }
        let expected_claim = lab_core::canonical_record_bytes(&json!({"schema_version":1,
            "request_sha256":sha(&invocation.request_bytes),"release_sha256":self.release.release_sha256,
            "execution_binding":binding}))?;
        if regular(&bridge.join("bridge.claim"), MAX_CONFIG, true)? != expected_claim {
            return Err(uncertain("tiny bridge claim differs from consumed attempt"));
        }
        let package = root.join("source").join("research_lab");
        for (name, expected) in sources.iter() {
            if regular(&package.join(name), MAX_SOURCE, true)? != *expected {
                return Err(uncertain("tiny retained source capsule differs"));
            }
        }
        let _ = regular(&root.join("bridge.stdout"), MAX_LOG, true)?;
        let _ = regular(&root.join("bridge.stderr"), MAX_LOG, true)?;
        let raw = regular(&result_path, MAX_RESULT, true)?;
        if raw != preliminary {
            return Err(uncertain(
                "tiny write-once result changed during reconciliation",
            ));
        }
        result_report(
            &raw,
            &binding,
            &sha(&invocation.request_bytes),
            &self.release.release_sha256,
            &invocation.instrument,
        )
    }
}

fn result_report(
    raw: &[u8],
    binding: &ExecutionBinding,
    request_sha256: &str,
    release_sha256: &str,
    instrument: &tiny::TinyInstrument,
) -> Result<LocalReport, LabError> {
    if raw.is_empty() || raw.len() > MAX_RESULT {
        return Err(uncertain("tiny result document exceeds bound"));
    }
    let result: BridgeResult = serde_json::from_slice(raw)
        .map_err(|_| uncertain("tiny result schema or fields invalid"))?;
    if result.schema_version != 1
        || result.execution_binding != *binding
        || result.request_sha256 != request_sha256
        || result.release_sha256 != release_sha256
        || result.model_accepted
        || result.scientific_validity_established
        || result.local_cost_nano_usd != 0
        || result.elapsed_ns > i64::MAX as u64
        || result.artifacts.len() > 16
        || result.child_reaped && !result.child_started
        || result.checker_reaped && !result.checker_started
        || result.child_started && !result.child_reaped
        || result.checker_started && !result.checker_reaped
        || result.checker_started && !result.child_reaped
        || result.structural_load_verified && !(result.checker_started && result.checker_reaped)
        || result.output_manifest_verified && !result.child_reaped
        || result.outcome == BridgeOutcome::Uncertain
    {
        return Err(uncertain(
            "tiny result is unbound, uncertain or asserts unsupported acceptance",
        ));
    }
    if let Some(code) = &result.diagnostic_code {
        lab_core::validate_id(code).map_err(|_| uncertain("tiny diagnostic identity invalid"))?;
    }
    if let Some(manifest) = &result.manifest_sha256 {
        lab_core::validate_digest(manifest)
            .map_err(|_| uncertain("tiny manifest identity invalid"))?;
    }
    if result.output_manifest_verified && result.manifest_sha256.is_none() {
        return Err(uncertain(
            "tiny manifest verification has no bound artifact",
        ));
    }
    if result.outcome == BridgeOutcome::Completed
        && !(result.child_started
            && result.child_reaped
            && result.checker_started
            && result.checker_reaped
            && result.output_manifest_verified)
    {
        return Err(uncertain(
            "tiny completion lacks producer/checker/manifest evidence",
        ));
    }
    let slots: BTreeMap<_, _> = instrument
        .outputs
        .iter()
        .map(|slot| (slot.slot.as_str(), slot))
        .collect();
    let mut names = BTreeSet::new();
    let mut outputs = Vec::new();
    let mut metadata = Vec::new();
    let mut total = 0usize;
    for artifact in &result.artifacts {
        lab_core::validate_id(&artifact.name)
            .map_err(|_| uncertain("tiny artifact name invalid"))?;
        lab_core::validate_digest(&artifact.sha256)
            .map_err(|_| uncertain("tiny artifact hash invalid"))?;
        bounded_text(&artifact.media_type, 200)?;
        bounded_text(&artifact.visibility, 200)?;
        if artifact.name == "adapter_result"
            || !names.insert(artifact.name.as_str())
            || artifact.size_bytes > MAX_OWNED as u64
            || artifact.content_base64.len() > ((MAX_OWNED + 2) / 3) * 4
        {
            return Err(uncertain("tiny artifact name or byte bound invalid"));
        }
        let bytes = STANDARD
            .decode(&artifact.content_base64)
            .map_err(|_| uncertain("tiny artifact base64 invalid"))?;
        if STANDARD.encode(&bytes) != artifact.content_base64
            || bytes.len() as u64 != artifact.size_bytes
            || sha(&bytes) != artifact.sha256
        {
            return Err(uncertain(
                "tiny artifact bytes do not match retained identity",
            ));
        }
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| uncertain("tiny output aggregate overflow"))?;
        let slot = slots
            .get(artifact.name.as_str())
            .ok_or_else(|| uncertain("tiny result has an undeclared output slot"))?;
        if total > MAX_OWNED || bytes.len() as u64 > slot.maximum_bytes {
            return Err(uncertain("tiny output exceeds admitted slot bounds"));
        }
        metadata.push(json!({"name":artifact.name,"sha256":artifact.sha256,"size_bytes":artifact.size_bytes,"media_type":artifact.media_type,"visibility":artifact.visibility}));
        outputs.push(OwnedOutput {
            slot: artifact.name.clone(),
            bytes,
        });
    }
    if result.output_manifest_verified
        && !result.artifacts.iter().any(|artifact| {
            artifact.name == "manifest"
                && Some(artifact.sha256.as_str()) == result.manifest_sha256.as_deref()
        })
    {
        return Err(uncertain("tiny verified manifest was not delivered"));
    }
    if result.outcome == BridgeOutcome::Completed
        && instrument.outputs.iter().any(|slot| {
            slot.required_on_success
                && slot.slot != "adapter_result"
                && !names.contains(slot.slot.as_str())
        })
    {
        return Err(uncertain("tiny result omits a required output"));
    }
    let receipt = json!({"schema_version":1,"kind":"tiny_adapter_result_v1","execution_binding":result.execution_binding,"original_result_sha256":sha(raw),"request_sha256":result.request_sha256,"release_sha256":result.release_sha256,"manifest_sha256":result.manifest_sha256,
        "outcome":result.outcome,"diagnostic_code":result.diagnostic_code,"child_started":result.child_started,"child_reaped":result.child_reaped,"checker_started":result.checker_started,"checker_reaped":result.checker_reaped,
        "structural_load_verified":result.structural_load_verified,"output_manifest_verified":result.output_manifest_verified,"model_accepted":false,"scientific_validity_established":false,"elapsed_ns":result.elapsed_ns,"local_cost_nano_usd":0,"artifacts":metadata});
    let receipt = lab_core::canonical_record_bytes(&receipt)?;
    let slot = slots
        .get("adapter_result")
        .ok_or_else(|| uncertain("tiny instrument omits adapter result provenance"))?;
    total = total
        .checked_add(receipt.len())
        .ok_or_else(|| uncertain("tiny output aggregate overflow"))?;
    if receipt.len() as u64 > slot.maximum_bytes || total > MAX_OWNED {
        return Err(uncertain("tiny provenance exceeds admitted output bounds"));
    }
    outputs.push(OwnedOutput {
        slot: "adapter_result".into(),
        bytes: receipt,
    });
    let outcome = match result.outcome {
        BridgeOutcome::Completed => LocalOutcome::Completed,
        BridgeOutcome::Failed => LocalOutcome::Failed,
        BridgeOutcome::Refused => LocalOutcome::Refused,
        BridgeOutcome::Uncertain => unreachable!(),
    };
    Ok(LocalReport {
        outcome,
        outputs,
        diagnostic_code: result.diagnostic_code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    pub(super) fn binding() -> ExecutionBinding {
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

    fn release() -> Release {
        let mut release = Release {
            schema_version: 1,
            adapter: "rust_tiny_local_v1".into(),
            executable: "/qualified/python".into(),
            python: "3.12 generated fixture — Unicode metadata".into(),
            interpreter_sha256: sha(b"interpreter"),
            torch_version: "fixture".into(),
            numpy_version: "fixture".into(),
            source_sha256: SOURCE_FILES
                .into_iter()
                .map(|name| (name.into(), sha(name.as_bytes())))
                .collect(),
            release_sha256: "0".repeat(64),
        };
        let mut value = serde_json::to_value(&release).unwrap();
        value.as_object_mut().unwrap().remove("release_sha256");
        release.release_sha256 = sha(&lab_core::canonical_record_bytes(&value).unwrap());
        release
    }
    fn instrument() -> tiny::TinyInstrument {
        tiny::TinyInstrument {
            schema_version: 1,
            profile: tiny::PROFILE.into(),
            adapter_release_sha256: "a".repeat(64),
            timeout_seconds: 1,
            inputs: vec![tiny::TinyInput {
                role: "training_data".into(),
                artifact_sha256: sha(b"input"),
                size_bytes: 5,
                grant_id: "input".into(),
            }],
            outputs: vec![
                tiny::TinyOutput {
                    slot: "manifest".into(),
                    maximum_bytes: 1024,
                    required_on_success: true,
                },
                tiny::TinyOutput {
                    slot: "checkpoint_0".into(),
                    maximum_bytes: 1024,
                    required_on_success: true,
                },
                tiny::TinyOutput {
                    slot: "adapter_result".into(),
                    maximum_bytes: 8192,
                    required_on_success: true,
                },
            ],
        }
    }
    fn result() -> Value {
        json!({"schema_version":1,"execution_binding":binding(),"request_sha256":"1".repeat(64),"release_sha256":"a".repeat(64),"manifest_sha256":sha(b"manifest"),"outcome":"completed","diagnostic_code":null,
            "child_started":true,"child_reaped":true,"checker_started":true,"checker_reaped":true,"structural_load_verified":true,"output_manifest_verified":true,
            "model_accepted":false,"scientific_validity_established":false,"elapsed_ns":12,"local_cost_nano_usd":0,
            "artifacts":[{"name":"manifest","sha256":sha(b"manifest"),"size_bytes":8,"media_type":"application/json","visibility":"evidence","content_base64":STANDARD.encode(b"manifest")},
                {"name":"checkpoint_0","sha256":sha(b"weights"),"size_bytes":7,"media_type":"application/x-pytorch","visibility":"model","content_base64":STANDARD.encode(b"weights")}]})
    }
    fn report(value: &Value) -> Result<LocalReport, LabError> {
        result_report(
            &serde_json::to_vec(value).unwrap(),
            &binding(),
            &"1".repeat(64),
            &"a".repeat(64),
            &instrument(),
        )
    }

    pub(super) fn invocation(release: &Release) -> TinyInvocation {
        let mut instrument = instrument();
        instrument.adapter_release_sha256 = release.release_sha256.clone();
        instrument.inputs.push(tiny::TinyInput {
            role: "checkpoint".into(),
            artifact_sha256: sha(b"weights"),
            size_bytes: 7,
            grant_id: "checkpoint".into(),
        });
        let request = serde_json::to_vec(&json!({"schema_version":1,"backend":tiny::BACKEND,"operation":"train",
            "files":instrument.inputs.iter().map(|i|json!({"name":i.role,"path":format!("{}.artifact",i.role),"sha":i.artifact_sha256})).collect::<Vec<_>>(),
            "parameters":{"updates":1,"learning_rate":0.001}})).unwrap();
        let execution = lab_core::Entity {
            key: "execution:execution".into(),
            version: 4,
            kind: "execution".into(),
            data: json!({"execution_id":"execution","investigation_id":"investigation","scope_id":"scope",
                "scope_sha256":"2".repeat(64),"plan_sha256":"3".repeat(64),"budget_id":"budget",
                "specification_sha256":"4".repeat(64),"instrument_sha256":"5".repeat(64),"request_sha256":sha(&request),
                "resource_class":"cpu","reservation_nano_usd":0,"first_attempt_id":"attempt","current_attempt_id":"attempt",
                "first_collection_id":null,"hard_conflict":false,"replication_of":null,"grant_bindings":[],
                "ledger":{"id":"execution","original_reservation_nano_usd":0,"nominal_reservation_nano_usd":0,
                    "settled_spend_nano_usd":0,"status":"uncertain","needs_reconciliation":true,"accepted_result_id":null,
                    "attempts":[{"id":"attempt","reservation_nano_usd":0,"status":"uncertain","settled":false,"known_cost_nano_usd":null}]}}),
        };
        let attempt = lab_core::Entity {
            key: "attempt:attempt".into(),
            version: 3,
            kind: "attempt".into(),
            data: json!({"attempt_id":"attempt","execution_id":"execution","status":"start_consumed","worker_id":"worker",
                "consumption_command_id":"consume","collection_id":null,"recovery_reason":null}),
        };
        TinyInvocation {
            ticket: lab_store::execution::StartTicket {
                schema_version: 1,
                operating_policy: None,
                authority_generation: "generation".into(),
                attempt_id: "attempt".into(),
                worker_id: "worker".into(),
                consumption_command_id: "consume".into(),
                consumption_sequence: 7,
                attempt,
                execution,
            },
            request_bytes: request,
            instrument,
            input_blobs: BTreeMap::from([
                ("training_data".into(), b"input".to_vec()),
                ("checkpoint".into(), b"weights".to_vec()),
            ]),
            start_deadline: None,
            resource_guard: None,
        }
    }

    /// Generated terminal fixture only: no interpreter, training or store is
    /// invoked. Integration tests separately exercise the genuine producer.
    fn retained_fixture(base: &Path) -> (TinyAdapter, PathBuf) {
        let work = base.join("work");
        new_dir(&work).unwrap();
        let adapter = TinyAdapter {
            config_sha256: "f".repeat(64),
            release: release(),
            work_root: work.clone(),
            target: TinyTarget::Local(Arc::new(
                SOURCE_FILES
                    .into_iter()
                    .map(|name| (name.into(), name.as_bytes().to_vec()))
                    .collect(),
            )),
        };
        let invocation = invocation(&adapter.release);
        let binding = execution_binding(&invocation).unwrap();
        let root = work.join(
            attempt_name(
                &binding.authority_generation,
                &binding.consumption_command_id,
            )
            .unwrap(),
        );
        new_dir(&root).unwrap();
        let bridge = root.join("bridge");
        new_dir(&bridge).unwrap();
        new_dir(&root.join("source")).unwrap();
        let package = root.join("source/research_lab");
        new_dir(&package).unwrap();
        new_dir(&package.join("backends")).unwrap();
        for (name, bytes) in adapter.local_test_sources().iter() {
            drop(write_new(&package.join(name), bytes).unwrap());
        }
        let packet = input_packet(&invocation, &adapter.release, &binding).unwrap();
        drop(write_new(&bridge.join("input.json"), &packet).unwrap());
        drop(write_new(&bridge.join("activity.lock"), &[]).unwrap());
        drop(
            write_new(
                &root.join("launch.json"),
                &launch_journal(&invocation, &binding, &packet).unwrap(),
            )
            .unwrap(),
        );
        let claim = lab_core::canonical_record_bytes(
            &json!({"schema_version":1,"request_sha256":sha(&invocation.request_bytes),
            "release_sha256":adapter.release.release_sha256,"execution_binding":binding}),
        )
        .unwrap();
        drop(write_new(&bridge.join("bridge.claim"), &claim).unwrap());
        let mut output = result();
        output["request_sha256"] = json!(sha(&invocation.request_bytes));
        output["release_sha256"] = json!(adapter.release.release_sha256);
        drop(
            write_new(
                &bridge.join("result.json"),
                &serde_json::to_vec(&output).unwrap(),
            )
            .unwrap(),
        );
        drop(write_new(&root.join("bridge.stdout"), &[]).unwrap());
        drop(write_new(&root.join("bridge.stderr"), &[]).unwrap());
        (adapter, root)
    }

    fn unstarted_fixture(base: &Path) -> TinyAdapter {
        let work = base.join("unstarted");
        new_dir(&work).unwrap();
        let executable = base.join("unstarted-interpreter");
        // Deliberately inert. The final-gate test must fail on expiry before
        // trying to execute this file, not on a process-launch error.
        drop(write_new(&executable, b"inert interpreter fixture").unwrap());
        let mut selected = release();
        selected.executable = executable.to_str().unwrap().into();
        selected.interpreter_sha256 = sha(b"inert interpreter fixture");
        let mut value = serde_json::to_value(&selected).unwrap();
        value.as_object_mut().unwrap().remove("release_sha256");
        selected.release_sha256 = sha(&lab_core::canonical_record_bytes(&value).unwrap());
        TinyAdapter {
            config_sha256: "f".repeat(64),
            release: selected,
            work_root: work,
            target: TinyTarget::Local(Arc::new(
                SOURCE_FILES
                    .into_iter()
                    .map(|name| (name.into(), name.as_bytes().to_vec()))
                    .collect(),
            )),
        }
    }

    #[test]
    fn collection_only_or_expired_invocation_cannot_begin_tiny_staging() {
        let temp = tempfile::tempdir().unwrap();
        let adapter = unstarted_fixture(&temp.path().canonicalize().unwrap());
        let missing = adapter.run(invocation(&adapter.release)).err().unwrap();
        assert!(missing
            .to_string()
            .contains("original consumed start deadline"));
        let mut expired = invocation(&adapter.release);
        expired.start_deadline = Some(Instant::now() - Duration::from_secs(1));
        let rejected = adapter.run(expired).err().unwrap();
        assert!(rejected.to_string().contains("start deadline expired"));
        assert_eq!(fs::read_dir(&adapter.work_root).unwrap().count(), 0);
    }

    #[test]
    fn expiry_after_durable_staging_refuses_spawn_and_retains_consumed_workspace() {
        let temp = tempfile::tempdir().unwrap();
        let adapter = unstarted_fixture(&temp.path().canonicalize().unwrap());
        let mut selected = invocation(&adapter.release);
        selected.start_deadline = Some(Instant::now() + Duration::from_secs(30));
        let root = adapter.work_root.join(
            attempt_name(
                &selected.ticket.authority_generation,
                &selected.ticket.consumption_command_id,
            )
            .unwrap(),
        );
        EXPIRE_BEFORE_SPAWN.with(|expired| expired.set(true));
        let rejected = adapter.run(selected).err();
        EXPIRE_BEFORE_SPAWN.with(|expired| expired.set(false));
        assert!(rejected
            .unwrap()
            .to_string()
            .contains("start deadline expired"));
        assert!(root.join("launch.json").is_file());
        assert!(root.join("bridge/input.json").is_file());
        assert_eq!(fs::metadata(root.join("bridge.stdout")).unwrap().len(), 0);
        assert!(!root.join("bridge/bridge.claim").exists());
        assert!(!root.join("bridge/result.json").exists());
        // Existing reconciliation does not convert this staged, unobserved
        // attempt into completion or repair it; a new deadline cannot replay it.
        assert!(adapter.reconcile(invocation(&adapter.release)).is_err());
        let mut repeated = invocation(&adapter.release);
        repeated.start_deadline = Some(Instant::now() + Duration::from_secs(30));
        let refused = adapter.run(repeated).err().unwrap();
        assert!(refused.to_string().contains("workspace already exists"));
        assert_eq!(fs::read_dir(&adapter.work_root).unwrap().count(), 1);
    }

    #[test]
    fn start_deadline_boundary_is_strict_and_never_renewed() {
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(require_fresh_start(deadline, deadline - Duration::from_nanos(1)).is_ok());
        assert!(require_fresh_start(deadline, deadline).is_err());
        assert!(require_fresh_start(deadline, deadline + Duration::from_nanos(1)).is_err());
    }

    #[test]
    fn result_execution_binding_rejects_other_attempt_worker_generation_and_consumption() {
        for (field, value) in [
            ("authority_generation", json!("other")),
            ("execution_id", json!("other")),
            ("attempt_id", json!("other")),
            ("worker_id", json!("other")),
            ("consumption_command_id", json!("other")),
            ("consumption_sequence", json!(8)),
            ("operating_policy_sha256", json!("a".repeat(64))),
            ("schema_version", json!(2)),
        ] {
            let mut altered = result();
            altered["execution_binding"][field] = value;
            assert!(report(&altered).is_err(), "{field}");
        }
        let mut missing = result();
        missing.as_object_mut().unwrap().remove("execution_binding");
        assert!(report(&missing).is_err());
    }

    #[test]
    fn schema_two_release_cannot_emit_a_legacy_evaluation_packet() {
        let corpus: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../lab-core/src/evaluation/python_fixture.json"
        )).unwrap();
        let release: Release = serde_json::from_value(corpus["release"].clone()).unwrap();
        let mut invocation = invocation(&release);
        let mut request = corpus["request"].clone();
        for key in lab_core::evaluation::prospective::EXTENSION {
            request["parameters"].as_object_mut().unwrap().remove(key);
        }
        invocation.request_bytes = serde_json::to_vec(&request).unwrap();
        invocation.instrument.inputs = request["files"].as_array().unwrap().iter().map(|f| {
            let role = f["name"].as_str().unwrap();
            tiny::TinyInput { role: role.into(), artifact_sha256: f["sha"].as_str().unwrap().into(),
                size_bytes: 1, grant_id: format!("input_{role}") }
        }).collect();
        assert!(tiny::validate_request(&invocation.instrument, &invocation.request_bytes).is_ok());
        let binding = execution_binding(&invocation).unwrap();
        assert!(input_packet(&invocation, &release, &binding).is_err());
    }

    #[test]
    fn journal_ignores_mutable_status_but_binds_input_and_immutable_attribution() {
        let release = release();
        let mut invocation = invocation(&release);
        let binding = execution_binding(&invocation).unwrap();
        let packet = input_packet(&invocation, &release, &binding).unwrap();
        let original = launch_journal(&invocation, &binding, &packet).unwrap();
        invocation.ticket.attempt.version += 1;
        invocation.ticket.execution.version += 1;
        invocation.ticket.attempt.data["status"] = json!("completed");
        invocation.ticket.attempt.data["collection_id"] = json!("collection");
        invocation.ticket.execution.data["first_collection_id"] = json!("collection");
        assert_eq!(execution_binding(&invocation).unwrap(), binding);
        assert_eq!(
            launch_journal(&invocation, &binding, &packet).unwrap(),
            original
        );
        assert_ne!(
            launch_journal(&invocation, &binding, b"different packet").unwrap(),
            original
        );
        invocation.ticket.execution.data["plan_sha256"] = json!("9".repeat(64));
        assert_ne!(
            launch_journal(&invocation, &binding, &packet).unwrap(),
            original
        );
    }

    #[test]
    fn early_reconciliation_never_contends_for_the_bridge_startup_lock() {
        let temp = tempfile::tempdir().unwrap();
        let (adapter, root) = retained_fixture(&temp.path().canonicalize().unwrap());
        let result_path = root.join("bridge/result.json");
        let original = fs::read(&result_path).unwrap();
        // Prepared bridge input and lock exist, but no bridge has claimed or
        // published. Test instrumentation counts actual calls to the locking
        // helper, rather than merely observing that a lock is free afterward.
        fs::remove_file(&result_path).unwrap();
        fs::remove_file(root.join("bridge/bridge.claim")).unwrap();
        fs::remove_file(root.join("launch.json")).unwrap();
        ACTIVITY_LOCK_ATTEMPTS.with(|count| count.set(0));
        assert!(adapter.reconcile(invocation(&adapter.release)).is_err());
        ACTIVITY_LOCK_ATTEMPTS.with(|count| assert_eq!(count.get(), 0));
        assert!(!result_path.exists());

        drop(write_new(&result_path, b"{}").unwrap());
        assert!(adapter.reconcile(invocation(&adapter.release)).is_err());
        ACTIVITY_LOCK_ATTEMPTS.with(|count| assert_eq!(count.get(), 0));
        let mut wrong: Value = serde_json::from_slice(&original).unwrap();
        wrong["execution_binding"]["attempt_id"] = json!("another-attempt");
        fs::write(&result_path, serde_json::to_vec(&wrong).unwrap()).unwrap();
        assert!(adapter.reconcile(invocation(&adapter.release)).is_err());
        ACTIVITY_LOCK_ATTEMPTS.with(|count| assert_eq!(count.get(), 0));
        drop(inactive_lock(&root.join("bridge/activity.lock")).unwrap());
    }

    #[test]
    fn reconciliation_is_read_only_and_rejects_active_or_tampered_retained_work() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let (adapter, root) = retained_fixture(&base);
        let result_path = root.join("bridge/result.json");
        let original = regular(&result_path, MAX_RESULT, true).unwrap();
        assert_eq!(
            adapter
                .reconcile(invocation(&adapter.release))
                .unwrap()
                .outcome,
            LocalOutcome::Completed
        );
        assert_eq!(regular(&result_path, MAX_RESULT, true).unwrap(), original);
        let held = inactive_lock(&root.join("bridge/activity.lock")).unwrap();
        assert!(adapter.reconcile(invocation(&adapter.release)).is_err());
        drop(held);
        adapter.reconcile(invocation(&adapter.release)).unwrap();
        let journal = root.join("launch.json");
        let original_journal = regular(&journal, MAX_CONFIG, true).unwrap();
        fs::write(&journal, b"{}").unwrap();
        assert!(adapter.reconcile(invocation(&adapter.release)).is_err());
        assert_eq!(fs::read(&journal).unwrap(), b"{}"); // No read repair.
        fs::write(&journal, &original_journal).unwrap();
        fs::write(root.join("bridge/input.json"), b"{}").unwrap();
        assert!(adapter.reconcile(invocation(&adapter.release)).is_err());
    }

    #[test]
    fn missing_claim_result_or_changed_capsule_is_unresolved_without_relaunch() {
        for target in [
            "bridge/bridge.claim",
            "bridge/result.json",
            "source/research_lab/contracts.py",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let (adapter, root) = retained_fixture(&temp.path().canonicalize().unwrap());
            fs::remove_file(root.join(target)).unwrap();
            assert!(adapter.reconcile(invocation(&adapter.release)).is_err());
            assert!(!root.join(target).exists());
            assert_eq!(fs::read_dir(&adapter.work_root).unwrap().count(), 1);
        }
    }

    #[test]
    fn lock_must_be_the_existing_empty_private_file() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let path = root.join("activity.lock");
        assert!(inactive_lock(&path).is_err());
        assert!(!path.exists());
        drop(write_new(&path, &[]).unwrap());
        let held = inactive_lock(&path).unwrap();
        assert!(inactive_lock(&path).is_err());
        drop(held);
        drop(inactive_lock(&path).unwrap());
        fs::write(&path, b"changed").unwrap();
        assert!(inactive_lock(&path).is_err());
    }

    #[test]
    fn closed_release_digest_includes_exact_source_set_and_unicode_metadata() {
        let valid = release();
        validate_release(&valid).unwrap();
        let mut altered = valid.clone();
        altered.source_sha256.remove(SOURCE_FILES[0]);
        assert!(validate_release(&altered).is_err());
        let mut altered = valid.clone();
        altered
            .source_sha256
            .insert("unexpected.py".into(), sha(b"source"));
        assert!(validate_release(&altered).is_err());
        let mut altered = valid.clone();
        altered.python.push('!');
        assert!(validate_release(&altered).is_err());
        let mut altered = valid;
        altered.adapter = "arbitrary".into();
        assert!(validate_release(&altered).is_err());
    }

    #[test]
    fn complete_output_is_owned_and_classification_is_preserved_without_adoption() {
        let raw = serde_json::to_vec(&result()).unwrap();
        let report = result_report(
            &raw,
            &binding(),
            &"1".repeat(64),
            &"a".repeat(64),
            &instrument(),
        )
        .unwrap();
        assert_eq!(report.outcome, LocalOutcome::Completed);
        assert_eq!(report.outputs.len(), 3);
        assert_eq!(
            report
                .outputs
                .iter()
                .find(|o| o.slot == "checkpoint_0")
                .unwrap()
                .bytes,
            b"weights"
        );
        let metadata: Value = serde_json::from_slice(
            &report
                .outputs
                .iter()
                .find(|o| o.slot == "adapter_result")
                .unwrap()
                .bytes,
        )
        .unwrap();
        assert_eq!(metadata["original_result_sha256"], sha(&raw));
        assert_eq!(metadata["model_accepted"], false);
        assert_eq!(metadata["scientific_validity_established"], false);
        assert_eq!(metadata["artifacts"][1]["visibility"], "model");
        assert_eq!(
            metadata["artifacts"][1]["media_type"],
            "application/x-pytorch"
        );
        assert!(metadata["artifacts"][1].get("content_base64").is_none());
    }

    #[test]
    fn identities_acceptance_flags_and_unreaped_or_unknown_outcomes_fail_closed() {
        for (field, value) in [
            ("request_sha256", json!("f".repeat(64))),
            ("release_sha256", json!("f".repeat(64))),
            ("schema_version", json!(2)),
            ("outcome", json!("uncertain")),
            ("model_accepted", json!(true)),
            ("scientific_validity_established", json!(true)),
            ("local_cost_nano_usd", json!(1)),
            ("child_reaped", json!(false)),
            ("checker_reaped", json!(false)),
            ("child_started", json!(false)),
            ("output_manifest_verified", json!(false)),
            ("extra", json!(true)),
        ] {
            let mut changed = result();
            changed[field] = value;
            assert!(report(&changed).is_err(), "field {field}");
        }
        let valid = serde_json::to_string(&result()).unwrap();
        let duplicate = valid.replace(
            "\"child_reaped\":true",
            "\"child_reaped\":true,\"child_reaped\":true",
        );
        assert!(result_report(
            duplicate.as_bytes(),
            &binding(),
            &"1".repeat(64),
            &"a".repeat(64),
            &instrument()
        )
        .is_err());
    }

    #[test]
    fn terminal_failure_or_refusal_requires_all_started_processes_to_be_reaped() {
        for outcome in ["failed", "refused"] {
            let mut value = result();
            value["outcome"] = json!(outcome);
            value["child_started"] = json!(false);
            value["child_reaped"] = json!(false);
            value["checker_started"] = json!(false);
            value["checker_reaped"] = json!(false);
            value["structural_load_verified"] = json!(false);
            value["output_manifest_verified"] = json!(false);
            value["manifest_sha256"] = Value::Null;
            value["artifacts"] = json!([]);
            report(&value).unwrap();
            value["child_started"] = json!(true);
            assert!(report(&value).is_err());
            value["child_reaped"] = json!(true);
            report(&value).unwrap();
            value["checker_started"] = json!(true);
            assert!(report(&value).is_err());
            value["checker_reaped"] = json!(true);
            report(&value).unwrap();
        }
    }

    #[test]
    fn corrupt_missing_duplicate_or_unlisted_outputs_cannot_be_collected() {
        for (field, value) in [
            ("content_base64", json!("not base64")),
            ("content_base64", json!(STANDARD.encode(b"wrong"))),
            (
                "content_base64",
                json!(format!("{}\n", STANDARD.encode(b"weights"))),
            ),
            ("size_bytes", json!(8)),
            ("sha256", json!("b".repeat(64))),
            ("name", json!("unlisted")),
            ("name", json!("adapter_result")),
        ] {
            let mut changed = result();
            changed["artifacts"][1][field] = value;
            assert!(report(&changed).is_err());
        }
        let mut missing = result();
        missing["artifacts"].as_array_mut().unwrap().pop();
        assert!(report(&missing).is_err());
        let mut missing_manifest = result();
        missing_manifest["artifacts"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        assert!(report(&missing_manifest).is_err());
        let mut duplicate = result();
        let row = duplicate["artifacts"][0].clone();
        duplicate["artifacts"].as_array_mut().unwrap().push(row);
        assert!(report(&duplicate).is_err());
        let mut too_small = instrument();
        too_small
            .outputs
            .iter_mut()
            .find(|s| s.slot == "adapter_result")
            .unwrap()
            .maximum_bytes = 1;
        assert!(result_report(
            &serde_json::to_vec(&result()).unwrap(),
            &binding(),
            &"1".repeat(64),
            &"a".repeat(64),
            &too_small
        )
        .is_err());
    }

    #[test]
    fn deterministic_workspace_changes_with_generation_or_consumed_command() {
        assert_eq!(
            attempt_name("generation", "consume").unwrap(),
            attempt_name("generation", "consume").unwrap()
        );
        assert_ne!(
            attempt_name("generation", "consume").unwrap(),
            attempt_name("generation2", "consume").unwrap()
        );
        assert_ne!(
            attempt_name("generation", "consume").unwrap(),
            attempt_name("generation", "consume2").unwrap()
        );
    }

    #[test]
    fn loader_retains_exact_owned_sources_and_rejects_private_config_or_source_changes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let source = root.join("src");
        new_dir(&source).unwrap();
        let package = source.join("research_lab");
        new_dir(&package).unwrap();
        new_dir(&package.join("backends")).unwrap();
        let work = root.join("work");
        new_dir(&work).unwrap();
        let interpreter = root.join("python-fixture");
        drop(write_new(&interpreter, b"interpreter").unwrap());
        let mut release = release();
        release.executable = interpreter.to_str().unwrap().into();
        for name in SOURCE_FILES {
            drop(write_new(&package.join(name), name.as_bytes()).unwrap());
        }
        let mut value = serde_json::to_value(&release).unwrap();
        value.as_object_mut().unwrap().remove("release_sha256");
        release.release_sha256 = sha(&lab_core::canonical_record_bytes(&value).unwrap());
        let config = root.join("config.json");
        drop(write_new(&config,&serde_json::to_vec(&json!({"schema_version":1,"source_root":source,"work_root":work,"release":release})).unwrap()).unwrap());
        let adapter = TinyAdapter::load(&config).unwrap();
        assert!(adapter.release_for(&release.release_sha256).is_ok());
        assert_eq!(adapter.local_test_sources().len(), SOURCE_FILES.len());
        fs::write(package.join("contracts.py"), b"changed").unwrap();
        assert!(TinyAdapter::load(&config).is_err());
        assert_eq!(adapter.local_test_sources()["contracts.py"], b"contracts.py");
        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(TinyAdapter::load(&config).is_err());
    }
}
