//! One supervised, zero-cost CPU training selection on a development authority.
//! Only a fresh, daemon-owned consumption can launch the installed writer.
use crate::{science, with_store_value, ApiError, AppState, ServiceRouters};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, Extension, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use lab_core::{
    execution::{AttemptData, AttemptStatus, ExecutionData, ResourceClass},
    Envelope, LabError,
};
use lab_store::{
    execution::{ExecutionAdmission, StartAdmission, StartInvocation},
    local::{LocalReport, OwnedOutput},
    Receipt, Store,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

pub const CONFIG: &str = "--catechism-learn-config";
pub const CONFIG_SHA: &str = "--catechism-learn-config-sha256";
const ROUTE: &str = "/v2/catechism/local-learn/run";
const MAX_PROOF: usize = 4096;
// These are the Python files used by the fixed local writer, including its nested subprocess.
// Package or writer upgrades require a new release. Requests cannot select another program.
const RELEASE: &[(&str, &str)] = &[
    (
        "__init__.py",
        "df9025f3026131db723b164bf8796ef9156ceedd5af30e0a5cfa4b48c48dc852",
    ),
    (
        "contracts.py",
        "796d0d5a2ef89162fa101d0b7c8478d035caee2106966a0a2df1d4494b909a93",
    ),
    (
        "backends/__init__.py",
        "13d2838b3911ef3758deb90a2bd554f5f9df720cc06bff9d3973b017000cbbda",
    ),
    (
        "backends/catechism_learn_worker.py",
        "510c949584b339972c1b18f39fd985b06a53128875aad716c455f9e8da00b2f5",
    ),
    (
        "backends/catechism_adapter_learn.py",
        "0b06c389bed491259d8d2c25ff8afe0df542fb9ffc786a546673acd22bd1af53",
    ),
    (
        "backends/catechism_adapter_dev.py",
        "97828b38e21344ef4bd2ec9cb7f34aa6f99b81b7f4596fbaf08817994398208a",
    ),
    (
        "backends/catechism_chat_development.py",
        "db9caa77d7061427ae12b491f062a17bfa06d197dc3b895c15bf576475b4b4db",
    ),
    (
        "backends/catechism_chat_renderer.py",
        "111499491b53a412ab2aee29de43197f642db25dbbba7a968a6736e160aa8743",
    ),
    (
        "backends/tiny_data.py",
        "f79c11055784d52e4b79e0359ec14d47eff4bd22814d13c66dc266d4fcdf2e8a",
    ),
];

fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn conflict(s: &str) -> LabError {
    LabError::Conflict(s.into())
}
fn io_error(_: std::io::Error) -> LabError {
    LabError::Storage("Catechism worker file or process unavailable".into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(skip)]
    config_sha256: String,
    schema: String,
    generation: String,
    session_id: String,
    investigation_id: String,
    execution_id: String,
    attempt_id: String,
    worker_id: String,
    specification_sha256: String,
    instrument_sha256: String,
    request_sha256: String,
    python: PathBuf,
    python_sha256: String,
    worker_script: PathBuf,
    worker_sha256: String,
    parent_directory: PathBuf,
    inputs_directory: PathBuf,
    output_directory: PathBuf,
    timeout_seconds: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Episode {
    generation: String,
    session_id: String,
    investigation_id: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    grant_id: String,
    grant_version: u64,
    sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    episode: Episode,
    owner_id: String,
    execution_id: String,
    selection_sha256: String,
    teaching_sha256: String,
    intervention_id: String,
    parent_sha256: String,
    sources: BTreeMap<String, Source>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    schema: String,
    execution_id: String,
    attempt_id: String,
    selection_sha256: String,
    manifest_sha256: String,
    adapter_sha256: String,
}

pub fn selected(mode: &str, fields: &BTreeMap<String, String>) -> Result<bool, LabError> {
    if !fields.contains_key(CONFIG) && !fields.contains_key(CONFIG_SHA) {
        return Ok(false);
    }
    if mode != "serve"
        || !["--db", "--generation", "--token-file", CONFIG, CONFIG_SHA]
            .iter()
            .all(|k| fields.contains_key(*k))
        || fields.keys().any(|k| {
            ![
                "--db",
                "--generation",
                "--token-file",
                "--listen",
                CONFIG,
                CONFIG_SHA,
            ]
            .contains(&k.as_str())
        })
    {
        return Err(invalid(
            "Catechism learning needs the isolated local serve profile",
        ));
    }
    lab_core::validate_digest(&fields[CONFIG_SHA])?;
    Ok(true)
}

fn canonical(path: &Path) -> Result<(), LabError> {
    if !path.is_absolute() || path.canonicalize().map_err(io_error)? != path {
        return Err(invalid("Expected an absolute canonical lab path"));
    }
    Ok(())
}
fn regular(path: &Path, max: u64) -> Result<File, LabError> {
    canonical(path)?;
    let file = File::open(path).map_err(io_error)?;
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() || meta.len() > max {
        return Err(invalid("Expected a bounded regular lab file"));
    }
    Ok(file)
}
fn read(path: &Path, max: u64) -> Result<Vec<u8>, LabError> {
    let mut bytes = Vec::new();
    regular(path, max)?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() as u64 > max {
        return Err(invalid("Lab file grew beyond bound"));
    }
    Ok(bytes)
}
fn hash_file(path: &Path, max: u64) -> Result<String, LabError> {
    let mut h = Sha256::new();
    let bytes = std::io::copy(&mut regular(path, max)?.take(max + 1), &mut h).map_err(io_error)?;
    if bytes > max {
        return Err(invalid("Lab file grew beyond hash bound"));
    }
    Ok(format!("{:x}", h.finalize()))
}
fn instrument() -> Result<String, LabError> {
    lab_store::local::catechism_learn_instrument_sha256()
}

impl Config {
    fn load(path: &Path, pin: &str) -> Result<Self, LabError> {
        lab_core::validate_digest(pin)?;
        let bytes = read(path, 32768)?;
        let meta = fs::metadata(path).map_err(io_error)?;
        if sagrada_lab::sha256(&bytes) != pin
            || meta.permissions().mode() & 0o077 != 0
            || meta.uid() != unsafe { libc::geteuid() }
        {
            return Err(invalid(
                "Private Catechism configuration identity or permissions differ",
            ));
        }
        let mut cfg: Self = serde_json::from_value(lab_core::decode_record_json(&bytes)?)
            .map_err(|_| invalid("Invalid Catechism configuration"))?;
        for id in [
            &cfg.generation,
            &cfg.session_id,
            &cfg.investigation_id,
            &cfg.execution_id,
            &cfg.attempt_id,
            &cfg.worker_id,
        ] {
            lab_core::validate_id(id)?;
        }
        for d in [
            &cfg.specification_sha256,
            &cfg.instrument_sha256,
            &cfg.request_sha256,
            &cfg.python_sha256,
            &cfg.worker_sha256,
        ] {
            lab_core::validate_digest(d)?;
        }
        if cfg.schema != "catechism-rust-learn-config/1"
            || cfg.instrument_sha256 != instrument()?
            || !(1..=86400).contains(&cfg.timeout_seconds)
            || !cfg.python.is_absolute()
            || cfg
                .python
                .components()
                .any(|x| matches!(x, Component::ParentDir | Component::CurDir))
        {
            return Err(invalid(
                "Unexpected Catechism release, instrument or resource limit",
            ));
        }
        for dir in [
            &cfg.parent_directory,
            &cfg.inputs_directory,
            &cfg.output_directory,
        ] {
            canonical(dir)?;
            if !dir.is_dir() {
                return Err(invalid("Expected existing directory for selected worker"));
            }
        }
        let out = cfg.output_directory.join(&cfg.execution_id);
        if [&cfg.inputs_directory, &cfg.parent_directory]
            .iter()
            .any(|p| out.starts_with(p) || p.starts_with(&out))
            || fs::metadata(&cfg.output_directory)
                .map_err(io_error)?
                .permissions()
                .mode()
                & 0o077
                != 0
        {
            return Err(invalid("Expected disjoint private Catechism output"));
        }
        cfg.config_sha256 = pin.to_owned();
        cfg.release()?;
        Ok(cfg)
    }
    fn release(&self) -> Result<(), LabError> {
        let package = self
            .worker_script
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| invalid("Missing writer package root"))?;
        if self.worker_script != package.join("backends/catechism_learn_worker.py") {
            return Err(invalid("Expected the fixed Catechism worker entry point"));
        }
        for (file, pin) in RELEASE {
            if hash_file(&package.join(file), 1024 * 1024)? != *pin {
                return Err(conflict(
                    "Selected Catechism package differs from qualified source",
                ));
            }
        }
        let python = self.python.canonicalize().map_err(io_error)?;
        if hash_file(&python, 256 * 1024 * 1024)? != self.python_sha256
            || hash_file(&self.worker_script, 1024 * 1024)? != self.worker_sha256
        {
            return Err(conflict(
                "Selected Catechism interpreter or worker release changed",
            ));
        }
        Ok(())
    }
    fn start_id(&self) -> Result<String, LabError> {
        Ok(format!(
            "catechism-learn-start-{}",
            sagrada_lab::sha256(&lab_core::canonical_record_bytes(&json!([
                "catechism-rust-learn-start/1",
                self.config_sha256,
                self.attempt_id,
                self.worker_id
            ]))?)
        ))
    }
    fn check_command(&self, cmd: &Envelope) -> Result<(), LabError> {
        lab_core::validate_envelope(cmd)?;
        if cmd.command_id != self.start_id()?
            || cmd.command_type != "attempt.consume_start"
            || cmd.payload != json!({"attempt_id":self.attempt_id,"worker_id":self.worker_id})
        {
            return Err(invalid(
                "Catechism route requires the enrolled worker's exact start command",
            ));
        }
        Ok(())
    }
    fn selected_request(&self, bytes: &[u8]) -> Result<Request, LabError> {
        if sagrada_lab::sha256(bytes) != self.request_sha256 {
            return Err(conflict("Catechism request hash differs"));
        }
        let r: Request = serde_json::from_value(lab_core::decode_record_json(bytes)?)
            .map_err(|_| invalid("Invalid Catechism research request"))?;
        if r.schema != "catechism-rust-learn-request/1"
            || r.episode.generation != self.generation
            || r.episode.session_id != self.session_id
            || r.episode.investigation_id != self.investigation_id
            || r.execution_id != self.execution_id
            || r.intervention_id != format!("spec_{}", self.specification_sha256)
            || r.sources.len() != 3
            || !["decision", "result", "revision"]
                .iter()
                .all(|role| r.sources.contains_key(*role))
        {
            return Err(conflict(
                "Catechism research request differs from selected episode or intervention",
            ));
        }
        lab_core::validate_id(&r.owner_id)?;
        for digest in [&r.parent_sha256, &r.selection_sha256, &r.teaching_sha256] {
            lab_core::validate_digest(digest)?;
        }
        let mut hashes = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for s in r.sources.values() {
            lab_core::validate_digest(&s.sha256)?;
            lab_core::validate_id(&s.grant_id)?;
            if s.grant_version == 0 || !hashes.insert(&s.sha256) || !ids.insert(&s.grant_id) {
                return Err(invalid(
                    "Catechism needs distinct current source identities",
                ));
            }
        }
        Ok(r)
    }
    fn check_execution(&self, e: &ExecutionData, r: &Request) -> Result<(), LabError> {
        if e.execution_id != self.execution_id
            || e.scientific_owner()? != self.investigation_id
            || e.current_attempt_id != self.attempt_id
            || e.first_attempt_id != self.attempt_id
            || e.request_sha256 != self.request_sha256
            || e.specification_sha256 != self.specification_sha256
            || e.instrument_sha256 != self.instrument_sha256
            || e.resource_class != ResourceClass::Cpu
            || e.reservation_nano_usd.get() != 0
            || e.replication_of.is_some()
            || e.ledger.attempts().len() != 1
            || e.ledger.attempts()[0].reservation().get() != 0
            || e.hard_conflict
            || e.provisioning.is_some()
            || e.source_model.is_some()
            || e.grant_bindings.len() != 6
        {
            return Err(conflict(
                "Different Catechism execution, attempt, instrument or reservation",
            ));
        }
        let granted: BTreeSet<_> = e
            .grant_bindings
            .iter()
            .map(|b| b.artifact_sha256.as_str())
            .collect();
        if granted.len() != 6
            || ![
                &e.specification_sha256,
                &e.instrument_sha256,
                &e.request_sha256,
            ]
            .iter()
            .all(|d| granted.contains(d.as_str()))
            || !r.sources.values().all(|s| {
                e.grant_bindings.iter().any(|b| {
                    b.grant_id == s.grant_id
                        && b.version == s.grant_version
                        && b.artifact_sha256 == s.sha256
                })
            })
        {
            return Err(conflict(
                "Catechism execution omits or substitutes selected input grants",
            ));
        }
        Ok(())
    }
    fn preflight(&self, store: &Store) -> Result<(), LabError> {
        let a = store
            .entity(&format!("attempt:{}", self.attempt_id))?
            .ok_or_else(|| conflict("No selected attempt"))?;
        let a: AttemptData =
            serde_json::from_value(a.data).map_err(|_| invalid("Invalid attempt"))?;
        let e = store
            .entity(&format!("execution:{}", self.execution_id))?
            .ok_or_else(|| conflict("No selected execution"))?;
        let e: ExecutionData =
            serde_json::from_value(e.data).map_err(|_| invalid("Invalid execution"))?;
        let i = store
            .entity(&format!("investigation:{}", self.investigation_id))?
            .ok_or_else(|| conflict("No selected investigation"))?;
        if store.operating_policy()?.is_some()
            || store.entity(lab_core::handoff::CURRENT_KEY)?.is_some()
            || store.info()?.generation != self.generation
            || i.data["session_id"] != self.session_id
            || a.execution_id != self.execution_id
            || a.attempt_id != self.attempt_id
            || a.worker_id.as_ref() != Some(&self.worker_id)
            || a.status != AttemptStatus::Dispatching
        {
            return Err(conflict(
                "Wrong Catechism generation, investigation or claimed attempt",
            ));
        }
        let bytes = store
            .artifacts()
            .read(&self.request_sha256)
            .map_err(|_| conflict("Missing enrolled Catechism request bytes"))?;
        self.check_execution(&e, &self.selected_request(&bytes)?)
    }
}

pub fn router_pair(
    store: Store,
    token: String,
    path: &Path,
    pin: &str,
) -> Result<ServiceRouters, LabError> {
    let cfg = Arc::new(Config::load(path, pin)?);
    if cfg.generation != store.info()?.generation
        || store.operating_policy()?.is_some()
        || store.entity(lab_core::handoff::CURRENT_KEY)?.is_some()
    {
        return Err(conflict(
            "Local Catechism supervision requires its own development generation",
        ));
    }
    let routes = Router::new()
        .route("/v2/catechism/local-learn/configuration", get(enrollment))
        .route("/v2/catechism/local-learn/worker", get(worker_binding))
        .route(ROUTE, post(run))
        .route("/v2/catechism/local-learn/reconcile", post(reconcile))
        .layer(Extension(cfg));
    crate::build_service_routers_with_owner_routes(
        store,
        token,
        None,
        None,
        None,
        None,
        None,
        crate::remote_worker::RemoteWorkerIngress::unavailable(),
        false,
        None,
        None,
        Some(routes),
    )
    .map_err(|f| f.into_parts().1)
}

async fn enrollment(Extension(cfg): Extension<Arc<Config>>) -> Json<Value> {
    Json(json!({"schema":"catechism-rust-learn-enrollment/1","config_sha256":cfg.config_sha256}))
}

async fn worker_binding(Extension(cfg): Extension<Arc<Config>>) -> Json<Value> {
    Json(json!({
        "schema": "catechism-local-worker-binding/1",
        "config_sha256": cfg.config_sha256,
        "generation": cfg.generation,
        "session_id": cfg.session_id,
        "investigation_id": cfg.investigation_id,
        "execution_id": cfg.execution_id,
        "attempt_id": cfg.attempt_id,
        "worker_id": cfg.worker_id,
        "specification_sha256": cfg.specification_sha256,
        "instrument_sha256": cfg.instrument_sha256,
        "request_sha256": cfg.request_sha256
    }))
}

async fn run(
    State(state): State<AppState>,
    Extension(cfg): Extension<Arc<Config>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    let cmd: Envelope = science::parse(&headers, body)?;
    cfg.check_command(&cmd)?;
    let (c, supervisor) = (cmd.clone(), cfg.clone());
    let admission = with_store_value(state.clone(), move |s| {
        let a = s.execution_admission(&c)?;
        if matches!(&a, ExecutionAdmission::Pending(_)) {
            supervisor.preflight(s)?;
        }
        Ok(a)
    })
    .await?;
    let snapshot = match admission {
        ExecutionAdmission::Retained(r) => return Ok(Json(r)),
        ExecutionAdmission::Pending(s) => s,
    };
    let supervisor = cfg.clone();
    let preparation = tokio::task::spawn_blocking(move || {
        supervisor.release()?;
        let v = snapshot.verify()?;
        if v.requires_operational_proof() || v.requires_existing_host_proof() {
            return Err(conflict(
                "This release permits only the supervised local CPU profile",
            ));
        }
        Ok(v)
    })
    .await
    .map_err(|_| invalid("Catechism release preparation unavailable"))?;
    let verified = match preparation {
        Ok(v) => v,
        Err(error) => {
            let lookup = cmd.clone();
            let receipt =
                with_store_value(state.clone(), move |s| s.receipt(&lookup.command_id)).await?;
            if let Some(receipt) = receipt {
                if receipt.request_hash != lab_core::request_hash(&cmd)? {
                    return Err(conflict("Command identity differs").into());
                }
                return Ok(Json(receipt));
            }
            return Err(error.into());
        }
    };
    // Detach before consuming: a client disconnect cannot take ownership of the worker.
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let supervisor = cfg.clone();
        let consume_id = cmd.command_id.clone();
        let admission = with_store_value(state.clone(), move |s| {
            // An exact concurrent duplicate still returns the already-retained receipt.
            if s.receipt(&consume_id)?.is_none() {
                supervisor.preflight(s)?;
                match fs::symlink_metadata(
                    supervisor.output_directory.join(&supervisor.execution_id),
                ) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    _ => return Err(conflict(
                        "Selected output exists or cannot be inspected; reconcile before starting",
                    )),
                }
            }
            s.consume_start(verified)
        })
        .await;
        let (receipt, permit) = match admission {
            Ok(StartAdmission::Fresh { receipt, permit }) => (receipt, permit),
            Ok(StartAdmission::Retained(r)) => {
                let _ = tx.send(Ok(r));
                return;
            }
            Err(e) => {
                let _ = tx.send(Err(e.0));
                return;
            }
        };
        let collect = lab_store::tiny_recovery::collection_command(&cmd, &receipt);
        let _ = tx.send(Ok(receipt));
        let result = async {
            let collect = collect?;
            let completed =
                tokio::task::spawn_blocking(move || permit.invoke_local(|v| cfg.invoke(v)))
                    .await
                    .map_err(|_| conflict("Catechism writer lost; reconciliation required"))??;
            crate::local_tiny::collect_completion(state, collect, completed).await?;
            Ok::<_, LabError>(())
        }
        .await;
        if result.is_err() {
            eprintln!(
                "labd: Catechism outcome unresolved; inspect the original attempt and artifacts"
            );
        }
    });
    Ok(Json(rx.await.map_err(|_| {
        conflict("Catechism start response unavailable")
    })??))
}

async fn reconcile(
    State(state): State<AppState>,
    Extension(cfg): Extension<Arc<Config>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    use lab_store::tiny_recovery::TinyRecoveryAdmission;
    let cmd: Envelope = science::parse(&headers, body)?;
    cfg.check_command(&cmd)?;
    let recovery =
        with_store_value(state.clone(), move |s| s.tiny_recovery_admission(&cmd)).await?;
    let snapshot = match recovery {
        TinyRecoveryAdmission::Retained(r) => return Ok(Json(r)),
        TinyRecoveryAdmission::Pending(s) => s,
    };
    let slot = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| conflict("Reconciliation capacity occupied"))?;
    let (collect, completed) = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        snapshot.verify_catechism_completion(|v| cfg.reconcile_output(v))
    })
    .await
    .map_err(|_| conflict("Catechism observation unavailable"))??;
    Ok(Json(
        crate::local_tiny::collect_completion(state, collect, completed).await?,
    ))
}

impl Config {
    fn bound_start(&self, invocation: &StartInvocation) -> Result<Request, LabError> {
        let ticket = &invocation.ticket;
        let request = self.selected_request(&invocation.request_bytes)?;
        let e: ExecutionData = serde_json::from_value(ticket.execution.data.clone())
            .map_err(|_| invalid("Invalid consumed Catechism execution"))?;
        self.check_execution(&e, &request)?;
        if ticket.consumption_command_id != self.start_id()?
            || ticket.authority_generation != self.generation
            || ticket.attempt_id != self.attempt_id
            || ticket.worker_id != self.worker_id
            || ticket.operating_policy.is_some()
            || ticket.attempt.data["status"] != "start_consumed"
        {
            return Err(conflict(
                "Fresh ticket differs from the selected local Catechism worker",
            ));
        }
        Ok(request)
    }
    fn witness(
        &self,
        ticket: &lab_store::execution::StartTicket,
    ) -> Result<(PathBuf, Vec<u8>), LabError> {
        let path = self
            .output_directory
            .join(format!(".{}-intent.json", ticket.consumption_command_id));
        let bytes = lab_core::canonical_record_bytes(
            &json!({"schema":"catechism-rust-learn-intent/1","config_sha256":self.config_sha256,
            "generation":ticket.authority_generation,"execution_id":self.execution_id,"attempt_id":ticket.attempt_id,
            "worker_id":ticket.worker_id,"consumption_command_id":ticket.consumption_command_id,
            "consumption_sequence":ticket.consumption_sequence,"request_sha256":self.request_sha256}),
        )?;
        Ok((path, bytes))
    }
    fn invoke(&self, invocation: StartInvocation) -> Result<LocalReport, LabError> {
        let ticket = &invocation.ticket;
        let request = self.bound_start(&invocation)?;
        let (path, bytes) = self.witness(ticket)?;
        let mut witness = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(io_error)?;
        witness
            .write_all(&bytes)
            .and_then(|_| witness.sync_all())
            .map_err(io_error)?;
        File::open(&self.output_directory)
            .and_then(|d| d.sync_all())
            .map_err(io_error)?;
        self.release()?;
        let input=serde_json::to_vec(&json!({"schema":"catechism-rust-learn-invocation/1","ticket":ticket,"request":request,
            "parent_directory":self.parent_directory,"inputs_directory":self.inputs_directory,"output_directory":self.output_directory}))
            .map_err(|_|invalid("Could not encode Catechism invocation"))?;
        // Keep the lexical venv launcher. Recheck the script bytes inside the selected
        // interpreter; only those verified bytes are compiled under the pinned filename.
        const LOADER:&str = "import sys,hashlib; p,h=sys.argv[1:]; b=open(p,'rb').read(1048577); assert len(b)<=1048576 and hashlib.sha256(b).hexdigest()==h; sys.argv=[p]; g={'__name__':'__main__','__package__':None,'__file__':p}; exec(compile(b,p,'exec'),g)";
        let mut command = Command::new(&self.python);
        command
            .arg("-I")
            .arg("-B")
            .arg("-c")
            .arg(LOADER)
            .arg(&self.worker_script)
            .arg(&self.worker_sha256)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HF_HUB_OFFLINE", "1")
            .env("TRANSFORMERS_OFFLINE", "1")
            .env("TOKENIZERS_PARALLELISM", "false")
            .env("OMP_NUM_THREADS", "1")
            .current_dir(&self.output_directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        let stdout = run_worker(command, input, Duration::from_secs(self.timeout_seconds))?;
        let receipt = self.reconcile_output(invocation)?;
        if receipt.outputs[0].bytes != stdout {
            return Err(conflict("Worker output differs from its preserved proof"));
        }
        Ok(receipt)
    }
    fn reconcile_output(&self, invocation: StartInvocation) -> Result<LocalReport, LabError> {
        let request = self.bound_start(&invocation)?;
        let (path, expected) = self.witness(&invocation.ticket)?;
        if read(&path, 4096)? != expected {
            return Err(conflict("Missing or conflicting original launch witness"));
        }
        let bytes = read(
            &self
                .output_directory
                .join(&self.execution_id)
                .join("learn-proof.json"),
            MAX_PROOF as u64,
        )?;
        self.check_proof(&bytes, &request)?;
        Ok(LocalReport {
            outcome: lab_core::execution::LocalOutcome::Completed,
            outputs: vec![OwnedOutput {
                slot: "learn_proof".into(),
                bytes,
            }],
            diagnostic_code: None,
        })
    }
    fn check_proof(&self, bytes: &[u8], request: &Request) -> Result<(), LabError> {
        let proof: Proof = serde_json::from_value(lab_core::decode_record_json(bytes)?)
            .map_err(|_| invalid("Invalid Catechism completion"))?;
        for d in [&proof.adapter_sha256, &proof.manifest_sha256] {
            lab_core::validate_digest(d)?;
        }
        if proof.schema != "catechism-rust-learn-completion/1"
            || proof.execution_id != self.execution_id
            || proof.attempt_id != self.attempt_id
            || proof.selection_sha256 != request.selection_sha256
        {
            return Err(conflict("Catechism completion owner differs"));
        }
        let output = self.output_directory.join(&self.execution_id);
        let candidate = read(&output.join("candidate.json"), 2 * 1024 * 1024)?;
        if sagrada_lab::sha256(&candidate) != proof.manifest_sha256 {
            return Err(conflict("Candidate manifest digest differs"));
        }
        let data: Value = serde_json::from_slice(&candidate)
            .map_err(|_| invalid("Invalid verified candidate manifest"))?;
        if data["schema"] != "catechism-local-learn-candidate/2"
            || data["execution_id"] != self.execution_id
            || data["selection_sha256"] != proof.selection_sha256
            || data["episode"] != json!(request.episode)
            || data["intervention_id"] != request.intervention_id
            || data["owner_id"] != request.owner_id
            || data["parent_sha256"] != request.parent_sha256
            || data["training_data_sha256"] != request.teaching_sha256
            || data["responds_to_sha256"] != request.sources["decision"].sha256
            || data["grants"] != json!(request.sources)
            || data["adapter_sha256"] != proof.adapter_sha256
        {
            return Err(conflict("Candidate manifest does not bind selected work"));
        }
        let adapter = output.join("adapter");
        let files = json!({"adapter_config.json":hash_file(&adapter.join("adapter_config.json"),1024*1024)?,
            "adapter_model.safetensors":hash_file(&adapter.join("adapter_model.safetensors"),512*1024*1024)?});
        if sagrada_lab::sha256(&lab_core::canonical_record_bytes(&files)?) != proof.adapter_sha256 {
            return Err(conflict("Published adapter file digests differ"));
        }
        Ok(())
    }
}

// Nonblocking stdout keeps the time and byte bounds even when a child or a
// descendant keeps a pipe open. Failure after consumption stays unresolved.
fn run_worker(mut command: Command, input: Vec<u8>, budget: Duration) -> Result<Vec<u8>, LabError> {
    use std::os::fd::AsRawFd;
    let mut child = command.spawn().map_err(io_error)?;
    let group = child.id() as libc::pid_t;
    let outcome = (|| {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| invalid("Missing worker input pipe"))?;
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let mut out = child
            .stdout
            .take()
            .ok_or_else(|| invalid("Missing worker output pipe"))?;
        let flags = unsafe { libc::fcntl(out.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(out.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(invalid("Cannot bound worker output pipe"));
        }
        let until = Instant::now() + budget;
        let mut bytes = Vec::new();
        let mut status = None;
        loop {
            if Instant::now() >= until {
                return Err(conflict("Worker deadline elapsed; outcome unresolved"));
            }
            let mut buf = [0u8; 1024];
            let eof = match out.read(&mut buf) {
                Ok(0) => true,
                Ok(n) => {
                    if bytes.len() + n > MAX_PROOF {
                        return Err(conflict("Worker proof exceeds its bound"));
                    }
                    bytes.extend_from_slice(&buf[..n]);
                    false
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error(e)),
            };
            if status.is_none() {
                status = child.try_wait().map_err(io_error)?;
            }
            if let Some(s) = status {
                if !s.success() {
                    return Err(conflict("Worker ended without a verified completion"));
                }
                if eof {
                    return Ok(bytes);
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if outcome.is_err() {
        // The child created a dedicated process group before exec.
        unsafe {
            libc::kill(-group, libc::SIGKILL);
        }
        let _ = child.wait();
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn pin(text: &str) -> String {
        sagrada_lab::sha256(text.as_bytes())
    }
    fn config(root: &Path) -> Config {
        Config {
            schema: "catechism-rust-learn-config/1".into(),
            config_sha256: pin("enrolled local supervisor"),
            generation: "g".into(),
            session_id: "s".into(),
            investigation_id: "i".into(),
            execution_id: "child".into(),
            attempt_id: "a".into(),
            worker_id: "worker".into(),
            specification_sha256: pin("fixed intervention"),
            instrument_sha256: instrument().unwrap(),
            request_sha256: String::new(),
            python: root.join("python"),
            python_sha256: pin("python"),
            worker_script: root.join("worker"),
            worker_sha256: pin("writer"),
            parent_directory: root.join("parent"),
            inputs_directory: root.join("inputs"),
            output_directory: root.into(),
            timeout_seconds: 120,
        }
    }
    fn request(cfg: &Config) -> Value {
        let sources = ["decision", "result", "revision"]
            .into_iter()
            .map(|role| {
                (
                    role,
                    json!({"grant_id":role,"grant_version":1,"sha256":pin(role)}),
                )
            })
            .collect::<BTreeMap<_, _>>();
        json!({"schema":"catechism-rust-learn-request/1","episode":{"generation":"g","session_id":"s","investigation_id":"i"},
            "owner_id":"owner","execution_id":cfg.execution_id,"parent_sha256":pin("parent"),"selection_sha256":pin("selection"),
            "teaching_sha256":pin("packet"),"intervention_id":format!("spec_{}",cfg.specification_sha256),
            "sources":sources})
    }
    fn bound_request(cfg: &mut Config, value: &Value) -> Result<Request, LabError> {
        let bytes = lab_core::canonical_record_bytes(value)?;
        cfg.request_sha256 = sagrada_lab::sha256(&bytes);
        cfg.selected_request(&bytes)
    }
    #[test]
    fn a_ticket_binds_the_specific_writer_configuration_and_actor() {
        let root = tempfile::tempdir().unwrap();
        let mut cfg = config(root.path());
        let mut cmd = Envelope {
            schema_version: 2,
            command_id: cfg.start_id().unwrap(),
            expected_head: None,
            preconditions: BTreeMap::from([("attempt:a".into(), 2)]),
            command_type: "attempt.consume_start".into(),
            payload: json!({"attempt_id":"a","worker_id":"worker"}),
        };
        cfg.check_command(&cmd).unwrap();
        cmd.payload["worker_id"] = json!("other");
        assert!(cfg.check_command(&cmd).is_err());
        cmd.payload["worker_id"] = json!("worker");
        cfg.config_sha256 = pin("a different writer");
        assert!(cfg.check_command(&cmd).is_err());
        let original = request(&cfg);
        bound_request(&mut cfg, &original).unwrap();
        let mut wrong = original.clone();
        wrong["episode"]["investigation_id"] = json!("other");
        assert!(bound_request(&mut cfg, &wrong).is_err());
        let mut wrong = original.clone();
        wrong["sources"]["revision"] = original["sources"]["result"].clone();
        assert!(bound_request(&mut cfg, &wrong).is_err());
        let mut wrong = original;
        wrong["intervention_id"] = json!("spec_unrelated");
        assert!(bound_request(&mut cfg, &wrong).is_err());
    }
    #[test]
    fn a_private_candidate_and_both_model_files_must_match_the_report() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let mut cfg = config(&root);
        let raw = request(&cfg);
        let req = bound_request(&mut cfg, &raw).unwrap();
        let out = root.join("child");
        let adapter = out.join("adapter");
        fs::create_dir_all(&adapter).unwrap();
        fs::write(adapter.join("adapter_config.json"), b"config").unwrap();
        fs::write(
            adapter.join("adapter_model.safetensors"),
            b"generated test only",
        )
        .unwrap();
        let files = json!({"adapter_config.json":pin("config"),"adapter_model.safetensors":pin("generated test only")});
        let adapter_sha = sagrada_lab::sha256(&lab_core::canonical_record_bytes(&files).unwrap());
        let data = json!({"schema":"catechism-local-learn-candidate/2","episode":raw["episode"],"parent_sha256":req.parent_sha256,
            "execution_id":req.execution_id,"intervention_id":req.intervention_id,"owner_id":req.owner_id,"grants":req.sources,
            "selection_sha256":req.selection_sha256,"training_data_sha256":req.teaching_sha256,
            "responds_to_sha256":req.sources["decision"].sha256,"adapter_sha256":adapter_sha});
        let candidate = lab_core::canonical_record_bytes(&data).unwrap();
        fs::write(out.join("candidate.json"), &candidate).unwrap();
        let proof =
            lab_core::canonical_record_bytes(&json!({"schema":"catechism-rust-learn-completion/1",
            "attempt_id":"a","execution_id":"child","selection_sha256":req.selection_sha256,
            "manifest_sha256":sagrada_lab::sha256(&candidate),"adapter_sha256":adapter_sha}))
            .unwrap();
        cfg.check_proof(&proof, &req).unwrap();
        fs::write(out.join("candidate.json"), b"{}").unwrap();
        assert!(cfg.check_proof(&proof, &req).is_err());
        fs::write(out.join("candidate.json"), &candidate).unwrap();
        fs::write(adapter.join("adapter_model.safetensors"), b"changed").unwrap();
        assert!(cfg.check_proof(&proof, &req).is_err());
    }
    #[test]
    fn a_lost_or_oversized_worker_cannot_report_success() {
        let mut cat = Command::new("/bin/cat");
        cat.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0);
        assert!(run_worker(cat, vec![0; MAX_PROOF + 1], Duration::from_secs(3)).is_err());
        let mut sleeping = Command::new("/bin/sleep");
        sleeping
            .arg("10")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0);
        let before = Instant::now();
        assert!(run_worker(sleeping, vec![], Duration::from_millis(100)).is_err());
        assert!(before.elapsed() < Duration::from_secs(4));
    }
}
