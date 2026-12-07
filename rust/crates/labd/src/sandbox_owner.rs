//! Owner-only, one explicit Sandbox phase at a time. No campaign, retry loop,
//! provider selector, second Store or HTTP-serializable transport authority.
//! Register these routes only inside the existing authenticated owner Router.
use crate::{science, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, Extension, Path, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{execution as ex, remote, sandbox as core, Envelope, LabError, StateReader};
use lab_store::{
    execution::ExecutionAdmission,
    remote::{OwnedDispatch, RemoteStartAdmission},
    sandbox::{
        FixedSandboxRuntime, SandboxBootstrapAdmission, SandboxBootstrapPreparation,
        SandboxObservation,
    },
    worker_gate::FixedWorkerVerifier,
    Receipt, Store,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};

const MAX_LAUNCH: usize = 16 * 1024;
const MAX_PENDING: usize = 8;

fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn conflict(s: &str) -> LabError {
    LabError::Conflict(s.into())
}
fn unavailable() -> LabError {
    LabError::Storage("Sandbox owner phase unresolved; inspect retained state".into())
}

struct Lookup<'a>(&'a Store);
impl StateReader for Lookup<'_> {
    fn entity(&self, key: &str) -> Result<Option<lab_core::Entity>, LabError> {
        self.0.entity(key)
    }
}

fn retained(store: &Store, command: &Envelope) -> Result<Option<Receipt>, LabError> {
    lab_core::validate_envelope(command)?;
    let receipt = store.receipt(&command.command_id)?;
    if receipt
        .as_ref()
        .is_some_and(|r| lab_core::request_hash(command).ok().as_ref() != Some(&r.request_hash))
    {
        return Err(conflict("Sandbox command ID binds another request"));
    }
    Ok(receipt)
}
fn attempt(command: &Envelope) -> Result<String, LabError> {
    let id = command
        .payload
        .get("attempt_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Sandbox attempt ID required"))?;
    lab_core::validate_id(id)?;
    Ok(id.into())
}
fn phase(command: &Envelope) -> Result<String, LabError> {
    let p = command
        .payload
        .get("phase")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Sandbox phase required"))?;
    if !matches!(p, "create" | "bootstrap" | "task" | "status") {
        return Err(invalid("Sandbox phase refused"));
    }
    Ok(p.into())
}
fn transport(store: &Store, id: &str) -> Result<remote::Instrument, LabError> {
    let r = Lookup(store);
    let (_, a) = ex::attempt(&r, id)?;
    let (_, e) = ex::execution(&r, &a.execution_id)?;
    let (_, scope) = ex::scope(&r, &e.scope_id)?;
    let t = scope
        .document
        .entries
        .into_iter()
        .find(|x| x.specification_sha256 == e.specification_sha256)
        .and_then(|x| x.remote_tiny_transport)
        .ok_or_else(|| invalid("explicit remote Tiny selection required"))?;
    remote::validate_sandbox_instrument(&t)?;
    Ok(t)
}
fn dispatch_bytes(
    t: &remote::Instrument,
    runtime: &FixedSandboxRuntime,
    launch: &[u8],
) -> Result<OwnedDispatch, LabError> {
    if &t.target != runtime.target()
        || t.invocation.sha256 != sagrada_lab::sha256(launch)
        || t.invocation.size_bytes != launch.len() as u64
    {
        return Err(invalid("Sandbox frozen private launch differs"));
    }
    let prepared = runtime.prepare_create()?;
    if t.prepared_request.sha256 != sagrada_lab::sha256(&prepared)
        || t.prepared_request.size_bytes != prepared.len() as u64
    {
        return Err(invalid("Sandbox frozen create definition differs"));
    }
    Ok(OwnedDispatch {
        invocation: launch.to_vec(),
        prepared_request: prepared,
    })
}
fn decode_launch(value: &str) -> Result<Vec<u8>, LabError> {
    if value.is_empty() || value.len() > 4 * ((MAX_LAUNCH + 2) / 3) {
        return Err(invalid("Sandbox launch bound"));
    }
    let raw = STANDARD
        .decode(value)
        .map_err(|_| invalid("Sandbox launch encoding"))?;
    if raw.is_empty() || raw.len() > MAX_LAUNCH || STANDARD.encode(&raw) != value {
        return Err(invalid("Sandbox launch encoding"));
    }
    // This is input data, never an origin assertion. Store validates all frozen
    // launch/attempt/numerical joins before consumption and classifies it private.
    let launch: lab_store::worker_gate::WorkerLaunch =
        serde_json::from_value(lab_core::decode_record_json(&raw)?)
            .map_err(|_| invalid("Sandbox launch fields"))?;
    if launch.schema_version != 2 || launch.profile != "rust_remote_tiny_launch_v2" {
        return Err(invalid("Sandbox launch requires explicit V2 profile"));
    }
    Ok(raw)
}

struct Candidate {
    command: Envelope,
    observation: SandboxObservation,
    _capacity: Arc<OwnedSemaphorePermit>,
}
#[derive(Clone)]
struct Flight {
    attempt: String,
    phase: String,
}
struct FlightGuard {
    flights: Arc<Mutex<BTreeMap<String, Flight>>>,
    id: String,
}
impl Drop for FlightGuard {
    fn drop(&mut self) {
        if let Ok(mut x) = self.flights.lock() {
            x.remove(&self.id);
        }
    }
}
struct PhaseOwner {
    _flight: FlightGuard,
    _rpc: OwnedSemaphorePermit,
}

/// Constructed only by trusted service composition from the already qualified
/// TLS verifier. It shares that exact Arc runtime; request JSON cannot mint it.
/// Initial enrollment is not an HTTP shortcut here: inspect outside Store and
/// enroll through the sole writer during explicit installation before startup.
/// Failed-commit candidates below are bounded RAM custody, not restart recovery.
pub struct SandboxOwnerDriver {
    runtime: Arc<FixedSandboxRuntime>,
    verifier: Arc<FixedWorkerVerifier>,
    rpc_slots: Arc<Semaphore>,
    pending_slots: Arc<Semaphore>,
    flights: Arc<Mutex<BTreeMap<String, Flight>>>,
    candidates: Mutex<BTreeMap<String, Arc<Candidate>>>,
}
impl SandboxOwnerDriver {
    pub fn new(verifier: Arc<FixedWorkerVerifier>) -> Result<Arc<Self>, LabError> {
        let runtime = verifier.sandbox_runtime()?;
        Ok(Arc::new(Self {
            runtime,
            verifier,
            rpc_slots: Arc::new(Semaphore::new(1)),
            pending_slots: Arc::new(Semaphore::new(MAX_PENDING)),
            flights: Arc::new(Mutex::new(BTreeMap::new())),
            candidates: Mutex::new(BTreeMap::new()),
        }))
    }
    fn begin(
        &self,
        command: &Envelope,
        id: &str,
        p: &str,
    ) -> Result<(Arc<PhaseOwner>, Arc<OwnedSemaphorePermit>), LabError> {
        let mut flights = self.flights.lock().map_err(|_| unavailable())?;
        if flights.contains_key(&command.command_id) {
            return Err(conflict(
                "Sandbox command is already in flight; inspect status",
            ));
        }
        let rpc = self
            .rpc_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| conflict("Sandbox SDK phase capacity occupied"))?;
        let pending = self
            .pending_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| conflict("Sandbox retained observation capacity occupied"))?;
        flights.insert(
            command.command_id.clone(),
            Flight {
                attempt: id.into(),
                phase: p.into(),
            },
        );
        Ok((
            Arc::new(PhaseOwner {
                _flight: FlightGuard {
                    flights: self.flights.clone(),
                    id: command.command_id.clone(),
                },
                _rpc: rpc,
            }),
            Arc::new(pending),
        ))
    }
    fn candidate(&self, command: &Envelope) -> Result<Option<Arc<Candidate>>, LabError> {
        let id = command
            .payload
            .get("observation_id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Sandbox observation ID required"))?;
        let found = self
            .candidates
            .lock()
            .map_err(|_| unavailable())?
            .get(id)
            .cloned();
        if let Some(c) = &found {
            if c.command.payload != command.payload {
                return Err(invalid("retained Sandbox observation attribution differs"));
            }
        }
        Ok(found)
    }
    fn forget_committed(&self, command: &Envelope) -> Result<(), LabError> {
        if command.command_type == "remote_sandbox.observe" {
            if let Some(c) = self.candidate(command)? {
                let id = c.command.payload["observation_id"]
                    .as_str()
                    .ok_or_else(|| invalid("Sandbox observation ID required"))?;
                self.candidates
                    .lock()
                    .map_err(|_| unavailable())?
                    .remove(id);
            }
        }
        Ok(())
    }
    async fn commit(
        self: &Arc<Self>,
        state: AppState,
        command: Envelope,
        candidate: Arc<Candidate>,
    ) -> Result<Receipt, LabError> {
        let driver = self.clone();
        // Cleanup belongs to the server too. A disconnected commit-only caller
        // cannot strand a capacity slot after its blocking commit succeeds.
        server_owned(async move {
            let runtime = driver.runtime.clone();
            let source = candidate.clone();
            let exact = command.clone();
            let receipt = with_store_value(state, move |store| {
                store.record_sandbox_observation(&exact, &runtime, &source.observation)
            })
            .await
            .map_err(|e| e.0)?;
            driver.forget_committed(&command)?;
            Ok(receipt)
        })
        .await
    }
    async fn save(
        self: &Arc<Self>,
        state: AppState,
        command: Envelope,
        observation: SandboxObservation,
        capacity: Arc<OwnedSemaphorePermit>,
        internal: bool,
    ) -> Result<Receipt, LabError> {
        let id = command.payload["observation_id"]
            .as_str()
            .ok_or_else(|| invalid("Sandbox observation ID required"))?
            .to_owned();
        let candidate = Arc::new(Candidate {
            command: command.clone(),
            observation,
            _capacity: capacity,
        });
        {
            let mut pending = self.candidates.lock().map_err(|_| unavailable())?;
            if pending.contains_key(&id) {
                return Err(conflict(
                    "Sandbox observation ID already has retained source",
                ));
            }
            pending.insert(id, candidate.clone());
        }
        // On commit/CAS/storage failure the typed original remains in this
        // bounded map. An explicit commit-only request can use it; no SDK resend.
        if internal {
            let captured = candidate.clone();
            let runtime = self.runtime.clone();
            let receipt = with_store_value(state, move |store| {
                let mut exact = command;
                let id = attempt(&exact)?;
                let p = phase(&exact)?;
                for k in [
                    core::phase_key(&id, &p)?,
                    format!(
                        "sandbox_observation:{}",
                        exact.payload["observation_id"]
                            .as_str()
                            .ok_or_else(|| invalid("Sandbox observation ID required"))?
                    ),
                ] {
                    exact
                        .preconditions
                        .insert(k.clone(), store.entity(&k)?.map_or(0, |e| e.version));
                }
                store.record_sandbox_observation(&exact, &runtime, &captured.observation)
            })
            .await
            .map_err(|e| e.0)?;
            let id = candidate.command.payload["observation_id"]
                .as_str()
                .ok_or_else(|| invalid("Sandbox observation ID required"))?;
            self.candidates
                .lock()
                .map_err(|_| unavailable())?
                .remove(id);
            Ok(receipt)
        } else {
            self.commit(state, command, candidate).await
        }
    }
}

/// No Store or AppState may be captured by production callers of this helper.
/// Only fixed typed permit/probe invocation closures occur below; no wire callback.
async fn outside_store<T, F, G>(owner: G, operation: F) -> Result<T, LabError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, LabError> + Send + 'static,
    G: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let _owner = owner;
        operation()
    })
    .await
    .map_err(|_| unavailable())?
}
async fn server_owned<T, F>(operation: F) -> Result<T, LabError>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T, LabError>> + Send + 'static,
{
    let (send, receive) = oneshot::channel();
    tokio::spawn(async move {
        let _ = send.send(operation.await);
    });
    receive.await.map_err(|_| unavailable())?
}
async fn phase_store<T, F>(
    state: AppState,
    owner: Arc<PhaseOwner>,
    capacity: Arc<OwnedSemaphorePermit>,
    operation: F,
) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&mut Store) -> Result<T, LabError> + Send + 'static,
{
    with_store_value(state, move |store| {
        let _owner = owner;
        let _capacity = capacity;
        operation(store)
    })
    .await
}
fn observation_command(consumption: &Receipt, id: &str, p: &str) -> Result<Envelope, LabError> {
    let binding = lab_core::canonical_record_bytes(
        &json!({"profile":"rust_sandbox_owner_observation_v1",
        "consumption_head":consumption.head,"attempt_id":id,"phase":p,
        "consumption_command_id":consumption.command_id,"consumption_sequence":consumption.sequence}),
    )?;
    let hash = sagrada_lab::sha256(&binding);
    let observation_id = format!("sbobs-{hash}");
    Ok(Envelope {
        schema_version: 2,
        command_id: format!("sbrec-{hash}"),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: "remote_sandbox.observe".into(),
        payload: json!({"attempt_id":id,"observation_id":observation_id,"phase":p}),
    })
}
fn phase_view(o: &core::PhaseObservation) -> Value {
    json!({"observation_id":o.observation_id,"state":o.state,"sandbox_id":o.sandbox_id,
        "task_id":o.task_id,"on_time":o.on_time})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    command: Envelope,
    launch_base64: String,
}

pub(crate) fn routes(driver: Arc<SandboxOwnerDriver>) -> Router<AppState> {
    Router::new()
        .route("/v2/sandbox/start", post(start))
        .route("/v2/sandbox/commands", post(commands))
        .route("/v2/sandbox/attempts/{attempt_id}", get(status))
        .layer(Extension(driver))
}
async fn start(
    State(state): State<AppState>,
    Extension(driver): Extension<Arc<SandboxOwnerDriver>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    let input: StartRequest = science::parse(&headers, body)?;
    let command = input.command;
    lab_core::validate_envelope(&command)?;
    if command.command_type != "attempt.consume_start" {
        return Err(invalid("Sandbox start requires original consumed-start command").into());
    }
    let id = attempt(&command)?;
    let launch = decode_launch(&input.launch_base64)?;
    let selected = command.clone();
    let check = driver.runtime.clone();
    let frozen = id.clone();
    // A replay reads retained state and never waits for the SDK slot.
    let replay = command.clone();
    if let Some(r) = with_store_value(state.clone(), move |store| retained(store, &replay)).await? {
        with_store_value(state, move |store| {
            dispatch_bytes(&transport(store, &frozen)?, &check, &launch).map(|_| ())
        })
        .await?;
        return Ok(Json(r));
    }
    let (owner, capacity) = driver.begin(&command, &id, "create")?;
    let (admission, owned) = phase_store(
        state.clone(),
        owner.clone(),
        capacity.clone(),
        move |store| {
            let t = transport(store, &frozen)?;
            let owned = dispatch_bytes(&t, &check, &launch)?;
            Ok((store.execution_admission(&selected)?, owned))
        },
    )
    .await?;
    let snapshot = match admission {
        ExecutionAdmission::Retained(r) => return Ok(Json(r)),
        ExecutionAdmission::Pending(s) => s,
    };
    let runtime = driver.runtime.clone();
    // Verification/current source reads do not borrow Store or wait on SDK.
    let (verified, adapter) = outside_store((owner.clone(), capacity.clone()), move || {
        let verified = runtime.qualify_start(snapshot.verify()?)?;
        Ok((verified, runtime.adapter_binding()?))
    })
    .await?;
    let runtime = driver.runtime.clone();
    let (send, receive) = oneshot::channel();
    tokio::spawn(async move {
        let consumed = phase_store(
            state.clone(),
            owner.clone(),
            capacity.clone(),
            move |store| store.consume_remote_tiny_start(verified, Some(&adapter), owned),
        )
        .await;
        let (receipt, permit) = match consumed {
            Ok(RemoteStartAdmission::Retained(r)) => {
                let _ = send.send(Ok(r));
                return;
            }
            Ok(RemoteStartAdmission::Fresh { receipt, permit }) => (receipt, permit),
            Err(e) => {
                let _ = send.send(Err(e.0));
                return;
            }
        };
        let _ = send.send(Ok(receipt.clone()));
        let acquired = outside_store((owner.clone(), capacity.clone()), move || {
            permit.invoke_sandbox(&runtime)
        })
        .await;
        let outcome = async {
            let observation = acquired?;
            let record = observation_command(&receipt, &id, "create")?;
            driver
                .save(state, record, observation, capacity, true)
                .await?;
            Ok::<(), LabError>(())
        }
        .await;
        if outcome.is_err() {
            eprintln!("labd: Sandbox create unresolved; inspect retained state; no resend");
        }
    });
    Ok(Json(receive.await.map_err(|_| unavailable())??))
}

async fn commands(
    State(state): State<AppState>,
    Extension(driver): Extension<Arc<SandboxOwnerDriver>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    if !matches!(
        command.command_type.as_str(),
        "remote_sandbox.observe" | "remote_sandbox.bootstrap_consume" | "remote_tiny.ack_bind"
    ) {
        return Err(invalid("Sandbox owner command refused").into());
    }
    let selected = command.clone();
    if let Some(r) = with_store_value(state.clone(), move |store| {
        if let Some(r) = retained(store, &selected)? {
            return Ok(Some(r));
        }
        if selected.command_type == "remote_sandbox.observe" {
            core::validate(&selected)?;
            let id = selected.payload["observation_id"]
                .as_str()
                .ok_or_else(|| invalid("Sandbox observation ID required"))?;
            if store
                .entity(&format!("sandbox_observation:{id}"))?
                .is_some()
            {
                return Err(conflict(
                    "Sandbox observation ID already belongs to a retained command",
                ));
            }
        }
        Ok(None)
    })
    .await?
    {
        driver.forget_committed(&command)?;
        return Ok(Json(r));
    }
    let id = attempt(&command)?;
    if command.command_type == "remote_tiny.ack_bind" {
        let verifier = driver.verifier.clone();
        return Ok(Json(
            with_store_value(state, move |store| {
                store.bind_remote_tiny_ack(&command, &verifier)
            })
            .await?,
        ));
    }
    if command.command_type == "remote_sandbox.observe" {
        core::validate(&command)?;
        if let Some(candidate) = driver.candidate(&command)? {
            return Ok(Json(driver.commit(state, command, candidate).await?));
        }
        let p = phase(&command)?;
        if !matches!(p.as_str(), "task" | "status") {
            return Err(conflict("no retained fixed source for commit-only observation").into());
        }
        let (owner, capacity) = driver.begin(&command, &id, &p)?;
        let runtime = driver.runtime.clone();
        let selected = id.clone();
        let probe = phase_store(
            state.clone(),
            owner.clone(),
            capacity.clone(),
            move |store| {
                if p == "task" {
                    store.prepare_sandbox_task_read(&selected)
                } else {
                    store.prepare_sandbox_status_read(&selected)
                }
            },
        )
        .await?;
        let (send, receive) = oneshot::channel();
        tokio::spawn(async move {
            let result = async {
                let observation = outside_store((owner.clone(), capacity.clone()), move || {
                    probe.invoke(&runtime)
                })
                .await?;
                driver
                    .save(state, command, observation, capacity, false)
                    .await
            }
            .await;
            let _ = send.send(result);
        });
        return Ok(Json(receive.await.map_err(|_| unavailable())??));
    }
    core::validate(&command)?;
    let (owner, capacity) = driver.begin(&command, &id, "bootstrap")?;
    let runtime = driver.runtime.clone();
    let (send, receive) = oneshot::channel();
    tokio::spawn(async move {
        let preparation = phase_store(
            state.clone(),
            owner.clone(),
            capacity.clone(),
            move |store| store.sandbox_bootstrap_preparation(&command),
        )
        .await;
        let snapshot = match preparation {
            Ok(SandboxBootstrapPreparation::Retained(r)) => {
                let _ = send.send(Ok(r));
                return;
            }
            Ok(SandboxBootstrapPreparation::Pending(snapshot)) => snapshot,
            Err(e) => {
                let _ = send.send(Err(e.0));
                return;
            }
        };
        // The operational source checker can contact the fixed Unix peer. It
        // must finish outside Store, before current gates/CAS consume its proof.
        let source_runtime = runtime.clone();
        let verified = match outside_store((owner.clone(), capacity.clone()), move || {
            snapshot.verify(&source_runtime)
        })
        .await
        {
            Ok(verified) => verified,
            Err(error) => {
                let _ = send.send(Err(error));
                return;
            }
        };
        let consumed = phase_store(
            state.clone(),
            owner.clone(),
            capacity.clone(),
            move |store| store.consume_sandbox_bootstrap(verified),
        )
        .await;
        let (receipt, permit) = match consumed {
            Ok(SandboxBootstrapAdmission::Retained(r)) => {
                let _ = send.send(Ok(r));
                return;
            }
            Ok(SandboxBootstrapAdmission::Fresh { receipt, permit }) => (receipt, permit),
            Err(e) => {
                let _ = send.send(Err(e.0));
                return;
            }
        };
        let _ = send.send(Ok(receipt.clone()));
        let acquired = outside_store((owner.clone(), capacity.clone()), move || {
            permit.invoke(&runtime)
        })
        .await;
        let outcome = async {
            let observation = acquired?;
            let record = observation_command(&receipt, &id, "bootstrap")?;
            driver
                .save(state, record, observation, capacity, true)
                .await?;
            Ok::<(), LabError>(())
        }
        .await;
        if outcome.is_err() {
            eprintln!("labd: Sandbox bootstrap unresolved; inspect retained state; no resend");
        }
    });
    Ok(Json(receive.await.map_err(|_| unavailable())??))
}

fn status_snapshot(
    store: &Store,
    id: &str,
    runtime: &FixedSandboxRuntime,
) -> Result<Value, LabError> {
    lab_core::validate_id(id)?;
    let r = Lookup(store);
    let (_, a) = ex::attempt(&r, id)?;
    let t = transport(store, id)?;
    if &t.target != runtime.target() {
        return Err(invalid("Sandbox status target differs"));
    }
    let dispatch = store.entity(&format!("remote_tiny_dispatch:{id}"))?;
    let consumption = dispatch
        .as_ref()
        .and_then(|d| d.data.get("consumption_command_id"))
        .and_then(Value::as_str)
        .map(|c| store.receipt(c))
        .transpose()?
        .flatten();
    let bootstrap_intent = store.entity(&format!("sandbox_bootstrap_intent:{id}"))?;
    let mut phases = BTreeMap::new();
    for p in ["create", "task", "bootstrap", "status"] {
        let mut value = core::phase(&r, id, p)?.map(|(_, o)| phase_view(&o));
        // Accepted phase pointers omit unknown observations. Effect observation
        // IDs are deterministic, so read their exact retained row too, no scan.
        if value.is_none() {
            let receipt = if p == "create" {
                consumption.clone()
            } else if p == "bootstrap" {
                bootstrap_intent
                    .as_ref()
                    .and_then(|x| x.data.get("consumption_command_id"))
                    .and_then(Value::as_str)
                    .map(|c| store.receipt(c))
                    .transpose()?
                    .flatten()
            } else {
                None
            };
            if let Some(receipt) = receipt {
                let c = observation_command(&receipt, id, p)?;
                let oid = c.payload["observation_id"]
                    .as_str()
                    .ok_or_else(|| invalid("Sandbox retained observation ID"))?;
                if let Some(row) = store.entity(&format!("sandbox_observation:{oid}"))? {
                    let o: core::PhaseObservation = serde_json::from_value(row.data)
                        .map_err(|_| invalid("Sandbox retained observation malformed"))?;
                    if o.attempt_id != id || o.phase != p {
                        return Err(invalid("Sandbox retained observation differs"));
                    }
                    value = Some(phase_view(&o));
                }
            }
        }
        phases.insert(p, value);
    }
    let bootstrap = bootstrap_intent.is_some();
    let hashes = if core::created_task_identity(&r, id)?.is_some() {
        let (packet, prepared) = store.prepare_sandbox_bootstrap(runtime, id)?;
        Some(
            json!({"payload_sha256":sagrada_lab::sha256(&packet),"prepared_sha256":sagrada_lab::sha256(&prepared)}),
        )
    } else {
        None
    };
    let ack = store.entity(&format!("remote_tiny_ack:{id}"))?.is_some();
    let compute = store
        .entity(&format!("remote_tiny_compute:{id}"))?
        .is_some();
    Ok(
        json!({"schema_version":1,"profile":"rust_sandbox_owner_status_v1","generation":store.info()?.generation,
        "attempt_id":id,"execution_id":a.execution_id,"attempt_status":a.status,
        "recipe_sha256":t.target.deployment_sha256,"consumption":consumption,"phases":phases,
        "bootstrap_consumed":bootstrap,"bootstrap_hashes":hashes,"ack_bound":ack,"compute_consumed":compute,"collection_id":a.collection_id,
        "sdk_called":false,"compute_grant_reissued":false,"settled":false,"reservation_released":false}),
    )
}
async fn status(
    State(state): State<AppState>,
    Extension(driver): Extension<Arc<SandboxOwnerDriver>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let selected = id.clone();
    let runtime = driver.runtime.clone();
    let mut value = with_store_value(state, move |store| {
        status_snapshot(store, &selected, &runtime)
    })
    .await?;
    let flights: Vec<_> = driver
        .flights
        .lock()
        .map_err(|_| unavailable())?
        .iter()
        .filter(|(_, f)| f.attempt == id)
        .map(|(c, f)| json!({"command_id":c,"phase":f.phase}))
        .collect();
    let pending: Vec<_> = driver.candidates.lock().map_err(|_| unavailable())?.values()
        .filter(|c| c.command.payload["attempt_id"] == id).map(|c| json!({"observation_id":c.command.payload["observation_id"],
            "phase":c.command.payload["phase"],"record_command":c.command,"current_preconditions_required":true})).collect();
    value["state"] = json!(if !value["collection_id"].is_null() {
        "collected"
    } else if !pending.is_empty() {
        "observation_commit_pending"
    } else if !flights.is_empty() {
        "pending"
    } else if value["phases"]["status"]["state"] == "terminal" {
        "provider_terminal"
    } else if value["ack_bound"] == true {
        "worker_ready"
    } else if !value["consumption"].is_null() {
        "pending_or_unknown"
    } else {
        "not_started"
    });
    value["in_flight"] = json!(flights);
    value["pending_observation_commits"] = json!(pending);
    Ok(Json(value))
}

#[cfg(test)]
#[path = "sandbox_owner_tests.rs"]
mod tests;
