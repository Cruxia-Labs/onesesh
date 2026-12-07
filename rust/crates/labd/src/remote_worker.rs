//! Attempt-scoped remote Tiny ingress, independent of the owner API bearer.
//!
//! These handlers do not infer a trusted TLS origin from HTTP headers. Default
//! service construction leaves the production channel unavailable. Explicit
//! Sandbox construction requires the sealed installed verifier; disposable
//! qualification fixtures have a separate feature-gated constructor.
//! Rust Store owns preparation, one-use compute, byte custody and collection;
//! HTTP retries can never reconstruct a compute grant or dispatch another job.
use crate::{with_store_value, ApiError, AppState};
use axum::{
    body::{Body, Bytes},
    extract::{rejection::BytesRejection, DefaultBodyLimit, Extension, Path, Request, State},
    http::{
        header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE},
        HeaderMap, Method, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{worker_gate as core, Envelope, LabError};
use lab_store::{
    worker_gate::{ComputeAdmission, FixedWorkerVerifier, ResultManifest},
    Store,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use subtle::ConstantTimeEq;

const IDENTITY: &str = "x-research-lab-worker-identity";
const PREPARATION: &str = "x-research-lab-preparation-id";
const COMPUTE_NONCE: &str = "x-research-lab-compute-nonce";
const ARTIFACT: &str = "x-research-lab-artifact-sha256";
const MAX_IDENTITY: usize = 3072;
const MAX_CONTROL: usize = 1024 * 1024;
const MAX_METADATA: usize = 128 * 1024;
const MAX_BYTES: usize = 16 * 1024 * 1024;

/// Installed service capability, never selected from request JSON or proxy
/// headers. Production enrollment is supplied by the sealed Store loader.
pub struct RemoteWorkerIngress {
    verifier: Option<Arc<FixedWorkerVerifier>>,
    pub(super) olmo_reports: bool,
}
impl RemoteWorkerIngress {
    pub fn unavailable() -> Self {
        Self { verifier: None,olmo_reports:false }
    }

    #[cfg(target_os="linux")]
    pub(super) fn olmo_reports()->Self {Self{verifier:None,olmo_reports:true}}

    /// Positive installed Sandbox admission, verified by the sealed Store
    /// loader. This is never selected by request JSON or forwarded headers.
    pub fn qualified_sandbox(verifier: FixedWorkerVerifier) -> Result<Self, LabError> {
        verifier.require_qualified_sandbox()?;
        Ok(Self {
            verifier: Some(Arc::new(verifier)),
            olmo_reports:false,
        })
    }

    /// Trusted service composition only. The driver requires this same actual
    /// TLS-qualified, nonfixture verifier and shares its existing runtime Arc.
    pub fn sandbox_owner_driver(
        &self,
    ) -> Result<Arc<crate::sandbox_owner::SandboxOwnerDriver>, LabError> {
        let verifier = self.verifier.clone().ok_or_else(|| {
            LabError::Conflict("production Sandbox worker ingress is unavailable".into())
        })?;
        crate::sandbox_owner::SandboxOwnerDriver::new(verifier)
    }

    /// Explicit simulated channel for disposable qualification only. This is
    /// not TLS, a provider attestation or an installed production authority.
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_fixture(verifier: FixedWorkerVerifier) -> Self {
        Self {
            verifier: Some(Arc::new(verifier)),
            olmo_reports:false,
        }
    }

    fn verifier(&self) -> Result<Arc<FixedWorkerVerifier>, ApiError> {
        self.verifier.clone().ok_or_else(|| {
            LabError::Conflict("authenticated remote worker ingress is not qualified".into()).into()
        })
    }
}

#[derive(Clone)]
struct AuthorizedWorker(core::WorkerIdentity);
// Private request-scoped proof input. Never Debug/Serialize or return it in a
// receipt; the sealed Store verifier compares the actual presented capability.
#[derive(Clone)]
struct PresentedCapability(String);
// One admission owns every blocking Store task until it really finishes, even
// if its HTTP future is canceled. This is neither compute nor billing authority.
#[derive(Clone)]
struct IngressAdmission(Arc<tokio::sync::OwnedSemaphorePermit>);

async fn worker_store<T, F>(
    state: AppState,
    admission: IngressAdmission,
    operation: F,
) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&mut Store) -> Result<T, LabError> + Send + 'static,
{
    with_store_value(state, move |store| {
        let _blocking_owner = admission.0;
        operation(store)
    })
    .await
}

pub(crate) fn routes(state: AppState) -> Router<AppState> {
    let outputs = Router::new()
        .route(
            "/v1/remote-worker/output/{slot}",
            get(output_status).put(output),
        )
        .route(
            "/v2/remote-worker/output/{slot}",
            get(output_status).put(output),
        )
        .layer(DefaultBodyLimit::max(MAX_BYTES));
    Router::new()
        .route("/v1/remote-worker/ready", get(ready))
        .route("/v1/remote-worker/prepare", post(prepare))
        .route("/v1/remote-worker/context", get(context))
        .route("/v1/remote-worker/input/{role}", get(input))
        .route("/v1/remote-worker/start", post(start))
        .route("/v2/remote-worker/ready", get(ready))
        .route("/v2/remote-worker/prepare", post(prepare))
        .route("/v2/remote-worker/context", get(context))
        .route("/v2/remote-worker/input/{role}", get(input))
        .route("/v2/remote-worker/start", post(start))
        .route(
            "/v1/remote-worker/complete",
            get(completion_status).post(complete),
        )
        .route(
            "/v2/remote-worker/complete",
            get(completion_status).post(complete),
        )
        .layer(DefaultBodyLimit::max(MAX_CONTROL))
        .merge(outputs)
        .layer(middleware::from_fn_with_state(state, authorize_worker))
}

fn invalid(s: &str) -> ApiError {
    LabError::Invalid(s.into()).into()
}
fn conflict(s: &str) -> ApiError {
    LabError::Conflict(s.into()).into()
}
fn one<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, ApiError> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| invalid("one exact remote worker header required"))?;
    if values.next().is_some() {
        return Err(invalid("duplicate remote worker header"));
    }
    Ok(value)
}
fn id_header(headers: &HeaderMap, name: &'static str) -> Result<String, ApiError> {
    let value = one(headers, name)?.to_owned();
    lab_core::validate_id(&value)?;
    Ok(value)
}
fn hash_header(headers: &HeaderMap, name: &'static str) -> Result<String, ApiError> {
    let value = one(headers, name)?.to_owned();
    lab_core::validate_digest(&value)?;
    Ok(value)
}
fn worker_identity(headers: &HeaderMap) -> Result<core::WorkerIdentity, ApiError> {
    let encoded = one(headers, IDENTITY)?;
    if encoded.is_empty() || encoded.len() > 4 * ((MAX_IDENTITY + 2) / 3) {
        return Err(invalid("remote worker identity bound"));
    }
    let raw = STANDARD
        .decode(encoded)
        .map_err(|_| invalid("remote worker identity encoding"))?;
    if raw.is_empty() || raw.len() > MAX_IDENTITY || STANDARD.encode(&raw) != encoded {
        return Err(invalid("remote worker identity encoding"));
    }
    let value = lab_core::decode_record_json(&raw)?;
    if lab_core::canonical_record_bytes(&value)? != raw {
        return Err(invalid("remote worker identity must be canonical"));
    }
    let identity: core::WorkerIdentity =
        serde_json::from_value(value).map_err(|_| invalid("remote worker identity fields"))?;
    core::validate_identity(&identity)?;
    // Optional Rust compatibility fields must not admit extra JSON spellings:
    // V2 omits old empty IDs, and V1 omits the absent Sandbox field entirely.
    if lab_core::canonical_record_bytes(
        &serde_json::to_value(&identity).map_err(|_| invalid("remote worker identity encoding"))?,
    )? != raw
    {
        return Err(invalid("remote worker identity shape differs"));
    }
    Ok(identity)
}
fn declared_length(headers: &HeaderMap) -> Result<usize, ApiError> {
    let value = one(headers, CONTENT_LENGTH.as_str())?;
    if value.is_empty()
        || value.len() > 9
        || !value.bytes().all(|b| b.is_ascii_digit())
        || value.len() > 1 && value.starts_with('0')
    {
        return Err(invalid("remote worker content length"));
    }
    value
        .parse()
        .map_err(|_| invalid("remote worker content length"))
}
fn validate_request_headers(request: &Request) -> Result<(), ApiError> {
    let headers = request.headers();
    if ["transfer-encoding", "content-encoding", "trailer"]
        .iter()
        .any(|k| headers.contains_key(*k))
    {
        return Err(invalid("remote worker encoded request refused"));
    }
    if request.method() == Method::GET {
        if headers.contains_key(CONTENT_LENGTH) && declared_length(headers)? != 0 {
            return Err(invalid("remote worker reads have no body"));
        }
        return Ok(());
    }
    let binary = request.method() == Method::PUT;
    let maximum = if binary { MAX_BYTES } else { MAX_CONTROL };
    if declared_length(headers)? > maximum
        || one(headers, CONTENT_TYPE.as_str())?
            != if binary {
                "application/octet-stream"
            } else {
                "application/json"
            }
    {
        return Err(invalid("remote worker body type or bound"));
    }
    Ok(())
}
async fn authorize_worker(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"error":"unauthorized_worker"})),
        )
            .into_response()
    };
    let identity = match worker_identity(request.headers()) {
        Ok(v) => v,
        Err(_) => return unauthorized(),
    };
    let route_version = if request.uri().path().starts_with("/v1/remote-worker/") {
        1
    } else {
        2
    };
    if identity.schema_version != route_version {
        return invalid("remote worker URI/identity version differs").into_response();
    }
    let bearer = match one(request.headers(), AUTHORIZATION.as_str())
        .ok()
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        Some(v) if lab_core::validate_digest(v).is_ok() => v,
        _ => return unauthorized(),
    };
    // Deliberate key separation: the owner bearer never becomes a worker key,
    // even if an operator accidentally reused that string in a launch fixture.
    if bool::from(state.token.as_slice().ct_eq(bearer.as_bytes())) {
        return unauthorized();
    }
    if state.remote_worker.verifier.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({"error":"worker_ingress_unqualified"})),
        )
            .into_response();
    }
    // Admission precedes even authentication's Store lookup. The clone moved
    // into that blocking task survives a disconnected/canceled HTTP caller.
    let admission = match state.science_slots.clone().try_acquire_owned() {
        Ok(slot) => IngressAdmission(Arc::new(slot)),
        Err(_) => return conflict("remote worker ingress capacity occupied").into_response(),
    };
    let selected = identity.clone();
    let expected = worker_store(state.clone(), admission.clone(), move |store| {
        if store.info()?.generation != selected.authority_generation {
            return Err(LabError::Invalid("worker generation differs".into()));
        }
        store.remote_tiny_capability_sha256(&selected.attempt_id)
    })
    .await;
    let presented = sagrada_lab::sha256(bearer.as_bytes());
    let presented_capability = bearer.to_owned();
    if !expected
        .ok()
        .is_some_and(|v| bool::from(v.as_bytes().ct_eq(presented.as_bytes())))
    {
        return unauthorized();
    }
    if let Err(error) = validate_request_headers(&request) {
        return error.into_response();
    }
    request.extensions_mut().insert(AuthorizedWorker(identity));
    request
        .extensions_mut()
        .insert(PresentedCapability(presented_capability));
    request.extensions_mut().insert(admission.clone());
    let response = next.run(request).await;
    drop(admission);
    response
}

fn body(
    headers: &HeaderMap,
    bytes: Result<Bytes, BytesRejection>,
    maximum: usize,
) -> Result<Bytes, ApiError> {
    let bytes = bytes.map_err(|_| invalid("remote worker body unavailable or excessive"))?;
    if bytes.len() > maximum || declared_length(headers)? != bytes.len() {
        return Err(invalid("remote worker body length differs"));
    }
    Ok(bytes)
}
fn flat_body(
    raw: &[u8],
    selected: &core::WorkerIdentity,
    extra: &[&str],
) -> Result<Value, ApiError> {
    let value = lab_core::decode_record_json(raw)?;
    let identity_value =
        serde_json::to_value(selected).map_err(|_| invalid("worker identity encoding"))?;
    let expected: BTreeSet<_> = identity_value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .chain(extra.iter().copied())
        .collect();
    if value
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect::<BTreeSet<_>>())
        != Some(expected)
    {
        return Err(invalid("remote worker mutation fields differ"));
    }
    let mut only_identity = value.clone();
    for name in extra {
        only_identity.as_object_mut().unwrap().remove(*name);
    }
    let supplied: core::WorkerIdentity = serde_json::from_value(only_identity)
        .map_err(|_| invalid("remote worker mutation identity"))?;
    if supplied != *selected {
        return Err(invalid("remote worker header/body identity differs"));
    }
    Ok(value)
}
fn text(value: &Value, name: &str) -> Result<String, ApiError> {
    value
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid("remote worker binding field unavailable"))
}
fn wire(
    identity: &core::WorkerIdentity,
    profile: &str,
    extra: Value,
) -> Result<Response, ApiError> {
    let mut value = serde_json::to_value(identity).map_err(|_| invalid("worker reply encoding"))?;
    value["profile"] = json!(wire_profile(identity, profile)?);
    for (name, item) in extra
        .as_object()
        .ok_or_else(|| invalid("worker reply fields"))?
    {
        value
            .as_object_mut()
            .unwrap()
            .insert(name.clone(), item.clone());
    }
    bytes_response(
        lab_core::canonical_record_bytes(&value)?,
        "application/json",
    )
}
fn wire_profile(identity: &core::WorkerIdentity, profile_v1: &str) -> Result<String, ApiError> {
    core::validate_identity(identity)?;
    match identity.schema_version {
        1 => Ok(profile_v1.into()),
        2 => profile_v1
            .strip_suffix("_v1")
            .map(|v| format!("{v}_v2"))
            .ok_or_else(|| invalid("worker reply version unavailable")),
        _ => Err(invalid("worker reply version unavailable")),
    }
}
fn bytes_response(bytes: Vec<u8>, media: &'static str) -> Result<Response, ApiError> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, media)
        .header(CONTENT_LENGTH, bytes.len().to_string())
        .header("Cache-Control", "no-store")
        .body(Body::from(bytes))
        .map_err(|_| invalid("worker response unavailable"))
}
fn deterministic(
    label: &str,
    identity: &core::WorkerIdentity,
    extra: &Value,
) -> Result<String, LabError> {
    let raw = lab_core::canonical_record_bytes(
        &json!({"profile":label,"identity":identity,"binding":extra}),
    )?;
    Ok(format!("rw-{}", sagrada_lab::sha256(&raw)))
}
fn command(
    store: &Store,
    id: String,
    kind: &str,
    payload: Value,
    keys: &[String],
) -> Result<Envelope, LabError> {
    let mut preconditions = BTreeMap::new();
    for key in keys {
        preconditions.insert(key.clone(), store.entity(key)?.map_or(0, |v| v.version));
    }
    Ok(Envelope {
        schema_version: 2,
        command_id: id,
        expected_head: None,
        preconditions,
        command_type: kind.into(),
        payload,
    })
}

fn worker_channel(
    verifier: &FixedWorkerVerifier,
    store: &Store,
    identity: core::WorkerIdentity,
    capability: &str,
) -> Result<lab_store::worker_gate::WorkerChannelObservation, LabError> {
    if identity.schema_version == 2 {
        verifier.authenticate_sandbox_worker(store, identity, capability)
    } else {
        verifier.observe_worker(identity)
    }
}

async fn ready(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(admission): Extension<IngressAdmission>,
) -> Result<Response, ApiError> {
    let selected = identity.clone();
    let value = worker_store(state, admission, move |store| {
        store.remote_tiny_readiness(&selected)
    })
    .await?;
    let status = match value.get("state").and_then(Value::as_str) {
        Some("ready") => "ready",
        Some("pending") => "pending",
        Some("consumed") => "refused",
        _ => return Err(invalid("worker readiness state unavailable")),
    };
    wire(
        &identity,
        "rust_remote_tiny_ready_v1",
        json!({"state":status}),
    )
}

async fn prepare(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(PresentedCapability(capability)): Extension<PresentedCapability>,
    Extension(admission): Extension<IngressAdmission>,
    headers: HeaderMap,
    raw: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let raw = body(&headers, raw, MAX_CONTROL)?;
    flat_body(&raw, &identity, &[])?;
    let preparation_id = deterministic("remote_worker_preparation_v1", &identity, &json!({}))?;
    let verifier = state.remote_worker.verifier()?;
    let selected = identity.clone();
    let id = preparation_id.clone();
    let context_ref = worker_store(state, admission, move |store| {
        let key = format!("remote_tiny_preparation:{id}");
        let command_id = deterministic("remote_worker_prepare_command_v1", &selected, &json!({}))?;
        if store.receipt(&command_id)?.is_none() {
            let c = command(
                store,
                command_id,
                "remote_tiny.prepare_worker",
                json!({"preparation_id":id,"identity":selected}),
                &[
                    format!("attempt:{}", selected.attempt_id),
                    key.clone(),
                    format!("remote_tiny_instance:{}", selected.worker_instance_id),
                ],
            )?;
            let channel = worker_channel(&verifier, store, selected.clone(), &capability)?;
            store.prepare_remote_tiny_worker(&c, channel)?;
        }
        let row = store
            .entity(&key)?
            .ok_or_else(|| LabError::Conflict("retained preparation unavailable".into()))?;
        let p: core::PreparedData = serde_json::from_value(row.data)
            .map_err(|_| LabError::Invalid("retained preparation malformed".into()))?;
        if p.identity != selected || p.preparation_id != id {
            return Err(LabError::Conflict(
                "retained preparation identity differs".into(),
            ));
        }
        Ok(p.context)
    })
    .await?;
    wire(
        &identity,
        "rust_remote_tiny_preparation_v1",
        json!({"preparation_id":preparation_id,
        "context_sha256":context_ref.sha256,"context_size_bytes":context_ref.size_bytes}),
    )
}

async fn context(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(admission): Extension<IngressAdmission>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let preparation = id_header(&headers, PREPARATION)?;
    let raw = worker_store(state, admission, move |store| {
        store.remote_tiny_context(&preparation, &identity)
    })
    .await?;
    bytes_response(raw, "application/json")
}
async fn input(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(admission): Extension<IngressAdmission>,
    Path(role): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !matches!(
        role.as_str(),
        "request"
            | "training_data"
            | "evaluation_data"
            | "parent_manifest"
            | "parent_checkpoint"
            | "checkpoint"
    ) {
        return Err(invalid("remote worker input role refused"));
    }
    let preparation = id_header(&headers, PREPARATION)?;
    let raw = worker_store(state, admission, move |store| {
        store.remote_tiny_input(&preparation, &identity, &role)
    })
    .await?;
    bytes_response(raw, "application/octet-stream")
}

async fn start(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(PresentedCapability(capability)): Extension<PresentedCapability>,
    Extension(admission): Extension<IngressAdmission>,
    headers: HeaderMap,
    raw: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let raw = body(&headers, raw, MAX_CONTROL)?;
    let value = flat_body(&raw, &identity, &["preparation_id", "start_nonce"])?;
    let preparation = text(&value, "preparation_id")?;
    let nonce = text(&value, "start_nonce")?;
    lab_core::validate_id(&preparation)?;
    lab_core::validate_digest(&nonce)?;
    if id_header(&headers, PREPARATION)? != preparation {
        return Err(invalid("worker preparation header differs"));
    }
    let verifier = state.remote_worker.verifier()?;
    let selected = identity.clone();
    let admission = worker_store(state, admission, move |store| {
        let id = deterministic("remote_worker_compute_command_v1", &selected, &json!({"preparation_id":preparation,"start_nonce":nonce}))?;
        // A retained receipt is status only. Never recreate the consumed grant.
        if store.receipt(&id)?.is_some() { return Err(LabError::Conflict("remote compute already consumed; no replayable grant".into())); }
        let c = command(store, id, "remote_tiny.compute_start", json!({"attempt_id":selected.attempt_id,"preparation_id":preparation,"start_nonce":nonce}),
            &[format!("attempt:{}", selected.attempt_id), format!("remote_tiny_preparation:{preparation}"), format!("remote_tiny_compute:{}", selected.attempt_id)])?;
        let channel = worker_channel(&verifier, store, selected, &capability)?;
        store.consume_remote_tiny_compute(&c, channel)
    }).await?;
    match admission {
        ComputeAdmission::Retained(_) => Err(conflict(
            "remote compute already consumed; no replayable grant",
        )),
        ComputeAdmission::Fresh { permit, .. } => {
            let grant = permit.deliver()?;
            bytes_response(
                lab_core::canonical_record_bytes(
                    &serde_json::to_value(grant).map_err(|_| invalid("worker grant encoding"))?,
                )?,
                "application/json",
            )
        }
    }
}

fn custody(
    identity: &core::WorkerIdentity,
    preparation: &str,
    nonce: &str,
    output: &lab_core::execution::OutputBinding,
) -> Result<Response, ApiError> {
    wire(
        identity,
        "rust_remote_tiny_custody_v1",
        json!({"preparation_id":preparation,"compute_nonce":nonce,
        "slot":output.slot,"artifact_sha256":output.artifact_sha256,"size_bytes":output.size_bytes,
        "stored":true,"accepted":false,"settled":false,"reservation_released":false}),
    )
}
async fn output(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(PresentedCapability(capability)): Extension<PresentedCapability>,
    Extension(admission): Extension<IngressAdmission>,
    Path(slot): Path<String>,
    headers: HeaderMap,
    raw: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    lab_core::validate_id(&slot)?;
    let preparation = id_header(&headers, PREPARATION)?;
    let nonce = hash_header(&headers, COMPUTE_NONCE)?;
    let hash = hash_header(&headers, ARTIFACT)?;
    let raw = body(&headers, raw, MAX_BYTES)?;
    if sagrada_lab::sha256(&raw) != hash {
        return Err(invalid("worker artifact hash differs"));
    }
    let bytes = raw.to_vec();
    let verifier = state.remote_worker.verifier()?;
    let selected = identity.clone();
    let prep = preparation.clone();
    let cn = nonce.clone();
    let output = worker_store(state, admission, move |store| {
        if let Some(old) = store.remote_tiny_output_status(&selected, &prep, &cn, &slot)? {
            if old.output.artifact_sha256 != hash || old.output.size_bytes != bytes.len() as u64 {
                return Err(LabError::Conflict("remote output already owns different bytes".into()));
            }
            return Ok(old.output);
        }
        let payload = json!({"attempt_id":selected.attempt_id,"preparation_id":prep,"compute_nonce":cn,"slot":slot,"artifact_sha256":hash,"size_bytes":bytes.len()});
        let id = deterministic("remote_worker_output_command_v1", &selected, &payload)?;
        let c = command(store, id, "remote_tiny.output_stage", payload, &[core::output_key(&selected.attempt_id, &slot)?])?;
        let channel = worker_channel(&verifier, store, selected.clone(), &capability)?;
        store.stage_remote_tiny_output(&c, channel, bytes)?;
        store.remote_tiny_output_status(&selected, &prep, &cn, &slot)?.map(|v| v.output)
            .ok_or_else(|| LabError::Storage("staged output unavailable".into()))
    }).await?;
    custody(&identity, &preparation, &nonce, &output)
}
async fn output_status(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(admission): Extension<IngressAdmission>,
    Path(slot): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    lab_core::validate_id(&slot)?;
    let preparation = id_header(&headers, PREPARATION)?;
    let nonce = hash_header(&headers, COMPUTE_NONCE)?;
    let selected = identity.clone();
    let prep = preparation.clone();
    let cn = nonce.clone();
    let output = worker_store(state, admission, move |store| {
        store.remote_tiny_output_status(&selected, &prep, &cn, &slot)
    })
    .await?
    .ok_or_else(|| {
        ApiError(LabError::NotFound(
            "remote output not retained; do not resend".into(),
        ))
    })?;
    custody(&identity, &preparation, &nonce, &output.output)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionRequest {
    schema_version: u32,
    profile: String,
    identity: core::WorkerIdentity,
    preparation_id: String,
    compute_nonce: String,
    result_manifest_base64: String,
    numerical_report_base64: String,
}
fn metadata(value: &str) -> Result<Vec<u8>, ApiError> {
    if value.is_empty() || value.len() > 4 * ((MAX_METADATA + 2) / 3) {
        return Err(invalid("worker metadata bound"));
    }
    let raw = STANDARD
        .decode(value)
        .map_err(|_| invalid("worker metadata encoding"))?;
    if raw.is_empty() || raw.len() > MAX_METADATA || STANDARD.encode(&raw) != value {
        return Err(invalid("worker metadata encoding"));
    }
    Ok(raw)
}
fn completed(
    identity: &core::WorkerIdentity,
    preparation: &str,
    nonce: &str,
    manifest_sha256: &str,
) -> Result<Response, ApiError> {
    wire(
        identity,
        "rust_remote_tiny_completion_v1",
        json!({"preparation_id":preparation,"compute_nonce":nonce,
        "result_sha256":manifest_sha256,"evidence_complete":true,"accepted":false,"settled":false,"reservation_released":false}),
    )
}
async fn complete(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(PresentedCapability(capability)): Extension<PresentedCapability>,
    Extension(admission): Extension<IngressAdmission>,
    headers: HeaderMap,
    raw: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let raw = body(&headers, raw, MAX_CONTROL)?;
    let request: CompletionRequest = serde_json::from_value(lab_core::decode_record_json(&raw)?)
        .map_err(|_| invalid("worker completion fields"))?;
    if request.schema_version != identity.schema_version
        || request.profile != wire_profile(&identity, "rust_remote_tiny_completion_request_v1")?
        || request.identity != identity
        || request.preparation_id != id_header(&headers, PREPARATION)?
        || request.compute_nonce != hash_header(&headers, COMPUTE_NONCE)?
    {
        return Err(invalid("worker completion attribution differs"));
    }
    let manifest_raw = metadata(&request.result_manifest_base64)?;
    let numerical = metadata(&request.numerical_report_base64)?;
    let manifest: ResultManifest =
        serde_json::from_value(lab_core::decode_record_json(&manifest_raw)?)
            .map_err(|_| invalid("worker result manifest fields"))?;
    if manifest.identity != identity
        || manifest.preparation_id != request.preparation_id
        || manifest.compute_nonce != request.compute_nonce
        || manifest.numerical_report.sha256 != sagrada_lab::sha256(&numerical)
        || manifest.numerical_report.size_bytes != numerical.len() as u64
    {
        return Err(invalid("worker completion original binding differs"));
    }
    let hash = sagrada_lab::sha256(&manifest_raw);
    let verifier = state.remote_worker.verifier()?;
    let selected = identity.clone();
    let check_hash = hash.clone();
    let preparation = request.preparation_id;
    let nonce = request.compute_nonce;
    let prep = preparation.clone();
    let cn = nonce.clone();
    worker_store(state, admission, move |store| {
        if store
            .remote_tiny_completion_status(&selected, &check_hash)?
            .is_some()
        {
            return Ok(());
        }
        let outputs = store.remote_tiny_staged_outputs(&selected, &prep, &cn, &manifest.outputs)?;
        let channel = worker_channel(&verifier, store, selected.clone(), &capability)?;
        let owned = verifier.receive_result(&channel, &manifest_raw, numerical, outputs)?;
        let collection_id = deterministic(
            "remote_worker_collection_v1",
            &selected,
            &json!({"manifest_sha256":check_hash}),
        )?;
        let id = deterministic(
            "remote_worker_collect_command_v1",
            &selected,
            &json!({"manifest_sha256":check_hash}),
        )?;
        let c = command(
            store,
            id,
            "remote_tiny.collect",
            json!({"attempt_id":selected.attempt_id,"collection_id":collection_id}),
            &[
                format!("attempt:{}", selected.attempt_id),
                format!("execution:{}", selected.execution_id),
                format!("remote_tiny_collection:{collection_id}"),
            ],
        )?;
        store.collect_remote_tiny(&c, owned)?;
        Ok(())
    })
    .await?;
    completed(&identity, &preparation, &nonce, &hash)
}
async fn completion_status(
    State(state): State<AppState>,
    Extension(AuthorizedWorker(identity)): Extension<AuthorizedWorker>,
    Extension(admission): Extension<IngressAdmission>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let preparation = id_header(&headers, PREPARATION)?;
    let nonce = hash_header(&headers, COMPUTE_NONCE)?;
    let selected = identity.clone();
    let prep = preparation.clone();
    let cn = nonce.clone();
    let result = worker_store(state, admission, move |store| {
        store.remote_tiny_completion_status_current(&selected, &prep, &cn)
    })
    .await?
    .ok_or_else(|| {
        ApiError(LabError::NotFound(
            "remote completion not retained; do not resend".into(),
        ))
    })?;
    completed(&identity, &preparation, &nonce, &result.manifest.sha256)
}

#[cfg(all(test, feature = "activation-test-fixtures"))]
#[path = "remote_worker_tests.rs"]
mod tests;
