//! Closed administrative owner reads. No normal router, adapter, credential,
//! background queue or caller evidence can become administrative authority.
use axum::{
    body::Bytes, extract::{DefaultBodyLimit, Path, Request, State},
    http::{header::CONTENT_TYPE, HeaderMap, StatusCode}, middleware::{self, Next}, response::{IntoResponse, Response},
    routing::{get, post}, Json, Router,
};
use lab_core::LabError;
use lab_store::Store;
use lab_store::admin_registry::ControlAdmission;
use serde::Serialize;
use std::sync::{Arc, Mutex};
#[cfg(target_os="linux")]
#[path="admin_registry_oci.rs"]
mod oci;

#[derive(Clone)]
struct AdministrativeState {
    store: Arc<Mutex<Store>>,
    token: Arc<Vec<u8>>,
    // Origin comes only from the checked production builder. Unit tests use
    // false with a normal disposable Store; no fixture can report loaded source.
    source_bound: bool,
    control_slots: Arc<tokio::sync::Semaphore>,
    #[cfg(target_os="linux")]
    publication_slots: Arc<tokio::sync::Semaphore>,
    #[cfg(target_os="linux")]
    publication_policy: Arc<Mutex<Option<Arc<lab_store::registry_policy::QualifiedOciPublication>>>>,
}

/// A normal Store cannot be relabeled by choosing this router. The assertion
/// checks the Store-owned source/session/mode and makes no manager/provider call.
pub fn router(store: Store, token: String) -> Result<Router, LabError> {
    if !crate::valid_private_service_token(&token) {
        return Err(LabError::Invalid("invalid private service token".into()));
    }
    if store.calibration_scope().is_some() {
        return Err(LabError::Conflict("calibration requires its private owner router".into()));
    }
    store.check_administrative_registry_mode()?;
    Ok(routes(AdministrativeState {
        store: Arc::new(Mutex::new(store)), token: Arc::new(token.into_bytes()), source_bound: true,
        control_slots: Arc::new(tokio::sync::Semaphore::new(1)),
        #[cfg(target_os="linux")]
        publication_slots: Arc::new(tokio::sync::Semaphore::new(1)),
        #[cfg(target_os="linux")]
        publication_policy: Arc::new(Mutex::new(None)),
    }))
}

fn routes(state: AdministrativeState) -> Router {
    let routes = Router::new()
        .route("/v2/info", get(info))
        .route("/v2/entities/{key}", get(entity))
        .route("/v2/versions/{key}", get(version))
        .route("/v2/receipts/{id}", get(receipt))
        .route("/v2/ready", get(ready))
        .route("/v2/admin-registry/control", post(control));
    #[cfg(target_os="linux")]
    let routes=routes.route("/v2/admin-registry/oci/commands",post(oci::command))
        .route("/v2/admin-registry/oci/prepare",post(oci::prepare));
    routes
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), authorize))
        .with_state(state)
}

async fn authorize(State(state): State<AdministrativeState>, request: Request, next: Next) -> Response {
    if !crate::owner_bearer_authorized(request.headers(), state.token.as_slice()) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"unauthorized"}))).into_response();
    }
    next.run(request).await
}

/// Fixed read closures only; no mutable Store reference or public callback API.
async fn read<T: Serialize + Send + 'static>(
    state: AdministrativeState,
    operation: impl FnOnce(&Store) -> Result<T, LabError> + Send + 'static,
) -> Result<Json<T>, crate::ApiError> {
    let result = tokio::task::spawn_blocking(move || {
        let store = state.store.lock().map_err(|_| LabError::Storage("store lock poisoned".into()))?;
        operation(&store)
    }).await.map_err(|_| crate::ApiError(LabError::Storage("store task unavailable".into())))?;
    Ok(Json(result?))
}

async fn info(State(state): State<AdministrativeState>) -> Result<impl IntoResponse, crate::ApiError> {
    read(state, |store| store.info()).await
}

fn validate_entity_key(key: &str) -> Result<(),LabError> {
    let (kind, id) = key.split_once(':').ok_or_else(|| LabError::Invalid("invalid entity key".into()))?;
    if kind.is_empty() || kind.len() > 80
        || !kind.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_' || byte.is_ascii_digit()) {
        return Err(LabError::Invalid("invalid entity key".into()));
    }
    lab_core::validate_id(id)
}

async fn entity(State(state): State<AdministrativeState>, Path(key): Path<String>) -> Result<impl IntoResponse, crate::ApiError> {
    validate_entity_key(&key)?;
    read(state, move |store| store.entity(&key)?.ok_or_else(|| LabError::NotFound("entity unavailable".into()))).await
}

async fn version(State(state):State<AdministrativeState>, Path(key):Path<String>) -> Result<impl IntoResponse,crate::ApiError> {
    validate_entity_key(&key)?;
    read(state,move |store|store.registry_entity_version(&key)).await
}

async fn receipt(State(state): State<AdministrativeState>, Path(id): Path<String>) -> Result<impl IntoResponse, crate::ApiError> {
    lab_core::validate_id(&id)?;
    read(state, move |store| store.receipt(&id)?.ok_or_else(|| LabError::NotFound("receipt unavailable".into()))).await
}

async fn ready(State(state): State<AdministrativeState>) -> Result<impl IntoResponse, crate::ApiError> {
    let source_bound = state.source_bound;
    // Only inspect a previously prepared selection. A readiness GET never
    // opens a credential, requests an observation or starts a worker.
    #[cfg(target_os="linux")]
    let oci_selection_loaded=state.publication_policy.try_lock().ok().is_some_and(|s|s.is_some());
    #[cfg(not(target_os="linux"))]
    let oci_selection_loaded=false;
    read(state, move |store| {
        // This is a local held-source assertion, not a refreshed manager/checker
        // observation or sender qualification. It cannot arm the Store latch.
        let held_valid = source_bound && store.check_administrative_registry_mode().is_ok();
        Ok(serde_json::json!({
            "schema_version":1, "profile":"administrative_registry_readiness_v1",
            "mode":crate::admin_registry_startup::MODE, "local_reads_available":true,
            "source":{"startup_bound":source_bound,"held_valid":held_valid,"fresh_observation":false},
            "control":{"interface_available":true,"available":source_bound && held_valid,"fresh_authorization":false},
            "oci_archive":{"interface_available":cfg!(target_os="linux"),"selection_loaded":oci_selection_loaded,
                "fresh_consumption_required":true},
            "sender":{"available":false},
            "dispatch":{"available":false}, "ready":false
        }))
    }).await
}

fn decode_control(headers: &HeaderMap, body: &[u8]) -> Result<lab_core::Envelope, crate::ApiError> {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    let json = types.next().and_then(|value| value.to_str().ok()).is_some_and(|value| {
        value.split(';').next().is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
    });
    if !json || types.next().is_some() {
        return Err(LabError::Invalid("one application/json content type required".into()).into());
    }
    let command = lab_core::decode_envelope(body)?;
    if command.command_type != "lab.pause" || !command.preconditions.contains_key("lab:control") {
        return Err(LabError::Invalid("administrative control accepts only an explicit lab.pause envelope".into()).into());
    }
    Ok(command)
}

/// A typed capture/verify/commit join only. No caller JSON, pure core context or
/// ordinary Store::execute can replace the owning Store admission. Retained
/// receipts return exactly; no failed/dropped acknowledgement triggers a resend.
async fn control(
    State(state): State<AdministrativeState>,
    headers: HeaderMap,
    body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<Response, crate::ApiError> {
    let body = body.map_err(|_| crate::ApiError(LabError::Invalid("control body unavailable or too large".into())))?;
    if !state.source_bound {
        return Ok((StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({
            "error":"unavailable", "code":"administrative_control_unavailable",
            "canonical_transition":false, "sender_available":false
        }))).into_response());
    }
    let command = decode_control(&headers, &body)?;
    let capture_store = state.store.clone();
    let admission = tokio::task::spawn_blocking(move || {
        let mut store = capture_store.lock().map_err(|_| LabError::Storage("store lock poisoned".into()))?;
        store.administrative_control_admission(&command)
    }).await.map_err(|_| LabError::Storage("administrative control capture task unavailable".into()))??;
    match admission {
        ControlAdmission::Retained(receipt) => Ok(Json(receipt).into_response()),
        ControlAdmission::Pending(snapshot) => {
            let slot = state.control_slots.clone().try_acquire_owned().map_err(|_| {
                LabError::Conflict("administrative control verification capacity occupied".into())
            })?;
            // No Store Arc, lock guard or SQLite transaction enters this task.
            // Slot ownership survives cancellation until this verification ends.
            let verified = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                snapshot.verify()
            }).await.map_err(|_| LabError::Storage("administrative control verification task unavailable".into()))??;
            let commit_store = state.store;
            let receipt = tokio::task::spawn_blocking(move || {
                let mut store = commit_store.lock().map_err(|_| LabError::Storage("store lock poisoned".into()))?;
                store.execute_administrative_control(verified)
            }).await.map_err(|_| LabError::Storage("administrative control commit task unavailable".into()))??;
            Ok(Json(receipt).into_response())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    const TOKEN: &str = "generated-administrative-owner-token-000000000000";

    fn fixture() -> (tempfile::TempDir, AdministrativeState, Router) {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generated").unwrap();
        // An explicitly unpaused historical fixture proves router startup/GET
        // do not manufacture a pause/resume command or receipt.
        let control = lab_core::Envelope {
            schema_version: 2, command_id: "historical-resume".into(), expected_head: None,
            preconditions: std::collections::BTreeMap::from([("lab:control".into(), 0)]),
            command_type: "lab.pause".into(), payload: serde_json::json!({"paused":false}),
        };
        store.execute(&control).unwrap();
        let state = AdministrativeState {
            store: Arc::new(Mutex::new(store)), token: Arc::new(TOKEN.as_bytes().to_vec()), source_bound: false,
            control_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            #[cfg(target_os="linux")]
            publication_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            #[cfg(target_os="linux")]
            publication_policy: Arc::new(Mutex::new(None)),
        };
        (temp, state.clone(), routes(state))
    }

    fn request(method: &str, path: &str, body: &str) -> HttpRequest<Body> {
        HttpRequest::builder().method(method).uri(path)
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json").body(Body::from(body.to_owned())).unwrap()
    }
    async fn json(response: Response) -> serde_json::Value {
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    #[test]
    fn typed_control_wire_accepts_only_unambiguous_explicit_pause_envelopes() {
        let raw = br#"{"schema_version":2,"command_id":"generated-pause","type":"lab.pause","preconditions":{"lab:control":7},"payload":{"paused":true}}"#;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, "application/json; charset=utf-8".parse().unwrap());
        let command = decode_control(&headers, raw).unwrap();
        assert_eq!(command.command_type, "lab.pause");
        assert_eq!(command.preconditions["lab:control"], 7);
        for body in [
            br#"{"schema_version":2,"command_id":"generated-session","type":"session.create","preconditions":{},"payload":{"session_id":"generated"}}"#.as_slice(),
            br#"{"schema_version":2,"command_id":"missing-version","type":"lab.pause","payload":{"paused":true}}"#.as_slice(),
            br#"{"schema_version":2,"command_id":"duplicate","type":"lab.pause","preconditions":{"lab:control":7},"payload":{"paused":true,"paused":false}}"#.as_slice(),
            br#"{"schema_version":2,"command_id":"extra-proof","type":"lab.pause","preconditions":{"lab:control":7},"payload":{"paused":true,"qualified":true}}"#.as_slice(),
        ] { assert!(decode_control(&headers, body).is_err()); }
        assert!(decode_control(&HeaderMap::new(), raw).is_err());
        headers.insert(CONTENT_TYPE, "text/plain".parse().unwrap());
        assert!(decode_control(&headers, raw).is_err());
        headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
        headers.append(CONTENT_TYPE, "application/json".parse().unwrap());
        assert!(decode_control(&headers, raw).is_err());
    }

    #[test]
    fn production_router_refuses_an_ordinary_store_without_a_loaded_source() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::create(&temp.path().join("lab.db"), "generated").unwrap();
        assert!(router(store, TOKEN.into()).is_err());
    }

    #[tokio::test]
    async fn authenticated_reads_are_pure_and_do_not_resume_on_startup() {
        let (_temp, state, app) = fixture();
        let before = state.store.lock().unwrap().info().unwrap();
        for path in ["/v2/info", "/v2/entities/lab:control", "/v2/receipts/historical-resume", "/v2/ready"] {
            assert_eq!(app.clone().oneshot(request("GET", path, "")).await.unwrap().status(), StatusCode::OK);
        }
        let ready = json(app.clone().oneshot(request("GET", "/v2/ready", "")).await.unwrap()).await;
        assert_eq!(ready["source"]["startup_bound"], false);
        assert_eq!(ready["source"]["held_valid"], false);
        assert_eq!(ready["control"]["interface_available"], true);
        assert_eq!(ready["control"]["fresh_authorization"], false);
        for field in ["control", "sender", "dispatch"] { assert_eq!(ready[field]["available"], false); }
        assert_eq!(ready["ready"], false);
        let store = state.store.lock().unwrap();
        assert_eq!(store.info().unwrap(), before);
        assert_eq!(store.entity("lab:control").unwrap().unwrap().data, serde_json::json!({"paused":false}));
        assert!(store.receipt("automatic-resume").unwrap().is_none());
        store.verify().unwrap();
    }

    #[tokio::test]
    async fn ordinary_owner_worker_and_upload_routes_are_absent() {
        let (_temp, state, app) = fixture();
        let before = state.store.lock().unwrap().info().unwrap();
        for path in ["/v2/commands", "/v2/execution/commands", "/v2/context/commands",
            "/v2/provider/run", "/v2/local-tiny/run", "/v2/models/commands",
            "/v2/science/commands", "/v2/investigator/commands", "/v2/experiments/commands",
            "/v2/provisioning/run", "/v2/sandbox/run", "/v2/artifacts/bytes", "/v2/worker/claim"] {
            let response = app.clone().oneshot(request("POST", path, "{}")).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
        assert_eq!(state.store.lock().unwrap().info().unwrap(), before);
    }

    #[tokio::test]
    async fn unavailable_control_never_reaches_generic_execute_or_changes_store() {
        let (_temp, state, app) = fixture();
        let before = state.store.lock().unwrap().info().unwrap();
        for body in [r#"{"schema_version":2,"command_id":"new-pause","type":"lab.pause","preconditions":{"lab:control":1},"payload":{"paused":true}}"#,
            r#"{"qualified":true,"type":"execution.submit","payload":{}}"#, "{broken"] {
            let response = app.clone().oneshot(request("POST", "/v2/admin-registry/control", body)).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(json(response).await["canonical_transition"], false);
        }
        let oversized = " ".repeat(256 * 1024 + 1);
        assert_eq!(app.oneshot(request("POST", "/v2/admin-registry/control", &oversized)).await.unwrap().status(), StatusCode::BAD_REQUEST);
        let store = state.store.lock().unwrap();
        assert_eq!(store.info().unwrap(), before);
        assert!(store.receipt("new-pause").unwrap().is_none());
        assert_eq!(store.entity("lab:control").unwrap().unwrap().data, serde_json::json!({"paused":false}));
    }

    #[tokio::test]
    async fn owner_authentication_covers_read_and_control_surfaces() {
        let (_temp, _state, app) = fixture();
        for (method, path) in [("GET", "/v2/info"), ("GET", "/v2/ready"), ("POST", "/v2/admin-registry/control")] {
            let no_token = HttpRequest::builder().method(method).uri(path).body(Body::empty()).unwrap();
            assert_eq!(app.clone().oneshot(no_token).await.unwrap().status(), StatusCode::UNAUTHORIZED);
            let wrong_token = HttpRequest::builder().method(method).uri(path)
                .header("Authorization", "Bearer generated-wrong-token").body(Body::empty()).unwrap();
            assert_eq!(app.clone().oneshot(wrong_token).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[cfg(target_os="linux")]
    #[tokio::test]
    async fn oci_routes_require_authentication_and_a_physically_selected_owner() {
        let (_temp,state,app)=fixture();
        let before=state.store.lock().unwrap().info().unwrap();
        for path in ["/v2/admin-registry/oci/commands","/v2/admin-registry/oci/prepare"] {
            let missing=HttpRequest::builder().method("POST").uri(path).body(Body::empty()).unwrap();
            assert_eq!(app.clone().oneshot(missing).await.unwrap().status(),StatusCode::UNAUTHORIZED);
            assert_eq!(app.clone().oneshot(request("POST",path,"")).await.unwrap().status(),StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_eq!(state.store.lock().unwrap().info().unwrap(),before);
    }
}
