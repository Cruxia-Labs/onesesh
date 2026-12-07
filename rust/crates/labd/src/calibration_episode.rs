//! Private owner access to the original investigation and its separately admitted calibration.
use super::*;
use axum::{extract::rejection::BytesRejection, Extension};
use lab_store::calibration_episode::CalibrationScope;
use serde_json::{json, Value};

#[cfg(target_os = "linux")]
mod operations;

#[cfg(target_os="linux")]
pub mod volume;
#[cfg(target_os="linux")]
pub mod retained_mounted;
#[cfg(target_os="linux")]
mod mounted;

pub const MODE: &str = "serve-catechism-calibration";
type Scope = Extension<Arc<CalibrationScope>>;

fn selected(value: bool) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(LabError::NotFound("selected item unavailable".into()))
    }
}

fn investigation(scope: &CalibrationScope, session: &str, id: &str) -> Result<(), LabError> {
    selected(
        session == scope.session_id()
            && (id == scope.investigation_id() || id == scope.original_investigation_id()),
    )
}

pub fn router(store: Store, token: String) -> Result<Router, RouterBuildFailure> {
    build(store, token, Router::new())
}

#[cfg(target_os = "linux")]
pub fn router_with_controller(
    mut store: Store,
    token: String,
    enrollment: &lab_store::calibration_controller::Enrollment,
) -> Result<Router, RouterBuildFailure> {
    if !valid_private_service_token(&token) {
        return Err(RouterBuildFailure {
            store,
            error: LabError::Invalid("invalid private service token".into()),
        });
    }
    let controller =
        match lab_store::calibration_controller::Controller::open(&mut store, enrollment) {
            Ok(value) => value,
            Err(error) => return Err(RouterBuildFailure { store, error }),
        };
    build(store, token, operations::routes(controller))
}

/// A collection-only successor. Its authenticated request has an empty body;
/// the manager has already selected the prior writer's archived original.
pub fn router_with_retained_phase(store: Store, token: String, selected_phase: lab_store::PhaseRecovery) -> Result<Router, RouterBuildFailure> {
    let Some(scope)=store.calibration_scope().cloned() else {
        return Err(post_campaign_episode::wrong_router(store));
    };
    if scope.attempt_id()!=selected_phase.attempt_id || scope.accounting_only() {
        return Err(post_campaign_episode::wrong_router(store));
    }
    let state=post_campaign_episode::private_state(store,token)?;
    let routes=Router::new()
        .route("/v2/info",get(info))
        .route("/v2/receipts/{id}",get(selected_receipt))
        .route("/v2/entities/{key}",get(selected_entity))
        .route("/v2/sessions/{id}/investigations",get(directory))
        .route("/v2/sessions/{id}/investigations/{investigation}/return",get(episode))
        .route("/v2/sessions/{id}/investigations/{investigation}/evidence/{grant}/{version}",get(evidence))
        .route("/v2/investigations/{investigation}/calibrations/{attempt}/staging",get(staging))
        .route("/v2/investigations/{investigation}/calibrations/{attempt}/retained-phase",post(recover_phase))
        .route("/v2/investigations/{investigation}/calibrations/{attempt}/collection",post(collect_retained))
        .layer(Extension(Arc::new(selected_phase)))
        .layer(Extension(Arc::new(scope)))
        .layer(middleware::from_fn_with_state(state.clone(),post_campaign_episode::authenticate))
        .layer(middleware::map_response(records::no_store)).with_state(state);
    Ok(routes)
}

/// A manager-selected named operator may submit only the one enrolled terminal original.
pub fn router_with_named_terminal(store:Store, token:String, terminal:lab_store::NamedMacTerminal)->Result<Router,RouterBuildFailure>{
    let Some(scope)=store.calibration_scope().cloned() else{return Err(post_campaign_episode::wrong_router(store))};
    if scope.attempt_id()!=terminal.attempt_id() || scope.investigation_id()!=terminal.investigation_id() || scope.accounting_only(){
        return Err(post_campaign_episode::wrong_router(store));
    }
    let state=post_campaign_episode::private_state(store,token)?;
    let routes=Router::new()
        .route("/v2/info",get(info))
        .route("/v2/receipts/{id}",get(selected_receipt))
        .route("/v2/entities/{key}",get(selected_entity))
        .route("/v2/sessions/{id}/investigations",get(directory))
        .route("/v2/sessions/{id}/investigations/{investigation}/return",get(episode))
        .route("/v2/sessions/{id}/investigations/{investigation}/evidence/{grant}/{version}",get(evidence))
        .route("/v2/investigations/{investigation}/calibrations/{attempt}/operator-terminal",post(import_terminal))
        .route("/v2/investigations/{investigation}/calibrations/{attempt}/collection",post(collect_retained))
        .layer(DefaultBodyLimit::max(0))
        .layer(Extension(Arc::new(terminal))).layer(Extension(Arc::new(scope)))
        .layer(middleware::from_fn_with_state(state.clone(),post_campaign_episode::authenticate))
        .layer(middleware::map_response(records::no_store)).with_state(state);
    Ok(routes)
}

async fn import_terminal(state:State<AppState>,scope:Scope,
    Extension(terminal):Extension<Arc<lab_store::NamedMacTerminal>>, Path((id,attempt)):Path<(String,String)>,
    body:Bytes)->Result<Json<lab_store::Receipt>,ApiError> {
    selected(body.is_empty() && id==scope.investigation_id() && attempt==scope.attempt_id())?;
    with_store(state.0,move |store|store.import_calibration_terminal(&terminal)).await
}

async fn recover_phase(state:State<AppState>, scope:Scope,
    Extension(selection):Extension<Arc<lab_store::PhaseRecovery>>, Path((id,attempt)):Path<(String,String)>,
    body:Bytes) -> Result<Json<lab_store::Receipt>,ApiError> {
    selected(body.is_empty() && id==scope.investigation_id() && attempt==scope.attempt_id() && selection.attempt_id==attempt)?;
    with_store(state.0,move |store|store.recover_calibration_phase(&selection)).await
}

fn build(
    store: Store,
    token: String,
    operations: Router<AppState>,
) -> Result<Router, RouterBuildFailure> {
    let Some(scope) = store.calibration_scope().cloned() else {
        return Err(post_campaign_episode::wrong_router(store));
    };
    let state = post_campaign_episode::private_state(store, token)?;
    Ok(owner_routes(state, scope, operations))
}

fn owner_routes(state: AppState, scope: CalibrationScope, operations: Router<AppState>) -> Router {
    #[cfg(target_os = "linux")]
    if scope.accounting_only() {
        return Router::new()
            .route("/v2/info", get(info))
            .route("/v2/receipts/{id}", get(selected_receipt))
            .route("/v2/entities/{key}", get(selected_entity))
            .route("/v2/sessions/{id}/investigations/{investigation}/return", get(episode))
            .route("/v2/investigations/{investigation}/calibrations/{attempt}/precreate-disposition", post(precreate_disposition))
            .layer(DefaultBodyLimit::max(4096))
            .layer(Extension(Arc::new(scope)))
            .layer(middleware::from_fn_with_state(state.clone(), post_campaign_episode::authenticate))
            .layer(middleware::map_response(records::no_store)).with_state(state);
    }
    let max_input = scope
        .input_grants()
        .iter()
        .map(|grant| grant.size)
        .max()
        .unwrap_or(0);
    let upload = Router::new()
        .route("/v2/artifacts/bytes", post(upload))
        .layer(DefaultBodyLimit::max(max_input as usize));
    #[cfg(target_os = "linux")]
    let operations = operations.route(
        "/v2/investigations/{investigation}/calibrations/{attempt}/preparation/source-observation",
        post(preparation_observation),
    ).route(
        "/v2/investigations/{investigation}/calibrations/{attempt}/pretransport-disposition",
        post(pretransport_disposition),
    );
    Router::new()
        .route("/v2/info", get(info))
        .route("/v2/commands", post(control))
        .route("/v2/science/commands", post(grant))
        .route("/v2/receipts/{id}", get(selected_receipt))
        .route("/v2/entities/{key}", get(selected_entity))
        .route("/v2/sessions/{id}/investigations", get(directory))
        .route(
            "/v2/sessions/{id}/investigations/{investigation}/return",
            get(episode),
        )
        .route(
            "/v2/sessions/{id}/investigations/{investigation}/evidence/{grant}/{version}",
            get(evidence),
        )
        .route(
            "/v2/investigations/{investigation}/calibrations/{attempt}/staging",
            get(staging),
        )
        .route(
            "/v2/investigations/{investigation}/calibrations/{attempt}/preparation",
            get(preparation).post(apply_preparation),
        )
        .route(
            "/v2/investigations/{investigation}/calibrations/{attempt}/collection",
            post(collect_retained),
        )
        .route(
            "/v2/investigations/{investigation}/calibrations/{attempt}/commands/{stage}",
            get(stage_command),
        )
        .merge(operations)
        .layer(DefaultBodyLimit::max(256 * 1024))
        .merge(upload)
        .layer(Extension(Arc::new(scope)))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            post_campaign_episode::authenticate,
        ))
        .layer(middleware::map_response(records::no_store))
        .with_state(state)
}

async fn control(
    state: State<AppState>,
    scope: Scope,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let cmd: Envelope = science::parse(&headers, body)?;
    scope.check_command(&cmd)?;
    selected(matches!(
        cmd.command_type.as_str(),
        "session.create" | "investigation.create"
    ))?;
    with_store(state.0, move |store| store.execute(&cmd)).await
}

async fn grant(
    state: State<AppState>,
    scope: Scope,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let raw = body.map_err(|_| LabError::Invalid("grant body unavailable or too large".into()))?;
    let cmd: Envelope = science::parse(&headers, Ok(raw.clone()))?;
    scope.check_command(&cmd)?;
    selected(cmd.command_type == "science.grant")?;
    scientific_authority::execute(state, headers, Ok(raw)).await
}

async fn upload(
    state: State<AppState>,
    scope: Scope,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let raw =
        body.map_err(|_| LabError::Invalid("calibration input unavailable or too large".into()))?;
    let sha = headers
        .get("x-artifact-sha256")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| LabError::Invalid("expected an artifact identity".into()))?;
    scope.check_upload(sha, raw.len() as u64)?;
    artifact_bytes::retain(state, headers, Ok(raw)).await
}

async fn selected_receipt(
    state: State<AppState>,
    scope: Scope,
    id: Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    scope.check_receipt_id(&id)?;
    receipt(state, id).await
}

async fn selected_entity(
    state: State<AppState>,
    scope: Scope,
    Path(key): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    scope.check_entity_key(&key)?;
    with_store(state.0, move |store| {
        store
            .visible_entity(&key)?
            .ok_or_else(|| LabError::NotFound("selected entity unavailable".into()))
    })
    .await
}

async fn episode(
    state: State<AppState>,
    scope: Scope,
    Path((session, id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    investigation(&scope, &session, &id)?;
    with_store(state.0, move |store| {
        selected(store.receipt(&id)?.is_some())?;
        store.episode_return(&session, &id)
    })
    .await
}

async fn evidence(
    state: State<AppState>,
    scope: Scope,
    path: Path<(String, String, String, u64)>,
    query: Query<artifact_bytes::EvidenceQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let (session, id, grant, _) = &path.0;
    investigation(&scope, session, id)?;
    scope.check_entity_key(&format!("scientific_grant:{grant}"))?;
    selected((id == scope.original_investigation_id()) == (grant == &scope.original_grant_id()))?;
    artifact_bytes::episode_evidence(state, path, query).await
}

async fn staging(
    state: State<AppState>,
    scope: Scope,
    Path((id, attempt)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    selected(id == scope.investigation_id() && attempt == scope.attempt_id())?;
    with_store(state.0, move |store| {
        store.calibration_staging_packet(&id, &attempt)
    })
    .await
}

async fn directory(
    state: State<AppState>,
    scope: Scope,
    Path(session): Path<String>,
    Query(query): Query<InvestigationListQuery>,
) -> Result<Json<Value>, ApiError> {
    selected(session == scope.session_id())?;
    let limit = query.limit.unwrap_or(20);
    if !(1..=20).contains(&limit) || (query.after.is_some() && query.expected_head.is_none()) {
        return Err(LabError::Invalid("invalid investigation list query".into()).into());
    }
    with_store(state.0, move |store| {
        selected(store.receipt(&session)?.is_some())?;
        let info = store.info()?;
        if query.expected_head.as_ref().is_some_and(|head| head != &info.head) {
            return Err(LabError::Conflict("investigation list changed".into()));
        }
        let mut ids = [scope.original_investigation_id(), scope.investigation_id()];
        ids.sort();
        let mut items = Vec::new();
        let mut cursor_seen = query.after.is_none();
        for id in ids {
            if store.receipt(id)?.is_none() { continue; }
            if !cursor_seen {
                cursor_seen = query.after.as_deref() == Some(id);
                continue;
            }
            let row = store.visible_entity(&format!("investigation:{id}"))?
                .ok_or_else(|| LabError::NotFound("selected investigation unavailable".into()))?;
            selected(row.data["session_id"] == session && row.data["investigation_id"] == id)?;
            items.push(json!({"investigation_id":id,"question":row.data["question"],"mode":row.data["mode"],"version":row.version}));
        }
        selected(cursor_seen)?;
        let next = if items.len() > limit {
            items.truncate(limit);
            Some(items[limit - 1]["investigation_id"].clone())
        } else { None };
        Ok(json!({"schema":"session-investigations/1","read_only":true,"session_id":session,
            "generation":info.generation,"head":info.head,"items":items,"next_cursor":next}))
    }).await
}

async fn preparation(
    state: State<AppState>,
    scope: Scope,
    Path((id, attempt)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    selected(id == scope.investigation_id() && attempt == scope.attempt_id())?;
    with_store(state.0, move |store| {
        let steps = scope
            .preparation_steps()
            .into_iter()
            .map(|step| {
                let committed = store.receipt(step.command_id)?;
                Ok(
                    json!({"command_id":step.command_id, "command_type":step.command_type,
                "sequence":committed.map(|receipt| receipt.sequence)}),
                )
            })
            .collect::<Result<Vec<_>, LabError>>()?;
        Ok(json!({"schema":"catechism-calibration-preparation/1",
            "investigation_id":id, "attempt_id":attempt, "steps":steps}))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    command_id: String,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DispositionRequest {
    #[serde(default)]
    zero_charge_sha256: Option<String>,
}

#[cfg(target_os = "linux")]
async fn pretransport_disposition(
    state: State<AppState>,
    scope: Scope,
    Path((id, attempt)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    selected_disposition(state, scope, id, attempt, headers, body, false).await
}

#[cfg(target_os = "linux")]
async fn precreate_disposition(
    state: State<AppState>, scope: Scope, Path((id, attempt)): Path<(String, String)>,
    headers: HeaderMap, body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    selected_disposition(state, scope, id, attempt, headers, body, true).await
}

#[cfg(target_os = "linux")]
async fn selected_disposition(
    state: State<AppState>, scope: Scope, id:String, attempt:String, headers:HeaderMap,
    body:Result<Bytes,BytesRejection>, replacement:bool,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    if scope.is_replacement_attempt() != replacement {
        return Err(LabError::NotFound("calibration disposition unavailable".into()).into());
    }
    let pin = scope.disposition_proof(&id, &attempt)
        .ok_or_else(|| LabError::NotFound("calibration disposition unavailable".into()))?
        .to_owned();
    let input: DispositionRequest = science::parse(&headers, body)?;
    if let Some(charge) = &input.zero_charge_sha256 {
        lab_core::validate_digest(charge)?;
    }
    with_store(state.0, move |store| {
        store.dispose_calibration_pretransport(&pin, input.zero_charge_sha256.as_deref())
    }).await
}

async fn apply_preparation(
    state: State<AppState>,
    scope: Scope,
    Path((id, attempt)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    selected(id == scope.investigation_id() && attempt == scope.attempt_id())?;
    let step: Step = science::parse(&headers, body)?;
    with_store(state.0, move |store| {
        store.apply_calibration_preparation(&step.command_id)
    })
    .await
}

// Terminal originals already belong to the ledger. A returning operator may
// complete their collection even when the fresh sender process is unavailable.
async fn collect_retained(
    state: State<AppState>,
    scope: Scope,
    Path((id, attempt)): Path<(String, String)>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    selected(id == scope.investigation_id() && attempt == scope.attempt_id())?;
    with_store(state.0, move |store| {
        store.collect_selected_calibration(&id, &attempt)
    })
    .await
}

#[cfg(target_os = "linux")]
async fn preparation_observation(
    state: State<AppState>,
    scope: Scope,
    Path((id, attempt)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, ApiError> {
    selected(id == scope.investigation_id() && attempt == scope.attempt_id())?;
    let step: Step = science::parse(&headers, body)?;
    with_store(state.0, move |store| {
        store.request_calibration_preparation_observation(&step.command_id)
    })
    .await
}

async fn stage_command(
    state: State<AppState>,
    scope: Scope,
    Path((id, attempt, stage)): Path<(String, String, String)>,
) -> Result<Json<Envelope>, ApiError> {
    selected(id == scope.investigation_id() && attempt == scope.attempt_id())?;
    with_store(state.0, move |store| {
        store.selected_calibration_command(&stage)
    })
    .await
}

#[cfg(test)]
mod tests;
