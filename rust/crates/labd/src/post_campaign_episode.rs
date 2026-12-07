//! Private owner handoff from a closed campaign to one enrolled Catechism episode.
use super::*;
use axum::extract::rejection::BytesRejection;
use axum::Extension;
use lab_store::post_campaign_episode::PostCampaignEpisode;
use serde_json::{json, Value};

type Scope = Extension<Arc<PostCampaignEpisode>>;

pub const MODE: &str = "serve-closed-campaign-episode";

pub(crate) fn wrong_router(store: Store) -> RouterBuildFailure {
    RouterBuildFailure {
        store,
        error: LabError::Conflict("the enrolled episode requires its private owner router".into()),
    }
}

fn check(selected: bool) -> Result<(), LabError> {
    if selected {
        Ok(())
    } else {
        Err(LabError::NotFound(
            "selected episode item unavailable".into(),
        ))
    }
}

/// The caller owns the private loopback listener and the verified, fenced Store.
pub fn router(store: Store, token: String) -> Result<Router, RouterBuildFailure> {
    if store.calibration_scope().is_some() { return Err(wrong_router(store)); }
    let Some(scope) = store.post_campaign_episode().cloned() else {
        return Err(RouterBuildFailure {
            store,
            error: LabError::Conflict("closed campaign episode is not enrolled".into()),
        });
    };
    let state = private_state(store, token)?;
    let upload = Router::new()
        .route("/v2/artifacts/bytes", post(upload))
        .layer(DefaultBodyLimit::max(scope.export_bytes as usize));
    Ok(Router::new()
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
        .layer(DefaultBodyLimit::max(256 * 1024))
        .merge(upload)
        .layer(Extension(Arc::new(scope)))
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .layer(middleware::map_response(records::no_store))
        .with_state(state))
}

pub(super) fn private_state(store:Store, token:String) -> Result<AppState,RouterBuildFailure> {
    if !valid_private_service_token(&token) {
        return Err(RouterBuildFailure {
            store,
            error: LabError::Invalid("invalid private service token".into()),
        });
    }
    Ok(AppState {
        store: Arc::new(Mutex::new(store)),
        token: Arc::new(token.into_bytes()),
        science_slots: Arc::new(tokio::sync::Semaphore::new(1)),
        tiny: None,
        provider: None,
        handoff: None,
        activation: None,
        existing_host_inspector: None,
        exposure: None,
        remote_worker: Arc::new(remote_worker::RemoteWorkerIngress::unavailable()),
    })
}

pub(super) async fn authenticate(state: State<AppState>, request: Request, next: Next) -> Response {
    if request.headers().get_all(AUTHORIZATION).iter().count() != 1 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    authorize(state, request, next).await
}

async fn control(
    state: State<AppState>,
    scope: Scope,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    scope.check_command(&command)?;
    check(matches!(
        command.command_type.as_str(),
        "session.create" | "investigation.create"
    ))?;
    with_store(state.0, move |store| store.execute(&command)).await
}

async fn grant(
    state: State<AppState>,
    scope: Scope,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let raw = body.map_err(|_| LabError::Invalid("grant body unavailable or too large".into()))?;
    let command: Envelope = science::parse(&headers, Ok(raw.clone()))?;
    scope.check_command(&command)?;
    check(command.command_type == "science.grant")?;
    scientific_authority::execute(state, headers, Ok(raw)).await
}

async fn upload(
    state: State<AppState>,
    scope: Scope,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let raw = body.map_err(|_| LabError::Invalid("export exceeds its selected size".into()))?;
    check(
        raw.len() as u64 == scope.export_bytes
            && headers
                .get("x-artifact-sha256")
                .and_then(|v| v.to_str().ok())
                == Some(scope.export_sha256.as_str()),
    )?;
    artifact_bytes::retain(state, headers, Ok(raw)).await
}

async fn selected_receipt(
    state: State<AppState>,
    scope: Scope,
    id: Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    check(*id == scope.session_id || *id == scope.investigation_id || *id == scope.grant_id())?;
    receipt(state, id).await
}

async fn selected_entity(
    state: State<AppState>,
    scope: Scope,
    Path(key): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let owner = if key == format!("investigation:{}", scope.investigation_id) {
        scope.investigation_id.clone()
    } else if key == format!("scientific_grant:{}", scope.grant_id()) {
        scope.grant_id()
    } else {
        return Err(LabError::NotFound("selected episode item unavailable".into()).into());
    };
    with_store(state.0, move |store| {
        check(store.receipt(&owner)?.is_some())?;
        store
            .visible_entity(&key)?
            .ok_or_else(|| LabError::NotFound("selected episode entity unavailable".into()))
    })
    .await
}

async fn episode(
    state: State<AppState>,
    scope: Scope,
    Path((session, investigation)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    check(session == scope.session_id && investigation == scope.investigation_id)?;
    with_store(state.0, move |store| {
        check(store.receipt(&investigation)?.is_some())?;
        store.episode_return(&session, &investigation)
    })
    .await
}

async fn evidence(
    state: State<AppState>,
    scope: Scope,
    path: Path<(String, String, String, u64)>,
    query: Query<artifact_bytes::EvidenceQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let (session, investigation, grant, version) = &path.0;
    check(
        session == &scope.session_id
            && investigation == &scope.investigation_id
            && grant == &scope.grant_id()
            && *version == 1,
    )?;
    with_store_value(state.0.clone(), move |store| {
        let grant = scope.grant_id();
        check(store.receipt(&grant)?.is_some())?;
        let row = store
            .entity(&format!("scientific_grant:{grant}"))?
            .ok_or_else(|| LabError::NotFound("selected evidence unavailable".into()))?;
        check(
            row.version == 1
                && row.data["artifact_sha256"] == scope.export_sha256
                && row.data["size_bytes"] == scope.export_bytes
                && row.data["provider_disclosure"] == false,
        )
    })
    .await?;
    // Reuse the normal two-pass read, including current grant/size/hash confirmation.
    artifact_bytes::episode_evidence(state, path, query).await
}

#[cfg(all(test, any(feature = "activation-test-fixtures", feature = "episode-test-fixtures")))]
mod tests;

async fn directory(
    state: State<AppState>,
    scope: Scope,
    Path(session): Path<String>,
    Query(query): Query<InvestigationListQuery>,
) -> Result<Json<Value>, ApiError> {
    check(session == scope.session_id)?;
    if !(1..=20).contains(&query.limit.unwrap_or(20))
        || query.after.is_some() && query.expected_head.is_none()
    {
        return Err(LabError::Invalid("invalid selected investigation list query".into()).into());
    }
    with_store(state.0, move |store| {
        check(store.receipt(&session)?.is_some())?;
        let info = store.info()?;
        if query.expected_head.as_ref().is_some_and(|head| head != &info.head) {
            return Err(LabError::Conflict("selected investigation list changed".into()));
        }
        let mut items = Vec::new();
        if store.receipt(&scope.investigation_id)?.is_some() {
            if let Some(after) = query.after { check(after == scope.investigation_id)?; }
            else {
                let row = store.visible_entity(&format!("investigation:{}", scope.investigation_id))?
                    .ok_or_else(|| LabError::NotFound("selected investigation unavailable".into()))?;
                check(row.data["session_id"] == session && row.data["investigation_id"] == scope.investigation_id)?;
                items.push(json!({"investigation_id":scope.investigation_id, "question":row.data["question"],
                                   "mode":row.data["mode"], "version":row.version}));
            }
        } else { check(query.after.is_none())?; }
        Ok(json!({"schema":"session-investigations/1","read_only":true,"session_id":session,
            "generation":info.generation,"head":info.head,"items":items,"next_cursor":null}))
    }).await
}
