//! The operator selects this fixed profile at startup. Only the authenticated
//! owner listener can issue setup handoffs. No provider client runs inside labd.
use super::*;
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, Path, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
pub const ARG: &str = "--olmo-setup-scope-sha256";

pub(super) async fn progress(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let snapshot = with_store_value(state, Store::olmo_setup_progress).await?;
    Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], Json(snapshot)))
}
pub fn selected(
    mode: &str,
    fields: &std::collections::BTreeMap<String, String>,
) -> Result<bool, LabError> {
    let Some(scope) = fields.get(ARG) else {
        return Ok(false);
    };
    if mode != "serve"
        || scope != lab_core::olmo_setup::SCOPE
        || !cfg!(target_os = "linux")
        || fields.keys().any(|k| {
            !matches!(
                k.as_str(),
                "--db"
                    | "--generation"
                    | "--token-file"
                    | "--listen"
                    | "--required-database-profile-sha256"
                    | "--required-canonical-storage-plan-sha256"
                    | ARG
            )
        })
        || ["--db", "--generation", "--token-file"]
            .iter()
            .any(|k| !fields.contains_key(*k))
    {
        return Err(LabError::Invalid(
            "OLMo setup requires its fixed scope and private standalone owner selection".into(),
        ));
    }
    Ok(true)
}
pub fn router_pair(store: Store, token: String) -> Result<ServiceRouters, LabError> {
    let routes = Router::new()
        .route("/v2/olmo/setup/command", post(command))
        .route(
            "/v2/olmo/setup/seed-recovery-selection",
            get(seed_recovery_selection),
        )
        .route(
            "/v2/olmo/setup/root-recovery-selection/{step}",
            get(root_recovery_selection),
        )
        .route("/v2/olmo/setup/selection/{step}", get(selection));
    #[cfg(target_os = "linux")]
    let routes = routes.route(
        "/v2/olmo/setup/prerequisite/{observation}",
        get(prerequisite),
    );
    build_service_routers_with_owner_routes(
        store,
        token,
        None,
        None,
        None,
        None,
        None,
        remote_worker::RemoteWorkerIngress::unavailable(),
        false,
        None,
        None,
        Some(routes),
    )
    .map_err(|f| f.into_parts().1)
}
async fn command(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
    let command: lab_core::Envelope = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| s.supervised_olmo_setup(&command)).await?,
    ))
}
async fn selection(
    State(state): State<AppState>,
    Path(step): Path<lab_core::olmo_setup_effect::Step>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        with_store_value(state, move |s| s.olmo_setup_selection(step)).await?,
    ))
}

async fn seed_recovery_selection(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        with_store_value(state, |s| s.olmo_setup_seed_recovery_selection()).await?,
    ))
}

async fn root_recovery_selection(
    State(state): State<AppState>,
    Path(step): Path<lab_core::olmo_setup_effect::Step>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(
        with_store_value(state, move |s| s.olmo_setup_root_recovery_selection(step)).await?,
    ))
}

#[cfg(target_os = "linux")]
async fn prerequisite(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    lab_core::validate_id(&id)?;
    Ok(Json(
        with_store_value(state, move |s| {
            Ok(serde_json::json!({"app":s.olmo_import_app()?,"image":s.olmo_image_receipt(&id)?}))
        })
        .await?,
    ))
}
