//! A worker-only, attempt-scoped report receiver. The private owner bearer
//! and all command, artifact and dispatch routes are absent from this surface.
use crate::{with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, DefaultBodyLimit, State},
    http::HeaderMap,
    routing::post,
    Json, Router,
};
use lab_core::LabError;
use serde_json::Value;
fn invalid() -> LabError {
    LabError::Invalid("Invalid OLMo report request".into())
}
fn one<'a>(h: &'a HeaderMap, k: &str) -> Result<&'a str, LabError> {
    let mut it = h.get_all(k).iter();
    let v = it
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(invalid)?;
    if it.next().is_some() {
        return Err(invalid());
    }
    Ok(v)
}
async fn receive(
    state: AppState,
    h: HeaderMap,
    body: Result<Bytes, BytesRejection>,
    writer: bool,
) -> Result<Json<Value>, ApiError> {
    let _slot = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("Report capacity occupied".into()))?;
    let raw = body.map_err(|_| invalid())?;
    if raw.is_empty()
        || raw.len() > 1024 * 1024
        || one(&h, "content-type")? != "application/json"
        || one(&h, "content-length")? != raw.len().to_string()
        || ["transfer-encoding", "content-encoding", "expect", "origin"]
            .iter()
            .any(|k| h.contains_key(*k))
    {
        return Err(invalid().into());
    }
    let token = one(&h, "authorization")?
        .strip_prefix("Bearer ")
        .ok_or_else(invalid)?
        .to_owned();
    lab_core::validate_digest(&token)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.retain_olmo_publication_report(writer, &token, &raw)
        })
        .await?,
    ))
}
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/language/v1/writer-report",
            post(|State(s): State<AppState>, h, b| receive(s, h, b, true)),
        )
        .route(
            "/language/v1/reader-report",
            post(|State(s): State<AppState>, h, b| receive(s, h, b, false)),
        )
        .layer(DefaultBodyLimit::max(1024 * 1024))
}

/// The kernel TCP peer is inserted by the named TLS server after it completes
/// a real handshake. The private owner router never exposes this handler.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(crate) struct TransportPeer(pub std::net::SocketAddr);

#[cfg(target_os = "linux")]
pub(crate) fn witness_route(
    witness: lab_store::sandbox::olmo_listener::TranslationWitness,
) -> Router {
    use axum::{
        http::{header, StatusCode},
        response::IntoResponse,
        routing::get,
        Extension,
    };
    Router::new()
        .route(
            "/language/v1/ingress-check",
            get(
                move |method: axum::http::Method,
                      Extension(TransportPeer(peer)): Extension<TransportPeer>,
                      h: HeaderMap,
                      body: Result<Bytes, BytesRejection>| async move {
                    if method != axum::http::Method::GET
                        || !body.is_ok_and(|v| v.is_empty())
                        || (h.contains_key("content-length")
                            && one(&h, "content-length").ok() != Some("0"))
                        || [
                            "transfer-encoding",
                            "content-encoding",
                            "authorization",
                            "expect",
                            "origin",
                            "forwarded",
                            "x-forwarded-for",
                        ]
                        .iter()
                        .any(|k| h.contains_key(*k))
                    {
                        return StatusCode::BAD_REQUEST.into_response();
                    }
                    let Ok(host) = one(&h, "host") else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    match witness.observe(peer, host) {
                        Ok(bytes) => (
                            [
                                (header::CONTENT_TYPE, "application/octet-stream"),
                                (header::CACHE_CONTROL, "no-store"),
                            ],
                            bytes.to_vec(),
                        )
                            .into_response(),
                        Err(_) => StatusCode::FORBIDDEN.into_response(),
                    }
                },
            ),
        )
        .layer(DefaultBodyLimit::max(1))
}

#[cfg(target_os = "linux")]
pub(crate) async fn confirm_route(
    State(state): State<AppState>,
    h: HeaderMap,
    b: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, ApiError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Observation {
        receipt_sha256: String,
    }
    let observation: Observation = crate::science::parse(&h, b)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.confirm_olmo_report_route(&observation.receipt_sha256)
        })
        .await?,
    ))
}
