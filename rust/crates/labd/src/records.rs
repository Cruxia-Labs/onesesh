//! Retain scientific publications and exact review obligations. No execution or
//! provider capability is granted; shared computation runs outside the writer.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, Path, Query, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::records::RecordAdmission;
use serde::Deserialize;

pub(crate) async fn no_store(mut response: axum::response::Response) -> axum::response::Response {
    response.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    response
}

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    let admission =
        with_store_value(state.clone(), move |store| store.record_admission(&command)).await?;
    match admission {
        RecordAdmission::Retained(receipt) => Ok(Json(receipt)),
        RecordAdmission::Pending(snapshot) => {
            let permit = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    LabError::Conflict("scientific record verification capacity occupied".into())
                })?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify()
            })
            .await
            .map_err(|_| {
                LabError::Storage("scientific record verification task unavailable".into())
            })??;
            with_store(state, move |store| store.execute_record(verified)).await
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct View {
    schema_version: u32,
    record_id: String,
}
pub(crate) async fn view(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let request: View = science::parse(&headers, body)?;
    if request.schema_version != 1 {
        return Err(LabError::Invalid("record view schema differs".into()).into());
    }
    lab_core::validate_id(&request.record_id)?;
    let output =
        with_store_value(state, move |store| store.record_view(&request.record_id)).await?;
    Ok(Json(output))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PageQuery {
    generation: String,
    expected_head: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

pub(crate) async fn episode_list(
    State(state): State<AppState>, Path((session, investigation)): Path<(String, String)>, Query(q): Query<PageQuery>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    with_store(state, move |store| store.episode_records(&q.generation, &session, &investigation,
        q.offset.unwrap_or(0), q.limit.unwrap_or(32), q.expected_head.as_deref())).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopedViewQuery {
    generation: String,
    expected_head: Option<String>,
}

pub(crate) async fn episode_view(
    State(state): State<AppState>, Path((session, investigation, id)): Path<(String, String, String)>,
    Query(q): Query<ScopedViewQuery>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    with_store(state, move |store| store.episode_record(&q.generation, &session, &investigation, &id,
        q.expected_head.as_deref())).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReviewQuery {
    generation: String,
    expected_head: String,
}

pub(crate) async fn episode_review(
    State(state): State<AppState>,
    Path((session, investigation, record, review)): Path<(String, String, String, String)>,
    Query(q): Query<ReviewQuery>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    with_store(state, move |store| store.episode_open_review(&q.generation, &session, &investigation,
        &record, &review, &q.expected_head)).await
}
