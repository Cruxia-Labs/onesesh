//! Exact retained context for a fresh future request. No provider send occurs.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, Path, Query, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::context::{ContextAdmission, ContextViewSnapshot};
use serde::Deserialize;
use serde_json::json;

fn capacity(state: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("context preparation capacity occupied".into()).into())
}

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    let admission = with_store_value(state.clone(), move |store| {
        store.context_admission(&command)
    })
    .await?;
    match admission {
        ContextAdmission::Retained(receipt) => Ok(Json(receipt)),
        ContextAdmission::Pending(snapshot) => {
            let permit = capacity(&state)?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.compile()
            })
            .await
            .map_err(|_| LabError::Storage("context preparation task unavailable".into()))??;
            with_store(state, move |store| store.execute_context(verified)).await
        }
    }
}

pub(crate) async fn view(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let permit = capacity(&state)?;
    let snapshot = with_store_value(state.clone(), move |store| store.context_view(&id)).await?;
    read_snapshot(state, snapshot, permit).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page {
    generation: String,
    limit: usize,
    before_sequence: Option<u64>,
    expected_head: Option<String>,
}

pub(crate) async fn episode_list(
    State(state): State<AppState>,
    Path((session, investigation)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    with_store(state, move |store| {
        store.episode_contexts(
            &page.generation,
            &session,
            &investigation,
            page.limit,
            page.before_sequence,
            page.expected_head.as_deref(),
        )
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Detail {
    generation: String,
}

pub(crate) async fn episode_view(
    State(state): State<AppState>,
    Path((session, investigation, id)): Path<(String, String, String)>,
    Query(q): Query<Detail>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let permit = capacity(&state)?;
    let snapshot = with_store_value(state.clone(), move |store| {
        store.episode_context(&q.generation, &session, &investigation, &id)
    })
    .await?;
    read_snapshot(state, snapshot, permit).await
}

pub(crate) async fn director_proposal(
    State(state): State<AppState>,
    Path((session, investigation, batch, index)): Path<(String, String, String, u32)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let permit = capacity(&state)?;
    let snapshot = with_store_value(state.clone(), move |store| {
        store.director_proposal(&session, &investigation, &batch, index)
    }).await?;
    read_director(state,snapshot,permit).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectorScope { investigation_id: Option<String> }

pub(crate) async fn latest_director_proposal(
    State(state): State<AppState>, Path((session,message)): Path<(String,String)>, Query(scope): Query<DirectorScope>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let permit = capacity(&state)?;
    let snapshot = with_store_value(state.clone(), move |store| {
        store.latest_director_proposal(&session,&message,scope.investigation_id.as_deref())
    }).await?;
    read_director(state,snapshot,permit).await
}

async fn read_director(state: AppState,snapshot:lab_store::director_proposal::Snapshot,permit:tokio::sync::OwnedSemaphorePermit)
    -> Result<Json<serde_json::Value>,ApiError> {
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        snapshot.read()
    }).await.map_err(|_| LabError::Storage("director proposal read unavailable".into()))??;
    with_store_value(state, move |store| verified.finish(store)).await.map(Json)
}

async fn read_snapshot(
    state: AppState,
    snapshot: ContextViewSnapshot,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<Json<serde_json::Value>, ApiError> {
    let view = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        snapshot.read()
    })
    .await
    .map_err(|_| LabError::Storage("context view task unavailable".into()))??;
    let view = with_store_value(state, move |store| {
        view.recheck(store)?;
        Ok(view)
    })
    .await?;
    let request_json = String::from_utf8(view.request_bytes)
        .map_err(|_| LabError::Storage("retained request encoding unavailable".into()))?;
    let manifest_json = String::from_utf8(view.manifest_bytes)
        .map_err(|_| LabError::Storage("retained manifest encoding unavailable".into()))?;
    Ok(Json(
        json!({"schema_version":1,"context":view.entity,"request_json":request_json,"manifest_json":manifest_json,
        "delivery":"not_attempted","dispatch_authorized":false,
        "limitations":["Fresh request preparation only; no provider availability or live parameter qualification has occurred.",
        "This inspector covers the declared runtime scope, not hidden context in another application.",
        "Access grants do not establish permission to disclose sources to a model provider."]}),
    ))
}
