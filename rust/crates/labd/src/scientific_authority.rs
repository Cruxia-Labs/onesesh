//! Authenticated owner scientific commands. No provider or spending capability.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::scientific::ScientificAdmission;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainInput {
    schema_version: u32,
    artifact_json: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ViewInput {
    schema_version: u32,
    investigation_id: String,
}

fn schema(version: u32) -> Result<(), ApiError> {
    if version != 1 {
        return Err(LabError::Invalid("unsupported scientific custody schema".into()).into());
    }
    Ok(())
}

fn capacity(state: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("scientific preparation capacity occupied".into()).into())
}

/// Owner-only byte retention. A hash proves custody/integrity, not scientific
/// validity or permission to activate/use the object in an investigation.
pub(crate) async fn retain(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let input: RetainInput = science::parse(&headers, body)?;
    schema(input.schema_version)?;
    let permit = capacity(&state)?;
    let artifacts = with_store_value(state, |store| Ok(store.artifacts())).await?;
    let reference = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        artifacts
            .put(input.artifact_json.as_bytes())
            .map_err(|_| LabError::Storage("artifact retention unavailable".into()))
    })
    .await
    .map_err(|_| LabError::Storage("artifact task unavailable".into()))??;
    Ok(Json(
        json!({"schema_version":1,"artifact":reference,"scientifically_verified":false,"activated":false}),
    ))
}

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    let admission = with_store_value(state.clone(), move |store| {
        store.scientific_admission(&command)
    })
    .await?;
    match admission {
        ScientificAdmission::Retained(receipt) => Ok(Json(receipt)),
        ScientificAdmission::Pending(snapshot) => {
            let permit = capacity(&state)?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify()
            })
            .await
            .map_err(|_| LabError::Storage("scientific verification task unavailable".into()))??;
            with_store(state, move |store| store.execute_scientific(verified)).await
        }
    }
}

/// Return a permitted current history without initiating computation, repair or
/// execution. Recheck the exact head after reading immutable bytes; revocation
/// or replacement during the read fails instead of delivering a stale grant.
pub(crate) async fn view(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let input: ViewInput = science::parse(&headers, body)?;
    schema(input.schema_version)?;
    lab_core::validate_id(&input.investigation_id)?;
    let investigation = input.investigation_id.clone();
    let (head, artifacts) = with_store_value(state.clone(), move |store| {
        Ok((store.scientific_head(&investigation)?, store.artifacts()))
    })
    .await?;
    let digest = head
        .data
        .get("history_sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| LabError::Storage("scientific head identity unavailable".into()))?
        .to_owned();
    let bytes = tokio::task::spawn_blocking(move || {
        artifacts
            .read(&digest)
            .map_err(|_| LabError::Storage("scientific artifact unavailable".into()))
    })
    .await
    .map_err(|_| LabError::Storage("artifact read unavailable".into()))??;
    let expected = head.clone();
    with_store_value(state, move |store| {
        if store.scientific_head(&input.investigation_id)? != expected {
            return Err(LabError::Conflict(
                "scientific head changed during read".into(),
            ));
        }
        Ok(())
    })
    .await?;
    let history_json = String::from_utf8(bytes)
        .map_err(|_| LabError::Storage("scientific history encoding unavailable".into()))?;
    Ok(Json(
        json!({"schema_version":1,"head":head,"history_json":history_json,
        "limitations":["Verified native scientific history; scientific truth is not established.",
        "Declared source strings are not independently authenticated evidence.",
        "This owner view is not a retained investigator-context delivery."]}),
    ))
}
