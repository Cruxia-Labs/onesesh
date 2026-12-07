//! Authenticated owner byte custody. No grant, model acceptance or DB commit.
//! Route authentication is installed by the owning router before extraction.
use crate::{with_store_value, ApiError, AppState};
use axum::{
    body::{Body, Bytes},
    extract::{rejection::BytesRejection, Path, Query, State},
    http::{
        header::{CONTENT_LENGTH, CONTENT_TYPE},
        HeaderMap, StatusCode,
    },
    response::Response,
    Json,
};
use lab_core::LabError;
use serde_json::json;

pub(crate) const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
const HASH_HEADER: &str = "x-artifact-sha256";

fn invalid(message: &str) -> ApiError {
    LabError::Invalid(message.into()).into()
}

fn capacity(state: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("artifact custody capacity occupied".into()).into())
}

/// Retain exact supplied bytes only after their declared identity is checked.
/// The owner token is not an investigator evidence grant or an execution ticket.
pub(crate) async fn retain(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    if types.next().and_then(|value| value.to_str().ok()) != Some("application/octet-stream")
        || types.next().is_some()
    {
        return Err(invalid(
            "one application/octet-stream content type required",
        ));
    }
    let mut hashes = headers.get_all(HASH_HEADER).iter();
    let expected = hashes
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| invalid("one exact artifact identity required"))?
        .to_owned();
    if hashes.next().is_some() {
        return Err(invalid("one exact artifact identity required"));
    }
    lab_core::validate_digest(&expected)?;
    let body = body.map_err(|_| invalid("artifact body unavailable or exceeds 16 MiB"))?;
    if body.len() > MAX_ARTIFACT_BYTES {
        return Err(invalid("artifact body exceeds 16 MiB"));
    }
    let permit = capacity(&state)?;
    let size = body.len() as u64;
    let check_hash = expected.clone();
    #[cfg(target_os = "linux")]
    let incoming = body.clone();
    let artifacts = with_store_value(state.clone(), move |store| {
        store.require_artifact_upload(&check_hash, size)?;
        #[cfg(target_os = "linux")]
        store.require_olmo_campaign_upload(&check_hash, &incoming)?;
        Ok(store.artifacts())
    })
    .await?;
    let reference = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if sagrada_lab::sha256(&body) != expected {
            return Err(LabError::Invalid(
                "artifact body does not match its declared identity".into(),
            ));
        }
        artifacts
            .put(&body)
            .map_err(|_| LabError::Storage("artifact retention unavailable".into()))
    })
    .await
    .map_err(|_| LabError::Storage("artifact task unavailable".into()))??;
    let check_hash = reference.sha256.clone();
    with_store_value(state, move |store| {
        store.require_artifact_upload(&check_hash, size)
    })
    .await?;
    Ok(Json(json!({
        "schema_version":1,"artifact":reference,"scientifically_verified":false,"activated":false
    })))
}

/// Owner-only exact-byte retrieval. ArtifactStore verifies bounded bytes and
/// identity on every read; this cannot repair an object or activate a reference.
pub(crate) async fn read(
    State(state): State<AppState>,
    Path(sha256): Path<String>,
) -> Result<Response, ApiError> {
    lab_core::validate_digest(&sha256)?;
    read_checked(state, move |store| {
        store.require_readable_artifact(&sha256)?;
        Ok((sha256.clone(), None))
    }).await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceQuery {
    generation: String,
    expected_head: Option<String>,
}

pub(crate) async fn episode_evidence(
    State(state): State<AppState>,
    Path((session, investigation, grant, version)): Path<(String, String, String, u64)>,
    Query(query): Query<EvidenceQuery>,
) -> Result<Response, ApiError> {
    lab_core::validate_id(&query.generation)?;
    if let Some(head) = &query.expected_head {
        lab_core::validate_digest(head)?;
    }
    read_checked(state, move |store| {
        if let Some(head) = &query.expected_head {
            if store.info()?.head != *head {
                return Err(LabError::Conflict("episode evidence snapshot changed".into()));
            }
        }
        let evidence = store.episode_evidence(&query.generation, &session, &investigation, &grant, version)?;
        Ok((evidence.artifact_sha256, Some(evidence.size_bytes)))
    }).await
}

/// Release the coordinator lock during artifact I/O, then check the same
/// authority and bindings again before returning any bytes.
pub(super) async fn read_checked(
    state: AppState,
    check: impl Fn(&lab_store::Store) -> Result<(String, Option<u64>), LabError> + Clone + Send + 'static,
) -> Result<Response, ApiError> {
    let permit = capacity(&state)?;
    let first = check.clone();
    let ((sha256, size), artifacts) = with_store_value(state.clone(), move |store| {
        Ok((first(store)?, store.artifacts()))
    }).await?;
    let expected = sha256.clone();
    let bytes = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        artifacts
            .read(&expected)
            .map_err(|_| LabError::Storage("artifact bytes unavailable".into()))
    })
    .await
    .map_err(|_| LabError::Storage("artifact task unavailable".into()))??;
    if bytes.len() > MAX_ARTIFACT_BYTES || size.is_some_and(|n| n != bytes.len() as u64) {
        return Err(LabError::Storage("artifact custody bound violated".into()).into());
    }
    if with_store_value(state, move |store| check(store)).await? != (sha256.clone(), size) {
        return Err(LabError::Conflict("evidence binding changed during read".into()).into());
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_LENGTH, bytes.len().to_string())
        .header(HASH_HEADER, sha256)
        .header("Cache-Control", "no-store")
        .body(Body::from(bytes))
        .map_err(|_| LabError::Storage("artifact response unavailable".into()).into())
}
