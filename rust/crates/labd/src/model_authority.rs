//! Owner-only structural model acceptance from an existing verified collection.
//! Artifact verification holds no writer lock and starts no numerical work.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::models::ModelAdmission;

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    let admission =
        with_store_value(state.clone(), move |store| store.model_admission(&command)).await?;
    match admission {
        ModelAdmission::Retained(receipt) => Ok(Json(receipt)),
        ModelAdmission::Pending(snapshot) => {
            let adapter = state.tiny.clone().ok_or_else(|| {
                LabError::Conflict("qualified tiny adapter is not configured".into())
            })?;
            let permit = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| LabError::Conflict("model verification capacity occupied".into()))?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify()
            })
            .await
            .map_err(|_| LabError::Storage("model verification task unavailable".into()))??;
            if verified.release_sha256() != adapter.release_sha256() {
                return Err(LabError::Conflict(
                    "model verification belongs to a different numerical release".into(),
                )
                .into());
            }
            with_store(state, move |store| store.execute_model(verified)).await
        }
    }
}
