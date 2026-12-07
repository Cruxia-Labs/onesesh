//! Private inherited-exposure recording; it has no external dispatch path.
use crate::{science, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::exposure::ExposureAdmission;

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    let admission = with_store_value(state.clone(), move |store| {
        store.exposure_admission(&command)
    })
    .await?;
    match admission {
        ExposureAdmission::Retained(receipt) => Ok(Json(receipt)),
        ExposureAdmission::Pending(snapshot) => {
            let verifier = state.exposure.clone().ok_or_else(|| {
                LabError::Conflict("inherited exposure verifier is not configured".into())
            })?;
            let slot = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    LabError::Conflict("inherited exposure verification capacity occupied".into())
                })?;
            // Private file verification and publication do not hold the writer.
            let verified = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                snapshot.verify(&verifier)
            })
            .await
            .map_err(|_| {
                LabError::Storage("inherited exposure verification task failed".into())
            })??;
            let receipt =
                with_store_value(state, move |store| store.execute_exposure(verified)).await?;
            Ok(Json(receipt))
        }
    }
}
