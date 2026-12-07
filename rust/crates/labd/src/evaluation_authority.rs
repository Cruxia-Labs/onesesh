//! Accept an exact development evaluation already collected by this service.
//! Verification runs outside the writer. No numerical work or grant is created.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::evaluation::EvaluationAdmission;

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    let admission = with_store_value(state.clone(), move |store| {
        store.evaluation_admission(&command)
    })
    .await?;
    match admission {
        EvaluationAdmission::Retained(receipt) => Ok(Json(receipt)),
        EvaluationAdmission::Pending(snapshot) => {
            let adapter = state.tiny.clone().ok_or_else(|| {
                LabError::Conflict("qualified tiny adapter is not configured".into())
            })?;
            let permit = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    LabError::Conflict("evaluation verification capacity occupied".into())
                })?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify()
            })
            .await
            .map_err(|_| LabError::Storage("evaluation verification task unavailable".into()))??;
            if verified.release_sha256() != adapter.evaluation_release_sha256() {
                return Err(LabError::Conflict(
                    "evaluation belongs to a different numerical release".into(),
                )
                .into());
            }
            with_store(state, move |store| store.execute_evaluation(verified)).await
        }
    }
}
