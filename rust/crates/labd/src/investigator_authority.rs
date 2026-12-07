//! Owner-only binding of initial investigator requests. This endpoint never
//! sends to a provider or accepts caller-supplied provider results.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::investigator::InvestigatorAdmission;

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    let admission = with_store_value(state.clone(), move |store| {
        store.investigator_admission(&command)
    })
    .await?;
    match admission {
        InvestigatorAdmission::Retained(receipt) => Ok(Json(receipt)),
        InvestigatorAdmission::Pending(snapshot) => {
            let permit = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    LabError::Conflict("investigator verification capacity occupied".into())
                })?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify()
            })
            .await
            .map_err(|_| {
                LabError::Storage("investigator verification task unavailable".into())
            })??;
            with_store(state, move |store| store.execute_investigator(verified)).await
        }
    }
}
