//! Owner-admitted experiment permissions and investigator-origin reservation.
//! Request verification runs outside the writer; admission is not dispatch.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::experiments::ExperimentAdmission;

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    let admission = with_store_value(state.clone(), move |store| {
        store.experiment_admission(&command)
    })
    .await?;
    match admission {
        ExperimentAdmission::Retained(receipt) => Ok(Json(receipt)),
        ExperimentAdmission::Pending(snapshot) => {
            let permit = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    LabError::Conflict("experiment preparation capacity occupied".into())
                })?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify()
            })
            .await
            .map_err(|_| LabError::Storage("experiment preparation unavailable".into()))??;
            with_store(state, move |store| store.execute_experiment(verified)).await
        }
    }
}
