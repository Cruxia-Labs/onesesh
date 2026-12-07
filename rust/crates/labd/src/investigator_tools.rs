//! Explicit owned read-tool resolution and private next-request preparation.
//! No command here sends a provider request or launches an experiment.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::investigator_tools::ToolAdmission;

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    let admission = with_store_value(state.clone(), move |store| {
        store.investigator_tools_admission(&command)
    })
    .await?;
    match admission {
        ToolAdmission::Retained(receipt) => Ok(Json(receipt)),
        ToolAdmission::Pending(snapshot) => {
            let permit = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    LabError::Conflict("investigator tool preparation capacity occupied".into())
                })?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify()
            })
            .await
            .map_err(|_| LabError::Storage("investigator tool preparation unavailable".into()))??;
            with_store(state, move |store| {
                store.execute_investigator_tools(verified)
            })
            .await
        }
    }
}
