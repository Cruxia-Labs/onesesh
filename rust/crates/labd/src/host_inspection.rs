//! Explicit authenticated preactivation inspection. No command is committed.
use crate::{science, with_store_value, ApiError, AppState};
use axum::{body::Bytes, extract::{rejection::BytesRejection, State}, http::HeaderMap, Json};
use lab_core::{Envelope, LabError};
use lab_store::activation::ActivationAdmission;
use serde::Serialize;

#[derive(Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum Inspection {
    Retained { receipt: lab_store::Receipt },
    Inspected { inspection: lab_store::activation::MixedHostInspection },
}

pub(crate) async fn inspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Inspection>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    if command.command_type != "authority.handoff_activate" {
        return Err(LabError::Invalid("inspection requires a prospective activation command".into()).into());
    }
    let admission = with_store_value(state.clone(), move |store| store.activation_admission(&command)).await?;
    let snapshot = match admission {
        ActivationAdmission::Retained(receipt) => return Ok(Json(Inspection::Retained { receipt })),
        ActivationAdmission::Pending(snapshot) => snapshot,
    };
    let verifier = state.activation.clone()
        .ok_or_else(|| LabError::Conflict("operational inspection is not configured".into()))?;
    let permit = state.science_slots.clone().try_acquire_owned()
        .map_err(|_| LabError::Conflict("operational inspection capacity occupied".into()))?;
    let inspection = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        snapshot.inspect_mixed_host(&verifier)
    }).await.map_err(|_| LabError::Storage("operational inspection task failed".into()))??;
    Ok(Json(Inspection::Inspected { inspection }))
}
