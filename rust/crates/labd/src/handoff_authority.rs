//! Explicit private bookkeeping opening. Existing receipts need no verifier.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::handoff::HandoffAdmission;

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    if lab_core::activation::is_command(&command.command_type) {
        return Ok(Json(operational(state, command).await?));
    }
    let request = lab_core::handoff::request(&command)?;
    let request_hash = lab_core::request_hash(&command)?;
    let receipt_id = command.command_id.clone();
    let retained = with_store_value(state.clone(), move |store| store.receipt(&receipt_id)).await?;
    if let Some(receipt) = retained {
        if receipt.request_hash != request_hash {
            return Err(
                LabError::Conflict("command identity already owns another request".into()).into(),
            );
        }
        return Ok(Json(receipt));
    }
    let adapter = state
        .handoff
        .clone()
        .ok_or_else(|| LabError::Conflict("private archive verifier is not configured".into()))?;
    let permit = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("archive verification capacity occupied".into()))?;
    let requested = request.handoff_sha256;
    let input_adapter = adapter.clone();
    let (document, original) =
        tokio::task::spawn_blocking(move || input_adapter.enrolled(&requested))
            .await
            .map_err(|_| LabError::Storage("archive input task failed".into()))??;
    let admission = with_store_value(state.clone(), move |store| {
        store.stage_handoff(&document, &original)?;
        store.handoff_admission(&command)
    })
    .await?;
    match admission {
        HandoffAdmission::Retained(receipt) => Ok(Json(receipt)),
        HandoffAdmission::Pending(snapshot) => {
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify(adapter.profile(), |source, document| {
                    adapter.verify(source, document, &request_hash)
                })
            })
            .await
            .map_err(|_| LabError::Storage("archive verification task failed".into()))??;
            with_store(state, move |store| store.execute_handoff(verified)).await
        }
    }
}

pub(crate) async fn operational(state: AppState, command: Envelope) -> Result<lab_store::Receipt, ApiError> {
    lab_core::activation::validate(&command)?;
    let activates = command.command_type == "authority.handoff_activate";
    let observes = command.command_type == "imported.observe";
    let admission = with_store_value(state.clone(), move |store| {
        store.activation_admission(&command)
    })
    .await?;
    match admission {
        lab_store::activation::ActivationAdmission::Retained(receipt) => Ok(receipt),
        lab_store::activation::ActivationAdmission::Pending(snapshot) => {
            let verifier = if activates || snapshot.requires_successor_observation() {
                Some(state.activation.clone().ok_or_else(|| {
                    LabError::Conflict("operational verifier is not configured".into())
                })?)
            } else if observes {
                state.activation.clone()
            } else {
                None
            };
            let slot = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    LabError::Conflict("operational verification capacity occupied".into())
                })?;
            let verified = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                match verifier {
                    Some(verifier) => snapshot.verify(&verifier),
                    None => snapshot.verify_control(),
                }
            })
            .await
            .map_err(|_| LabError::Storage("operational verification task failed".into()))??;
            with_store_value(state, move |store| store.execute_activation(verified)).await
        }
    }
}
