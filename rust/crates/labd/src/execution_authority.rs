//! Owner-only operational control. No worker credentials or provider transport.
use crate::{science, with_store, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::execution::ExecutionAdmission;

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    if lab_core::existing_host::is_command(&command.command_type)
        || command.command_type == lab_core::existing_host::staged::ENROLL_COMMAND {
        return Ok(Json(crate::existing_host_policy::execute(state, command).await?));
    }
    if command.command_type == lab_core::sandbox::NATIVE_BOOTSTRAP_PREPARE {
        return with_store(state, move |store| store.retain_native_checkpoint_bootstrap(&command)).await;
    }
    // An HTTP receipt cannot transport the private process-local capability.
    // Expose consumption only after an exact scoped worker boundary is qualified.
    if matches!(
        command.command_type.as_str(),
        "attempt.consume_start" | "attempt.collect_local"
    ) {
        return Err(LabError::Invalid(
            "local start and completion require the trusted adapter boundary; no HTTP capability is issued"
                .into(),
        )
        .into());
    }
    let admission = with_store_value(state.clone(), move |store| {
        store.execution_admission(&command)
    })
    .await?;
    match admission {
        ExecutionAdmission::Retained(receipt) => Ok(Json(receipt)),
        ExecutionAdmission::Pending(snapshot) => {
            let permit = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    LabError::Conflict("artifact verification capacity occupied".into())
                })?;
            let verified = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                snapshot.verify()
            })
            .await
            .map_err(|_| LabError::Storage("execution verification task unavailable".into()))??;
            with_store(state, move |store| store.execute_execution(verified)).await
        }
    }
}
