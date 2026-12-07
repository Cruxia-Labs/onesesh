//! Explicit authenticated preactivation inspection, never enrollment admission.
//! GET/browsing cannot initiate acquisition; no inspected command is committed.
use crate::{science, with_store_value, ApiError, AppState};
use axum::{body::Bytes, extract::{rejection::BytesRejection, State}, http::HeaderMap, Json};
use lab_core::{Envelope, LabError};
use serde::Serialize;
use tokio::sync::OwnedSemaphorePermit;

// Blocking acquisition can outlive a disconnected HTTP handler. Its slot must
// follow the real work, including while the result awaits local reconciliation.
async fn acquire<T, F>(permit: OwnedSemaphorePermit, operation: F)
    -> Result<(T, OwnedSemaphorePermit), LabError>
where T: Send + 'static, F: FnOnce() -> Result<T, LabError> + Send + 'static {
    tokio::task::spawn_blocking(move || operation().map(|value| (value, permit)))
        .await.map_err(|_| LabError::Storage("storage inspection task unavailable".into()))?
}

#[derive(Serialize)]
pub(crate) struct Inspection {
    outcome: &'static str,
    report: serde_json::Value,
    original_json: String,
}

pub(crate) async fn inspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Inspection>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    if command.command_type != "authority.existing_host_enroll" {
        return Err(LabError::Invalid("storage inspection requires a prospective policy enrollment".into()).into());
    }
    lab_core::existing_host::request(&command)?;
    let inspector = state.existing_host_inspector.clone()
        .ok_or_else(|| LabError::Conflict("existing-host storage inspection is not configured".into()))?;
    // Capture selected state at one head. Do not require an already active
    // worker to inspect the facts needed to qualify that worker's activation.
    let snapshot = with_store_value(state.clone(), move |store| {
        store.prepare_existing_host_storage_inspection_v3(&command)
    }).await?;
    let permit = state.science_slots.clone().try_acquire_owned()
        .map_err(|_| LabError::Conflict("existing-host inspection capacity occupied".into()))?;
    let (prepared, permit) = acquire(permit, move || {
        snapshot.prepare_storage_v3_inspection(&inspector)
    }).await?;
    // Only local recapture/reconciliation holds the writer. The actual collector
    // call above cannot block another durable input or read behind a remote wait.
    let report = with_store_value(state, move |store| {
        let _permit = permit;
        let prepared = store.finalize_storage_physical_inspection(prepared)?;
        if !prepared.is_fresh() {
            return Err(LabError::Conflict("existing-host storage inspection expired".into()));
        }
        let report = serde_json::to_value(prepared.report())
            .map_err(|_| LabError::Storage("storage inspection encoding unavailable".into()))?;
        let original_json = String::from_utf8(prepared.original_bytes().to_vec())
            .map_err(|_| LabError::Storage("storage inspection original encoding unavailable".into()))?;
        Ok::<_, LabError>(Inspection {outcome:"inspected", report, original_json})
    }).await?;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};
    #[tokio::test]
    async fn disconnected_inspection_holds_slot_until_collector_finishes() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = slots.clone().acquire_owned().await.unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::sync_channel::<()>(1);
        let request = tokio::spawn(acquire(permit, move || {
            started.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(())
        }));
        ready.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(slots.available_permits(), 0);
        assert!(slots.clone().try_acquire_owned().is_err());
        release.send(()).unwrap();
        let returned = tokio::time::timeout(Duration::from_secs(5), slots.clone().acquire_owned())
            .await.unwrap().unwrap();
        drop(returned);
        assert_eq!(slots.available_permits(), 1);
    }
}
