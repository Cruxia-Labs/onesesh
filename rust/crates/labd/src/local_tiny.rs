//! Server-owned tiny operation: HTTP disconnection does not discard its
//! eventual collection. No automatic retry, dynamic code or model acceptance.
use crate::{science, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::{Envelope, LabError};
use lab_store::{
    execution::{ExecutionAdmission, StartAdmission, VerifiedExecutionCommand},
    local::LocalCollectionAdmission,
    tiny_recovery::{collection_command, TinyRecoveryAdmission},
    Receipt,
};

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    if command.command_type != "attempt.consume_start" {
        return Err(LabError::Invalid(
            "tiny route accepts only an exact start-consumption command".into(),
        )
        .into());
    }
    let admitted_command = command.clone();
    let admission = with_store_value(state.clone(), move |store| {
        store.execution_admission(&admitted_command)
    })
    .await?;
    // An exact retained start does not require today's adapter configuration.
    // Split before requiring configured capabilities or acquiring a slot.
    let snapshot = match admission {
        ExecutionAdmission::Retained(receipt) => return Ok(Json(receipt)),
        ExecutionAdmission::Pending(snapshot) => snapshot,
    };
    let adapter = state
        .tiny
        .clone()
        .ok_or_else(|| LabError::Conflict("local tiny capability is not configured".into()))?;
    let verified = {
            let slot = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| LabError::Conflict("artifact preparation capacity occupied".into()))?;
            let selected = adapter.clone();
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                let verified = snapshot.verify()?;
                let (instrument, raw) = verified.tiny_request().ok_or_else(|| {
                    LabError::Conflict("tiny instrument or request missing".into())
                })?;
                selected.check_selection(instrument, raw)?;
                Ok::<_, LabError>(verified)
            })
            .await
            .map_err(|_| LabError::Storage("tiny preparation unavailable".into()))??
    };
    let fixed_host = adapter.is_fixed_host();
    let policy_worker = verified.uses_policy_tiny_worker();
    if fixed_host && !(verified.requires_operational_proof()
        && (policy_worker || verified.requires_existing_host_proof())) {
        return Err(LabError::Conflict(
            "fixed worker requires an active existing-host resource policy and operational proof".into(),
        ).into());
    }
    let verified = if verified.requires_operational_proof() {
        let verifier = state.activation.clone().ok_or_else(|| {
            LabError::Conflict("current operational verifier is not configured".into())
        })?;
        let sender_config = adapter.config_sha256().to_owned();
        let slot = state
            .science_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| LabError::Conflict("operational verification capacity occupied".into()))?;
        let selected_verifier=verifier.clone();
        let checked=tokio::task::spawn_blocking(move || {
            let _slot = slot;
            verified.qualify_operational_start(&selected_verifier, &sender_config)
        })
        .await
        .map_err(|_| LabError::Storage("current operational verification failed".into()))??;
        if fixed_host && policy_worker {
            let inspector = state.existing_host_inspector.clone().ok_or_else(||
                LabError::Conflict("policy host inspector is not configured".into()))?;
            let observe = with_store_value(state.clone(), move |store| {
                checked.prepare_policy_worker_observation(store, &inspector)
            }).await?;
            let slot = state.science_slots.clone().try_acquire_owned().map_err(|_|
                LabError::Conflict("host observation capacity occupied".into()))?;
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                observe()
            }).await.map_err(|_| LabError::Storage("policy host observation failed".into()))??
        } else if fixed_host {
            let inspector=state.existing_host_inspector.clone().ok_or_else(||
                LabError::Conflict("staged host inspector is not configured".into()))?;
            let prepared=with_store_value(state.clone(),move|store|{
                store.prepare_staged_service_start(checked,inspector,verifier)
            }).await?;
            match crate::staged_host::qualify(state.clone(),prepared).await? {
                lab_store::existing_host::StagedServiceVerified::Start(verified)=>verified,
                lab_store::existing_host::StagedServiceVerified::Enrollment(_)=>return Err(
                    LabError::Invalid("staged start returned an enrollment capability".into()).into()),
            }
        }else{checked}
    } else {
        verified
    };
    let (sender, receiver) = tokio::sync::oneshot::channel();
    // The complete lifecycle task is detached before consumption. Cancellation
    // of the HTTP future cannot drop a fresh permit or eventual completion.
    tokio::spawn(async move {
        if start_and_collect(state, command, verified, adapter, sender)
            .await
            .is_err()
        {
            eprintln!("labd: local tiny operation requires reconciliation; retained obligation unchanged where unresolved");
        }
    });
    let receipt = receiver.await.map_err(|_| {
        LabError::Storage("tiny start response unavailable; inspect retained receipt".into())
    })??;
    Ok(Json(receipt))
}

async fn start_and_collect(
    state: AppState,
    command: Envelope,
    verified: VerifiedExecutionCommand,
    adapter: std::sync::Arc<crate::tiny_adapter::TinyAdapter>,
    sender: tokio::sync::oneshot::Sender<Result<Receipt, LabError>>,
) -> Result<(), LabError> {
    let start =
        match with_store_value(state.clone(), move |store| store.consume_start(verified)).await {
            Ok(start) => start,
            Err(error) => {
                let _ = sender.send(Err(error.0));
                return Ok(());
            }
        };
    let (receipt, permit) = match start {
        StartAdmission::Retained(receipt) => {
            let _ = sender.send(Ok(receipt));
            return Ok(());
        }
        StartAdmission::Fresh { receipt, permit } => (receipt, permit),
    };
    let collect = collection_command(&command, &receipt);
    let _ = sender.send(Ok(receipt));
    let collect = collect?;
    let completion = tokio::task::spawn_blocking(move || {
        permit.invoke_tiny_bound(adapter.config_sha256(), |invocation| {
            adapter.run(invocation)
        })
    })
    .await
    .map_err(|_| LabError::Storage("tiny task unavailable; outcome remains unresolved".into()))??;
    collect_completion(state, collect, completion).await?;
    Ok(())
}

pub(crate) async fn collect_completion(
    state: AppState,
    collect: Envelope,
    completion: lab_store::local::LocalCompletion,
) -> Result<Receipt, LabError> {
    let admission = with_store_value(state.clone(), move |store| {
        store.local_collection_admission(&collect, completion)
    })
    .await
    .map_err(|e| e.0)?;
    match admission {
        LocalCollectionAdmission::Retained(receipt) => Ok(receipt),
        LocalCollectionAdmission::Pending(snapshot) => {
            let verified = tokio::task::spawn_blocking(move || snapshot.publish())
                .await
                .map_err(|_| LabError::Storage("tiny publication task unavailable".into()))??;
            with_store_value(state, move |store| store.execute_execution(verified))
                .await
                .map_err(|e| e.0)
        }
    }
}

pub(crate) async fn reconcile(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    let consume: Envelope = science::parse(&headers, body)?;
    let adapter = state
        .tiny
        .clone()
        .ok_or_else(|| LabError::Conflict("local tiny capability is not configured".into()))?;
    let admission = with_store_value(state.clone(), move |store| {
        store.tiny_recovery_admission(&consume)
    })
    .await?;
    let snapshot = match admission {
        TinyRecoveryAdmission::Retained(receipt) => return Ok(Json(receipt)),
        TinyRecoveryAdmission::Pending(snapshot) => snapshot,
    };
    let slot = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("tiny reconciliation capacity occupied".into()))?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    // Collection remains server-owned even if this explicit recovery caller
    // disconnects. This task has no StartPermit and invokes no launch method.
    tokio::spawn(async move {
        let result: Result<Receipt, LabError> = async {
            let (collect, completion) = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                let permit = snapshot.verify()?;
                adapter.release_for(permit.release_sha256())?;
                permit.verify_completed(|invocation| adapter.reconcile(invocation))
            })
            .await
            .map_err(|_| {
                LabError::Storage(
                    "tiny reconciliation task unavailable; obligation retained".into(),
                )
            })??;
            collect_completion(state, collect, completion).await
        }
        .await;
        let _ = sender.send(result);
    });
    Ok(Json(receiver.await.map_err(|_| {
        LabError::Storage(
            "tiny reconciliation response unavailable; inspect exact collection receipt".into(),
        )
    })??))
}
