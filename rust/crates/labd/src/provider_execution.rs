//! One server-owned fixed bridge invocation and explicit collection-only recovery.
//! The owner supplies the original command, never transport data or an executable.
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
    provider::{ProviderCollectionAdmission, ProviderCompletion},
    provider_recovery::{collection_command, ProviderRecoveryAdmission},
    Receipt,
};
use std::sync::Arc;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct StorageRequest {
    command_id: String,
    execution_ids: Vec<String>,
}

#[derive(serde::Serialize)]
pub(crate) struct StorageResponse {
    schema_version: u32,
    selection_sha256: String,
    command: Envelope,
    receipt: Receipt,
}

/// Reserve result custody for existing, owned investigator requests. Callers
/// select executions only; the Store derives all ceilings and root identities.
/// This route never calls a model or issues a start permit.
pub(crate) async fn storage(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<StorageResponse>, ApiError> {
    let mut request: StorageRequest = science::parse(&headers, body)?;
    lab_core::validate_id(&request.command_id)?;
    if request.execution_ids.is_empty()
        || request.execution_ids.len() > lab_core::provider_storage::MAX_ENTRIES
    {
        return Err(LabError::Invalid("provider storage execution bound".into()).into());
    }
    let mut unique = std::collections::BTreeSet::new();
    for id in &request.execution_ids {
        lab_core::validate_id(id)?;
        if !unique.insert(id) {
            return Err(LabError::Invalid("duplicate provider storage execution".into()).into());
        }
    }
    request.execution_ids.sort();
    let selection_sha256 = sagrada_lab::sha256(&lab_core::canonical_record_bytes(
        &serde_json::to_value(&request)
            .map_err(|_| LabError::Invalid("provider storage selection encoding".into()))?,
    )?);
    Ok(Json(
        with_store_value(state, move |store| {
            let receipt = match store
                .provider_storage_receipt(&request.command_id, &request.execution_ids)?
            {
                Some(receipt) => receipt,
                None => {
                    let proof = store
                        .prepare_provider_storage(&request.command_id, &request.execution_ids)?;
                    store.execute_provider_storage(proof)?
                }
            };
            let command = store
                .provider_storage_retained_command(&request.command_id, &request.execution_ids)?
                .ok_or_else(|| {
                    LabError::Storage("provider storage committed command unavailable".into())
                })?;
            Ok(StorageResponse {
                schema_version: 1,
                selection_sha256,
                command,
                receipt,
            })
        })
        .await?,
    ))
}

/// Provider paid-enrollment control uses the fixed installed issuer, never a
/// cost-policy body, credential or endpoint supplied in the HTTP request.
pub(crate) async fn commands(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    use lab_store::reserved_paid::Admission;
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    if !matches!(
        command.command_type.as_str(),
        "reserved_paid.enroll" | "reserved_paid.revoke"
    ) {
        return Err(
            LabError::Invalid("provider commands allow paid enroll/revoke only".into()).into(),
        );
    }
    let request = command.clone();
    let snapshot = match with_store_value(state.clone(), move |s| {
        s.reserved_paid_admission(&request)
    })
    .await?
    {
        Admission::Retained(receipt) => return Ok(Json(receipt)),
        Admission::Pending(snapshot) => snapshot,
    };
    let slot = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("provider policy verification occupied".into()))?;
    let verified = if command.command_type == "reserved_paid.enroll" {
        let adapter = state
            .provider
            .clone()
            .ok_or_else(|| LabError::Conflict("provider is not configured".into()))?;
        let selected = command
            .payload
            .get("enrollment_sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| LabError::Invalid("provider paid enrollment reference".into()))?
            .to_owned();
        let artifacts = with_store_value(state.clone(), |s| Ok(s.artifacts())).await?;
        let document = tokio::task::spawn_blocking(move || {
            let raw = artifacts.read(&selected).map_err(|_| {
                LabError::Invalid("provider enrollment artifact unavailable".into())
            })?;
            let document: lab_core::reserved_paid::EnrollmentDocument =
                serde_json::from_value(lab_core::decode_record_json(&raw)?)
                    .map_err(|_| LabError::Invalid("provider enrollment fields differ".into()))?;
            if lab_core::reserved_paid::digest(&document)? != selected {
                return Err(LabError::Invalid("provider enrollment bytes differ".into()));
            }
            Ok::<_, LabError>(document)
        })
        .await
        .map_err(|_| LabError::Storage("provider enrollment read failed".into()))??;
        let captured_document = document.clone();
        let context = with_store_value(state.clone(), move |s| {
            s.capture_fable_cost_qualification_for(&captured_document)
        })
        .await?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let loaded = lab_store::provider_release::LoadedRelease::load(adapter.config_path())?;
            if loaded.config_sha256() != adapter.config_sha256() {
                return Err(LabError::Invalid("configured provider changed".into()));
            }
            let policy = lab_store::fable_policy::qualify_captured(&document, context, &loaded)?;
            snapshot.verify_enrollment(&policy)
        })
        .await
        .map_err(|_| LabError::Storage("provider policy preparation failed".into()))??
    } else {
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            snapshot.verify_revocation()
        })
        .await
        .map_err(|_| LabError::Storage("provider policy revocation failed".into()))??
    };
    Ok(Json(
        with_store_value(state, move |s| s.execute_reserved_paid(verified)).await?,
    ))
}

pub(crate) async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    if command.command_type != "attempt.consume_start" {
        return Err(
            LabError::Invalid("provider route requires an exact start command".into()).into(),
        );
    }
    let adapter = state
        .provider
        .clone()
        .ok_or_else(|| LabError::Conflict("provider capability is not configured".into()))?;
    let admitted = command.clone();
    let verified = match with_store_value(state.clone(), move |store| {
        store.execution_admission(&admitted)
    })
    .await?
    {
        ExecutionAdmission::Retained(receipt) => return Ok(Json(receipt)),
        ExecutionAdmission::Pending(snapshot) => {
            let slot = state
                .science_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| LabError::Conflict("provider preparation capacity occupied".into()))?;
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                snapshot.verify()
            })
            .await
            .map_err(|_| LabError::Storage("provider preparation unavailable".into()))??
        }
    };
    adapter.validate_request(
        verified
            .provider_instrument()
            .ok_or_else(|| LabError::Invalid("fixed provider instrument required".into()))?,
        verified
            .provider_request_bytes()
            .ok_or_else(|| LabError::Invalid("fixed provider request unavailable".into()))?,
    )?;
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
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            verified.qualify_operational_start(&verifier, &sender_config)
        })
        .await
        .map_err(|_| LabError::Storage("current operational verification failed".into()))??
    } else {
        verified
    };
    let (sender, receiver) = tokio::sync::oneshot::channel();
    // Detached before consuming; a lost client response cannot drop the lifecycle.
    tokio::spawn(async move {
        if start_and_collect(state, command, verified, adapter, sender)
            .await
            .is_err()
        {
            eprintln!(
                "labd: provider operation requires reconciliation; unresolved obligations retained"
            );
        }
    });
    Ok(Json(receiver.await.map_err(|_| {
        LabError::Storage("provider start response unavailable; inspect retained receipt".into())
    })??))
}

async fn start_and_collect(
    state: AppState,
    command: Envelope,
    verified: VerifiedExecutionCommand,
    adapter: Arc<crate::provider_adapter::ProviderAdapter>,
    sender: tokio::sync::oneshot::Sender<Result<Receipt, LabError>>,
) -> Result<(), LabError> {
    let start =
        match with_store_value(state.clone(), move |store| store.consume_start(verified)).await {
            Ok(value) => value,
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
        permit.invoke_provider_bound(adapter.config_sha256(), |invocation| {
            adapter.run(invocation)
        })
    })
    .await
    .map_err(|_| LabError::Storage("provider task unavailable; obligation retained".into()))??;
    collect_completion(state, collect, completion).await?;
    Ok(())
}

async fn collect_completion(
    state: AppState,
    command: Envelope,
    completion: ProviderCompletion,
) -> Result<Receipt, LabError> {
    match with_store_value(state.clone(), move |store| {
        store.provider_collection_admission(&command, completion)
    })
    .await
    .map_err(|e| e.0)?
    {
        ProviderCollectionAdmission::Retained(receipt) => Ok(receipt),
        ProviderCollectionAdmission::Pending(snapshot) => {
            let verified = tokio::task::spawn_blocking(move || snapshot.publish())
                .await
                .map_err(|_| {
                    LabError::Storage("provider custody publication unavailable".into())
                })??;
            with_store_value(state, move |store| store.execute_provider(verified))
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
        .provider
        .clone()
        .ok_or_else(|| LabError::Conflict("provider capability is not configured".into()))?;
    let snapshot = match with_store_value(state.clone(), move |store| {
        store.provider_recovery_admission(&consume)
    })
    .await?
    {
        ProviderRecoveryAdmission::Retained(receipt) => return Ok(Json(receipt)),
        ProviderRecoveryAdmission::Pending(snapshot) => snapshot,
    };
    let slot = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("provider reconciliation capacity occupied".into()))?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let result: Result<Receipt, LabError> = async {
            let (collect, completion) = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                let permit = snapshot.verify()?;
                adapter.validate_instrument(permit.instrument())?;
                permit.verify_completed(|invocation| adapter.reconcile(invocation))
            })
            .await
            .map_err(|_| {
                LabError::Storage("provider reconciliation unavailable; obligation retained".into())
            })??;
            collect_completion(state, collect, completion).await
        }
        .await;
        let _ = sender.send(result);
    });
    Ok(Json(receiver.await.map_err(|_| {
        LabError::Storage("provider reconciliation reply unavailable; inspect receipt".into())
    })??))
}

#[cfg(test)]
mod policy_command_tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use lab_store::Store;
    use tower::ServiceExt;
    const TOKEN: &str = "generated-policy-route-token-0000000000000000";
    #[tokio::test]
    async fn storage_route_is_authenticated_closed_and_cannot_invent_an_allocation() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("lab.db");
        let store = Store::create(&db, "provider-storage-http").unwrap();
        let before = store.info().unwrap();
        let app = crate::router(store, TOKEN.into()).unwrap();
        let cases = [
            (
                false,
                serde_json::json!({"command_id":"reserve","execution_ids":["missing"]}),
            ),
            (
                true,
                serde_json::json!({"command_id":"reserve","execution_ids":["missing"]}),
            ),
            (
                true,
                serde_json::json!({"command_id":"reserve","execution_ids":["missing","missing"]}),
            ),
            (
                true,
                serde_json::json!({"command_id":"reserve","execution_ids":[],"capacity":999999}),
            ),
        ];
        for (authenticated, body) in cases {
            let mut request = Request::builder()
                .method("POST")
                .uri("/v2/provider/storage")
                .header("Content-Type", "application/json");
            if authenticated {
                request = request.header("Authorization", format!("Bearer {TOKEN}"));
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            if !authenticated {
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            } else {
                assert!(!response.status().is_success());
            }
        }
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v2/provider/storage")
                    .header("Authorization", format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        drop(app);
        let store = Store::open(&db, "provider-storage-http").unwrap();
        assert_eq!(store.info().unwrap(), before);
        assert!(store.receipt("reserve").unwrap().is_none());
    }
    fn request(body: String, authenticated: bool) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/v2/provider/commands")
            .header("Content-Type", "application/json");
        if authenticated {
            builder = builder.header("Authorization", format!("Bearer {TOKEN}"));
        }
        builder.body(Body::from(body)).unwrap()
    }
    #[tokio::test]
    async fn uploaded_policy_cannot_issue_admission_and_refusals_preserve_store() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("lab.db");
        let store = Store::create(&db, "provider-policy-fixture").unwrap();
        let before = store.info().unwrap();
        let app = crate::router(store, TOKEN.into()).unwrap();
        let base = serde_json::json!({"schema_version":2,"command_id":"policy-fixture-enroll",
            "expected_head":before.head,"preconditions":{},"type":"reserved_paid.enroll",
            "payload":{"enrollment_sha256":"a".repeat(64)}});
        let unauthorized = app
            .clone()
            .oneshot(request(base.to_string(), false))
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        for fault in ["uninstalled", "uploaded-policy", "different-command"] {
            let mut v = base.clone();
            if fault == "uploaded-policy" {
                v["payload"]["policy"] = serde_json::json!({"eligible":true,"price":1});
            }
            if fault == "different-command" {
                v["type"] = serde_json::json!("session.create");
                v["payload"] = serde_json::json!({"session_id":"must-not-exist"});
            }
            let response = app
                .clone()
                .oneshot(request(v.to_string(), true))
                .await
                .unwrap();
            assert!(response.status().is_client_error(), "{fault}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert!(!body.windows(8).any(|w| w == b"eligible"));
        }
        drop(app);
        let store = Store::open(&db, "provider-policy-fixture").unwrap();
        assert_eq!(
            serde_json::to_value(before).unwrap(),
            serde_json::to_value(store.info().unwrap()).unwrap()
        );
        assert!(store.receipt("policy-fixture-enroll").unwrap().is_none());
        assert!(store
            .entity("human_session:must-not-exist")
            .unwrap()
            .is_none());
        assert!(store.capture_fable_cost_qualification().is_err());
    }
}
