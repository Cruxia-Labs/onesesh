//! Authenticated enrollment lookup and original, one-use worker handoff.
use crate::{science, with_store_value, ApiError, AppState, ServiceRouters};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, Extension, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use lab_core::{Envelope, LabError};
use lab_store::{
    catechism_order_start::{Admission, Enrollment},
    execution::ExecutionAdmission,
    Receipt, Store,
};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub const CONFIG: &str = "--catechism-order-start-config";
pub const CONFIG_SHA: &str = "--catechism-order-start-config-sha256";

pub fn selected(mode: &str, fields: &BTreeMap<String, String>) -> Result<bool, LabError> {
    if !fields.contains_key(CONFIG) && !fields.contains_key(CONFIG_SHA) {
        return Ok(false);
    }
    if mode != "serve"
        || ["--db", "--generation", "--token-file", CONFIG, CONFIG_SHA]
            .iter()
            .any(|k| !fields.contains_key(*k))
        || fields.keys().any(|k| {
            ![
                "--db",
                "--generation",
                "--token-file",
                "--listen",
                "--activation-config",
                "--exposure-config",
                CONFIG,
                CONFIG_SHA,
            ]
            .contains(&k.as_str())
        })
    {
        return Err(LabError::Invalid(
            "ORDER sender requires the scoped authenticated serve configuration".into(),
        ));
    }
    lab_core::validate_digest(&fields[CONFIG_SHA])?;
    Ok(true)
}

pub fn router_pair(
    store: Store,
    token: String,
    path: &Path,
    pin: &str,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
) -> Result<ServiceRouters, LabError> {
    let cfg = Arc::new(Enrollment::load(path, pin)?);
    if cfg.generation() != store.info()?.generation {
        return Err(LabError::Conflict(
            "ORDER sender belongs to another generation".into(),
        ));
    }
    let routes = Router::new()
        .route("/v2/catechism/order-start/enrollment", get(enrollment))
        .route("/v2/catechism/order-start/start", post(start))
        .layer(Extension(cfg));
    crate::build_service_routers_with_owner_routes(
        store,
        token,
        None,
        None,
        None,
        activation,
        exposure,
        crate::remote_worker::RemoteWorkerIngress::unavailable(),
        false,
        None,
        None,
        Some(routes),
    )
    .map_err(|e| e.into_parts().1)
}
async fn enrollment(
    State(state): State<AppState>,
    Extension(cfg): Extension<Arc<Enrollment>>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        with_store_value(state, move |store| cfg.document(store)).await?,
    ))
}

async fn start(
    State(state): State<AppState>,
    Extension(cfg): Extension<Arc<Enrollment>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Receipt>, ApiError> {
    let cmd: Envelope = science::parse(&headers, body)?;
    let c = cmd.clone();
    let profile = cfg.clone();
    let initial = with_store_value(state.clone(), move |s| {
        if profile.command(s)? != c {
            return Err(LabError::Conflict("Different enrolled ORDER start".into()));
        }
        match s.execution_admission(&c)? {
            ExecutionAdmission::Retained(r) => Ok(Err(r)),
            ExecutionAdmission::Pending(snap) => {
                Ok(Ok((snap, profile.cold_artifact(s, &c)?, s.artifacts())))
            }
        }
    })
    .await?;
    let (snapshot, source, artifacts) = match initial {
        Ok(pending) => pending,
        Err(receipt) => return Ok(Json(receipt)),
    };
    let slot = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("ORDER preparation capacity occupied".into()))?;
    let verifier = state.activation.clone();
    let profile = cfg.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let v = snapshot.verify()?;
        let v = if v.requires_operational_proof() {
            let verifier = verifier.ok_or_else(|| {
                LabError::Conflict("Current operational verifier unavailable".into())
            })?;
            v.qualify_operational_start(&verifier, profile.pin())?
        } else {
            v
        };
        let checked = v.verify_order_start(&profile, &artifacts, source)?;
        Ok::<_, LabError>((checked, profile.connect()?))
    })
    .await
    .map_err(|_| LabError::Storage("ORDER preparation unavailable".into()))?;
    let (prepared, peer) = match prepared {
        Ok(v) => v,
        Err(err) => {
            let key = cmd.command_id.clone();
            if let Some(r) = with_store_value(state, move |s| s.receipt(&key)).await? {
                if r.request_hash == lab_core::request_hash(&cmd)? {
                    return Ok(Json(r));
                }
            }
            return Err(err.into());
        }
    };
    // A caller disconnecting after submission cannot take the authority or abort the owned handoff.
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        match with_store_value(state, move |s| s.consume_order_start(prepared, &cfg, peer)).await {
            Ok(Admission::Retained(r)) => {
                let _ = tx.send(Ok(r));
            }
            Ok(Admission::Fresh { receipt, handoff }) => {
                let _ = tx.send(Ok(receipt));
                if !matches!(
                    tokio::task::spawn_blocking(move || handoff.send()).await,
                    Ok(Ok(()))
                ) {
                    eprintln!("labd: ORDER start consumed; sender outcome unresolved");
                }
            }
            Err(e) => {
                let _ = tx.send(Err(e.0));
            }
        }
    });
    Ok(Json(rx.await.map_err(|_| {
        LabError::Conflict("Original ORDER start response unavailable".into())
    })??))
}
