//! Authenticated preparation of the fixed OLMo GPU inspection. No cloud client.
use crate::{science, with_store_value, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::HeaderMap,
    Json,
};
use lab_core::Envelope;
use lab_store::sandbox::olmo_probe::ProbePreparation;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    claim: Envelope,
    deployment_sha256: String,
}

pub(crate) async fn prepare(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<ProbePreparation>, ApiError> {
    let input: Prepare = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.prepare_olmo_gpu_probe(&input.claim, &input.deployment_sha256)
        })
        .await?,
    ))
}

pub(crate) async fn prepare_parent(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<ProbePreparation>, ApiError> {
    let input: Prepare = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.prepare_olmo_parent(&input.claim, &input.deployment_sha256)
        })
        .await?,
    ))
}

pub(crate) async fn prepare_numerical(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::sandbox::olmo_numerical::NumericalPreparation>, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Numerical {
        claim: Envelope,
        role: lab_core::olmo::Role,
    }
    let input: Numerical = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.prepare_olmo_numerical(&input.claim, input.role)
        })
        .await?,
    ))
}

/// Disposable producer/receiver qualification only. A production binary has
/// no capture route; the receiver here has neither a network client nor credentials.
#[cfg(feature = "olmo-probe-rehearsal")]
pub(crate) async fn capture(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use lab_core::LabError;
    use lab_store::execution::ExecutionAdmission;
    use lab_store::sandbox::olmo_probe::{ProbeSelection, ProbeStart};
    use serde_json::json;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Capture {
        claim: Envelope,
        command: Envelope,
        wire_sha256: String,
    }
    const DEPLOYMENT: &str = "81ee7e1b37b5495941c7769e877a9db6debd3de470d120e6436ee377cb1cc0d0";
    let input: Capture = science::parse(&headers, body)?;
    let claim = input.claim;
    let cmd = input.command;
    let selected = ProbeSelection::fixture(DEPLOYMENT, &input.wire_sha256)?;
    let original = cmd.clone();
    let expected_claim = claim.clone();
    let checked = with_store_value(state.clone(), move |s| {
        if s.info()?.generation != "local-olmo"
            || original.command_type != "attempt.consume_start"
            || expected_claim.command_type != "attempt.claim"
            || original.payload != expected_claim.payload
            || original.payload["worker_id"] != "probe-fixture"
            || expected_claim.command_id != "claim"
            || original.command_id
                != format!(
                    "olmo-probe-start-{}",
                    original.payload["attempt_id"].as_str().unwrap_or_default()
                )
            || s.receipt(&expected_claim.command_id)?.is_none_or(|r| {
                lab_core::request_hash(&expected_claim).ok().as_deref() != Some(&r.request_hash)
            })
        {
            return Err(LabError::Invalid(
                "Disposable OLMo probe binding differs".into(),
            ));
        }
        s.execution_admission(&original)
    })
    .await?;
    let retained = |receipt| Json(json!({"receipt":receipt,"received_original":null}));
    let snapshot = match checked {
        ExecutionAdmission::Pending(snapshot) => snapshot,
        ExecutionAdmission::Retained(receipt) => return Ok(retained(receipt)),
    };
    let slot = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("Probe verifier occupied".into()))?;
    let verified = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        snapshot.verify()
    })
    .await
    .map_err(|_| LabError::Storage("Probe verification unavailable".into()))??;
    let outcome = with_store_value(state.clone(), move |s| {
        s.consume_olmo_probe_start(verified, &claim, &selected)
    })
    .await?;
    match outcome {
        ProbeStart::Retained(receipt) => Ok(retained(receipt)),
        ProbeStart::Fresh { receipt, permit } => {
            let original =
                with_store_value(state, move |store| permit.capture_fixture(store)).await?;
            Ok(Json(
                json!({"receipt": receipt, "received_original": original}),
            ))
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn hosted_routes(
    receiver: lab_store::sandbox::native_socket::OlmoProbeSocket,
) -> axum::Router<AppState> {
    hosted_routes_selected(receiver, None)
}
#[cfg(target_os = "linux")]
use lab_store::replacement_storage::cloud_fence::RoleFenceBroker;
#[cfg(target_os = "linux")]
type Broker = std::sync::Arc<RoleFenceBroker>;
#[cfg(target_os = "linux")]
pub(crate) fn hosted_routes_with_role_fence(
    receiver: lab_store::sandbox::native_socket::OlmoProbeSocket,
    broker: Broker,
) -> axum::Router<AppState> {
    hosted_routes_selected(receiver, Some(broker))
}
#[cfg(target_os = "linux")]
fn hosted_routes_selected(
    receiver: lab_store::sandbox::native_socket::OlmoProbeSocket,
    broker: Option<Broker>,
) -> axum::Router<AppState> {
    let role = receiver.role();
    let mut routes = axum::Router::new();
    let prefix = match role {
        lab_core::olmo::Role::Inspector => "/v2/olmo/gpu-probe",
        lab_core::olmo::Role::Parent => "/v2/olmo/parent",
        lab_core::olmo::Role::Writer => "/v2/olmo/writer",
        lab_core::olmo::Role::ReadUpdate2 => "/v2/olmo/read-update2",
        lab_core::olmo::Role::ReadUpdate3 => "/v2/olmo/read-update3",
    };
    if !matches!(
        role,
        lab_core::olmo::Role::Inspector | lab_core::olmo::Role::Parent
    ) {
        routes = routes
            .route(&format!("{prefix}/task"), axum::routing::post(observe_task))
            .route(&format!("{prefix}/scope"), axum::routing::post(issue_scope))
            .route(
                &format!("{prefix}/stdin"),
                axum::routing::post(deliver_stdin),
            );
    }
    routes = routes
        .route(
            &format!("{prefix}/start"),
            axum::routing::post(hosted_start),
        )
        .route(&format!("{prefix}/readback"), axum::routing::post(readback));
    if let Some(source) = broker {
        if role.numerical() {
            routes = routes.route(
                &format!("{prefix}/stdin-fence-challenge"),
                axum::routing::post(stdin_challenge),
            );
        }
        routes = routes
            .route(
                &format!("{prefix}/fence-challenge"),
                axum::routing::post(role_challenge),
            )
            .layer(axum::Extension(source));
    }
    routes.layer(axum::Extension(std::sync::Arc::new(receiver)))
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    claim: Envelope,
    command: Envelope,
}
#[cfg(target_os = "linux")]
fn role_owner(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    if headers
        .get_all(axum::http::header::AUTHORIZATION)
        .iter()
        .count()
        != 1
        || !crate::owner_bearer_authorized(headers, &state.token)
    {
        return Err(lab_core::LabError::Invalid(
            "dedicated role source requires the enrolled owner".into(),
        )
        .into());
    }
    Ok(())
}
#[cfg(target_os = "linux")]
async fn role_challenge(
    State(state): State<AppState>,
    axum::Extension(receiver): axum::Extension<
        std::sync::Arc<lab_store::sandbox::native_socket::OlmoProbeSocket>,
    >,
    axum::Extension(source): axum::Extension<Broker>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    role_owner(&state, &headers)?;
    let Start { claim, command } = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| {
            source.request(s, &command, &claim, &receiver)
        })
        .await?,
    ))
}
#[cfg(target_os = "linux")]
async fn hosted_start(
    State(state): State<AppState>,
    axum::Extension(receiver): axum::Extension<
        std::sync::Arc<lab_store::sandbox::native_socket::OlmoProbeSocket>,
    >,
    role_source: Option<axum::Extension<Broker>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use lab_core::LabError;
    use lab_store::execution::ExecutionAdmission;
    use lab_store::sandbox::olmo_probe::{ProbeSelection, ProbeStart};
    use serde_json::json;
    if role_source.is_some() {
        role_owner(&state, &headers)?;
    }
    let Start { claim, command } = science::parse(&headers, body)?;
    let attempt = claim.payload["attempt_id"].as_str().unwrap_or_default();
    let role = receiver.role();
    let suffix = match role {
        lab_core::olmo::Role::Inspector => "probe",
        other => other.label(),
    };
    if claim.command_type != "attempt.claim"
        || command.command_type != "attempt.consume_start"
        || claim.payload != command.payload
        || command.command_id != format!("olmo-{suffix}-start-{attempt}")
    {
        return Err(LabError::Invalid("Original OLMo claim and start required".into()).into());
    }
    let expected_claim = claim.clone();
    let original_command = command.clone();
    let retained = |receipt| Json(json!({"receipt":receipt,"new_exchange":null}));
    let admission = with_store_value(state.clone(), move |s| {
        if s.receipt(&expected_claim.command_id)?.is_none_or(|r| {
            lab_core::request_hash(&expected_claim).ok().as_deref() != Some(&r.request_hash)
        }) {
            return Err(LabError::Invalid(
                "Original OLMo claim receipt required".into(),
            ));
        }
        s.execution_admission(&command)
    })
    .await?;
    let snapshot = match admission {
        ExecutionAdmission::Retained(receipt) => return Ok(retained(receipt)),
        ExecutionAdmission::Pending(snapshot) => snapshot,
    };
    let verifier = state
        .activation
        .clone()
        .ok_or_else(|| LabError::Invalid("OLMo operational verifier absent".into()))?;
    let gate = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| LabError::Conflict("OLMo verifier occupied".into()))?;
    let observer = receiver.clone();
    let witness = if let Some(axum::Extension(source)) = role_source {
        let original = claim.clone();
        let target = receiver.clone();
        Some(
            with_store_value(state.clone(), move |s| {
                source.take(s, &original_command, &original, &target)
            })
            .await?,
        )
    } else {
        None
    };
    let (verified, selected) = tokio::task::spawn_blocking(move || {
        let _gate = gate;
        let selected = if matches!(
            role,
            lab_core::olmo::Role::Inspector | lab_core::olmo::Role::Parent
        ) {
            Some(ProbeSelection::installed(&observer)?)
        } else {
            None
        };
        let checked = snapshot.verify()?;
        let verified = match witness {
            Some(w) => checked.qualify_replacement_role_start(&verifier, w)?,
            None => checked.qualify_operational_start(&verifier, observer.config_sha256())?,
        };
        Ok::<_, LabError>((verified, selected))
    })
    .await
    .map_err(|_| LabError::Storage("OLMo current-access verification unavailable".into()))??;
    Ok(with_store_value(state, move |s| {
        let Some(selected) = selected else {
            use lab_store::sandbox::olmo_numerical::NumericalStart;
            return match s.consume_olmo_numerical_start(verified, &claim, &receiver)? {
                NumericalStart::Retained(r) => Ok(retained(r)),
                NumericalStart::Fresh { receipt, permit } => {
                    let journal = permit.send(s, &receiver)?;
                    Ok(Json(json!({"receipt":receipt,"new_exchange":journal})))
                }
            };
        };
        let outcome = s.consume_olmo_probe_start(verified, &claim, &selected)?;
        match outcome {
            ProbeStart::Retained(receipt) => Ok(retained(receipt)),
            ProbeStart::Fresh { receipt, permit } => {
                let journal = permit.send(s, &receiver)?;
                Ok(Json(json!({"receipt":receipt,"new_exchange":journal})))
            }
        }
    })
    .await?)
}

#[cfg(target_os = "linux")]
async fn readback(
    State(state): State<AppState>,
    axum::Extension(receiver): axum::Extension<
        std::sync::Arc<lab_store::sandbox::native_socket::OlmoProbeSocket>,
    >,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Query {
        attempt_id: String,
    }
    let q: Query = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.read_olmo_probe_terminal(&q.attempt_id, &receiver)
        })
        .await?,
    ))
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedAttempt {
    attempt_id: String,
}
#[cfg(target_os = "linux")]
async fn stdin_challenge(
    State(state): State<AppState>,
    axum::Extension(receiver): axum::Extension<
        std::sync::Arc<lab_store::sandbox::native_socket::OlmoProbeSocket>,
    >,
    axum::Extension(broker): axum::Extension<Broker>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    role_owner(&state, &headers)?;
    let q: OwnedAttempt = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.prepare_replacement_olmo_stdin_challenge(&q.attempt_id, &receiver, &broker)
        })
        .await?,
    ))
}
#[cfg(target_os = "linux")]
async fn observe_task(
    State(state): State<AppState>,
    axum::Extension(receiver): axum::Extension<
        std::sync::Arc<lab_store::sandbox::native_socket::OlmoProbeSocket>,
    >,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    let q: OwnedAttempt = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.observe_olmo_numerical_task(&q.attempt_id, &receiver)
        })
        .await?,
    ))
}
#[cfg(target_os = "linux")]
async fn deliver_stdin(
    State(state): State<AppState>,
    axum::Extension(receiver): axum::Extension<
        std::sync::Arc<lab_store::sandbox::native_socket::OlmoProbeSocket>,
    >,
    broker: Option<axum::Extension<Broker>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if broker.is_some() {
        role_owner(&state, &headers)?
    }
    let q: OwnedAttempt = science::parse(&headers, body)?;
    let verifier = state
        .activation
        .clone()
        .ok_or_else(|| lab_core::LabError::Invalid("Numerical verifier unavailable".into()))?;
    let (receipt, journal) = with_store_value(state, move |s| match broker {
        Some(axum::Extension(broker)) => {
            s.deliver_replacement_olmo_stdin(&q.attempt_id, &receiver, &verifier, &broker)
        }
        None => s.deliver_olmo_numerical_stdin(&q.attempt_id, &receiver, &verifier),
    })
    .await?;
    Ok(Json(
        serde_json::json!({"receipt":receipt,"new_exchange":journal}),
    ))
}

#[cfg(target_os = "linux")]
async fn issue_scope(
    State(state): State<AppState>,
    axum::Extension(receiver): axum::Extension<
        std::sync::Arc<lab_store::sandbox::native_socket::OlmoProbeSocket>,
    >,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    let q: OwnedAttempt = science::parse(&headers, body)?;
    Ok(Json(
        with_store_value(state, move |s| {
            s.issue_olmo_scope(&q.attempt_id, receiver.role())
        })
        .await?,
    ))
}
