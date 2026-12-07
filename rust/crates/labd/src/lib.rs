//! Authenticated development service with explicit numerical/provider adapters.
//! Billing reconciliation has no transport capability; deployment and live-route
//! qualification remain separate from configuring this service.
mod artifact_bytes;
pub mod admin_registry_owner;
pub mod admin_registry_startup;
pub mod archive_maintenance;
mod billing_authority;
mod context_authority;
mod evaluation_authority;
mod execution_authority;
mod existing_host_policy;
mod existing_host_inspection;
mod experiments;
mod exposure_authority;
pub mod handoff_adapter;
mod handoff_authority;
mod host_inspection;
mod investigator_authority;
mod investigator_tools;
mod local_tiny;
mod olmo_probe;
pub mod olmo_setup;
mod olmo_publication;
pub mod olmo_campaign_startup;
pub mod post_campaign_episode;
pub mod calibration_episode;
#[cfg(any(target_os = "linux", test))]
mod olmo_campaign_owner;
#[cfg(feature="olmo-probe-rehearsal")]
pub mod generated_olmo_report_process;
pub mod tiny_adjudication;
mod staged_host;
mod model_authority;
pub mod provider_adapter;
pub mod provider_workspace;
pub mod provisioning_adapter;
pub mod provisioning_owner;
mod provider_execution;
mod records;
pub mod remote_worker;
pub mod sandbox_install;
pub mod sandbox_owner;
pub mod systemd_sandbox_startup;
mod science;
mod scientific_authority;
pub mod tiny_adapter;
pub mod catechism_learn;
pub mod catechism_order_start;
mod fixed_tiny_host;
pub mod worker_tls;
pub mod paused_clone;
pub mod olmo_cpu_clone;
#[cfg(target_os="linux")]
pub(crate) mod olmo_path_api;
pub mod olmo_gpu_activation_clone;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE},
        HeaderMap, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use lab_core::{Envelope, LabError};
use lab_store::Store;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;

/// Separate administrative surface; never merges a normal owner/worker router.
pub fn administrative_registry_router(store: Store, token: String) -> Result<Router, LabError> {
    admin_registry_owner::router(store, token)
}

fn valid_private_service_token(token: &str) -> bool {
    (32..=4096).contains(&token.len()) && token.bytes().all(|b| (33..=126).contains(&b))
}

fn owner_bearer_authorized(headers: &HeaderMap, token: &[u8]) -> bool {
    headers.get(AUTHORIZATION).and_then(|header| header.to_str().ok())
        .and_then(|header| header.strip_prefix("Bearer "))
        .is_some_and(|value| bool::from(token.ct_eq(value.as_bytes())))
}

#[derive(Clone)]
struct AppState {
    store: Arc<Mutex<Store>>,
    token: Arc<Vec<u8>>,
    science_slots: Arc<tokio::sync::Semaphore>,
    tiny: Option<Arc<tiny_adapter::TinyAdapter>>,
    provider: Option<Arc<provider_adapter::ProviderAdapter>>,
    handoff: Option<Arc<handoff_adapter::HandoffAdapter>>,
    activation: Option<Arc<lab_store::activation::FixedOperationalVerifier>>,
    existing_host_inspector: Option<Arc<lab_store::existing_host::ExistingHostStorageInspectorV3>>,
    exposure: Option<Arc<lab_store::exposure::FixedExposureVerifier>>,
    remote_worker: Arc<remote_worker::RemoteWorkerIngress>,
}

pub fn router(store: Store, token: String) -> Result<Router, LabError> {
    router_with_tiny(store, token, None)
}

pub fn router_with_tiny(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
) -> Result<Router, LabError> {
    router_with_adapters(store, token, tiny, None)
}

pub fn router_with_adapters(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
) -> Result<Router, LabError> {
    router_with_all_adapters(store, token, tiny, provider, None)
}

pub fn router_with_all_adapters(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
) -> Result<Router, LabError> {
    router_with_operational_adapter(store, token, tiny, provider, handoff, None)
}

pub fn router_with_operational_adapter(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
) -> Result<Router, LabError> {
    router_with_exposure_adapter(store, token, tiny, provider, handoff, activation, None)
}

pub fn router_with_exposure_adapter(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
) -> Result<Router, LabError> {
    router_with_remote_worker_adapter(
        store,
        token,
        tiny,
        provider,
        handoff,
        activation,
        exposure,
        remote_worker::RemoteWorkerIngress::unavailable(),
    )
}

/// Explicit programmatic adapter composition. The remote ingress defaults to
/// unavailable; no request JSON or owner bearer can qualify its channel.
pub fn router_with_remote_worker_adapter(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
    remote_worker: remote_worker::RemoteWorkerIngress,
) -> Result<Router, LabError> {
    let pair = router_pair_with_remote_worker_adapter(
        store,
        token,
        tiny,
        provider,
        handoff,
        activation,
        exposure,
        remote_worker,
    )?;
    Ok(pair.owner.merge(pair.worker.0))
}

/// One Store/AppState, two closed listener surfaces. Only worker routes can be
/// passed to the public TLS server; the owner Router stays on private loopback.
pub struct ServiceRouters {
    pub owner: Router,
    pub worker: worker_tls::WorkerOnlyRouter,
}
impl ServiceRouters {
    /// Preserve the prior combined loopback-only development surface when no
    /// activated public TLS listener is installed. Never pass it to worker TLS.
    pub fn into_private_router(self) -> Router {
        if self.worker.1.is_some(){self.owner}else{self.owner.merge(self.worker.0)}
    }
}

/// Router preparation failed before Store entered shared application state.
/// The same owned Store remains available for closed private failure retention.
/// No reopen, Arc extraction, mutation callback or private state Debug exists.
pub struct RouterBuildFailure {
    store: Store,
    error: LabError,
}
impl RouterBuildFailure {
    pub fn into_parts(self) -> (Store, LabError) {
        (self.store, self.error)
    }
}
impl std::fmt::Display for RouterBuildFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("service router preparation refused")
    }
}
impl std::fmt::Debug for RouterBuildFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterBuildFailure").finish_non_exhaustive()
    }
}
impl std::error::Error for RouterBuildFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
pub fn router_pair_with_remote_worker_adapter(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
    remote_worker: remote_worker::RemoteWorkerIngress,
) -> Result<ServiceRouters, LabError> {
    build_service_routers(
        store,
        token,
        tiny,
        provider,
        handoff,
        activation,
        exposure,
        remote_worker,
        false,
    )
}

/// Enable the private owner driver from the exact TLS-qualified worker verifier.
/// This shares its existing Arc runtime; independent driver/worker selections
/// and request-supplied transport authorities are not accepted.
pub fn router_pair_with_sandbox_owner_adapter(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
    remote_worker: remote_worker::RemoteWorkerIngress,
) -> Result<ServiceRouters, LabError> {
    build_service_routers(
        store,
        token,
        tiny,
        provider,
        handoff,
        activation,
        exposure,
        remote_worker,
        true,
    )
}

/// Preserving startup variant. Only token/owner-driver preparation can fail,
/// and those checks finish before Store moves into its sole shared AppState.
pub fn router_pair_with_sandbox_owner_adapter_preserving_store(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
    remote_worker: remote_worker::RemoteWorkerIngress,
) -> Result<ServiceRouters, RouterBuildFailure> {
    build_service_routers_preserving_store(
        store, token, tiny, provider, handoff, activation, exposure, remote_worker, true, None, None,
    )
}

/// Explicit provisioning-only owner composition. Existing worker/profile
/// builders retain their behavior; source/policy acquisition precedes this API.
pub fn router_pair_with_provisioning_owner_adapter_preserving_store(
    store:Store,token:String,tiny:Option<tiny_adapter::TinyAdapter>,provider:Option<provider_adapter::ProviderAdapter>,
    handoff:Option<handoff_adapter::HandoffAdapter>,activation:Option<lab_store::activation::FixedOperationalVerifier>,
    exposure:Option<lab_store::exposure::FixedExposureVerifier>,remote_worker:remote_worker::RemoteWorkerIngress,
    driver:std::sync::Arc<provisioning_owner::ProvisioningOwnerDriver>,
)->Result<ServiceRouters,RouterBuildFailure>{
    build_service_routers_preserving_store(store,token,tiny,provider,handoff,activation,exposure,remote_worker,false,Some(driver),None)
}

/// Ordinary owner service with an explicitly installed, read-only resource
/// inspector. Inspection adds no operational proof; supplied adapters retain
/// their independent qualification requirements.
pub fn router_pair_with_existing_host_inspector(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
    remote_worker: remote_worker::RemoteWorkerIngress,
    inspector: Arc<lab_store::existing_host::ExistingHostStorageInspectorV3>,
) -> Result<ServiceRouters, LabError> {
    build_service_routers_preserving_store(
        store, token, tiny, provider, handoff, activation, exposure, remote_worker,
        false, None, Some(inspector),
    ).map_err(|failure| failure.into_parts().1)
}

fn build_service_routers(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
    remote_worker: remote_worker::RemoteWorkerIngress,
    enable_sandbox_owner: bool,
) -> Result<ServiceRouters, LabError> {
    build_service_routers_preserving_store(
        store, token, tiny, provider, handoff, activation, exposure, remote_worker,
        enable_sandbox_owner, None, None,
    )
    .map_err(|failure| failure.into_parts().1)
}

fn build_service_routers_preserving_store(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
    remote_worker: remote_worker::RemoteWorkerIngress,
    enable_sandbox_owner: bool,
    provisioning:Option<Arc<provisioning_owner::ProvisioningOwnerDriver>>,
    existing_host_inspector: Option<Arc<lab_store::existing_host::ExistingHostStorageInspectorV3>>,
) -> Result<ServiceRouters, RouterBuildFailure> {
    build_service_routers_with_owner_routes(store,token,tiny,provider,handoff,activation,exposure,
        remote_worker,enable_sandbox_owner,provisioning,existing_host_inspector,None)
}

/// Install the supervised OLMo inspection route only on the private owner listener.
/// The selector and current-access verifier come from the embedding service.
#[cfg(target_os="linux")]
pub fn router_pair_with_olmo_probe(
    store: Store, token: String, verifier: lab_store::activation::FixedOperationalVerifier,
    receiver: lab_store::sandbox::native_socket::OlmoProbeSocket,
) -> Result<ServiceRouters,RouterBuildFailure> {
    if receiver.role()!=lab_core::olmo::Role::Inspector {return Err(RouterBuildFailure{store,error:LabError::Invalid("Inspector receiver required".into())});}
    build_service_routers_with_owner_routes(store,token,None,None,None,Some(verifier),None,
        remote_worker::RemoteWorkerIngress::unavailable(),false,None,None,
        Some(olmo_probe::hosted_routes(receiver)))
}

/// Fixed manager-owned receivers for two independently consumed GPU effects.
#[cfg(target_os="linux")]
pub fn router_pair_with_olmo_inspection_and_parent(
    store:Store, token:String, verifier:lab_store::activation::FixedOperationalVerifier,
    inspector:lab_store::sandbox::native_socket::OlmoProbeSocket,parent:lab_store::sandbox::native_socket::OlmoProbeSocket,
)->Result<ServiceRouters,RouterBuildFailure>{
    if inspector.request_sha256()!=lab_core::olmo::PROBE || parent.request_sha256()!=lab_core::olmo::PARENT {
        return Err(RouterBuildFailure{error:lab_core::LabError::Invalid("Separate OLMo inspector and parent receivers required".into()),store});
    }
    let routes=olmo_probe::hosted_routes(inspector).merge(olmo_probe::hosted_routes(parent));
    build_service_routers_with_owner_routes(store,token,None,None,None,Some(verifier),None,
        remote_worker::RemoteWorkerIngress::unavailable(),false,None,None,Some(routes))
}
/// Embed the five distinctly enrolled receivers. Numerical starts additionally
/// require an independently qualified report listener and its exact active scope.
#[cfg(target_os="linux")]
pub fn router_pair_with_olmo_campaign(store:Store,token:String,verifier:lab_store::activation::FixedOperationalVerifier,
        receivers:Vec<lab_store::sandbox::native_socket::OlmoProbeSocket>)->Result<ServiceRouters,RouterBuildFailure>{
    olmo_campaign_pair(store,token,verifier,receivers,None)
}
#[cfg(target_os="linux")]
fn olmo_campaign_pair(store: Store, token: String, verifier: lab_store::activation::FixedOperationalVerifier,
    receivers: Vec<lab_store::sandbox::native_socket::OlmoProbeSocket>,
    fence: Option<Arc<lab_store::replacement_storage::cloud_fence::RoleFenceBroker>>,
) -> Result<ServiceRouters, RouterBuildFailure> {
    if store.post_campaign_episode().is_some() || store.calibration_scope().is_some() {
        return Err(post_campaign_episode::wrong_router(store));
    }
    let roles:std::collections::BTreeSet<_>=receivers.iter().map(|s|s.role()).collect();
    if receivers.len()!=5 || roles!=lab_core::olmo::ROLES.into_iter().collect() {
        return Err(RouterBuildFailure{store,error:LabError::Invalid("Five distinct supervised OLMo receivers required".into())});
    }
    let mut routes=Router::new().route("/v2/olmo/report-ingress/confirm",post(olmo_publication::confirm_route));
    if store.is_olmo_campaign_disk_clone() != fence.is_some() {
        return Err(RouterBuildFailure { store, error: LabError::Invalid("Replacement campaign requires its role-start observer".into()) });
    }
    for receiver in receivers {
        routes = routes.merge(match &fence {
            Some(broker) => olmo_probe::hosted_routes_with_role_fence(receiver, broker.clone()),
            None => olmo_probe::hosted_routes(receiver),
        });
    }
    if store.is_olmo_campaign_disk_clone() {
        return olmo_campaign_owner::pair(store, token, verifier, routes);
    }
    if matches!(verifier.profile(), lab_store::activation::REPLACEMENT_OLMO | lab_store::activation::REPLACEMENT_ROLE) {
        return Err(RouterBuildFailure { store, error: LabError::Invalid("Replacement verifier requires its enrolled campaign store".into()) });
    }
    build_service_routers_with_owner_routes(store,token,None,None,None,Some(verifier),None,
        remote_worker::RemoteWorkerIngress::olmo_reports(),false,None,None,Some(routes))
}
fn build_service_routers_with_owner_routes(
    store: Store,
    token: String,
    tiny: Option<tiny_adapter::TinyAdapter>,
    provider: Option<provider_adapter::ProviderAdapter>,
    handoff: Option<handoff_adapter::HandoffAdapter>,
    activation: Option<lab_store::activation::FixedOperationalVerifier>,
    exposure: Option<lab_store::exposure::FixedExposureVerifier>,
    remote_worker: remote_worker::RemoteWorkerIngress,
    enable_sandbox_owner: bool,
    provisioning:Option<Arc<provisioning_owner::ProvisioningOwnerDriver>>,
    existing_host_inspector: Option<Arc<lab_store::existing_host::ExistingHostStorageInspectorV3>>,
    installed_owner_routes: Option<Router<AppState>>,
) -> Result<ServiceRouters, RouterBuildFailure> {
    if store.post_campaign_episode().is_some() || store.calibration_scope().is_some() {
        return Err(post_campaign_episode::wrong_router(store));
    }
    if !valid_private_service_token(&token) {
        return Err(RouterBuildFailure {
            store,
            error: LabError::Invalid("invalid private service token".into()),
        });
    }
    let sandbox_owner = if enable_sandbox_owner {
        match remote_worker.sandbox_owner_driver() {
            Ok(driver) => Some(driver),
            Err(error) => return Err(RouterBuildFailure { store, error }),
        }
    } else {
        None
    };
    #[cfg(target_os="linux")]
    let report_route=if remote_worker.olmo_reports {
        let Some(marker)=store.olmo_publication_route_marker() else {return Err(RouterBuildFailure{store,error:LabError::Invalid("OLMo worker routing requires its qualified physical report listener".into())});};
        Some(marker)
    }else{None};
    #[cfg(not(target_os="linux"))]
    let report_route=None;
    let state = AppState {
        store: Arc::new(Mutex::new(store)),
        token: Arc::new(token.into_bytes()),
        science_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        tiny: tiny.map(Arc::new),
        provider: provider.map(Arc::new),
        handoff: handoff.map(Arc::new),
        activation: activation.map(Arc::new),
        existing_host_inspector,
        exposure: exposure.map(Arc::new),
        remote_worker: Arc::new(remote_worker),
    };
    let artifacts = Router::new()
        .route("/v2/artifacts/bytes", post(artifact_bytes::retain))
        .route("/v2/artifacts/{sha256}", get(artifact_bytes::read))
        .route("/v2/sessions/{id}/investigations/{investigation}/evidence/{grant}/{version}", get(artifact_bytes::episode_evidence))
        .layer(DefaultBodyLimit::max(artifact_bytes::MAX_ARTIFACT_BYTES));
    let worker_routes=if state.remote_worker.olmo_reports {olmo_publication::routes()}else{remote_worker::routes(state.clone())};
    let worker = worker_tls::WorkerOnlyRouter(
        worker_routes
            .fallback(|| async { StatusCode::NOT_FOUND })
            .with_state(state.clone()),
        report_route,
    );
    let owner = Router::new()
        .route("/v2/info", get(info))
        .route("/v2/provisioning/olmo/setup-progress", get(olmo_setup::progress))
        .route("/v2/operating-policy", get(operating_policy))
        .route("/v2/commands", post(execute))
        .route("/v2/entities/{key}", get(entity))
        .route("/v2/receipts/{id}", get(receipt))
        .route("/v2/billing/commands", post(billing_authority::execute))
        .route("/v2/handoff/commands", post(handoff_authority::execute))
        .route("/v2/handoff/activation-inspect", post(host_inspection::inspect))
        .route("/v2/existing-host/inspect", post(existing_host_inspection::inspect))
        .route("/v2/exposure/commands", post(exposure_authority::execute))
        .route("/v2/ready", get(ready))
        .route("/v2/sessions/{id}/messages", get(messages))
        .route("/v2/sessions/{id}/investigations", get(session_investigations))
        .route("/v2/sessions/{id}/investigations/{investigation}/return", get(episode_return))
        .route("/v2/sessions/{id}/investigations/{investigation}/commands/{command_id}", get(episode_command))
        .route("/v2/sessions/{id}/investigations/{investigation}/progress", get(episode_progress))
        .route("/v2/sessions/{id}/investigations/{investigation}/progress/executions/{execution}", get(episode_execution_progress))
        .route("/v2/sessions/{id}/investigations/{investigation}/queue/{item}/order-consumption", get(order_consumption))
        .route("/v2/sessions/{id}/investigations/{investigation}/followups/{followup}", get(episode_followup))
        .route("/v2/science/prepare", post(science::prepare))
        .route("/v2/science/verify", post(science::verify))
        .route("/v2/science/provenance", post(science::provenance))
        .route("/v2/science/reassess", post(science::reassess))
        .route("/v2/science/artifacts", post(scientific_authority::retain))
        .route("/v2/science/commands", post(scientific_authority::execute))
        .route("/v2/science/view", post(scientific_authority::view))
        .route("/v2/context/commands", post(context_authority::execute))
        .route("/v2/context/{id}", get(context_authority::view))
        .route("/v2/execution/commands", post(execution_authority::execute))
        .route("/v2/local-tiny/run", post(local_tiny::execute))
        .route("/v2/olmo/gpu-probe/prepare", post(olmo_probe::prepare))
        .route("/v2/olmo/parent/prepare", post(olmo_probe::prepare_parent))
        .route("/v2/olmo/numerical/prepare",post(olmo_probe::prepare_numerical))
        .route("/v2/local-tiny/reconcile", post(local_tiny::reconcile))
        .route("/v2/provider/commands", post(provider_execution::commands))
        .route("/v2/provider/storage", post(provider_execution::storage))
        .route("/v2/provider/run", post(provider_execution::execute))
        .route(
            "/v2/provider/reconcile",
            post(provider_execution::reconcile),
        )
        .route("/v2/records/commands", post(records::execute))
        .route("/v2/records/view", post(records::view))
        .route("/v2/models/commands", post(model_authority::execute))
        .route(
            "/v2/evaluations/commands",
            post(evaluation_authority::execute),
        )
        .route(
            "/v2/investigator/commands",
            post(investigator_authority::execute),
        )
        .route("/v2/investigator/tools", post(investigator_tools::execute))
        .route("/v2/experiments/commands", post(experiments::execute))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .merge(artifacts);
    let owner = if let Some(routes) = installed_owner_routes {owner.merge(routes)} else {owner};
    #[cfg(feature = "olmo-probe-rehearsal")]
    let owner = owner.route("/v2/olmo/gpu-probe/capture-fixture", post(olmo_probe::capture));
    let owner = if let Some(driver) = sandbox_owner {
        owner.merge(sandbox_owner::routes(driver).layer(DefaultBodyLimit::max(256 * 1024)))
    } else {
        owner
    };
    let owner=if let Some(driver)=provisioning{owner.merge(provisioning_owner::routes(driver).layer(DefaultBodyLimit::max(256*1024)))}else{owner};
    let owner_auth = middleware::from_fn_with_state(state.clone(), authorize);
    let record_reads = Router::new()
        .route("/v2/sessions/{id}/investigations/{investigation}/records", get(records::episode_list))
        .route("/v2/sessions/{id}/investigations/{investigation}/records/{record_id}", get(records::episode_view))
        .route("/v2/sessions/{id}/investigations/{investigation}/records/{record_id}/reviews/{review_id}", get(records::episode_review))
        .layer(owner_auth.clone())
        .layer(middleware::map_response(records::no_store));
    let owner = owner.layer(owner_auth).merge(record_reads).with_state(state);
    Ok(ServiceRouters { owner, worker })
}

#[cfg(test)]
#[path = "router_build_tests.rs"]
mod router_build_tests;

async fn authorize(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if !owner_bearer_authorized(request.headers(), state.token.as_slice()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"unauthorized"})),
        )
            .into_response();
    }
    next.run(request).await
}

#[derive(Debug)]
struct ApiError(LabError);
impl From<LabError> for ApiError {
    fn from(error: LabError) -> Self {
        Self(error)
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, category, message) = match self.0 {
            LabError::Invalid(message) => (StatusCode::BAD_REQUEST, "invalid", message),
            LabError::Conflict(message) => (StatusCode::CONFLICT, "conflict", message),
            LabError::NotFound(message) => (StatusCode::NOT_FOUND, "not_found", message),
            LabError::Storage(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage",
                "storage operation unavailable".into(),
            ),
        };
        (
            status,
            Json(serde_json::json!({"error":category,"message":message})),
        )
            .into_response()
    }
}

async fn with_store<T, F>(state: AppState, operation: F) -> Result<Json<T>, ApiError>
where
    T: Serialize + Send + 'static,
    F: FnOnce(&mut Store) -> Result<T, LabError> + Send + 'static,
{
    Ok(Json(with_store_value(state, operation).await?))
}

async fn with_store_value<T, F>(state: AppState, operation: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&mut Store) -> Result<T, LabError> + Send + 'static,
{
    let result = tokio::task::spawn_blocking(move || {
        let mut store = state
            .store
            .lock()
            .map_err(|_| LabError::Storage("store lock poisoned".into()))?;
        operation(&mut store)
    })
    .await
    .map_err(|_| ApiError(LabError::Storage("store task unavailable".into())))?;
    Ok(result?)
}

async fn operating_policy(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    with_store(state, |store| store.operating_policy_inspection()).await
}

async fn info(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    with_store(state, |store| store.info()).await
}

async fn execute(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let mut content_types = headers.get_all(CONTENT_TYPE).iter();
    let is_json = content_types
        .next()
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        });
    if !is_json || content_types.next().is_some() {
        return Err(ApiError(LabError::Invalid(
            "one application/json content type required".into(),
        )));
    }
    let body = body.map_err(|_| {
        ApiError(LabError::Invalid(
            "command body unavailable or too large".into(),
        ))
    })?;
    let command: Envelope = lab_core::decode_envelope(&body)?;
    with_store(state, move |store| store.execute(&command)).await
}

async fn entity(
    State(state): State<AppState>,
    Path(key): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| {
        store
            .visible_entity(&key)?
            .ok_or_else(|| LabError::NotFound("entity unavailable".into()))
    })
    .await
}

async fn episode_command(
    State(state): State<AppState>, Path((session, investigation, id)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| store.episode_command(&session, &investigation, &id)).await
}

async fn episode_return(
    State(state): State<AppState>, Path((session, investigation)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| store.episode_return(&session, &investigation)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvestigationListQuery {
    limit: Option<usize>,
    after: Option<String>,
    expected_head: Option<String>,
}

async fn session_investigations(
    State(state): State<AppState>,
    Path(session): Path<String>,
    Query(query): Query<InvestigationListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| {
        store.session_investigations(
            &session, query.limit.unwrap_or(20), query.after.as_deref(), query.expected_head.as_deref(),
        )
    }).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpisodeProgressQuery {
    generation: Option<String>,
    expected_head: Option<String>,
    after_execution_id: Option<String>,
}

async fn episode_progress(
    State(state): State<AppState>, Path((session, investigation)): Path<(String, String)>,
    Query(query): Query<EpisodeProgressQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let cursor = match (query.generation,query.expected_head,query.after_execution_id) {
        (None,None,None) => None,
        (Some(generation),Some(head),Some(after_execution_id)) => Some(lab_store::episode_progress::Cursor {generation,head,after_execution_id}),
        _ => return Err(LabError::Invalid("episode progress pagination requires generation, expected_head and after_execution_id together".into()).into()),
    };
    with_store(state, move |store| store.episode_progress(&session, &investigation, cursor.as_ref())).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExactExecutionQuery {}

async fn episode_execution_progress(
    State(state): State<AppState>, Path((session, investigation, execution)): Path<(String, String, String)>,
    Query(_): Query<ExactExecutionQuery>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| store.episode_execution_progress(&session, &investigation, &execution)).await
}

async fn order_consumption(
    State(state): State<AppState>, Path((session, investigation, item)): Path<(String, String, String)>,
    Query(_): Query<ExactExecutionQuery>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| store.order_consumption(&session, &investigation, &item)).await
}

async fn episode_followup(
    State(state): State<AppState>, Path((session, investigation, id)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| store.episode_followup(&session, &investigation, &id)).await
}

async fn receipt(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| {
        store
            .receipt(&id)?
            .ok_or_else(|| LabError::NotFound("receipt unavailable".into()))
    })
    .await
}

fn default_limit() -> usize {
    50
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitQuery {
    #[serde(default = "default_limit")]
    limit: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageQuery {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_limit")]
    limit: usize,
}

async fn ready(
    State(state): State<AppState>,
    Query(query): Query<LimitQuery>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| store.next_ready(query.limit)).await
}
async fn messages(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<MessageQuery>,
) -> Result<impl IntoResponse, ApiError> {
    with_store(state, move |store| {
        store.messages_page(&id, query.after, query.limit)
    })
    .await
}

/// Read a private, regular non-symlink credential file. Its content is never logged.
pub fn read_token(path: &std::path::Path) -> Result<String, LabError> {
    use std::io::Read;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| LabError::Invalid("private token file unavailable".into()))?;
    let metadata = file
        .metadata()
        .map_err(|_| LabError::Invalid("private token metadata unavailable".into()))?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 || metadata.len() > 4097 {
        return Err(LabError::Invalid(
            "token file must be a private regular file".into(),
        ));
    }
    // Keep the opened descriptor, rather than reopening after path checks.
    let mut token = String::new();
    file.read_to_string(&mut token)
        .map_err(|_| LabError::Invalid("token file unreadable".into()))?;
    let token = token.trim_end_matches(['\r', '\n']).to_owned();
    if !(32..=4096).contains(&token.len()) || !token.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(LabError::Invalid("invalid private service token".into()));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    const TOKEN: &str = "development-only-test-token-0000000000000000";

    fn app() -> (tempfile::TempDir, Router) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(&dir.path().join("lab.db"), "test-generation").unwrap();
        (dir, router(store, TOKEN.into()).unwrap())
    }
    fn request(method: &str, uri: &str, body: String) -> HttpRequest<Body> {
        HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap()
    }
    async fn json_response(response: Response) -> serde_json::Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn olmo_setup_progress_owner_read_has_no_effect_and_no_worker_route() {
        let path = "/v2/provisioning/olmo/setup-progress";
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(&dir.path().join("lab.db"), "read-only-fixture").unwrap();
        let info = store.info().unwrap();
        let routes = olmo_setup::router_pair(store, TOKEN.into()).unwrap();
        let denied = HttpRequest::builder().uri(path).body(Body::empty()).unwrap();
        assert_eq!(routes.owner.clone().oneshot(denied).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(routes.worker.0.oneshot(request("GET", path, String::new())).await.unwrap().status(), StatusCode::NOT_FOUND);
        assert_eq!(routes.owner.clone().oneshot(request("POST", path, String::new())).await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
        let expected = serde_json::json!({"schema":"olmo-setup-progress/1","generation":info.generation,
            "head":info.head,"sequence":info.sequence,"paused":null,"setup":null});
        for _ in 0..2 {
            let response = routes.owner.clone().oneshot(request("GET", path, String::new())).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[axum::http::header::CACHE_CONTROL], "no-store");
            assert_eq!(json_response(response).await, expected);
        }
        let after = json_response(routes.owner.oneshot(request("GET", "/v2/info", String::new())).await.unwrap()).await;
        assert_eq!(after, serde_json::to_value(info).unwrap());
    }

    #[tokio::test]
    async fn episode_command_http_requires_owner_and_returns_exact_commit() {
        let (_dir, app) = app();
        for (id, kind, payload) in [
            ("session", "session.create", serde_json::json!({"session_id":"s"})),
            ("investigation", "investigation.create", serde_json::json!({"session_id":"s","investigation_id":"i","question":"Recovery fixture"})),
        ] {
            let body=serde_json::json!({"schema_version":2,"command_id":id,"type":kind,"payload":payload}).to_string();
            assert_eq!(app.clone().oneshot(request("POST","/v2/commands",body)).await.unwrap().status(),StatusCode::OK);
        }
        let command=serde_json::json!({"schema_version":2,"command_id":"authored","type":"episode.author_next_action",
            "preconditions":{"session:s":1,"investigation:i":1,"episode_action:i":0},
            "payload":{"session_id":"s","investigation_id":"i","kind":"record_followup_question","instruction":"Ask again"}});
        assert_eq!(app.clone().oneshot(request("POST","/v2/commands",command.to_string())).await.unwrap().status(),StatusCode::OK);
        let before=json_response(app.clone().oneshot(request("GET","/v2/info",String::new())).await.unwrap()).await;
        let uri="/v2/sessions/s/investigations/i/commands/authored";
        assert_eq!(app.clone().oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap().status(),StatusCode::UNAUTHORIZED);
        let response=app.clone().oneshot(request("GET",uri,String::new())).await.unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        let recovered=json_response(response).await;
        assert_eq!(recovered["schema"],"episode-command/1");
        assert_eq!(recovered["command"]["payload"],command["payload"]);
        assert_eq!(recovered["head"],before["head"]);
        for uri in ["/v2/sessions/other/investigations/i/commands/authored","/v2/sessions/s/investigations/i/commands/missing","/v2/sessions/s/investigations/i/commands/session"] {
            assert_eq!(app.clone().oneshot(request("GET",uri,String::new())).await.unwrap().status(),StatusCode::NOT_FOUND);
        }
        assert_eq!(json_response(app.clone().oneshot(request("GET","/v2/info",String::new())).await.unwrap()).await,before);
    }

    #[tokio::test]
    async fn episode_progress_http_is_scoped_authenticated_and_read_only() {
        let (_dir, app) = app();
        for (id, kind, payload) in [
            ("session", "session.create", serde_json::json!({"session_id":"s"})),
            ("investigation", "investigation.create", serde_json::json!({"session_id":"s","investigation_id":"i","question":"Generated metadata fixture"})),
        ] {
            let body = serde_json::json!({"schema_version":2,"command_id":id,"type":kind,"payload":payload}).to_string();
            let response = app.clone().oneshot(request("POST", "/v2/commands", body)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        let before = json_response(app.clone().oneshot(request("GET", "/v2/info", String::new())).await.unwrap()).await;
        let uri = "/v2/sessions/s/investigations/i/progress";
        let denied = app.clone().oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        let response = app.clone().oneshot(request("GET", uri, String::new())).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let progress = json_response(response).await;
        assert_eq!(progress["schema"], "episode-progress/1");
        assert_eq!(progress["head"], before["head"]);
        assert_eq!(progress["executions"]["coverage"], "complete");
        assert_eq!(progress["limitations"].as_array().unwrap().len(), 5);
        let exact = "/v2/sessions/s/investigations/i/progress/executions/missing";
        let anonymous = HttpRequest::builder().uri(exact).body(Body::empty()).unwrap();
        assert_eq!(app.clone().oneshot(anonymous).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(app.clone().oneshot(request("GET", exact, String::new())).await.unwrap().status(), StatusCode::NOT_FOUND);
        assert_eq!(app.clone().oneshot(request("POST", exact, "{}".into())).await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(app.clone().oneshot(request("GET", &format!("{exact}?after_execution_id=x"), String::new())).await.unwrap().status(), StatusCode::BAD_REQUEST);
        let list = "/v2/sessions/s/investigations";
        let anonymous = HttpRequest::builder().uri(list).body(Body::empty()).unwrap();
        assert_eq!(app.clone().oneshot(anonymous).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(app.clone().oneshot(request("POST", list, "{}".into())).await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
        let page = json_response(app.clone().oneshot(request("GET", list, String::new())).await.unwrap()).await;
        assert_eq!(page["head"], before["head"]);
        assert_eq!(page["session_id"], "s");
        assert_eq!(page["items"], serde_json::json!([{"investigation_id":"i","mode":"exploration","question":"Generated metadata fixture","version":1}]));
        assert!(page["next_cursor"].is_null());
        for bad in ["?limit=21","?after=i","?unknown=yes"] {
            assert_eq!(app.clone().oneshot(request("GET", &format!("{list}{bad}"), String::new())).await.unwrap().status(), StatusCode::BAD_REQUEST);
        }
        let returned = json_response(app.clone().oneshot(request("GET", "/v2/sessions/s/investigations/i/return", String::new())).await.unwrap()).await;
        assert_eq!(returned["progress"], progress);
        for uri in ["/v2/sessions/other/investigations/i/progress", "/v2/sessions/s/investigations/missing/progress"] {
            assert_eq!(app.clone().oneshot(request("GET", uri, String::new())).await.unwrap().status(), StatusCode::NOT_FOUND);
        }
        for query in ["?generation=test-generation", "?unknown=1", "?generation=test-generation&expected_head=bad&after_execution_id=x"] {
            let response = app.clone().oneshot(request("GET", &format!("{uri}{query}"), String::new())).await.unwrap();
            assert!(!response.status().is_success());
        }
        assert_eq!(json_response(app.clone().oneshot(request("GET", "/v2/info", String::new())).await.unwrap()).await, before);
    }

    #[tokio::test]
    async fn staged_enrollment_http_requires_owner_and_refuses_unprepared_state(){
        let (_dir,app)=app();
        let before=json_response(app.clone().oneshot(request("GET","/v2/info",String::new())).await.unwrap()).await;
        let command=serde_json::json!({"schema_version":2,"command_id":"staged-unprepared",
            "expected_head":before["head"],"preconditions":{},"type":lab_core::existing_host::staged::ENROLL_COMMAND,
            "payload":{"policy_sha256":"a".repeat(64)}}).to_string();
        let denied=app.clone().oneshot(HttpRequest::builder().method("POST").uri("/v2/execution/commands")
            .header("Content-Type","application/json").body(Body::from(command.clone())).unwrap()).await.unwrap();
        assert_eq!(denied.status(),StatusCode::UNAUTHORIZED);
        let refused=app.clone().oneshot(request("POST","/v2/execution/commands",command)).await.unwrap();
        assert!(!refused.status().is_success());
        let after=json_response(app.oneshot(request("GET","/v2/info",String::new())).await.unwrap()).await;
        assert_eq!(before,after);
    }

    #[tokio::test]
    async fn storage_inspection_is_owner_post_only_and_refusal_changes_no_state() {
        let (dir, app) = app();
        let before = json_response(app.clone().oneshot(request("GET", "/v2/info", String::new())).await.unwrap()).await;
        let command = serde_json::json!({"schema_version":2,"command_id":"storage-inspect",
            "expected_head":before["head"],"preconditions":{},"type":"authority.existing_host_enroll",
            "payload":{"policy_sha256":"a".repeat(64)}}).to_string();
        let denied = app.clone().oneshot(HttpRequest::builder().method("POST")
            .uri("/v2/existing-host/inspect").header("Content-Type","application/json")
            .body(Body::from(command.clone())).unwrap()).await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        let browsing = app.clone().oneshot(request("GET", "/v2/existing-host/inspect", String::new())).await.unwrap();
        assert_eq!(browsing.status(), StatusCode::METHOD_NOT_ALLOWED);
        let wrong = serde_json::json!({"schema_version":2,"command_id":"storage-other",
            "expected_head":before["head"],"preconditions":{},"type":"session.create",
            "payload":{"session_id":"must-not-exist"}}).to_string();
        let response = app.clone().oneshot(request("POST", "/v2/existing-host/inspect", wrong)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        for _ in 0..2 {
            let response = app.clone().oneshot(request("POST", "/v2/existing-host/inspect", command.clone())).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            assert!(json_response(response).await.to_string().contains("inspection is not configured"));
        }
        let after = json_response(app.oneshot(request("GET", "/v2/info", String::new())).await.unwrap()).await;
        assert_eq!(before, after);
        let reopened = Store::open(&dir.path().join("lab.db"), "test-generation").unwrap();
        assert!(reopened.receipt("storage-inspect").unwrap().is_none());
        assert!(reopened.receipt("storage-other").unwrap().is_none());
        assert!(reopened.entity("human_session:must-not-exist").unwrap().is_none());
        assert!(reopened.entity("authority_handoff:current").unwrap().is_none());
    }

    #[tokio::test]
    async fn explicit_host_inspection_requires_auth_and_never_creates_opening_or_receipt() {
        let (dir, app) = app();
        let before = json_response(app.clone().oneshot(request("GET", "/v2/info", String::new())).await.unwrap()).await;
        let command = serde_json::json!({"schema_version":2,"command_id":"inspect-candidate",
            "expected_head":before["head"],"preconditions":{},"type":"authority.handoff_activate",
            "payload":{"activation_sha256":"a".repeat(64)}}).to_string();
        let denied = app.clone().oneshot(HttpRequest::builder().method("POST")
            .uri("/v2/handoff/activation-inspect").header("Content-Type","application/json")
            .body(Body::from(command.clone())).unwrap()).await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        let wrong = serde_json::json!({"schema_version":2,"command_id":"inspect-other",
            "expected_head":before["head"],"preconditions":{},"type":"session.create",
            "payload":{"session_id":"must-not-exist"}}).to_string();
        let response = app.clone().oneshot(request("POST", "/v2/handoff/activation-inspect", wrong)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        for _ in 0..2 {
            let response = app.clone().oneshot(request("POST", "/v2/handoff/activation-inspect", command.clone())).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let value = json_response(response).await;
            assert!(value.to_string().contains("imported opening missing"));
        }
        let after = json_response(app.oneshot(request("GET", "/v2/info", String::new())).await.unwrap()).await;
        assert_eq!(before, after);
        let reopened = Store::open(&dir.path().join("lab.db"), "test-generation").unwrap();
        assert!(reopened.receipt("inspect-candidate").unwrap().is_none());
        assert!(reopened.receipt("inspect-other").unwrap().is_none());
        assert!(reopened.entity("human_session:must-not-exist").unwrap().is_none());
    }

    #[tokio::test]
    async fn operating_policy_read_requires_owner_and_leaves_state_unchanged() {
        let (_dir, app) = app();
        let uri = "/v2/operating-policy";
        let rejected = app.clone().oneshot(
            HttpRequest::builder().uri(uri).body(Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
        let before = json_response(app.clone().oneshot(
            request("GET", "/v2/info", String::new())
        ).await.unwrap()).await;
        let response = app.clone().oneshot(request("GET", uri, String::new())).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_response(response).await;
        assert!(body["policy"].is_null());
        assert_eq!(body["dispatch_authorized"], false);
        assert!(body["admission_checks_required"].as_array().unwrap().contains(
            &serde_json::json!("worker_or_provider_readiness")));
        let after = json_response(app.oneshot(
            request("GET", "/v2/info", String::new())
        ).await.unwrap()).await;
        assert_eq!(before, after);
    }

    #[tokio::test]
    async fn auth_read_purity_and_exact_replay() {
        let (_dir, app) = app();
        let rejected = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/v2/info")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
        let before = json_response(
            app.clone()
                .oneshot(request("GET", "/v2/info", String::new()))
                .await
                .unwrap(),
        )
        .await;
        let second = json_response(
            app.clone()
                .oneshot(request("GET", "/v2/info", String::new()))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(before, second);
        let command = serde_json::json!({"schema_version":2,"command_id":"create-session","expected_head":before["head"],
            "preconditions":{},"type":"session.create","payload":{"session_id":"human"}}).to_string();
        let response = app
            .clone()
            .oneshot(request("POST", "/v2/commands", command.clone()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let original = json_response(response).await;
        let replay = json_response(
            app.clone()
                .oneshot(request("POST", "/v2/commands", command))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(original, replay);
        let retained = json_response(
            app.clone()
                .oneshot(request("GET", "/v2/receipts/create-session", String::new()))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(retained, original);
        assert_eq!(original["sequence"], 1);
    }

    #[tokio::test]
    async fn rejected_requests_leave_head_unchanged() {
        let (_dir, app) = app();
        let before = json_response(
            app.clone()
                .oneshot(request("GET", "/v2/info", String::new()))
                .await
                .unwrap(),
        )
        .await;
        let response = app
            .clone()
            .oneshot(request("POST", "/v2/commands", "{broken".into()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let response = app.clone().oneshot(request("POST","/v2/commands",
            serde_json::json!({"schema_version":2,"command_id":"bad","type":"unknown","payload":{},"preconditions":{}}).to_string())).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let after = json_response(
            app.clone()
                .oneshot(request("GET", "/v2/info", String::new()))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(before, after);
    }

    #[tokio::test]
    async fn wire_ambiguity_and_non_json_are_rejected_before_commit() {
        let (_dir, app) = app();
        let before = json_response(
            app.clone()
                .oneshot(request("GET", "/v2/info", String::new()))
                .await
                .unwrap(),
        )
        .await;
        let duplicate = r#"{"schema_version":2,"command_id":"duplicate","type":"session.create","payload":{"session_id":"one","session_id":"two"}}"#;
        let response = app
            .clone()
            .oneshot(request("POST", "/v2/commands", duplicate.into()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let mut wrong_type = request("POST", "/v2/commands", "{}".into());
        wrong_type
            .headers_mut()
            .insert(CONTENT_TYPE, "text/plain".parse().unwrap());
        let response = app.clone().oneshot(wrong_type).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let response = app
            .clone()
            .oneshot(request("POST", "/v2/commands", " ".repeat(256 * 1024 + 1)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let after = json_response(
            app.clone()
                .oneshot(request("GET", "/v2/info", String::new()))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(before, after);
    }

    #[test]
    fn token_file_permissions_and_symlinks_are_checked() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, TOKEN).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token(&path).unwrap(), TOKEN);
        let alias = dir.path().join("alias");
        symlink(&path, &alias).unwrap();
        assert!(read_token(&alias).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token(&path).is_err());
    }
}

pub mod mixed_source_import;

pub mod storage_maintenance;

pub mod resource_planning;
