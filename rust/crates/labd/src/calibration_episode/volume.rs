//! Existing private owner authentication. No SDK or provider credentials here.
use super::*;
use lab_core::qwen_volume::{self as core, Operation};
use std::path::PathBuf;

#[derive(Clone)]
pub struct Selected {
    pub scope: core::Scope,
    pub manager_directory: PathBuf,
    pub mounted_scope:Option<lab_core::qwen_mounted_cpu::channel::Scope>,
}
impl Selected {
    fn original(
        &self,
        store: &Store,
        op: Option<Operation>,
        verb: &str,
    ) -> Result<Option<Vec<u8>>, LabError> {
        let Some(op) = op else { return Ok(None) };
        if store.receipt(&op.id(verb))?.is_some() {
            return Ok(None);
        }
        let name = match (op, verb) {
            (_, "observe") => format!("volume.{}.original.json", op.name()),
            (Operation::Retire, "consume") => "retirement-copy.json".into(),
            _ => return Ok(None),
        };
        crate::worker_tls::manager_read(&self.manager_directory.join(name), 1024 * 1024).map(Some)
    }
}
fn action(name: &str, verb: &str) -> Result<Option<Operation>, LabError> {
    if name == "funds" && verb == "release" {
        return Ok(None);
    }
    selected(matches!(verb, "intent" | "consume" | "observe"))?;
    Operation::from_path(name).map(Some)
}
fn clock() -> Result<u64, LabError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| LabError::Storage("clock unavailable".into()))
}
async fn status(
    State(state): State<AppState>,
    Extension(v): Extension<Arc<Selected>>,
) -> Result<Json<Value>, ApiError> {
    with_store(state, move |s| s.qwen_volume_status(&v.scope)).await
}
async fn command(
    State(state): State<AppState>,
    Extension(v): Extension<Arc<Selected>>,
    Path((op, verb)): Path<(String, String)>,
) -> Result<Json<Envelope>, ApiError> {
    let op = action(&op, &verb)?;
    with_store(state, move |s| {
        let original = v.original(s, op, &verb)?;
        s.qwen_volume_command(&v.scope, op, &verb, original.as_deref(), clock()?)
    })
    .await
}
async fn apply(
    State(state): State<AppState>,
    Extension(v): Extension<Arc<Selected>>,
    Path((op, verb)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, ApiError> {
    let op = action(&op, &verb)?;
    let c = crate::science::parse(&headers, body)?;
    with_store(state, move |s| {
        let original = v.original(s, op, &verb)?;
        s.qwen_volume_apply(&v.scope, op, &verb, &c, original.as_deref())
    })
    .await
}
async fn selection(Path(op): Path<String>) -> Result<Json<Value>, ApiError> {
    Ok(Json(Operation::from_path(&op)?.selection()?))
}
pub fn router(store: Store, token: String, v: Selected) -> Result<Router, RouterBuildFailure> {
    let Some(scope) = store.calibration_scope().cloned() else {
        return Err(post_campaign_episode::wrong_router(store));
    };
    if scope.selected_volume() != Some(&v.scope)
        || !v.manager_directory.is_absolute()
        || store.check_qwen_volume_scope(&v.scope).is_err()
    {
        return Err(post_campaign_episode::wrong_router(store));
    }
    let mut cpu=Router::new();
    if let Some(s)=&v.mounted_scope {
        if store.check_qwen_cpu_scope(s).is_err(){return Err(post_campaign_episode::wrong_router(store));}
        cpu=super::mounted::routes(super::mounted::Selected{scope:s.clone(),originals:v.manager_directory.clone()});
    }
    let state = post_campaign_episode::private_state(store, token)?;
    Ok(cpu
        .route("/v2/info", get(info))
        .route("/v2/receipts/{id}", get(selected_receipt))
        .route("/v2/entities/{key}", get(selected_entity))
        .route("/v2/sessions/{id}/investigations", get(directory))
        .route(
            "/v2/sessions/{id}/investigations/{investigation}/return",
            get(episode),
        )
        .route("/v2/qwen-assets", get(status))
        .route("/v2/qwen-assets/{op}/selection", get(selection))
        .route("/v2/qwen-assets/{op}/{verb}", get(command).post(apply))
        .layer(DefaultBodyLimit::max(8192))
        .layer(Extension(Arc::new(v)))
        .layer(Extension(Arc::new(scope)))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            post_campaign_episode::authenticate,
        ))
        .layer(middleware::map_response(records::no_store))
        .with_state(state))
}
