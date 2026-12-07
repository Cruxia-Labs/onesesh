//! Private operator reads and closed CPU commands on the same volume authority.
use super::*;
use lab_core::qwen_mounted_cpu::{channel::Scope as CpuScope, Role};
use std::path::PathBuf;
#[derive(Clone)]
pub(super) struct Selected {
    pub scope: CpuScope,
    pub originals: PathBuf,
}
impl Selected {
    fn original(&self, s: &Store, role: Role, verb: &str) -> Result<Option<Vec<u8>>, LabError> {
        if !matches!(verb, "created" | "task" | "collect") {
            return Ok(None);
        }
        if s.qwen_cpu_read(&self.scope, role, &format!("receipt-{verb}"))
            .is_ok()
        {
            return Ok(None);
        }
        let file = self
            .originals
            .join(format!("cpu.{}.{}.json", role.path(), verb));
        crate::worker_tls::manager_read(&file, 32 * 1024 * 1024).map(Some)
    }
}
async fn read_or_command(
    State(state): State<AppState>,
    Extension(selected): Extension<Arc<Selected>>,
    Path((role, verb)): Path<(String, String)>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    let role = Role::parse_path(&role)?;
    if verb == "result" {
        let data = with_store_value(state, move |s| {
            s.qwen_cpu_result_bytes(&selected.scope, role)
        })
        .await?;
        return Ok((
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            data,
        )
            .into_response());
    }
    if matches!(verb.as_str(), "status" | "permit" | "staging") {
        return Ok(with_store(state, move |s| {
            s.qwen_cpu_read(&selected.scope, role, &verb)
        })
        .await?
        .into_response());
    }
    Ok(with_store(state, move |s| {
        let original = selected.original(s, role, &verb)?;
        s.qwen_cpu_command(
            &selected.scope,
            role,
            &verb,
            original.as_deref(),
            lab_store::qwen_mounted::now()?,
        )
    })
    .await?
    .into_response())
}
async fn receipt(
    State(state): State<AppState>,
    Extension(v): Extension<Arc<Selected>>,
    Path((role, verb)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let role = Role::parse_path(&role)?;
    with_store(state, move |s| {
        s.qwen_cpu_read(&v.scope, role, &format!("receipt-{verb}"))
    })
    .await
}
async fn apply(
    State(state): State<AppState>,
    Extension(v): Extension<Arc<Selected>>,
    Path((role, verb)): Path<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, ApiError> {
    let role = Role::parse_path(&role)?;
    let c = crate::science::parse(&headers, body)?;
    with_store(state, move |s| {
        let original = v.original(s, role, &verb)?;
        s.qwen_cpu_apply(&v.scope, role, &verb, &c, original.as_deref())
    })
    .await
}
fn paused(verb: &str) -> Result<bool, LabError> {
    match verb {
        "resume" => Ok(false),
        "pause" => Ok(true),
        _ => Err(LabError::NotFound("unknown lab control".into())),
    }
}
async fn control(
    State(state): State<AppState>,
    Extension(v): Extension<Arc<Selected>>,
    Path(verb): Path<String>,
) -> Result<Json<Envelope>, ApiError> {
    let paused = paused(&verb)?;
    with_store(state, move |s| s.qwen_cpu_control_command(&v.scope, paused)).await
}
async fn control_apply(
    State(state): State<AppState>,
    Extension(v): Extension<Arc<Selected>>,
    Path(verb): Path<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, ApiError> {
    let paused = paused(&verb)?;
    let c = crate::science::parse(&headers, body)?;
    with_store(state, move |s| {
        s.apply_qwen_cpu_control(&v.scope, paused, &c)
            .map(|r| json!({"receipt":r,"fresh_ticket":null}))
    })
    .await
}
pub(super) fn routes(selected: Selected) -> Router<AppState> {
    Router::new()
        .route(
            "/v2/qwen-cpu/control/{verb}",
            get(control).post(control_apply),
        )
        .route("/v2/qwen-cpu/{role}/receipts/{verb}", get(receipt))
        .route(
            "/v2/qwen-cpu/{role}/{verb}",
            get(read_or_command).post(apply),
        )
        .layer(Extension(Arc::new(selected)))
}
