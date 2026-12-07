//! Private transitions for one configured calibration. Provider evidence is read from the enrolled peer.
use super::*;
use lab_store::{
    calibration_controller::{Challenge, Controller, Dispatch, Start},
    execution::ExecutionAdmission,
};
use std::sync::MutexGuard;

struct Pending {
    claim: Envelope,
    command: Envelope,
    challenge: Challenge,
}

struct Live {
    controller: Controller,
    pending: Mutex<Option<Pending>>,
}
type Operator = Extension<Arc<Live>>;
type Destination = Path<(String, String)>;
type Body = Result<Bytes, BytesRejection>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    claim: Envelope,
    command: Envelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Consume {
    claim: Envelope,
    command: Envelope,
    nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observe {
    create_original_sha256: String,
}

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, LabError> {
    m.lock()
        .map_err(|_| LabError::Storage("calibration state unavailable".into()))
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, LabError> + Send + 'static,
) -> Result<Json<T>, ApiError> {
    Ok(Json(tokio::task::spawn_blocking(work).await.map_err(
        |_| LabError::Storage("calibration controller unavailable".into()),
    )??))
}

fn destination(scope: &CalibrationScope, path: &Destination) -> Result<(), LabError> {
    let (investigation, attempt) = &path.0;
    selected(investigation == scope.investigation_id() && attempt == scope.attempt_id())
}

pub(super) fn routes(controller: Controller) -> Router<AppState> {
    Router::new()
        .nest(
            "/v2/investigations/{investigation}/calibrations/{attempt}",
            Router::new()
                .route("/admission", post(admit))
                .route("/challenge", post(prepare))
                .route("/start", post(start))
                .route("/journal-read", post(journal))
                .route("/observation", post(observe)),
        )
        .layer(Extension(Arc::new(Live {
            controller,
            pending: Mutex::new(None),
        })))
}

async fn admit(
    State(state): State<AppState>,
    scope: Scope,
    op: Operator,
    path: Destination,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    destination(&scope, &path)?;
    let cmd: Envelope = science::parse(&headers, body)?;
    blocking(move || {
        if cmd.command_type == lab_core::calibration_replacement::COMMAND {
            return lock(&state.store)?.apply_calibration_replacement(&cmd);
        }
        let admission = op.controller.admit(&*lock(&state.store)?, &cmd)?;
        match admission {
            ExecutionAdmission::Retained(receipt) => Ok(receipt),
            ExecutionAdmission::Pending(snapshot) => {
                let verified = snapshot.verify()?;
                lock(&state.store)?.execute_execution(verified)
            }
        }
    })
    .await
}

async fn prepare(
    State(state): State<AppState>,
    scope: Scope,
    op: Operator,
    path: Destination,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<Value>, ApiError> {
    destination(&scope, &path)?;
    let input: StartRequest = science::parse(&headers, body)?;
    blocking(move || {
        let mut pending = lock(&op.pending)?;
        if let Some(p) = pending.as_ref() {
            selected(p.claim == input.claim && p.command == input.command)?;
            let state = if p.challenge.expired()? {
                "source_window_expired"
            } else {
                "challenge_issued"
            };
            return Ok(json!({"state":state,"challenge":p.challenge.record()?}));
        }
        let prepared = op.controller.start(
            &*lock(&state.store)?,
            input.claim.clone(),
            input.command.clone(),
        )?;
        match prepared {
            Start::Retained(r) => Ok(json!({"state":"already_consumed","receipt":r})),
            Start::Pending(p) => {
                let verified = p.verify()?;
                let challenge = verified.challenge(&*lock(&state.store)?)?;
                let record = challenge.record()?;
                *pending = Some(Pending {
                    claim: input.claim,
                    command: input.command,
                    challenge,
                });
                Ok(json!({"state":"challenge_issued","challenge":record}))
            }
        }
    })
    .await
}

async fn start(
    State(state): State<AppState>,
    scope: Scope,
    op: Operator,
    path: Destination,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<Value>, ApiError> {
    destination(&scope, &path)?;
    let input: Consume = science::parse(&headers, body)?;
    lab_core::validate_digest(&input.nonce)?;
    // A disconnected HTTP client cannot drop a new permit between commit and send.
    blocking(move || {
        let dispatch = {
            let mut pending = lock(&op.pending)?;
            let Some(p) = pending.as_ref() else {
                return match op.controller.start(
                    &*lock(&state.store)?,
                    input.claim,
                    input.command,
                )? {
                    Start::Retained(r) => Ok(json!({"state":"already_consumed","receipt":r})),
                    Start::Pending(_) => {
                        Err(LabError::Conflict("original challenge required".into()))
                    }
                };
            };
            selected(
                p.challenge.nonce() == input.nonce
                    && p.claim == input.claim
                    && p.command == input.command,
            )?;
            if p.challenge.expired()? {
                return Ok(json!({"state":"source_window_expired","nonce":input.nonce}));
            }
            if !p.challenge.observation_available()? {
                return Ok(json!({"state":"awaiting_observation","nonce":input.nonce}));
            }
            let snapshot = p.challenge.refresh(&*lock(&state.store)?)?;
            let dispatch = match snapshot {
                ExecutionAdmission::Retained(receipt) => Dispatch::Retained(receipt),
                ExecutionAdmission::Pending(snapshot) => {
                    let verified = snapshot.verify()?;
                    p.challenge
                        .consume_refreshed(&mut *lock(&state.store)?, verified)?
                }
            };
            *pending = None;
            dispatch
        };
        match dispatch {
            Dispatch::Retained(r) => Ok(json!({"state":"already_consumed","receipt":r})),
            Dispatch::Fresh { receipt, permit } => {
                let report = permit.send_once()?;
                Ok(json!({"state":"consumed","receipt":receipt,"sender":report}))
            }
        }
    })
    .await
}

async fn journal(
    State(state): State<AppState>,
    scope: Scope,
    op: Operator,
    path: Destination,
) -> Result<Json<Value>, ApiError> {
    destination(&scope, &path)?;
    blocking(move || {
        let read = {
            let store = lock(&state.store)?;
            let Some(consume) = op.controller.consumption(&store)? else {
                return Ok(json!({"state":"no_consumption"}));
            };
            op.controller.lookup(&store, &consume)?
        };
        serde_json::to_value(read.receive()?)
            .map_err(|_| LabError::Storage("journal response unavailable".into()))
    })
    .await
}

async fn observe(
    State(state): State<AppState>,
    scope: Scope,
    op: Operator,
    path: Destination,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<lab_store::calibration_controller::ReadReport>, ApiError> {
    destination(&scope, &path)?;
    let input: Observe = science::parse(&headers, body)?;
    blocking(move || {
        let read = {
            let store = lock(&state.store)?;
            let consume = op
                .controller
                .consumption(&store)?
                .ok_or_else(|| LabError::Conflict("calibration has no committed start".into()))?;
            op.controller
                .read(&store, &consume, &input.create_original_sha256)?
        };
        let observation = read.receive()?;
        observation.retain(&mut *lock(&state.store)?)
    })
    .await
}
