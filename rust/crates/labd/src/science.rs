//! Scientific preparation only. These handlers never acquire the database
//! writer or activate a scientific revision. Source/grant CAS is a later gate.
use crate::{ApiError, AppState};
use axum::{
    body::Bytes,
    extract::{rejection::BytesRejection, State},
    http::{header::CONTENT_TYPE, HeaderMap},
    Json,
};
use lab_core::LabError;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeInput {
    schema_version: u32,
    history_json: String,
    request_json: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyInput {
    schema_version: u32,
    history_json: String,
    request_json: String,
    change_json: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryInput {
    schema_version: u32,
    history_json: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReassessmentInput {
    schema_version: u32,
    request_json: String,
}

#[derive(Serialize)]
pub(crate) struct PreparedResponse {
    schema_version: u32,
    activated: bool,
    result_kind: &'static str,
    artifact_json: String,
    artifact_sha256: String,
    limitations: [&'static str; 2],
}

fn invalid(message: &str) -> ApiError {
    ApiError(LabError::Invalid(message.into()))
}

pub(crate) fn parse<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<T, ApiError> {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    let json = types
        .next()
        .and_then(|h| h.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        });
    if !json || types.next().is_some() {
        return Err(invalid("one application/json content type required"));
    }
    let body = body.map_err(|_| invalid("scientific preparation body unavailable or too large"))?;
    if body.len() > 256 * 1024 {
        return Err(invalid("scientific preparation envelope exceeds 256 KiB"));
    }
    // The outer envelope contains exact artifact strings, not scientific floats.
    // Native artifact bytes are decoded only by the scientific library's codec.
    let value = lab_core::decode_record_json(&body)?;
    serde_json::from_value(value).map_err(|_| invalid("invalid scientific preparation envelope"))
}

fn schema(value: u32) -> Result<(), ApiError> {
    if value == 1 {
        Ok(())
    } else {
        Err(invalid("unsupported scientific preparation schema"))
    }
}

async fn compute<F>(
    state: AppState,
    kind: &'static str,
    work: F,
) -> Result<Json<PreparedResponse>, ApiError>
where
    F: FnOnce() -> sagrada_lab::Result<Vec<u8>> + Send + 'static,
{
    let permit = state
        .science_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError(LabError::Conflict(
                "scientific preparation capacity occupied".into(),
            ))
        })?;
    let bytes = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| {
        ApiError(LabError::Storage(
            "scientific preparation unavailable".into(),
        ))
    })?
    .map_err(|_| invalid("scientific inputs or verification rejected"))?;
    let digest = sagrada_lab::sha256(&bytes);
    let artifact_json = String::from_utf8(bytes).map_err(|_| {
        ApiError(LabError::Storage(
            "scientific artifact encoding unavailable".into(),
        ))
    })?;
    Ok(Json(PreparedResponse {
        schema_version: 1, activated: false, result_kind: kind,
        artifact_json, artifact_sha256: digest,
        limitations: [
            "Prepared computation only; no scientific reference, execution, reservation or delivery was committed.",
            "Current evidence grants and source-version activation remain unqualified; this endpoint does not authorize them.",
        ],
    }))
}

pub(crate) async fn prepare(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<PreparedResponse>, ApiError> {
    let input: ChangeInput = parse(&headers, body)?;
    schema(input.schema_version)?;
    compute(state, "native_change_candidate", move || {
        let request = sagrada_lab::decode_request(input.request_json.as_bytes())?;
        let change = sagrada_lab::evaluate_change(input.history_json.as_bytes(), &request)?;
        sagrada_lab::encode_change(&change)
    })
    .await
}

pub(crate) async fn verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<PreparedResponse>, ApiError> {
    let input: VerifyInput = parse(&headers, body)?;
    schema(input.schema_version)?;
    compute(state, "verified_native_change", move || {
        let request = sagrada_lab::decode_request(input.request_json.as_bytes())?;
        let verified = sagrada_lab::verify_change(
            input.history_json.as_bytes(),
            &request,
            input.change_json.as_bytes(),
        )?;
        sagrada_lab::encode_verified_change(&verified)
    })
    .await
}

pub(crate) async fn provenance(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<PreparedResponse>, ApiError> {
    let input: HistoryInput = parse(&headers, body)?;
    schema(input.schema_version)?;
    compute(state, "native_provenance", move || {
        sagrada_lab::encode_provenance(&sagrada_lab::provenance(input.history_json.as_bytes())?)
    })
    .await
}

pub(crate) async fn reassess(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<PreparedResponse>, ApiError> {
    let input: ReassessmentInput = parse(&headers, body)?;
    schema(input.schema_version)?;
    compute(state, "dependent_claim_reassessment", move || {
        let request = sagrada_lab::decode_reassessment_request(input.request_json.as_bytes())?;
        sagrada_lab::encode_reassessment_report(&sagrada_lab::reassessment(&request)?)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        response::Response,
        Router,
    };
    use http_body_util::BodyExt;
    use lab_store::Store;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;
    const TOKEN: &str = "disposable-scientific-service-fixture-token";
    const HISTORY: &str = include_str!("../../sagrada-lab/fixtures/empty-history.json");
    const ASSERT: &str = include_str!("../../sagrada-lab/fixtures/assert-request.json");
    const REASSESS: &str = include_str!("../../sagrada-lab/fixtures/reassessment-request.json");

    fn app() -> (tempfile::TempDir, Router) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(&dir.path().join("lab.db"), "scientific-fixture").unwrap();
        (dir, crate::router(store, TOKEN.into()).unwrap())
    }
    async fn call(app: &Router, path: &str, body: Value) -> Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("Authorization", format!("Bearer {TOKEN}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }
    async fn value(response: Response) -> Value {
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }
    async fn info(app: &Router) -> Value {
        value(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/v2/info")
                        .header("Authorization", format!("Bearer {TOKEN}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn native_preparation_verifies_same_artifact_without_committing_authority() {
        let (_dir, app) = app();
        let before = info(&app).await;
        let response = call(
            &app,
            "/v2/science/prepare",
            json!({
                "schema_version":1,"history_json":HISTORY,"request_json":ASSERT
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let prepared = value(response).await;
        assert_eq!(prepared["activated"], false);
        let bytes = prepared["artifact_json"].as_str().unwrap().as_bytes();
        assert_eq!(prepared["artifact_sha256"], sagrada_lab::sha256(bytes));
        let change = sagrada_lab::decode_change(bytes).unwrap();
        assert_eq!(change.history.records.len(), 1);
        assert_ne!(change.prior_state_hash, change.resulting_state_hash);
        let response = call(
            &app,
            "/v2/science/verify",
            json!({
                "schema_version":1,"history_json":HISTORY,"request_json":ASSERT,
                "change_json":prepared["artifact_json"]
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let report = value(response).await;
        let verified: sagrada_lab::VerifiedChange =
            serde_json::from_str(report["artifact_json"].as_str().unwrap()).unwrap();
        assert_eq!(verified.artifact_sha256, sagrada_lab::sha256(bytes));
        assert!(!verified.activation_authorized);
        let history =
            String::from_utf8(sagrada_lab::encode_history(&change.history).unwrap()).unwrap();
        let response = call(
            &app,
            "/v2/science/provenance",
            json!({"schema_version":1,"history_json":history}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(info(&app).await, before);
    }

    #[tokio::test]
    async fn typed_reassessment_preserves_claim_meaning_and_state() {
        let (_dir, app) = app();
        let before = info(&app).await;
        let response = call(
            &app,
            "/v2/science/reassess",
            json!({"schema_version":1,"request_json":REASSESS}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = value(response).await;
        let report: sagrada_lab::ReassessmentReport =
            serde_json::from_str(response["artifact_json"].as_str().unwrap()).unwrap();
        assert_eq!(report.affected.len(), 2);
        assert!(report
            .affected
            .iter()
            .all(|claim| claim.status == "needs_reassessment"));
        assert!(report.unchanged_record_ids.contains(&"independent".into()));
        assert_eq!(
            report
                .affected
                .iter()
                .find(|r| r.record_id == "decision")
                .unwrap()
                .reasons[0]
                .dependency_kind,
            sagrada_lab::DependencyKind::Inferred
        );
        assert_eq!(info(&app).await, before);
    }

    #[tokio::test]
    async fn wrong_source_unsupported_profile_and_auth_fail_without_state_change() {
        let (_dir, app) = app();
        let before = info(&app).await;
        let unauthorized = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v2/science/prepare")
                    .header("Content-Type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        for request in [
            ASSERT.replace("native_explicit_v1", "private-fake-profile"),
            ASSERT.replace(
                "16bf24d404b6914dd084140cfc2ff9adc145ed6a3db2fe852f20b47f5bab0d6c",
                &"a".repeat(64),
            ),
        ] {
            let response = call(
                &app,
                "/v2/science/prepare",
                json!({"schema_version":1,"history_json":HISTORY,"request_json":request}),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let message = value(response).await.to_string();
            assert!(!message.contains("private-fake-profile"));
        }
        assert_eq!(info(&app).await, before);
    }

    #[tokio::test]
    async fn scientific_work_does_not_hold_database_writer() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(&dir.path().join("lab.db"), "outside-writer").unwrap();
        let state = AppState {
            store: Arc::new(Mutex::new(store)),
            token: Arc::new(TOKEN.as_bytes().to_vec()),
            science_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            tiny: None,
            provider: None,
            handoff: None,
            activation: None,
            existing_host_inspector: None,
            exposure: None,
            remote_worker: Arc::new(crate::remote_worker::RemoteWorkerIngress::unavailable()),
        };
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let work = tokio::spawn(compute(state.clone(), "fixture", move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(b"{}".to_vec())
        }));
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        let command: lab_core::Envelope =
            serde_json::from_value(json!({"schema_version":2,"command_id":"during-science",
            "type":"session.create","payload":{"session_id":"owner"}}))
            .unwrap();
        let commit = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            crate::with_store(state, move |store| store.execute(&command)),
        )
        .await;
        // Always release the test worker, including when the assertion fails.
        release_tx.send(()).unwrap();
        assert!(commit.is_ok());
        assert_eq!(commit.unwrap().unwrap().0.sequence, 1);
        assert!(work.await.unwrap().is_ok());
    }
}
