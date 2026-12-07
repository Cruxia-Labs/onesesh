//! Paused, operator-scoped queries on an enrolled replacement volume.
use super::*;
use std::collections::BTreeMap;

pub const MODE: &str = "serve-paused-disk-clone";
const CONFIG: &str = "--recovery-config";
const CONFIG_SHA: &str = "--recovery-config-sha256";

pub fn parse_args(
    mut input: impl Iterator<Item = String>,
) -> Result<BTreeMap<String, String>, LabError> {
    let mut fields = BTreeMap::new();
    while let Some(key) = input.next() {
        let value = input
            .next()
            .ok_or_else(|| LabError::Invalid("missing recovery argument value".into()))?;
        if !matches!(key.as_str(), CONFIG | CONFIG_SHA) || fields.insert(key, value).is_some() {
            return Err(LabError::Invalid(
                "unexpected or repeated recovery argument".into(),
            ));
        }
    }
    if fields.len() != 2 {
        return Err(LabError::Invalid(
            "recovery config and digest required".into(),
        ));
    }
    lab_core::validate_digest(&fields[CONFIG_SHA])?;
    Ok(fields)
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadScope {
    session: String,
    investigation: String,
    receipt: String,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema_version: u32,
    listen: std::net::SocketAddr,
    token_file: std::path::PathBuf,
    storage: lab_store::replacement_storage::PausedDiskEnrollment,
    scope: ReadScope,
}

#[cfg(target_os = "linux")]
pub fn prepare(
    fields: &BTreeMap<String, String>,
) -> Result<(std::net::SocketAddr, Router), LabError> {
    let bytes = worker_tls::manager_read(std::path::Path::new(&fields[CONFIG]), 16384)?;
    if sagrada_lab::sha256(&bytes) != fields[CONFIG_SHA] {
        return Err(LabError::Invalid("recovery config digest differs".into()));
    }
    let config: Config = serde_json::from_value(lab_core::decode_record_json(&bytes)?)
        .map_err(|_| LabError::Invalid("invalid recovery config".into()))?;
    if config.schema_version != 1 || !config.listen.ip().is_loopback() || config.listen.port() == 0
    {
        return Err(LabError::Invalid(
            "recovery requires a fixed loopback listener".into(),
        ));
    }
    let token = read_token(&config.token_file)?;
    let store = Store::open_paused_disk_clone(config.storage)?;
    Ok((config.listen, scoped_router(store, token, config.scope)?))
}

#[cfg(any(target_os = "linux", test))]
fn scoped_router(
    store: lab_store::PausedCutQueries,
    token: String,
    scope: ReadScope,
) -> Result<Router, LabError> {
    if !valid_private_service_token(&token) {
        return Err(LabError::Invalid("invalid recovery service token".into()));
    }
    for id in [&scope.investigation, &scope.session, &scope.receipt] {
        lab_core::validate_id(id)?;
    }
    let boundary = store.info()?;
    if !store
        .receipt(&scope.receipt)?
        .is_some_and(|r| r.sequence == boundary.sequence && r.head == boundary.head)
    {
        return Err(LabError::Conflict(
            "selected receipt is not the recovered tip".into(),
        ));
    }
    store.episode_return(&scope.session, &scope.investigation)?;
    let receipt_path = format!("/v2/receipts/{}", scope.receipt);
    let episode_path = format!(
        "/v2/sessions/{}/investigations/{}/return",
        scope.session, scope.investigation
    );
    let state = Arc::new(Mutex::new(store));
    let bearer = Arc::new(token.into_bytes());
    let app = Router::new()
        .route(
            "/v2/info",
            get(|State(state)| read(state, |cut| cut.info())),
        )
        .route(
            "/v2/provisioning/olmo/setup-progress",
            get(|State(state)| read(state, |cut| cut.olmo_setup_progress())),
        )
        .route(
            &receipt_path,
            get(move |State(state)| async move {
                read(state, move |cut| {
                    cut.receipt(&scope.receipt)?
                        .ok_or_else(|| LabError::NotFound("receipt unavailable".into()))
                })
                .await
            }),
        )
        .route(
            &episode_path,
            get(move |State(state)| async move {
                read(state, move |cut| {
                    cut.episode_return(&scope.session, &scope.investigation)
                })
                .await
            }),
        )
        .layer(middleware::from_fn(move |request: Request, next: Next| {
            let token = bearer.clone();
            async move {
                if !owner_bearer_authorized(request.headers(), &token) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                next.run(request).await
            }
        }))
        .layer(middleware::map_response(records::no_store))
        .with_state(state);
    Ok(app)
}

#[cfg(any(target_os = "linux", test))]
async fn read<T: Serialize + Send + 'static>(
    state: Arc<Mutex<lab_store::PausedCutQueries>>,
    operation: impl FnOnce(&mut lab_store::PausedCutQueries) -> Result<T, LabError> + Send + 'static,
) -> Result<Json<T>, ApiError> {
    let result = tokio::task::spawn_blocking(move || {
        let mut cut = state
            .lock()
            .map_err(|_| LabError::Storage("recovery store lock poisoned".into()))?;
        operation(&mut cut)
    })
    .await
    .map_err(|_| ApiError(LabError::Storage("recovery read unavailable".into())))?;
    Ok(Json(result?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    #[tokio::test]
    async fn only_the_selected_episode_and_receipt_are_available_through_authenticated_gets() {
        let directory = tempfile::tempdir().unwrap();
        let mut store =
            Store::create(&directory.path().join("lab.db"), "generated-recovery").unwrap();
        for (id, kind, payload) in [
            ("s1", "session.create", json!({"session_id":"s"})),
            (
                "i1",
                "investigation.create",
                json!({"session_id":"s","investigation_id":"i","question":"Recovered?"}),
            ),
            ("stop", "lab.pause", json!({"paused":true})),
        ] {
            let preconditions = if kind == "lab.pause" {
                [("lab:control".to_owned(), 0)].into()
            } else {
                BTreeMap::new()
            };
            let envelope = Envelope {
                schema_version: 2,
                command_id: id.into(),
                command_type: kind.into(),
                expected_head: Some(store.info().unwrap().head),
                preconditions,
                payload,
            };
            store.execute(&envelope).unwrap();
        }
        let scope = |receipt: &str| ReadScope {
            session: "s".into(),
            investigation: "i".into(),
            receipt: receipt.into(),
        };
        let token = "fixed-generated-recovery-operator-credential";
        let cut = store.info().unwrap();
        assert!(scoped_router(
            lab_store::PausedCutQueries::from_paused_store(store).unwrap(),
            token.into(),
            scope("i1")
        )
        .is_err());
        let store = Store::open(&directory.path().join("lab.db"), &cut.generation).unwrap();
        let router = scoped_router(
            lab_store::PausedCutQueries::from_paused_store(store).unwrap(),
            token.into(),
            scope("stop"),
        )
        .unwrap();
        for (method, path, credential, status) in [
            ("GET", "/v2/info", true, 200),
            ("GET", "/v2/info", false, 401),
            ("GET", "/v2/receipts/stop", true, 200),
            ("GET", "/v2/receipts/i1", true, 404),
            ("GET", "/v2/sessions/s/investigations/i/return", true, 200),
            ("GET", "/v2/sessions/s/investigations", true, 404),
            (
                "GET",
                "/v2/sessions/s/investigations/other/return",
                true,
                404,
            ),
            ("GET", "/v2/provisioning/olmo/setup-progress", true, 200),
            ("POST", "/v2/receipts/stop", true, 405),
            ("POST", "/v2/commands", true, 404),
            ("GET", "/v2/info", true, 200),
        ] {
            let mut request = axum::http::Request::builder().method(method).uri(path);
            if credential {
                request = request.header("Authorization", format!("Bearer {token}"));
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status, "{method} {path}");
            if status == 200 {
                assert_eq!(response.headers()["cache-control"], "no-store");
                let body: Value = serde_json::from_slice(
                    &response.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap();
                assert_eq!(body["head"], cut.head);
            }
        }
    }
}
