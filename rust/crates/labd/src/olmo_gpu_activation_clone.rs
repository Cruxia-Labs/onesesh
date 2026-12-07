//! Paused authority and policy transition on the replacement disk.
pub const MODE: &str = "serve-olmo-gpu-activation-disk-clone";

#[cfg(target_os = "linux")]
pub use service::prepare;

#[cfg(target_os = "linux")]
mod service {
    use crate::*;
    use axum::extract::rejection::BytesRejection;
    use lab_store::{
        activation::{ActivationAdmission, FilePin, FixedOperationalVerifier, REPLACEMENT_OLMO},
        replacement_storage::{
            cloud_fence::Broker, GpuActivationEnrollment, GpuActivationReadScope,
            GpuDiskCheckpoint, PausedDiskEnrollment,
        },
    };
    use serde_json::{json, Value};
    use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        schema_version: u32,
        listen: SocketAddr,
        token_file: PathBuf,
        operational_verifier: FilePin,
        #[serde(default)]
        replacement_window: Option<FilePin>,
        storage: PausedDiskEnrollment,
        enrollment: GpuActivationEnrollment,
        checkpoint: GpuDiskCheckpoint,
    }

    pub fn prepare(fields: &BTreeMap<String, String>) -> Result<(SocketAddr, Router), LabError> {
        let raw = worker_tls::manager_read(
            std::path::Path::new(&fields["--recovery-config"]),
            1024 * 1024,
        )?;
        if sagrada_lab::sha256(&raw) != fields["--recovery-config-sha256"] {
            return Err(LabError::Invalid(
                "GPU activation config digest differs".into(),
            ));
        }
        let c: Config = serde_json::from_value(lab_core::decode_record_json(&raw)?)
            .map_err(|_| LabError::Invalid("invalid GPU activation config".into()))?;
        if c.schema_version != 1
            || !c.listen.ip().is_loopback()
            || c.listen.port() == 0
            || !c.token_file.is_absolute()
            || !c.operational_verifier.path.is_absolute()
        {
            return Err(LabError::Invalid(
                "invalid GPU activation listener or input paths".into(),
            ));
        }
        lab_core::validate_digest(&c.operational_verifier.sha256)?;
        let token = read_token(&c.token_file)?;
        if !valid_private_service_token(&token) {
            return Err(LabError::Invalid(
                "invalid GPU activation owner token".into(),
            ));
        }
        let scope = c.enrollment.read_scope()?;
        let broker = c
            .replacement_window
            .map(Broker::open)
            .transpose()?
            .map(Arc::new);
        let (verifier, profile) = if broker.is_some() {
            (
                FixedOperationalVerifier::load_olmo_replacement(&c.operational_verifier.path)?,
                REPLACEMENT_OLMO,
            )
        } else {
            (
                FixedOperationalVerifier::load(&c.operational_verifier.path)?,
                "fixed_linux_retirement_checker_v1",
            )
        };
        if verifier.configuration_sha256() != c.operational_verifier.sha256
            || verifier.profile() != profile
            || Some(verifier.document_sha256())
                != c.enrollment.policy_document["activation_sha256"].as_str()
        {
            return Err(LabError::Invalid(
                "GPU activation operational verifier differs".into(),
            ));
        }
        let store =
            Store::open_olmo_gpu_activation_disk_clone(c.storage, c.enrollment, c.checkpoint)?;
        let verifier = if broker.is_some() {
            verifier.bind_replacement_store(&store, &raw, &fields["--recovery-config-sha256"])?
        } else {
            verifier
        };
        let state = AppState {
            store: Arc::new(Mutex::new(store)),
            token: Arc::new(token.into_bytes()),
            science_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            activation: Some(Arc::new(verifier)),
            tiny: None,
            provider: None,
            handoff: None,
            existing_host_inspector: None,
            exposure: None,
            remote_worker: Arc::new(remote_worker::RemoteWorkerIngress::unavailable()),
        };
        Ok((c.listen, routes(state, scope, broker)))
    }

    fn routes(
        state: AppState,
        scope: GpuActivationReadScope,
        broker: Option<Arc<Broker>>,
    ) -> Router {
        let mut reads = Router::new().route("/v2/info", get(info));
        for id in scope.receipt_ids {
            reads = reads.route(
                &format!("/v2/receipts/{id}"),
                get(move |State(s)| {
                    let id = id.clone();
                    async move {
                        with_store(s, move |store| {
                            store
                                .receipt(&id)?
                                .ok_or_else(|| LabError::NotFound("receipt unavailable".into()))
                        })
                        .await
                    }
                }),
            );
        }
        for (key, content) in scope
            .content_keys
            .into_iter()
            .map(|k| (k, true))
            .chain(scope.version_keys.into_iter().map(|k| (k, false)))
        {
            reads = reads.route(
                &format!("/v2/entities/{key}"),
                get(move |State(s)| {
                    let key = key.clone();
                    async move {
                        with_store(s, move |store| {
                            let e = store
                                .visible_entity(&key)?
                                .ok_or_else(|| LabError::NotFound("entity unavailable".into()))?;
                            if content {
                                serde_json::to_value(e).map_err(|_| {
                                    LabError::Storage("entity read unavailable".into())
                                })
                            } else {
                                Ok(json!({"version":e.version}))
                            }
                        })
                        .await
                    }
                }),
            );
        }
        let expected = scope.reason_sha256;
        let bearer = state.token.clone();
        if let Some(owner) = broker.clone() {
            reads = reads.route(
                "/v2/olmo/activation/fence-challenge",
                post(move |State(s), headers, body| {
                    let owner = owner.clone();
                    async move {
                        let c: Envelope = science::parse(&headers, body)?;
                        with_store(s, move |store| owner.request(store, &c)).await
                    }
                }),
            );
        }
        reads
            .route(
                "/v2/handoff/commands",
                post(move |State(s), headers, body| {
                    let owner = broker.clone();
                    async move { handoff(s, headers, body, owner).await }
                }),
            )
            .route("/v2/commands", post(policy))
            .route(
                "/v2/artifacts/bytes",
                post(move |State(s), headers, body| {
                    let expected = expected.clone();
                    async move { reason(s, headers, body, &expected).await }
                }),
            )
            .layer(DefaultBodyLimit::max(1024 * 1024))
            .layer(middleware::from_fn(move |request: Request, next: Next| {
                let bearer = bearer.clone();
                async move {
                    let h = request.headers();
                    if h.get_all(AUTHORIZATION).iter().count() != 1
                        || !owner_bearer_authorized(h, &bearer)
                    {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    next.run(request).await
                }
            }))
            .layer(middleware::map_response(records::no_store))
            .with_state(state)
    }

    async fn handoff(
        state: AppState,
        headers: HeaderMap,
        body: Result<Bytes, BytesRejection>,
        broker: Option<Arc<Broker>>,
    ) -> Result<Json<lab_store::Receipt>, ApiError> {
        let c: Envelope = science::parse(&headers, body)?;
        if !matches!(
            c.command_type.as_str(),
            "authority.handoff_revoke" | "authority.handoff_activate"
        ) {
            return Err(LabError::Invalid("selected GPU handoff required".into()).into());
        }
        let Some(broker) = broker else {
            return Ok(Json(handoff_authority::operational(state, c).await?));
        };
        let verifier = state
            .activation
            .clone()
            .ok_or_else(|| LabError::Conflict("replacement verifier unavailable".into()))?;
        let _slot = state
            .science_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| LabError::Conflict("operational verification capacity occupied".into()))?;
        let prepared = with_store_value(state.clone(), move |s| {
            match s.activation_admission(&c)? {
                ActivationAdmission::Retained(r) => Ok(Ok(r)),
                ActivationAdmission::Pending(snapshot) => Ok(Err((snapshot, broker.take(s, &c)?))),
            }
        })
        .await?;
        let (snapshot, proof) = match prepared {
            Ok(receipt) => return Ok(Json(receipt)),
            Err(x) => x,
        };
        let verified =
            tokio::task::spawn_blocking(move || snapshot.verify_replacement(&verifier, proof))
                .await
                .map_err(|_| {
                    LabError::Storage("replacement source verification task failed".into())
                })??;
        with_store(state, move |s| s.execute_activation(verified)).await
    }

    async fn policy(
        State(state): State<AppState>,
        headers: HeaderMap,
        body: Result<Bytes, BytesRejection>,
    ) -> Result<Json<lab_store::Receipt>, ApiError> {
        let c: Envelope = science::parse(&headers, body)?;
        if c.command_type != "operating_policy.install" {
            return Err(LabError::Invalid("selected GPU operating policy required".into()).into());
        }
        with_store(state, move |s| s.execute(&c)).await
    }

    async fn reason(
        state: AppState,
        headers: HeaderMap,
        body: Result<Bytes, BytesRejection>,
        expected: &str,
    ) -> Result<Json<Value>, ApiError> {
        let single = |name: &str, value: &str| {
            let mut h = headers.get_all(name).iter();
            h.next().and_then(|v| v.to_str().ok()) == Some(value) && h.next().is_none()
        };
        let raw = body.map_err(|_| LabError::Invalid("activation reason unavailable".into()))?;
        if raw.len() > 1024
            || !single("content-type", "application/octet-stream")
            || !single("x-artifact-sha256", expected)
            || sagrada_lab::sha256(&raw) != expected
        {
            return Err(LabError::Invalid("selected activation reason required".into()).into());
        }
        with_store(state, move |s| {
            let sha = s.retain_activation_reason(&raw)?;
            Ok(json!({"artifact":{"bytes":raw.len(),"sha256":sha}}))
        })
        .await
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use axum::body::Body;
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        const TOKEN: &str = "generated-gpu-activation-api-owner-token";

        async fn request(
            app: &Router,
            method: &str,
            path: &str,
            headers: &[(&str, &str)],
            body: &str,
        ) -> (StatusCode, Value) {
            let mut q = axum::http::Request::builder().method(method).uri(path);
            for (k, v) in headers {
                q = q.header(*k, *v);
            }
            let r = app
                .clone()
                .oneshot(q.body(Body::from(body.to_owned())).unwrap())
                .await
                .unwrap();
            let status = r.status();
            let data = r.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice(&data).unwrap_or(Value::Null))
        }

        #[tokio::test]
        async fn owner_routes_scope_reads_and_reject_execution_or_another_artifact() {
            let tmp = tempfile::tempdir().unwrap();
            let mut store =
                Store::create(&tmp.path().join("generated.db"), "generated-http-scope").unwrap();
            let command = Envelope {
                schema_version: 2,
                command_id: "initial-pause".into(),
                command_type: "lab.pause".into(),
                expected_head: None,
                preconditions: [("lab:control".into(), 0)].into(),
                payload: json!({"paused":true}),
            };
            store.execute(&command).unwrap();
            let control = store.entity("lab:control").unwrap().unwrap();
            let store = Arc::new(Mutex::new(store));
            let state = AppState {
                store: store.clone(),
                token: Arc::new(TOKEN.as_bytes().to_vec()),
                science_slots: Arc::new(tokio::sync::Semaphore::new(1)),
                activation: None,
                tiny: None,
                provider: None,
                handoff: None,
                existing_host_inspector: None,
                exposure: None,
                remote_worker: Arc::new(remote_worker::RemoteWorkerIngress::unavailable()),
            };
            let scope = GpuActivationReadScope {
                content_keys: Default::default(),
                version_keys: ["lab:control".into()].into(),
                receipt_ids: ["initial-pause".into()].into(),
                reason_sha256: sagrada_lab::sha256(b"generated reason"),
            };
            let app = routes(state, scope, None);
            let auth = format!("Bearer {TOKEN}");
            let owner = [("authorization", auth.as_str())];
            assert_eq!(
                request(&app, "GET", "/v2/info", &[], "").await.0,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                request(&app, "GET", "/v2/info", &[owner[0], owner[0]], "")
                    .await
                    .0,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                request(&app, "GET", "/v2/entities/lab:control", &owner, "")
                    .await
                    .1,
                json!({"version":control.version})
            );
            assert_eq!(
                request(&app, "GET", "/v2/receipts/initial-pause", &owner, "")
                    .await
                    .1["sequence"],
                1
            );
            for (method, path) in [
                ("GET", "/v2/entities/budget:legacy"),
                ("GET", "/v2/receipts/unrelated"),
                ("POST", "/v2/olmo/setup/command"),
                ("POST", "/v2/olmo/activation/fence-challenge"),
                ("GET", "/v2/artifacts/anything"),
            ] {
                assert_eq!(
                    request(&app, method, path, &owner, "").await.0,
                    StatusCode::NOT_FOUND
                );
            }
            let json_headers = [owner[0], ("content-type", "application/json")];
            let wire =
                lab_core::canonical_record_bytes(&serde_json::to_value(command).unwrap()).unwrap();
            for route in ["/v2/commands", "/v2/handoff/commands"] {
                assert!(!request(
                    &app,
                    "POST",
                    route,
                    &json_headers,
                    std::str::from_utf8(&wire).unwrap()
                )
                .await
                .0
                .is_success());
            }
            let wrong = sagrada_lab::sha256(b"anything");
            let hdr = [
                owner[0],
                ("content-type", "application/octet-stream"),
                ("x-artifact-sha256", wrong.as_str()),
            ];
            assert!(
                !request(&app, "POST", "/v2/artifacts/bytes", &hdr, "anything")
                    .await
                    .0
                    .is_success()
            );
            assert_eq!(
                request(&app, "GET", "/v2/info", &owner, "").await.1["sequence"],
                1
            );
            assert_eq!(
                store
                    .lock()
                    .unwrap()
                    .entity("lab:control")
                    .unwrap()
                    .unwrap(),
                control
            );
        }
    }
}
