//! Owner access to one verified mounted result and its source-bound retention.
use super::*;
use lab_store::calibration_episode::retention::{Access, MAX_PACKET};
type Selected = Extension<Arc<Access>>;

pub fn router(store: Store, token: String) -> Result<Router, RouterBuildFailure> {
    let selected = match store.mounted_evidence_access() {
        Ok(access) => Arc::new(access),
        Err(error) => return Err(RouterBuildFailure { store, error }),
    };
    let state = post_campaign_episode::private_state(store, token)?;
    Ok(routes(state, selected))
}

fn routes(state: AppState, selected: Arc<Access>) -> Router {
    let upload = Router::new()
        .route("/v2/artifacts/bytes", post(upload))
        .layer(DefaultBodyLimit::max(MAX_PACKET));
    Router::new()
        .route("/v2/info", get(info))
        .route("/v2/entities/{key}", get(entity))
        .route("/v2/receipts/{id}", get(read_receipt))
        .route(
            "/v2/sessions/{id}/investigations/{investigation}/evidence/{grant}/{version}",
            get(read_evidence),
        )
        .route("/v2/science/commands", post(scientific_grant))
        .layer(DefaultBodyLimit::max(8192))
        .merge(upload)
        .layer(Extension(selected))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            post_campaign_episode::authenticate,
        ))
        .layer(middleware::map_response(records::no_store))
        .with_state(state)
}

async fn upload(
    state: State<AppState>,
    allowed: Selected,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let raw =
        body.map_err(|_| LabError::Invalid("retention body too large or unavailable".into()))?;
    let pin = headers
        .get("x-artifact-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    selected(allowed.retention.allows_upload(pin, raw.len() as u64))?;
    artifact_bytes::retain(state, headers, Ok(raw)).await
}

async fn entity(
    state: State<AppState>,
    allowed: Selected,
    Path(key): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    selected(allowed.entity_keys.contains(&key))?;
    with_store(state.0, move |s| {
        s.visible_entity(&key)?
            .ok_or_else(|| LabError::NotFound("selected entity unavailable".into()))
    })
    .await
}

async fn read_receipt(
    state: State<AppState>,
    allowed: Selected,
    id: Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    selected(allowed.receipts.contains(&*id))?;
    receipt(state, id).await
}

async fn read_evidence(
    state: State<AppState>,
    allowed: Selected,
    path: Path<(String, String, String, u64)>,
    query: Query<artifact_bytes::EvidenceQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let (session, investigation, grant, version) = &path.0;
    selected(
        session == &allowed.session
            && investigation == &allowed.investigation
            && allowed.evidence.contains(grant)
            && *version == 1,
    )?;
    artifact_bytes::episode_evidence(state, path, query).await
}

async fn scientific_grant(
    state: State<AppState>,
    allowed: Selected,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let raw = body.map_err(|_| LabError::Invalid("grant body too large or unavailable".into()))?;
    let command: Envelope = science::parse(&headers, Ok(raw.clone()))?;
    selected(allowed.retention.allows_command(&command))?;
    scientific_authority::execute(state, headers, Ok(raw)).await
}
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use lab_store::{calibration_episode::retention::Retention, scientific::ScientificAdmission};
    use std::collections::BTreeSet;
    use tower::ServiceExt;
    const TOKEN: &str = "generated-disposable-mount-owner-token";

    fn envelope(name: &str, kind: &str, payload: Value, versions: Value) -> Envelope {
        serde_json::from_value(
            json!({"schema_version":2,"command_id":name,"type":kind,"expected_head":null,
            "preconditions":versions,"payload":payload}),
        )
        .unwrap()
    }

    async fn request(
        app: &Router,
        method: &str,
        path: &str,
        token: &str,
        kind: &str,
        pin: Option<&str>,
        data: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, kind);
        if let Some(hash) = pin {
            req = req.header("x-artifact-sha256", hash);
        }
        let reply = app
            .clone()
            .oneshot(req.body(Body::from(data)).unwrap())
            .await
            .unwrap();
        (
            reply.status(),
            to_bytes(reply.into_body(), 16 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
    }

    #[tokio::test]
    #[ignore = "uses the pinned public tokenizer and a disposable Rust ledger"]
    async fn retention_http_commands_and_readback_are_owner_scoped() {
        let public =
            std::fs::read(std::env::var_os("CATECHISM_PUBLIC_TOKENIZER").unwrap()).unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut store = Store::create(&root.path().join("lab.db"), "example-generation").unwrap();
        let owner = "example-inv";
        let session = "example-session";
        store
            .execute(&envelope(
                session,
                "session.create",
                json!({"session_id":session}),
                json!({}),
            ))
            .unwrap();
        store
            .execute(&envelope(
                owner,
                "investigation.create",
                json!({"session_id":session,"investigation_id":owner,
                       "question":"What do these generated test receipts establish?"}),
                json!({}),
            ))
            .unwrap();
        let sources: BTreeSet<_> = ["spec", "instrument", "request"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        for id in &sources {
            let reference = store.artifacts().put(id.as_bytes()).unwrap();
            let c = envelope(
                id,
                "science.grant",
                json!({"grant_id":id,"investigation_id":owner,"active":true,
                "artifact_sha256":reference.sha256,"source_grant_ids":[],"provider_disclosure":false}),
                json!({format!("scientific_grant:{id}"):0}),
            );
            let ScientificAdmission::Pending(snapshot) = store.scientific_admission(&c).unwrap()
            else {
                panic!()
            };
            store
                .execute_scientific(snapshot.verify().unwrap())
                .unwrap();
        }
        let pair = json!({"schema":"catechism-qwen-mounted-pair/1","decision_sha256":lab_core::qwen_mounted_cpu::DECISION,
            "generation":"example-generation","investigation_id":owner,"volume_id":"vo-XXXXXXXXXXXXXXXXXXXXXX",
            "seed_original_sha256":"b".repeat(64)});
        let raw = lab_core::canonical_record_bytes(
            &json!({"schema":"catechism-mounted-scientific-originals/1",
                      "pair":pair,"calibrate":{"answer":2},"verify":{"checked":9}}),
        )
        .unwrap();
        let retention =
            Retention::select("example-generation", owner, sources.clone(), &raw, &public).unwrap();
        let [packet_grant, tokenizer_grant] = retention.grants().map(Clone::clone);
        let pair_for_header: lab_core::qwen_mounted_cpu::Pair =
            serde_json::from_value(pair).unwrap();
        let (_, attempt) = pair_for_header
            .ids(lab_core::qwen_mounted_cpu::Role::Calibrate)
            .unwrap();
        let mut tagged =
            lab_core::canonical_record_bytes(&json!({"schema":"catechism-mounted-tokenizer/1",
            "investigation_id":owner,"attempt_id":attempt}))
            .unwrap();
        tagged.push(b'\n');
        tagged.extend_from_slice(&public);
        let mut evidence = sources.clone();
        let mut receipts = BTreeSet::new();
        for g in retention.grants() {
            evidence.insert(g.grant_id.clone());
            receipts.insert(g.grant_id.clone());
        }
        let keys = evidence
            .iter()
            .map(|k| format!("scientific_grant:{k}"))
            .collect();
        // This HTTP exercise injects a selected access set. The production entry exclusively
        // obtains the set from mounted_evidence_access on its enrolled physical Store.
        let access = Access {
            session: session.into(),
            investigation: owner.into(),
            entity_keys: keys,
            receipts,
            evidence,
            retention,
        };
        let state = post_campaign_episode::private_state(store, TOKEN.into())
            .map_err(|_| "state")
            .unwrap();
        let app = routes(state, Arc::new(access));
        let upload = "/v2/artifacts/bytes";
        assert_eq!(
            request(
                &app,
                "GET",
                "/v2/info",
                "wrong",
                "application/json",
                None,
                vec![]
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        for path in [
            "/v2/commands",
            "/v2/qwen-cpu/calibrate/consume",
            "/v2/artifacts/a",
            "/v2/receipts/other",
            "/v2/entities/investigation:other",
        ] {
            assert_eq!(
                request(&app, "GET", path, TOKEN, "application/json", None, vec![])
                    .await
                    .0,
                StatusCode::NOT_FOUND
            );
        }
        let public_hash = sagrada_lab::sha256(&public);
        assert_eq!(
            request(
                &app,
                "POST",
                upload,
                TOKEN,
                "application/octet-stream",
                Some(&public_hash),
                public
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        for (grant, bytes) in [(tokenizer_grant, tagged), (packet_grant, raw)] {
            assert_eq!(
                request(
                    &app,
                    "POST",
                    upload,
                    TOKEN,
                    "application/octet-stream",
                    Some(&grant.sha256),
                    bytes.clone()
                )
                .await
                .0,
                StatusCode::OK
            );
            let mut pre = json!({format!("scientific_grant:{}",grant.grant_id):0});
            for s in &sources {
                pre[format!("scientific_grant:{s}")] = json!(1);
            }
            let c = envelope(
                &grant.grant_id,
                "science.grant",
                json!({"grant_id":grant.grant_id,"investigation_id":owner,
                "active":true,"artifact_sha256":grant.sha256,"source_grant_ids":sources,"provider_disclosure":false}),
                pre,
            );
            let mut wrong = c.clone();
            wrong.payload["provider_disclosure"] = json!(true);
            let post = "/v2/science/commands";
            assert_eq!(
                request(
                    &app,
                    "POST",
                    post,
                    TOKEN,
                    "application/json",
                    None,
                    serde_json::to_vec(&wrong).unwrap()
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );
            let body = serde_json::to_vec(&c).unwrap();
            let owned = request(
                &app,
                "POST",
                post,
                TOKEN,
                "application/json",
                None,
                body.clone(),
            )
            .await;
            assert_eq!(
                owned.0,
                StatusCode::OK,
                "{}",
                String::from_utf8_lossy(&owned.1)
            );
            assert_eq!(
                request(&app, "POST", post, TOKEN, "application/json", None, body).await,
                owned
            );
            let route = |inv: &str| {
                format!("/v2/sessions/{session}/investigations/{inv}/evidence/{}/1?generation=example-generation",grant.grant_id)
            };
            assert_eq!(
                request(
                    &app,
                    "GET",
                    &route("other"),
                    TOKEN,
                    "application/json",
                    None,
                    vec![]
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                request(
                    &app,
                    "GET",
                    &route(owner),
                    TOKEN,
                    "application/json",
                    None,
                    vec![]
                )
                .await,
                (StatusCode::OK, bytes)
            );
            assert_eq!(
                request(
                    &app,
                    "GET",
                    &format!("/v2/receipts/{}", grant.grant_id),
                    TOKEN,
                    "application/json",
                    None,
                    vec![]
                )
                .await,
                owned
            );
        }
    }
}
