//! Owner access for the five stages on the enrolled replacement disk.
use lab_core::{canonical_record_bytes, olmo, validate_digest, LabError};
use lab_store::Store;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

struct Reads {
    investigation: String,
    activation: String,
    campaign: String,
    numerical_ids: BTreeMap<String, String>,
    writer: String,
    content: BTreeSet<String>,
    versions: BTreeSet<String>,
    receipts: BTreeSet<String>,
}

impl Reads {
    fn new(activation: &str, campaign: &str, handoff: &str) -> Result<Self, LabError> {
        Self::new_scoped(activation,campaign,campaign,handoff)
    }
    fn new_scoped(activation:&str,campaign:&str,source:&str,handoff:&str)->Result<Self,LabError>{
        validate_digest(source)?;
        validate_digest(activation)?;
        validate_digest(campaign)?;
        lab_core::validate_id(handoff)?;
        let investigation = format!("olmo-three-updates-{}", &source[..24]);
        let policy = format!("olmo-three-updates-{}", &activation[..24]);
        let mut content = BTreeSet::from([
            "lab:control".into(),
            "operating_policy_current:active".into(),
            format!("operating_policy:{policy}"),
            format!("authority_activation:{activation}"),
            format!("authority_activation_current:{handoff}"),
            format!("investigation:{investigation}"),
        ]);
        let mut versions = BTreeSet::from([
            "budget:legacy".into(),
            "olmo_setup:original".into(),
            "resource_capacity:gpu".into(),
            format!("session:{investigation}"),
        ]);
        let mut receipts = BTreeSet::from([
            format!("olmo-activation-{}-policy", &activation[..24]),
            format!("olmo-campaign-{}-open", &activation[..24]),
            format!("olmo-campaign-{}-close", &activation[..24]),
        ]);
        for phase in ["session", "investigation", "plan", "mode"] {
            receipts.insert(format!("{investigation}-{phase}"));
        }
        let mut numerical_ids = BTreeMap::new();
        for role in olmo::ROLES {
            let numerical = role.numerical();
            let role = role.label();
            let id = sagrada_lab::sha256(&canonical_record_bytes(
                &json!({"campaign_sha256":campaign, "role":role}),
            )?);
            if numerical {
                numerical_ids.insert(role.to_owned(), id.clone());
            }
            let (first, second) = id.split_at(32);
            let attempt = format!("attempt_{second}");
            let stage = if role == "inspector" { "probe" } else { role };
            let start = format!("olmo-{stage}-start-{attempt}");
            content.insert(format!("execution:exec_{first}"));
            content.insert(format!("operational_execution:exec_{first}"));
            for kind in [
                "attempt",
                "native_checkpoint_create_custody",
                "native_checkpoint_create_observation",
                "olmo_native_task",
                "olmo_publication_grant",
                "sandbox_bootstrap_intent",
                "olmo_stdin_observation",
                "olmo_publication_receipt",
            ] {
                content.insert(format!("{kind}:{attempt}"));
            }
            for kind in ["olmo_stage_use", "olmo_stage_readback"] {
                content.insert(format!("{kind}:{campaign}-{role}"));
            }
            for kind in ["execution_scope", "operational_scope"] {
                versions.insert(format!("{kind}:olmo-scope-{first}"));
            }
            versions.insert(format!("worker:olmo-worker-{first}"));
            versions.insert(format!("operating_policy_use:{attempt}"));
            receipts.extend([
                format!("olmo-scope-{first}"),
                format!("exec_{first}-submit"),
                format!("{attempt}-claim"),
                format!("olmo-stdin-{attempt}"),
                format!("olmo-readback-{}", sagrada_lab::sha256(start.as_bytes())),
                start,
            ]);
        }
        Ok(Self {
            activation: activation.to_owned(),
            campaign: campaign.to_owned(),
            numerical_ids,
            investigation,
            writer: format!("olmo_stage_readback:{campaign}-writer"),
            content,
            versions,
            receipts,
        })
    }
    /// Release only the numerical role's original evidence named by the verifier.
    /// The admitted input and the terminal report have different authority records.
    fn checkpoint_object(
        &self,
        store: &Store,
        role: &str,
        purpose: &str,
        sha: &str,
    ) -> Result<(String, Option<u64>), LabError> {
        use lab_core::{
            disclosure::DerivedArtifactRequirements,
            execution::{ExecutionData, ResourceClass},
        };
        validate_digest(sha)?;
        let missing = || LabError::NotFound("checkpoint evidence unavailable".into());
        let id = self.numerical_ids.get(role).ok_or_else(missing)?;
        let (first, second) = id.split_at(32);
        let exec_id = format!("exec_{first}");
        let attempt = format!("attempt_{second}");
        let execution = store
            .entity(&format!("execution:{exec_id}"))?
            .ok_or_else(missing)?;
        let e: ExecutionData = serde_json::from_value(execution.data).map_err(|_| missing())?;
        if execution.kind != "execution"
            || e.scientific_owner()? != self.investigation
            || e.execution_id != exec_id
            || e.scope_id != format!("olmo-scope-{first}")
            || e.resource_class != ResourceClass::Gpu
            || e.hard_conflict
            || e.current_attempt_id != attempt
            || e.first_attempt_id != attempt
            || e.plan_sha256 != olmo::PLAN
            || (role == "writer"
                && (e.request_sha256 != olmo::WRITER || e.specification_sha256 != olmo::PLAN))
            || (role != "writer" && e.request_sha256 != e.specification_sha256)
        {
            return Err(missing());
        }

        let stage_id = format!("{}-{role}", self.campaign);
        let row = store
            .entity(&format!("olmo_stage_readback:{stage_id}"))?
            .ok_or_else(missing)?;
        let rb: olmo::Readback = serde_json::from_value(row.data).map_err(|_| missing())?;
        let stage = rb.stage;
        if row.kind != "olmo_stage_readback"
            || row.version != 1
            || e.ledger.id() != exec_id
            || !e.ledger.status().is_terminal()
            || e.first_collection_id.as_deref() != Some(stage_id.as_str())
            || stage.activation_id != self.activation
            || stage.campaign_sha256 != self.campaign
            || stage.role.label() != role
            || stage.execution_id != exec_id
            || stage.attempt_id != attempt
            || stage.worker_id != format!("olmo-worker-{first}")
            || stage.consumption_command_id != format!("olmo-{role}-start-{attempt}")
            || stage.request_sha256 != e.request_sha256
        {
            return Err(missing());
        }
        let size = if purpose == "result" {
            if rb.result.sha256 != sha {
                return Err(missing());
            }
            // Every accepted numerical readback records its sources, including its
            // command and instrument. Private parent readbacks have no such grant.
            let marker = store
                .entity(&format!("derived_artifact_requirements:{sha}"))?
                .ok_or_else(missing)?;
            let requirements: DerivedArtifactRequirements =
                serde_json::from_value(marker.data).map_err(|_| missing())?;
            if marker.kind != "derived_artifact_requirements"
                || requirements.size_bytes != rb.result.size_bytes
                || requirements.artifact_sha256 != sha
                || e.grant_bindings.is_empty()
                || ![&e.request_sha256, &e.instrument_sha256]
                    .iter()
                    .all(|key| requirements.artifact_dependencies.contains(key))
                || !e.grant_bindings.iter().all(|binding| {
                    requirements.grant_requirements.iter().any(|source| {
                        source.investigation_id == self.investigation
                            && source.grant_id == binding.grant_id
                            && source.version == binding.version
                            && source.artifact_sha256 == binding.artifact_sha256
                    })
                })
            {
                return Err(missing());
            }
            // Rechecks the complete derived-source graph and its current grants.
            store.require_readable_artifact(sha)?;
            rb.result.size_bytes
        } else {
            let selected = match (role, purpose) {
                ("writer", "plan") => &e.plan_sha256,
                ("writer", "command") => &e.request_sha256,
                ("writer", "instrument") => &e.instrument_sha256,
                ("read_update2" | "read_update3", "request") => &e.request_sha256,
                _ => return Err(missing()),
            };
            let mut matches = e
                .grant_bindings
                .iter()
                .filter(|binding| binding.artifact_sha256 == sha);
            let binding = matches.next().ok_or_else(missing)?;
            if selected != sha
                || binding.grant_id != format!("{}-g-{sha}", self.investigation)
                || matches.next().is_some()
            {
                return Err(missing());
            }
            let grant = store.episode_evidence(
                &store.info()?.generation,
                &self.investigation,
                &self.investigation,
                &binding.grant_id,
                binding.version,
            )?;
            if grant.artifact_sha256 != sha || grant.provider_disclosure == Some(false) {
                return Err(missing());
            }
            grant.size_bytes
        };
        if size == 0 || size > crate::artifact_bytes::MAX_ARTIFACT_BYTES as u64 {
            return Err(missing());
        }
        Ok((sha.to_owned(), Some(size)))
    }
    fn grant(&self, id: &str) -> bool {
        id.strip_prefix(&self.investigation)
            .and_then(|s| s.strip_prefix("-g-"))
            .is_some_and(|digest| validate_digest(digest).is_ok())
    }
    fn with_path_lineage(&mut self, original_campaign:&str, plan:&str)->Result<(),LabError>{
        validate_digest(original_campaign)?;
        validate_digest(plan)?;
        if self.campaign==original_campaign || self.investigation!=format!("olmo-three-updates-{}",&original_campaign[..24]) {
            return Err(LabError::Invalid("Different scientific predecessor for owner reads".into()));
        }
        self.content.extend([
            format!("olmo_path_gpu_window:{}",self.activation),
            format!("olmo_recovery_enrollment:{plan}"),
            format!("olmo_recovery_cpu_ready:{plan}"),
            format!("olmo_recovery_campaign:{plan}"),
            format!("olmo_stage_readback:{original_campaign}-inspector"),
        ]);
        Ok(())
    }
    fn with_epoch_receipts(mut self, selected: Option<[String; 3]>) -> Self {
        if let Some(ids) = selected { self.receipts.extend(ids); }
        self
    }
    fn receipt(&self, id: &str) -> bool {
        self.receipts.contains(id) || self.grant(id)
    }
    fn projection(&self, key: &str, data: &Value) -> Option<bool> {
        if self.content.contains(key)
            || key.strip_prefix("scientific_grant:").is_some_and(|id| {
                self.grant(id) && data["investigation_id"].as_str() == Some(&self.investigation)
            })
        {
            Some(true)
        } else if self.versions.contains(key)
            || key.strip_prefix("execution_spec:").is_some_and(|id| {
                validate_digest(id).is_ok()
                    && data["investigation_id"].as_str() == Some(&self.investigation)
            })
        {
            Some(false)
        } else {
            None
        }
    }
}

const CHECKPOINT_PATH: &str = "/v2/olmo/checkpoint-verification/{role}/{purpose}/{sha256}";

async fn checkpoint_artifact(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    axum::Extension(scope): axum::Extension<std::sync::Arc<Reads>>,
    axum::extract::Path((role, purpose, sha)): axum::extract::Path<(String, String, String)>,
) -> Result<axum::response::Response, crate::ApiError> {
    crate::artifact_bytes::read_checked(state, move |store| {
        scope.checkpoint_object(store, &role, &purpose, &sha)
    })
    .await
}

#[cfg(target_os = "linux")]
pub(super) use service::pair;

#[cfg(target_os = "linux")]
mod service {
    use super::*;
    use crate::*;
    use axum::Extension;
    use lab_store::activation::{FixedOperationalVerifier, REPLACEMENT_ROLE};

    fn hidden() -> LabError {
        LabError::NotFound("campaign record unavailable".into())
    }
    fn scope(store: &Store, verifier: &FixedOperationalVerifier) -> Result<Reads, LabError> {
        if verifier.profile() != REPLACEMENT_ROLE || !store.is_olmo_campaign_disk_clone() {
            return Err(LabError::Invalid(
                "replacement campaign authority required".into(),
            ));
        }
        let activation = verifier.document_sha256();
        let row = store
            .entity(&format!("authority_activation:{activation}"))?
            .ok_or_else(hidden)?;
        let doc = &row.data["document"];
        let caps = doc["capabilities"].as_array().ok_or_else(hidden)?;
        if caps.len() != 1
            || caps[0]["kind"] != "olmo"
            || sagrada_lab::sha256(&canonical_record_bytes(doc)?) != activation
        {
            return Err(hidden());
        }
        let campaign = sagrada_lab::sha256(&canonical_record_bytes(&caps[0]["campaign"])?);
        let next=store.path_owner_scope()?;
        let selected=next.as_ref().map_or(campaign.as_str(),|(id,_,_)|id.as_str());
        let mut reads = Reads::new_scoped(activation,selected,&campaign,
            doc["handoff_id"].as_str().ok_or_else(hidden)?)?.with_epoch_receipts(store.olmo_epoch_receipt_ids());
        if let Some((_,ids,plan))=next {
            reads.with_path_lineage(&campaign,&plan)?;
            reads.receipts.extend(ids);
        }
        reads.receipts.extend(store.remaining_olmo_receipt_ids()?);
        Ok(reads)
    }

    pub(in crate::olmo_campaign_owner) fn build_owner(
        state: AppState,
        reads: Reads,
        operations: Router<AppState>,
    ) -> Router {
        let artifacts = Router::new()
            .route("/v2/artifacts/bytes", post(artifact_bytes::retain))
            .route("/v2/artifacts/{sha256}", get(writer_result))
            .route(CHECKPOINT_PATH, get(checkpoint_artifact))
            .layer(DefaultBodyLimit::max(1024 * 1024));
        let bearer = state.token.clone();
        Router::new()
            .route("/v2/info", get(info))
            .route("/v2/commands", post(execute))
            .route("/v2/entities/{key}", get(selected_entity))
            .route("/v2/receipts/{id}", get(selected_receipt))
            .route("/v2/science/commands", post(scientific_authority::execute))
            .route("/v2/execution/commands", post(execution_authority::execute))
            .merge(operations)
            .layer(DefaultBodyLimit::max(256 * 1024))
            .merge(artifacts)
            .layer(Extension(Arc::new(reads)))
            .layer(middleware::from_fn(move |request: Request, next: Next| {
                let bearer = bearer.clone();
                async move {
                    if request.headers().get_all(AUTHORIZATION).iter().count() != 1
                        || !owner_bearer_authorized(request.headers(), &bearer)
                    {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    next.run(request).await
                }
            }))
            .layer(middleware::map_response(records::no_store))
            .with_state(state)
    }
    pub(crate) fn pair(
        store: Store,
        token: String,
        verifier: FixedOperationalVerifier,
        operations: Router<AppState>,
    ) -> Result<ServiceRouters, RouterBuildFailure> {
        let reads = match scope(&store, &verifier) {
            Ok(scope) => scope,
            Err(error) => return Err(RouterBuildFailure { store, error }),
        };
        let marker = store.olmo_publication_route_marker();
        if !valid_private_service_token(&token) || marker.is_none() {
            return Err(RouterBuildFailure {
                store,
                error: LabError::Invalid(
                    "campaign token and qualified report listener required".into(),
                ),
            });
        }
        let state = AppState {
            store: Arc::new(Mutex::new(store)),
            token: Arc::new(token.into_bytes()),
            science_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            activation: Some(Arc::new(verifier)),
            remote_worker: Arc::new(remote_worker::RemoteWorkerIngress::olmo_reports()),
            tiny: None,
            provider: None,
            handoff: None,
            existing_host_inspector: None,
            exposure: None,
        };
        let worker = worker_tls::WorkerOnlyRouter(
            olmo_publication::routes()
                .fallback(|| async { StatusCode::NOT_FOUND })
                .with_state(state.clone()),
            marker,
        );
        let owner = build_owner(state, reads, operations);
        Ok(ServiceRouters { owner, worker })
    }
    async fn selected_entity(
        State(state): State<AppState>,
        Extension(scope): Extension<Arc<Reads>>,
        Path(key): Path<String>,
    ) -> Result<Json<Value>, ApiError> {
        with_store(state, move |store| {
            let e = store.visible_entity(&key)?.ok_or_else(hidden)?;
            match scope.projection(&key, &e.data) {
                Some(true) => serde_json::to_value(e).map_err(|_| hidden()),
                Some(false) => Ok(json!({"version":e.version})),
                None => Err(hidden()),
            }
        })
        .await
    }
    async fn selected_receipt(
        State(state): State<AppState>,
        Extension(scope): Extension<Arc<Reads>>,
        Path(id): Path<String>,
    ) -> Result<impl IntoResponse, ApiError> {
        if !scope.receipt(&id) {
            return Err(hidden().into());
        }
        receipt(State(state), Path(id)).await
    }
    async fn writer_result(
        State(state): State<AppState>,
        Extension(scope): Extension<Arc<Reads>>,
        Path(sha): Path<String>,
    ) -> Result<Response, ApiError> {
        lab_core::validate_digest(&sha)?;
        artifact_bytes::read_checked(state, move |store| {
            let row = store.entity(&scope.writer)?.ok_or_else(hidden)?;
            let result = &row.data["result"];
            if result["sha256"].as_str() != Some(&sha) {
                return Err(hidden());
            }
            let size = result["size_bytes"].as_u64().ok_or_else(hidden)?;
            store.require_readable_artifact(&sha)?;
            Ok((sha.clone(), Some(size)))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn corrected_owner_reads_only_its_own_recovery_records_and_verified_original_inspector(){
        let a="a".repeat(64);let old="b".repeat(64);let new="c".repeat(64);let plan="d".repeat(64);
        let mut reader=Reads::new_scoped(&a,&new,&old,"handoff").unwrap();
        let original=Reads::new(&a,&old,"handoff").unwrap();
        let keys=[format!("olmo_path_gpu_window:{a}"),format!("olmo_recovery_enrollment:{plan}"),
            format!("olmo_recovery_cpu_ready:{plan}"),format!("olmo_recovery_campaign:{plan}"),
            format!("olmo_stage_readback:{old}-inspector")];
        for k in &keys[..4]{assert_eq!(original.projection(k,&Value::Null),None);}
        for k in &keys{assert_eq!(reader.projection(k,&Value::Null),None);}
        reader.with_path_lineage(&old,&plan).unwrap();
        for k in &keys{assert_eq!(reader.projection(k,&Value::Null),Some(true));}
        for k in [format!("olmo_path_gpu_window:{new}"),format!("olmo_recovery_enrollment:{new}"),
            format!("olmo_recovery_cpu_ready:{new}"),format!("olmo_recovery_campaign:{new}"),
            format!("olmo_stage_readback:{old}-parent"),format!("olmo_stage_readback:{old}-writer"),
            format!("olmo_stage_use:{old}-inspector"),format!("olmo_recovery_failed_parent:{old}")]{
            assert_eq!(reader.projection(&k,&Value::Null),None);
        }
        assert!(reader.with_path_lineage(&new,&plan).is_err());
    }
    #[test]
    fn scopes_campaign_receipts_and_hides_other_investigations() {
        let c = "c".repeat(64);
        let r = Reads::new(&"a".repeat(64), &c, "original").unwrap();
        let writer = "olmo_stage_readback:".to_owned() + &c + "-writer";
        assert_eq!(writer, r.writer);
        assert_eq!(r.projection(&writer, &Value::Null), Some(true));
        assert_eq!(r.projection("budget:legacy", &Value::Null), Some(false));
        assert_eq!(r.projection("budget:other", &Value::Null), None);
        let grant = format!("{}-g-{}", r.investigation, "d".repeat(64));
        assert!(r.receipt(&grant));
        assert!(!r.receipt(&(grant.clone() + "0")));
        let key = format!("scientific_grant:{grant}");
        assert_eq!(
            r.projection(&key, &json!({"investigation_id":r.investigation})),
            Some(true)
        );
        assert_eq!(
            r.projection(&key, &json!({"investigation_id":"unrelated"})),
            None
        );
        assert!(!r.receipt("initial-pause"));
        assert_eq!(
            r.projection("authority_activation:other", &Value::Null),
            None
        );
        let spec = format!("execution_spec:{}", "b".repeat(64));
        assert_eq!(
            r.projection(&spec, &json!({"investigation_id":r.investigation})),
            Some(false)
        );
        assert_eq!(
            r.projection(&spec, &json!({"investigation_id":"unrelated"})),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn campaign_http_handoff_requires_the_owner_and_excludes_unrelated_records() {
        use crate::*;
        use axum::body::Body;
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            Store::create(&dir.path().join("fixture.db"), "generated-campaign").unwrap();
        let receipt = store
            .execute(&Envelope {
                schema_version: 2,
                command_id: "unrelated-pause".into(),
                command_type: "lab.pause".into(),
                expected_head: None,
                preconditions: [("lab:control".into(), 0)].into(),
                payload: json!({"paused":true}),
            })
            .unwrap();
        let head = store.info().unwrap();
        let token = "generated-private-campaign-reader-token";
        let authorization = format!("Bearer {token}");
        let store = Arc::new(Mutex::new(store));
        let state = AppState {
            store: store.clone(),
            token: Arc::new(token.as_bytes().to_vec()),
            science_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            activation: None,
            remote_worker: Arc::new(remote_worker::RemoteWorkerIngress::unavailable()),
            tiny: None,
            provider: None,
            handoff: None,
            existing_host_inspector: None,
            exposure: None,
        };
        let scope = Reads::new(&"a".repeat(64), &"c".repeat(64), "original").unwrap();
        let app = service::build_owner(state, scope, Router::new());
        for (method, path, bearers, status) in [
            ("GET", "/v2/info", 0, StatusCode::UNAUTHORIZED),
            ("GET", "/v2/info", 2, StatusCode::UNAUTHORIZED),
            ("GET", "/v2/entities/lab:control", 1, StatusCode::OK),
            (
                "GET",
                "/v2/receipts/unrelated-pause",
                1,
                StatusCode::NOT_FOUND,
            ),
            ("POST", "/v2/billing/commands", 1, StatusCode::NOT_FOUND),
            ("POST", "/v2/science/artifacts", 1, StatusCode::NOT_FOUND),
            ("POST", "/v2/provider/run", 1, StatusCode::NOT_FOUND),
        ] {
            let mut request = axum::http::Request::builder().method(method).uri(path);
            for _ in 0..bearers {
                request = request.header(AUTHORIZATION, &authorization);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{method} {path}");
            if status == StatusCode::OK {
                let data = response.into_body().collect().await.unwrap().to_bytes();
                let e: Value = serde_json::from_slice(&data).unwrap();
                assert_eq!(e["data"]["paused"], true);
            }
        }
        assert_eq!(receipt.head, head.head);
        assert_eq!(store.lock().unwrap().info().unwrap().head, head.head);
    }
}

#[cfg(test)]
mod checkpoint_tests;

#[cfg(all(test,target_os="linux"))]
mod epoch_http_tests;
