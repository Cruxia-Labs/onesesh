//! Generated projections of three completed numerical roles. No remote clients are used.
use super::*;
use axum::{body::Body, http::StatusCode, Router};
#[cfg(not(target_os = "linux"))]
use axum::{routing::get, Extension};
use http_body_util::BodyExt;
use rusqlite::{params, Connection};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

struct Fixture {
    _dir: tempfile::TempDir,
    db: Connection,
    scope: Arc<Reads>,
    store: Store,
}
fn entity(db: &Connection, kind: &str, id: &str, version: i64, data: &Value) {
    db.execute(
        "INSERT INTO entities(key,kind,version,data_json,updated_sequence)
         VALUES(?1,?2,?3,?4,2) ON CONFLICT(key) DO UPDATE SET
         kind=excluded.kind,version=excluded.version,data_json=excluded.data_json",
        params![format!("{kind}:{id}"), kind, version, data.to_string()],
    )
    .unwrap();
}
fn bytes(role: &str, purpose: &str) -> Vec<u8> {
    format!("generated {role} {purpose}").into_bytes()
}
fn sha(role: &str, purpose: &str) -> String {
    sagrada_lab::sha256(&bytes(role, purpose))
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.db");
        let mut store = Store::create(&path, "checkpoint-fixture").unwrap();
        let scope = Arc::new(Reads::new(&"a".repeat(64), &"b".repeat(64), "original").unwrap());
        let inv = &scope.investigation;
        for (id, ty, payload) in [
            ("s", "session.create", json!({"session_id":inv})),
            (
                "i",
                "investigation.create",
                json!({"session_id":inv,"investigation_id":inv,"question":"Fixture?"}),
            ),
        ] {
            store
                .execute(&lab_core::Envelope {
                    schema_version: 2,
                    command_id: id.into(),
                    command_type: ty.into(),
                    expected_head: Some(store.info().unwrap().head),
                    preconditions: BTreeMap::new(),
                    payload,
                })
                .unwrap();
        }
        let db = Connection::open(path).unwrap();
        let f = Self {
            _dir: dir,
            db,
            scope,
            store,
        };
        for role in ["writer", "read_update2", "read_update3"] {
            f.add_role(role);
        }
        f
    }
    fn add_role(&self, role: &str) {
        let scope = &self.scope;
        let db = &self.db;
        let (first, second) = scope.numerical_ids[role].split_at(32);
        let eid = format!("exec_{first}");
        let aid = format!("attempt_{second}");
        let inv = &scope.investigation;
        let stage = format!("{}-{role}", scope.campaign);
        let instrument = sha(role, "instrument");
        let request = if role == "writer" {
            olmo::WRITER.into()
        } else {
            sha(role, "request")
        };
        let spec = if role == "writer" {
            olmo::PLAN
        } else {
            request.as_str()
        };
        let result = sha(role, "result");
        let result_size = bytes(role, "result").len();
        let mut grants = BTreeMap::from([(instrument.as_str(), bytes(role, "instrument").len())]);
        if role == "writer" {
            // Original digest and length from the enrolled public role-input archive.
            // This fixture does not synthesize their contents.
            grants.insert(olmo::PLAN, 649);
            grants.insert(olmo::WRITER, 9_132);
        } else {
            grants.insert(request.as_str(), bytes(role, "request").len());
            let writer_result = sha("writer", "result");
            // Reader results depend on the original writer's published report.
            self.grant(&writer_result, bytes("writer", "result").len());
        }
        let mut bindings = Vec::new();
        let mut sources = Vec::new();
        for (digest, size) in grants {
            let gid = self.grant(digest, size);
            bindings.push(json!({"grant_id":gid,"artifact_sha256":digest,"version":1}));
            sources.push(json!({"investigation_id":inv,"grant_id":gid,"version":1,"artifact_sha256":digest,"size_bytes":size}));
        }
        if role != "writer" {
            let digest = sha("writer", "result");
            let gid = format!("{inv}-g-{digest}");
            bindings.push(json!({"grant_id":gid,"artifact_sha256":digest,"version":1}));
            sources.push(json!({"investigation_id":inv,"grant_id":gid,"version":1,"artifact_sha256":digest,"size_bytes":bytes("writer","result").len()}));
            sources.sort_by_key(|v| v["grant_id"].as_str().unwrap().to_owned());
        }
        for purpose in ["request", "instrument", "result"] {
            self.store.artifacts().put(&bytes(role, purpose)).unwrap();
        }
        entity(
            db,
            "execution",
            &eid,
            4,
            &json!({
                "execution_id":eid,"investigation_id":inv,"scope_id":format!("olmo-scope-{first}"),
                "scope_sha256":"d".repeat(64),"plan_sha256":olmo::PLAN,"budget_id":"legacy",
                "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,
                "resource_class":"gpu","reservation_nano_usd":50,"first_attempt_id":aid,"current_attempt_id":aid,
                "first_collection_id":stage,"hard_conflict":false,"replication_of":null,"grant_bindings":bindings,
                "ledger":{"id":eid,"original_reservation_nano_usd":50,"nominal_reservation_nano_usd":50,"settled_spend_nano_usd":0,
                          "status":"completed","attempts":[{"id":aid,"reservation_nano_usd":50,"status":"completed","settled":false,"known_cost_nano_usd":null}],
                          "needs_reconciliation":false,"accepted_result_id":null}
            }),
        );
        let reference = json!({"sha256":"e".repeat(64),"size_bytes":1});
        entity(
            db,
            "olmo_stage_readback",
            &stage,
            1,
            &json!({
                "stage":{"activation_id":scope.activation,"campaign_sha256":scope.campaign,"role":role,
                    "execution_id":eid,"attempt_id":aid,"worker_id":format!("olmo-worker-{first}"),
                    "consumption_command_id":format!("olmo-{role}-start-{aid}"),"request_sha256":request},
                "consumption_sequence":2,"sandbox_id":"sb-generated","task_id":"ta-generated",
                "result":{"sha256":result,"size_bytes":result_size},"witness":reference,"query":reference,
                "journal":reference,"response_frame":reference
            }),
        );
        let deps = BTreeSet::from([request, instrument]);
        entity(
            db,
            "derived_artifact_requirements",
            &result,
            1,
            &json!({
                "schema_version":1,"artifact_sha256":result,"size_bytes":result_size,
                "grant_requirements":sources,"artifact_dependencies":deps
            }),
        );
    }
    fn grant(&self, digest: &str, size: usize) -> String {
        let inv = &self.scope.investigation;
        let id = format!("{inv}-g-{digest}");
        entity(
            &self.db,
            "scientific_grant",
            &id,
            1,
            &json!({"grant_id":id,"investigation_id":inv,
            "artifact_sha256":digest,"size_bytes":size,"active":true}),
        );
        id
    }
    fn get(
        &self,
        role: &str,
        purpose: &str,
        digest: &str,
    ) -> Result<(String, Option<u64>), LabError> {
        self.scope
            .checkpoint_object(&self.store, role, purpose, digest)
    }
}
#[test]
fn only_enrolled_role_and_purpose_release_current_artifacts() {
    let f = Fixture::new();
    for (role, purpose, digest, size) in [
        ("writer", "plan", olmo::PLAN.to_owned(), 649),
        ("writer", "command", olmo::WRITER.to_owned(), 9_132),
        (
            "writer",
            "instrument",
            sha("writer", "instrument"),
            bytes("writer", "instrument").len(),
        ),
        (
            "read_update2",
            "request",
            sha("read_update2", "request"),
            bytes("read_update2", "request").len(),
        ),
        (
            "read_update3",
            "request",
            sha("read_update3", "request"),
            bytes("read_update3", "request").len(),
        ),
    ] {
        assert_eq!(
            f.get(role, purpose, &digest).unwrap(),
            (digest, Some(size as u64))
        );
    }
    for role in ["writer", "read_update2", "read_update3"] {
        f.get(role, "result", &sha(role, "result")).unwrap();
    }
    for (role, purpose, digest) in [
        ("writer", "plan", olmo::WRITER.to_owned()),
        ("writer", "request", olmo::WRITER.to_owned()),
        (
            "read_update2",
            "instrument",
            sha("read_update2", "instrument"),
        ),
        ("read_update2", "request", sha("read_update3", "request")),
        ("writer", "result", sha("read_update2", "result")),
        ("parent", "result", sha("parent", "result")),
        ("inspector", "result", sha("inspector", "result")),
    ] {
        assert!(f.get(role, purpose, &digest).is_err());
    }
    let foreign = Reads::new(&f.scope.activation, &"c".repeat(64), "original").unwrap();
    let other_activation = Reads::new(&"e".repeat(64), &f.scope.campaign, "original").unwrap();
    for scope in [foreign, other_activation] {
        for (purpose, digest) in [
            ("result", sha("writer", "result")),
            ("command", olmo::WRITER.to_owned()),
        ] {
            assert!(scope
                .checkpoint_object(&f.store, "writer", purpose, &digest)
                .is_err());
        }
    }
}
#[test]
fn changed_or_foreign_grants_and_private_ancestors_withhold_evidence() {
    let f = Fixture::new();
    let source = sha("writer", "instrument");
    let inv = &f.scope.investigation;
    let id = format!("{inv}-g-{source}");
    let key = format!("scientific_grant:{id}");
    let original = f.store.entity(&key).unwrap().unwrap().data;
    for (field, value, version) in [
        ("active", json!(false), 1),
        ("active", json!(true), 2),
        ("investigation_id", json!("other"), 1),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        entity(&f.db, "scientific_grant", &id, version, &changed);
        assert!(f.get("writer", "instrument", &source).is_err());
        assert!(f
            .get("read_update3", "result", &sha("read_update3", "result"))
            .is_err());
    }
    let mut resized = original.clone();
    resized["size_bytes"] = json!(99);
    entity(&f.db, "scientific_grant", &id, 1, &resized);
    assert!(f.get("writer", "result", &sha("writer", "result")).is_err());
    entity(&f.db, "scientific_grant", &id, 1, &original);
    f.get("read_update3", "result", &sha("read_update3", "result"))
        .unwrap();
    entity(
        &f.db,
        "private_artifact",
        &source,
        1,
        &json!({"sha256":source}),
    );
    assert!(f.get("writer", "instrument", &source).is_err());
    assert!(f
        .get("read_update3", "result", &sha("read_update3", "result"))
        .is_err());
}
#[test]
fn absence_or_mismatch_of_the_derived_result_index_fails_closed() {
    let f = Fixture::new();
    let result = sha("writer", "result");
    let key = format!("derived_artifact_requirements:{result}");
    let original = f.store.entity(&key).unwrap().unwrap().data;
    for field in ["artifact_dependencies", "grant_requirements"] {
        let mut incomplete = original.clone();
        incomplete[field] = json!([]);
        entity(
            &f.db,
            "derived_artifact_requirements",
            &result,
            1,
            &incomplete,
        );
        assert!(f.get("writer", "result", &result).is_err());
    }
    f.db.execute("DELETE FROM entities WHERE key=?1", [key])
        .unwrap();
    assert!(f.get("writer", "result", &result).is_err());
}
#[tokio::test]
async fn http_reads_exact_bytes_and_refuses_mismatched_size_without_writing() {
    let f = Fixture::new();
    let token = "generated-checkpoint-owner-token-for-tests";
    let state = crate::AppState {
        store: Arc::new(Mutex::new(f.store)),
        token: Arc::new(token.as_bytes().to_vec()),
        science_slots: Arc::new(tokio::sync::Semaphore::new(1)),
        activation: None,
        remote_worker: Arc::new(crate::remote_worker::RemoteWorkerIngress::unavailable()),
        tiny: None,
        provider: None,
        handoff: None,
        existing_host_inspector: None,
        exposure: None,
    };
    let store = state.store.clone();
    let head = store.lock().unwrap().info().unwrap();
    #[cfg(not(target_os = "linux"))]
    let app = Router::new()
        .route(CHECKPOINT_PATH, get(checkpoint_artifact))
        .layer(Extension(f.scope.clone()))
        .with_state(state);
    #[cfg(target_os = "linux")]
    let app = service::build_owner(state, Arc::try_unwrap(f.scope).ok().unwrap(), Router::new());
    for (role, purpose) in [
        ("writer", "instrument"),
        ("read_update2", "request"),
        ("read_update3", "request"),
        ("writer", "result"),
        ("read_update2", "result"),
        ("read_update3", "result"),
    ] {
        let digest = sha(role, purpose);
        let path = format!("/v2/olmo/checkpoint-verification/{role}/{purpose}/{digest}");
        let request = || {
            axum::http::Request::builder()
                .uri(&path)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{role} {purpose}");
        assert_eq!(response.headers()["x-artifact-sha256"], digest);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(
            &response.into_body().collect().await.unwrap().to_bytes()[..],
            bytes(role, purpose)
        );
        if role == "read_update2" && purpose == "request" {
            let gid = format!("olmo-three-updates-{}-g-{digest}", "b".repeat(24));
            let mut changed = store
                .lock()
                .unwrap()
                .entity(&format!("scientific_grant:{gid}"))
                .unwrap()
                .unwrap()
                .data;
            let saved = changed.clone();
            changed["size_bytes"] = json!(1);
            entity(&f.db, "scientific_grant", &gid, 1, &changed);
            assert_eq!(
                app.clone().oneshot(request()).await.unwrap().status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
            entity(&f.db, "scientific_grant", &gid, 1, &saved);
        }
        #[cfg(target_os = "linux")]
        {
            let req = axum::http::Request::builder()
                .uri(&path)
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }
    }
    assert_eq!(head, store.lock().unwrap().info().unwrap());
}
