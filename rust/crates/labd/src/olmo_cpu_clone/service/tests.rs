use super::*;
use axum::body::Body;
use http_body_util::BodyExt;
use rusqlite::{params, Connection};
use tower::ServiceExt;

const OWNER: &str = "generated-recovery-command-owner-credential";
const READER: &str = "generated-recovery-read-only-credential";
const CONTROL: &str = "/v2/commands";
const SETUP: &str = "/v2/olmo/setup/command";

// A generated HTTP fixture. Only the three original receipt fields and the
// control version needed for this transition are copied. It never passes a
// physical disk opener, represents a restored ledger, or contains provider data.
fn legacy_store_fixture() -> (tempfile::TempDir, Store) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("generated.db");
    let mut store = Store::create(&path, "generated-cpu-api").unwrap();
    for (id, kind, payload) in [
        ("s1", "session.create", json!({"session_id":SESSION})),
        (
            "i1",
            "investigation.create",
            json!({"session_id":SESSION,"investigation_id":INVESTIGATION,"question":"Generated?"}),
        ),
    ] {
        let e = Envelope {
            schema_version: 2,
            command_id: id.into(),
            command_type: kind.into(),
            expected_head: Some(store.info().unwrap().head),
            preconditions: BTreeMap::new(),
            payload,
        };
        store.execute(&e).unwrap();
    }
    assert!(check_original(&store).is_err());
    let mut writer = Connection::open(&path).unwrap();
    let tx = writer.transaction().unwrap();
    tx.execute(
        "INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head)
        VALUES(1400,?1,?2,'generated','{}',?3)",
        params![ORIGINAL, ORIGINAL_REQUEST, root::CLOSED],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO command_receipts(command_id,request_hash,sequence,head,outcome_json)
        VALUES(?1,?2,1400,?3,?4)",
        params![
            ORIGINAL,
            ORIGINAL_REQUEST,
            root::CLOSED,
            json!({"entity_key":"lab:control","version":274}).to_string()
        ],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO entities(key,kind,version,data_json,updated_sequence)
        VALUES('lab:control','lab',274,'{\"paused\":true}',1400)",
        [],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO entities(key,kind,version,data_json,updated_sequence)
        VALUES('budget:legacy','budget',147,?1,1400)",
        [json!({"approval_sha256":"a".repeat(64),
            "private_marker":"never-return-this"})
        .to_string()],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO lab_control(singleton,key,paused) VALUES(1,'lab:control',1)",
        [],
    )
    .unwrap();
    tx.execute(
        "UPDATE store_meta SET sequence=1400,head=?1 WHERE singleton=1",
        [root::CLOSED],
    )
    .unwrap();
    tx.commit().unwrap();
    drop(writer);
    check_original(&store).unwrap();
    (temp, store)
}

fn fixture() -> (tempfile::TempDir, Router) {
    let (temp, store) = legacy_store_fixture();
    (temp, routes(store, OWNER.into(), READER.into()))
}

#[tokio::test]
async fn corrected_storage_keeps_reader_and_operator_separate_and_closes_once() {
    use lab_core::olmo_setup::volume_markers;
    use lab_store::replacement_storage::corrected_storage as stage;
    let (temp, store) = legacy_store_fixture();
    // A generated routing fixture. Physical checkpoint validation has its own tests.
    let connection = Connection::open(temp.path().join("generated.db")).unwrap();
    connection.execute("UPDATE store_meta SET sequence=1408,head=?1 WHERE singleton=1",
                       [stage::ORIGIN_HEAD]).unwrap();
    connection.execute("UPDATE entities SET version=278 WHERE key='lab:control'", []).unwrap();
    drop(connection);
    let mut release: volume_markers::Release =
        serde_json::from_str(include_str!("corrected_storage_fixture.json")).unwrap();
    release.valid_until_unix_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 300;
    release.validate().unwrap();
    let app = super::corrected_storage::routes(store, release, OWNER.into(), READER.into());
    let start = pause(stage::OPEN, stage::ORIGIN_HEAD, false, 278).to_string();
    assert_eq!(exchange(&app, "POST", CONTROL, READER, &start).await.0, 401);
    let (status, opened) = exchange(&app, "POST", CONTROL, OWNER, &start).await;
    assert_eq!(status, 200, "{opened}");
    assert_eq!(opened["sequence"], 1409);
    let head = opened["head"].as_str().unwrap();
    let wrong = pause("lab-arbitrary-close", head, true, 279).to_string();
    assert_eq!(exchange(&app, "POST", CONTROL, OWNER, &wrong).await.0, 400);
    let close = pause(stage::CLOSE, head, true, 279).to_string();
    let (status, closed) = exchange(&app, "POST", CONTROL, OWNER, &close).await;
    assert_eq!(status, 200, "{closed}");
    assert_eq!(closed["sequence"], 1410);
    assert_eq!(exchange(&app, "POST", CONTROL, OWNER, &start).await.1, opened);
    assert_eq!(exchange(&app, "GET", &format!("/v2/receipts/{}",stage::CLOSE), READER, "").await.1, closed);
    assert_eq!(exchange(&app, "POST", SETUP, OWNER, &wrong).await.0, 400);
    assert_eq!(exchange(&app, "GET", "/v2/info", READER, "").await.1["head"], closed["head"]);
}

async fn exchange(app: &Router, method: &str, path: &str, token: &str, body: &str) -> (u16, Value) {
    let q = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let answer = app.clone().oneshot(q).await.unwrap();
    let status = answer.status().as_u16();
    if status != 404 {
        assert_eq!(answer.headers()["cache-control"], "no-store");
    }
    let bytes = answer.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn pause(id: &str, head: &str, paused: bool, version: u64) -> Value {
    json!({"schema_version":2,"command_id":id,"type":"lab.pause","expected_head":head,
        "preconditions":{"lab:control":version},"payload":{"paused":paused}})
}

#[tokio::test]
async fn exact_open_close_and_replay_return_original_receipts_through_http() {
    let (_tmp, app) = fixture();
    let open = pause(root::OPEN, root::CLOSED, false, 274).to_string();
    let (status, opened) = exchange(&app, "POST", CONTROL, OWNER, &open).await;
    assert_eq!(status, 200, "{opened}");
    assert_eq!(opened["sequence"], 1401);
    assert_eq!(
        opened["outcome"],
        json!({"entity_key":"lab:control","version":275})
    );
    assert_eq!(
        opened["request_hash"],
        lab_core::request_hash(&serde_json::from_str(&open).unwrap()).unwrap()
    );
    let closed_request = pause(
        CPU_WINDOW_CLOSE,
        opened["head"].as_str().unwrap(),
        true,
        275,
    );
    let (status, closed) =
        exchange(&app, "POST", CONTROL, OWNER, &closed_request.to_string()).await;
    assert_eq!(status, 200, "{closed}");
    assert_eq!(closed["sequence"], 1402);
    assert_eq!(
        exchange(&app, "POST", CONTROL, OWNER, &open).await,
        (200, opened)
    );
    assert_eq!(
        exchange(
            &app,
            "GET",
            &format!("/v2/receipts/{CPU_WINDOW_CLOSE}"),
            OWNER,
            ""
        )
        .await,
        (200, closed.clone())
    );
    let (status, info) = exchange(&app, "GET", "/v2/info", READER, "").await;
    assert_eq!(status, 200);
    assert_eq!(info["head"], closed["head"]);
    let (status, historical) =
        exchange(&app, "GET", &format!("/v2/receipts/{ORIGINAL}"), READER, "").await;
    assert_eq!(status, 200);
    assert_eq!(historical["head"], root::CLOSED);
    // Real commits have advanced the store's connection-local progress index.
    let (status, ret) = exchange(
        &app,
        "GET",
        &format!("/v2/sessions/{SESSION}/investigations/{INVESTIGATION}/return"),
        READER,
        "",
    )
    .await;
    assert_eq!(status, 200, "{ret}");
    assert_eq!(ret["head"], closed["head"]);
    assert_eq!(ret["episode"]["session_id"], SESSION);
}

#[tokio::test]
async fn capabilities_and_read_scope_are_enforced_before_any_effect() {
    let (_tmp, app) = fixture();
    let open = pause(root::OPEN, root::CLOSED, false, 274);
    let before = exchange(&app, "GET", "/v2/info", OWNER, "").await.1;
    for (method, path, key, body, expected) in [
        ("GET", "/v2/info", "other", "", 401),
        ("GET", "/v2/receipts/s1", OWNER, "", 404),
        (
            "GET",
            "/v2/sessions/other/investigations/other/return",
            READER,
            "",
            401,
        ),
        (
            "GET",
            "/v2/sessions/other/investigations/other/return",
            OWNER,
            "",
            404,
        ),
        ("GET", "/v2/entities/budget:legacy", READER, "", 401),
        (
            "GET",
            "/v2/olmo/setup/root-recovery-selection/prepare",
            READER,
            "",
            401,
        ),
        (
            "GET",
            "/v2/olmo/setup/root-recovery-selection/seed_assets",
            OWNER,
            "",
            404,
        ),
        ("POST", "/v2/olmo/gpu-probe/start", OWNER, "{}", 404),
        ("POST", CONTROL, READER, &open.to_string(), 401),
        ("POST", SETUP, OWNER, &open.to_string(), 400),
        (
            "POST",
            CONTROL,
            OWNER,
            &pause("unrelated", root::CLOSED, false, 274).to_string(),
            400,
        ),
        (
            "POST",
            CONTROL,
            OWNER,
            &pause(root::OPEN, &"0".repeat(64), false, 274).to_string(),
            400,
        ),
        (
            "POST",
            CONTROL,
            OWNER,
            &pause(CPU_WINDOW_CLOSE, root::CLOSED, true, 275).to_string(),
            409,
        ),
        (
            "POST",
            CONTROL,
            OWNER,
            r#"{"schema_version":2,"schema_version":2}"#,
            400,
        ),
    ] {
        assert_eq!(
            exchange(&app, method, path, key, body).await.0,
            expected,
            "{method} {path}"
        );
    }
    let (status, budget) = exchange(&app, "GET", "/v2/entities/budget:legacy", OWNER, "").await;
    assert_eq!(
        (status, budget),
        (
            200,
            json!({"version":147,"data":{"approval_sha256":"a".repeat(64)}})
        )
    );
    let (status, ret) = exchange(
        &app,
        "GET",
        &format!("/v2/sessions/{SESSION}/investigations/{INVESTIGATION}/return"),
        READER,
        "",
    )
    .await;
    // The stand-in fixture changed store_meta from its second SQL connection.
    // Its original connection's TEMP progress head was deliberately left at 2.
    // The exact-scope read correctly refuses this stale projection without repair.
    assert_eq!(status, 500, "{ret}");
    assert_eq!(ret["error"], "storage");
    // A genuine prepare consume on a store lacking its enrolled originals has
    // no ticket. Test the actual selection/command handlers, including wrong endpoint.
    let consume = json!({"schema_version":2,"command_id":"olmo-setup-root-prepare-01",
        "type":root::CONSUME,"expected_head":root::CLOSED,"preconditions":{
            "lab:control":274,"budget:legacy":147,"olmo_setup:original":13},
        "payload":{"step":"prepare","selection_sha256":PREPARE_SELECTION}});
    assert_eq!(
        exchange(
            &app,
            "GET",
            "/v2/olmo/setup/root-recovery-selection/prepare",
            OWNER,
            ""
        )
        .await
        .0,
        409
    );
    assert_eq!(
        exchange(&app, "POST", SETUP, OWNER, &consume.to_string())
            .await
            .0,
        409
    );
    assert_eq!(
        exchange(&app, "POST", CONTROL, OWNER, &consume.to_string())
            .await
            .0,
        400
    );
    assert_eq!(
        exchange(
            &app,
            "GET",
            "/v2/receipts/olmo-setup-root-prepare-01",
            OWNER,
            ""
        )
        .await
        .0,
        404
    );
    assert_eq!(exchange(&app, "GET", "/v2/info", OWNER, "").await.1, before);
}

#[test]
fn read_bearer_cannot_be_used_as_owner_bearer_at_install() {
    assert!(check_tokens(OWNER, READER).is_ok());
    assert!(check_tokens(OWNER, OWNER).is_err());
    assert!(check_tokens("too_short", READER).is_err());
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, format!("Bearer {OWNER}").parse().unwrap());
    headers.append(AUTHORIZATION, format!("Bearer {READER}").parse().unwrap());
    assert!(!single_bearer(&headers, OWNER.as_bytes()));
}

#[tokio::test]
async fn mount_layout_only_admits_its_own_window_and_restores_the_original_receipts() {
    use lab_core::olmo_setup::mount_layout as layout;
    let (temp, store) = legacy_store_fixture();
    let path = temp.path().join("generated.db");
    let app = super::mount_layout::routes(store, OWNER.into(), READER.into());
    let open = pause(layout::OPEN, layout::CLOSED, false, 276).to_string();
    assert_eq!(exchange(&app, "POST", CONTROL, OWNER, &open).await.0, 409);
    // Install the selected predecessor receipt in this router-only fixture. The
    // real disk opener independently checks the physical volume and full history.
    {
        let mut writer = Connection::open(&path).unwrap();
        let tx = writer.transaction().unwrap();
        tx.execute(
            "INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head)
                    VALUES(1404,?1,?2,'generated','{}',?3)",
            params![
                CPU_WINDOW_CLOSE,
                "8b16c7bc75d53176dd75a32f717d2e7c6b7f0e90e438ed9a976f07de94935d70",
                layout::CLOSED
            ],
        )
        .unwrap();
        tx.execute("INSERT INTO command_receipts(command_id,request_hash,sequence,head,outcome_json)
                    SELECT command_id,request_hash,sequence,head,?1 FROM events WHERE sequence=1404",
                   [json!({"entity_key":"lab:control","version":276}).to_string()]).unwrap();
        tx.execute(
            "UPDATE entities SET version=276,updated_sequence=1404 WHERE key='lab:control'",
            [],
        )
        .unwrap();
        tx.execute(
            "UPDATE store_meta SET sequence=1404,head=?1 WHERE singleton=1",
            [layout::CLOSED],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let status_route = "/v2/provisioning/olmo/mount-layout";
    assert_eq!(
        exchange(&app, "GET", status_route, "wrong", "").await.0,
        401
    );
    let source = exchange(
        &app,
        "GET",
        &format!("/v2/receipts/{CPU_WINDOW_CLOSE}"),
        READER,
        "",
    )
    .await;
    assert_eq!(source.0, 200);
    assert_eq!(source.1["head"], layout::CLOSED);
    assert_eq!(exchange(&app, "POST", CONTROL, READER, &open).await.0, 401);
    assert_eq!(exchange(&app, "POST", SETUP, OWNER, &open).await.0, 400);
    let legacy = pause(root::OPEN, root::CLOSED, false, 274).to_string();
    assert_eq!(exchange(&app, "POST", CONTROL, OWNER, &legacy).await.0, 400);
    let foreign = json!({"schema_version":2,"command_id":"olmo-setup-root-prepare-01","type":root::CONSUME,
        "expected_head":layout::CLOSED, "preconditions":{"lab:control":276,"budget:legacy":147,"olmo_setup:original":13},
        "payload":{"step":"prepare","selection_sha256":PREPARE_SELECTION}}).to_string();
    assert_eq!(exchange(&app, "POST", SETUP, OWNER, &foreign).await.0, 400);
    assert_eq!(
        exchange(
            &app,
            "GET",
            "/v2/olmo/setup/root-recovery-selection/prepare",
            OWNER,
            ""
        )
        .await
        .0,
        404
    );
    assert_eq!(
        exchange(&app, "POST", "/v2/olmo/gpu-probe/start", OWNER, "{}")
            .await
            .0,
        404
    );
    let (status, opened) = exchange(&app, "POST", CONTROL, OWNER, &open).await;
    assert_eq!(status, 200, "{opened}");
    assert_eq!(opened["sequence"], 1405);
    let close = pause(layout::CLOSE, opened["head"].as_str().unwrap(), true, 277).to_string();
    let (status, closed) = exchange(&app, "POST", CONTROL, OWNER, &close).await;
    assert_eq!(status, 200, "{closed}");
    assert_eq!(closed["sequence"], 1406);
    assert_eq!(
        exchange(&app, "POST", CONTROL, OWNER, &open).await,
        (200, opened)
    );
    assert_eq!(
        exchange(
            &app,
            "GET",
            &format!("/v2/receipts/{}", layout::CLOSE),
            OWNER,
            ""
        )
        .await,
        (200, closed.clone())
    );
    assert_eq!(
        exchange(
            &app,
            "GET",
            &format!("/v2/receipts/{}", layout::CLOSE),
            READER,
            ""
        )
        .await
        .0,
        401
    );
    assert_eq!(
        exchange(&app, "GET", "/v2/info", READER, "").await.1["head"],
        closed["head"]
    );
}

#[tokio::test]
async fn observation_router_never_reopens_the_closed_window_or_consumes_another_ticket() {
    use lab_core::olmo_setup::mount_layout as layout;
    let (_tmp, store) = legacy_store_fixture();
    let app = super::mount_layout::observation_routes(store, OWNER.into(), READER.into());
    let old_open = pause(layout::OPEN, layout::CLOSED, false, 276).to_string();
    assert_eq!(
        exchange(&app, "POST", CONTROL, OWNER, &old_open).await.0,
        404
    );
    let wrong=json!({"command_id":layout::CONSUME_ID,"type":layout::CONSUME,"schema_version":2,
        "expected_head":layout::RECOVERY_CLOSED,"preconditions":{"olmo_setup:original":16,"lab:control":278,"budget:legacy":148},
        "payload":{"request_sha256":layout::REQUEST_SHA,"guest_sha256":layout::GUEST_SHA}}).to_string();
    assert_eq!(exchange(&app, "POST", SETUP, OWNER, &wrong).await.0, 400);
    assert_eq!(exchange(&app, "POST", SETUP, READER, &wrong).await.0, 401);
    assert_eq!(
        exchange(
            &app,
            "GET",
            "/v2/provisioning/olmo/mount-layout",
            "wrong",
            ""
        )
        .await
        .0,
        401
    );
    for id in [
        layout::CONSUME_ID,
        layout::CLOSE,
        layout::RECOVERY_OBSERVE_ID,
    ] {
        // Reader passes authentication to each enrolled result. The generated
        // 1400 fixture has none, so the response reports an absent receipt.
        let (status, body) = exchange(&app, "GET", &format!("/v2/receipts/{id}"), READER, "").await;
        assert_eq!(status, 404);
        assert!(
            body.is_object(),
            "missing structured receipt lookup for {id}"
        );
    }
    assert_eq!(
        exchange(&app, "GET", "/v2/info", READER, "").await.1["sequence"],
        1400
    );
}

#[tokio::test]
async fn paired_volume_owner_and_reader_have_no_general_admission_or_spending_routes() {
    use lab_core::olmo_setup::paired_volume as p;
    let (_temp,store)=legacy_store_fixture();
    let release=p::Release{schema:"olmo-paired-volume-release/1".into(),selection_sha256:p::SELECTION.into(),
        budget_approval_sha256:"a".repeat(64),valid_from_unix_seconds:10,valid_until_unix_seconds:20};
    let app=super::paired_volume::routes(store,release,OWNER.into(),READER.into());
    assert_eq!(exchange(&app,"GET","/v2/info",READER,"").await.0,200);
    assert_eq!(exchange(&app,"GET","/v2/info",OWNER,"").await.0,200);
    assert_eq!(exchange(&app,"GET","/v2/provisioning/olmo/paired-volume","not-authorized","").await.0,401);
    let e=pause("ordinary","0000000000000000000000000000000000000000000000000000000000000000",false,1).to_string();
    assert_eq!(exchange(&app,"POST",SETUP,READER,&e).await.0,401);
    assert_eq!(exchange(&app,"POST",SETUP,OWNER,&e).await.0,400);
    assert_eq!(exchange(&app,"POST",CONTROL,OWNER,&e).await.0,404);
    assert_eq!(exchange(&app,"GET","/v2/info",READER,"").await.1["sequence"],1400);
}

#[tokio::test]
async fn public_workspace_owner_and_reader_have_only_selected_routes(){
    use lab_core::olmo_setup::{paired_volume as p,public_workspace as w,volume_markers as m};
    let (_dir,store)=legacy_store_fixture();
    let pair=p::Release{schema:"olmo-paired-volume-release/1".into(),selection_sha256:p::SELECTION.into(),budget_approval_sha256:"a".repeat(64),valid_from_unix_seconds:10,valid_until_unix_seconds:20};
    let older:m::Release=serde_json::from_str(include_str!("corrected_storage_fixture.json")).unwrap();
    let r=w::Release{schema:"olmo-public-workspace-release/1".into(),generation:older.generation,budget_approval_sha256:pair.budget_approval_sha256.clone(),
        marker_selection_sha256:older.selection_sha256,valid_from_unix_seconds:10,valid_until_unix_seconds:20,cpu:older.cpu};
    let app=super::public_workspace::routes(store,pair,r,None,None,OWNER.into(),READER.into());
    for token in [OWNER,READER]{assert_eq!(exchange(&app,"GET","/v2/info",token,"").await.0,200);}
    assert_eq!(exchange(&app,"GET","/v2/provisioning/olmo/public-workspace","foreign","").await.0,401);
    // The incumbent has no marker endpoint. Its fallback requires the owner
    // bearer before reporting a missing route.
    assert_eq!(exchange(&app,"GET","/v2/provisioning/olmo/marker-observation",OWNER,"").await.0,404);
    assert_eq!(exchange(&app,"GET","/v2/provisioning/olmo/marker-observation",READER,"").await.0,401);
    let e=pause("ordinary",&"0".repeat(64),false,1).to_string();
    assert_eq!(exchange(&app,"POST",SETUP,READER,&e).await.0,401);
    assert_eq!(exchange(&app,"POST",SETUP,OWNER,&e).await.0,400);
    assert_eq!(exchange(&app,"POST",CONTROL,OWNER,&e).await.0,404);
    assert_eq!(exchange(&app,"GET","/v2/info",READER,"").await.1["sequence"],1400);
}

fn workspace_route_fixtures() -> (
    lab_core::olmo_setup::paired_volume::Release,
    lab_core::olmo_setup::public_workspace::Release,
    lab_core::olmo_setup::marker_observation::Release,
) {
    use lab_core::olmo_setup::{marker_observation as marker, paired_volume as pair, public_workspace as work, volume_markers};
    let old: volume_markers::Release = serde_json::from_str(include_str!("corrected_storage_fixture.json")).unwrap();
    let pair = pair::Release {
        schema: "olmo-paired-volume-release/1".into(), selection_sha256: pair::SELECTION.into(),
        budget_approval_sha256: old.budget_approval_sha256.clone(), valid_from_unix_seconds: 10, valid_until_unix_seconds: 20,
    };
    let workspace = work::Release {
        schema: "olmo-public-workspace-release/1".into(), generation: old.generation.clone(),
        budget_approval_sha256: pair.budget_approval_sha256.clone(), marker_selection_sha256: old.selection_sha256.clone(),
        valid_from_unix_seconds: 10, valid_until_unix_seconds: 20, cpu: old.cpu,
    };
    let marker = marker::Release {
        schema: "olmo-marker-metadata-release/1".into(), generation: old.generation,
        budget_approval_sha256: old.budget_approval_sha256, marker_selection_sha256: old.selection_sha256,
        marker_sha256s: ["1".repeat(64), "2".repeat(64)], predecessor_command_id: work::id("prepare", "observed"),
        predecessor_head: "a".repeat(64), predecessor_request_sha256: "b".repeat(64),
        valid_from_unix_seconds: 20, valid_until_unix_seconds: 140,
        guest_sha256: marker::GUEST_SHA.into(), request_sha256: "c".repeat(64), request_bytes: 3783,
    };
    (pair, workspace, marker)
}

#[tokio::test]
async fn marker_observation_router_keeps_original_reads_and_closes_previous_admission() {
    use lab_core::olmo_setup::{marker_observation as marker, public_workspace as work};
    let (_dir, store) = legacy_store_fixture();
    let (pair, workspace, marker) = workspace_route_fixtures();
    let app = super::public_workspace::routes(store, pair, workspace, Some(marker), None, OWNER.into(), READER.into());
    for id in [work::IDS[1], marker::CONSUME_ID, marker::OBSERVE_ID] {
        let path = format!("/v2/receipts/{id}");
        assert_eq!(exchange(&app, "GET", &path, "foreign", "").await.0, 401);
        for token in [READER, OWNER] {
            let (code, body) = exchange(&app, "GET", &path, token, "").await;
            assert_eq!(code, 404); // This generated database predates the enrolled jobs.
            assert!(body.is_object());
        }
    }
    let before = exchange(&app, "GET", "/v2/info", READER, "").await.1;
    let prior = json!({"schema_version":2,"command_id":work::IDS[0],"type":work::CONSUME,
        "expected_head":before["head"],"preconditions":{},"payload":{}}).to_string();
    assert_eq!(exchange(&app, "GET", "/v2/provisioning/olmo/marker-observation", "foreign", "").await.0, 401);
    assert_eq!(exchange(&app, "POST", SETUP, READER, &prior).await.0, 401);
    assert_eq!(exchange(&app, "POST", SETUP, OWNER, &prior).await.0, 400);
    assert_eq!(exchange(&app, "POST", CONTROL, OWNER, &prior).await.0, 404);
    assert_eq!(exchange(&app, "GET", "/v2/info", OWNER, "").await.1, before);
}

#[tokio::test]
async fn bound_workspace_router_exposes_only_enrolled_receipts_and_owner_commands() {
    use lab_core::olmo_setup::{bound_workspace as bound, marker_observation as marker};
    let (_dir, store) = legacy_store_fixture();
    let (pair, workspace, marker) = workspace_route_fixtures();
    let mut cpu = workspace.cpu.clone();
    cpu.prepare.guest_sha256 = bound::GUEST_SHA.into();
    cpu.verify.guest_sha256 = bound::GUEST_SHA.into();
    cpu.input_sha256 = bound::INPUT_SHA.into();
    let successor = bound::Release {
        schema: "olmo-public-workspace-release/2".into(),
        generation: workspace.generation.clone(),
        budget_approval_sha256: workspace.budget_approval_sha256.clone(),
        marker_selection_sha256: workspace.marker_selection_sha256.clone(),
        marker_sha256s: marker.marker_sha256s.clone(),
        predecessor_sequence: 1422,
        predecessor_command_id: marker::OBSERVE_ID.into(),
        predecessor_head: "a".repeat(64),
        predecessor_request_sha256: "b".repeat(64),
        predecessor_observation_sha256: "c".repeat(64),
        valid_from_unix_seconds: 20,
        valid_until_unix_seconds: 160,
        cpu,
    };
    successor.validate_production().unwrap();
    let pin = successor.sha256().unwrap();
    let app = super::public_workspace::routes(
        store, pair, workspace, Some(marker), Some((Arc::new(successor), pin.clone())),
        OWNER.into(), READER.into(),
    );
    let before = exchange(&app, "GET", "/v2/info", READER, "").await.1;
    for role in bound::ROLES {
        for action in ["consume", "observed", "uncertain"] {
            let path = format!("/v2/receipts/{}", bound::id(&pin, role, action));
            assert_eq!(exchange(&app, "GET", &path, "foreign", "").await.0, 401);
            for token in [OWNER, READER] {
                // Both readers reach the receipt lookup. This database predates the pair.
                assert_eq!(exchange(&app, "GET", &path, token, "").await.0, 404);
            }
        }
    }
    let other = format!("/v2/receipts/{}", bound::id(&"e".repeat(64), "prepare", "consume"));
    assert_eq!(exchange(&app, "GET", &other, READER, "").await.0, 401);
    assert_eq!(exchange(&app, "GET", &other, OWNER, "").await.0, 404);
    assert_eq!(exchange(&app, "GET", "/v2/provisioning/olmo/bound-workspace", "foreign", "").await.0, 401);
    let prior = json!({"schema_version":2,"command_id":marker::CONSUME_ID,"type":marker::CONSUME,
        "expected_head":before["head"],"preconditions":{},"payload":{}}).to_string();
    assert_eq!(exchange(&app, "POST", SETUP, READER, &prior).await.0, 401);
    assert_eq!(exchange(&app, "POST", SETUP, OWNER, &prior).await.0, 400);
    assert_eq!(exchange(&app, "GET", "/v2/info", OWNER, "").await.1, before);
}
