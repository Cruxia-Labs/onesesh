use super::*;
use axum::{body::Body, http::Request};
use std::{fs, os::unix::fs::PermissionsExt, path::Path as FsPath, process::Command};
use tower::ServiceExt;

const GENERATION: &str = "generated-closed-campaign";
const TOKEN: &str = "generated-disposable-episode-owner-token";

fn client(phase: &str, directory: &FsPath, address: Option<&str>) -> Vec<u8> {
    let script =
        FsPath::new(env!("CARGO_MANIFEST_DIR")).join("src/post_campaign_episode/client_fixture.py");
    let mut command =
        Command::new(std::env::var_os("LAB_TEST_PYTHON").unwrap_or_else(|| "python3.12".into()));
    command
        .args(["-B", "-I"])
        .arg(script)
        .arg(phase)
        .arg(directory);
    if let Some(address) = address {
        command.arg(address);
    }
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn put(store: &mut Store, id: &str, kind: &str, payload: Value) {
    let preconditions = if kind == "lab.pause" {
        json!({"lab:control":0})
    } else {
        json!({})
    };
    let envelope = serde_json::from_value(json!({"schema_version":2,"command_id":id,"type":kind,
                                                 "payload":payload,"preconditions":preconditions}))
    .unwrap();
    store.execute(&envelope).unwrap();
}

async fn status(
    app: &Router,
    method: &str,
    path: &str,
    body: &str,
    auth: Option<&str>,
) -> StatusCode {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(CONTENT_TYPE, "application/json");
    if let Some(token) = auth {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    app.clone()
        .oneshot(request.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap()
        .status()
}

async fn serve_client(app: Router, phase: &'static str, directory: &FsPath) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (stop, wait) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = wait.await;
            })
            .await
            .unwrap()
    });
    let directory = directory.to_owned();
    tokio::task::spawn_blocking(move || client(phase, &directory, Some(&url)))
        .await
        .unwrap();
    stop.send(()).unwrap();
    service.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_handoff_serves_ordinary_catechism_after_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("campaign.db");
    let token = root.join("generated-token");
    fs::write(&token, TOKEN).unwrap();
    fs::set_permissions(token, fs::Permissions::from_mode(0o600)).unwrap();
    let mut selected: Value = serde_json::from_slice(&client("prepare", &root, None)).unwrap();
    let mut store = Store::create(&path, GENERATION).unwrap();
    let failure = router(store, TOKEN.into())
        .err()
        .expect("ordinary store must use its normal router");
    store = failure.into_parts().0;
    let session = selected["session_id"].as_str().unwrap().to_owned();
    put(
        &mut store,
        &session,
        "session.create",
        json!({"session_id":session}),
    );
    put(
        &mut store,
        "sibling",
        "investigation.create",
        json!({"session_id":session,"investigation_id":"another-investigation","question":"Unrelated generated question"}),
    );
    let source = store.info().unwrap();
    selected["export_source_head"] = json!(source.head);
    selected["export_source_sequence"] = json!(source.sequence);
    put(&mut store, "closed", "lab.pause", json!({"paused":true}));
    let cut = store.info().unwrap();
    selected["closed"] = serde_json::to_value(&cut).unwrap();
    selected["close_command_id"] = json!("closed");
    let scope: PostCampaignEpisode = serde_json::from_value(selected).unwrap();
    store
        .bind_generated_post_campaign_episode(scope.clone())
        .unwrap();
    let failure = crate::router_pair_with_sandbox_owner_adapter_preserving_store(
        store,
        TOKEN.into(),
        None,
        None,
        None,
        None,
        None,
        remote_worker::RemoteWorkerIngress::unavailable(),
    )
    .err()
    .expect("selected store cannot use broad routes");
    store = failure.into_parts().0;
    let app = router(store, TOKEN.into()).unwrap();
    assert_eq!(
        status(&app, "GET", "/v2/info", "", None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(&app, "GET", "/v2/info", "", Some("wrong-generated-token")).await,
        StatusCode::UNAUTHORIZED
    );
    for (method, route) in [
        ("GET", "/v2/entities/investigation%3Aanother-investigation"),
        ("GET", "/v2/receipts/sibling"),
        ("GET", "/v2/receipts/closed"),
        ("GET", "/v2/ready"),
        ("GET", "/v2/sessions/other/investigations"),
        (
            "GET",
            "/v2/artifacts/0000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("POST", "/v2/billing/commands"),
        ("POST", "/v2/provider/run"),
        ("POST", "/v2/execution/commands"),
        ("POST", "/v2/olmo/parent/prepare"),
        ("POST", "/v2/science/artifacts"),
    ] {
        assert_eq!(
            status(&app, method, route, "", Some(TOKEN)).await,
            StatusCode::NOT_FOUND,
            "{route}"
        );
    }
    let change = json!({"schema_version":2,"command_id":"unpause","type":"lab.pause","preconditions":{"lab:control":1},
                        "payload":{"paused":false}}).to_string();
    assert!(!status(&app, "POST", "/v2/commands", &change, Some(TOKEN))
        .await
        .is_success());
    let grant = json!({"schema_version":2,"command_id":scope.grant_id(),"type":"science.grant",
        "preconditions":{format!("scientific_grant:{}",scope.grant_id()):0},
        "payload":{"active":true,"grant_id":scope.grant_id(),"artifact_sha256":scope.export_sha256,
                   "investigation_id":scope.investigation_id}})
    .to_string();
    assert!(
        !status(&app, "POST", "/v2/science/commands", &grant, Some(TOKEN))
            .await
            .is_success()
    );
    assert!(!status(
        &app,
        "POST",
        "/v2/artifacts/bytes",
        "unselected",
        Some(TOKEN)
    )
    .await
    .is_success());
    serve_client(app, "admit", &root).await;
    let mut store = Store::open(&path, GENERATION).unwrap();
    let head = store.info().unwrap();
    assert_eq!(head.sequence, cut.sequence + 2);
    assert_eq!(
        store.entity("lab:control").unwrap().unwrap().data,
        json!({"paused":true})
    );
    assert!(store.receipt("unpause").unwrap().is_none());
    store.bind_generated_post_campaign_episode(scope).unwrap();
    serve_client(router(store, TOKEN.into()).unwrap(), "resume", &root).await;
    assert_eq!(
        Store::open(&path, GENERATION).unwrap().info().unwrap(),
        head
    );
}
