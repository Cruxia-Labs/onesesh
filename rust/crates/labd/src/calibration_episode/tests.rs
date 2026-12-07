use super::*;
use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use std::{fs, path::PathBuf};
use tower::ServiceExt;

#[tokio::test]
#[ignore = "requires the operator's selected Ohio proposal files"]
async fn private_directory_recovers_both_selected_questions_and_excludes_a_sibling() {
    let dir = PathBuf::from(std::env::var_os("CATECHISM_SELECTED_PROPOSAL").unwrap());
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    let original: lab_store::post_campaign_episode::PostCampaignEpisode = serde_json::from_slice(
        &fs::read(std::env::var_os("CATECHISM_SELECTED_ORIGIN").unwrap()).unwrap(),
    )
    .unwrap();
    let scope = CalibrationScope::from_inputs(
        original.clone(),
        &read("ohio-calibration-plan.json"),
        &read("ohio-scope.json"),
        &read("ohio-input-grants.json"),
        &read("specification.json"),
        &read("instrument.json"),
        &read("request.json"),
    )
    .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("disposable.db");
    let session = scope.session_id().to_owned();
    let token = "generated-private-directory-test-token";
    let mut store = Store::create(&db, &original.closed.generation).unwrap();
    for (kind,id,payload) in std::iter::once(("session.create",session.as_str(),json!({"session_id":session})))
        .chain([scope.original_investigation_id(),scope.investigation_id(),"sibling"].map(|id| ("investigation.create",id,
            json!({"session_id":session,"investigation_id":id,"question":format!("Generated question for {id}")})))) {
        store.execute(&serde_json::from_value(json!({"schema_version":2,"command_id":id,"type":kind,"preconditions":{},"payload":payload})).unwrap()).unwrap();
    }
    let before = store.info().unwrap();
    drop(store);
    let reopened = Store::open(&db, &before.generation).unwrap();
    let state = post_campaign_episode::private_state(reopened, token.into())
        .map_err(|e| e.into_parts().1)
        .unwrap();
    let app = owner_routes(state, scope.clone(), Router::new());
    let request = |path: String| {
        app.clone().oneshot(
            Request::builder()
                .uri(path)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
    };
    let base = format!("/v2/sessions/{session}/investigations");
    let mut path = format!("{base}?limit=1");
    let mut ids = Vec::new();
    for page_number in 0..2 {
        let res = request(path.clone()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let page: Value =
            serde_json::from_slice(&to_bytes(res.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(page["head"], before.head);
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        ids.push(
            page["items"][0]["investigation_id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        if page_number == 0 {
            path = format!(
                "{base}?limit=1&after={}&expected_head={}",
                page["next_cursor"].as_str().unwrap(),
                before.head
            );
        } else {
            assert!(page["next_cursor"].is_null());
        }
    }
    let mut expected = [scope.original_investigation_id(), scope.investigation_id()];
    expected.sort();
    assert_eq!(ids, expected);
    assert_eq!(
        request(format!("{base}/sibling/return"))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(format!(
            "{base}/{}/evidence/{}/1?generation={}",
            scope.investigation_id(),
            scope.original_grant_id(),
            before.generation
        ))
        .await
        .unwrap()
        .status(),
        StatusCode::NOT_FOUND
    );
    drop(app);
    assert_eq!(
        Store::open(&db, &before.generation)
            .unwrap()
            .info()
            .unwrap(),
        before
    );
}
