use super::*;
use crate::*;
use axum::body::Body;
use http_body_util::BodyExt;
use tower::ServiceExt;
#[tokio::test]
async fn old_and_selected_epoch_receipts_remain_separate_through_authenticated_gets() {
    let directory=tempfile::tempdir().unwrap();
    let mut store=Store::create(&directory.path().join("generated.db"),"epoch-reader").unwrap();
    let activation="c".repeat(64);
    let prefix=format!("olmo-campaign-{}",&activation[..24]);
    let epoch=format!("olmo-epoch-{}","a".repeat(64));
    let ids=["open","close","inspector-scope"].map(|s|format!("{epoch}-{s}"));
    // The HTTP test isolates disclosure from gate mechanics, which the real lab-store tests exercise.
    let mut expected=BTreeMap::new();
    for id in [format!("{prefix}-open"), format!("{prefix}-close"), ids[0].clone(),ids[2].clone(),ids[1].clone(),"unrelated-lease".into()] {
        let r=store.execute(&Envelope { schema_version:2, command_id:id.clone(), command_type:"session.create".into(),
            payload:json!({"session_id":id}),expected_head:None, preconditions:[(format!("session:{id}"),0)].into() }).unwrap();
        expected.insert(id,serde_json::to_value(r).unwrap());
    }
    let tip=store.info().unwrap();
    let state=AppState{store:Arc::new(Mutex::new(store)),token:Arc::new(b"generated-private-campaign-reader-token".to_vec()),
        science_slots:Arc::new(tokio::sync::Semaphore::new(1)), activation:None,
        remote_worker:Arc::new(remote_worker::RemoteWorkerIngress::unavailable()),tiny:None,
        provider:None,handoff:None,existing_host_inspector:None,exposure:None};
    for enabled in [false,true] {
        let scope=Reads::new(&activation,&"b".repeat(64),"original").unwrap().with_epoch_receipts(enabled.then(||ids.clone()));
        let app=service::build_owner(state.clone(),scope,Router::new());
        for id in expected.keys().chain(std::iter::once(&format!("{epoch}-any-other"))) {
            for auth in [false,true] {
                let mut req=axum::http::Request::builder().uri(format!("/v2/receipts/{id}"));
                if auth { req=req.header(AUTHORIZATION,"Bearer generated-private-campaign-reader-token"); }
                let response=app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
                let allowed=id.starts_with(&prefix) || (enabled && ids.contains(id));
                let status=if !auth { StatusCode::UNAUTHORIZED } else if allowed {StatusCode::OK} else {StatusCode::NOT_FOUND};
                assert_eq!(response.status(),status,"{id}");
                if status==StatusCode::OK {
                    let bytes=response.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(),expected[id]);
                }
            }
        }
    }
    assert_eq!(state.store.lock().unwrap().info().unwrap(),tip);
}
