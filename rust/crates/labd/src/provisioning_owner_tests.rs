//! HTTP boundary/component tests. No manager/Sender/source origin is forged;
//! positive actual-manager/provider deployment remains root qualification.
use super::*;
use axum::{body::Body,http::{Request,StatusCode},middleware};
use http_body_util::BodyExt;
use serde_json::{json,Value};
use tower::ServiceExt;
const TOKEN:&str="private-provisioning-route-fixture-token";
fn command(id:&str,kind:&str,payload:Value)->Envelope{Envelope{schema_version:2,command_id:id.into(),expected_head:None,preconditions:BTreeMap::new(),command_type:kind.into(),payload}}
fn router()->(tempfile::TempDir,Router,Arc<Mutex<Store>>){
    let root=tempfile::tempdir().unwrap();let store=Arc::new(Mutex::new(Store::create(&root.path().join("lab.db"),"provisioning-http-fixture").unwrap()));
    let state=AppState{store:store.clone(),token:Arc::new(TOKEN.as_bytes().to_vec()),science_slots:Arc::new(Semaphore::new(2)),tiny:None,provider:None,handoff:None,activation:None,existing_host_inspector:None,exposure:None,remote_worker:Arc::new(crate::remote_worker::RemoteWorkerIngress::unavailable())};
    let owner=routes_for(None).route("/v2/info",get(crate::info)).layer(middleware::from_fn_with_state(state.clone(),crate::authorize)).with_state(state);
    (root,owner,store)
}
fn request(path:&str,value:Value,token:Option<&str>)->Request<Body>{let mut b=Request::builder().method("POST").uri(path).header("content-type","application/json");if let Some(t)=token{b=b.header("authorization",format!("Bearer {t}"));}b.body(Body::from(serde_json::to_vec(&value).unwrap())).unwrap()}
async fn body(response:axum::response::Response)->Value{serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()}

#[tokio::test]
async fn owner_auth_precedes_provisioning_body_and_never_issues_a_capability(){
    let (_root,owner,store)=router();let before=store.lock().unwrap().info().unwrap();
    for path in ["/v2/provisioning/commands","/v2/provisioning/run","/v2/provisioning/read","/v2/provisioning/collect"] {
        for token in [None,Some("wrong-token")] {let response=owner.clone().oneshot(request(path,json!({"secret":"PRIVATE-UNTRUSTED-CANARY","permit":true}),token)).await.unwrap();assert_eq!(response.status(),StatusCode::UNAUTHORIZED);assert_eq!(body(response).await,json!({"error":"unauthorized"}));}
    }assert_eq!(store.lock().unwrap().info().unwrap(),before);
}
#[tokio::test]
async fn raw_proofs_secrets_paths_and_callbacks_are_closed_http_inputs(){
    let (_root,owner,store)=router();let before=store.lock().unwrap().info().unwrap();
    let consume=command("consume","attempt.consume_start",json!({"attempt_id":"a","worker_id":"w"}));
    for extra in ["proof","credential","policy_path","callback","prepared_proto_base64"] {let mut value=json!({"command":consume});value[extra]=json!("PRIVATE-UNTRUSTED-CANARY");let response=owner.clone().oneshot(request("/v2/provisioning/run",value,Some(TOKEN))).await.unwrap();assert_eq!(response.status(),StatusCode::BAD_REQUEST);assert!(!body(response).await.to_string().contains("PRIVATE-UNTRUSTED-CANARY"));}
    let observe=command("collect","reserved_paid.observe",json!({"attempt_id":"a","observation_id":"o","receipt":{"authenticated":true}}));let response=owner.clone().oneshot(request("/v2/provisioning/collect",serde_json::to_value(observe).unwrap(),Some(TOKEN))).await.unwrap();assert_eq!(response.status(),StatusCode::BAD_REQUEST);
    assert_eq!(store.lock().unwrap().info().unwrap(),before);
}
#[tokio::test]
async fn unavailable_runtime_refuses_valid_new_work_without_store_writes(){
    let (_root,owner,store)=router();let before=store.lock().unwrap().info().unwrap();
    let inputs=[
        ("/v2/provisioning/run",json!({"command":command("consume","attempt.consume_start",json!({"attempt_id":"a","worker_id":"w"}))})),
        ("/v2/provisioning/read",json!({"command":command("read","reserved_paid.image_read_admit",json!({"attempt_id":"a","read_id":"r","original_observation_id":"ack"})),"last_entry_id":""})),
        ("/v2/provisioning/commands",serde_json::to_value(command("enroll","reserved_paid.enroll",json!({"enrollment_sha256":"a".repeat(64)}))).unwrap()),
    ];
    for (path,value) in inputs {let response=owner.clone().oneshot(request(path,value,Some(TOKEN))).await.unwrap();assert_eq!(response.status(),StatusCode::CONFLICT);}
    assert_eq!(store.lock().unwrap().info().unwrap(),before);
}
#[tokio::test]
async fn commands_do_not_turn_generic_consumption_or_read_into_issuer_control(){
    let (_root,owner,store)=router();let before=store.lock().unwrap().info().unwrap();
    for c in [command("consume","attempt.consume_start",json!({"attempt_id":"a","worker_id":"w"})),command("read","reserved_paid.image_read_admit",json!({"attempt_id":"a","read_id":"r","original_observation_id":"ack"}))] {let response=owner.clone().oneshot(request("/v2/provisioning/commands",serde_json::to_value(c).unwrap(),Some(TOKEN))).await.unwrap();assert_eq!(response.status(),StatusCode::BAD_REQUEST);}
    let value=json!({"command":command("read","reserved_paid.image_read_admit",json!({"attempt_id":"a","read_id":"r","original_observation_id":"ack"})),"last_entry_id":"x".repeat(257)});let response=owner.oneshot(request("/v2/provisioning/read",value,Some(TOKEN))).await.unwrap();assert_eq!(response.status(),StatusCode::BAD_REQUEST);assert_eq!(store.lock().unwrap().info().unwrap(),before);
}
#[tokio::test]
async fn changed_retained_command_conflicts_before_any_runtime_or_sdk_slot(){
    let (_root,owner,store)=router();let existing=command("same-id","session.create",json!({"session_id":"s"}));let receipt=store.lock().unwrap().execute(&existing).unwrap();let before=store.lock().unwrap().info().unwrap();
    let value=json!({"command":command("same-id","attempt.consume_start",json!({"attempt_id":"a","worker_id":"w"}))});let response=owner.oneshot(request("/v2/provisioning/run",value,Some(TOKEN))).await.unwrap();assert_eq!(response.status(),StatusCode::CONFLICT);assert!(body(response).await["message"].as_str().unwrap().contains("different request"));assert_eq!(store.lock().unwrap().info().unwrap(),before);assert_eq!(store.lock().unwrap().receipt("same-id").unwrap(),Some(receipt));
}
#[tokio::test]
async fn source_get_is_local_and_old_router_profiles_do_not_gain_provisioning_routes(){
    let (_root,owner,store)=router();let before=store.lock().unwrap().info().unwrap();let response=owner.clone().oneshot(Request::builder().uri("/v2/provisioning/source").header("authorization",format!("Bearer {TOKEN}")).body(Body::empty()).unwrap()).await.unwrap();assert_eq!(response.status(),StatusCode::CONFLICT);
    let response=owner.oneshot(Request::builder().uri("/v2/info").header("authorization",format!("Bearer {TOKEN}")).body(Body::empty()).unwrap()).await.unwrap();assert_eq!(response.status(),StatusCode::OK);assert_eq!(store.lock().unwrap().info().unwrap(),before);
    let root=tempfile::tempdir().unwrap();let store=Store::create(&root.path().join("old.db"),"old-profile").unwrap();let pair=crate::router_pair_with_remote_worker_adapter(store,TOKEN.into(),None,None,None,None,None,crate::remote_worker::RemoteWorkerIngress::unavailable()).unwrap();
    for router in [pair.owner,pair.worker.0] {let response=router.oneshot(Request::builder().uri("/v2/provisioning/source").header("authorization",format!("Bearer {TOKEN}")).body(Body::empty()).unwrap()).await.unwrap();assert_eq!(response.status(),StatusCode::NOT_FOUND);}
}
