//! Disposable Store/router ownership tests; no fake positive Sandbox Runtime,
//! SDK, TLS, model or provider origin is constructed. Root executes the suite.
use super::*;
use axum::{body::Body,http::Request};
use http_body_util::BodyExt;
use serde_json::json;
use std::{collections::BTreeMap,path::{Path,PathBuf}};
use tower::ServiceExt;

const GENERATION:&str="router-preserved-store-fixture";
const TOKEN:&str="private-owner-token-for-router-preservation-fixture";
fn command(id:&str,session:&str)->Envelope{Envelope{
    schema_version:2,command_id:id.into(),expected_head:None,preconditions:BTreeMap::new(),
    command_type:"session.create".into(),payload:json!({"session_id":session}),
}}
fn seeded()->(tempfile::TempDir,PathBuf,Store,lab_store::Receipt){
    let root=tempfile::tempdir().unwrap();let path=root.path().join("lab.db");
    let mut store=Store::create(&path,GENERATION).unwrap();
    let receipt=store.execute(&command("before-builder","before-session")).unwrap();
    (root,path,store,receipt)
}
fn locked(path:&Path){
    let error=match Store::open(path,GENERATION){Ok(_)=>panic!("the same writer lock was released"),Err(error)=>error};
    assert!(matches!(error,LabError::Conflict(ref reason) if reason=="another process owns the writer"));
}
fn preserving(store:Store,token:&str)->Result<ServiceRouters,RouterBuildFailure>{
    router_pair_with_sandbox_owner_adapter_preserving_store(store,token.into(),None,None,None,None,None,
        remote_worker::RemoteWorkerIngress::unavailable())
}

#[test]
fn bad_token_returns_same_generation_receipt_and_still_owned_writer(){
    let (_root,path,store,receipt)=seeded();let before=store.info().unwrap();
    let failure=match preserving(store,"PRIVATE-GENERATED-CANARY\n"){
        Ok(_)=>panic!("invalid token accepted"),Err(failure)=>failure,
    };
    locked(&path);
    assert!(!format!("{failure:?} {failure}").contains("PRIVATE-GENERATED-CANARY"));
    let (mut returned,error)=failure.into_parts();
    assert!(matches!(error,LabError::Invalid(ref reason) if reason=="invalid private service token"));
    assert_eq!(returned.info().unwrap(),before);
    assert_eq!(returned.receipt("before-builder").unwrap(),Some(receipt.clone()));
    locked(&path);
    let after=returned.execute(&command("after-token-failure","after-token-session")).unwrap();
    assert_eq!(after.sequence,receipt.sequence+1);
    locked(&path);drop(returned);
    let reopened=Store::open(&path,GENERATION).unwrap();
    assert_eq!(reopened.receipt("before-builder").unwrap(),Some(receipt));
    assert_eq!(reopened.receipt("after-token-failure").unwrap(),Some(after));
}

#[test]
fn unavailable_worker_returns_original_store_without_erasing_receipts_or_releasing_lock(){
    let (_root,path,store,receipt)=seeded();let before=store.info().unwrap();
    let failure=match preserving(store,TOKEN){Ok(_)=>panic!("unavailable Sandbox driver accepted"),Err(failure)=>failure};
    locked(&path);
    let (mut returned,error)=failure.into_parts();
    assert!(matches!(error,LabError::Conflict(ref reason) if reason=="production Sandbox worker ingress is unavailable"));
    assert_eq!(returned.info().unwrap(),before);
    assert_eq!(returned.receipt("before-builder").unwrap(),Some(receipt.clone()));
    locked(&path);
    returned.execute(&command("after-driver-failure","after-driver-session")).unwrap();
    drop(returned);
    let reopened=Store::open(&path,GENERATION).unwrap();
    assert_eq!(reopened.info().unwrap().generation,GENERATION);
    assert_eq!(reopened.receipt("before-builder").unwrap(),Some(receipt));
    assert!(reopened.receipt("after-driver-failure").unwrap().is_some());
}

#[test]
fn legacy_public_builder_keeps_its_existing_error_and_store_drop_behavior(){
    for token in ["bad",TOKEN]{
        let (_root,path,store,receipt)=seeded();
        let error=match router_pair_with_sandbox_owner_adapter(store,token.into(),None,None,None,None,None,
            remote_worker::RemoteWorkerIngress::unavailable()){
            Ok(_)=>panic!("unavailable legacy composition accepted"),Err(error)=>error,
        };
        if token=="bad"{assert!(matches!(error,LabError::Invalid(_)));}
        else{assert!(matches!(error,LabError::Conflict(_)));}
        let reopened=Store::open(&path,GENERATION).unwrap();
        assert_eq!(reopened.receipt("before-builder").unwrap(),Some(receipt));
    }
}

fn request(path:&str,token:Option<&str>)->Request<Body>{
    let mut builder=Request::builder().uri(path);
    if let Some(token)=token{builder=builder.header(AUTHORIZATION,format!("Bearer {token}"));}
    builder.body(Body::empty()).unwrap()
}
async fn value(response:Response)->serde_json::Value{
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}
#[tokio::test]
async fn shared_success_path_preserves_owner_auth_worker_separation_and_one_store(){
    // Exercise the common successful builder with unavailable remote transport,
    // rather than forging a production Runtime just to make the owner driver.
    let (_root,path,store,receipt)=seeded();
    let pair=build_service_routers_preserving_store(store,TOKEN.into(),None,None,None,None,None,
        remote_worker::RemoteWorkerIngress::unavailable(),false,None,None).unwrap();
    let owner=pair.owner;let worker=pair.worker.0;
    for token in [None,Some("wrong-owner-token")]{
        let response=owner.clone().oneshot(request("/v2/info",token)).await.unwrap();
        assert_eq!(response.status(),StatusCode::UNAUTHORIZED);
    }
    let response=owner.clone().oneshot(request("/v2/info",Some(TOKEN))).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(value(response).await["generation"],GENERATION);
    let response=owner.clone().oneshot(request("/v2/receipts/before-builder",Some(TOKEN))).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(value(response).await,serde_json::to_value(receipt.clone()).unwrap());
    let response=worker.clone().oneshot(request("/v2/info",Some(TOKEN))).await.unwrap();
    assert_eq!(response.status(),StatusCode::NOT_FOUND);
    locked(&path);drop(owner);locked(&path);drop(worker);
    let reopened=Store::open(&path,GENERATION).unwrap();
    assert_eq!(reopened.receipt("before-builder").unwrap(),Some(receipt));
}
