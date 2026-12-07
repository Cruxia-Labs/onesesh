//! Authenticated private command endpoint for the held CPU preflight and its original results.
use crate::*;
use lab_store::olmo_path_supervisor::Management;

#[derive(Clone)]
struct Control{
    store: Arc<Mutex<Store>>,
    manager:Arc<Management>,
}

pub(crate) fn routes(store:Arc<Mutex<Store>>,manager:Arc<Management>,token:Arc<Vec<u8>>)->Router{
    Router::new()
        .route("/v2/olmo/path/commands",post(step))
        .route("/v2/olmo/path/status",get(status))
        .route("/v2/olmo/path/funding",post(funding))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn(move |request:Request,next:Next|{
            let token=token.clone();
            async move{
                if request.headers().get_all(AUTHORIZATION).iter().count()!=1 ||
                    !owner_bearer_authorized(request.headers(),&token){
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                next.run(request).await
            }
        }))
        .layer(middleware::map_response(records::no_store))
        .with_state(Control{store,manager})
}

async fn step(State(sc):State<Control>,body:Bytes)->Result<Json<serde_json::Value>,ApiError>{
    let env:Envelope=serde_json::from_slice(&body).map_err(|_|ApiError(LabError::Invalid("Malformed OLMo command".into())))?;
    let verified=tokio::task::spawn_blocking(move||{
        let mut store=sc.store.lock().map_err(|_|LabError::Storage("Coordinator lock unavailable".into()))?;
        store.execute_olmo_path(&sc.manager,&env)
    }).await.map_err(|_|ApiError(LabError::Storage("OLMo command task interrupted".into())))??;
    Ok(Json(verified))
}


async fn status(State(sc):State<Control>)->Result<Json<serde_json::Value>,ApiError>{
    let verified=tokio::task::spawn_blocking(move||{
        let store=sc.store.lock().map_err(|_|LabError::Storage("Coordinator lock unavailable".into()))?;
        let mut view=store.olmo_path_status(&sc.manager)?;
        if sc.manager.has_tranche(){view["funding"]=store.olmo_tranche_status(&sc.manager)?;}
        Ok::<_,LabError>(view)
    }).await.map_err(|_|ApiError(LabError::Storage("Private CPU status interrupted".into())))??;
    Ok(Json(verified))
}

async fn funding(State(sc):State<Control>,body:Bytes)->Result<Json<serde_json::Value>,ApiError>{
    let command:Envelope=serde_json::from_slice(&body).map_err(|_|ApiError(LabError::Invalid("Malformed funding envelope".into())))?;
    let result=tokio::task::spawn_blocking(move||{
        let mut store=sc.store.lock().map_err(|_|LabError::Storage("Coordinator lock unavailable".into()))?;
        store.release_olmo_tranche(&sc.manager,&command)
    }).await.map_err(|_|LabError::Storage("Funding command task interrupted".into()))??;
    Ok(Json(result))
}
