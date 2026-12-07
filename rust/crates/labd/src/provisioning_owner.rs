//! Closed owner-only provisioning actions. No raw proof/secret upload, callback,
//! implicit enrollment, SDK poll, worker route or second accounting ledger.
use crate::{science,with_store_value,ApiError,AppState,provisioning_adapter::{ProvisioningAdapter,MutationCapture,MutationAdmission,ReadAdmission}};
use axum::{body::Bytes,extract::{rejection::BytesRejection,Extension,State},http::{HeaderMap,HeaderValue},routing::{get,post},Json,Router};
use lab_core::{Envelope,LabError,reserved_paid as core};
use lab_store::{Store,Receipt,activation::FixedOperationalVerifier,reserved_paid::Admission,
    provisioning::{ProvisioningSender,ProvisioningRegistryCredential,ProvisioningReport,AcquiredProvisioningSourceView},
    provisioning_cost::FixedCostPolicyVerifier};
use serde::Deserialize;
use std::{collections::BTreeMap,sync::{Arc,Mutex,Weak}};
use tokio::sync::{oneshot,Semaphore,OwnedSemaphorePermit};
const PENDING:usize=8;
fn invalid(s:&str)->LabError{LabError::Invalid(s.into())}
fn conflict(s:&str)->LabError{LabError::Conflict(s.into())}
fn unavailable()->LabError{LabError::Storage("provisioning action unresolved; inspect retained state".into())}
fn field(c:&Envelope,name:&str)->Result<String,LabError>{let value=c.payload.get(name).and_then(serde_json::Value::as_str).ok_or_else(||invalid("provisioning command identity missing"))?;lab_core::validate_id(value)?;Ok(value.into())}
fn retained(store:&Store,c:&Envelope)->Result<Option<Receipt>,LabError>{lab_core::validate_envelope(c)?;let r=store.receipt(&c.command_id)?;if r.as_ref().is_some_and(|r|lab_core::request_hash(c).ok().as_ref()!=Some(&r.request_hash)){return Err(conflict("provisioning command ID binds a different request"));}Ok(r)}

struct FlightGuard {driver:Weak<ProvisioningOwnerDriver>,command_id:String}
impl Drop for FlightGuard {fn drop(&mut self){if let Some(driver)=self.driver.upgrade(){if let Ok(mut flights)=driver.flights.lock(){flights.remove(&self.command_id);}}}}
struct Work {flight:FlightGuard,rpc:OwnedSemaphorePermit,pending:OwnedSemaphorePermit}
struct Candidate {source_command_id:String,report:ProvisioningReport,original_command:Mutex<Option<Envelope>>,_flight:FlightGuard,_pending:OwnedSemaphorePermit}
/// Constructed only by explicit trusted startup with the same actual sender.
/// The policy is deliberately inspected freshly for every explicit enrollment.
pub struct ProvisioningOwnerDriver {sender:Arc<ProvisioningSender>,adapter:Arc<ProvisioningAdapter>,credential:Option<Arc<ProvisioningRegistryCredential>>,
    source_view:AcquiredProvisioningSourceView,rpc:Arc<Semaphore>,pending:Arc<Semaphore>,flights:Mutex<BTreeMap<String,String>>,candidates:Mutex<BTreeMap<String,Arc<Candidate>>>}
impl ProvisioningOwnerDriver {
    pub fn new(sender:Arc<ProvisioningSender>,operational:Arc<FixedOperationalVerifier>,credential:Option<Arc<ProvisioningRegistryCredential>>)->Result<Arc<Self>,LabError>{
        if let Some(c)=&credential{c.check_held()?;}let source_view=sender.acquired_source_view();
        Ok(Arc::new(Self{adapter:Arc::new(ProvisioningAdapter::new(sender.clone(),operational)),sender,credential,source_view,rpc:Arc::new(Semaphore::new(1)),pending:Arc::new(Semaphore::new(PENDING)),flights:Mutex::new(BTreeMap::new()),candidates:Mutex::new(BTreeMap::new())}))
    }
    pub fn source_metadata(&self)->AcquiredProvisioningSourceView{self.source_view.clone()}
    fn begin(self:&Arc<Self>,c:&Envelope)->Result<Work,LabError>{
        let hash=lab_core::request_hash(c)?;let mut flights=self.flights.lock().map_err(|_|unavailable())?;
        if let Some(old)=flights.get(&c.command_id){return Err(if old==&hash{conflict("provisioning command is in flight; inspect receipt")}else{conflict("provisioning command ID binds a different in-flight request")});}
        let rpc=self.rpc.clone().try_acquire_owned().map_err(|_|conflict("provisioning SDK lane occupied"))?;
        let pending=self.pending.clone().try_acquire_owned().map_err(|_|conflict("provisioning retained report capacity occupied"))?;
        flights.insert(c.command_id.clone(),hash);Ok(Work{flight:FlightGuard{driver:Arc::downgrade(self),command_id:c.command_id.clone()},rpc,pending})
    }
    async fn retain_and_collect(self:Arc<Self>,state:AppState,source:Receipt,report:ProvisioningReport,work:Work)->Result<Receipt,LabError>{
        let source_command_id=source.command_id.clone();let bound_source=source_command_id.clone();
        let report=with_store_value(state.clone(),move|store|store.bind_provisioning_report(&bound_source,report)).await.map_err(|e|e.0)?;
        let id=report.observation_id().to_owned();let Work{flight,rpc,pending}=work;drop(rpc);
        let candidate=Arc::new(Candidate{source_command_id,report,original_command:Mutex::new(None),_flight:flight,_pending:pending});
        {let mut candidates=self.candidates.lock().map_err(|_|unavailable())?;if candidates.contains_key(&id){return Err(conflict("provisioning observation already has retained source"));}candidates.insert(id.clone(),candidate.clone());}
        self.commit(state,None,candidate).await
    }
    async fn commit(&self,state:AppState,supplied:Option<Envelope>,candidate:Arc<Candidate>)->Result<Receipt,LabError>{
        let captured=candidate.clone();let receipt=with_store_value(state,move|store|{
            if let Some(c)=&supplied {if let Some(r)=retained(store,c)?{return Ok(r);}}
            else {let saved=captured.original_command.lock().map_err(|_|unavailable())?;if let Some(c)=saved.as_ref(){if let Some(r)=retained(store,c)?{return Ok(r);}}}
            let expected=store.provisioning_collection_command(&captured.source_command_id,&captured.report)?;
            let command=if let Some(c)=supplied {if c.command_type!="reserved_paid.observe"||c.payload!=expected.payload{return Err(invalid("provisioning collection does not select retained report"));}c}else{expected};
            // Only an uncommitted command can receive fresh comparison versions.
            // Keep its exact last request for any later receipt lookup/retry.
            *captured.original_command.lock().map_err(|_|unavailable())?=Some(command.clone());
            store.record_provisioning_report(&command,&captured.report)
        }).await.map_err(|e|e.0)?;
        self.candidates.lock().map_err(|_|unavailable())?.remove(candidate.report.observation_id());Ok(receipt)
    }
    async fn cleanup_retained(&self,state:AppState,command:Envelope,receipt:Receipt)->Result<Receipt,LabError>{
        let id=field(&command,"observation_id")?;let candidate=self.candidates.lock().map_err(|_|unavailable())?.get(&id).cloned();
        if let Some(candidate)=candidate{let captured=candidate.clone();let expected=receipt.clone();with_store_value(state,move|store|{
            let found=store.verify_provisioning_collection_receipt(&command,&captured.source_command_id,&captured.report)?;if found!=expected{return Err(conflict("provisioning retained receipt changed"));}Ok(())
        }).await.map_err(|e|e.0)?;
            let mut candidates=self.candidates.lock().map_err(|_|unavailable())?;if candidates.get(&id).is_some_and(|current|Arc::ptr_eq(current,&candidate)){candidates.remove(&id);}
        }Ok(receipt)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunRequest {command:Envelope,registry_secret_observation_id:Option<String>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRequest {command:Envelope,last_entry_id:String}

pub(crate) fn routes(driver:Arc<ProvisioningOwnerDriver>)->Router<AppState>{routes_for(Some(driver))}
fn routes_for(driver:Option<Arc<ProvisioningOwnerDriver>>)->Router<AppState>{Router::new()
    .merge(olmo_source_routes())
    .route("/v2/provisioning/olmo/image/{observation_id}",get(olmo_image))
    .route("/v2/provisioning/source",get(source))
    .route("/v2/provisioning/commands",post(commands))
    .route("/v2/provisioning/run",post(run))
    .route("/v2/provisioning/read",post(read))
    .route("/v2/provisioning/collect",post(collect))
    .layer(Extension(driver))}

fn olmo_source_routes()->Router<AppState>{
    #[cfg(target_os="linux")]
    {Router::new().route("/v2/provisioning/olmo/publication/{attempt_id}",get(olmo_publication))
        .route("/v2/provisioning/olmo/app",get(olmo_app))
        .route("/v2/provisioning/olmo/image-archive",post(olmo_image_archive))
        .route("/v2/provisioning/olmo/image-cpu",post(olmo_image_cpu))
        .route("/v2/provisioning/olmo/image-status",post(olmo_image_status))}
    #[cfg(not(target_os="linux"))]
    {Router::new()}
}
#[cfg(target_os="linux")]
async fn olmo_image_cpu(
    State(state): State<AppState>,
    Extension(driver): Extension<Option<Arc<ProvisioningOwnerDriver>>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    configured(driver)?;
    let command: Envelope = science::parse(&headers, body)?;
    Ok(Json(with_store_value(state, move |store| {
        store.supervised_olmo_image_cpu(&command)
    }).await?))
}

#[cfg(target_os="linux")]
async fn olmo_image_archive(
    State(state): State<AppState>,
    Extension(driver): Extension<Option<Arc<ProvisioningOwnerDriver>>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    configured(driver)?;
    let command: Envelope = science::parse(&headers, body)?;
    lab_core::validate_envelope(&command)?;
    lab_core::olmo_import_archive::validate(&command)?;
    let response = with_store_value(state, move |s| s.supervised_olmo_import_archive(&command)).await?;
    Ok(Json(response))
}

#[cfg(target_os="linux")]
async fn olmo_image_status(State(state):State<AppState>,Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>,headers:HeaderMap,body:Result<Bytes,BytesRejection>) -> Result<Json<serde_json::Value>,ApiError>{
    configured(driver)?;
    let c:Envelope=science::parse(&headers,body)?;
    lab_core::validate_envelope(&c)?;
    lab_core::olmo_import_status::validate(&c)?;
    let response=with_store_value(state,move |s| s.supervised_olmo_import_status(&c)).await?;
    Ok(Json(serde_json::to_value(response).map_err(|_|unavailable())?))
}
#[cfg(target_os="linux")]
async fn olmo_app(State(state):State<AppState>,Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>)->Result<Json<serde_json::Value>,ApiError>{
    configured(driver)?;
    Ok(Json(with_store_value(state,|s|s.olmo_import_app()).await?))
}
#[cfg(target_os="linux")]
async fn olmo_publication(State(state):State<AppState>,Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>,axum::extract::Path(id):axum::extract::Path<String>)->Result<Json<serde_json::Value>,ApiError>{
    configured(driver)?;
    lab_core::validate_id(&id)?;
    Ok(Json(with_store_value(state,move|s| {
        let publication=s.olmo_published_registry_source(&id)?;
        Ok(serde_json::json!({"attempt_id":id,"publication":publication}))
    }).await?))
}
async fn olmo_image(State(state):State<AppState>,Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>,axum::extract::Path(id):axum::extract::Path<String>)->Result<Json<serde_json::Value>,ApiError>{
    configured(driver)?;
    lab_core::validate_id(&id)?;
    Ok(Json(with_store_value(state,move|s|{
        s.olmo_image_receipt(&id)
    }).await?))
}
fn configured(driver:Option<Arc<ProvisioningOwnerDriver>>)->Result<Arc<ProvisioningOwnerDriver>,LabError>{driver.ok_or_else(||conflict("provisioning capability is not configured"))}
async fn source(Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>)->Result<Json<AcquiredProvisioningSourceView>,ApiError>{Ok(Json(configured(driver)?.source_metadata()))}
async fn commands(State(state):State<AppState>,Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>,headers:HeaderMap,body:Result<Bytes,BytesRejection>)->Result<Json<Receipt>,ApiError>{
    let c:Envelope=science::parse(&headers,body)?;lab_core::validate_envelope(&c)?;
    if !matches!(c.command_type.as_str(),"reserved_paid.enroll"|"reserved_paid.revoke"){return Err(invalid("provisioning commands allow only explicit enroll/revoke").into());}
    let selected=c.clone();let admission=with_store_value(state.clone(),move|s|s.reserved_paid_admission(&selected)).await?;
    let snapshot=match admission{Admission::Retained(r)=>return Ok(Json(r)),Admission::Pending(s)=>s};
    let driver=configured(driver)?;let slot=state.science_slots.clone().try_acquire_owned().map_err(|_|conflict("provisioning policy verification capacity occupied"))?;
    let verified=if c.command_type=="reserved_paid.enroll" {
        let sha=c.payload.get("enrollment_sha256").and_then(serde_json::Value::as_str).ok_or_else(||invalid("paid enrollment identity missing"))?.to_owned();
        let (artifacts,context)=with_store_value(state.clone(),|s|Ok((s.artifacts(),s.capture_cost_qualification()?))).await?;let sender=driver.sender.clone();
        tokio::task::spawn_blocking(move||{let _slot=slot;let raw=artifacts.read(&sha).map_err(|_|unavailable())?;let document:core::EnrollmentDocument=serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(|_|invalid("paid enrollment record refused"))?;
            if core::digest(&document)?!=sha{return Err(invalid("paid enrollment bytes differ"));}
            let installed=FixedCostPolicyVerifier::inspect_installed(sender)?;let policy=installed.qualify_captured(&document,context)?;snapshot.verify_enrollment(&policy)
        }).await.map_err(|_|unavailable())??
    }else{tokio::task::spawn_blocking(move||{let _slot=slot;snapshot.verify_revocation()}).await.map_err(|_|unavailable())??};
    Ok(Json(with_store_value(state,move|s|s.execute_reserved_paid(verified)).await?))
}
fn response(receipt:Receipt)->Result<(HeaderMap,Json<Receipt>),LabError>{let mut headers=HeaderMap::new();let id=Store::provisioning_observation_id(&receipt)?;headers.insert("x-provisioning-observation-id",HeaderValue::from_str(&id).map_err(|_|unavailable())?);Ok((headers,Json(receipt)))}
async fn run(State(state):State<AppState>,Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>,headers:HeaderMap,body:Result<Bytes,BytesRejection>)->Result<(HeaderMap,Json<Receipt>),ApiError>{
    let input:RunRequest=science::parse(&headers,body)?;lab_core::validate_envelope(&input.command)?;if input.command.command_type!="attempt.consume_start"{return Err(invalid("provisioning run requires original consume command").into());}field(&input.command,"attempt_id")?;field(&input.command,"worker_id")?;
    if let Some(id)=&input.registry_secret_observation_id{lab_core::validate_id(id)?;}
    let replay=input.command.clone();let registry=input.registry_secret_observation_id.clone();if let Some(r)=with_store_value(state.clone(),move|s|{let receipt=retained(s,&replay)?;if receipt.is_some(){s.capture_selected_provisioning_preparation(&field(&replay,"attempt_id")?,registry.as_deref())?;}Ok(receipt)}).await?{return Ok(response(r)?);}
    let driver=configured(driver)?;let work=driver.begin(&input.command)?;let (send,receive)=oneshot::channel();
    // Server owns the whole single action before consumption. Losing HTTP does
    // not drop a freshly consumed permit, source report or its commit attempt.
    tokio::spawn(async move{run_owned(state,driver,input,work,send).await;});
    response(receive.await.map_err(|_|unavailable())??).map_err(Into::into)
}
async fn run_owned(state:AppState,driver:Arc<ProvisioningOwnerDriver>,input:RunRequest,work:Work,reply:oneshot::Sender<Result<Receipt,LabError>>){
    let mut reply=Some(reply);let result:Result<(),LabError>=async{
        let attempt=field(&input.command,"attempt_id")?;let registry=input.registry_secret_observation_id;let snapshot=with_store_value(state.clone(),move|s|s.capture_selected_provisioning_preparation(&attempt,registry.as_deref())).await.map_err(|e|e.0)?;
        let sender=driver.sender.clone();let credential=driver.credential.clone();let prepared=tokio::task::spawn_blocking(move||sender.prepare_selected(snapshot,credential.as_deref())).await.map_err(|_|unavailable())??;
        let adapter=driver.adapter.clone();let selected=input.command.clone();let captured=with_store_value(state.clone(),move|s|adapter.capture_consume(s,&selected,prepared)).await.map_err(|e|e.0)?;
        let verified=match captured {MutationCapture::Retained(r)=>{if let Some(send)=reply.take(){let _=send.send(Ok(r));}return Ok(());},MutationCapture::Pending(snapshot)=>tokio::task::spawn_blocking(move||snapshot.verify()).await.map_err(|_|unavailable())??};
        let adapter=driver.adapter.clone();let admitted=with_store_value(state.clone(),move|s|adapter.consume(s,verified)).await.map_err(|e|e.0)?;
        let (receipt,pending)=match admitted{MutationAdmission::Retained(r)=>{if let Some(send)=reply.take(){let _=send.send(Ok(r));}return Ok(());},MutationAdmission::Fresh{receipt,pending}=>(receipt,pending)};
        if let Some(send)=reply.take(){let _=send.send(Ok(receipt.clone()));}
        let report=tokio::task::spawn_blocking(move||pending.send()).await.map_err(|_|unavailable())??;driver.retain_and_collect(state,receipt,report,work).await?;Ok(())
    }.await;
    if let Err(error)=result {if let Some(send)=reply.take(){let _=send.send(Err(error));}else{eprintln!("labd: provisioning operation requires reconciliation; original holds and available evidence retained");}}
}
async fn read(State(state):State<AppState>,Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>,headers:HeaderMap,body:Result<Bytes,BytesRejection>)->Result<(HeaderMap,Json<Receipt>),ApiError>{
    let input:ReadRequest=science::parse(&headers,body)?;lab_core::validate_envelope(&input.command)?;if input.command.command_type!="reserved_paid.image_read_admit"||input.last_entry_id.len()>256{return Err(invalid("provisioning read requires exact bounded read command").into());}
    for key in ["attempt_id","read_id","original_observation_id"]{field(&input.command,key)?;}
    let replay=input.command.clone();if let Some(r)=with_store_value(state.clone(),move|s|retained(s,&replay)).await?{return Ok(response(r)?);}
    let driver=configured(driver)?;let work=driver.begin(&input.command)?;let (send,receive)=oneshot::channel();tokio::spawn(async move{read_owned(state,driver,input,work,send).await;});response(receive.await.map_err(|_|unavailable())??).map_err(Into::into)
}
async fn read_owned(state:AppState,driver:Arc<ProvisioningOwnerDriver>,input:ReadRequest,work:Work,reply:oneshot::Sender<Result<Receipt,LabError>>){
    let mut reply=Some(reply);let result:Result<(),LabError>=async{
        let original=field(&input.command,"original_observation_id")?;let read=field(&input.command,"read_id")?;let cursor=input.last_entry_id;let adapter=driver.adapter.clone();let snapshot=with_store_value(state.clone(),move|s|adapter.capture_image_read(s,&original,&read,&cursor)).await.map_err(|e|e.0)?;
        let adapter=driver.adapter.clone();let prepared=tokio::task::spawn_blocking(move||adapter.prepare_image_read(snapshot)).await.map_err(|_|unavailable())??;
        let adapter=driver.adapter.clone();let command=input.command;let admission=with_store_value(state.clone(),move|s|adapter.consume_image_read(s,&command,prepared)).await.map_err(|e|e.0)?;
        let (receipt,pending)=match admission{ReadAdmission::Retained(r)=>{if let Some(send)=reply.take(){let _=send.send(Ok(r));}return Ok(());},ReadAdmission::Fresh{receipt,pending}=>(receipt,pending)};
        if let Some(send)=reply.take(){let _=send.send(Ok(receipt.clone()));}let report=tokio::task::spawn_blocking(move||pending.send()).await.map_err(|_|unavailable())??;driver.retain_and_collect(state,receipt,report,work).await?;Ok(())
    }.await;if let Err(error)=result {if let Some(send)=reply.take(){let _=send.send(Err(error));}else{eprintln!("labd: provisioning read requires reconciliation; read debit and original holds retained");}}
}
async fn collect(State(state):State<AppState>,Extension(driver):Extension<Option<Arc<ProvisioningOwnerDriver>>>,headers:HeaderMap,body:Result<Bytes,BytesRejection>)->Result<Json<Receipt>,ApiError>{
    let c:Envelope=science::parse(&headers,body)?;lab_core::validate_envelope(&c)?;if c.command_type!="reserved_paid.observe"{return Err(invalid("provisioning collect accepts only observation command").into());}let id=field(&c,"observation_id")?;field(&c,"attempt_id")?;
    let replay=c.clone();if let Some(r)=with_store_value(state.clone(),move|s|retained(s,&replay)).await?{
        if let Some(driver)=driver {let task=tokio::spawn(async move{driver.cleanup_retained(state,c,r).await});return Ok(Json(task.await.map_err(|_|unavailable())??));}return Ok(Json(r));
    }
    let driver=configured(driver)?;let candidate=driver.candidates.lock().map_err(|_|unavailable())?.get(&id).cloned().ok_or_else(||conflict("provisioning typed report unavailable; no SDK resend is authorized"))?;
    // This task owns both commit and candidate/flight/pending cleanup even if
    // HTTP disappears after the SQLite writer has committed.
    let task=tokio::spawn(async move{driver.commit(state,Some(c),candidate).await});
    Ok(Json(task.await.map_err(|_|unavailable())??))
}

#[cfg(test)]
#[path="provisioning_owner_tests.rs"]
mod tests;
