use lab_store::olmo_path_supervisor::Management;
use std::sync::Mutex;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivatePlan {
    funding_reopen: Option<Pin>,
    schema:String, original_startup:Pin, stopped_cut:Pin, management:Pin, archive_recovery:Pin,
}
pub struct PathPrivate {
    pub address:SocketAddr,
    pub owner:axum::Router,
    store:Arc<Mutex<Store>>, manager:Arc<Management>, token:String, old:Selection,
    private_pin:String, verifier:FixedOperationalVerifier,
}
fn canonical<T:serde::de::DeserializeOwned>(raw:&[u8])->Result<T,LabError>{
    let v=lab_core::decode_record_json(raw)?;
    if lab_core::canonical_record_bytes(&v)?!=raw {return Err(invalid());}
    serde_json::from_value(v).map_err(|_|invalid())
}
pub fn path_private(fields:&BTreeMap<String,String>)->Result<PathPrivate,LabError>{
    selected(PATH_MODE,fields)?;
    crate::worker_tls::refuse_unused_activation()?;
    let selected=Pin{path:PathBuf::from(&fields[CONFIG]),sha256:fields[CONFIG_SHA].clone()};
    let cfg:PrivatePlan=canonical(&selected.manager_read(16384)?)?;
    if cfg.schema!=(if cfg.funding_reopen.is_some() {"olmo-paused-path-manager/3"} else {"olmo-paused-path-manager/2"}) ||
        cfg.original_startup.sha256!="f0ce909fa0f014727229c75349ad301de124abbb45e1611627be7b2b4a86c8b9" ||
        cfg.management.sha256!=lab_core::olmo_path_operation::FOURTH_PROFILE ||
        cfg.stopped_cut.sha256!="a5084c30f02e5e548bedc01c1f903f155c44f590e2a16733189933826495f4cc" {return Err(invalid())}
    let original_cut:serde_json::Value=canonical(&cfg.stopped_cut.manager_read(65536)?)?;
    let raw=cfg.archive_recovery.manager_read(16384)?;
    let forward:ArchiveRecoveryCut=canonical(&raw)?;
    if forward.schema!="olmo-forward-archive-checkpoint/1" || forward.prior_cut_sha256!="a5084c30f02e5e548bedc01c1f903f155c44f590e2a16733189933826495f4cc" ||
       forward.owner_decision_sha256!="4f5c1c262d42eff505ae8ee6a4c8b9788e2c3b2dc5781a9b6d476e28b0216f33" || forward.journals["canonical_plan_sha256"]!="32760eeb31861f0775506e9f6cc86bd5548c0f1deaa94363daa9157c3675d40f"
       || forward.database_sha256!="826c672cd7f861db4989e1c8852fb66be6082b9e9de447bf93371af021a37cdb" {return Err(invalid())}
    let mut cut=original_cut;
    cut["checkpoint"]["preparation_name_recovery"]["followup"]=forward.bootstrap;
    cut["checkpoint"]["journals"]=forward.journals;
    cut["checkpoint"]["database"]["database_sha256"]=serde_json::json!(forward.database_sha256);
    cut["successor_store_sha256"]=serde_json::json!(forward.successor_store_sha256);
    let receipts=cut["receipts"].as_object().ok_or_else(invalid)?;
    let expected=["claim","close","inspector","opening","start","submission","attribute_failure","enroll","bind_campaign","consume_cpu","bind_cpu","v2_attribute_failure","v2_enroll","v2_bind_campaign","v2_consume_cpu","v2_bind_cpu","v3_attribute_failure","v3_enroll","v3_bind_campaign","v3_consume_cpu","v3_bind_cpu"];
    if receipts.len()!=expected.len() || !expected.iter().all(|id|receipts.contains_key(*id)) ||
        cut["previous_cut_sha256"]!="4bd3134b7205b9f027995451446d74dc795fccb174cc3479d9ea7cd1cf54b125" || cut["failed_cpu_capture_sha256"]!=lab_core::olmo_path_operation::THIRD_CAPTURE ||
        receipts["v3_bind_cpu"]["sequence"]!=1477 || receipts["v3_bind_cpu"]["head"]!=lab_core::olmo_path_operation::THIRD_BOUND_HEAD || receipts["v2_bind_cpu"]["sequence"]!=1472 || receipts["v2_bind_cpu"]["head"]!=lab_core::olmo_path_operation::SECOND_BOUND_HEAD || receipts["bind_cpu"]["sequence"]!=1467 || receipts["bind_cpu"]["head"]!=lab_core::olmo_path_operation::SUCCESSOR_CUT {
        return Err(invalid())
    }
    let old_bytes=cfg.original_startup.manager_read(256*1024)?;
    let old_doc:serde_json::Value=canonical(&old_bytes)?;
    if check_destination_schema(&old_doc)? != Destination::Remaining {return Err(invalid())}
    let old:Selection=serde_json::from_value(old_doc).map_err(|_|invalid())?;
    let reopen: Option<FundingReopen> = cfg.funding_reopen.as_ref()
        .map(|pin| canonical(&pin.manager_read(131072)?)).transpose()?;
    let funding_pin = reopen.as_ref().map(|r| &r.funding);
    let mut manager=Management::load(&cfg.management.path,&cfg.management.sha256)?;
    if let Some(pin)=funding_pin {
        let bytes=pin.manager_read(8192)?;
        manager.authorize_tranche(&bytes)?;
    }
    let old_store=old.replacement_store.as_ref().ok_or_else(invalid)?;
    if !old.owner_listen.ip().is_loopback() || old.owner_listen.port()==0 || !old.database.is_absolute() ||
        old.generation!=manager.generation || cut["previous_store_sha256"]!=old_store.sha256 {return Err(invalid())}
    let (basis,bytes)=ReplacementStore::load(old_store,&old)?;
    let pin=old.replacement_role_window.as_ref().ok_or_else(invalid)?;
    let (first,authority)=remaining_selection(old.remaining_selection.as_ref().ok_or_else(invalid)?,pin)?;
    let grant=load_epoch_grant(basis.successor_epoch.as_ref(),old.successor_authority.as_ref(),&first)?.ok_or_else(invalid)?;
    let epoch=basis.successor_epoch.ok_or_else(invalid)?;
    let mut full:serde_json::Value=canonical(&bytes)?;
    full["checkpoint"]=cut["checkpoint"].clone();
    let previous = lab_core::canonical_record_bytes(&full)?;
    if cut["successor_store_sha256"] != sagrada_lab::sha256(&previous) {
        return Err(invalid());
    }
    if let Some(next) = &reopen {
        next.apply(&mut cut, &cfg.archive_recovery.sha256)?;
        full["checkpoint"] = cut["checkpoint"].clone();
    }
    let complete=lab_core::canonical_record_bytes(&full)?;
    let actual=sagrada_lab::sha256(&complete);
    let checkpoint:GpuDiskCheckpoint=serde_json::from_value(cut["checkpoint"].clone()).map_err(|_|invalid())?;
    let tip=checkpoint.database.tip.clone();
    if tip.generation!=manager.generation || manager.predecessor_sha256!=lab_core::olmo_path_operation::THIRD_BOUND_HEAD
        || (reopen.is_none() && (tip.sequence!=1477 || tip.head!=manager.predecessor_sha256)) {return Err(invalid());}
    let mut store=Store::open_olmo_gpu_campaign_continuation(basis.storage,basis.enrollment,checkpoint,
        Some((epoch,&first.sha256,&grant)),Some(authority))?;
    let paused_version = match (tip.sequence,reopen.as_ref().is_some_and(|s|s.closed_window.is_some())) {(1490,true)=>292,(_,true)=>290,_=>288};
    if store.info()?!=tip || store.entity("lab:control")?.is_none_or(|r|r.version!=paused_version || r.data!=serde_json::json!({"paused":true})){return Err(invalid());}
    for row in cut["receipts"].as_object().ok_or_else(invalid)?.values(){
        let id=row["command_id"].as_str().ok_or_else(invalid)?;
        if serde_json::to_value(store.receipt(id)?).map_err(|_|invalid())?!=*row{return Err(invalid());}
    }
    old.operational_verifier.read(1024*1024)?;
    let verifier=FixedOperationalVerifier::load_olmo_role_replacement(&old.operational_verifier.path)?;
    if verifier.configuration_sha256()!=old.operational_verifier.sha256 || verifier.document_sha256()!=manager.plan.source_activation{return Err(invalid());}
    let verifier=verifier.bind_replacement_store(&store,&complete,&actual)?;
    if manager.has_tranche(){store.enable_olmo_tranche(&manager)?;}
    let token=crate::read_token(&old.owner_token_file)?;
    if !crate::valid_private_service_token(&token){return Err(invalid());}
    let manager=Arc::new(manager);let store=Arc::new(Mutex::new(store));
    let owner=crate::olmo_path_api::routes(store.clone(),manager.clone(),Arc::new(token.as_bytes().to_vec()));
    Ok(PathPrivate{address:old.owner_listen,owner,store,manager,token,old,private_pin:selected.sha256,verifier})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachedGpu {
    schema:String, private_selection_sha256:String, coordinator_pid:u32, coordinator_start_ticks:u64,
    window:lab_core::olmo_path_window::Window,
    role_window:lab_store::activation::FilePin, bus:Bus, receivers:BTreeMap<olmo::Role,Service>,
    lightsail_translation:LightsailRoute, lightsail_report_host:Pin,
}
impl PathPrivate {
    fn manager_socket(&self)->Result<PathBuf,LabError>{
        let pid=std::process::id();
        let ticks=NativeCheckpointSocket::observe_start_ticks(pid as i32)?;
        Ok(PathBuf::from("/run/research-lab-olmo-campaign").join(format!("path-{pid}-{ticks}.sock")))
    }
    pub fn gpu_announced(&self)->Result<bool,LabError>{
        let ready=self.store.lock().map_err(|_|invalid())?.private_path_ready(&self.manager)?;
        if !ready{return Ok(false);}
        let path=self.manager_socket()?;
        match std::fs::symlink_metadata(&path){
            Ok(m)=> {use std::os::unix::fs::{FileTypeExt,MetadataExt};
                if !m.file_type().is_socket() || m.uid()!=0 || m.nlink()!=1 || m.mode()&0o7777!=0o660 {return Err(invalid())}Ok(true)}
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),_=>Err(invalid())
        }
    }
    /// Called after the loopback preparation API finishes its in-flight requests.
    pub fn take_owner(&mut self)->axum::Router{std::mem::take(&mut self.owner)}
    pub fn attach(self)->Result<Startup,LabError>{
        let sock=self.manager_socket()?;
        let (mut handles,hash)=super::path_fds::receive(&sock)?;
        let pin=Pin{path:sock.parent().ok_or_else(invalid)?.join(format!("gpu-window-{hash}.json")),sha256:hash};
        let s:AttachedGpu=canonical(&pin.manager_read(256*1024)?)?;
        let pid=std::process::id();
        if s.schema!="olmo-attach-corrected-path/1" || s.private_selection_sha256!=self.private_pin ||
            (s.coordinator_pid,s.coordinator_start_ticks)!=(pid,NativeCheckpointSocket::observe_start_ticks(pid as i32)?) ||
            s.receivers.keys().copied().collect::<BTreeSet<_>>()!=olmo::ROLES.into_iter().collect(){return Err(invalid());}
        let mut store=Arc::try_unwrap(self.store).map_err(|_|invalid())?.into_inner().map_err(|_|invalid())?;
        store.prepare_path_window(&self.manager,s.window.clone(),&s.role_window)?;
        let listener=handles.take_worker_listener(self.old.tls_listen)?;
        let config=handles.take_private(InputRole::WorkerTlsConfig,&self.old.tls_config_sha256)?;
        let key=handles.take_private(InputRole::WorkerTlsKey,&self.old.tls_key_sha256)?;
        if !handles.remaining_roles().is_empty(){return Err(invalid());}
        let mut tls=crate::worker_tls::PreparedWorkerTls::prepare_named(listener,Arc::new(NamedTlsCustody::new(config,key)?))?;
        let host=s.lightsail_report_host.manager_read(8192)?;
        let machine=crate::worker_tls::manager_read(std::path::Path::new("/etc/machine-id"),33)?;
        let enrolled=lab_store::sandbox::olmo_listener::EnrolledReportHost::from_manager_record(&host,std::str::from_utf8(&machine).map_err(|_|invalid())?)?;
        let mut units=BTreeSet::new();let mut pids=BTreeSet::new();let mut sockets=BTreeSet::new();
        let bus=collection_bus(&s.bus)?;
        let receivers=s.receivers.into_iter().map(|(role,svc)|campaign_receiver(role,svc,&bus,&mut units,&mut pids,&mut sockets)).collect::<Result<Vec<_>,_>>()?;
        store.check_olmo_startup_receivers(&receivers)?;
        tls.qualify_olmo_route_for_host(&mut store,Some(s.lightsail_translation.load(true)?),Some(&enrolled))?;
        let broker=lab_store::replacement_storage::cloud_fence::RoleFenceBroker::open(s.role_window)?;
        let pair=crate::olmo_campaign_pair(store,self.token,self.verifier,receivers,Some(Arc::new(broker))).map_err(|e|e.into_parts().1)?;
        Ok(Startup{owner_listen:self.address,pair,tls})
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveRecoveryCut{schema:String, prior_cut_sha256:String,owner_decision_sha256:String,
        database_sha256:String,journals:serde_json::Value,bootstrap:serde_json::Value,successor_store_sha256:String}

include!("olmo_funding_reopen.inc");
