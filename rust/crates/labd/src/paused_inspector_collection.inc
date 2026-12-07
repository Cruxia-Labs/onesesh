#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionPermit {
    schema: String,
    ready_sha256: String,
    egress_until_unix: u64,
}

fn collection_now() -> Result<u64,LabError> {
    Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|invalid())?.as_secs())
}

fn permit_lifetime(now:u64, until:u64, plan_end:u64) -> Result<(),LabError> {
    if until > plan_end || now.checked_add(15).is_none_or(|last| last>=until)
        || until.saturating_sub(now)>120 {
        return Err(LabError::Invalid("Collector permit has insufficient or unenrolled lifetime".into()));
    }
    Ok(())
}

fn permit_check(raw:&[u8], ready_sha:&str, now:u64, plan_end:u64) -> Result<u64,LabError> {
    let doc=lab_core::decode_record_json(raw)?;
    if lab_core::canonical_record_bytes(&doc)?!=raw {return Err(invalid());}
    let permit:CollectionPermit=serde_json::from_value(doc).map_err(|_|invalid())?;
    if permit.schema!="olmo-private-inspector-permit/1" || permit.ready_sha256!=ready_sha {
        return Err(LabError::Invalid("Different inspector permit".into()));
    }
    permit_lifetime(now,permit.egress_until_unix,plan_end)?;
    Ok(permit.egress_until_unix)
}

fn read_permit(path:&std::path::Path)->Result<Option<Vec<u8>>,LabError>{
    use std::os::unix::fs::MetadataExt;
    let before=match std::fs::symlink_metadata(path) {
        Ok(b)=>b, Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(_)=>return Err(invalid())
    };
    if !before.is_file() || before.mode() & 0o7777 != 0o444 || before.nlink()!=1 || before.uid()!=0 || before.gid()!=0 {
        return Err(LabError::Invalid("Different inspector permit custody".into()));
    }
    let raw=crate::worker_tls::manager_read(path,1024)?;
    let after=std::fs::symlink_metadata(path).map_err(|_|invalid())?;
    if (before.dev(),before.ino(),before.ctime(),before.ctime_nsec())!=(after.dev(),after.ino(),after.ctime(),after.ctime_nsec()){
        return Err(invalid());
    }
    Ok(Some(raw))
}

fn collection_permit(plan:&CollectionPlan,plan_sha:&str,selection_sha:&str,sender_sha:&str)->Result<u64,LabError>{
    use std::io::Write;
    let pid=std::process::id();
    let ticks=NativeCheckpointSocket::observe_start_ticks(pid as i32)?;
    let root=std::path::Path::new("/run/research-lab-olmo-campaign");
    let config=root.join(format!("{plan_sha}.{pid}.{ticks}.json"));
    let path=root.join(format!("{plan_sha}.{pid}.{ticks}.permit.json"));
    let check_selection=||->Result<(),LabError>{
        if sagrada_lab::sha256(&crate::worker_tls::manager_read(&config,256*1024)?)!=selection_sha
            || NativeCheckpointSocket::observe_start_ticks(pid as i32)?!=ticks {return Err(invalid());}
        collection_time(plan,collection_now()?)
    };
    check_selection()?;
    let ready=lab_core::canonical_record_bytes(&serde_json::json!({
        "schema":"olmo-private-inspector-ready/1","plan_sha256":plan_sha,"selection_sha256":selection_sha,
        "attempt_id":plan.original_stage.attempt_id,"closed_sequence":plan.close.sequence,"closed_head":plan.close.head,
        "collector_pid":pid,"collector_start_ticks":ticks,"sender_config_sha256":sender_sha,"plan_end_unix":plan.valid_until_unix_seconds
    }))?;
    if ready.len()>1024{return Err(invalid());}
    wait_collection_permit(&ready, plan.valid_until_unix_seconds, collection_now, ||read_permit(&path),
        |line|std::io::stderr().lock().write_all(line).map_err(|_|invalid()),
        || std::thread::sleep(std::time::Duration::from_millis(60)),
        check_selection)
}

fn wait_collection_permit(
    ready:&[u8],plan_end:u64,mut now:impl FnMut()->Result<u64,LabError>,
    mut read:impl FnMut()->Result<Option<Vec<u8>>,LabError>,mut report:impl FnMut(&[u8])->Result<(),LabError>,
    mut wait:impl FnMut(), guard:impl Fn()->Result<(),LabError>,
)->Result<u64,LabError>{
    let ready_sha=sagrada_lab::sha256(ready);
    if read()?.is_some(){return Err(LabError::Invalid("Inspector permit predates readiness".into()));}
    let mut line=ready.to_vec();line.push(b'\n');
    report(&line)?;
    let max_wait=std::time::Instant::now()+std::time::Duration::from_secs(300);
    loop {
        let start=now()?;
        if start.checked_add(15).is_none_or(|t|t>=plan_end) || std::time::Instant::now()>=max_wait{return Err(invalid());}
        if let Some(raw)=read()?{
            guard()?;
            return permit_check(&raw,&ready_sha,now()?,plan_end);
        }
        wait();
    }
}

// One supervised, collection-only invocation for an inspector already run by
// the closed campaign. No HTTP router, create permit, TLS input, or scheduler.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionSelection {
    schema: String,
    plan: serde_json::Value,
    inspector_receiver: Service,
    #[serde(default)]
    capture_origin: Option<lab_store::InspectorCaptureOrigin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionPlan {
    #[serde(default)] paged_reader: Option<lab_store::PagedReader>,
    #[serde(default)] archive_reader:Option<lab_store::PagedReader>,
    schema: String,
    original_startup: Pin,
    stopped_checkpoint: Pin,
    close: lab_store::Receipt,
    original_stage: olmo::StageUse,
    consumption: lab_store::Receipt,
    original_create_observation_sha256: String,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
}

fn collection_time(plan: &CollectionPlan, now: u64) -> Result<(), LabError> {
    // The existing enrolled terminal exchange has a 15-second outer deadline.
    if now < plan.valid_from_unix_seconds || now.checked_add(15).is_none_or(|end| end >= plan.valid_until_unix_seconds) {
        return Err(LabError::Invalid("Outside selected collection interval".into()));
    }
    Ok(())
}

fn inspect_plan(plan: &CollectionPlan) -> Result<(), LabError> {
    let stage = &plan.original_stage;
    let expected=match (&plan.paged_reader,&plan.archive_reader){(None,None)=>"olmo-closed-inspector-collection-plan/1",
        (Some(_),None)=>"olmo-closed-inspector-collection-plan/2",(None,Some(_))=>"olmo-closed-inspector-collection-plan/3",
        _=>return Err(invalid())};
    if plan.schema != expected
        || stage.role != olmo::Role::Inspector
        || stage.consumption_command_id != format!("olmo-probe-start-{}", stage.attempt_id)
        || plan.consumption.command_id != stage.consumption_command_id
        || plan.consumption.sequence >= plan.close.sequence
        || !plan.close.command_id.starts_with("olmo-epoch-")
        || !plan.close.command_id.ends_with("-close")
        || !plan.close.outcome["version"].as_u64().is_some_and(|v| v > 0)
        || plan.close.outcome != serde_json::json!({"entity_key":"lab:control", "version":plan.close.outcome["version"]})
    { return Err(invalid()); }
    lab_core::validate_digest(&plan.original_create_observation_sha256)?;
    lab_core::validate_digest(&stage.campaign_sha256)?;
    lab_core::validate_digest(&stage.activation_id)?;
    lab_core::validate_digest(&stage.request_sha256)?;
    lab_core::validate_id(&stage.attempt_id)?;
    Ok(())
}

fn original_collection_receipt(
    receipt: &lab_store::Receipt, stage: &olmo::StageUse,
) -> Result<(), LabError> {
    let result = receipt.outcome["result_sha256"].as_str().ok_or_else(invalid)?;
    lab_core::validate_digest(result)?;
    if receipt.command_id != format!("olmo-readback-{}", sagrada_lab::sha256(stage.consumption_command_id.as_bytes()))
        || receipt.outcome != serde_json::json!({"attempt_id":stage.attempt_id,"role":"inspector",
                "result_sha256":result,"physical_readback":true,"capacity_released":true,
                "holds_released":false,"settled":false,"dispatch_authorized":false})
    { return Err(invalid()); }
    Ok(())
}

fn require_terminal(store: &Store, plan: &CollectionPlan, receipt: &lab_store::Receipt) -> Result<(),LabError> {
    original_collection_receipt(receipt,&plan.original_stage)?;
    let id = olmo::stage_id(&plan.original_stage.campaign_sha256,olmo::Role::Inspector);
    let row = store.entity(&format!("olmo_stage_readback:{id}"))?.ok_or_else(invalid)?;
    let result: olmo::Readback = serde_json::from_value(row.data).map_err(|_|invalid())?;
    if row.version != 1 || result.stage != plan.original_stage || result.consumption_sequence != plan.consumption.sequence
        || receipt.outcome["result_sha256"] != result.result.sha256
        || result.result.size_bytes == 0 || result.witness.size_bytes == 0
        || store.receipt(&receipt.command_id)?.as_ref() != Some(receipt) {
        return Err(invalid());
    }
    Ok(())
}

fn require_paused_cut(store: &Store, plan: &CollectionPlan) -> Result<(), LabError> {
    let stage_id = olmo::stage_id(&plan.original_stage.campaign_sha256, olmo::Role::Inspector);
    let original = store.entity(&format!("olmo_stage_use:{stage_id}"))?.ok_or_else(invalid)?;
    let stage: olmo::StageUse = serde_json::from_value(original.data).map_err(|_|invalid())?;
    let create = store.entity(&format!("native_checkpoint_create_observation:{}", stage.attempt_id))?.ok_or_else(invalid)?;
    if create.version != 1 || create.data["response_bound"] != true
        || create.data["consumption_sequence"].as_u64() != Some(plan.consumption.sequence)
        || sagrada_lab::sha256(&lab_core::canonical_record_bytes(&create.data)?) != plan.original_create_observation_sha256
        || original.version != 1 || stage != plan.original_stage
        || store.receipt(&plan.close.command_id)?.as_ref() != Some(&plan.close)
        || store.receipt(&plan.consumption.command_id)?.as_ref() != Some(&plan.consumption)
        || !store.entity("lab:control")?.is_some_and(|row| row.kind == "lab" && Some(row.version) == plan.close.outcome["version"].as_u64() && row.data == serde_json::json!({"paused":true}))
    { return Err(LabError::Invalid("Original paused collection ownership differs".into())); }
    Ok(())
}

pub fn collect_paused(fields: &BTreeMap<String,String>, replay_only: bool) -> Result<lab_store::Receipt,LabError> {
    // Selection arrives from root after the process exists, binding the actual
    // process lifetime in the sender config. Only the static plan is approved.
    let digest = fields.get(WINDOW).filter(|_| fields.len()==1).ok_or_else(invalid)?;
    lab_core::validate_digest(digest)?;
    crate::worker_tls::refuse_unused_activation()?;
    let raw = selected_input(fields)?;
    let selection_sha = sagrada_lab::sha256(&raw);
    let document = lab_core::decode_record_json(&raw)?;
    if lab_core::canonical_record_bytes(&document)? != raw { return Err(invalid()); }
    let selection: CollectionSelection = serde_json::from_value(document).map_err(|_| invalid())?;
    if selection.schema != "olmo-closed-inspector-collection/1"
        || sagrada_lab::sha256(&lab_core::canonical_record_bytes(&selection.plan)?) != *digest
    { return Err(invalid()); }
    let plan: CollectionPlan = serde_json::from_value(selection.plan).map_err(|_| invalid())?;
    inspect_plan(&plan)?;
    if replay_only != selection.capture_origin.is_some() {return Err(invalid());}
    let old = plan.original_startup.manager_read(256*1024)?;
    let old_value = lab_core::decode_record_json(&old)?;
    if lab_core::canonical_record_bytes(&old_value)? != old || check_destination_schema(&old_value)? != Destination::Successor {
        return Err(invalid());
    }
    let old: Selection = serde_json::from_value(old_value).map_err(|_| invalid())?;
    let old_store = old.replacement_store.as_ref().ok_or_else(invalid)?;
    let (basis, _) = ReplacementStore::load(old_store, &old)?;
    let role_window = old.replacement_role_window.as_ref().ok_or_else(invalid)?;
    let grant = load_epoch_grant(basis.successor_epoch.as_ref(), old.successor_authority.as_ref(), role_window)?.ok_or_else(invalid)?;
    let epoch = basis.successor_epoch.ok_or_else(invalid)?;
    let checkpoint = plan.stopped_checkpoint.manager_read(1024 * 1024)?;
    let checkpoint_value = lab_core::decode_record_json(&checkpoint)?;
    if lab_core::canonical_record_bytes(&checkpoint_value)? != checkpoint { return Err(invalid()); }
    let checkpoint: GpuDiskCheckpoint = serde_json::from_value(checkpoint_value).map_err(|_| invalid())?;
    let before_private=checkpoint.journals.provider_journal_sha256.clone();
    let tip = checkpoint.database.tip.clone();
    if tip.generation != old.generation || plan.close.sequence > tip.sequence
        || basis.enrollment.policy_document["activation_sha256"] != plan.original_stage.activation_id
    { return Err(invalid()); }
    let mut store = Store::open_olmo_gpu_campaign_epoch(basis.storage,basis.enrollment,checkpoint,Some((epoch,&role_window.sha256,&grant)))?;
    if store.info()? != tip { return Err(invalid()); }
    require_paused_cut(&store, &plan)?;
    let stage = &plan.original_stage;
    let command = format!("olmo-readback-{}",sagrada_lab::sha256(stage.consumption_command_id.as_bytes()));
    if let Some(receipt) = store.receipt(&command)? {
        require_terminal(&store,&plan,&receipt)?;
        return Ok(receipt);
    }
    // Host manager supplies the rebased unit. The original role release and
    // deployment hash are independently enforced against this attempt by Store.
    let receipt=if let Some(origin)=selection.capture_origin.as_ref() {
        if origin.paged_reader!=plan.paged_reader || origin.archive_reader!=plan.archive_reader{return Err(invalid());}
        store.restore_paused_inspector_capture(&stage.attempt_id,origin)?
    } else {
        let bus=collection_bus(&old.bus)?;
        let sender_sha=selection.inspector_receiver.config.sha256.clone();
        let receiver=campaign_receiver(olmo::Role::Inspector,selection.inspector_receiver,&bus,&mut BTreeSet::new(),&mut BTreeSet::new(),&mut BTreeSet::new())?;
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|invalid())?.as_secs();
        collection_time(&plan,now)?;
        let origin=lab_store::InspectorCaptureOrigin {archive_reader:plan.archive_reader.clone(),paged_reader:plan.paged_reader.clone(),plan_sha256:digest.clone(),selection_sha256:selection_sha.clone(),
            sender_config_sha256:sender_sha.clone(),before_private_journal_sha256:before_private,
            before_private_publications:store.paused_inspector_capture_count()?,sender_peer:receiver.capture_peer()};
        store.capture_paused_inspector_terminal(&stage.attempt_id,&receiver,&origin,
            ||collection_permit(&plan,digest,&selection_sha,&sender_sha))?
    };
    require_terminal(&store,&plan,&receipt)?;
    let after = store.info()?;
    if tip.sequence.checked_add(1) != Some(receipt.sequence)
        || receipt.sequence != after.sequence || receipt.head != after.head || tip.generation != after.generation
    { return Err(invalid()); }
    require_paused_cut(&store,&plan)?;
    Ok(receipt)
}
#[cfg(test)]
mod paused_inspector_collection_tests {
    use super::*;
    use serde_json::json;

    fn plan() -> CollectionPlan {
        let pin = json!({"path":"/manager/generated","sha256":"a".repeat(64)});
        let stage = json!({"activation_id":"a".repeat(64),"campaign_sha256":"b".repeat(64),"role":"inspector",
            "execution_id":"exec_generated","attempt_id":"attempt_generated","worker_id":"olmo-worker-generated",
            "consumption_command_id":"olmo-probe-start-attempt_generated","request_sha256":"e".repeat(64)});
        let close = json!({"command_id":format!("olmo-epoch-{}-close","8".repeat(64)),"head":"1".repeat(64),
            "request_hash":"2".repeat(64),"sequence":11,"outcome":{"entity_key":"lab:control","version":4}});
        let start = json!({"command_id":stage["consumption_command_id"],"head":"3".repeat(64),"request_hash":"4".repeat(64),
            "sequence":7,"outcome":{}});
        serde_json::from_value(json!({"schema":"olmo-closed-inspector-collection-plan/1",
            "original_startup":pin,"stopped_checkpoint":pin,"close":close,"original_stage":stage,"consumption":start,
            "original_create_observation_sha256":"c".repeat(64),"valid_from_unix_seconds":100,"valid_until_unix_seconds":200})).unwrap()
    }

    #[test]
    fn closed_inspector_selection_rejects_mode_or_role_changes() {
        let fields = BTreeMap::from([(WINDOW.to_owned(),"1".repeat(64))]);
        assert!(selected(COLLECTION_MODE,&fields).unwrap());
        let mut more = fields.clone();
        more.insert(CONFIG.to_owned(),"/manager/other".to_owned());
        assert!(selected(COLLECTION_MODE,&more).is_err());
        assert!(selected(COLLECTION_MODE,&BTreeMap::new()).is_err());
        let mut p = plan();
        inspect_plan(&p).unwrap();
        p.original_stage.role = olmo::Role::Writer;
        assert!(inspect_plan(&p).is_err());
        let mut p = plan();
        p.consumption.sequence = p.close.sequence;
        assert!(inspect_plan(&p).is_err());
        let mut p = plan();
        p.close.command_id = p.close.command_id.replace("-close","-open");
        assert!(inspect_plan(&p).is_err());
    }

    #[test]
    fn closed_inspector_clock_covers_the_full_read_exchange() {
        let p=plan();
        assert!(collection_time(&p,99).is_err());
        collection_time(&p,100).unwrap();
        collection_time(&p,184).unwrap();
        assert!(collection_time(&p,185).is_err());
        assert!(collection_time(&p,u64::MAX).is_err());
    }

    #[test]
    fn closed_inspector_receipt_preserves_holds_and_has_no_start_effect() {
        let stage=plan().original_stage;
        let mut receipt = lab_store::Receipt { command_id:format!("olmo-readback-{}",
            sagrada_lab::sha256(stage.consumption_command_id.as_bytes())), sequence:12, head:"f".repeat(64),
            request_hash:"1".repeat(64), outcome:json!({"role":"inspector","attempt_id":stage.attempt_id,
                "result_sha256":"9".repeat(64),"physical_readback":true,"capacity_released":true,
                "holds_released":false,"settled":false,"dispatch_authorized":false})};
        original_collection_receipt(&receipt,&stage).unwrap();
        for flag in ["holds_released","settled","dispatch_authorized"] {
            receipt.outcome[flag] = json!(true);
            assert!(original_collection_receipt(&receipt,&stage).is_err());
            receipt.outcome[flag] = json!(false);
        }
        receipt.command_id = "original-start".into();
        assert!(original_collection_receipt(&receipt,&stage).is_err());
    }
}
#[cfg(test)]
mod ready_collection_tests {
    use super::*;
    use std::cell::{Cell,RefCell};
    fn signed(ready:&[u8],end:u64)->Vec<u8>{
        lab_core::canonical_record_bytes(&serde_json::json!({"schema":"olmo-private-inspector-permit/1",
          "ready_sha256":sagrada_lab::sha256(ready),"egress_until_unix":end})).unwrap()
    }
    #[test]
    fn manager_signal_precedes_any_read_and_matching_permit_can_continue() {
        let seen=RefCell::new(Vec::new());let reads=Cell::new(0);
        let ready=b"generated original ready";
        let r=wait_collection_permit(ready,203,||Ok(140),||{
            let n=reads.get();reads.set(n+1);
            Ok(if n==2 {Some(signed(ready,197))}else{None})
        },|line|{assert_eq!(line,[ready.as_slice(),b"\n"].concat());seen.borrow_mut().push("ready");Ok(())},
        ||{seen.borrow_mut().push("waiting");},||{seen.borrow_mut().push("recheck");Ok(())}).unwrap();
        seen.borrow_mut().push("would_read");
        assert_eq!(r,197);assert_eq!(*seen.borrow(),["ready","waiting","recheck","would_read"]);
    }
    #[test]
    fn wrong_premature_or_absent_permit_cannot_read() {
        let ready=b"one verified process";
        let sent=Cell::new(false);
        assert!(wait_collection_permit(ready,220,||Ok(120),||Ok(Some(signed(ready,200))),
            |_|{sent.set(true);Ok(())},||{},||Ok(())).is_err());assert!(!sent.get());
        assert!(wait_collection_permit(ready,150,||Ok(135),||Ok(None),|_|Ok(()),||{},||Ok(())).is_err());
        for (orig,end) in [(ready.as_slice(),155), (ready,301), (ready,280), (b"stale process",180)] {
            assert!(permit_check(&signed(orig,end),&sagrada_lab::sha256(ready),140,279).is_err());
        }
    }
    #[test]
    fn changed_selection_after_readiness_refuses_permit() {
        let ready=b"one selected input";let polled=Cell::new(false);
        assert!(wait_collection_permit(ready,199,||Ok(136),||Ok(if polled.replace(true) {Some(signed(ready,180))}else{None}),
            |_|Ok(()),||{},||Err(invalid())).is_err());
    }
}
