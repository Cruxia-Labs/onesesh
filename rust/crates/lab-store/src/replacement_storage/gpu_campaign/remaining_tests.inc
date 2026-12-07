// Generated projection fixtures. Production opens and replays the complete stopped database.
fn short(byte: &str) -> String { byte.repeat(64) }

fn generated() -> (GpuCampaignGate, Connection, StoreInfo, Opening, Value, super::super::cloud_fence::Window) {
    let g0 = super::super::gpu_activation::tests::forward_fixture();
    let mut g=GpuCampaignGate::new(&g0).unwrap();
    g.activation=lab_core::olmo_funding::ACT.into();
    g.campaign_sha=lab_core::olmo_funding::CAMPAIGN.into();
    for (role,ids) in &mut g.roles {
        let pin=record_hash(&json!({"campaign_sha256":g.campaign_sha,"role":role})).unwrap();
        ids.attempt=format!("attempt_{}",&pin[32..]); ids.execution=format!("exec_{}",&pin[..32]);
        ids.scope=format!("olmo-scope-{}",&pin[..32]); ids.worker=format!("olmo-worker-{}",&pin[..32]);
        let label=if *role==Role::Inspector {"probe"} else {role.label()};
        ids.start=format!("olmo-{label}-start-{}",ids.attempt);
    }
    let mut w:Value=serde_json::from_slice(include_bytes!("../cloud_fence_generated.json")).unwrap();
    let w=&mut w["window"];
    w["schema"]=json!("olmo-replacement-role-window/1"); w["activation_sha256"]=json!(g.activation);
    let window=serde_json::from_value(w.clone()).unwrap();
    let window_pin=record_hash(w).unwrap();
    let old_pin=short("6");
    let old=serde_json::from_value::<CampaignWindowEpoch>(json!({
        "schema":"olmo-closed-1441-successor/1","activation_sha256":g.activation,"campaign_sha256":g.campaign_sha,
        "closed_head":"363c45332424caac0d1360be0af8834af27060318395e443456f60c3eef8938e",
        "forensic_receipt_sha256":"95b495a7122cb41675543ac96a837a46ff817402bad5c927cd2500ff279a999e",
        "owner_grant_sha256":CampaignWindowEpoch::OWNER_GRANT,"role_window_sha256":old_pin,
        "start_unix_seconds":1796244120,"end_unix_seconds":1796251320
    })).unwrap().select(&g,&old_pin,CampaignWindowEpoch::OWNER_GRANT).unwrap();
    let db=Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE command_receipts(command_id TEXT PRIMARY KEY,request_hash TEXT,sequence INTEGER,head TEXT,outcome_json TEXT); CREATE TABLE entities(key TEXT PRIMARY KEY,kind TEXT,version INTEGER,data_json TEXT);").unwrap();
    let put = |id:&str,req:&str,n:u64,head:&str,out:Value| {
        db.execute("INSERT INTO command_receipts VALUES(?1,?2,?3,?4,?5)",rusqlite::params![id,req,i64::try_from(n).unwrap(),head,out.to_string()]).unwrap();
        ReceiptAnchor{command_id:id.into(),request_hash:req.into(),head:head.into(),sequence:n}
    };
    put(&g.window_command(false),"c7296a70d0078ecc6a629052aff2231955c9d548e5ac3c7d6b368ebd93dc9ee6",1430,
        "a1fbc457d72758296750a1d9956f954d8ba422388ef463f165f7b046ba17ca6f",json!({}));
    put(&g.window_command(true),"a5cfafd22a59a39ee758469a8685426fa0c02cfad09c5e19d35fad12b1c06dae",1441,&old.cut.1,json!({}));
    put(&old.command("open"),&short("2"),1442,&short("a"),json!({"entity_key":"lab:control","version":283}));
    let ids=&g.roles[&Role::Inspector];
    put(&ids.start,&short("5"),1446,&short("d"),json!({}));
    let closed=put(&old.command("close"),&short("e"),1449,&short("7"),json!({"entity_key":"lab:control","version":284}));
    let obj=json!({"sha256":short("9"),"size_bytes":7});
    let terminal=put(&format!("olmo-readback-{}",hash(ids.start.as_bytes())),&short("f"),1450,&short("8"),
        json!({"attempt_id":ids.attempt,"role":"inspector","result_sha256":obj["sha256"],"physical_readback":true,"capacity_released":true,
            "holds_released":false,"settled":false,"dispatch_authorized":false}));
    let stage=json!({"role":"inspector","activation_id":g.activation,"campaign_sha256":g.campaign_sha,
        "execution_id":ids.execution,"attempt_id":ids.attempt,"worker_id":ids.worker,"consumption_command_id":ids.start,"request_sha256":olmo::PROBE});
    let row=json!({"stage":stage,"consumption_sequence":1446,"task_id":"ta-generated","sandbox_id":"sb-generated","result":obj,
        "witness":obj,"journal":obj,"query":obj,"response_frame":obj});
    let id=olmo::stage_id(&g.campaign_sha,Role::Inspector);
    for (kind,v) in [("olmo_stage_use",stage),("olmo_stage_readback",row)] {
        db.execute("INSERT INTO entities VALUES(?1,?2,1,?3)",rusqlite::params![format!("{kind}:{id}"),kind,v.to_string()]).unwrap();
    }
    let proof=json!({"predecessor_epoch_sha256":old.id,"closed_control_version":284,"closed":closed,
        "inspector":terminal,"result_sha256":obj["sha256"]});
    let grant=json!({"authorized":true,"conditions":["original-modal-reply-verifier-pass","stopped-ledger-copy-rehearsal-pass"],
        "decision_reference":"synthetic_owner","gpu_stage_ceiling_nano_usd":30_000_000_000u64,
        "host":"research-lab-alpha-003","includes_explicit_recovery":true,"original_attempt":ids.attempt,
        "original_sequence":closed.sequence,"preserve_inspector_hold_nano_usd_until_verified_billing":1_728_000_000u64,
        "private_collection":{"admissions_paused":true,"operations":1,"original_attempt_only":true,"reporting_port_closed":true},
        "recovery_host_ceiling_nano_usd":25_000_000_000u64,"recovery_host_deadline_unix":w["valid_until_unix_seconds"],
        "remaining_window":{"attempts_per_role":1,"automatic_retries":0,"coordinator_starts":1,"count":1,"maximum_seconds":7200,
            "restore_ssh_only_on_completion_or_abort":true,"serial_roles":["parent","writer","read_update2","read_update3"],"starts_after_canonical_inspector_receipt":true},
        "schema":"owner-olmo-paused-collection-and-four/1"});
    let opening:Opening=serde_json::from_value(json!({
        "remaining":proof,"schema":"olmo-after-inspector/1","activation_sha256":g.activation,"campaign_sha256":g.campaign_sha,
        "closed_head":terminal.head,"forensic_receipt_sha256":record_hash(&proof).unwrap(),"owner_grant_sha256":record_hash(&grant).unwrap(),
        "role_window_sha256":window_pin,"start_unix_seconds":w["valid_from_unix_seconds"],"end_unix_seconds":w["valid_until_unix_seconds"]
    })).unwrap();
    g.epoch=Some(old); g.remaining=Some(opening.clone());
    let cut=StoreInfo{schema_version:SCHEMA_VERSION,generation:w["generation"].as_str().unwrap().into(),sequence:terminal.sequence,head:terminal.head};
    (g,db,cut,opening,grant,window)
}
fn command(id:&str,kind:&str,payload:Value,tip:Option<&str>,version:u64)->Envelope {
    Envelope{schema_version:2,command_id:id.into(),command_type:kind.into(),payload,
        expected_head:tip.map(str::to_owned), preconditions:BTreeMap::from([("lab:control".into(),version)])}
}
#[test]
fn remaining_epoch_open_derives_from_two_receipts_and_rejects_different_physical_source(){
    let (g,db,tip,opening,_,_)=generated();
    let oid=format!("olmo-epoch-{}-open",opening.id().unwrap());
    let op=command(&oid,"lab.pause",json!({"paused":false}),Some(&tip.head),284);
    g.validate_command(&op).unwrap();
    opening.check_open(&op,tip.sequence+1,&tip.head).unwrap();
    assert_eq!(g.finance_opening(&op),Some(opening.clone()));
    assert!(!g.check_transition(&op,&db,&tip,true).unwrap());
    let mut bad=op.clone();bad.preconditions.insert("lab:control".into(),283);
    assert!(g.check_transition(&bad,&db,&tip,true).is_err());
    assert!(opening.check_open(&bad,tip.sequence+1,&tip.head).is_err());
    let old=g.epoch.as_ref().unwrap();
    let original=command(&old.command("open"),"lab.pause",json!({"paused":false}),Some(&old.cut.1),282);
    let original_marker=g.finance_opening(&original).unwrap();
    assert!(serde_json::to_value(&original_marker).unwrap().get("remaining").is_none());
    assert_eq!(original_marker.id().unwrap(),old.id);
    original_marker.check_open(&original,1442,&old.cut.1).unwrap();
    let mut incorrect=tip.clone();incorrect.head=short("0");
    assert!(g.validate_remaining_source(&opening,&db,&incorrect).is_err());
    for query in [
        "UPDATE command_receipts SET request_hash='changed' WHERE sequence=1449",
        "UPDATE command_receipts SET outcome_json='{}' WHERE sequence=1450",
        "DELETE FROM entities WHERE kind='olmo_stage_use'",
        "DELETE FROM command_receipts WHERE sequence=1441",
        "DELETE FROM command_receipts WHERE sequence=1446",
    ] {
        db.execute_batch("SAVEPOINT fault").unwrap();
        db.execute_batch(query).unwrap();
        assert!(g.validate_remaining_source(&opening,&db,&tip).is_err(),"{query}");
        db.execute_batch("ROLLBACK TO fault; RELEASE fault").unwrap();
    }
    let prior=StoreInfo{sequence:1448,..tip.clone()};assert!(g.remaining_at(prior.sequence).is_none());
    assert!(g.check_transition(&op,&db,&prior,true).is_err());
}
#[test]
fn remaining_epoch_exactly_four_roles_and_single_close(){
    let (g,db,tip,o,_,_)=generated();
    let current=StoreInfo{sequence:tip.sequence+1,head:short("5"),..tip.clone()};
    let open_id=format!("olmo-epoch-{}-open",o.id().unwrap());
    let close_id=format!("olmo-epoch-{}-close",o.id().unwrap());
    let close=command(&close_id,"lab.pause",json!({"paused":true}),None,285);
    assert!(g.check_transition(&close,&db,&current,false).is_err());
    db.execute("INSERT INTO command_receipts VALUES(?1,?2,?3,?4,'{}')",rusqlite::params![open_id,short("a"),i64::try_from(current.sequence).unwrap(),current.head]).unwrap();
    assert!(g.check_transition(&close,&db,&current,false).unwrap());
    assert!(g.check_transition(&close,&db,&current,true).is_err());
    let reopen=command(&open_id,"lab.pause",json!({"paused":false}),Some(&current.head),286);
    assert!(g.check_transition(&reopen,&db,&current,true).is_err());
    for (&role,ids) in &g.roles {
        let c=command(&ids.start,"attempt.consume_start",json!({"attempt_id":ids.attempt,"worker_id":ids.worker}),None,285);
        assert_eq!(g.check_transition(&c,&db,&current,false).is_ok(),role!=Role::Inspector);
        assert!(g.check_transition(&c,&db,&current,true).is_err());
    }
    let parent_scope=&g.roles[&Role::Parent].scope;
    db.execute("INSERT INTO command_receipts VALUES(?1,?2,?3,?4,'{}')",rusqlite::params![parent_scope,short("b"),1448,short("a")]).unwrap();
    assert!(g.validate_remaining_source(&o,&db,&tip).is_err());
}
#[test]
fn remaining_epoch_rejects_added_scope_budget_time_and_changed_binding(){
    let (_,_,_,o,grant,window)=generated();
    let bytes=canonical_record_bytes(&grant).unwrap();
    RemainingAuthority::checked(o.clone(),&bytes,&window,&o.role_window_sha256).unwrap();
    for (field,value) in [("roles",json!(olmo::ROLES)),("attempts_per_role",json!(2)),("gpu_concurrency",json!(2)),
        ("gpu_stage_ceiling_nano_usd",json!(31_000_000_000u64)),("recovery_host_deadline_unix",json!(1)),
        ("predecessor_epoch_sha256",json!(short("0"))),("source_sha256",json!(short("a"))),("original_sequence",json!(1400))] {
        let mut different=grant.clone();different[field]=value;
        let bytes=canonical_record_bytes(&different).unwrap();
        let mut candidate=o.clone();candidate.owner_grant_sha256=hash(&bytes);
        assert!(RemainingAuthority::checked(candidate,&bytes,&window,&o.role_window_sha256).is_err(),"{field}");
    }
    let mut tamper=o.clone();tamper.end_unix_seconds=tamper.start_unix_seconds+7201;
    assert!(tamper.validate_remaining().is_err());
    assert!(RemainingAuthority::checked(o.clone(),&bytes,&window,&short("0")).is_err());
    let mut invalid=o.clone();
    invalid.remaining.as_mut().unwrap().inspector.command_id="olmo-readback-new".into();
    assert!(invalid.validate_remaining().is_err());
}

fn claim_anchor(db:&Connection,key:&str,n:u64,head:&str,out:Value)->ReceiptAnchor {
    let request=hash(key.as_bytes());
    db.execute("INSERT INTO command_receipts VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params![key,request,i64::try_from(n).unwrap(),head,out.to_string()]).unwrap();
    ReceiptAnchor{command_id:key.into(),request_hash:request,head:head.into(),sequence:n}
}
fn claim_row(db:&Connection,kind:&str,id:&str,data:Value) {
    db.execute("INSERT INTO entities VALUES(?1,?2,1,?3)",rusqlite::params![format!("{kind}:{id}"),kind,data.to_string()]).unwrap();
}
fn claimed_fixture()->(GpuCampaignGate,Connection,StoreInfo,Opening,Value,super::super::cloud_fence::Window) {
    let (mut g,db,mut tip,prev,_,old_window)=generated();
    let src=prev.validate_remaining().unwrap();
    let prior=prev.id().unwrap();
    claim_anchor(&db,&format!("olmo-epoch-{prior}-open"),1451,&short("0"),json!({"entity_key":"lab:control","version":285}));
    let parent=&g.roles[&Role::Parent];
    claim_anchor(&db,&parent.scope,1454,&short("1"),json!({}));
    claim_anchor(&db,&format!("{}-submit",parent.execution),1455,&short("2"),json!({}));
    let claim=claim_anchor(&db,&format!("{}-claim",parent.attempt),1456,&short("3"),
        json!({"attempt_id":parent.attempt,"worker_id":parent.worker,"status":"dispatching","dispatch_authorized":false,"external_outcome":"unresolved"}));
    let closed=claim_anchor(&db,&format!("olmo-epoch-{prior}-close"),1457,&short("4"),json!({"entity_key":"lab:control","version":286}));
    claim_row(&db,"attempt",&parent.attempt,json!({"attempt_id":parent.attempt,"execution_id":parent.execution,"worker_id":parent.worker,
        "consumption_command_id":null,"collection_id":null,"status":"dispatching"}));
    claim_row(&db,"execution",&parent.execution,json!({"first_attempt_id":parent.attempt,"current_attempt_id":parent.attempt,"scope_id":parent.scope,
        "resource_class":"gpu","hard_conflict":false,"reservation_nano_usd":2_592_000_000u64,
        "ledger":{"id":parent.execution,"status":"dispatching","needs_reconciliation":false,"settled_spend_nano_usd":0,
        "nominal_reservation_nano_usd":2_592_000_000u64,"original_reservation_nano_usd":2_592_000_000u64,
        "attempts":[{"id":parent.attempt,"status":"dispatching","reservation_nano_usd":2_592_000_000u64,"settled":false,"known_cost_nano_usd":null}]}}));
    claim_row(&db,"worker",&parent.worker,json!({"active_attempt_id":parent.attempt}));
    claim_row(&db,"resource_capacity","gpu",json!({"active_attempt_ids":[parent.attempt]}));
    let source=json!({"predecessor_epoch_sha256":prior,"closed_control_version":286,"closed":closed,
        "inspector":src.inspector,"result_sha256":src.result_sha256,"carried_parent":{"opening":prev,"claim":claim}});
    let grant=json!({"schema":"owner-olmo-claimed-parent-continuation/1","authorized":true,"decision_reference":"synthetic_resume",
        "host":"research-lab-alpha-003","source_head":closed.head,"source_sequence":1457,"predecessor_epoch_sha256":prior,
        "original_attempt":parent.attempt,"original_claim_sequence":claim.sequence,"original_claim_request_hash":claim.request_hash,
        "gpu_stage_ceiling_nano_usd":30_000_000_000u64,"recovery_host_ceiling_nano_usd":25_000_000_000u64,
        "recovery_host_deadline_unix":1_796_251_320u64,"remaining_window":{"coordinator_starts":1,"count":1,"maximum_seconds":7200,
        "attempts_per_role":1,"automatic_retries":0,"serial_roles":["parent","writer","read_update2","read_update3"],
        "carry_original_parent_reservation":true,"restore_ssh_only_on_completion_or_abort":true}});
    let mut w=serde_json::to_value(old_window).unwrap();
    w["valid_from_unix_seconds"]=json!(1_796_243_000);w["valid_until_unix_seconds"]=json!(1_796_250_200);
    w["exclusive_control_scope_sha256"]=json!(short("d"));
    let next:Opening=serde_json::from_value(json!({"schema":"olmo-after-claimed-parent/1","remaining":source,
        "activation_sha256":g.activation,"campaign_sha256":g.campaign_sha,"closed_head":closed.head,
        "forensic_receipt_sha256":record_hash(&source).unwrap(),"owner_grant_sha256":record_hash(&grant).unwrap(),
        "role_window_sha256":record_hash(&w).unwrap(),"start_unix_seconds":w["valid_from_unix_seconds"],"end_unix_seconds":w["valid_until_unix_seconds"]})).unwrap();
    g.remaining=Some(next.clone());
    tip.head=closed.head;tip.sequence=closed.sequence;
    (g,db,tip,next,grant,serde_json::from_value(w).unwrap())
}
#[test]
fn remaining_epoch_claimed_parent_replays_old_role_marker_and_reuses_the_one_reservation() {
    let (g,db,tip,o,grant,w)=claimed_fixture();
    let src=o.validate_remaining().unwrap();
    let prev=o.prior_four_role_opening().unwrap();
    let prev_cut=prev.validate_remaining().unwrap().cut();
    let old_open=command(&format!("olmo-epoch-{}-open",prev.id().unwrap()),"lab.pause",json!({"paused":false}),Some(&prev_cut.head),284);
    let next_open=command(&format!("olmo-epoch-{}-open",o.id().unwrap()),"lab.pause",json!({"paused":false}),Some(&tip.head),286);
    RemainingAuthority::checked(o.clone(),&canonical_record_bytes(&grant).unwrap(),&w,&o.role_window_sha256).unwrap();
    assert_eq!(g.finance_opening(&old_open).as_ref(),Some(prev));
    assert!(serde_json::to_value(prev).unwrap()["remaining"].get("carried_parent").is_none());
    assert_eq!(g.finance_opening(&next_open),Some(o.clone()));
    assert_eq!(g.remaining_at(1449),None);
    assert_eq!(g.remaining_at(1456),Some(prev));
    assert_eq!(g.remaining_at(1457),Some(&o));
    g.validate_remaining_source(&o,&db,&tip).unwrap();
    assert!(!g.check_transition(&next_open,&db,&tip,true).unwrap());
    o.check_open(&next_open,1458,&tip.head).unwrap();
    let stale=command(&next_open.command_id,"lab.pause",json!({"paused":false}),Some(&prev_cut.head),284);
    assert!(g.check_transition(&stale,&db,&tip,true).is_err());
    let abandoned=command(&old_open.command_id,"lab.pause",json!({"paused":false}),Some(&tip.head),286);
    assert!(g.check_transition(&abandoned,&db,&tip,true).is_err());
    claim_anchor(&db,&next_open.command_id,1458,&short("5"),json!({"entity_key":"lab:control","version":287}));
    let now=StoreInfo{sequence:1458,head:short("5"),..tip.clone()};
    let id=&g.roles[&Role::Parent];
    let pair=json!({"attempt_id":id.attempt,"worker_id":id.worker});
    let claim=command(&src.carried_parent.as_ref().unwrap().claim.command_id,"attempt.claim",pair.clone(),None,287);
    assert!(g.check_transition(&claim,&db,&now,false).is_err());
    let start=command(&id.start,"attempt.consume_start",pair,None,287);
    g.check_transition(&start,&db,&now,false).unwrap();
    assert!(g.check_transition(&start,&db,&now,true).is_err());
    let probe=&g.roles[&Role::Inspector];
    let inspect=command(&probe.start,"attempt.consume_start",json!({"attempt_id":probe.attempt,"worker_id":probe.worker}),None,287);
    assert!(g.check_transition(&inspect,&db,&now,false).is_err());
    for role in [Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3] {
        let r=&g.roles[&role];
        let next=command(&format!("{}-claim",r.attempt),"attempt.claim",json!({"attempt_id":r.attempt,"worker_id":r.worker}),None,287);
        assert!(g.check_transition(&next,&db,&now,false).is_ok());
    }
    let stale_close=command(&format!("olmo-epoch-{}-close",prev.id().unwrap()),"lab.pause",json!({"paused":true}),None,287);
    assert!(g.check_transition(&stale_close,&db,&now,false).is_err());
    let correct_close=command(&format!("olmo-epoch-{}-close",o.id().unwrap()),"lab.pause",json!({"paused":true}),None,287);
    assert!(g.check_transition(&correct_close,&db,&now,false).unwrap());
    // Later mutation is compatible with replay. It cannot supply an earlier consumed start.
    claim_anchor(&db,&id.start,1459,&short("6"),json!({}));
    db.execute("UPDATE entities SET data_json=json_set(data_json,'$.status','start_consumed') WHERE kind='attempt'",[]).unwrap();
    g.validate_remaining_source(&o,&db,&tip).unwrap();
    db.execute("UPDATE command_receipts SET sequence=1453 WHERE command_id=?1",[&id.start]).unwrap();
    assert!(g.validate_remaining_source(&o,&db,&tip).is_err());
}
#[test]
fn remaining_epoch_claimed_parent_rejects_an_unowned_or_new_financial_effect() {
    let(g,db,tip,o,grant,w)=claimed_fixture();
    for sql in [
        "DELETE FROM command_receipts WHERE sequence=1456",
        "UPDATE command_receipts SET request_hash='changed' WHERE sequence=1457",
        "UPDATE command_receipts SET outcome_json='{}' WHERE sequence=1456",
        "UPDATE entities SET data_json=json_set(data_json,'$.consumption_command_id','attempt-was-consumed') WHERE kind='attempt'",
        "UPDATE entities SET data_json=json_set(data_json,'$.ledger.nominal_reservation_nano_usd',0) WHERE kind='execution'",
        "UPDATE entities SET data_json=json_set(data_json,'$.ledger.attempts[0].settled',json('true')) WHERE kind='execution'",
        "UPDATE entities SET data_json='{}' WHERE kind='worker'",
        "UPDATE entities SET data_json=json_set(data_json,'$.active_attempt_ids',json('[]')) WHERE kind='resource_capacity'",
    ] {
        db.execute_batch("SAVEPOINT fault").unwrap();
        db.execute_batch(sql).unwrap();
        assert!(g.validate_remaining_source(&o,&db,&tip).is_err(),"{sql}");
        db.execute_batch("ROLLBACK TO fault; RELEASE fault").unwrap();
    }
    let writer=&g.roles[&Role::Writer];
    claim_anchor(&db,&writer.scope,1453,&short("0"),json!({}));
    assert!(g.validate_remaining_source(&o,&db,&tip).is_err());
    for (key,val) in [("original_attempt",json!("another")),("authorized",json!(false)),
        ("recovery_host_deadline_unix",json!(1_805_000_000)),("gpu_stage_ceiling_nano_usd",json!(31_000_000_000u64))] {
        let mut bad=grant.clone();bad[key]=val;let raw=canonical_record_bytes(&bad).unwrap();
        let mut altered=o.clone();altered.owner_grant_sha256=hash(&raw);
        assert!(RemainingAuthority::checked(altered,&raw,&w,&o.role_window_sha256).is_err());
    }
    let mut moved=o.clone();moved.remaining.as_mut().unwrap().inspector.head=short("e");
    assert!(moved.validate_remaining().is_err());
}
