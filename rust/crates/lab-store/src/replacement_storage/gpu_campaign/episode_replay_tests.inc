#[test]
fn post_campaign_episode_replays_two_closed_epochs_before_the_selected_suffix() {
    use crate::post_campaign_episode::PostCampaignEpisode;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("generated.db");
    let mut s = Store::create(&file, "generated-history").unwrap();
    let pause = |id:&str, paused, head:Option<&str>, version| {
        command(id,"lab.pause",json!({"paused":paused}),head,&[("lab:control",version)])
    };
    s.execute(&pause("policy-cut",true,None,0)).unwrap();
    let policy = s.info().unwrap();
    let mut gate = gate();
    gate.policy_sequence = policy.sequence;
    s.gpu_campaign_gate = Some(gate.clone());
    let first = s.execute(&pause(&gate.window_command(false), false, Some(&policy.head), 1)).unwrap();
    let last = s.execute(&pause(&gate.window_command(true), true, None, 2)).unwrap();
    let scope = &gate.roles[&Role::Inspector].scope;
    let original = command(scope,"execution.scope_admit",json!({"scope_id":scope,
        "scope_sha256":"a".repeat(64),"investigation_id":gate.investigation}),Some(&first.head),&[("lab:control",2)]);
    let epoch = epoch::SelectedEpoch::fixture(&first,&last,&original);
    let new_open = pause(&epoch.command("open"),false,Some(&last.head),3);
    let new_close = pause(&epoch.command("close"),true,None,4);
    gate.epoch = Some(epoch);
    s.gpu_campaign_gate = Some(gate.clone());
    let source = s.execute(&new_open).unwrap();
    s.execute(&new_close).unwrap();
    let episode = PostCampaignEpisode {
        closed:s.info().unwrap(),close_command_id:new_close.command_id.clone(),
        export_source_head:source.head,export_source_sequence:source.sequence,
        session_id:format!("cx-session-{}","1".repeat(64)),investigation_id:format!("cx-investigation-{}","2".repeat(64)),
        question_sha256:hash(b"Which checkpoints restored?"),export_sha256:hash(b"generated"),export_bytes:9,
    };
    // This generated ledger deliberately has no paid operations or real GPU results.
    // Bind the ordinary scoped suffix directly here; production also verifies those results.
    s.post_campaign_episode=Some(episode.clone());
    let sid=&episode.session_id;
    let c=command(sid, "session.create",json!({"session_id":sid}),None,&[]);
    let original_receipt=s.execute(&c).unwrap();
    drop(s);
    let mut s=Store::open(&file,"generated-history").unwrap();
    let tip=s.info().unwrap();
    assert!(gate.check_suffix(&s.connection,&s.artifacts,policy.clone(),&episode.closed).unwrap());
    let mut missing=gate.clone();
    missing.epoch=None;
    assert!(missing.check_suffix(&s.connection,&s.artifacts,policy.clone(),&episode.closed).is_err());
    assert!(gate.check_suffix(&s.connection,&s.artifacts,policy.clone(),&tip).is_err());
    assert_eq!(episode.verify_suffix(&s.connection,&tip).unwrap(),1);
    let mut false_close=episode.clone();
    false_close.closed.head="a".repeat(64);
    assert!(false_close.verify_suffix(&s.connection,&tip).is_err());
    s.gpu_campaign_gate=Some(gate);
    s.post_campaign_episode=Some(episode);
    assert_eq!(s.execute(&c).unwrap(),original_receipt);
    assert!(s.execute(&new_open).is_err());
    assert_eq!(s.info().unwrap(),tip);
}

#[test]
fn post_campaign_episode_rebinds_four_ids_only_after_cpu_acceptance() {
    use lab_core::{olmo_path_command::Profile,olmo_path_operation as cpu,olmo_funding};
    let profile:Profile=serde_json::from_slice(include_bytes!("../../../../lab-core/src/olmo_path_operation/fourth.json")).unwrap();
    let gate=gate();
    let window=gpu_window::Window{schema:"olmo-corrected-gpu-window/1".into(),source_activation:olmo_funding::ACT.into(),
        original_campaign_sha256:olmo_funding::CAMPAIGN.into(),campaign:profile.campaign.clone(),plan_sha256:profile.plan_id().unwrap(),
        management_sha256:profile.id().unwrap(),previous_head:"d".repeat(64),previous_sequence:1483,previous_control_version:288,
        cpu_observation_sha256:"a".repeat(64),ready_receipt_sha256:"b".repeat(64),role_window_sha256:"c".repeat(64),
        owner_sha256:profile.owner_sha256,authorized_window_sha256:None,start_unix_seconds:cpu::HOST_END-7200,end_unix_seconds:cpu::HOST_END};
    window.shape().unwrap();
    let corrected=gate.with_path_window(window.clone()).unwrap();
    let close=command(&window.command(true).unwrap(),gpu_window::CLOSE,json!({"window_sha256":window.id().unwrap()}),None,&[("lab:control",289)]);
    assert!(gate.validate_command(&close).is_err());
    corrected.validate_command(&close).unwrap();
    let mut wrong=close;
    wrong.payload=json!({"window_sha256":"4".repeat(64)});
    assert!(corrected.validate_command(&wrong).is_err());
    for role in [Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3] {
        let old=&gate.roles[&role];
        let new=&corrected.roles[&role];
        let start=|r:&RoleIds|command(&r.start,"attempt.consume_start",json!({"attempt_id":r.attempt,"worker_id":r.worker}),None,&[]);
        assert_ne!(new.start,old.start);
        assert!(corrected.role_command(role,new,&start(new)));
        assert!(!corrected.role_command(role,new,&start(old)));
        assert!(gate.role_command(role,old,&start(old)));
    }
}

#[test]
fn post_campaign_episode_requires_all_four_original_results_at_the_export_head() {
    let g=gate();
    let db=Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE command_receipts(command_id TEXT PRIMARY KEY,request_hash TEXT,sequence INTEGER,head TEXT,outcome_json TEXT);
        CREATE TABLE entities(key TEXT PRIMARY KEY,kind TEXT,version INTEGER,data_json TEXT);").unwrap();
    let roles=[Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3];
    let object=lab_core::remote::ObjectRef{sha256:"2".repeat(64),size_bytes:10};
    let ready=25;
    for (index,role) in roles.into_iter().enumerate() {
        assert!(g.completed_at_export(&db,ready,100).is_err());
        let start=ready+index as u64*2+1;
        let r=&g.roles[&role];
        let stage=olmo::StageUse{role,execution_id:r.execution.clone(),attempt_id:r.attempt.clone(),worker_id:r.worker.clone(),
            activation_id:g.activation.clone(),campaign_sha256:g.campaign_sha.clone(),consumption_command_id:r.start.clone(),
            request_sha256:"a".repeat(64)};
        let rb=olmo::Readback{stage,consumption_sequence:start,sandbox_id:format!("sb-fixture-{index}"),
            task_id:format!("ta-fixture-{index}"),result:object.clone(),witness:object.clone(),journal:object.clone(),
            query:object.clone(),response_frame:object.clone()};
        let kind="olmo_stage_readback";
        let key=format!("{kind}:{}",olmo::stage_id(&g.campaign_sha,role));
        db.execute("INSERT INTO entities VALUES(?1,?2,1,?3)",
            rusqlite::params![key,kind,serde_json::to_string(&rb).unwrap()]).unwrap();
        let out=json!({"attempt_id":r.attempt,"role":role,"result_sha256":object.sha256,"physical_readback":true,
            "capacity_released":true,"holds_released":false,"settled":false,"dispatch_authorized":false});
        let id=format!("olmo-readback-{}",hash(r.start.as_bytes()));
        db.execute("INSERT INTO command_receipts VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![id,"3".repeat(64),integer(start+1).unwrap(),"4".repeat(64),out.to_string()]).unwrap();
    }
    let last=ready+8;
    g.completed_at_export(&db,ready,last).unwrap();
    assert!(g.completed_at_export(&db,ready,last-1).is_err());
    assert!(g.completed_at_export(&db,ready+1,last).is_err());
    let last_id=format!("olmo-readback-{}",hash(g.roles[&Role::ReadUpdate3].start.as_bytes()));
    db.execute("UPDATE command_receipts SET outcome_json='{}' WHERE command_id=?1",[last_id]).unwrap();
    assert!(g.completed_at_export(&db,ready,last).is_err());
}

#[test]
fn post_campaign_episode_funded_basis_reopens_each_receipted_boundary() {
    let cut: Value = serde_json::from_slice(include_bytes!(
        "../../../../labd/src/olmo_parent_scope_closed_reopen.json"
    )).unwrap();
    let mut w: gpu_window::Window = serde_json::from_slice(include_bytes!("window-1488.json")).unwrap();
    let ready: Receipt = serde_json::from_value(
        cut["cpu_receipts"][format!("olmo-path-result-{}", w.plan_sha256)].clone()
    ).unwrap();
    let originals = closed_window_receipts().unwrap();
    let mut seen = Vec::new();
    let before_scope = GpuCampaignGate::episode_opening_basis(&w, &ready, |id| {
        seen.push(id.to_owned());
        Ok(originals.iter().find(|r| r.command_id == id).cloned())
    }).unwrap();
    assert_eq!(before_scope, originals[3]);
    assert_eq!(seen.len(), 4);

    w.previous_sequence = originals[6].sequence;
    w.previous_head = originals[6].head.clone();
    w.previous_control_version = 292;
    w.authorized_window_sha256 = Some(gpu_window::REPLICATION_OWNER.into());
    let at = |receipts: &[Receipt], window: &gpu_window::Window, cpu: &Receipt| {
        GpuCampaignGate::episode_opening_basis(window, cpu, |id| {
            Ok(receipts.iter().find(|r| r.command_id == id).cloned())
        })
    };
    assert_eq!(at(&originals, &w, &ready).unwrap(), originals[6]);

    for index in 0..originals.len() {
        let mut missing = originals.to_vec();
        missing.remove(index);
        assert!(at(&missing, &w, &ready).is_err());
        let mut changed = originals.clone();
        changed[index].request_hash = "0".repeat(64);
        assert!(at(&changed, &w, &ready).is_err());
    }
    let mut wrong_cpu = ready.clone();
    wrong_cpu.outcome = Value::Null;
    assert!(at(&originals, &w, &wrong_cpu).is_err());
    let mut wrong_cut = w.clone();
    wrong_cut.previous_head = ready.head.clone();
    assert!(at(&originals, &wrong_cut, &ready).is_err());
}
