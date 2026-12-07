#[test]
fn post_campaign_episode_unattached_owner_and_four_original_results() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE command_receipts(command_id TEXT PRIMARY KEY,request_hash TEXT,sequence INTEGER,head TEXT,outcome_json TEXT);
        CREATE TABLE entities(key TEXT PRIMARY KEY,kind TEXT,version INTEGER,data_json TEXT);
        CREATE TABLE events(sequence INTEGER PRIMARY KEY,event_json TEXT);").unwrap();
    let w: gpu_window::Window=serde_json::from_slice(include_bytes!("unattached_receiver_window.json")).unwrap();
    assert!(w.permits_new_scientific_attachment());
    assert!(w.shape().is_ok());
    let cut: Value=serde_json::from_slice(include_bytes!("../../../../labd/src/olmo_parent_scope_closed_reopen.json")).unwrap();
    let ready: Receipt=serde_json::from_value(cut["cpu_receipts"][format!("olmo-path-result-{}",w.plan_sha256)].clone()).unwrap();
    let originals=closed_window_receipts().unwrap();
    let basis = |window: &gpu_window::Window, missing: Option<usize>| {
        GpuCampaignGate::episode_opening_basis(window,&ready,|id| {
            Ok(originals.iter().enumerate().find(|(i,r)|Some(*i)!=missing && r.command_id==id).map(|(_,r)|r.clone()))
        })
    };
    assert_eq!(basis(&w,None).unwrap(), originals[6]);
    for i in 0..originals.len() { assert!(basis(&w,Some(i)).is_err()); }
    let mut wrong=w.clone(); wrong.authorized_window_sha256=Some("1".repeat(64));
    assert!(basis(&wrong,None).is_err());
    let mut wrong=w.clone(); wrong.previous_head="1".repeat(64);
    assert!(basis(&wrong,None).is_err());
    let mut old=gate();
    old.activation=w.source_activation.clone();
    let g=old.with_path_window(w.clone()).unwrap();
    for role in [Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3] {
        let (execution,attempt)=lab_core::olmo_recovery::identity(&w.campaign,role).unwrap();
        assert_eq!(g.roles[&role].execution,execution);
        assert_eq!(g.roles[&role].attempt,attempt);
    }

    let tip = StoreInfo { schema_version: 22, generation: "generated".into(), sequence: 1512, head: "c".repeat(64) };
    let selection = crate::post_campaign_episode::PostCampaignEpisode {
        closed: tip.clone(), close_command_id: "closed".into(), export_source_head: "e".repeat(64), export_source_sequence: 1510,
        session_id: "generated".into(), investigation_id: "generated".into(), question_sha256: "0".repeat(64),
        export_sha256: String::new(), export_bytes: 0,
    };
    let roles = [Role::Parent, Role::Writer, Role::ReadUpdate2, Role::ReadUpdate3];
    let write_financial = |sequence, r: &RoleIds, settled| {
        let ledger = json!({"id":r.execution,"attempts":[{"id":r.attempt,"settled":settled}]});
        let event = json!({"writes":[{"key":format!("execution:{}",r.execution),"data":{"ledger":ledger}}]});
        db.execute("INSERT INTO events(sequence,event_json) VALUES(?1,?2)",rusqlite::params![integer(sequence).unwrap(),event.to_string()]).unwrap();
    };
    let mut sources = json!({});
    let mut reports = BTreeMap::new();
    for (i, role) in roles.into_iter().enumerate() {
        let r = &g.roles[&role];
        let start = 1492 + i as u64 * 3;
        let report = format!(r#"{{"loss":1.25e-08,"role":"{}"}}"#, role.label());
        let obj = lab_core::remote::ObjectRef { sha256: hash(report.as_bytes()), size_bytes: report.len() as u64 };
        let readback = olmo::Readback {
            stage: olmo::StageUse { activation_id: g.activation.clone(), campaign_sha256: g.campaign_sha.clone(), role,
                execution_id: r.execution.clone(), attempt_id: r.attempt.clone(), worker_id: r.worker.clone(),
                consumption_command_id: r.start.clone(), request_sha256: "a".repeat(64) },
            consumption_sequence: start, sandbox_id: format!("sandbox-{i}"), task_id: format!("task-{i}"),
            result: obj.clone(), witness: obj.clone(), journal: obj.clone(), query: obj.clone(), response_frame: obj.clone(),
        };
        let key = format!("olmo_stage_readback:{}", olmo::stage_id(&g.campaign_sha,role));
        db.execute("INSERT INTO entities VALUES(?1,'olmo_stage_readback',1,?2)",
            rusqlite::params![key, serde_json::to_string(&readback).unwrap()]).unwrap();
        let command = format!("olmo-readback-{}", hash(r.start.as_bytes()));
        let head = hash(command.as_bytes());
        db.execute("INSERT INTO command_receipts VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![command, "b".repeat(64), integer(start + 1).unwrap(), head, json!({"result_sha256":obj.sha256}).to_string()]).unwrap();
        write_financial(start + 1, r, false);
        sources[role.label()] = json!({"result_sha256":obj.sha256, "result_bytes":obj.size_bytes,
            "readback_command_id":command, "readback_receipt_head":head, "execution_id":r.execution,
            "attempt_id":r.attempt, "start_sequence":start, "terminal_sequence":start + 1,
            "sandbox_id":readback.sandbox_id, "task_id":readback.task_id, "attempt_financially_settled":false});
        if role.numerical() { reports.insert(role.label(), report); }
    }
    let proof = json!({"schema":"olmo-retained-checkpoint-pair/1", "activation_id":g.activation, "campaign_sha256":g.campaign_sha,
        "generation":tip.generation,"head":selection.export_source_head,"sequence":selection.export_source_sequence,"sources":sources,
        "four_role_accounting":{"unsettled_roles":roles.map(|role| role.label())}});
    let verify = |proof: &Value, reports: &BTreeMap<&str,String>| {
        let fields = reports.iter().map(|(k,v)| format!(r#""{k}":{v}"#)).collect::<Vec<_>>().join(",");
        let raw = format!(r#"{{"proof":{proof},"results":{{{fields}}},"schema":"olmo-checkpoint-operator-evidence/1"}}"#);
        // Simulate an operator independently selecting this exact packet, including when the packet is incorrect.
        let episode = crate::post_campaign_episode::PostCampaignEpisode {
            export_sha256: hash(raw.as_bytes()), export_bytes: raw.len() as u64, ..selection.clone()
        };
        verify_enrolled_checkpoint_export(&db, &episode, raw.as_bytes(), &g.campaign_sha, &g.activation)
    };
    verify(&proof,&reports).unwrap();
    let mut false_settlement = proof.clone();
    false_settlement["sources"]["writer"]["attempt_financially_settled"] = json!(true);
    false_settlement["four_role_accounting"]["unsettled_roles"] = json!(["parent","read_update2","read_update3"]);
    assert!(verify(&false_settlement,&reports).is_err());
    let mut inconsistent_list = proof.clone();
    inconsistent_list["four_role_accounting"]["unsettled_roles"] = json!(["parent","parent","read_update2","read_update3"]);
    assert!(verify(&inconsistent_list,&reports).is_err());
    write_financial(selection.export_source_sequence + 1, &g.roles[&Role::Writer], true);
    verify(&proof,&reports).unwrap();
    assert!(verify(&false_settlement,&reports).is_err());
    let mut wrong_parent = proof.clone();
    wrong_parent["sources"]["parent"]["readback_receipt_head"] = json!("0".repeat(64));
    assert!(verify(&wrong_parent,&reports).is_err());
    let mut wrong_sources = proof.clone();
    wrong_sources["sources"]["read_update2"] = proof["sources"]["read_update3"].clone();
    assert!(verify(&wrong_sources,&reports).is_err());
    let mut wrong_reports = reports.clone();
    let changed = wrong_reports["writer"].replace("1.25e-08","1.35e-08");
    wrong_reports.insert("writer",changed.clone());
    assert!(verify(&proof,&wrong_reports).is_err());
    let mut rehashed = proof.clone();
    rehashed["sources"]["writer"]["result_sha256"] = json!(hash(changed.as_bytes()));
    rehashed["sources"]["writer"]["result_bytes"] = json!(changed.len());
    assert!(verify(&rehashed,&wrong_reports).is_err());
    let mut discloses_parent = reports;
    discloses_parent.insert("parent", "{}".into());
    assert!(verify(&proof,&discloses_parent).is_err());
    // The identical financial write changes the historical answer when it falls at the source head.
    db.execute("UPDATE events SET sequence=?1 WHERE sequence=?2", rusqlite::params![
        integer(selection.export_source_sequence).unwrap(), integer(selection.export_source_sequence + 1).unwrap()]).unwrap();
    discloses_parent.remove("parent");
    verify(&false_settlement,&discloses_parent).unwrap();
    assert!(verify(&proof,&discloses_parent).is_err());
}
