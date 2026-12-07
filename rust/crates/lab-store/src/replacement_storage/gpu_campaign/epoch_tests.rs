use super::*;

#[test]
fn successor_epoch_reopens_one_closed_cut_with_distinct_admin_ids_and_preserved_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("epoch.db");
    let mut db = Store::create(&path, "generated-epoch").unwrap();
    let pause = |id: String, closed, head: Option<&str>, version|
        command(&id,"lab.pause",json!({"paused":closed}), head, &[("lab:control", version)]);
    let policy = db.execute(&pause("fixture-initial".into(), true, None, 0)).unwrap();
    let mut g = gate();
    g.policy_sequence = policy.sequence;
    db.gpu_campaign_gate = Some(g.clone());
    assert!(db.olmo_epoch_receipt_ids().is_none());
    let old_open = pause(g.window_command(false), false, Some(&policy.head), 1);
    let first = db.execute(&old_open).unwrap();
    let session = command(&format!("{}-session",g.investigation), "session.create",
        json!({"session_id":g.investigation}), Some(&first.head), &[(&format!("session:{}",g.investigation),0)]);
    let prefix = db.execute(&session).unwrap();
    let old_close = pause(g.window_command(true), true, None, 2);
    let last = db.execute(&old_close).unwrap();
    let r = &g.roles[&Role::Inspector];
    let original_scope = command(&r.scope, "execution.scope_admit", json!({"scope_id":r.scope,
        "scope_sha256":"f".repeat(64),"investigation_id":g.investigation}), Some(&prefix.head), &[("lab:control",2)]);
    let e = epoch::SelectedEpoch::fixture(&first,&last,&original_scope);
    let open2 = pause(e.command("open"), false, Some(&last.head), 3);
    let close2 = pause(e.command("close"), true, None, 4);
    let policy_cut = StoreInfo { sequence: policy.sequence, head: policy.head, ..db.info().unwrap() };
    assert!(db.execute(&open2).is_err()); // legacy gate stays closed
    g.epoch = Some(e.clone());
    db.gpu_campaign_gate = Some(g.clone());
    let r = &g.roles[&Role::Inspector];
    assert_eq!(db.olmo_epoch_receipt_ids().unwrap(),["open","close","inspector-scope"].map(|p|e.command(p)));
    let mut alias = command(&e.command("inspector-scope"),"execution.scope_admit",
        json!({"scope_id":r.scope,"scope_sha256":e.scope,"investigation_id":g.investigation}),
        Some(&last.head),&[("lab:control",4)]);
    g.validate_command(&alias).unwrap();
    assert!(g.check_next(&alias,&db.connection,&db.info().unwrap()).is_err());
    let mut bad = alias.clone();
    bad.payload["scope_sha256"] = json!("e".repeat(64));
    assert!(g.validate_command(&bad).is_err());
    bad = alias.clone();
    bad.payload["scope_id"] = json!(g.roles[&Role::Parent].scope);
    assert!(g.validate_command(&bad).is_err());
    let mut wrong_cut = open2.clone();
    wrong_cut.expected_head = Some(prefix.head.clone());
    assert!(db.execute(&wrong_cut).is_err());
    let mut false_ancestor = g.clone();
    false_ancestor.epoch.as_mut().unwrap().cut.1 = prefix.head.clone();
    db.gpu_campaign_gate = Some(false_ancestor);
    assert!(db.execute(&open2).is_err());
    db.gpu_campaign_gate = Some(g.clone());
    let second = db.execute(&open2).unwrap();
    assert_eq!(db.execute(&session).unwrap(),prefix);
    assert_eq!(db.execute(&old_close).unwrap(),last); // old receipt cannot close the new window
    assert_eq!(db.execute(&open2).unwrap(),second);
    assert_eq!(db.info().unwrap().head,second.head);
    alias.expected_head = Some(second.head.clone());
    g.check_next(&alias,&db.connection,&db.info().unwrap()).unwrap();
    bad = alias.clone();
    bad.preconditions.insert("unrelated".into(),0);
    assert!(g.check_next(&bad,&db.connection,&db.info().unwrap()).is_err());
    bad = alias.clone();
    bad.command_id = r.scope.clone();
    assert!(g.check_next(&bad,&db.connection,&db.info().unwrap()).is_err());
    let mut late = g.clone();
    late.epoch.as_mut().unwrap().expire_for_test();
    assert!(late.check_next(&alias,&db.connection,&db.info().unwrap()).is_err());
    assert!(late.check_next(&close2,&db.connection,&db.info().unwrap()).is_ok());
    assert!(!g.check_suffix(&db.connection,&db.artifacts,policy_cut.clone(), &db.info().unwrap()).unwrap());
    let closed = db.execute(&close2).unwrap();
    drop(db);
    let mut db = Store::open(&path, "generated-epoch").unwrap();
    assert!(g.check_suffix(&db.connection,&db.artifacts,policy_cut.clone(), &db.info().unwrap()).unwrap());
    let mut legacy=g.clone();legacy.epoch=None;
    assert!(legacy.check_suffix(&db.connection,&db.artifacts,policy_cut,&db.info().unwrap()).is_err());
    db.gpu_campaign_gate = Some(g);
    let mut third = open2.clone();
    third.expected_head = Some(closed.head.clone());
    third.preconditions.insert("lab:control".into(),5);
    assert!(db.execute(&third).is_err());
    assert!(db.execute(&pause("unapproved-successor".into(),false,Some(&closed.head),5)).is_err());
    assert_eq!(db.receipt(&session.command_id).unwrap().unwrap(),prefix);
    assert_eq!(db.receipt(&old_open.command_id).unwrap().unwrap(),first);
    assert_eq!(db.receipt(&old_close.command_id).unwrap().unwrap(),last);
    assert_eq!(db.info().unwrap().head,closed.head);
}

#[test]
fn successor_manifest_requires_exact_anchors_distinct_trusted_pins_and_bounded_time() {
    let mut g=gate();
    g.activation="b9b45db223c8c8ed869a7f76aa77ce0a893634fe3f751f9c28b40566bf5d73e1".into();
    g.campaign_sha="a3bf5ba54513426b849b86958480695da6b32a0540845f1b231e7a2565fccac6".into();
    let role_window="e".repeat(64);let grant=CampaignWindowEpoch::OWNER_GRANT.to_owned();
    let spec=json!({"schema":"olmo-closed-1441-successor/1", "activation_sha256":g.activation,
        "campaign_sha256":g.campaign_sha, "closed_head":"363c45332424caac0d1360be0af8834af27060318395e443456f60c3eef8938e",
        "forensic_receipt_sha256":"95b495a7122cb41675543ac96a837a46ff817402bad5c927cd2500ff279a999e",
        "owner_grant_sha256":grant,"role_window_sha256":role_window,
        "start_unix_seconds":1796244120u64,"end_unix_seconds":1796251320u64});
    let select=|x:Value| serde_json::from_value::<CampaignWindowEpoch>(x).map_err(storage)?.select(&g,&role_window,&grant);
    let epoch=select(spec.clone()).unwrap();
    assert_eq!(epoch.id,record_hash(&spec).unwrap());
    for (field,value) in [
        ("owner_grant_sha256",json!("a".repeat(64))), ("role_window_sha256",json!("a".repeat(64))),
        ("closed_head",json!("a".repeat(64))),("campaign_sha256",json!("a".repeat(64))),
        ("start_unix_seconds",json!(1796244119)),("end_unix_seconds",json!(1796251321)),
        ("future_permission",json!(true)),
    ] { let mut bad=spec.clone();bad[field]=value;assert!(select(bad).is_err()); }
}
