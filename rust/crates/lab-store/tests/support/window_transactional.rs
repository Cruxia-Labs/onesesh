//! Disposable V4 Store transactions. Inert proofs never qualify a real host.
use super::*;
use lab_store::local::{LocalCollectionAdmission, LocalReport};
use lab_core::execution as ex;

pub(super) fn empty_fixture() -> Fixture {
    // A separately generated, never-installed opening; preserve original fixture.
    let mut f = Fixture::new();
    let mut audit: Value = serde_json::from_slice(&f.audit).unwrap();
    for key in ["nominal_hold_nano_usd", "effective_hold_nano_usd", "unreserved_liability_nano_usd"] {
        audit["accounting"][key] = json!(0);
    }
    audit["accounting"]["available_nano_usd"] = json!(100);
    audit["accounting"]["executions"] = json!([]);
    audit["occupancy"]["cpu"]["active_count"] = json!(0);
    f.audit = encoded(&audit);
    let mut manifest: Value = serde_json::from_slice(&f.manifest).unwrap();
    manifest["audit"]["sha256"] = json!(hash(&f.audit));
    manifest["audit"]["size_bytes"] = json!(f.audit.len());
    f.manifest = encoded(&manifest);
    f.document.source_audit_sha256 = hash(&f.audit);
    f.document_bytes = bytes(&f.document);
    f
}
fn lab(maximum: u32) -> Lab {
    let mut l = Lab::configured_window(true, Some(maximum));
    l.enroll(); l.scoped(); l
}
fn key(l: &Lab) -> String { l.document.operating_window.as_ref().unwrap().entity_key() }
fn count(l: &Lab) -> usize {
    l.store.entity(&key(l)).unwrap().unwrap().data["attempts"].as_object().unwrap().len()
}
fn cmd(l: &Lab, id: &str, kind: &str, a: &str, e: &str, scope: &str, payload: Value) -> Envelope {
    let keys = l.keys(id).into_iter().map(|k| match k.as_str() {
        "attempt:a" => format!("attempt:{a}"), "execution:e" => format!("execution:{e}"),
        "execution_scope:scope" => format!("execution_scope:{scope}"),
        "operational_scope:scope" => format!("operational_scope:{scope}"),
        "operational_execution:e" => format!("operational_execution:{e}"),
        "existing_host_allocation:e" => format!("existing_host_allocation:{e}"), _ => k,
    }).collect();
    command(&l.store, id, kind, payload, keys)
}
fn second_scope(l: &mut Lab) {
    let old = l.scope_command(None, true);
    let mut payload = old.payload; payload["scope_id"] = json!("scope2");
    let c = cmd(l,"scope2","execution.scope_admit","a2","e2","scope2",payload);
    execute(&mut l.store,&c).unwrap();
}
fn claimed(l: &mut Lab, suffix: &str, scope: &str) {
    let a=format!("a{suffix}"); let e=format!("e{suffix}");
    let c=cmd(l,&format!("submit{suffix}"),"execution.submit",&a,&e,scope,json!({
        "execution_id":e,"attempt_id":a,"scope_id":scope,"specification_sha256":l.spec,
        "instrument_sha256":l.instrument,"request_sha256":l.request,"resource_class":"cpu",
        "reservation_nano_usd":0,"replication_of":if suffix.is_empty() { None } else { Some("e") }}));
    execute(&mut l.store,&c).unwrap();
    let c=cmd(l,&format!("claim{suffix}"),"attempt.claim",&a,&e,scope,json!({"attempt_id":a,"worker_id":format!("w{suffix}")}));
    execute(&mut l.store,&c).unwrap();
}
fn start(l: &Lab, suffix: &str, scope: &str) -> Envelope {
    let a=format!("a{suffix}"); let e=format!("e{suffix}");
    cmd(l,&format!("consume{suffix}"),"attempt.consume_start",&a,&e,scope,json!({"attempt_id":a,"worker_id":format!("w{suffix}")}))
}
fn failed_collection(l: &mut Lab, c: &Envelope, suffix: &str, scope: &str, revoke: bool) {
    let v=l.fresh_start(c).unwrap();
    let StartAdmission::Fresh { permit, .. }=l.store.consume_start(v).unwrap() else { panic!("fresh") };
    let complete=permit.invoke_tiny_bound(&l.sender, |_| Ok(LocalReport {
        outcome: ex::LocalOutcome::Failed, outputs: vec![], diagnostic_code: Some("inert_window_failure".into()),
    })).unwrap();
    if revoke { l.revoke(); }
    let a=format!("a{suffix}");let e=format!("e{suffix}");let collection=format!("collection{suffix}");
    let mut c=cmd(l,&format!("collect{suffix}"),"attempt.collect_local",&a,&e,scope,
        json!({"attempt_id":a,"collection_id":collection}));
    c.preconditions.insert(format!("local_collection:{collection}"),0);
    let LocalCollectionAdmission::Pending(s)=l.store.local_collection_admission(&c,complete).unwrap() else { panic!("pending") };
    l.store.execute_execution(s.publish().unwrap()).unwrap();
}
// Snapshot every durable application table, not just the counter and error text.
fn rows(l: &Lab) -> Vec<(String,Vec<Vec<String>>)> {
    let db=rusqlite::Connection::open(&l.original.path).unwrap();
    let mut names=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
    let names=names.query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
    names.into_iter().map(|name| {
        assert!(name.chars().all(|c|c.is_ascii_alphanumeric()||c=='_'));
        let mut q=db.prepare(&format!("SELECT * FROM {name}")).unwrap();let columns=q.column_count();
        let mut out=q.query_map([],|r| Ok((0..columns).map(|i| format!("{:?}",r.get_ref(i).unwrap())).collect::<Vec<_>>()))
            .unwrap().collect::<Result<Vec<_>,_>>().unwrap();out.sort();(name,out)
    }).collect()
}
#[test]
fn window_shared_across_scopes_and_failed_completion_does_not_refund() {
    let mut l=lab(2);second_scope(&mut l);claimed(&mut l,"","scope");
    let c=start(&l,"","scope");failed_collection(&mut l,&c,"","scope",false);
    claimed(&mut l,"2","scope2");let c=start(&l,"2","scope2");failed_collection(&mut l,&c,"2","scope2",false);
    assert_eq!(count(&l),2);
    claimed(&mut l,"3","scope");let c=start(&l,"3","scope");let before=rows(&l);
    assert!(l.fresh_start(&c).is_err());assert_eq!(rows(&l),before);l.store.verify().unwrap();
}
#[test]
fn window_sql_failures_roll_back_attempt_counter_event_and_receipt() {
    for target in ["counter","attempt","receipt"] {
        let mut l=lab(2);claimed(&mut l,"","scope");let c=start(&l,"","scope");
        let v=l.fresh_start(&c).unwrap();let before=rows(&l);
        // Trigger exists only in this disposable database, removed before verify.
        let sql=match target {
            "counter"=>"CREATE TRIGGER window_fault BEFORE UPDATE ON entities WHEN NEW.kind='existing_host_window_starts' BEGIN SELECT RAISE(ABORT,'window fixture fault'); END;",
            "attempt"=>"CREATE TRIGGER window_fault BEFORE UPDATE ON entities WHEN NEW.key='attempt:a' BEGIN SELECT RAISE(ABORT,'window fixture fault'); END;",
            _=>"CREATE TRIGGER window_fault BEFORE INSERT ON command_receipts BEGIN SELECT RAISE(ABORT,'window fixture fault'); END;",
        };
        let db=rusqlite::Connection::open(&l.original.path).unwrap();db.execute_batch(sql).unwrap();
        assert!(l.store.consume_start(v).is_err());assert_eq!(rows(&l),before);
        db.execute_batch("DROP TRIGGER window_fault").unwrap();drop(db);
        assert!(l.store.receipt(&c.command_id).unwrap().is_none());assert_eq!(count(&l),0);
        l.store.verify().unwrap();let path=l.original.path.clone();drop(l.store);
        Store::open(&path,"generation").unwrap().verify().unwrap();
    }
}
#[test]
fn window_sole_writer_rejects_second_owner_and_stale_distinct_attempt_commands() {
    let mut l=Lab::configured_window_empty(true,Some(1),true);l.enroll();l.scoped();second_scope(&mut l);
    assert!(l.handoff.imported_execution_ids.is_empty());
    claimed(&mut l,"","scope");claimed(&mut l,"2","scope2");
    let one=start(&l,"","scope");let two=start(&l,"2","scope2");
    let v1=l.fresh_start(&one).unwrap();
    // The daemon owns one writer. Independent clients prepare commands through
    // that owner; opening another authoritative Store is intentionally refused.
    assert!(matches!(Store::open(&l.original.path,"generation"),
        Err(LabError::Conflict(message)) if message == "another process owns the writer"));
    let v2=l.fresh_start(&two).unwrap();
    drop(l.store.consume_start(v1).unwrap());let before=rows(&l);
    assert!(l.store.consume_start(v2).is_err());assert_eq!(rows(&l),before);assert_eq!(count(&l),1);
    let fresh_two=start(&l,"2","scope2");assert!(l.fresh_start(&fresh_two).is_err());
    l.store.verify().unwrap();
}
#[test]
fn window_reopen_lost_ack_replay_is_exactly_once_and_remains_uncertain() {
    let mut l=lab(2);claimed(&mut l,"","scope");let c=start(&l,"","scope");
    let v=l.fresh_start(&c).unwrap();drop(l.store.consume_start(v).unwrap());
    let before=rows(&l);assert_eq!(count(&l),1);
    let path=l.original.path.clone();drop(l.store);l.store=Store::open(&path,"generation").unwrap();
    assert!(matches!(l.store.execution_admission(&c).unwrap(),ExecutionAdmission::Retained(_)));
    let mut changed=c.clone();changed.payload["worker_id"]=json!("different");
    assert!(l.store.execution_admission(&changed).is_err());
    let mut again=start(&l,"","scope");again.command_id="new-command-same-attempt".into();
    assert!(l.fresh_start(&again).is_err());assert_eq!(rows(&l),before);l.store.verify().unwrap();
}
#[test]
fn window_reenrollment_preserves_consumption_and_changed_binding_refuses() {
    let mut l=lab(2);claimed(&mut l,"","scope");let c=start(&l,"","scope");
    let v=l.fresh_start(&c).unwrap();drop(l.store.consume_start(v).unwrap());
    let before=l.store.entity(&key(&l)).unwrap();
    let c=l.policy_command("reenroll-window","authority.existing_host_enroll");
    let PolicyAdmission::Pending(s)=l.store.existing_host_admission(&c).unwrap() else { panic!("pending") };
    assert!(l.store.execute_existing_host_policy(s.verify(&l.resource_verifier()).unwrap()).is_err());
    assert_eq!(l.store.entity(&key(&l)).unwrap(),before);
    for field in ["generation","manifest","maximum"] {
        let saved=l.document.clone();let w=l.document.operating_window.as_mut().unwrap();
        match field { "generation"=>w.generation="other-generation".into(),"manifest"=>w.manifest_sha256=digest(56),_=>w.maximum_new_worker_starts=3 }
        l.stage_policy();let c=l.policy_command(&format!("changed-{field}"),"authority.existing_host_enroll");
        let before_rows=rows(&l);
        let outcome=l.store.existing_host_admission(&c).and_then(|a|match a {
            PolicyAdmission::Pending(s)=>s.verify(&l.resource_verifier()).and_then(|v|l.store.execute_existing_host_policy(v)),
            PolicyAdmission::Retained(_)=>panic!("unexpected receipt"),
        });
        assert!(outcome.is_err());assert_eq!(rows(&l),before_rows);assert_eq!(l.store.entity(&key(&l)).unwrap(),before);
        l.document=saved;
    }
    l.store.verify().unwrap();
}
#[test]
fn window_expiry_blocks_new_start_but_not_retained_receipt_or_collection() {
    let mut l=Lab::configured_window_empty(true,Some(2),true);
    let until=now()+5;
    l.document.valid_until_unix_seconds=until;
    l.document.operating_window.as_mut().unwrap().valid_until_unix_seconds=until;
    l.stage_policy();l.enroll();l.scoped();second_scope(&mut l);
    claimed(&mut l,"","scope");claimed(&mut l,"2","scope2");
    let c=start(&l,"","scope");let v=l.fresh_start(&c).unwrap();
    let StartAdmission::Fresh { permit, .. }=l.store.consume_start(v).unwrap() else { panic!("fresh") };
    let complete=permit.invoke_tiny_bound(&l.sender, |_| Ok(LocalReport {
        outcome: ex::LocalOutcome::Failed, outputs: vec![], diagnostic_code: Some("inert_expiry_fixture".into()),
    })).unwrap();
    let remaining=until.saturating_sub(now());assert!(remaining<=5);
    std::thread::sleep(Duration::from_secs(remaining+1));
    let second=start(&l,"2","scope2");let before=rows(&l);
    assert!(l.fresh_start(&second).is_err());assert_eq!(rows(&l),before);
    assert!(matches!(l.store.execution_admission(&c).unwrap(),ExecutionAdmission::Retained(_)));
    l.revoke();
    let pause=command(&l.store,"pause-expired","lab.pause",json!({"paused":true}),vec!["lab:control".into()]);
    l.store.execute(&pause).unwrap();
    let mut collect=cmd(&l,"collect-expired","attempt.collect_local","a","e","scope",json!({"attempt_id":"a","collection_id":"expired-result"}));
    collect.preconditions.insert("local_collection:expired-result".into(),0);
    let LocalCollectionAdmission::Pending(s)=l.store.local_collection_admission(&collect,complete).unwrap() else { panic!("pending") };
    l.store.execute_execution(s.publish().unwrap()).unwrap();
    assert_eq!(count(&l),1);l.store.verify().unwrap();
}
#[test]
fn window_missing_evidence_or_production_shaped_fixture_cannot_start() {
    let mut l=lab(2);claimed(&mut l,"","scope");let c=start(&l,"","scope");let before=rows(&l);
    let unqualified=execution_proof(&l.store,&c).unwrap();
    assert!(l.store.consume_start(unqualified).is_err());
    let mut proof=l.resources.clone();proof.profile=policy::PRODUCTION_PROOF_V3.into();
    assert!(FixedExistingHostVerifier::test_fixture_v2(proof,l.evidence.clone(),Duration::from_secs(30),l.configuration_v2.clone().unwrap()).is_err());
    let v=execution_proof(&l.store,&c).unwrap().qualify_operational_start(&l.operational,&l.sender).unwrap();
    assert!(v.qualify_existing_host_start(&FixedExistingHostVerifier::unavailable()).is_err());
    assert_eq!(rows(&l),before);assert_eq!(count(&l),0);
}
