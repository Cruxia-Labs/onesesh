use super::*;
use std::collections::BTreeMap;
fn command(id:&str,kind:&str,payload:Value)->Envelope {
    Envelope{schema_version:2,command_id:id.into(),expected_head:None,preconditions:BTreeMap::new(),command_type:kind.into(),payload}
}
fn fixture(path:&std::path::Path)->Store {
    let mut s=Store::create(path,"episode-command-tests").unwrap();
    for session in ["s","other"] {
        s.execute(&command(&format!("session-{session}"),"session.create",json!({"session_id":session}))).unwrap();
        s.execute(&command(&format!("inv-{session}"),"investigation.create",json!({"session_id":session,"investigation_id":session,"question":"Recovery fixture"}))).unwrap();
    }
    s
}
fn author(s:&mut Store,id:&str)->Envelope {
    // Deliberately omit optional source_record_id; recovery must retain omission.
    let mut c=command(id,"episode.author_next_action",json!({"session_id":"s","investigation_id":"s","kind":"record_followup_question","instruction":"Ask the next question"}));
    c.expected_head=Some(s.info().unwrap().head);
    for key in ["session:s","investigation:s","episode_action:s"] {
        c.preconditions.insert(key.into(),read_entity(&s.connection,key).unwrap().map_or(0,|e|e.version));
    }
    s.execute(&c).unwrap();c
}
#[test]
fn recovery_retains_original_request_is_scoped_and_pure_across_restart() {
    let dir=tempfile::tempdir().unwrap();let path=dir.path().join("lab.db");let mut s=fixture(&path);
    let old=author(&mut s,"old");let receipt=s.receipt("old").unwrap().unwrap();
    author(&mut s,"replacement");
    let before=s.info().unwrap();let disk=std::fs::read(&path).unwrap();
    let changes:u64=s.connection.query_row("SELECT total_changes()",[],|r|unsigned(r,0)).unwrap();
    let recovered=s.episode_command("s","s","old").unwrap();
    assert_eq!(recovered["command"],serde_json::to_value(&old).unwrap());
    assert!(recovered["command"]["payload"].get("source_record_id").is_none());
    assert_eq!(recovered["receipt"],serde_json::to_value(receipt).unwrap());
    assert_eq!(recovered["head"],before.head);
    for (session,inv,id) in [("other","other","old"),("other","s","old"),("s","s","missing"),("s","s","session-s")] {
        assert!(matches!(s.episode_command(session,inv,id),Err(LabError::NotFound(_))));
    }
    assert_eq!(s.info().unwrap(),before);assert_eq!(std::fs::read(&path).unwrap(),disk);
    assert_eq!(s.connection.query_row("SELECT total_changes()",[],|r|unsigned(r,0)).unwrap(),changes);
    // A revoked/missing ORIGINAL source must fail even though the current action
    // has no source and would otherwise be visible.
    let mut sourced=old.clone();sourced.payload["source_record_id"]=json!("revoked-original");
    assert!(matches!(lab_core::episode::authorize_command_recovery(&SqlReader(&s.connection),"s","s",&sourced,&[]),Err(LabError::NotFound(_))));
    drop(s);let s=Store::open(&path,"episode-command-tests").unwrap();
    assert_eq!(s.episode_command("s","s","old").unwrap(),recovered);
}
#[test]
fn followup_recovery_checks_attribution_and_current_scope() {
    let dir=tempfile::tempdir().unwrap();let mut s=fixture(&dir.path().join("lab.db"));author(&mut s,"author");
    let mut c=command("followup","episode.record_followup_question",json!({"session_id":"s","investigation_id":"s","followup_id":"f","question":"What changed?"}));
    for key in ["session:s","investigation:s","episode_action:s"] {c.preconditions.insert(key.into(),read_entity(&s.connection,key).unwrap().unwrap().version);}
    s.execute(&c).unwrap();author(&mut s,"replacement");
    assert_eq!(s.episode_command("s","s","followup").unwrap()["command"],serde_json::to_value(&c).unwrap());
    let note=s.episode_followup("s","s","f").unwrap();let mut wrong=c.clone();wrong.payload["question"]=json!("Different question");
    assert!(lab_core::episode::authorize_command_recovery(&SqlReader(&s.connection),"s","s",&wrong,&[note.clone()]).is_err());
    assert!(lab_core::episode::authorize_command_recovery(&SqlReader(&s.connection),"s","s",&c,&[]).is_err());
    assert!(matches!(s.episode_command("other","other","followup"),Err(LabError::NotFound(_))));
}
#[test]
fn selected_event_and_receipt_corruption_fail_closed() {
    for corrupt_event in [true,false] {
        let dir=tempfile::tempdir().unwrap();let mut s=fixture(&dir.path().join("lab.db"));author(&mut s,"old");
        if corrupt_event {
            s.connection.execute_batch("DROP TRIGGER events_no_update; UPDATE events SET event_json='{}' WHERE command_id='old';").unwrap();
        } else {
            s.connection.execute_batch("DROP TRIGGER receipts_no_update; UPDATE command_receipts SET head='bad' WHERE command_id='old';").unwrap();
        }
        assert!(matches!(s.episode_command("s","s","old"),Err(LabError::Storage(_))));
    }
}

#[test]
fn historical_recovery_rejects_broken_successor_link() {
    let dir=tempfile::tempdir().unwrap();let mut s=fixture(&dir.path().join("lab.db"));
    author(&mut s,"old");author(&mut s,"replacement");
    s.connection.execute_batch("DROP TRIGGER events_no_update; UPDATE events SET previous_head='bad' WHERE command_id='replacement';").unwrap();
    assert!(matches!(s.episode_command("s","s","old"),Err(LabError::Storage(_))));
}

#[test]
fn historical_author_rechecks_revoked_original_grant_after_action_replacement() {
    struct Overlay<'a>{store:&'a Store,record:Entity,grant:Entity}
    impl lab_core::StateReader for Overlay<'_> {
        fn entity(&self,key:&str)->Result<Option<Entity>,LabError>{
            if key==self.record.key {return Ok(Some(self.record.clone()));}
            if key==self.grant.key {return Ok(Some(self.grant.clone()));}
            self.store.entity(key)
        }
    }
    let dir=tempfile::tempdir().unwrap();let mut s=fixture(&dir.path().join("lab.db"));
    let mut old=author(&mut s,"old");author(&mut s,"replacement");
    old.payload["source_record_id"]=json!("original-record");
    let digest="a".repeat(64);
    let record=Entity{key:"scientific_record:original-record".into(),kind:"scientific_record".into(),version:1,data:json!({
        "record_id":"original-record","investigation_id":"s","document":{"sha256":digest,"size_bytes":1},
        "kind":"observation","sources":[],"dependencies":[],"revises":null,
        "grant_bindings":[{"grant_id":"original-grant","artifact_sha256":digest,"version":1}],"scientific_validity_established":false})};
    let grant=Entity{key:"scientific_grant:original-grant".into(),kind:"scientific_grant".into(),version:1,data:json!({
        "grant_id":"original-grant","investigation_id":"s","artifact_sha256":digest,"active":true,"size_bytes":1})};
    let mut reader=Overlay{store:&s,record,grant};
    lab_core::episode::authorize_command_recovery(&reader,"s","s",&old,&[]).unwrap();
    reader.grant.data["active"]=json!(false);reader.grant.version=2;
    assert!(matches!(lab_core::episode::authorize_command_recovery(&reader,"s","s",&old,&[]),Err(LabError::NotFound(_))));
    // The replacement is still readable, establishing that denial came from
    // the original command's source rather than the current action's source.
    assert!(s.episode_command("s","s","replacement").is_ok());
}
