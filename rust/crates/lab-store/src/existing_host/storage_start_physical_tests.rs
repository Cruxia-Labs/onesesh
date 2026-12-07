//! Request/owner rejection tests, not a positive authenticated collector drill.
use super::*;
use serde_json::json;
#[test]
fn start_capture_requires_exact_current_unconsumed_cpu_owner(){
    let request=ex::AttemptRequest{attempt_id:"a".into(),worker_id:"w".into()};
    let attempt=ex::AttemptData{attempt_id:"a".into(),execution_id:"e".into(),status:ex::AttemptStatus::Dispatching,
        worker_id:Some("w".into()),consumption_command_id:None,collection_id:None,recovery_reason:None};
    let worker=ex::WorkerData{worker_id:"w".into(),active_attempt_id:Some("a".into())};
    assert!(validate_start_owner(&request,&attempt,&worker,"a",ex::ResourceClass::Cpu).is_ok());
    for i in 0..8{
        let mut a=attempt.clone();let mut w=worker.clone();let mut current="a";let mut class=ex::ResourceClass::Cpu;
        match i{0=>a.status=ex::AttemptStatus::Queued,1=>a.status=ex::AttemptStatus::StartConsumed,
            2=>a.worker_id=Some("other".into()),3=>a.consumption_command_id=Some("old".into()),
            4=>w.active_attempt_id=Some("other".into()),5=>w.worker_id="other".into(),
            6=>current="other",7=>class=ex::ResourceClass::Gpu,_=>unreachable!()}
        assert!(validate_start_owner(&request,&a,&w,current,class).is_err(),"case{i}");
    }
}
#[test]
fn start_capture_on_real_empty_store_neither_accepts_enrollment_nor_invents_attempt(){
    let temp=tempfile::tempdir().unwrap();let store=Store::create(&temp.path().join("lab.db"),"start-capture").unwrap();
    let before=store.info().unwrap();
    let mut c=Envelope{schema_version:2,command_id:"start-inspection".into(),expected_head:None,
        preconditions:std::collections::BTreeMap::from([("attempt:a".into(),0)]),
        command_type:"attempt.consume_start".into(),payload:json!({"attempt_id":"a","worker_id":"w"})};
    assert!(store.capture_existing_host_start_physical_v3(&c).is_err());
    c.command_type="authority.existing_host_enroll".into();c.payload=json!({"policy_sha256":"1".repeat(64)});
    assert!(store.capture_existing_host_start_physical_v3(&c).is_err());
    assert_eq!(store.info().unwrap(),before);assert!(store.receipt("start-inspection").unwrap().is_none());store.verify().unwrap();
}
