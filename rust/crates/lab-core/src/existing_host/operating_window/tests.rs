use super::*;

#[derive(Default)]
struct Memory(BTreeMap<String, Entity>);
impl StateReader for Memory {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> { Ok(self.0.get(key).cloned()) }
}
impl Memory {
    fn apply(&mut self, rows: Vec<Entity>) { for e in rows { self.0.insert(e.key.clone(), e); } }
    fn command(&self, kind: &str, id: &str, payload: Value, b: &Binding) -> Envelope {
        let mut preconditions = self.0.iter().map(|(k,e)|(k.clone(),e.version)).collect::<BTreeMap<_,_>>();
        preconditions.entry(b.entity_key()).or_insert(0);
        Envelope { schema_version:2, command_id:id.into(),expected_head:None,preconditions,command_type:kind.into(),payload }
    }
    fn attempt(&mut self, id: &str, execution: &str) {
        self.apply(vec![created("attempt",id,to_value(ex::AttemptData {
            attempt_id:id.into(),execution_id:execution.into(),status:ex::AttemptStatus::Dispatching,
            worker_id:Some("worker".into()),consumption_command_id:None,collection_id:None,recovery_reason:None,
        }).unwrap())]);
    }
}
fn binding() -> Binding {
    Binding {schema_version:1,profile:PROFILE.into(),generation:"generation".into(),window_id:"window".into(),
        manifest_sha256:"a".repeat(64),maximum_new_worker_starts:2,valid_from_unix_seconds:100,valid_until_unix_seconds:200}
}
fn enrolled(b: &Binding) -> Memory {
    let mut r=Memory::default();let c=r.command("authority.existing_host_enroll","enroll",json!({}),b);
    r.apply(enroll(&c,&r,b,"generation",100).unwrap());r
}
fn start(r: &Memory,b: &Binding,id:&str,command:&str) -> (Envelope,Vec<Entity>) {
    let c=r.command("attempt.consume_start",command,json!({"attempt_id":id,"worker_id":"worker"}),b);
    let (e,mut a)=attempt(r,id).unwrap();a.status=ex::AttemptStatus::StartConsumed;a.consumption_command_id=Some(command.into());
    (c,vec![changed(e,to_value(a).unwrap()).unwrap()])
}
#[test]
fn shared_window_counts_distinct_executions_and_refuses_third() {
    let b=binding();let mut r=enrolled(&b);
    for (id,execution,command) in [("a","scope-one-execution","start-a"),("b","scope-two-execution","start-b")] {
        r.attempt(id,execution);let(c,mut writes)=start(&r,&b,id,command);
        writes.extend(consume(&c,&r,&b,"generation",150,&writes).unwrap());r.apply(writes);
    }
    r.attempt("c","scope-three-execution");let(c,writes)=start(&r,&b,"c","start-c");
    assert!(consume(&c,&r,&b,"generation",150,&writes).is_err());
    let saved:Consumption=parse_stored(&r.0[&b.entity_key()].data).unwrap();assert_eq!(saved.attempts.len(),2);
}
#[test]
fn stale_parallel_preparation_conflicts_without_mutation() {
    let b=binding();let mut r=enrolled(&b);r.attempt("a","ea");r.attempt("b","eb");
    let(ca,mut wa)=start(&r,&b,"a","ca");let(cb,wb)=start(&r,&b,"b","cb");
    wa.extend(consume(&ca,&r,&b,"generation",150,&wa).unwrap());r.apply(wa);
    let before=r.0.clone();assert!(consume(&cb,&r,&b,"generation",150,&wb).is_err());assert_eq!(r.0,before);
}
#[test]
fn same_window_reenrollment_preserves_count_and_rejects_rebinding() {
    let b=binding();let mut r=enrolled(&b);r.attempt("a","ea");let(c,mut writes)=start(&r,&b,"a","ca");
    writes.extend(consume(&c,&r,&b,"generation",150,&writes).unwrap());r.apply(writes);
    let c=r.command("authority.existing_host_enroll","second-policy",json!({}),&b);
    assert!(enroll(&c,&r,&b,"generation",150).unwrap().is_empty());
    for change in 0..3 {
        let mut changed=b.clone();match change {0=>changed.maximum_new_worker_starts=3,1=>changed.manifest_sha256="b".repeat(64),_=>changed.generation="other".into()};
        assert!(enroll(&c,&r,&changed,&changed.generation,150).is_err());
    }
}
#[test]
fn new_command_cannot_reconsume_an_attempt_even_after_failed_outcome() {
    let b=binding();let mut r=enrolled(&b);r.attempt("a","ea");let(c,mut writes)=start(&r,&b,"a","ca");
    writes.extend(consume(&c,&r,&b,"generation",150,&writes).unwrap());r.apply(writes);
    let (e,mut a)=attempt(&r,"a").unwrap();a.status=ex::AttemptStatus::Failed;r.apply(vec![changed(e,to_value(a).unwrap()).unwrap()]);
    let(c,writes)=start(&r,&b,"a","new-command");assert!(consume(&c,&r,&b,"generation",150,&writes).is_err());
    let data:Consumption=parse_stored(&r.0[&b.entity_key()].data).unwrap();assert_eq!(data.attempts.len(),1);
}
#[test]
fn expiry_generation_missing_preconditions_and_wrong_write_refuse() {
    let b=binding();let mut r=enrolled(&b);r.attempt("a","ea");let(c,writes)=start(&r,&b,"a","ca");
    for now in [99,200,u64::MAX] { assert!(consume(&c,&r,&b,"generation",now,&writes).is_err()); }
    assert!(consume(&c,&r,&b,"other",150,&writes).is_err());
    let mut no_cas=c.clone();no_cas.preconditions.remove(&b.entity_key());assert!(consume(&no_cas,&r,&b,"generation",150,&writes).is_err());
    assert!(consume(&c,&r,&b,"generation",150,&[]).is_err());
    let mut wrong=writes.clone();wrong[0].data["consumption_command_id"]=json!("someone-else");
    assert!(consume(&c,&r,&b,"generation",150,&wrong).is_err());
}
#[test]
fn bound_codec_and_half_open_time_are_fixed() {
    let mut b=binding();assert!(b.check_time("generation",100).is_ok());assert!(b.check_time("generation",199).is_ok());
    let mut v=to_value(&b).unwrap();v["extra"]=json!(true);assert!(serde_json::from_value::<Binding>(v).is_err());
    b.maximum_new_worker_starts=0;assert!(b.validate().is_err());b.maximum_new_worker_starts=17;assert!(b.validate().is_err());
    b.maximum_new_worker_starts=2;b.valid_until_unix_seconds=100+86401;assert!(b.validate().is_err());
}

#[test]
fn old_policy_encoding_is_unchanged_and_window_requires_new_profile() {
    use crate::existing_host::{PolicyDocument, PROFILE as OLD_PROFILE, PROFILE_V4};
    let old=json!({
        "schema_version":1,"profile":OLD_PROFILE,"handoff_id":"handoff","source_inventory_sha256":"a".repeat(64),
        "budget_id":"budget","activation_id":"activation","activation_current_version":1,"capability_id":"tiny",
        "target_enrollment_sha256":"b".repeat(64),"adapter_release_sha256":"c".repeat(64),"sender_config_sha256":"d".repeat(64),
        "standing_authority_sha256":"e".repeat(64),"collector_release_sha256":"f".repeat(64),"resource_evidence_sha256":"1".repeat(64),
        "maximum_timeout_seconds":10,"maximum_input_bytes":1024,"maximum_output_bytes":1024,"maximum_scope_entries":2,
        "scratch_limit_bytes":4096,"retention_allocation_bytes":65536,"proof_publication_partition_bytes":4096,
        "retained_bytes_per_execution":8192,"command_metadata_bytes":1024,"valid_from_unix_seconds":100,
        "valid_until_unix_seconds":200,"authorized_host_until_unix_seconds":210
    });
    let mut d:PolicyDocument=serde_json::from_value(old.clone()).unwrap();
    assert!(d.operating_window.is_none());assert!(d.valid_release_roles());
    assert_eq!(canonical_record_bytes(&to_value(&d).unwrap()).unwrap(),canonical_record_bytes(&old).unwrap());
    d.operating_window=Some(binding());assert!(!d.valid_release_roles());
    d.schema_version=4;d.profile=PROFILE_V4.into();d.adapter_release_sha256=crate::activation::MIXED_TRAIN.into();
    d.evaluation_release_sha256=Some(crate::activation::MIXED_DRAW.into());assert!(d.valid_release_roles());
    let encoded=to_value(&d).unwrap();assert_eq!(encoded["operating_window"]["profile"],PROFILE);
    d.operating_window=None;assert!(!d.valid_release_roles());
}

#[test]
fn collection_and_recovery_cannot_refund_or_consume_a_start() {
    let b=binding();let r=enrolled(&b);let before=r.0.clone();
    for kind in ["attempt.collect_local","execution.settle_local","execution.recover"] {
        let c=r.command(kind,"later",json!({}),&b);
        assert!(consume(&c,&r,&b,"generation",500,&[]).is_err());
        assert_eq!(r.0,before);
    }
}

#[test]
fn window_key_roundtrips_as_a_schema2_precondition_without_new_command_authority() {
    let b=binding();let r=enrolled(&b);
    let c=r.command("attempt.consume_start","wire-window",json!({"attempt_id":"a","worker_id":"worker"}),&b);
    validate_envelope(&c).unwrap();
    let raw=canonical_record_bytes(&to_value(&c).unwrap()).unwrap();
    assert_eq!(decode_envelope(&raw).unwrap(),c);
    // Registration permits a CAS key, not a caller-created window command.
    let mut invented=c.clone();invented.command_type="existing_host_window_starts.enroll".into();
    assert!(ex::validate(&invented).is_err());
}

#[test]
fn window_key_registration_preserves_closed_kind_id_and_version_guards() {
    for key in ["existing_host_window_start:window","existing_host_window_starts_extra:window",
        "existing_host_window_starts:","existing_host_window_starts:bad/name","existing_host_window_starts:bad:extra"] {
        assert!(validate_entity_key(key).is_err(),"{key}");
    }
    let b=binding();let r=enrolled(&b);let mut c=r.command("attempt.consume_start","bad-version",json!({"attempt_id":"a","worker_id":"worker"}),&b);
    c.preconditions.insert(b.entity_key(),i64::MAX as u64+1);
    assert!(validate_envelope(&c).is_err());
}
