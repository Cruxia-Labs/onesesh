use super::*;
use lab_accounting::{self as ac, Money};
use std::collections::BTreeMap;

pub(crate) const STATEMENT: &[u8] = include_bytes!("observation.json");
const CAMPAIGN:&str="a3bf5ba54513426b849b86958480695da6b32a0540845f1b231e7a2565fccac6";
const EXEC:&str="exec_0957a908a8436c57d2e91590e3f2ac67";
const ATTEMPT:&str="attempt_4950a85be885a54746bb40cd580786cc";
const WORKER:&str="olmo-worker-0957a908a8436c57d2e91590e3f2ac67";
const START:&str="olmo-parent-start-attempt_4950a85be885a54746bb40cd580786cc";
const FRAME:&str="322ae209c26c342201fb16067bec993a8746f4c1af582f79cf25d931090c6933";
const CLOSED_HEAD:&str="2b163b7de0cb847e301d8bbf981a602c51647f655d4ae08864dc8b93e3f9b83d";
pub(crate) fn enrollment()->Enrollment{
    Enrollment{statement_sha256:"3cb59ff08282cb16469fb0b892be6aeb59b3da9f66b55c26d264a9d1ad564d1e".into(),
        observer_source_sha256:"72ab2393e4c255c277dd3e2aaa354c14608b23b3ada8fe2f27696afb87be41d2".into(),
        closed_head:CLOSED_HEAD.into(),reservation_nano_usd:2_592_000_000}
}
fn observe(r:&impl StateReader,bytes:&[u8])->Result<Transition,LabError>{
    super::observe(r,&enrollment(),bytes)
}

pub(crate) struct Mem { pub(crate) rows: BTreeMap<String,Entity>, close_head: String }
impl StateReader for Mem {
    fn entity(&self, k: &str) -> Result<Option<Entity>,LabError> { Ok(self.rows.get(k).cloned()) }
    fn entity_source_head(&self,k:&str,t:&str)->Result<Option<String>,LabError>{
        Ok(if (k,t)==("lab:control","lab.pause") {Some(self.close_head.clone())} else {None})
    }
}

impl Mem {
    pub(crate) fn put(&mut self, kind: &str, id:&str, value:Value) {
        let e=created(kind,id,value); self.rows.insert(e.key.clone(),e);
    }
    pub(crate) fn apply(&mut self, t:&Transition) {
        for e in &t.writes { self.rows.insert(e.key.clone(),e.clone()); }
    }
}

pub(crate) fn fixture() -> Mem {
    let mut m=Mem {rows:BTreeMap::new(),close_head:CLOSED_HEAD.into()};
    let money=|n|Money::new(n).unwrap();
    let pin="1".repeat(64);
    let mut ledger=ac::new_first_execution(EXEC.into(),ATTEMPT.into(),money(2_592_000_000)).unwrap();
    ledger=ac::project_first_start_consumed(&ac::project_first_claim(&ledger).unwrap()).unwrap();
    let other=ac::new_first_execution("other".into(),"other-attempt".into(),money(1_728_000_000)).unwrap();
    let totals=ac::replace_contribution(&ac::execution_contribution(&ledger).unwrap(),None,
        Some(&ac::execution_contribution(&other).unwrap())).unwrap();
    m.put("lab","control",json!({"paused":true}));
    m.put("budget","budget",json!({"budget_id":"budget","approval_sha256":pin,"totals":totals,
        "authority":ac::Authority::new(money(30_000_000_000),money(30_000_000_000)).unwrap()}));
    m.put("execution",EXEC,json!({"execution_id":EXEC,"investigation_id":"test-investigation","scope_id":"scope",
        "scope_sha256":pin,"plan_sha256":olmo::PLAN,"budget_id":"budget","specification_sha256":pin,
        "instrument_sha256":pin,"request_sha256":olmo::PARENT,"resource_class":"gpu","reservation_nano_usd":2592000000i64,
        "first_attempt_id":ATTEMPT,"current_attempt_id":ATTEMPT,"first_collection_id":null,"hard_conflict":false,
        "replication_of":null,"grant_bindings":[],"ledger":ledger}));
    m.put("attempt",ATTEMPT,json!({"attempt_id":ATTEMPT,"execution_id":EXEC,"status":"start_consumed",
        "worker_id":WORKER,"consumption_command_id":START,"collection_id":null,"recovery_reason":null}));
    m.put("worker",WORKER,json!({"worker_id":WORKER,"active_attempt_id":ATTEMPT}));
    m.put("worker","other",json!({"worker_id":"other","active_attempt_id":"other-attempt"}));
    m.put("resource_capacity","gpu",json!({"resource_class":"gpu","active_attempt_ids":[ATTEMPT]}));
    m.put("resource_capacity","cpu",json!({"resource_class":"cpu","active_attempt_ids":["other-attempt"]}));
    let stage=olmo::StageUse{activation_id:pin.clone(),campaign_sha256:CAMPAIGN.into(),role:olmo::Role::Parent,
        execution_id:EXEC.into(),attempt_id:ATTEMPT.into(),worker_id:WORKER.into(),consumption_command_id:START.into(),
        request_sha256:olmo::PARENT.into()};
    m.put("olmo_stage_use",&olmo::stage_id(CAMPAIGN,olmo::Role::Parent),json!(stage));
    let obj=json!({"sha256":pin,"size_bytes":12});
    m.put("native_checkpoint_create_observation",ATTEMPT,json!({"attempt_id":ATTEMPT,"consumption_sequence":1459,
        "response_bound":true,"request":obj,"journal":obj,"response_frame":{"sha256":FRAME,"size_bytes":20}}));
    m
}

#[test]
fn failed_original_reopens_and_keeps_all_funds_and_other_slots() {
    let mut m=fixture();
    let first=observe(&m,STATEMENT).unwrap();
    if let Some(path)=std::env::var_os("PARENT_DISPOSITION_TEST_WRITES"){
        std::fs::write(path,serde_json::to_vec(&first.writes).unwrap()).unwrap();
    }
    let original=m.rows.clone();
    m.apply(&first);
    let (_,attempt)=ex::attempt(&m,ATTEMPT).unwrap();
    assert_eq!(attempt.status,ex::AttemptStatus::Failed);
    let (_,execution)=ex::execution(&m,EXEC).unwrap();
    assert_eq!(execution.ledger.status(),ac::Status::Failed);
    assert_eq!(execution.ledger.nominal_reservation().get(),2_592_000_000);
    assert!(!execution.ledger.attempts()[0].settled());
    assert_eq!(execution.ledger.attempts()[0].known_cost(),None);
    assert_eq!(execution.ledger.settled_spend().get(),0);
    assert_eq!(original["budget:budget"].data,m.rows["budget:budget"].data);
    assert_eq!(original["worker:other"],m.rows["worker:other"]);
    assert_eq!(original["resource_capacity:cpu"],m.rows["resource_capacity:cpu"]);
    assert_eq!(m.rows["resource_capacity:gpu"].data["active_attempt_ids"],json!([]));
    assert_eq!(m.rows[&key("worker",WORKER)].data["active_attempt_id"],Value::Null);
    assert!(!m.rows.contains_key(&key("olmo_stage_readback",&olmo::stage_id(CAMPAIGN,olmo::Role::Parent))));
    assert!(observe(&m,STATEMENT).unwrap().writes.is_empty());
    m.rows.get_mut(&key(KIND,ATTEMPT)).unwrap().data["task_id"]=json!("ta-other");
    assert!(ex::attempt(&m,ATTEMPT).is_err());
    assert!(observe(&m,STATEMENT).is_err());
}

#[test]
fn source_mismatch_stale_closure_live_controls_or_wrong_slot_cannot_release() {
    let mut m=fixture();
    assert!(observe(&m,b"{\"status\":2,\"exitcode\":1}").is_err());
    let create=key("native_checkpoint_create_observation",ATTEMPT);
    m.rows.get_mut(&create).unwrap().data["response_frame"]["sha256"]=json!("0".repeat(64));
    assert!(observe(&m,STATEMENT).is_err());
    for (entity,field,bad) in [
        ("lab:control".to_owned(),"paused",json!(false)),
        (key("olmo_stage_use",&olmo::stage_id(CAMPAIGN,olmo::Role::Parent)),"consumption_command_id",json!("another-start")),
        (key("worker",WORKER),"active_attempt_id",json!("other-attempt")),
        ("resource_capacity:gpu".to_owned(),"active_attempt_ids",json!(["other-attempt"])),
        (key("native_checkpoint_create_observation",ATTEMPT),"consumption_sequence",json!(1460)),
    ] {
        let mut m=fixture(); m.rows.get_mut(&entity).unwrap().data[field]=bad;
        assert!(observe(&m,STATEMENT).is_err(),"accepted {field}");
    }
    let mut m=fixture();m.close_head="stale".into();assert!(observe(&m,STATEMENT).is_err());
}

#[test]
fn a_positive_parent_and_a_failure_cannot_coexist() {
    let mut m=fixture();
    m.put("olmo_stage_readback",&olmo::stage_id(CAMPAIGN,olmo::Role::Parent),json!({"conflict":true}));
    assert!(observe(&m,STATEMENT).is_err());
}

#[test]
fn another_enrolled_parent_uses_the_same_transition_and_rejects_the_first_jobs_evidence() {
    let mut m=fixture();
    let sibling="attempt_other_enrolled_parent";
    let execution="exec_other_enrolled_parent";
    let frame="8".repeat(64);
    let campaign="9".repeat(64);
    let rename=|s:String|s.replace(ATTEMPT,sibling).replace(EXEC,execution).replace(CAMPAIGN,&campaign).replace(FRAME,&frame);
    m.rows=m.rows.into_iter().map(|(key,entity)|{
        let encoded=rename(serde_json::to_string(&entity).unwrap());
        (rename(key),serde_json::from_str(&encoded).unwrap())
    }).collect();
    let mut statement:Value=serde_json::from_slice(STATEMENT).unwrap();
    statement["attempt"]=json!(sibling);
    statement["campaign"]=json!(campaign);
    statement["create_frame_sha256"]=json!(frame);
    statement["task"]=json!("ta-generated-sibling");
    statement["sandbox"]=json!("sb-generated-sibling");
    statement["source_sha256"]=json!("7".repeat(64));
    let bytes=serde_json::to_vec(&statement).unwrap();
    let approved=Enrollment{statement_sha256:format!("{:x}",Sha256::digest(&bytes)), observer_source_sha256:"7".repeat(64),..enrollment()};
    assert!(super::observe(&m,&approved,STATEMENT).is_err());
    assert!(super::observe(&m,&enrollment(),&bytes).is_err());
    let t=super::observe(&m,&approved,&bytes).unwrap();
    m.apply(&t);
    assert_eq!(ex::attempt(&m,sibling).unwrap().1.status,ex::AttemptStatus::Failed);
    assert!(super::observe(&m,&approved,&bytes).unwrap().writes.is_empty());
}

