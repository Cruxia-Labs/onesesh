use super::*;
use crate::{execution::{self,Evidence}, StateReader};
use std::collections::BTreeMap;

struct Rows(BTreeMap<String,Entity>);
impl StateReader for Rows {
    fn entity(&self,k:&str)->Result<Option<Entity>,LabError>{Ok(self.0.get(k).cloned())}
}

fn fixture()->(Tranche,Rows){
    // Synthetic native budget including an independently protected nominal total.
    let data=json!({"budget_id":"legacy","approval_sha256":ORIGINAL_APPROVAL,
        "authority":{"ceiling_nano_usd":CEILING,"released_nano_usd":OLD},
        "totals":{"reserved_nano_usd":RESERVED.to_string(),"spent_nano_usd":SPENT.to_string(),
                 "nominal_reservation_nano_usd":"1000000"}});
    let e=Entity{key:"budget:legacy".into(),kind:"budget".into(),version:10,data:data.clone()};
    let control=Entity{key:"lab:control".into(),kind:"lab".into(),version:288,data:json!({"paused":true})};
    let t=Tranche{schema:"olmo-paused-tranche/1".into(),owner_decision_sha256:"a".repeat(64),observation_sha256:"b".repeat(64),
        review_sha256:"c".repeat(64),budget_version:e.version,budget_data_sha256:reserved_paid::digest(&data).unwrap(),
        administrative_holds_nano_usd:143_980_000_000};
    (t,Rows(BTreeMap::from([(e.key.clone(),e),(control.key.clone(),control)])))
}

#[test]
fn exact_native_reducer_changes_only_approved_release_and_approval(){
    let (p,r)=fixture();
    let env=p.command().unwrap();
    p.verify_budget(&r.0["budget:legacy"],false).unwrap();
    crate::validate_envelope(&env).unwrap();
    let doc=execution::decode_approval(&crate::canonical_record_bytes(&approval()).unwrap()).unwrap();
    let result=execution::decide(&env,&r,&Evidence::Approval{
        approval_sha256:reserved_paid::digest(&approval()).unwrap(),document:doc}).unwrap();
    assert_eq!(result.writes.len(),1);
    p.verify_budget(&result.writes[0],true).unwrap();
    assert_eq!(result.writes[0].data["totals"],r.0["budget:legacy"].data["totals"]);
    assert_eq!(result.outcome,p.outcome());
}

#[test]
fn different_budget_authority_hold_or_source_version_is_ineligible(){
    let (p,r)=fixture();
    let e=&r.0["budget:legacy"];
    for (key,value) in [("budget_id",json!("other")),("approval_sha256",json!("c".repeat(64)))]{
        let mut row=e.clone();row.data[key]=value;assert!(p.verify_budget(&row,false).is_err());
    }
    let mut row=e.clone();row.data["totals"]["nominal_reservation_nano_usd"]=json!("0");
    assert!(p.verify_budget(&row,false).is_err());
    let mut row=e.clone();row.version+=1;
    assert!(p.verify_budget(&row,false).is_err());
    let mut row=e.clone();row.data["authority"]["released_nano_usd"]=json!(NEW);
    assert!(p.verify_budget(&row,true).is_err());
}

#[test]
fn headroom_uses_all_external_commitments_at_each_role(){
    let (p,_)=fixture();
    let required=i128::from(p.administrative_holds_nano_usd+GPU);
    p.headroom(required,i128::from(GPU)).unwrap();
    assert!(p.headroom(required-1,i128::from(GPU)).is_err());
    p.headroom(required-i128::from(GPU),0).unwrap();
    assert!(p.headroom(required-i128::from(GPU)-1,0).is_err());
    assert!(p.headroom(required,-1).is_err());
}

#[test]
fn requires_paused_original_cpu_cut_and_single_exact_envelope(){
    let (p,_)=fixture();
    p.check_cut(GENERATION,1483,CPU_HEAD,true).unwrap();
    for (gen,seq,head,paused) in [(GENERATION,1483,CPU_HEAD,false),("unrelated",1483,CPU_HEAD,true),
        (GENERATION,1484,CPU_HEAD,true),(GENERATION,1483,ORIGINAL_APPROVAL,true)]{
        assert!(p.check_cut(gen,seq,head,paused).is_err());
    }
    let mut other=p.command().unwrap();
    other.payload["budget_id"]=json!("other");
    assert_ne!(crate::request_hash(&other).unwrap(),crate::request_hash(&p.command().unwrap()).unwrap());
}
