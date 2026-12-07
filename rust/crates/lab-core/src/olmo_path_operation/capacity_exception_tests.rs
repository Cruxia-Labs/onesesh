use super::*;
use crate::parent_failure::tests::{fixture,Mem};
use crate::olmo_path_command::Profile;

fn shape()->(Mem,String,Profile) {
    let mut r=fixture();
    let profile:Profile=serde_json::from_slice(include_bytes!("successor.json")).unwrap();
    let slot=json!({"active_obligation_ids":[crate::handoff::imported_attempt_id(SOURCE_AUTHORITY,LOOKUP_ATTEMPT)],
        "handoff_id":"f8ba5ad2b4f828627da2987245237311a4c9f6e03935e2555e4134d79c6fcef2","resource_class":"cpu"});
    assert_eq!(crate::reserved_paid::digest(&slot).unwrap(),IMPORTED_CPU_SHA);
    // Only the physical stopped-ledger copy has the complete private historical record.
    let obligation=json!({"imported_id":LOOKUP_OBLIGATION,"handoff_id":slot["handoff_id"],
        "reconciliation_owner":"test-collector","source":{"source_execution_id":LOOKUP_EXECUTION,
        "source_resource":"cpu","source_status":"uncertain","attempts":[{"source_attempt_id":LOOKUP_ATTEMPT,
        "source_status":"uncertain","settled":false}]}});
    let fixture_hash=crate::reserved_paid::digest(&obligation).unwrap();
    r.put("imported_capacity","cpu",slot);
    r.put("imported_obligation",LOOKUP_OBLIGATION,obligation);
    r.put("olmo_path_management",SUCCESSOR_PLAN,json!({"profile_sha256":SUCCESSOR_PROFILE}));
    r.put("olmo_recovery_enrollment",SUCCESSOR_PLAN,json!(profile.plan));
    r.put("lab","control",json!({"paused":true}));r.rows.get_mut("lab:control").unwrap().version=288;
    r.put("resource_capacity","cpu",json!({"resource_class":"cpu","active_attempt_ids":[crate::olmo_import_status::ATTEMPT]}));
    (r,fixture_hash,profile)
}

#[test]
fn scoped_projection_keeps_ordinary_rows_and_cost_and_binds_separate_decision(){
    let (r,h,p)=shape();
    let original_rows=r.rows.clone();
    assert_eq!(selected_count(&r,1,2,&h).unwrap(),0);
    assert_eq!(selected_count(&r,1,2,LOOKUP_SHA).unwrap(),1);
    assert_eq!(selected_count(&r,2,2,&h).unwrap(),2);
    assert_eq!(selected_count(&r,1,1,&h).unwrap(),1);
    assert_eq!(r.rows,original_rows);
    let stamp=slot_receipt(&p.plan.cpu,1,1,0);
    assert_eq!(stamp["raw_native_before"],1);
    assert_eq!(stamp["raw_imported_before"],1);
    assert_eq!(stamp["effective_total_after"],2);
    assert_eq!(stamp["decision_sha256"],CAPACITY_DECISION);
    assert_ne!(CAPACITY_DECISION,SUCCESSOR_OWNER);
    assert_ne!(CAPACITY_DECISION,SLOT_PROPOSAL);
    assert_eq!(stamp["source_reconciled"],false);
    assert_eq!(stamp["cpu"]["reservation_nano_usd"],750_000_000);
}

#[test]
fn unrelated_import_native_or_owner_and_duplicate_keep_ordinary_count(){
    for change in ["more_imports","other_import","native","owner","plan","pause","reuse"] {
        let (mut r,h,_)=shape();
        match change {
            "more_imports"=>r.rows.get_mut("imported_capacity:cpu").unwrap().data["active_obligation_ids"].as_array_mut().unwrap().push(json!("b".repeat(64))),
            "other_import"=>r.rows.get_mut("imported_capacity:cpu").unwrap().data["active_obligation_ids"]=json!(["b".repeat(64)]),
            "native"=>r.rows.get_mut("resource_capacity:cpu").unwrap().data["active_attempt_ids"]=json!(["another-attempt"]),
            "owner"=>r.put("olmo_path_management",SUCCESSOR_PLAN,json!({"profile_sha256":ORIGINAL_PROFILE})),
            "plan"=>r.rows.get_mut(&key("olmo_recovery_enrollment",SUCCESSOR_PLAN)).unwrap().data["cpu"]["attempt"]=json!("other"),
            "pause"=>r.rows.get_mut("lab:control").unwrap().version+=1,
            "reuse"=>r.put("olmo_path_cpu","import-recovery",json!({"already_consumed":true})),
            _=>unreachable!()
        }
        let raw=if change=="more_imports"{2}else{1};
        assert_eq!(selected_count(&r,raw,2,&h).unwrap(),raw,"{change}");
    }
}

#[test]
fn changed_obligation_or_source_attempt_cannot_be_waived_even_with_stable_count(){
    for field in ["owner","source_execution","source_attempt","settled","uncertain"] {
        let (mut r,_,_)=shape();
        let data=&mut r.rows.get_mut(&key("imported_obligation",LOOKUP_OBLIGATION)).unwrap().data;
        match field {
            "owner"=>data["reconciliation_owner"]=json!(""),
            "source_execution"=>data["source"]["source_execution_id"]=json!("another"),
            "source_attempt"=>data["source"]["attempts"][0]["source_attempt_id"]=json!("another"),
            "settled"=>data["source"]["attempts"][0]["settled"]=json!(true),
            "uncertain"=>data["source"]["source_status"]=json!("completed"),
            _=>unreachable!()
        }
        let recomputed=crate::reserved_paid::digest(data).unwrap();
        assert_eq!(selected_count(&r,1,2,&recomputed).unwrap(),1,"{field}");
    }
}
