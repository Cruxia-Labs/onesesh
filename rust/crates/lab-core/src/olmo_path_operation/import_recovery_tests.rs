use super::*;
use crate::olmo_path_command::{Profile,Step};
use crate::parent_failure::tests::{fixture,Mem};
fn previous()->Profile{serde_json::from_slice(include_bytes!("previous.json")).unwrap()}
fn next()->Profile{serde_json::from_slice(include_bytes!("successor.json")).unwrap()}
fn consumption(profile:&Profile)->Charge{
    let cpu=profile.plan.cpu.clone();
    let new=accounting::new_first_execution(cpu.execution.clone(),cpu.attempt.clone(),
        Money::new(cpu.reservation_nano_usd).unwrap()).unwrap();
    let ledger=accounting::project_first_start_consumed(&accounting::project_first_claim(&new).unwrap()).unwrap();
    Charge{cpu,ledger,owner_sha256:profile.owner_sha256.clone(),consumption_request_sha256:"3".repeat(64),
        enrollment_sha256:profile.plan_id().unwrap(),verified_observation:None,failure:None}
}
fn initial()->(Mem,Envelope,FailedCpu){
    let mut m=fixture();let o=previous();let n=next();
    let c=consumption(&o);let p=&o.plan;
    m.put("olmo_path_cpu","preflight",json!(&c));
    m.put("olmo_path_management",ORIGINAL_PLAN,json!({"profile_sha256":ORIGINAL_PROFILE}));
    m.put("olmo_recovery_enrollment",ORIGINAL_PLAN,json!(&p));
    m.put("olmo_parent_recovery",&p.failed_attempt,json!({"enrollment_sha256":ORIGINAL_PLAN}));
    m.put("olmo_recovery_campaign",ORIGINAL_PLAN,json!({"campaign_sha256":crate::reserved_paid::digest(&o.campaign).unwrap(),
        "source_campaign_sha256":p.source_campaign_sha256}));
    m.put("olmo_recovery_cpu_start",ORIGINAL_PLAN,json!({"start":p.cpu.start,"attempt":p.cpu.attempt,"execution":p.cpu.execution}));
    let v=FailedCpu{attempt:p.cpu.attempt.clone(),execution:p.cpu.execution.clone(),consumed_start:p.cpu.start.clone(),
        consumed_request_sha256:c.consumption_request_sha256.clone(),deployment_sha256:p.cpu.deployment_sha256.clone(),
        create_sha256:CREATE.into(),capture_sha256:"6".repeat(64),observer_sha256:EVIDENCE.into(),sandbox_id:"sb-original".into(),
        task_id:"ta-original".into(),info_sha256:"1".repeat(64),stdout_response_sha256:"2".repeat(64),
        stderr_response_sha256:"a".repeat(64),status:2,exitcode:1};
    let cmd=Envelope{schema_version:2,command_id:n.action_id(Step::AttributeFailure).unwrap(),
        command_type:crate::olmo_path_command::TYPE.into(),payload:json!({"management_sha256":SUCCESSOR_PROFILE,
        "step":"attribute_failure","evidence_sha256":v.capture_sha256}),expected_head:Some(SUCCESSOR_CUT.into()),
        preconditions:BTreeMap::new()};
    (m,cmd,v)
}
#[test]
fn successor_requires_original_terminal_and_retains_parent_ownership_and_cost(){
    let (mut r,c,f)=initial();let p=next();p.verify().unwrap();previous().verify().unwrap();
    assert!(p.transition(&c,&r,None).is_err());
    let mut wrong=c.clone();wrong.expected_head=Some(crate::olmo_path_command::CUT.into());
    assert!(p.transition_after_failed_cpu(&wrong,&r,&f).is_err());
    let mut wrong=f.clone();wrong.observer_sha256="f".repeat(64);
    assert!(p.transition_after_failed_cpu(&c,&r,&wrong).is_err());
    let mut wrong=f.clone();wrong.capture_sha256="1".repeat(64);
    assert!(p.transition_after_failed_cpu(&c,&r,&wrong).is_err());
    assert!(approved_link(&r,&p.plan).is_err());
    let first=previous();let prior_slot=key("olmo_parent_recovery",&first.plan.failed_attempt);
    let initial_slot=r.rows[&prior_slot].clone();
    let t=p.transition_after_failed_cpu(&c,&r,&f).unwrap();
    assert_eq!(t.writes.len(),2);
    r.apply(&t);
    assert_eq!(r.rows[&prior_slot],initial_slot);
    assert!(p.transition_after_failed_cpu(&c,&r,&f).is_err());
    let (attempt,link)=approved_link(&r,&p.plan).unwrap();
    assert_eq!(attempt,first.plan.cpu.attempt);
    assert_eq!(link["previous_enrollment_sha256"],ORIGINAL_PLAN);
    assert_eq!(link["capture_sha256"],f.capture_sha256);
    assert!(for_plan(&r,SUCCESSOR_PLAN).unwrap().is_none());
    let old=for_plan(&r,ORIGINAL_PLAN).unwrap().unwrap();
    assert_eq!(old.failure,Some(f.clone()));
    assert!(old.verified_observation.is_none());
    assert_eq!(due(&add_contribution(&r,IndexedBudget::empty()).unwrap()).unwrap(),750_000_000);
    let prior_role=crate::olmo_recovery::identity(&first.campaign,Role::Parent).unwrap();
    r.put("execution",&prior_role.0,json!({"unexpected":"outstanding"}));
    assert!(approved_link(&r,&p.plan).is_err());
}
#[test]
fn correct_two_charge_budget_and_capacity_survive_mixed_memory(){
    let (mut r,cmd,f)=initial();let p=next();
    let t=p.transition_after_failed_cpu(&cmd,&r,&f).unwrap();r.apply(&t);
    let mut occupied=r.rows["execution:exec_0957a908a8436c57d2e91590e3f2ac67"].data.clone();
    occupied["execution_id"]=json!("retained-execution");
    occupied["resource_class"]=json!("cpu");
    // The ordinary shared-capacity validator requires a consistent generic ledger.
    let queued=accounting::new_first_execution("retained-execution".into(),"other-attempt".into(),Money::new(1).unwrap()).unwrap();
    let active=accounting::project_first_start_consumed(&accounting::project_first_claim(&queued).unwrap()).unwrap();
    occupied["ledger"]=json!(active);occupied["first_attempt_id"]=json!("other-attempt");
    occupied["current_attempt_id"]=json!("other-attempt");occupied["reservation_nano_usd"]=json!(1);
    r.put("execution","retained-execution",occupied);
    r.put("attempt","other-attempt",json!({"attempt_id":"other-attempt","execution_id":"retained-execution","status":"start_consumed",
        "worker_id":"other","consumption_command_id":"old-start","collection_id":null,"recovery_reason":null}));
    let slot=capacity_change(&r,NEXT_ATTEMPT,true).unwrap();
    assert_eq!(slot.data["active_attempt_ids"],json!([NEXT_ATTEMPT,"other-attempt"]));
    r.rows.insert(slot.key.clone(),slot);
    assert!(execution::capacity(&r,execution::ResourceClass::Cpu).is_err());
    r.put("olmo_path_cpu","import-recovery",json!(consumption(&p)));
    execution::capacity(&r,execution::ResourceClass::Cpu).unwrap();
    assert!(capacity_change(&r,NEXT_ATTEMPT,true).is_err());
    assert!(capacity_change(&r,"other-attempt",false).is_err());
    let release=capacity_change(&r,NEXT_ATTEMPT,false).unwrap();
    assert_eq!(release.data["active_attempt_ids"],json!(["other-attempt"]));
    assert_eq!(due(&add_contribution(&r,IndexedBudget::empty()).unwrap()).unwrap(),1_500_000_000);
    remaining_funds(17_448_000_000,15_552_000_000,40_552_000_000,33_000_000_000).unwrap();
    assert!(remaining_funds(17_448_000_001,15_552_000_000,40_552_000_000,33_000_000_000).is_err());
    assert!(remaining_funds(17_448_000_000,15_552_000_000,40_551_999_999,33_000_000_000).is_err());
    assert!(remaining_funds(17_448_000_000,15_552_000_000,40_552_000_000,32_000_000_000).is_err());
}

#[test]
fn gpu_window_keeps_legacy_identity_and_binds_replacement_to_new_grant_and_cut(){
    use crate::olmo_path_window::Window;
    fn make(p:&Profile,n:u64)->Window{
        Window{schema:"olmo-corrected-gpu-window/1".into(),authorized_window_sha256:None,source_activation:p.plan.source_activation.clone(),
            original_campaign_sha256:p.plan.source_campaign_sha256.clone(),campaign:p.campaign.clone(),plan_sha256:p.plan_id().unwrap(),
            management_sha256:p.id().unwrap(),previous_head:"a".repeat(64),previous_sequence:n,previous_control_version:288,
            cpu_observation_sha256:"6".repeat(64),ready_receipt_sha256:"7".repeat(64),role_window_sha256:"8".repeat(64),
            owner_sha256:p.owner_sha256.clone(),start_unix_seconds:p.cpu_not_before,end_unix_seconds:p.cpu_not_before+7200}
    }
    make(&previous(),1463).shape().unwrap();
    let window=make(&next(),1473);window.shape().unwrap();
    let mut early=window.clone();early.previous_sequence=1467;assert!(early.shape().is_err());
    let mut wrong=window.clone();wrong.owner_sha256=OWNER.into();assert!(wrong.shape().is_err());
    let mut stale=window;stale.management_sha256=ORIGINAL_PROFILE.into();assert!(stale.shape().is_err());
}

#[test]
fn replacement_terminal_retains_both_paid_holds_and_releases_only_its_slot(){
    let (mut r,cmd,old)=initial();
    let p=next();let original=p.transition_after_failed_cpu(&cmd,&r,&old).unwrap();r.apply(&original);
    let cpu=&p.plan.cpu;
    let charge=consumption(&p);
    r.put("olmo_path_cpu","import-recovery",json!(charge));
    r.put("olmo_recovery_enrollment",SUCCESSOR_PLAN,json!(p.plan));
    r.put("olmo_recovery_cpu_start",SUCCESSOR_PLAN,json!({"start":cpu.start,"attempt":cpu.attempt,"execution":cpu.execution}));
    // Reuse real ordinary capacity validation, with an independent native reservation in the fixture.
    let mut other=r.rows["execution:exec_0957a908a8436c57d2e91590e3f2ac67"].data.clone();
    other["execution_id"]=json!("retained-execution");other["resource_class"]=json!("cpu");
    let held=accounting::new_first_execution("retained-execution".into(),"other-attempt".into(),Money::new(1).unwrap()).unwrap();
    other["ledger"]=json!(accounting::project_first_start_consumed(&accounting::project_first_claim(&held).unwrap()).unwrap());
    other["first_attempt_id"]=json!("other-attempt");other["current_attempt_id"]=json!("other-attempt");other["reservation_nano_usd"]=json!(1);
    r.put("execution","retained-execution",other);
    r.put("attempt","other-attempt",json!({"attempt_id":"other-attempt","execution_id":"retained-execution","status":"start_consumed",
        "worker_id":"other","consumption_command_id":"old-start","collection_id":null,"recovery_reason":null}));
    r.put("resource_capacity","cpu",json!({"resource_class":"cpu","active_attempt_ids":[NEXT_ATTEMPT,"other-attempt"]}));
    r.put("imported_capacity","cpu",json!({"resource_class":"cpu","active_obligation_ids":["other-open-import"]}));
    r.put("imported_obligation","other-open-import",json!({"known_cost":null,"settled":false}));
    let f=FailedCpu{attempt:cpu.attempt.clone(),execution:cpu.execution.clone(),consumed_start:cpu.start.clone(),
        deployment_sha256:cpu.deployment_sha256.clone(),consumed_request_sha256:charge.consumption_request_sha256.clone(),
        capture_sha256:SECOND_CAPTURE.into(),observer_sha256:SECOND_OBSERVER.into(),..old};
    assert!(record_failure(&r,&p.plan,&f).is_err());
    let before=r.rows.clone();
    let t=record_observed_second_failure(&r,&p.plan,&f).unwrap();
    assert_eq!(t.writes.len(),2);assert_eq!(t.outcome["scientific_ready"],false);
    assert_eq!(t.outcome["holds_released"],false);assert_eq!(t.outcome["settled"],false);
    r.apply(&t);
    for (k,v) in &before {
        if k!=SUCCESSOR_ROW && k!="resource_capacity:cpu" {assert_eq!(&r.rows[k],v,"changed {k}");}
    }
    assert_eq!(r.rows.len(),before.len());
    assert_eq!(r.rows["resource_capacity:cpu"].data["active_attempt_ids"],json!(["other-attempt"]));
    let paid=for_plan(&r,SUCCESSOR_PLAN).unwrap().unwrap();
    assert_eq!(paid.failure,Some(f.clone()));assert_eq!(paid.verified_observation,None);
    assert_eq!(paid.ledger.attempts()[0].status(),accounting::Status::Failed);
    assert_eq!(paid.ledger.attempts()[0].known_cost(),None);assert!(!paid.ledger.attempts()[0].settled());
    assert_eq!(due(&add_contribution(&r,IndexedBudget::empty()).unwrap()).unwrap(),1_500_000_000);
    assert!(record_observed_second_failure(&r,&p.plan,&f).unwrap().writes.is_empty());
    let mut wrong=f.clone();wrong.create_sha256="0".repeat(64);
    assert!(record_observed_second_failure(&r,&p.plan,&wrong).is_err());
    let mut stale=f;stale.observer_sha256="f".repeat(64);
    assert!(record_observed_second_failure(&r,&p.plan,&stale).is_err());
}

#[test]
fn third_identity_plan_keeps_both_failures_and_a_new_single_quarter_dollar_charge(){
    let third:Profile=serde_json::from_slice(include_bytes!("third.json")).unwrap();
    third.verify().unwrap();
    assert_eq!(third.plan_id().unwrap(),THIRD_PLAN);
    assert_eq!(third.owner_sha256,THIRD_OWNER);
    assert_eq!(third.plan.cpu.reservation_nano_usd,reserve_limit(THIRD_PLAN));
    assert_eq!(reserve_limit(SUCCESSOR_PLAN),750_000_000);
    assert_eq!(third.plan.cpu.reservation_nano_usd,250_000_000);
    let old=next();let first=previous();
    let v1=consumption(&first);let v2=consumption(&old);let v3=consumption(&third);
    let mut r=fixture();
    for (id,charge) in [("preflight",v1.clone()),("import-recovery",v2.clone()),("identity-recovery",v3.clone())]{
        r.put("olmo_path_cpu",id,json!(charge));
    }
    assert_eq!(due(&add_contribution(&r,IndexedBudget::empty()).unwrap()).unwrap(),1_750_000_000);
    assert_eq!(for_plan(&r,THIRD_PLAN).unwrap().unwrap(),v3);
    assert_eq!(for_plan(&r,SUCCESSOR_PLAN).unwrap().unwrap(),v2);
    assert!(owns_capacity(&r,THIRD_ATTEMPT).unwrap());
    let s=third_reservation_outcome(&third.plan.cpu);
    assert_eq!(s["capacity_exception"]["decision_sha256"],THIRD_OWNER);
    assert_eq!(s["capacity_exception"]["previous_cpu_failure_sha256"],SECOND_CAPTURE);
    assert_eq!(s["maximum_provider_starts"],1);
    assert_ne!(third.plan.cpu.attempt,old.plan.cpu.attempt);
    let mut wrong=third;wrong.owner_sha256=SUCCESSOR_OWNER.into();assert!(wrong.verify().is_err());
}

#[test]
fn third_terminal_retains_all_three_holds_and_releases_only_its_slot(){
    let (mut r,cmd,old)=initial();
    let second=next();let original=second.transition_after_failed_cpu(&cmd,&r,&old).unwrap();r.apply(&original);
    let p:Profile=serde_json::from_slice(include_bytes!("third.json")).unwrap();
    r.put("olmo_path_cpu","import-recovery",json!(consumption(&second)));
    r.put("olmo_path_management",THIRD_PLAN,json!({"profile_sha256":THIRD_PROFILE}));
    let cpu=&p.plan.cpu;
    let charge=consumption(&p);
    r.put("olmo_path_cpu","identity-recovery",json!(charge));
    r.put("olmo_recovery_enrollment",THIRD_PLAN,json!(p.plan));
    r.put("olmo_recovery_cpu_start",THIRD_PLAN,json!({"start":cpu.start,"attempt":cpu.attempt,"execution":cpu.execution}));
    // Reuse real ordinary capacity validation, with an independent native reservation in the fixture.
    let mut other=r.rows["execution:exec_0957a908a8436c57d2e91590e3f2ac67"].data.clone();
    other["execution_id"]=json!("retained-execution");other["resource_class"]=json!("cpu");
    let held=accounting::new_first_execution("retained-execution".into(),"other-attempt".into(),Money::new(1).unwrap()).unwrap();
    other["ledger"]=json!(accounting::project_first_start_consumed(&accounting::project_first_claim(&held).unwrap()).unwrap());
    other["first_attempt_id"]=json!("other-attempt");other["current_attempt_id"]=json!("other-attempt");other["reservation_nano_usd"]=json!(1);
    r.put("execution","retained-execution",other);
    r.put("attempt","other-attempt",json!({"attempt_id":"other-attempt","execution_id":"retained-execution","status":"start_consumed",
        "worker_id":"other","consumption_command_id":"old-start","collection_id":null,"recovery_reason":null}));
    r.put("resource_capacity","cpu",json!({"resource_class":"cpu","active_attempt_ids":[THIRD_ATTEMPT,"other-attempt"]}));
    r.put("imported_capacity","cpu",json!({"resource_class":"cpu","active_obligation_ids":["other-open-import"]}));
    r.put("imported_obligation","other-open-import",json!({"known_cost":null,"settled":false}));
    let f=FailedCpu{attempt:cpu.attempt.clone(),execution:cpu.execution.clone(),consumed_start:cpu.start.clone(),
        deployment_sha256:cpu.deployment_sha256.clone(),consumed_request_sha256:charge.consumption_request_sha256.clone(),
        capture_sha256:THIRD_CAPTURE.into(),observer_sha256:THIRD_OBSERVER.into(),..old};
    assert!(record_failure(&r,&p.plan,&f).is_err());
    let before=r.rows.clone();
    let t=record_observed_third_failure(&r,&p.plan,&f).unwrap();
    assert_eq!(t.writes.len(),2);assert_eq!(t.outcome["scientific_ready"],false);
    assert_eq!(t.outcome["holds_released"],false);assert_eq!(t.outcome["settled"],false);
    r.apply(&t);
    for (k,v) in &before {
        if k!=THIRD_ROW && k!="resource_capacity:cpu" {assert_eq!(&r.rows[k],v,"changed {k}");}
    }
    assert_eq!(r.rows.len(),before.len());
    assert_eq!(r.rows["resource_capacity:cpu"].data["active_attempt_ids"],json!(["other-attempt"]));
    let paid=for_plan(&r,THIRD_PLAN).unwrap().unwrap();
    assert_eq!(paid.failure,Some(f.clone()));assert_eq!(paid.verified_observation,None);
    assert_eq!(paid.ledger.attempts()[0].status(),accounting::Status::Failed);
    assert_eq!(paid.ledger.attempts()[0].known_cost(),None);assert!(!paid.ledger.attempts()[0].settled());
    assert_eq!(due(&add_contribution(&r,IndexedBudget::empty()).unwrap()).unwrap(),1_750_000_000);
    assert!(record_observed_third_failure(&r,&p.plan,&f).unwrap().writes.is_empty());
    let mut wrong=f.clone();wrong.create_sha256="0".repeat(64);
    assert!(record_observed_third_failure(&r,&p.plan,&wrong).is_err());
    let mut stale=f;stale.observer_sha256="f".repeat(64);
    assert!(record_observed_third_failure(&r,&p.plan,&stale).is_err());
}

#[test]
fn fourth_mount_preflight_preserves_every_separate_hold_and_reservation(){
    let mount:Profile=serde_json::from_slice(include_bytes!("fourth.json")).unwrap();
    mount.verify().unwrap();assert_eq!(mount.plan_id().unwrap(),FOURTH_PLAN);assert_eq!(mount.owner_sha256,FOURTH_OWNER);
    let third:Profile=serde_json::from_slice(include_bytes!("third.json")).unwrap();
    let plans=[previous(),next(),third,mount.clone()];let mut r=fixture();
    for (profile,id) in plans.iter().zip(["preflight","import-recovery","identity-recovery","mount-recovery"]) {
        r.put("olmo_path_cpu",id,json!(consumption(profile)));
    }
    assert_eq!(due(&add_contribution(&r,IndexedBudget::empty()).unwrap()).unwrap(),1_835_000_000);
    assert_eq!(for_plan(&r,FOURTH_PLAN).unwrap().unwrap().cpu.reservation_nano_usd,85_000_000);
    assert_eq!(for_plan(&r,THIRD_PLAN).unwrap().unwrap().cpu.reservation_nano_usd,250_000_000);
    let receipt=fourth_reservation_outcome(&mount.plan.cpu);let slot=&receipt["capacity_exception"];
    assert_eq!(slot["decision_sha256"],FOURTH_OWNER);assert_eq!(slot["proposal_sha256"],FOURTH_PROPOSAL);
    assert_eq!(slot["original_stopped_head"],THIRD_BOUND_HEAD);assert_eq!(slot["previous_cpu_failure_sha256"],THIRD_CAPTURE);
    assert_eq!(slot["worker_stage_ceiling_nano_usd"],33_000_000_000u64);
    assert_eq!(slot["raw_native_before"],1);assert_eq!(slot["raw_imported_before"],1);assert_eq!(slot["effective_total_after"],2);
    assert_eq!(slot["maximum_automatic_retries"],0);assert_eq!(slot["source_reconciled"],false);
    let mut foreign=mount;foreign.owner_sha256=THIRD_OWNER.into();assert!(foreign.verify().is_err());
}
