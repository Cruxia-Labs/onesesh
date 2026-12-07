use super::*;
#[test]
fn corrected_four_roles_check_all_nineteen_command_identities_in_the_registered_window() {
    // The parent, writer and two readers use real identities from the retained opening.
    let window:crate::olmo_path_window::Window=serde_json::from_slice(include_bytes!("olmo_recovery/window-1485.json")).unwrap();
    window.shape().unwrap(); let campaign=crate::reserved_paid::digest(&window.campaign).unwrap();
    let epoch=window.id().unwrap(); let mut counted=0;
    for role in [Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3] {
        let ids=Ids::for_campaign(role,&campaign).unwrap();
        let (execution,attempt)=crate::olmo_recovery::identity(&window.campaign,role).unwrap();
        assert_eq!((&ids.execution,&ids.attempt),(&execution,&attempt));
        let x=ids;
        let spec=match role { Role::Parent=>crate::olmo::PARENT,Role::Writer=>crate::olmo::PLAN,_=>"abcd" };
        let spec=if spec.len()==64 {spec.to_owned()} else {"2".repeat(64)};
        let source=json!({"attempt_id":x.attempt,"worker_id":x.worker});
        let pin="a".repeat(64);
        let mut frames=vec![
            cmd(&x.scope,"execution.scope_admit",json!({"scope_id":x.scope,"scope_sha256":pin,"investigation_id":INVESTIGATION})),
            cmd(&format!("{}-submit",x.execution),"execution.submit",json!({"scope_id":x.scope,"execution_id":x.execution,
                "attempt_id":x.attempt,"specification_sha256":spec,"request_sha256":if role==Role::Writer{crate::olmo::WRITER}else{&spec},
                "instrument_sha256":window.campaign.stages[&role].deployment_sha256,"replication_of":null,"resource_class":"gpu","reservation_nano_usd":cap(role)})),
            cmd(&format!("{}-claim",x.attempt),"attempt.claim",source.clone()),
            cmd(&x.start,"attempt.consume_start",source.clone()),
        ];
        if role.numerical(){frames.push(cmd(&format!("olmo-stdin-{}",x.attempt),"remote_sandbox.bootstrap_consume",json!({"attempt_id":x.attempt,"prepared_sha256":pin,"payload_sha256":pin})));}
        for frame in frames {
            assert!(x.matches(&frame,role,&epoch,cap(role)),"{}",frame.command_type);
            let mut substituted=frame.clone(); substituted.command_id.push_str("-recovery");
            assert!(!x.matches(&substituted,role,&epoch,cap(role)));
            let other=if role==Role::Parent {Role::Writer} else {Role::Parent};
            assert!(!Ids::for_campaign(other,&campaign).unwrap().matches(&frame,other,&epoch,cap(other)));
            counted+=1;
        }
    }
    assert_eq!(counted,19);
}

use std::collections::BTreeMap;

fn marker()->Opening{
    Opening{remaining:None,schema:"olmo-closed-1441-successor/1".into(),activation_sha256:ACT.into(),campaign_sha256:CAMPAIGN.into(),closed_head:CLOSED.into(),
        forensic_receipt_sha256:FORENSICS.into(),owner_grant_sha256:OWNER.into(),role_window_sha256:"a".repeat(64),
        start_unix_seconds:1_796_231_000,end_unix_seconds:1_796_238_200}
}
fn cmd(id:&str,kind:&str,value:serde_json::Value)->Envelope{
    Envelope{schema_version:2,command_id:id.into(),command_type:kind.into(),payload:value,
        expected_head:Some(CLOSED.into()),preconditions:BTreeMap::from([("lab:control".into(),282)])}
}
#[test]
fn opening_requires_exact_closed_cut_current_grant_command_and_time(){
    let open=marker();
    let command=cmd(&format!("olmo-epoch-{}-open",open.id().unwrap()),"lab.pause",json!({"paused":false}));
    open.check_open(&command,1442,CLOSED).unwrap();
    assert!(open.check_open(&command,1441,CLOSED).is_err());
    assert!(open.check_open(&command,1442,&"0".repeat(64)).is_err());
    for n in 0..5{
        let mut bad=open.clone();
        match n {0=>bad.end_unix_seconds+=1, 1=>bad.owner_grant_sha256="0".repeat(64),2=>bad.campaign_sha256="0".repeat(64),
            3=>bad.role_window_sha256="0".repeat(64),_=>bad.forensic_receipt_sha256="0".repeat(64)}
        assert!(bad.check_open(&command,1442,CLOSED).is_err());
    }
    let mut altered=command.clone(); altered.preconditions.insert("lab:control".into(),281);
    assert!(open.check_open(&altered,1442,CLOSED).is_err());
    assert!(open.check_open(&cmd(&command.command_id,"lab.pause",json!({"paused":true})),1442,CLOSED).is_err());
}
#[test]
fn whole_stage_reserves_remaining_roles_preserving_host_and_existing_costs(){
    balance(11_290_000_000,0,17_280_000_000,59_977_771_426).unwrap();
    balance(11_290_000_000,1_728_000_000,15_552_000_000,58_249_771_426).unwrap();
    assert!(balance(11_289_999_999,0,GPU,100_000_000_000).is_err());
    assert!(balance(12_720_000_001,0,GPU,100_000_000_000).is_err());
    assert!(balance(11_290_000_000,0,GPU,HOST+GPU-1).is_err());
    assert!(balance(11_290_000_000,0,GPU+1,100_000_000_000).is_err());
    assert!(balance(i128::MAX,1,GPU,i128::MAX).is_err());
    assert!(balance(11_290_000_000,-1,GPU,100_000_000_000).is_err());
}
#[test]
fn all_twenty_scientific_admissions_and_three_numerical_stdin_uses_are_id_bound(){
    let epoch=marker().id().unwrap();
    let mut n=0;
    for role in olmo::ROLES{
        let x=Ids::new(role).unwrap();
        let pin="1".repeat(64);
        let scope=if role==Role::Inspector { "f4a7836c5a3c8b284fd32f0d8b9397bc86252b23257c92243c2cc54ac391ff00".into() }else{pin.clone()};
        let sid=if role==Role::Inspector {format!("olmo-epoch-{epoch}-inspector-scope")}else{x.scope.clone()};
        let entries=[
            cmd(&sid,"execution.scope_admit",json!({"scope_id":x.scope,"scope_sha256":scope,"investigation_id":INVESTIGATION})),
            cmd(&format!("{}-submit",x.execution),"execution.submit",json!({"scope_id":x.scope,"execution_id":x.execution,"attempt_id":x.attempt,
                "specification_sha256":pin,"request_sha256":pin,"instrument_sha256":pin,"replication_of":null,"resource_class":"gpu","reservation_nano_usd":cap(role)})),
            cmd(&format!("{}-claim",x.attempt),"attempt.claim",json!({"attempt_id":x.attempt,"worker_id":x.worker})),
            cmd(&x.start,"attempt.consume_start",json!({"attempt_id":x.attempt,"worker_id":x.worker})),
            cmd(&format!("olmo-stdin-{}",x.attempt),"remote_sandbox.bootstrap_consume",json!({"attempt_id":x.attempt,"prepared_sha256":pin,"payload_sha256":pin})),
        ];
        for (i,c) in entries.into_iter().enumerate(){
            let expected=i!=4||role.numerical();
            assert_eq!(x.matches(&c,role,&epoch,cap(role)),expected);
            if expected{n+=1;}
            let mut wrong=c.clone();wrong.command_id.push_str("-retry");
            assert!(!x.matches(&wrong,role,&epoch,cap(role)));
            let mut wrong=c.clone();wrong.payload["unexpected"]=json!(1);
            assert!(!x.matches(&wrong,role,&epoch,cap(role)));
            if i==1{let mut wrong=c;wrong.payload["reservation_nano_usd"]=json!(cap(role)+1);assert!(!x.matches(&wrong,role,&epoch,cap(role)));}
        }
    }
    assert_eq!(n,23);
}
#[test]
fn missing_manager_marker_does_not_acquire_scientific_finance(){
    struct NoEnrollment;
    impl StateReader for NoEnrollment{
        fn entity(&self,_:&str)->Result<Option<crate::Entity>,LabError>{panic!("unmarked requests must not read a scientific bank")}
    }
    let c=cmd("olmo-epoch-madeup","execution.scope_admit",json!({}));
    assert_eq!(selected(&c,&NoEnrollment).unwrap(),None);
}
