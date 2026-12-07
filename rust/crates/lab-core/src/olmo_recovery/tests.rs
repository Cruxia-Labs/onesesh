use super::*;
use crate::parent_failure;
use parent_failure::tests::{fixture as base, Mem};
use lab_accounting as ac;
fn pin(n:&str)->String{n.repeat(64)}

fn campaign()->Campaign{
    let mut stages=serde_json::Map::new();
    for r in olmo::ROLES{
        stages.insert(r.label().into(),json!({"sender_release_sha256":pin("5"),"deployment_sha256":pin("4"),
            "timeout_seconds":600,"maximum_billable_seconds":900,"reservation_nano_usd":2_592_000_000u64}));
    }
    serde_json::from_value(json!({"schema":"olmo-three-update-campaign/2","workspace_readiness_sha256":pin("8"),
        "plan_sha256":olmo::PLAN,"workspace_id":"ac-enrolled","asset_volume_id":"vo-assets","scratch_volume_id":"vo-scratch",
        "publication_volume_id":"vo-publication","worker_release_sha256":olmo::WORKER,"worker_image_manifest_sha256":olmo::WORKER_IMAGE,
        "rate_evidence_sha256":pin("7"),"stages":stages})).unwrap()
}
fn setup()->(Mem,Plan,Campaign){
    let mut m=base();
    let old=campaign();let old_id=digest(&old).unwrap();
    let mut statement:Value=serde_json::from_slice(parent_failure::tests::STATEMENT).unwrap();
    let old_fixture=statement["campaign"].as_str().unwrap().to_owned();
    m.rows=m.rows.into_iter().map(|(k,e)|{
        let e=serde_json::to_string(&e).unwrap().replace(&old_fixture,&old_id);
        (k.replace(&old_fixture,&old_id),serde_json::from_str(&e).unwrap())
    }).collect();
    statement["campaign"]=json!(old_id);
    let bytes=serde_json::to_vec(&statement).unwrap();
    let src=parent_failure::Enrollment{statement_sha256:format!("{:x}",Sha256::digest(&bytes)),..parent_failure::tests::enrollment()};
    let t=parent_failure::observe(&m,&src,&bytes).unwrap();m.apply(&t);
    let failed=statement["attempt"].as_str().unwrap();
    let stage:StageUse=parse_stored(&m.rows[&key("olmo_stage_use",&olmo::stage_id(&old_id,Role::Parent))].data).unwrap();
    let (ie,ia)=identity(&old,Role::Inspector).unwrap();
    let worker="inspector-worker";let start="inspector-original-start";
    let id=olmo::stage_id(&old_id,Role::Inspector);
    let ins=StageUse{role:Role::Inspector,execution_id:ie.clone(),attempt_id:ia.clone(),worker_id:worker.into(),
        consumption_command_id:start.into(),request_sha256:olmo::PROBE.into(),..stage.clone()};
    let original:ex::ExecutionData=parse_stored(&m.rows[&key("execution",&stage.execution_id)].data).unwrap();
    let mut ledger=ac::new_first_execution(ie.clone(),ia.clone(),original.reservation_nano_usd).unwrap();
    ledger=ac::project_first_start_consumed(&ac::project_first_claim(&ledger).unwrap()).unwrap();
    ledger=ac::project_remote_collection(&ledger,&ia,ac::Status::Completed,false).unwrap();
    let e=ex::ExecutionData{execution_id:ie.clone(),current_attempt_id:ia.clone(),first_attempt_id:ia.clone(),
        first_collection_id:Some(id.clone()),request_sha256:olmo::PROBE.into(),ledger,..original};
    m.put("execution",&ie,json!(e));
    m.put("attempt",&ia,json!({"attempt_id":ia,"execution_id":ie,"status":"completed","worker_id":worker,
        "consumption_command_id":start,"collection_id":id,"recovery_reason":null}));
    m.put("olmo_stage_use",&id,json!(ins));
    let obj=json!({"sha256":pin("3"),"size_bytes":64});
    m.put("olmo_stage_readback",&id,json!({"stage":ins,"consumption_sequence":1446,"sandbox_id":"sb-inspector",
        "task_id":"ta-inspector","result":obj,"witness":obj,"journal":obj,"query":obj,"response_frame":obj}));
    let mut doc=json!({"schema_version":1,"profile":"test","provenance_profile":"test","handoff_id":"handoff","target_generation":"gen","budget_id":"budget",
        "capabilities":[{"kind":"olmo","capability_id":"cap","target_enrollment_sha256":pin("0"),"campaign":old}]});
    for k in ["source_authority_sha256","target_store_identity_sha256","target_release_sha256","retirement_plan_sha256","retirement_receipt_sha256",
        "retirement_completion_sha256","capture_manifest_sha256","custody_index_sha256","obligation_mapping_sha256",
        "enrollment_sha256","verifier_sha256"]{doc[k]=json!(pin("1"));}
    m.put("authority_activation",&ins.activation_id,json!({"activation_id":ins.activation_id,"origin_sha256":pin("1"),"document":doc,
        "fence":{"retirement_plan_sha256":pin("2"),"source_fence_fingerprint_sha256":pin("3"),"boot_id":"boot",
        "target_generation":"gen","target_release_sha256":pin("4")}}));
    let mut new=old.clone();
    new.schema="olmo-three-update-campaign/3".into();
    new.stages.get_mut(&Role::Parent).unwrap().deployment_sha256=pin("a");
    let template=digest(&new).unwrap();
    let cpu=CpuSpec{execution:"cpu-ex".into(),attempt:"cpu-att".into(),start:"cpu-consume-once".into(),request_sha256:pin("3"),
        deployment_sha256:pin("4"),workspace:new.workspace_id.clone(),asset_volume:new.asset_volume_id.clone(),
        scratch_volume:new.scratch_volume_id.clone(),publication_volume:new.publication_volume_id.clone(),image_sha256:olmo::WORKER_IMAGE.into(),
        cpu_milli:1000,memory_mib:2048,timeout_seconds:600,billable_seconds:900,reservation_nano_usd:750_000_000};
    let plan=Plan{schema:"olmo-corrected-parent-scientific-enrollment/1".into(),source_campaign_sha256:old_id,
        source_activation:stage.activation_id,inspector_result_sha256:pin("3"),failed_attempt:failed.into(),
        disposition_sha256:digest(&m.rows[&key("olmo_stage_failure",failed)].data).unwrap(),transport_sha256:pin("c"),
        campaign_template_sha256:template,cpu};
    new.recovery_enrollment_sha256=Some(digest(&plan).unwrap());
    (m,plan,new)
}
fn sample(p:&Plan)->(VerifiedCpu,Vec<u8>){
    let c=&p.cpu;let challenge=pin("7");
    let paths=Paths{asset_root:"/assets/olmo".into(),scratch_writer_root:"/a/onesesh-olmo-work-v1".into(),
        publication_root:"/b/onesesh-olmo-work-v1".into(),scratch_reader_root:"/scratch/olmo".into(),reader_publication_root:"/olmo-checkpoint-read-v1".into()};
    let body=json!({"schema":"olmo-fixed-storage-preflight/1","challenge":challenge,"paths":paths,
        "model":{"files":7,"bytes":5_946_844_695u64,"manifest_sha256":"1559c3c0498f45bf416c77b2cfdbff2f6a543ad5865a5e421355aff0d9fa06cf",
            "reopened_digest_verified":true,"worker_write_open_denials":7},
        "local_free_before_bytes":5_946_844_695u64,"local_free_after_bytes":1,"reader_ephemeral_ceiling_bytes":42_949_672_960u64,
        "checkpoint":{"bytes":145,"generated_only":true,"verified_objects":2,"worker_write_open_denials":2},"worker_uid":10001,
        "new_visible_volume_entries":0,"model_loaded":false,"training_started":false,
        "anonymous_open":{"scratch":{"outcome":"opened_unnamed","errno":null},"publication":{"outcome":"unmeasured","errno":95}},
        "workspaces":{"scratch":{"vfs_readonly":false,"volume_id":c.scratch_volume,"path":paths.scratch_writer_root,
            "marker_sha256":"315b5f52647a21b5115f985a47ca13d37f3fc359e138766771e4be598a5bf52f"},
            "publication":{"vfs_readonly":false,"volume_id":c.publication_volume,"path":paths.publication_root,"marker_sha256":"2d65c65f2df46df23eeaaf9ab046d7edc605bd718be05d5e1a3dd2afa1b20efc"}}});
    let mut bytes=canonical_record_bytes(&body).unwrap();bytes.push(b'\n');
    (VerifiedCpu{attempt:c.attempt.clone(),execution:c.execution.clone(),consumed_start:c.start.clone(),sandbox_id:"sb-CPU".into(),task_id:"ta-CPU".into(),
        request_sha256:c.request_sha256.clone(),deployment_sha256:c.deployment_sha256.clone(),transport_sha256:p.transport_sha256.clone(),
        stdout_sha256:format!("{:x}",Sha256::digest(&bytes)),observation_sha256:pin("e"),workspace:c.workspace.clone(),asset_volume:c.asset_volume.clone(),
        scratch_volume:c.scratch_volume.clone(),publication_volume:c.publication_volume.clone(),image_sha256:c.image_sha256.clone(),
        create_sha256:pin("8"),challenge_sha256:challenge,stderr_sha256:pin("a"),status:1,exitcode:0},bytes)
}
#[test]
fn original_inspector_and_failed_parent_fund_no_new_job_until_an_independent_cpu_pass(){
    let (mut m,p,c)=setup();let id=digest(&p).unwrap();
    let before=m.rows["budget:budget"].clone();
    let t=enroll(&m,&p).unwrap();m.apply(&t);
    let t=install_campaign(&m,&c).unwrap();m.apply(&t);
    assert!(install_campaign(&m,&c).unwrap().writes.is_empty());
    assert!(bind_cpu(&m,&id).is_err());
    assert!(eligible(&m,&c,Role::Parent).is_err());
    let cpu_ledger=ac::new_first_execution(p.cpu.execution.clone(),p.cpu.attempt.clone(),ac::Money::new(p.cpu.reservation_nano_usd).unwrap()).unwrap();
    let cpu_ledger=ac::project_first_start_consumed(&ac::project_first_claim(&cpu_ledger).unwrap()).unwrap();
    let charge=crate::olmo_path_operation::Charge{owner_sha256:crate::olmo_path_operation::OWNER.into(),
        enrollment_sha256:id.clone(),consumption_request_sha256:pin("4"),cpu:p.cpu.clone(),ledger:cpu_ledger,verified_observation:None,failure:None};
    m.put("olmo_path_cpu","preflight",json!(charge));
    let t=bind_cpu(&m,&id).unwrap();m.apply(&t);
    assert!(bind_cpu(&m,&id).unwrap().writes.is_empty());
    let (mut receipt,raw)=sample(&p);
    receipt.exitcode=1;assert!(complete_cpu(&m,&id,&receipt,&raw).is_err());receipt.exitcode=0;
    assert!(complete_cpu(&m,&id,&receipt,b"{}").is_err());
    for (path, bad) in [("/checkpoint/bytes",0u64),("/local_free_before_bytes",5_946_844_694u64),
             ("/local_free_after_bytes",0),("/reader_ephemeral_ceiling_bytes",42_949_672_959u64)]{
        let mut doc:Value=serde_json::from_slice(&raw).unwrap();*doc.pointer_mut(path).unwrap()=json!(bad);
        let bytes=canonical_record_bytes(&doc).unwrap();
        let mut altered=receipt.clone();altered.stdout_sha256=format!("{:x}",Sha256::digest(&bytes));
        assert!(complete_cpu(&m,&id,&altered,&bytes).is_err(),"{path}");
    }
    let t=complete_cpu(&m,&id,&receipt,&raw).unwrap();m.apply(&t);
    assert!(complete_cpu(&m,&id,&receipt,&raw).unwrap().writes.is_empty());
    assert!(eligible(&m,&c,Role::Inspector).is_err());
    assert!(predecessor(&m,&c,Role::Parent).unwrap().is_some());
    for role in [Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3] {
        assert!(predecessor(&m,&c,role).unwrap().is_none());
    }
    assert_ne!(identity(&c,Role::Parent).unwrap().1,p.failed_attempt);
    assert_eq!(before,m.rows["budget:budget"]);
    m.put("olmo_path_gpu_window",&p.source_activation,json!({"schema":"olmo-corrected-gpu-window/1",
        "source_activation":p.source_activation,"original_campaign_sha256":p.source_campaign_sha256,"plan_sha256":id,"campaign":c,"cpu_observation_sha256":receipt.observation_sha256}));
    let original=campaign();
    let pick=|role,attempt:&str| selected_campaign(&m,&p.source_activation,&original,role,attempt).map(|x|x.into_owned());
    assert_eq!(pick(Role::Parent,&p.failed_attempt).unwrap(),original);
    for role in [Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3] {
        let (_,attempt)=identity(&c,role).unwrap();
        assert_eq!(pick(role,&attempt).unwrap(),c);
        assert!(pick(Role::Inspector,&attempt).is_err());
    }
    assert!(pick(Role::Parent,"attempt_foreign").is_err());
    if let Some(path)=std::env::var_os("ENROLLMENT_GATE_TEST_DATA"){
        std::fs::write(path,serde_json::to_vec(&json!({"campaign":c,"rows":m.rows})).unwrap()).unwrap();
    }
}
#[test]
fn mismatched_new_template_old_parent_or_replacement_branch_fails(){
    let(mut m,p,c)=setup();let t=enroll(&m,&p).unwrap();m.apply(&t);
    let mut altered=p.clone();altered.transport_sha256=pin("2");
    assert!(enroll(&m,&altered).is_err());
    let mut bad=c.clone();bad.stages.get_mut(&Role::Writer).unwrap().sender_release_sha256=pin("a");
    assert!(install_campaign(&m,&bad).is_err());
    m.rows.remove(&key("olmo_stage_failure",&p.failed_attempt));
    assert!(enroll(&m,&p).is_err());
}

