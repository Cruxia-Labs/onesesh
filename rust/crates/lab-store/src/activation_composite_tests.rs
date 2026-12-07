//! Generated structural target joins, not installed custody or paid authority.
use super::*;
fn fixture()->(core::ActivationDocument,Enrollment){
 let(_,mut d,_,_,_)=provenance::generated_fixture();
 let target=|id:&str,path:&str|TargetEnrollment{capability_id:id.into(),adapter_config:FilePin{path:PathBuf::from(path),sha256:"a".repeat(64)},work_root:DirectoryIdentity{path:PathBuf::from(format!("/generated/{id}")),device:1,inode:if id=="tiny"{2}else{3}}};
 let tiny=target("tiny",tiny_release::MIXED_SENDER_PATH);let fable=target("fable","/generated/fable.json");
 d.schema_version=4;d.profile=core::COMPOSITE_PROFILE.into();
 d.capabilities=vec![core::Capability::Tiny{capability_id:"tiny".into(),adapter_release_sha256:core::MIXED_TRAIN.into(),evaluation_release_sha256:Some(core::MIXED_DRAW.into()),target_enrollment_sha256:target_sha256(&tiny).unwrap(),maximum_timeout_seconds:60,maximum_input_bytes:1024,maximum_output_bytes:1024,maximum_reservation_nano_usd:lab_accounting::Money::ZERO},core::Capability::Provider{capability_id:"fable".into(),route:"anthropic_direct".into(),model:"claude-fable-5-1".into(),continuation_format:"anthropic_messages_v1".into(),adapter_release_sha256:"b".repeat(64),account_reference:"generated-account".into(),target_enrollment_sha256:target_sha256(&fable).unwrap(),cost_bound_policy_sha256:"c".repeat(64),maximum_timeout_seconds:60,maximum_request_bytes:4096,maximum_output_tokens:512,minimum_reservation_nano_usd:lab_accounting::Money::new(1).unwrap(),maximum_reservation_nano_usd:lab_accounting::Money::new(100).unwrap()}];
 let e=Enrollment{schema_version:1,profile:"linux_operational_enrollment_v1".into(),handoff_id:d.handoff_id.clone(),source_records_sha256:d.obligation_mapping_sha256.clone(),targets:vec![tiny,fable]};d.enrollment_sha256=hash(&record(&e).unwrap());(d,e)
}
#[test]
fn composite_exact_capabilities_and_id_selected_targets(){
 let(d,mut e)=fixture();production_shape(&d).unwrap();validate_targets(&d,&e).unwrap();
 e.targets.reverse();validate_targets(&d,&e).unwrap();
 assert!(provider::selected_for(&d,"fable"));assert!(!provider::selected_for(&d,"tiny"));assert!(!provider::selected_for(&d,"missing"));
 assert_ne!(target_role(&d,"target_mounts","tiny"),target_role(&d,"target_mounts","fable"));
}
#[test]
fn composite_rejects_missing_duplicate_wrong_and_swapped_target_identity(){
 let(d,e)=fixture();
 let mut bad=d.clone();bad.capabilities.pop();assert!(production_shape(&bad).is_err());
 bad=d.clone();bad.capabilities[1]=bad.capabilities[0].clone();assert!(production_shape(&bad).is_err());
 bad=d.clone();if let core::Capability::Provider{model,..}=&mut bad.capabilities[1]{*model="other".into();}assert!(production_shape(&bad).is_err());
 let mut targets=e.clone();targets.targets.pop();assert!(validate_targets(&d,&targets).is_err());
 targets=e.clone();targets.targets[1]=targets.targets[0].clone();assert!(validate_targets(&d,&targets).is_err());
 targets=e.clone();let a=targets.targets[0].adapter_config.clone();targets.targets[0].adapter_config=targets.targets[1].adapter_config.clone();targets.targets[1].adapter_config=a;assert!(validate_targets(&d,&targets).is_err());
}
#[test]
fn composite_is_not_a_legacy_profile_extension(){
 let(mut d,_)=fixture();d.schema_version=3;d.profile=core::STAGED_TINY_PROFILE.into();assert!(production_shape(&d).is_err());
 d.schema_version=1;d.profile=core::PROFILE.into();assert!(production_shape(&d).is_err());
 assert_eq!(target_role(&d,"target_mounts","tiny"),"target_mounts");
}

#[test]
fn composite_cross_target_sources_cannot_hide_under_other_writable_root(){
 let(mut d,mut e)=fixture();
 let layout=targets::Layout{schema_version:1,profile:"private_linux_tiny_target_layout_v1".into(),alias:DirectoryIdentity{path:"/var/lib/lab".into(),device:66305,inode:10},host_mount:"/srv/private".into(),filesystem_root:"/authority".into(),mount_major:259,mount_minor:1};
 e.targets[0].work_root=DirectoryIdentity{path:"/var/lib/lab/scratch/tiny".into(),device:66305,inode:20};
 e.targets[1].work_root=DirectoryIdentity{path:"/var/lib/lab/state/provider-workspaces".into(),device:66305,inode:21};
 for cap in &mut d.capabilities {let target=e.targets.iter().find(|t|t.capability_id==cap.id()).unwrap();match cap{core::Capability::CatechismCalibration{target_enrollment_sha256,..}|core::Capability::Olmo{target_enrollment_sha256,..}|core::Capability::Tiny{target_enrollment_sha256,..}|core::Capability::Provider{target_enrollment_sha256,..}=>*target_enrollment_sha256=target_sha256(target).unwrap()}}
 let mounts=b"9 0 259:1 / /srv/private ro,noexec,nosuid,nodev - ext4 /dev/x rw\n1 0 259:1 /authority /var/lib/lab ro,noexec,nosuid,nodev - ext4 /dev/x rw\n2 1 259:1 /authority/state /var/lib/lab/state rw,noexec,nosuid,nodev - ext4 /dev/x rw\n3 1 259:1 /authority/scratch /var/lib/lab/scratch rw,noexec,nosuid,nodev - ext4 /dev/x rw\n4 1 259:1 /authority/control /var/lib/lab/control ro,noexec,nosuid,nodev - ext4 /dev/x rw\n".to_vec();
 let mut proofs=vec![("tiny".into(),vec![PathBuf::from("/opt/tiny")],mounts.clone()),("fable".into(),vec![PathBuf::from("/opt/fable")],mounts)];
 composite_cross_targets(&d,&e,&layout,&layout.alias,&proofs).unwrap();
 proofs[1].1.push(e.targets[0].work_root.path.join("provider-source"));assert!(composite_cross_targets(&d,&e,&layout,&layout.alias,&proofs).is_err());
 proofs[1].1.pop();proofs[1].1.push(e.targets[0].work_root.path.clone());assert!(composite_cross_targets(&d,&e,&layout,&layout.alias,&proofs).is_err());
 proofs[1].1.pop();proofs[0].1.push(e.targets[1].work_root.path.join("tiny-source"));assert!(composite_cross_targets(&d,&e,&layout,&layout.alias,&proofs).is_err());
}

#[test]
fn policy_composite_reuses_fable_selection_and_requires_successor_tiny_pair() {
    let (mut doc, _) = fixture();
    doc.schema_version = 5;
    doc.profile = core::POLICY_COMPOSITE_PROFILE.into();
    assert!(production_shape(&doc).is_err());
    assert!(crate::activation::mixed_preflight::validate_declared_mixed_profile(&doc).is_err());
    if let core::Capability::Tiny { adapter_release_sha256, evaluation_release_sha256, .. } =
        &mut doc.capabilities[0]
    {
        *adapter_release_sha256 = core::POLICY_TRAIN.into();
        *evaluation_release_sha256 = Some(core::POLICY_DRAW.into());
    }
    production_shape(&doc).unwrap();
    crate::activation::mixed_preflight::validate_declared_mixed_profile(&doc).unwrap();
    assert!(provider::selected_for(&doc, "fable"));
    assert!(!provider::selected_for(&doc, "tiny"));
    assert_ne!(target_role(&doc, "target_mounts", "tiny"), target_role(&doc, "target_mounts", "fable"));
}
