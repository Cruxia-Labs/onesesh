use super::*;
use lab_accounting::Total;

#[test]
#[cfg(target_os="linux")]
#[ignore = "requires isolated Linux root for actual root-owned file custody"]
fn root_policy_lease_stamp_uses_actual_inode_and_rejects_named_replacement() {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(unsafe { libc::geteuid() },0);
    let temp=tempfile::tempdir().unwrap();let path=temp.path().join("policy.json");let raw=b"{}";
    fs::write(&path,raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
    let held=RootFile::inspect(FilePin::new(&path,&hash(raw)).unwrap(),MAX as u64,false).unwrap();
    let actual=held.checked_metadata().unwrap();let stamp=Stamp::from_held(&held,raw.len()).unwrap();
    assert_eq!((stamp.dev,stamp.ino,stamp.mode),(actual.dev(),actual.ino(),actual.mode()));
    let next=temp.path().join("replacement.json");fs::write(&next,raw).unwrap();
    fs::set_permissions(&next,fs::Permissions::from_mode(0o444)).unwrap();fs::rename(&next,&path).unwrap();
    assert!(Stamp::from_held(&held,raw.len()).is_err());
}

#[test]
#[cfg(target_os="linux")]
#[ignore = "requires isolated Linux root for actual root-owned file custody"]
fn root_policy_lease_stamp_rejects_owner_writable_file_even_with_matching_bytes() {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(unsafe { libc::geteuid() },0);
    let temp=tempfile::tempdir().unwrap();let path=temp.path().join("policy.json");let raw=b"{}";
    fs::write(&path,raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();
    // The shared RootFile profile deliberately allows root-owner writable data;
    // a registry policy requires the narrower actual 0444 held-file profile.
    let held=RootFile::inspect(FilePin::new(&path,&hash(raw)).unwrap(),MAX as u64,false).unwrap();
    assert_eq!(held.checked_metadata().unwrap().mode()&0o777,0o644);
    assert!(Stamp::from_held(&held,raw.len()).is_err());
}
fn h(n:u8)->String{format!("{n:02x}").repeat(32)}
fn fixture()->(tempfile::TempDir,ArchiveStore,QualifiedRegistryPolicy){
    let temp=tempfile::tempdir().unwrap();
    let archives=ArchiveStore::create(&temp.path().join("archive")).unwrap();
    let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let declaration=ar::Declaration{schema_version:1,profile:ar::PROFILE.into(),owner_id:"owner".into(),
        implementation_directive:lab_core::remote::ObjectRef{sha256:h(1),size_bytes:64},
        target:ar::Target{account_id:ar::ACCOUNT.into(),region:ar::REGION.into(),repository:ar::REPOSITORY.into(),
            platform:"linux/amd64".into(),local_image_id:format!("sha256:{}",h(2)),manifest_digest:format!("sha256:{}",h(2)),
            config_digest:format!("sha256:{}",h(3)),destination_tag:format!("transfer-{}",h(2))},
        image_qualification_sha256:h(4),sender_source_sha256:h(5),permission_sha256:h(6),
        token_enrollment_sha256:h(7),token_principal_sha256:h(8),token_expiry_unix_seconds:now+3600};
    let d=paid::EnrollmentDocument{schema_version:1,profile:paid::PROFILE.into(),generation:"generation".into(),
        handoff_id:h(9),activation_id:h(10),activation_current_version:1,budget_id:"alpha".into(),
        released_authority_nano_usd:Money::new(100).unwrap(),retained_spent_floor_nano_usd:Total::try_from("3".to_owned()).unwrap(),
        retained_hold_floor_nano_usd:Total::try_from("7".to_owned()).unwrap(),exposure_mapping_sha256:h(11),source_inventory_sha256:h(12),
        account_reference:ar::ACCOUNT.into(),workspace_id:None,sender_config_sha256:h(13),cost_policy_sha256:h(14),
        selection:paid::Selection::AdminRegistry{declaration_sha256:paid::digest(&declaration).unwrap()},
        maximum_reservation_nano_usd:Money::new(10).unwrap(),aggregate_reservation_nano_usd:Money::new(20).unwrap(),
        maximum_timeout_seconds:30,maximum_request_bytes:4096,maximum_response_bytes:Some(4096),fable_window:None, kimi_window: None,image_read_allowance:None,
        valid_from_unix_seconds:now-1,valid_until_unix_seconds:now+600};
    let p=fixture_policy(&archives,d,declaration,b"GENERATED PHYSICAL SOURCE ONLY",h(15));(temp,archives,p)
}
#[test]
fn generated_policy_is_acyclic_and_retains_original_floors(){
    let(_t,a,p)=fixture();let raw=a.read(&p.origin.sha256).unwrap();verify_original(&raw,&p.document).unwrap();
    let o:Original=decode(&raw,ORIGINAL_MAX).unwrap();let policy=o.policy.bytes(MAX).unwrap();
    assert_eq!(p.document.cost_policy_sha256,hash(&policy));
    assert_eq!(p.document.retained_hold_floor_nano_usd.get(),7);assert_eq!(p.document.retained_spent_floor_nano_usd.get(),3);
    assert_eq!(p.document.maximum_reservation_nano_usd.get(),10);assert!(o.physical_fixture);
}
#[test]
fn historical_expiry_never_renews_the_original_live_lease(){
    let(_t,a,p)=fixture();let raw=a.read(&p.origin.sha256).unwrap();let mut o:Original=decode(&raw,ORIGINAL_MAX).unwrap();
    o.observed_monotonic_ns=1;o.deadline_monotonic_ns=2;let raw=record(&o).unwrap();
    verify_original(&raw,&p.document).unwrap();assert!(live_deadline(&raw,&p.document).is_err());
}
#[test]
fn eligibility_target_principal_window_and_source_cannot_be_changed_in_history(){
    let(_t,a,p)=fixture();let raw=a.read(&p.origin.sha256).unwrap();
    for fault in 0..8{
        let mut o:Original=decode(&raw,ORIGINAL_MAX).unwrap();
        match fault{0=>o.eligibility.account_id="999999999999".into(),1=>o.eligibility.token_principal_sha256=h(31),
            2=>o.eligibility.owner_source_original_sha256=h(32),3=>o.eligibility.source_fence_sha256=h(33),
            4=>o.eligibility.window_until_unix_seconds=1,5=>o.document_sha256=h(34),
            6=>o.policy_stamp.nlink=2,_=>o.policy_stamp.mode=libc::S_IFREG as u32|0o644}
        assert!(verify_original(&record(&o).unwrap(),&p.document).is_err(),"fault {fault}");
    }
}
#[test]
fn policy_is_not_a_time_only_or_raw_qualification_issuer(){
    let(_t,a,p)=fixture();let o:Original=decode(&a.read(&p.origin.sha256).unwrap(),ORIGINAL_MAX).unwrap();
    let raw=o.policy.bytes(MAX).unwrap();let p:PolicyDocument=decode(&raw,MAX).unwrap();
    for fault in 0..6{
        let mut v=serde_json::to_value(&p).unwrap();
        match fault{0=>v["basis"]="vendor_hard_cap".into(),1=>v["currency"]="EUR".into(),
            2=>v["operation_provision_nano_usd"]=serde_json::to_value(Money::ZERO).unwrap(),
            3=>v["document_template"]["cost_policy_sha256"]=h(40).into(),
            4=>v["declaration"]["target"]["destination_tag"]="some-other-valid-tag".into(),
            _=>v["document_template"]["maximum_response_bytes"]=(4*1024*1024+1).into()}
        assert!(validate_policy(&record(&v).unwrap()).is_err(),"fault {fault}");
    }
}

#[test]
#[cfg(target_os="linux")]
#[ignore="requires isolated Linux root for actual root-owned policy lease"]
fn root_policy_lease_keeps_exact_fd_after_installed_and_qualified_holders_drop(){
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(unsafe{libc::geteuid()},0);
    let(_archive_root,archive,mut qualified)=fixture();
    let o:Original=decode(&archive.read(&qualified.origin.sha256).unwrap(),ORIGINAL_MAX).unwrap();
    let raw=o.policy.bytes(MAX).unwrap();let temp=tempfile::tempdir().unwrap();let path=temp.path().join("policy.json");
    fs::write(&path,&raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
    let file=RootFile::inspect(FilePin::new(&path,&hash(&raw)).unwrap(),MAX as u64,false).unwrap();
    let stamp=Stamp::from_held(&file,raw.len()).unwrap();let file=Arc::new(file);
    let installed=InstalledRegistryPolicy{file:file.clone(),raw,stamp:stamp.clone()};
    qualified.lease=RegistryPolicyLease{kind:RegistryPolicyLeaseKind::Held{file,stamp}};
    let lease=qualified.capture_live_lease().unwrap();drop(installed);drop(qualified);
    lease.check().unwrap();
    let RegistryPolicyLeaseKind::Held{file,..}=&lease.kind else{panic!("actual held file")};
    assert_eq!(Arc::strong_count(file),1);file.checked_metadata().unwrap();
}

#[test]
#[cfg(target_os="linux")]
#[ignore="requires isolated Linux root for actual root-owned policy lease"]
fn root_policy_lease_refuses_replacement_unlink_and_chmod_without_adoption(){
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(unsafe{libc::geteuid()},0);
    for fault in 0..3{
        let temp=tempfile::tempdir().unwrap();let path=temp.path().join("policy.json");let raw=b"{}";
        fs::write(&path,raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
        let file=RootFile::inspect(FilePin::new(&path,&hash(raw)).unwrap(),MAX as u64,false).unwrap();
        let stamp=Stamp::from_held(&file,raw.len()).unwrap();
        let lease=RegistryPolicyLease{kind:RegistryPolicyLeaseKind::Held{file:Arc::new(file),stamp}};lease.check().unwrap();
        match fault{
            0=>{let next=temp.path().join("next.json");fs::write(&next,raw).unwrap();
                fs::set_permissions(&next,fs::Permissions::from_mode(0o444)).unwrap();fs::rename(next,&path).unwrap();},
            1=>fs::remove_file(&path).unwrap(),
            _=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),
        }
        assert!(lease.check().is_err(),"fault {fault}");
    }
}
