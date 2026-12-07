//! Component fault tests; these do not fabricate a qualified manager/source or
//! execute an SDK, and cannot qualify the eventual actual launcher by themselves.
use super::*;
use crate::modal_sidecar::{Socket,IoOutcome};
fn h()->String{"a".repeat(64)}
fn context()->ConsumedContext{ConsumedContext{authority_generation:"g".into(),execution_id:"e".into(),attempt_id:"a".into(),worker_id:"w".into(),consumption_command_id:"consume".into(),consumption_sequence:1,request_sha256:h(),instrument_sha256:h(),enrollment_id:h(),prepared_proto_sha256:hash(b"proto"),exchange_nonce:"b".repeat(64),deadline_monotonic_ns:100}}
fn config()->RpcConfig{RpcConfig{schema_version:1,profile:"rust_modal_provisioning_rpc_config_v1".into(),expected_workspace_name:"ws".into(),expected_workspace_id:"wk-selected".into(),expected_client_reference_sha256:h(),account_reference:"account".into(),builder_version:"2025.06".into(),base_repository_digest:format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/base@sha256:{}",h()),context_sha256:h(),context_tar_sha256:h(),context_files:BTreeMap::new(),source_sha256:RPC_SOURCES.into_iter().map(|n|(n.into(),h())).collect()}}
fn instrument(c:&RpcConfig,operation:core::Operation)->core::Instrument{core::Instrument{schema_version:1,profile:core::INSTRUMENT.into(),purpose:core::ProvisioningBinding{enrollment_id:h(),operation,declaration_sha256:h(),account_reference:c.account_reference.clone(),workspace_id:c.expected_workspace_id.clone(),sender_config_sha256:hash(&encode(c).unwrap()),cost_policy_sha256:h()},timeout_seconds:30,maximum_request_bytes:4096,maximum_response_bytes:1024,credential_expiry_unix_seconds:None}}
fn unary(method:&str,request:&[u8])->Stage{Stage::Unary(Unary{method:method.into(),request:RawObject::new(request),response:Some(RawObject::new(b"owned-response")),rpc_entered:true})}
fn result(c:&RpcConfig,i:&core::Instrument)->PrivateResult{PrivateResult{schema_version:1,profile:"rust_modal_provisioning_result_v1".into(),operation:"app_create".into(),outcome:"completed".into(),state:"completed".into(),reason:"response_received".into(),object_id:Some("ap-selected".into()),provider_status:None,terminal:true,private_original:RpcOriginal{schema_version:1,profile:"rust_modal_provisioning_original_v1".into(),config_sha256:i.purpose.sender_config_sha256.clone(),context:context(),source_sha256:Some(c.source_sha256.clone()),sdk_version:"1.4.2".into(),proto_sha256:PROTO.into(),token_info:unary("TokenInfoGet",b""),environment:unary("EnvironmentGetOrCreate",b"existing-main"),operation:unary("AppGetOrCreate",b"proto"),prior_image:None,workspace_id:Some(c.expected_workspace_id.clone()),client_reference_sha256:Some(c.expected_client_reference_sha256.clone()),completed_monotonic_ns:99},origin_authenticated:false,financial_bound:false,settled:false}}

#[test]
fn closed_sdk_receipt_binds_exact_consumption_source_and_original_request(){
    let c=config();let i=instrument(&c,core::Operation::AppCreate);let mut r=result(&c,&i);
    assert_eq!(checked_result(&encode(&r).unwrap(),&context(),&i,b"proto",&c).unwrap().0,core::Outcome::Completed);
    r.private_original.context.exchange_nonce="c".repeat(64);assert!(checked_result(&encode(&r).unwrap(),&context(),&i,b"proto",&c).is_err());
    r.private_original.context=context();if let Stage::Unary(op)=&mut r.private_original.operation{op.request=RawObject::new(b"other");}
    assert!(checked_result(&encode(&r).unwrap(),&context(),&i,b"proto",&c).is_err());
    r.private_original.operation=unary("AppGetOrCreate",b"proto");r.origin_authenticated=true;assert!(checked_result(&encode(&r).unwrap(),&context(),&i,b"proto",&c).is_err());
    r.origin_authenticated=false;r.private_original.completed_monotonic_ns=100;assert!(checked_result(&encode(&r).unwrap(),&context(),&i,b"proto",&c).is_err());
}
#[test]
fn image_ack_does_not_become_success_and_native_failure_is_distinct(){
    let c=config();let i=instrument(&c,core::Operation::ImageBuildImport);let mut r=result(&c,&i);
    r.operation="image_build_import".into();r.object_id=Some("im-selected".into());r.private_original.operation=unary("ImageGetOrCreate",b"proto");r.outcome="uncertain".into();r.state="image_accepted".into();r.reason="pending".into();r.terminal=false;r.provider_status=Some(0);
    assert_eq!(checked_result(&encode(&r).unwrap(),&context(),&i,b"proto",&c).unwrap().0,core::Outcome::Uncertain);
    r.outcome="failed".into();r.state="failed".into();r.reason="response_received".into();r.terminal=true;r.provider_status=Some(2);
    assert_eq!(checked_result(&encode(&r).unwrap(),&context(),&i,b"proto",&c).unwrap().0,core::Outcome::Failed);
    r.provider_status=Some(1);assert!(checked_result(&encode(&r).unwrap(),&context(),&i,b"proto",&c).is_err());
}
#[test]
fn raw_objects_and_closed_maps_cannot_supply_a_second_origin(){
    let raw=RawObject::new(b"abc");assert_eq!(raw.bytes(3).unwrap(),b"abc");assert!(raw.bytes(2).is_err());let mut bad=raw;bad.sha256=h();assert!(bad.bytes(3).is_err());
    let c=config();let i=instrument(&c,core::Operation::AppCreate);let mut v=serde_json::to_value(result(&c,&i)).unwrap();v["permit"]=serde_json::json!({"send":true});assert!(decode::<PrivateResult>(&encode(&v).unwrap(),RESULT).is_err());
    assert!(decode::<Reply>(b"{\"schema_version\":1,\"schema_version\":1}",CONTROL).is_err());
}
#[test]
fn sealed_memfd_requires_readonly_kernel_seals_owner_and_finite_extent(){
    let fd=sealed(b"owned-private").unwrap();let uid=unsafe{libc::geteuid()};let gid=unsafe{libc::getegid()};assert_eq!(received(fd,uid,gid,32).unwrap(),b"owned-private");
    assert!(received(sealed(b"owned-private").unwrap(),uid.wrapping_add(1),gid,32).is_err());assert!(received(sealed(b"owned-private").unwrap(),uid,gid,2).is_err());
    let tmp=tempfile::tempfile().unwrap();tmp.set_len(8).unwrap();assert!(received(tmp.into(),uid,gid,32).is_err());
}
#[test]
fn actual_scm_rights_frame_preserves_one_descriptor_and_eof(){
    let (a,b)=std::os::unix::net::UnixStream::pair().unwrap();a.set_nonblocking(true).unwrap();b.set_nonblocking(true).unwrap();let a=Socket::fixture(a);let b=Socket::fixture(b);let end=clock().unwrap()+2_000_000_000;
    let body=b"{}";let mut frame=(body.len() as u32).to_be_bytes().to_vec();frame.extend(body);let fd=sealed(b"private-reply").unwrap();
    let sent=std::thread::spawn(move||{assert_eq!(b.write_fd(&frame,fd.as_fd(),end),frame.len());});
    let (raw,mut fds,outcome)=a.read_frame_fd(CONTROL,end,true);sent.join().unwrap();assert_eq!(outcome,IoOutcome::ResponseComplete);assert_eq!(&raw[4..],body);assert_eq!(fds.len(),1);assert_eq!(received(fds.pop().unwrap(),unsafe{libc::geteuid()},unsafe{libc::getegid()},32).unwrap(),b"private-reply");
}
#[test]
fn extra_descriptors_and_trailing_frames_are_refused_without_discarded_fd_reads(){
    let (a,b)=std::os::unix::net::UnixStream::pair().unwrap();a.set_nonblocking(true).unwrap();b.set_nonblocking(true).unwrap();let a=Socket::fixture(a);let b=Socket::fixture(b);let end=clock().unwrap()+2_000_000_000;
    let sent=std::thread::spawn(move||{let one=sealed(b"first").unwrap();let two=sealed(b"second").unwrap();b.write_fd(&[0],one.as_fd(),end);b.write_fd(&[0,0,2,b'{',b'}'],two.as_fd(),end);});
    let (_,fds,outcome)=a.read_frame_fd(CONTROL,end,true);sent.join().unwrap();assert_ne!(outcome,IoOutcome::ResponseComplete);assert_eq!(fds.len(),2);
    let (a,b)=std::os::unix::net::UnixStream::pair().unwrap();a.set_nonblocking(true).unwrap();b.set_nonblocking(true).unwrap();let a=Socket::fixture(a);let b=Socket::fixture(b);let end=clock().unwrap()+2_000_000_000;
    let sent=std::thread::spawn(move||{b.write(&[0,0,0,2,b'{',b'}',0],end);});let (_,_,outcome)=a.read_frame_fd(CONTROL,end,true);sent.join().unwrap();assert_eq!(outcome,IoOutcome::ResponseTrailing);
}

#[test]
fn actual_python_channel_originals_match_native_closed_codecs_and_receipt_joins(){
    // Generated by root from the frozen actual Python channel and inert SDK
    // clients. These bytes qualify codec joins, never manager/provider origin.
    let raw=include_bytes!("../../../conformance/provisioning-rpc-v1.json");
    assert_eq!(hash(raw),"24f38e3bd8135b4c6d0a4035c15d70087f8a77c8134e6a207c19c903730e80a9");
    let fixtures:serde_json::Value=serde_json::from_slice(raw).unwrap();assert_eq!(fixtures["actual_credentials"],false);assert_eq!(fixtures["actual_network"],false);
    let cases=fixtures["cases"].as_array().unwrap();assert_eq!(cases.len(),4);
    let object=|case:&serde_json::Value,key:&str|{let r:RawObject=serde_json::from_value(case[key].clone()).unwrap();r.bytes(RESULT).unwrap()};
    for case in cases {
        let config_raw=object(case,"config");let c:RpcConfig=decode(&config_raw,PACKAGE).unwrap();
        let instrument_raw=object(case,"instrument");let i:core::Instrument=decode(&instrument_raw,PACKAGE).unwrap();
        let request_raw=object(case,"request");core::validate_request(&i,&request_raw).unwrap();
        let input_raw=object(case,"input_package");let input:InputPackage=decode(&input_raw,RESULT).unwrap();
        assert_eq!(STANDARD.decode(&input.instrument_base64).unwrap(),instrument_raw);assert_eq!(STANDARD.decode(&input.request_base64).unwrap(),request_raw);
        let prepared_raw=object(case,"prepared");let prepared:PreparedOriginal=decode(&prepared_raw,PACKAGE).unwrap();
        assert_eq!(prepared.input_package_sha256,hash(&input_raw));assert_eq!(prepared.instrument_sha256,hash(&instrument_raw));assert_eq!(prepared.request_sha256,hash(&request_raw));
        let proto=prepared.prepared_proto.bytes(512*1024).unwrap();let result_raw=object(case,"result");let r:PrivateResult=decode(&result_raw,RESULT).unwrap();let context=r.private_original.context.clone();
        assert_eq!(context.prepared_proto_sha256,hash(&proto));assert_eq!(i.purpose.sender_config_sha256,hash(&config_raw));
        if r.operation=="image_observe" {
            let original_raw=object(case,"original_result");let original:PrivateResult=decode(&original_raw,RESULT).unwrap();
            let read=ReadBinding {data:core::ImageReadData {read_id:"fixture-read".into(),execution_id:context.execution_id.clone(),attempt_id:context.attempt_id.clone(),worker_id:context.worker_id.clone(),consumption_command_id:context.consumption_command_id.clone(),request_sha256:context.request_sha256.clone(),enrollment_id:context.enrollment_id.clone(),original_observation_id:"fixture-ack".into(),original_receipt:ObjectRef {sha256:hash(&original_raw),size_bytes:original_raw.len() as u64},maximum_response_bytes:RESULT as u64,timeout_seconds:30,observation_id:None},original_context:original.private_original.context.clone(),original_result_sha256:hash(&original_raw),original_proto_sha256:original.private_original.context.prepared_proto_sha256.clone(),image_id:original.object_id.unwrap()};
            assert_eq!(checked_read_result(&result_raw,&context,&proto,&i,&c,&read).unwrap().0,core::Outcome::Completed);
        }else {
            let expected=if r.operation=="image_build_import"{core::Outcome::Uncertain}else{core::Outcome::Completed};assert_eq!(checked_result(&result_raw,&context,&i,&proto,&c).unwrap().0,expected);
        }
    }
}

#[test]
fn held_registry_credential_rechecks_selector_and_never_exports_password_in_startup_parts(){
    use std::os::unix::fs::PermissionsExt;
    let root=tempfile::tempdir().unwrap();let selector_path=root.path().join("selector.json");let credential_path=root.path().join("registry.json");let password="GENERATED-REGISTRY-CANARY-NOT-A-REAL-TOKEN";
    let raw=encode(&Credential{selected:CredentialSelection{principal_sha256:h(),credential_enrollment_sha256:h(),registry_domain:"005535963664.dkr.ecr.us-east-2.amazonaws.com".into(),expires_unix_seconds:4102444800,credential_sha256:hash(password.as_bytes())},password:password.into()}).unwrap();
    fs::write(&credential_path,&raw).unwrap();fs::set_permissions(&credential_path,fs::Permissions::from_mode(0o400)).unwrap();
    let selector_raw=encode(&OwnerSelector{schema_version:1,profile:"fixed_provisioning_owner_bootstrap_v1".into(),registry_credential_sha256:hash(&raw)}).unwrap();fs::write(&selector_path,&selector_raw).unwrap();fs::set_permissions(&selector_path,fs::Permissions::from_mode(0o444)).unwrap();
    // Positive root-custody coverage runs in root's isolated Linux qualifier;
    // unprivileged local runs instead verify refusal of non-root custody.
    let selection=fixed(&selector_path,CONTROL);if unsafe{libc::geteuid()}!=0{assert!(selection.is_err());return;}
    let (selector,_)=selection.unwrap();let file=File::open(&credential_path).unwrap();let stamp=CredentialStamp::read(&file).unwrap();
    let holder=ProvisioningRegistryCredential{file,stamp,sha256:hash(&raw),selector,parts:vec![ProvisioningPrivatePart{name:"selector-original",bytes:selector_raw.clone()},ProvisioningPrivatePart{name:"credential-metadata",bytes:encode(&serde_json::json!({"expected_sha256":hash(&raw)})).unwrap()}]};
    holder.check_held().unwrap();let inputs=holder.inputs().unwrap();assert_eq!(inputs.credential.unwrap().password,password);
    for part in holder.private_parts(){assert!(!String::from_utf8_lossy(part.bytes()).contains(password));}
    let replacement=root.path().join("replacement");fs::write(&replacement,&selector_raw).unwrap();fs::set_permissions(&replacement,fs::Permissions::from_mode(0o444)).unwrap();fs::rename(replacement,&selector_path).unwrap();assert!(holder.check_held().is_err());assert_eq!(holder.private_parts()[0].bytes(),selector_raw);
}

#[test]
fn registry_fd_body_and_read_access_are_exact_before_any_preparation(){
    use std::os::unix::fs::PermissionsExt;
    let root=tempfile::tempdir().unwrap();let path=root.path().join("credential");let password="GENERATED-SECOND-CANARY-NOT-REAL";let raw=encode(&Credential{selected:CredentialSelection{principal_sha256:h(),credential_enrollment_sha256:h(),registry_domain:"005535963664.dkr.ecr.us-east-2.amazonaws.com".into(),expires_unix_seconds:4102444800,credential_sha256:hash(password.as_bytes())},password:password.into()}).unwrap();fs::write(&path,&raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
    let readonly=File::open(&path).unwrap();if unsafe{libc::geteuid()}==0{assert!(ProvisioningInputs::registry_credential(readonly.into(),&hash(&raw)).is_ok());}else{assert!(ProvisioningInputs::registry_credential(readonly.into(),&hash(&raw)).is_err());}
    let writable=OpenOptions::new().read(true).write(true).open(&path).unwrap();assert!(ProvisioningInputs::registry_credential(writable.into(),&hash(&raw)).is_err());assert!(ProvisioningInputs::registry_credential(File::open(path).unwrap().into(),&h()).is_err());
}
