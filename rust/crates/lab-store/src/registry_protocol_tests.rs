//! Authored pure V3 fixtures. No peer, source custody, Store, credential or
//! network/effect capability is constructed by passing these codec cases.
use super::*;
use serde_json::json;

fn h(c:char)->String { c.to_string().repeat(64) }
fn pin(path:&str,hash:&str,mode:u64)->Value { json!({"path":path,"sha256":hash,"dev":1,"ino":2,"uid":0,"gid":0,
    "mode":mode,"nlink":1,"size":10,"mtime_ns":3,"ctime_ns":4}) }
fn directory(ino:u64,gid:u64,mode:u64)->Value { json!({"dev":1,"ino":ino,"uid":0,"gid":gid,"mode":mode}) }
fn process(unit:&str,uid:u64,pid:u64,path:&str)->Value {
    let argv=if uid==11001 { vec![path,"serve-administrative-registry-v1"] } else { vec![path,"--host=fd://"] };
    json!({"unit_name":unit,"pid":pid,"start_ticks":123,"uid":uid,"gid":uid,"executable":pin(path,&h('a'),0o555),
        "argv":argv,"cgroup":format!("0::/system.slice/{unit}\n"),"namespaces":{"mnt":"mnt:[1]","net":"net:[1]","pid":"pid:[1]","user":"user:[1]"},
        "unit_files":[pin(&format!("/etc/systemd/system/{unit}"),&h('a'),0o644)]})
}
fn selection_value(output:u64)->Value {
    let inventory=BTreeMap::from([
        ("__init__.py",INIT_SOURCE),("contracts.py",CONTRACTS_SOURCE),("docker_registry_transfer.py",BASE_SOURCE),
        ("docker_registry_transfer_cloud_v2.py",TRANSFER_SOURCE),("rust_registry_publication_worker_v1.py",WORKER_SOURCE)]);
    let root=format!("/opt/research-lab-registry-publication-worker-sha256-{}/research_lab/",sha(&small(&inventory,REQUEST_MAX).unwrap()));
    let sources:BTreeMap<_,_>=inventory.iter().map(|(name,hash)|(name.to_string(),pin(&format!("{root}{name}"),hash,0o444))).collect();
    let mut docker=process("docker.service",0,333,"/usr/bin/dockerd");
    docker["socket"]=json!({"dev":29,"ino":123,"uid":0,"gid":988,"mode":0o140660,"kernel_inode":456});
    docker["cgroup_directory"]=directory(501,0,0o755);
    let binding=json!({"generation":"generated","specification_id":h('1'),"request_sha256":h('2'),"declaration_sha256":h('3'),
        "instrument_sha256":h('4'),"enrollment_id":h('5'),"cost_policy_sha256":h('6'),"owner_id":"owner","directive_sha256":h('7')});
    let evidence:BTreeMap<_,_>=["permission","allocation","source_fence","principal","credential_enrollment","exclusive_custody"].iter().map(|name|{
        let hash=if *name=="principal" { h('d') } else if *name=="credential_enrollment" { h('e') } else { h('a') };
        (name.to_string(),pin(&format!("/opt/generated/{name}.json"),&hash,0o444))}).collect();
    json!({"schema_version":1,"profile":"rust_registry_publication_worker_v1","operation_id":h('c'),"generation":"generated",
        "boot_id":"00000000-0000-0000-0000-000000000000","sources":sources,
        "tools":{"python":pin("/usr/bin/python3.12",&h('d'),0o755),"docker":pin("/usr/bin/docker",&h('a'),0o755)},
        "owner":process(OWNER_UNIT,11001,222,"/opt/generated/labd"),"docker":docker,
        "credential":{"file":pin("/srv/generated/credential.json",&h('f'),0o400),"selected":{"principal_sha256":h('d'),
            "credential_enrollment_sha256":h('e'),"registry_domain":REGISTRY,"expires_unix_seconds":4100000000u64,"credential_sha256":h('f')}},
        "target":{"source_image_id":format!("sha256:{}",h('1')),"manifest_digest":format!("sha256:{}",h('1')),
            "config_digest":format!("sha256:{}",h('2')),"destination":format!("{REPOSITORY}:transfer-{}",h('1')),"platform":"linux/amd64",
            "manifest_file":pin("/opt/generated/manifest.json",&h('1'),0o444),"config_file":pin("/opt/generated/config.json",&h('2'),0o444),
            "maximum_layer_bytes":4*1024*1024*1024u64},"binding":binding,
        "bounds":{"preparation_seconds":30,"transfer_seconds":120,"total_seconds":180,"maximum_output_bytes":output,"release_before_unix_seconds":4000000000u64},
        "evidence":evidence,"directories":{"operation":directory(500,0,0o700),"workspace":directory(500,0,0o700),"socket":directory(502,11001,0o710)},
        "window":{"not_before_unix_seconds":1,"expires_unix_seconds":4100000000u64}})
}
fn selected(output:u64)->WorkerSelection { parse_worker_selection(&small(&selection_value(output),SELECTION_MAX).unwrap()).unwrap() }
fn identity(s:&WorkerSelection)->WorkerIdentity {
    let d=s.document();let argv=[d.tools["python"].path.as_str(),"-I","-S","-B",d.sources["rust_registry_publication_worker_v1.py"].path.as_str()];
    let mut raw=Vec::new();for arg in argv { raw.extend_from_slice(arg.as_bytes());raw.push(0); }
    WorkerIdentity{pid:777,start_ticks:456,worker_source_sha256:WORKER_SOURCE.into(),python_sha256:h('d'),argv_sha256:sha(&raw),uid:0,gid:0,
        boot_id:d.boot_id.clone(),cgroup:"0::/system.slice/generated-registry-worker.service\n".into(),
        namespaces:BTreeMap::from([("mnt".into(),"mnt:[1]".into()),("net".into(),"net:[1]".into()),("pid".into(),"pid:[1]".into()),("user".into(),"user:[1]".into())])}
}
struct Fixture { selected:WorkerSelection,hello:Hello,context:Context,prepared:PreparedFrame,release:ReleaseFrame }
fn fixture(output:u64)->Fixture {
    let selected=selected(output);let worker=identity(&selected);
    let hello=Hello{schema_version:1,kind:"hello".into(),challenge:h('c'),selection_sha256:selected.sha256().into(),worker};
    let mut context=value(&selected.document.binding).unwrap();
    for (key,v) in [("session_sha256",h('8')),("execution_id","execution".into()),("attempt_id","attempt".into()),("worker_id","worker".into())] {
        context[key]=json!(v);
    }
    let context:Context=from_value(context).unwrap();
    let body=PreparedBody{schema_version:1,profile:"prepared_registry_publication_v1".into(),challenge:hello.challenge.clone(),
        selection_sha256:selected.sha256().into(),context:context.clone(),target:selected.document.target.target(),worker:hello.worker.clone(),deadline_unix_seconds:4000000000};
    let mut wire=value(&body).unwrap();wire["kind"]=json!("prepared");wire["preparation_sha256"]=json!(sha(&small(&body,REQUEST_MAX).unwrap()));
    let prepared=parse_prepared(&small(&wire,REQUEST_MAX).unwrap(),&selected,&hello,&context,100).unwrap();
    let consumed=Consumption{command_id:"consume".into(),request_hash:h('9'),sequence:17,head:h('a')};
    let raw=encode_release(&prepared,&consumed,101).unwrap();let release=parse_release(&raw,&prepared).unwrap();
    Fixture{selected,hello,context,prepared,release}
}
fn raw(bytes:&[u8])->RawObject { RawObject{base64:STANDARD.encode(bytes),sha256:sha(bytes),size_bytes:bytes.len() as u64} }
fn report(f:&Fixture)->TransferReport {
    let workspace=format!("/srv/research-lab-private/admin-registry-worker-{}/docker-transfer-cloud400-fixture1",f.selected.document.operation_id);
    let receipts=STAGES.iter().enumerate().map(|(i,stage)|{
        let mut argv=vec!["/usr/bin/docker".to_owned(),"--config".to_owned(),workspace.clone(),"--host".to_owned(),"unix:///var/run/docker.sock".to_owned()];
        argv.extend(expected_args(i,f.prepared.target()));
        StageReceipt{stage:stage.to_string(),request:raw(&small(&json!({"argv":argv}),REQUEST_MAX).unwrap()),
            result:Some(ProcessResult{returncode:Some(0),failure:None,stdout:raw(b"{}"),stderr:raw(b"")})}
    }).collect();
    let t=f.prepared.target();
    TransferReport{schema_version:1,profile:"owned_root_registry_transfer_report_v1".into(),selection_sha256:f.selected.sha256().into(),worker:f.hello.worker.clone(),
        preparation_sha256:f.prepared.preparation_sha256().into(),accepted_release:OriginalReference{sha256:sha(f.release.raw()),size_bytes:f.release.raw().len() as u64,dev:1,ino:42},
        challenge:f.hello.challenge.clone(),target:t.clone(),transfer_entered:true,outcome:"transfer_candidate".into(),failure_code:None,
        projection:Some(TransferProjection{source_image_id:t.source_image_id.clone(),expected_manifest_digest:t.manifest_digest.clone(),destination:t.destination.clone(),platform:t.platform.clone(),
            push_invocations:1,readback_required:true,publication_accepted:false,image_qualified:false,daemon_activity_stopped:false,inspection_contract:"cloud29-single-manifest-v2".into()}),
        receipts,cleanup_complete:true,readback_required:true,publication_accepted:false,daemon_activity_stopped:false,automatic_retry:false,financial_authority:false}
}
fn final_bytes(v:&impl Serialize)->Vec<u8> { canonical_artifact_record_bytes_v1(&value(v).unwrap()).unwrap() }
fn accepted(f:&Fixture,r:&TransferReport)->bool { parse_final(&final_bytes(r),&f.selected,&f.prepared,&f.release,RESPONSE_MAX as u64).is_ok() }

#[test]
fn exact_selection_is_canonical_closed_and_has_separate_instance_hash() {
    let s=selected(4096);assert_eq!(s.sha256(),sha(s.raw()));assert_eq!(s.document().sources.len(),5);
    assert_ne!(DECLARED_ANCHOR,EMBEDDED_SUPERVISOR);assert_ne!(s.sha256(),WORKER_SOURCE);
    let mut noncanonical=s.raw().to_vec();noncanonical.push(b'\n');assert!(parse_worker_selection(&noncanonical).is_err());
    for key in ["qualified","callback","read_actor"] {
        let mut p=selection_value(4096);p[key]=json!(true);assert!(parse_worker_selection(&small(&p,SELECTION_MAX).unwrap()).is_err());
    }
}
#[test]
fn changed_selection_source_target_binding_window_and_bool_types_refuse() {
    for change in 0..9 {
        let mut p=selection_value(4096);
        match change {
            0=>p["sources"]["docker_registry_transfer.py"]["sha256"]=json!(h('0')),
            1=>p["target"]["source_image_id"]=json!(format!("sha256:{}",h('3'))),
            2=>p["target"]["destination"]=json!("attacker.invalid/repo:tag"),
            3=>p["binding"]["specification_id"]=json!("unstable_id"),
            4=>p["bounds"]["release_before_unix_seconds"]=json!(4100000000u64),
            5=>p["owner"]["uid"]=json!(true),
            6=>p["credential"]["selected"]["registry_domain"]=json!("elsewhere.invalid"),
            7=>p["directories"]["socket"]["mode"]=json!(0o777),
            _=>p["owner"]["unit_files"][0]["path"]=json!("/etc/systemd/system/another.service"),
        }
        assert!(parse_worker_selection(&small(&p,SELECTION_MAX).unwrap()).is_err(),"generated mutation {change}");
    }
}
#[test]
fn framing_rejects_zero_partial_trailing_oversize_and_noncanonical_json() {
    let body=br#"{"kind":"generated"}"#;let framed=encode_frame(body,REQUEST_MAX).unwrap();
    assert_eq!(decode_exact_frame(&framed,REQUEST_MAX).unwrap(),body);
    assert!(frame_prefix_length(&[0,0,0,0],REQUEST_MAX).is_err());
    assert!(frame_prefix_length(&[0,1],REQUEST_MAX).is_err());
    assert!(frame_prefix_length(&((REQUEST_MAX+1) as u32).to_be_bytes(),REQUEST_MAX).is_err());
    assert!(decode_exact_frame(&framed[..framed.len()-1],REQUEST_MAX).is_err());
    let mut trailing=framed.clone();trailing.push(0);assert!(decode_exact_frame(&trailing,REQUEST_MAX).is_err());
    for body in [br#"{"x":1,"x":2}"#.as_slice(),b"{}\n",b"{}{}",br#"{"x":1.5}"#,br#"{"x":9223372036854775808}"#,b"[]"] {
        assert!(encode_frame(body,REQUEST_MAX).is_err());
    }
}
#[test]
fn hello_requires_exact_untrusted_comparison_identity_and_no_authority_fields() {
    let f=fixture(4096);let bytes=small(&f.hello,REQUEST_MAX).unwrap();
    assert!(parse_hello(&bytes,&f.selected,&f.hello.worker).is_ok());
    let mut wrong=f.hello.worker.clone();wrong.start_ticks+=1;assert!(parse_hello(&bytes,&f.selected,&wrong).is_err());
    for field in ["challenge","selection_sha256","qualified"] {
        let mut v=value(&f.hello).unwrap();v[field]=json!("changed");assert!(parse_hello(&small(&v,REQUEST_MAX).unwrap(),&f.selected,&f.hello.worker).is_err());
    }
    let mut v=value(&f.hello).unwrap();v["worker"]["argv_sha256"]=json!(h('0'));
    assert!(parse_hello(&small(&v,REQUEST_MAX).unwrap(),&f.selected,&f.hello.worker).is_err());
}
#[test]
fn exact_prepare_and_prepared_hash_excludes_only_wire_kind_and_hash() {
    let f=fixture(4096);let body=encode_prepare(&f.selected,&f.hello,&f.context).unwrap();
    assert!(parse_prepare(&body,&f.selected,&f.hello).is_ok());
    let p:Value=decode_record_json(f.prepared.raw()).unwrap();let mut original=p.clone();
    original.as_object_mut().unwrap().remove("kind");original.as_object_mut().unwrap().remove("preparation_sha256");
    assert_eq!(small(&original,REQUEST_MAX).unwrap(),f.prepared.prepared_original());
    assert_eq!(sha(f.prepared.prepared_original()),f.prepared.preparation_sha256());
    assert_ne!(sha(f.prepared.raw()),f.prepared.preparation_sha256());
    for field in ["challenge","preparation_sha256","selection_sha256","profile"] {
        let mut changed=p.clone();changed[field]=json!(h('0'));
        assert!(parse_prepared(&small(&changed,REQUEST_MAX).unwrap(),&f.selected,&f.hello,&f.context,100).is_err());
    }
    let mut changed=p;changed["target"]["config_digest"]=json!(format!("sha256:{}",h('3')));
    assert!(parse_prepared(&small(&changed,REQUEST_MAX).unwrap(),&f.selected,&f.hello,&f.context,100).is_err());
}
#[test]
fn changed_context_deadline_or_consumption_refuses_without_any_clock_or_io() {
    let f=fixture(4096);let mut context=f.context.clone();context.request_sha256=h('0');
    assert!(encode_prepare(&f.selected,&f.hello,&context).is_err());
    assert!(parse_prepared(f.prepared.raw(),&f.selected,&f.hello,&f.context,4000000000).is_err());
    assert!(encode_release(&f.prepared,f.release.consumption(),99).is_err());
    assert!(encode_release(&f.prepared,f.release.consumption(),4000000000).is_err());
    let mut p:Value=decode_record_json(f.release.raw()).unwrap();p["context_sha256"]=json!(h('0'));
    assert!(parse_release(&small(&p,REQUEST_MAX).unwrap(),&f.prepared).is_err());
    p=decode_record_json(f.release.raw()).unwrap();p["consumption"]["sequence"]=json!(0);
    assert!(parse_release(&small(&p,REQUEST_MAX).unwrap(),&f.prepared).is_err());
}
#[test]
fn transfer_candidate_is_still_untrusted_and_always_requires_readback() {
    let f=fixture(4096);let r=report(&f);let raw=final_bytes(&r);
    let parsed=parse_final(&raw,&f.selected,&f.prepared,&f.release,RESPONSE_MAX as u64).unwrap();
    assert!(parsed.requires_authenticated_readback());assert_eq!(parsed.raw(),raw.as_slice());
    assert!(matches!(parsed,UntrustedFinal::Transfer{..}));
    assert!(!r.publication_accepted && !r.financial_authority && !r.projection.as_ref().unwrap().image_qualified);
}
#[test]
fn report_changed_release_source_target_stage_and_authority_claims_refuse() {
    let f=fixture(4096);
    for mutation in 0..10 {
        let mut r=report(&f);
        match mutation {
            0=>r.accepted_release.sha256=h('0'),1=>r.accepted_release.size_bytes+=1,
            2=>r.worker.start_ticks+=1,3=>r.target.config_digest=format!("sha256:{}",h('3')),
            4=>r.receipts.swap(0,1),5=>r.receipts[0].request.sha256=h('0'),
            6=>r.projection.as_mut().unwrap().publication_accepted=true,7=>r.financial_authority=true,
            8=>r.cleanup_complete=false,_=>r.outcome="published".into(),
        }
        assert!(!accepted(&f,&r),"generated mutation {mutation}");
    }
}
#[test]
fn report_exact_argv_recipe_raw_lengths_hashes_and_output_total_are_bound() {
    let f=fixture(4096);let mut r=report(&f);
    let mut request:Value=decode_record_json(&r.receipts[0].request.bytes(REQUEST_MAX).unwrap()).unwrap();
    request["argv"][4]=json!("tcp://remote.invalid:2375");r.receipts[0].request=raw(&small(&request,REQUEST_MAX).unwrap());
    assert!(!accepted(&f,&r));r=report(&f);r.receipts[0].result.as_mut().unwrap().stdout.size_bytes+=1;assert!(!accepted(&f,&r));
    r=report(&f);r.receipts[0].result.as_mut().unwrap().stdout=raw(&vec![b'x';4096]);assert!(!accepted(&f,&r));
    let mut empty=raw(b"");assert!(empty.bytes(0).is_ok());empty.base64="====".into();assert!(empty.bytes(8).is_err());
}
#[test]
fn nullable_v3_fields_must_be_present_not_silently_defaulted() {
    let f=fixture(4096);
    for missing in ["failure_code","projection","result","returncode","failure"] {
        let mut v=value(&report(&f)).unwrap();
        match missing {
            "failure_code"|"projection"=>{v.as_object_mut().unwrap().remove(missing);},
            "result"=>{v["receipts"][4].as_object_mut().unwrap().remove(missing);},
            _=>{v["receipts"][4]["result"].as_object_mut().unwrap().remove(missing);},
        }
        assert!(parse_final(&final_bytes(&v),&f.selected,&f.prepared,&f.release,RESPONSE_MAX as u64).is_err());
    }
}
#[test]
fn large_final_uses_new_artifact_codec_not_one_mib_record_or_request_cap() {
    let f=fixture(2*1024*1024);let mut r=report(&f);r.outcome="unknown".into();r.failure_code=Some("transfer_refused_or_unknown".into());
    r.projection=None;r.cleanup_complete=false;r.receipts.truncate(1);
    let last=r.receipts[0].result.as_mut().unwrap();last.returncode=Some(-9);last.failure=Some("timeout".into());last.stdout=raw(&vec![b'x';900000]);
    let bytes=final_bytes(&r);assert!(bytes.len()>SELECTION_MAX && bytes.len()<RESPONSE_MAX);
    assert!(canonical_record_bytes(&value(&r).unwrap()).is_err());
    assert!(parse_final(&bytes,&f.selected,&f.prepared,&f.release,RESPONSE_MAX as u64).is_ok());
    assert!(parse_final(&bytes,&f.selected,&f.prepared,&f.release,SELECTION_MAX as u64).is_err());
    assert!(encode_frame(&bytes,REQUEST_MAX).is_err());let framed=encode_frame(&bytes,RESPONSE_MAX).unwrap();
    assert_eq!(decode_exact_frame(&framed,RESPONSE_MAX).unwrap(),bytes.as_slice());
}
#[test]
fn withheld_is_explicit_unknown_and_never_fetches_report_reference() {
    let f=fixture(4096);let r=WithheldReport{schema_version:1,profile:"registry_publication_private_report_withheld_v1".into(),outcome:"unknown".into(),
        private_originals_withheld:true,report:OriginalReference{sha256:h('a'),size_bytes:12345,dev:1,ino:42},readback_required:true,publication_accepted:false,automatic_retry:false};
    assert!(matches!(parse_final(&final_bytes(&r),&f.selected,&f.prepared,&f.release,RESPONSE_MAX as u64).unwrap(),UntrustedFinal::Withheld{..}));
    let mut v=value(&r).unwrap();v["report"]["path"]=json!("/root/arbitrary");
    assert!(parse_final(&final_bytes(&v),&f.selected,&f.prepared,&f.release,RESPONSE_MAX as u64).is_err());
}
#[test]
fn descriptor_domains_are_separate_header_hashes_not_instance_or_issuer_proof() {
    let release=small(&json!({"schema_version":1,"profile":"registry_sender_release_v1","sources":{"worker":WORKER_SOURCE}}),SELECTION_MAX).unwrap();
    assert_eq!(canonical_static_descriptor_hash(StaticDescriptorDomain::SenderReleaseV1,&release).unwrap(),sha(&release));
    assert!(canonical_static_descriptor_hash(StaticDescriptorDomain::SenderDefinitionV1,&release).is_err());
    assert!(canonical_static_descriptor_hash(StaticDescriptorDomain::CostPolicyV1,selected(4096).raw()).is_err());
    assert!(unsupported_read_actor().is_err());
}

// Exact V3 PREPARED.json field/canonical-byte fixture. Values are generated,
// not an observed worker, selection, source capability or original receipt.
const V3_PREPARED_BODY:&str=r#"{"challenge":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","context":{"attempt_id":"attempt","cost_policy_sha256":"6666666666666666666666666666666666666666666666666666666666666666","declaration_sha256":"3333333333333333333333333333333333333333333333333333333333333333","directive_sha256":"7777777777777777777777777777777777777777777777777777777777777777","enrollment_id":"5555555555555555555555555555555555555555555555555555555555555555","execution_id":"execution","generation":"generated","instrument_sha256":"4444444444444444444444444444444444444444444444444444444444444444","owner_id":"owner","request_sha256":"2222222222222222222222222222222222222222222222222222222222222222","session_sha256":"8888888888888888888888888888888888888888888888888888888888888888","specification_id":"1111111111111111111111111111111111111111111111111111111111111111","worker_id":"worker"},"deadline_unix_seconds":4000000000,"profile":"prepared_registry_publication_v1","schema_version":1,"selection_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target":{"config_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","destination":"005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker:transfer-1111111111111111111111111111111111111111111111111111111111111111","manifest_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","platform":"linux/amd64","source_image_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"worker":{"argv_sha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","boot_id":"00000000-0000-0000-0000-000000000000","cgroup":"0::/fixture\n","gid":0,"namespaces":{"mnt":"mnt:[1]","net":"net:[1]","pid":"pid:[1]","user":"user:[1]"},"pid":7,"python_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","start_ticks":9,"uid":0,"worker_source_sha256":"aa52f2fe31db7fdc1cabea80458fa8a021279f9b3764953f94348dd55c020b4c"}}"#;
#[test]
fn exact_v3_prepared_canonical_fixture_conformance() {
    let body:PreparedBody=parsed(V3_PREPARED_BODY.as_bytes(),REQUEST_MAX).unwrap();
    assert_eq!(V3_PREPARED_BODY.len(),2009);
    assert_eq!(sha(V3_PREPARED_BODY.as_bytes()),"a00a5574305c1d39e0ec03ff4a66b91e5bb2ce13255862d37e5c6ac34690a1d0");
    assert_eq!(small(&body,REQUEST_MAX).unwrap(),V3_PREPARED_BODY.as_bytes());
    let mut wire=value(&body).unwrap();wire["kind"]=json!("prepared");wire["preparation_sha256"]=json!(sha(V3_PREPARED_BODY.as_bytes()));
    let mut retained=wire.clone();retained.as_object_mut().unwrap().remove("kind");retained.as_object_mut().unwrap().remove("preparation_sha256");
    assert_eq!(small(&retained,REQUEST_MAX).unwrap(),V3_PREPARED_BODY.as_bytes());
    assert_ne!(sha(&small(&wire,REQUEST_MAX).unwrap()),sha(V3_PREPARED_BODY.as_bytes()));
}
