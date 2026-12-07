//! Pure generated wire/data fixtures. No real source, peer, account, TLS,
//! fresh Store receipt, permission, read permit or publication is qualified.
use super::*;
use base64::{engine::general_purpose::STANDARD,Engine};
use serde_json::json;
fn h(c:char)->String{c.to_string().repeat(64)}
fn pin(path:&str,sha:&str,mode:u64)->Value{json!({"path":path,"sha256":sha,"dev":1,"ino":2,"uid":0,"gid":0,"mode":mode,"nlink":1,"size":10,"mtime_ns":3,"ctime_ns":4})}
fn dir(ino:u64,gid:u64,mode:u64)->Value{json!({"dev":1,"ino":ino,"uid":0,"gid":gid,"mode":mode})}
fn owner(unit:&str,uid:u64,path:&str)->Value{let argv=if uid==11001{vec![path,"serve-administrative-registry-v1"]}else{vec![path,"--host=fd://"]};
    json!({"unit_name":unit,"pid":222,"start_ticks":123,"uid":uid,"gid":uid,"executable":pin(path,&h('a'),0o555),"argv":argv,
        "cgroup":format!("0::/system.slice/{unit}\n"),"namespaces":{"mnt":"mnt:[1]","net":"net:[1]","pid":"pid:[1]","user":"user:[1]"},
        "unit_files":[pin(&format!("/etc/systemd/system/{unit}"),&h('a'),0o644)]})}
fn raw(bytes:&[u8])->p::RawObject{p::RawObject{base64:STANDARD.encode(bytes),sha256:hash(bytes),size_bytes:bytes.len()as u64}}
fn reference(bytes:&[u8])->ObjectRef{ObjectRef{sha256:hash(bytes),size_bytes:bytes.len()as u64}}
fn original(manifest:&str)->(p::WorkerSelection,p::PreparedFrame,p::Consumption){
    let inventory=BTreeMap::from([("__init__.py","df9025f3026131db723b164bf8796ef9156ceedd5af30e0a5cfa4b48c48dc852"),
        ("contracts.py","796d0d5a2ef89162fa101d0b7c8478d035caee2106966a0a2df1d4494b909a93"),
        ("docker_registry_transfer.py",p::BASE_SOURCE),("docker_registry_transfer_cloud_v2.py",p::TRANSFER_SOURCE),("rust_registry_publication_worker_v1.py",p::WORKER_SOURCE)]);
    let root=format!("/opt/research-lab-registry-publication-worker-sha256-{}/research_lab/",hash(&record(&inventory,REQUEST_TOTAL).unwrap()));
    let sources:BTreeMap<_,_>=inventory.iter().map(|(name,sha)|(name.to_string(),pin(&format!("{root}{name}"),sha,0o444))).collect();
    let mut docker=owner("docker.service",0,"/usr/bin/dockerd");docker["socket"]=json!({"dev":29,"ino":1,"uid":0,"gid":988,"mode":0o140660,"kernel_inode":2});docker["cgroup_directory"]=dir(3,0,0o755);
    let binding=json!({"generation":"generation","specification_id":h('1'),"request_sha256":h('2'),"declaration_sha256":h('3'),"instrument_sha256":h('4'),
        "enrollment_id":h('5'),"cost_policy_sha256":h('6'),"owner_id":"owner","directive_sha256":h('7')});
    let evidence:BTreeMap<_,_>=["permission","allocation","source_fence","principal","credential_enrollment","exclusive_custody"].iter().map(|name|{
        let sha=if *name=="principal"{h('d')}else if *name=="credential_enrollment"{h('e')}else{h('a')};(name.to_string(),pin(&format!("/opt/generated/{name}"),&sha,0o444))}).collect();
    let mut v=json!({"schema_version":1,"profile":"rust_registry_publication_worker_v1","operation_id":h('c'),"generation":"generation","boot_id":"11111111-1111-1111-1111-111111111111",
        "sources":sources,"tools":{"python":pin("/usr/bin/python3.12",&h('d'),0o755),"docker":pin("/usr/bin/docker",&h('a'),0o755)},
        "owner":owner("research-lab-administrative-control-2894-01.service",11001,"/opt/generated/labd"),"docker":docker,
        "credential":{"file":pin("/srv/research-lab-private/holder.json",&h('f'),0o400),"selected":{"principal_sha256":h('d'),"credential_enrollment_sha256":h('e'),
            "registry_domain":"005535963664.dkr.ecr.us-east-2.amazonaws.com","expires_unix_seconds":4100000000u64,"credential_sha256":h('f')}},"binding":binding,"target":{},
        "bounds":{"preparation_seconds":30,"transfer_seconds":120,"total_seconds":180,"maximum_output_bytes":4096,"release_before_unix_seconds":4000000000u64},
        "evidence":evidence,"directories":{"operation":dir(4,0,0o700),"workspace":dir(4,0,0o700),"socket":dir(5,11001,0o710)},"window":{"not_before_unix_seconds":1,"expires_unix_seconds":4100000000u64}});
    v["target"]=json!({"source_image_id":format!("sha256:{manifest}"),"manifest_digest":format!("sha256:{manifest}"),"config_digest":format!("sha256:{}",h('2')),
        "destination":format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker:transfer-{manifest}"),"platform":"linux/amd64",
        "manifest_file":pin("/opt/generated/manifest.json",manifest,0o444),"config_file":pin("/opt/generated/config.json",&h('2'),0o444),"maximum_layer_bytes":4096});
    let selected=p::parse_worker_selection(&record(&v,MANIFEST_MAX).unwrap()).unwrap();let d=selected.document();let mut argv=vec![];
    for s in [d.tools["python"].path.as_str(),"-I","-S","-B",d.sources["rust_registry_publication_worker_v1.py"].path.as_str()]{argv.extend_from_slice(s.as_bytes());argv.push(0);}
    let worker=p::WorkerIdentity{pid:777,start_ticks:123,worker_source_sha256:p::WORKER_SOURCE.into(),python_sha256:h('d'),argv_sha256:hash(&argv),uid:0,gid:0,
        boot_id:d.boot_id.clone(),cgroup:"0::/generated\n".into(),namespaces:d.owner.namespaces.clone()};
    let hello=p::Hello{schema_version:1,kind:"hello".into(),challenge:h('9'),selection_sha256:selected.sha256().into(),worker};
    let mut context=value(&d.binding).unwrap();for(k,v)in[("session_sha256",h('8')),("execution_id","execution".into()),("attempt_id","attempt".into()),("worker_id","worker".into())]{context[k]=json!(v);}
    let context:p::Context=serde_json::from_value(context).unwrap();
    let body=json!({"schema_version":1,"profile":"prepared_registry_publication_v1","challenge":hello.challenge,"selection_sha256":selected.sha256(),"context":context,
        "target":d.target.target(),"worker":hello.worker,"deadline_unix_seconds":4000000000u64});
    let mut wire=body.clone();wire["kind"]=json!("prepared");wire["preparation_sha256"]=json!(hash(&record(&body,REQUEST_TOTAL).unwrap()));
    let prepared=p::parse_prepared(&record(&wire,REQUEST_TOTAL).unwrap(),&selected,&hello,&context,100).unwrap();
    (selected,prepared,p::Consumption{command_id:"consume".into(),request_hash:h('a'),sequence:5,head:h('b')})
}
struct Fixture{original:p::WorkerSelection,push:p::PreparedFrame,start:p::Consumption,definition:ReadDefinition,selection:ReadSelection,
    hello:Hello,prepared:ReadPrepared,admission:p::Consumption,read:ReadFrame,manifest:Vec<u8>}
fn fixture(kind:Kind)->Fixture{
    let manifest=record(&json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
        "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":format!("sha256:{}",h('2')),"size":42},
        "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":format!("sha256:{}",h('4')),"size":3}]}),MANIFEST_MAX).unwrap();
    fixture_with_manifest(kind,manifest)
}
fn fixture_with_manifest(kind:Kind,manifest:Vec<u8>)->Fixture{
    let(original,push,start)=original(&hash(&manifest));let c=push.context();
    let doc=DefinitionDocument{schema_version:1,profile:"registry_read_operation_v1".into(),kind,generation:c.generation.clone(),native_owner_source_sha256:h('0'),
        execution_id:c.execution_id.clone(),attempt_id:c.attempt_id.clone(),worker_id:c.worker_id.clone(),request_sha256:c.request_sha256.clone(),enrollment_id:c.enrollment_id.clone(),
        start_consumption:start.clone(),start_origin:ObjectRef{sha256:h('1'),size_bytes:42},original_observation_id:"unknown-original".into(),original_receipt:ObjectRef{sha256:h('2'),size_bytes:42},
        original_operation_id:original.document().operation_id.clone(),original_selection_sha256:original.sha256().into(),preparation_sha256:push.preparation_sha256().into(),
        target:ReadTarget{account_id:ar::ACCOUNT.into(),region:ar::REGION.into(),repository:ar::REPOSITORY.into(),manifest_digest:format!("sha256:{}",hash(&manifest)),
            config_digest:format!("sha256:{}",h('2')),expected_media_type:"application/vnd.oci.image.manifest.v1+json".into()},actor_release_sha256:h('3'),
        credential_selection:if kind==Kind::ReadImage{Some(CredentialSelection{role:"registry-pull-password-v1".into(),principal_sha256:h('d'),enrollment_sha256:h('e'),holder_sha256:h('f'),expiry_unix_seconds:4100000000})}else{None},
        bounds:Bounds{maximum_response_bytes:FRAME_MAX as u64,timeout_seconds:10,maximum_manifest_bytes:if kind==Kind::ReadImage{MANIFEST_MAX as u64}else{0}}};
    let definition=parse_definition(&record(&doc,REQUEST_TOTAL).unwrap()).unwrap();definition.matches_original(&original,&push,&start).unwrap();
    let source_hash="bdc3e14ecd409504f250ef05b588a040eae20dda43a57f08c9af9dcc5fc8ce2d";
    let mut source:p::FilePin=serde_json::from_value(pin(&format!("/opt/research-lab-registry-read-actor-sha256-{source_hash}/registry_publication_read_worker_v1.py"),source_hash,0o444)).unwrap();source.size=58978;
    let interpreter=original.document().tools["python"].clone();let mut original_pin:p::FilePin=serde_json::from_value(pin(p::WORKER_SELECTION_PATH,original.sha256(),0o444)).unwrap();original_pin.size=original.raw().len()as u64;
    let s=SelectionDocument{schema_version:1,profile:"registry_publication_read_selection_v2".into(),read_id:definition.read_id().into(),definition:doc.clone(),boot_id:original.document().boot_id.clone(),source,
        interpreter,ca_bundle:if kind==Kind::ReadImage{Some(serde_json::from_value(pin("/etc/ssl/generated.pem",&h('a'),0o444)).unwrap())}else{None},
        owner:original.document().owner.clone(),credential:if kind==Kind::ReadImage{Some(original.document().credential.clone())}else{None},
        original:OriginalSelection{selection:original_pin,directory:original.document().directories["operation"].clone()},
        directories:Directories{operation:original.document().directories["operation"].clone(),socket:original.document().directories["socket"].clone(),launch_parent:Some(serde_json::from_value(dir(8,11001,0o710)).unwrap())},
        window:Window{not_before_unix_seconds:1,read_before_unix_seconds:4000001000,preparation_seconds:10}};
    let selection=parse_selection(&record(&s,MANIFEST_MAX).unwrap(),&definition,&original,source_hash).unwrap();let sd=selection.document();let mut argv=vec![];
    for s in [sd.interpreter.path.as_str(),"-I","-S","-B",sd.source.path.as_str()]{argv.extend_from_slice(s.as_bytes());argv.push(0);}
    let actor=p::WorkerIdentity{pid:888,start_ticks:456,worker_source_sha256:sd.source.sha256.clone(),python_sha256:sd.interpreter.sha256.clone(),argv_sha256:hash(&argv),uid:0,gid:0,
        boot_id:sd.boot_id.clone(),cgroup:"0::/generated-read\n".into(),namespaces:sd.owner.namespaces.clone()};
    let hello=Hello{schema_version:1,profile:PROFILE.into(),kind:"hello".into(),challenge:h('7'),selection_sha256:selection.sha256().into(),read_id:definition.read_id().into(),actor};
    let body=PreparedBody{schema_version:1,profile:"prepared_registry_read_v1".into(),challenge:hello.challenge.clone(),selection_sha256:selection.sha256().into(),
        read_id:definition.read_id().into(),definition_sha256:definition.read_id().into(),target:doc.target,bounds:doc.bounds,actor:hello.actor.clone(),deadline_unix_seconds:sd.window.read_before_unix_seconds};
    let mut wire=value(&body).unwrap();wire["kind"]=json!("prepared");wire["preparation_sha256"]=json!(hash(&record(&body,REQUEST_TOTAL).unwrap()));
    let prepared=parse_prepared(&record(&wire,REQUEST_TOTAL).unwrap(),&selection,&hello,101).unwrap();
    let admission=p::Consumption{command_id:"read-command".into(),request_hash:h('8'),sequence:6,head:h('9')};
    let read=parse_read(&encode_read(&prepared,&admission,102).unwrap(),&prepared).unwrap();
    Fixture{original,push,start,definition,selection,hello,prepared,admission,read,manifest}
}
fn report(f:&Fixture)->FinalReport{let d=f.definition.document();FinalReport{schema_version:1,profile:"owned_registry_read_report_v1".into(),read_id:f.definition.read_id().into(),kind:d.kind,
    selection_sha256:f.selection.sha256().into(),definition_sha256:f.definition.read_id().into(),preparation_sha256:f.prepared.read_prepared_body_sha256().into(),admission:f.admission.clone(),
    actor:f.hello.actor.clone(),source:f.selection.document().source.clone(),accepted:reference(f.read.raw()),original_operation_id:d.original_operation_id.clone(),
    original_selection_sha256:d.original_selection_sha256.clone(),original_preparation_sha256:d.preparation_sha256.clone(),target:d.target.clone(),outcome:"unknown".into(),result:None,
    failure_code:Some("read_refused_or_unknown".into()),http_request_attempts:0,http_original:None,cleanup_scope:"owned_connection_only_no_remote_cancellation".into(),
    publication_tag_verified:false,blob_availability_verified:false,runtime_verified:false,financial_authority:false,automatic_retry:false}}
fn accepted(f:&Fixture,r:&FinalReport)->bool{parse_final(&record(r,FRAME_MAX).unwrap(),&f.selection,&f.prepared,&f.read,&f.original,&f.push).is_ok()}
fn collected(f:&Fixture)->Collected{
    let release=p::encode_release(&f.push,&f.start,101).unwrap();let r=p::parse_release(&release,&f.push).unwrap();let t=f.push.target();
    let transfer=p::TransferReport{schema_version:1,profile:"owned_root_registry_transfer_report_v1".into(),selection_sha256:f.original.sha256().into(),worker:f.push.worker().clone(),
        preparation_sha256:f.push.preparation_sha256().into(),accepted_release:p::OriginalReference{sha256:hash(&release),size_bytes:release.len()as u64,dev:1,ino:2},challenge:decode_record_json(f.push.raw()).unwrap()["challenge"].as_str().unwrap().into(),
        target:t.clone(),transfer_entered:true,outcome:"unknown".into(),failure_code:Some("transfer_refused_or_unknown".into()),projection:None,receipts:vec![],cleanup_complete:false,
        readback_required:true,publication_accepted:false,daemon_activity_stopped:false,automatic_retry:false,financial_authority:false};
    let transfer=record(&transfer,FRAME_MAX).unwrap();p::parse_final(&transfer,&f.original,&f.push,&r,FRAME_MAX as u64).unwrap();
    let intent=record(&json!({"schema_version":1,"profile":"rust_registry_publication_worker_v1","selection_sha256":f.original.sha256(),"worker":f.push.worker(),
        "credential_role":"administrative-ecr-password-v1","financial_authority":false,"automatic_retry":false}),REQUEST_TOTAL).unwrap();
    let rows=BTreeMap::from([("WORKER_INTENT.json",intent),("PREPARED.json",f.push.prepared_original().to_vec()),("ACCEPTED.json",release),("PRIVATE_REPORT.json",transfer)]);
    Collected{kind:"collect_originals".into(),originals:rows.into_iter().map(|(name,bytes)|CollectedOriginal{name:name.into(),original:reference(&bytes),value:Some(decode_artifact_record_json_v1(&bytes).unwrap()),withheld:false}).collect(),
        missing:vec!["FAILURE.json".into()],http_requests:0}
}
fn image_report(f:&Fixture)->FinalReport{let mut r=report(f);let d=f.definition.document();let m=ManifestResult{status:200,headers_representation:"parsed_header_pairs_not_tls_wire".into(),
    headers:vec![("content-length".into(),f.manifest.len().to_string()),("content-type".into(),d.target.expected_media_type.clone()),("docker-content-digest".into(),d.target.manifest_digest.clone())],manifest:raw(&f.manifest)};
    r.outcome="digest_manifest_available".into();r.failure_code=None;r.result=Some(ResultBody::Manifest(m));r.http_request_attempts=1;
    r.http_original=Some(reference(&[b"HTTP/1.1 200 OK\r\n\r\n".as_slice(),f.manifest.as_slice()].concat()));r}

#[test]
fn definition_closed_id_binds_kind_bounds_credentials_and_excludes_own_id(){let f=fixture(Kind::CollectOriginals);assert_eq!(f.definition.read_id(),hash(f.definition.raw()));
    for field in ["read_id","qualified","url","budget_id"]{let mut v=value(f.definition.document()).unwrap();v[field]=json!("unselected");assert!(parse_definition(&record(&v,REQUEST_TOTAL).unwrap()).is_err());}
    let mut d=f.definition.document().clone();d.bounds.timeout_seconds+=1;assert_ne!(parse_definition(&record(&d,REQUEST_TOTAL).unwrap()).unwrap().read_id(),f.definition.read_id());
    assert_ne!(fixture(Kind::ReadImage).definition.read_id(),f.definition.read_id());}
#[test]
fn unsupported_core_bounds_are_refused_not_clamped(){let f=fixture(Kind::ReadImage);for change in 0..5{let mut d=f.definition.document().clone();match change{0=>d.bounds.maximum_response_bytes=16*1024*1024,
    1=>d.bounds.timeout_seconds=121,2=>d.bounds.maximum_manifest_bytes=MANIFEST_MAX as u64+1,3=>d.bounds.maximum_response_bytes=MANIFEST_MAX as u64,_=>d.credential_selection=None,}
    assert!(parse_definition(&record(&d,REQUEST_TOTAL).unwrap()).is_err());}}
#[test]
fn strict_definition_codec_rejects_duplicates_noncanonical_float_bool_and_missing_null(){let f=fixture(Kind::CollectOriginals);let mut raw=f.definition.raw().to_vec();raw.push(b'\n');assert!(parse_definition(&raw).is_err());
    for raw in [b"{\"x\":1,\"x\":2}".as_slice(),b"{\"x\":1.2}",b"{\"x\":9223372036854775808}"]{assert!(parse_definition(raw).is_err());}
    let mut v=value(f.definition.document()).unwrap();v["schema_version"]=json!(true);assert!(parse_definition(&record(&v,REQUEST_TOTAL).unwrap()).is_err());
    let mut v=value(f.definition.document()).unwrap();v.as_object_mut().unwrap().remove("credential_selection");assert!(parse_definition(&record(&v,REQUEST_TOTAL).unwrap()).is_err());}
#[test]
fn read_id_matches_exact_existing_read_row_before_any_reuse(){let f=fixture(Kind::CollectOriginals);let d=f.definition.document();let row=ar::ReadData{read_id:f.definition.read_id().into(),execution_id:d.execution_id.clone(),attempt_id:d.attempt_id.clone(),worker_id:d.worker_id.clone(),
    consumption_command_id:d.start_consumption.command_id.clone(),request_sha256:d.request_sha256.clone(),enrollment_id:d.enrollment_id.clone(),original_observation_id:d.original_observation_id.clone(),original_receipt:d.original_receipt.clone(),
    maximum_response_bytes:d.bounds.maximum_response_bytes,timeout_seconds:d.bounds.timeout_seconds,observation_id:None};f.definition.matches_read_data(&row).unwrap();
    let mut wrong=row.clone();wrong.maximum_response_bytes=16*1024*1024;assert!(f.definition.matches_read_data(&wrong).is_err());let mut wrong=row;wrong.observation_id=Some("already".into());assert!(f.definition.matches_read_data(&wrong).is_err());}
#[test]
fn original_push_body_hash_cannot_be_replaced_by_native_wrapper_or_read_body(){let f=fixture(Kind::CollectOriginals);for sha in [hash(b"generated-native-wrapper"),f.prepared.read_prepared_body_sha256().into()]{
    let mut d=f.definition.document().clone();d.preparation_sha256=sha;let wrong=parse_definition(&record(&d,REQUEST_TOTAL).unwrap()).unwrap();assert!(wrong.matches_original(&f.original,&f.push,&f.start).is_err());}
    let mut receipt=f.start.clone();receipt.head=h('f');assert!(f.definition.matches_original(&f.original,&f.push,&receipt).is_err());}
#[test]
fn closed_selection_profiles_distinguish_two_and_three_directory_versions(){let f=fixture(Kind::CollectOriginals);let mut d=f.selection.document().clone();
    d.directories.launch_parent=None;assert!(parse_selection(&record(&d,MANIFEST_MAX).unwrap(),&f.definition,&f.original,&d.source.sha256).is_err());
    d.profile=PROFILE.into();let old="b49fdea9e35102853b288f4c6a749c7c74ce297ae0bdfb2318cbb5a7c377db72";d.source.sha256=old.into();d.source.size=50340;
    d.source.path=format!("/opt/research-lab-registry-read-actor-sha256-{old}/registry_publication_read_worker_v1.py");
    parse_selection(&record(&d,MANIFEST_MAX).unwrap(),&f.definition,&f.original,old).unwrap();
    assert!(parse_selection(&record(&d,MANIFEST_MAX).unwrap(),&f.definition,&f.original,&f.selection.document().source.sha256).is_err());
    d.directories.launch_parent=Some(serde_json::from_value(dir(8,11001,0o710)).unwrap());assert!(parse_selection(&record(&d,MANIFEST_MAX).unwrap(),&f.definition,&f.original,old).is_err());}
#[test]
fn selection_rejects_wrong_source_owner_ca_and_credentials(){let f=fixture(Kind::ReadImage);for change in 0..5{let mut d=f.selection.document().clone();match change{0=>d.source.path="/tmp/injected.py".into(),1=>d.owner.uid=0,
    2=>d.ca_bundle=None,3=>d.credential.as_mut().unwrap().selected.principal_sha256=h('0'),_=>d.profile="unselected".into(),}assert!(parse_selection(&record(&d,MANIFEST_MAX).unwrap(),&f.definition,&f.original,&f.selection.document().source.sha256).is_err());}}
#[test]
fn exact_hello_and_prepare_do_not_confer_peer_or_receipt_authority(){let f=fixture(Kind::CollectOriginals);let raw=record(&f.hello,REQUEST_TOTAL).unwrap();parse_hello(&raw,&f.selection,&f.hello.actor).unwrap();
    let request=decode_record_json(&encode_prepare(&f.selection,&f.hello).unwrap()).unwrap();assert_eq!(request["definition"],value(f.definition.document()).unwrap());
    let mut wrong=f.hello.actor.clone();wrong.pid+=1;assert!(parse_hello(&raw,&f.selection,&wrong).is_err());let mut h=f.hello.clone();h.actor.worker_source_sha256=p::WORKER_SOURCE.into();assert!(parse_hello(&record(&h,REQUEST_TOTAL).unwrap(),&f.selection,&h.actor).is_err());}
#[test]
fn read_prepared_body_hash_excludes_only_kind_and_hash(){let f=fixture(Kind::CollectOriginals);let mut body=decode_record_json(f.prepared.raw()).unwrap();body.as_object_mut().unwrap().remove("kind");body.as_object_mut().unwrap().remove("preparation_sha256");
    assert_eq!(record(&body,REQUEST_TOTAL).unwrap(),f.prepared.body_original());assert_eq!(hash(f.prepared.body_original()),f.prepared.read_prepared_body_sha256());
    assert_ne!(hash(f.prepared.raw()),f.prepared.read_prepared_body_sha256());let mut bad=decode_record_json(f.prepared.raw()).unwrap();bad["preparation_sha256"]=json!(f.push.preparation_sha256());
    assert!(parse_prepared(&record(&bad,REQUEST_TOTAL).unwrap(),&f.selection,&f.hello,102).is_err());}
#[test]
fn read_comparison_frame_binds_exact_read_definition_preparation_and_admission(){let f=fixture(Kind::CollectOriginals);parse_read(f.read.raw(),&f.prepared).unwrap();for field in ["read_id","definition_sha256","preparation_sha256","challenge"]{
    let mut bad=decode_record_json(f.read.raw()).unwrap();bad[field]=json!(h('f'));assert!(parse_read(&record(&bad,REQUEST_TOTAL).unwrap(),&f.prepared).is_err());}
    assert!(encode_read(&f.prepared,&f.admission,100).is_err());assert!(encode_read(&f.prepared,&f.admission,f.prepared.deadline_unix_seconds()).is_err());}
#[test]
fn frame_cap_includes_four_byte_prefix_and_refuses_partial_trailing(){let body=b"{}";let wire=encode_frame(body,6).unwrap();assert_eq!(wire.len(),6);assert_eq!(decode_exact_frame(&wire,6).unwrap(),body);
    assert!(encode_frame(body,5).is_err());assert!(frame_prefix_length(&[0,0,0,2],5).is_err());assert!(decode_exact_frame(&wire[..5],6).is_err());let mut extra=wire;extra.push(0);assert!(decode_exact_frame(&extra,7).is_err());
    assert!(frame_prefix_length(&[0,0,0,0],4096).is_err());assert!(frame_prefix_length(&[0,0],4096).is_err());assert!(encode_frame(body,16*1024*1024).is_err());}
#[test]
fn artifact_frame_reaches_exact_four_mib_total_without_widening_small_records(){
    let overhead=record(&json!({"generated":""}),FRAME_MAX).unwrap().len();let body=record(&json!({"generated":"x".repeat(FRAME_MAX-4-overhead)}),FRAME_MAX).unwrap();
    assert!(body.len()>MANIFEST_MAX);assert_eq!(body.len()+4,FRAME_MAX);
    let wire=encode_frame(&body,FRAME_MAX).unwrap();assert_eq!(wire.len(),FRAME_MAX);assert_eq!(decode_exact_frame(&wire,FRAME_MAX).unwrap(),body);
    assert!(encode_frame(&body,FRAME_MAX-1).is_err());assert!(decode_record_json(&body).is_err());
}
#[test]
fn unknown_final_is_exactly_read_correlated_and_nullable_members_explicit(){let f=fixture(Kind::CollectOriginals);let r=report(&f);assert!(accepted(&f,&r));for field in ["result","failure_code","http_original"]{
    let mut v=value(&r).unwrap();v.as_object_mut().unwrap().remove(field);assert!(parse_final(&record(&v,FRAME_MAX).unwrap(),&f.selection,&f.prepared,&f.read,&f.original,&f.push).is_err());}
    for change in 0..4{let mut r=report(&f);match change{0=>r.accepted.sha256=h('0'),1=>r.admission.sequence+=1,2=>r.original_preparation_sha256=f.prepared.read_prepared_body_sha256().into(),_=>r.publication_tag_verified=true,}assert!(!accepted(&f,&r));}}
#[test]
fn original_collection_reuses_v3_parsers_and_never_becomes_published(){let f=fixture(Kind::CollectOriginals);let mut r=report(&f);r.failure_code=None;r.result=Some(ResultBody::Collected(collected(&f)));assert!(accepted(&f,&r));
    r.outcome="published".into();assert!(!accepted(&f,&r));r.outcome="unknown".into();if let Some(ResultBody::Collected(c))=&mut r.result{c.originals.iter_mut().find(|r|r.name=="ACCEPTED.json").unwrap().value=None;c.originals.iter_mut().find(|r|r.name=="ACCEPTED.json").unwrap().withheld=true;}
    assert!(accepted(&f,&r));}
#[test]
fn collected_values_require_exact_ref_membership_and_safe_withholding(){let f=fixture(Kind::CollectOriginals);for change in 0..5{let mut c=collected(&f);match change{0=>c.originals[0].original.sha256=h('0'),1=>c.missing.clear(),
    2=>c.originals[0].name="arbitrary.log".into(),3=>c.originals[0].withheld=true,_=>c.http_requests=1,}let mut r=report(&f);r.failure_code=None;r.result=Some(ResultBody::Collected(c));assert!(!accepted(&f,&r));}}
#[test]
fn exact_manifest_bytes_and_parsed_headers_still_return_untrusted_data(){let f=fixture(Kind::ReadImage);let r=image_report(&f);assert!(accepted(&f,&r));let parsed=parse_final(&record(&r,FRAME_MAX).unwrap(),&f.selection,&f.prepared,&f.read,&f.original,&f.push).unwrap();
    let Some(ResultBody::Manifest(m))=&parsed.report().result else{panic!("generated manifest")};assert_eq!(m.manifest.bytes(MANIFEST_MAX).unwrap(),f.manifest);assert!(!parsed.report().financial_authority);}
#[test]
fn hash_consistent_layer_media_type_must_match_the_actor_string_contract(){
    let original=fixture(Kind::ReadImage);
    for bad in [None,Some(json!(null)),Some(json!(7))]{
        let mut manifest=decode_record_json(&original.manifest).unwrap();
        if let Some(value)=bad{manifest["layers"][0]["mediaType"]=value;}
        else{manifest["layers"][0].as_object_mut().unwrap().remove("mediaType");}
        // Rebuild original selection, prepared frames, request and response
        // headers around the changed hash. A hash mismatch cannot mask this
        // independently required native/actor semantic conformance check.
        let f=fixture_with_manifest(Kind::ReadImage,record(&manifest,MANIFEST_MAX).unwrap());
        assert!(!accepted(&f,&image_report(&f)));
    }
    // The actor requires a string, without imposing an additional enum here.
    let mut manifest=decode_record_json(&original.manifest).unwrap();manifest["layers"][0]["mediaType"]=json!("");
    let f=fixture_with_manifest(Kind::ReadImage,record(&manifest,MANIFEST_MAX).unwrap());
    assert!(accepted(&f,&image_report(&f)));
}
#[test]
fn manifest_reports_reject_redirect_duplicate_or_wrong_headers_and_body(){let f=fixture(Kind::ReadImage);for change in 0..7{let mut r=image_report(&f);if let Some(ResultBody::Manifest(m))=&mut r.result{match change{
    0=>m.status=301,1=>m.headers.push(("content-length".into(),f.manifest.len().to_string())),2=>m.headers.push(("transfer-encoding".into(),"chunked".into())),
    3=>m.headers[1].1="text/plain".into(),4=>m.manifest.sha256=h('0'),5=>m.headers_representation="tls_wire".into(),_=>m.headers.push(("set-cookie".into(),"bad\r\nheader".into())),}}assert!(!accepted(&f,&r));}}
#[test]
fn oversized_original_and_response_are_refused_at_selected_limit(){let f=fixture(Kind::CollectOriginals);let mut c=collected(&f);c.originals[0].original.size_bytes=FRAME_MAX as u64+1;let mut r=report(&f);r.failure_code=None;r.result=Some(ResultBody::Collected(c));assert!(!accepted(&f,&r));
    let mut raw=record(&report(&f),FRAME_MAX).unwrap();raw.extend(vec![b' ';FRAME_MAX]);assert!(parse_final(&raw,&f.selection,&f.prepared,&f.read,&f.original,&f.push).is_err());}
