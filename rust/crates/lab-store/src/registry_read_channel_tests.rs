//! Generated record and actual local-I/O mechanics only. The Runtime/source
//! factory is NOT bypassed to produce a fake PreparedRead or read capability.
use super::*;
use serde_json::{json,Value};
use std::{io::Read,os::unix::{fs::PermissionsExt,net::UnixStream},thread};
fn h(c:char)->String{c.to_string().repeat(64)}
fn pin(path:&str,sha:&str,mode:u64)->Value{json!({"path":path,"sha256":sha,"dev":1,"ino":2,"uid":0,"gid":0,"mode":mode,"nlink":1,"size":10,"mtime_ns":3,"ctime_ns":4})}
fn dir(ino:u64,gid:u64,mode:u64)->Value{json!({"dev":1,"ino":ino,"uid":0,"gid":gid,"mode":mode})}
fn owner(unit:&str,uid:u64,path:&str)->Value{let argv=if uid==11001{vec![path,"serve-administrative-registry-v1"]}else{vec![path,"--host=fd://"]};
    json!({"unit_name":unit,"pid":222,"start_ticks":123,"uid":uid,"gid":uid,"executable":pin(path,&h('a'),0o555),"argv":argv,
        "cgroup":format!("0::/system.slice/{unit}\n"),"namespaces":{"mnt":"mnt:[1]","net":"net:[1]","pid":"pid:[1]","user":"user:[1]"},
        "unit_files":[pin(&format!("/etc/systemd/system/{unit}"),&h('a'),0o644)]})}
fn selection(kind:r::Kind)->r::ReadSelection{selection_pair(kind).0}
fn selection_pair(kind:r::Kind)->(r::ReadSelection,p::WorkerSelection){
    let inv=BTreeMap::from([("__init__.py","df9025f3026131db723b164bf8796ef9156ceedd5af30e0a5cfa4b48c48dc852"),
        ("contracts.py","796d0d5a2ef89162fa101d0b7c8478d035caee2106966a0a2df1d4494b909a93"),("docker_registry_transfer.py",p::BASE_SOURCE),
        ("docker_registry_transfer_cloud_v2.py",p::TRANSFER_SOURCE),("rust_registry_publication_worker_v1.py",p::WORKER_SOURCE)]);
    let root=format!("/opt/research-lab-registry-publication-worker-sha256-{}/research_lab/",hash(&record(&inv,SMALL).unwrap()));
    let sources:BTreeMap<_,_>=inv.iter().map(|(name,sha)|(name.to_string(),pin(&format!("{root}{name}"),sha,0o444))).collect();
    let mut docker=owner("docker.service",0,"/usr/bin/dockerd");docker["socket"]=json!({"dev":29,"ino":1,"uid":0,"gid":988,"mode":0o140660,"kernel_inode":2});docker["cgroup_directory"]=dir(3,0,0o755);
    let binding=json!({"generation":"generation","specification_id":h('1'),"request_sha256":h('2'),"declaration_sha256":h('3'),"instrument_sha256":h('4'),"enrollment_id":h('5'),"cost_policy_sha256":h('6'),"owner_id":"owner","directive_sha256":h('7')});
    let evidence:BTreeMap<_,_>=["permission","allocation","source_fence","principal","credential_enrollment","exclusive_custody"].iter().map(|name|{
        let sha=if *name=="principal"{h('d')}else if *name=="credential_enrollment"{h('e')}else{h('a')};(name.to_string(),pin(&format!("/opt/generated/{name}"),&sha,0o444))}).collect();
    let mut old=json!({"schema_version":1,"profile":"rust_registry_publication_worker_v1","operation_id":h('c'),"generation":"generation","boot_id":"11111111-1111-1111-1111-111111111111",
        "sources":sources,"tools":{"python":pin("/usr/local/bin/python3.12",&h('d'),0o755),"docker":pin("/usr/bin/docker",&h('a'),0o755)},
        "owner":owner("research-lab-administrative-control-2894-01.service",11001,"/opt/generated/labd"),"docker":docker,
        "credential":{"file":pin("/srv/research-lab-private/holder.json",&h('f'),0o400),"selected":{"principal_sha256":h('d'),"credential_enrollment_sha256":h('e'),"registry_domain":"005535963664.dkr.ecr.us-east-2.amazonaws.com","expires_unix_seconds":4100000000u64,"credential_sha256":h('f')}},
        "binding":binding,"target":{},"bounds":{"preparation_seconds":30,"transfer_seconds":120,"total_seconds":180,"maximum_output_bytes":4096,"release_before_unix_seconds":4000000000u64},
        "evidence":evidence,"directories":{"operation":dir(4,0,0o700),"workspace":dir(4,0,0o700),"socket":dir(5,11001,0o710)},"window":{"not_before_unix_seconds":1,"expires_unix_seconds":4100000000u64}});
    old["target"]=json!({"source_image_id":format!("sha256:{}",h('1')),"manifest_digest":format!("sha256:{}",h('1')),"config_digest":format!("sha256:{}",h('2')),
        "destination":format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker:transfer-{}",h('1')),"platform":"linux/amd64",
        "manifest_file":pin("/opt/generated/manifest.json",&h('1'),0o444),"config_file":pin("/opt/generated/config.json",&h('2'),0o444),"maximum_layer_bytes":4096});
    let old=p::parse_worker_selection(&record(&old,r::MANIFEST_MAX).unwrap()).unwrap();
    let definition=r::DefinitionDocument{schema_version:1,profile:"registry_read_operation_v1".into(),kind,generation:"generation".into(),native_owner_source_sha256:h('a'),
        execution_id:"execution".into(),attempt_id:"attempt".into(),worker_id:"worker".into(),request_sha256:h('2'),enrollment_id:h('5'),
        start_consumption:p::Consumption{command_id:"consume".into(),request_hash:h('a'),sequence:5,head:h('b')},start_origin:lab_core::remote::ObjectRef{sha256:h('1'),size_bytes:42},
        original_observation_id:"unknown".into(),original_receipt:lab_core::remote::ObjectRef{sha256:h('2'),size_bytes:42},original_operation_id:old.document().operation_id.clone(),original_selection_sha256:old.sha256().into(),
        preparation_sha256:h('3'),target:r::ReadTarget{account_id:lab_core::admin_registry::ACCOUNT.into(),region:lab_core::admin_registry::REGION.into(),repository:lab_core::admin_registry::REPOSITORY.into(),
            manifest_digest:format!("sha256:{}",h('1')),config_digest:format!("sha256:{}",h('2')),expected_media_type:"application/vnd.oci.image.manifest.v1+json".into()},actor_release_sha256:h('4'),
        credential_selection:if kind==r::Kind::ReadImage{Some(r::CredentialSelection{role:"registry-pull-password-v1".into(),principal_sha256:h('d'),enrollment_sha256:h('e'),holder_sha256:h('f'),expiry_unix_seconds:4100000000})}else{None},
        bounds:r::Bounds{maximum_response_bytes:r::FRAME_MAX as u64,timeout_seconds:10,maximum_manifest_bytes:if kind==r::Kind::ReadImage{r::MANIFEST_MAX as u64}else{0}}};
    let definition=r::parse_definition(&record(&definition,SMALL).unwrap()).unwrap();let mut old_pin:p::FilePin=serde_json::from_value(pin(p::WORKER_SELECTION_PATH,old.sha256(),0o444)).unwrap();old_pin.size=old.raw().len()as u64;
    let mut source:p::FilePin=serde_json::from_value(pin(&format!("/opt/research-lab-registry-read-actor-sha256-{ACTOR}/registry_publication_read_worker_v1.py"),ACTOR,0o444)).unwrap();source.size=58978;
    let selected=r::SelectionDocument{schema_version:1,profile:"registry_publication_read_selection_v2".into(),read_id:definition.read_id().into(),definition:definition.document().clone(),boot_id:old.document().boot_id.clone(),source,
        interpreter:old.document().tools["python"].clone(),ca_bundle:if kind==r::Kind::ReadImage{Some(serde_json::from_value(pin("/etc/ssl/generated.pem",&h('a'),0o444)).unwrap())}else{None},
        owner:old.document().owner.clone(),credential:if kind==r::Kind::ReadImage{Some(old.document().credential.clone())}else{None},original:r::OriginalSelection{selection:old_pin,directory:old.document().directories["operation"].clone()},
        directories:r::Directories{operation:old.document().directories["operation"].clone(),socket:old.document().directories["socket"].clone(),launch_parent:Some(serde_json::from_value(dir(8,11001,0o710)).unwrap())},
        window:r::Window{not_before_unix_seconds:1,read_before_unix_seconds:4000001000,preparation_seconds:10}};
    (r::parse_selection(&record(&selected,r::MANIFEST_MAX).unwrap(),&definition,&old,ACTOR).unwrap(),old)
}
fn launch(s:&r::ReadSelection)->Launch{let d=s.document();let argv=vec![d.interpreter.path.clone(),"-I".into(),"-S".into(),"-B".into(),d.source.path.clone()];let mut bytes=vec![];
    for a in &argv{bytes.extend_from_slice(a.as_bytes());bytes.push(0);}
    let actor=p::WorkerIdentity{pid:888,start_ticks:456,worker_source_sha256:ACTOR.into(),python_sha256:d.interpreter.sha256.clone(),argv_sha256:hash(&bytes),uid:0,gid:0,
        boot_id:d.boot_id.clone(),cgroup:"0::/generated-read\n".into(),namespaces:d.owner.namespaces.clone()};
    let file=|p:&p::FilePin|OriginalFile{path:p.path.clone(),size_bytes:p.size,sha256:p.sha256.clone(),physical:io::stamp_pin(p)};
    let intent=record(&json!({"schema_version":1,"profile":r::PROFILE,"read_id":d.read_id,"selection_sha256":s.sha256(),"actor":actor,
        "credential_body_exported":false,"financial_authority":false,"automatic_retry":false}),SMALL).unwrap();
    let stamp=|size:u64,mode:u64,gid:u64|serde_json::from_value::<io::Stamp>(json!({"dev":1,"ino":2,"uid":0,"gid":gid,"mode":mode,"nlink":1,"size":size,"mtime_ns":3,"ctime_ns":4})).unwrap();
    let now=crate::modal_sidecar::monotonic_ns().unwrap();
    Launch{schema_version:1,profile:"fixed_root_registry_read_actor_launch_v1".into(),read_id:d.read_id.clone(),definition_sha256:d.read_id.clone(),
        selection:SelectedOriginal{path:r::SELECTION_PATH.into(),size_bytes:s.raw().len()as u64,sha256:s.sha256().into(),physical:stamp(s.raw().len()as u64,0o444,0),
            inputs:Inputs{original_selection:file(&d.original.selection),ca_bundle:d.ca_bundle.as_ref().map(file)}},source:file(&d.source),interpreter:file(&d.interpreter),actor:actor.clone(),
        process:Process{argv,argv_sha256:hash(&bytes),executable:d.interpreter.path.clone(),executable_physical:io::stamp_pin(&d.interpreter)},owner:d.owner.clone(),
        socket:serde_json::from_value(json!({"path":format!("/run/research-lab-registry-read-{}/r.sock",d.read_id),"physical":stamp(0,0o660,11001),"kernel_inode":99})).unwrap(),
        directories:Directories{operation:d.directories.operation.clone(),socket:d.directories.socket.clone(),launch_parent:d.directories.launch_parent.clone().unwrap(),original:d.original.directory.clone()},
        credential_descriptor:d.credential.as_ref().map(|c|Credential{fd:3,role:d.definition.credential_selection.as_ref().unwrap().role.clone(),readonly:true,metadata:io::stamp_pin(&c.file),holder_sha256:c.file.sha256.clone()}),
        intent:Intent{original:raw(&intent),physical:stamp(intent.len()as u64,0o400,0)},observation:Observation{boot_id:d.boot_id.clone(),monotonic_ns:now,unix_seconds:wall().unwrap(),clock_ticks_per_second:100,
            preparation_deadline_monotonic_ns:now+1_000_000_000,read_before_unix_seconds:d.window.read_before_unix_seconds},
        trust_basis:"exclusive_administrator_and_held_standalone_root_read_actor_v1".into(),scope:"read_launch_custody_only_no_financial_authority".into()}
}
fn descriptor()->(Vec<u8>,Vec<u8>){let release=record(&Release{schema_version:1,profile:"registry_reader_release_v1".into(),protocol_version:1,actor_source_sha256:ACTOR.into(),
    interpreter:Interpreter{path:"/usr/local/bin/python3.12".into(),sha256:h('d'),size_bytes:10},native_sources:compiled_sources()},SMALL).unwrap();
    let config=record(&Config{schema_version:1,profile:"fixed_admin_registry_reader_v1".into(),reader_release_sha256:hash(&release),selection_path:r::SELECTION_PATH.into()},SMALL).unwrap();(config,release)}
#[test]
fn monotonic_conversion_never_renews_the_original_preparation_deadline(){
    let anchor=Instant::now()-Duration::from_secs(3);let now=10_000_000_000;let end=now+1_000_000_000;
    let(preparation,actor,actor_ns)=anchored_deadlines(anchor,now,end,10).unwrap();
    assert_eq!(preparation,anchor+Duration::from_secs(1));assert!(preparation<Instant::now());
    assert_eq!(actor,anchor+Duration::from_secs(16));assert_eq!(actor_ns,end+15_000_000_000);
    assert!(anchored_deadlines(anchor,now,now,10).is_err());
    assert!(anchored_deadlines(anchor,now,end,u64::MAX).is_err());
    assert!(anchored_deadlines(anchor,u64::MAX-2,u64::MAX-1,10).is_err());
}
#[test]
fn static_reader_release_binds_exact_actor_native_code_and_fixed_selection(){let(c,r)=descriptor();descriptors(&c,&r,true).unwrap();
    for field in ["callback","qualified","selection"]{let mut v=decode_record_json(&c).unwrap();v[field]=json!(true);assert!(descriptors(&record(&v,SMALL).unwrap(),&r,true).is_err());}
    for key in compiled_sources().keys(){let mut v=decode_record_json(&r).unwrap();v["native_sources"][key]=json!(h('0'));let changed=record(&v,SMALL).unwrap();
        let mut cfg=decode_record_json(&c).unwrap();cfg["reader_release_sha256"]=json!(hash(&changed));assert!(descriptors(&record(&cfg,SMALL).unwrap(),&changed,true).is_err());}}
#[test]
fn exact_self_launch_is_data_only_and_all_seventeen_fields_are_closed(){for kind in [r::Kind::CollectOriginals,r::Kind::ReadImage]{let s=selection(kind);let l=launch(&s);let bytes=record(&l,SMALL).unwrap();validate_launch(&bytes,&s).unwrap();
    let mut v=decode_record_json(&bytes).unwrap();assert_eq!(v.as_object().unwrap().len(),17);v["qualified"]=json!(true);assert!(validate_launch(&record(&v,SMALL).unwrap(),&s).is_err());}}
#[test]
fn changed_source_process_inputs_credentials_and_intent_refuse(){let s=selection(r::Kind::ReadImage);let l=launch(&s);let original=record(&l,SMALL).unwrap();
    for change in 0..10{let mut v=decode_record_json(&original).unwrap();match change{
        0=>v["source"]["sha256"]=json!(h('0')),1=>v["process"]["argv"][1]=json!("-E"),2=>v["selection"]["inputs"]["ca_bundle"]["sha256"]=json!(h('0')),
        3=>v["credential_descriptor"]["readonly"]=json!(false),4=>v["credential_descriptor"]["fd"]=json!(4),5=>v["directories"]["original"]["ino"]=json!(9),
        6=>v["actor"]["namespaces"]["user"]=json!("user:[2]"),7=>v["intent"]["original"]["sha256"]=json!(h('0')),
        8=>v["observation"]["preparation_deadline_monotonic_ns"]=json!(1),_=>v["selection"]["physical"]["mode"]=json!(0o644),}
        assert!(validate_launch(&record(&v,SMALL).unwrap(),&s).is_err(),"generated change {change}");}}
#[test]
fn physical_factory_does_not_fall_back_to_old_selection_profile(){let(s,old)=selection_pair(r::Kind::CollectOriginals);let mut doc=s.document().clone();doc.profile=r::PROFILE.into();doc.directories.launch_parent=None;
    // Pure historical selection comparison can succeed; the physical launch
    // validator must independently refuse its missing V2 custody contract.
    let definition=r::parse_definition(&record(&doc.definition,SMALL).unwrap()).unwrap();
    let historical=r::parse_selection(&record(&doc,r::MANIFEST_MAX).unwrap(),&definition,&old,ACTOR).unwrap();
    let l=launch(&s);assert!(validate_launch(&record(&l,SMALL).unwrap(),&historical).is_err());}
#[test]
fn actual_shared_pidfd_and_self_owner_guard_are_not_json_qualification(){let pid=unsafe{libc::getpid()}as u64;let start=io::Life::start(pid).unwrap();let life=io::Life::open(pid,start).unwrap();life.check().unwrap();assert!(io::Life::open(pid,start+1).is_err());
    let s=selection(r::Kind::CollectOriginals);assert!(io::check_self_owner(&s.document().owner,&s.document().boot_id,&s.document().owner.executable.sha256).is_err());}
#[test]
fn actual_unix_prepare_exchange_sends_no_read_frame(){let s=selection(r::Kind::CollectOriginals);let l=launch(&s);let actor=l.actor.clone();let(a,mut b)=UnixStream::pair().unwrap();a.set_nonblocking(true).unwrap();b.set_nonblocking(true).unwrap();
    io::peer(a.as_raw_fd(),unsafe{libc::getpid()}as u64,unsafe{libc::geteuid()},unsafe{libc::getegid()}).unwrap();
    let source=record(s.document(),r::MANIFEST_MAX).unwrap();let selected_sha=s.sha256().to_string();let read_id=s.document().read_id.clone();let target=s.document().definition.target.clone();let bounds=s.document().definition.bounds.clone();let expected_actor=actor.clone();
    let server=thread::spawn(move||{let end=Instant::now()+Duration::from_secs(2);let hello=record(&json!({"schema_version":1,"profile":r::PROFILE,"kind":"hello","challenge":h('7'),"selection_sha256":selected_sha,"read_id":read_id,"actor":expected_actor}),SMALL).unwrap();
        let mut n=0;io::send(b.as_raw_fd(),&r::encode_frame(&hello,SMALL).unwrap(),end,&mut n).unwrap();let mut wire=vec![];let request=io::frame(b.as_raw_fd(),SMALL-4,end,&mut wire).unwrap();let request=decode_record_json(&request).unwrap();assert_eq!(request["kind"],"prepare");
        let body=json!({"schema_version":1,"profile":"prepared_registry_read_v1","challenge":h('7'),"selection_sha256":selected_sha,"read_id":read_id,"definition_sha256":read_id,"target":target,"bounds":bounds,"actor":expected_actor,"deadline_unix_seconds":4000001000u64});
        let mut reply=body.clone();reply["kind"]=json!("prepared");reply["preparation_sha256"]=json!(hash(&record(&body,SMALL).unwrap()));let mut n=0;io::send(b.as_raw_fd(),&r::encode_frame(&record(&reply,SMALL).unwrap(),SMALL).unwrap(),end,&mut n).unwrap();
        thread::sleep(Duration::from_millis(20));let mut byte=[0];match b.read(&mut byte){Err(e)=>assert_eq!(e.kind(),std::io::ErrorKind::WouldBlock),Ok(n)=>panic!("unexpected read-frame/EOF bytes {n}"),}source});
    let(prepared,originals)=prepare_exchange(&a,&s,&actor,Instant::now()+Duration::from_secs(2)).unwrap();assert_eq!(prepared.raw(),originals.prepared);assert!(decode_record_json(&originals.prepare).unwrap().get("admission").is_none());assert_eq!(server.join().unwrap(),record(s.document(),r::MANIFEST_MAX).unwrap());}
#[test]
fn wrong_actor_and_expired_io_deadline_refuse_without_a_read(){let s=selection(r::Kind::CollectOriginals);let actor=launch(&s).actor;let(a,b)=UnixStream::pair().unwrap();a.set_nonblocking(true).unwrap();b.set_nonblocking(true).unwrap();
    assert!(prepare_exchange(&a,&s,&actor,Instant::now()-Duration::from_secs(1)).is_err());let mut byte=[0];let n=unsafe{libc::recv(b.as_raw_fd(),byte.as_mut_ptr().cast(),1,libc::MSG_DONTWAIT)};assert_eq!(n,-1);assert_eq!(std::io::Error::last_os_error().kind(),std::io::ErrorKind::WouldBlock);
    let mut wrong=actor.clone();wrong.pid+=1;let hello=record(&json!({"schema_version":1,"profile":r::PROFILE,"kind":"hello","challenge":h('7'),"selection_sha256":s.sha256(),"read_id":s.document().read_id,"actor":wrong}),SMALL).unwrap();
    let mut sent=0;io::send(b.as_raw_fd(),&r::encode_frame(&hello,SMALL).unwrap(),Instant::now()+Duration::from_secs(1),&mut sent).unwrap();
    assert!(prepare_exchange(&a,&s,&actor,Instant::now()+Duration::from_secs(1)).is_err());let n=unsafe{libc::recv(b.as_raw_fd(),byte.as_mut_ptr().cast(),1,libc::MSG_DONTWAIT)};assert_eq!(n,-1);assert_eq!(std::io::Error::last_os_error().kind(),std::io::ErrorKind::WouldBlock);}
#[test]
#[ignore="requires isolated Linux root for generated protected-root ancestry and actual file replacement"]
fn root_shared_held_input_replacement_refuses_after_original_read(){assert_eq!(unsafe{libc::geteuid()},0);let temp=tempfile::tempdir_in("/root").unwrap();let path=temp.path().join("public.json");let bytes=b"{\"generated\":true}";
    fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();let(held,raw)=io::Held::open(path.to_str().unwrap(),0,0o444,SMALL,Some(&hash(bytes))).unwrap();assert_eq!(raw,bytes);
    let replacement=temp.path().join("new.json");fs::write(&replacement,bytes).unwrap();fs::set_permissions(&replacement,fs::Permissions::from_mode(0o444)).unwrap();fs::rename(&replacement,&path).unwrap();assert!(held.check().is_err());}
