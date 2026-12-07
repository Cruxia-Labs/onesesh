//! V2 generated prewrite fixtures. Real kernel Unix peers and real policy-file
//! custody; Source::Fixture is a cfg(test) pure context, never production mode.
use super::*;
use super::super::{Source, VerifiedRegistryCommand};
use lab_accounting::{Money, Total};
use lab_core::{admin_registry as ar, execution as ex, reserved_paid as paid, Envelope};
use serde_json::{json, Value};
use std::{io::Read, os::unix::fs::PermissionsExt, thread};

fn h(c:char)->String{c.to_string().repeat(64)}
fn pin(path:&str,hash:&str,mode:u64)->Value{json!({"path":path,"sha256":hash,"dev":1,"ino":2,"uid":0,"gid":0,"mode":mode,
    "nlink":1,"size":10,"mtime_ns":3,"ctime_ns":4})}
fn dir(ino:u64,gid:u64,mode:u64)->Value{json!({"dev":1,"ino":ino,"uid":0,"gid":gid,"mode":mode})}
fn process(unit:&str,uid:u64,path:&str)->Value{let argv=if uid==11001{vec![path,"serve-administrative-registry-v1"]}else{vec![path,"--host=fd://"]};
    json!({"unit_name":unit,"pid":222,"start_ticks":123,"uid":uid,"gid":uid,"executable":pin(path,&h('a'),0o555),"argv":argv,
        "cgroup":format!("0::/system.slice/{unit}\n"),"namespaces":{"mnt":"mnt:[1]","net":"net:[1]","pid":"pid:[1]","user":"user:[1]"},
        "unit_files":[pin(&format!("/etc/systemd/system/{unit}"),&h('a'),0o644)]})}
struct Fixture{temp:tempfile::TempDir,archives:ArchiveStore,policy:registry_policy::QualifiedRegistryPolicy,
    selected:p::WorkerSelection,prepared:p::PreparedFrame,consumption:p::Consumption,release:Vec<u8>}
fn fixture()->Fixture{fixture_window(120)}
fn fixture_window(release_seconds:u64)->Fixture{
    let temp=tempfile::tempdir().unwrap();let archives=ArchiveStore::create(&temp.path().join("archives")).unwrap();let now=wall().unwrap();
    let inventory=BTreeMap::from([("__init__.py","df9025f3026131db723b164bf8796ef9156ceedd5af30e0a5cfa4b48c48dc852"),
        ("contracts.py","796d0d5a2ef89162fa101d0b7c8478d035caee2106966a0a2df1d4494b909a93"),
        ("docker_registry_transfer.py",p::BASE_SOURCE),("docker_registry_transfer_cloud_v2.py",p::TRANSFER_SOURCE),
        ("rust_registry_publication_worker_v1.py",p::WORKER_SOURCE)]);
    let root=format!("/opt/research-lab-registry-publication-worker-sha256-{}/research_lab/",registry_policy::hash(&record(&inventory).unwrap()));
    let sources:BTreeMap<_,_>=inventory.iter().map(|(name,hash)|(name.to_string(),pin(&format!("{root}{name}"),hash,0o444))).collect();
    let mut docker=process("docker.service",0,"/usr/bin/dockerd");docker["socket"]=json!({"dev":29,"ino":123,"uid":0,"gid":988,"mode":0o140660,"kernel_inode":456});
    docker["cgroup_directory"]=dir(501,0,0o755);
    let binding=json!({"generation":"generated","specification_id":h('1'),"request_sha256":h('2'),"declaration_sha256":h('3'),
        "instrument_sha256":h('4'),"enrollment_id":h('5'),"cost_policy_sha256":h('6'),"owner_id":"owner","directive_sha256":h('7')});
    let evidence:BTreeMap<_,_>=["permission","allocation","source_fence","principal","credential_enrollment","exclusive_custody"].iter().map(|name|{
        let hash=if *name=="principal"{h('d')}else if *name=="credential_enrollment"{h('e')}else{h('a')};
        (name.to_string(),pin(&format!("/opt/generated/{name}.json"),&hash,0o444))}).collect();
    let mut value=json!({"schema_version":1,"profile":"rust_registry_publication_worker_v1","operation_id":h('c'),"generation":"generated",
        "boot_id":"00000000-0000-0000-0000-000000000000","sources":sources,
        "tools":{"python":pin("/usr/bin/python3.12",&h('d'),0o755),"docker":pin("/usr/bin/docker",&h('a'),0o755)},
        "owner":process("research-lab-administrative-control-2894-01.service",11001,"/opt/generated/labd"),"docker":docker,
        "credential":{"file":pin("/srv/generated/credential.json",&h('f'),0o400),"selected":{"principal_sha256":h('d'),"credential_enrollment_sha256":h('e'),
            "registry_domain":"005535963664.dkr.ecr.us-east-2.amazonaws.com","expires_unix_seconds":now+3600,"credential_sha256":h('f')}},
        "target":{},"binding":binding,"bounds":{"preparation_seconds":30,"transfer_seconds":120,"total_seconds":180,"maximum_output_bytes":4096,"release_before_unix_seconds":now+release_seconds},
        "evidence":evidence,"directories":{"operation":dir(500,0,0o700),"workspace":dir(500,0,0o700),"socket":dir(502,11001,0o710)},
        "window":{"not_before_unix_seconds":now-1,"expires_unix_seconds":now+3600}});
    value["target"]=json!({"source_image_id":format!("sha256:{}",h('1')),"manifest_digest":format!("sha256:{}",h('1')),"config_digest":format!("sha256:{}",h('2')),
        "destination":format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker:transfer-{}",h('1')),"platform":"linux/amd64",
        "manifest_file":pin("/opt/generated/manifest.json",&h('1'),0o444),"config_file":pin("/opt/generated/config.json",&h('2'),0o444),"maximum_layer_bytes":4096});
    let selected=p::parse_worker_selection(&record(&value).unwrap()).unwrap();let d=selected.document();let py=&d.tools["python"];
    let mut argv=vec![];for arg in [py.path.as_str(),"-I","-S","-B",d.sources["rust_registry_publication_worker_v1.py"].path.as_str()]{argv.extend_from_slice(arg.as_bytes());argv.push(0);}
    let worker=p::WorkerIdentity{pid:unsafe{libc::getpid()}as u64,start_ticks:Life::start(unsafe{libc::getpid()}as u64).unwrap(),
        worker_source_sha256:p::WORKER_SOURCE.into(),python_sha256:py.sha256.clone(),argv_sha256:registry_policy::hash(&argv),uid:0,gid:0,
        boot_id:d.boot_id.clone(),cgroup:"0::/generated\n".into(),namespaces:d.owner.namespaces.clone()};
    let hello=p::Hello{schema_version:1,kind:"hello".into(),challenge:h('9'),selection_sha256:selected.sha256().into(),worker};
    let mut context=serde_json::to_value(&d.binding).unwrap();for(k,v)in[("session_sha256",h('8')),("execution_id","execution".into()),("attempt_id","attempt".into()),("worker_id","worker".into())]{context[k]=json!(v);}
    let context:p::Context=serde_json::from_value(context).unwrap();
    let body=json!({"schema_version":1,"profile":"prepared_registry_publication_v1","challenge":hello.challenge,"selection_sha256":selected.sha256(),
        "context":context,"target":d.target.target(),"worker":hello.worker,"deadline_unix_seconds":d.bounds.release_before_unix_seconds});
    let mut wire=body.clone();wire["kind"]=json!("prepared");wire["preparation_sha256"]=json!(registry_policy::hash(&record(&body).unwrap()));
    let prepared=p::parse_prepared(&record(&wire).unwrap(),&selected,&hello,&context,now).unwrap();
    let consumption=p::Consumption{command_id:"consume".into(),request_hash:h('a'),sequence:5,head:h('b')};
    let release=p::encode_release(&prepared,&consumption,now).unwrap();
    let declaration=ar::Declaration{schema_version:1,profile:ar::PROFILE.into(),owner_id:"owner".into(),implementation_directive:Reference{sha256:h('7'),size_bytes:64},
        target:ar::Target{account_id:ar::ACCOUNT.into(),region:ar::REGION.into(),repository:ar::REPOSITORY.into(),platform:"linux/amd64".into(),
            local_image_id:format!("sha256:{}",h('1')),manifest_digest:format!("sha256:{}",h('1')),config_digest:format!("sha256:{}",h('2')),destination_tag:format!("transfer-{}",h('1'))},
        image_qualification_sha256:h('0'),sender_source_sha256:h('a'),permission_sha256:h('a'),token_enrollment_sha256:h('e'),token_principal_sha256:h('d'),token_expiry_unix_seconds:now+3600};
    let document=paid::EnrollmentDocument{schema_version:1,profile:paid::PROFILE.into(),generation:"generated".into(),handoff_id:h('1'),activation_id:h('2'),activation_current_version:1,
        budget_id:"alpha".into(),released_authority_nano_usd:Money::new(100).unwrap(),retained_spent_floor_nano_usd:Total::try_from("3".to_string()).unwrap(),
        retained_hold_floor_nano_usd:Total::try_from("7".to_string()).unwrap(),exposure_mapping_sha256:h('3'),source_inventory_sha256:h('4'),account_reference:ar::ACCOUNT.into(),
        workspace_id:None,sender_config_sha256:h('5'),cost_policy_sha256:h('6'),selection:paid::Selection::AdminRegistry{declaration_sha256:paid::digest(&declaration).unwrap()},
        maximum_reservation_nano_usd:Money::new(10).unwrap(),aggregate_reservation_nano_usd:Money::new(20).unwrap(),maximum_timeout_seconds:180,
        maximum_request_bytes:4096,maximum_response_bytes:Some(4096),fable_window:None, kimi_window: None,image_read_allowance:None,valid_from_unix_seconds:now-1,valid_until_unix_seconds:now+600};
    let policy=registry_policy::fixture_policy(&archives,document,declaration,b"GENERATED PURE SOURCE CONTEXT ONLY",h('a'));
    Fixture{temp,archives,policy,selected,prepared,consumption,release}
}
fn verified(f:&Fixture)->VerifiedRegistryCommand{let raw=b"GENERATED PURE SOURCE CONTEXT ONLY";let r=f.archives.put(raw).unwrap();let reference=Reference{sha256:r.sha256,size_bytes:r.bytes};
    VerifiedRegistryCommand{command:Envelope{schema_version:2,command_id:"consume".into(),expected_head:None,preconditions:BTreeMap::new(),command_type:"attempt.consume_start".into(),
        payload:json!({"attempt_id":"attempt","worker_id":"worker"})},generation:"generated".into(),source:Source::Fixture{original:reference.clone(),session_sha256:h('8')},
        archive_root:f.archives.root().into(),origin:reference,deadline:Instant::now()+Duration::from_secs(5),pause_intent_epoch:Some(0),current_access:None,active:None,
        evidence:ex::Evidence::StateOnly,policy_lease:Some(f.policy.capture_live_lease().unwrap()),start_lease:None}}
fn pair()->(UnixStream,UnixStream){let(a,b)=UnixStream::pair().unwrap();a.set_nonblocking(true).unwrap();b.set_nonblocking(true).unwrap();(a,b)}
fn no_bytes(peer:&UnixStream){let mut b=[0];let n=unsafe{libc::recv(peer.as_raw_fd(),b.as_mut_ptr().cast(),1,libc::MSG_DONTWAIT)};
    assert_eq!(n,-1);assert_eq!(std::io::Error::last_os_error().kind(),std::io::ErrorKind::WouldBlock);}
fn archive(f:&Fixture)->Reference{let r=retain_wire(&f.archives,&f.release,p::REQUEST_MAX).unwrap();assert_eq!(f.archives.read(&r.sha256).unwrap(),f.release);r}

#[test]
fn elapsed_instant_after_durable_archive_is_zero_wire_and_archive_stays_exact(){
    let f=fixture();let mut v=verified(&f);v.check_before_release().unwrap();let retained=archive(&f);
    v.deadline=Instant::now()-Duration::from_secs(1);let(a,b)=pair();let mut sent=0;
    let gate=FirstRelease{verified:&v,selected:&f.selected,prepared:&f.prepared,consumption:f.consumption.clone(),archived_body:&f.release};
    assert!(send_release(a.as_raw_fd(),Instant::now()+Duration::from_secs(1),&mut sent,&gate).is_err());
    assert_eq!(sent,0);no_bytes(&b);assert_eq!(f.archives.read(&retained.sha256).unwrap(),f.release);
}
#[test]
fn nonconsume_typed_context_cannot_write_a_release(){
    let f=fixture();let mut v=verified(&f);archive(&f);v.command.command_type="lab.pause".into();let(a,b)=pair();let mut sent=0;
    let gate=FirstRelease{verified:&v,selected:&f.selected,prepared:&f.prepared,consumption:f.consumption.clone(),archived_body:&f.release};
    assert!(send_release(a.as_raw_fd(),Instant::now()+Duration::from_secs(1),&mut sent,&gate).is_err());assert_eq!(sent,0);no_bytes(&b);
}
#[test]
#[ignore="requires isolated Linux root for actual root-owned policy and root Unix peer"]
fn root_policy_replaced_after_archive_refuses_first_write_and_preserves_original(){
    assert_eq!(unsafe{libc::geteuid()},0);let mut f=fixture();
    let original=f.archives.read(&f.policy.origin.sha256).unwrap();let value=lab_core::decode_record_json(&original).unwrap();
    let raw=STANDARD.decode(value["policy"]["base64"].as_str().unwrap()).unwrap();
    let path=f.temp.path().join("policy.json");fs::write(&path,&raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
    let held=RootFile::inspect(FilePin::new(&path,&registry_policy::hash(&raw)).unwrap(),256*1024,false).unwrap();f.policy.fixture_bind_held_policy(held).unwrap();
    let v=verified(&f);v.check_before_release().unwrap();let retained=archive(&f);
    let replacement=f.temp.path().join("replacement.json");fs::write(&replacement,&raw).unwrap();fs::set_permissions(&replacement,fs::Permissions::from_mode(0o444)).unwrap();
    let before=fs::metadata(&path).unwrap().ino();fs::rename(&replacement,&path).unwrap();assert_ne!(fs::metadata(&path).unwrap().ino(),before);
    let(a,b)=pair();let mut sent=0;let gate=FirstRelease{verified:&v,selected:&f.selected,prepared:&f.prepared,consumption:f.consumption.clone(),archived_body:&f.release};
    assert!(send_release(a.as_raw_fd(),Instant::now()+Duration::from_secs(1),&mut sent,&gate).is_err());
    assert_eq!(sent,0);no_bytes(&b);assert_eq!(f.archives.read(&retained.sha256).unwrap(),f.release);
}
#[test]
#[ignore="requires isolated Linux root for actual root Unix peer"]
fn root_wall_window_expired_after_archival_is_not_reencoded_to_new_payload(){
    assert_eq!(unsafe{libc::geteuid()},0);let f=fixture_window(2);let v=verified(&f);let retained=archive(&f);let(a,b)=pair();
    let valid=FirstRelease{verified:&v,selected:&f.selected,prepared:&f.prepared,consumption:f.consumption.clone(),archived_body:&f.release};valid.check(a.as_raw_fd()).unwrap();
    // Expire the actual unchanged selected AND prepared wall deadline after
    // archival. The independent Instant/source/policy guard must remain valid.
    let end=Instant::now()+Duration::from_secs(3);while wall().unwrap()<f.prepared.deadline_unix_seconds(){assert!(Instant::now()<end);thread::sleep(Duration::from_millis(10));}
    v.check_before_release().unwrap();let mut sent=0;
    let gate=FirstRelease{verified:&v,selected:&f.selected,prepared:&f.prepared,consumption:f.consumption.clone(),archived_body:&f.release};
    assert!(send_release(a.as_raw_fd(),Instant::now()+Duration::from_secs(1),&mut sent,&gate).is_err());assert_eq!(sent,0);no_bytes(&b);
    assert_eq!(f.archives.read(&retained.sha256).unwrap(),f.release);
}
#[test]
#[ignore="requires isolated Linux root for actual root Unix peer"]
fn root_backpressure_wait_does_not_outlive_the_typed_first_write_guard(){
    assert_eq!(unsafe{libc::geteuid()},0);let f=fixture();let mut v=verified(&f);archive(&f);let(a,mut b)=pair();
    let size=4096i32;assert_eq!(unsafe{libc::setsockopt(a.as_raw_fd(),libc::SOL_SOCKET,libc::SO_SNDBUF,(&size as *const i32).cast(),std::mem::size_of_val(&size)as libc::socklen_t)},0);
    let block=[0u8;4096];let mut queued=0usize;loop{let n=unsafe{libc::send(a.as_raw_fd(),block.as_ptr().cast(),block.len(),libc::MSG_DONTWAIT|libc::MSG_NOSIGNAL)};
        if n<0{assert_eq!(std::io::Error::last_os_error().kind(),std::io::ErrorKind::WouldBlock);break;}assert!(n>0);queued+=n as usize;assert!(queued<1024*1024);}
    v.deadline=Instant::now()+Duration::from_millis(20);
    let(done,completed)=std::sync::mpsc::channel();
    let consumer=thread::spawn(move||{thread::sleep(Duration::from_millis(40));let end=Instant::now()+Duration::from_secs(1);let mut got=0;let mut raw=[0;4096];
        while got<queued{wait(b.as_raw_fd(),libc::POLLIN,end).unwrap();match b.read(&mut raw[..(queued-got).min(4096)]){Ok(n)=>{assert!(n>0);got+=n;},Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>{},Err(e)=>panic!("generated drain {e:?}")}}
        // Keep the real peer open until the first-write attempt has returned;
        // EPIPE from a prematurely closed peer must not masquerade as the gate.
        completed.recv_timeout(Duration::from_secs(2)).unwrap();no_bytes(&b);got});
    let mut sent=0;let gate=FirstRelease{verified:&v,selected:&f.selected,prepared:&f.prepared,consumption:f.consumption.clone(),archived_body:&f.release};
    let result=send_release(a.as_raw_fd(),Instant::now()+Duration::from_secs(1),&mut sent,&gate);done.send(()).unwrap();
    assert_eq!(consumer.join().unwrap(),queued);assert!(result.is_err());assert_eq!(sent,0);
}
