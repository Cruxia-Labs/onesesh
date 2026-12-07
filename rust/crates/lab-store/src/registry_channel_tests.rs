//! Generated Linux kernel/channel fixtures only. No root launcher, source,
//! policy/eligibility issuer, Store permit, Docker, AWS or publication is faked.
use super::*;
use serde_json::json;
use std::{io::Write, os::{fd::IntoRawFd, unix::net::UnixListener}, thread};

fn end()->Instant{Instant::now()+Duration::from_secs(2)}
fn pair()->(UnixStream,UnixStream){let(a,b)=UnixStream::pair().unwrap();a.set_nonblocking(true).unwrap();b.set_nonblocking(true).unwrap();(a,b)}
fn h(c:char)->String{c.to_string().repeat(64)}
fn pin(path:&str,hash:&str,mode:u64)->serde_json::Value{json!({"path":path,"sha256":hash,"dev":1,"ino":2,"uid":0,"gid":0,
    "mode":mode,"nlink":1,"size":10,"mtime_ns":3,"ctime_ns":4})}
fn directory(ino:u64,gid:u64,mode:u64)->serde_json::Value{json!({"dev":1,"ino":ino,"uid":0,"gid":gid,"mode":mode})}
fn process(unit:&str,uid:u64,pid:u64,path:&str)->serde_json::Value{let argv=if uid==11001{vec![path,"serve-administrative-registry-v1"]}else{vec![path,"--host=fd://"]};
    json!({"unit_name":unit,"pid":pid,"start_ticks":123,"uid":uid,"gid":uid,"executable":pin(path,&h('a'),0o555),"argv":argv,
        "cgroup":format!("0::/system.slice/{unit}\n"),"namespaces":{"mnt":"mnt:[1]","net":"net:[1]","pid":"pid:[1]","user":"user:[1]"},
        "unit_files":[pin(&format!("/etc/systemd/system/{unit}"),&h('a'),0o644)]})}
fn launch_fixture()->(p::WorkerSelection,serde_json::Value){
    let inventory=BTreeMap::from([("__init__.py","df9025f3026131db723b164bf8796ef9156ceedd5af30e0a5cfa4b48c48dc852"),
        ("contracts.py","796d0d5a2ef89162fa101d0b7c8478d035caee2106966a0a2df1d4494b909a93"),
        ("docker_registry_transfer.py",p::BASE_SOURCE),("docker_registry_transfer_cloud_v2.py",p::TRANSFER_SOURCE),
        ("rust_registry_publication_worker_v1.py",p::WORKER_SOURCE)]);
    let root=format!("/opt/research-lab-registry-publication-worker-sha256-{}/research_lab/",registry_policy::hash(&record(&inventory).unwrap()));
    let sources:BTreeMap<_,_>=inventory.iter().map(|(name,hash)|(name.to_string(),pin(&format!("{root}{name}"),hash,0o444))).collect();
    let mut docker=process("docker.service",0,333,"/usr/bin/dockerd");
    docker["socket"]=json!({"dev":29,"ino":123,"uid":0,"gid":988,"mode":0o140660,"kernel_inode":456});docker["cgroup_directory"]=directory(501,0,0o755);
    let binding=json!({"generation":"generated","specification_id":h('1'),"request_sha256":h('2'),"declaration_sha256":h('3'),
        "instrument_sha256":h('4'),"enrollment_id":h('5'),"cost_policy_sha256":h('6'),"owner_id":"owner","directive_sha256":h('7')});
    let evidence:BTreeMap<_,_>=["permission","allocation","source_fence","principal","credential_enrollment","exclusive_custody"].iter().map(|name|{
        let hash=if *name=="principal"{h('d')}else if *name=="credential_enrollment"{h('e')}else{h('a')};
        (name.to_string(),pin(&format!("/opt/generated/{name}.json"),&hash,0o444))}).collect();
    let mut v=json!({"schema_version":1,"profile":"rust_registry_publication_worker_v1","operation_id":h('c'),"generation":"generated",
        "boot_id":"00000000-0000-0000-0000-000000000000","sources":sources,
        "tools":{"python":pin("/usr/bin/python3.12",&h('d'),0o755),"docker":pin("/usr/bin/docker",&h('a'),0o755)},
        "owner":process("research-lab-administrative-control-2894-01.service",11001,222,"/opt/generated/labd"),"docker":docker,
        "credential":{"file":pin("/srv/generated/credential.json",&h('f'),0o400),"selected":{"principal_sha256":h('d'),
            "credential_enrollment_sha256":h('e'),"registry_domain":"005535963664.dkr.ecr.us-east-2.amazonaws.com",
            "expires_unix_seconds":4100000000u64,"credential_sha256":h('f')}},"target":{},"binding":binding,
        "bounds":{"preparation_seconds":30,"transfer_seconds":120,"total_seconds":180,"maximum_output_bytes":4096,"release_before_unix_seconds":4000000000u64},
        "evidence":evidence,"directories":{"operation":directory(500,0,0o700),"workspace":directory(500,0,0o700),"socket":directory(502,11001,0o710)},
        "window":{"not_before_unix_seconds":1,"expires_unix_seconds":4100000000u64}});
    v["target"]=json!({"source_image_id":format!("sha256:{}",h('1')),"manifest_digest":format!("sha256:{}",h('1')),"config_digest":format!("sha256:{}",h('2')),
        "destination":format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker:transfer-{}",h('1')),"platform":"linux/amd64",
        "manifest_file":pin("/opt/generated/manifest.json",&h('1'),0o444),"config_file":pin("/opt/generated/config.json",&h('2'),0o444),"maximum_layer_bytes":4096});
    let selected=p::parse_worker_selection(&record(&v).unwrap()).unwrap();let d=selected.document();let py=&d.tools["python"];
    let argv=vec![py.path.clone(),"-I".into(),"-S".into(),"-B".into(),d.sources["rust_registry_publication_worker_v1.py"].path.clone()];
    let mut cmdline=vec![];for a in argv{cmdline.extend_from_slice(a.as_bytes());cmdline.push(0);}
    let worker=p::WorkerIdentity{pid:777,start_ticks:456,worker_source_sha256:p::WORKER_SOURCE.into(),python_sha256:py.sha256.clone(),
        argv_sha256:registry_policy::hash(&cmdline),uid:0,gid:0,boot_id:d.boot_id.clone(),cgroup:"0::/generated\n".into(),namespaces:d.owner.namespaces.clone()};
    let source=format!("/opt/research-lab-registry-launcher-sha256-{LAUNCHER}/launch_registry_publication_worker_v2.py");
    let producer_argv=vec![py.path.clone(),"-I".into(),"-S".into(),"-B".into(),source.clone()];
    let mut cmdline=vec![];for a in &producer_argv{cmdline.extend_from_slice(a.as_bytes());cmdline.push(0);}
    let producer_file=|path:String,sha256:String|OriginalFile{path,size_bytes:10,sha256,physical:Stamp{dev:1,ino:2,uid:0,gid:0,mode:0o444,nlink:1,size:10,mtime_ns:3,ctime_ns:4}};
    let launch=Launch{schema_version:1,profile:"fixed_root_registry_worker_launch_v2".into(),operation_id:d.operation_id.clone(),
        selection:SelectionRef{path:p::WORKER_SELECTION_PATH.into(),size_bytes:selected.raw().len()as u64,sha256:selected.sha256().into(),
            physical:Stamp{dev:1,ino:2,uid:0,gid:0,mode:0o444,nlink:1,size:selected.raw().len()as u64,mtime_ns:3,ctime_ns:4}},
        producer:Producer{source:producer_file(source,LAUNCHER.into()),plan:producer_file(LAUNCH_PLAN.into(),h('b')),
            interpreter:OriginalFile{path:py.path.clone(),size_bytes:py.size,sha256:py.sha256.clone(),physical:stamp_pin(py)},
            process:ProducerProcess{pid:776,start_ticks:455,uid:0,gid:0,boot_id:d.boot_id.clone(),argv:producer_argv,argv_sha256:registry_policy::hash(&cmdline),
                executable:py.path.clone(),executable_physical:stamp_pin(py),cgroup:"0::/generated\n".into(),namespaces:worker.namespaces.clone()}},
        owner:d.owner.clone(),worker,worker_source:d.sources["rust_registry_publication_worker_v1.py"].clone(),interpreter:py.clone(),
        socket:Socket{path:format!("/run/research-lab-admin-registry-{}/w.sock",d.operation_id),physical:Stamp{dev:29,ino:700,uid:0,gid:11001,mode:0o660,nlink:1,size:0,mtime_ns:3,ctime_ns:4},kernel_inode:701},
        operation_directory:d.directories["operation"].clone(),socket_directory:d.directories["socket"].clone(),
        credential_descriptor:Credential{fd:3,readonly:true,metadata:stamp_pin(&d.credential.file),body_read_by_launcher:false},
        worker_intent:WorkerIntent{sha256:h('a'),size_bytes:10,physical:Stamp{dev:1,ino:2,uid:0,gid:0,mode:0o400,nlink:1,size:10,mtime_ns:3,ctime_ns:4}},
        observation:Observation{boot_id:d.boot_id.clone(),monotonic_ns:100,unix_seconds:100,clock_ticks_per_second:100,preparation_deadline_monotonic_ns:1000,release_before_unix_seconds:4000000000},
        trust_basis:"exclusive_administrator_and_held_standalone_root_producer_v2".into(),scope:"launch_custody_only_no_financial_or_send_authority".into()};
    let value=serde_json::to_value(launch).unwrap();(selected,value)
}
#[test]
fn exact_generated_launch_v2_codec_is_comparison_data_only(){
    let(s,v)=launch_fixture();validate_launch(&record(&v).unwrap(),&s).unwrap();
    for change in 0..9{let mut bad=v.clone();match change{
        0=>bad["producer"]["source"]["sha256"]=json!(h('0')),
        1=>bad["producer"]["process"]["argv"][4]=json!("/tmp/wrapper.py"),
        2=>bad["producer"]["process"]["argv_sha256"]=json!(h('0')),
        3=>bad["credential_descriptor"]["body_read_by_launcher"]=json!(true),
        4=>bad["socket"]["physical"]["gid"]=json!(0),
        5=>bad["selection"]["physical"]["mode"]=json!(0o644),
        6=>bad["observation"]["preparation_deadline_monotonic_ns"]=json!(100),
        7=>bad["worker"]["argv_sha256"]=json!(h('0')),
        _=>bad["qualified"]=json!(true),}
        assert!(validate_launch(&record(&bad).unwrap(),&s).is_err(),"generated mutation {change}");}
}
#[test]
fn operation_must_match_admitted_token_permission_target_and_timeout(){
    let(s,_)=launch_fixture();let d=s.document();let target=d.target.target();
    let declaration=lab_core::admin_registry::Declaration{schema_version:1,profile:lab_core::admin_registry::PROFILE.into(),owner_id:"owner".into(),
        implementation_directive:Reference{sha256:h('7'),size_bytes:10},target:lab_core::admin_registry::Target{
            account_id:lab_core::admin_registry::ACCOUNT.into(),region:lab_core::admin_registry::REGION.into(),repository:lab_core::admin_registry::REPOSITORY.into(),
            platform:target.platform.clone(),local_image_id:target.source_image_id.clone(),manifest_digest:target.manifest_digest.clone(),
            config_digest:target.config_digest.clone(),destination_tag:format!("transfer-{}",h('1'))},image_qualification_sha256:h('0'),sender_source_sha256:h('a'),
        permission_sha256:d.evidence["permission"].sha256.clone(),token_enrollment_sha256:d.credential.selected.credential_enrollment_sha256.clone(),
        token_principal_sha256:d.credential.selected.principal_sha256.clone(),token_expiry_unix_seconds:d.credential.selected.expires_unix_seconds};
    matches_operation(d,&target,&declaration,180).unwrap();assert!(matches_operation(d,&target,&declaration,179).is_err());
    for change in 0..4{let mut wrong=declaration.clone();match change{0=>wrong.permission_sha256=h('0'),1=>wrong.token_principal_sha256=h('0'),
        2=>wrong.token_enrollment_sha256=h('0'),_=>wrong.token_expiry_unix_seconds-=1,}assert!(matches_operation(d,&target,&wrong,180).is_err());}
    let mut wrong=target;wrong.config_digest=format!("sha256:{}",h('0'));assert!(matches_operation(d,&wrong,&declaration,180).is_err());
}
#[test]
fn live_peer_credentials_are_kernel_bound_not_json(){
    let(a,_b)=pair();let pid=unsafe{libc::getpid()}as u64;let uid=unsafe{libc::geteuid()};let gid=unsafe{libc::getegid()};
    peer(a.as_raw_fd(),pid,uid,gid).unwrap();assert!(peer(a.as_raw_fd(),pid+1,uid,gid).is_err());
    assert!(peer(a.as_raw_fd(),pid,uid.wrapping_add(1),gid).is_err());
    assert!(peer(a.as_raw_fd(),pid,uid,gid.wrapping_add(1)).is_err());
}
#[test]
fn real_frame_and_eof_have_exact_original_bytes(){
    let(a,mut b)=pair();let body=br#"{"generated":true}"#;let wire=p::encode_frame(body,p::REQUEST_MAX).unwrap();let copy=wire.clone();
    let worker=thread::spawn(move||{b.write_all(&copy).unwrap();b.shutdown(std::net::Shutdown::Write).unwrap();});
    let mut original=vec![];assert_eq!(frame(a.as_raw_fd(),p::REQUEST_MAX,end(),&mut original).unwrap(),body);
    eof(a.as_raw_fd(),end()).unwrap();assert_eq!(original,wire);worker.join().unwrap();
}
#[test]
fn real_partial_header_is_bounded_and_retained(){
    let(a,mut b)=pair();b.write_all(&[0,0]).unwrap();b.shutdown(std::net::Shutdown::Write).unwrap();let mut raw=vec![];
    assert!(frame(a.as_raw_fd(),p::REQUEST_MAX,end(),&mut raw).is_err());assert_eq!(raw,[0,0]);
}
#[test]
fn real_partial_body_retains_only_received_original(){
    let(a,mut b)=pair();b.write_all(&[0,0,0,8,b'{',b'}']).unwrap();drop(b);let mut raw=vec![];
    assert!(frame(a.as_raw_fd(),p::REQUEST_MAX,end(),&mut raw).is_err());assert_eq!(raw,[0,0,0,8,b'{',b'}']);
}
#[test]
fn oversize_header_refuses_before_body_allocation(){
    let(a,mut b)=pair();let h=((p::REQUEST_MAX+1)as u32).to_be_bytes();b.write_all(&h).unwrap();let mut raw=vec![];
    assert!(frame(a.as_raw_fd(),p::REQUEST_MAX,end(),&mut raw).is_err());assert_eq!(raw,h);
}
#[test]
fn trailing_frame_bytes_cannot_be_silently_accepted(){
    let(a,mut b)=pair();let wire=p::encode_frame(b"{}",p::REQUEST_MAX).unwrap();b.write_all(&wire).unwrap();b.write_all(b"x").unwrap();
    let mut raw=vec![];frame(a.as_raw_fd(),p::REQUEST_MAX,end(),&mut raw).unwrap();assert!(eof(a.as_raw_fd(),end()).is_err());
}
#[test]
fn no_eof_is_a_finite_unknown_not_a_reconnect(){
    let(a,_b)=pair();let before=Instant::now();assert!(eof(a.as_raw_fd(),before+Duration::from_millis(20)).is_err());
    assert!(before.elapsed()<Duration::from_secs(1));
}
#[test]
fn ancillary_rights_are_closed_and_refused(){
    let(a,b)=pair();let mut pipe=[0;2];assert_eq!(unsafe{libc::pipe2(pipe.as_mut_ptr(),libc::O_CLOEXEC|libc::O_NONBLOCK)},0);
    let reader=unsafe{OwnedFd::from_raw_fd(pipe[0])};let writer=unsafe{OwnedFd::from_raw_fd(pipe[1])};let fd=writer.as_raw_fd();let mut byte=[1u8];
    let mut iov=libc::iovec{iov_base:byte.as_mut_ptr().cast(),iov_len:1};let mut control=[0usize;8];
    let mut msg:libc::msghdr=unsafe{std::mem::zeroed()};msg.msg_iov=&mut iov;msg.msg_iovlen=1;
    msg.msg_control=control.as_mut_ptr().cast();msg.msg_controllen=unsafe{libc::CMSG_SPACE(std::mem::size_of::<RawFd>()as u32)}as usize;
    unsafe{let c=libc::CMSG_FIRSTHDR(&msg);(*c).cmsg_level=libc::SOL_SOCKET;(*c).cmsg_type=libc::SCM_RIGHTS;
        (*c).cmsg_len=libc::CMSG_LEN(std::mem::size_of::<RawFd>()as u32)as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(),fd);
        assert_eq!(libc::sendmsg(b.as_raw_fd(),&msg,libc::MSG_NOSIGNAL),1);}
    let mut out=[0u8];assert!(receive(a.as_raw_fd(),&mut out,end()).is_err());
    // EOF after closing the original writer proves the imported writer was
    // actually closed on refusal, rather than merely hidden from the caller.
    assert!(unsafe{libc::fcntl(fd,libc::F_GETFD)}>=0);
    drop(writer);wait(reader.as_raw_fd(),libc::POLLIN,end()).unwrap();
    assert_eq!(unsafe{libc::read(reader.as_raw_fd(),out.as_mut_ptr().cast(),1)},0);
}
#[test]
fn partial_release_write_spends_the_stream_and_preserves_written_count(){
    let(a,_b)=pair();let size=4096i32;assert_eq!(unsafe{libc::setsockopt(a.as_raw_fd(),libc::SOL_SOCKET,libc::SO_SNDBUF,
        (&size as *const i32).cast(),std::mem::size_of_val(&size)as libc::socklen_t)},0);
    let raw=vec![0;4*1024*1024];let mut sent=0;assert!(send(a.as_raw_fd(),&raw,Instant::now()+Duration::from_millis(20),&mut sent).is_err());
    assert!(sent>0&&sent<raw.len());drop(a); // no resend/reconnect function exists
}
#[test]
fn actual_pidfd_checks_live_start_and_high_descriptor_without_select_limit(){
    let pid=unsafe{libc::getpid()}as u64;let start=Life::start(pid).unwrap();let life=Life::open(pid,start).unwrap();
    assert!(Life::open(pid,start+1).is_err());
    let high=unsafe{libc::fcntl(life.fd.as_raw_fd(),libc::F_DUPFD_CLOEXEC,1400)};assert!(high>=1400);
    let high=Life{fd:unsafe{OwnedFd::from_raw_fd(high)},pid,start_ticks:start};high.check().unwrap();drop(high);life.check().unwrap();
}
#[test]
fn exited_child_pidfd_refuses_before_and_after_reap(){
    let mut gate=[0;2];assert_eq!(unsafe{libc::pipe2(gate.as_mut_ptr(),libc::O_CLOEXEC)},0);
    let pid=unsafe{libc::fork()};assert!(pid>=0);
    if pid==0{unsafe{libc::close(gate[1]);let mut p=libc::pollfd{fd:gate[0],events:libc::POLLIN,revents:0};
        libc::poll(&mut p,1,2000);libc::_exit(0);}}
    unsafe{libc::close(gate[0]);}
    let life=Life::open(pid as u64,Life::start(pid as u64).unwrap()).unwrap();
    unsafe{libc::close(gate[1]);}
    wait(life.fd.as_raw_fd(),libc::POLLIN,end()).unwrap();assert!(life.check().is_err());
    let mut status=0;assert_eq!(unsafe{libc::waitpid(pid,&mut status,0)},pid);assert!(life.check().is_err());
}
#[test]
fn regular_or_closed_descriptor_cannot_be_a_live_pidfd(){
    let file=File::open("/dev/null").unwrap();let pid=unsafe{libc::getpid()}as u64;
    let fake=Life{fd:file.into(),pid,start_ticks:Life::start(pid).unwrap()};assert!(fake.check().is_err());
    let fd=fake.fd.into_raw_fd();unsafe{libc::close(fd);}let mut poll=libc::pollfd{fd,events:libc::POLLIN,revents:0};
    assert_eq!(unsafe{libc::poll(&mut poll,1,0)},1);assert_ne!(poll.revents&libc::POLLNVAL,0);
}
#[test]
fn static_release_binds_embedded_native_sources_and_rejects_extra_or_changed_members(){
    let release=Release{schema_version:1,profile:"registry_sender_release_v1".into(),protocol_version:1,worker_sha256:p::WORKER_SOURCE.into(),
        launcher_sha256:LAUNCHER.into(),transfer_sha256:p::TRANSFER_SOURCE.into(),declared_anchor_sha256:p::DECLARED_ANCHOR.into(),
        embedded_supervisor_sha256:p::EMBEDDED_SUPERVISOR.into(),native_sources:compiled_sources()};
    let original=record(&release).unwrap();let release_sha=registry_policy::hash(&original);
    let config=record(&Config{schema_version:1,profile:"fixed_admin_registry_sender_v1".into(),sender_release_sha256:release_sha.clone(),selection_path:p::WORKER_SELECTION_PATH.into()}).unwrap();
    descriptors(&config,&original,&registry_policy::hash(&config),&release_sha,true).unwrap();
    for name in compiled_sources().keys(){let mut r=lab_core::decode_record_json(&original).unwrap();r["native_sources"][name]="00".repeat(32).into();
        let changed=record(&r).unwrap();let hash=registry_policy::hash(&changed);
        let c=record(&Config{schema_version:1,profile:"fixed_admin_registry_sender_v1".into(),sender_release_sha256:hash.clone(),selection_path:p::WORKER_SELECTION_PATH.into()}).unwrap();
        assert!(descriptors(&c,&changed,&registry_policy::hash(&c),&hash,true).is_err());
        // A retained old release is data, not requalified as a live sender.
        descriptors(&c,&changed,&registry_policy::hash(&c),&hash,false).unwrap();
    }
    let mut r=lab_core::decode_record_json(&original).unwrap();r["native_sources"]["callback.rs"]=json!("00".repeat(32));
    let changed=record(&r).unwrap();assert!(descriptors(&config,&changed,&registry_policy::hash(&config),&registry_policy::hash(&changed),true).is_err());
}
#[test]
fn fixed_local_connect_and_socket_name_bind_actual_listener(){
    let directory=tempfile::tempdir().unwrap();let path=directory.path().join("w.sock");let listener=UnixListener::bind(&path).unwrap();
    let stream=connect(path.to_str().unwrap(),end()).unwrap();let(accepted,_)=listener.accept().unwrap();
    peer(stream.as_raw_fd(),unsafe{libc::getpid()}as u64,unsafe{libc::geteuid()},unsafe{libc::getegid()}).unwrap();
    drop(accepted);drop(listener);assert!(connect(directory.path().join("absent.sock").to_str().unwrap(),end()).is_err());
}
