use super::*;
use base64::{engine::general_purpose::STANDARD,Engine};
use serde_json::json;

fn sample()->(SelfImageFact,crate::tiny_host_observer::ObservedResponse) {
    let (_,_,r)=crate::existing_host::canonical_acquisition::tests::fixture();
    let f=SelfImageFact {schema_version:1,profile:"held_rust_caller_executable_file_v1".into(),
        provenance:"rust_caller_proc_self_exe".into(),installed_path:installed_path(&"f".repeat(64)).to_string_lossy().into_owned(),
        sha256:"f".repeat(64),bytes:4096,device:17,inode:99,pid:123,uid:11001,gid:11001,
        boot_id:r.boot_id.clone(),mapped_memory_verified:false,collector_measured_running_image:false};(f,r)
}
#[test]
fn historical_self_fact_requires_exact_actual_peer_and_never_relabels_collector() {
    let (f,r)=sample();join_peer(&f,&f.sha256,&f.boot_id,&r).unwrap();
    for field in ["pid","uid","gid","inode","device","bytes","sha256","boot_id","provenance",
        "mapped_memory_verified","collector_measured_running_image"] {
        let mut value=serde_json::to_value(&f).unwrap();
        value[field]=if value[field].is_boolean(){json!(true)}else if value[field].is_number(){json!(999)}else{json!("changed")};
        let changed:SelfImageFact=serde_json::from_value(value).unwrap();
        assert!(join_peer(&changed,&f.sha256,&f.boot_id,&r).is_err(),"{field}");
    }
    let mut r=r;let raw=STANDARD.decode(&r.originals["coordinator_peer"].body_base64).unwrap();
    let mut peer:serde_json::Value=serde_json::from_slice(&raw).unwrap();
    peer["running_executable"]["status"]=json!("matched");
    let raw=lab_core::canonical_record_bytes(&peer).unwrap();let o=r.originals.get_mut("coordinator_peer").unwrap();
    o.sha256=sagrada_lab::sha256(&raw);o.bytes=raw.len() as u64;o.body_base64=STANDARD.encode(raw);
    assert!(join_peer(&f,&f.sha256,&f.boot_id,&r).is_err());
}

#[cfg(target_os="linux")]
#[test]
#[ignore="explicit child of disposable root held-image drill only"]
fn linux_child_held_self_image() {
    use std::io::{Read,Write};
    assert_eq!(std::env::var("ONESESH_HELD_IMAGE_CHILD").unwrap(),"1");
    assert_eq!(unsafe{libc::geteuid()},11001);assert_eq!(unsafe{libc::getegid()},11001);
    let status=std::fs::read_to_string("/proc/self/status").unwrap();
    for key in ["CapInh","CapPrm","CapEff","CapBnd","CapAmb"] {
        assert!(status.lines().any(|l|l==format!("{key}:\t0000000000000000")));
    }
    assert!(status.lines().any(|l|l=="NoNewPrivs:\t1"));
    let sha=std::env::var("ONESESH_HELD_IMAGE_SHA").unwrap();let phase=std::env::var("ONESESH_HELD_IMAGE_PHASE").unwrap();
    if phase=="other-inode" {assert!(HeldSelfImage::inspect(&sha,&boot().unwrap()).is_err());return;}
    let guard=HeldSelfImage::inspect(&sha,&boot().unwrap()).unwrap();guard.check().unwrap();
    assert!(HeldSelfImage::inspect(&"0".repeat(64),&boot().unwrap()).is_err());
    assert!(HeldSelfImage::inspect(&sha,"00000000-0000-4000-8000-000000000000").is_err());
    // Explicit isolated single-test process. The child must refuse the inherited
    // guard on PID before touching filesystem custody; no execution is invoked.
    let pid=unsafe{libc::fork()};assert!(pid>=0);
    // The exact first production predicate, without allocation/runtime calls in
    // a fork child of libtest's multithreaded harness.
    if pid==0 {unsafe{libc::_exit(if !guard.same_process(){0}else{1})}}
    let mut code=0;assert_eq!(unsafe{libc::waitpid(pid,&mut code,0)},pid);assert_eq!(code,0);
    println!("SELF_IMAGE_HELD");std::io::stdout().flush().unwrap();
    let mut signal=[0u8;1];std::io::stdin().read_exact(&mut signal).unwrap();
    if phase=="positive" {guard.check().unwrap();}else{assert!(guard.check().is_err());}
}

#[cfg(target_os="linux")]
#[test]
#[ignore="requires explicit disposable root container; installs generated test executable only"]
fn linux_root_executable_custody_drill() {
    use std::{io::{BufRead,Write},os::unix::{fs::PermissionsExt,process::CommandExt},process::{Command,Stdio}};
    assert_eq!(unsafe{libc::geteuid()},0);
    assert_eq!(std::env::var("ONESESH_HELD_IMAGE_DISPOSABLE_ROOT_TEST").unwrap(),"1");
    assert!(Path::new("/root-drill").is_dir());
    let raw=fs::read("/proc/self/exe").unwrap();assert!(raw.len() as u64<=MAX_IMAGE);
    let sha=sagrada_lab::sha256(&raw);let installed=installed_path(&sha);let dir=installed.parent().unwrap();
    fs::create_dir_all("/opt/research-lab-rust").unwrap();fs::create_dir(dir).unwrap();
    let publish=|path:&Path|{let mut f=OpenOptions::new().write(true).create_new(true).mode(0o555).open(path).unwrap();
        f.write_all(&raw).unwrap();f.sync_all().unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o555)).unwrap();};
    publish(&installed);
    let alternate=dir.join("other");publish(&alternate);
    for phase in ["positive","other-inode","replaced","deleted"] {
        if !installed.exists(){publish(&installed);}
        let path=if phase=="other-inode"{&alternate}else{&installed};
        let mut command=Command::new(path);
        command.args(["--exact","held_self_image::tests::linux_child_held_self_image","--ignored","--nocapture","--test-threads=1"])
            .env("ONESESH_HELD_IMAGE_CHILD","1").env("ONESESH_HELD_IMAGE_SHA",&sha)
            .env("ONESESH_HELD_IMAGE_PHASE",phase).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        unsafe {command.pre_exec(||{
            for cap in 0..64 {if libc::prctl(libc::PR_CAPBSET_DROP,cap,0,0,0)!=0
                &&std::io::Error::last_os_error().raw_os_error()!=Some(libc::EINVAL){return Err(std::io::Error::last_os_error());}}
            if libc::setgroups(0,std::ptr::null())!=0||libc::setgid(11001)!=0||libc::setuid(11001)!=0
                ||libc::prctl(libc::PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0{return Err(std::io::Error::last_os_error());}
            Ok(())
        });}
        let mut child=command.spawn().unwrap();let mut stdout=std::io::BufReader::new(child.stdout.take().unwrap());
        if phase!="other-inode" {
            let mut held=false;
            for _ in 0..32 {let mut line=String::new();assert!(stdout.read_line(&mut line).unwrap()>0);
                if line.contains("SELF_IMAGE_HELD"){held=true;break;}}
            assert!(held);
            if phase=="replaced" {fs::remove_file(&installed).unwrap();publish(&installed);}
            if phase=="deleted" {fs::remove_file(&installed).unwrap();}
            child.stdin.take().unwrap().write_all(b"x").unwrap();
        }
        let mut rest=String::new();stdout.read_to_string(&mut rest).unwrap();
        assert!(child.wait().unwrap().success(),"{phase}: {rest}");
        println!("held-image phase {phase} passed under UID/GID 11001, zero capabilities, NoNewPrivs");
    }
    fs::remove_file(alternate).unwrap();fs::remove_dir(dir).unwrap();
}
