//! Pure contract negatives plus explicit Linux/root disposable FD fixtures.
//! Nothing here constructs SDK origin, enrollment or execution authority.
use super::*;
use std::{fs::OpenOptions,io::{Seek,SeekFrom,Write},os::unix::fs::PermissionsExt};

fn names(selection:&EnrollmentSelection)->String{
    selection.roles().into_iter().map(InputRole::name).collect::<Vec<_>>().join(":")
}
#[test]
fn activation_set_is_closed_canonical_and_optional_command_is_explicit(){
    let ordinary=EnrollmentSelection::absent();let list=names(&ordinary);
    let parsed=values("42","8",&list,42,&ordinary).unwrap();
    assert_eq!(parsed.len(),8);
    for (pid,count,names) in [
        ("041","8",list.clone()),("41","8",list.clone()),("42","08",list.clone()),
        ("42","0",list.clone()),("42","10",list.clone()),("42","8",format!("{list}:")),
        ("42","8",list.replace("sandbox-runtime","sandbox-sdk-credentials")),
        ("42","8",list.replace("sandbox-runtime","sandbox-enrollment")),
    ]{assert!(values(pid,count,&names,42,&ordinary).is_err());}
    let pinned="a".repeat(64);let explicit=EnrollmentSelection::explicit(&pinned).unwrap();
    assert!(values("42","9",&names(&explicit),42,&ordinary).is_err());
    assert!(values("42","8",&list,42,&explicit).is_err());
    assert_eq!(values("42","9",&names(&explicit),42,&explicit).unwrap().len(),9);
    assert!(EnrollmentSelection::explicit("A").is_err());
}
#[test]
fn private_roles_have_fixed_bounds_and_modes_without_a_credential_role(){
    assert!(InputRole::from_name("sandbox-sdk-credentials").is_err());
    assert!(InputRole::from_name("database").is_err());
    assert!(InputRole::WorkerTls.maximum().is_err());
    assert_eq!(InputRole::WorkerTlsConfig.maximum().unwrap(),16*1024);
    assert_eq!(InputRole::WorkerTlsKey.maximum().unwrap(),64*1024);
    assert_eq!(InputRole::SandboxEnrollmentCommand.maximum().unwrap(),256*1024);
    assert!(InputRole::SandboxDefinition.allowed_mode(0o400));
    assert!(!InputRole::SandboxDefinition.allowed_mode(0o600));
    for role in ALL_ROLES.into_iter().filter(|r|*r!=InputRole::WorkerTls){
        for mode in [0o000,0o440,0o644,0o660,0o700,0o1400]{assert!(!role.allowed_mode(mode));}
    }
}
#[cfg(not(target_os="linux"))]
#[test]
fn non_linux_refuses_before_environment_or_descriptor_capture(){
    assert!(matches!(unsafe{NamedSystemdInputs::capture_once(EnrollmentSelection::absent())},
        Err(LabError::Invalid(s)) if s=="named systemd inputs require Linux"));
}

fn generated_file(root:&std::path::Path,name:&str,bytes:&[u8],mode:u32)->File{
    let path=root.join(name);std::fs::write(&path,bytes).unwrap();
    std::fs::set_permissions(&path,std::fs::Permissions::from_mode(mode)).unwrap();
    File::open(path).unwrap()
}
fn all_owned(root:&std::path::Path,selection:&EnrollmentSelection)->(Vec<(InputRole,OwnedFd)>,SocketAddr){
    assert_eq!(unsafe{libc::geteuid()},0,"positive custody fixture must run as real root");
    let socket=TcpListener::bind("127.0.0.1:0").unwrap();let address=socket.local_addr().unwrap();
    let mut owned=vec![(InputRole::WorkerTls,socket.into())];
    for role in selection.roles().into_iter().filter(|r|*r!=InputRole::WorkerTls){
        owned.push((role,generated_file(root,role.name(),role.name().as_bytes(),0o400).into()));
    }
    (owned,address)
}
#[test]
#[cfg_attr(not(target_os="linux"),ignore="Linux descriptor semantics")]
fn listening_socket_checks_reject_regular_file_udp_and_unconnected_shape(){
    let t=tempfile::tempdir().unwrap();
    assert!(worker_socket(tempfile::tempfile().unwrap().into()).is_err());
    assert!(worker_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap().into()).is_err());
    assert!(worker_socket(std::os::unix::net::UnixListener::bind(t.path().join("not-tcp")).unwrap().into()).is_err());
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();
    let stream=std::net::TcpStream::connect_timeout(&address,std::time::Duration::from_secs(1)).unwrap();
    assert!(worker_socket(stream.into()).is_err());
    drop(t);
}
#[test]
#[ignore="requires explicit isolated Linux uid0 qualification; never fake root ownership"]
fn linux_root_actual_descriptors_are_pinned_read_only_and_ignore_shared_seek_offset(){
    assert!(cfg!(target_os="linux"));
    let t=tempfile::tempdir().unwrap();let selection=EnrollmentSelection::absent();
    let (owned,address)=all_owned(t.path(),&selection);
    let mut inputs=adopt(owned,selection).unwrap();
    let captured=inputs.files.get_mut(&InputRole::SandboxRuntime).unwrap();
    captured.file.seek(SeekFrom::End(0)).unwrap();
    let original_offset=captured.file.stream_position().unwrap();
    let role=InputRole::SandboxRuntime;let expected=sagrada_lab::sha256(role.name().as_bytes());
    let held=inputs.take_private(role,&expected).unwrap();
    assert_eq!(held.bytes(),role.name().as_bytes());
    assert_eq!(held.file.try_clone().unwrap().stream_position().unwrap(),original_offset);
    assert_eq!(held.sha256(),expected);held.check_held().unwrap();
    assert!(inputs.take_private(role,&expected).is_err());
    let listener=inputs.take_worker_listener(address).unwrap();
    assert_eq!(listener.local_addr().unwrap(),address);
    assert!(inputs.take_worker_listener(address).is_err());
    for role in inputs.remaining_roles(){
        let h=sagrada_lab::sha256(role.name().as_bytes());inputs.take_private(role,&h).unwrap().check_held().unwrap();
    }
    assert!(inputs.remaining_roles().is_empty());
}
#[test]
#[ignore="requires explicit isolated Linux uid0 qualification; never fake root ownership"]
fn linux_root_named_tls_custody_shares_exact_descriptors_and_refuses_role_or_later_change(){
    assert!(cfg!(target_os="linux"));
    let t=tempfile::tempdir().unwrap();let selection=EnrollmentSelection::absent();
    let (owned,_)=all_owned(t.path(),&selection);let mut inputs=adopt(owned,selection).unwrap();
    let config=inputs.take_private(InputRole::WorkerTlsConfig,
        &sagrada_lab::sha256(InputRole::WorkerTlsConfig.name().as_bytes())).unwrap();
    let key=inputs.take_private(InputRole::WorkerTlsKey,
        &sagrada_lab::sha256(InputRole::WorkerTlsKey.name().as_bytes())).unwrap();
    let config_fd=config.file.as_raw_fd();let key_fd=key.file.as_raw_fd();
    let custody=std::sync::Arc::new(NamedTlsCustody::new(config,key).unwrap());
    let shared=custody.clone();assert!(std::sync::Arc::ptr_eq(&custody,&shared));
    assert_eq!(shared.config.file.as_raw_fd(),config_fd);assert_eq!(shared.key.file.as_raw_fd(),key_fd);
    assert_eq!(shared.config_bytes().unwrap(),InputRole::WorkerTlsConfig.name().as_bytes());
    assert_eq!(shared.key_bytes().unwrap(),InputRole::WorkerTlsKey.name().as_bytes());
    std::fs::set_permissions(t.path().join(InputRole::WorkerTlsKey.name()),
        std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(custody.check_held().is_err());assert!(shared.key_bytes().is_err());
    assert!(shared.config_bytes().is_err());
    let other=tempfile::tempdir().unwrap();let selection=EnrollmentSelection::absent();
    let (owned,_)=all_owned(other.path(),&selection);let mut inputs=adopt(owned,selection).unwrap();
    let config=inputs.take_private(InputRole::WorkerTlsConfig,
        &sagrada_lab::sha256(InputRole::WorkerTlsConfig.name().as_bytes())).unwrap();
    let key=inputs.take_private(InputRole::WorkerTlsKey,
        &sagrada_lab::sha256(InputRole::WorkerTlsKey.name().as_bytes())).unwrap();
    assert!(NamedTlsCustody::new(key,config).is_err());
}
#[test]
#[ignore="requires explicit isolated Linux uid0 qualification; never fake root ownership"]
fn linux_root_mutation_unlink_wrong_hash_modes_access_and_aliases_are_refused(){
    assert!(cfg!(target_os="linux"));assert_eq!(unsafe{libc::geteuid()},0);
    let t=tempfile::tempdir().unwrap();let role=InputRole::SandboxRuntime;
    // Establish the writer before removing owner write permission. Actual uid0
    // with every capability dropped cannot reopen a mode0400 file for writing.
    let file=generated_file(t.path(),"changed",b"generated input",0o600);
    let mut file_write=OpenOptions::new().write(true).open(t.path().join("changed")).unwrap();
    std::fs::set_permissions(t.path().join("changed"),std::fs::Permissions::from_mode(0o400)).unwrap();
    let before=file_identity(&file,role).unwrap();
    file_write.write_all(b"revised private content").unwrap();file_write.sync_all().unwrap();
    assert!(file_identity(&file,role).unwrap()!=before);
    std::fs::remove_file(t.path().join("changed")).unwrap();
    assert!(file_identity(&file,role).is_err());
    for mode in [0o440,0o644,0o1400]{
        assert!(file_identity(&generated_file(t.path(),&format!("mode-{mode}"),b"data",mode),role).is_err());
    }
    let writable=OpenOptions::new().read(true).write(true).create_new(true).open(t.path().join("read-write")).unwrap();
    std::fs::set_permissions(t.path().join("read-write"),std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(file_identity(&writable,role).is_err());
    let selection=EnrollmentSelection::absent();let (owned,_)=all_owned(t.path(),&selection);
    let mut inputs=adopt(owned,selection).unwrap();
    assert!(inputs.take_private(role,&"f".repeat(64)).is_err());
    assert!(inputs.take_private(role,&sagrada_lab::sha256(role.name().as_bytes())).is_err());
    let key=InputRole::WorkerTlsKey;
    let held=inputs.take_private(key,&sagrada_lab::sha256(key.name().as_bytes())).unwrap();
    std::fs::remove_file(t.path().join(key.name())).unwrap();
    assert!(held.check_held().is_err());
    let other=TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(inputs.take_worker_listener(other.local_addr().unwrap()).is_err());
    assert!(inputs.take_worker_listener(other.local_addr().unwrap()).is_err());
    let oversized=generated_file(t.path(),"too-large",&vec![b'x';16*1024+1],0o400);
    assert!(file_identity(&oversized,InputRole::WorkerTlsConfig).is_err());
    assert!(file_identity(&generated_file(t.path(),"empty",b"",0o400),role).is_err());
    let selection=EnrollmentSelection::absent();let alias_dir=tempfile::tempdir().unwrap();
    let (mut owned,_)=all_owned(alias_dir.path(),&selection);
    let original=owned.iter().find(|(r,_)|*r==InputRole::SandboxRuntime).unwrap().1.try_clone().unwrap();
    let slot=owned.iter_mut().find(|(r,_)|*r==InputRole::SandboxAllocation).unwrap();slot.1=original;
    assert!(adopt(owned,selection).is_err());
}

#[test]
#[ignore="requires explicit isolated Linux uid0 qualification; never fake root ownership"]
fn linux_root_optional_command_must_match_its_separate_selection_hash(){
    assert!(cfg!(target_os="linux"));
    let t=tempfile::tempdir().unwrap();let role=InputRole::SandboxEnrollmentCommand;
    let expected=sagrada_lab::sha256(role.name().as_bytes());
    let selection=EnrollmentSelection::explicit(&expected).unwrap();
    let (owned,_)=all_owned(t.path(),&selection);let mut inputs=adopt(owned,selection).unwrap();
    assert!(inputs.take_private(role,&"f".repeat(64)).is_err());
    let held=inputs.take_private(role,&expected).unwrap();
    assert_eq!(held.bytes(),role.name().as_bytes());held.check_held().unwrap();
    assert!(inputs.take_private(role,&expected).is_err());
}

#[test]
#[ignore="requires explicit Linux nonroot qualification; never fake uid0"]
fn linux_actual_nonroot_owned_file_cannot_supply_root_custody(){
    assert!(cfg!(target_os="linux"));assert_ne!(unsafe{libc::geteuid()},0);
    let t=tempfile::tempdir().unwrap();
    let file=generated_file(t.path(),"actual-nonroot",b"generated nonroot bytes",0o400);
    assert_ne!(file.metadata().unwrap().uid(),0);
    assert!(file_identity(&file,InputRole::SandboxRuntime).is_err());
}
