//! Receive once from the root systemd descriptor courier after local CPU acceptance.
use super::invalid;
use lab_core::LabError;
use lab_store::systemd_inputs::NamedSystemdInputs;
use std::io::Read;
use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

fn receive_from(mut peer:UnixStream, require_uid:u32)->Result<([OwnedFd;3],String),LabError>{
    let fd=peer.as_raw_fd();
    let mut cred=std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut size=std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {libc::getsockopt(fd,libc::SOL_SOCKET,libc::SO_PEERCRED,cred.as_mut_ptr().cast(),&mut size)}!=0 ||
        size as usize!=std::mem::size_of::<libc::ucred>() || unsafe{cred.assume_init()}.uid!=require_uid {return Err(invalid())}
    peer.set_read_timeout(Some(std::time::Duration::from_secs(15))).map_err(|_|invalid())?;
    let mut data=[0u8;64];
    let mut space=[0usize;16]; // aligned and larger than 3 descriptors; reject all surplus.
    let mut io=libc::iovec {iov_base:data.as_mut_ptr().cast(),iov_len:data.len()};
    let mut msg:libc::msghdr=unsafe {std::mem::zeroed()};
    msg.msg_iov=&mut io; msg.msg_iovlen=1;msg.msg_control=space.as_mut_ptr().cast();
    msg.msg_controllen=std::mem::size_of_val(&space);
    let got=unsafe {libc::recvmsg(fd,&mut msg,libc::MSG_CMSG_CLOEXEC)};
    if got<=0{return Err(invalid());}
    let mut owned=Vec::new();
    let mut valid=msg.msg_flags & (libc::MSG_CTRUNC|libc::MSG_TRUNC)==0;
    let mut blocks=0;
    unsafe {
        let mut hdr=libc::CMSG_FIRSTHDR(&msg);
        while !hdr.is_null(){
            blocks+=1;
            let rights=(*hdr).cmsg_level==libc::SOL_SOCKET && (*hdr).cmsg_type==libc::SCM_RIGHTS;
            valid &= rights;
            if rights{
                let bytes=(*hdr).cmsg_len.saturating_sub(libc::CMSG_LEN(0) as usize);
                valid &= bytes%std::mem::size_of::<libc::c_int>()==0;
                for i in 0..bytes/std::mem::size_of::<libc::c_int>(){
                    let raw=std::ptr::read_unaligned(libc::CMSG_DATA(hdr).cast::<libc::c_int>().add(i));
                    owned.push(OwnedFd::from_raw_fd(raw));
                }
            }
            hdr=libc::CMSG_NXTHDR(&msg,hdr);
        }
    }
    if !valid || blocks!=1 || owned.len()!=3{return Err(invalid());}
    peer.read_exact(&mut data[got as usize..]).map_err(|_|invalid())?;
    let mut trailing=[0u8;1];
    if peer.read(&mut trailing).map_err(|_|invalid())?!=0{return Err(invalid());}
    let sel=std::str::from_utf8(&data).map_err(|_|invalid())?;
    lab_core::validate_digest(sel)?;
    Ok((owned.try_into().map_err(|_|invalid())?,sel.to_owned()))
}
pub(super) fn receive(path:&Path)->Result<(NamedSystemdInputs,String),LabError>{
    let (fds,selection)=receive_from(UnixStream::connect(path).map_err(|_|invalid())?,0)?;
    Ok((NamedSystemdInputs::from_root_olmo_courier(fds)?,selection))
}

#[cfg(test)]
mod olmo_path_courier_tests {
    use super::*;
    use std::{fs::File, net::Shutdown, os::unix::fs::MetadataExt};

    fn handoff(data:&[u8], count:usize)->(UnixStream,Vec<File>){
        let (sender,receiver)=UnixStream::pair().unwrap();
        let files=(0..count).map(|_|tempfile::tempfile().unwrap()).collect::<Vec<_>>();
        let originals=files.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>();
        let mut iov=libc::iovec{iov_base:data.as_ptr().cast_mut().cast(),iov_len:data.len()};
        let mut msg:libc::msghdr=unsafe{std::mem::zeroed()};
        let mut space=[0usize;16];
        msg.msg_iov=&mut iov;msg.msg_iovlen=1;
        unsafe {
            if count>0{
                let bytes=std::mem::size_of_val(originals.as_slice());
                msg.msg_control=space.as_mut_ptr().cast();
                msg.msg_controllen=libc::CMSG_SPACE(bytes as u32) as usize;
                let header=libc::CMSG_FIRSTHDR(&msg);
                (*header).cmsg_level=libc::SOL_SOCKET;(*header).cmsg_type=libc::SCM_RIGHTS;
                (*header).cmsg_len=libc::CMSG_LEN(bytes as u32) as usize;
                std::ptr::copy_nonoverlapping(originals.as_ptr(),libc::CMSG_DATA(header).cast(),count);
            }
            assert_eq!(libc::sendmsg(sender.as_raw_fd(),&msg,0),data.len() as isize);
        }
        sender.shutdown(Shutdown::Write).unwrap();
        (receiver,files)
    }
    #[test]
    fn olmo_path_real_fds_require_three_originals_and_exact_authenticated_pin(){
        let uid=unsafe{libc::geteuid()};
        let pin="a".repeat(64);
        let (socket,original)=handoff(pin.as_bytes(),3);
        let (fds,seen)=receive_from(socket,uid).unwrap();
        assert_eq!(seen,pin);
        for (fd,old) in fds.into_iter().zip(original){
            assert_ne!(unsafe{libc::fcntl(fd.as_raw_fd(),libc::F_GETFD)} & libc::FD_CLOEXEC,0);
            let a=File::from(fd).metadata().unwrap();let b=old.metadata().unwrap();
            assert_eq!((a.dev(),a.ino()),(b.dev(),b.ino()));
        }
        for (data,n,owner) in [(pin.clone(),0,uid),(pin.clone(),2,uid),(pin.clone(),4,uid),
             (pin.clone(),3,uid.wrapping_add(1)),("A".repeat(64),3,uid),(pin.clone()+"z",3,uid),(pin[..60].into(),3,uid)]{
            let (socket,_)=handoff(data.as_bytes(),n);
            assert!(receive_from(socket,owner).is_err());
        }
    }
    #[test]
    fn olmo_path_window_wire_binds_original_head_plan_and_closed_mode(){
        use lab_core::{Envelope,olmo_path_command::Profile,olmo_path_window::{Window,OPEN,CLOSE}};
        use serde_json::{Value,json};
        let f:Value=serde_json::from_str(include_str!("../../lab-store/src/qualified-cpu-wire-test.json")).unwrap();
        let p:Profile=serde_json::from_value(f["profile"].clone()).unwrap();
        let w=Window{schema:"olmo-corrected-gpu-window/1".into(),authorized_window_sha256:None,source_activation:p.plan.source_activation.clone(),
            original_campaign_sha256:p.plan.source_campaign_sha256.clone(),campaign:p.campaign.clone(),plan_sha256:p.plan_id().unwrap(),
            management_sha256:p.id().unwrap(),previous_head:"8".repeat(64),previous_sequence:1468,previous_control_version:288,
            cpu_observation_sha256:"a".repeat(64),ready_receipt_sha256:"b".repeat(64),role_window_sha256:"c".repeat(64),
            owner_sha256:p.owner_sha256.clone(),start_unix_seconds:p.cpu_not_before,end_unix_seconds:p.cpu_not_before+7200};
        w.shape().unwrap();
        for closed in [false,true]{
            let wire=json!({"schema_version":2,"type":if closed{CLOSE}else{OPEN},"command_id":w.command(closed).unwrap(),
                "preconditions":{"lab:control":288+u64::from(closed)},"expected_head":if closed{None}else{Some(&w.previous_head)},
                "payload":if closed{json!({"window_sha256":w.id().unwrap()})}else{json!(w)}});
            let mut c:Envelope=serde_json::from_value(wire).unwrap();
            lab_core::validate_envelope(&c).unwrap();
            assert!(w.matches(&c).unwrap());
            c.preconditions.insert("lab:control".into(),280);
            assert!(!w.matches(&c).unwrap());
        }
        let mut wrong=w.clone();wrong.plan_sha256="1".repeat(64);assert!(wrong.shape().is_err());
        wrong=w.clone();wrong.end_unix_seconds+=1;assert!(wrong.shape().is_err());
        wrong=w;wrong.previous_sequence=1462;assert!(wrong.shape().is_err());
    }
}
