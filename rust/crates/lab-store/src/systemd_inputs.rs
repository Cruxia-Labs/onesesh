//! Closed systemd255 named startup inputs. These objects prove local descriptor
//! custody only; they are not SDK origin, enrollment, spending or send permits.
//! The legacy TLS-only FD3 activation path is deliberately untouched.
use lab_core::LabError;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, Metadata},
    net::{SocketAddr, TcpListener},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileExt, MetadataExt},
    },
};
#[cfg(target_os="linux")]
use std::sync::atomic::{AtomicBool,Ordering};

pub const PROFILE: &str = "rust_lab_systemd_inputs_v2";
#[cfg(target_os="linux")]
const FIRST_FD: i32 = 3;
const MAX_INPUTS: usize = 9;
#[cfg(target_os="linux")]
static CAPTURED: AtomicBool = AtomicBool::new(false);

fn invalid(s: &str) -> LabError { LabError::Invalid(s.into()) }
fn unavailable() -> LabError { LabError::Storage("named startup input unavailable".into()) }

/// Names are closed Rust variants, not executable/path/credential selectors.
/// Deliberately no Deserialize, FromStr, arbitrary-name or SDK credential role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputRole {
    WorkerTls,
    SandboxRuntime,
    SandboxSidecarConfig,
    SandboxEnrollment,
    SandboxAllocation,
    SandboxDefinition,
    WorkerTlsConfig,
    WorkerTlsKey,
    SandboxEnrollmentCommand,
}
impl InputRole {
    pub fn name(self) -> &'static str {
        match self {
            Self::WorkerTls=>"worker-tls", Self::SandboxRuntime=>"sandbox-runtime",
            Self::SandboxSidecarConfig=>"sandbox-sidecar-config", Self::SandboxEnrollment=>"sandbox-enrollment",
            Self::SandboxAllocation=>"sandbox-allocation", Self::SandboxDefinition=>"sandbox-definition",
            Self::WorkerTlsConfig=>"worker-tls-config", Self::WorkerTlsKey=>"worker-tls-key",
            Self::SandboxEnrollmentCommand=>"sandbox-enrollment-command",
        }
    }
    fn from_name(name:&str)->Result<Self,LabError>{
        ALL_ROLES.iter().copied().find(|r|r.name()==name)
            .ok_or_else(||invalid("unselected named startup role"))
    }
    fn maximum(self)->Result<usize,LabError>{
        match self {
            Self::WorkerTls=>Err(invalid("worker TLS socket is not a file input")),
            Self::WorkerTlsConfig=>Ok(16*1024), Self::WorkerTlsKey=>Ok(64*1024),
            Self::SandboxEnrollmentCommand=>Ok(256*1024), _=>Ok(1024*1024),
        }
    }
    fn allowed_mode(self,mode:u32)->bool{
        // The definition is immutable; all other private controls/key permit
        // only the two explicit root-private modes, never group/other access.
        if self==Self::SandboxDefinition {mode==0o400} else {matches!(mode,0o400|0o600)}
    }
}
const ALL_ROLES:[InputRole;9]=[
    InputRole::WorkerTls,InputRole::SandboxRuntime,InputRole::SandboxSidecarConfig,
    InputRole::SandboxEnrollment,InputRole::SandboxAllocation,InputRole::SandboxDefinition,
    InputRole::WorkerTlsConfig,InputRole::WorkerTlsKey,InputRole::SandboxEnrollmentCommand,
];

/// Explicit administrative input selection, not authority to enroll. The
/// command still needs the exact accepted Envelope and ordinary Store gates.
pub struct EnrollmentSelection { command_sha256:Option<String>, olmo_tls:bool }
impl EnrollmentSelection {
    pub fn absent()->Self{Self{command_sha256:None,olmo_tls:false}}
    pub fn olmo_report_tls()->Self{Self{command_sha256:None,olmo_tls:true}}
    pub fn explicit(expected_sha256:&str)->Result<Self,LabError>{
        lab_core::validate_digest(expected_sha256)?;
        Ok(Self{command_sha256:Some(expected_sha256.into()),olmo_tls:false})
    }
    fn roles(&self)->BTreeSet<InputRole>{
        if self.olmo_tls{return [InputRole::WorkerTls,InputRole::WorkerTlsConfig,InputRole::WorkerTlsKey].into_iter().collect();}
        ALL_ROLES.iter().copied().filter(|r|*r!=InputRole::SandboxEnrollmentCommand || self.command_sha256.is_some()).collect()
    }
}

#[derive(Clone,PartialEq,Eq)]
struct Identity {
    dev:u64,ino:u64,uid:u32,gid:u32,mode:u32,links:u64,size:u64,
    modified:i64,modified_ns:i64,changed:i64,changed_ns:i64,
}
impl Identity {
    fn from(m:&Metadata)->Self{Self{
        dev:m.dev(),ino:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode(),links:m.nlink(),size:m.len(),
        modified:m.mtime(),modified_ns:m.mtime_nsec(),changed:m.ctime(),changed_ns:m.ctime_nsec(),
    }}
}
fn descriptor_flags(fd:i32)->Result<(),LabError>{
    let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};
    if flags<0{return Err(unavailable());}
    if unsafe{libc::fcntl(fd,libc::F_SETFD,flags|libc::FD_CLOEXEC)}<0{return Err(unavailable());}
    Ok(())
}
fn require_read_only(file:&File)->Result<(),LabError>{
    let flags=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFL)};
    if flags<0 || flags&libc::O_ACCMODE!=libc::O_RDONLY || flags&libc::O_APPEND!=0{
        return Err(invalid("private startup descriptor must be read-only"));
    }
    #[cfg(target_os="linux")]
    if flags&libc::O_PATH!=0{return Err(invalid("private startup descriptor cannot be O_PATH"));}
    Ok(())
}
fn file_identity(file:&File,role:InputRole)->Result<Identity,LabError>{
    require_read_only(file)?;
    let m=file.metadata().map_err(|_|unavailable())?;
    if !m.is_file() || m.uid()!=0 || m.nlink()!=1 || m.len()==0
        || m.len()>role.maximum()? as u64 || !role.allowed_mode(m.mode()&0o7777)
    {return Err(invalid("private startup descriptor ownership/mode/type/bound"));}
    Ok(Identity::from(&m))
}
struct CapturedFile { file:File, identity:Identity }
struct CapturedSocket { listener:TcpListener, identity:Identity }

/// Private original bytes plus the same held, verified read-only descriptor.
/// No serialization/Debug/Clone or conversion to execution authority exists.
pub struct HeldPrivateInput {
    role:InputRole,file:File,identity:Identity,bytes:Vec<u8>,sha256:String,
}
impl HeldPrivateInput {
    pub fn role(&self)->InputRole{self.role}
    /// Private integration input. Callers must never publish control/key bytes
    /// to investigators, model vendors, images or numerical child processes.
    pub fn bytes(&self)->&[u8]{&self.bytes}
    pub fn sha256(&self)->&str{&self.sha256}
    pub fn size_bytes(&self)->u64{self.bytes.len() as u64}
    pub fn check_held(&self)->Result<(),LabError>{
        if file_identity(&self.file,self.role)?!=self.identity{
            return Err(invalid("held private startup input changed"));
        }
        let flags=unsafe{libc::fcntl(self.file.as_raw_fd(),libc::F_GETFD)};
        if flags<0 || flags&libc::FD_CLOEXEC==0{return Err(invalid("held private startup descriptor lost CLOEXEC"));}
        Ok(())
    }
}

/// The exact two named private TLS inputs, shared by the fixed TLS builder and
/// the selected runtime. Arc clones share these same descriptors; they cannot
/// reconstruct custody from a pathname, digest or serialized record.
pub struct NamedTlsCustody {
    config: HeldPrivateInput,
    key: HeldPrivateInput,
}
impl NamedTlsCustody {
    pub fn new(config: HeldPrivateInput, key: HeldPrivateInput)->Result<Self,LabError>{
        if config.role()!=InputRole::WorkerTlsConfig || key.role()!=InputRole::WorkerTlsKey {
            return Err(invalid("named TLS custody roles differ"));
        }
        let custody=Self{config,key};
        custody.check_held()?;
        Ok(custody)
    }
    pub fn check_held(&self)->Result<(),LabError>{
        self.config.check_held()?;
        self.key.check_held()
    }
    /// Startup-only private inputs; never publish them as investigator evidence.
    pub fn config_bytes(&self)->Result<&[u8],LabError>{
        self.check_held()?;
        Ok(self.config.bytes())
    }
    pub fn key_bytes(&self)->Result<&[u8],LabError>{
        self.check_held()?;
        Ok(self.key.bytes())
    }
    pub fn config_sha256(&self)->&str{self.config.sha256()}
    pub fn key_sha256(&self)->&str{self.key.sha256()}
}

/// Owns only the contract's finite set. Files become readable integration
/// inputs only after their separately supplied exact raw hash is checked.
pub struct NamedSystemdInputs {
    files:BTreeMap<InputRole,CapturedFile>,worker:Option<CapturedSocket>,
    enrollment_sha256:Option<String>,
}
fn activation_count(pid:&str,count:&str,actual_pid:u32)->Result<usize,LabError>{
    if pid!=actual_pid.to_string(){return Err(invalid("named activation PID differs"));}
    let n=count.parse::<usize>().map_err(|_|invalid("named activation count"))?;
    if n==0 || n>MAX_INPUTS || count!=n.to_string(){return Err(invalid("named activation count"));}
    Ok(n)
}
fn values(pid:&str,count:&str,names:&str,actual_pid:u32,selection:&EnrollmentSelection)->Result<Vec<InputRole>,LabError>{
    let n=activation_count(pid,count,actual_pid)?;
    let names:Vec<_>=names.split(':').collect();
    if names.len()!=n{return Err(invalid("named activation name count differs"));}
    let roles:Vec<_>=names.into_iter().map(InputRole::from_name).collect::<Result<_,_>>()?;
    let unique:BTreeSet<_>=roles.iter().copied().collect();
    if unique.len()!=n || unique!=selection.roles(){return Err(invalid("named activation selected role set differs"));}
    Ok(roles)
}
fn socket_int(fd:i32,level:i32,option:i32)->Result<i32,LabError>{
    let mut value:libc::c_int=0;let mut length=std::mem::size_of_val(&value) as libc::socklen_t;
    if unsafe{libc::getsockopt(fd,level,option,(&mut value as *mut libc::c_int).cast(),&mut length)}!=0
        || length as usize!=std::mem::size_of_val(&value){return Err(invalid("named worker socket type"));}
    Ok(value)
}
fn worker_socket(fd:OwnedFd)->Result<CapturedSocket,LabError>{
    let file=File::from(fd);let m=file.metadata().map_err(|_|unavailable())?;
    if m.mode()&libc::S_IFMT as u32!=libc::S_IFSOCK as u32
        || socket_int(file.as_raw_fd(),libc::SOL_SOCKET,libc::SO_TYPE)?!=libc::SOCK_STREAM
        || socket_int(file.as_raw_fd(),libc::SOL_SOCKET,libc::SO_ACCEPTCONN)?!=1
    {return Err(invalid("named worker FD must be a listening TCP socket"));}
    let listener=TcpListener::from(OwnedFd::from(file));
    let address=listener.local_addr().map_err(|_|invalid("named worker socket address"))?;
    if address.port()==0{return Err(invalid("named worker socket port"));}
    if address.is_ipv6() && socket_int(listener.as_raw_fd(),libc::IPPROTO_IPV6,libc::IPV6_V6ONLY)?!=1{
        return Err(invalid("named IPv6 worker listener must be IPv6-only"));
    }
    Ok(CapturedSocket{listener,identity:Identity::from(&m)})
}
fn adopt(owned:Vec<(InputRole,OwnedFd)>,selection:EnrollmentSelection)->Result<NamedSystemdInputs,LabError>{
    let actual:BTreeSet<_>=owned.iter().map(|(r,_)|*r).collect();
    if owned.len()>MAX_INPUTS || actual.len()!=owned.len() || actual!=selection.roles(){
        return Err(invalid("owned named input set differs"));
    }
    let mut files=BTreeMap::new();let mut worker=None;let mut identities=BTreeSet::new();
    for (role,fd) in owned {
        descriptor_flags(fd.as_raw_fd())?;
        if role==InputRole::WorkerTls{worker=Some(worker_socket(fd)?);continue;}
        let file=File::from(fd);let identity=file_identity(&file,role)?;
        if !identities.insert((identity.dev,identity.ino)){return Err(invalid("named private input roles alias one file"));}
        files.insert(role,CapturedFile{file,identity});
    }
    Ok(NamedSystemdInputs{files,worker,enrollment_sha256:selection.command_sha256})
}
impl NamedSystemdInputs {
    /// # Safety
    /// Call once, before creating Tokio/threads or any concurrent environment/
    /// descriptor users. The fixed startup composition must exclusively own
    /// inherited FD3..FD(2+count). A successful ownership transfer must never be
    /// repeated by the legacy FD3 helper. Failure requires startup refusal.
    pub unsafe fn capture_once(selection:EnrollmentSelection)->Result<Self,LabError>{
        #[cfg(not(target_os="linux"))]
        {let _=selection;return Err(invalid("named systemd inputs require Linux"));}
        #[cfg(target_os="linux")]
        {
            if CAPTURED.compare_exchange(false,true,Ordering::SeqCst,Ordering::SeqCst).is_err(){
                return Err(invalid("named activation already consumed in this process"));
            }
            let pid=std::env::var("LISTEN_PID");let count=std::env::var("LISTEN_FDS");let names=std::env::var("LISTEN_FDNAMES");
            for key in ["LISTEN_PID","LISTEN_FDS","LISTEN_FDNAMES"]{std::env::remove_var(key);}
            let pid=pid.map_err(|_|invalid("named activation PID unavailable"))?;
            let count=count.map_err(|_|invalid("named activation count unavailable"))?;
            let n=activation_count(&pid,&count,std::process::id())?;
            // Once the canonical header selects this process's finite range,
            // own every present descriptor even if later role/type checks fail.
            // RAII closes the complete range on refusal. The pre-thread
            // exclusive-FD contract prevents a concurrent close/reuse race.
            let mut descriptors=Vec::new();let mut missing=false;
            for index in 0..n{
                let raw=FIRST_FD+index as i32;
                if unsafe{libc::fcntl(raw,libc::F_GETFD)}<0{missing=true;}
                else{descriptors.push(unsafe{OwnedFd::from_raw_fd(raw)});}
            }
            if missing{return Err(invalid("named activation descriptor missing"));}
            let roles=values(&pid,&count,&names.map_err(|_|invalid("named activation names unavailable"))?,std::process::id(),&selection)?;
            let owned=roles.into_iter().zip(descriptors).collect();
            adopt(owned,selection)
        }
    }
    #[cfg(target_os="linux")]
    pub fn from_root_olmo_courier(fds:[OwnedFd;3])->Result<Self,LabError>{
        let roles=[InputRole::WorkerTls,InputRole::WorkerTlsConfig,InputRole::WorkerTlsKey];
        adopt(roles.into_iter().zip(fds).collect(),EnrollmentSelection::olmo_report_tls())
    }
    pub fn remaining_roles(&self)->Vec<InputRole>{
        let mut roles:Vec<_>=self.files.keys().copied().collect();
        if self.worker.is_some(){roles.push(InputRole::WorkerTls);}
        roles.sort();roles
    }
    pub fn take_private(&mut self,role:InputRole,expected_sha256:&str)->Result<HeldPrivateInput,LabError>{
        if !cfg!(target_os="linux"){return Err(invalid("named systemd inputs require Linux"));}
        lab_core::validate_digest(expected_sha256)?;
        role.maximum()?;
        if role==InputRole::SandboxEnrollmentCommand && self.enrollment_sha256.as_deref()!=Some(expected_sha256){
            return Err(invalid("administrative enrollment input hash differs from selection"));
        }
        let captured=self.files.remove(&role).ok_or_else(||invalid("named private input already consumed or absent"))?;
        if file_identity(&captured.file,role)?!=captured.identity{return Err(invalid("named private input changed before read"));}
        let size=usize::try_from(captured.identity.size).map_err(|_|invalid("named private input size"))?;
        let mut bytes=vec![0;size];let mut offset=0;
        while offset<size{
            match captured.file.read_at(&mut bytes[offset..],offset as u64){
                Ok(0)=>return Err(invalid("named private input ended early")),
                Ok(n)=>offset+=n,
                Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                Err(_)=>return Err(unavailable()),
            }
        }
        let mut tail=[0;1];
        if captured.file.read_at(&mut tail,size as u64).map_err(|_|unavailable())?!=0
            || file_identity(&captured.file,role)?!=captured.identity
            || sagrada_lab::sha256(&bytes)!=expected_sha256
        {return Err(invalid("named private input length/hash/identity differs"));}
        Ok(HeldPrivateInput{role,file:captured.file,identity:captured.identity,bytes,sha256:expected_sha256.into()})
    }
    pub fn take_worker_listener(&mut self,expected:SocketAddr)->Result<TcpListener,LabError>{
        if !cfg!(target_os="linux"){return Err(invalid("named systemd inputs require Linux"));}
        if expected.port()==0{return Err(invalid("named worker expected port must be fixed"));}
        let socket=self.worker.take().ok_or_else(||invalid("named worker listener already consumed or absent"))?;
        let duplicate:OwnedFd=socket.listener.try_clone().map_err(|_|unavailable())?.into();
        let m=File::from(duplicate).metadata().map_err(|_|unavailable())?;
        if Identity::from(&m)!=socket.identity || socket.listener.local_addr().map_err(|_|unavailable())?!=expected
            || socket_int(socket.listener.as_raw_fd(),libc::SOL_SOCKET,libc::SO_ACCEPTCONN)?!=1
        {return Err(invalid("named worker listener identity/address changed"));}
        socket.listener.set_nonblocking(true).map_err(|_|unavailable())?;
        Ok(socket.listener)
    }
}

#[cfg(test)]
#[path="systemd_inputs_tests.rs"]
mod tests;
