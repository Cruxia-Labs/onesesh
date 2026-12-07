//! Private child of admin_registry_execution. Only its fresh-commit path can
//! turn this prepared stream into a release. No listener, root launch, password,
//! callback, reconnect or financial authority is implemented here.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
use super::{need, refused, record, registry_policy, Reference, VerifiedRegistryCommand};
use crate::{registry_protocol as p, storage, systemd_identity::{FilePin, RootFile}};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::ArchiveStore;
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::{self, File, Metadata, OpenOptions}, io::Read,
    os::{fd::{AsRawFd, FromRawFd, OwnedFd, RawFd}, unix::{fs::{FileTypeExt, MetadataExt, OpenOptionsExt}, net::UnixStream}},
    path::{Component, Path, PathBuf}, sync::Arc, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

const CONFIG:&str="/etc/research-lab/admin-registry-sender-v1.json";
const LAUNCHER:&str="3fd72e0b3c746327ae87031a491052f8ea3e05c95a150da279cdfe40b1487b37";
const LAUNCH_PLAN:&str="/etc/research-lab/admin-registry-launch-v2.json";
const PREPARATION:&str="authenticated_native_registry_preparation_v1";
pub(super) const REPORT:&str="authenticated_native_registry_result_v1";
const SMALL:usize=256*1024;

fn wall()->Result<u64,LabError>{Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|refused())?.as_secs())}
fn monotonic()->Result<u64,LabError>{crate::modal_sidecar::monotonic_ns()}
fn decode<T:Serialize+for<'a>Deserialize<'a>>(raw:&[u8],max:usize)->Result<T,LabError>{
    need(!raw.is_empty()&&raw.len()<=max)?;
    let v=serde_json::from_value(lab_core::decode_record_json(raw)?).map_err(|_|refused())?;
    need(record(&v)?==raw)?;Ok(v)
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Stamp{dev:u64,ino:u64,uid:u64,gid:u64,mode:u64,nlink:u64,size:u64,mtime_ns:u64,ctime_ns:u64}
impl Stamp{
    pub(super) fn require_profile(&self,uid:u64,gid:u64,mode:u64,nlink:u64,size:u64)->Result<(),LabError>{
        need(self.uid==uid&&self.gid==gid&&self.mode==mode&&self.nlink==nlink&&self.size==size&&self.ino>0)
    }
    pub(super) fn from(m:&Metadata)->Result<Self,LabError>{
        let ns=|s:i64,n:i64|->Result<u64,LabError>{need(s>=0&&(0..1_000_000_000).contains(&n))?;
            (s as u64).checked_mul(1_000_000_000).and_then(|v|v.checked_add(n as u64)).ok_or_else(refused)};
        Ok(Self{dev:m.dev(),ino:m.ino(),uid:m.uid() as u64,gid:m.gid() as u64,mode:(m.mode()&0o7777)as u64,
            nlink:m.nlink(),size:m.len(),mtime_ns:ns(m.mtime(),m.mtime_nsec())?,ctime_ns:ns(m.ctime(),m.ctime_nsec())?})
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Config{schema_version:u32,profile:String,sender_release_sha256:String,selection_path:String}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Release{schema_version:u32,profile:String,protocol_version:u32,worker_sha256:String,launcher_sha256:String,
    transfer_sha256:String,declared_anchor_sha256:String,embedded_supervisor_sha256:String,native_sources:BTreeMap<String,String>}
fn compiled_sources()->BTreeMap<String,String>{
    [("registry_channel.rs",include_bytes!("registry_channel.rs").as_slice()),
     ("admin_registry_execution.rs",include_bytes!("admin_registry_execution.rs").as_slice()),
     ("registry_protocol.rs",include_bytes!("registry_protocol.rs").as_slice()),
     ("lab-store/lib.rs",include_bytes!("lib.rs").as_slice()),
     ("lab-core/admin_registry.rs",include_bytes!("../../lab-core/src/admin_registry.rs").as_slice()),
     ("lab-core/execution.rs",include_bytes!("../../lab-core/src/execution.rs").as_slice())]
        .into_iter().map(|(name,raw)|(name.into(),registry_policy::hash(raw))).collect()
}
fn descriptors(config:&[u8],release:&[u8],expected_config:&str,expected_release:&str,live:bool)->Result<(),LabError>{
    let c:Config=decode(config,32*1024)?;let r:Release=decode(release,32*1024)?;
    need(registry_policy::hash(config)==expected_config&&registry_policy::hash(release)==expected_release
        &&c.schema_version==1&&c.profile=="fixed_admin_registry_sender_v1"&&c.sender_release_sha256==expected_release
        &&c.selection_path==p::WORKER_SELECTION_PATH&&r.schema_version==1&&r.profile=="registry_sender_release_v1"
        &&r.protocol_version==1&&r.worker_sha256==p::WORKER_SOURCE&&r.launcher_sha256==LAUNCHER
        &&r.transfer_sha256==p::TRANSFER_SOURCE&&r.declared_anchor_sha256==p::DECLARED_ANCHOR
        &&r.embedded_supervisor_sha256==p::EMBEDDED_SUPERVISOR)?;
    let actual=compiled_sources();need(r.native_sources.keys().eq(actual.keys()))?;
    for h in r.native_sources.values(){lab_core::validate_digest(h)?;}
    // Historical replay verifies the retained versioned descriptor; it does not
    // demand that an old release's source bytes equal this newer executable.
    if live{need(r.native_sources==actual)?;}Ok(())
}
#[cfg(target_os = "linux")]
pub(super) struct Ancestry{held:Vec<(PathBuf,File,(u64,u64,u32,u32,u32))>}
#[cfg(target_os = "linux")]
impl Ancestry{
    pub(super) fn hold(path:&Path)->Result<Self,LabError>{
        let mut out=Self{held:vec![]};let mut current=PathBuf::from("/");
        need(path.is_absolute())?;
        for part in path.parent().ok_or_else(refused)?.components(){
            match part{Component::RootDir=>{},Component::Normal(n)=>current.push(n),_=>return Err(refused())}
            // root:11001/0710 ancestors intentionally allow traversal without
            // directory listing. O_PATH holds identity without requiring read.
            let file=OpenOptions::new().read(true).custom_flags(libc::O_PATH|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC)
                .open(&current).map_err(|_|refused())?;
            let m=file.metadata().map_err(|_|refused())?;
            need(m.is_dir()&&m.uid()==0&&m.mode()&0o022==0)?;
            let id=(m.dev(),m.ino(),m.uid(),m.gid(),m.mode());out.held.push((current.clone(),file,id));
        }out.check()?;Ok(out)
    }
    pub(super) fn check(&self)->Result<(),LabError>{for(path,file,id)in &self.held{
        for m in [file.metadata().map_err(|_|refused())?,fs::symlink_metadata(path).map_err(|_|refused())?]{
            need(m.is_dir()&&!m.file_type().is_symlink()&&(m.dev(),m.ino(),m.uid(),m.gid(),m.mode())==*id)?;
        }}Ok(())}
}
#[cfg(target_os = "linux")]
pub(super) struct Held{file:RootFile,ancestry:Ancestry}
#[cfg(target_os = "linux")]
impl Held{
    pub(super) fn open(path:&str,gid:u64,mode:u64,max:usize,expected:Option<&str>)->Result<(Self,Vec<u8>),LabError>{
        let ancestry=Ancestry::hold(Path::new(path))?;
        let mut initial=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)
            .open(path).map_err(|_|refused())?;
        let before=Stamp::from(&initial.metadata().map_err(|_|refused())?)?;
        need(before.uid==0&&before.gid==gid&&before.mode==mode&&before.nlink==1&&before.size>0&&before.size<=max as u64)?;
        let mut raw=vec![];initial.by_ref().take(max as u64+1).read_to_end(&mut raw).map_err(|_|refused())?;
        let checksum=registry_policy::hash(&raw);need(raw.len()as u64==before.size&&expected.is_none_or(|h|h==checksum))?;
        let file=RootFile::inspect(FilePin::new(Path::new(path),&checksum)?,max as u64,false)?;
        need(Stamp::from(&file.checked_metadata()?)?==before&&Stamp::from(&initial.metadata().map_err(|_|refused())?)?==before
            &&Stamp::from(&fs::symlink_metadata(path).map_err(|_|refused())?)?==before&&file.original(max)?==raw)?;
        let out=Self{file,ancestry};out.check()?;Ok((out,raw))
    }
    pub(super) fn check(&self)->Result<(),LabError>{self.ancestry.check()?;self.file.check()}
    pub(super) fn checked_metadata(&self)->Result<Metadata,LabError>{self.ancestry.check()?;self.file.checked_metadata()}
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginalFile{path:String,size_bytes:u64,sha256:String,physical:Stamp}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionRef{path:String,size_bytes:u64,sha256:String,physical:Stamp}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ProducerProcess{pid:u64,start_ticks:u64,uid:u64,gid:u64,boot_id:String,argv:Vec<String>,argv_sha256:String,
    executable:String,executable_physical:Stamp,cgroup:String,namespaces:BTreeMap<String,String>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Producer{source:OriginalFile,plan:OriginalFile,process:ProducerProcess,interpreter:OriginalFile}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ProducerRef{size_bytes:u64,sha256:String}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanSelection{path:String,size_bytes:u64,sha256:String}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanParents{private:p::DirectoryPin,public:p::DirectoryPin}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchPlan{schema_version:u32,profile:String,producer:ProducerRef,selection:PlanSelection,parents:PlanParents}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Socket{path:String,physical:Stamp,kernel_inode:u64}
impl Socket{
    pub(super) fn path(&self)->&str{&self.path}
    pub(super) fn validate_record(&self,path:&str)->Result<(),LabError>{
        need(self.path==path&&self.kernel_inode>0)?;self.physical.require_profile(0,11001,0o660,1,0)
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential{fd:u32,readonly:bool,metadata:Stamp,body_read_by_launcher:bool}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerIntent{sha256:String,size_bytes:u64,physical:Stamp}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation{boot_id:String,monotonic_ns:u64,unix_seconds:u64,clock_ticks_per_second:u64,
    preparation_deadline_monotonic_ns:u64,release_before_unix_seconds:u64}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch{schema_version:u32,profile:String,operation_id:String,selection:SelectionRef,producer:Producer,
    owner:p::OwnerSelection,worker:p::WorkerIdentity,worker_source:p::FilePin,interpreter:p::FilePin,socket:Socket,
    operation_directory:p::DirectoryPin,socket_directory:p::DirectoryPin,credential_descriptor:Credential,
    worker_intent:WorkerIntent,observation:Observation,trust_basis:String,scope:String}
pub(super) fn stamp_pin(pin:&p::FilePin)->Stamp{Stamp{dev:pin.dev,ino:pin.ino,uid:pin.uid,gid:pin.gid,mode:pin.mode,
    nlink:pin.nlink,size:pin.size,mtime_ns:pin.mtime_ns,ctime_ns:pin.ctime_ns}}
fn original_file(file:&OriginalFile,path:&str,hash:&str,size:u64)->Result<(),LabError>{
    need(file.path==path&&file.sha256==hash&&file.size_bytes==size&&file.physical.uid==0&&file.physical.gid==0
        &&file.physical.mode==0o444&&file.physical.nlink==1&&file.physical.size==size&&file.physical.ino>0)
}
fn validate_launch(raw:&[u8],selected:&p::WorkerSelection)->Result<Launch,LabError>{
    let l:Launch=decode(raw,32*1024)?;let d=selected.document();let py=&d.tools["python"];
    need(l.schema_version==1&&l.profile=="fixed_root_registry_worker_launch_v2"&&l.operation_id==d.operation_id
        &&l.selection.path==p::WORKER_SELECTION_PATH&&l.selection.sha256==selected.sha256()
        &&l.selection.size_bytes==selected.raw().len()as u64&&l.selection.physical.size==l.selection.size_bytes
        &&l.selection.physical.uid==0&&l.selection.physical.gid==0&&l.selection.physical.mode==0o444&&l.selection.physical.nlink==1
        &&l.owner==d.owner&&l.worker_source==d.sources["rust_registry_publication_worker_v1.py"]&&l.interpreter==*py
        &&l.operation_directory==d.directories["operation"]&&l.socket_directory==d.directories["socket"]
        &&l.socket.path==format!("/run/research-lab-admin-registry-{}/w.sock",d.operation_id)
        &&l.socket.physical.uid==0&&l.socket.physical.gid==11001&&l.socket.physical.mode==0o660&&l.socket.physical.nlink==1
        &&l.socket.physical.ino>0&&l.socket.kernel_inode>0&&l.credential_descriptor.fd==3&&l.credential_descriptor.readonly
        &&!l.credential_descriptor.body_read_by_launcher&&l.credential_descriptor.metadata==stamp_pin(&d.credential.file)
        &&l.worker_intent.physical.uid==0&&l.worker_intent.physical.gid==0&&l.worker_intent.physical.mode==0o400
        &&l.worker_intent.physical.nlink==1&&l.worker_intent.physical.size==l.worker_intent.size_bytes
        &&l.trust_basis=="exclusive_administrator_and_held_standalone_root_producer_v2"
        &&l.scope=="launch_custody_only_no_financial_or_send_authority")?;
    lab_core::validate_digest(&l.worker_intent.sha256)?;
    let producer_path=format!("/opt/research-lab-registry-launcher-sha256-{LAUNCHER}/launch_registry_publication_worker_v2.py");
    original_file(&l.producer.source,&producer_path,LAUNCHER,l.producer.source.size_bytes)?;
    need(l.producer.source.size_bytes>0&&l.producer.source.size_bytes<=128*1024)?;
    need(l.producer.plan.path==LAUNCH_PLAN&&l.producer.plan.size_bytes>0&&l.producer.plan.size_bytes<=SMALL as u64)?;
    original_file(&l.producer.plan,LAUNCH_PLAN,&l.producer.plan.sha256,l.producer.plan.size_bytes)?;
    let expected_argv=vec![py.path.clone(),"-I".into(),"-S".into(),"-B".into(),producer_path];
    let mut argv=vec![];for arg in &expected_argv{argv.extend_from_slice(arg.as_bytes());argv.push(0);}
    need(l.producer.interpreter.path==py.path&&l.producer.interpreter.sha256==py.sha256
        &&l.producer.interpreter.size_bytes==py.size&&l.producer.interpreter.physical==stamp_pin(py)
        &&l.producer.process.pid>0&&l.producer.process.start_ticks>0&&l.producer.process.uid==0&&l.producer.process.gid==0
        &&l.producer.process.boot_id==d.boot_id&&l.producer.process.argv==expected_argv
        &&l.producer.process.argv_sha256==registry_policy::hash(&argv)&&l.producer.process.executable==py.path
        &&l.producer.process.executable_physical==stamp_pin(py)&&l.producer.process.namespaces==l.worker.namespaces
        &&l.worker.namespaces.get("pid")==d.owner.namespaces.get("pid")
        &&l.worker.namespaces.get("user")==d.owner.namespaces.get("user")
        &&l.observation.boot_id==d.boot_id&&l.observation.unix_seconds>=d.window.not_before_unix_seconds
        &&l.observation.unix_seconds<d.bounds.release_before_unix_seconds&&l.observation.monotonic_ns>0
        &&l.observation.preparation_deadline_monotonic_ns>l.observation.monotonic_ns
        &&l.observation.preparation_deadline_monotonic_ns-l.observation.monotonic_ns<=d.bounds.preparation_seconds*1_000_000_000
        &&l.observation.release_before_unix_seconds==d.bounds.release_before_unix_seconds&&l.observation.clock_ticks_per_second>0)?;
    // Reuses the protocol's exact actual worker/argv/source/namespace decoder.
    let hello=record(&p::Hello{schema_version:1,kind:"hello".into(),challenge:"00".repeat(32),
        selection_sha256:selected.sha256().into(),worker:l.worker.clone()})?;
    p::parse_hello(&hello,selected,&l.worker)?;Ok(l)
}
#[cfg(target_os = "linux")]
pub(super) fn kernel(path:&str,max:usize)->Result<Vec<u8>,LabError>{
    let f=OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC|libc::O_NOFOLLOW).open(path).map_err(|_|refused())?;
    let mut raw=vec![];f.take(max as u64+1).read_to_end(&mut raw).map_err(|_|refused())?;need(raw.len()<=max)?;Ok(raw)
}
#[cfg(target_os = "linux")]
fn self_owner(selected:&p::WorkerSelection,executable:&str)->Result<(),LabError>{
    check_self_owner(&selected.document().owner,&selected.document().boot_id,executable)
}
#[cfg(target_os = "linux")]
pub(super) fn check_self_owner(o:&p::OwnerSelection,boot_id:&str,executable:&str)->Result<(),LabError>{
    let pid=unsafe{libc::getpid()}as u64;
    need(pid==o.pid&&unsafe{libc::geteuid()}==11001&&unsafe{libc::getegid()}==11001&&o.executable.sha256==executable)?;
    let mut expected=vec![];for a in &o.argv{expected.extend_from_slice(a.as_bytes());expected.push(0);}
    let raw=kernel("/proc/self/stat",16384)?;let fields=raw.rsplit(|b|*b==b')').next().ok_or_else(refused)?;
    let start=std::str::from_utf8(fields).map_err(|_|refused())?.split_whitespace().nth(19).ok_or_else(refused)?;
    need(start.parse::<u64>().map_err(|_|refused())?==o.start_ticks&&kernel("/proc/self/cmdline",65536)?==expected
        &&kernel("/proc/self/cgroup",4096)?==o.cgroup.as_bytes()
        &&std::str::from_utf8(&kernel("/proc/sys/kernel/random/boot_id",64)?).map_err(|_|refused())?.trim()==boot_id)?;
    for(name,value)in &o.namespaces{need(fs::read_link(format!("/proc/self/ns/{name}")).map_err(|_|refused())?.to_str()==Some(value))?;}
    let m=fs::metadata("/proc/self/exe").map_err(|_|refused())?;need(Stamp::from(&m)?==stamp_pin(&o.executable))
}
#[cfg(target_os = "linux")]
pub(super) struct Life{fd:OwnedFd,pid:u64,start_ticks:u64}
#[cfg(target_os = "linux")]
impl Life{
    pub(super) fn start(pid:u64)->Result<u64,LabError>{let raw=kernel(&format!("/proc/{pid}/stat"),16384)?;
        let fields=raw.rsplit(|b|*b==b')').next().ok_or_else(refused)?;
        std::str::from_utf8(fields).map_err(|_|refused())?.split_whitespace().nth(19).ok_or_else(refused)?
            .parse().map_err(|_|refused())}
    pub(super) fn open(pid:u64,start_ticks:u64)->Result<Self,LabError>{
        need(pid>0&&pid<=i32::MAX as u64)?;
        #[cfg(not(target_os="linux"))]{let _=pid;Err(refused())}
        #[cfg(target_os="linux")]{let fd=unsafe{libc::syscall(libc::SYS_pidfd_open,pid as libc::pid_t,0)};
            need(fd>=0)?;let out=Self{fd:unsafe{OwnedFd::from_raw_fd(fd as RawFd)},pid,start_ticks};out.check()?;Ok(out)}
    }
    pub(super) fn check(&self)->Result<(),LabError>{
        let mut p=libc::pollfd{fd:self.fd.as_raw_fd(),events:libc::POLLIN|libc::POLLHUP|libc::POLLERR,revents:0};
        let n=unsafe{libc::poll(&mut p,1,0)};need(n==0&&p.revents==0)?;
        let raw=kernel(&format!("/proc/self/fdinfo/{}",self.fd.as_raw_fd()),4096)?;
        let s=std::str::from_utf8(&raw).map_err(|_|refused())?;
        let ids=s.lines().filter_map(|s|s.strip_prefix("Pid:")).collect::<Vec<_>>();
        need(ids.len()==1&&ids[0].trim().parse::<u64>().map_err(|_|refused())?==self.pid&&Self::start(self.pid)?==self.start_ticks)
    }
}
#[cfg(target_os = "linux")]
pub(super) fn peer(fd:RawFd,expected_pid:u64,uid:u32,gid:u32)->Result<(),LabError>{
    let mut c:libc::ucred=unsafe{std::mem::zeroed()};let mut n=std::mem::size_of::<libc::ucred>()as libc::socklen_t;
    need(unsafe{libc::getsockopt(fd,libc::SOL_SOCKET,libc::SO_PEERCRED,(&mut c as *mut libc::ucred).cast(),&mut n)}==0
        &&n as usize==std::mem::size_of::<libc::ucred>()&&c.pid as u64==expected_pid&&c.uid==uid&&c.gid==gid)
}
#[cfg(target_os = "linux")]
pub(super) fn connect(path:&str,end:Instant)->Result<UnixStream,LabError>{
    need(path.len()<108&&!path.as_bytes().contains(&0))?;
    let fd=unsafe{libc::socket(libc::AF_UNIX,libc::SOCK_STREAM|libc::SOCK_NONBLOCK|libc::SOCK_CLOEXEC,0)};
    need(fd>=0)?;let stream=unsafe{UnixStream::from_raw_fd(fd)};
    let mut address:libc::sockaddr_un=unsafe{std::mem::zeroed()};address.sun_family=libc::AF_UNIX as libc::sa_family_t;
    for(dst,src)in address.sun_path.iter_mut().zip(path.as_bytes()){*dst=*src as libc::c_char;}
    let result=unsafe{libc::connect(fd,(&address as *const libc::sockaddr_un).cast(),std::mem::size_of_val(&address)as libc::socklen_t)};
    if result!=0{let e=std::io::Error::last_os_error();
        // A full Unix backlog is refused, never retried with another connect.
        need(e.raw_os_error()==Some(libc::EINPROGRESS))?;wait(fd,libc::POLLOUT,end)?;
        let mut error=0i32;let mut size=std::mem::size_of_val(&error)as libc::socklen_t;
        need(unsafe{libc::getsockopt(fd,libc::SOL_SOCKET,libc::SO_ERROR,(&mut error as *mut i32).cast(),&mut size)}==0&&error==0)?;
    }Ok(stream)
}
#[cfg(target_os = "linux")]
pub(super) fn listener(socket:&Socket)->Result<(),LabError>{
    let raw=kernel("/proc/net/unix",1024*1024)?;let s=std::str::from_utf8(&raw).map_err(|_|refused())?;
    let rows=s.lines().skip(1).map(|s|s.split_whitespace().collect::<Vec<_>>()).filter(|v|v.len()==8&&v[7]==socket.path).collect::<Vec<_>>();
    need(rows.len()==1&&rows[0][3]=="00010000"&&rows[0][4]=="0001"&&rows[0][5]=="01"
        &&rows[0][6].parse::<u64>().map_err(|_|refused())?==socket.kernel_inode)
}
#[cfg(target_os = "linux")]
pub(super) fn socket_check(socket:&Socket,held:&File)->Result<(),LabError>{
    let named=fs::symlink_metadata(&socket.path).map_err(|_|refused())?;let m=held.metadata().map_err(|_|refused())?;
    need(named.file_type().is_socket()&&m.file_type().is_socket()&&Stamp::from(&named)?==socket.physical&&Stamp::from(&m)?==socket.physical)
}
// Shared custody is internal and read-only; neither handle can send or become
// a permit. It remains held through both SQL freshness checks and first write.
#[cfg(target_os = "linux")]
pub(super) struct StartLease{held:Arc<Custody>}
#[cfg(target_os = "linux")]
struct Custody{files:Vec<Held>,socket:Socket,socket_fd:File,ancestry:Ancestry,life:Life,deadline:Instant}
#[cfg(target_os = "linux")]
impl StartLease{pub(super) fn check(&self)->Result<(),LabError>{self.held.check()}}
#[cfg(target_os = "linux")]
impl Custody{fn check(&self)->Result<(),LabError>{need(Instant::now()<self.deadline)?;
    for f in &self.files{f.check()?;}self.ancestry.check()?;self.life.check()?;socket_check(&self.socket,&self.socket_fd)}}
#[cfg(target_os = "linux")]
pub(super) fn wait(fd:RawFd,events:i16,end:Instant)->Result<(),LabError>{loop{
    let left=end.checked_duration_since(Instant::now()).ok_or_else(refused)?;
    let timeout=left.as_millis().min(i32::MAX as u128).max(1)as i32;
    let mut p=libc::pollfd{fd,events,revents:0};let n=unsafe{libc::poll(&mut p,1,timeout)};
    if n<0&&std::io::Error::last_os_error().kind()==std::io::ErrorKind::Interrupted{continue;}
    need(n>0&&p.revents&libc::POLLNVAL==0)?;
    if p.revents&(events|libc::POLLHUP|libc::POLLERR)!=0{return Ok(());}
}}
#[cfg(target_os = "linux")]
pub(super) fn send(fd:RawFd,raw:&[u8],end:Instant,sent:&mut usize)->Result<(),LabError>{while *sent<raw.len(){
    wait(fd,libc::POLLOUT,end)?;let n=unsafe{libc::send(fd,raw[*sent..].as_ptr().cast(),raw.len()-*sent,libc::MSG_NOSIGNAL|libc::MSG_DONTWAIT)};
    if n<0 {let e=std::io::Error::last_os_error();if matches!(e.kind(),std::io::ErrorKind::Interrupted|std::io::ErrorKind::WouldBlock){continue;}return Err(refused());}
    need(n>0)?;*sent+=n as usize;
}Ok(())}
// No caller callback/bool can pass this gate. Only the parent module's fresh
// permit supplies its privately constructed VerifiedRegistryCommand. Pure
// protocol records here are comparison data, not a source/runtime issuer.
#[cfg(target_os = "linux")]
struct FirstRelease<'a>{verified:&'a VerifiedRegistryCommand,selected:&'a p::WorkerSelection,
    prepared:&'a p::PreparedFrame,consumption:p::Consumption,archived_body:&'a[u8]}
#[cfg(target_os = "linux")]
impl FirstRelease<'_>{
    fn check(&self,fd:RawFd)->Result<(),LabError>{
        self.verified.check_before_release()?;
        peer(fd,self.prepared.worker().pid,0,0)?;
        let now=wall()?;self.selected.check_wall_time(now)?;
        // Re-encoding is time validation only: the actual archived payload is
        // immutable and contains no current-time field to rewrite or refresh.
        need(p::encode_release(self.prepared,&self.consumption,now)?==self.archived_body)?;
        need(Instant::now()<self.verified.deadline)
    }
}
#[cfg(target_os = "linux")]
fn send_release(fd:RawFd,end:Instant,sent:&mut usize,gate:&FirstRelease<'_>)->Result<(),LabError>{
    need(*sent==0)?;let wire=p::encode_frame(gate.archived_body,p::REQUEST_MAX)?;
    while *sent<wire.len(){
        wait(fd,libc::POLLOUT,end)?;
        // POLLOUT itself can wait after archival. Recheck at every first-write
        // attempt, including retries after EINTR/EAGAIN while zero bytes sent.
        if *sent==0{gate.check(fd)?;}
        // Source/file checks can consume the shorter channel deadline even
        // while the enclosing policy/command deadline remains valid.
        need(Instant::now()<end)?;
        let n=unsafe{libc::send(fd,wire[*sent..].as_ptr().cast(),wire.len()-*sent,libc::MSG_NOSIGNAL|libc::MSG_DONTWAIT)};
        if n<0{let e=std::io::Error::last_os_error();if matches!(e.kind(),std::io::ErrorKind::Interrupted|std::io::ErrorKind::WouldBlock){continue;}return Err(refused());}
        need(n>0)?;*sent+=n as usize;
    }Ok(())
}
#[cfg(target_os = "linux")]
pub(super) fn receive(fd:RawFd,out:&mut [u8],end:Instant)->Result<usize,LabError>{loop{
    wait(fd,libc::POLLIN,end)?;
    let mut iov=libc::iovec{iov_base:out.as_mut_ptr().cast(),iov_len:out.len()};let mut control=[0usize;32];
    let mut msg:libc::msghdr=unsafe{std::mem::zeroed()};msg.msg_iov=&mut iov;msg.msg_iovlen=1;
    msg.msg_control=control.as_mut_ptr().cast();msg.msg_controllen=std::mem::size_of_val(&control);
    let n=unsafe{libc::recvmsg(fd,&mut msg,libc::MSG_DONTWAIT|libc::MSG_CMSG_CLOEXEC)};
    if n<0{let e=std::io::Error::last_os_error();if matches!(e.kind(),std::io::ErrorKind::Interrupted|std::io::ErrorKind::WouldBlock){continue;}return Err(refused());}
    let mut ancillary=false;unsafe{let mut c=libc::CMSG_FIRSTHDR(&msg);while !c.is_null(){ancillary=true;
        if (*c).cmsg_level==libc::SOL_SOCKET&&(*c).cmsg_type==libc::SCM_RIGHTS{
            let header=libc::CMSG_LEN(0)as usize;let len=(*c).cmsg_len as usize;
            if len>=header{let count=(len-header)/std::mem::size_of::<RawFd>();let ptr=libc::CMSG_DATA(c).cast::<RawFd>();
                for i in 0..count{libc::close(*ptr.add(i));}}
        }c=libc::CMSG_NXTHDR(&msg,c);
    }}need(!ancillary&&msg.msg_flags&(libc::MSG_TRUNC|libc::MSG_CTRUNC)==0)?;return Ok(n as usize);
}}
#[cfg(target_os = "linux")]
pub(super) fn frame(fd:RawFd,max:usize,end:Instant,raw:&mut Vec<u8>)->Result<Vec<u8>,LabError>{
    let mut h=[0;4];let mut off=0;while off<4{let n=receive(fd,&mut h[off..],end)?;need(n>0)?;raw.extend_from_slice(&h[off..off+n]);off+=n;}
    let size=p::frame_prefix_length(&h,max)?;let mut body=vec![0;size];off=0;
    while off<size{let n=receive(fd,&mut body[off..],end)?;need(n>0)?;raw.extend_from_slice(&body[off..off+n]);off+=n;}Ok(body)
}
#[cfg(target_os = "linux")]
pub(super) fn eof_original(fd:RawFd,end:Instant,trailing:&mut Vec<u8>)->Result<(),LabError>{let mut b=[0];let n=receive(fd,&mut b,end)?;
    trailing.extend_from_slice(&b[..n]);need(n==0)}
#[cfg(target_os = "linux")]
fn eof(fd:RawFd,end:Instant)->Result<(),LabError>{eof_original(fd,end,&mut vec![])}
fn raw(bytes:&[u8])->p::RawObject{p::RawObject{base64:STANDARD.encode(bytes),sha256:registry_policy::hash(bytes),size_bytes:bytes.len()as u64}}
fn matches_operation(d:&p::SelectionDocument,target:&p::Target,declaration:&lab_core::admin_registry::Declaration,
    maximum_seconds:u32)->Result<(),LabError>{
    need(d.target.target()==*target&&d.bounds.total_seconds<=maximum_seconds as u64
        &&d.credential.selected.principal_sha256==declaration.token_principal_sha256
        &&d.credential.selected.credential_enrollment_sha256==declaration.token_enrollment_sha256
        &&d.credential.selected.expires_unix_seconds==declaration.token_expiry_unix_seconds
        &&d.evidence["permission"].sha256==declaration.permission_sha256)
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Preparation{schema_version:u32,profile:String,config:p::RawObject,release:p::RawObject,selection:p::RawObject,
    launch:p::RawObject,hello:p::RawObject,prepare:p::RawObject,prepared:p::RawObject,context:p::Context,listener_observation:String,
    expected_owner_executable_sha256:String,observed_monotonic_ns:u64}
#[cfg(target_os = "linux")]
pub(super) struct Prepared{stream:UnixStream,custody:Arc<Custody>,selected:p::WorkerSelection,
    prepared:p::PreparedFrame,original:Vec<u8>,end:Instant,response_limit:u64}
#[cfg(target_os = "linux")]
impl Prepared{
    pub(super) fn connect(context:p::Context,config_sha:&str,release_sha:&str,target:&p::Target,
        declaration:&lab_core::admin_registry::Declaration,maximum_seconds:u32,
        owner_executable:&str,deadline:Instant,response_limit:u64)->Result<Self,LabError>{
        p::response_limit(response_limit)?;need(Instant::now()<deadline)?;
        let(config_file,config)=Held::open(CONFIG,0,0o444,32*1024,Some(config_sha))?;
        let release_path=format!("/opt/research-lab-registry-sender-sha256-{release_sha}/release.json");
        let(release_file,release)=Held::open(&release_path,0,0o444,32*1024,Some(release_sha))?;
        descriptors(&config,&release,config_sha,release_sha,true)?;
        let(selection_file,selection)=Held::open(p::WORKER_SELECTION_PATH,0,0o444,SMALL,None)?;
        let selected=p::parse_worker_selection(&selection)?;let d=selected.document();context.validate_for(&selected)?;
        matches_operation(d,target,declaration,maximum_seconds)?;
        selected.check_wall_time(wall()?)?;self_owner(&selected,owner_executable)?;
        let path=format!("/srv/research-lab-registry-launch-v1/{}/LAUNCH.json",d.operation_id);
        let(launch_file,launch)=Held::open(&path,11001,0o440,32*1024,None)?;let l=validate_launch(&launch,&selected)?;
        need(Stamp::from(&selection_file.file.checked_metadata()?)?==l.selection.physical)?;
        let launcher_path=&l.producer.source.path;
        let(producer_file,_)=Held::open(launcher_path,0,0o444,128*1024,Some(LAUNCHER))?;
        need(Stamp::from(&producer_file.file.checked_metadata()?)?==l.producer.source.physical)?;
        let(plan_file,plan)=Held::open(LAUNCH_PLAN,0,0o444,SMALL,Some(&l.producer.plan.sha256))?;
        need(Stamp::from(&plan_file.file.checked_metadata()?)?==l.producer.plan.physical)?;
        let launch_plan:LaunchPlan=decode(&plan,SMALL)?;
        need(launch_plan.schema_version==1&&launch_plan.profile=="finite_root_registry_worker_launcher_v2"
            &&launch_plan.producer.sha256==LAUNCHER&&launch_plan.producer.size_bytes==l.producer.source.size_bytes
            &&launch_plan.selection.path==p::WORKER_SELECTION_PATH&&launch_plan.selection.sha256==selected.sha256()
            &&launch_plan.selection.size_bytes==selected.raw().len()as u64
            &&launch_plan.parents.private.uid==0&&launch_plan.parents.private.gid==0&&launch_plan.parents.private.mode==0o700
            &&launch_plan.parents.public.uid==0&&launch_plan.parents.public.gid==11001&&launch_plan.parents.public.mode==0o710)?;
        let now=monotonic()?;need(now>=l.observation.monotonic_ns&&now<l.observation.preparation_deadline_monotonic_ns)?;
        let preparation_left=Duration::from_nanos(l.observation.preparation_deadline_monotonic_ns-now);
        let release_end=deadline.min(Instant::now()+preparation_left);
        let started=l.observation.preparation_deadline_monotonic_ns.checked_sub(d.bounds.preparation_seconds*1_000_000_000).ok_or_else(refused)?;
        let total_end=started.checked_add(d.bounds.total_seconds*1_000_000_000).ok_or_else(refused)?;
        need(now<total_end)?;let end=Instant::now()+Duration::from_nanos(total_end-now);
        let ancestry=Ancestry::hold(Path::new(&l.socket.path))?;
        let socket_fd=OpenOptions::new().read(true).custom_flags(libc::O_PATH|libc::O_NOFOLLOW|libc::O_CLOEXEC)
            .open(&l.socket.path).map_err(|_|refused())?;
        socket_check(&l.socket,&socket_fd)?;
        // PrivateNetwork separates /proc/net/unix visibility. Never enter the
        // root worker's netns or invent a native observation of its kernel row.
        // Other-netns FD/row attribution is the held qualified root producer's
        // scope; the actual peer, pidfd/start and socket inode are checked here.
        let same_netns=l.worker.namespaces.get("net")==d.owner.namespaces.get("net");
        let listener_observation=if same_netns{listener(&l.socket)?;"native_netns_listener_row"}
            else{"qualified_root_launch_listener_row_other_netns"};
        let parent=fs::symlink_metadata(Path::new(&l.socket.path).parent().ok_or_else(refused)?).map_err(|_|refused())?;
        need(p::DirectoryPin{dev:parent.dev(),ino:parent.ino(),uid:parent.uid()as u64,gid:parent.gid()as u64,mode:(parent.mode()&0o7777)as u64}==d.directories["socket"])?;
        let life=Life::open(l.worker.pid,l.worker.start_ticks)?;
        let stream=connect(&l.socket.path,release_end)?;
        peer(stream.as_raw_fd(),l.worker.pid,0,0)?;life.check()?;socket_check(&l.socket,&socket_fd)?;
        let custody=Arc::new(Custody{files:vec![config_file,release_file,selection_file,launch_file,producer_file,plan_file],
            socket:l.socket.clone(),socket_fd,ancestry,life,deadline:release_end});custody.check()?;
        let mut received=vec![];let hello=frame(stream.as_raw_fd(),p::REQUEST_MAX,release_end,&mut received)?;
        let checked=p::parse_hello(&hello,&selected,&l.worker)?;let prepare=p::encode_prepare(&selected,&checked,&context)?;
        let mut sent=0;send(stream.as_raw_fd(),&p::encode_frame(&prepare,p::REQUEST_MAX)?,release_end,&mut sent)?;
        let mut received=vec![];let prepared=frame(stream.as_raw_fd(),p::REQUEST_MAX,release_end,&mut received)?;
        let checked_prepared=p::parse_prepared(&prepared,&selected,&checked,&context,wall()?)?;custody.check()?;
        let original=record(&Preparation{schema_version:1,profile:PREPARATION.into(),config:raw(&config),release:raw(&release),
            selection:raw(&selection),launch:raw(&launch),hello:raw(&hello),prepare:raw(&prepare),prepared:raw(&prepared),
            context,listener_observation:listener_observation.into(),expected_owner_executable_sha256:owner_executable.into(),observed_monotonic_ns:now})?;
        need(original.len()<=1024*1024)?;
        Ok(Self{stream,custody,selected,prepared:checked_prepared,original,end,response_limit})
    }
    pub(super) fn original(&self)->&[u8]{&self.original}
    pub(super) fn context(&self)->&p::Context{self.prepared.context()}
    // Root V3 PREPARED.json body hash, already validated by parse_prepared.
    // It is NOT the native Preparation wrapper/archive hash used by StartOrigin.
    pub(super) fn worker_prepared_body_sha256(&self)->&str{self.prepared.preparation_sha256()}
    pub(super) fn operation(&self)->&str{&self.selected.document().operation_id}
    pub(super) fn selection_sha256(&self)->&str{self.selected.sha256()}
    pub(super) fn lease(&self)->StartLease{StartLease{held:self.custody.clone()}}
    pub(super) fn check(&self)->Result<(),LabError>{self.custody.check()?;peer(self.stream.as_raw_fd(),self.prepared.worker().pid,0,0)}
    // Private child seam: parent calls this only after its actual fresh commit.
    // A partial write consumes self. All failures become an owned Unknown proof;
    // no second stream, reconnect, receipt retry or renewed deadline exists.
    pub(super) fn release(self,consumed:&crate::Receipt,archives:&ArchiveStore,verified:&VerifiedRegistryCommand)->Result<Reference,LabError>{
        self.finish(consumed,archives,verified)
    }
    fn finish(self,consumed:&crate::Receipt,archives:&ArchiveStore,verified:&VerifiedRegistryCommand)->Result<Reference,LabError>{
        let mut release=vec![];let mut sent=0;let mut received=vec![];let mut body=vec![];let mut trailing=vec![];
        let mut classification="transport_unknown";
        let mut phase="source_or_preparation";
        let attempt=(||->Result<(),LabError>{verified.check_before_release()?;self.check()?;phase="prepare_release";
            let consumption=p::Consumption{command_id:consumed.command_id.clone(),request_hash:consumed.request_hash.clone(),sequence:consumed.sequence,head:consumed.head.clone()};
            self.selected.check_wall_time(wall()?)?;
            release=p::encode_release(&self.prepared,&consumption,wall()?)?;
            // The acknowledged consumption already exists; retain its exact
            // release bytes durably before the first possibly partial write.
            let _=retain_wire(archives,&release,p::REQUEST_MAX)?;
            phase="post_archive_check";self.check()?;
            let gate=FirstRelease{verified,selected:&self.selected,prepared:&self.prepared,consumption,archived_body:&release};
            let written=send_release(self.stream.as_raw_fd(),self.custody.deadline,&mut sent,&gate);
            if sent>0{phase="release_write";}written?;
            phase="result_frame";
            body=frame(self.stream.as_raw_fd(),p::response_limit(self.response_limit)?,self.end,&mut received)?;
            phase="result_eof";
            eof_original(self.stream.as_raw_fd(),self.end,&mut trailing)?;
            phase="validate_result";
            let r=p::parse_release(&release,&self.prepared)?;
            let final_record=p::parse_final(&body,&self.selected,&self.prepared,&r,self.response_limit)?;
            classification=match final_record{p::UntrustedFinal::Transfer{..}=>"authenticated_transfer_result",
                p::UntrustedFinal::Withheld{..}=>"authenticated_withheld_result"};phase="complete";Ok(())})();
        let _=attempt; // No exception text, arguments, credentials or OS paths.
        let archive=|bytes:&[u8]|retain_wire(archives,bytes,p::RESPONSE_MAX+4);
        let manifest=ResultManifest{schema_version:1,profile:REPORT.into(),preparation_sha256:registry_policy::hash(&self.original),
            consumed:consumed.clone(),classification:classification.into(),phase:phase.into(),release:archive(&release)?,release_frame_bytes_written:sent as u64,
            received_frame:archive(&received)?,final_body:archive(&body)?,trailing_byte:archive(&trailing)?,response_limit:self.response_limit,
            publication_accepted:false,readback_required:true,automatic_retry:false};
        let raw=record(&manifest)?;need(raw.len()as u64<=self.response_limit)?;archive(&raw)
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultManifest{schema_version:u32,profile:String,preparation_sha256:String,consumed:crate::Receipt,
    classification:String,phase:String,release:Reference,release_frame_bytes_written:u64,received_frame:Reference,final_body:Reference,
    trailing_byte:Reference,response_limit:u64,publication_accepted:bool,readback_required:bool,automatic_retry:bool}
fn retain_wire(archives:&ArchiveStore,bytes:&[u8],max:usize)->Result<Reference,LabError>{need(bytes.len()<=max)?;
    let r=archives.put(bytes).map_err(storage)?;Ok(Reference{sha256:r.sha256,size_bytes:r.bytes})}
pub(super) fn verify_preparation(raw:&[u8],context:&p::Context,config_sha:&str,release_sha:&str,
    expected_owner:&str,target:&p::Target,declaration:&lab_core::admin_registry::Declaration,maximum_seconds:u32)->Result<(),LabError>{
    let o:Preparation=decode(raw,1024*1024)?;need(o.schema_version==1&&o.profile==PREPARATION&&o.context==*context
        &&o.expected_owner_executable_sha256==expected_owner&&o.observed_monotonic_ns>0)?;
    descriptors(&o.config.bytes(32*1024)?,&o.release.bytes(32*1024)?,config_sha,release_sha,false)?;
    let s=p::parse_worker_selection(&o.selection.bytes(SMALL)?)?;context.validate_for(&s)?;
    matches_operation(s.document(),target,declaration,maximum_seconds)?;
    need(s.document().owner.executable.sha256==expected_owner&&s.document().target.target()==*target)?;let l=validate_launch(&o.launch.bytes(32*1024)?,&s)?;
    let scope=if l.worker.namespaces.get("net")==s.document().owner.namespaces.get("net"){"native_netns_listener_row"}
        else{"qualified_root_launch_listener_row_other_netns"};need(o.listener_observation==scope)?;
    let h=p::parse_hello(&o.hello.bytes(p::REQUEST_MAX)?,&s,&l.worker)?;
    need(o.prepare.bytes(p::REQUEST_MAX)?==p::encode_prepare(&s,&h,context)?)?;
    p::parse_prepared(&o.prepared.bytes(p::REQUEST_MAX)?,&s,&h,context,l.observation.unix_seconds)?;Ok(())
}
pub(super) fn preparation_bindings(raw:&[u8])->Result<(String,String,p::Context),LabError>{
    let o:Preparation=decode(raw,1024*1024)?;let s=p::parse_worker_selection(&o.selection.bytes(SMALL)?)?;
    Ok((s.document().operation_id.clone(),s.sha256().into(),o.context))
}
pub(super) fn verify_result(raw:&[u8],preparation:&[u8],consumed:&crate::Receipt,archives:&ArchiveStore,expected_response_limit:u64)->Result<(),LabError>{
    let r:ResultManifest=decode(raw,SMALL)?;let o:Preparation=decode(preparation,1024*1024)?;
    need(r.schema_version==1&&r.profile==REPORT&&r.preparation_sha256==registry_policy::hash(preparation)&&r.consumed==*consumed
        &&!r.publication_accepted&&r.readback_required&&!r.automatic_retry&&r.response_limit==expected_response_limit
        &&raw.len()as u64<=r.response_limit)?;
    p::response_limit(r.response_limit)?;
    need(["withheld_before_release","source_or_preparation","prepare_release","release_write","post_archive_check","result_frame","result_eof","validate_result","complete"].contains(&r.phase.as_str()))?;
    let read=|r:&Reference,max:usize|->Result<Vec<u8>,LabError>{lab_core::validate_digest(&r.sha256)?;need(r.size_bytes<=max as u64)?;
        let raw=archives.read(&r.sha256).map_err(storage)?;need(raw.len()as u64==r.size_bytes&&registry_policy::hash(&raw)==r.sha256)?;Ok(raw)};
    let release=read(&r.release,p::REQUEST_MAX)?;let received=read(&r.received_frame,p::RESPONSE_MAX+4)?;let body=read(&r.final_body,p::RESPONSE_MAX)?;
    let trailing=read(&r.trailing_byte,1)?;
    need(r.release_frame_bytes_written<=release.len()as u64+4)?;
    let s=p::parse_worker_selection(&o.selection.bytes(SMALL)?)?;let l=validate_launch(&o.launch.bytes(32*1024)?,&s)?;
    let h=p::parse_hello(&o.hello.bytes(p::REQUEST_MAX)?,&s,&l.worker)?;
    let prepared=p::parse_prepared(&o.prepared.bytes(p::REQUEST_MAX)?,&s,&h,&o.context,l.observation.unix_seconds)?;
    if release.is_empty(){need(r.release_frame_bytes_written==0)?;}else{
        let checked=p::parse_release(&release,&prepared)?;
        need(checked.consumption()==&p::Consumption{command_id:consumed.command_id.clone(),request_hash:consumed.request_hash.clone(),sequence:consumed.sequence,head:consumed.head.clone()})?;
    }
    if r.classification=="transport_unknown"{need(r.phase!="complete")?;return Ok(());}
    need(r.phase=="complete")?;
    need(trailing.is_empty()&&r.release_frame_bytes_written==release.len()as u64+4&&p::decode_exact_frame(&received,p::response_limit(r.response_limit)?)?==body)?;
    let release=p::parse_release(&release,&prepared)?;
    need(release.consumption()==&p::Consumption{command_id:consumed.command_id.clone(),request_hash:consumed.request_hash.clone(),sequence:consumed.sequence,head:consumed.head.clone()})?;
    let parsed=p::parse_final(&body,&s,&prepared,&release,r.response_limit)?;
    need(matches!((r.classification.as_str(),parsed),("authenticated_transfer_result",p::UntrustedFinal::Transfer{..})
        |("authenticated_withheld_result",p::UntrustedFinal::Withheld{..})))
}

#[cfg(all(test, target_os = "linux"))]
#[path="registry_channel_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path="registry_channel_prewrite_tests.rs"]
mod prewrite_tests;
