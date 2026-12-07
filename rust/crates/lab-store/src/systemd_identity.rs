//! Selected systemd startup property custody and Linux pidfd lifetime checks.
//! Fixed name-owner method observations are joined to selected local bus and
//! pidfd custody. No enrollment, SDK-origin, spending or send authority is
//! constructed here. Runtime/source promotion is a separately qualified layer.
//! Queries run outside Store. File hashing is byte-bounded local I/O; it is
//! not a hard filesystem/RSS quota. The process/deadline bounds are separate.
use lab_core::LabError;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap,BTreeSet},fmt,
    fs::{self,File,Metadata,OpenOptions},io::{Read,ErrorKind},
    os::{fd::{AsRawFd,FromRawFd,OwnedFd},unix::{fs::{MetadataExt,OpenOptionsExt,FileTypeExt},process::CommandExt}},
    path::{Component,Path,PathBuf},process::{Child,ChildStdout,ChildStderr,Command,ExitStatus,Stdio},
    sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}},time::{Duration,Instant},
};

pub const PROFILE:&str="selected_systemd_startup_custody_v2";
pub const FILE_POLICY:&str="root_admin_exact_hash_no_group_other_write_v2";
const BUSCTL:&str="/usr/bin/busctl";
const BUS_SOCKET:&str="/run/dbus/system_bus_socket";
const STDOUT_LIMIT:usize=32*1024;
const STDERR_LIMIT:usize=4*1024;
const CALL_TIME:Duration=Duration::from_secs(5);
const TOTAL_TIME:Duration=Duration::from_secs(30);
const CLEANUP_TIME:Duration=Duration::from_secs(1);
fn invalid(s:&str)->LabError{LabError::Invalid(s.into())}

/// Selected configuration metadata, never a returned observation or authority.
#[derive(Clone,PartialEq,Eq)]
pub struct FilePin {path:PathBuf,sha256:String}
impl FilePin {
    pub fn new(path:&Path,sha256:&str)->Result<Self,LabError>{
        absolute(path)?;lab_core::validate_digest(sha256)?;
        Ok(Self{path:path.into(),sha256:sha256.into()})
    }
}
#[derive(Clone,Copy,PartialEq,Eq)]
pub enum ServiceRole {Daemon,Sidecar}
#[derive(Clone,Copy)]
pub enum ExpectedPhase {
    SidecarPreReadySelf,SidecarReady,NativeSidecarReady,DaemonReadySelf,DaemonReadyPeer(u32),
}
/// No template, alias, transient unit, extra command or property selector.
pub struct SelectedUnit {
    role:ServiceRole,name:String,fragment:FilePin,drop_ins:Vec<FilePin>,
    executable:FilePin,argv:Vec<String>,user:String,group:String,
}
impl SelectedUnit {
    pub fn new(role:ServiceRole,name:&str,fragment:FilePin,drop_ins:Vec<FilePin>,
        executable:FilePin,argv:Vec<String>,user:&str,group:&str)->Result<Self,LabError>{
        if name.len()>128||!name.ends_with(".service")||name.len()<=8
            ||!name.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'|b'.'))
            ||fragment.path.file_name().and_then(|s|s.to_str())!=Some(name)
            ||drop_ins.len()>8||argv.is_empty()||argv.len()>32
            ||argv.iter().any(|s|s.is_empty()||s.len()>4096||s.contains('\0'))
            ||argv.iter().map(String::len).sum::<usize>()>16*1024
            ||argv[0]!=executable.path.to_str().ok_or_else(||invalid("selected executable path encoding"))?
            ||!account_name(user)||!account_name(group)
        {return Err(invalid("selected systemd unit shape"));}
        let parent=fragment.path.parent().ok_or_else(||invalid("selected unit parent"))?;
        let expected=parent.join(format!("{name}.d"));let mut paths=BTreeSet::new();
        for pin in &drop_ins{
            if pin.path.parent()!=Some(expected.as_path())
                ||pin.path.extension().and_then(|s|s.to_str())!=Some("conf")
                ||!paths.insert(pin.path.clone())
            {return Err(invalid("selected systemd drop-in shape"));}
        }
        Ok(Self{role,name:name.into(),fragment,drop_ins,executable,argv,user:user.into(),group:group.into()})
    }
}
fn account_name(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'))}
fn absolute(path:&Path)->Result<(),LabError>{
    if !path.is_absolute()||path.to_str().is_none()||path.as_os_str().len()>4096
        ||path.components().skip(1).any(|c|!matches!(c,Component::Normal(_)))
    {return Err(invalid("selected absolute path"));}Ok(())
}
#[derive(Clone,PartialEq,Eq)]
struct Identity {dev:u64,ino:u64,uid:u32,gid:u32,mode:u32,links:u64,size:u64,mtime:i64,mtime_ns:i64,ctime:i64,ctime_ns:i64}
impl Identity {
    fn from(m:&Metadata)->Self{Self{dev:m.dev(),ino:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode(),links:m.nlink(),size:m.len(),mtime:m.mtime(),mtime_ns:m.mtime_nsec(),ctime:m.ctime(),ctime_ns:m.ctime_nsec()}}
}
pub(crate) struct RootFile {pin:FilePin,file:File,identity:Identity}
impl RootFile {
    pub(crate) fn inspect(pin:FilePin,maximum:u64,executable:bool)->Result<Self,LabError>{
        Self::inspect_policy(pin,maximum,executable,false)
    }
    /// Full immutable release membership may include exact empty files. This
    /// source-only path never weakens positive-length controls or executables.
    pub(crate) fn inspect_immutable_source(pin:FilePin,maximum:u64)->Result<Self,LabError>{
        Self::inspect_policy(pin,maximum,false,true)
    }
    fn inspect_policy(pin:FilePin,maximum:u64,executable:bool,immutable_source:bool)->Result<Self,LabError>{
        absolute(&pin.path)?;
        let mut current=PathBuf::from("/");
        for part in pin.path.components().skip(1){
            let Component::Normal(part)=part else{return Err(invalid("selected path component"));};current.push(part);
            let m=fs::symlink_metadata(&current).map_err(|_|invalid("selected path unavailable"))?;
            let sticky=m.uid()==0&&m.mode()&0o1000!=0;
            if m.file_type().is_symlink()||m.uid()!=0||m.is_dir()&&m.mode()&0o022!=0&&!sticky{
                return Err(invalid("selected root path custody"));
            }
        }
        let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)
            .open(&pin.path).map_err(|_|invalid("selected file unavailable"))?;
        let m=file.metadata().map_err(|_|invalid("selected file stat"))?;
        if !m.is_file()||m.uid()!=0||m.nlink()!=1||m.len()==0&&!immutable_source||m.len()>maximum
            ||m.mode()&0o022!=0||m.mode()&0o6000!=0||executable&&m.mode()&0o111==0
            ||immutable_source&&m.mode()&0o222!=0
        {return Err(invalid("selected root file policy"));}
        let identity=Identity::from(&m);let mut bytes=Vec::new();
        file.by_ref().take(maximum+1).read_to_end(&mut bytes).map_err(|_|invalid("selected file read"))?;
        if bytes.len() as u64!=m.len()||sagrada_lab::sha256(&bytes)!=pin.sha256
            ||Identity::from(&file.metadata().map_err(|_|invalid("selected file stat"))?)!=identity
        {return Err(invalid("selected file hash or identity changed"));}
        Ok(Self{pin,file,identity})
    }
    pub(crate) fn check(&self)->Result<(),LabError>{
        let held=self.file.metadata().map_err(|_|invalid("held selected file unavailable"))?;
        let path=fs::symlink_metadata(&self.pin.path).map_err(|_|invalid("selected file path unavailable"))?;
        if path.file_type().is_symlink()||Identity::from(&held)!=self.identity||Identity::from(&path)!=self.identity{
            return Err(invalid("selected file identity changed"));
        }Ok(())
    }
    /// Actual metadata of the still-held, still-named descriptor. Consumers
    /// must not attribute an earlier path observation to a subsequently held file.
    pub(crate) fn checked_metadata(&self)->Result<Metadata,LabError>{
        self.check()?;
        let metadata=self.file.metadata().map_err(|_|invalid("held selected file stat"))?;
        if Identity::from(&metadata)!=self.identity{return Err(invalid("held selected file identity changed"));}
        self.check()?;
        Ok(metadata)
    }
    /// Read from the held descriptor without adopting a replacement path or
    /// disturbing the descriptor offset. This is custody, never send authority.
    pub(crate) fn original(&self,maximum:usize)->Result<Vec<u8>,LabError>{
        use std::os::unix::fs::FileExt;
        self.check()?;
        if self.identity.size>maximum as u64{return Err(invalid("held selected original bound"));}
        let mut raw=vec![0;self.identity.size as usize];let mut offset=0;
        while offset<raw.len(){let n=self.file.read_at(&mut raw[offset..],offset as u64).map_err(|_|invalid("held selected original read"))?;if n==0{return Err(invalid("held selected original truncated"));}offset+=n;}
        self.check()?;
        if sagrada_lab::sha256(&raw)!=self.pin.sha256{return Err(invalid("held selected original hash changed"));}Ok(raw)
    }
}

/// Exact metadata pins acquired by separate host qualification. No path input
/// exists: roles are /run, /run/dbus and the fixed system-bus socket only.
#[derive(Clone)]
pub struct BusPathPin {dev:u64,ino:u64,uid:u32,gid:u32,mode:u32}
impl BusPathPin {
    pub fn new(dev:u64,ino:u64,uid:u32,gid:u32,mode:u32)->Result<Self,LabError>{
        if ino==0||mode>0o7777{return Err(invalid("selected bus path pin"));}
        Ok(Self{dev,ino,uid,gid,mode})
    }
    fn matches(&self,m:&Metadata)->bool{(self.dev,self.ino,self.uid,self.gid,self.mode)==(m.dev(),m.ino(),m.uid(),m.gid(),m.mode()&0o7777)}
}
pub struct SelectedBusCustody {run:BusPathPin,directory:BusPathPin,socket:BusPathPin,pid:i32,uid:u32,gid:u32}
impl SelectedBusCustody {
    pub fn new(run:BusPathPin,directory:BusPathPin,socket:BusPathPin,pid:u32,uid:u32,gid:u32)->Result<Self,LabError>{
        if pid==0||pid>i32::MAX as u32{return Err(invalid("selected bus peer PID"));}
        Ok(Self{run,directory,socket,pid:pid as i32,uid,gid})
    }
    fn check_paths(&self)->Result<(),LabError>{
        for (path,pin,socket) in [("/run",&self.run,false),("/run/dbus",&self.directory,false),(BUS_SOCKET,&self.socket,true)]{
            let m=fs::symlink_metadata(path).map_err(|_|invalid("selected local bus path unavailable"))?;
            if m.file_type().is_symlink()||!pin.matches(&m)||(socket&&!m.file_type().is_socket())||(!socket&&(!m.is_dir()||m.mode()&0o022!=0)){
                return Err(invalid("selected local bus path differs"));
            }
        }Ok(())
    }
}

pub struct Cancellation {cancelled:AtomicBool}
impl Cancellation {
    pub fn new()->Self{Self{cancelled:AtomicBool::new(false)}}
    pub fn cancel(&self){self.cancelled.store(true,Ordering::SeqCst);}
    /// Read-only cancellation state for the fixed startup composition. This
    /// does not observe a process, retry a request or perform cleanup.
    pub fn is_cancelled(&self)->bool{self.requested()}
    fn requested(&self)->bool{self.cancelled.load(Ordering::SeqCst)}
}
impl Default for Cancellation {fn default()->Self{Self::new()}}

#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
enum Property {Id,Names,LoadState,ActiveState,SubState,FragmentPath,DropInPaths,Transient,InvocationId,MainPid,ExecStart,User,Group,Type}
const PROPERTIES:[Property;14]=[Property::Id,Property::Names,Property::LoadState,Property::ActiveState,Property::SubState,
    Property::FragmentPath,Property::DropInPaths,Property::Transient,Property::InvocationId,Property::MainPid,
    Property::ExecStart,Property::User,Property::Group,Property::Type];
impl Property {
    fn name(self)->&'static str{match self{Self::Id=>"Id",Self::Names=>"Names",Self::LoadState=>"LoadState",Self::ActiveState=>"ActiveState",Self::SubState=>"SubState",Self::FragmentPath=>"FragmentPath",Self::DropInPaths=>"DropInPaths",Self::Transient=>"Transient",Self::InvocationId=>"InvocationID",Self::MainPid=>"MainPID",Self::ExecStart=>"ExecStart",Self::User=>"User",Self::Group=>"Group",Self::Type=>"Type"}}
    fn interface(self)->&'static str{match self{Self::MainPid|Self::ExecStart|Self::User|Self::Group|Self::Type=>"org.freedesktop.systemd1.Service",_=>"org.freedesktop.systemd1.Unit"}}
    fn signature(self)->&'static str{match self{Self::Names|Self::DropInPaths=>"as",Self::Transient=>"b",Self::InvocationId=>"ay",Self::MainPid=>"u",Self::ExecStart=>"a(sasbttttuii)",_=>"s"}}
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum NameOwnerMethod {ProcessId,UserId}
const NAME_OWNER_METHODS:[NameOwnerMethod;2]=[NameOwnerMethod::ProcessId,NameOwnerMethod::UserId];
impl NameOwnerMethod {
    fn name(self)->&'static str{match self{Self::ProcessId=>"GetConnectionUnixProcessID",Self::UserId=>"GetConnectionUnixUser"}}
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Query {Property(Property),NameOwner(NameOwnerMethod)}
impl Query {
    fn name(self)->&'static str{match self{Self::Property(p)=>p.name(),Self::NameOwner(m)=>m.name()}}
    fn kind(self)->&'static str{match self{Self::Property(_)=>"property",Self::NameOwner(_)=>"name_owner_method"}}
}
/// Complete or explicitly partial process output. Raw stdout/stderr are private
/// originals; no Debug/Serialize implementation or public error interpolation.
pub struct PrivatePropertyOriginal {query:Query,stdout:Vec<u8>,stderr:Vec<u8>,exit_code:Option<i32>,complete:bool,child_reaped:bool}
impl PrivatePropertyOriginal {
    /// Retained operation name; existing property names keep their spelling.
    pub fn property(&self)->&'static str{self.query.name()}
    pub fn operation_kind(&self)->&'static str{self.query.kind()}
    pub fn stdout(&self)->&[u8]{&self.stdout}
    pub fn stderr(&self)->&[u8]{&self.stderr}
    pub fn exit_code(&self)->Option<i32>{self.exit_code}
    pub fn complete(&self)->bool{self.complete}
    pub fn child_reaped(&self)->bool{self.child_reaped}
}

/// Borrowed historical bytes/metadata only. Public construction supplies no
/// manager origin, current process custody, enrollment or effect authority.
/// Deliberately no Debug, Clone, Deserialize or raw serialization.
pub struct RetainedManagerOriginal<'a> {
    pub operation_kind:&'a str,
    pub operation_name:&'a str,
    pub stdout:&'a [u8],
    pub stderr:&'a [u8],
    pub exit_code:Option<i32>,
    pub complete:bool,
    pub child_reaped:bool,
}
pub struct ObservationError {code:&'static str,originals:Vec<PrivatePropertyOriginal>,cleanup_pending:Option<bool>}
impl ObservationError {
    pub fn diagnostic_code(&self)->&'static str{self.code}
    pub fn private_originals(&self)->&[PrivatePropertyOriginal]{&self.originals}
    /// None means the reader is busy and its cleanup state was not inspected.
    pub fn cleanup_pending(&self)->Option<bool>{self.cleanup_pending}
}
impl fmt::Display for ObservationError {fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"systemd startup observation refused ({})",self.code)}}
impl fmt::Debug for ObservationError {fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.debug_struct("ObservationError").field("code",&self.code).field("private_original_count",&self.originals.len()).field("cleanup_pending",&self.cleanup_pending).finish()}}
impl std::error::Error for ObservationError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {#[serde(rename="type")]signature:String,data:Value}
fn decode(property:Property,raw:&[u8])->Result<Value,&'static str>{
    if raw.is_empty()||raw.len()>STDOUT_LIMIT{return Err("property_output_bound");}
    let reply:Reply=serde_json::from_slice(raw).map_err(|_|"property_json")?;
    if reply.signature!=property.signature(){return Err("property_signature");}
    Ok(reply.data)
}
// busctl method replies use a tuple-like data array even for one return value.
// This codec must not accept the scalar data used by get-property MainPID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameOwnerReply {#[serde(rename="type")]signature:String,data:Value}
fn decode_name_owner(raw:&[u8])->Result<u32,&'static str>{
    if raw.is_empty()||raw.len()>STDOUT_LIMIT{return Err("name_owner_output_bound");}
    let reply:NameOwnerReply=serde_json::from_slice(raw).map_err(|_|"name_owner_json")?;
    if reply.signature!="u"{return Err("name_owner_signature");}
    let values=reply.data.as_array().filter(|a|a.len()==1).ok_or("name_owner_reply_shape")?;
    u32::try_from(values[0].as_u64().ok_or("name_owner_value")?).map_err(|_|"name_owner_value")
}
#[derive(Clone,Copy,PartialEq,Eq)]
struct NameOwner {pid:u32,uid:u32}
fn selected_name_owner(pid:u32,uid:u32)->Result<NameOwner,&'static str>{
    if pid!=1||uid!=0{return Err("systemd_name_owner_differs");}
    Ok(NameOwner{pid,uid})
}
fn verify_name_owner_pair(before:NameOwner,after:NameOwner)->Result<(),&'static str>{
    if before!=after{return Err("systemd_name_owner_changed");}
    selected_name_owner(before.pid,before.uid)?;Ok(())
}
fn observation_query_order()->Vec<Query>{
    NAME_OWNER_METHODS.into_iter().map(Query::NameOwner)
        .chain(PROPERTIES.into_iter().map(Query::Property))
        .chain(PROPERTIES.into_iter().map(Query::Property))
        .chain(NAME_OWNER_METHODS.into_iter().map(Query::NameOwner)).collect()
}
fn verify_original_order(originals:&[PrivatePropertyOriginal])->Result<(),&'static str>{
    if originals.iter().map(|o|o.query).eq(observation_query_order()) {Ok(())}else{Err("manager_original_order")}
}
fn string(v:&Value)->Result<&str,&'static str>{v.as_str().filter(|s|s.len()<=4096&&!s.contains('\0')).ok_or("property_string")}
fn strings(v:&Value,maximum:usize)->Result<Vec<String>,&'static str>{
    let a=v.as_array().filter(|a|a.len()<=maximum).ok_or("property_string_array")?;
    a.iter().map(|v|Ok(string(v)?.to_owned())).collect()
}
#[derive(Clone,PartialEq,Eq)]
struct StartRow {path:String,argv:Vec<String>,ignore_errors:bool,times:[u64;4],pid:u32,code:i32,status:i32}
fn start_row(v:&Value)->Result<StartRow,&'static str>{
    let rows=v.as_array().filter(|r|r.len()==1).ok_or("exec_start_rows")?;
    let r=rows[0].as_array().filter(|r|r.len()==10).ok_or("exec_start_fields")?;
    let path=string(&r[0])?.into();let argv=strings(&r[1],32)?;
    let ignore_errors=r[2].as_bool().ok_or("exec_start_boolean")?;
    let mut times=[0;4];for (i,t) in times.iter_mut().enumerate(){*t=r[i+3].as_u64().ok_or("exec_start_timestamp")?;}
    let pid=u32::try_from(r[7].as_u64().ok_or("exec_start_pid")?).map_err(|_|"exec_start_pid")?;
    let code=i32::try_from(r[8].as_i64().ok_or("exec_start_code")?).map_err(|_|"exec_start_code")?;
    let status=i32::try_from(r[9].as_i64().ok_or("exec_start_status")?).map_err(|_|"exec_start_status")?;
    Ok(StartRow{path,argv,ignore_errors,times,pid,code,status})
}
#[derive(Clone,PartialEq,Eq)]
struct Snapshot {pid:u32,invocation:[u8;16],start:StartRow,active:String,sub:String}
fn normalize(v:&BTreeMap<Property,Value>,selected:&SelectedUnit,phase:ExpectedPhase)->Result<Snapshot,&'static str>{
    let get=|p|v.get(&p).ok_or("missing_property");
    if string(get(Property::Id)?)?!=selected.name||strings(get(Property::Names)?,8)?!=vec![selected.name.clone()]
        ||string(get(Property::LoadState)?)?!="loaded"||get(Property::Transient)?.as_bool()!=Some(false)
        ||string(get(Property::FragmentPath)?)?!=selected.fragment.path.to_str().ok_or("fragment_path_encoding")?
        ||strings(get(Property::DropInPaths)?,8)?!=selected.drop_ins.iter().map(|p|p.path.to_str().unwrap_or("").to_owned()).collect::<Vec<_>>()
        ||string(get(Property::User)?)?!=selected.user||string(get(Property::Group)?)?!=selected.group
    {return Err("selected_unit_binding");}
    let pid=u32::try_from(get(Property::MainPid)?.as_u64().ok_or("main_pid_type")?).map_err(|_|"main_pid_type")?;
    if pid==0||pid>i32::MAX as u32{return Err("main_pid_type");}
    let a=get(Property::InvocationId)?.as_array().filter(|a|a.len()==16).ok_or("invocation_length")?;
    let mut invocation=[0;16];for (i,x) in a.iter().enumerate(){invocation[i]=u8::try_from(x.as_u64().ok_or("invocation_byte")?).map_err(|_|"invocation_byte")?;}
    if invocation.iter().all(|x|*x==0){return Err("invocation_zero");}
    let start=start_row(get(Property::ExecStart)?)?;
    if start.path!=selected.executable.path.to_str().ok_or("exec_path_encoding")?||start.argv!=selected.argv||start.ignore_errors||start.pid!=pid{return Err("exec_start_binding");}
    let active=string(get(Property::ActiveState)?)?.to_owned();let sub=string(get(Property::SubState)?)?.to_owned();
    let kind=string(get(Property::Type)?)?;
    let allowed=match phase{
        ExpectedPhase::SidecarPreReadySelf=>selected.role==ServiceRole::Sidecar&&pid==std::process::id()&&kind=="notify"&&active=="activating"&&sub=="start",
        ExpectedPhase::SidecarReady=>selected.role==ServiceRole::Sidecar&&kind=="notify"&&active=="active"&&sub=="running",
        ExpectedPhase::NativeSidecarReady=>selected.role==ServiceRole::Sidecar&&kind=="exec"&&active=="active"&&sub=="running",
        ExpectedPhase::DaemonReadySelf=>selected.role==ServiceRole::Daemon&&pid==std::process::id()&&kind=="exec"&&active=="active"&&sub=="running",
        ExpectedPhase::DaemonReadyPeer(peer)=>selected.role==ServiceRole::Daemon&&peer>0&&pid==peer&&kind=="exec"&&active=="active"&&sub=="running",
    };
    if !allowed{return Err("selected_phase");}Ok(Snapshot{pid,invocation,start,active,sub})
}

/// Pure retained-record verification, including both complete ordered snapshots
/// and their bracketing fixed manager-name-owner observations. This never opens
/// files/pidfds, queries a manager, reads a clock or constructs ObservedUnit.
/// Success describes the supplied historical bytes, never current authority.
pub fn verify_retained_launch(
    selected:&SelectedUnit,
    expected_pid:u32,
    expected_invocation:&[u8;16],
    originals:&[RetainedManagerOriginal<'_>],
)->Result<(),LabError>{
    if expected_pid==0 || expected_pid>i32::MAX as u32 || expected_invocation.iter().all(|v|*v==0){
        return Err(invalid("retained systemd launch expectation"));
    }
    let order=observation_query_order();
    if originals.len()!=order.len(){return Err(invalid("retained manager original order"));}
    let mut owners=Vec::with_capacity(4);
    let mut snapshots:[BTreeMap<Property,Value>;2]=[BTreeMap::new(),BTreeMap::new()];
    for (index,(original,query)) in originals.iter().zip(order).enumerate(){
        if original.operation_kind!=query.kind() || original.operation_name!=query.name(){
            return Err(invalid("retained manager original order"));
        }
        if original.stdout.is_empty() || original.stdout.len()>STDOUT_LIMIT
            || original.stderr.len()>STDERR_LIMIT || !original.stderr.is_empty()
            || original.exit_code!=Some(0) || !original.complete || !original.child_reaped
        {return Err(invalid("retained manager original incomplete or unsuccessful"));}
        match query{
            Query::NameOwner(_)=>owners.push(decode_name_owner(original.stdout).map_err(invalid)?),
            Query::Property(property)=>{
                let snapshot=if index<2+PROPERTIES.len(){0}else{1};
                snapshots[snapshot].insert(property,decode(property,original.stdout).map_err(invalid)?);
            },
        }
    }
    if owners.len()!=4{return Err(invalid("retained manager name-owner count"));}
    let before=selected_name_owner(owners[0],owners[1]).map_err(invalid)?;
    verify_name_owner_pair(before,NameOwner{pid:owners[2],uid:owners[3]}).map_err(invalid)?;
    let phase=match selected.role{
        ServiceRole::Sidecar=>ExpectedPhase::SidecarReady,
        ServiceRole::Daemon=>ExpectedPhase::DaemonReadyPeer(expected_pid),
    };
    let first=normalize(&snapshots[0],selected,phase).map_err(invalid)?;
    let second=normalize(&snapshots[1],selected,phase).map_err(invalid)?;
    if first!=second || first.pid!=expected_pid || first.invocation!=*expected_invocation{
        return Err(invalid("retained systemd launch binding differs"));
    }
    Ok(())
}

pub(crate) struct PidLifetime {fd:OwnedFd,pid:u32}
impl PidLifetime {
    pub(crate) fn open(pid:u32)->Result<Self,LabError>{
        #[cfg(not(target_os="linux"))]
        {let _=pid;return Err(invalid("systemd pidfd custody requires Linux"));}
        #[cfg(target_os="linux")]
        {
            if pid==0||pid>i32::MAX as u32{return Err(invalid("selected pidfd PID"));}
            let raw=unsafe{libc::syscall(libc::SYS_pidfd_open,pid,0)};
            if raw<0{return Err(invalid("selected pidfd unavailable"));}
            let fd=unsafe{OwnedFd::from_raw_fd(raw as i32)};
            let flags=unsafe{libc::fcntl(fd.as_raw_fd(),libc::F_GETFD)};
            if flags<0||unsafe{libc::fcntl(fd.as_raw_fd(),libc::F_SETFD,flags|libc::FD_CLOEXEC)}<0{return Err(invalid("selected pidfd flags"));}
            let result=Self{fd,pid};result.check()?;Ok(result)
        }
    }
    pub(crate) fn check(&self)->Result<(),LabError>{
        let mut p=libc::pollfd{fd:self.fd.as_raw_fd(),events:libc::POLLIN,revents:0};
        let ready=unsafe{libc::poll(&mut p,1,0)};
        if ready!=0||p.revents!=0{return Err(invalid("selected process lifetime ended or unavailable"));}
        let file=File::open(format!("/proc/self/fdinfo/{}",self.fd.as_raw_fd())).map_err(|_|invalid("selected pidfd info unavailable"))?;
        let mut raw=String::new();file.take(16*1024+1).read_to_string(&mut raw).map_err(|_|invalid("selected pidfd info"))?;
        if raw.len()>16*1024{return Err(invalid("selected pidfd info bound"));}
        let pids:Vec<_>=raw.lines().filter_map(|l|l.strip_prefix("Pid:")).collect();
        if pids.len()!=1||pids[0].trim().parse::<u32>().ok()!=Some(self.pid){return Err(invalid("selected pidfd namespace/PID differs"));}
        Ok(())
    }
}

struct ManagedChild {child:Child,out:Option<ChildStdout>,err:Option<ChildStderr>,stdout:Vec<u8>,stderr:Vec<u8>,status:Option<ExitStatus>,query:Query}
impl ManagedChild {
    fn original(&self,complete:bool)->PrivatePropertyOriginal{PrivatePropertyOriginal{query:self.query,stdout:self.stdout.clone(),stderr:self.stderr.clone(),exit_code:self.status.and_then(|s|s.code()),complete,child_reaped:self.status.is_some()}}
    fn reap(&mut self)->Result<(),&'static str>{if self.status.is_none(){self.status=self.child.try_wait().map_err(|_|"manager_wait")?;}Ok(())}
    fn signal_owned(&mut self){
        // Recheck exact ownership/terminal status before signaling. Never use
        // a cached/reaped PID or process-group ID for a later signal.
        if self.status.is_none(){
            match self.child.try_wait(){
                Ok(Some(status))=>self.status=Some(status),
                Ok(None)=>{unsafe{libc::kill(-(self.child.id() as i32),libc::SIGKILL);}
                    let _=self.child.kill();},
                Err(_)=>{},
            }
        }
    }
    fn pump(&mut self)->Result<(),&'static str>{
        drain(&mut self.out,&mut self.stdout,STDOUT_LIMIT)?;drain(&mut self.err,&mut self.stderr,STDERR_LIMIT)
    }
    fn closed(&self)->bool{self.out.is_none()&&self.err.is_none()}
    fn stop(&mut self)->bool{
        // A failed flag setup must not turn cleanup into a blocking pipe read.
        // Keep bounded prefixes only; a closed/unread pipe is never complete.
        if self.out.as_ref().is_some_and(|p|nonblocking(p.as_raw_fd()).is_err()){self.out.take();}
        if self.err.as_ref().is_some_and(|p|nonblocking(p.as_raw_fd()).is_err()){self.err.take();}
        self.signal_owned();let deadline=Instant::now()+CLEANUP_TIME;
        loop{
            let _=self.pump();if self.reap().is_ok()&&self.status.is_some(){self.out.take();self.err.take();return true;}
            if Instant::now()>=deadline{return false;}std::thread::sleep(Duration::from_millis(5));
        }
    }
}
fn drain<R:Read>(pipe:&mut Option<R>,bytes:&mut Vec<u8>,maximum:usize)->Result<(),&'static str>{
    let Some(reader)=pipe.as_mut() else{return Ok(());};
    loop{
        if bytes.len()>maximum{return Err("manager_output_bound");}
        let mut buffer=[0;4096];let amount=(maximum+1-bytes.len()).min(buffer.len());
        match reader.read(&mut buffer[..amount]){
            Ok(0)=>{pipe.take();return Ok(());},Ok(n)=>bytes.extend_from_slice(&buffer[..n]),
            Err(e) if e.kind()==ErrorKind::Interrupted=>continue,
            Err(e) if e.kind()==ErrorKind::WouldBlock=>return Ok(()),Err(_)=>return Err("manager_pipe_read"),
        }
    }
}
fn nonblocking(fd:i32)->Result<(),&'static str>{
    let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
    if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{return Err("manager_pipe_flags");}Ok(())
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum CleanupStatus {NothingPending,Reaped,StillPending}
struct RunnerState {pending:Option<ManagedChild>}
fn require_idle(state:&RunnerState)->Result<(),&'static str>{if state.pending.is_some(){Err("cleanup_pending")}else{Ok(())}}
fn cleanup_state(state:&mut RunnerState)->CleanupStatus{
    let Some(mut pending)=state.pending.take() else{return CleanupStatus::NothingPending;};
    if pending.stop(){CleanupStatus::Reaped}else{state.pending=Some(pending);CleanupStatus::StillPending}
}
struct PropertyFailure {code:&'static str,original:Option<PrivatePropertyOriginal>}
impl PropertyFailure {fn empty(code:&'static str)->Self{Self{code,original:None}}}

/// Fixed selected reader. Its observed bus peer need not be UID0 (normal bus
/// daemons may run as messagebus). It is checked independently of the fixed
/// systemd-name owner observations; the two process identities need not match.
pub struct FixedSystemdReader {reader:Arc<RootFile>,bus:SelectedBusCustody,bus_lifetime:Arc<PidLifetime>,state:Mutex<RunnerState>}
impl FixedSystemdReader {
    pub fn new(expected_busctl_sha256:&str,bus:SelectedBusCustody)->Result<Self,LabError>{
        if !cfg!(target_os="linux"){return Err(invalid("systemd startup custody requires Linux"));}
        let reader=Arc::new(RootFile::inspect(FilePin::new(Path::new(BUSCTL),expected_busctl_sha256)?,1024*1024,true)?);
        bus.check_paths()?;
        #[cfg(not(target_os="linux"))]
        {let _=(reader,bus);Err(invalid("systemd startup custody requires Linux"))}
        #[cfg(target_os="linux")]
        {
            let deadline=crate::modal_sidecar::monotonic_ns()?.checked_add(5_000_000_000).ok_or_else(||invalid("selected bus deadline"))?;
            let socket=crate::modal_sidecar::Socket::connect(Path::new(BUS_SOCKET),deadline).map_err(|_|invalid("selected local bus unavailable"))?;
            let peer=socket.peer().map_err(|_|invalid("selected local bus peer unavailable"))?;
            if (peer.pid,peer.uid,peer.gid)!=(bus.pid,bus.uid,bus.gid){return Err(invalid("selected local bus peer differs"));}
            let lifetime=Arc::new(PidLifetime::open(peer.pid as u32)?);bus.check_paths()?;reader.check()?;lifetime.check()?;
            Ok(Self{reader,bus,bus_lifetime:lifetime,state:Mutex::new(RunnerState{pending:None})})
        }
    }
    pub fn cleanup_pending(&self)->Result<CleanupStatus,LabError>{
        let mut state=self.state.try_lock().map_err(|_|invalid("systemd reader busy"))?;
        Ok(cleanup_state(&mut state))
    }
    pub fn observe(&self,selected:&SelectedUnit,phase:ExpectedPhase,cancel:&Cancellation)->Result<ObservedUnit,ObservationError>{
        let mut originals=Vec::new();
        let failure=|code,originals,cleanup_pending|ObservationError{code,originals,cleanup_pending:Some(cleanup_pending)};
        if !cfg!(target_os="linux"){return Err(failure("linux_required",originals,false));}
        let mut state=self.state.try_lock().map_err(|_|ObservationError{code:"reader_busy",originals:Vec::new(),cleanup_pending:None})?;
        require_idle(&state).map_err(|code|failure(code,Vec::new(),true))?;
        let deadline=Instant::now()+TOTAL_TIME;
        if cancel.requested(){return Err(failure("observation_expired_or_cancelled",originals,false));}
        let fragment=Arc::new(RootFile::inspect(selected.fragment.clone(),128*1024,false).map_err(|_|failure("unit_file_custody",Vec::new(),false))?);
        let mut drop_ins=Vec::new();for pin in &selected.drop_ins{drop_ins.push(Arc::new(RootFile::inspect(pin.clone(),128*1024,false).map_err(|_|failure("drop_in_custody",Vec::new(),false))?));}
        let executable=Arc::new(RootFile::inspect(selected.executable.clone(),128*1024*1024,true).map_err(|_|failure("exec_file_custody",Vec::new(),false))?);
        let owner_before=self.name_owner(cancel,deadline,&mut state,&mut originals).map_err(|code|failure(code,std::mem::take(&mut originals),state.pending.is_some()))?;
        selected_name_owner(owner_before.pid,owner_before.uid).map_err(|code|failure(code,std::mem::take(&mut originals),false))?;
        // A manager-name owner and a socket peer are distinct identities. Hold
        // both lifetimes; do not infer equality from this host's current pins.
        let manager_lifetime=PidLifetime::open(owner_before.pid).map_err(|_|failure("manager_pidfd_acquisition",std::mem::take(&mut originals),false))?;
        let first=self.snapshot(selected,phase,cancel,deadline,&mut state,&mut originals).map_err(|code|failure(code,std::mem::take(&mut originals),state.pending.is_some()))?;
        let lifetime=PidLifetime::open(first.pid).map_err(|_|failure("pidfd_acquisition",std::mem::take(&mut originals),false))?;
        let second=self.snapshot(selected,phase,cancel,deadline,&mut state,&mut originals).map_err(|code|failure(code,std::mem::take(&mut originals),state.pending.is_some()))?;
        let owner_after=self.name_owner(cancel,deadline,&mut state,&mut originals).map_err(|code|failure(code,std::mem::take(&mut originals),state.pending.is_some()))?;
        verify_name_owner_pair(owner_before,owner_after).map_err(|code|failure(code,std::mem::take(&mut originals),false))?;
        if first!=second{return Err(failure("invocation_changed",originals,false));}
        verify_original_order(&originals).map_err(|code|failure(code,std::mem::take(&mut originals),false))?;
        if Instant::now()>=deadline||cancel.requested(){return Err(failure("observation_expired_or_cancelled",originals,false));}
        let mut held=vec![fragment,executable];held.extend(drop_ins);
        if lifetime.check().is_err()||manager_lifetime.check().is_err()||self.bus_lifetime.check().is_err()||self.bus.check_paths().is_err()
            ||self.reader.check().is_err()||held.iter().any(|p|p.check().is_err())
        {return Err(failure("held_identity_changed",originals,false));}
        Ok(ObservedUnit{name:selected.name.clone(),phase,snapshot:second,lifetime,manager_lifetime,bus_lifetime:self.bus_lifetime.clone(),reader:self.reader.clone(),held,originals})
    }
    fn snapshot(&self,selected:&SelectedUnit,phase:ExpectedPhase,cancel:&Cancellation,deadline:Instant,
        state:&mut RunnerState,originals:&mut Vec<PrivatePropertyOriginal>)->Result<Snapshot,&'static str>{
        let mut parsed=BTreeMap::new();
        for property in PROPERTIES{
            let original=match self.query(Query::Property(property),Some(selected),cancel,deadline,state){
                Ok(original)=>original,
                Err(failure)=>{if let Some(original)=failure.original{originals.push(original);}return Err(failure.code);},
            };
            let value=decode(property,&original.stdout);originals.push(original);parsed.insert(property,value?);
        }normalize(&parsed,selected,phase)
    }
    fn name_owner(&self,cancel:&Cancellation,deadline:Instant,state:&mut RunnerState,originals:&mut Vec<PrivatePropertyOriginal>)->Result<NameOwner,&'static str>{
        let mut values=[0;2];
        for (index,method) in NAME_OWNER_METHODS.into_iter().enumerate(){
            let original=match self.query(Query::NameOwner(method),None,cancel,deadline,state){
                Ok(original)=>original,
                Err(failure)=>{if let Some(original)=failure.original{originals.push(original);}return Err(failure.code);},
            };
            let value=decode_name_owner(&original.stdout);originals.push(original);values[index]=value?;
        }
        Ok(NameOwner{pid:values[0],uid:values[1]})
    }
    fn query(&self,query:Query,selected:Option<&SelectedUnit>,cancel:&Cancellation,total:Instant,state:&mut RunnerState)->Result<PrivatePropertyOriginal,PropertyFailure>{
        if cancel.requested()||Instant::now()>=total{return Err(PropertyFailure::empty("observation_expired_or_cancelled"));}
        if self.reader.check().is_err()||self.bus.check_paths().is_err()||self.bus_lifetime.check().is_err(){return Err(PropertyFailure::empty("reader_or_bus_changed"));}
        let args=query_arguments(query,selected).map_err(PropertyFailure::empty)?;
        let mut command=Command::new(BUSCTL);
        command.args(args)
            .env_clear().env("PATH","/usr/bin:/bin").env("LANG","C").env("LC_ALL","C")
            .current_dir("/").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
        if cancel.requested()||Instant::now()>=total{return Err(PropertyFailure::empty("observation_expired_or_cancelled"));}
        let deadline=total.min(Instant::now()+CALL_TIME);
        let child=command.spawn().map_err(|_|PropertyFailure::empty("manager_spawn"))?;
        let result=run_child(child,query,cancel,deadline,state);
        match result{
            Ok(original)=>Ok(original),
            Err((code,original))=>Err(PropertyFailure{code,original:Some(original)}),
        }
    }
}
fn query_arguments(query:Query,selected:Option<&SelectedUnit>)->Result<Vec<String>,&'static str>{
    let mut args=vec!["--system".into(),"--json=short".into(),"--timeout=5s".into()];
    match query{
        Query::Property(property)=>{
            let selected=selected.ok_or("property_unit_missing")?;
            args.extend(["get-property".into(),"org.freedesktop.systemd1".into(),unit_object_path(&selected.name),property.interface().into(),property.name().into()]);
        },
        Query::NameOwner(method)=>{
            if selected.is_some(){return Err("name_owner_unit_unexpected");}
            args.extend(["call".into(),"org.freedesktop.DBus".into(),"/org/freedesktop/DBus".into(),"org.freedesktop.DBus".into(),method.name().into(),"s".into(),"org.freedesktop.systemd1".into()]);
        },
    }Ok(args)
}
fn unit_object_path(unit:&str)->String{
    let mut value=String::from("/org/freedesktop/systemd1/unit/");
    for byte in unit.bytes(){if byte.is_ascii_alphanumeric(){value.push(byte as char);}else{value.push_str(&format!("_{byte:02x}"));}}value
}

fn run_child(mut child:Child,query:Query,cancel:&Cancellation,deadline:Instant,state:&mut RunnerState)->Result<PrivatePropertyOriginal,(&'static str,PrivatePropertyOriginal)>{
    let out=child.stdout.take();let err=child.stderr.take();
    let mut owned=ManagedChild{child,out,err,stdout:Vec::new(),stderr:Vec::new(),status:None,query};
    let flags=owned.out.as_ref().ok_or("manager_pipe_missing").and_then(|p|nonblocking(p.as_raw_fd()))
        .and_then(|_|owned.err.as_ref().ok_or("manager_pipe_missing").and_then(|p|nonblocking(p.as_raw_fd())));
    let mut problem=flags.err();
    while problem.is_none(){
        if let Err(code)=owned.pump(){problem=Some(code);break;}
        if let Err(code)=owned.reap(){problem=Some(code);break;}
        if owned.status.is_some()&&owned.closed(){
            let original=owned.original(true);
            if cancel.requested(){return Err(("manager_cancelled",original));}
            if Instant::now()>=deadline{return Err(("manager_deadline",original));}
            return if owned.status.is_some_and(|s|s.success()){Ok(original)}else{Err(("manager_exit",original))};
        }
        if cancel.requested(){problem=Some("manager_cancelled");break;}
        if Instant::now()>=deadline{problem=Some("manager_deadline");break;}
        std::thread::sleep(Duration::from_millis(5));
    }
    let cleaned=owned.stop();let original=owned.original(false);
    if !cleaned{state.pending=Some(owned);}
    Err((problem.unwrap_or("manager_unavailable"),original))
}
impl Drop for FixedSystemdReader {
    fn drop(&mut self){
        if let Ok(state)=self.state.get_mut(){if let Some(pending)=state.pending.as_mut(){pending.signal_owned();}}
        // No blocking Drop and no claim of reaping an unresolved child. Startup
        // must explicitly reconcile this slot or refuse/terminate qualification.
    }
}
/// Private property/method originals and selected kernel lifetimes only. No issuer,
/// SDK, scientific or financial acceptance flag is asserted by this object.
pub struct ObservedUnit {name:String,phase:ExpectedPhase,snapshot:Snapshot,lifetime:PidLifetime,manager_lifetime:PidLifetime,bus_lifetime:Arc<PidLifetime>,reader:Arc<RootFile>,held:Vec<Arc<RootFile>>,originals:Vec<PrivatePropertyOriginal>}
#[cfg(any(target_os="linux",test))]
fn calibration_sender_launch(phase:ExpectedPhase,executable:&str,argv:&[String],selection:&str)->Result<(),LabError>{
    lab_core::validate_digest(selection)?;
    if !matches!(phase,ExpectedPhase::SidecarReady) || argv.len()!=8 || argv[0]!=executable
        || argv[1..7]!=["-I","-B","-m","research_lab.catechism_calibration_service","3","4"]
        || argv[7]!=selection {
        return Err(invalid("calibration sender requires its notified launch and selected inputs"));
    }
    Ok(())
}
impl ObservedUnit {
    #[cfg(target_os="linux")]
    pub(crate) fn require_calibration_sidecar(&self,selection_sha256:&str)->Result<(),LabError>{
        calibration_sender_launch(self.phase,&self.snapshot.start.path,&self.snapshot.start.argv,selection_sha256)?;
        self.check_lifetime()
    }
    #[cfg(target_os="linux")]
    pub(crate) fn require_native_sidecar(&self, config_sha256:&str)->Result<(),LabError>{
        if !matches!(self.phase,ExpectedPhase::NativeSidecarReady)
            || self.snapshot.start.argv.last().map(String::as_str)!=Some(config_sha256)
        {return Err(invalid("native sidecar launch or config digest differs"));}
        self.check_lifetime()
    }
    #[cfg(target_os="linux")]
    pub(crate) fn require_olmo_probe_sidecar(&self, config_sha256:&str, executable:&str)->Result<(),LabError>{
        self.require_native_sidecar(config_sha256)?;
        let argv = &self.snapshot.start.argv;
        if argv.len() != 8 || argv[0] != executable || argv[1..5] != ["-I","-B","-m","research_lab.olmo_probe_sender"]
            || argv[5..7] != ["3","4"] {
            return Err(invalid("OLMo sender requires the fixed installed module and inherited descriptors"));
        }
        Ok(())
    }
    pub fn unit_name(&self)->&str{&self.name}
    pub fn main_pid(&self)->u32{self.snapshot.pid}
    pub fn invocation_id(&self)->&[u8;16]{&self.snapshot.invocation}
    pub fn private_originals(&self)->&[PrivatePropertyOriginal]{&self.originals}
    pub fn check_lifetime(&self)->Result<(),LabError>{
        self.lifetime.check()?;self.manager_lifetime.check()?;self.bus_lifetime.check()?;self.reader.check()?;
        for pin in &self.held{pin.check()?;}Ok(())
    }
}

#[cfg(test)]
#[test]
fn calibration_sender_requires_its_notify_phase_and_exact_eight_argument_launch(){
    let pin="a".repeat(64);let exe="/opt/lab/python";
    let argv=[exe,"-I","-B","-m","research_lab.catechism_calibration_service","3","4",pin.as_str()].map(str::to_owned);
    assert!(calibration_sender_launch(ExpectedPhase::SidecarReady,exe,&argv,&pin).is_ok());
    assert!(calibration_sender_launch(ExpectedPhase::NativeSidecarReady,exe,&argv,&pin).is_err());
    assert!(calibration_sender_launch(ExpectedPhase::SidecarPreReadySelf,exe,&argv,&pin).is_err());
    for i in 0..argv.len(){
        let mut other=argv.clone();other[i]="other".into();
        assert!(calibration_sender_launch(ExpectedPhase::SidecarReady,exe,&other,&pin).is_err());
    }
    assert!(calibration_sender_launch(ExpectedPhase::SidecarReady,exe,&argv[..7],&pin).is_err());
}

#[cfg(test)]
#[path="systemd_identity_tests.rs"]
mod tests;

#[cfg(test)]
mod immutable_source_tests {
    use super::{FilePin,RootFile};
    use std::{fs,os::unix::fs::{MetadataExt,PermissionsExt,symlink},path::{Path,PathBuf}};

    fn generated(bytes:&[u8],mode:u32)->(tempfile::TempDir,PathBuf){
        assert!(cfg!(target_os="linux"));assert_eq!(unsafe{libc::geteuid()},0);
        let dir=tempfile::tempdir_in("/run").unwrap();let path=dir.path().join("generated-release-source");
        fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(mode)).unwrap();
        let m=fs::symlink_metadata(&path).unwrap();assert_eq!(m.uid(),0);assert_eq!(m.nlink(),1);
        (dir,path)
    }
    fn pin(path:&Path,bytes:&[u8])->FilePin{FilePin::new(path,&sagrada_lab::sha256(bytes)).unwrap()}

    #[test]
    #[ignore="requires explicit Linux uid0 generated immutable-source custody qualification"]
    fn exact_empty_readonly_source_remains_a_held_zero_byte_object(){
        let (_dir,path)=generated(b"",0o444);
        let held=RootFile::inspect_immutable_source(pin(&path,b""),1024).unwrap();
        held.check().unwrap();assert_eq!(held.identity.size,0);
        assert_eq!(held.original(0).unwrap(),Vec::<u8>::new());
        // Even a zero allowance represents an actual held, hash-matched file;
        // absence is not converted into an empty object.
        RootFile::inspect_immutable_source(pin(&path,b""),0).unwrap().check().unwrap();
        assert!(RootFile::inspect_immutable_source(pin(&path.with_file_name("absent"),b""),1024).is_err());
    }

    #[test]
    #[ignore="requires explicit Linux uid0 generated immutable-source custody qualification"]
    fn empty_source_wrong_hash_or_any_write_permission_refuses(){
        let (_dir,path)=generated(b"",0o444);
        assert!(RootFile::inspect_immutable_source(pin(&path,b"different"),1024).is_err());
        for mode in [0o644,0o600,0o464,0o446]{
            fs::set_permissions(&path,fs::Permissions::from_mode(mode)).unwrap();
            assert!(RootFile::inspect_immutable_source(pin(&path,b""),1024).is_err());
        }
    }

    #[test]
    #[ignore="requires explicit Linux uid0 generated immutable-source custody qualification"]
    fn empty_source_hardlink_and_symlink_refuse(){
        let (dir,path)=generated(b"",0o444);let alias=dir.path().join("hardlink");
        fs::hard_link(&path,&alias).unwrap();
        assert!(RootFile::inspect_immutable_source(pin(&path,b""),1024).is_err());
        assert!(RootFile::inspect_immutable_source(pin(&alias,b""),1024).is_err());
        fs::remove_file(&alias).unwrap();
        let link=dir.path().join("symlink");symlink(&path,&link).unwrap();
        assert!(RootFile::inspect_immutable_source(pin(&link,b""),1024).is_err());
        RootFile::inspect_immutable_source(pin(&path,b""),1024).unwrap().check().unwrap();
    }

    #[test]
    #[ignore="requires explicit Linux uid0 generated immutable-source custody qualification"]
    fn ordinary_empty_control_and_executable_still_refuse(){
        let (_dir,path)=generated(b"",0o444);
        assert!(RootFile::inspect(pin(&path,b""),1024,false).is_err());
        fs::set_permissions(&path,fs::Permissions::from_mode(0o555)).unwrap();
        assert!(RootFile::inspect(pin(&path,b""),1024,true).is_err());
        assert!(RootFile::inspect(pin(&path,b""),1024,false).is_err());
    }

    #[test]
    #[ignore="requires explicit Linux uid0 generated immutable-source custody qualification"]
    fn nonempty_source_bounds_and_ordinary_owner_write_policies_are_preserved(){
        let bytes=b"generated nonempty source";let (_dir,path)=generated(bytes,0o444);
        let held=RootFile::inspect_immutable_source(pin(&path,bytes),bytes.len() as u64).unwrap();
        assert_eq!(held.original(bytes.len()).unwrap(),bytes.to_vec());
        assert!(RootFile::inspect_immutable_source(pin(&path,bytes),bytes.len() as u64-1).is_err());
        assert!(RootFile::inspect_immutable_source(pin(&path,b"changed"),1024).is_err());
        fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();
        RootFile::inspect(pin(&path,bytes),1024,false).unwrap().check().unwrap();
        assert!(RootFile::inspect_immutable_source(pin(&path,bytes),1024).is_err());
        fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();
        RootFile::inspect(pin(&path,bytes),1024,true).unwrap().check().unwrap();
        assert!(RootFile::inspect_immutable_source(pin(&path,bytes),1024).is_err());
        fs::set_permissions(&path,fs::Permissions::from_mode(0o555)).unwrap();
        RootFile::inspect_immutable_source(pin(&path,bytes),1024).unwrap().check().unwrap();
    }

    #[test]
    #[ignore="requires explicit Linux uid0 generated immutable-source custody qualification"]
    fn empty_held_source_rejects_permission_change_and_named_replacement(){
        let (_dir,path)=generated(b"",0o444);
        let held=RootFile::inspect_immutable_source(pin(&path,b""),1024).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();
        assert!(held.check().is_err());assert!(held.original(0).is_err());
        fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
        let held=RootFile::inspect_immutable_source(pin(&path,b""),1024).unwrap();
        let replacement=path.with_file_name("replacement");fs::write(&replacement,b"").unwrap();
        fs::set_permissions(&replacement,fs::Permissions::from_mode(0o444)).unwrap();
        fs::rename(&replacement,&path).unwrap();
        assert!(held.check().is_err());assert!(held.original(0).is_err());
    }
}
