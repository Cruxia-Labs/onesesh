//! Actual finite read-actor preparation, private child of the administrative
//! execution module. No read/release method, caller receipt, Store mutation,
//! pull eligibility issuer, callback, reconnect or credential body exists here.
use super::registry_channel as io;
use crate::{admin_registry_source::{self,AdministrativeRuntime},registry_protocol as p,registry_read_protocol as r};
use base64::{engine::general_purpose::STANDARD,Engine};
use lab_core::{LabError,canonical_artifact_record_bytes_v1,canonical_record_bytes,decode_artifact_record_json_v1,decode_record_json};
use serde::{Serialize,Deserialize};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},
    path::Path,sync::Arc,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};

const CONFIG:&str="/etc/research-lab/admin-registry-reader-v1.json";
const ACTOR:&str="bdc3e14ecd409504f250ef05b588a040eae20dda43a57f08c9af9dcc5fc8ce2d";
const LAUNCH_PARENT:&str="/srv/research-lab-registry-read-launch-v1";
const WRAPPER:&str="authenticated_native_registry_read_preparation_v1";
const SMALL:usize=32768;
fn refused()->LabError{LabError::Invalid("native registry read preparation refused".into())}
fn need(v:bool)->Result<(),LabError>{if v{Ok(())}else{Err(refused())}}
fn hash(v:&[u8])->String{sagrada_lab::sha256(v)}
fn record(v:&impl Serialize,max:usize)->Result<Vec<u8>,LabError>{let v=serde_json::to_value(v).map_err(|_|refused())?;
    let raw=if max>r::MANIFEST_MAX{canonical_artifact_record_bytes_v1(&v)?}else{canonical_record_bytes(&v)?};need(!raw.is_empty()&&raw.len()<=max)?;Ok(raw)}
fn decode<T:Serialize+for<'a>Deserialize<'a>>(raw:&[u8],max:usize)->Result<T,LabError>{need(!raw.is_empty()&&raw.len()<=max)?;
    let v=if max>r::MANIFEST_MAX{decode_artifact_record_json_v1(raw)?}else{decode_record_json(raw)?};
    let out=serde_json::from_value(v).map_err(|_|refused())?;need(record(&out,max)?==raw)?;Ok(out)}
fn wall()->Result<u64,LabError>{Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|refused())?.as_secs())}
fn raw(v:&[u8])->p::RawObject{p::RawObject{base64:STANDARD.encode(v),sha256:hash(v),size_bytes:v.len()as u64}}
// Take `anchor` before observing the kernel monotonic clock. Conversion must
// never renew the actor's deadline if this process is descheduled in between.
fn anchored_deadlines(anchor:Instant,now:u64,preparation_end:u64,timeout_seconds:u64)->Result<(Instant,Instant,u64),LabError>{
    let remaining=preparation_end.checked_sub(now).ok_or_else(refused)?;need(remaining>0)?;
    let tail=timeout_seconds.checked_add(5).and_then(|v|v.checked_mul(1_000_000_000)).ok_or_else(refused)?;
    let actor_end=preparation_end.checked_add(tail).ok_or_else(refused)?;
    let deadline=anchor.checked_add(Duration::from_nanos(remaining)).ok_or_else(refused)?;
    let actor_not_after=anchor.checked_add(Duration::from_nanos(actor_end-now)).ok_or_else(refused)?;
    Ok((deadline,actor_not_after,actor_end))
}

#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Config{schema_version:u32,profile:String,reader_release_sha256:String,selection_path:String}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Interpreter{path:String,sha256:String,size_bytes:u64}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Release{schema_version:u32,profile:String,protocol_version:u32,actor_source_sha256:String,interpreter:Interpreter,native_sources:BTreeMap<String,String>}
fn compiled_sources()->BTreeMap<String,String>{[
    ("registry_read_channel.rs",include_bytes!("registry_read_channel.rs").as_slice()),
    ("registry_read_protocol.rs",include_bytes!("registry_read_protocol.rs").as_slice()),
    ("registry_channel.rs",include_bytes!("registry_channel.rs").as_slice()),
    ("registry_protocol.rs",include_bytes!("registry_protocol.rs").as_slice()),
    ("admin_registry_execution.rs",include_bytes!("admin_registry_execution.rs").as_slice()),
    ("lab-store/lib.rs",include_bytes!("lib.rs").as_slice()),
    ("lab-core/admin_registry.rs",include_bytes!("../../lab-core/src/admin_registry.rs").as_slice()),
    ("lab-core/execution.rs",include_bytes!("../../lab-core/src/execution.rs").as_slice())]
    .into_iter().map(|(name,bytes)|(name.into(),hash(bytes))).collect()}
fn descriptors(config:&[u8],release:&[u8],live:bool)->Result<(Config,Release),LabError>{
    let c:Config=decode(config,SMALL)?;let d:Release=decode(release,SMALL)?;lab_core::validate_digest(&c.reader_release_sha256)?;
    need(c.schema_version==1&&c.profile=="fixed_admin_registry_reader_v1"&&c.selection_path==r::SELECTION_PATH&&hash(release)==c.reader_release_sha256
        &&d.schema_version==1&&d.profile=="registry_reader_release_v1"&&d.protocol_version==1&&d.actor_source_sha256==ACTOR)?;
    lab_core::validate_digest(&d.interpreter.sha256)?;need(d.interpreter.path=="/usr/local/bin/python3.12"&&d.interpreter.size_bytes>0&&d.interpreter.size_bytes<=128*1024*1024)?;
    let expected=compiled_sources();need(d.native_sources.keys().eq(expected.keys()))?;for h in d.native_sources.values(){lab_core::validate_digest(h)?;}
    if live{need(d.native_sources==expected)?;}Ok((c,d))
}

#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct OriginalFile{path:String,size_bytes:u64,sha256:String,physical:io::Stamp}
impl OriginalFile{fn matches(&self,pin:&p::FilePin)->Result<(),LabError>{need(self.path==pin.path&&self.size_bytes==pin.size&&self.sha256==pin.sha256
    &&self.physical==io::stamp_pin(pin))}}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Inputs{original_selection:OriginalFile,ca_bundle:Option<OriginalFile>}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct SelectedOriginal{path:String,size_bytes:u64,sha256:String,physical:io::Stamp,inputs:Inputs}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Process{argv:Vec<String>,argv_sha256:String,executable:String,executable_physical:io::Stamp}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Directories{operation:p::DirectoryPin,socket:p::DirectoryPin,launch_parent:p::DirectoryPin,original:p::DirectoryPin}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Credential{fd:u32,role:String,readonly:bool,metadata:io::Stamp,holder_sha256:String}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Intent{original:p::RawObject,physical:io::Stamp}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Observation{boot_id:String,monotonic_ns:u64,unix_seconds:u64,clock_ticks_per_second:u64,preparation_deadline_monotonic_ns:u64,read_before_unix_seconds:u64}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Launch{schema_version:u32,profile:String,read_id:String,definition_sha256:String,selection:SelectedOriginal,source:OriginalFile,interpreter:OriginalFile,
    actor:p::WorkerIdentity,process:Process,owner:p::OwnerSelection,socket:io::Socket,directories:Directories,credential_descriptor:Option<Credential>,
    intent:Intent,observation:Observation,trust_basis:String,scope:String}
fn validate_launch(raw:&[u8],s:&r::ReadSelection)->Result<Launch,LabError>{
    let l:Launch=decode(raw,SMALL)?;let d=s.document();let launch_parent=d.directories.launch_parent.as_ref().ok_or_else(refused)?;
    need(d.profile=="registry_publication_read_selection_v2"&&l.schema_version==1&&l.profile=="fixed_root_registry_read_actor_launch_v1"
        &&l.read_id==d.read_id&&l.definition_sha256==d.read_id&&l.selection.path==r::SELECTION_PATH&&l.selection.sha256==s.sha256()
        &&l.selection.size_bytes==s.raw().len()as u64&&l.owner==d.owner&&l.directories.operation==d.directories.operation
        &&l.directories.socket==d.directories.socket&&l.directories.launch_parent==*launch_parent&&l.directories.original==d.original.directory
        &&l.trust_basis=="exclusive_administrator_and_held_standalone_root_read_actor_v1"&&l.scope=="read_launch_custody_only_no_financial_authority")?;
    l.selection.physical.require_profile(0,0,0o444,1,l.selection.size_bytes)?;l.source.matches(&d.source)?;l.interpreter.matches(&d.interpreter)?;
    l.selection.inputs.original_selection.matches(&d.original.selection)?;
    match(&l.selection.inputs.ca_bundle,&d.ca_bundle){(None,None)=>{},(Some(a),Some(b))=>a.matches(b)?,_=>return Err(refused())}
    p::validate_read_actor_identity(&l.actor,&d.source,&d.interpreter,&d.boot_id)?;
    need(l.actor.namespaces.get("pid")==d.owner.namespaces.get("pid")&&l.actor.namespaces.get("user")==d.owner.namespaces.get("user"))?;
    let argv=vec![d.interpreter.path.clone(),"-I".into(),"-S".into(),"-B".into(),d.source.path.clone()];let mut bytes=vec![];
    for a in &argv{bytes.extend_from_slice(a.as_bytes());bytes.push(0);}
    need(l.process.argv==argv&&l.process.argv_sha256==hash(&bytes)&&l.actor.argv_sha256==l.process.argv_sha256
        &&l.process.executable==d.interpreter.path&&l.process.executable_physical==io::stamp_pin(&d.interpreter))?;
    l.socket.validate_record(&format!("/run/research-lab-registry-read-{}/r.sock",d.read_id))?;
    match(&l.credential_descriptor,&d.credential,&d.definition.credential_selection){
        (None,None,None)=>{},(Some(c),Some(selected),Some(role))=>need(c.fd==3&&c.readonly&&c.role==role.role
            &&c.metadata==io::stamp_pin(&selected.file)&&c.holder_sha256==selected.file.sha256)?,_=>return Err(refused())}
    let intent=l.intent.original.bytes(SMALL)?;l.intent.physical.require_profile(0,0,0o400,1,intent.len()as u64)?;
    need(intent==record(&serde_json::json!({"schema_version":1,"profile":r::PROFILE,"read_id":d.read_id,"selection_sha256":s.sha256(),
        "actor":l.actor,"credential_body_exported":false,"financial_authority":false,"automatic_retry":false}),SMALL)?)?;
    let o=&l.observation;need(o.boot_id==d.boot_id&&o.unix_seconds>=d.window.not_before_unix_seconds&&o.unix_seconds<d.window.read_before_unix_seconds
        &&o.monotonic_ns>0&&o.clock_ticks_per_second>0&&o.preparation_deadline_monotonic_ns>o.monotonic_ns
        &&o.preparation_deadline_monotonic_ns-o.monotonic_ns<=d.window.preparation_seconds*1_000_000_000
        &&o.read_before_unix_seconds==d.window.read_before_unix_seconds)?;Ok(l)
}
fn held_pin(pin:&p::FilePin,max:usize)->Result<(io::Held,Vec<u8>),LabError>{
    let(held,raw)=io::Held::open(&pin.path,pin.gid,pin.mode,max,Some(&pin.sha256))?;
    need(io::Stamp::from(&held.checked_metadata()?)?==io::stamp_pin(pin))?;Ok((held,raw))
}
fn check_directory(path:&Path,pin:&p::DirectoryPin)->Result<(),LabError>{let m=fs::symlink_metadata(path).map_err(|_|refused())?;
    need(m.is_dir()&&!m.file_type().is_symlink()&&p::DirectoryPin{dev:m.dev(),ino:m.ino(),uid:m.uid()as u64,gid:m.gid()as u64,mode:(m.mode()&0o7777)as u64}==*pin)}

/// Actual opaque Runtime is required, never source-shaped caller JSON. This
/// object qualifies configured preparation custody only, not read allowance or
/// pull authority. The parent capture must bind Runtime Arc to its own Store.
pub(super) struct ReaderSource{runtime:Arc<AdministrativeRuntime>,generation:String,source_original:Vec<u8>,source_sha256:String,
    executable_sha256:String,files:Vec<io::Held>,config:Vec<u8>,release:Vec<u8>,release_document:Release}
impl ReaderSource{
    pub(super) fn inspect_selected(runtime:Arc<AdministrativeRuntime>,generation:&str,expected_source_original_sha256:&str)->Result<Self,LabError>{
        runtime.check_held()?;let source_original=runtime.retained_original()?;let source_sha256=hash(&source_original);
        need(source_sha256==expected_source_original_sha256)?;let identity=admin_registry_source::verify_retained_original(&source_original,generation)?;
        let(config_file,config)=io::Held::open(CONFIG,0,0o444,SMALL,None)?;let c:Config=decode(&config,SMALL)?;
        lab_core::validate_digest(&c.reader_release_sha256)?;
        let path=format!("/opt/research-lab-registry-reader-sha256-{}/release.json",c.reader_release_sha256);
        let(release_file,release)=io::Held::open(&path,0,0o444,SMALL,Some(&c.reader_release_sha256))?;
        let(_,release_document)=descriptors(&config,&release,true)?;runtime.check_held()?;config_file.check()?;release_file.check()?;
        Ok(Self{runtime,generation:generation.into(),source_original,source_sha256,executable_sha256:identity.executable_sha256,
            files:vec![config_file,release_file],config,release,release_document})
    }
    pub(super) fn prepare(self,definition:&r::ReadDefinition,old:&p::WorkerSelection,push:&p::PreparedFrame,consumed:&p::Consumption)->Result<PreparedRead,LabError>{
        definition.matches_original(old,push,consumed)?;
        need(definition.document().generation==self.generation&&definition.document().native_owner_source_sha256==self.source_sha256
            &&definition.document().actor_release_sha256==hash(&self.release))?;self.runtime.check_held()?;
        let(selection_file,selection_raw)=io::Held::open(r::SELECTION_PATH,0,0o444,256*1024,None)?;
        let selection_stamp=io::Stamp::from(&selection_file.checked_metadata()?)?;
        let selection=r::parse_selection(&selection_raw,definition,old,ACTOR)?;let d=selection.document();
        need(d.profile=="registry_publication_read_selection_v2"&&d.interpreter.path==self.release_document.interpreter.path
            &&d.interpreter.sha256==self.release_document.interpreter.sha256&&d.interpreter.size==self.release_document.interpreter.size_bytes)?;
        io::check_self_owner(&d.owner,&d.boot_id,&self.executable_sha256)?;selection.check_wall_time(wall()?)?;
        let(source_file,_)=held_pin(&d.source,128*1024)?;let(python_file,_)=held_pin(&d.interpreter,128*1024*1024)?;
        let(old_file,old_raw)=held_pin(&d.original.selection,r::MANIFEST_MAX)?;need(old_raw==old.raw())?;
        let mut files=self.files;files.extend([selection_file,source_file,python_file,old_file]);
        if let Some(pin)=&d.ca_bundle{files.push(held_pin(pin,r::MANIFEST_MAX)?.0);}
        let path=format!("{LAUNCH_PARENT}/{}/LAUNCH.json",definition.read_id());
        let(launch_file,launch_raw)=io::Held::open(&path,11001,0o440,SMALL,None)?;let launch=validate_launch(&launch_raw,&selection)?;
        need(selection_stamp==launch.selection.physical)?;
        let anchor=Instant::now();let now=crate::modal_sidecar::monotonic_ns()?;let deadline_ns=launch.observation.preparation_deadline_monotonic_ns;
        need(now>=launch.observation.monotonic_ns&&now<deadline_ns)?;
        let(deadline,actor_not_after,end_ns)=anchored_deadlines(anchor,now,deadline_ns,d.definition.bounds.timeout_seconds as u64)?;
        let socket_path=launch.socket.path();let ancestry=io::Ancestry::hold(Path::new(socket_path))?;
        check_directory(Path::new(socket_path).parent().ok_or_else(refused)?,&d.directories.socket)?;
        check_directory(Path::new(LAUNCH_PARENT),d.directories.launch_parent.as_ref().ok_or_else(refused)?)?;
        let socket_file=OpenOptions::new().read(true).custom_flags(libc::O_PATH|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(socket_path).map_err(|_|refused())?;
        io::socket_check(&launch.socket,&socket_file)?;
        let listener_scope=if launch.actor.namespaces.get("net")==d.owner.namespaces.get("net"){
            io::listener(&launch.socket)?;"native_netns_listener_row"}else{"qualified_root_self_launch_listener_row_other_netns"};
        let life=io::Life::open(launch.actor.pid,launch.actor.start_ticks)?;
        let stream=Arc::new(io::connect(socket_path,deadline)?);io::peer(stream.as_raw_fd(),launch.actor.pid,0,0)?;
        io::socket_check(&launch.socket,&socket_file)?;life.check()?;files.push(launch_file);
        let custody=Arc::new(ReadCustody{runtime:self.runtime,files,socket:launch.socket,socket_file,ancestry,life,stream:stream.clone(),actor:launch.actor.clone(),
            owner:d.owner.clone(),boot_id:d.boot_id.clone(),executable_sha256:self.executable_sha256,deadline});custody.check()?;
        let(prepared,exchange)=prepare_exchange(&stream,&selection,&launch.actor,deadline)?;custody.check()?;
        let wrapper=record(&Preparation{schema_version:1,profile:WRAPPER.into(),generation:self.generation,owner_source:raw(&self.source_original),
            config:raw(&self.config),release:raw(&self.release),definition:raw(definition.raw()),selection:raw(&selection_raw),launch:raw(&launch_raw),
            original_selection:raw(old.raw()),original_push_prepared_wire:raw(push.raw()),original_start_consumption:consumed.clone(),
            hello:raw(&exchange.hello),prepare:raw(&exchange.prepare),read_prepared_wire:raw(&exchange.prepared),listener_observation:listener_scope.into(),
            observed_monotonic_ns:now,preparation_deadline_monotonic_ns:deadline_ns,actor_not_after_monotonic_ns:end_ns},r::FRAME_MAX)?;
        custody.check()?;selection.check_wall_time(wall()?)?;
        Ok(PreparedRead{stream,custody,selection,prepared,wrapper,actor_not_after})
    }
}
struct Exchange{hello:Vec<u8>,prepare:Vec<u8>,prepared:Vec<u8>}
// Mechanical preparation only, used after the actual source/peer factory
// checks. No caller receipt, read frame, callback or financial capability.
fn prepare_exchange(stream:&std::os::unix::net::UnixStream,selection:&r::ReadSelection,actor:&p::WorkerIdentity,deadline:Instant)
    ->Result<(r::ReadPrepared,Exchange),LabError>{
    let mut frame=vec![];let hello=io::frame(stream.as_raw_fd(),SMALL-4,deadline,&mut frame)?;
    let checked=r::parse_hello(&hello,selection,actor)?;let prepare=r::encode_prepare(selection,&checked)?;
    let wire=r::encode_frame(&prepare,SMALL)?;let mut written=0;io::send(stream.as_raw_fd(),&wire,deadline,&mut written)?;
    let mut frame=vec![];let prepared=io::frame(stream.as_raw_fd(),SMALL-4,deadline,&mut frame)?;
    let checked=r::parse_prepared(&prepared,selection,&checked,wall()?)?;
    Ok((checked,Exchange{hello,prepare,prepared}))
}
struct ReadCustody{runtime:Arc<AdministrativeRuntime>,files:Vec<io::Held>,socket:io::Socket,socket_file:File,ancestry:io::Ancestry,life:io::Life,
    stream:Arc<std::os::unix::net::UnixStream>,actor:p::WorkerIdentity,owner:p::OwnerSelection,boot_id:String,executable_sha256:String,deadline:Instant}
impl ReadCustody{fn check(&self)->Result<(),LabError>{need(Instant::now()<self.deadline)?;self.runtime.check_held()?;
    for f in &self.files{f.check()?;}self.ancestry.check()?;self.life.check()?;io::socket_check(&self.socket,&self.socket_file)?;
    io::peer(self.stream.as_raw_fd(),self.actor.pid,0,0)?;io::check_self_owner(&self.owner,&self.boot_id,&self.executable_sha256)?;
    need(Instant::now()<self.deadline)}}
/// Check-only shared custody. It has no stream getter, read frame or permit API.
pub(super) struct ReadLease{custody:Arc<ReadCustody>}
impl ReadLease{pub(super) fn check(&self)->Result<(),LabError>{self.custody.check()}}
/// No Deserialize/Clone or caller-receipt-to-send operation. The future actual
/// Store fresh-commit path must own this handle and its separate current pull
/// authority before it can add any ReadImage effectful method.
pub(super) struct PreparedRead{stream:Arc<std::os::unix::net::UnixStream>,custody:Arc<ReadCustody>,selection:r::ReadSelection,
    prepared:r::ReadPrepared,wrapper:Vec<u8>,actor_not_after:Instant}
impl PreparedRead{
    pub(super) fn original(&self)->&[u8]{&self.wrapper}
    pub(super) fn read_prepared_body_sha256(&self)->&str{self.prepared.read_prepared_body_sha256()}
    pub(super) fn definition_sha256(&self)->&str{&self.selection.document().read_id}
    pub(super) fn selection_sha256(&self)->&str{self.selection.sha256()}
    pub(super) fn deadline(&self)->Instant{self.custody.deadline}
    pub(super) fn actor_not_after(&self)->Instant{self.actor_not_after}
    pub(super) fn lease(&self)->ReadLease{ReadLease{custody:self.custody.clone()}}
    pub(super) fn check(&self)->Result<(),LabError>{self.custody.check()?;self.selection.check_wall_time(wall()?)}
}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Preparation{schema_version:u32,profile:String,generation:String,owner_source:p::RawObject,config:p::RawObject,release:p::RawObject,
    definition:p::RawObject,selection:p::RawObject,launch:p::RawObject,original_selection:p::RawObject,original_push_prepared_wire:p::RawObject,
    original_start_consumption:p::Consumption,hello:p::RawObject,prepare:p::RawObject,read_prepared_wire:p::RawObject,listener_observation:String,
    observed_monotonic_ns:u64,preparation_deadline_monotonic_ns:u64,actor_not_after_monotonic_ns:u64}

#[cfg(test)]
#[path="registry_read_channel_tests.rs"]
mod tests;
