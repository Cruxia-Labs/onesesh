//! Actual local control-source custody for the canonical administrative daemon.
//! No registry, Docker, SDK, credential, cost or send capability exists here.
//! Historical originals verify data consistency only and never reissue runtime.
use crate::{activation::FixedOperationalVerifier, operating_mode::OperatingMode,
    systemd_identity::{self as identity, RootFile}, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs::{self, File, Metadata, OpenOptions}, io::Read,
    net::SocketAddr, os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf}, sync::Arc};

pub const CONFIG_PATH: &str = "/etc/research-lab/admin-registry-runtime-v1.json";
pub const MODE: &str = "serve-administrative-registry-v1";
const PROFILE: &str = "canonical_administrative_registry_control_runtime_v1";
const ORIGINAL: &str = "retained_administrative_registry_control_source_v1";
const CONFIG_MAX: usize = 128 * 1024;
const RELEASE_MAX: usize = 256 * 1024;
const SOURCE_MAX: usize = 1024 * 1024;
const EXECUTABLE_MAX: usize = 128 * 1024 * 1024;
const ORIGINAL_MAX: usize = 4 * 1024 * 1024;
const COORDINATOR: u32 = 11001;

fn refused() -> LabError { LabError::Invalid("administrative control source refused".into()) }
fn need(value: bool) -> Result<(), LabError> { if value { Ok(()) } else { Err(refused()) } }
fn hash(raw: &[u8]) -> String { sagrada_lab::sha256(raw) }
fn record(value: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(|_|refused())?)
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(raw: &[u8], maximum: usize) -> Result<T, LabError> {
    need(!raw.is_empty() && raw.len() <= maximum)?;
    let value = lab_core::decode_record_json(raw)?;
    let decoded: T = serde_json::from_value(value).map_err(|_|refused())?;
    need(record(&decoded)? == raw)?;
    Ok(decoded)
}
fn absolute(path: &Path) -> Result<(), LabError> {
    need(path.is_absolute() && path.as_os_str().len() <= 4096
        && path.to_str().is_some_and(|v| !v.contains('\0'))
        && path.components().skip(1).all(|part|matches!(part,Component::Normal(_)))
        && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str())
}

/// Public nonsecret selection only. This value cannot construct loaded source.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdministrativeSelection {
    pub database: PathBuf,
    pub generation: String,
    pub token_file: PathBuf,
    pub listen: SocketAddr,
    pub operational_config: PathBuf,
}
impl AdministrativeSelection {
    fn validate(&self) -> Result<(), LabError> {
        for path in [&self.database, &self.token_file, &self.operational_config] { absolute(path)?; }
        lab_core::validate_id(&self.generation)?;
        need(self.listen.ip().is_loopback() && self.listen.port() != 0
            && self.database != self.token_file && self.database != self.operational_config
            && self.token_file != self.operational_config)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin { path: PathBuf, sha256: String, size_bytes: u64 }
impl Pin {
    fn validate(&self, maximum: usize, empty: bool) -> Result<(), LabError> {
        absolute(&self.path)?; lab_core::validate_digest(&self.sha256)?;
        need(self.size_bytes <= maximum as u64 && (empty || self.size_bytes > 0))
    }
    fn file_pin(&self) -> Result<identity::FilePin, LabError> { identity::FilePin::new(&self.path, &self.sha256) }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PhysicalIdentity { device: u64, inode: u64, uid: u32, gid: u32, mode: u32 }
impl PhysicalIdentity {
    fn from(m: &Metadata) -> Self { Self {device:m.dev(),inode:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode()&0o7777} }
    fn validate(&self, directory: bool) -> Result<(), LabError> {
        need(self.inode > 0 && self.device > 0 && self.uid == COORDINATOR
            && self.gid == COORDINATOR && self.mode == if directory {0o700} else {0o600})
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PhysicalStore {
    database: PhysicalIdentity, writer_lock: PhysicalIdentity,
    artifacts: PhysicalIdentity, private_artifacts: PhysicalIdentity, private_archives: PhysicalIdentity,
}
impl PhysicalStore {
    fn validate(&self) -> Result<(), LabError> {
        self.database.validate(false)?; self.writer_lock.validate(false)?;
        for pin in [&self.artifacts,&self.private_artifacts,&self.private_archives] { pin.validate(true)?; }
        let pins=[&self.database,&self.writer_lock,&self.artifacts,&self.private_artifacts,&self.private_archives];
        need(pins.iter().map(|p|(p.device,p.inode)).collect::<BTreeSet<_>>().len()==pins.len())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BusPin { device:u64,inode:u64,uid:u32,gid:u32,mode:u32 }
impl BusPin {
    fn selected(&self)->Result<identity::BusPathPin,LabError>{identity::BusPathPin::new(self.device,self.inode,self.uid,self.gid,self.mode)}
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bus { run:BusPin,directory:BusPin,socket:BusPin,pid:u32,uid:u32,gid:u32,busctl_sha256:String }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit { name:String,fragment:Pin,drop_ins:Vec<Pin>,user:String,group:String,argv:Vec<String> }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema_version:u32,profile:String,selection:AdministrativeSelection,
    release:Pin,operational_config_sha256:String,activation_document_sha256:String,
    physical_store:PhysicalStore,unit:Unit,bus:Bus,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release { schema_version:u32,profile:String,executable:Pin,files:Vec<Pin> }

fn validate_config(config:&Config,release:&Release)->Result<identity::SelectedUnit,LabError>{
    need(config.schema_version==1&&config.profile==PROFILE)?;
    config.selection.validate()?;config.physical_store.validate()?;
    config.release.validate(RELEASE_MAX,false)?;
    for digest in [&config.operational_config_sha256,&config.activation_document_sha256,&config.bus.busctl_sha256]{lab_core::validate_digest(digest)?;}
    let _=identity::SelectedBusCustody::new(config.bus.run.selected()?,config.bus.directory.selected()?,config.bus.socket.selected()?,
        config.bus.pid,config.bus.uid,config.bus.gid)?;
    need(release.schema_version==1&&release.profile=="immutable_administrative_control_release_v1"
        &&!release.files.is_empty()&&release.files.len()<=128)?;
    release.executable.validate(EXECUTABLE_MAX,false)?;
    let mut names=BTreeSet::new();let mut total=0u64;
    names.insert(release.executable.path.clone());
    for pin in &release.files {pin.validate(SOURCE_MAX,true)?;need(names.insert(pin.path.clone()))?;
        total=total.checked_add(pin.size_bytes).ok_or_else(refused)?;}
    need(total<=16*1024*1024&&!names.contains(Path::new(CONFIG_PATH))&&!names.contains(&config.release.path))?;
    config.unit.fragment.validate(CONFIG_MAX,false)?;
    need(config.unit.drop_ins.len()<=8)?;
    for pin in &config.unit.drop_ins {pin.validate(CONFIG_MAX,false)?;}
    validate_argv(&config.selection,&release.executable.path,&config.unit.argv)?;
    identity::SelectedUnit::new(identity::ServiceRole::Daemon,&config.unit.name,
        config.unit.fragment.file_pin()?,config.unit.drop_ins.iter().map(Pin::file_pin).collect::<Result<Vec<_>,_>>()?,
        release.executable.file_pin()?,config.unit.argv.clone(),&config.unit.user,&config.unit.group)
}
fn validate_argv(selection:&AdministrativeSelection,executable:&Path,argv:&[String])->Result<(),LabError>{
    need(argv.len()==12&&argv[0]==executable.to_str().ok_or_else(refused)?&&argv[1]==MODE)?;
    let mut found=std::collections::BTreeMap::new();
    for pair in argv[2..].chunks_exact(2){need(found.insert(pair[0].as_str(),pair[1].as_str()).is_none())?;}
    let listen=selection.listen.to_string();
    let expected=std::collections::BTreeMap::from([
        ("--db",selection.database.to_str().ok_or_else(refused)?),("--generation",selection.generation.as_str()),
        ("--token-file",selection.token_file.to_str().ok_or_else(refused)?),("--listen",listen.as_str()),
        ("--activation-config",selection.operational_config.to_str().ok_or_else(refused)?)]);
    need(found==expected)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Stamp { identity:PhysicalIdentity,size_bytes:u64,links:u64,mtime:i64,mtime_ns:i64,ctime:i64,ctime_ns:i64 }
impl Stamp {
    fn from(m:&Metadata)->Self{Self{identity:PhysicalIdentity::from(m),size_bytes:m.len(),links:m.nlink(),
        mtime:m.mtime(),mtime_ns:m.mtime_nsec(),ctime:m.ctime(),ctime_ns:m.ctime_nsec()}}
    fn root_immutable(&self,maximum:usize,empty:bool,executable:bool)->Result<(),LabError>{
        need(self.identity.uid==0&&self.identity.inode>0&&self.links==1&&self.size_bytes<=maximum as u64
            &&(empty||self.size_bytes>0)&&self.identity.mode&0o7222==0
            &&(!executable||self.identity.mode&0o111!=0))
    }
}
fn immutable(pin:&Pin,maximum:usize,empty:bool,executable:bool)->Result<(RootFile,Stamp),LabError>{
    pin.validate(maximum,empty)?;
    let metadata=fs::symlink_metadata(&pin.path).map_err(|_|refused())?;
    need(metadata.is_file()&&!metadata.file_type().is_symlink())?;
    let stamp=Stamp::from(&metadata);stamp.root_immutable(maximum,empty,executable)?;
    need(stamp.size_bytes==pin.size_bytes)?;
    let file=if empty {RootFile::inspect_immutable_source(pin.file_pin()?,maximum as u64)?}
        else {RootFile::inspect(pin.file_pin()?,maximum as u64,executable)?};
    file.check()?;need(Stamp::from(&fs::symlink_metadata(&pin.path).map_err(|_|refused())?)==stamp)?;
    Ok((file,stamp))
}
fn selected_config()->Result<(RootFile,Stamp,Vec<u8>,Config),LabError>{
    let path=Path::new(CONFIG_PATH);
    let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)
        .open(path).map_err(|_|refused())?;
    let m=file.metadata().map_err(|_|refused())?;need(m.is_file())?;
    let stamp=Stamp::from(&m);stamp.root_immutable(CONFIG_MAX,false,false)?;
    let mut raw=Vec::new();file.by_ref().take(CONFIG_MAX as u64+1).read_to_end(&mut raw).map_err(|_|refused())?;
    need(raw.len() as u64==stamp.size_bytes&&Stamp::from(&file.metadata().map_err(|_|refused())?)==stamp)?;
    let pin=Pin{path:path.into(),sha256:hash(&raw),size_bytes:raw.len() as u64};
    let (held,held_stamp)=immutable(&pin,CONFIG_MAX,false,false)?;need(held_stamp==stamp&&held.original(CONFIG_MAX)?==raw)?;
    let config=decode(&raw,CONFIG_MAX)?;Ok((held,stamp,raw,config))
}

struct OwnedOperationalConfig {path:PathBuf,file:File,stamp:Stamp}
impl OwnedOperationalConfig {
    fn inspect(path:&Path,expected:&str)->Result<Self,LabError>{
        protected_path(path)?;
        let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)
            .open(path).map_err(|_|refused())?;
        let m=file.metadata().map_err(|_|refused())?;let stamp=Stamp::from(&m);
        need(m.is_file()&&m.uid()==COORDINATOR&&m.gid()==COORDINATOR&&m.nlink()==1
            &&matches!(m.mode()&0o7777,0o400|0o600)&&m.len()>0&&m.len()<=SOURCE_MAX as u64)?;
        let mut raw=Vec::new();file.by_ref().take(SOURCE_MAX as u64+1).read_to_end(&mut raw).map_err(|_|refused())?;
        need(raw.len() as u64==m.len()&&hash(&raw)==expected)?;
        let held=Self{path:path.into(),file,stamp};held.check()?;Ok(held)
    }
    fn check(&self)->Result<(),LabError>{
        need(Stamp::from(&self.file.metadata().map_err(|_|refused())?)==self.stamp
            &&Stamp::from(&fs::symlink_metadata(&self.path).map_err(|_|refused())?)==self.stamp)
    }
}
fn protected_path(path:&Path)->Result<(),LabError>{
    absolute(path)?;let mut current=PathBuf::from("/");
    for part in path.components().skip(1){current.push(part.as_os_str());let m=fs::symlink_metadata(&current).map_err(|_|refused())?;
        need(!m.file_type().is_symlink()&&(m.uid()==0||m.uid()==COORDINATOR)
            &&(!m.is_dir()||m.mode()&0o022==0))?;}
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Process {pid:u32,boot_id:String,uid:u32,gid:u32,no_new_privileges:bool,groups:Vec<u32>,capabilities:Vec<String>}
// systemd's NSS initialization may also list the process's primary group in
// Groups. That duplicate grants no access beyond Gid=11001. Every additional
// group, including Docker and root groups, remains forbidden.
fn coordinator_groups(groups:&[u32])->bool { groups.is_empty() || groups==[COORDINATOR] }
fn process()->Result<Process,LabError>{
    need(cfg!(target_os="linux"))?;
    let mut raw=String::new();File::open("/proc/self/status").map_err(|_|refused())?.take(65537)
        .read_to_string(&mut raw).map_err(|_|refused())?;need(raw.len()<=65536)?;
    let selected=["Uid","Gid","Groups","CapInh","CapPrm","CapEff","CapBnd","CapAmb","NoNewPrivs"];
    let mut fields=std::collections::BTreeMap::new();
    for line in raw.lines(){if let Some((name,value))=line.split_once(':'){if selected.contains(&name){need(fields.insert(name,value.trim()).is_none())?;}}}
    need(fields.len()==selected.len())?;
    for name in ["Uid","Gid"]{let values=fields[name].split_whitespace().map(str::parse::<u32>).collect::<Result<Vec<_>,_>>().map_err(|_|refused())?;
        need(values==vec![COORDINATOR;4])?;}
    let groups=fields["Groups"].split_whitespace().map(str::parse::<u32>).collect::<Result<Vec<_>,_>>().map_err(|_|refused())?;
    let capabilities=["CapInh","CapPrm","CapEff","CapBnd","CapAmb"].into_iter().map(|name|fields[name].to_owned()).collect::<Vec<_>>();
    need(coordinator_groups(&groups)&&fields["NoNewPrivs"]=="1"&&capabilities.iter().all(|v|v.len()==16&&v.bytes().all(|b|b==b'0')))?;
    let mut boot=String::new();File::open("/proc/sys/kernel/random/boot_id").map_err(|_|refused())?.take(38).read_to_string(&mut boot).map_err(|_|refused())?;
    need(boot.len()==37&&boot.ends_with('\n'))?;boot.pop();
    let value=Process{pid:std::process::id(),boot_id:boot,uid:COORDINATOR,gid:COORDINATOR,no_new_privileges:true,groups,capabilities};
    validate_process(&value)?;Ok(value)
}
fn validate_process(value:&Process)->Result<(),LabError>{
    need(value.pid>0&&value.pid<=i32::MAX as u32&&value.uid==COORDINATOR&&value.gid==COORDINATOR
        &&value.no_new_privileges&&coordinator_groups(&value.groups)&&value.capabilities.len()==5
        &&value.capabilities.iter().all(|v|v=="0000000000000000")&&value.boot_id.len()==36
        &&value.boot_id.bytes().enumerate().all(|(i,b)|if [8,13,18,23].contains(&i){b==b'-'}else{b.is_ascii_digit()||(b'a'..=b'f').contains(&b)}))
}
struct RunningImage {file:File,stamp:Stamp}
impl RunningImage {
    fn inspect(pin:&Pin,selected:&Stamp)->Result<Self,LabError>{
        need(cfg!(target_os="linux"))?;
        // This fixed kernel magic link deliberately refers to the running
        // image, not a caller path or current_exe path which may be replaced.
        let mut file=OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC|libc::O_NONBLOCK)
            .open("/proc/self/exe").map_err(|_|refused())?;
        let m=file.metadata().map_err(|_|refused())?;need(m.is_file())?;
        let stamp=Stamp::from(&m);stamp.root_immutable(EXECUTABLE_MAX,false,true)?;need(&stamp==selected)?;
        let mut raw=Vec::new();file.by_ref().take(EXECUTABLE_MAX as u64+1).read_to_end(&mut raw).map_err(|_|refused())?;
        need(raw.len() as u64==pin.size_bytes&&hash(&raw)==pin.sha256&&Stamp::from(&file.metadata().map_err(|_|refused())?)==stamp)?;
        Ok(Self{file,stamp})
    }
    fn check(&self)->Result<(),LabError>{need(Stamp::from(&self.file.metadata().map_err(|_|refused())?)==self.stamp)}
}

/// Opaque actual local source and current daemon lifetime; no Deserialize/Clone.
pub struct LoadedAdministrativeSource {
    config:Config,release:Release,config_raw:Vec<u8>,release_raw:Vec<u8>,config_stamp:Stamp,release_stamp:Stamp,
    executable_stamp:Stamp,file_stamps:Vec<Stamp>,held:Vec<RootFile>,operational_file:OwnedOperationalConfig,
    operational:FixedOperationalVerifier,daemon:identity::ObservedUnit,image:RunningImage,process:Process,
}
impl LoadedAdministrativeSource {
    pub fn inspect_selected()->Result<Self,LabError>{
        need(cfg!(target_os="linux"))?;let actual_process=process()?;
        let (config_file,config_stamp,config_raw,config)=selected_config()?;
        let (release_file,release_stamp)=immutable(&config.release,RELEASE_MAX,false,false)?;
        let release_raw=release_file.original(RELEASE_MAX)?;let release:Release=decode(&release_raw,RELEASE_MAX)?;
        let selected=validate_config(&config,&release)?;
        let actual_argv=std::env::args_os().map(|value|value.into_string().map_err(|_|refused())).collect::<Result<Vec<_>,_>>()?;
        need(actual_argv==config.unit.argv)?;
        let (executable,executable_stamp)=immutable(&release.executable,EXECUTABLE_MAX,false,true)?;
        let image=RunningImage::inspect(&release.executable,&executable_stamp)?;
        let mut held=vec![config_file,release_file,executable];let mut file_stamps=Vec::new();
        for pin in &release.files{let (file,stamp)=immutable(pin,SOURCE_MAX,true,false)?;held.push(file);file_stamps.push(stamp);}
        let operational_file=OwnedOperationalConfig::inspect(&config.selection.operational_config,&config.operational_config_sha256)?;
        let operational=FixedOperationalVerifier::load(&config.selection.operational_config)?;
        need(operational.profile()=="fixed_linux_retirement_checker_v1"&&operational.document_sha256()==config.activation_document_sha256)?;
        operational_file.check()?;
        let bus=identity::SelectedBusCustody::new(config.bus.run.selected()?,config.bus.directory.selected()?,config.bus.socket.selected()?,
            config.bus.pid,config.bus.uid,config.bus.gid)?;
        let reader=identity::FixedSystemdReader::new(&config.bus.busctl_sha256,bus)?;
        let daemon=reader.observe(&selected,identity::ExpectedPhase::DaemonReadySelf,&identity::Cancellation::new())
            .map_err(|_|refused())?;
        need(daemon.main_pid()==actual_process.pid&&process()?==actual_process)?;
        let source=Self{config,release,config_raw,release_raw,config_stamp,release_stamp,executable_stamp,file_stamps,held,
            operational_file,operational,daemon,image,process:actual_process};
        source.check_held()?;Ok(source)
    }
    pub fn selection(&self)->&AdministrativeSelection{&self.config.selection}
    fn check_held(&self)->Result<(),LabError>{
        for file in &self.held{file.check()?;}self.operational_file.check()?;self.image.check()?;self.daemon.check_lifetime()?;
        need(process()?==self.process)
    }
}

struct HeldPath {path:PathBuf,file:File,identity:PhysicalIdentity,directory:bool}
impl HeldPath {
    fn inspect(path:&Path,expected:&PhysicalIdentity,directory:bool)->Result<Self,LabError>{
        protected_path(path)?;expected.validate(directory)?;
        let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK
            |if directory {libc::O_DIRECTORY}else{0}).open(path).map_err(|_|refused())?;
        let held=Self{path:path.into(),file,identity:expected.clone(),directory};held.check()?;Ok(held)
    }
    fn check(&self)->Result<(),LabError>{
        let held=self.file.metadata().map_err(|_|refused())?;let path=fs::symlink_metadata(&self.path).map_err(|_|refused())?;
        need(!path.file_type().is_symlink()&&held.is_dir()==self.directory&&path.is_dir()==self.directory
            &&(self.directory||held.is_file()&&path.is_file()&&held.nlink()==1&&path.nlink()==1)
            &&PhysicalIdentity::from(&held)==self.identity&&PhysicalIdentity::from(&path)==self.identity)
    }
}
/// One Store-owned physical source/session. Arc identity is checked separately
/// from historical generation/path data. No public constructor or serializer.
pub struct AdministrativeRuntime {source:LoadedAdministrativeSource,paths:Vec<HeldPath>,session_sha256:String}
impl AdministrativeRuntime {
    pub(crate) fn session_sha256(&self)->&str{&self.session_sha256}
    pub(crate) fn check_held(&self)->Result<(),LabError>{self.source.check_held()?;for path in &self.paths{path.check()?;}Ok(())}
    pub(crate) fn operational_verifier(&self)->&FixedOperationalVerifier{&self.source.operational}
    pub(crate) fn executable_sha256(&self)->&str{&self.source.release.executable.sha256}
    pub(crate) fn check_connection(&self,connection:&rusqlite::Connection)->Result<(),LabError>{
        need(connection.path()==self.source.config.selection.database.to_str())?;
        let mut moved=-1;
        connection.file_control(Some("main"),rusqlite::FileControl::HasMoved(&mut moved)).map_err(|_|refused())?;
        need(moved==0)?;for path in &self.paths{path.check()?;}Ok(())
    }
    pub(crate) fn check_store(&self,store:&Store)->Result<(),LabError>{
        let runtime=store.administrative_runtime.as_ref().ok_or_else(refused)?;
        need(std::ptr::eq(runtime.as_ref(),self)&&store.operating_mode.is_administrative()
            &&store.info()?.generation==self.source.config.selection.generation
            &&PhysicalIdentity::from(&store._writer_lock.metadata().map_err(|_|refused())?)==self.source.config.physical_store.writer_lock)?;
        need(store.artifacts.root()==self.paths[2].path&&store.private_artifacts.root()==self.paths[3].path
            &&store.private_archives.root()==self.paths[4].path)?;
        self.check_held()?;self.check_connection(&store.connection)
    }
    pub(crate) fn retained_original(&self)->Result<Vec<u8>,LabError>{
        // Cached metadata/transcript only; no manager/checker query or renewed
        // freshness is needed to preserve the already captured source.
        let originals=self.source.daemon.private_originals().iter().map(|part|ManagerOriginal{
            operation_kind:part.operation_kind().into(),operation_name:part.property().into(),stdout:Raw::new(part.stdout()),
            stderr:Raw::new(part.stderr()),exit_code:part.exit_code(),complete:part.complete(),child_reaped:part.child_reaped(),
        }).collect();
        let original=Original{schema_version:1,profile:ORIGINAL.into(),generation:self.source.config.selection.generation.clone(),
            source_config:Raw::new(&self.source.config_raw),release:Raw::new(&self.source.release_raw),config_stamp:self.source.config_stamp.clone(),
            release_stamp:self.source.release_stamp.clone(),executable_stamp:self.source.executable_stamp.clone(),
            file_stamps:self.source.file_stamps.clone(),
            operational_config_stamp:self.source.operational_file.stamp.clone(),process:self.source.process.clone(),
            invocation_id:*self.source.daemon.invocation_id(),manager_originals:originals,physical_store:self.source.config.physical_store.clone()};
        let raw=record(&original)?;need(raw.len()<=ORIGINAL_MAX)?;Ok(raw)
    }
}
impl Store {
    pub fn open_administrative_registry(source:LoadedAdministrativeSource)->Result<Self,LabError>{
        source.check_held()?;let selected=source.selection().clone();
        let mut store=Store::open(&selected.database,&selected.generation)?;
        let physical=&source.config.physical_store;
        let inputs=[(selected.database.clone(),&physical.database,false),(crate::lock_path(&selected.database),&physical.writer_lock,false),
            (store.artifacts.root().into(),&physical.artifacts,true),(store.private_artifacts.root().into(),&physical.private_artifacts,true),
            (store.private_archives.root().into(),&physical.private_archives,true)];
        let paths=inputs.into_iter().map(|(path,pin,directory)|HeldPath::inspect(&path,pin,directory)).collect::<Result<Vec<_>,_>>()?;
        let (_,current)=lab_core::activation::current(&crate::SqlReader(&store.connection))?.ok_or_else(refused)?;
        need(current.activation_id==source.config.activation_document_sha256
            &&current.document.target_generation==selected.generation)?;
        let session_sha256=crate::admin_registry_execution::fresh_session_nonce()?;
        let runtime=Arc::new(AdministrativeRuntime{source,paths,session_sha256});
        runtime.check_held()?;runtime.check_connection(&store.connection)?;
        store.operating_mode=OperatingMode::from_held_administrative_source(&runtime)?;
        store.administrative_runtime=Some(runtime.clone());runtime.check_store(&store)?;
        Ok(store)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {base64:String,sha256:String,size_bytes:u64}
impl Raw {
    fn new(raw:&[u8])->Self{Self{base64:STANDARD.encode(raw),sha256:hash(raw),size_bytes:raw.len() as u64}}
    fn bytes(&self,maximum:usize,empty:bool)->Result<Vec<u8>,LabError>{
        need(self.size_bytes<=maximum as u64&&(empty||self.size_bytes>0)&&self.base64.len()<=maximum.div_ceil(3)*4)?;
        let raw=STANDARD.decode(&self.base64).map_err(|_|refused())?;
        need(raw.len() as u64==self.size_bytes&&hash(&raw)==self.sha256&&STANDARD.encode(&raw)==self.base64)?;Ok(raw)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagerOriginal {operation_kind:String,operation_name:String,stdout:Raw,stderr:Raw,exit_code:Option<i32>,complete:bool,child_reaped:bool}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Original {schema_version:u32,profile:String,generation:String,source_config:Raw,release:Raw,config_stamp:Stamp,release_stamp:Stamp,
    executable_stamp:Stamp,file_stamps:Vec<Stamp>,operational_config_stamp:Stamp,process:Process,invocation_id:[u8;16],manager_originals:Vec<ManagerOriginal>,physical_store:PhysicalStore}
pub(crate) struct RetainedSourceIdentity {pub(crate) generation:String,pub(crate) executable_sha256:String}
/// Historical closed data verification only. No I/O, current PID/lifetime,
/// source freshness, Store constructor or runtime/send capability is returned.
pub(crate) fn verify_retained_original(raw:&[u8],generation:&str)->Result<RetainedSourceIdentity,LabError>{
    let original:Original=decode(raw,ORIGINAL_MAX)?;
    need(original.schema_version==1&&original.profile==ORIGINAL&&original.generation==generation)?;
    let config:Config=decode(&original.source_config.bytes(CONFIG_MAX,false)?,CONFIG_MAX)?;
    let release_raw=original.release.bytes(RELEASE_MAX,false)?;let release:Release=decode(&release_raw,RELEASE_MAX)?;
    let selected=validate_config(&config,&release)?;
    need(config.selection.generation==generation&&hash(&release_raw)==config.release.sha256
        &&release_raw.len() as u64==config.release.size_bytes&&original.physical_store==config.physical_store)?;
    original.config_stamp.root_immutable(CONFIG_MAX,false,false)?;
    original.release_stamp.root_immutable(RELEASE_MAX,false,false)?;
    original.executable_stamp.root_immutable(EXECUTABLE_MAX,false,true)?;
    need(original.file_stamps.len()==release.files.len())?;
    for (stamp,pin) in original.file_stamps.iter().zip(&release.files){stamp.root_immutable(SOURCE_MAX,true,false)?;need(stamp.size_bytes==pin.size_bytes)?;}
    need(original.config_stamp.size_bytes==original.source_config.size_bytes
        &&original.release_stamp.size_bytes==config.release.size_bytes&&original.executable_stamp.size_bytes==release.executable.size_bytes
        &&original.operational_config_stamp.identity.uid==COORDINATOR&&original.operational_config_stamp.identity.gid==COORDINATOR
        &&matches!(original.operational_config_stamp.identity.mode,0o400|0o600)&&original.operational_config_stamp.links==1
        &&original.operational_config_stamp.size_bytes>0&&original.operational_config_stamp.size_bytes<=SOURCE_MAX as u64)?;
    validate_process(&original.process)?;need(original.manager_originals.len()==32)?;
    let bytes=original.manager_originals.iter().map(|part|Ok((part.stdout.bytes(32*1024,false)?,part.stderr.bytes(4*1024,true)?)))
        .collect::<Result<Vec<_>,LabError>>()?;
    let parts=original.manager_originals.iter().zip(&bytes).map(|(part,(stdout,stderr))|identity::RetainedManagerOriginal{
        operation_kind:&part.operation_kind,operation_name:&part.operation_name,stdout,stderr,exit_code:part.exit_code,
        complete:part.complete,child_reaped:part.child_reaped}).collect::<Vec<_>>();
    identity::verify_retained_launch(&selected,original.process.pid,&original.invocation_id,&parts)?;
    Ok(RetainedSourceIdentity{generation:generation.into(),executable_sha256:release.executable.sha256})
}

#[cfg(test)]
mod tests {
    use super::*;
    fn selection()->AdministrativeSelection{AdministrativeSelection{database:"/var/lib/research-lab/state/lab.db".into(),
        generation:"generated".into(),token_file:"/var/lib/research-lab/control/token".into(),listen:"127.0.0.1:8765".parse().unwrap(),
        operational_config:"/var/lib/research-lab/control/activation.json".into()}}
    fn argv()->Vec<String>{let s=selection();vec!["/opt/generated/labd".into(),MODE.into(),"--db".into(),s.database.to_str().unwrap().into(),
        "--generation".into(),s.generation,"--token-file".into(),s.token_file.to_str().unwrap().into(),"--listen".into(),s.listen.to_string(),
        "--activation-config".into(),s.operational_config.to_str().unwrap().into()]}
    #[test]
    fn public_selection_is_closed_loopback_comparison_data_only(){
        let s=selection();s.validate().unwrap();let raw=record(&s).unwrap();let _:AdministrativeSelection=decode(&raw,CONFIG_MAX).unwrap();
        let mut nonlocal=s.clone();nonlocal.listen="0.0.0.0:8765".parse().unwrap();assert!(nonlocal.validate().is_err());
        let mut relative=s.clone();relative.database="relative/lab.db".into();assert!(relative.validate().is_err());
        let mut alias=s.clone();alias.token_file=alias.database.clone();assert!(alias.validate().is_err());
        let mut value=serde_json::to_value(s).unwrap();value["qualified"]=true.into();
        assert!(decode::<AdministrativeSelection>(&record(&value).unwrap(),CONFIG_MAX).is_err());
    }
    #[test]
    fn argv_requires_exact_control_profile_and_all_fixed_selected_values(){
        let selected=selection();let actual=argv();validate_argv(&selected,Path::new("/opt/generated/labd"),&actual).unwrap();
        for index in [1,3,5,7,9,11]{let mut changed=actual.clone();changed[index]="different".into();
            assert!(validate_argv(&selected,Path::new("/opt/generated/labd"),&changed).is_err());}
        let mut sdk=actual.clone();sdk.extend(["--provisioning-systemd-startup".into(),"v1".into()]);
        assert!(validate_argv(&selected,Path::new("/opt/generated/labd"),&sdk).is_err());
        let mut duplicate=actual;duplicate[10]="--db".into();assert!(validate_argv(&selected,Path::new("/opt/generated/labd"),&duplicate).is_err());
    }
    #[test]
    fn worker_identity_or_extra_privilege_never_matches_coordinator_process(){
        let good=Process{pid:42,boot_id:"11111111-1111-1111-1111-111111111111".into(),uid:11001,gid:11001,
            no_new_privileges:true,groups:vec![],capabilities:vec!["0000000000000000".into();5]};
        validate_process(&good).unwrap();let mut worker=good.clone();worker.uid=10001;assert!(validate_process(&worker).is_err());
        let mut groups=good.clone();groups.groups.push(988);assert!(validate_process(&groups).is_err());
        let mut caps=good.clone();caps.capabilities[2]="0000000000000001".into();assert!(validate_process(&caps).is_err());
        let mut privilege=good;privilege.no_new_privileges=false;assert!(validate_process(&privilege).is_err());
    }
    #[test]
    fn systemd_primary_group_duplicate_is_allowed_but_no_additional_group_is(){
        let mut actual=Process{pid:42,boot_id:"11111111-1111-1111-1111-111111111111".into(),uid:COORDINATOR,gid:COORDINATOR,
            no_new_privileges:true,groups:vec![COORDINATOR],capabilities:vec!["0000000000000000".into();5]};
        validate_process(&actual).unwrap();
        // Replayed source originals preserve the exact measured group list.
        let raw=record(&actual).unwrap();let decoded:Process=decode(&raw,CONFIG_MAX).unwrap();
        assert_eq!(decoded.groups,vec![COORDINATOR]);validate_process(&decoded).unwrap();
        for groups in [vec![0],vec![988],vec![11002],vec![COORDINATOR,0],vec![COORDINATOR,988],
            vec![COORDINATOR,COORDINATOR]] {
            actual.groups=groups;assert!(validate_process(&actual).is_err());
        }
        actual.groups=vec![COORDINATOR];actual.gid=11002;assert!(validate_process(&actual).is_err());
    }
    #[test]
    fn writable_or_nonroot_source_stamp_cannot_be_a_loaded_release(){
        let good=Stamp{identity:PhysicalIdentity{device:1,inode:2,uid:0,gid:0,mode:0o555},size_bytes:3,links:1,
            mtime:0,mtime_ns:0,ctime:0,ctime_ns:0};good.root_immutable(10,false,true).unwrap();
        let mut writable=good.clone();writable.identity.mode=0o755;assert!(writable.root_immutable(10,false,true).is_err());
        let mut owned=good.clone();owned.identity.uid=11001;assert!(owned.root_immutable(10,false,true).is_err());
        let mut linked=good;linked.links=2;assert!(linked.root_immutable(10,false,true).is_err());
    }
    #[test]
    fn reference_codec_preserves_empty_channels_without_accepting_missing_or_changed_bytes(){
        assert_eq!(Raw::new(b"").bytes(4096,true).unwrap(),Vec::<u8>::new());
        assert!(Raw::new(b"").bytes(4096,false).is_err());
        let mut changed=Raw::new(b"generated");changed.sha256="0".repeat(64);assert!(changed.bytes(4096,false).is_err());
        let mut size=Raw::new(b"generated");size.size_bytes+=1;assert!(size.bytes(4096,false).is_err());
        assert!(Raw::new(b"generated").bytes(1,false).is_err());
    }
    #[test]
    fn retained_parser_never_accepts_a_qualification_flag_or_generation_in_place_of_originals(){
        for value in [serde_json::json!({"qualified":true,"generation":"generated"}),
            serde_json::json!({"schema_version":1,"profile":ORIGINAL,"generation":"generated"})]{
            assert!(verify_retained_original(&record(&value).unwrap(),"generated").is_err());}
    }
    #[test]
    fn sqlite_connection_path_and_inode_motion_probe_is_supported_without_issuing_runtime(){
        // Real generated DB only when root runs this unit. No source/runtime
        // fixture constructor is supplied, and no canonical Store is opened.
        let temp=tempfile::tempdir().unwrap();let path=temp.path().join("generated.db");
        let connection=rusqlite::Connection::open(&path).unwrap();
        connection.execute_batch("CREATE TABLE generated(value INTEGER);").unwrap();
        let mut moved=-1;connection.file_control(Some("main"),rusqlite::FileControl::HasMoved(&mut moved)).unwrap();assert_eq!(moved,0);
        fs::rename(&path,temp.path().join("moved.db")).unwrap();
        connection.file_control(Some("main"),rusqlite::FileControl::HasMoved(&mut moved)).unwrap();assert_eq!(moved,1);
    }
}
