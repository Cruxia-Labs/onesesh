//! Finite retained provider workspace slots. This is a mechanical capacity
//! counter, not execution authority, a disk reservation or an effect retry.
//! Installation is explicit on an empty root. Reads never initialize controls.
use lab_core::LabError;
use crate::existing_host::physical_capacity::{Location, Profile};
use serde::{Deserialize, Serialize};
use std::{fs::{self, File, OpenOptions}, io::{Read, Write}, os::{fd::AsRawFd,
    unix::fs::{MetadataExt, OpenOptionsExt}}, path::{Path, PathBuf},
    sync::Arc, time::{SystemTime, UNIX_EPOCH}};

#[path="provider_workspace_mapping.rs"]
pub(crate) mod mapping;

#[path="provider_workspace_revision.rs"]
pub mod revision;

#[cfg(any(target_os = "linux", test))]
#[path = "provider_workspace_archive.rs"]
pub mod archive;

pub const GEOMETRY_ARGUMENT: &str = "--provider-workspace-geometry";
pub const HASH_ARGUMENT: &str = "--provider-workspace-geometry-sha256";
const JOURNAL: &str = ".provider-workspace-slots-v1";
const MAX_HEADER: usize = 4096;
const MAX_JOURNAL: usize = crate::existing_host::physical_capacity::PROVIDER_SLOT_JOURNAL_BYTES as usize;
const MAX_GEOMETRY: usize = 64 * 1024;

fn invalid(s: &str) -> LabError { LabError::Invalid(s.into()) }
fn need(ok: bool, s: &str) -> Result<(), LabError> { if ok {Ok(())} else {Err(invalid(s))} }
fn storage(_: std::io::Error) -> LabError { LabError::Storage("provider workspace custody or capacity unavailable".into()) }
fn hash(b: &[u8]) -> String { sagrada_lab::sha256(b) }
fn encoded<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(|_| invalid("workspace encoding"))?)
}
fn mount_id(file: &File) -> Result<u64, LabError> {
    #[cfg(target_os="linux")]
    {
        let mut bytes=Vec::new();
        File::open(format!("/proc/thread-self/fdinfo/{}",file.as_raw_fd())).map_err(storage)?
            .take(4097).read_to_end(&mut bytes).map_err(storage)?;
        need(bytes.len()<=4096,"workspace fdinfo exceeds bound")?;
        let value=std::str::from_utf8(&bytes).map_err(|_|invalid("workspace fdinfo encoding"))?;
        value.lines().find_map(|s|s.strip_prefix("mnt_id:\t"))
            .and_then(|s|s.parse().ok()).ok_or_else(||invalid("workspace mount identity missing"))
    }
    #[cfg(not(target_os="linux"))]
    { let _=file; Err(invalid("provider workspace capacity requires Linux")) }
}
fn directory(path: &Path) -> Result<File, LabError> {
    need(path.is_absolute() && path.components().all(|c|matches!(c,
        std::path::Component::RootDir|std::path::Component::Normal(_))),"workspace path must be absolute")?;
    let mut p=PathBuf::new();
    for c in path.components() { p.push(c); let m=fs::symlink_metadata(&p).map_err(storage)?;
        need(!m.file_type().is_symlink()&&(m.uid()==0||m.uid()==unsafe{libc::geteuid()})
            && (m.mode()&0o022==0 || (m.uid()==0&&m.is_dir()&&m.mode()&0o7777==0o1777)),
            "workspace ancestor custody differs")?; }
    let file=OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(storage)?;
    let m=file.metadata().map_err(storage)?;
    need(m.is_dir() && m.uid()==unsafe{libc::geteuid()} && m.mode()&0o7777==0o700,"workspace root is not private")?;
    Ok(file)
}
fn location(file: &File) -> Result<Location,LabError> {
    let m=file.metadata().map_err(storage)?;
    Ok(Location{device:m.dev(),inode:m.ino(),mount_id:mount_id(file)?})
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Header {
    schema_version:u32, geometry_sha256:String, generation:String,
    root:Location, slot_journal:Location, adapter_release_sha256:String, installed_daemon_sha256:String,
    maximum_attempts:u32,
}
struct Inner { root:PathBuf, held:File, journal:File, header:Header, header_bytes:Vec<u8>, source_bound_profile:String,
    valid_from:u64, valid_until:u64, boot_id:String,
    mapping:Option<mapping::Guard>,mapped_profile:Option<Profile> }
#[derive(Clone)]
pub struct Capacity(Arc<Inner>);

/// Bounded local inspection; this is neither dispatch nor a physical reserve.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapacityStatus {
    pub schema_version: u32,
    pub profile: String,
    pub geometry_sha256: String,
    pub generation: String,
    pub root: Location,
    pub slot_journal: Location,
    pub maximum_attempts: u32,
    pub retained_slots: u32,
    pub execution_authority: bool,
    pub physical_capacity_reserved: bool,
}

/// Historical projection of a live held guard, not a deserializable capability.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservedSelection {
    pub status:CapacityStatus,
    pub adapter_release_sha256:String,
    pub installed_daemon_sha256:String,
    #[serde(skip_serializing_if="Option::is_none")]
    pub namespace:Option<mapping::Record>,
}

impl Capacity {
    pub fn source_bound_profile(&self) -> &str { &self.0.source_bound_profile }

    fn expected(profile:&Profile) -> Result<Header,LabError> {
        profile.bounds()?;
        Ok(Header{schema_version:1,geometry_sha256:hash(&encoded(profile)?),generation:profile.generation.clone(),
            root:profile.provider_workspaces.root,slot_journal:profile.provider_workspaces.slot_journal,
            adapter_release_sha256:profile.provider_workspaces.adapter_release_sha256.clone(),
            installed_daemon_sha256:profile.installed_daemon_sha256.clone(),maximum_attempts:profile.provider_workspaces.maximum_attempts})
    }
    /// Explicit empty-root preparation. The returned file identity must enter
    /// the protected geometry before initialization; no profile is inferred.
    pub fn prepare_empty_journal(root:&Path) -> Result<Location,LabError> {
        let held=directory(root)?;
        let mut entries=fs::read_dir(root).map_err(storage)?;
        need(entries.next().is_none(),"workspace installation requires an empty root")?;
        let file=OpenOptions::new().read(true).write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(root.join(JOURNAL)).map_err(storage)?;
        file.sync_all().map_err(storage)?;held.sync_all().map_err(storage)?;
        need(location(&directory(root)?)?==location(&held)?,"workspace root changed during preparation")?;
        location(&file)
    }
    /// Identity-only read of an existing private root. Does not create controls.
    pub fn root_identity(root: &Path) -> Result<Location, LabError> {
        location(&directory(root)?)
    }
    /// Explicit initialization only on the pinned, empty, prepared journal.
    /// Partial installation is retained and refuses reopening; never reset it.
    pub fn install_empty(root:&Path,profile:&Profile) -> Result<(),LabError> {
        need(profile.provider_workspaces.retired_archive.is_none(), "archive selection requires a retained mapped journal")?;
        let expected=Self::expected(profile)?;
        let held=directory(root)?;
        need(location(&held)?==expected.root,"workspace root differs from geometry")?;
        let mut entries=fs::read_dir(root).map_err(storage)?;
        let first=entries.next().ok_or_else(||invalid("prepared workspace journal absent"))?.map_err(storage)?;
        need(first.file_name()==JOURNAL && entries.next().is_none(),"workspace initialization requires only its prepared journal")?;
        let mut raw=encoded(&expected)?;
        need(raw.len()<MAX_HEADER,"workspace header too large")?;
        raw.push(b'\n');
        let mut file=OpenOptions::new().read(true).write(true)
            .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(root.join(JOURNAL)).map_err(storage)?;
        need(unsafe{libc::flock(file.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0,"workspace initialization busy")?;
        let m=file.metadata().map_err(storage)?;
        need(location(&file)?==expected.slot_journal && m.is_file()&&m.len()==0&&m.nlink()==1
            &&m.uid()==unsafe{libc::geteuid()}&&m.mode()&0o7777==0o600,"prepared workspace journal differs or is already initialized")?;
        file.write_all(&raw).map_err(storage)?; file.sync_all().map_err(storage)?;
        need(location(&directory(root)?)?==expected.root,"workspace changed during installation")?;
        held.sync_all().map_err(storage)
    }
    fn open(root:&Path,profile:&Profile) -> Result<Self,LabError> {
        need(profile.provider_workspaces.retired_archive.is_none(), "archive selection requires a retained mapped journal")?;
        let header=Self::expected(profile)?;
        let held=directory(root)?;
        need(location(&held)?==header.root,"workspace root differs from geometry")?;
        let journal=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)
            .open(root.join(JOURNAL)).map_err(storage)?;
        let mut header_bytes=encoded(&header)?;header_bytes.push(b'\n');
        let result=Self(Arc::new(Inner{root:root.into(),held,journal,header,header_bytes,
            source_bound_profile:profile.provider_workspaces.source_bound_profile.clone(),
            valid_from:profile.valid_from_unix_seconds,valid_until:profile.valid_until_unix_seconds,boot_id:profile.boot_id.clone(),mapping:None,mapped_profile:None}));
        let locked=result.lock()?;
        result.slots(&locked)?;
        Ok(result)
    }
    fn mapped(root:&Path,profile:&Profile,pin:crate::activation::FilePin,initialize:bool)->Result<Self,LabError>{
        need(!initialize || profile.provider_workspaces.retired_archive.is_none(),
            "archive selection cannot initialize a new journal")?;
        let header=Self::expected(profile)?;let held=directory(root)?;
        let journal=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(root.join(JOURNAL)).map_err(storage)?;
        let mapping=mapping::Guard::acquire(root,&held,&journal,pin.clone(),profile)?;
        let mut header_bytes=encoded(&serde_json::json!({"schema_version":2,"profile":"provider_workspace_mapped_header_v2","host_geometry":header,"layout_sha256":pin.sha256}))?;header_bytes.push(b'\n');
        need(header_bytes.len()<MAX_HEADER,"mapped workspace header bound")?;
        if initialize {
            let mut entries=fs::read_dir(root).map_err(storage)?;
            let first=entries.next().ok_or_else(||invalid("prepared workspace journal absent"))?.map_err(storage)?;
            need(first.file_name()==JOURNAL&&entries.next().is_none(),"workspace initialization requires only journal")?;
            need(unsafe{libc::flock(journal.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0,"workspace initialization busy")?;
            let m=journal.metadata().map_err(storage)?;
            need(m.is_file()&&m.len()==0&&m.nlink()==1&&m.uid()==unsafe{libc::geteuid()}&&m.mode()&0o7777==0o600,"mapped workspace journal not empty private file")?;
            mapping.current(root,&held,&journal,profile)?;
            (&journal).write_all(&header_bytes).map_err(storage)?;journal.sync_all().map_err(storage)?;held.sync_all().map_err(storage)?;
            need(unsafe{libc::flock(journal.as_raw_fd(),libc::LOCK_UN)}==0,"workspace initialization unlock")?;
        }
        let result=Self(Arc::new(Inner{root:root.into(),held,journal,header,header_bytes,
            source_bound_profile:profile.provider_workspaces.source_bound_profile.clone(),
            valid_from:profile.valid_from_unix_seconds,valid_until:profile.valid_until_unix_seconds,boot_id:profile.boot_id.clone(),
            mapping:Some(mapping),mapped_profile:Some(profile.clone())}));
        let locked=result.lock()?;result.slots(&locked)?;Ok(result)
    }
    pub(crate) fn mapped_header_selected(root:&Path)->Result<bool,LabError>{
        let held=directory(root)?;let before_root=location(&held)?;
        let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(root.join(JOURNAL)).map_err(storage)?;
        let before=file.metadata().map_err(storage)?;
        let valid=|m:&fs::Metadata|m.is_file()&&m.nlink()==1&&m.uid()==unsafe{libc::geteuid()}&&m.mode()&0o7777==0o600&&m.len()<=MAX_JOURNAL as u64;
        need(valid(&before),"workspace selector journal custody differs")?;
        let mut raw=Vec::new();Read::by_ref(&mut file).take(MAX_HEADER as u64).read_to_end(&mut raw).map_err(storage)?;
        let after=file.metadata().map_err(storage)?;let named=fs::symlink_metadata(root.join(JOURNAL)).map_err(storage)?;
        let same=|m:&fs::Metadata|valid(m)&&m.dev()==before.dev()&&m.ino()==before.ino()&&m.len()==before.len()&&m.mtime()==before.mtime()&&m.mtime_nsec()==before.mtime_nsec()&&m.ctime()==before.ctime()&&m.ctime_nsec()==before.ctime_nsec();
        need(same(&after)&&same(&named)&&location(&directory(root)?)?==before_root,"workspace selector changed")?;
        let end=raw.iter().position(|b|*b==b'\n').ok_or_else(||invalid("workspace header absent"))?;
        let value=lab_core::decode_record_json(&raw[..end])?;
        match value.get("schema_version").and_then(|v|v.as_u64()) {Some(1)=>Ok(false),Some(2)=>Ok(true),_=>Err(invalid("workspace header version"))}
    }
    pub(crate) fn load_mapped_selected(root:&Path,profile:&Profile,verifier:&crate::activation::FixedOperationalVerifier)->Result<Self,LabError>{
        Self::mapped(root,profile,verifier.workspace_layout_pin()?,false)
    }
    pub fn initialize_mapped_installed(root:&Path,path:&Path,expected_hash:&str,generation:&str,adapter:&str,layout:&Path,layout_hash:&str)->Result<CapacityStatus,LabError>{
        let profile=installed_profile(path,expected_hash,generation,adapter)?;
        Self::mapped(root,&profile,crate::activation::FilePin{path:layout.into(),sha256:layout_hash.into()},true)?.inspect()
    }
    /// Pins the installed root-protected profile and actual daemon executable.
    /// This verifies only workspace geometry; full-host qualification is separate.
    pub fn load(root:&Path,path:&Path,expected_hash:&str,generation:&str,adapter:&str) -> Result<Self,LabError> {
        let profile=installed_profile(path,expected_hash,generation,adapter)?;
        Self::open(root,&profile)
    }
    /// Version-selected provider loading shares the inspector's exact namespace guard.
    pub fn load_with_verifier(root:&Path,path:&Path,expected_hash:&str,generation:&str,adapter:&str,verifier:&crate::activation::FixedOperationalVerifier)->Result<Self,LabError>{
        let profile=installed_profile(path,expected_hash,generation,adapter)?;
        if Self::mapped_header_selected(root)? {Self::load_mapped_selected(root,&profile,verifier)}else{Self::open(root,&profile)}
    }
    /// Trusted internal selection already held/rechecked by the storage
    /// inspector, including actual caller-image custody. This reopens the same
    /// immutable journal; it neither installs nor reserves an attempt slot.
    pub(crate) fn load_selected(root:&Path,profile:&Profile)->Result<Self,LabError> {
        Self::open(root,profile)
    }
    /// Explicit operator action. Verify the protected selection and this exact
    /// executable before writing the empty pinned journal; never reset a tail.
    pub fn initialize_installed(root:&Path,path:&Path,expected_hash:&str,generation:&str,adapter:&str) -> Result<CapacityStatus,LabError> {
        let profile=installed_profile(path,expected_hash,generation,adapter)?;
        Self::install_empty(root,&profile)?;
        Self::open(root,&profile)?.inspect()
    }
    pub fn inspect(&self) -> Result<CapacityStatus,LabError> {
        let locked=self.lock()?;
        let slots=self.slots(&locked)?;
        Ok(CapacityStatus {schema_version:if self.0.mapping.is_some(){2}else{1},profile:if self.0.mapping.is_some(){"provider_workspace_capacity_status_v2"}else{"provider_workspace_capacity_status_v1"}.into(),
            geometry_sha256:self.0.header.geometry_sha256.clone(),generation:self.0.header.generation.clone(),
            root:self.0.header.root,slot_journal:self.0.header.slot_journal,
            maximum_attempts:self.0.header.maximum_attempts,retained_slots:slots.len() as u32,
            execution_authority:false,physical_capacity_reserved:false})
    }
    pub(crate) fn observe_selection(&self)->Result<ObservedSelection,LabError> {
        Ok(ObservedSelection {status:self.inspect()?,
            adapter_release_sha256:self.0.header.adapter_release_sha256.clone(),
            installed_daemon_sha256:self.0.header.installed_daemon_sha256.clone(),namespace:self.0.mapping.as_ref().map(|m|m.record().clone())})
    }
    fn current(&self) -> Result<(),LabError> {
        let (expected_root,expected_slot)=if let Some(mapping)=&self.0.mapping {
            mapping.current(&self.0.root,&self.0.held,&self.0.journal,self.0.mapped_profile.as_ref().ok_or_else(||invalid("mapped profile absent"))?)?;
            (mapping.record().local_root,mapping.record().local_slot)
        }else{(self.0.header.root,self.0.header.slot_journal)};
        need(location(&self.0.held)?==expected_root && location(&directory(&self.0.root)?)?==expected_root,
            "workspace root changed")?;
        let a=self.0.journal.metadata().map_err(storage)?;
        let b=fs::symlink_metadata(self.0.root.join(JOURNAL)).map_err(storage)?;
        need(location(&self.0.journal)?==expected_slot
            && a.is_file() && b.is_file() && !b.file_type().is_symlink() && a.dev()==b.dev() && a.ino()==b.ino()
            && a.nlink()==1 && b.nlink()==1 && a.uid()==unsafe{libc::geteuid()} && b.uid()==a.uid()
            && a.mode()&0o7777==0o600 && b.mode()&0o7777==0o600 && a.len()<=MAX_JOURNAL as u64,
            "workspace slot journal changed")
    }
    fn lock(&self) -> Result<File,LabError> {
        self.current()?;
        // A fresh open description serializes both threads and processes. A
        // duplicated persistent FD would share flock ownership across clones.
        let f=OpenOptions::new().read(true).append(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)
            .open(self.0.root.join(JOURNAL)).map_err(storage)?;
        need(unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0,"workspace capacity is busy")?;
        self.current()?;
        let a=f.metadata().map_err(storage)?;let b=self.0.journal.metadata().map_err(storage)?;
        need(a.dev()==b.dev()&&a.ino()==b.ino(),"workspace slot lock changed")?;
        Ok(f)
    }
    fn slots(&self,locked:&File) -> Result<Vec<String>,LabError> {
        let mut raw=Vec::new();
        (&*locked).take(MAX_JOURNAL as u64+1).read_to_end(&mut raw).map_err(storage)?;
        need(raw.len()<=MAX_JOURNAL && raw.starts_with(&self.0.header_bytes),"workspace capacity header differs")?;
        let tail=&raw[self.0.header_bytes.len()..];
        need(tail.len()%65==0,"workspace slot publication is uncertain")?;
        let mut out=Vec::new();
        for r in tail.chunks_exact(65) {
            need(r[64]==b'\n',"workspace slot framing differs")?;
            let s=std::str::from_utf8(&r[..64]).map_err(|_|invalid("workspace slot encoding"))?;
            lab_core::validate_digest(s)?;
            need(!out.iter().any(|v|v==s),"workspace duplicate slot")?;
            out.push(s.to_owned());
        }
        need(out.len()<=self.0.header.maximum_attempts as usize,"workspace slot capacity exceeded")?;
        let retired = self.0.mapped_profile.as_ref()
            .and_then(|profile| profile.provider_workspaces.retired_archive.as_ref());
        if let Some(archive) = retired {
            need(archive.slots.iter().all(|slot| out.contains(slot)),
                "archive contains a slot absent from the retained journal")?;
        }
        let mut count=0;
        for entry in fs::read_dir(&self.0.root).map_err(storage)? {
            count+=1;need(count<=out.len()+1,"workspace unaccounted contents")?;
            let entry=entry.map_err(storage)?;let name=entry.file_name();
            if name==JOURNAL {continue;}
            let name=name.to_str().ok_or_else(||invalid("workspace name encoding"))?;
            need(out.iter().any(|s|s==name),"workspace contains an unallocated attempt")?;
            need(!retired.is_some_and(|archive| archive.slots.iter().any(|slot| slot == name)),
                "archived workspace still occupies a live slot")?;
            let m=fs::symlink_metadata(entry.path()).map_err(storage)?;
            need(m.is_dir()&&!m.file_type().is_symlink()&&m.uid()==unsafe{libc::geteuid()}
                &&m.mode()&0o7777==0o700,"workspace attempt custody differs")?;
        }
        Ok(out)
    }
    pub fn reserve(&self,generation:&str,name:&str) -> Result<(),LabError> {
        lab_core::validate_digest(name)?;
        need(generation==self.0.header.generation,"workspace generation differs")?;
        need(boot_id()?==self.0.boot_id,"workspace operating boot differs")?;
        let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|invalid("workspace clock"))?.as_secs();
        need((self.0.valid_from..self.0.valid_until).contains(&now),"workspace operating window expired")?;
        let mut locked=self.lock()?;
        let slots=self.slots(&locked)?;
        need(!slots.iter().any(|s|s==name),"workspace attempt slot already consumed")?;
        need(slots.len()<self.0.header.maximum_attempts as usize,"workspace retained attempt capacity exhausted")?;
        locked.write_all(format!("{name}\n").as_bytes()).map_err(storage)?;
        locked.sync_all().map_err(storage)?;
        self.current()?;
        // The durable slot precedes mkdir and all payload writes. A crash or
        // refused mkdir keeps its capacity; no caller can refund or reuse it.
        let name=std::ffi::CString::new(name).map_err(|_|invalid("workspace name encoding"))?;
        need(unsafe{libc::mkdirat(self.0.held.as_raw_fd(),name.as_ptr(),0o700)}==0,
            "workspace slot retained but directory creation refused")?;
        self.0.held.sync_all().map_err(storage)?;
        self.current()?;
        Ok(())
    }
    pub fn retained(&self,generation:&str,name:&str) -> Result<(),LabError> {
        need(generation==self.0.header.generation,"workspace generation differs")?;
        lab_core::validate_digest(name)?;
        let locked=self.lock()?;
        need(self.slots(&locked)?.iter().any(|s|s==name),"workspace has no retained attempt slot")
    }
}

fn installed_profile(path:&Path,expected_hash:&str,generation:&str,adapter:&str)->Result<Profile,LabError>{
    lab_core::validate_digest(expected_hash)?;
    lab_core::validate_id(generation)?;
    lab_core::validate_digest(adapter)?;
    let raw=protected(path,MAX_GEOMETRY)?;
    need(hash(&raw)==expected_hash,"workspace geometry digest differs")?;
    let profile:Profile=serde_json::from_value(lab_core::decode_record_json(&raw)?)
        .map_err(|_|invalid("workspace geometry document differs"))?;
    need(raw==encoded(&profile)?,"workspace geometry must use canonical record encoding")?;
    need(profile.generation==generation && profile.provider_workspaces.adapter_release_sha256==adapter,
        "workspace geometry generation or provider release differs")?;
    let mut exe=Vec::new();
    File::open("/proc/self/exe").map_err(storage)?.take(128*1024*1024+1).read_to_end(&mut exe).map_err(storage)?;
    need(exe.len()<=128*1024*1024 && hash(&exe)==profile.installed_daemon_sha256,
        "workspace daemon release differs")?;
    profile.bounds()?;
    Ok(profile)
}

fn boot_id()->Result<String,LabError>{
    let mut raw=Vec::new();File::open("/proc/sys/kernel/random/boot_id").map_err(storage)?
        .take(65).read_to_end(&mut raw).map_err(storage)?;
    need(raw.len()==37&&raw[36]==b'\n',"workspace boot identity unavailable")?;
    String::from_utf8(raw[..36].to_vec()).map_err(|_|invalid("workspace boot identity encoding"))
}

fn protected(path:&Path,limit:usize)->Result<Vec<u8>,LabError>{
    need(path.is_absolute()&&path.components().all(|c|matches!(c,std::path::Component::RootDir|std::path::Component::Normal(_))),"geometry path must be resolved")?;
    let mut p=PathBuf::new();
    for c in path.components(){p.push(c);let m=fs::symlink_metadata(&p).map_err(storage)?;
        need(!m.file_type().is_symlink()&&m.uid()==0&&m.mode()&0o022==0,"geometry ancestors are not root protected")?;}
    let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(storage)?;
    let a=f.metadata().map_err(storage)?;
    need(a.is_file()&&a.nlink()==1&&a.uid()==0&&a.mode()&0o222==0&&a.len()<=limit as u64,"geometry custody differs")?;
    let mut raw=Vec::new();Read::by_ref(&mut f).take(limit as u64+1).read_to_end(&mut raw).map_err(storage)?;
    let b=f.metadata().map_err(storage)?;let c=fs::symlink_metadata(path).map_err(storage)?;
    let same=|m:&fs::Metadata|m.is_file()&&m.dev()==a.dev()&&m.ino()==a.ino()&&m.nlink()==a.nlink()
        &&m.uid()==a.uid()&&m.mode()==a.mode()&&m.len()==a.len()&&m.mtime()==a.mtime()&&m.mtime_nsec()==a.mtime_nsec()
        &&m.ctime()==a.ctime()&&m.ctime_nsec()==a.ctime_nsec();
    need(raw.len()==a.len() as usize&&raw.len()<=limit&&same(&b)&&same(&c),"geometry changed during read")?;
    Ok(raw)
}

#[cfg(all(test, target_os = "linux"))]
#[path="provider_workspace_tests.rs"]
mod tests;
