//! Read-only acquisition from selected installed objects. No SQLite connection,
//! settings, checkpoint, marker installation, publication or qualified policy.
use lab_artifacts::{observe_partitioned_publication_v2, RootIdentity};
use lab_store::{canonical_storage::CanonicalStoragePlanV1, database_capacity::Profile,
    existing_host::canonical_acquisition::{Location, Filesystem, RootObservation,
        FileObservation, DatabaseObservation}};
pub(super) use lab_store::existing_host::canonical_acquisition::Observation;
use serde::Deserialize;
use std::{ffi::CString, fs::{File,Metadata}, io::{self},
    os::{fd::{AsRawFd,FromRawFd}, unix::fs::{FileExt,MetadataExt}}, path::{Path,Component}};

const PREFIX: &str = "/srv/research-lab-private";
const CONTROL_LIMIT: usize = 8192;
const PLAN_LIMIT: usize = 65536;

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    pub database_path:String, pub artifacts_path:String,
    pub provider_private_path:String, pub legacy_private_path:String,
    pub database_profile_sha256:String,
}
impl Selection {
    pub fn validate(&self) -> io::Result<()> {
        for p in [&self.database_path,&self.artifacts_path,&self.provider_private_path,&self.legacy_private_path] {
            let path=Path::new(p);
            need(p.len()<=512 && path.is_absolute() && path.starts_with(PREFIX) && path!=Path::new(PREFIX)
                && path.components().skip(1).all(|c| matches!(c,Component::Normal(_)))
                && p.split('/').skip(1).all(|s| !s.is_empty() && s!="." && s!=".."))?;
        }
        let paths=[&self.database_path,&self.artifacts_path,&self.provider_private_path,&self.legacy_private_path];
        for (i,a) in paths.iter().enumerate() { for b in &paths[i+1..] {
            need(!Path::new(a).starts_with(b) && !Path::new(b).starts_with(a))?;
        }}
        lab_core::validate_digest(&self.database_profile_sha256).map_err(invalid)?;
        Ok(())
    }
}
fn invalid(_:impl std::fmt::Display)->io::Error { io::ErrorKind::InvalidData.into() }
fn need(v:bool)->io::Result<()> { if v {Ok(())} else {Err(io::ErrorKind::InvalidData.into())} }
fn openat(parent:&File,name:&str,directory:bool)->io::Result<File> {
    let name=CString::new(name)?;
    let fd=unsafe {libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NONBLOCK|
        libc::O_NOFOLLOW|libc::O_CLOEXEC|if directory {libc::O_DIRECTORY}else{0})};
    if fd<0 {Err(io::Error::last_os_error())} else {Ok(unsafe{File::from_raw_fd(fd)})}
}
fn directory(path:&Path,owner:u32)->io::Result<File> {
    need(path.is_absolute())?;
    let mut d=File::open("/")?;
    for c in path.components().skip(1) {
        let Component::Normal(c)=c else{return Err(io::ErrorKind::InvalidData.into())};
        let m=d.metadata()?;
        need(m.is_dir() && [0,owner].contains(&m.uid()) && m.mode()&0o022==0)?;
        d=openat(&d,c.to_str().ok_or(io::ErrorKind::InvalidData)?,true)?;
    }
    let m=d.metadata()?;
    need(m.is_dir() && [0,owner].contains(&m.uid()) && m.mode()&0o022==0)?;
    Ok(d)
}
fn stamp(m:&Metadata)->(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64) {
    (m.dev(),m.ino(),m.mode(),m.uid(),m.gid(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())
}
fn regular(file:&File,owner:u32,mode:u32,limit:u64)->io::Result<Metadata> {
    let m=file.metadata()?;
    need(m.is_file() && m.uid()==owner && m.mode()&0o7777==mode && m.nlink()==1 && m.len()<=limit)?;
    Ok(m)
}
fn bytes(file:&File,owner:u32,mode:u32,limit:usize)->io::Result<Vec<u8>> {
    let m=regular(file,owner,mode,limit as u64)?;
    need(m.len()>0)?;
    let mut b=vec![0;m.len() as usize]; file.read_exact_at(&mut b,0)?;
    need(stamp(&m)==stamp(&file.metadata()?))?; Ok(b)
}
fn parse<T:serde::de::DeserializeOwned>(raw:&[u8])->io::Result<T> {
    let value=lab_core::decode_record_json(raw).map_err(invalid)?;
    need(lab_core::canonical_record_bytes(&value).map_err(invalid)?==raw)?;
    serde_json::from_value(value).map_err(invalid)
}
fn location(file:&File)->io::Result<Location> {
    let m=file.metadata()?;
    let mut st=std::mem::MaybeUninit::<libc::statx>::uninit();
    let rc=unsafe{libc::statx(file.as_raw_fd(),c"".as_ptr(),libc::AT_EMPTY_PATH|libc::AT_SYMLINK_NOFOLLOW,
        libc::STATX_BASIC_STATS|libc::STATX_MNT_ID,st.as_mut_ptr())};
    if rc!=0 {return Err(io::Error::last_os_error())}
    let st=unsafe{st.assume_init()};
    need(st.stx_mask&libc::STATX_MNT_ID!=0 && st.stx_mnt_id>0 && st.stx_ino==m.ino())?;
    Ok(Location{device:m.dev(),inode:m.ino(),mount_id:st.stx_mnt_id})
}
fn filesystem(file:&File)->io::Result<Filesystem> {
    let mut fs=std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe{libc::fstatvfs(file.as_raw_fd(),fs.as_mut_ptr())}!=0{return Err(io::Error::last_os_error())}
    let fs=unsafe{fs.assume_init()}; let unit=fs.f_frsize;
    need(unit>0 && unit.is_power_of_two())?;
    Ok(Filesystem{allocation_unit_bytes:unit,
        available_bytes:fs.f_bavail.checked_mul(unit).ok_or(io::ErrorKind::InvalidData)?,available_inodes:fs.f_favail})
}
struct HeldRoot {file:File,observation:RootObservation}
impl HeldRoot {
    fn open(path:&str,role:&'static str,owner:u32)->io::Result<Self> {
        let file=directory(Path::new(path),owner)?;
        let status=observe_partitioned_publication_v2(&file,owner).map_err(invalid)?;
        let observation=RootObservation{role:role.into(),location:location(&file)?,filesystem:filesystem(&file)?,status};
        Ok(Self{file,observation})
    }
    fn recheck(&self,path:&str,owner:u32)->io::Result<()> {
        need(location(&self.file)?==self.observation.location
            && location(&directory(Path::new(path),owner)?)?==self.observation.location
            && observe_partitioned_publication_v2(&self.file,owner).map_err(invalid)?==self.observation.status)
    }
    fn identity(&self)->RootIdentity {RootIdentity{device:self.observation.location.device,inode:self.observation.location.inode}}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledDatabase {schema_version:u32,database:DatabaseIdentity,profile:Profile}
#[derive(Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct DatabaseIdentity {device:u64,inode:u64,uid:u32,gid:u32}
fn file_observation(file:&File,owner:u32,limit:u64)->io::Result<FileObservation> {
    let m=regular(file,owner,0o600,limit)?;
    Ok(FileObservation{location:location(file)?,logical_file_bytes:m.len(),
        allocated_bytes:m.blocks().checked_mul(512).ok_or(io::ErrorKind::InvalidData)?})
}
struct HeldDatabase {
    parent:File,base:String,control_directory:File,control:File,database:File,
    sidecars:Vec<(String,File,u64)>,raw:Vec<u8>,observation:DatabaseObservation,
}
impl HeldDatabase {
    fn open(selection:&Selection,owner:u32,generation:&str)->io::Result<Self> {
        let path=Path::new(&selection.database_path);
        let parent=directory(path.parent().ok_or(io::ErrorKind::InvalidData)?,owner)?;
        let base=path.file_name().and_then(|s|s.to_str()).ok_or(io::ErrorKind::InvalidData)?.to_owned();
        let database=openat(&parent,&base,false)?;
        let control_directory=openat(&parent,&format!("{base}.database-capacity-v1"),true)?;
        let cm=control_directory.metadata()?;
        need(cm.uid()==owner && cm.mode()&0o7777==0o500)?;
        let control=openat(&control_directory,"profile.json",false)?;
        let raw=bytes(&control,owner,0o400,CONTROL_LIMIT)?;
        need(sagrada_lab::sha256(&raw)==selection.database_profile_sha256)?;
        let doc:InstalledDatabase=parse(&raw)?;
        let m=database.metadata()?;
        need(doc.schema_version==1 && doc.profile.authority_generation==generation
            && doc.database==(DatabaseIdentity{device:m.dev(),inode:m.ino(),uid:m.uid(),gid:m.gid()}))?;
        let limits=doc.profile.limits().map_err(invalid)?;
        let file=file_observation(&database,owner,limits.maximum_database_bytes)?;
        let header=database_header(&database,doc.profile.page_size)?;
        let mut sidecars=vec![];
        let mut side = |suffix:&str,limit:u64| -> io::Result<Option<FileObservation>> {
            match openat(&parent,&format!("{base}{suffix}"),false) {
                Ok(f)=>{let o=file_observation(&f,owner,limit)?; sidecars.push((suffix.to_owned(),f,limit));Ok(Some(o))},
                Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(e)
            }
        };
        let wal=side("-wal",limits.maximum_wal_bytes)?;
        let shm=side("-shm",limits.maximum_shm_bytes)?;
        // A persistent rollback journal is incompatible with this installed WAL profile.
        side("-journal",0)?;
        let observation=DatabaseObservation{profile_sha256:selection.database_profile_sha256.clone(),
            profile:doc.profile,limits,database:file,wal,shm,filesystem:filesystem(&database)?,
            header_page_size:header.0,header_database_pages:header.1,
            current_logical_page_count:None,connection_settings_verified:false};
        Ok(Self{parent,base,control_directory,control,database,sidecars,raw,observation})
    }
    fn recheck(&self,selection:&Selection,owner:u32)->io::Result<()> {
        need(bytes(&self.control,owner,0o400,CONTROL_LIMIT)?==self.raw
            && bytes(&openat(&self.control_directory,"profile.json",false)?,owner,0o400,CONTROL_LIMIT)?==self.raw
            && location(&self.database)?==self.observation.database.location
            && location(&openat(&self.parent,&self.base,false)?)?==self.observation.database.location
            && location(&directory(Path::new(&selection.database_path).parent().unwrap(),owner)?)?==location(&self.parent)?
            && location(&openat(&self.parent,&format!("{}.database-capacity-v1",self.base),true)?)?==location(&self.control_directory)?)?;
        let fresh=Self::open(selection,owner,&self.observation.profile.authority_generation)?;
        // Filesystem free counters are independent point-in-time observations,
        // not an atomic reservation or a promise that other writers stood still.
        need(fresh.raw==self.raw && fresh.observation.database==self.observation.database
            && fresh.observation.wal==self.observation.wal && fresh.observation.shm==self.observation.shm
            && fresh.observation.header_page_size==self.observation.header_page_size
            && fresh.observation.header_database_pages==self.observation.header_database_pages)?;
        for (suffix,file,limit) in &self.sidecars {
            regular(file,owner,0o600,*limit)?;
            need(location(file)?==location(&openat(&self.parent,&format!("{}{suffix}",self.base),false)?)?)?;
        }
        Ok(())
    }
}
fn database_header(file:&File,expected:u64)->io::Result<(u64,u64)> {
    let before=file.metadata()?; let mut header=[0u8;100];file.read_exact_at(&mut header,0)?;
    need(stamp(&before)==stamp(&file.metadata()?) && &header[..16]==b"SQLite format 3\0"
        && header[18]==2 && header[19]==2)?;
    let encoded=u16::from_be_bytes([header[16],header[17]]);
    let page=if encoded==1 {65536}else{u64::from(encoded)};
    let pages=u64::from(u32::from_be_bytes(header[28..32].try_into().unwrap()));
    need(page==expected && (512..=65536).contains(&page) && page.is_power_of_two()
        && before.len()%page==0)?;
    Ok((page,pages))
}
pub(super) fn acquire(selection:&Selection,owner:u32,generation:&str)->io::Result<Observation> {
    selection.validate()?;
    let a=HeldRoot::open(&selection.artifacts_path,"artifacts",owner)?;
    let p=HeldRoot::open(&selection.provider_private_path,"provider_private",owner)?;
    let l=HeldRoot::open(&selection.legacy_private_path,"legacy_private",owner)?;
    let hash=a.observation.status.plan.allocation_identity_sha256.clone();
    need(hash==p.observation.status.plan.allocation_identity_sha256)?;
    let plan_file=openat(&l.file,&hash,false)?;
    let raw=bytes(&plan_file,owner,0o600,PLAN_LIMIT)?;
    need(sagrada_lab::sha256(&raw)==hash)?;
    let plan:CanonicalStoragePlanV1=parse(&raw)?; plan.validate().map_err(invalid)?;
    need(plan.generation==generation && plan.artifacts.identity==a.identity()
        && plan.provider_private.identity==p.identity() && plan.legacy_private.identity==l.identity()
        && plan.legacy_private.plan==l.observation.status.plan)?;
    for (allocation,status) in [(&plan.artifacts,&a.observation.status),(&plan.provider_private,&p.observation.status)] {
        need(allocation.baseline_ceiling==status.plan.baseline_ceiling
            && allocation.preparation_growth==status.plan.preparation_growth
            && allocation.old_collection_growth==status.plan.old_collection_growth
            && allocation.new_lifecycle_growth==status.plan.new_lifecycle_growth)?;
    }
    let database=HeldDatabase::open(selection,owner,generation)?;
    a.recheck(&selection.artifacts_path,owner)?; p.recheck(&selection.provider_private_path,owner)?;
    l.recheck(&selection.legacy_private_path,owner)?; database.recheck(selection,owner)?;
    need(bytes(&plan_file,owner,0o600,PLAN_LIMIT)?==raw
        && bytes(&openat(&l.file,&hash,false)?,owner,0o600,PLAN_LIMIT)?==raw)?;
    Ok(Observation{schema_version:1,profile:"held_canonical_storage_observation_v1".into(),
        canonical_plan_sha256:hash,canonical_plan:plan,
        roots:[a.observation,p.observation,l.observation],database:database.observation,
        physical_capacity_reserved:false,operationally_qualified:false,
        unqualified:["finite_provider_workspace","authorized_operating_window",
            "complete_competing_writer_scope","filesystem_reservation","sqlite_connection_settings"]
            .into_iter().map(String::from).collect()})
}

#[cfg(test)]
#[path = "canonical_tests.rs"]
mod tests;
