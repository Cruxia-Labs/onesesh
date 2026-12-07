//! Rust caller executable-file custody, adapted from administrative RunningImage.
//! No administrative mode/authority, arbitrary PID/path, JSON-to-guard or mapped
//! memory attestation. Collector originals remain a separate evidence source.
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs::{self, File, Metadata, OpenOptions}, io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}};

const MAX_IMAGE: u64 = 128 * 1024 * 1024;
fn refused() -> LabError { LabError::Invalid("held Rust caller executable custody differs".into()) }
fn need(ok: bool) -> Result<(),LabError> { if ok {Ok(())} else {Err(refused())} }

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {device:u64,inode:u64,size:u64,uid:u32,gid:u32,mode:u32,links:u64,
    mtime:i64,mtime_ns:i64,ctime:i64,ctime_ns:i64}
impl Stamp {
    fn of(m:&Metadata)->Self {Self {device:m.dev(),inode:m.ino(),size:m.len(),uid:m.uid(),gid:m.gid(),
        mode:m.mode(),links:m.nlink(),mtime:m.mtime(),mtime_ns:m.mtime_nsec(),ctime:m.ctime(),ctime_ns:m.ctime_nsec()}}
    fn validate(&self)->Result<(),LabError> {need(self.device>0&&self.inode>0&&self.uid==0&&self.gid==0
        &&self.mode&(libc::S_IFMT as u32)==libc::S_IFREG as u32&&self.mode&0o222==0&&self.mode&0o7000==0
        &&self.mode&0o111!=0&&self.links==1&&self.size>0&&self.size<=MAX_IMAGE)}
}

/// Historical data only; parsing it cannot reconstruct HeldSelfImage.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelfImageFact {
    pub schema_version:u32,
    pub profile:String,
    pub provenance:String,
    pub installed_path:String,
    pub sha256:String,
    pub bytes:u64,
    pub device:u64,
    pub inode:u64,
    pub pid:u32,
    pub uid:u32,
    pub gid:u32,
    pub boot_id:String,
    pub mapped_memory_verified:bool,
    pub collector_measured_running_image:bool,
}
impl SelfImageFact {
    pub(crate) fn validate(&self)->Result<(),LabError> {
        lab_core::validate_digest(&self.sha256)?;
        need(self.schema_version==1&&self.profile=="held_rust_caller_executable_file_v1"
            &&self.provenance=="rust_caller_proc_self_exe"
            &&self.installed_path==installed_path(&self.sha256).to_string_lossy()
            &&self.bytes>0&&self.bytes<=MAX_IMAGE&&self.device>0&&self.inode>0
            &&self.pid>0&&self.pid<=i32::MAX as u32&&!self.mapped_memory_verified
            &&!self.collector_measured_running_image&&valid_boot(&self.boot_id))
    }
}
fn installed_path(sha:&str)->PathBuf {PathBuf::from(format!("/opt/research-lab-rust/sha256-{sha}/labd"))}
fn valid_boot(s:&str)->bool {s.len()==36&&s.bytes().enumerate().all(|(i,b)|
    if [8,13,18,23].contains(&i){b==b'-'}else{b.is_ascii_digit()||(b'a'..=b'f').contains(&b)})}
fn boot()->Result<String,LabError> {
    let mut raw=String::new();File::open("/proc/sys/kernel/random/boot_id").map_err(|_|refused())?
        .take(38).read_to_string(&mut raw).map_err(|_|refused())?;
    need(raw.len()==37&&raw.ends_with('\n'))?;raw.pop();need(valid_boot(&raw))?;Ok(raw)
}
fn named(path:&Path)->Result<File,LabError> {
    let parent=path.parent().ok_or_else(refused)?;
    let mut p=PathBuf::new();
    for c in parent.components(){p.push(c);let m=fs::symlink_metadata(&p).map_err(|_|refused())?;
        need(m.is_dir()&&!m.file_type().is_symlink()&&m.uid()==0&&m.mode()&0o022==0)?;}
    OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)
        .open(path).map_err(|_|refused())
}
fn kernel()->Result<File,LabError> {
    need(cfg!(target_os="linux"))?;
    // Deliberately follow only this fixed kernel magic link.
    OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC|libc::O_NONBLOCK)
        .open("/proc/self/exe").map_err(|_|refused())
}
fn stamp(file:&File)->Result<Stamp,LabError>{Ok(Stamp::of(&file.metadata().map_err(|_|refused())?))}
fn hash_fd(file:&File,expected:&Stamp)->Result<String,LabError> {
    use std::os::unix::fs::FileExt;
    let mut hash=Sha256::new();let mut buffer=[0u8;65536];let mut offset=0;
    while offset<expected.size {
        let limit=(expected.size-offset).min(buffer.len() as u64) as usize;
        let n=file.read_at(&mut buffer[..limit],offset).map_err(|_|refused())?;need(n>0)?;
        hash.update(&buffer[..n]);offset+=n as u64;
    }
    let mut extra=[0u8;1];need(file.read_at(&mut extra,offset).map_err(|_|refused())?==0&&stamp(file)?==*expected)?;
    Ok(format!("{:x}",hash.finalize()))
}

/// Live custody only; no public constructor, Deserialize or arbitrary path/PID.
pub(crate) struct HeldSelfImage {installed:File,kernel:File,stamp:Stamp,fact:SelfImageFact}
impl HeldSelfImage {
    pub(crate) fn inspect(expected_sha:&str,expected_boot:&str)->Result<Self,LabError> {
        lab_core::validate_digest(expected_sha)?;need(valid_boot(expected_boot))?;
        let path=installed_path(expected_sha);let installed=named(&path)?;let kernel=kernel()?;
        let image_stamp=stamp(&installed)?;image_stamp.validate()?;need(stamp(&kernel)?==image_stamp)?;
        need(hash_fd(&kernel,&image_stamp)?==expected_sha&&hash_fd(&installed,&image_stamp)?==expected_sha)?;
        let fact=SelfImageFact {schema_version:1,profile:"held_rust_caller_executable_file_v1".into(),
            provenance:"rust_caller_proc_self_exe".into(),installed_path:path.to_string_lossy().into_owned(),
            sha256:expected_sha.into(),bytes:image_stamp.size,device:image_stamp.device,inode:image_stamp.inode,
            pid:std::process::id(),uid:unsafe{libc::geteuid()},gid:unsafe{libc::getegid()},boot_id:boot()?,
            mapped_memory_verified:false,collector_measured_running_image:false};
        need(fact.boot_id==expected_boot)?;fact.validate()?;
        let value=Self {installed,kernel,stamp:image_stamp,fact};value.check()?;Ok(value)
    }
    pub(crate) fn fact(&self)->&SelfImageFact {&self.fact}
    fn same_process(&self)->bool {(unsafe{libc::getpid()}) as u32==self.fact.pid}
    pub(crate) fn check(&self)->Result<(),LabError> {
        // Check PID before any file work: an inherited FD is not evidence for
        // a child process, nor is an old FD proof of a later exec image.
        need(self.same_process())?;
        need(unsafe{libc::getuid()}==self.fact.uid
            &&unsafe{libc::geteuid()}==self.fact.uid&&unsafe{libc::getgid()}==self.fact.gid
            &&unsafe{libc::getegid()}==self.fact.gid&&boot()?==self.fact.boot_id)?;
        need(stamp(&self.installed)?==self.stamp&&stamp(&self.kernel)?==self.stamp
            &&stamp(&named(Path::new(&self.fact.installed_path))?)?==self.stamp
            &&stamp(&kernel()?)?==self.stamp)
    }
}

/// Historical join only. No live guard, authenticity or freshness is created.
pub(crate) fn join_peer(fact:&SelfImageFact,expected_sha:&str,expected_boot:&str,
    response:&crate::tiny_host_observer::ObservedResponse)->Result<(),LabError> {
    use base64::{engine::general_purpose::STANDARD,Engine};
    fact.validate()?;
    need(fact.sha256==expected_sha&&fact.boot_id==expected_boot&&response.boot_id==fact.boot_id)?;
    let original=response.originals.get("coordinator_peer").ok_or_else(refused)?;
    need(original.bytes>0&&original.bytes<=131072&&original.body_base64.len()<=262144)?;
    let raw=STANDARD.decode(&original.body_base64).map_err(|_|refused())?;
    need(raw.len() as u64==original.bytes&&sagrada_lab::sha256(&raw)==original.sha256
        &&STANDARD.encode(&raw)==original.body_base64)?;
    let peer=lab_core::decode_record_json(&raw)?;need(lab_core::canonical_record_bytes(&peer)?==raw)?;
    let image=&peer["installed_executable"];
    need(peer["profile"]=="current_coordinator_peer_v1"&&peer["pid"].as_u64()==Some(u64::from(fact.pid))
        &&peer["uid"].as_u64()==Some(u64::from(fact.uid))&&peer["gid"].as_u64()==Some(u64::from(fact.gid))
        &&peer["manager"]["MainPID"]==fact.pid.to_string()
        &&peer["manager"]["ActiveState"]=="active"&&peer["manager"]["SubState"]=="running"
        &&image["sha256"]==fact.sha256&&image["path"]==fact.installed_path
        &&image["bytes"].as_u64()==Some(fact.bytes)&&image["device"].as_u64()==Some(fact.device)
        &&image["inode"].as_u64()==Some(fact.inode)
        &&peer["running_executable"]["status"]=="unavailable"
        &&peer["running_executable"]["code"]=="live_executable_measurement_unavailable")
}

#[cfg(test)]
#[path="held_self_image_tests.rs"]
mod tests;
