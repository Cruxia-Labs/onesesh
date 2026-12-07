//! Fixed, nonsecret root-custody digest selection, not runtime authentication.
//! A future production constructor must accept/check the held selector itself;
//! public pure-codec comparison data cannot stand in for that custody anchor.
//! The observed hash is provenance under exclusive trusted administration.
use lab_core::{canonical_record_bytes, decode_record_json, validate_digest, LabError};
use std::{
    ffi::CString,
    fs::{File, Metadata},
    os::{fd::{AsRawFd, FromRawFd}, unix::{ffi::OsStrExt, fs::{FileExt, MetadataExt}}},
    path::{Component, Path},
};

pub const FIXED_PATH: &str = "/etc/research-lab/sandbox-bootstrap-v2.json";
pub const PROFILE: &str = "fixed_modal_sandbox_bootstrap_hashes_v2";
pub const CUSTODY_PROFILE: &str = "root_owned_fixed_bootstrap_selector_custody_v2";
pub const MAX_BYTES: usize = 4096;

fn refused() -> LabError { LabError::Invalid("fixed bootstrap selector refused".into()) }

/// A separate startup choice. This neither selects nor authorizes a command.
/// The digest alone must never turn absent selection into administrative mode.
pub enum AdminSelection { Absent, Explicit }

/// Pure comparison data only. No origin, runtime, command or enrollment proof.
/// Deliberately no Debug, Clone, Deserialize or raw serialization.
pub struct BootstrapHashes {
    runtime: String,
    sidecar: String,
    enrollment: Option<String>,
}
impl BootstrapHashes {
    pub fn runtime_sha256(&self) -> &str { &self.runtime }
    pub fn sidecar_config_sha256(&self) -> &str { &self.sidecar }
    pub fn enrollment_command_sha256(&self) -> Option<&str> { self.enrollment.as_deref() }
}

/// Public deterministic codec for generated conformance inputs. Success is not
/// a trusted selection; only FixedBootstrapSelector captures root custody.
pub fn parse(raw: &[u8], selection: AdminSelection) -> Result<BootstrapHashes, LabError> {
    if raw.is_empty() || raw.len() > MAX_BYTES || !raw.is_ascii() { return Err(refused()); }
    let value = decode_record_json(raw).map_err(|_| refused())?;
    let map = value.as_object().ok_or_else(refused)?;
    let keys = ["schema_version", "profile", "runtime_sha256", "sidecar_config_sha256", "enrollment_command_sha256"];
    if map.len() != keys.len() || keys.iter().any(|key| !map.contains_key(*key))
        || map["schema_version"].as_u64() != Some(2) || map["profile"].as_str() != Some(PROFILE)
    { return Err(refused()); }
    let runtime = map["runtime_sha256"].as_str().ok_or_else(refused)?;
    let sidecar = map["sidecar_config_sha256"].as_str().ok_or_else(refused)?;
    validate_digest(runtime).map_err(|_| refused())?;
    validate_digest(sidecar).map_err(|_| refused())?;
    let enrollment = match (&selection, &map["enrollment_command_sha256"]) {
        (AdminSelection::Absent, serde_json::Value::Null) => None,
        (AdminSelection::Explicit, serde_json::Value::String(digest)) => {
            validate_digest(digest).map_err(|_| refused())?;
            Some(digest.to_owned())
        },
        _ => return Err(refused()),
    };
    if canonical_record_bytes(&value).map_err(|_| refused())? != raw { return Err(refused()); }
    Ok(BootstrapHashes { runtime: runtime.into(), sidecar: sidecar.into(), enrollment })
}

// Parent identity excludes mutable sibling-dependent timestamps, size and
// link count. Permission/type/owner and held/named dev+inode remain exact.
#[derive(PartialEq, Eq)]
struct ParentIdentity { dev:u64, ino:u64, uid:u32, gid:u32, mode:u32 }
impl ParentIdentity {
    fn read(file:&File)->Result<Self,LabError> {
        descriptor(file)?;
        let m=file.metadata().map_err(|_|refused())?;
        if !m.is_dir() || m.uid()!=0 || m.mode()&0o022!=0 {return Err(refused());}
        Ok(Self{dev:m.dev(),ino:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode()})
    }
}
#[derive(PartialEq, Eq)]
struct FileIdentity {
    dev:u64,ino:u64,uid:u32,gid:u32,mode:u32,links:u64,size:u64,
    modified:i64,modified_ns:i64,changed:i64,changed_ns:i64,
}
impl FileIdentity {
    fn read(file:&File)->Result<Self,LabError> {
        descriptor(file)?;
        let m:Metadata=file.metadata().map_err(|_|refused())?;
        if !m.is_file() || m.uid()!=0 || m.mode()&0o7777!=0o444 || m.nlink()!=1
            || m.len()==0 || m.len()>MAX_BYTES as u64 {return Err(refused());}
        Ok(Self{dev:m.dev(),ino:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode(),links:m.nlink(),size:m.len(),
            modified:m.mtime(),modified_ns:m.mtime_nsec(),changed:m.ctime(),changed_ns:m.ctime_nsec()})
    }
}
fn descriptor(file:&File)->Result<(),LabError> {
    let fd=file.as_raw_fd();
    let access=unsafe{libc::fcntl(fd,libc::F_GETFL)};
    let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};
    if access<0 || flags<0 || access&libc::O_ACCMODE!=libc::O_RDONLY || flags&libc::FD_CLOEXEC==0
        || access&libc::O_APPEND!=0 {return Err(refused());}
    #[cfg(target_os="linux")]
    if access&libc::O_PATH!=0 {return Err(refused());}
    Ok(())
}
fn open_at(parent:i32,name:&CString,directory:bool)->Result<File,LabError> {
    let flags=libc::O_RDONLY|libc::O_CLOEXEC|libc::O_NOFOLLOW|libc::O_NONBLOCK
        |if directory {libc::O_DIRECTORY}else{0};
    let fd=unsafe{libc::openat(parent,name.as_ptr(),flags)};
    if fd<0 {return Err(refused());}
    Ok(unsafe{File::from_raw_fd(fd)})
}
struct Parent { file:File, name:CString, identity:ParentIdentity }

/// Holds the original plus exact FD/ancestry selection. No Debug, Clone,
/// Deserialize, raw serialization, public path opener or reload operation.
pub struct FixedBootstrapSelector {
    parents:Vec<Parent>, name:CString, file:File, identity:FileIdentity,
    hashes:BootstrapHashes, original:Vec<u8>, observed:String,
}
impl FixedBootstrapSelector {
    pub fn capture(selection:AdminSelection)->Result<Self,LabError> {
        #[cfg(not(target_os="linux"))]
        {let _=selection;Err(refused())}
        #[cfg(target_os="linux")]
        {capture_path(Path::new(FIXED_PATH),selection)}
    }
    /// Call before source sealing and every later use. Change/unlink/replacement
    /// refuses; this object never adopts newer bytes or extends their meaning.
    pub fn check_unchanged(&self)->Result<(),LabError> {
        for (index,parent) in self.parents.iter().enumerate() {
            if ParentIdentity::read(&parent.file)?!=parent.identity {return Err(refused());}
            let prior=if index==0 {libc::AT_FDCWD}else{self.parents[index-1].file.as_raw_fd()};
            let named=open_at(prior,&parent.name,true)?;
            if ParentIdentity::read(&named)?!=parent.identity {return Err(refused());}
        }
        let before=FileIdentity::read(&self.file)?;
        if before!=self.identity {return Err(refused());}
        let raw=read_zero(&self.file,before.size as usize)?;
        let named=open_at(self.parents.last().ok_or_else(refused)?.file.as_raw_fd(),&self.name,false)?;
        if raw!=self.original || FileIdentity::read(&self.file)?!=self.identity
            || FileIdentity::read(&named)?!=self.identity {return Err(refused());}
        // Detect ancestry replacement during the read without pinning sibling
        // timestamps; the qualified exclusive-admin assumption is still needed.
        for (index,parent) in self.parents.iter().enumerate() {
            let prior=if index==0 {libc::AT_FDCWD}else{self.parents[index-1].file.as_raw_fd()};
            if ParentIdentity::read(&parent.file)?!=parent.identity
                || ParentIdentity::read(&open_at(prior,&parent.name,true)?)?!=parent.identity {return Err(refused());}
        }
        Ok(())
    }
    pub fn hashes(&self)->Result<&BootstrapHashes,LabError> {self.check_unchanged()?;Ok(&self.hashes)}
    /// Private provenance, never independent authentication or public output.
    pub fn private_original(&self)->Result<&[u8],LabError> {self.check_unchanged()?;Ok(&self.original)}
    pub fn observed_sha256(&self)->Result<&str,LabError> {self.check_unchanged()?;Ok(&self.observed)}
}
fn read_zero(file:&File,size:usize)->Result<Vec<u8>,LabError> {
    let mut raw=vec![0u8;size+1];
    let mut offset=0;
    loop {
        let n=file.read_at(&mut raw[offset..],offset as u64).map_err(|_|refused())?;
        if n==0 {break;}
        offset+=n;
        if offset>size {return Err(refused());}
    }
    if offset!=size {return Err(refused());}
    raw.truncate(offset);Ok(raw)
}
// Private implementation seam. Only cfg(test) calls it with generated paths;
// the public production capture always supplies the single literal above.
fn capture_path(path:&Path,selection:AdminSelection)->Result<FixedBootstrapSelector,LabError> {
    if !path.is_absolute() {return Err(refused());}
    let parts:Vec<_>=path.components().collect();
    if parts.len()<2 || parts.len()>16 || parts[0]!=Component::RootDir
        || parts[1..].iter().any(|part|!matches!(part,Component::Normal(_))) {return Err(refused());}
    let mut names=Vec::new();
    for part in &parts[1..] {
        let Component::Normal(name)=part else{return Err(refused());};
        names.push(CString::new(name.as_bytes()).map_err(|_|refused())?);
    }
    let root_name=CString::new("/").map_err(|_|refused())?;
    let root=open_at(libc::AT_FDCWD,&root_name,true)?;
    let root_identity=ParentIdentity::read(&root)?;
    let mut parents=vec![Parent{file:root,name:root_name,identity:root_identity}];
    for name in &names[..names.len()-1] {
        let file=open_at(parents.last().ok_or_else(refused)?.file.as_raw_fd(),name,true)?;
        let identity=ParentIdentity::read(&file)?;
        parents.push(Parent{file,name:name.clone(),identity});
    }
    let name=names.pop().ok_or_else(refused)?;
    let file=open_at(parents.last().ok_or_else(refused)?.file.as_raw_fd(),&name,false)?;
    let identity=FileIdentity::read(&file)?;
    let original=read_zero(&file,identity.size as usize)?;
    let hashes=parse(&original,selection)?;
    let observed=sagrada_lab::sha256(&original);
    let held=FixedBootstrapSelector{parents,name,file,identity,hashes,original,observed};
    held.check_unchanged()?;Ok(held)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(enrollment:serde_json::Value)->Vec<u8> {
        canonical_record_bytes(&serde_json::json!({"schema_version":2,"profile":PROFILE,
            "runtime_sha256":"a".repeat(64),"sidecar_config_sha256":"b".repeat(64),
            "enrollment_command_sha256":enrollment})).unwrap()
    }
    #[test]
    fn shared_pure_codec_cases_are_not_custody() {
        let fixtures:serde_json::Value=serde_json::from_str(include_str!("../../../conformance/systemd-selector-v2.json")).unwrap();
        assert_eq!(fixtures["scope"],"pure_codec_only_not_root_custody");
        for case in fixtures["cases"].as_array().unwrap() {
            let admin=match case["admin"].as_str().unwrap(){"absent"=>AdminSelection::Absent,"explicit"=>AdminSelection::Explicit,_=>panic!("fixture mode")};
            let result=parse(case["raw"].as_str().unwrap().as_bytes(),admin);
            assert_eq!(result.is_ok(),case["accepted"].as_bool().unwrap(),"{}",case["id"]);
        }
    }
    #[test]
    fn explicit_admin_is_separate_and_data_cannot_select_a_command() {
        let raw=record(serde_json::Value::Null);
        let selected=parse(&raw,AdminSelection::Absent).unwrap();
        assert_eq!(selected.runtime_sha256(),"a".repeat(64));
        assert_eq!(selected.sidecar_config_sha256(),"b".repeat(64));
        assert!(selected.enrollment_command_sha256().is_none());
        assert!(parse(&raw,AdminSelection::Explicit).is_err());
        let admin=record(serde_json::json!("c".repeat(64)));
        assert!(parse(&admin,AdminSelection::Absent).is_err());
        assert_eq!(parse(&admin,AdminSelection::Explicit).unwrap().enrollment_command_sha256(),Some("c".repeat(64).as_str()));
        assert!(parse(&vec![b' ';MAX_BYTES+1],AdminSelection::Absent).is_err());
        let mut newline=raw;newline.push(b'\n');
        assert!(parse(&newline,AdminSelection::Absent).is_err());
    }
    #[cfg(not(target_os="linux"))]
    #[test]
    fn production_capture_refuses_non_linux() {assert!(FixedBootstrapSelector::capture(AdminSelection::Absent).is_err());}

    #[cfg(target_os="linux")]
    #[test]
    #[ignore="explicit isolated Linux root generated-files custody fixture"]
    fn actual_root_custody_replacement_permissions_unlink_and_parent_changes() {
        use std::os::unix::fs::{symlink,PermissionsExt};
        assert_eq!(unsafe{libc::geteuid()},0);
        let suffix=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let base=std::path::PathBuf::from(format!("/run/lab-selector-generated-{}-{suffix}",std::process::id()));
        std::fs::create_dir(&base).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(base.clone());
        std::fs::set_permissions(&base,std::fs::Permissions::from_mode(0o700)).unwrap();
        let path=base.join("selector.json");let raw=record(serde_json::Value::Null);
        std::fs::write(&path,&raw).unwrap();
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o444)).unwrap();
        let held=capture_path(&path,AdminSelection::Absent).unwrap();
        assert_eq!(held.private_original().unwrap(),raw);
        std::fs::write(base.join("unrelated-sibling"),b"generated").unwrap();
        held.check_unchanged().unwrap(); // Parent size/mtime/nlink are not pinned.
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(held.check_unchanged().is_err());
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o444)).unwrap();
        assert!(held.check_unchanged().is_err()); // Restoring mode cannot refresh held ctime.
        let held=capture_path(&path,AdminSelection::Absent).unwrap();
        let replacement=base.join("replacement");std::fs::write(&replacement,&raw).unwrap();
        std::fs::set_permissions(&replacement,std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::rename(&replacement,&path).unwrap();assert!(held.check_unchanged().is_err());
        let held=capture_path(&path,AdminSelection::Absent).unwrap();
        std::fs::remove_file(&path).unwrap();assert!(held.check_unchanged().is_err());
        symlink(base.join("unrelated-sibling"),&path).unwrap();
        assert!(capture_path(&path,AdminSelection::Absent).is_err());
        std::fs::remove_file(&path).unwrap();std::fs::write(&path,&raw).unwrap();
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o444)).unwrap();
        let held=capture_path(&path,AdminSelection::Absent).unwrap();
        std::fs::set_permissions(&base,std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(held.check_unchanged().is_err());
        assert!(capture_path(&path,AdminSelection::Absent).is_err());
        std::fs::set_permissions(&base,std::fs::Permissions::from_mode(0o700)).unwrap();
        held.check_unchanged().unwrap(); // Mutable parent ctime is intentionally not pinned.
        let link=base.join("hardlink");std::fs::hard_link(&path,&link).unwrap();
        assert!(capture_path(&path,AdminSelection::Absent).is_err());
        std::fs::remove_file(link).unwrap();
        let nested=base.join("selected-parent");std::fs::create_dir(&nested).unwrap();
        std::fs::set_permissions(&nested,std::fs::Permissions::from_mode(0o700)).unwrap();
        let selected=nested.join("selector.json");std::fs::write(&selected,&raw).unwrap();
        std::fs::set_permissions(&selected,std::fs::Permissions::from_mode(0o444)).unwrap();
        let held=capture_path(&selected,AdminSelection::Absent).unwrap();
        std::fs::rename(&nested,base.join("old-parent")).unwrap();
        std::fs::create_dir(&nested).unwrap();std::fs::set_permissions(&nested,std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(held.check_unchanged().is_err());
    }
}
