//! Binary-local provisioning startup. One cold ECR FD, no Sandbox target/TLS,
//! generic path, SDK credential discovery, second writer or mutation at startup.
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::LabError;
use lab_store::{provisioning::{ProvisioningInspectFailure, ProvisioningRegistryCredential,
    ProvisioningSender, RegistryCredentialCaptureFailure}, systemd_identity::{Cancellation, CleanupStatus}};
use std::{collections::BTreeMap, fmt, os::fd::{FromRawFd, OwnedFd}, sync::{Arc, atomic::{AtomicBool, Ordering}}};

pub const ARGUMENT: &str = "--provisioning-systemd-startup";
const ROLE: &str = "provisioning-registry-credential";
const MAX_PART: usize = 16 * 1024 * 1024;
const MAX_RAW_INSPECTION: usize = 8 * 1024 * 1024;
static CAPTURED: AtomicBool = AtomicBool::new(false);
fn refused() -> LabError { LabError::Invalid("provisioning startup selection or capture refused".into()) }

/// Explicit new profile only. It cannot widen the old8/9-FD Sandbox startup.
pub fn selected(mode: &str, fields: &BTreeMap<String,String>) -> Result<bool,LabError> {
    let Some(value) = fields.get(ARGUMENT) else { return Ok(false); };
    if mode != "serve" || value != "v1" || ["--db","--generation","--token-file","--activation-config"].iter().any(|k| !fields.contains_key(*k))
        || ["--sandbox-systemd-startup","--sandbox-systemd-administrative-selector","--sandbox-worker-config","--worker-tls-config",
            "--sandbox-enrollment-command-file","--sandbox-enrollment-command-sha256","--provider-config"].iter().any(|k| fields.contains_key(*k)) {
        return Err(refused());
    } Ok(true)
}
fn preflight_values(pid: &str, count: &str, names: &str, actual_pid: u32, present: bool) -> Result<(),LabError> {
    if actual_pid == 0 || pid != actual_pid.to_string() || count != "1" || names != ROLE || !present { return Err(refused()); } Ok(())
}

/// Opaque actual capture, including a cached custody refusal after FD ownership.
/// No SDK, manager, Store or runtime acquisition has occurred.
pub struct CapturedStartup { credential: Result<Arc<ProvisioningRegistryCredential>, StartupFailure> }

/// # Safety
/// Call once before any thread or file opening, with exclusive inherited-FD and
/// environment ownership. Outer preflight failure is fatal: never retry this
/// capture or open a selector to fill a missing slot. After sole FD ownership,
/// a cached credential refusal may be retained by the sole Store before exit.
pub unsafe fn capture() -> Result<CapturedStartup,LabError> {
    if cfg!(not(target_os="linux")) || CAPTURED.swap(true, Ordering::SeqCst) { return Err(refused()); }
    let pid=std::env::var("LISTEN_PID").map_err(|_|refused())?;
    let count=std::env::var("LISTEN_FDS").map_err(|_|refused())?;
    let names=std::env::var("LISTEN_FDNAMES").map_err(|_|refused())?;
    let flags=unsafe { libc::fcntl(3,libc::F_GETFD) };
    preflight_values(&pid,&count,&names,std::process::id(),flags>=0)?;
    let fd=unsafe { OwnedFd::from_raw_fd(3) };
    for name in ["LISTEN_PID","LISTEN_FDS","LISTEN_FDNAMES"] { std::env::remove_var(name); }
    if unsafe { libc::fcntl(3,libc::F_SETFD,flags|libc::FD_CLOEXEC) } < 0 { return Err(refused()); }
    let credential=ProvisioningRegistryCredential::capture_selected(fd).map(Arc::new)
        .map_err(|failure|StartupFailure {stage:Stage::Capture,retained:Retained::CredentialCapture(failure)});
    Ok(CapturedStartup {credential})
}

#[derive(Clone,Copy)]
pub enum Stage { Capture, Inspection, Cancelled, Adapter, Router }
impl Stage { fn code(self)->&'static str { match self {
    Self::Capture=>"input_capture", Self::Inspection=>"inspection", Self::Cancelled=>"main_cancelled",
    Self::Adapter=>"main_adapter", Self::Router=>"main_router",
} } }
enum Retained {
    CredentialCapture(RegistryCredentialCaptureFailure),
    Credential(Arc<ProvisioningRegistryCredential>),
    Inspection { failure:ProvisioningInspectFailure, credential:Arc<ProvisioningRegistryCredential> },
    Acquired { sender:Arc<ProvisioningSender>, credential:Arc<ProvisioningRegistryCredential> },
}
pub struct StartupFailure { stage:Stage, retained:Retained }
impl fmt::Debug for StartupFailure {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result { f.debug_struct("ProvisioningStartupFailure").field("stage",&self.stage.code()).finish() }
}
impl fmt::Display for StartupFailure {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result { write!(f,"provisioning startup refused ({})",self.stage.code()) }
}
pub struct PreparedStartup { sender:Arc<ProvisioningSender>, credential:Arc<ProvisioningRegistryCredential> }
impl CapturedStartup {
    /// Actual manager/source acquisition only; main calls outside Store and
    /// retains this exact result before any cleanup or failure exit.
    pub fn prepare(self,cancel:&Cancellation)->Result<PreparedStartup,StartupFailure> {
        let credential=self.credential?;
        if cancel.is_cancelled() {
            return Err(StartupFailure {stage:Stage::Cancelled,retained:Retained::Credential(credential)});
        }
        if credential.check_held().is_err() {
            return Err(StartupFailure {stage:Stage::Capture,retained:Retained::Credential(credential)});
        }
        let sender=ProvisioningSender::inspect(cancel).map_err(|failure|StartupFailure {
            stage:Stage::Inspection,retained:Retained::Inspection {failure,credential:credential.clone()}
        })?;
        let prepared=PreparedStartup {sender,credential};
        if cancel.is_cancelled() { return Err(prepared.failure(Stage::Cancelled)); }
        if prepared.credential.check_held().is_err() { return Err(prepared.failure(Stage::Capture)); }
        Ok(prepared)
    }
}
impl PreparedStartup {
    pub fn sender(&self)->Arc<ProvisioningSender> { self.sender.clone() }
    pub fn registry_credential(&self)->Arc<ProvisioningRegistryCredential> { self.credential.clone() }
    pub fn failure(&self,stage:Stage)->StartupFailure { StartupFailure {stage,
        retained:Retained::Acquired {sender:self.sender.clone(),credential:self.credential.clone()}} }
}

fn record(value:&serde_json::Value)->Result<Vec<u8>,LabError> { lab_core::canonical_record_bytes(value) }
fn inspection_originals(originals:&[Vec<u8>], code:&str)->Result<Vec<u8>,LabError> {
    if originals.len()>128 { return Err(refused()); }
    let mut total=0usize; let mut items=Vec::new();
    for bytes in originals {
        total=total.checked_add(bytes.len()).ok_or_else(refused)?;
        if bytes.is_empty() || bytes.len()>MAX_PART || total>MAX_RAW_INSPECTION { return Err(refused()); }
        items.push(serde_json::json!({"raw_base64":STANDARD.encode(bytes),"sha256":sagrada_lab::sha256(bytes),"size_bytes":bytes.len()}));
    }
    let raw=record(&serde_json::json!({"schema_version":1,"profile":"provisioning_startup_inspection_originals_v1",
        "diagnostic_code":code,"originals":items,"qualified_source":false}))?;
    if raw.len()>MAX_PART { return Err(refused()); } Ok(raw)
}
fn credential_parts(parts:Vec<lab_store::provisioning::ProvisioningPrivatePart>)->Result<Vec<(String,Vec<u8>)>,LabError> {
    let mut out:Vec<(String,Vec<u8>)>=Vec::new(); let mut metadata=None;
    for part in parts {
        if part.bytes().is_empty() || part.bytes().len()>65536 { return Err(refused()); }
        match part.name() {
            "selector-original" if !out.iter().any(|(name,_)|name=="selector-original") => out.push(("selector-original".into(),part.bytes().to_vec())),
            "credential-metadata" if metadata.is_none() => metadata=Some(part.bytes().to_vec()),
            _=>return Err(refused()),
        }
    }
    if let Some(bytes)=metadata {
        out.push(("startup-originals-manifest".into(),record(&serde_json::json!({"schema_version":1,
            "profile":"provisioning_startup_credential_metadata_v1","credential_body_included":false,
            "metadata":{"raw_base64":STANDARD.encode(&bytes),"sha256":sagrada_lab::sha256(&bytes),"size_bytes":bytes.len()}}))?));
    } Ok(out)
}
impl StartupFailure {
    pub fn diagnostic_code(&self)->&'static str { self.stage.code() }
    /// Cached exact originals; no source/FD/lifetime freshness check before
    /// preserving a failure. ECR password bodies never enter these parts.
    pub fn private_parts(&self)->Result<Vec<(String,Vec<u8>)>,LabError> {
        let selected=match &self.retained {
            Retained::CredentialCapture(f)=>f.private_parts(),
            Retained::Credential(c)|Retained::Inspection{credential:c,..}|Retained::Acquired{credential:c,..}=>c.private_parts(),
        };
        let mut parts=credential_parts(selected)?;
        match &self.retained {
            Retained::Inspection{failure,..}=>parts.push(("inspection-failure".into(),inspection_originals(failure.private_originals(),failure.diagnostic_code())?)),
            Retained::Acquired{sender,..}=>parts.push(("source-original".into(),sender.private_source_original().to_vec())), _=>{},
        }
        bound(&parts)?;
        let refs:Vec<_>=parts.iter().map(|(name,bytes)|serde_json::json!({"name":name,"sha256":sagrada_lab::sha256(bytes),"size_bytes":bytes.len()})).collect();
        parts.push(("startup-failure".into(),record(&serde_json::json!({"schema_version":1,"profile":"provisioning_startup_failure_v1",
            "stage":self.stage.code(),"startup_complete":false,"provider_effect":false,"credential_body_included":false,"parts":refs}))?));
        bound(&parts)?; Ok(parts)
    }
    pub fn cleanup_pending_manager(&self)->Result<CleanupStatus,LabError> { match &self.retained {
        Retained::Inspection{failure,..}=>failure.cleanup_pending_manager(),
        Retained::Acquired{sender,..}=>sender.cleanup_pending_manager(), _=>Ok(CleanupStatus::NothingPending),
    } }
}
fn bound(parts:&[(String,Vec<u8>)])->Result<(),LabError> {
    if parts.len()>5 { return Err(refused()); } let mut names=std::collections::BTreeSet::new(); let mut total=0usize;
    for (name,bytes) in parts {
        if !["selector-original","startup-originals-manifest","inspection-failure","source-original","startup-failure"].contains(&name.as_str())
            || !names.insert(name) || bytes.is_empty() || bytes.len()>MAX_PART { return Err(refused()); }
        total=total.checked_add(bytes.len()).ok_or_else(refused)?;
        if total>32*1024*1024 { return Err(refused()); }
    } Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fields()->BTreeMap<String,String> { BTreeMap::from([(ARGUMENT.into(),"v1".into()),("--db".into(),"/generated/db".into()),
        ("--generation".into(),"generated".into()),("--token-file".into(),"/generated/token".into()),("--activation-config".into(),"/generated/activation".into())]) }
    #[test]
    fn profile_is_explicit_independent_and_never_accepts_sandbox_or_provider_mix() {
        assert!(!selected("serve",&BTreeMap::new()).unwrap());let f=fields();assert!(selected("serve",&f).unwrap());
        for mode in ["init","install-archive-guard-v2"] { assert!(selected(mode,&f).is_err()); }
        for key in ["--sandbox-systemd-startup","--sandbox-systemd-administrative-selector","--sandbox-worker-config","--worker-tls-config",
            "--sandbox-enrollment-command-file","--sandbox-enrollment-command-sha256","--provider-config"] {
            let mut m=f.clone();m.insert(key.into(),"must-not-open".into());assert!(selected("serve",&m).is_err());
        }
        for key in ["--db","--generation","--token-file","--activation-config"] { let mut m=f.clone();m.remove(key);assert!(selected("serve",&m).is_err()); }
        for value in ["v2","true","/selector","aabb"] { let mut m=f.clone();m.insert(ARGUMENT.into(),value.into());assert!(selected("serve",&m).is_err()); }
    }
    #[test]
    fn preflight_requires_own_canonical_pid_one_role_and_present_slot() {
        preflight_values("42","1",ROLE,42,true).unwrap();
        for (pid,count,names,present) in [("042","1",ROLE,true),("41","1",ROLE,true),("42","01",ROLE,true),
            ("42","8",ROLE,true),("42","9",ROLE,true),("42","1","sandbox-runtime",true),("42","1",ROLE,false)] {
            assert!(preflight_values(pid,count,names,42,present).is_err());
        }
    }
    #[test]
    fn private_inspection_wrapper_retains_exact_bytes_and_explicitly_does_not_qualify_source() {
        let raw=b"GENERATED-PRIVATE-MANAGER-CANARY".to_vec();let packed=inspection_originals(&[raw.clone()],"generated_refusal").unwrap();
        let v:serde_json::Value=serde_json::from_slice(&packed).unwrap();
        assert_eq!(STANDARD.decode(v["originals"][0]["raw_base64"].as_str().unwrap()).unwrap(),raw);
        assert_eq!(v["qualified_source"],false);assert_eq!(v["originals"][0]["sha256"],sagrada_lab::sha256(&raw));
        assert!(inspection_originals(&[vec![0;MAX_RAW_INSPECTION+1]],"generated_refusal").is_err());
        assert!(inspection_originals(&[Vec::new()],"generated_refusal").is_err());
    }
    #[test]
    fn private_part_names_and_total_bounds_match_existing_closed_retention() {
        bound(&[("source-original".into(),b"generated".to_vec())]).unwrap();
        assert!(bound(&[("credential-body".into(),b"GENERATED-SECRET".to_vec())]).is_err());
        assert!(bound(&[("source-original".into(),b"one".to_vec()),("source-original".into(),b"two".to_vec())]).is_err());
        assert!(bound(&[("source-original".into(),Vec::new())]).is_err());
        for stage in [Stage::Capture,Stage::Inspection,Stage::Cancelled,Stage::Adapter,Stage::Router] {
            assert!(lab_core::startup_retention::allowed_stage(stage.code()));
        }
    }
}
