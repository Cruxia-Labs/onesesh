//! Actual pre-thread systemd V2 startup composition. No Store, command apply,
//! new bind, writer, provider retry, origin-from-JSON or fallback is supplied.
//! The caller must retain failures privately before selecting explicit cleanup.
use crate::worker_tls::PreparedWorkerTls;
use lab_core::{Envelope, LabError};
use lab_store::{
    sandbox::{FixedSandboxRuntime,systemd_v2::{NamedTlsAttachFailure,PrivateInspectionPart,SystemdInspectFailure}},
    systemd_identity::{Cancellation,CleanupStatus},
    systemd_inputs::{EnrollmentSelection,HeldPrivateInput,InputRole,NamedSystemdInputs,NamedTlsCustody},
    systemd_selector::{AdminSelection,FixedBootstrapSelector},
};
use std::{fmt,sync::Arc};

const MAX_COMMAND:usize=256*1024;
const MAX_PRIVATE_PARTS:usize=16;
const MAX_PRIVATE_PART:usize=14*1024*1024;
const MAX_PRIVATE_TOTAL:usize=64*1024*1024;
const MAX_MANIFEST:usize=16*1024;

fn refused()->LabError{LabError::Invalid("systemd Sandbox startup input refused".into())}

/// Explicit static startup composition only. The selector never infers this
/// choice, and this choice cannot authorize or apply an enrollment command.
#[derive(Clone,Copy,PartialEq,Eq)]
pub enum SystemdStartupSelection {Ordinary,AdministrativeEnrollment}
impl SystemdStartupSelection {
    fn selector(self)->AdminSelection{match self{
        Self::Ordinary=>AdminSelection::Absent,Self::AdministrativeEnrollment=>AdminSelection::Explicit,
    }}
    fn count(self)->usize{match self{Self::Ordinary=>8,Self::AdministrativeEnrollment=>9}}
}

#[derive(Clone,Copy)]
enum Stage {
    ActivationPreflight,Selector,AdministrativeSelection,InputCapture,AdministrativeCommand,
    Inspection,TlsExpectations,TlsConfig,TlsKey,TlsCustody,TlsListener,TlsPreparation,TlsAttachment,
    RemainingInputs,AdministrativeHandoff,
}
impl Stage {
    fn code(self)->&'static str{match self{
        Self::ActivationPreflight=>"activation_preflight",Self::Selector=>"selector",
        Self::AdministrativeSelection=>"administrative_selection",Self::InputCapture=>"input_capture",
        Self::AdministrativeCommand=>"administrative_command",Self::Inspection=>"inspection",
        Self::TlsExpectations=>"tls_expectations",Self::TlsConfig=>"tls_config",Self::TlsKey=>"tls_key",
        Self::TlsCustody=>"tls_custody",Self::TlsListener=>"tls_listener",Self::TlsPreparation=>"tls_preparation",
        Self::TlsAttachment=>"tls_attachment",Self::RemainingInputs=>"remaining_inputs",
        Self::AdministrativeHandoff=>"administrative_handoff",
    }}
}
enum RetainedFailure {
    BeforeInspection,
    Inspection(SystemdInspectFailure),
    Acquired(Box<FixedSandboxRuntime>),
    Attachment(NamedTlsAttachFailure),
}

/// Owns exact authentic acquired state where available. No runtime extraction,
/// Debug of private state, serialization, cloning or receipt-to-permit path.
pub struct SystemdStartupFailure {stage:Stage,retained:RetainedFailure}
impl SystemdStartupFailure {
    fn early(stage:Stage)->Self{Self{stage,retained:RetainedFailure::BeforeInspection}}
    fn acquired(stage:Stage,runtime:FixedSandboxRuntime)->Self{Self{stage,retained:RetainedFailure::Acquired(Box::new(runtime))}}
    pub fn diagnostic_code(&self)->&'static str{self.stage.code()}
    /// Explicit cleanup on the SAME retained reader/owned pending child. No
    /// manager query, new reader, rebind, service stop or blocking Drop occurs.
    pub fn cleanup_pending_manager(&self)->Result<CleanupStatus,LabError>{match &self.retained{
        RetainedFailure::BeforeInspection=>Ok(CleanupStatus::NothingPending),
        RetainedFailure::Inspection(failure)=>failure.cleanup_pending_manager(),
        RetainedFailure::Acquired(runtime)=>runtime.cleanup_pending_manager(),
        RetainedFailure::Attachment(failure)=>failure.cleanup_pending_manager(),
    }}
    /// Cached private originals only. Do not source/lifetime-check before
    /// preserving the evidence of an already completed/partial acquisition.
    /// No SDK credential or TLS key body is included in these parts/manifests.
    pub fn private_parts(&self)->Result<Vec<StartupPrivatePart>,LabError>{
        let originals=match &self.retained{
            RetainedFailure::BeforeInspection=>Vec::new(),
            RetainedFailure::Inspection(failure)=>failure.private_parts()?,
            RetainedFailure::Acquired(runtime)=>runtime.private_startup_parts()?,
            RetainedFailure::Attachment(failure)=>failure.private_parts()?,
        };
        let mut parts=copy_private_parts(&originals)?;
        let manifest=failure_manifest(self.stage,&parts)?;
        parts.push(StartupPrivatePart{name:"startup-failure".into(),bytes:manifest});
        bound_parts(&parts)?;Ok(parts)
    }
}
impl fmt::Display for SystemdStartupFailure {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"systemd Sandbox startup refused ({})",self.diagnostic_code())}
}
impl fmt::Debug for SystemdStartupFailure {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.debug_struct("SystemdStartupFailure").field("diagnostic_code",&self.diagnostic_code()).finish()
    }
}
impl std::error::Error for SystemdStartupFailure {
    fn source(&self)->Option<&(dyn std::error::Error+'static)>{match &self.retained{
        RetainedFailure::Inspection(failure)=>Some(failure),RetainedFailure::Attachment(failure)=>Some(failure),_=>None,
    }}
}

/// The existing private artifact writer may retain these exact bounded bytes.
/// No new writer, public projection or authority conversion exists here.
pub struct StartupPrivatePart {name:String,bytes:Vec<u8>}
impl StartupPrivatePart {pub fn name(&self)->&str{&self.name}pub fn bytes(&self)->&[u8]{&self.bytes}}
fn allowed_part(name:&str)->bool{matches!(name,
    "selector-original"|"control-sandbox-runtime"|"control-sandbox-sidecar-config"|
    "control-sandbox-enrollment"|"control-sandbox-allocation"|"control-sandbox-definition"|
    "daemon-manager"|"sidecar-manager"|"failed-manager"|"identity-exchange"|"inspection-failure"|
    "source-original"|"identity-original"|"startup-originals-manifest"|"attachment-failure"|"startup-failure")}
fn bound_parts(parts:&[StartupPrivatePart])->Result<(),LabError>{
    if parts.len()>MAX_PRIVATE_PARTS{return Err(refused());}
    let mut total=0usize;let mut names=std::collections::BTreeSet::new();
    for part in parts{
        if !allowed_part(&part.name)||!names.insert(part.name.as_str())||part.bytes.is_empty()||part.bytes.len()>MAX_PRIVATE_PART{return Err(refused());}
        total=total.checked_add(part.bytes.len()).ok_or_else(refused)?;
        if total>MAX_PRIVATE_TOTAL{return Err(refused());}
    }Ok(())
}
fn copy_private_parts(originals:&[PrivateInspectionPart])->Result<Vec<StartupPrivatePart>,LabError>{
    if originals.len()>=MAX_PRIVATE_PARTS{return Err(refused());}
    let mut total=0usize;let mut names=std::collections::BTreeSet::new();let mut parts=Vec::new();
    for original in originals{
        if !allowed_part(original.name())||!names.insert(original.name())||original.bytes().is_empty()||original.bytes().len()>MAX_PRIVATE_PART{return Err(refused());}
        total=total.checked_add(original.bytes().len()).ok_or_else(refused)?;
        if total>MAX_PRIVATE_TOTAL{return Err(refused());}
        parts.push(StartupPrivatePart{name:original.name().into(),bytes:original.bytes().to_vec()});
    }Ok(parts)
}
fn failure_manifest(stage:Stage,parts:&[StartupPrivatePart])->Result<Vec<u8>,LabError>{
    bound_parts(parts)?;
    if parts.len()+1>MAX_PRIVATE_PARTS{return Err(refused());}
    let refs:Vec<_>=parts.iter().map(|part|serde_json::json!({"name":part.name,
        "sha256":sagrada_lab::sha256(&part.bytes),"size_bytes":part.bytes.len()})).collect();
    let manifest=lab_core::canonical_record_bytes(&serde_json::json!({"schema_version":2,
        "profile":"systemd_sandbox_startup_failure_v2","diagnostic_code":stage.code(),
        "startup_complete":false,"parts":refs}))?;
    if manifest.len()>MAX_MANIFEST{return Err(refused());}Ok(manifest)
}

/// Finite owner of the captured selector/inputs and optional exact command.
/// No runtime, manager, SDK, enrollment or TLS preparation has occurred. Main
/// validates its sole Store/generation/private sink before consuming this.
pub struct CapturedSystemdSandbox {
    selector:FixedBootstrapSelector,inputs:NamedSystemdInputs,
    command:Option<Envelope>,command_custody:Option<HeldPrivateInput>,
}
/// Owns acquired runtime/TLS and the optional exact private command until a
/// checked handoff. This is not an enrollment receipt or effect permit.
pub struct PreparedSystemdSandbox {
    runtime:FixedSandboxRuntime,tls:PreparedWorkerTls,command:Option<Envelope>,command_custody:Option<HeldPrivateInput>,
}
impl PreparedSystemdSandbox {
    pub fn into_parts(self)->Result<(FixedSandboxRuntime,PreparedWorkerTls,Option<Envelope>),SystemdStartupFailure>{
        if self.command_custody.as_ref().is_some_and(|held|held.check_held().is_err()){
            return Err(SystemdStartupFailure::acquired(Stage::AdministrativeHandoff,self.runtime));
        }
        Ok((self.runtime,self.tls,self.command))
    }
}

// Read-only alias prevention BEFORE selector capture can allocate an FD. No
// descriptor is owned, duplicated, closed or substituted by this preflight.
// The genuine capture_once remains the sole ownership/environment transition.
fn preflight_values(selection:SystemdStartupSelection,pid:&str,count:&str,actual_pid:u32,
    mut present:impl FnMut(i32)->bool)->Result<(),LabError>{
    if actual_pid==0||pid!=actual_pid.to_string()||count!=selection.count().to_string(){return Err(refused());}
    let mut missing=false;
    for fd in 3..3+selection.count() as i32{if !present(fd){missing=true;}}
    if missing{return Err(refused());}Ok(())
}
fn preflight(selection:SystemdStartupSelection)->Result<(),LabError>{
    let pid=std::env::var("LISTEN_PID").map_err(|_|refused())?;
    let count=std::env::var("LISTEN_FDS").map_err(|_|refused())?;
    preflight_values(selection,&pid,&count,std::process::id(),|fd|{
        let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};flags>=0
    })
}
fn enrollment_selection(selection:SystemdStartupSelection,hash:Option<&str>)->Result<EnrollmentSelection,LabError>{
    match (selection,hash){
        (SystemdStartupSelection::Ordinary,None)=>Ok(EnrollmentSelection::absent()),
        (SystemdStartupSelection::AdministrativeEnrollment,Some(hash))=>EnrollmentSelection::explicit(hash).map_err(|_|refused()),
        _=>Err(refused()),
    }
}
fn parse_command(raw:&[u8],expected_sha256:&str)->Result<Envelope,LabError>{
    lab_core::validate_digest(expected_sha256).map_err(|_|refused())?;
    if raw.is_empty()||raw.len()>MAX_COMMAND||sagrada_lab::sha256(raw)!=expected_sha256{return Err(refused());}
    let value=lab_core::decode_record_json(raw).map_err(|_|refused())?;
    let command:Envelope=serde_json::from_value(value).map_err(|_|refused())?;
    lab_core::validate_envelope(&command).map_err(|_|refused())?;
    if command.command_type!="remote_sandbox.enroll"{return Err(refused());}
    lab_core::sandbox::validate(&command).map_err(|_|refused())?;
    Ok(command)
}
fn no_remaining(roles:&[InputRole])->Result<(),LabError>{if roles.is_empty(){Ok(())}else{Err(refused())}}

/// Capture only the real selected V2 startup. No manager, SDK, TLS preparation,
/// Store, writer or provider operation occurs in this phase.
///
/// # Safety
/// Call once under exclusive ownership of inherited systemd FD/environment
/// startup, before any Tokio/thread/FD-opening startup work. Never combine with
/// legacy FD3 capture. A failure must terminate this startup without continuing
/// or retrying in-process. Preflight proves range presence only, never origin.
pub unsafe fn capture(selection:SystemdStartupSelection)->Result<CapturedSystemdSandbox,SystemdStartupFailure>{
    preflight(selection).map_err(|_|SystemdStartupFailure::early(Stage::ActivationPreflight))?;
    let selector=FixedBootstrapSelector::capture(selection.selector()).map_err(|_|SystemdStartupFailure::early(Stage::Selector))?;
    let command_hash=selector.hashes().map_err(|_|SystemdStartupFailure::early(Stage::AdministrativeSelection))?
        .enrollment_command_sha256().map(str::to_owned);
    let enrollment=enrollment_selection(selection,command_hash.as_deref()).map_err(|_|SystemdStartupFailure::early(Stage::AdministrativeSelection))?;
    let mut inputs=unsafe{NamedSystemdInputs::capture_once(enrollment)}.map_err(|_|SystemdStartupFailure::early(Stage::InputCapture))?;
    let command_custody=match command_hash.as_deref(){
        Some(hash)=>Some(inputs.take_private(InputRole::SandboxEnrollmentCommand,hash).map_err(|_|SystemdStartupFailure::early(Stage::AdministrativeCommand))?),
        None=>None,
    };
    let command=match &command_custody{
        Some(held)=>{
            held.check_held().map_err(|_|SystemdStartupFailure::early(Stage::AdministrativeCommand))?;
            if held.role()!=InputRole::SandboxEnrollmentCommand{return Err(SystemdStartupFailure::early(Stage::AdministrativeCommand));}
            let parsed=parse_command(held.bytes(),command_hash.as_deref().ok_or_else(||SystemdStartupFailure::early(Stage::AdministrativeCommand))?)
                .map_err(|_|SystemdStartupFailure::early(Stage::AdministrativeCommand))?;
            held.check_held().map_err(|_|SystemdStartupFailure::early(Stage::AdministrativeCommand))?;Some(parsed)
        },None=>None,
    };
    Ok(CapturedSystemdSandbox{selector,inputs,command,command_custody})
}

impl CapturedSystemdSandbox {
    /// Consume the exact captured inputs after main validates its sole
    /// Store/generation/private retention sink. There is no Store reference,
    /// callback, input recapture, automatic enrollment or replacement selection.
    pub fn prepare(self,cancellation:&Cancellation)->Result<PreparedSystemdSandbox,SystemdStartupFailure>{
    let Self{selector,mut inputs,command,command_custody}=self;
    if command_custody.as_ref().is_some_and(|held|held.check_held().is_err()){
        return Err(SystemdStartupFailure::early(Stage::AdministrativeCommand));
    }
    let runtime=FixedSandboxRuntime::inspect_systemd_v2(selector,&mut inputs,cancellation)
        .map_err(|failure|SystemdStartupFailure{stage:Stage::Inspection,retained:RetainedFailure::Inspection(failure)})?;
    let expected=match runtime.named_tls_expectations(){Ok(v)=>v,Err(_)=>return Err(SystemdStartupFailure::acquired(Stage::TlsExpectations,runtime))};
    let config=match inputs.take_private(InputRole::WorkerTlsConfig,expected.config_sha256()){
        Ok(v)=>v,Err(_)=>return Err(SystemdStartupFailure::acquired(Stage::TlsConfig,runtime)),
    };
    let key=match inputs.take_private(InputRole::WorkerTlsKey,expected.key_sha256()){
        Ok(v)=>v,Err(_)=>return Err(SystemdStartupFailure::acquired(Stage::TlsKey,runtime)),
    };
    let custody=match NamedTlsCustody::new(config,key){
        Ok(v)=>Arc::new(v),Err(_)=>return Err(SystemdStartupFailure::acquired(Stage::TlsCustody,runtime)),
    };
    let listener=match inputs.take_worker_listener(expected.listener()){
        Ok(v)=>v,Err(_)=>return Err(SystemdStartupFailure::acquired(Stage::TlsListener,runtime)),
    };
    let tls=match PreparedWorkerTls::prepare_named(listener,custody.clone()){
        Ok(v)=>v,Err(_)=>return Err(SystemdStartupFailure::acquired(Stage::TlsPreparation,runtime)),
    };
    let runtime=runtime.with_named_tls_custody(custody)
        .map_err(|failure|SystemdStartupFailure{stage:Stage::TlsAttachment,retained:RetainedFailure::Attachment(failure)})?;
    if no_remaining(&inputs.remaining_roles()).is_err(){return Err(SystemdStartupFailure::acquired(Stage::RemainingInputs,runtime));}
    Ok(PreparedSystemdSandbox{runtime,tls,command,command_custody})
    }
}

/// Convenience for callers whose private retention sink is already qualified.
/// Real main uses capture -> Store/sink validation -> Captured::prepare.
///
/// # Safety
/// The same exclusive, once-only, pre-thread/pre-FD-opening contract as capture
/// applies. Do not use this shortcut before establishing durable failure custody.
pub unsafe fn prepare(selection:SystemdStartupSelection,cancellation:&Cancellation)->Result<PreparedSystemdSandbox,SystemdStartupFailure>{
    unsafe{capture(selection)}?.prepare(cancellation)
}

#[cfg(test)]
#[path="systemd_sandbox_startup_tests.rs"]
mod tests;
