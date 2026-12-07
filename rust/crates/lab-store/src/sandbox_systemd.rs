//! Closed systemd Sandbox V2 documents and actual held-input startup source.
//! Pure candidate decoding supplies no process, SDK, enrollment or send
//! authority. Only the independent sealed acquisition path observes origin.
use super::FilePin;
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{sandbox as core, LabError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr, path::{Component, Path, PathBuf}};

pub const RUNTIME_PROFILE:&str="fixed_modal_sandbox_runtime_systemd_v2";
pub const SIDECAR_PROFILE:&str="rust_modal_sandbox_sidecar_systemd_v2";
pub const SELECTION_PROFILE:&str="selected_systemd_sandbox_launch_v2";
pub const SOURCE_PROFILE:&str="fixed_modal_sandbox_systemd_source_v2";
pub const BINDING_PROFILE:&str="fixed_modal_sandbox_systemd_binding_v2";
pub const JOURNAL_PROFILE:&str="rust_owned_sandbox_exchange_systemd_v2";
pub const CONFIG_LIMIT:usize=1024*1024;
pub const SOURCE_LIMIT:usize=8*1024*1024;
pub const JOURNAL_LIMIT:usize=14*1024*1024;
pub const V2_SOURCE_FILES:[&str;7]=["rust_modal_sandbox_bootstrap_v2.py","rust_modal_sandbox_sidecar_v2.py",
    "rust_systemd_identity_v2.py","rust_systemd_selector_v2.py","__init__.py","contracts.py","modal_wire.py"];
const RPC_SOURCE_FILES:[&str;4]=["rust_modal_sandbox_rpc_v1.py","rust_modal_sandbox_sidecar_v1.py",
    "rust_modal_sidecar_v1.py","modal_rpc.py"];
const SDK_SOURCE_FILES:[&str;8]=["modal/client.py","modal/_grpc_client.py","modal/_utils/grpc_utils.py",
    "modal_proto/api_pb2.py","grpclib/client.py","certifi/__init__.py","certifi/core.py","certifi/cacert.pem"];
fn invalid()->LabError{LabError::Invalid("systemd Sandbox V2 document refused".into())}
fn digest(s:&str)->Result<(),LabError>{lab_core::validate_digest(s).map_err(|_|invalid())}
fn id(s:&str)->Result<(),LabError>{lab_core::validate_id(s).map_err(|_|invalid())}
fn path(p:&Path)->Result<(),LabError>{
    if !p.is_absolute()||p.to_str().is_none()||p.as_os_str().len()>4096
        ||p.components().skip(1).any(|c|!matches!(c,Component::Normal(_))){return Err(invalid());}Ok(())
}
fn file_pin(p:&FilePin)->Result<(),LabError>{path(&p.path)?;digest(&p.sha256)}
fn files(pins:&[FilePin],maximum:usize)->Result<(),LabError>{
    if pins.is_empty()||pins.len()>maximum{return Err(invalid());}
    let mut paths=BTreeSet::new();for pin in pins{file_pin(pin)?;if !paths.insert(pin.path.clone()){return Err(invalid());}}Ok(())
}
fn closure(pins:&[FilePin],source:&Path,dependencies:&Path)->Result<(),LabError>{
    path(source)?;path(dependencies)?;files(pins,2048)?;
    if source==dependencies{return Err(invalid());}
    for name in V2_SOURCE_FILES.into_iter().chain(RPC_SOURCE_FILES){
        if !pins.iter().any(|p|p.path==source.join(name)){return Err(invalid());}
    }
    for name in SDK_SOURCE_FILES{if !pins.iter().any(|p|p.path==dependencies.join(name)){return Err(invalid());}}Ok(())
}

#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct InputHashes {
    pub(super) sidecar_config:String,pub(super) enrollment:String,
    pub(super) allocation:String,pub(super) definition:String,
}
impl InputHashes {fn validate(&self)->Result<(),LabError>{for s in [&self.sidecar_config,&self.enrollment,&self.allocation,&self.definition]{digest(s)?;}Ok(())}}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct BusPathPin {pub(super) dev:u64,pub(super) ino:u64,pub(super) uid:u32,pub(super) gid:u32,pub(super) mode:u32}
impl BusPathPin {
    fn validate(&self)->Result<(),LabError>{if self.dev>i64::MAX as u64||self.ino==0||self.ino>i64::MAX as u64||self.mode>0o7777{return Err(invalid());}Ok(())}
    pub(super) fn selected(&self)->Result<crate::systemd_identity::BusPathPin,LabError>{
        self.validate()?;crate::systemd_identity::BusPathPin::new(self.dev,self.ino,self.uid,self.gid,self.mode)
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {pub(super) pid:i32,pub(super) uid:u32,pub(super) gid:u32}
impl ProcessIdentity {fn validate(&self)->Result<(),LabError>{if self.pid<=0{return Err(invalid());}Ok(())}}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct BusSelection {pub(super) run:BusPathPin,pub(super) directory:BusPathPin,pub(super) socket:BusPathPin,pub(super) peer:ProcessIdentity}
impl BusSelection {
    fn validate(&self)->Result<(),LabError>{self.run.validate()?;self.directory.validate()?;self.socket.validate()?;self.peer.validate()?;Ok(())}
    pub(super) fn selected(&self)->Result<crate::systemd_identity::SelectedBusCustody,LabError>{
        self.validate()?;crate::systemd_identity::SelectedBusCustody::new(self.run.selected()?,self.directory.selected()?,self.socket.selected()?,self.peer.pid as u32,self.peer.uid,self.peer.gid)
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceSelection {
    pub(super) unit_name:String,pub(super) fragment:FilePin,pub(super) drop_in_files:Vec<FilePin>,
    pub(super) executable:FilePin,pub(super) argv:Vec<String>,pub(super) user:String,
    pub(super) group:String,pub(super) uid:u32,pub(super) gid:u32,
}
impl ServiceSelection {
    pub(super) fn selected(&self,role:crate::systemd_identity::ServiceRole)->Result<crate::systemd_identity::SelectedUnit,LabError>{
        if self.uid==0||self.uid>i32::MAX as u32||self.gid>i32::MAX as u32{return Err(invalid());}
        file_pin(&self.fragment)?;file_pin(&self.executable)?;
        let fragment=crate::systemd_identity::FilePin::new(&self.fragment.path,&self.fragment.sha256)?;
        let executable=crate::systemd_identity::FilePin::new(&self.executable.path,&self.executable.sha256)?;
        let drop_ins=self.drop_in_files.iter().map(|p|{file_pin(p)?;crate::systemd_identity::FilePin::new(&p.path,&p.sha256)}).collect::<Result<Vec<_>,_>>()?;
        crate::systemd_identity::SelectedUnit::new(role,&self.unit_name,fragment,drop_ins,executable,self.argv.clone(),&self.user,&self.group)
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemdSelectionV2 {
    pub(super) schema_version:u32,pub(super) profile:String,pub(super) reader_sha256:String,
    pub(super) bus:BusSelection,pub(super) daemon:ServiceSelection,pub(super) sidecar:ServiceSelection,
}
impl SystemdSelectionV2 {
    fn validate(&self)->Result<(),LabError>{
        if self.schema_version!=2||self.profile!=SELECTION_PROFILE||self.daemon.unit_name==self.sidecar.unit_name||self.daemon.uid==self.sidecar.uid{return Err(invalid());}
        digest(&self.reader_sha256)?;self.bus.validate()?;
        self.daemon.selected(crate::systemd_identity::ServiceRole::Daemon)?;
        self.sidecar.selected(crate::systemd_identity::ServiceRole::Sidecar)?;Ok(())
    }
    /// Target-independent selected manager/launch custody, shared by the
    /// provisioning-only channel without claiming a Sandbox runtime origin.
    pub(crate) fn provisioning_units(&self)->Result<(crate::systemd_identity::SelectedUnit,crate::systemd_identity::SelectedUnit),LabError>{
        self.validate()?;Ok((self.daemon.selected(crate::systemd_identity::ServiceRole::Daemon)?,self.sidecar.selected(crate::systemd_identity::ServiceRole::Sidecar)?))
    }
    pub(crate) fn provisioning_bus(&self)->Result<crate::systemd_identity::SelectedBusCustody,LabError>{self.validate()?;self.bus.selected()}
    pub(crate) fn provisioning_reader(&self)->&str{&self.reader_sha256}
    pub(crate) fn provisioning_credentials(&self)->((u32,u32),(u32,u32)){((self.daemon.uid,self.daemon.gid),(self.sidecar.uid,self.sidecar.gid))}
}

/// The exact unchanged four-file RPC V1 map. This is not the V2 launcher closure.
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct RpcSourcesV1 {
    #[serde(rename="rust_modal_sandbox_rpc_v1.py")]rpc:String,
    #[serde(rename="rust_modal_sandbox_sidecar_v1.py")]sidecar:String,
    #[serde(rename="rust_modal_sidecar_v1.py")]old_sidecar:String,
    #[serde(rename="modal_rpc.py")]wire:String,
}
impl RpcSourcesV1 {
    fn entries(&self)->[(&'static str,&str);4]{[(RPC_SOURCE_FILES[0],&self.rpc),(RPC_SOURCE_FILES[1],&self.sidecar),(RPC_SOURCE_FILES[2],&self.old_sidecar),(RPC_SOURCE_FILES[3],&self.wire)]}
    fn validate(&self)->Result<(),LabError>{for (_,sha) in self.entries(){digest(sha)?;}Ok(())}
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct RpcConfigV1 {
    schema_version:u32,profile:String,expected_workspace_name:String,expected_workspace_id:Option<String>,
    expected_client_reference_sha256:String,app_id:String,image_id:String,definition_sha256:String,
    resource_profile_sha256:String,network_policy_sha256:String,cpu_request_milli:u32,cpu_limit_milli:u32,
    memory_request_mib:u32,memory_limit_mib:u32,lifetime_seconds:u32,entrypoint_args:Vec<String>,
    allowed_cidrs:Vec<String>,adapter_release_sha256:String,worker_release_sha256:String,
    image_manifest_sha256:String,source_sha256:RpcSourcesV1,
}
impl RpcConfigV1 {
    fn validate(&self)->Result<(),LabError>{
        if self.schema_version!=1||self.profile!="rust_modal_sandbox_rpc_config_v1"||!self.app_id.starts_with("ap-")||self.app_id.len()<=3||!self.image_id.starts_with("im-")||self.image_id.len()<=3
            ||self.cpu_request_milli==0||self.cpu_request_milli>64000||self.cpu_limit_milli!=self.cpu_request_milli
            ||self.memory_request_mib==0||self.memory_request_mib>262144||self.memory_limit_mib!=self.memory_request_mib
            ||self.lifetime_seconds==0||self.lifetime_seconds>3600||self.entrypoint_args.is_empty()||self.entrypoint_args.len()>24
            ||self.entrypoint_args.iter().any(|s|s.is_empty()||s.len()>8192||s.contains('\0'))||self.entrypoint_args.iter().map(String::len).sum::<usize>()>32768
            ||self.allowed_cidrs.is_empty()||self.allowed_cidrs.len()>8||self.allowed_cidrs.windows(2).any(|p|p[0]>=p[1]){return Err(invalid());}
        for s in [&self.expected_workspace_name,&self.app_id,&self.image_id]{id(s)?;}
        if let Some(s)=&self.expected_workspace_id{id(s)?;}
        for s in [&self.expected_client_reference_sha256,&self.definition_sha256,&self.resource_profile_sha256,&self.network_policy_sha256,&self.adapter_release_sha256,&self.worker_release_sha256,&self.image_manifest_sha256]{digest(s)?;}
        self.source_sha256.validate()?;
        for cidr in &self.allowed_cidrs{
            let (address,prefix)=cidr.split_once('/').ok_or_else(invalid)?;
            let ip=address.parse::<IpAddr>().map_err(|_|invalid())?;
            let bits=if ip.is_ipv4(){32}else{128};
            if prefix!=bits.to_string()||format!("{ip}/{bits}")!=*cidr{return Err(invalid());}
        }
        let network=serde_json::json!({"schema_version":1,"profile":"rust_modal_sandbox_network_policy_v1","allowed_cidrs":self.allowed_cidrs});
        let resources=serde_json::json!({"schema_version":1,"profile":"rust_modal_sandbox_resource_profile_v1","cpu_request_milli":self.cpu_request_milli,"cpu_limit_milli":self.cpu_limit_milli,
            "memory_request_mib":self.memory_request_mib,"memory_limit_mib":self.memory_limit_mib,"lifetime_seconds":self.lifetime_seconds,"network_policy_sha256":self.network_policy_sha256});
        if sagrada_lab::sha256(&lab_core::canonical_record_bytes(&network)?)!=self.network_policy_sha256
            ||sagrada_lab::sha256(&lab_core::canonical_record_bytes(&resources)?)!=self.resource_profile_sha256{return Err(invalid());}Ok(())
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfigV2 {
    pub(super) schema_version:u32,pub(super) profile:String,pub(super) input_sha256:InputHashes,
    pub(super) systemd:SystemdSelectionV2,pub(super) release_files:Vec<FilePin>,pub(super) ingress_files:Vec<FilePin>,
    pub(super) ingress_listener:String,pub(super) ingress_certificate_sha256:String,pub(super) ingress_key_sha256:String,
    pub(super) ingress_tls_config_sha256:String,pub(super) operational_verifier:Option<FilePin>,
    pub(super) source_directory:PathBuf,pub(super) dependencies_directory:PathBuf,
}
impl RuntimeConfigV2 {
    fn validate(&self)->Result<(),LabError>{
        if self.schema_version!=2||self.profile!=RUNTIME_PROFILE{return Err(invalid());}
        self.input_sha256.validate()?;self.systemd.validate()?;closure(&self.release_files,&self.source_directory,&self.dependencies_directory)?;files(&self.ingress_files,32)?;
        let addr=self.ingress_listener.parse::<std::net::SocketAddr>().map_err(|_|invalid())?;
        if addr.port()==0||addr.to_string()!=self.ingress_listener{return Err(invalid());}
        for s in [&self.ingress_certificate_sha256,&self.ingress_key_sha256,&self.ingress_tls_config_sha256]{digest(s)?;}
        if let Some(pin)=&self.operational_verifier{file_pin(pin)?;}Ok(())
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct SidecarConfigV2 {
    pub(super) schema_version:u32,pub(super) profile:String,pub(super) socket_path:PathBuf,
    pub(super) credentials_sha256:String,pub(super) systemd:SystemdSelectionV2,pub(super) release_files:Vec<FilePin>,
    pub(super) source_directory:PathBuf,pub(super) dependencies_directory:PathBuf,pub(super) rpc:RpcConfigV1,
}
impl SidecarConfigV2 {
    fn validate(&self)->Result<(),LabError>{
        if self.schema_version!=2||self.profile!=SIDECAR_PROFILE||self.socket_path.as_os_str().len()>=100{return Err(invalid());}
        path(&self.socket_path)?;digest(&self.credentials_sha256)?;self.systemd.validate()?;
        closure(&self.release_files,&self.source_directory,&self.dependencies_directory)?;self.rpc.validate()?;
        for (name,sha) in self.rpc.source_sha256.entries(){
            if !self.release_files.iter().any(|p|p.path==self.source_directory.join(name)&&p.sha256==sha){return Err(invalid());}
        }Ok(())
    }
}

// All maps are closed typed structs; no arbitrary JSON map occurs in this
// larger local codec. serde rejects duplicate/unknown struct fields before
// conversion could discard them. Standard decoder recursion remains bounded.
fn encode<T:Serialize>(value:&T,limit:usize)->Result<Vec<u8>,LabError>{
    let value=serde_json::to_value(value).map_err(|_|invalid())?;
    let raw=serde_json::to_vec(&value).map_err(|_|invalid())?;
    if raw.len()>limit{return Err(invalid());}Ok(raw)
}
fn decode<T:DeserializeOwned+Serialize>(raw:&[u8],limit:usize)->Result<T,LabError>{
    if raw.is_empty()||raw.len()>limit{return Err(invalid());}
    let value:T=serde_json::from_slice(raw).map_err(|_|invalid())?;
    if encode(&value,limit)?!=raw{return Err(invalid());}Ok(value)
}
pub fn decode_runtime(raw:&[u8])->Result<RuntimeConfigV2,LabError>{let v:RuntimeConfigV2=decode(raw,CONFIG_LIMIT)?;v.validate()?;Ok(v)}
pub fn decode_sidecar(raw:&[u8])->Result<SidecarConfigV2,LabError>{let v:SidecarConfigV2=decode(raw,CONFIG_LIMIT)?;v.validate()?;Ok(v)}
/// Pure data joins. Neither these arguments nor success confer custody.
pub fn validate_config_pair(r:&RuntimeConfigV2,c:&SidecarConfigV2,sidecar_raw_sha256:&str)->Result<(),LabError>{
    r.validate()?;c.validate()?;digest(sidecar_raw_sha256)?;
    if r.input_sha256.sidecar_config!=sidecar_raw_sha256||r.systemd!=c.systemd||r.source_directory!=c.source_directory||r.dependencies_directory!=c.dependencies_directory
        ||c.release_files.iter().any(|p|!r.release_files.contains(p)){return Err(invalid());}Ok(())
}

#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct RawObject {pub(super) raw_base64:String,pub(super) sha256:String,pub(super) size_bytes:u64}
impl RawObject {
    pub(super) fn bytes(&self,limit:usize)->Result<Vec<u8>,LabError>{
        digest(&self.sha256)?;
        if self.size_bytes>limit as u64||self.raw_base64.len()>4*((limit+2)/3){return Err(invalid());}
        let raw=STANDARD.decode(&self.raw_base64).map_err(|_|invalid())?;
        if raw.len() as u64!=self.size_bytes||STANDARD.encode(&raw)!=self.raw_base64||sagrada_lab::sha256(&raw)!=self.sha256{return Err(invalid());}Ok(raw)
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagerOriginal {pub(super) operation_kind:String,pub(super) operation_name:String,pub(super) stdout:RawObject,pub(super) stderr:RawObject,pub(super) exit_code:Option<i32>,pub(super) complete:bool,pub(super) child_reaped:bool}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct LaunchOriginal {pub(super) main_pid:u32,pub(super) invocation_id_hex:String,pub(super) private_originals:Vec<ManagerOriginal>}
impl LaunchOriginal {
    fn validate_custody(&self)->Result<(),LabError>{
        if self.main_pid==0||self.main_pid>i32::MAX as u32||self.invocation_id_hex.len()!=32||!self.invocation_id_hex.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))
            ||self.invocation_id_hex.bytes().all(|b|b==b'0')||self.private_originals.len()!=32{return Err(invalid());}
        let methods=[("name_owner_method","GetConnectionUnixProcessID"),("name_owner_method","GetConnectionUnixUser")];
        let properties=["Id","Names","LoadState","ActiveState","SubState","FragmentPath","DropInPaths","Transient","InvocationID","MainPID","ExecStart","User","Group","Type"];
        let expected=methods.into_iter().chain(properties.into_iter().map(|p|("property",p))).chain(properties.into_iter().map(|p|("property",p))).chain(methods);
        for (o,(kind,name)) in self.private_originals.iter().zip(expected){
            if o.operation_kind!=kind||o.operation_name!=name||!o.complete||!o.child_reaped||o.exit_code!=Some(0){return Err(invalid());}
            o.stdout.bytes(32*1024)?;o.stderr.bytes(4*1024)?;
        }Ok(())
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemdSourceV2 {
    pub(super) schema_version:u32,pub(super) profile:String,pub(super) boot_id:String,
    pub(super) selector_sha256:String,pub(super) runtime_sha256:String,pub(super) selector_original:RawObject,
    pub(super) runtime_original:RawObject,pub(super) sidecar_config_original:RawObject,pub(super) enrollment_original:RawObject,
    pub(super) input_sha256:InputHashes,pub(super) systemd:SystemdSelectionV2,pub(super) daemon:LaunchOriginal,
    pub(super) sidecar:LaunchOriginal,pub(super) release_files:Vec<FilePin>,pub(super) ingress_files:Vec<FilePin>,pub(super) ingress_binding_sha256:String,
}
fn boot_id(s:&str)->Result<(),LabError>{
    if s.len()!=36||!s.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_digit()||matches!(b,b'a'..=b'f')})||s.bytes().filter(|b|*b!=b'-').all(|b|b==b'0'){return Err(invalid());}Ok(())
}
impl SystemdSourceV2 {
    fn validate_custody(&self)->Result<(),LabError>{
        if self.schema_version!=2||self.profile!=SOURCE_PROFILE{return Err(invalid());}
        boot_id(&self.boot_id)?;digest(&self.selector_sha256)?;digest(&self.runtime_sha256)?;digest(&self.ingress_binding_sha256)?;
        let runtime_bytes=self.runtime_original.bytes(CONFIG_LIMIT)?;let r=decode_runtime(&runtime_bytes)?;
        let sidecar_bytes=self.sidecar_config_original.bytes(CONFIG_LIMIT)?;let c=decode_sidecar(&sidecar_bytes)?;
        validate_config_pair(&r,&c,&self.sidecar_config_original.sha256)?;
        let selection=self.selector_original.bytes(crate::systemd_selector::MAX_BYTES)?;
        let selected:SelectorOriginal=decode(&selection,crate::systemd_selector::MAX_BYTES)?;selected.validate()?;
        if self.selector_sha256!=self.selector_original.sha256||self.runtime_sha256!=self.runtime_original.sha256||selected.runtime_sha256!=self.runtime_sha256
            ||selected.sidecar_config_sha256!=self.sidecar_config_original.sha256||self.input_sha256!=r.input_sha256||self.systemd!=r.systemd||self.release_files!=r.release_files||self.ingress_files!=r.ingress_files{return Err(invalid());}
        let document:core::EnrollmentDocument=decode(&self.enrollment_original.bytes(CONFIG_LIMIT)?,CONFIG_LIMIT)?;core::validate_document(&document)?;
        if self.enrollment_original.sha256!=r.input_sha256.enrollment||document.ingress_binding_sha256!=self.ingress_binding_sha256||document.allocation_record_sha256!=r.input_sha256.allocation{return Err(invalid());}
        validate_document_pair(&r,&c,&document)?;self.daemon.validate_custody()?;self.sidecar.validate_custody()?;
        if self.daemon.main_pid==self.sidecar.main_pid{return Err(invalid());}Ok(())
    }
}
// Pure historical comparison reuses the same typed manager semantics. It
// returns no live observation, process handle, runtime or dispatch authority.
fn verify_launch(selection:&ServiceSelection,role:crate::systemd_identity::ServiceRole,launch:&LaunchOriginal)->Result<(),LabError>{
    let selected=selection.selected(role)?;let mut invocation=[0u8;16];
    if launch.invocation_id_hex.len()!=32{return Err(invalid());}
    for (i,byte) in invocation.iter_mut().enumerate(){*byte=u8::from_str_radix(launch.invocation_id_hex.get(i*2..i*2+2).ok_or_else(invalid)?,16).map_err(|_|invalid())?;}
    let owned=launch.private_originals.iter().map(|o|Ok((o.stdout.bytes(32*1024)?,o.stderr.bytes(4*1024)?))).collect::<Result<Vec<_>,LabError>>()?;
    let originals:Vec<_>=launch.private_originals.iter().zip(&owned).map(|(o,(stdout,stderr))|crate::systemd_identity::RetainedManagerOriginal{
        operation_kind:&o.operation_kind,operation_name:&o.operation_name,stdout,stderr,exit_code:o.exit_code,complete:o.complete,child_reaped:o.child_reaped,
    }).collect();
    crate::systemd_identity::verify_retained_launch(&selected,launch.main_pid,&invocation,&originals)
}
pub(super) fn verify_source(source:&SystemdSourceV2,document:&core::EnrollmentDocument)->Result<(),LabError>{
    source.validate_custody()?;
    let retained:core::EnrollmentDocument=decode(&source.enrollment_original.bytes(CONFIG_LIMIT)?,CONFIG_LIMIT)?;
    if &retained!=document{return Err(invalid());}
    verify_launch(&source.systemd.daemon,crate::systemd_identity::ServiceRole::Daemon,&source.daemon)?;
    verify_launch(&source.systemd.sidecar,crate::systemd_identity::ServiceRole::Sidecar,&source.sidecar)?;Ok(())
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectorOriginal {schema_version:u32,profile:String,runtime_sha256:String,sidecar_config_sha256:String,enrollment_command_sha256:Option<String>}
impl SelectorOriginal {fn validate(&self)->Result<(),LabError>{
    if self.schema_version!=2||self.profile!=crate::systemd_selector::PROFILE{return Err(invalid());}
    digest(&self.runtime_sha256)?;digest(&self.sidecar_config_sha256)?;if let Some(s)=&self.enrollment_command_sha256{digest(s)?;}Ok(())
}}
pub(super) fn validate_document_pair(r:&RuntimeConfigV2,c:&SidecarConfigV2,d:&core::EnrollmentDocument)->Result<(),LabError>{
    core::validate_document(d)?;let target=d.target.sandbox.as_ref().ok_or_else(invalid)?;
    if c.rpc.app_id!=target.app_id||c.rpc.image_id!=target.image_id||c.rpc.definition_sha256!=target.definition_sha256
        ||c.rpc.resource_profile_sha256!=target.resource_profile_sha256||c.rpc.network_policy_sha256!=target.network_policy_sha256||c.rpc.lifetime_seconds!=target.lifetime_seconds
        ||c.rpc.adapter_release_sha256!=d.numerical_release_sha256||c.rpc.worker_release_sha256!=d.target.worker_release_sha256||c.rpc.image_manifest_sha256!=d.target.image_manifest_sha256
        ||c.rpc.expected_workspace_id.as_deref()!=Some(d.account_workspace_id.as_str())||c.rpc.expected_client_reference_sha256!=d.client_reference_sha256
        ||sagrada_lab::sha256(&encode(&c.rpc,64*1024)?)!=d.target.sender_config_sha256||d.installed_config_sha256!=d.target.sender_config_sha256
        ||r.input_sha256.definition!=target.definition_sha256||r.input_sha256.allocation!=d.allocation_record_sha256{return Err(invalid());}
    let ingress=serde_json::json!({"files":r.ingress_files,"listener":r.ingress_listener,
        "certificate_sha256":r.ingress_certificate_sha256,"key_sha256":r.ingress_key_sha256,"tls_config_sha256":r.ingress_tls_config_sha256});
    if sagrada_lab::sha256(&lab_core::canonical_record_bytes(&ingress)?)!=d.ingress_binding_sha256{return Err(invalid());}Ok(())
}
/// Pure candidate decoding only: manager raw semantic revalidation and actual
/// selector/FD/process acquisition are not supplied by this custody codec.
pub fn decode_source_candidate(raw:&[u8])->Result<SystemdSourceV2,LabError>{let s:SystemdSourceV2=decode(raw,SOURCE_LIMIT)?;s.validate_custody()?;Ok(s)}

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdSourceBindingV2 {
    pub(super) schema_version:u32,pub(super) profile:String,pub(super) recipe_sha256:String,pub(super) config_sha256:String,
    pub(super) sidecar_config_sha256:String,pub(super) rpc_source_sha256:RpcSourcesV1,pub(super) workspace_name:String,pub(super) process:ProcessIdentity,pub(super) source:SystemdSourceV2,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeRecordV2 {
    pub(super) schema_version:u32,pub(super) profile:String,pub(super) request:super::WireRequest,pub(super) source_binding:SystemdSourceBindingV2,
    pub(super) frame_base64:String,pub(super) frame_sha256:String,pub(super) sent_bytes:usize,pub(super) io_outcome:String,pub(super) on_time:bool,pub(super) observed_monotonic_ns:Option<u64>,pub(super) diagnostic_code:Option<String>,
}
pub fn decode_journal_candidate(raw:&[u8])->Result<ExchangeRecordV2,LabError>{
    let j:ExchangeRecordV2=decode(raw,JOURNAL_LIMIT)?;
    if j.schema_version!=2||j.profile!=JOURNAL_PROFILE||j.source_binding.schema_version!=2||j.source_binding.profile!=BINDING_PROFILE{return Err(invalid());}
    let b=&j.source_binding;encode(&b.source,SOURCE_LIMIT)?;b.source.validate_custody()?;b.process.validate()?;b.rpc_source_sha256.validate()?;id(&b.workspace_name)?;
    for s in [&b.recipe_sha256,&b.config_sha256,&b.sidecar_config_sha256,&j.frame_sha256]{digest(s)?;}
    let c=decode_sidecar(&b.source.sidecar_config_original.bytes(CONFIG_LIMIT)?)?;
    let d:core::EnrollmentDocument=decode(&b.source.enrollment_original.bytes(CONFIG_LIMIT)?,CONFIG_LIMIT)?;
    if b.recipe_sha256!=d.target.deployment_sha256||b.config_sha256!=d.target.sender_config_sha256||b.sidecar_config_sha256!=b.source.sidecar_config_original.sha256
        ||b.rpc_source_sha256!=c.rpc.source_sha256||b.workspace_name!=c.rpc.expected_workspace_name||b.process.pid as u32!=b.source.sidecar.main_pid
        ||b.process.uid!=c.systemd.sidecar.uid||b.process.gid!=c.systemd.sidecar.gid{return Err(invalid());}
    let p=&j.request;
    if p.schema_version!=1||p.profile!="rust_modal_sandbox_ipc_v1"||!matches!(p.phase.as_str(),"identity"|"create"|"bootstrap"|"task"|"status")
        ||p.authority_generation!=d.generation||p.deadline_monotonic_ns==0||p.deadline_monotonic_ns>i64::MAX as u64||j.observed_monotonic_ns.is_some_and(|t|t>i64::MAX as u64)||p.consumption_sequence>i64::MAX as u64{return Err(invalid());}
    id(&p.authority_generation)?;digest(&p.exchange_nonce)?;digest(&p.prepared_proto_sha256)?;
    if p.phase=="identity"{if !p.attempt_id.is_empty()||!p.worker_id.is_empty()||!p.consumption_command_id.is_empty()||p.consumption_sequence!=0||!p.prepared_proto_base64.is_empty(){return Err(invalid());}}
    else{for s in [&p.attempt_id,&p.worker_id,&p.consumption_command_id]{id(s)?;}if p.consumption_sequence==0{return Err(invalid());}}
    if p.prepared_proto_base64.len()>4*((CONFIG_LIMIT+2)/3){return Err(invalid());}
    let prepared=RawObject{raw_base64:p.prepared_proto_base64.clone(),sha256:p.prepared_proto_sha256.clone(),size_bytes:STANDARD.decode(&p.prepared_proto_base64).map_err(|_|invalid())?.len() as u64};prepared.bytes(CONFIG_LIMIT)?;
    if j.frame_base64.len()>4*((super::MAX_FRAME+7)/3){return Err(invalid());}
    let frame=STANDARD.decode(&j.frame_base64).map_err(|_|invalid())?;
    if frame.len()>super::MAX_FRAME+5||STANDARD.encode(&frame)!=j.frame_base64||sagrada_lab::sha256(&frame)!=j.frame_sha256
        ||!matches!(j.io_outcome.as_str(),"not_connected"|"request_partial"|"response_partial"|"complete"|"trailing"|"unterminated"|"oversized")
        ||j.on_time!=(j.diagnostic_code.is_none()&&j.io_outcome=="complete"&&j.observed_monotonic_ns.is_some_and(|t|t<p.deadline_monotonic_ns)){return Err(invalid());}
    if j.diagnostic_code.as_deref().is_some_and(|c|!matches!(c,"held_source_changed"|"receive_deadline_overflow"|"selected_socket_peer_differs"|"final_clock_unavailable"))
        ||j.observed_monotonic_ns.is_none()&&j.diagnostic_code.is_none(){return Err(invalid());}
    let wire=super::encoded(p)?;let outbound=wire.len()+4;
    if j.sent_bytes>outbound||j.io_outcome=="not_connected"&&(j.sent_bytes!=0||!frame.is_empty())
        ||matches!(j.io_outcome.as_str(),"response_partial"|"complete"|"trailing"|"unterminated"|"oversized")&&j.sent_bytes!=outbound{return Err(invalid());}
    if j.io_outcome=="complete"&&(frame.len()<5||u32::from_be_bytes([frame[0],frame[1],frame[2],frame[3]]) as usize!=frame.len()-4){return Err(invalid());}
    Ok(j)
}
pub(super) fn restore_exchange(raw:&[u8],document:&core::EnrollmentDocument)->Result<super::SandboxObservation,LabError>{
    let j=decode_journal_candidate(raw)?;verify_source(&j.source_binding.source,document)?;
    Ok(super::SandboxObservation{request:j.request,source_binding:super::ObservationSource::SystemdV2(j.source_binding),
        frame:STANDARD.decode(&j.frame_base64).map_err(|_|invalid())?,sent_bytes:j.sent_bytes,io_outcome:j.io_outcome,on_time:j.on_time,
        observed_monotonic_ns:j.observed_monotonic_ns,source_fault:j.diagnostic_code})
}
pub(super) fn verify_enrollment_originals(identity:&[u8],source:&[u8],document:&core::EnrollmentDocument)->Result<(),LabError>{
    let selected=decode_source_candidate(source)?;verify_source(&selected,document)?;
    let observation=restore_exchange(identity,document)?;
    let super::ObservationSource::SystemdV2(binding)=&observation.source_binding else{return Err(invalid());};
    if encode(&binding.source,SOURCE_LIMIT)?!=source||observation.request.phase!="identity"||!observation.on_time{return Err(invalid());}
    let reply=super::checked_reply_for(document,&observation)?;
    if reply.state!="identity_observed"{return Err(invalid());}Ok(())
}

// Actual startup acquisition. None of the pure decoded candidates above can
// construct these types, held descriptors, manager observations or lifetimes.
use crate::{systemd_identity::{Cancellation,FixedSystemdReader,ObservedUnit,ObservationError,CleanupStatus},
    systemd_inputs::{HeldPrivateInput,InputRole,NamedSystemdInputs},systemd_selector::FixedBootstrapSelector};
use std::{fmt,fs::File,io::Read,sync::Arc,time::{Duration,Instant}};

struct StartupState {
    selector:FixedBootstrapSelector,selector_original:Option<Vec<u8>>,held:Vec<HeldPrivateInput>,
    reader:Option<Arc<FixedSystemdReader>>,daemon:Option<ObservedUnit>,sidecar:Option<ObservedUnit>,
    manager_error:Option<ObservationError>,identity:Option<IdentityCapture>,immutable:Vec<super::FileIdentity>,
}
impl StartupState {
    fn new(selector:FixedBootstrapSelector)->Self{Self{selector,selector_original:None,held:Vec::new(),reader:None,
        daemon:None,sidecar:None,manager_error:None,identity:None,immutable:Vec::new()}}
    fn input(&self,role:InputRole)->Result<&HeldPrivateInput,LabError>{self.held.iter().find(|p|p.role()==role).ok_or_else(invalid)}
    fn acquire(&mut self,inputs:&mut NamedSystemdInputs,role:InputRole,sha:&str)->Result<(),LabError>{self.held.push(inputs.take_private(role,sha)?);Ok(())}
    fn check(&self)->Result<(),LabError>{
        self.selector.check_unchanged()?;for input in &self.held{input.check_held()?;}
        for file in &self.immutable{file.check()?;}
        self.daemon.as_ref().ok_or_else(invalid)?.check_lifetime()?;
        self.sidecar.as_ref().ok_or_else(invalid)?.check_lifetime()?;Ok(())
    }
}
/// One bounded private original, for the trusted startup caller's private
/// archive only. No Debug/Serialize or authority conversion is provided.
pub struct PrivateInspectionPart {name:String,bytes:Vec<u8>}
impl PrivateInspectionPart {pub fn name(&self)->&str{&self.name}pub fn bytes(&self)->&[u8]{&self.bytes}}
// Deliberately accepts only already cached bytes and has no runtime, selected
// file, process, key, Store or SDK handle. Retention must survive invalidated
// live source and must never refresh or reinterpret the original evidence.
pub(super) fn retained_startup_parts(source:&[u8],identity:&[u8])->Result<Vec<PrivateInspectionPart>,LabError>{
    if source.is_empty()||source.len()>SOURCE_LIMIT||identity.is_empty()||identity.len()>JOURNAL_LIMIT{return Err(invalid());}
    let manifest=encode(&serde_json::json!({"schema_version":2,"profile":"retained_systemd_startup_originals_v2","parts":[
        {"name":"source-original","sha256":sagrada_lab::sha256(source),"size_bytes":source.len()},
        {"name":"identity-original","sha256":sagrada_lab::sha256(identity),"size_bytes":identity.len()}
    ]}),CONFIG_LIMIT)?;
    Ok(vec![PrivateInspectionPart{name:"source-original".into(),bytes:source.to_vec()},
        PrivateInspectionPart{name:"identity-original".into(),bytes:identity.to_vec()},
        PrivateInspectionPart{name:"startup-originals-manifest".into(),bytes:manifest}])
}
#[cfg(test)]
mod startup_retention_tests {
    use super::*;
    #[test]
    fn cache_retention_preserves_opaque_bytes_without_parsing_or_live_handles(){
        let source=b"PRIVATE-SOURCE-NOT-JSON";let identity=b"PRIVATE-IDENTITY-NOT-JSON";
        let parts=retained_startup_parts(source,identity).unwrap();
        assert_eq!(parts.len(),3);assert_eq!(parts[0].name(),"source-original");assert_eq!(parts[0].bytes(),source);
        assert_eq!(parts[1].name(),"identity-original");assert_eq!(parts[1].bytes(),identity);
        let manifest:serde_json::Value=serde_json::from_slice(parts[2].bytes()).unwrap();
        assert_eq!(manifest,serde_json::json!({"schema_version":2,"profile":"retained_systemd_startup_originals_v2","parts":[
            {"name":"source-original","sha256":sagrada_lab::sha256(source),"size_bytes":source.len()},
            {"name":"identity-original","sha256":sagrada_lab::sha256(identity),"size_bytes":identity.len()}
        ]}));
        assert!(!String::from_utf8_lossy(parts[2].bytes()).contains("PRIVATE-"));
        assert_eq!(retained_startup_parts(source,identity).unwrap()[0].bytes(),source);
        assert!(retained_startup_parts(b"",identity).is_err());assert!(retained_startup_parts(source,b"").is_err());
        assert!(retained_startup_parts(&vec![0;SOURCE_LIMIT+1],identity).is_err());
        assert!(retained_startup_parts(source,&vec![0;JOURNAL_LIMIT+1]).is_err());
    }
}
/// Failed startup keeps the exact reader/pending child and actual originals.
/// Retention and explicit cleanup borrow it; neither success nor a saved JSON
/// record can be upgraded into a runtime or send permit.
pub struct SystemdInspectFailure {stage:&'static str,state:Box<StartupState>}
impl SystemdInspectFailure {
    pub fn diagnostic_code(&self)->&'static str{self.stage}
    pub fn cleanup_pending_manager(&self)->Result<CleanupStatus,LabError>{match &self.state.reader{Some(r)=>r.cleanup_pending(),None=>Ok(CleanupStatus::NothingPending)}}
    pub fn private_parts(&self)->Result<Vec<PrivateInspectionPart>,LabError>{
        let mut parts=Vec::new();
        if let Some(raw)=&self.state.selector_original{parts.push(PrivateInspectionPart{name:"selector-original".into(),bytes:raw.clone()});}
        for input in &self.state.held{parts.push(PrivateInspectionPart{name:format!("control-{}",input.role().name()),bytes:input.bytes().to_vec()});}
        for (name,observation) in [("daemon-manager",self.state.daemon.as_ref()),("sidecar-manager",self.state.sidecar.as_ref())]{
            if let Some(o)=observation{parts.push(PrivateInspectionPart{name:name.into(),bytes:encode(&launch_original(o),SOURCE_LIMIT)?});}
        }
        if let Some(error)=&self.state.manager_error{
            let originals:Vec<_>=error.private_originals().iter().map(manager_original).collect();
            parts.push(PrivateInspectionPart{name:"failed-manager".into(),bytes:encode(&serde_json::json!({"schema_version":2,"profile":"unqualified_systemd_manager_failure_v2",
                "diagnostic_code":error.diagnostic_code(),"historical_cleanup_pending":error.cleanup_pending(),"originals":originals}),SOURCE_LIMIT)?});
        }
        if let Some(identity)=&self.state.identity{parts.push(PrivateInspectionPart{name:"identity-exchange".into(),bytes:identity.private_bytes()?});}
        let refs:Vec<_>=parts.iter().map(|p|serde_json::json!({"name":p.name,"sha256":sagrada_lab::sha256(&p.bytes),"size_bytes":p.bytes.len()})).collect();
        parts.push(PrivateInspectionPart{name:"inspection-failure".into(),bytes:encode(&serde_json::json!({"schema_version":2,"profile":"unqualified_systemd_inspect_failure_v2",
            "diagnostic_code":self.stage,"production_source_established":false,"parts":refs}),CONFIG_LIMIT)?});Ok(parts)
    }
}
impl fmt::Display for SystemdInspectFailure{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"systemd Sandbox inspection refused ({})",self.stage)}}
impl fmt::Debug for SystemdInspectFailure{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.debug_struct("SystemdInspectFailure").field("diagnostic_code",&self.stage).finish()}}
impl std::error::Error for SystemdInspectFailure{}

pub(super) struct SystemdRuntime {
    state:StartupState,config:RuntimeConfigV2,sidecar:SidecarConfigV2,document:core::EnrollmentDocument,
    definition:Vec<u8>,source:SystemdSourceV2,source_original:Vec<u8>,identity_original:Vec<u8>,identity_deadline:Instant,
    named_tls:Option<Arc<crate::systemd_inputs::NamedTlsCustody>>,
}
struct Acquired {
    config:RuntimeConfigV2,sidecar:SidecarConfigV2,document:core::EnrollmentDocument,definition:Vec<u8>,
    source:SystemdSourceV2,source_original:Vec<u8>,identity_original:Vec<u8>,identity_deadline:Instant,
}
impl SystemdRuntime {
    pub(super) fn inspect(selector:FixedBootstrapSelector,inputs:&mut NamedSystemdInputs,cancel:&Cancellation)->Result<Self,SystemdInspectFailure>{
        let mut state=StartupState::new(selector);
        match acquire_runtime(&mut state,inputs,cancel){
            Ok(p)=>Ok(Self{state,config:p.config,sidecar:p.sidecar,document:p.document,definition:p.definition,source:p.source,
                source_original:p.source_original,identity_original:p.identity_original,identity_deadline:p.identity_deadline,named_tls:None}),
            Err(stage)=>Err(SystemdInspectFailure{stage,state:Box::new(state)}),
        }
    }
    pub(super) fn document(&self)->&core::EnrollmentDocument{&self.document}
    pub(super) fn source_original(&self)->&[u8]{&self.source_original}
    pub(super) fn identity_original(&self)->&[u8]{&self.identity_original}
    pub(super) fn identity_deadline(&self)->Instant{self.identity_deadline}
    pub(super) fn cleanup_pending_manager(&self)->Result<CleanupStatus,LabError>{
        self.state.reader.as_ref().ok_or_else(invalid)?.cleanup_pending()
    }
    fn check_pre_attach(&self)->Result<(),LabError>{self.state.check()}
    pub(super) fn check_installed(&self,_sender:bool)->Result<(),LabError>{
        self.check_pre_attach()?;self.named_tls.as_ref().ok_or_else(invalid)?.check_held()?;Ok(())
    }
    pub(super) fn tls_expectations(&self)->Result<NamedTlsExpectations,LabError>{self.check_pre_attach()?;
        Ok(NamedTlsExpectations{listener:self.config.ingress_listener.parse().map_err(|_|invalid())?,certificate:self.config.ingress_certificate_sha256.clone(),config:self.config.ingress_tls_config_sha256.clone(),key:self.config.ingress_key_sha256.clone()})}
    pub(super) fn attach_tls(&mut self,custody:Arc<crate::systemd_inputs::NamedTlsCustody>)->Result<(),LabError>{
        self.check_pre_attach()?;if self.named_tls.is_some(){return Err(invalid());}custody.check_held()?;
        if custody.config_sha256()!=self.config.ingress_tls_config_sha256||custody.key_sha256()!=self.config.ingress_key_sha256{return Err(invalid());}
        self.named_tls=Some(custody);Ok(())
    }
    pub(super) fn require_named_tls_custody(&self,custody:&Arc<crate::systemd_inputs::NamedTlsCustody>)->Result<(),LabError>{
        self.check_installed(false)?;let retained=self.named_tls.as_ref().ok_or_else(invalid)?;
        if !Arc::ptr_eq(retained,custody){return Err(invalid());}custody.check_held()?;Ok(())
    }
    pub(super) fn qualify_listener(&self,fd:std::os::fd::BorrowedFd<'_>,certificate_der:&[u8],key_sha256:&str,tls_config_sha256:&str)->Result<super::SandboxIngressProof,LabError>{
        self.check_installed(false)?;
        if sagrada_lab::sha256(certificate_der)!=self.config.ingress_certificate_sha256||key_sha256!=self.config.ingress_key_sha256||tls_config_sha256!=self.config.ingress_tls_config_sha256{return Err(invalid());}
        super::qualify_listener_socket(fd,self.config.ingress_listener.parse().map_err(|_|invalid())?,&self.document.ingress_binding_sha256)
    }
    pub(super) fn prepare_create(&self)->Result<Vec<u8>,LabError>{
        let target=self.document.target.sandbox.as_ref().ok_or_else(invalid)?;let mut bytes=Vec::new();
        super::proto_bytes(&mut bytes,1,target.app_id.as_bytes());super::proto_bytes(&mut bytes,2,&self.definition);Ok(bytes)
    }
    fn operational(&self)->Result<crate::activation::FixedOperationalVerifier,LabError>{
        let pin=self.config.operational_verifier.as_ref().ok_or_else(invalid)?;
        super::file(pin,CONFIG_LIMIT,false)?;crate::activation::FixedOperationalVerifier::load(&pin.path)
    }
    pub(super) fn qualify_start(&self,v:crate::execution::VerifiedExecutionCommand)->Result<crate::execution::VerifiedExecutionCommand,LabError>{
        self.check_installed(true)?;
        if v.requires_operational_proof(){v.qualify_operational_start(&self.operational()?,&self.document.target.sender_config_sha256)}else{Ok(v)}
    }
    pub(super) fn bootstrap_source(&self,c:&lab_core::Envelope,generation:&str,op:Option<&(lab_core::activation::AdmittedEffect,lab_core::activation::ActivationData)>)->Result<Option<crate::activation::FreshStartProof>,LabError>{
        self.check_installed(true)?;let Some((bound,active))=op else{return Ok(None);};
        Ok(Some(self.operational()?.start_proof(c,generation,bound,active,&self.document.target.sender_config_sha256)?))
    }
    pub(super) fn create(&self,invocation:&crate::remote::RemoteInvocation,deadline:Instant)->Result<super::SandboxObservation,LabError>{
        if invocation.instrument.target!=self.document.target||invocation.prepared_request_bytes!=self.prepare_create()?{return Err(invalid());}
        let t=&invocation.ticket;self.exchange("create",&t.authority_generation,&t.attempt_id,&t.worker_id,&t.consumption_command_id,t.consumption_sequence,&invocation.prepared_request_bytes,deadline)
    }
    pub(super) fn checked_reply(&self,o:&super::SandboxObservation)->Result<super::Reply,LabError>{
        let super::ObservationSource::SystemdV2(binding)=&o.source_binding else{return Err(invalid());};
        if binding.source.runtime_sha256!=self.source.runtime_sha256||binding.source.selector_sha256!=self.source.selector_sha256
            ||binding.sidecar_config_sha256!=self.config.input_sha256.sidecar_config||binding.process.pid as u32!=self.source.sidecar.main_pid{return Err(invalid());}
        super::checked_reply_for(&self.document,o)
    }
    pub(super) fn exchange(&self,phase:&str,g:&str,a:&str,w:&str,c:&str,seq:u64,prepared:&[u8],deadline:Instant)->Result<super::SandboxObservation,LabError>{
        self.check_installed(true)?;let binding=source_binding(&self.source,&self.sidecar,&self.document)?;
        let capture=exchange_capture(&self.state,&self.sidecar,binding,phase,g,a,w,c,seq,prepared,deadline)?;
        capture.observation()
    }
}
fn acquire_runtime(state:&mut StartupState,inputs:&mut NamedSystemdInputs,cancel:&Cancellation)->Result<Acquired,&'static str>{
    if !cfg!(target_os="linux"){return Err("linux_required");}
    if cancel.is_cancelled(){return Err("startup_cancelled");}
    let selector=state.selector.private_original().map_err(|_|"selector_custody")?.to_vec();state.selector_original=Some(selector);
    let hashes=state.selector.hashes().map_err(|_|"selector_custody")?;
    let runtime_hash=hashes.runtime_sha256().to_owned();let sidecar_hash=hashes.sidecar_config_sha256().to_owned();
    state.acquire(inputs,InputRole::SandboxRuntime,&runtime_hash).map_err(|_|"runtime_input")?;
    let r=decode_runtime(state.input(InputRole::SandboxRuntime).map_err(|_|"runtime_input")?.bytes()).map_err(|_|"runtime_document")?;
    if r.input_sha256.sidecar_config!=sidecar_hash{return Err("sidecar_selector_join");}
    for (role,hash) in [(InputRole::SandboxSidecarConfig,&r.input_sha256.sidecar_config),(InputRole::SandboxEnrollment,&r.input_sha256.enrollment),
        (InputRole::SandboxAllocation,&r.input_sha256.allocation),(InputRole::SandboxDefinition,&r.input_sha256.definition)]{
        state.acquire(inputs,role,hash).map_err(|_|"selected_private_input")?;
    }
    let c=decode_sidecar(state.input(InputRole::SandboxSidecarConfig).map_err(|_|"sidecar_input")?.bytes()).map_err(|_|"sidecar_document")?;
    validate_config_pair(&r,&c,&sidecar_hash).map_err(|_|"configuration_join")?;
    let d:core::EnrollmentDocument=decode(state.input(InputRole::SandboxEnrollment).map_err(|_|"enrollment_input")?.bytes(),CONFIG_LIMIT).map_err(|_|"enrollment_document")?;
    validate_document_pair(&r,&c,&d).map_err(|_|"target_account_resource_join")?;
    if unsafe{libc::getuid()}!=unsafe{libc::geteuid()}||unsafe{libc::geteuid()}!=r.systemd.daemon.uid||unsafe{libc::getegid()}!=r.systemd.daemon.gid{return Err("daemon_role_identity");}
    let definition=state.input(InputRole::SandboxDefinition).map_err(|_|"definition_input")?.bytes().to_vec();
    for pin in r.release_files.iter().chain(r.ingress_files.iter()){
        super::file(pin,128*1024*1024,true).map_err(|_|"immutable_release")?;
        state.immutable.push(super::FileIdentity::capture(pin).map_err(|_|"immutable_release")?);
    }
    let reader=Arc::new(FixedSystemdReader::new(&r.systemd.reader_sha256,r.systemd.bus.selected().map_err(|_|"bus_selection")?).map_err(|_|"manager_reader")?);
    state.reader=Some(reader.clone());
    let daemon=r.systemd.daemon.selected(crate::systemd_identity::ServiceRole::Daemon).map_err(|_|"daemon_selection")?;
    match reader.observe(&daemon,crate::systemd_identity::ExpectedPhase::DaemonReadySelf,cancel){Ok(o)=>state.daemon=Some(o),Err(e)=>{state.manager_error=Some(e);return Err("daemon_manager_observation");}}
    let sidecar=r.systemd.sidecar.selected(crate::systemd_identity::ServiceRole::Sidecar).map_err(|_|"sidecar_selection")?;
    match reader.observe(&sidecar,crate::systemd_identity::ExpectedPhase::SidecarReady,cancel){Ok(o)=>state.sidecar=Some(o),Err(e)=>{state.manager_error=Some(e);return Err("sidecar_manager_observation");}}
    state.check().map_err(|_|"held_source_changed")?;
    let mut boot=String::new();File::open("/proc/sys/kernel/random/boot_id").and_then(|f|f.take(65).read_to_string(&mut boot)).map_err(|_|"boot_observation")?;
    if boot.len()>37||!boot.ends_with('\n'){return Err("boot_observation");}boot.pop();boot_id(&boot).map_err(|_|"boot_observation")?;
    let source=SystemdSourceV2{schema_version:2,profile:SOURCE_PROFILE.into(),boot_id:boot,selector_sha256:state.selector.observed_sha256().map_err(|_|"selector_custody")?.into(),runtime_sha256:runtime_hash,
        selector_original:raw_object(state.selector_original.as_deref().ok_or("selector_original")?),runtime_original:raw_object(state.input(InputRole::SandboxRuntime).map_err(|_|"runtime_input")?.bytes()),
        sidecar_config_original:raw_object(state.input(InputRole::SandboxSidecarConfig).map_err(|_|"sidecar_input")?.bytes()),enrollment_original:raw_object(state.input(InputRole::SandboxEnrollment).map_err(|_|"enrollment_input")?.bytes()),
        input_sha256:r.input_sha256.clone(),systemd:r.systemd.clone(),daemon:launch_original(state.daemon.as_ref().ok_or("daemon_original")?),sidecar:launch_original(state.sidecar.as_ref().ok_or("sidecar_original")?),
        release_files:r.release_files.clone(),ingress_files:r.ingress_files.clone(),ingress_binding_sha256:d.ingress_binding_sha256.clone()};
    verify_source(&source,&d).map_err(|_|"manager_original_semantics")?;
    let source_original=encode(&source,SOURCE_LIMIT).map_err(|_|"source_record_bound")?;
    if cancel.is_cancelled(){return Err("startup_cancelled");}
    let deadline=Instant::now()+Duration::from_secs(30);let binding=source_binding(&source,&c,&d).map_err(|_|"source_binding")?;
    let capture=exchange_capture(state,&c,binding,"identity",&d.generation,"","","",0,b"",deadline).map_err(|_|"identity_preparation")?;
    state.identity=Some(capture);
    let observation=state.identity.as_ref().ok_or("identity_original")?.observation().map_err(|_|"identity_capture_unknown")?;
    let reply=super::checked_reply_for(&d,&observation).map_err(|_|"identity_original_refused")?;
    if reply.state!="identity_observed"||!observation.on_time||Instant::now()>=deadline{return Err("identity_unknown_or_late");}
    if cancel.is_cancelled(){return Err("startup_cancelled");}
    state.check().map_err(|_|"held_source_changed")?;
    let identity_original=observation.record_bytes().map_err(|_|"identity_record_bound")?;
    Ok(Acquired{config:r,sidecar:c,document:d,definition,source,source_original,identity_original,identity_deadline:deadline})
}
fn raw_object(raw:&[u8])->RawObject{RawObject{raw_base64:STANDARD.encode(raw),sha256:sagrada_lab::sha256(raw),size_bytes:raw.len() as u64}}
fn manager_original(o:&crate::systemd_identity::PrivatePropertyOriginal)->ManagerOriginal{ManagerOriginal{operation_kind:o.operation_kind().into(),operation_name:o.property().into(),
    stdout:raw_object(o.stdout()),stderr:raw_object(o.stderr()),exit_code:o.exit_code(),complete:o.complete(),child_reaped:o.child_reaped()}}
fn launch_original(o:&ObservedUnit)->LaunchOriginal{LaunchOriginal{main_pid:o.main_pid(),invocation_id_hex:o.invocation_id().iter().map(|b|format!("{b:02x}")).collect(),
    private_originals:o.private_originals().iter().map(manager_original).collect()}}
fn source_binding(source:&SystemdSourceV2,c:&SidecarConfigV2,d:&core::EnrollmentDocument)->Result<SystemdSourceBindingV2,LabError>{
    Ok(SystemdSourceBindingV2{schema_version:2,profile:BINDING_PROFILE.into(),recipe_sha256:d.target.deployment_sha256.clone(),config_sha256:d.target.sender_config_sha256.clone(),
        sidecar_config_sha256:source.sidecar_config_original.sha256.clone(),rpc_source_sha256:c.rpc.source_sha256.clone(),workspace_name:c.rpc.expected_workspace_name.clone(),
        process:ProcessIdentity{pid:i32::try_from(source.sidecar.main_pid).map_err(|_|invalid())?,uid:c.systemd.sidecar.uid,gid:c.systemd.sidecar.gid},source:source.clone()})
}
struct IdentityCapture {request:super::WireRequest,binding:SystemdSourceBindingV2,frame:Vec<u8>,sent_bytes:usize,io_outcome:String,observed_monotonic_ns:Option<u64>,fault:Option<&'static str>}
impl IdentityCapture {
    fn observation(&self)->Result<super::SandboxObservation,LabError>{
        Ok(super::SandboxObservation{request:self.request.clone(),source_binding:super::ObservationSource::SystemdV2(self.binding.clone()),frame:self.frame.clone(),sent_bytes:self.sent_bytes,
            io_outcome:self.io_outcome.clone(),on_time:self.fault.is_none()&&self.io_outcome=="complete"&&self.observed_monotonic_ns.is_some_and(|t|t<self.request.deadline_monotonic_ns),
            observed_monotonic_ns:self.observed_monotonic_ns,source_fault:self.fault.map(str::to_owned)})
    }
    fn private_bytes(&self)->Result<Vec<u8>,LabError>{encode(&serde_json::json!({"schema_version":2,"profile":"unqualified_systemd_identity_capture_v2",
        "request":self.request,"source_binding":self.binding,"frame_base64":STANDARD.encode(&self.frame),"frame_sha256":sagrada_lab::sha256(&self.frame),
        "sent_bytes":self.sent_bytes,"io_outcome":self.io_outcome,"observed_monotonic_ns":self.observed_monotonic_ns,"diagnostic_code":self.fault}),JOURNAL_LIMIT)}
}
fn exchange_capture(state:&StartupState,c:&SidecarConfigV2,binding:SystemdSourceBindingV2,phase:&str,g:&str,a:&str,w:&str,command:&str,seq:u64,prepared:&[u8],deadline:Instant)->Result<IdentityCapture,LabError>{
    state.check()?;let clock=super::monotonic_ns()?;let remaining=deadline.checked_duration_since(Instant::now()).ok_or_else(invalid)?;
    let absolute=clock.checked_add(remaining.as_nanos().min(30_000_000_000) as u64).ok_or_else(invalid)?;
    let mut random=[0u8;32];File::open("/dev/urandom").and_then(|mut f|f.read_exact(&mut random)).map_err(|_|invalid())?;
    let request=super::WireRequest{schema_version:1,profile:"rust_modal_sandbox_ipc_v1".into(),phase:phase.into(),exchange_nonce:random.iter().map(|b|format!("{b:02x}")).collect(),
        authority_generation:g.into(),attempt_id:a.into(),worker_id:w.into(),consumption_command_id:command.into(),consumption_sequence:seq,deadline_monotonic_ns:absolute,
        prepared_proto_base64:STANDARD.encode(prepared),prepared_proto_sha256:sagrada_lab::sha256(prepared)};
    let bytes=super::encoded(&request)?;let mut outbound=(bytes.len() as u32).to_be_bytes().to_vec();outbound.extend(bytes);
    let mut capture=IdentityCapture{request,binding,frame:Vec::new(),sent_bytes:0,io_outcome:"not_connected".into(),observed_monotonic_ns:None,fault:None};
    #[cfg(target_os="linux")]
    {
        if let Ok(socket)=crate::modal_sidecar::Socket::connect(&c.socket_path,absolute){
            match socket.peer(){
                Ok(peer) if (peer.pid,peer.uid,peer.gid)==(capture.binding.process.pid,capture.binding.process.uid,capture.binding.process.gid)=>{
                    if state.check().is_err(){capture.fault=Some("held_source_changed");}
                    else{
                        capture.sent_bytes=socket.write(&outbound,absolute);capture.io_outcome="request_partial".into();
                        if capture.sent_bytes==outbound.len(){
                            if let Some(receive)=absolute.checked_add(2_000_000_000){
                                capture.io_outcome="response_partial".into();
                                if socket.read_to(&mut capture.frame,4,receive){
                                    let size=u32::from_be_bytes([capture.frame[0],capture.frame[1],capture.frame[2],capture.frame[3]]) as usize;
                                    if size>0&&size<=super::MAX_FRAME&&socket.read_to(&mut capture.frame,size+4,receive){
                                        capture.io_outcome=match socket.read_end(&mut capture.frame,receive){crate::modal_sidecar::IoOutcome::ResponseComplete=>"complete",crate::modal_sidecar::IoOutcome::ResponseTrailing=>"trailing",_=>"unterminated"}.into();
                                    }else if size>super::MAX_FRAME{capture.io_outcome="oversized".into();}
                                }
                            }else{capture.fault=Some("receive_deadline_overflow");}
                        }
                    }
                },
                _=>capture.fault=Some("selected_socket_peer_differs"),
            }
        }
    }
    capture.observed_monotonic_ns=super::monotonic_ns().ok();
    if capture.observed_monotonic_ns.is_none(){capture.fault=Some("final_clock_unavailable");}
    if state.check().is_err(){capture.fault=Some("held_source_changed");}Ok(capture)
}
pub(super) fn encode_exchange(o:&super::SandboxObservation,binding:&SystemdSourceBindingV2)->Result<Vec<u8>,LabError>{
    encode(&ExchangeRecordV2{schema_version:2,profile:JOURNAL_PROFILE.into(),request:o.request.clone(),source_binding:binding.clone(),frame_base64:STANDARD.encode(&o.frame),frame_sha256:sagrada_lab::sha256(&o.frame),
        sent_bytes:o.sent_bytes,io_outcome:o.io_outcome.clone(),on_time:o.on_time,observed_monotonic_ns:o.observed_monotonic_ns,diagnostic_code:o.source_fault.clone()},JOURNAL_LIMIT)
}
/// Expected values only, not proof that a file, key or listener was loaded.
pub struct NamedTlsExpectations {listener:std::net::SocketAddr,certificate:String,config:String,key:String}
impl NamedTlsExpectations {
    pub fn listener(&self)->std::net::SocketAddr{self.listener}
    pub fn certificate_sha256(&self)->&str{&self.certificate}
    pub fn config_sha256(&self)->&str{&self.config}
    pub fn key_sha256(&self)->&str{&self.key}
}
/// A failed consuming attachment preserves both the acquired runtime evidence
/// and the exact submitted file custody. No automatic retry or rebind exists.
pub struct NamedTlsAttachFailure {pub(super) runtime:Box<super::FixedSandboxRuntime>,pub(super) custody:Arc<crate::systemd_inputs::NamedTlsCustody>}
impl NamedTlsAttachFailure {
    pub fn diagnostic_code(&self)->&'static str{"named_tls_attachment_refused"}
    pub fn cleanup_pending_manager(&self)->Result<CleanupStatus,LabError>{self.runtime.cleanup_pending_manager()}
    pub fn private_parts(&self)->Result<Vec<PrivateInspectionPart>,LabError>{
        Ok(vec![PrivateInspectionPart{name:"source-original".into(),bytes:self.runtime.source_original.clone()},
            PrivateInspectionPart{name:"identity-original".into(),bytes:self.runtime.identity_original.clone()},
            PrivateInspectionPart{name:"attachment-failure".into(),bytes:encode(&serde_json::json!({"schema_version":2,"profile":"unqualified_named_tls_attachment_failure_v2",
                "diagnostic_code":self.diagnostic_code(),"submitted_config_sha256":self.custody.config_sha256(),"submitted_key_sha256":self.custody.key_sha256(),"production_source_established":false}),CONFIG_LIMIT)?}])
    }
}
impl fmt::Display for NamedTlsAttachFailure{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("named TLS attachment refused")}}
impl fmt::Debug for NamedTlsAttachFailure{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.debug_struct("NamedTlsAttachFailure").field("diagnostic_code",&self.diagnostic_code()).finish()}}
impl std::error::Error for NamedTlsAttachFailure{}

#[cfg(test)]
#[path="sandbox_systemd_tests.rs"]
mod tests;
