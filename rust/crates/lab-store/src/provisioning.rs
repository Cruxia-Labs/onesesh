//! Fixed provisioning-only source, same-FD protocol and typed receipt custody.
//! No owner HTTP entry, cost-policy issuer or serialized permit constructor.
use crate::{execution::StartTicket,reserved_paid,storage,systemd_identity::{self as identity,RootFile},Store,SqlReader};
use base64::{engine::general_purpose::STANDARD,Engine};
use lab_artifacts::{ArchiveStore,ArtifactStore};
use lab_core::{execution as ex,reserved_paid as core,remote::ObjectRef,LabError};
use serde::{Serialize,Deserialize,de::DeserializeOwned};
use rusqlite::OptionalExtension;
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{Read,Write},os::{fd::{AsFd,AsRawFd,FromRawFd,OwnedFd},unix::fs::{MetadataExt,OpenOptionsExt,FileExt}},path::{Path,PathBuf},sync::Arc,time::{Duration,Instant}};

#[path="provisioning_olmo.rs"]
pub(crate) mod olmo;
#[path="provisioning_olmo_status.rs"]
pub mod olmo_status;
pub const RUNTIME_PATH:&str="/etc/research-lab/provisioning-runtime-v1.json";
pub const SELECTOR_PATH:&str="/etc/research-lab/provisioning-bootstrap-v1.json";
pub const OWNER_SELECTOR_PATH:&str="/etc/research-lab/provisioning-owner-bootstrap-v1.json";
const CONTROL:usize=65536;const PACKAGE:usize=1024*1024;const RESULT:usize=16*1024*1024;
const PROTO:&str="1b01ed5381f4d7bb510afb2299bce63f641af781a02ed220bc968a4b8a372e5a";
const RPC_SOURCES:[&str;7]=["rust_modal_provisioning_rpc_v1.py","rust_modal_sandbox_rpc_v1.py","rust_modal_sidecar_v1.py","modal_rpc.py","modal_wire.py","contracts.py","__init__.py"];
const SDK_SOURCES:[&str;8]=["modal/client.py","modal/_grpc_client.py","modal/_utils/grpc_utils.py","modal_proto/api_pb2.py","grpclib/client.py","certifi/__init__.py","certifi/core.py","certifi/cacert.pem"];
fn refused(s:&str)->LabError{LabError::Invalid(s.into())}
fn hash(b:&[u8])->String{sagrada_lab::sha256(b)}
fn encode(v:&impl Serialize)->Result<Vec<u8>,LabError>{lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)}
fn decode<T:DeserializeOwned+Serialize>(raw:&[u8],limit:usize)->Result<T,LabError>{
    if raw.is_empty()||raw.len()>limit{return Err(refused("provisioning record bound"));}
    let v:T=serde_json::from_slice(raw).map_err(|_|refused("provisioning closed record"))?;
    if encode(&v)?!=raw{return Err(refused("provisioning record is not canonical"));}Ok(v)
}
fn retain(a:&ArchiveStore,raw:&[u8])->Result<ObjectRef,LabError>{let p=a.put(raw).map_err(storage)?;Ok(ObjectRef{sha256:p.sha256,size_bytes:p.bytes})}
fn exact(a:&ArchiveStore,p:&ObjectRef,maximum:usize)->Result<Vec<u8>,LabError>{
    if p.size_bytes>maximum as u64{return Err(refused("provisioning retained bound"));}let raw=a.read(&p.sha256).map_err(storage)?;
    if raw.len() as u64!=p.size_bytes||hash(&raw)!=p.sha256{return Err(refused("provisioning retained bytes differ"));}Ok(raw)
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Pin {path:PathBuf,sha256:String}
impl Pin {fn selected(&self)->Result<identity::FilePin,LabError>{identity::FilePin::new(&self.path,&self.sha256)}}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct BytePin {sha256:String,size_bytes:u64}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct RpcConfig {schema_version:u32,profile:String,expected_workspace_name:String,expected_workspace_id:String,
    expected_client_reference_sha256:String,account_reference:String,builder_version:String,base_repository_digest:String,
    context_sha256:String,context_tar_sha256:String,context_files:BTreeMap<String,BytePin>,source_sha256:BTreeMap<String,String>}
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublishedRegistrySource {
    pub(crate) observation_id: String,
    pub(crate) publication_receipt_sha256: String,
    pub(crate) committed_sequence: u64,
    pub(crate) manifest_sha256: String,
    pub(crate) push_credential_sha256: String,
    pub(crate) final_http_date: String,
}
pub(crate) const OLMO_REGISTRY_IMAGE: &str = "005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker@sha256:8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d";
impl RpcConfig {
    fn olmo_registry(&self) -> bool {
        self.schema_version == 2 && self.profile == "fixed_olmo_digest_only_provisioning_v2"
            && self.base_repository_digest == OLMO_REGISTRY_IMAGE && self.context_files.is_empty()
            && self.context_sha256 == hash(b"{}") && self.context_tar_sha256 == hash(b"")
    }
    fn supported(&self) -> bool {
        self.olmo_registry() || (self.schema_version == 1
            && self.profile == "rust_modal_provisioning_rpc_config_v1" && self.context_files.len() == 21)
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct SidecarConfig {schema_version:u32,profile:String,socket_path:PathBuf,credentials_sha256:String,
    systemd:crate::sandbox::systemd_v2::SystemdSelectionV2,release_files:Vec<Pin>,source_directory:PathBuf,dependencies_directory:PathBuf,rpc:RpcConfig}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Runtime {schema_version:u32,profile:String,sidecar_config:Pin,systemd:crate::sandbox::systemd_v2::SystemdSelectionV2,release_files:Vec<Pin>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Selector {schema_version:u32,profile:String,sidecar_config_sha256:String}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct RawObject {raw_base64:String,sha256:String,size_bytes:u64}
impl RawObject {
    fn new(raw:&[u8])->Self{Self{raw_base64:STANDARD.encode(raw),sha256:hash(raw),size_bytes:raw.len() as u64}}
    fn bytes(&self,maximum:usize)->Result<Vec<u8>,LabError>{
        lab_core::validate_digest(&self.sha256)?;
        if self.size_bytes>maximum as u64||self.raw_base64.len()>maximum.div_ceil(3)*4{return Err(refused("provisioning raw object bound"));}
        let raw=STANDARD.decode(&self.raw_base64).map_err(|_|refused("provisioning raw object base64"))?;
        if raw.len() as u64!=self.size_bytes||hash(&raw)!=self.sha256||STANDARD.encode(&raw)!=self.raw_base64{return Err(refused("provisioning raw object differs"));}Ok(raw)
    }
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Process {pid:i32,uid:u32,gid:u32}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConsumedContext {authority_generation:String,execution_id:String,attempt_id:String,worker_id:String,
    consumption_command_id:String,consumption_sequence:u64,request_sha256:String,instrument_sha256:String,enrollment_id:String,
    prepared_proto_sha256:String,exchange_nonce:String,deadline_monotonic_ns:u64}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {schema_version:u32,profile:String,phase:String,exchange_nonce:String,deadline_monotonic_ns:u64,config_sha256:String,
    input_package:Option<ObjectRef>,preparation_sha256:Option<String>,context:Option<ConsumedContext>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {schema_version:u32,profile:String,phase:String,exchange_nonce:String,config_sha256:String,
    input_package_sha256:Option<String>,preparation_sha256:Option<String>,prepared_proto_sha256:Option<String>,state:String,
    process:Process,source_sha256:BTreeMap<String,String>,private_result:Option<ObjectRef>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedOriginal {schema_version:u32,profile:String,config_sha256:String,input_package_sha256:String,
    instrument_sha256:String,request_sha256:String,prepared_proto:RawObject}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrySecretData {enrollment_sha256:String,app_id:String,secret_id:String,registry_domain:String,expires_unix_seconds:u64}
pub struct RegistrySecretReference {data:RegistrySecretData}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialSelection {principal_sha256:String,credential_enrollment_sha256:String,registry_domain:String,expires_unix_seconds:u64,credential_sha256:String}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {selected:CredentialSelection,password:String}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct InputPackage {schema_version:u32,profile:String,instrument_base64:String,request_base64:String,
    context_files:Option<BTreeMap<String,RawObject>>,registry_secret:Option<RegistrySecretData>,credential:Option<Credential>,original_result:Option<RawObject>,last_entry_id:String}
/// Comparison inputs. Exact config/core declaration joins are checked before a
/// socket write. None of these inputs can create a native mutation permit.
pub struct ProvisioningInputs {context:Option<BTreeMap<String,Vec<u8>>>,secret:Option<RegistrySecretData>,credential:Option<Credential>}
impl ProvisioningInputs {
    pub fn app_create()->Self{Self{context:None,secret:None,credential:None}}
    pub fn image_context(files:BTreeMap<String,Vec<u8>>,secret:RegistrySecretReference)->Self{Self{context:Some(files),secret:Some(secret.data),credential:None}}
    /// An inherited actual root-owned readonly credential FD, not a JSON secret
    /// or path opener. Exact original bytes are retained privately by prepare.
    fn registry_credential(fd:OwnedFd,expected_sha256:&str)->Result<Self,LabError>{
        lab_core::validate_digest(expected_sha256)?;let file=File::from(fd);let before=file.metadata().map_err(storage)?;
        let flags=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFL)};
        if flags<0||flags&libc::O_ACCMODE!=libc::O_RDONLY||!before.is_file()||before.uid()!=0||before.nlink()!=1||!matches!(before.mode()&0o7777,0o400|0o600)||before.len()>65536{return Err(refused("provisioning registry credential FD custody"));}
        let mut raw=vec![0;before.len() as usize];file.read_exact_at(&mut raw,0).map_err(storage)?;
        let after=file.metadata().map_err(storage)?;
        if (before.dev(),before.ino(),before.len(),before.ctime(),before.ctime_nsec())!=(after.dev(),after.ino(),after.len(),after.ctime(),after.ctime_nsec())||hash(&raw)!=expected_sha256{return Err(refused("provisioning credential changed"));}
        let credential:Credential=decode(&raw,65536)?;if hash(credential.password.as_bytes())!=credential.selected.credential_sha256{return Err(refused("provisioning credential body differs"));}
        Ok(Self{context:None,secret:None,credential:Some(credential)})
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerSelector {schema_version:u32,profile:String,registry_credential_sha256:String}
#[derive(Clone,Serialize,PartialEq,Eq)]
struct CredentialStamp {dev:u64,ino:u64,uid:u32,gid:u32,mode:u32,links:u64,size:u64,mtime:i64,mtime_ns:i64,ctime:i64,ctime_ns:i64}
impl CredentialStamp {fn read(file:&File)->Result<Self,LabError>{let m=file.metadata().map_err(storage)?;Ok(Self{dev:m.dev(),ino:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode(),links:m.nlink(),size:m.len(),mtime:m.mtime(),mtime_ns:m.mtime_nsec(),ctime:m.ctime(),ctime_ns:m.ctime_nsec()})}}
pub struct ProvisioningPrivatePart {name:&'static str,bytes:Vec<u8>}
impl ProvisioningPrivatePart {pub fn name(&self)->&str{self.name}pub fn bytes(&self)->&[u8]{&self.bytes}}
pub struct RegistryCredentialCaptureFailure {parts:Vec<ProvisioningPrivatePart>}
impl RegistryCredentialCaptureFailure {pub fn diagnostic_code(&self)->&'static str{"provisioning_registry_credential_refused"}pub fn private_parts(&self)->Vec<ProvisioningPrivatePart>{self.parts.iter().map(|p|ProvisioningPrivatePart{name:p.name,bytes:p.bytes.clone()}).collect()}}
/// Actual cold-owned root credential plus the one fixed nonsecret selector.
/// No JSON/path/secret getter, Clone, Debug or serialization capability exists.
pub struct ProvisioningRegistryCredential {file:File,stamp:CredentialStamp,sha256:String,selector:RootFile,parts:Vec<ProvisioningPrivatePart>}
impl ProvisioningRegistryCredential {
    pub fn capture_selected(fd:OwnedFd)->Result<Self,RegistryCredentialCaptureFailure>{
        let file=File::from(fd);let mut parts=Vec::new();
        let result=(||->Result<Self,LabError>{
            let descriptor=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFD)};
            if descriptor<0||unsafe{libc::fcntl(file.as_raw_fd(),libc::F_SETFD,descriptor|libc::FD_CLOEXEC)}<0{return Err(refused("provisioning registry descriptor flags"));}
            let (selector,raw)=fixed(Path::new(OWNER_SELECTOR_PATH),CONTROL)?;parts.push(ProvisioningPrivatePart{name:"selector-original",bytes:raw.clone()});
            let selected:OwnerSelector=decode(&raw,CONTROL)?;
            if selected.schema_version!=1||selected.profile!="fixed_provisioning_owner_bootstrap_v1"{return Err(refused("provisioning owner selector profile"));}lab_core::validate_digest(&selected.registry_credential_sha256)?;
            let stamp=CredentialStamp::read(&file)?;let access=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFL)};
            parts.push(ProvisioningPrivatePart{name:"credential-metadata",bytes:encode(&serde_json::json!({"schema_version":1,"profile":"selected_provisioning_registry_credential_fd_v1","stamp":stamp,"access_flags":access,"descriptor_flags":descriptor|libc::FD_CLOEXEC,"expected_sha256":selected.registry_credential_sha256}))?});
            let duplicated=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,3)};if duplicated<0{return Err(refused("provisioning registry descriptor duplicate"));}
            ProvisioningInputs::registry_credential(unsafe{OwnedFd::from_raw_fd(duplicated)},&selected.registry_credential_sha256)?;
            selector.check()?;if CredentialStamp::read(&file)?!=stamp{return Err(refused("provisioning registry descriptor changed"));}
            let retained=parts.iter().map(|p|ProvisioningPrivatePart{name:p.name,bytes:p.bytes.clone()}).collect();
            Ok(Self{file,stamp,sha256:selected.registry_credential_sha256,selector,parts:retained})
        })();result.map_err(|_|RegistryCredentialCaptureFailure{parts})
    }
    /// Cached bounded nonsecret startup evidence. It must remain exportable
    /// after invalidation and never exports the ECR password body.
    pub fn private_parts(&self)->Vec<ProvisioningPrivatePart>{self.parts.iter().map(|p|ProvisioningPrivatePart{name:p.name,bytes:p.bytes.clone()}).collect()}
    pub fn check_held(&self)->Result<(),LabError>{let flags=unsafe{libc::fcntl(self.file.as_raw_fd(),libc::F_GETFD)};if flags<0||flags&libc::FD_CLOEXEC==0{return Err(refused("provisioning credential flags changed"));}self.inputs().map(|_|())}
    fn inputs(&self)->Result<ProvisioningInputs,LabError>{
        self.selector.check()?;if CredentialStamp::read(&self.file)?!=self.stamp{return Err(refused("provisioning selected credential changed"));}
        let duplicated=unsafe{libc::fcntl(self.file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,3)};if duplicated<0{return Err(refused("provisioning credential duplicate unavailable"));}
        let inputs=ProvisioningInputs::registry_credential(unsafe{OwnedFd::from_raw_fd(duplicated)},&self.sha256)?;
        self.selector.check()?;if CredentialStamp::read(&self.file)?!=self.stamp{return Err(refused("provisioning selected credential changed"));}Ok(inputs)
    }
}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagerOriginal {operation_kind:String,operation_name:String,stdout:RawObject,stderr:RawObject,exit_code:Option<i32>,complete:bool,child_reaped:bool}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchOriginal {main_pid:u32,invocation_id_hex:String,private_originals:Vec<ManagerOriginal>}
fn launch(o:&identity::ObservedUnit)->LaunchOriginal {LaunchOriginal {main_pid:o.main_pid(),invocation_id_hex:o.invocation_id().iter().map(|n|format!("{n:02x}")).collect(),private_originals:o.private_originals().iter().map(|p|ManagerOriginal {operation_kind:p.operation_kind().into(),operation_name:p.property().into(),stdout:RawObject::new(p.stdout()),stderr:RawObject::new(p.stderr()),exit_code:p.exit_code(),complete:p.complete(),child_reaped:p.child_reaped()}).collect()}}
fn retained_launch(selected:&identity::SelectedUnit,launch:&LaunchOriginal)->Result<(),LabError>{
    if launch.invocation_id_hex.len()!=32{return Err(refused("provisioning retained invocation bound"));}
    let mut invocation=[0u8;16];for (i,part) in launch.invocation_id_hex.as_bytes().chunks_exact(2).enumerate(){let s=std::str::from_utf8(part).map_err(|_|refused("provisioning invocation encoding"))?;invocation[i]=u8::from_str_radix(s,16).map_err(|_|refused("provisioning invocation encoding"))?;}
    let raw=launch.private_originals.iter().map(|p|Ok((p.stdout.bytes(32768)?,p.stderr.bytes(4096)?))).collect::<Result<Vec<_>,LabError>>()?;
    let originals=launch.private_originals.iter().zip(&raw).map(|(p,(out,err))|identity::RetainedManagerOriginal{operation_kind:&p.operation_kind,operation_name:&p.operation_name,stdout:out,stderr:err,exit_code:p.exit_code,complete:p.complete,child_reaped:p.child_reaped}).collect::<Vec<_>>();
    identity::verify_retained_launch(selected,launch.main_pid,&invocation,&originals)
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceOriginal {schema_version:u32,profile:String,runtime:RawObject,selector:RawObject,sidecar_config:RawObject,daemon:LaunchOriginal,sidecar:LaunchOriginal}
/// Pure historical joins only. It cannot inspect a process, promote JSON to a
/// live Sender, allocate authority or reconstruct any mutation/read permit.
pub(crate) fn verify_cost_source_original(raw:&[u8],config_sha256:&str,account:&str,workspace:&str,client_ref:&str,base_repository_digest:&str,context_sha256:&str)->Result<(),LabError>{
    let source:SourceOriginal=decode(raw,8*1024*1024)?;let runtime:Runtime=decode(&source.runtime.bytes(PACKAGE)?,PACKAGE)?;let selector:Selector=decode(&source.selector.bytes(CONTROL)?,CONTROL)?;let c:SidecarConfig=decode(&source.sidecar_config.bytes(PACKAGE)?,PACKAGE)?;
    if source.schema_version!=1||source.profile!="rust_owned_provisioning_source_v1"||runtime.schema_version!=1||runtime.profile!="fixed_modal_provisioning_runtime_v1"||selector.schema_version!=1||selector.profile!="fixed_modal_provisioning_bootstrap_hashes_v1"||runtime.sidecar_config.sha256!=source.sidecar_config.sha256||selector.sidecar_config_sha256!=source.sidecar_config.sha256||c.schema_version!=1||c.profile!="rust_modal_provisioning_sidecar_systemd_v1"||c.systemd!=runtime.systemd||c.release_files!=runtime.release_files||c.systemd.provisioning_credentials()!=((11001,11001),(11002,11001))||hash(&encode(&c.rpc)?)!=config_sha256||c.rpc.account_reference!=account||c.rpc.expected_workspace_id!=workspace||c.rpc.expected_client_reference_sha256!=client_ref{return Err(refused("retained provisioning source/cost binding differs"));}
    if c.rpc.base_repository_digest!=base_repository_digest||c.rpc.context_sha256!=context_sha256{return Err(refused("retained provisioning cost base/context differs"));}
    if c.release_files.is_empty()||c.release_files.len()>2048||c.rpc.source_sha256.keys().map(String::as_str).collect::<BTreeSet<_>>()!=RPC_SOURCES.into_iter().collect(){return Err(refused("retained provisioning source closure bound"));}
    let mut paths=BTreeSet::new();runtime.sidecar_config.selected()?;for pin in &c.release_files{pin.selected()?;if !paths.insert(&pin.path){return Err(refused("retained provisioning duplicate source pin"));}}
    for (name,sha) in &c.rpc.source_sha256{if !c.release_files.iter().any(|p|p.path==c.source_directory.join(name)&&p.sha256==*sha){return Err(refused("retained provisioning RPC source differs"));}}
    for name in ["rust_modal_provisioning_bootstrap_v1.py","rust_modal_provisioning_sidecar_v1.py","rust_modal_sandbox_bootstrap_v2.py","rust_modal_sandbox_sidecar_v2.py","rust_systemd_identity_v2.py","rust_systemd_selector_v2.py"].into_iter().chain(RPC_SOURCES){if !c.release_files.iter().any(|p|p.path==c.source_directory.join(name)){return Err(refused("retained provisioning local closure missing"));}}
    for name in SDK_SOURCES{if !c.release_files.iter().any(|p|p.path==c.dependencies_directory.join(name)){return Err(refused("retained provisioning SDK closure missing"));}}
    let (owner,sdk)=c.systemd.provisioning_units()?;retained_launch(&owner,&source.daemon)?;retained_launch(&sdk,&source.sidecar)
}
pub struct ProvisioningInspectFailure {code:&'static str,originals:Vec<Vec<u8>>,reader:Option<Arc<identity::FixedSystemdReader>>}
impl ProvisioningInspectFailure {pub fn diagnostic_code(&self)->&'static str{self.code}pub fn private_originals(&self)->&[Vec<u8>]{&self.originals}pub fn cleanup_pending_manager(&self)->Result<identity::CleanupStatus,LabError>{self.reader.as_ref().map_or(Ok(identity::CleanupStatus::NothingPending),|r|r.cleanup_pending())}}
fn fixed(path:&Path,maximum:usize)->Result<(RootFile,Vec<u8>),LabError>{
    let m=fs::symlink_metadata(path).map_err(storage)?;
    if !m.is_file()||m.uid()!=0||m.mode()&0o7777!=0o444||m.nlink()!=1||m.len()==0||m.len()>maximum as u64{return Err(refused("fixed provisioning root selection"));}
    let mut raw=Vec::new();OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(storage)?.take(maximum as u64+1).read_to_end(&mut raw).map_err(storage)?;
    let held=RootFile::inspect(identity::FilePin::new(path,&hash(&raw))?,maximum as u64,false)?;
    if held.original(maximum)?!=raw{return Err(refused("fixed provisioning selection changed"));}Ok((held,raw))
}
/// Actual manager/pidfd/source acquisition. No JSON-to-qualified-source API.
pub struct ProvisioningSender {held:Vec<RootFile>,reader:Arc<identity::FixedSystemdReader>,owner:identity::ObservedUnit,sdk:identity::ObservedUnit,
    config:SidecarConfig,config_sha256:String,sidecar_config_sha256:String,source_original:Vec<u8>}
#[derive(Clone,Serialize)]
pub struct AcquiredProvisioningSourceView {schema_version:u32,profile:&'static str,account_reference_sha256:String,workspace_id_sha256:String,
    client_reference_sha256:String,sender_config_sha256:String,source_original_sha256:String,base_repository_digest_sha256:String,context_sha256:String}
pub(crate) struct ProvisioningCostBinding<'a>{sender:&'a ProvisioningSender,source_sha256:String}
impl ProvisioningCostBinding<'_>{
    pub(crate) fn config_sha256(&self)->&str{&self.sender.config_sha256}
    pub(crate) fn account_reference(&self)->&str{&self.sender.config.rpc.account_reference}
    pub(crate) fn workspace_id(&self)->&str{&self.sender.config.rpc.expected_workspace_id}
    pub(crate) fn client_reference_sha256(&self)->&str{&self.sender.config.rpc.expected_client_reference_sha256}
    pub(crate) fn source_original(&self)->&[u8]{&self.sender.source_original}
    pub(crate) fn source_original_sha256(&self)->&str{&self.source_sha256}
    pub(crate) fn base_repository_digest(&self)->&str{&self.sender.config.rpc.base_repository_digest}
    pub(crate) fn context_sha256(&self)->&str{&self.sender.config.rpc.context_sha256}
}
impl ProvisioningSender {
    /// Cached acquisition metadata only. No manager refresh, repair, current
    /// qualification, SDK call or financial authority follows from this view.
    pub fn acquired_source_view(&self)->AcquiredProvisioningSourceView{AcquiredProvisioningSourceView{schema_version:1,profile:"acquired_provisioning_source_view_v1",account_reference_sha256:hash(self.config.rpc.account_reference.as_bytes()),workspace_id_sha256:hash(self.config.rpc.expected_workspace_id.as_bytes()),client_reference_sha256:self.config.rpc.expected_client_reference_sha256.clone(),sender_config_sha256:self.config_sha256.clone(),source_original_sha256:hash(&self.source_original),base_repository_digest_sha256:hash(self.config.rpc.base_repository_digest.as_bytes()),context_sha256:self.config.rpc.context_sha256.clone()}}
    pub(crate) fn cost_binding(&self)->Result<ProvisioningCostBinding<'_>,LabError>{self.check()?;Ok(ProvisioningCostBinding{sender:self,source_sha256:hash(&self.source_original)})}
    pub fn inspect(cancel:&identity::Cancellation)->Result<Arc<Self>,ProvisioningInspectFailure>{
        let mut originals=Vec::new();let mut reader=None;
        let acquired=(||->Result<Self,LabError>{
            let (runtime_held,runtime_raw)=fixed(Path::new(RUNTIME_PATH),PACKAGE)?;originals.push(runtime_raw.clone());
            let (selector_held,selector_raw)=fixed(Path::new(SELECTOR_PATH),CONTROL)?;originals.push(selector_raw.clone());
            let r:Runtime=decode(&runtime_raw,PACKAGE)?;let selector:Selector=decode(&selector_raw,CONTROL)?;
            if r.schema_version!=1||r.profile!="fixed_modal_provisioning_runtime_v1"||selector.schema_version!=1||selector.profile!="fixed_modal_provisioning_bootstrap_hashes_v1"||r.sidecar_config.sha256!=selector.sidecar_config_sha256{return Err(refused("provisioning root config join"));}
            let sidecar_held=RootFile::inspect(r.sidecar_config.selected()?,PACKAGE as u64,false)?;let sidecar_raw=sidecar_held.original(PACKAGE)?;originals.push(sidecar_raw.clone());let c:SidecarConfig=decode(&sidecar_raw,PACKAGE)?;
            if c.schema_version!=1||c.profile!="rust_modal_provisioning_sidecar_systemd_v1"||c.systemd!=r.systemd||c.release_files!=r.release_files||c.systemd.provisioning_credentials()!=((11001,11001),(11002,11001))||!c.socket_path.is_absolute()||c.socket_path.as_os_str().len()>=100{return Err(refused("provisioning fixed service selection"));}
            let rpc=&c.rpc;if !rpc.supported()||rpc.builder_version!="2025.06"||rpc.source_sha256.keys().map(String::as_str).collect::<BTreeSet<_>>()!=RPC_SOURCES.into_iter().collect(){return Err(refused("provisioning fixed RPC config"));}
            for h in [&c.credentials_sha256,&rpc.expected_client_reference_sha256,&rpc.context_sha256,&rpc.context_tar_sha256]{lab_core::validate_digest(h)?;}
            for name in ["rust_modal_provisioning_bootstrap_v1.py","rust_modal_provisioning_sidecar_v1.py","rust_modal_sandbox_bootstrap_v2.py","rust_modal_sandbox_sidecar_v2.py","rust_systemd_identity_v2.py","rust_systemd_selector_v2.py"].into_iter().chain(RPC_SOURCES){if !c.release_files.iter().any(|p|p.path==c.source_directory.join(name)){return Err(refused("provisioning source closure incomplete"));}}
            for name in SDK_SOURCES{if !c.release_files.iter().any(|p|p.path==c.dependencies_directory.join(name)){return Err(refused("provisioning SDK closure incomplete"));}}
            for (name,sha) in &rpc.source_sha256 {lab_core::validate_digest(sha)?;if !c.release_files.iter().any(|p|p.path==c.source_directory.join(name)&&p.sha256==*sha){return Err(refused("provisioning RPC source pin differs"));}}
            let mut held=vec![runtime_held,selector_held,sidecar_held];let mut paths=BTreeSet::new();
            if c.release_files.is_empty()||c.release_files.len()>2048{return Err(refused("provisioning release closure bound"));}
            for pin in &c.release_files {if !paths.insert(pin.path.clone()){return Err(refused("provisioning duplicate release pin"));}let f=RootFile::inspect_immutable_source(pin.selected()?,64*1024*1024)?;let m=fs::symlink_metadata(&pin.path).map_err(storage)?;if m.mode()&0o222!=0{return Err(refused("provisioning source is writable"));}f.check()?;held.push(f);}
            let manager=Arc::new(identity::FixedSystemdReader::new(r.systemd.provisioning_reader(),r.systemd.provisioning_bus()?)?);reader=Some(manager.clone());let (owner,sdk)=r.systemd.provisioning_units()?;
            let owner=manager.observe(&owner,identity::ExpectedPhase::DaemonReadySelf,cancel).map_err(|e|{for p in e.private_originals(){originals.push(encode(&ManagerOriginal {operation_kind:p.operation_kind().into(),operation_name:p.property().into(),stdout:RawObject::new(p.stdout()),stderr:RawObject::new(p.stderr()),exit_code:p.exit_code(),complete:p.complete(),child_reaped:p.child_reaped()}).unwrap_or_default());}refused("provisioning owner manager observation")})?;
            originals.push(encode(&launch(&owner))?);
            let sdk=manager.observe(&sdk,identity::ExpectedPhase::SidecarReady,cancel).map_err(|e|{for p in e.private_originals(){originals.push(encode(&ManagerOriginal {operation_kind:p.operation_kind().into(),operation_name:p.property().into(),stdout:RawObject::new(p.stdout()),stderr:RawObject::new(p.stderr()),exit_code:p.exit_code(),complete:p.complete(),child_reaped:p.child_reaped()}).unwrap_or_default());}refused("provisioning SDK manager observation")})?;
            originals.push(encode(&launch(&sdk))?);
            if owner.main_pid()!=std::process::id()||unsafe{libc::geteuid()}!=11001||unsafe{libc::getegid()}!=11001||cancel.is_cancelled(){return Err(refused("provisioning actual owner identity"));}
            let source_original=encode(&SourceOriginal {schema_version:1,profile:"rust_owned_provisioning_source_v1".into(),runtime:RawObject::new(&runtime_raw),selector:RawObject::new(&selector_raw),sidecar_config:RawObject::new(&sidecar_raw),daemon:launch(&owner),sidecar:launch(&sdk)})?;
            let result=Self{held,reader:manager,owner,sdk,config_sha256:hash(&encode(&c.rpc)?),sidecar_config_sha256:hash(&sidecar_raw),config:c,source_original};result.check()?;Ok(result)
        })();
        acquired.map(Arc::new).map_err(|_|ProvisioningInspectFailure {code:"provisioning_source_refused",originals,reader})
    }
    fn check(&self)->Result<(),LabError>{for f in &self.held{f.check()?;}self.owner.check_lifetime()?;self.sdk.check_lifetime()?;if unsafe{libc::geteuid()}!=11001||std::process::id()!=self.owner.main_pid(){return Err(refused("provisioning owner changed"));}Ok(())}
    pub fn config_sha256(&self)->&str{&self.config_sha256}
    pub fn private_source_original(&self)->&[u8]{&self.source_original}
    pub fn cleanup_pending_manager(&self)->Result<identity::CleanupStatus,LabError>{self.reader.cleanup_pending()}
}

#[cfg(target_os="linux")]
fn sealed(raw:&[u8])->Result<OwnedFd,LabError>{
    let name=b"research-lab-provisioning\0";let fd=unsafe{libc::memfd_create(name.as_ptr().cast(),libc::MFD_CLOEXEC|libc::MFD_ALLOW_SEALING)};
    if fd<0{return Err(refused("provisioning memfd unavailable"));}let mut file=unsafe{File::from_raw_fd(fd)};file.write_all(raw).map_err(storage)?;
    let seals=libc::F_SEAL_WRITE|libc::F_SEAL_GROW|libc::F_SEAL_SHRINK|libc::F_SEAL_SEAL;
    if unsafe{libc::fcntl(file.as_raw_fd(),libc::F_ADD_SEALS,seals)}<0{return Err(refused("provisioning memfd sealing"));}
    let path=format!("/proc/self/fd/{}",file.as_raw_fd());let readonly=OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open(path).map_err(storage)?;Ok(readonly.into())
}
#[cfg(target_os="linux")]
fn received(fd:OwnedFd,uid:u32,gid:u32,maximum:usize)->Result<Vec<u8>,LabError>{
    let file=File::from(fd);let m=file.metadata().map_err(storage)?;let flags=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFL)};let seals=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GET_SEALS)};
    let required=libc::F_SEAL_WRITE|libc::F_SEAL_GROW|libc::F_SEAL_SHRINK|libc::F_SEAL_SEAL;
    let mut link=PathBuf::from(format!("/proc/self/fd/{}",file.as_raw_fd()));link=fs::read_link(link).map_err(storage)?;
    if !m.is_file()||m.uid()!=uid||m.gid()!=gid||m.len()==0||m.len()>maximum as u64||flags<0||flags&libc::O_ACCMODE!=libc::O_RDONLY||seals<0||seals&required!=required||!link.to_string_lossy().starts_with("/memfd:"){return Err(refused("provisioning returned descriptor custody"));}
    let mut raw=vec![0;m.len() as usize];file.read_exact_at(&mut raw,0).map_err(storage)?;Ok(raw)
}
fn clock()->Result<u64,LabError>{
    #[cfg(target_os="linux")]{crate::modal_sidecar::monotonic_ns()}
    #[cfg(not(target_os="linux"))]{Err(refused("provisioning monotonic source requires Linux"))}
}
fn nonce()->Result<String,LabError>{let mut bytes=[0;32];File::open("/dev/urandom").and_then(|mut f|f.read_exact(&mut bytes)).map_err(storage)?;Ok(bytes.iter().map(|b|format!("{b:02x}")).collect())}
fn deadline(end:Instant)->Result<u64,LabError>{let remaining=end.checked_duration_since(Instant::now()).ok_or_else(||refused("provisioning deadline expired"))?;clock()?.checked_add(remaining.as_nanos().min(60_000_000_000) as u64).ok_or_else(||refused("provisioning deadline overflow"))}
fn frame(v:&impl Serialize)->Result<Vec<u8>,LabError>{let raw=encode(v)?;if raw.is_empty()||raw.len()>CONTROL{return Err(refused("provisioning frame bound"));}let mut out=(raw.len() as u32).to_be_bytes().to_vec();out.extend(raw);Ok(out)}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {schema_version:u32,profile:String,request:ObjectRef,response:ObjectRef,private_result:Option<ObjectRef>,sent_bytes:u64,io_outcome:String,source:ObjectRef,observed_monotonic_ns:Option<u64>,descriptor_count:u32,descriptor_body_retained:bool}
struct Round {reply:Option<Reply>,body:Option<Vec<u8>>,body_ref:Option<ObjectRef>,capture:ObjectRef,valid:bool}

/// Owns one prepared connection. No serialization, Clone or public constructor.
pub struct PreparedProvisioning {guard:Option<olmo::Guard>,sender:Arc<ProvisioningSender>,#[cfg(target_os="linux")]socket:crate::modal_sidecar::Socket,
    archives:ArchiveStore,nonce:String,package:ObjectRef,prepared:ObjectRef,proto:Vec<u8>,instrument:core::Instrument,
    instrument_sha256:String,request_sha256:String,execution_id:String,attempt_id:String,preparation_deadline:Instant,wire_deadline_ns:u64,read:Option<ReadBinding>,phase_captures:Vec<ObjectRef>}
struct ReadBinding {data:core::ImageReadData,original_context:ConsumedContext,original_result_sha256:String,original_proto_sha256:String,image_id:String}
/// Owned row/custody capture only. It borrows no Store and grants no effect.
pub struct ProvisioningPreparationSnapshot {guard:Option<olmo::Guard>,artifacts:ArtifactStore,archives:ArchiveStore,attempt:ex::AttemptData,execution:ex::ExecutionData}
pub struct ProvisioningObjectSnapshot {archives:ArchiveStore,observation:core::Observation}
pub struct SelectedProvisioningPreparation {base:ProvisioningPreparationSnapshot,registry:Option<ProvisioningObjectSnapshot>}
pub struct ProvisioningAppReference {app_id:String,observation_id:String,enrollment_id:String}
impl ProvisioningAppReference {pub fn app_id(&self)->&str{&self.app_id}pub fn observation_id(&self)->&str{&self.observation_id}pub fn enrollment_id(&self)->&str{&self.enrollment_id}}
pub struct ImageReadPreparationSnapshot {artifacts:ArtifactStore,archives:ArchiveStore,generation:String,original:core::Observation,
    execution:ex::ExecutionData,attempt:ex::AttemptData,enrolled:core::EnrollmentData,read_id:String,last_entry_id:String}
impl Store {
    pub fn capture_provisioning_object(&self,observation_id:&str)->Result<ProvisioningObjectSnapshot,LabError>{Ok(ProvisioningObjectSnapshot{archives:self.private_archives.clone(),observation:core::observation(&SqlReader(&self.connection),observation_id)?})}
    pub fn capture_selected_provisioning_preparation(&self,attempt_id:&str,registry_observation_id:Option<&str>)->Result<SelectedProvisioningPreparation,LabError>{
        let base=self.capture_provisioning_preparation(attempt_id)?;let operation=base.execution.provisioning.as_ref().ok_or_else(||refused("provisioning purpose absent"))?.operation;
        if (operation==core::Operation::ImageBuildImport)!=registry_observation_id.is_some(){return Err(refused("exact provisioning registry observation selection required"));}
        let registry=registry_observation_id.map(|id|self.capture_provisioning_object(id)).transpose()?;Ok(SelectedProvisioningPreparation{base,registry})
    }
    pub fn capture_provisioning_preparation(&self,attempt_id:&str)->Result<ProvisioningPreparationSnapshot,LabError>{
        let (_,attempt)=ex::attempt(&SqlReader(&self.connection),attempt_id)?;let (_,execution)=ex::execution(&SqlReader(&self.connection),&attempt.execution_id)?;
        let guard=olmo::capture(self,&execution,attempt_id)?; Ok(ProvisioningPreparationSnapshot{guard,artifacts:self.artifacts.clone(),archives:self.private_archives.clone(),attempt,execution})
    }
    pub fn capture_image_read_preparation(&self,original_observation_id:&str,read_id:&str,last_entry_id:&str)->Result<ImageReadPreparationSnapshot,LabError>{
        lab_core::validate_id(read_id)?;if last_entry_id.len()>256{return Err(refused("image read cursor bound"));}
        let original=core::observation(&SqlReader(&self.connection),original_observation_id)?;let (_,execution)=ex::execution(&SqlReader(&self.connection),&original.execution_id)?;let (_,attempt)=ex::attempt(&SqlReader(&self.connection),&original.attempt_id)?;
        let row=self.entity(&format!("reserved_paid_enrollment:{}",original.enrollment_id))?.ok_or_else(||refused("original image enrollment absent"))?;let enrolled=serde_json::from_value(row.data).map_err(storage)?;
        Ok(ImageReadPreparationSnapshot{artifacts:self.artifacts.clone(),archives:self.private_archives.clone(),generation:self.info()?.generation,original,execution,attempt,enrolled,read_id:read_id.into(),last_entry_id:last_entry_id.into()})
    }
}
impl ProvisioningSender {
    pub fn prepare_selected(self:&Arc<Self>,snapshot:SelectedProvisioningPreparation,credential:Option<&ProvisioningRegistryCredential>)->Result<PreparedProvisioning,LabError>{
        let SelectedProvisioningPreparation{base,registry}=snapshot;let operation=base.execution.provisioning.as_ref().ok_or_else(||refused("provisioning purpose absent"))?.operation;
        let inputs=match operation {
            core::Operation::AppCreate=>ProvisioningInputs::app_create(),
            core::Operation::RegistrySecretEnroll=>credential.ok_or_else(||refused("selected registry credential is unavailable"))?.inputs()?,
            core::Operation::ImageBuildImport=>{let secret=registry.ok_or_else(||refused("registry completion selection absent"))?.registry_secret()?;if self.config.rpc.olmo_registry(){ProvisioningInputs{context:None,secret:Some(secret.data),credential:None}}else{let mut files=BTreeMap::new();for (name,pin) in &self.config.rpc.context_files{let raw=base.artifacts.read(&pin.sha256).map_err(storage)?;if raw.len() as u64!=pin.size_bytes{return Err(refused("selected image artifact bytes differ"));}files.insert(name.clone(),raw);}ProvisioningInputs::image_context(files,secret)}}
        };self.prepare(base,inputs)
    }
    pub fn prepare(self:&Arc<Self>,snapshot:ProvisioningPreparationSnapshot,inputs:ProvisioningInputs)->Result<PreparedProvisioning,LabError>{
        self.check()?;let ProvisioningPreparationSnapshot{guard,artifacts,archives,attempt,execution}=snapshot;
        let purpose=execution.provisioning.as_ref().ok_or_else(||refused("provisioning purpose absent"))?;
        if !matches!(attempt.status,ex::AttemptStatus::Queued|ex::AttemptStatus::Dispatching)||purpose.sender_config_sha256!=self.config_sha256{return Err(refused("provisioning preparation source/purpose differs"));}
        let instrument_raw=artifacts.read(&execution.instrument_sha256).map_err(storage)?;let request_raw=artifacts.read(&execution.request_sha256).map_err(storage)?;
        let instrument:core::Instrument=decode(&instrument_raw,PACKAGE)?;core::validate_request(&instrument,&request_raw)?;
        if instrument.purpose!=*purpose||purpose.account_reference!=self.config.rpc.account_reference||purpose.workspace_id!=self.config.rpc.expected_workspace_id{return Err(refused("provisioning owned account differs"));}
        let context=inputs.context.map(|files|files.into_iter().map(|(name,raw)|(name,RawObject::new(&raw))).collect::<BTreeMap<_,_>>());
        let p=InputPackage{schema_version:1,profile:"rust_modal_provisioning_inputs_v1".into(),instrument_base64:STANDARD.encode(&instrument_raw),request_base64:STANDARD.encode(&request_raw),context_files:context,registry_secret:inputs.secret,credential:inputs.credential,original_result:None,last_entry_id:String::new()};
        validate_package(&p,&instrument,&request_raw,&self.config.rpc)?;
        match (self.config.rpc.olmo_registry(),guard.as_ref()) {
            (true,Some(g))=>g.check(&p,&instrument,&decode(&request_raw,PACKAGE)?,&self.config.rpc)?,
            (false,None)=>{},
            _=>return Err(refused("OLmo provisioning lacks the bound native receipt")),
        }let package_raw=encode(&p)?;if package_raw.len()>PACKAGE{return Err(refused("provisioning input package bound"));}
        let package=retain(&archives,&package_raw)?;let source=retain(&archives,&self.source_original)?;
        let end=Instant::now()+Duration::from_secs(60);let absolute=deadline(end)?;let nonce=nonce()?;
        #[cfg(not(target_os="linux"))]
        {let _=(source,absolute,nonce);return Err(refused("provisioning channel requires Linux"));}
        #[cfg(target_os="linux")]
        {
            let socket=crate::modal_sidecar::Socket::connect(&self.config.socket_path,absolute).map_err(|_|refused("provisioning socket unavailable"))?;self.peer(&socket)?;
            let identity=Request{schema_version:1,profile:"rust_modal_provisioning_ipc_v1".into(),phase:"identity".into(),exchange_nonce:nonce.clone(),deadline_monotonic_ns:absolute,config_sha256:self.sidecar_config_sha256.clone(),input_package:None,preparation_sha256:None,context:None};
            let round=self.round(&socket,&identity,None,&archives,&source,false)?;if !round.valid{return Err(refused("provisioning identity transport refused"));}let identity_capture=round.capture;let reply=round.reply.ok_or_else(||refused("provisioning identity codec"))?;
            if reply.state!="identity_observed"||reply.private_result.is_some(){return Err(refused("provisioning identity refused"));}
            let prepare=Request{phase:"prepare".into(),input_package:Some(package.clone()),..identity};let fd=sealed(&package_raw)?;
            let round=self.round(&socket,&prepare,Some(fd.as_fd()),&archives,&source,false)?;if !round.valid{return Err(refused("provisioning prepared transport refused"));}let reply=round.reply.ok_or_else(||refused("provisioning preparation codec"))?;
            let original:PreparedOriginal=decode(round.body.as_deref().ok_or_else(||refused("provisioning prepared original absent"))?,PACKAGE)?;
            let proto=original.prepared_proto.bytes(512*1024)?;let prepared=round.body_ref.ok_or_else(||refused("provisioning preparation custody absent"))?;
            if reply.state!="prepared"||reply.preparation_sha256.as_deref()!=Some(prepared.sha256.as_str())||reply.prepared_proto_sha256.as_deref()!=Some(hash(&proto).as_str())||original.schema_version!=1||original.profile!="rust_modal_provisioning_prepared_v1"||original.config_sha256!=self.sidecar_config_sha256||original.input_package_sha256!=package.sha256||original.instrument_sha256!=execution.instrument_sha256||original.request_sha256!=execution.request_sha256{return Err(refused("provisioning prepared byte joins differ"));}
            Ok(PreparedProvisioning{guard,sender:self.clone(),socket,archives,nonce,package,prepared,proto,instrument,instrument_sha256:execution.instrument_sha256,request_sha256:execution.request_sha256,execution_id:execution.execution_id,attempt_id:attempt.attempt_id,preparation_deadline:end,wire_deadline_ns:absolute,read:None,phase_captures:vec![identity_capture,round.capture]})
        }
    }
    #[cfg(target_os="linux")]
    fn peer(&self,socket:&crate::modal_sidecar::Socket)->Result<(),LabError>{self.check()?;let p=socket.peer().map_err(|_|refused("provisioning kernel peer unavailable"))?;if (p.pid,p.uid,p.gid)!=(self.sdk.main_pid() as i32,11002,11001){return Err(refused("provisioning actual kernel peer differs"));}Ok(())}
    #[cfg(target_os="linux")]
    fn round(&self,socket:&crate::modal_sidecar::Socket,q:&Request,fd:Option<std::os::fd::BorrowedFd<'_>>,archives:&ArchiveStore,source:&ObjectRef,eof:bool)->Result<Round,LabError>{
        self.peer(socket)?;let outbound=frame(q)?;let request=retain(archives,&outbound)?;
        let sent=match fd{Some(fd)=>socket.write_fd(&outbound,fd,q.deadline_monotonic_ns),None=>socket.write(&outbound,q.deadline_monotonic_ns)};
        let receive=q.deadline_monotonic_ns.checked_add(2_000_000_000).ok_or_else(||refused("provisioning receive deadline"))?;
        let (raw,mut fds,io)=if sent==outbound.len(){socket.read_frame_fd(CONTROL,receive,eof)}else{(Vec::new(),Vec::new(),crate::modal_sidecar::IoOutcome::WriteIncomplete)};
        let response=retain(archives,&raw)?;let mut result=None;let mut result_ref=None;let descriptor_count=fds.len();
        let decoded=if raw.len()>=4 {decode::<Reply>(&raw[4..],CONTROL).ok()}else{None};
        if let Some(fd)=fds.pop() {if let Ok(bytes)=received(fd,11002,11001,if eof{RESULT}else{PACKAGE}){result_ref=Some(retain(archives,&bytes)?);result=Some(bytes);}}
        let capture=Capture{schema_version:1,profile:"rust_owned_provisioning_exchange_v1".into(),request,response,private_result:result_ref.clone(),sent_bytes:sent as u64,io_outcome:format!("{io:?}"),source:source.clone(),observed_monotonic_ns:clock().ok(),descriptor_count:descriptor_count as u32,descriptor_body_retained:result.is_some()};let capture=retain(archives,&encode(&capture)?)?;
        let expected_descriptors=decoded.as_ref().map_or(0,|r|usize::from(r.private_result.is_some()));
        let mut valid=self.peer(socket).is_ok()&&io==crate::modal_sidecar::IoOutcome::ResponseComplete&&sent==outbound.len()&&clock().is_ok_and(|n|n<q.deadline_monotonic_ns)&&fds.is_empty()&&descriptor_count==expected_descriptors&&(descriptor_count==0||result.is_some());
        if let Some(reply)=&decoded {valid&=reply.private_result==result_ref&&reply.schema_version==1&&reply.profile=="rust_modal_provisioning_result_ipc_v1"&&reply.phase==q.phase&&reply.exchange_nonce==q.exchange_nonce&&reply.config_sha256==self.sidecar_config_sha256&&(reply.input_package_sha256.as_deref()==q.input_package.as_ref().map(|v|v.sha256.as_str())||matches!(q.phase.as_str(),"invoke"|"observe"))&&reply.process.pid==self.sdk.main_pid() as i32&&reply.process.uid==11002&&reply.process.gid==11001&&reply.source_sha256==self.config.rpc.source_sha256;}else{valid=false;}
        Ok(Round{reply:decoded,body:result,body_ref:result_ref,capture,valid})
    }
}
fn validate_package(p:&InputPackage,i:&core::Instrument,request:&[u8],c:&RpcConfig)->Result<(),LabError>{
    if p.original_result.is_some()||!p.last_entry_id.is_empty(){return Err(refused("mutation package cannot borrow read originals"));}
    let q:core::Request=decode(request,PACKAGE)?;
    match q.declaration {
        core::Declaration::AppCreate{app_name,..}=>if (c.olmo_registry() && app_name!="research-lab-olmo-alpha-import-v1")||p.context_files.is_some()||p.registry_secret.is_some()||p.credential.is_some(){return Err(refused("app provisioning refused for selected source"));},
        core::Declaration::RegistrySecretEnroll{app_id:_,registry_domain,principal_sha256,credential_enrollment_sha256,expires_unix_seconds}=>{
            let secret=p.credential.as_ref().ok_or_else(||refused("registry credential FD absent"))?;let s=&secret.selected;
            if p.context_files.is_some()||p.registry_secret.is_some()||s.registry_domain!=registry_domain||s.principal_sha256!=principal_sha256||s.credential_enrollment_sha256!=credential_enrollment_sha256||s.expires_unix_seconds!=expires_unix_seconds||hash(secret.password.as_bytes())!=s.credential_sha256||i.credential_expiry_unix_seconds!=Some(expires_unix_seconds){return Err(refused("registry credential selection differs"));}
        },
        core::Declaration::ImageBuildImport{app_id,source,registry_secret_enrollment_sha256}=>{
            let secret=p.registry_secret.as_ref().ok_or_else(||refused("qualified registry secret absent"))?;
            if p.credential.is_some() || registry_secret_enrollment_sha256.as_deref()!=Some(secret.enrollment_sha256.as_str())
                || secret.app_id!=app_id || secret.registry_domain!=c.base_repository_digest.split('/').next().unwrap_or("")
                || !secret.secret_id.starts_with("st-") || secret.secret_id.len()<=3 {return Err(refused("image registry binding differs"));}
            match source {
                core::ImageSource::Registry{repository_digest} if c.olmo_registry() && repository_digest==OLMO_REGISTRY_IMAGE
                    && p.context_files.is_none()=>{},
                core::ImageSource::Context{context_sha256,base_repository_digest} if !c.olmo_registry()
                    && context_sha256==c.context_sha256 && base_repository_digest==c.base_repository_digest=>{
                    let files=p.context_files.as_ref().ok_or_else(||refused("owned image context absent"))?;
                    if files.len()!=c.context_files.len(){return Err(refused("image context length differs"));}
                    for (name,pin) in &c.context_files {let raw=files.get(name).ok_or_else(||refused("image context membership differs"))?;if raw.sha256!=pin.sha256||raw.size_bytes!=pin.size_bytes{return Err(refused("image context pin differs"));}raw.bytes(512*1024)?;}
                },
                _=>return Err(refused("exact provisioning image source differs")),
            }
        }
    }Ok(())
}

#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Unary {method:String,request:RawObject,response:Option<RawObject>,rpc_entered:bool}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Stream {method:String,request:RawObject,responses:Vec<RawObject>,rpc_entered:bool,stream_complete:bool,eof_observed:bool,
    #[serde(default,skip_serializing_if="Option::is_none")]last_entry_id:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]provider_status:Option<u32>}
#[derive(Deserialize,Serialize)]
#[serde(untagged)]
enum Stage {Unary(Unary),Stream(Stream),Empty(Empty)}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct PrivateResult {schema_version:u32,profile:String,operation:String,outcome:String,state:String,reason:String,object_id:Option<String>,provider_status:Option<u32>,terminal:bool,private_original:RpcOriginal,origin_authenticated:bool,financial_bound:bool,settled:bool}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct RpcOriginal {schema_version:u32,profile:String,config_sha256:String,context:ConsumedContext,source_sha256:Option<BTreeMap<String,String>>,sdk_version:String,proto_sha256:String,token_info:Stage,environment:Stage,operation:Stage,prior_image:Option<serde_json::Value>,
    #[serde(default,skip_serializing_if="Option::is_none")]workspace_id:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]client_reference_sha256:Option<String>,completed_monotonic_ns:u64}
fn identity_originals(o:&RpcOriginal,c:&RpcConfig)->Result<(),LabError>{
    let (Stage::Unary(token),Stage::Unary(env))=(&o.token_info,&o.environment) else{return Err(refused("provisioning same-client originals absent"));};
    if o.workspace_id.as_deref()!=Some(c.expected_workspace_id.as_str())||o.client_reference_sha256.as_deref()!=Some(c.expected_client_reference_sha256.as_str())||token.method!="TokenInfoGet"||!token.rpc_entered||!token.request.bytes(0)?.is_empty()||token.response.as_ref().ok_or_else(||refused("TokenInfo original absent"))?.bytes(1024*1024)?.is_empty()||env.method!="EnvironmentGetOrCreate"||!env.rpc_entered||env.response.as_ref().ok_or_else(||refused("environment original absent"))?.bytes(1024*1024)?.is_empty(){return Err(refused("provisioning same-client originals differ"));}env.request.bytes(65536)?;Ok(())
}
fn checked_result(raw:&[u8],context:&ConsumedContext,i:&core::Instrument,proto:&[u8],c:&RpcConfig)->Result<(core::Outcome,Option<String>),LabError>{
    let r:PrivateResult=decode(raw,RESULT)?;let o=&r.private_original;
    let expected=match i.purpose.operation{core::Operation::AppCreate=>"app_create",core::Operation::RegistrySecretEnroll=>"registry_secret_enroll",core::Operation::ImageBuildImport=>"image_build_import"};
    if r.schema_version!=1||r.profile!="rust_modal_provisioning_result_v1"||r.operation!=expected||r.origin_authenticated||r.financial_bound||r.settled||o.schema_version!=1||o.profile!="rust_modal_provisioning_original_v1"||o.config_sha256!=i.purpose.sender_config_sha256||encode(&o.context)?!=encode(context)?||o.sdk_version!="1.4.2"||o.proto_sha256!=PROTO||o.source_sha256.as_ref()!=Some(&c.source_sha256)||o.prior_image.is_some()||o.completed_monotonic_ns>=context.deadline_monotonic_ns{return Err(refused("provisioning private SDK source/context differs"));}
    let outcome=match r.outcome.as_str(){"completed"=>core::Outcome::Completed,"failed"=>core::Outcome::Failed,"refused"=>core::Outcome::Refused,"uncertain"=>core::Outcome::Uncertain,_=>return Err(refused("provisioning outcome enum"))};
    if outcome==core::Outcome::Completed||outcome==core::Outcome::Failed {
        let (Stage::Unary(token),Stage::Unary(env),Stage::Unary(op))=(&o.token_info,&o.environment,&o.operation) else{return Err(refused("provisioning private originals incomplete"));};
        let method=match i.purpose.operation{core::Operation::AppCreate=>"AppGetOrCreate",core::Operation::RegistrySecretEnroll=>"SecretGetOrCreate",core::Operation::ImageBuildImport=>"ImageGetOrCreate"};
        if !r.terminal||r.state!=r.outcome||r.reason!="response_received"||o.workspace_id.as_deref()!=Some(c.expected_workspace_id.as_str())||o.client_reference_sha256.as_deref()!=Some(c.expected_client_reference_sha256.as_str())||token.method!="TokenInfoGet"||!token.rpc_entered||!token.request.bytes(0)?.is_empty()||token.response.as_ref().ok_or_else(||refused("TokenInfo original absent"))?.bytes(1024*1024)?.is_empty()||env.method!="EnvironmentGetOrCreate"||!env.rpc_entered||env.response.as_ref().ok_or_else(||refused("environment original absent"))?.bytes(1024*1024)?.is_empty()||op.method!=method||!op.rpc_entered||op.request.bytes(512*1024)?!=proto||op.response.as_ref().ok_or_else(||refused("operation response absent"))?.bytes(i.maximum_response_bytes as usize)?.is_empty(){return Err(refused("provisioning operation/same-client original differs"));}
        let id=r.object_id.as_ref().ok_or_else(||refused("provisioning object identity absent"))?;let prefix=match i.purpose.operation{core::Operation::AppCreate=>"ap-",core::Operation::RegistrySecretEnroll=>"st-",core::Operation::ImageBuildImport=>"im-"};
        if !id.starts_with(prefix)||id.len()<=prefix.len(){return Err(refused("provisioning object identity differs"));}lab_core::validate_id(id)?;
        if i.purpose.operation==core::Operation::ImageBuildImport {if outcome==core::Outcome::Completed&&r.provider_status!=Some(1)||outcome==core::Outcome::Failed&&!matches!(r.provider_status,Some(2|3|4)){return Err(refused("provisioning native image result differs"));}}
        else if r.provider_status.is_some()||outcome==core::Outcome::Failed{return Err(refused("provisioning non-image status differs"));}
    } else if r.terminal{return Err(refused("provisioning unknown/refused cannot claim terminal success"));}
    Ok((outcome,r.object_id))
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptManifest {schema_version:u32,profile:String,source:ObjectRef,package:ObjectRef,prepared:ObjectRef,result:Option<ObjectRef>,captures:Vec<ObjectRef>,context:ConsumedContext,outcome:core::Outcome,object_id_sha256:Option<String>}
pub struct ProvisioningReport {observation:core::Observation,object_id_sha256:Option<String>,owner_binding:Option<String>}
impl ProvisioningReport {pub fn observation_id(&self)->&str{&self.observation.observation_id}pub fn outcome(&self)->core::Outcome{self.observation.outcome}pub fn object_id_sha256(&self)->Option<&str>{self.object_id_sha256.as_deref()}}
#[cfg(all(test,feature="activation-test-fixtures"))]
pub(crate) fn inert_store_fixture_report(observation:core::Observation)->ProvisioningReport{ProvisioningReport{observation,object_id_sha256:None,owner_binding:None}}
pub(crate) struct VerifiedProvisioningReceipt {observation:core::Observation}
impl VerifiedProvisioningReceipt {pub(crate) fn into_observation(self)->core::Observation{self.observation}}
pub(crate) struct VerifiedImageRead {data:core::ImageReadData}
impl VerifiedImageRead {pub(crate) fn into_data(self)->core::ImageReadData{self.data}}
pub struct PreparedImageRead {prepared:PreparedProvisioning}
impl PreparedImageRead {pub fn read_id(&self)->&str{&self.prepared.read.as_ref().unwrap().data.read_id}}
pub struct ImageReadPermit {prepared:PreparedProvisioning,end:Instant}
pub enum ImageReadAdmission {Retained(crate::Receipt),Fresh {receipt:crate::Receipt,permit:ImageReadPermit}}
impl ImageReadPermit {pub fn send(self)->Result<ProvisioningReport,LabError>{self.prepared.invoke_read(self.end)}}

fn control_body(raw:&[u8])->Result<&[u8],LabError>{if raw.len()<4||raw.len()>CONTROL+4||u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize!=raw.len()-4{return Err(refused("retained provisioning frame bound"));}Ok(&raw[4..])}
fn retained_phases(archives:&ArchiveStore,m:&ReceiptManifest,source:&SourceOriginal,c:&SidecarConfig)->Result<(),LabError>{
    retained_phase_sequence(archives,m,source,c,"invoke")
}
fn retained_phase_sequence(archives:&ArchiveStore,m:&ReceiptManifest,source:&SourceOriginal,c:&SidecarConfig,last:&str)->Result<(),LabError>{
    if m.captures.len()!=3{return Err(refused("retained provisioning phase count"));}
    let (owner,sdk)=c.systemd.provisioning_units()?;retained_launch(&owner,&source.daemon)?;retained_launch(&sdk,&source.sidecar)?;
    for (index,pin) in m.captures.iter().enumerate(){
        let cap:Capture=decode(&exact(archives,pin,CONTROL)?,CONTROL)?;let request=exact(archives,&cap.request,CONTROL+4)?;let response=exact(archives,&cap.response,CONTROL+4)?;
        let q:Request=decode(control_body(&request)?,CONTROL)?;let r:Reply=decode(control_body(&response)?,CONTROL)?;
        let phase=["identity","prepare",last][index];let private=match index{0=>None,1=>Some(&m.prepared),_=>m.result.as_ref()};let count=u32::from(private.is_some());
        if cap.schema_version!=1||cap.profile!="rust_owned_provisioning_exchange_v1"||cap.source!=m.source||cap.private_result.as_ref()!=private||cap.sent_bytes!=request.len() as u64||cap.io_outcome!="ResponseComplete"||cap.observed_monotonic_ns.is_none_or(|n|n>=q.deadline_monotonic_ns)||cap.descriptor_count!=count||cap.descriptor_body_retained!=(count==1)
            ||q.schema_version!=1||q.profile!="rust_modal_provisioning_ipc_v1"||q.phase!=phase||q.exchange_nonce!=m.context.exchange_nonce||q.config_sha256!=source.sidecar_config.sha256
            ||r.schema_version!=1||r.profile!="rust_modal_provisioning_result_ipc_v1"||r.phase!=phase||r.exchange_nonce!=q.exchange_nonce||r.config_sha256!=q.config_sha256||r.source_sha256!=c.rpc.source_sha256||r.private_result.as_ref()!=private||r.process.pid!=source.sidecar.main_pid as i32||r.process.uid!=11002||r.process.gid!=11001{return Err(refused("retained provisioning phase/source original differs"));}
        if index==0 {if q.input_package.is_some()||q.preparation_sha256.is_some()||q.context.is_some()||r.state!="identity_observed"||r.preparation_sha256.is_some()||r.prepared_proto_sha256.is_some()||r.input_package_sha256.is_some(){return Err(refused("retained identity phase differs"));}}
        else if index==1 {if q.input_package.as_ref()!=Some(&m.package)||q.preparation_sha256.is_some()||q.context.is_some()||r.state!="prepared"||r.preparation_sha256.as_deref()!=Some(m.prepared.sha256.as_str())||r.prepared_proto_sha256.as_deref()!=Some(m.context.prepared_proto_sha256.as_str())||r.input_package_sha256.as_deref()!=Some(m.package.sha256.as_str()){return Err(refused("retained preparation phase differs"));}}
        else if q.input_package.is_some()||q.preparation_sha256.as_deref()!=Some(m.prepared.sha256.as_str())||q.context.as_ref().is_none_or(|v|encode(v).ok()!=encode(&m.context).ok())||q.deadline_monotonic_ns!=m.context.deadline_monotonic_ns||r.state!="result"||r.preparation_sha256.as_deref()!=Some(m.prepared.sha256.as_str())||r.prepared_proto_sha256.as_deref()!=Some(m.context.prepared_proto_sha256.as_str())||r.input_package_sha256.as_deref()!=Some(m.package.sha256.as_str()){return Err(refused("retained invocation phase differs"));}
    }Ok(())
}
fn original_image(archives:&ArchiveStore,original:core::Observation,sender:&ProvisioningSender)->Result<(core::Observation,ReceiptManifest,PrivateResult,Vec<u8>,Vec<u8>),LabError>{
    if original.read_id.is_some()||original.outcome!=core::Outcome::Uncertain{return Err(refused("image read requires original pending create ACK"));}
    let manifest:ReceiptManifest=decode(&exact(archives,&original.receipt,CONTROL)?,CONTROL)?;
    let source:SourceOriginal=decode(&exact(archives,&manifest.source,8*1024*1024)?,8*1024*1024)?;
    let current:SourceOriginal=decode(&sender.source_original,8*1024*1024)?;
    if manifest.schema_version!=1||manifest.profile!="rust_owned_provisioning_receipt_v1"||manifest.captures.is_empty()||source.schema_version!=1||source.profile!="rust_owned_provisioning_source_v1"||source.runtime.sha256!=current.runtime.sha256||source.selector.sha256!=current.selector.sha256||source.sidecar_config.sha256!=current.sidecar_config.sha256{return Err(refused("retained image source requires same frozen release or qualified compatibility"));}
    let raw=exact(archives,manifest.result.as_ref().ok_or_else(||refused("original image ACK absent"))?,RESULT)?;
    let result:PrivateResult=decode(&raw,RESULT)?;let prepared:PreparedOriginal=decode(&exact(archives,&manifest.prepared,PACKAGE)?,PACKAGE)?;let proto=prepared.prepared_proto.bytes(512*1024)?;
    let input:InputPackage=decode(&exact(archives,&manifest.package,PACKAGE)?,PACKAGE)?;let instrument_raw=STANDARD.decode(input.instrument_base64).map_err(|_|refused("retained image instrument base64"))?;let instrument:core::Instrument=decode(&instrument_raw,PACKAGE)?;
    checked_result(&raw,&manifest.context,&instrument,&proto,&sender.config.rpc)?;
    if manifest.context.execution_id!=original.execution_id||manifest.context.attempt_id!=original.attempt_id||manifest.context.worker_id!=original.worker_id||manifest.context.consumption_command_id!=original.consumption_command_id||manifest.context.request_sha256!=original.request_sha256||manifest.context.enrollment_id!=original.enrollment_id||result.operation!="image_build_import"||result.state!="image_accepted"||result.reason!="pending"||result.outcome!="uncertain"||result.provider_status!=Some(0)||result.terminal||instrument.purpose.operation!=core::Operation::ImageBuildImport{return Err(refused("retained image ACK is not exact pending input"));}
    identity_originals(&result.private_original,&sender.config.rpc)?;
    let Stage::Unary(op)=&result.private_original.operation else{return Err(refused("retained image operation absent"));};
    let image_id=result.object_id.as_deref().ok_or_else(||refused("retained image ID absent"))?;
    if op.method!="ImageGetOrCreate"||!op.rpc_entered||op.request.bytes(512*1024)?!=proto||op.response.as_ref().ok_or_else(||refused("retained image response absent"))?.bytes(1024*1024)?.is_empty()||!image_id.starts_with("im-")||image_id.len()<=3{return Err(refused("retained image raw ACK differs"));}
    retained_phases(archives,&manifest,&source,&sender.config)?;
    Ok((original,manifest,result,raw,instrument_raw))
}
impl ProvisioningSender {
    /// Explicit collection preparation. Paused/expired/grant-revoked original
    /// work is read from retained authenticated custody; no mutation is rebuilt.
    pub fn prepare_image_read(self:&Arc<Self>,snapshot:ImageReadPreparationSnapshot)->Result<PreparedImageRead,LabError>{
        self.check()?;let ImageReadPreparationSnapshot{artifacts,archives,generation,original,execution,attempt,enrolled,read_id,last_entry_id}=snapshot;
        let (observation,manifest,result,raw,instrument_raw)=original_image(&archives,original,self)?;
        let allowance=enrolled.document.image_read_allowance.as_ref().ok_or_else(||refused("original image policy grants no read tail"))?;
        if allowance.maximum_response_bytes!=RESULT as u64||attempt.status!=ex::AttemptStatus::StartConsumed||execution.request_sha256!=observation.request_sha256||manifest.context.authority_generation!=generation{return Err(refused("image read original effect/allocation differs"));}
        let instrument:core::Instrument=decode(&instrument_raw,PACKAGE)?;let request_raw=artifacts.read(&execution.request_sha256).map_err(storage)?;
        let package_raw=encode(&InputPackage{schema_version:1,profile:"rust_modal_provisioning_inputs_v1".into(),instrument_base64:STANDARD.encode(&instrument_raw),request_base64:STANDARD.encode(&request_raw),context_files:None,registry_secret:None,credential:None,original_result:Some(RawObject::new(&raw)),last_entry_id})?;
        if package_raw.len()>RESULT{return Err(refused("retained image read package bound"));}let package=retain(&archives,&package_raw)?;let source=retain(&archives,&self.source_original)?;
        let end=Instant::now()+Duration::from_secs(allowance.maximum_timeout_seconds as u64);let absolute=deadline(end)?;let nonce=nonce()?;
        #[cfg(not(target_os="linux"))]{let _=(package,source,absolute,nonce);return Err(refused("provisioning image reads require Linux"));}
        #[cfg(target_os="linux")]{
            let socket=crate::modal_sidecar::Socket::connect(&self.config.socket_path,absolute).map_err(|_|refused("image read socket unavailable"))?;self.peer(&socket)?;
            let identity=Request{schema_version:1,profile:"rust_modal_provisioning_ipc_v1".into(),phase:"identity".into(),exchange_nonce:nonce.clone(),deadline_monotonic_ns:absolute,config_sha256:self.sidecar_config_sha256.clone(),input_package:None,preparation_sha256:None,context:None};
            let round=self.round(&socket,&identity,None,&archives,&source,false)?;if !round.valid||round.reply.is_none_or(|r|r.state!="identity_observed"||r.private_result.is_some()){return Err(refused("image read identity refused"));}let identity_capture=round.capture;
            let prepare=Request{phase:"prepare".into(),input_package:Some(package.clone()),..identity};let fd=sealed(&package_raw)?;let round=self.round(&socket,&prepare,Some(fd.as_fd()),&archives,&source,false)?;
            if !round.valid{return Err(refused("image read preparation transport refused"));}let reply=round.reply.ok_or_else(||refused("image read preparation absent"))?;let prepared=round.body_ref.ok_or_else(||refused("image read preparation original absent"))?;
            let original:PreparedOriginal=decode(round.body.as_deref().ok_or_else(||refused("image read prepared body absent"))?,PACKAGE)?;let proto=original.prepared_proto.bytes(65536)?;
            if reply.state!="prepared"||reply.preparation_sha256.as_deref()!=Some(prepared.sha256.as_str())||reply.prepared_proto_sha256.as_deref()!=Some(hash(&proto).as_str())||original.schema_version!=1||original.profile!="rust_modal_provisioning_prepared_v1"||original.config_sha256!=self.sidecar_config_sha256||original.input_package_sha256!=package.sha256||original.instrument_sha256!=execution.instrument_sha256||original.request_sha256!=execution.request_sha256{return Err(refused("image read preparation joins differ"));}
            let data=core::ImageReadData{read_id,execution_id:execution.execution_id.clone(),attempt_id:attempt.attempt_id.clone(),worker_id:observation.worker_id,consumption_command_id:observation.consumption_command_id,request_sha256:execution.request_sha256.clone(),enrollment_id:observation.enrollment_id,original_observation_id:observation.observation_id,original_receipt:observation.receipt,maximum_response_bytes:allowance.maximum_response_bytes,timeout_seconds:allowance.maximum_timeout_seconds,observation_id:None};
            let read=ReadBinding{data,original_context:manifest.context,original_result_sha256:hash(&raw),original_proto_sha256:result.private_original.context.prepared_proto_sha256,image_id:result.object_id.unwrap()};
            Ok(PreparedImageRead{prepared:PreparedProvisioning{guard:None,sender:self.clone(),socket,archives,nonce,package,prepared,proto,instrument,instrument_sha256:execution.instrument_sha256,request_sha256:execution.request_sha256,execution_id:execution.execution_id,attempt_id:attempt.attempt_id,preparation_deadline:end,wire_deadline_ns:absolute,read:Some(read),phase_captures:vec![identity_capture,round.capture]}})
        }
    }
}
impl Store {
    pub fn image_read_precondition_keys(&self,attempt_id:&str,read_id:&str)->Result<Vec<String>,LabError>{let (_,a)=ex::attempt(&SqlReader(&self.connection),attempt_id)?;let (_,e)=ex::execution(&SqlReader(&self.connection),&a.execution_id)?;Ok(vec![format!("attempt:{attempt_id}"),format!("execution:{}",e.execution_id),format!("budget:{}",e.budget_id),format!("reserved_paid_read_usage:{}",e.execution_id),format!("reserved_paid_image_read:{read_id}")])}
    /// Debits count/bytes before the separate SDK wait. Retained receipt returns
    /// no owning read permit, even when given another freshly prepared socket.
    pub fn consume_image_read(&mut self,command:&lab_core::Envelope,prepared:PreparedImageRead)->Result<ImageReadAdmission,LabError>{
        let admission=self.reserved_paid_admission(command)?;if let reserved_paid::Admission::Retained(r)=admission{return Ok(ImageReadAdmission::Retained(r));}
        let reserved_paid::Admission::Pending(snapshot)=admission else{unreachable!()};let p=prepared.prepared;let read=p.read.as_ref().ok_or_else(||refused("typed image read preparation absent"))?;
        if Instant::now()>=p.preparation_deadline||p.archives.root()!=self.private_archives.root(){return Err(refused("image read preparation expired or different Store"));}
        let proof=VerifiedImageRead{data:read.data.clone()};let verified=snapshot.verify_image_read(proof)?;let end=p.preparation_deadline;
        let receipt=self.execute_reserved_paid(verified)?;Ok(ImageReadAdmission::Fresh{receipt,permit:ImageReadPermit{prepared:p,end}})
    }
    pub fn registry_secret_reference(&self,observation_id:&str)->Result<RegistrySecretReference,LabError>{self.capture_provisioning_object(observation_id)?.registry_secret()}
    pub fn provisioning_app_reference(&self,observation_id:&str)->Result<ProvisioningAppReference,LabError>{self.capture_provisioning_object(observation_id)?.app_reference()}
}
impl ProvisioningObjectSnapshot {
    fn verified(&self)->Result<(core::Instrument,core::Request,String),LabError>{
        let o=&self.observation;if o.outcome!=core::Outcome::Completed||o.read_id.is_some(){return Err(refused("provisioning object requires authenticated completion"));}
        let manifest:ReceiptManifest=decode(&exact(&self.archives,&o.receipt,CONTROL)?,CONTROL)?;let source:SourceOriginal=decode(&exact(&self.archives,&manifest.source,8*1024*1024)?,8*1024*1024)?;let sidecar:SidecarConfig=decode(&source.sidecar_config.bytes(PACKAGE)?,PACKAGE)?;
        verify_cost_source_original(&encode(&source)?,&hash(&encode(&sidecar.rpc)?),&sidecar.rpc.account_reference,&sidecar.rpc.expected_workspace_id,&sidecar.rpc.expected_client_reference_sha256,&sidecar.rpc.base_repository_digest,&sidecar.rpc.context_sha256)?;retained_phases(&self.archives,&manifest,&source,&sidecar)?;
        let input:InputPackage=decode(&exact(&self.archives,&manifest.package,PACKAGE)?,PACKAGE)?;let i_raw=STANDARD.decode(input.instrument_base64).map_err(|_|refused("object instrument base64"))?;let i:core::Instrument=decode(&i_raw,PACKAGE)?;let q_raw=STANDARD.decode(input.request_base64).map_err(|_|refused("object request base64"))?;let q:core::Request=decode(&q_raw,PACKAGE)?;core::validate_request(&i,&q_raw)?;
        let prepared:PreparedOriginal=decode(&exact(&self.archives,&manifest.prepared,PACKAGE)?,PACKAGE)?;let proto=prepared.prepared_proto.bytes(512*1024)?;let raw=exact(&self.archives,manifest.result.as_ref().ok_or_else(||refused("object response absent"))?,RESULT)?;let (outcome,id)=checked_result(&raw,&manifest.context,&i,&proto,&sidecar.rpc)?;
        if outcome!=core::Outcome::Completed||manifest.outcome!=outcome||manifest.context.execution_id!=o.execution_id||manifest.context.attempt_id!=o.attempt_id||manifest.context.worker_id!=o.worker_id||manifest.context.consumption_command_id!=o.consumption_command_id||manifest.context.request_sha256!=o.request_sha256||manifest.context.enrollment_id!=o.enrollment_id||prepared.instrument_sha256!=hash(&i_raw)||prepared.request_sha256!=hash(&q_raw){return Err(refused("provisioning object original attribution differs"));}Ok((i,q,id.ok_or_else(||refused("provisioning object ID absent"))?))
    }
    pub fn registry_secret(self)->Result<RegistrySecretReference,LabError>{let (i,q,id)=self.verified()?;let core::Declaration::RegistrySecretEnroll{app_id,registry_domain,expires_unix_seconds,..}=q.declaration else{return Err(refused("registry completion purpose differs"));};if i.purpose.operation!=core::Operation::RegistrySecretEnroll{return Err(refused("registry completion operation differs"));}Ok(RegistrySecretReference{data:RegistrySecretData{enrollment_sha256:self.observation.enrollment_id,app_id,secret_id:id,registry_domain,expires_unix_seconds}})}
    /// Read-only trusted metadata for private next-literal preparation. The
    /// reference has no serializer, source constructor or spending capability.
    pub fn app_reference(self)->Result<ProvisioningAppReference,LabError>{let (i,q,id)=self.verified()?;if i.purpose.operation!=core::Operation::AppCreate||!matches!(q.declaration,core::Declaration::AppCreate{..}){return Err(refused("app reference purpose differs"));}Ok(ProvisioningAppReference{app_id:id,observation_id:self.observation.observation_id,enrollment_id:self.observation.enrollment_id})}
}
impl PreparedProvisioning {
    fn invoke_read(mut self,end:Instant)->Result<ProvisioningReport,LabError>{
        let read=self.read.take().ok_or_else(||refused("move-only image read permit absent"))?;
        let absolute=deadline(end.min(self.preparation_deadline))?.min(self.wire_deadline_ns);let mut context=read.original_context.clone();
        context.prepared_proto_sha256=hash(&self.proto);context.exchange_nonce=self.nonce.clone();context.deadline_monotonic_ns=absolute;
        let source=retain(&self.archives,&self.sender.source_original)?;let mut outcome=core::Outcome::Uncertain;let mut result=None;let mut object:Option<String>=None;let mut captures=self.phase_captures;
        #[cfg(target_os="linux")]{
            let q=Request{schema_version:1,profile:"rust_modal_provisioning_ipc_v1".into(),phase:"observe".into(),exchange_nonce:self.nonce,deadline_monotonic_ns:absolute,config_sha256:self.sender.sidecar_config_sha256.clone(),input_package:None,preparation_sha256:Some(self.prepared.sha256.clone()),context:Some(context.clone())};
            if let Ok(round)=self.sender.round(&self.socket,&q,None,&self.archives,&source,true){captures.push(round.capture);result=round.body_ref;if round.valid{if let (Some(reply),Some(raw))=(round.reply,round.body){
                if reply.state=="result"&&reply.input_package_sha256.as_deref()==Some(self.package.sha256.as_str())&&reply.preparation_sha256.as_deref()==Some(self.prepared.sha256.as_str())&&reply.prepared_proto_sha256.as_deref()==Some(context.prepared_proto_sha256.as_str()){
                    if let Ok((known,id))=checked_read_result(&raw,&context,&self.proto,&self.instrument,&self.sender.config.rpc,&read){outcome=known;object=id;}
                }
            }}}
        }
        let object_id_sha256=object.as_ref().map(|v|hash(v.as_bytes()));let receipt=retain(&self.archives,&encode(&ReceiptManifest{schema_version:1,profile:"rust_owned_provisioning_receipt_v1".into(),source,package:self.package,prepared:self.prepared,result,captures,context:context.clone(),outcome,object_id_sha256:object_id_sha256.clone()})?)?;
        Ok(ProvisioningReport{observation:core::Observation{observation_id:format!("provisioning-{}",&context.exchange_nonce[..32]),execution_id:context.execution_id,attempt_id:context.attempt_id,worker_id:context.worker_id,consumption_command_id:context.consumption_command_id,request_sha256:context.request_sha256,enrollment_id:context.enrollment_id,receipt,outcome,read_id:Some(read.data.read_id)},object_id_sha256,owner_binding:None})
    }
    pub(crate) fn invoke(self,ticket:StartTicket,request:Vec<u8>,instrument:core::Instrument,end:Instant)->Result<ProvisioningReport,LabError>{
        let execution:ex::ExecutionData=serde_json::from_value(ticket.execution.data.clone()).map_err(storage)?;
        if self.read.is_some()||ticket.attempt_id!=self.attempt_id||execution.execution_id!=self.execution_id||hash(&request)!=self.request_sha256||execution.request_sha256!=self.request_sha256||execution.instrument_sha256!=self.instrument_sha256||instrument!=self.instrument||execution.provisioning.as_ref()!=Some(&instrument.purpose)||Instant::now()>=self.preparation_deadline{return Err(refused("provisioning fresh permit/preparation differs"));}
        let absolute=deadline(end.min(self.preparation_deadline))?.min(self.wire_deadline_ns);let context=ConsumedContext{authority_generation:ticket.authority_generation,execution_id:execution.execution_id.clone(),attempt_id:ticket.attempt_id.clone(),worker_id:ticket.worker_id.clone(),consumption_command_id:ticket.consumption_command_id.clone(),consumption_sequence:ticket.consumption_sequence,request_sha256:self.request_sha256.clone(),instrument_sha256:self.instrument_sha256.clone(),enrollment_id:instrument.purpose.enrollment_id.clone(),prepared_proto_sha256:hash(&self.proto),exchange_nonce:self.nonce.clone(),deadline_monotonic_ns:absolute};
        let source=retain(&self.archives,&self.sender.source_original)?;let mut outcome=core::Outcome::Uncertain;let mut result=None;let mut object:Option<String>=None;let mut captures=self.phase_captures;
        #[cfg(target_os="linux")]
        if self.guard.as_ref().is_none_or(|g|g.current().is_ok()){let q=Request{schema_version:1,profile:"rust_modal_provisioning_ipc_v1".into(),phase:"invoke".into(),exchange_nonce:self.nonce,deadline_monotonic_ns:absolute,config_sha256:self.sender.sidecar_config_sha256.clone(),input_package:None,preparation_sha256:Some(self.prepared.sha256.clone()),context:Some(context.clone())};
            if let Ok(round)=self.sender.round(&self.socket,&q,None,&self.archives,&source,true){captures.push(round.capture);result=round.body_ref;if round.valid{if let (Some(reply),Some(raw))=(round.reply,round.body){if reply.state=="result"&&reply.input_package_sha256.as_deref()==Some(self.package.sha256.as_str())&&reply.preparation_sha256.as_deref()==Some(self.prepared.sha256.as_str())&&reply.prepared_proto_sha256.as_deref()==Some(context.prepared_proto_sha256.as_str()){if let Ok((known,id))=checked_result(&raw,&context,&instrument,&self.proto,&self.sender.config.rpc){outcome=known;object=id;}}}}}
        }
        let object_id_sha256=object.as_ref().map(|v|hash(v.as_bytes()));let receipt=retain(&self.archives,&encode(&ReceiptManifest{schema_version:1,profile:"rust_owned_provisioning_receipt_v1".into(),source,package:self.package,prepared:self.prepared,result,captures,context:context.clone(),outcome,object_id_sha256:object_id_sha256.clone()})?)?;
        Ok(ProvisioningReport{observation:core::Observation{observation_id:format!("provisioning-{}",&context.exchange_nonce[..32]),execution_id:context.execution_id,attempt_id:context.attempt_id,worker_id:context.worker_id,consumption_command_id:context.consumption_command_id,request_sha256:context.request_sha256,enrollment_id:context.enrollment_id,receipt,outcome,read_id:None},object_id_sha256,owner_binding:None})
    }
}
fn checked_read_result(raw:&[u8],context:&ConsumedContext,proto:&[u8],i:&core::Instrument,c:&RpcConfig,read:&ReadBinding)->Result<(core::Outcome,Option<String>),LabError>{
    let r:PrivateResult=decode(raw,RESULT)?;let o=&r.private_original;
    let mut original_consumption=serde_json::to_value(&read.original_context).map_err(storage)?;let map=original_consumption.as_object_mut().ok_or_else(||refused("image consumption projection"))?;
    for k in ["prepared_proto_sha256","exchange_nonce","deadline_monotonic_ns"]{map.remove(k);}
    let prior=serde_json::json!({"image_id":read.image_id,"original_prepared_proto_sha256":read.original_proto_sha256,"original_result_sha256":read.original_result_sha256,"consumption":original_consumption});
    if r.schema_version!=1||r.profile!="rust_modal_provisioning_result_v1"||r.operation!="image_observe"||r.origin_authenticated||r.financial_bound||r.settled||o.schema_version!=1||o.profile!="rust_modal_provisioning_original_v1"||o.config_sha256!=i.purpose.sender_config_sha256||encode(&o.context)?!=encode(context)?||o.sdk_version!="1.4.2"||o.proto_sha256!=PROTO||o.source_sha256.as_ref()!=Some(&c.source_sha256)||o.prior_image.as_ref()!=Some(&prior)||o.completed_monotonic_ns>=context.deadline_monotonic_ns{return Err(refused("image read SDK source/original ACK differs"));}
    let outcome=match r.outcome.as_str(){"completed"=>core::Outcome::Completed,"failed"=>core::Outcome::Failed,"uncertain"|"refused"=>core::Outcome::Uncertain,_=>return Err(refused("image read outcome enum"))};
    if matches!(outcome,core::Outcome::Completed|core::Outcome::Failed){
        identity_originals(o,c)?;let Stage::Stream(s)=&o.operation else{return Err(refused("image read stream original absent"));};
        if !r.terminal||r.state!=r.outcome||r.reason!="response_received"||r.object_id.as_deref()!=Some(read.image_id.as_str())||s.method!="ImageJoinStreaming"||!s.rpc_entered||!s.stream_complete||s.request.bytes(65536)?!=proto||s.responses.is_empty()||s.responses.len()>64||s.provider_status!=r.provider_status||s.last_entry_id.as_ref().is_some_and(|s|s.len()>256){return Err(refused("image read terminal stream differs"));}
        let mut total=0usize;for response in &s.responses {total=total.checked_add(response.bytes(i.maximum_response_bytes as usize)?.len()).ok_or_else(||refused("image stream bytes overflow"))?;}if total>8*1024*1024{return Err(refused("image stream bytes bound"));}
        if outcome==core::Outcome::Completed&&r.provider_status!=Some(1)||outcome==core::Outcome::Failed&&!matches!(r.provider_status,Some(2|3|4)){return Err(refused("image read native terminal status differs"));}
    }else if r.terminal{return Err(refused("unknown image read cannot claim terminal completion"));}
    Ok((outcome,r.object_id))
}
impl Store {
    /// Comparison metadata only. A caller-computed ID grants no effect or
    /// completion authority; bind_provisioning_report checks actual Store source.
    pub fn provisioning_observation_id(receipt:&crate::Receipt)->Result<String,LabError>{Ok(format!("provobs-{}",hash(&encode(&serde_json::json!({"schema_version":1,"profile":"rust_provisioning_owner_observation_v1","source_command_id":receipt.command_id,"source_request_hash":receipt.request_hash,"source_sequence":receipt.sequence,"source_head":receipt.head}))?)))}
    fn provisioning_source_receipt(&self,command_id:&str)->Result<(crate::Receipt,lab_core::Envelope),LabError>{
        let receipt=self.receipt(command_id)?.ok_or_else(||refused("provisioning source receipt absent"))?;
        let raw:String=self.connection.query_row("SELECT event_json FROM events WHERE command_id=?1",[command_id],|r|r.get(0)).optional().map_err(storage)?.ok_or_else(||refused("provisioning source command absent"))?;
        let event:crate::Event=serde_json::from_value(lab_core::decode_record_json(raw.as_bytes())?).map_err(storage)?;
        if event.command.command_id!=command_id||event.sequence!=receipt.sequence||lab_core::request_hash(&event.command)?!=receipt.request_hash||crate::event_hash(raw.as_bytes())!=receipt.head{return Err(refused("provisioning source receipt attribution differs"));}Ok((receipt,event.command))
    }
    pub fn bind_provisioning_report(&self,source_command_id:&str,mut report:ProvisioningReport)->Result<ProvisioningReport,LabError>{
        let (receipt,command)=self.provisioning_source_receipt(source_command_id)?;let binding=hash(&encode(&receipt)?);
        if report.owner_binding.as_ref().is_some_and(|b|b!=&binding){return Err(refused("provisioning report is bound to a different receipt"));}
        let o=&report.observation;let (_,attempt)=ex::attempt(&SqlReader(&self.connection),&o.attempt_id)?;let (_,execution)=ex::execution(&SqlReader(&self.connection),&o.execution_id)?;
        if execution.current_attempt_id!=o.attempt_id||attempt.execution_id!=o.execution_id||attempt.worker_id.as_deref()!=Some(o.worker_id.as_str())||attempt.consumption_command_id.as_deref()!=Some(o.consumption_command_id.as_str())||execution.request_sha256!=o.request_sha256||execution.provisioning.as_ref().is_none_or(|p|p.enrollment_id!=o.enrollment_id){return Err(refused("provisioning report/actual attempt context differs"));}
        if let Some(read_id)=&o.read_id {let row=self.entity(&format!("reserved_paid_image_read:{read_id}"))?.ok_or_else(||refused("provisioning read correlation absent"))?;let read:core::ImageReadData=serde_json::from_value(row.data).map_err(storage)?;
            if command.command_type!="reserved_paid.image_read_admit"||command.payload.get("read_id").and_then(serde_json::Value::as_str)!=Some(read_id.as_str())||command.payload.get("attempt_id").and_then(serde_json::Value::as_str)!=Some(o.attempt_id.as_str())||read.execution_id!=o.execution_id||read.attempt_id!=o.attempt_id||read.worker_id!=o.worker_id||read.consumption_command_id!=o.consumption_command_id||read.request_sha256!=o.request_sha256||read.enrollment_id!=o.enrollment_id{return Err(refused("provisioning report/read receipt differs"));}
        }else if command.command_type!="attempt.consume_start"||source_command_id!=o.consumption_command_id||command.payload.get("attempt_id").and_then(serde_json::Value::as_str)!=Some(o.attempt_id.as_str())||command.payload.get("worker_id").and_then(serde_json::Value::as_str)!=Some(o.worker_id.as_str()){return Err(refused("provisioning report/consumption receipt differs"));}
        report.observation.observation_id=Self::provisioning_observation_id(&receipt)?;report.owner_binding=Some(binding);Ok(report)
    }
    pub fn provisioning_collection_command(&self,source_command_id:&str,report:&ProvisioningReport)->Result<lab_core::Envelope,LabError>{
        let (source,_)=self.provisioning_source_receipt(source_command_id)?;let binding=hash(&encode(&source)?);let o=&report.observation;
        if report.owner_binding.as_deref()!=Some(binding.as_str())||o.observation_id!=Self::provisioning_observation_id(&source)?{return Err(refused("provisioning collection requires bound report"));}
        let (_,e)=ex::execution(&SqlReader(&self.connection),&o.execution_id)?;let mut keys=vec![format!("attempt:{}",o.attempt_id),format!("execution:{}",o.execution_id),format!("budget:{}",e.budget_id),"resource_capacity:cpu".into(),format!("worker:{}",o.worker_id),format!("reserved_paid_observation:{}",o.observation_id)];if let Some(id)=&o.read_id{keys.push(format!("reserved_paid_image_read:{id}"));}
        let id=hash(&encode(&serde_json::json!({"schema_version":1,"profile":"rust_provisioning_owner_collection_v1","source_command_id":source_command_id,"source_request_hash":source.request_hash,"observation_id":o.observation_id}))?);
        Ok(lab_core::Envelope{schema_version:2,command_id:format!("provcollect-{id}"),expected_head:None,preconditions:keys.into_iter().map(|k|{let version=self.entity(&k)?.map_or(0,|e|e.version);Ok((k,version))}).collect::<Result<_,LabError>>()?,command_type:"reserved_paid.observe".into(),payload:serde_json::json!({"attempt_id":o.attempt_id,"observation_id":o.observation_id})})
    }
    /// Cleanup authorization for an already committed candidate. It checks the
    /// exact receipt/request and original source binding before RAM lease drop;
    /// this never reconstructs an SDK/read permit or accepts a raw proof.
    pub fn verify_provisioning_collection_receipt(&self,command:&lab_core::Envelope,source_command_id:&str,report:&ProvisioningReport)->Result<crate::Receipt,LabError>{
        let receipt=self.receipt(&command.command_id)?.ok_or_else(||refused("provisioning collection receipt absent"))?;
        if receipt.request_hash!=lab_core::request_hash(command)?||command.command_type!="reserved_paid.observe"{return Err(refused("provisioning collection request identity differs"));}
        let (source,_)=self.provisioning_source_receipt(source_command_id)?;let binding=hash(&encode(&source)?);let o=&report.observation;
        if report.owner_binding.as_deref()!=Some(binding.as_str())||o.observation_id!=Self::provisioning_observation_id(&source)?||command.payload!=serde_json::json!({"attempt_id":o.attempt_id,"observation_id":o.observation_id})||core::observation(&SqlReader(&self.connection),&o.observation_id)?!=*o{return Err(refused("provisioning retained collection/source differs"));}Ok(receipt)
    }
    /// Opaque native report only; raw Python bytes/JSON and safe projections
    /// cannot enter this constructor. Collection remains available when paused.
    pub fn record_provisioning_report(&mut self,command:&lab_core::Envelope,report:&ProvisioningReport)->Result<crate::Receipt,LabError>{
        let receipt=VerifiedProvisioningReceipt{observation:report.observation.clone()};
        match self.reserved_paid_admission(command)? {reserved_paid::Admission::Retained(r)=>Ok(r),reserved_paid::Admission::Pending(s)=>self.execute_reserved_paid(s.verify_observation(reserved_paid::owned_native(receipt))?) }
    }
}

#[cfg(all(test,target_os="linux"))]
#[path="provisioning_tests.rs"]
mod tests;
