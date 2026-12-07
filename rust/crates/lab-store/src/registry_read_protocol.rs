//! Closed read-actor comparison records only. No source/permission issuer,
//! socket, clock, Store, fresh receipt, permit or publication authority lives
//! here. The future qualified native factory must authenticate all inputs.
use crate::registry_protocol as p;
use lab_core::{admin_registry as ar, canonical_artifact_record_bytes_v1, canonical_record_bytes,
    decode_artifact_record_json_v1, decode_record_json, remote::ObjectRef, validate_digest, validate_id, LabError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const PROFILE:&str="registry_publication_read_channel_v1";
pub(crate) const SELECTION_PATH:&str="/etc/research-lab/admin-registry-read-worker-v1.json";
pub(crate) const FRAME_MAX:usize=4*1024*1024;
pub(crate) const MANIFEST_MAX:usize=1024*1024;
const HEADER_MAX:usize=16384;
const REQUEST_TOTAL:usize=32768;
const ORIGINALS:[&str;5]=["ACCEPTED.json","FAILURE.json","PREPARED.json","PRIVATE_REPORT.json","WORKER_INTENT.json"];
fn refused()->LabError{LabError::Invalid("registry read protocol refused".into())}
fn need(v:bool)->Result<(),LabError>{if v{Ok(())}else{Err(refused())}}
fn hash(v:&[u8])->String{sagrada_lab::sha256(v)}
fn value(v:&impl Serialize)->Result<Value,LabError>{serde_json::to_value(v).map_err(|_|refused())}
fn record(v:&impl Serialize,max:usize)->Result<Vec<u8>,LabError>{
    let v=value(v)?;let raw=if max>MANIFEST_MAX{canonical_artifact_record_bytes_v1(&v)?}else{canonical_record_bytes(&v)?};
    need(!raw.is_empty()&&raw.len()<=max)?;Ok(raw)
}
fn parsed<T:Serialize+for<'a>Deserialize<'a>>(raw:&[u8],max:usize,nullable:&[&str])->Result<T,LabError>{
    need(!raw.is_empty()&&raw.len()<=max&&max<=FRAME_MAX)?;
    let v=if max>MANIFEST_MAX{decode_artifact_record_json_v1(raw)?}else{decode_record_json(raw)?};
    need(v.is_object()&&nullable.iter().all(|k|v.get(*k).is_some()))?;
    let out=serde_json::from_value(v).map_err(|_|refused())?;need(record(&out,max)?==raw)?;Ok(out)
}
fn reference(r:&ObjectRef,max:usize)->Result<(),LabError>{validate_digest(&r.sha256)?;need(r.size_bytes>0&&r.size_bytes<=max as u64)}
fn pin(v:&p::FilePin,max:u64)->Result<(),LabError>{v.validate(max)?;need(v.ino>0&&v.size>0)}
fn directory(v:&p::DirectoryPin,gid:u64,mode:u64)->Result<(),LabError>{v.validate()?;need(v.uid==0&&v.gid==gid&&v.mode==mode)}

#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub(crate) enum Kind{CollectOriginals,ReadImage}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadTarget{pub(crate) account_id:String,pub(crate) region:String,pub(crate) repository:String,
    pub(crate) manifest_digest:String,pub(crate) config_digest:String,pub(crate) expected_media_type:String}
impl ReadTarget{
    pub(crate) fn transfer_target(&self)->p::Target{p::Target{source_image_id:self.manifest_digest.clone(),manifest_digest:self.manifest_digest.clone(),
        config_digest:self.config_digest.clone(),destination:format!("{}.dkr.ecr.{}.amazonaws.com/{}:transfer-{}",self.account_id,self.region,self.repository,
            self.manifest_digest.strip_prefix("sha256:").unwrap_or("")),platform:"linux/amd64".into()}}
    fn validate(&self)->Result<(),LabError>{need(self.account_id==ar::ACCOUNT&&self.region==ar::REGION&&self.repository==ar::REPOSITORY
        &&["application/vnd.oci.image.manifest.v1+json","application/vnd.docker.distribution.manifest.v2+json"].contains(&self.expected_media_type.as_str()))?;
        self.transfer_target().validate()}
    fn core_target(&self)->ar::Target{ar::Target{account_id:self.account_id.clone(),region:self.region.clone(),repository:self.repository.clone(),
        platform:"linux/amd64".into(),local_image_id:self.manifest_digest.clone(),manifest_digest:self.manifest_digest.clone(),config_digest:self.config_digest.clone(),
        destination_tag:format!("transfer-{}",self.manifest_digest.strip_prefix("sha256:").unwrap_or(""))}}
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bounds{pub(crate) maximum_response_bytes:u64,pub(crate) timeout_seconds:u32,pub(crate) maximum_manifest_bytes:u64}
impl Bounds{
    fn validate(&self,kind:Kind)->Result<(),LabError>{
        // Core's existing 16MiB allowance remains unchanged. This actor profile
        // supports only its EXACT <=4MiB allocation, never a silent clamp.
        need((4096..=FRAME_MAX as u64).contains(&self.maximum_response_bytes)&&(1..=120).contains(&self.timeout_seconds)
            &&self.maximum_manifest_bytes<=MANIFEST_MAX as u64)?;
        if kind==Kind::CollectOriginals{need(self.maximum_manifest_bytes==0)}else{
            need(self.maximum_manifest_bytes>0&&self.maximum_manifest_bytes.div_ceil(3)*4+65536<=self.maximum_response_bytes)
        }
    }
    pub(crate) fn frame_body_limit(&self)->Result<usize,LabError>{
        need((4096..=FRAME_MAX as u64).contains(&self.maximum_response_bytes))?;Ok(self.maximum_response_bytes as usize-4)
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialSelection{pub(crate) role:String,pub(crate) principal_sha256:String,pub(crate) enrollment_sha256:String,
    pub(crate) holder_sha256:String,pub(crate) expiry_unix_seconds:u64}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DefinitionDocument{
    pub(crate) schema_version:u32,pub(crate) profile:String,pub(crate) kind:Kind,pub(crate) generation:String,
    pub(crate) native_owner_source_sha256:String,pub(crate) execution_id:String,pub(crate) attempt_id:String,pub(crate) worker_id:String,
    pub(crate) request_sha256:String,pub(crate) enrollment_id:String,pub(crate) start_consumption:p::Consumption,
    pub(crate) start_origin:ObjectRef,pub(crate) original_observation_id:String,pub(crate) original_receipt:ObjectRef,
    pub(crate) original_operation_id:String,pub(crate) original_selection_sha256:String,
    /// Original PUSH worker PREPARED.json BODY hash, not a native wrapper hash.
    pub(crate) preparation_sha256:String,pub(crate) target:ReadTarget,pub(crate) actor_release_sha256:String,
    pub(crate) credential_selection:Option<CredentialSelection>,pub(crate) bounds:Bounds,
}
pub(crate) struct ReadDefinition{document:DefinitionDocument,raw:Vec<u8>,read_id:String}
impl ReadDefinition{
    pub(crate) fn document(&self)->&DefinitionDocument{&self.document}
    pub(crate) fn raw(&self)->&[u8]{&self.raw}
    pub(crate) fn read_id(&self)->&str{&self.read_id}
    pub(crate) fn matches_original(&self,selected:&p::WorkerSelection,prepared:&p::PreparedFrame,consumed:&p::Consumption)->Result<(),LabError>{
        let d=&self.document;let c=prepared.context();
        need(d.original_operation_id==selected.document().operation_id&&d.original_selection_sha256==selected.sha256()
            &&prepared.selection_sha256()==selected.sha256()&&d.preparation_sha256==prepared.preparation_sha256()
            &&d.target.transfer_target()==*prepared.target()&&d.target.transfer_target()==selected.document().target.target()
            &&d.start_consumption==*consumed&&d.generation==c.generation&&d.execution_id==c.execution_id&&d.attempt_id==c.attempt_id
            &&d.worker_id==c.worker_id&&d.request_sha256==c.request_sha256&&d.enrollment_id==c.enrollment_id)?;
        c.validate_for(selected)
    }
    /// Comparison with a captured canonical read row, not admission/authority.
    pub(crate) fn matches_read_data(&self,r:&ar::ReadData)->Result<(),LabError>{let d=&self.document;
        need(r.read_id==self.read_id&&r.execution_id==d.execution_id&&r.attempt_id==d.attempt_id&&r.worker_id==d.worker_id
            &&r.consumption_command_id==d.start_consumption.command_id&&r.request_sha256==d.request_sha256&&r.enrollment_id==d.enrollment_id
            &&r.original_observation_id==d.original_observation_id&&r.original_receipt==d.original_receipt
            &&r.maximum_response_bytes==d.bounds.maximum_response_bytes&&r.timeout_seconds==d.bounds.timeout_seconds&&r.observation_id.is_none())}
}
pub(crate) fn parse_definition(raw:&[u8])->Result<ReadDefinition,LabError>{
    let d:DefinitionDocument=parsed(raw,REQUEST_TOTAL,&["credential_selection"])?;
    need(d.schema_version==1&&d.profile=="registry_read_operation_v1")?;
    for s in [&d.generation,&d.execution_id,&d.attempt_id,&d.worker_id,&d.original_observation_id]{validate_id(s)?;}
    for s in [&d.native_owner_source_sha256,&d.request_sha256,&d.enrollment_id,&d.original_operation_id,&d.original_selection_sha256,&d.preparation_sha256,&d.actor_release_sha256]{validate_digest(s)?;}
    d.start_consumption.validate()?;reference(&d.start_origin,FRAME_MAX)?;reference(&d.original_receipt,FRAME_MAX)?;d.target.validate()?;d.bounds.validate(d.kind)?;
    if let Some(c)=&d.credential_selection{
        let role=if d.kind==Kind::ReadImage{"registry-pull-password-v1"}else{"registry-original-scan-only-v1"};
        need(c.role==role&&c.expiry_unix_seconds>0)?;
        for s in [&c.principal_sha256,&c.enrollment_sha256,&c.holder_sha256]{validate_digest(s)?;}
    }else{need(d.kind==Kind::CollectOriginals)?;}
    Ok(ReadDefinition{document:d,raw:raw.to_vec(),read_id:hash(raw)})
}

#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct OriginalSelection{pub(crate) selection:p::FilePin,pub(crate) directory:p::DirectoryPin}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Directories{pub(crate) operation:p::DirectoryPin,pub(crate) socket:p::DirectoryPin,
    #[serde(default,skip_serializing_if="Option::is_none")]pub(crate) launch_parent:Option<p::DirectoryPin>}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Window{pub(crate) not_before_unix_seconds:u64,pub(crate) read_before_unix_seconds:u64,pub(crate) preparation_seconds:u64}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectionDocument{pub(crate) schema_version:u32,pub(crate) profile:String,pub(crate) read_id:String,pub(crate) definition:DefinitionDocument,
    pub(crate) boot_id:String,pub(crate) source:p::FilePin,pub(crate) interpreter:p::FilePin,pub(crate) ca_bundle:Option<p::FilePin>,
    pub(crate) owner:p::OwnerSelection,pub(crate) credential:Option<p::Credential>,pub(crate) original:OriginalSelection,
    pub(crate) directories:Directories,pub(crate) window:Window}
pub(crate) struct ReadSelection{document:SelectionDocument,raw:Vec<u8>,sha256:String}
impl ReadSelection{
    pub(crate) fn document(&self)->&SelectionDocument{&self.document}
    pub(crate) fn raw(&self)->&[u8]{&self.raw}
    pub(crate) fn sha256(&self)->&str{&self.sha256}
    pub(crate) fn check_wall_time(&self,now:u64)->Result<(),LabError>{let w=&self.document.window;
        need(now>=w.not_before_unix_seconds&&now<w.read_before_unix_seconds)?;
        if self.document.definition.kind==Kind::ReadImage{let c=self.document.definition.credential_selection.as_ref().ok_or_else(refused)?;
            need(now.checked_add(self.document.definition.bounds.timeout_seconds as u64).is_some_and(|n|n<c.expiry_unix_seconds))?;}Ok(())}
}
/// The expected source digest is comparison input from a future qualified
/// release. Passing it/these records does NOT construct a qualified source.
pub(crate) fn parse_selection(raw:&[u8],definition:&ReadDefinition,original:&p::WorkerSelection,expected_actor_source_sha256:&str)->Result<ReadSelection,LabError>{
    validate_digest(expected_actor_source_sha256)?;
    let d:SelectionDocument=parsed(raw,MANIFEST_MAX,&["ca_bundle","credential"])?;
    need(d.schema_version==1&&d.read_id==definition.read_id&&d.definition==definition.document)?;
    match d.profile.as_str(){
        PROFILE=>need(d.directories.launch_parent.is_none())?,
        "registry_publication_read_selection_v2"=>directory(d.directories.launch_parent.as_ref().ok_or_else(refused)?,11001,0o710)?,
        _=>return Err(refused()),
    }
    pin(&d.source,128*1024)?;pin(&d.interpreter,128*1024*1024)?;
    need(d.source.mode==0o444&&d.source.sha256==expected_actor_source_sha256
        &&d.source.path==format!("/opt/research-lab-registry-read-actor-sha256-{}/registry_publication_read_worker_v1.py",d.source.sha256))?;
    p::validate_read_owner(&d.owner)?;
    pin(&d.original.selection,MANIFEST_MAX as u64)?;directory(&d.original.directory,0,0o700)?;
    need(d.original.selection.mode==0o444&&d.original.selection.sha256==original.sha256()
        &&d.original.selection.size==original.raw().len()as u64&&d.definition.original_selection_sha256==original.sha256())?;
    directory(&d.directories.operation,0,0o700)?;directory(&d.directories.socket,11001,0o710)?;
    let w=&d.window;need(w.not_before_unix_seconds>0&&w.read_before_unix_seconds>w.not_before_unix_seconds&&(1..=120).contains(&w.preparation_seconds))?;
    match(&d.credential,&d.definition.credential_selection){
        (None,None)=>{},
        (Some(c),Some(s))=>{pin(&c.file,32768)?;need(c.file.mode==0o400&&c.file.path.starts_with("/srv/research-lab-private/")
            &&c.file.sha256==s.holder_sha256&&c.selected.principal_sha256==s.principal_sha256&&c.selected.credential_enrollment_sha256==s.enrollment_sha256
            &&c.selected.expires_unix_seconds==s.expiry_unix_seconds&&c.selected.registry_domain=="005535963664.dkr.ecr.us-east-2.amazonaws.com")?;
            validate_digest(&c.selected.credential_sha256)?;
            if d.definition.kind==Kind::ReadImage{need(w.read_before_unix_seconds.checked_add(d.definition.bounds.timeout_seconds as u64).is_some_and(|n|n<s.expiry_unix_seconds))?;}
            else{need(original.document().credential==*c)?;}
        },_=>return Err(refused()),
    }
    match(&d.ca_bundle,d.definition.kind){(Some(c),Kind::ReadImage)=>{pin(c,MANIFEST_MAX as u64)?;need(c.mode==0o444)?;},(None,Kind::CollectOriginals)=>{},_=>return Err(refused())}
    p::validate_boot_id(&d.boot_id)?;
    Ok(ReadSelection{document:d,raw:raw.to_vec(),sha256:hash(raw)})
}

/// Read frame limits INCLUDE the four-byte header (unlike pushV3 body caps).
pub(crate) fn encode_frame(body:&[u8],total_limit:usize)->Result<Vec<u8>,LabError>{
    need((5..=FRAME_MAX).contains(&total_limit))?;p::encode_frame(body,total_limit-4)
}
pub(crate) fn decode_exact_frame(frame:&[u8],total_limit:usize)->Result<&[u8],LabError>{
    need((5..=FRAME_MAX).contains(&total_limit)&&frame.len()<=total_limit)?;p::decode_exact_frame(frame,total_limit-4)
}
pub(crate) fn frame_prefix_length(header:&[u8],total_limit:usize)->Result<usize,LabError>{
    need((5..=FRAME_MAX).contains(&total_limit))?;p::frame_prefix_length(header,total_limit-4)
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hello{schema_version:u32,profile:String,kind:String,challenge:String,selection_sha256:String,read_id:String,actor:p::WorkerIdentity}
pub(crate) fn parse_hello(raw:&[u8],s:&ReadSelection,expected_actor:&p::WorkerIdentity)->Result<Hello,LabError>{
    let h:Hello=parsed(raw,REQUEST_TOTAL-4,&[])?;check_hello(&h,s)?;need(h.actor==*expected_actor)?;Ok(h)
}
fn check_hello(h:&Hello,s:&ReadSelection)->Result<(),LabError>{validate_digest(&h.challenge)?;
    need(h.schema_version==1&&h.profile==PROFILE&&h.kind=="hello"&&h.selection_sha256==s.sha256&&h.read_id==s.document.read_id)?;
    p::validate_read_actor_identity(&h.actor,&s.document.source,&s.document.interpreter,&s.document.boot_id)
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare{schema_version:u32,profile:String,kind:String,challenge:String,selection_sha256:String,read_id:String,definition:DefinitionDocument}
pub(crate) fn encode_prepare(s:&ReadSelection,h:&Hello)->Result<Vec<u8>,LabError>{check_hello(h,s)?;
    record(&Prepare{schema_version:1,profile:PROFILE.into(),kind:"prepare".into(),challenge:h.challenge.clone(),selection_sha256:s.sha256.clone(),
        read_id:s.document.read_id.clone(),definition:s.document.definition.clone()},REQUEST_TOTAL-4)
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct PreparedBody{schema_version:u32,profile:String,challenge:String,selection_sha256:String,read_id:String,definition_sha256:String,
    target:ReadTarget,bounds:Bounds,actor:p::WorkerIdentity,deadline_unix_seconds:u64}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedWire{schema_version:u32,profile:String,kind:String,preparation_sha256:String,challenge:String,selection_sha256:String,
    read_id:String,definition_sha256:String,target:ReadTarget,bounds:Bounds,actor:p::WorkerIdentity,deadline_unix_seconds:u64}
/// Validated data, not an actual prepared peer or read permit.
pub(crate) struct ReadPrepared{body:PreparedBody,body_sha256:String,raw:Vec<u8>,original:Vec<u8>,validated_at:u64}
impl ReadPrepared{
    pub(crate) fn read_prepared_body_sha256(&self)->&str{&self.body_sha256}
    pub(crate) fn raw(&self)->&[u8]{&self.raw}
    pub(crate) fn body_original(&self)->&[u8]{&self.original}
    pub(crate) fn deadline_unix_seconds(&self)->u64{self.body.deadline_unix_seconds}
}
pub(crate) fn parse_prepared(raw:&[u8],s:&ReadSelection,h:&Hello,now:u64)->Result<ReadPrepared,LabError>{
    check_hello(h,s)?;s.check_wall_time(now)?;let w:PreparedWire=parsed(raw,REQUEST_TOTAL-4,&[])?;
    need(w.schema_version==1&&w.profile=="prepared_registry_read_v1"&&w.kind=="prepared"&&w.challenge==h.challenge&&w.selection_sha256==s.sha256
        &&w.read_id==s.document.read_id&&w.definition_sha256==s.document.read_id&&w.target==s.document.definition.target&&w.bounds==s.document.definition.bounds
        &&w.actor==h.actor&&w.deadline_unix_seconds==s.document.window.read_before_unix_seconds&&now<w.deadline_unix_seconds)?;
    let body=PreparedBody{schema_version:w.schema_version,profile:w.profile,challenge:w.challenge,selection_sha256:w.selection_sha256,
        read_id:w.read_id,definition_sha256:w.definition_sha256,target:w.target,bounds:w.bounds,actor:w.actor,deadline_unix_seconds:w.deadline_unix_seconds};
    let original=record(&body,REQUEST_TOTAL)?;need(hash(&original)==w.preparation_sha256)?;
    Ok(ReadPrepared{body,body_sha256:w.preparation_sha256,raw:raw.to_vec(),original,validated_at:now})
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ReadWire{schema_version:u32,profile:String,kind:String,challenge:String,selection_sha256:String,preparation_sha256:String,
    definition_sha256:String,read_id:String,admission:p::Consumption}
pub(crate) struct ReadFrame{wire:ReadWire,raw:Vec<u8>}
impl ReadFrame{pub(crate) fn raw(&self)->&[u8]{&self.raw}pub(crate) fn admission(&self)->&p::Consumption{&self.wire.admission}}
/// Encodes comparison data only. A future physical fresh-only permit must be
/// the sole effectful caller; receipt JSON/this return value is not authority.
pub(crate) fn encode_read(prepared:&ReadPrepared,admission:&p::Consumption,now:u64)->Result<Vec<u8>,LabError>{
    admission.validate()?;need(now>=prepared.validated_at&&now<prepared.body.deadline_unix_seconds)?;
    record(&ReadWire{schema_version:1,profile:PROFILE.into(),kind:"read".into(),challenge:prepared.body.challenge.clone(),selection_sha256:prepared.body.selection_sha256.clone(),
        preparation_sha256:prepared.body_sha256.clone(),definition_sha256:prepared.body.definition_sha256.clone(),read_id:prepared.body.read_id.clone(),admission:admission.clone()},REQUEST_TOTAL-4)
}
pub(crate) fn parse_read(raw:&[u8],prepared:&ReadPrepared)->Result<ReadFrame,LabError>{let r:ReadWire=parsed(raw,REQUEST_TOTAL-4,&[])?;r.admission.validate()?;
    need(r.schema_version==1&&r.profile==PROFILE&&r.kind=="read"&&r.challenge==prepared.body.challenge&&r.selection_sha256==prepared.body.selection_sha256
        &&r.preparation_sha256==prepared.body_sha256&&r.definition_sha256==prepared.body.definition_sha256&&r.read_id==prepared.body.read_id)?;
    Ok(ReadFrame{wire:r,raw:raw.to_vec()})}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CollectedOriginal{pub(crate) name:String,pub(crate) original:ObjectRef,pub(crate) value:Option<Value>,pub(crate) withheld:bool}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Collected{kind:String,pub(crate) originals:Vec<CollectedOriginal>,pub(crate) missing:Vec<String>,http_requests:u32}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManifestResult{status:u16,headers_representation:String,headers:Vec<(String,String)>,pub(crate) manifest:p::RawObject}
#[derive(Serialize,Deserialize)]
#[serde(untagged)]
pub(crate) enum ResultBody{Collected(Collected),Manifest(ManifestResult)}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FinalReport{schema_version:u32,profile:String,read_id:String,kind:Kind,selection_sha256:String,definition_sha256:String,preparation_sha256:String,
    admission:p::Consumption,actor:p::WorkerIdentity,source:p::FilePin,accepted:ObjectRef,original_operation_id:String,original_selection_sha256:String,
    original_preparation_sha256:String,target:ReadTarget,outcome:String,pub(crate) result:Option<ResultBody>,failure_code:Option<String>,http_request_attempts:u32,
    http_original:Option<ObjectRef>,cleanup_scope:String,publication_tag_verified:bool,blob_availability_verified:bool,runtime_verified:bool,financial_authority:bool,automatic_retry:bool}
/// All results remain untrusted comparison data. Even Manifest is neither a
/// Published proposal nor TLS/principal/source proof or billing settlement.
pub(crate) struct UntrustedReadFinal{report:FinalReport,raw:Vec<u8>}
impl UntrustedReadFinal{pub(crate) fn report(&self)->&FinalReport{&self.report}pub(crate) fn raw(&self)->&[u8]{&self.raw}}
fn validate_manifest(m:&ManifestResult,d:&DefinitionDocument)->Result<(),LabError>{
    need(m.status==200&&m.headers_representation=="parsed_header_pairs_not_tls_wire"&&m.headers.len()<=64)?;
    let body=m.manifest.bytes(d.bounds.maximum_manifest_bytes as usize)?;
    need(!body.is_empty()&&m.manifest.sha256==d.target.manifest_digest[7..])?;
    let mut headers:BTreeMap<&str,Vec<&str>>=BTreeMap::new();let mut total=0;
    for(k,v)in &m.headers{need(!k.is_empty()&&k.len()<=4096&&v.len()<=4096&&k==&k.to_ascii_lowercase()
        &&k.bytes().all(|c|c.is_ascii_alphanumeric()||b"!#$%&'*+.^_`|~-".contains(&c))
        &&v.bytes().all(|c|(32..=126).contains(&c)||c==9)&&v.trim_matches([' ','\t'])==v)?;
        total+=k.len()+v.len()+4;headers.entry(k).or_default().push(v);}
    let body_length=body.len().to_string();
    let manifest=decode_record_json(&body)?;
    need(total+4<=HEADER_MAX&&!headers.contains_key("transfer-encoding")
        &&headers.get("content-encoding").is_none_or(|v|v==&vec!["identity"])
        &&headers.get("content-type")==Some(&vec![d.target.expected_media_type.as_str()])
        &&headers.get("docker-content-digest")==Some(&vec![d.target.manifest_digest.as_str()])
        &&headers.get("content-length")==Some(&vec![body_length.as_str()])
        &&manifest.get("mediaType").and_then(Value::as_str)==Some(d.target.expected_media_type.as_str())
        &&manifest.get("layers").and_then(Value::as_array).is_some_and(|layers|
            layers.iter().all(|layer|layer.get("mediaType").and_then(Value::as_str).is_some())))?;
    ar::verify_readback_manifest(&body,&d.target.core_target())
}
fn validate_collected(c:&Collected,d:&DefinitionDocument,original:&p::WorkerSelection,push:&p::PreparedFrame)->Result<(),LabError>{
    need(c.kind=="collect_originals"&&c.http_requests==0&&c.originals.len()<=5&&c.missing.len()<=5)?;
    let mut values=BTreeMap::new();let mut names=BTreeSet::new();let mut previous="";let mut total=0u64;
    for item in &c.originals{need(ORIGINALS.contains(&item.name.as_str())&&previous<item.name.as_str()&&names.insert(item.name.as_str()))?;previous=&item.name;
        reference(&item.original,FRAME_MAX)?;
        total=total.checked_add(item.original.size_bytes).ok_or_else(refused)?;need(total<=(FRAME_MAX+4*REQUEST_TOTAL)as u64)?;
        if item.withheld{need(item.value.is_none())?;}else{let value=item.value.as_ref().ok_or_else(refused)?;need(value.is_object())?;
            let raw=record(value,FRAME_MAX)?;need(raw.len()as u64==item.original.size_bytes&&hash(&raw)==item.original.sha256)?;values.insert(item.name.as_str(),raw);}}
    need(names.contains("WORKER_INTENT.json"))?;
    let missing=c.missing.iter().map(String::as_str).collect::<Vec<_>>();need(missing.windows(2).all(|v|v[0]<v[1]))?;
    need(missing==ORIGINALS.into_iter().filter(|n|!names.contains(n)).collect::<Vec<_>>())?;
    if let Some(raw)=values.get("WORKER_INTENT.json"){
        #[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]struct Intent{schema_version:u32,profile:String,selection_sha256:String,
            worker:p::WorkerIdentity,credential_role:String,financial_authority:bool,automatic_retry:bool}
        let i:Intent=parsed(raw,FRAME_MAX,&[])?;need(i.schema_version==1&&i.profile=="rust_registry_publication_worker_v1"&&i.selection_sha256==d.original_selection_sha256
            &&i.worker==*push.worker()&&i.credential_role=="administrative-ecr-password-v1"&&!i.financial_authority&&!i.automatic_retry)?;
    }
    if let Some(raw)=values.get("PREPARED.json"){need(raw.as_slice()==push.prepared_original()&&hash(raw)==d.preparation_sha256)?;}
    let accepted=values.get("ACCEPTED.json").map(|raw|p::parse_release(raw,push)).transpose()?;
    if let Some(r)=&accepted{need(r.consumption()==&d.start_consumption)?;}
    if let Some(raw)=values.get("PRIVATE_REPORT.json"){
        let item=c.originals.iter().find(|r|r.name=="ACCEPTED.json").ok_or_else(refused)?;
        // Deterministic historical comparison only: this reconstructs no live
        // permit and asserts neither actual wire delivery nor marker custody.
        // It also permits a safely disclosed report whose ACCEPTED original
        // was withheld by the actor's local secret-exclusion scan.
        let wire=decode_record_json(push.raw())?;
        let expected=record(&serde_json::json!({"schema_version":1,"kind":"release","challenge":wire.get("challenge").ok_or_else(refused)?,
            "selection_sha256":original.sha256(),"preparation_sha256":push.preparation_sha256(),
            "context_sha256":push.context().sha256()?,"consumption":d.start_consumption}),REQUEST_TOTAL)?;
        need(item.original.sha256==hash(&expected)&&item.original.size_bytes==expected.len()as u64)?;
        let expected=p::parse_release(&expected,push)?;
        need(matches!(p::parse_final(raw,original,push,&expected,FRAME_MAX as u64)?,p::UntrustedFinal::Transfer{..}))?;
    }
    if let Some(raw)=values.get("FAILURE.json"){
        #[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]struct Failure{schema_version:u32,profile:String,phase:String,selection_sha256:String,
            worker:p::WorkerIdentity,outcome:String,accepted_marker_attempted:bool,accepted_release_acknowledged:bool,transfer_entered:bool,
            publication_accepted:bool,automatic_retry:bool,financial_authority:bool}
        let f:Failure=parsed(raw,FRAME_MAX,&[])?;need(f.schema_version==1&&f.profile=="registry_worker_failure_v1"&&f.selection_sha256==d.original_selection_sha256
            &&f.worker==*push.worker()&&["inspection","listen","peer","prepare","release","transport","report","send_result"].contains(&f.phase.as_str())
            &&["unknown","refused_before_release"].contains(&f.outcome.as_str())&&!f.publication_accepted&&!f.automatic_retry&&!f.financial_authority)?;
    }Ok(())
}
pub(crate) fn parse_final(raw:&[u8],s:&ReadSelection,prepared:&ReadPrepared,read:&ReadFrame,
    original:&p::WorkerSelection,push:&p::PreparedFrame)->Result<UntrustedReadFinal,LabError>{
    let d=&s.document.definition;let definition=parse_definition(&record(d,REQUEST_TOTAL)?)?;
    definition.matches_original(original,push,&d.start_consumption)?;
    let checked=parse_read(read.raw(),prepared)?;need(checked.wire==read.wire&&prepared.body.selection_sha256==s.sha256)?;
    let report:FinalReport=parsed(raw,d.bounds.frame_body_limit()?,&["result","failure_code","http_original"])?;
    // Nested nullable `value` must be explicit; serde's Option default is not a
    // license to turn omitted actor fields into a purported original null.
    let v=decode_artifact_record_json_v1(raw)?;
    if let Some(rows)=v.get("result").and_then(|r|r.get("originals")).and_then(Value::as_array){need(rows.iter().all(|r|r.get("value").is_some()))?;}
    reference(&report.accepted,REQUEST_TOTAL)?;
    need(report.schema_version==1&&report.profile=="owned_registry_read_report_v1"&&report.read_id==s.document.read_id&&report.kind==d.kind
        &&report.selection_sha256==s.sha256&&report.definition_sha256==s.document.read_id&&report.preparation_sha256==prepared.body_sha256
        &&report.admission==read.wire.admission&&report.actor==prepared.body.actor&&report.source==s.document.source
        &&report.accepted.sha256==hash(read.raw())&&report.accepted.size_bytes==read.raw().len()as u64
        &&report.original_operation_id==d.original_operation_id&&report.original_selection_sha256==d.original_selection_sha256
        &&report.original_preparation_sha256==d.preparation_sha256&&report.target==d.target
        &&report.cleanup_scope=="owned_connection_only_no_remote_cancellation"&&!report.publication_tag_verified&&!report.blob_availability_verified
        &&!report.runtime_verified&&!report.financial_authority&&!report.automatic_retry)?;
    match(d.kind,report.failure_code.as_deref(),&report.result){
        (Kind::CollectOriginals,None,Some(ResultBody::Collected(c)))=>{need(report.outcome=="unknown"&&report.http_request_attempts==0&&report.http_original.is_none())?;validate_collected(c,d,original,push)?;},
        (Kind::ReadImage,None,Some(ResultBody::Manifest(m)))=>{need(report.outcome=="digest_manifest_available"&&report.http_request_attempts==1)?;
            let http=report.http_original.as_ref().ok_or_else(refused)?;reference(http,HEADER_MAX+d.bounds.maximum_manifest_bytes as usize+4)?;validate_manifest(m,d)?;},
        (_,Some("read_refused_or_unknown"|"response_withheld_or_over_bound"),None)=>{need(report.outcome=="unknown"&&report.http_request_attempts<=1)?;
            if d.kind==Kind::CollectOriginals{need(report.http_request_attempts==0&&report.http_original.is_none())?;}
            if let Some(r)=&report.http_original{reference(r,HEADER_MAX+d.bounds.maximum_manifest_bytes as usize+4)?;}},
        _=>return Err(refused()),
    }
    Ok(UntrustedReadFinal{report,raw:raw.to_vec()})
}

#[cfg(test)]
#[path="registry_read_protocol_tests.rs"]
mod tests;
