//! Administrative policy/eligibility boundary. Fixed risk-policy bytes alone
//! cannot issue an upload enrollment. The Docker V1 and OCI archive V2
//! publication boundaries use separate custody and qualification paths.
#[path = "registry_oci_policy.rs"]
mod oci;
pub use oci::{oci_sender_config_bytes, oci_sender_config_sha256, oci_sender_config_sha256_for,
    verify_oci_start_bindings, OciPublicationView, QualifiedOciPublication};
use crate::{admin_registry_source::{self, AdministrativeRuntime}, storage,
    systemd_identity::{FilePin, RootFile}};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_accounting::Money;
use lab_artifacts::ArchiveStore;
use lab_core::{admin_registry as ar, reserved_paid as paid, LabError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{fs::{self, OpenOptions}, io::Read, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::Path, sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

pub const POLICY_PATH: &str = "/etc/research-lab/admin-registry-cost-policy-v1.json";
pub const POLICY_PROFILE: &str = "fixed_admin_registry_operating_risk_policy_v1";
pub const ELIGIBILITY_PROFILE: &str = "root_registry_eligibility_observation_v1";
const ORIGINAL: &str = "qualified_administrative_registry_policy_original_v1";
const MAX: usize = 256 * 1024;
const ORIGINAL_MAX: usize = 1024 * 1024;
const LEASE_NS: u64 = 5_000_000_000;
const TAILS: [&str; 4] = ["docker_upload_and_internal_retries", "registry_storage_and_transfer",
    "bounded_readback_and_collection", "billing_delay_and_unknown_cleanup"];
fn error() -> LabError { LabError::Invalid("administrative registry policy refused".into()) }
fn need(v: bool) -> Result<(), LabError> { if v { Ok(()) } else { Err(error()) } }
pub(crate) fn hash(raw: &[u8]) -> String { sagrada_lab::sha256(raw) }
pub(crate) fn record<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn decode<T: Serialize + DeserializeOwned>(raw: &[u8], max: usize) -> Result<T, LabError> {
    need(!raw.is_empty() && raw.len() <= max)?;
    let out = serde_json::from_value(lab_core::decode_record_json(raw)?).map_err(storage)?;
    need(record(&out)? == raw)?; Ok(out)
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SenderDefinition {
    pub schema_version: u32, pub profile: String,
    pub sender_config_sha256: String, pub sender_release_sha256: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub schema_version: u32, pub profile: String, pub basis: String, pub currency: String,
    /// Existing EnrollmentDocument with ONLY cost_policy_sha256 absent.
    pub document_template: serde_json::Value,
    pub declaration: ar::Declaration, pub sender: SenderDefinition,
    pub operation_provision_nano_usd: Money, pub tail_provision_nano_usd: Money,
    pub unproved_tails: Vec<String>,
    pub eligibility_sha256: String, pub eligibility_producer_source_sha256: String,
}
/// Comparison/original codec ONLY. Decoding this value never issues eligibility.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EligibilityRecord {
    pub schema_version: u32, pub profile: String, pub producer_source_sha256: String,
    pub generation: String, pub owner_source_original_sha256: String,
    pub sender_config_sha256: String, pub sender_release_sha256: String,
    pub declaration_sha256: String, pub account_id: String, pub region: String,
    pub repository: String, pub permission_sha256: String,
    pub token_enrollment_sha256: String, pub token_principal_sha256: String,
    pub token_expiry_unix_seconds: u64, pub observed_unix_seconds: u64,
    pub window_from_unix_seconds: u64, pub window_until_unix_seconds: u64,
    pub exclusive_custody_sha256: String, pub source_fence_sha256: String,
}
/// No public or crate-private JSON constructor. A future specifically qualified
/// finite producer must be integrated inside this boundary; root file custody,
/// this record, a boolean or a generic callback cannot manufacture this type.
pub struct QualifiedRegistryEligibility { record: EligibilityRecord }

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw { base64: String, sha256: String, size_bytes: u64 }
impl Raw {
    fn new(raw: &[u8]) -> Self { Self { base64: STANDARD.encode(raw), sha256: hash(raw), size_bytes: raw.len() as u64 } }
    fn bytes(&self, max: usize) -> Result<Vec<u8>, LabError> {
        need(self.size_bytes > 0 && self.size_bytes <= max as u64 && self.base64.len() <= max.div_ceil(3)*4)?;
        let raw = STANDARD.decode(&self.base64).map_err(|_| error())?;
        need(raw.len() as u64 == self.size_bytes && hash(&raw) == self.sha256 && STANDARD.encode(&raw) == self.base64)?; Ok(raw)
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Stamp { dev: u64, ino: u64, uid: u32, gid: u32, mode: u32, nlink: u64, size: u64 }
impl Stamp {
    fn from_held(file:&RootFile,size:usize)->Result<Self,LabError>{
        let m=file.checked_metadata()?;
        let stamp=Self{dev:m.dev(),ino:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode(),nlink:m.nlink(),size:m.len()};
        stamp.validate(size)?;
        Ok(stamp)
    }
    fn validate(&self, size: usize) -> Result<(), LabError> {
        need(self.ino > 0 && self.uid == 0 && self.gid == 0 && self.nlink == 1
            && self.mode == (libc::S_IFREG as u32 | 0o444) && self.size == size as u64)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Original {
    schema_version: u32, profile: String, producer_profile: String,
    policy_path: String, policy: Raw, policy_stamp: Stamp,
    eligibility: EligibilityRecord, owner_source: Raw, document_sha256: String,
    observed_monotonic_ns: u64, deadline_monotonic_ns: u64,
    physical_fixture: bool,
}
pub struct RegistryPolicyContext {
    pub(crate) generation: String, pub(crate) archives: ArchiveStore,
    pub(crate) runtime: Arc<AdministrativeRuntime>,
}
pub struct InstalledRegistryPolicy { file: Arc<RootFile>, raw: Vec<u8>, stamp: Stamp }
/// Read-only custody for one already-inspected policy file. Not serde/Clone,
/// not a source/eligibility issuer and never reconstructed from an original.
/// Only this module constructs Held; sharing retains that exact descriptor.
pub(crate) struct RegistryPolicyLease { kind: RegistryPolicyLeaseKind }
enum RegistryPolicyLeaseKind {
    Oci(Arc<QualifiedOciPublication>),
    Held { file:Arc<RootFile>, stamp:Stamp },
    #[cfg(test)] Fixture,
}
impl RegistryPolicyLease {
    pub(crate) fn check(&self)->Result<(),LabError>{
        match &self.kind {
            RegistryPolicyLeaseKind::Oci(q)=>q.check_current(),
            RegistryPolicyLeaseKind::Held{file,stamp}=>{
                let actual=Stamp::from_held(file,stamp.size as usize)?;
                need(actual==*stamp)
            }
            #[cfg(test)] RegistryPolicyLeaseKind::Fixture=>Ok(()),
        }
    }
    fn share(&self)->Self{
        Self{kind:match &self.kind{
            RegistryPolicyLeaseKind::Oci(q)=>RegistryPolicyLeaseKind::Oci(q.clone()),
            RegistryPolicyLeaseKind::Held{file,stamp}=>RegistryPolicyLeaseKind::Held{file:file.clone(),stamp:stamp.clone()},
            #[cfg(test)] RegistryPolicyLeaseKind::Fixture=>RegistryPolicyLeaseKind::Fixture,
        }}
    }
}
pub struct QualifiedRegistryPolicy {
    pub(crate) document: paid::EnrollmentDocument,
    pub(crate) declaration: ar::Declaration,
    pub(crate) origin: lab_core::remote::ObjectRef,
    pub(crate) deadline: Instant,
    pub(crate) owner_source_sha256: String,
    pub(crate) source_fence_sha256: String,
    lease:RegistryPolicyLease,
}
impl QualifiedRegistryPolicy {
    pub(crate) fn capture_live_lease(&self)->Result<RegistryPolicyLease,LabError>{
        self.lease.check()?;Ok(self.lease.share())
    }
    /// Generated physical fixture only. No production policy or eligibility
    /// constructor is exposed; the real descriptor must still hash-match Q.
    #[cfg(test)]
    pub(crate) fn fixture_bind_held_policy(&mut self,file:RootFile)->Result<(),LabError>{
        let raw=file.original(MAX)?;
        need(hash(&raw)==self.document.cost_policy_sha256)?;
        let stamp=Stamp::from_held(&file,raw.len())?;
        self.lease=RegistryPolicyLease{kind:RegistryPolicyLeaseKind::Held{file:Arc::new(file),stamp}};
        self.lease.check()
    }
}
pub(crate) fn validate_policy(raw: &[u8]) -> Result<(PolicyDocument, paid::EnrollmentDocument), LabError> {
    let p: PolicyDocument = decode(raw, MAX)?;
    need(p.schema_version == 1 && p.profile == POLICY_PROFILE
        && p.basis == "reviewed_operating_risk_provision_v1" && p.currency == "USD"
        && p.sender.schema_version == 1 && p.sender.profile == "registry_sender_definition_v1"
        && p.operation_provision_nano_usd != Money::ZERO && p.tail_provision_nano_usd != Money::ZERO
        && p.unproved_tails == TAILS.map(str::to_owned))?;
    need(p.declaration.schema_version == 1 && p.declaration.profile == ar::PROFILE)?;
    ar::validate_declaration(&p.declaration)?;
    for h in [&p.sender.sender_config_sha256, &p.sender.sender_release_sha256, &p.eligibility_sha256,
        &p.eligibility_producer_source_sha256] { lab_core::validate_digest(h)?; }
    need(p.declaration.sender_source_sha256 == p.sender.sender_release_sha256
        && p.declaration.target.destination_tag == format!("transfer-{}", &p.declaration.target.manifest_digest[7..]))?;
    let mut value = p.document_template.clone(); let map = value.as_object_mut().ok_or_else(error)?;
    need(!map.contains_key("cost_policy_sha256"))?; map.insert("cost_policy_sha256".into(), hash(raw).into());
    let d: paid::EnrollmentDocument = serde_json::from_value(value).map_err(storage)?; paid::validate_document(&d)?;
    let total = p.operation_provision_nano_usd.get().checked_add(p.tail_provision_nano_usd.get()).ok_or_else(error)?;
    need(d.selection == (paid::Selection::AdminRegistry { declaration_sha256: paid::digest(&p.declaration)? })
        && d.sender_config_sha256 == p.sender.sender_config_sha256 && d.account_reference == ar::ACCOUNT
        && d.workspace_id.is_none() && d.maximum_reservation_nano_usd.get() == total
        && d.valid_until_unix_seconds <= p.declaration.token_expiry_unix_seconds
        && d.maximum_request_bytes <= 256 * 1024 && d.maximum_response_bytes.is_some_and(|n| (4096..=4 * 1024 * 1024).contains(&n))
        && d.image_read_allowance.as_ref().is_none_or(|a| a.maximum_response_bytes <= 4 * 1024 * 1024))?;
    Ok((p, d))
}
fn validate_eligibility(e: &EligibilityRecord, p: &PolicyDocument, d: &paid::EnrollmentDocument,
    source_sha: &str) -> Result<(), LabError> {
    for h in [&e.producer_source_sha256,&e.owner_source_original_sha256,&e.sender_config_sha256,
        &e.sender_release_sha256,&e.declaration_sha256,&e.permission_sha256,&e.token_enrollment_sha256,
        &e.token_principal_sha256,&e.exclusive_custody_sha256,&e.source_fence_sha256] { lab_core::validate_digest(h)?; }
    let q = &p.declaration;
    need(e.schema_version == 1 && e.profile == ELIGIBILITY_PROFILE && hash(&record(e)?) == p.eligibility_sha256
        && e.producer_source_sha256 == p.eligibility_producer_source_sha256 && e.generation == d.generation
        && e.owner_source_original_sha256 == source_sha && e.sender_config_sha256 == d.sender_config_sha256
        && e.sender_release_sha256 == q.sender_source_sha256 && e.declaration_sha256 == paid::digest(q)?
        && e.account_id == ar::ACCOUNT && e.region == ar::REGION && e.repository == ar::REPOSITORY
        && e.permission_sha256 == q.permission_sha256 && e.token_enrollment_sha256 == q.token_enrollment_sha256
        && e.token_principal_sha256 == q.token_principal_sha256 && e.token_expiry_unix_seconds == q.token_expiry_unix_seconds
        && e.observed_unix_seconds >= e.window_from_unix_seconds && e.observed_unix_seconds < e.window_until_unix_seconds
        && d.valid_from_unix_seconds >= e.window_from_unix_seconds && d.valid_until_unix_seconds <= e.window_until_unix_seconds
        && d.valid_until_unix_seconds <= e.token_expiry_unix_seconds)
}
impl InstalledRegistryPolicy {
    /// Actual root444 custody only; does not return eligibility/enrollment.
    pub fn inspect_selected() -> Result<Self, LabError> {
        let path = Path::new(POLICY_PATH); let m = fs::symlink_metadata(path).map_err(|_| error())?;
        need(m.is_file() && !m.file_type().is_symlink() && m.len() > 0 && m.len() <= MAX as u64)?;
        // Bootstrap read is compared to the independently reopened held root file.
        let mut raw = Vec::new();
        OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path).map_err(|_|error())?.take(MAX as u64 + 1).read_to_end(&mut raw).map_err(|_|error())?;
        need(raw.len() == m.len() as usize && raw.len() <= MAX)?;
        let file = RootFile::inspect(FilePin::new(path,&hash(&raw))?,MAX as u64,false)?;
        need(file.original(MAX)? == raw)?;
        let stamp=Stamp::from_held(&file,raw.len())?;
        file.check()?; validate_policy(&raw)?;
        Ok(Self { file:Arc::new(file), raw, stamp })
    }
    pub fn qualify_captured(&self, context: RegistryPolicyContext, eligibility: QualifiedRegistryEligibility)
        -> Result<QualifiedRegistryPolicy, LabError> {
        let lease=RegistryPolicyLease{kind:RegistryPolicyLeaseKind::Held{file:self.file.clone(),stamp:self.stamp.clone()}};
        lease.check()?;
        self.file.check()?; context.runtime.check_held()?;
        let source = context.runtime.retained_original()?; let source_sha = hash(&source);
        let (p,d) = validate_policy(&self.raw)?; need(d.generation == context.generation)?;
        validate_eligibility(&eligibility.record,&p,&d,&source_sha)?;
        need(eligibility.record.source_fence_sha256.len() == 64)?;
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| error())?;
        need(wall.as_secs() >= d.valid_from_unix_seconds && wall.as_secs() < d.valid_until_unix_seconds
            && wall.as_secs() >= eligibility.record.observed_unix_seconds
            && wall.as_secs().saturating_sub(eligibility.record.observed_unix_seconds) <= 30)?;
        let clock = crate::modal_sidecar::monotonic_ns()?;
        let left = Duration::from_secs(d.valid_until_unix_seconds).checked_sub(wall).ok_or_else(error)?;
        let deadline = clock.checked_add(left.as_nanos().min(LEASE_NS as u128) as u64).ok_or_else(error)?;
        let source_fence_sha256 = eligibility.record.source_fence_sha256.clone();
        let original = Original { schema_version:1,profile:ORIGINAL.into(),producer_profile:ar::SOURCE.into(),
            policy_path:POLICY_PATH.into(),policy:Raw::new(&self.raw),policy_stamp:self.stamp.clone(),
            eligibility:eligibility.record,owner_source:Raw::new(&source),document_sha256:paid::digest(&d)?,
            observed_monotonic_ns:clock,deadline_monotonic_ns:deadline,physical_fixture:false };
        let raw = record(&original)?; verify_original(&raw,&d)?; let end = live_deadline(&raw,&d)?;
        self.file.check()?; context.runtime.check_held()?;
        let stored = context.archives.put(&raw).map_err(storage)?;
        lease.check()?;
        Ok(QualifiedRegistryPolicy { document:d,declaration:p.declaration,
            origin:lab_core::remote::ObjectRef{sha256:stored.sha256,size_bytes:stored.bytes},deadline:end,owner_source_sha256:source_sha,
            source_fence_sha256,lease })
    }
}
/// Pure historical attribution; no clock/source query and no authority minting.
pub(crate) fn verify_original(raw: &[u8], d: &paid::EnrollmentDocument) -> Result<(), LabError> {
    if raw.len()<=ORIGINAL_MAX && lab_core::decode_record_json(raw)?.get("profile").and_then(|p|p.as_str())==Some(oci::ORIGINAL){
        return oci::verify_original(raw,d,None);
    }
    let o: Original = decode(raw, ORIGINAL_MAX)?; let policy = o.policy.bytes(MAX)?;
    let (p,exact) = validate_policy(&policy)?; let source = o.owner_source.bytes(768*1024)?;
    need(o.schema_version == 1 && o.profile == ORIGINAL && o.policy_path == POLICY_PATH
        && o.document_sha256 == paid::digest(d)? && exact == *d && o.observed_monotonic_ns > 0
        && o.deadline_monotonic_ns > o.observed_monotonic_ns
        && o.deadline_monotonic_ns - o.observed_monotonic_ns <= LEASE_NS)?;
    o.policy_stamp.validate(policy.len())?;
    validate_eligibility(&o.eligibility,&p,d,&hash(&source))?;
    need(o.producer_profile == ar::SOURCE)?;
    if !o.physical_fixture {
        let identity = admin_registry_source::verify_retained_original(&source,&d.generation)?;
        need(identity.generation == d.generation)?;
    } else {
        #[cfg(test)] { /* Explicit generated physical fixture, never production. */ }
        #[cfg(not(test))] { return Err(error()); }
    }
    Ok(())
}
pub(crate) fn live_deadline(raw: &[u8], d: &paid::EnrollmentDocument) -> Result<Instant, LabError> {
    verify_original(raw,d)?; let o: Original = decode(raw,ORIGINAL_MAX)?;
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| error())?.as_secs();
    need(wall >= d.valid_from_unix_seconds && wall < d.valid_until_unix_seconds)?;
    let remaining = o.deadline_monotonic_ns.checked_sub(crate::modal_sidecar::monotonic_ns()?).ok_or_else(error)?;
    need(remaining > 0 && remaining <= LEASE_NS)?; Instant::now().checked_add(Duration::from_nanos(remaining)).ok_or_else(error)
}
pub(crate) fn verify_for_owner(raw:&[u8],d:&paid::EnrollmentDocument,source_sha256:&str)->Result<(),LabError>{
    if raw.len()<=ORIGINAL_MAX && lab_core::decode_record_json(raw)?.get("profile").and_then(|p|p.as_str())==Some(oci::ORIGINAL){
        return oci::verify_original(raw,d,Some(source_sha256));
    }
    verify_original(raw,d)?;let o:Original=decode(raw,ORIGINAL_MAX)?;
    need(o.owner_source.sha256==source_sha256 && o.eligibility.owner_source_original_sha256==source_sha256)
}

/// Generated physical fixture only. No production build exposes a constructor
/// for eligibility or a qualified policy from these comparison documents.
#[cfg(test)]
pub(crate) fn fixture_policy(archives: &ArchiveStore, mut document: paid::EnrollmentDocument,
    declaration: ar::Declaration, source: &[u8], fence: String) -> QualifiedRegistryPolicy {
    let mut eligibility = EligibilityRecord { schema_version:1,profile:ELIGIBILITY_PROFILE.into(),
        producer_source_sha256:"ee".repeat(32),generation:document.generation.clone(),owner_source_original_sha256:hash(source),
        sender_config_sha256:document.sender_config_sha256.clone(),sender_release_sha256:declaration.sender_source_sha256.clone(),
        declaration_sha256:paid::digest(&declaration).unwrap(),account_id:ar::ACCOUNT.into(),region:ar::REGION.into(),repository:ar::REPOSITORY.into(),
        permission_sha256:declaration.permission_sha256.clone(),token_enrollment_sha256:declaration.token_enrollment_sha256.clone(),
        token_principal_sha256:declaration.token_principal_sha256.clone(),token_expiry_unix_seconds:declaration.token_expiry_unix_seconds,
        observed_unix_seconds:document.valid_from_unix_seconds,window_from_unix_seconds:document.valid_from_unix_seconds,
        window_until_unix_seconds:document.valid_until_unix_seconds,exclusive_custody_sha256:"ef".repeat(32),source_fence_sha256:fence.clone() };
    eligibility.observed_unix_seconds = document.valid_from_unix_seconds;
    let mut template = serde_json::to_value(&document).unwrap(); template.as_object_mut().unwrap().remove("cost_policy_sha256");
    let total = document.maximum_reservation_nano_usd.get();
    let p = PolicyDocument {schema_version:1,profile:POLICY_PROFILE.into(),basis:"reviewed_operating_risk_provision_v1".into(),currency:"USD".into(),
        document_template:template,declaration:declaration.clone(),sender:SenderDefinition {schema_version:1,profile:"registry_sender_definition_v1".into(),
            sender_config_sha256:document.sender_config_sha256.clone(),sender_release_sha256:declaration.sender_source_sha256.clone()},
        operation_provision_nano_usd:Money::new(total-1).unwrap(),tail_provision_nano_usd:Money::new(1).unwrap(),unproved_tails:TAILS.map(str::to_owned).to_vec(),
        eligibility_sha256:hash(&record(&eligibility).unwrap()),eligibility_producer_source_sha256:eligibility.producer_source_sha256.clone()};
    let policy = record(&p).unwrap(); document.cost_policy_sha256 = hash(&policy);
    let clock = crate::modal_sidecar::monotonic_ns().unwrap();
    let raw = record(&Original {schema_version:1,profile:ORIGINAL.into(),producer_profile:ar::SOURCE.into(),policy_path:POLICY_PATH.into(),
        policy:Raw::new(&policy),policy_stamp:Stamp {dev:1,ino:1,uid:0,gid:0,mode:libc::S_IFREG as u32|0o444,nlink:1,size:policy.len() as u64},
        eligibility,owner_source:Raw::new(source),document_sha256:paid::digest(&document).unwrap(),observed_monotonic_ns:clock,
        deadline_monotonic_ns:clock+LEASE_NS,physical_fixture:true}).unwrap();
    verify_original(&raw,&document).unwrap();
    let stored=archives.put(&raw).unwrap();
    QualifiedRegistryPolicy {document,declaration,origin:lab_core::remote::ObjectRef{sha256:stored.sha256,size_bytes:stored.bytes},
        deadline:Instant::now()+Duration::from_secs(5),owner_source_sha256:hash(source),source_fence_sha256:fence,
        lease:RegistryPolicyLease{kind:RegistryPolicyLeaseKind::Fixture}}
}

#[cfg(all(test, target_os = "linux"))]
#[path = "registry_policy_tests.rs"]
mod tests;
