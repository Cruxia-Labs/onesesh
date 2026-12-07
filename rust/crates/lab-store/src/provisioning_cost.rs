//! Explicit root-installed operating-risk provision, never a provider cost cap.
//! Public data codecs are comparison data. Only fixed custody plus the actual
//! opaque provisioning sender can issue the private enrollment capability.
use crate::{provisioning::ProvisioningSender, reserved_paid::QualifiedCostPolicy, storage,
    systemd_identity::{FilePin, RootFile}, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_accounting::Money;
use lab_core::{reserved_paid as core, LabError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeSet, fs::{self, OpenOptions}, io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt}, path::Path, sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

pub const POLICY_PATH: &str = "/etc/research-lab/provisioning-cost-policy-v1.json";
const EVIDENCE_DIR: &str = "/etc/research-lab/provisioning-cost-policy-v1";
pub(super) const OLMO_POLICY_PATH: &str = "/etc/research-lab/olmo-modal-import-v2/cost-policy.json";
const OLMO_EVIDENCE_DIR: &str = "/etc/research-lab/olmo-modal-import-v2/cost-evidence";

fn locations(sender: &SenderBinding) -> (&'static str, &'static str) {
    if sender.base_repository_digest == crate::provisioning::OLMO_REGISTRY_IMAGE && sender.context_sha256 == hash(b"{}") {
        (OLMO_POLICY_PATH, OLMO_EVIDENCE_DIR)
    } else {
        (POLICY_PATH, EVIDENCE_DIR)
    }
}
const PROFILE: &str = "fixed_provisioning_operating_risk_policy_v1";
const ORIGINAL: &str = "qualified_fixed_provisioning_risk_original_v1";
const ARTIFACT_ORIGINAL: &str = "qualified_fixed_provisioning_risk_original_v2";
const POLICY_MAX: usize = 256 * 1024;
const EVIDENCE_MAX: usize = 256 * 1024;
const SOURCE_MAX: usize = 8 * 1024 * 1024;
const FRESH_NS: u64 = 5_000_000_000;
const TAILS: [&str; 5] = ["provider_build_resources_and_duration", "startup_and_rounding",
    "image_and_registry_retention", "registry_transfer_and_provider_egress", "billing_reporting_delay"];

fn refused() -> LabError { LabError::Invalid("fixed provisioning risk policy refused".into()) }
fn hash(raw: &[u8]) -> String { sagrada_lab::sha256(raw) }
fn record(v: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn decode<T: DeserializeOwned + Serialize>(raw: &[u8], maximum: usize) -> Result<T, LabError> {
    if raw.is_empty() || raw.len() > maximum { return Err(refused()); }
    let value = lab_core::decode_record_json(raw).map_err(|_| refused())?;
    let out: T = serde_json::from_value(value).map_err(|_| refused())?;
    if record(&out)? != raw { return Err(refused()); } Ok(out)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SenderBinding {
    pub config_sha256: String, pub account_reference: String, pub workspace_id: String,
    pub client_reference_sha256: String, pub source_original_sha256: String,
    pub base_repository_digest: String, pub context_sha256: String,
}
/// Nonsecret comparison/installation data. Parsing it cannot issue authority.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub schema_version: u32, pub profile: String, pub basis: String, pub currency: String,
    /// Exact core EnrollmentDocument with ONLY cost_policy_sha256 omitted.
    /// Its actual policy hash is inserted before strict core decoding.
    pub document_template: serde_json::Value,
    pub declaration: core::Declaration, pub sender: SenderBinding,
    pub operation_provision_nano_usd: Money, pub unproved_tail_provision_nano_usd: Money,
    pub unproved_tails: Vec<String>,
    pub provider_contract_sha256: String, pub tariff_sha256: String, pub allocation_sha256: String,
}
fn validate(raw: &[u8], sender: &SenderBinding) -> Result<(PolicyDocument, core::EnrollmentDocument), LabError> {
    let policy: PolicyDocument = decode(raw, POLICY_MAX)?;
    if policy.schema_version != 1 || policy.profile != PROFILE
        || policy.basis != "reviewed_operating_risk_provision_v1" || policy.currency != "USD"
        || &policy.sender != sender || policy.operation_provision_nano_usd == Money::ZERO
        || policy.unproved_tail_provision_nano_usd == Money::ZERO
        || policy.unproved_tails.len() != TAILS.len()
        || policy.unproved_tails.iter().map(String::as_str).collect::<BTreeSet<_>>() != TAILS.into_iter().collect()
    { return Err(refused()); }
    for h in [&sender.config_sha256, &sender.client_reference_sha256, &sender.source_original_sha256,
        &sender.context_sha256, &policy.provider_contract_sha256, &policy.tariff_sha256, &policy.allocation_sha256] {
        lab_core::validate_digest(h).map_err(|_| refused())?;
    }
    let mut template = policy.document_template.clone();
    let fields = template.as_object_mut().ok_or_else(refused)?;
    if fields.contains_key("cost_policy_sha256") { return Err(refused()); }
    fields.insert("cost_policy_sha256".into(), hash(raw).into());
    let document: core::EnrollmentDocument = serde_json::from_value(template).map_err(|_| refused())?;
    core::validate_document(&document).map_err(|_| refused())?;
    let core::Selection::Provisioning { operation, declaration_sha256 } = &document.selection else { return Err(refused()); };
    let olmo = sender.base_repository_digest == crate::provisioning::OLMO_REGISTRY_IMAGE && sender.context_sha256 == hash(b"{}");
    let actual_operation = match &policy.declaration {
        core::Declaration::AppCreate { .. } => core::Operation::AppCreate,
        core::Declaration::RegistrySecretEnroll { .. } => core::Operation::RegistrySecretEnroll,
        core::Declaration::ImageBuildImport { source, .. } => {
            let wanted=if olmo {core::ImageSource::Registry{repository_digest:sender.base_repository_digest.clone()}}
                else {core::ImageSource::Context{context_sha256:sender.context_sha256.clone(),base_repository_digest:sender.base_repository_digest.clone()}};
            if source != &wanted {return Err(refused());}
            core::Operation::ImageBuildImport
        }
    };
    if olmo {
        let (_,cap)=crate::provisioning::olmo::stage(actual_operation);
        if policy.allocation_sha256!=crate::provisioning::olmo::JOINT || document.budget_id!="legacy"
            || hash(sender.workspace_id.as_bytes())!="1cfc6fc14f3c9d3096b3fb9eae6bb3ed6781c4c4fdf7c7c5f98aa11f53c277b7"
            || document.maximum_reservation_nano_usd.get()!=cap || document.aggregate_reservation_nano_usd.get()!=cap
            || matches!(&policy.declaration,core::Declaration::AppCreate{app_name,environment_name}
                if app_name!=crate::provisioning::olmo::APP || environment_name!="main") {return Err(refused());}
    }
    let expires = match &policy.declaration {
        core::Declaration::RegistrySecretEnroll { registry_domain, expires_unix_seconds, .. } => {
            if sender.base_repository_digest.split('/').next() != Some(registry_domain.as_str())
                || *expires_unix_seconds < document.valid_until_unix_seconds { return Err(refused()); }
            Some(*expires_unix_seconds)
        }, _ => None,
    };
    let sum = policy.operation_provision_nano_usd.get().checked_add(policy.unproved_tail_provision_nano_usd.get()).ok_or_else(refused)?;
    if actual_operation != *operation || core::digest(&policy.declaration)? != *declaration_sha256
        || document.sender_config_sha256 != sender.config_sha256 || document.account_reference != sender.account_reference
        || document.workspace_id.as_deref() != Some(sender.workspace_id.as_str())
        || document.maximum_reservation_nano_usd.get() != sum { return Err(refused()); }
    let instrument = core::Instrument { schema_version: 1, profile: core::INSTRUMENT.into(),
        purpose: core::ProvisioningBinding { enrollment_id: core::digest(&document)?, operation: *operation,
            declaration_sha256: declaration_sha256.clone(), account_reference: sender.account_reference.clone(),
            workspace_id: sender.workspace_id.clone(), sender_config_sha256: sender.config_sha256.clone(),
            cost_policy_sha256: document.cost_policy_sha256.clone() },
        timeout_seconds: document.maximum_timeout_seconds, maximum_request_bytes: document.maximum_request_bytes,
        maximum_response_bytes: document.maximum_response_bytes.ok_or_else(refused)?, credential_expiry_unix_seconds: expires };
    core::validate_request(&instrument, &record(&core::Request { schema_version: 1, declaration: policy.declaration.clone() })?)
        .map_err(|_| refused())?;
    Ok((policy, document))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw { raw_base64: String, sha256: String, size_bytes: u64 }
impl Raw {
    fn new(bytes: &[u8]) -> Self { Self { raw_base64: STANDARD.encode(bytes), sha256: hash(bytes), size_bytes: bytes.len() as u64 } }
    fn bytes(&self, maximum: usize) -> Result<Vec<u8>, LabError> {
        if self.size_bytes == 0 || self.size_bytes > maximum as u64 || self.raw_base64.len() > maximum.div_ceil(3) * 4 { return Err(refused()); }
        let bytes = STANDARD.decode(&self.raw_base64).map_err(|_| refused())?;
        if bytes.len() as u64 != self.size_bytes || hash(&bytes) != self.sha256 || STANDARD.encode(&bytes) != self.raw_base64 { return Err(refused()); }
        Ok(bytes)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp { dev: u64, ino: u64, uid: u32, gid: u32, mode: u32, nlink: u64, size: u64 }
impl Stamp {
    fn read(path: &Path, size: usize) -> Result<Self, LabError> {
        let m = fs::symlink_metadata(path).map_err(|_| refused())?;
        let s = Self { dev: m.dev(), ino: m.ino(), uid: m.uid(), gid: m.gid(), mode: m.mode(), nlink: m.nlink(), size: m.len() };
        s.validate(size)?; Ok(s)
    }
    fn validate(&self, size: usize) -> Result<(), LabError> {
        if self.uid != 0 || self.mode & libc::S_IFMT as u32 != libc::S_IFREG as u32 || self.mode & 0o7777 != 0o444
            || self.nlink != 1 || self.size != size as u64 || self.ino == 0 { return Err(refused()); } Ok(())
    }
}
struct Held { file: RootFile, raw: Vec<u8>, stamp: Stamp }
fn hold(path: &Path, expected: Option<&str>, maximum: usize) -> Result<Held, LabError> {
    let m = fs::symlink_metadata(path).map_err(|_| refused())?;
    if !m.is_file() || m.len() == 0 || m.len() > maximum as u64 { return Err(refused()); }
    Stamp::read(path, m.len() as usize)?;
    let mut raw = Vec::new();
    OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path).map_err(|_| refused())?.take(maximum as u64 + 1).read_to_end(&mut raw).map_err(|_| refused())?;
    let sha = hash(&raw);
    if expected.is_some_and(|h| h != sha.as_str()) { return Err(refused()); }
    let file = RootFile::inspect(FilePin::new(path, &sha)?, maximum as u64, false)?;
    if file.original(maximum)? != raw { return Err(refused()); }
    let stamp = Stamp::read(path, raw.len())?; file.check()?;
    Ok(Held { file, raw, stamp })
}
fn evidence(policy: &PolicyDocument) -> [(&'static str, &'static str, &str); 3] {
    [("provider_contract", "provider-contract.txt", &policy.provider_contract_sha256),
     ("tariff", "tariff.txt", &policy.tariff_sha256), ("allocation", "allocation.json", &policy.allocation_sha256)]
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceOriginal { role: String, bytes: Raw, stamp: Stamp }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Original { schema_version: u32, profile: String, policy_path: String, policy: Raw, policy_stamp: Stamp,
    evidence: Vec<EvidenceOriginal>, sender_source: Raw, sender: SenderBinding, document_sha256: String,
    observed_unix_seconds: u64, observed_monotonic_ns: u64, deadline_monotonic_ns: u64,
    provider_lifetime_bound: bool, legacy_finality_established: bool }

// The cost original embeds the sender's complete, already encoded source closure.
// Small originals retain their historical bytes. Only the enclosing artifact
// may use the larger codec; enrollment commands and their inputs keep their bounds.
fn encode_original(mut original: Original) -> Result<Vec<u8>, LabError> {
    if let Ok(bytes) = record(&original) {
        return Ok(bytes);
    }
    original.schema_version = 2;
    original.profile = ARTIFACT_ORIGINAL.into();
    lab_core::canonical_artifact_record_bytes_v1(&serde_json::to_value(original).map_err(storage)?)
}

fn decode_original(raw: &[u8]) -> Result<Original, LabError> {
    let value = lab_core::decode_artifact_record_json_v1(raw).map_err(|_| refused())?;
    let original: Original = serde_json::from_value(value).map_err(|_| refused())?;
    let encoded = match (original.schema_version, original.profile.as_str()) {
        (1, ORIGINAL) => record(&original)?,
        (2, ARTIFACT_ORIGINAL) => lab_core::canonical_artifact_record_bytes_v1(
            &serde_json::to_value(&original).map_err(storage)?,
        )?,
        _ => return Err(refused()),
    };
    if raw != encoded {
        return Err(refused());
    }
    Ok(original)
}

/// Compatibility selector without installed custody: still cannot qualify JSON.
pub struct FixedCostPolicyVerifier;
impl FixedCostPolicyVerifier {
    pub fn qualify(&self, _: &core::EnrollmentDocument) -> Result<QualifiedCostPolicy, LabError> { Err(refused()) }
    pub fn inspect_installed(sender: Arc<ProvisioningSender>) -> Result<InstalledCostPolicyVerifier, LabError> {
        #[cfg(not(target_os = "linux"))] { let _ = sender; return Err(refused()); }
        #[cfg(target_os = "linux")] {
            let binding = binding(&sender)?;
            let (policy_path, evidence_directory) = locations(&binding);
            let policy = hold(Path::new(policy_path), None, POLICY_MAX)?;
            let (decoded, _) = validate(&policy.raw, &binding)?;
            let mut held = Vec::new();
            for (_, name, sha) in evidence(&decoded) { held.push(hold(&Path::new(evidence_directory).join(name), Some(sha), EVIDENCE_MAX)?); }
            Ok(InstalledCostPolicyVerifier { policy, evidence: held, sender })
        }
    }
}
/// Actual root installation/source custody. No Deserialize, Clone or Debug.
pub struct InstalledCostPolicyVerifier { policy: Held, evidence: Vec<Held>, sender: Arc<ProvisioningSender> }
/// Owned local custody context captured under Store. It carries no authority
/// enrollment, SDK source or callback, and permits no canonical mutation.
pub struct CostQualificationContext { generation: String, archives: lab_artifacts::ArchiveStore }
impl Store {
    pub fn capture_cost_qualification(&self) -> Result<CostQualificationContext, LabError> {
        Ok(CostQualificationContext { generation: self.info()?.generation, archives: self.private_archives.clone() })
    }
}
fn binding(sender: &ProvisioningSender) -> Result<SenderBinding, LabError> {
    let b = sender.cost_binding()?;
    Ok(SenderBinding { config_sha256: b.config_sha256().into(), account_reference: b.account_reference().into(),
        workspace_id: b.workspace_id().into(), client_reference_sha256: b.client_reference_sha256().into(),
        source_original_sha256: b.source_original_sha256().into(), base_repository_digest: b.base_repository_digest().into(),
        context_sha256: b.context_sha256().into() })
}
fn clock() -> Result<u64, LabError> {
    #[cfg(target_os = "linux")] { crate::modal_sidecar::monotonic_ns() }
    #[cfg(not(target_os = "linux"))] { Err(refused()) }
}
impl InstalledCostPolicyVerifier {
    /// Local bounded acquisition/archive only; no SQL transition, SDK or funds.
    pub fn qualify(&self, document: &core::EnrollmentDocument, store: &Store) -> Result<QualifiedCostPolicy, LabError> {
        self.qualify_captured(document, store.capture_cost_qualification()?)
    }
    /// Hash/source/archive work runs after the caller has released Store. The
    /// returned capability still needs the existing exact Snapshot/CAS commit.
    pub fn qualify_captured(&self, document: &core::EnrollmentDocument, context: CostQualificationContext) -> Result<QualifiedCostPolicy, LabError> {
        self.policy.file.check()?; for h in &self.evidence { h.file.check()?; }
        let selected = binding(&self.sender)?;
        let (policy, exact) = validate(&self.policy.raw, &selected)?;
        if exact != *document || context.generation != document.generation { return Err(refused()); }
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| refused())?;
        if wall.as_secs() < document.valid_from_unix_seconds || wall.as_secs() >= document.valid_until_unix_seconds { return Err(refused()); }
        let until = Duration::from_secs(document.valid_until_unix_seconds).checked_sub(wall).ok_or_else(refused)?;
        let observed = clock()?;
        let deadline = observed.checked_add(until.as_nanos().min(u128::from(FRESH_NS)) as u64).ok_or_else(refused)?;
        let source = self.sender.cost_binding()?.source_original().to_vec();
        let mut originals = Vec::new();
        for ((role, _, _), h) in evidence(&policy).into_iter().zip(&self.evidence) {
            originals.push(EvidenceOriginal { role: role.into(), bytes: Raw::new(&h.raw),
                stamp: Stamp { dev: h.stamp.dev, ino: h.stamp.ino, uid: h.stamp.uid, gid: h.stamp.gid,
                    mode: h.stamp.mode, nlink: h.stamp.nlink, size: h.stamp.size } });
        }
        let p = &self.policy.stamp;
        let raw = encode_original(Original { schema_version: 1, profile: ORIGINAL.into(), policy_path: locations(&selected).0.into(),
            policy: Raw::new(&self.policy.raw), policy_stamp: Stamp { dev:p.dev,ino:p.ino,uid:p.uid,gid:p.gid,mode:p.mode,nlink:p.nlink,size:p.size },
            evidence: originals, sender_source: Raw::new(&source), sender: selected, document_sha256: core::digest(document)?,
            observed_unix_seconds: wall.as_secs(), observed_monotonic_ns: observed, deadline_monotonic_ns: deadline,
            provider_lifetime_bound: false, legacy_finality_established: false })?;
        live_deadline(&raw, document)?;
        self.policy.file.check()?; for h in &self.evidence { h.file.check()?; } self.sender.cost_binding()?;
        let retained = context.archives.put(&raw).map_err(storage)?;
        crate::reserved_paid::qualified_cost_policy(document, lab_core::remote::ObjectRef { sha256: retained.sha256, size_bytes: retained.bytes })
    }
}
/// Historical validation only: never reads a current policy/source or clock.
pub(crate) fn verify_original(raw: &[u8], document: &core::EnrollmentDocument) -> Result<(), LabError> {
    verified_original(raw, document).map(|_| ())
}
fn verified_original(raw: &[u8], document: &core::EnrollmentDocument) -> Result<Original, LabError> {
    let original = decode_original(raw)?;
    let policy_raw = original.policy.bytes(POLICY_MAX)?;
    let (policy, exact) = validate(&policy_raw, &original.sender)?;
    if (original.policy_path != POLICY_PATH && original.policy_path != locations(&original.sender).0)
        || exact != *document || original.document_sha256 != core::digest(document)?
        || original.provider_lifetime_bound || original.legacy_finality_established
        || original.observed_unix_seconds < document.valid_from_unix_seconds
        || original.observed_unix_seconds >= document.valid_until_unix_seconds
        || original.observed_monotonic_ns == 0 || original.deadline_monotonic_ns <= original.observed_monotonic_ns
        || original.deadline_monotonic_ns - original.observed_monotonic_ns > FRESH_NS || original.evidence.len() != 3 { return Err(refused()); }
    original.policy_stamp.validate(policy_raw.len())?;
    for ((role, _, sha), item) in evidence(&policy).into_iter().zip(&original.evidence) {
        let bytes = item.bytes.bytes(EVIDENCE_MAX)?;
        if item.role != role || hash(&bytes) != sha { return Err(refused()); } item.stamp.validate(bytes.len())?;
    }
    let source = original.sender_source.bytes(SOURCE_MAX)?;
    if hash(&source) != original.sender.source_original_sha256 { return Err(refused()); }
    crate::provisioning::verify_cost_source_original(&source, &original.sender.config_sha256,
        &original.sender.account_reference, &original.sender.workspace_id, &original.sender.client_reference_sha256,
        &original.sender.base_repository_digest, &original.sender.context_sha256)?;
    Ok(original)
}
/// Fresh acquisition may commit only within its original local lease. Replay
/// calls verify_original instead and never refreshes this deadline.
pub(crate) fn live_deadline(raw: &[u8], document: &core::EnrollmentDocument) -> Result<Instant, LabError> {
    let original = verified_original(raw, document)?;
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| refused())?.as_secs();
    if wall < document.valid_from_unix_seconds || wall >= document.valid_until_unix_seconds { return Err(refused()); }
    let left = original.deadline_monotonic_ns.checked_sub(clock()?).filter(|n| *n > 0 && *n <= FRESH_NS).ok_or_else(refused)?;
    Instant::now().checked_add(Duration::from_nanos(left)).ok_or_else(refused)
}

#[cfg(test)]
#[path = "provisioning_cost_tests.rs"]
mod tests;
