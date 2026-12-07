//! Fixed existing-host local-effect assurance. NOT an issuer bound or Modal proof.
//!
//! Production acquisition is deliberately unavailable until the fixed actual
//! collector is qualified. Owner JSON, file hashes and local_zero_external_v1
//! cannot mint an observation. The sole fixture constructor is feature-gated.
//!
//! Next fixed collector contract: command/generation/policy/activation/sender
//! bound originals; actual instance/allocation and authorized time; boot/process/
//! UID/no-capabilities/no-new-privileges/mount/net identities; immutable Tiny,
//! no credential/purchasing/egress bridge or protected-path access; enforced
//! TOTAL tmpfs quota; allocated volume identity+current headroom; worst-case
//! lifecycle canonical retention INCLUDING source/input copies, results, logs,
//! journals/base64/canonical duplicates, ALL failed/abandoned preparations and
//! orphan temporaries, bounded command metadata and zero paid
//! backup/upload/snapshot effects. It must refresh actual operational and resource
//! evidence at consumption. RLIMIT_FSIZE is not total quota. A future reviewed
//! child collector may mint FixedCollectorObservation through its trusted root
//! channel; no raw-response/JSON constructor or guessed host protocol exists here.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod ext4_backing;
pub mod physical_capacity;
pub mod canonical_acquisition;
pub mod physical_acquisition;
pub(crate) mod operating_window_inspection;
pub(crate) mod qualified_window_selection;
pub(crate) mod resource_closure;
mod storage_v3;
pub use storage_v3::{CollectorConfigurationV3, InstalledCollectorConfigurationV3,
    PreparedStorageAcquisitionV3, StoragePreparationReportV3, validate_storage_preparation_original_v3,
    validate_storage_preparation_original, ExistingHostStorageInspectorV3, StorageInspectionSnapshotV3};
pub use crate::held_self_image::SelfImageFact;
pub(crate) use storage_v3::capture as capture_storage_v3;
#[cfg(test)]
pub(crate) use storage_v3::tests as storage_v3_test_support;

#[path="existing_host/staged_admission.rs"]
pub(crate) mod staged_admission;
#[path="existing_host/staged_service.rs"]
mod staged_service;
pub use staged_service::{StagedServiceAdmission,StagedServicePreparation,StagedServiceAcquisition,StagedServicePhysical,StagedServiceAssembly,StagedServiceVerified};
use crate::{request_hash, storage, SqlReader, Store};
use lab_artifacts::ArchiveStore;
use lab_core::{execution as ex, existing_host as core, Envelope, LabError, StateReader};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_EVIDENCE: usize = 1024 * 1024;
pub enum PolicyAdmission {
    Retained(crate::Receipt),
    Pending(PolicySnapshot),
}
pub struct PolicySnapshot {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    archives: ArchiveStore,
    bindings: core::EnrollmentBindings,
    canonical_storage: Option<crate::canonical_storage::CanonicalStorageStatusV1>,
}
/// Opaque concrete custody retained through commit and first send. No public
/// constructor or deserialization; incomplete assemblies cannot mint this guard.
pub struct ResourceSendGuard {
    custody: ResourceCustody,
}

enum ResourceCustody {
    Staged {
        assembly: resource_closure::ResourceClosureAssembly,
        verifier: std::sync::Arc<crate::activation::FixedOperationalVerifier>,
    },
    Policy(resource_closure::ObservedPolicyWorker),
}

impl ResourceSendGuard {
    pub(crate) fn for_policy(observed: resource_closure::ObservedPolicyWorker) -> Self {
        Self { custody: ResourceCustody::Policy(observed) }
    }

    pub(crate) fn check_reader(
        &self,
        reader: &impl StateReader,
        generation: &str,
        command: &Envelope,
    ) -> Result<(), LabError> {
        match &self.custody {
            ResourceCustody::Staged { assembly, .. } => assembly.check_reader(reader, generation),
            ResourceCustody::Policy(observed) => observed.check_start_selection(reader, command),
        }
    }

    pub fn check_current(&self) -> Result<(), LabError> {
        match &self.custody {
            ResourceCustody::Staged { assembly, verifier } => assembly.check_current(verifier),
            ResourceCustody::Policy(observed) => observed.recheck(),
        }
    }
}
pub(crate) struct RetainedCollectionPolicy {
 pub(crate) document:core::PolicyDocument,
 source:lab_accounting::legacy_exposure::SourceInventory,
}
pub struct VerifiedPolicyCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    archive_root: PathBuf,
    evidence: ex::Evidence,
    origin: Option<lab_core::handoff::PrivateArchiveIdentity>,
    deadline: Instant,
    guard: Option<std::sync::Arc<ResourceSendGuard>>,
}
pub struct FixedExistingHostVerifier {
    observed: Option<FixedCollectorObservation>,
    #[cfg(feature = "activation-test-fixtures")]
    fixture: Option<(core::ResourceProof, Vec<u8>, Duration)>,
    #[cfg(feature = "activation-test-fixtures")]
    fixture_v2: Option<CollectorConfigurationV2>,
}
/// Opaque collector result. Only a future fixed child collector can construct
/// production values; no public constructor, Clone or deserialization exists.
pub(crate) struct FixedCollectorObservation {
    command_request_sha256: String,
    generation: String,
    policy_sha256: String,
    proof: core::ResourceProof,
    original: Vec<u8>,
    configuration_v2: Option<CollectorConfigurationV2>,
    enrollment_original_v2: Option<(String, Vec<u8>)>,
    expires: Instant,
    guard: std::sync::Arc<ResourceSendGuard>,
}
pub(crate) struct StartContext {
    pub(crate) policy: core::ScopeBinding,
    pub(crate) data: core::PolicyData,
    pub(crate) archives: ArchiveStore,
    pub(crate) canonical_storage: Option<crate::canonical_storage::CanonicalStorageStatusV1>,
}
pub(crate) struct FreshUseProof {
    request_sha256: String,
    generation: String,
    pub(crate) expires: Instant,
    pub(crate) use_data: core::UseData,
    pub(crate) guard: Option<std::sync::Arc<ResourceSendGuard>>,
}
impl FreshUseProof {
    pub(crate) fn matches(&self, c: &Envelope, generation: &str) -> Result<(), LabError> {
        if let Some(guard) = &self.guard { guard.check_current()?; }
        need(
            self.request_sha256 == request_hash(c)?
                && self.generation == generation
                && Instant::now() < self.expires,
            "existing-host current effect proof expired or misattributed",
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Payload {
    Enroll {
        bindings: core::EnrollmentBindings,
        document: core::PolicyDocument,
        source: lab_accounting::legacy_exposure::SourceInventory,
        proof: core::ResourceProof,
    },
    Use {
        policy: core::ScopeBinding,
        sender_config_sha256: String,
        proof: core::ResourceProof,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    schema_version: u32,
    command: Envelope,
    generation: String,
    checked_at_unix_seconds: u64,
    original: lab_core::handoff::PrivateArchiveIdentity,
    payload: Payload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrollment_observation_v2: Option<core::EnrollmentObservationV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    configuration_v2: Option<CollectorConfigurationV2>,
}

/// Closed enrollment data only. Parsing this schema cannot mint a collector
/// observation, a protected Store publication, or operational authority.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollectorConfigurationV2 {
    pub schema_version: u32,
    pub profile: String,
    pub collector_release_sha256: String,
    pub channel_enrollment_sha256: String,
    pub standing_authority_sha256: String,
    pub handoff_id: String,
    pub activation_id: String,
    pub target_enrollment_sha256: String,
    pub physical_closure_evidence_sha256: String,
    pub storage: lab_artifacts::PartitionedPublicationPlanV2,
    pub reserved_baseline_preparation_collection_bytes: u64,
    pub new_lifecycle_capacity_bytes: u64,
}
impl CollectorConfigurationV2 {
    pub fn storage_binding(&self) -> Result<core::StorageBindingV2, LabError> {
        need(
            self.schema_version == 2
                && matches!(
                    self.profile.as_str(),
                    "fixed_existing_host_collector_configuration_v2"
                        | "test_fixture_existing_host_collector_configuration_v2"
                ),
            "collector configuration version differs",
        )?;
        for h in [
            &self.collector_release_sha256,
            &self.channel_enrollment_sha256,
            &self.standing_authority_sha256,
            &self.handoff_id,
            &self.activation_id,
            &self.target_enrollment_sha256,
            &self.physical_closure_evidence_sha256,
            &self.storage.allocation_identity_sha256,
        ] {
            lab_core::validate_digest(h)?;
        }
        let minimum = self
            .storage
            .baseline_ceiling
            .maximum_payload_bytes
            .checked_add(self.storage.preparation_growth.maximum_payload_bytes)
            .and_then(|n| n.checked_add(self.storage.old_collection_growth.maximum_payload_bytes))
            .ok_or_else(|| invalid("collector storage geometry overflow"))?;
        need(
            self.reserved_baseline_preparation_collection_bytes >= minimum
                && self.new_lifecycle_capacity_bytes
                    >= self.storage.new_lifecycle_growth.maximum_payload_bytes,
            "collector physical reserve geometry incomplete",
        )?;
        Ok(core::StorageBindingV2 {
            schema_version: 2,
            plan_sha256: sagrada_lab::sha256(&record(&self.storage)?),
            collector_configuration_sha256: sagrada_lab::sha256(&record(self)?),
            reserved_baseline_preparation_collection_bytes: self
                .reserved_baseline_preparation_collection_bytes,
            new_lifecycle_capacity_bytes: self.new_lifecycle_capacity_bytes,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FreshEnrollmentRecordV2 {
    schema_version: u32,
    profile: String,
    nonce_sha256: String,
    command_request_sha256: String,
    generation: String,
    policy_sha256: String,
    package_sha256: String,
    collector_configuration_sha256: String,
    proof: core::ResourceProof,
}
fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn need(value: bool, message: &str) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn record<T: Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(storage)?)
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, LabError> {
    need(
        bytes.len() <= MAX_EVIDENCE,
        "existing-host evidence byte bound",
    )?;
    serde_json::from_value(lab_core::decode_record_json(bytes)?)
        .map_err(|_| invalid("existing-host closed evidence shape differs"))
}
fn put(
    a: &ArchiveStore,
    bytes: &[u8],
) -> Result<lab_core::handoff::PrivateArchiveIdentity, LabError> {
    need(
        bytes.len() <= MAX_EVIDENCE,
        "existing-host retained byte bound",
    )?;
    let r = if a.partitioned_publication_status().is_ok() {
        a.put(bytes)
    } else {
        a.put_with_publication_allowance(bytes, publication_limits())
    }
    .map_err(storage)?;
    Ok(lab_core::handoff::PrivateArchiveIdentity {
        sha256: r.sha256,
        bytes: r.bytes,
    })
}
fn publication_limits() -> lab_artifacts::PublicationLimits {
    lab_artifacts::PublicationLimits {
        maximum_payload_bytes: core::PROOF_PUBLICATION_MAX_BYTES,
        maximum_files: core::PROOF_PUBLICATION_MAX_FILES,
    }
}
fn check_publication_guard(
    a: &ArchiveStore,
    document: &core::PolicyDocument,
    proof: &core::ResourceProof,
) -> Result<(), LabError> {
    if let Some(v2) = &document.storage_v2 {
        let s = a.partitioned_publication_status().map_err(storage)?;
        return need(
            sagrada_lab::sha256(&record(&s.plan)?) == v2.plan_sha256
                && s.stable_identity_sha256 == proof.publication_guard_identity_sha256,
            "existing-host V2 publication plan identity differs",
        );
    }
    let s = a.publication_allowance_status().map_err(storage)?;
    need(
        s.limits == publication_limits()
            && s.stable_identity_sha256 == proof.publication_guard_identity_sha256,
        "existing-host retained publication guard identity differs",
    )
}
fn retained(
    a: &ArchiveStore,
    p: &lab_core::handoff::PrivateArchiveIdentity,
) -> Result<Vec<u8>, LabError> {
    need(
        p.bytes <= MAX_EVIDENCE as u64,
        "existing-host retained byte bound",
    )?;
    let b = a.read(&p.sha256).map_err(storage)?;
    need(
        b.len() as u64 == p.bytes,
        "existing-host retained size differs",
    )?;
    Ok(b)
}
fn verify_fresh_enrollment(
    a: &ArchiveStore,
    binding: &core::EnrollmentObservationV2,
    c: &Envelope,
    generation: &str,
    proof: &core::ResourceProof,
    configuration_sha256: &str,
) -> Result<(), LabError> {
    let bytes = retained(a, &binding.original)?;
    validate_fresh_enrollment_bytes(
        &bytes,
        binding,
        c,
        generation,
        proof,
        configuration_sha256,
    )
}
fn validate_fresh_enrollment_bytes(
    bytes: &[u8],
    binding: &core::EnrollmentObservationV2,
    c: &Envelope,
    generation: &str,
    proof: &core::ResourceProof,
    configuration_sha256: &str,
) -> Result<(), LabError> {
    let observation: FreshEnrollmentRecordV2 = parse(bytes)?;
    lab_core::validate_digest(&binding.nonce_sha256)?;
    let policy = match core::request(c)? {
        core::Command::Enroll(p) => p.policy_sha256,
        _ => return Err(invalid("fresh enrollment outside enrollment command")),
    };
    need(
        record(&observation)? == bytes
            && binding.original.bytes == bytes.len() as u64
            && binding.original.sha256 == sagrada_lab::sha256(bytes)
            && observation.schema_version == 2
            && observation.profile == "existing_host_fresh_enrollment_observation_v2"
            && observation.nonce_sha256 == binding.nonce_sha256
            && observation.command_request_sha256 == request_hash(c)?
            && observation.generation == generation
            && observation.policy_sha256 == policy
            && observation.package_sha256 == proof.original_evidence_sha256
            && observation.proof == *proof
            && observation.collector_configuration_sha256 == configuration_sha256
            && binding.schema_version == 2
            && binding.command_request_sha256 == request_hash(c)?
            && binding.generation == generation
            && binding.policy_sha256 == policy
            && binding.package_sha256 == proof.original_evidence_sha256
            && binding.resource_proof_sha256 == sagrada_lab::sha256(&record(proof)?)
            && binding.observed_at_unix_seconds == proof.observed_at_unix_seconds,
        "fresh enrollment private original attribution differs",
    )
}
/// Reject collector bytes before charging custody or publishing an original.
/// Replay uses the same byte validator after reading its retained reference.
fn retain_fresh_enrollment(
    archives: &ArchiveStore,
    bytes: &[u8],
    mut binding: core::EnrollmentObservationV2,
    command: &Envelope,
    generation: &str,
    proof: &core::ResourceProof,
    configuration_sha256: &str,
) -> Result<core::EnrollmentObservationV2, LabError> {
    validate_fresh_enrollment_bytes(
        bytes,
        &binding,
        command,
        generation,
        proof,
        configuration_sha256,
    )?;
    binding.original = put(archives, bytes)?;
    Ok(binding)
}
fn check_configuration_v2(
    config: &CollectorConfigurationV2,
    document: &core::PolicyDocument,
    proof: &core::ResourceProof,
) -> Result<(), LabError> {
    need(
        Some(config.storage_binding()?) == document.storage_v2
            && config.collector_release_sha256 == document.collector_release_sha256
            && config.standing_authority_sha256 == document.standing_authority_sha256
            && config.handoff_id == document.handoff_id
            && config.activation_id == document.activation_id
            && config.target_enrollment_sha256 == document.target_enrollment_sha256
            && config.physical_closure_evidence_sha256 == proof.retention_backup_closure_sha256
            && config.storage.allocation_identity_sha256 == proof.allocated_volume_sha256,
        "collector configuration differs from exact resource/policy binding",
    )
}
fn proof_profile(proof: &core::ResourceProof) -> Result<(), LabError> {
    match proof.profile.as_str() {
        // No production collector is currently enrolled/constructible. Keep this
        // branch refused, including on replay of an uploaded purported proof.
        core::PRODUCTION_PROOF | core::PRODUCTION_PROOF_V2 => Err(invalid(
            "actual existing-host resource collector is not qualified",
        )),
        core::FIXTURE_PROOF if cfg!(feature = "activation-test-fixtures") => Ok(()),
        _ => Err(invalid("existing-host effect proof profile unsupported")),
    }
}
fn sampled_time() -> Result<u64, LabError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(storage)?
        .as_secs())
}
fn lease_deadline(until: u64, proof_expires: Instant) -> Result<Instant, LabError> {
    let anchor = Instant::now();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(storage)?;
    let remaining = Duration::from_secs(until)
        .checked_sub(now)
        .filter(|d| !d.is_zero())
        .ok_or_else(|| invalid("existing-host policy already expired"))?;
    let deadline = anchor
        .checked_add(remaining)
        .ok_or_else(|| invalid("existing-host lease exceeds monotonic clock"))?;
    Ok(proof_expires.min(deadline))
}
fn valid_sample(
    d: &core::PolicyDocument,
    proof: &core::ResourceProof,
    when: u64,
) -> Result<(), LabError> {
    core::validate_policy(d, proof)?;
    need(
        (d.valid_from_unix_seconds..d.valid_until_unix_seconds).contains(&when)
            && proof.observed_at_unix_seconds <= when
            && when
                .checked_sub(proof.observed_at_unix_seconds)
                .is_some_and(|age| age <= 30),
        "existing-host effect observation/lease is not current",
    )
}
impl FixedExistingHostVerifier {
    pub fn unavailable() -> Self {
        Self {
            observed: None,
            #[cfg(feature = "activation-test-fixtures")]
            fixture: None,
            #[cfg(feature = "activation-test-fixtures")]
            fixture_v2: None,
        }
    }
    /// Trusted-channel seam only: a reviewed fixed collector must first mint
    /// the opaque value. No production value can be minted by this release.
    #[allow(dead_code)]
    pub(crate) fn from_fixed_collector(observed: FixedCollectorObservation) -> Self {
        Self {
            observed: Some(observed),
            #[cfg(feature = "activation-test-fixtures")]
            fixture: None,
            #[cfg(feature = "activation-test-fixtures")]
            fixture_v2: None,
        }
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_fixture(
        proof: core::ResourceProof,
        original: Vec<u8>,
        lifetime: Duration,
    ) -> Result<Self, LabError> {
        need(
            proof.profile == core::FIXTURE_PROOF
                && original.len() <= MAX_EVIDENCE
                && sagrada_lab::sha256(&original) == proof.original_evidence_sha256
                && !lifetime.is_zero()
                && lifetime <= Duration::from_secs(30),
            "inert existing-host fixture differs",
        )?;
        Ok(Self {
            observed: None,
            fixture: Some((proof, original, lifetime)),
            fixture_v2: None,
        })
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_fixture_v2(
        proof: core::ResourceProof,
        package: Vec<u8>,
        lifetime: Duration,
        configuration: CollectorConfigurationV2,
    ) -> Result<Self, LabError> {
        configuration.storage_binding()?;
        need(
            configuration.profile == "test_fixture_existing_host_collector_configuration_v2",
            "fixture configuration differs",
        )?;
        let mut v = Self::test_fixture(proof, package, lifetime)?;
        v.fixture_v2 = Some(configuration);
        Ok(v)
    }
    fn configuration_v2(&self) -> Result<&CollectorConfigurationV2, LabError> {
        if let Some(o) = &self.observed {
            proof_profile(&o.proof)?;
            return o
                .configuration_v2
                .as_ref()
                .ok_or_else(|| invalid("fixed collector V2 configuration missing"));
        }
        #[cfg(feature = "activation-test-fixtures")]
        if let Some(c) = &self.fixture_v2 {
            return Ok(c);
        }
        Err(invalid("qualified V2 collector configuration unavailable"))
    }
    fn fresh_enrollment_v2(
        &self,
        c: &Envelope,
        generation: &str,
        policy_sha: &str,
        proof: &core::ResourceProof,
    ) -> Result<(String, Vec<u8>), LabError> {
        if let Some(o) = &self.observed {
            return o
                .enrollment_original_v2
                .clone()
                .ok_or_else(|| invalid("fresh enrollment original unavailable"));
        }
        #[cfg(feature = "activation-test-fixtures")]
        if self.fixture_v2.is_some() {
            let nonce = sagrada_lab::sha256(
                format!(
                    "INERT enrollment nonce:{}:{generation}:{}",
                    request_hash(c)?,
                    proof.observed_at_unix_seconds
                )
                .as_bytes(),
            );
            let raw = record(&FreshEnrollmentRecordV2 {
                schema_version: 2,
                profile: "existing_host_fresh_enrollment_observation_v2".into(),
                nonce_sha256: nonce.clone(),
                command_request_sha256: request_hash(c)?,
                generation: generation.into(),
                policy_sha256: policy_sha.into(),
                package_sha256: proof.original_evidence_sha256.clone(),
                collector_configuration_sha256: sagrada_lab::sha256(&record(
                    self.configuration_v2()?,
                )?),
                proof: proof.clone(),
            })?;
            return Ok((nonce, raw));
        }
        Err(invalid("fresh enrollment action unavailable"))
    }
    fn material(
        &self,
        c: &Envelope,
        generation: &str,
        policy_sha: &str,
        fresh: bool,
    ) -> Result<(core::ResourceProof, Vec<u8>, Instant, Option<std::sync::Arc<ResourceSendGuard>>), LabError> {
        if let Some(o) = &self.observed {
            o.guard.check_current()?;
            need(
                o.command_request_sha256 == request_hash(c)?
                    && o.generation == generation
                    && o.policy_sha256 == policy_sha
                    && Instant::now() < o.expires,
                "existing-host collector observation attribution differs",
            )?;
            proof_profile(&o.proof)?;
            return Ok((o.proof.clone(), o.original.clone(), o.expires, Some(o.guard.clone())));
        }
        #[cfg(feature = "activation-test-fixtures")]
        if let Some((proof, original, lifetime)) = &self.fixture {
            let mut proof = proof.clone();
            if fresh || self.fixture_v2.is_some() {
                proof.observed_at_unix_seconds = sampled_time()?;
            }
            return Ok((proof, original.clone(), Instant::now() + *lifetime, None));
        }
        let _ = fresh;
        Err(invalid(
            "actual existing-host aggregate scratch/headroom/backup proof is unavailable",
        ))
    }
    pub(crate) fn start_proof(
        &self,
        c: &Envelope,
        generation: &str,
        context: &StartContext,
    ) -> Result<FreshUseProof, LabError> {
        let (proof, original, expires, guard) =
            self.material(c, generation, &context.data.policy_sha256, true)?;
        let checked = sampled_time()?;
        valid_sample(&context.data.document, &proof, checked)?;
        check_publication_guard(&context.archives, &context.data.document, &proof)?;
        let original = put(&context.archives, &original)?;
        let origin = Origin {
            schema_version: 1,
            command: c.clone(),
            generation: generation.into(),
            checked_at_unix_seconds: checked,
            original: original.clone(),
            payload: Payload::Use {
                policy: context.policy.clone(),
                sender_config_sha256: context.data.document.sender_config_sha256.clone(),
                proof: proof.clone(),
            },
            enrollment_observation_v2: None,
            configuration_v2: None,
        };
        let reference = put(&context.archives, &record(&origin)?)?;
        Ok(FreshUseProof {
            request_sha256: request_hash(c)?,
            generation: generation.into(),
            expires,
            guard,
            use_data: core::UseData {
                command_request_sha256: request_hash(c)?,
                generation: generation.into(),
                policy: context.policy.clone(),
                sender_config_sha256: context.data.document.sender_config_sha256.clone(),
                resource_proof: proof,
                evidence_original: original,
                origin: reference,
            },
        })
    }
}
impl PolicySnapshot {
    pub fn source_inventory(
        &self,
    ) -> Result<lab_accounting::legacy_exposure::SourceInventory, LabError> {
        lab_core::exposure::source_inventory(&self.bindings.source)
    }
    pub fn verify(
        self,
        verifier: &FixedExistingHostVerifier,
    ) -> Result<VerifiedPolicyCommand, LabError> {
        let (evidence, origin, deadline, guard) = match core::request(&self.command)? {
            core::Command::Enroll(p) => {
                crate::exposure::verify_source(&self.bindings.source, &self.archives)?;
                let bytes = self.archives.read(&p.policy_sha256).map_err(storage)?;
                let document: core::PolicyDocument = parse(&bytes)?;
                need(
                    record(&document)? == bytes && sagrada_lab::sha256(&bytes) == p.policy_sha256,
                    "existing-host policy canonical identity differs",
                )?;
                let source = self.source_inventory()?;
                let (proof, original, expires, guard) =
                    verifier.material(&self.command, &self.generation, &p.policy_sha256, false)?;
                proof_profile(&proof)?;
                let checked = sampled_time()?;
                valid_sample(&document, &proof, checked)?;
                check_publication_guard(&self.archives, &document, &proof)?;
                let fresh = if document.storage_v2.is_some() {
                    let config = verifier.configuration_v2()?;
                    check_configuration_v2(config, &document, &proof)?;
                    let (nonce, raw) = verifier.fresh_enrollment_v2(
                        &self.command,
                        &self.generation,
                        &p.policy_sha256,
                        &proof,
                    )?;
                    let original = lab_core::handoff::PrivateArchiveIdentity {
                        sha256: sagrada_lab::sha256(&raw),
                        bytes: raw.len() as u64,
                    };
                    let binding = core::EnrollmentObservationV2 {
                        schema_version: 2,
                        nonce_sha256: nonce,
                        command_request_sha256: request_hash(&self.command)?,
                        generation: self.generation.clone(),
                        policy_sha256: p.policy_sha256.clone(),
                        package_sha256: proof.original_evidence_sha256.clone(),
                        resource_proof_sha256: sagrada_lab::sha256(&record(&proof)?),
                        observed_at_unix_seconds: proof.observed_at_unix_seconds,
                        original,
                    };
                    Some(retain_fresh_enrollment(
                        &self.archives,
                        &raw,
                        binding,
                        &self.command,
                        &self.generation,
                        &proof,
                        &config.storage_binding()?.collector_configuration_sha256,
                    )?)
                } else {
                    None
                };
                let expires = lease_deadline(document.valid_until_unix_seconds, expires)?;
                let original = put(&self.archives, &original)?;
                need(
                    original.sha256 == document.resource_evidence_sha256,
                    "existing-host closure original differs",
                )?;
                let origin = Origin {
                    schema_version: 1,
                    command: self.command.clone(),
                    generation: self.generation.clone(),
                    checked_at_unix_seconds: checked,
                    original: original.clone(),
                    payload: Payload::Enroll {
                        bindings: self.bindings.clone(),
                        document: document.clone(),
                        source: source.clone(),
                        proof: proof.clone(),
                    },
                    enrollment_observation_v2: fresh.clone(),
                    configuration_v2: if document.storage_v2.is_some() {
                        Some(verifier.configuration_v2()?.clone())
                    } else {
                        None
                    },
                };
                let reference = put(&self.archives, &record(&origin)?)?;
                let data = core::PolicyData {
                    policy_sha256: p.policy_sha256,
                    document,
                    source,
                    resource_proof: proof,
                    evidence_original: original,
                    origin: reference.clone(),
                    enrollment_observation_v2: fresh,
                };
                (
                    ex::Evidence::ExistingHostPolicy {
                        evidence: core::EnrollmentEvidence {
                            bindings: self.bindings.clone(),
                            data,
                        },
                    },
                    Some(reference),
                    expires,
                    guard,
                )
            }
            core::Command::Revoke(_) => (
                ex::Evidence::StateOnly,
                None,
                Instant::now() + Duration::from_secs(30),
                None,
            ),
        };
        Ok(VerifiedPolicyCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifact_root,
            archive_root: self.archives.root().into(),
            evidence,
            origin,
            deadline,
            guard,
        })
    }
}
fn origin(
    a: &ArchiveStore,
    reference: &lab_core::handoff::PrivateArchiveIdentity,
    c: &Envelope,
    generation: &str,
) -> Result<Origin, LabError> {
    let bytes = retained(a, reference)?;
    let o: Origin = parse(&bytes)?;
    need(
        record(&o)? == bytes
            && o.schema_version == 1
            && o.command == *c
            && o.generation == generation,
        "existing-host private origin attribution differs",
    )?;
    retained(a, &o.original)?;
    Ok(o)
}
pub(crate) fn verify_use(
    c: &Envelope,
    data: &core::UseData,
    r: &impl StateReader,
    a: &ArchiveStore,
    generation: &str,
) -> Result<(), LabError> {
    let o = origin(a, &data.origin, c, generation)?;
    let Payload::Use {
        policy,
        sender_config_sha256,
        proof,
    } = o.payload
    else {
        return Err(invalid("existing-host use origin kind differs"));
    };
    proof_profile(&proof)?;
    let (_, current) =
        core::selected(c, r)?.ok_or_else(|| invalid("existing-host use policy missing"))?;
    valid_sample(&current.document, &proof, o.checked_at_unix_seconds)?;
    need(
        data.generation == generation
            && data.policy == policy
            && data.evidence_original == o.original
            && data.sender_config_sha256 == sender_config_sha256
            && data.resource_proof == proof,
        "existing-host retained use differs",
    )?;
    core::check_use(c, r, data)
}
pub(crate) fn enrollment_replay(
    c: &Envelope,
    writes: &[lab_core::Entity],
    r: &impl StateReader,
    a: &ArchiveStore,
    generation: &str,
) -> Result<lab_core::Transition, LabError> {
    let evidence = match core::request(c)? {
        core::Command::Revoke(_) => ex::Evidence::StateOnly,
        core::Command::Enroll(p) => {
            let entity = writes
                .iter()
                .find(|e| e.key == format!("existing_host_policy:{}", p.policy_sha256))
                .ok_or_else(|| invalid("existing-host policy write missing"))?;
            let data: core::PolicyData =
                serde_json::from_value(entity.data.clone()).map_err(storage)?;
            let o = origin(a, &data.origin, c, generation)?;
            need(
                o.enrollment_observation_v2 == data.enrollment_observation_v2,
                "fresh enrollment origin role differs",
            )?;
            match (
                &data.document.storage_v2,
                &o.configuration_v2,
                &data.enrollment_observation_v2,
            ) {
                (None, None, None) => (),
                (Some(storage), Some(config), Some(fresh)) => {
                    check_configuration_v2(config, &data.document, &data.resource_proof)?;
                    verify_fresh_enrollment(
                        a,
                        fresh,
                        c,
                        generation,
                        &data.resource_proof,
                        &storage.collector_configuration_sha256,
                    )?;
                }
                _ => {
                    return Err(invalid(
                        "retained collector configuration role/version differs",
                    ))
                }
            }
            let Payload::Enroll {
                bindings,
                document,
                source,
                proof,
            } = o.payload
            else {
                return Err(invalid("existing-host enrollment origin kind differs"));
            };
            proof_profile(&proof)?;
            valid_sample(&document, &proof, o.checked_at_unix_seconds)?;
            crate::exposure::verify_source(&bindings.source, a)?;
            need(
                data.document == document
                    && data.source == source
                    && data.resource_proof == proof
                    && data.evidence_original == o.original
                    && o.original.sha256 == document.resource_evidence_sha256,
                "existing-host retained enrollment differs",
            )?;
            ex::Evidence::ExistingHostPolicy {
                evidence: core::EnrollmentEvidence { bindings, data },
            }
        }
    };
    ex::decide(c, r, &evidence)
}
impl Store {
    pub fn stage_existing_host_policy(&self, bytes: &[u8]) -> Result<String, LabError> {
        let d: core::PolicyDocument = parse(bytes)?;
        need(
            record(&d)? == bytes && d.storage_v2.is_none() && d.valid_release_roles() && d.schema_version == 1,
            "existing-host policy requires canonical codec",
        )?;
        Ok(put(&self.private_archives, bytes)?.sha256)
    }
    pub fn stage_existing_host_policy_v2(
        &self,
        bytes: &[u8],
        verifier: &FixedExistingHostVerifier,
    ) -> Result<String, LabError> {
        let d: core::PolicyDocument = parse(bytes)?;
        let config = verifier.configuration_v2()?;
        need(
            record(&d)? == bytes
                && Some(config.storage_binding()?) == d.storage_v2
                && matches!(d.schema_version, 2 | 3)
                && d.valid_release_roles(),
            "V2 policy requires exact qualified storage configuration",
        )?;
        Ok(self
            .private_archives
            .put_with_partitioned_allowance(bytes, &config.storage)
            .map_err(storage)?
            .sha256)
    }
    /// Inert V4 transaction qualification only. This is not a production publisher.
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_fixture_stage_window_policy(
        &self, bytes: &[u8], verifier: &FixedExistingHostVerifier,
    ) -> Result<String, LabError> {
        let d: core::PolicyDocument = parse(bytes)?;
        let (proof, _, _) = verifier.fixture.as_ref()
            .ok_or_else(|| invalid("window staging requires inert fixture proof"))?;
        let config = verifier.configuration_v2()?;
        need(proof.profile == core::FIXTURE_PROOF
            && config.profile == "test_fixture_existing_host_collector_configuration_v2"
            && d.schema_version == 4 && d.profile == core::PROFILE_V4
            && d.operating_window.is_some()
            && record(&d)? == bytes && Some(config.storage_binding()?) == d.storage_v2,
            "window staging requires exact fixture V4 policy")?;
        core::validate_policy(&d, proof)?;
        Ok(self.private_archives.put_with_partitioned_allowance(bytes, &config.storage)
            .map_err(storage)?.sha256)
    }
    fn retained_policy_v2(
        &self,
        policy_sha: &str,
    ) -> Result<
        (
            core::PolicyData,
            lab_artifacts::PartitionedPublicationStatusV2,
        ),
        LabError,
    > {
        let e = self
            .entity(&format!("existing_host_policy:{policy_sha}"))?
            .ok_or_else(|| invalid("retained V2 policy missing"))?;
        let d: core::PolicyData = serde_json::from_value(e.data).map_err(storage)?;
        need(
            e.version == 1
                && d.policy_sha256 == policy_sha
                && sagrada_lab::sha256(&record(&d.document)?) == policy_sha
                && d.document.storage_v2.is_some(),
            "retained V2 policy identity differs",
        )?;
        let (_, h) = lab_core::handoff::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("retained opening missing"))?;
        need(
            d.source.binding.snapshot_sha256 == h.document.source_original_sha256
                && d.document.handoff_id == h.handoff_id,
            "retained V2 source binding differs",
        )?;
        check_publication_guard(&self.private_archives, &d.document, &d.resource_proof)?;
        Ok((
            d,
            self.private_archives
                .partitioned_publication_status()
                .map_err(storage)?,
        ))
    }
    fn retained_collection_policy(&self,hash:&str)->Result<(RetainedCollectionPolicy,lab_artifacts::PartitionedPublicationStatusV2),LabError>{
      if let Some(e)=self.entity(&format!("existing_host_staged_policy:{hash}"))? {
       let d:core::staged::runtime::PolicyDataV5=serde_json::from_value(e.data).map_err(storage)?;
       need(e.version==1&&d.policy_sha256==hash&&sagrada_lab::sha256(&record(&d.document)?)==hash,"staged retained policy identity differs")?;
       let (_,h)=lab_core::handoff::current(&SqlReader(&self.connection))?.ok_or_else(||invalid("retained opening missing"))?;
       need(d.source.binding.snapshot_sha256==h.document.source_original_sha256&&d.document.window_policy.handoff_id==h.handoff_id,"staged retained source differs")?;
       let status=self.private_archives.partitioned_publication_status().map_err(storage)?;
       let binding=d.document.window_policy.storage_v2.as_ref().ok_or_else(||invalid("staged storage binding missing"))?;
       need(sagrada_lab::sha256(&record(&status.plan)?)==binding.plan_sha256&&status.stable_identity_sha256==d.resource_proof.publication_guard_identity_sha256,"staged retained publication identity differs")?;
       // Collection uses retained allocation even after expiry/revocation. Never reacquire.
       return Ok((RetainedCollectionPolicy{document:d.document.window_policy,source:d.source},status));
      }
      let(d,status)=self.retained_policy_v2(hash)?;Ok((RetainedCollectionPolicy{document:d.document,source:d.source},status))
    }
    /// Metadata-to-custody binding only. A production caller must already hold
    /// a qualified typed collection original; there is deliberately no public
    /// JSON-purpose or arbitrary-byte production upload route to this helper.
    fn old_collection_binding_v2(
        &self,
        imported_id: &str,
        source_attempt: &str,
    ) -> Result<lab_artifacts::BoundPublicationV2, LabError> {
        let (_, h) = lab_core::handoff::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("inherited opening missing"))?;
        need(
            h.imported_execution_ids.iter().any(|id| id == imported_id),
            "collection source is not an original member",
        )?;
        let row = self
            .entity(&format!("imported_obligation:{imported_id}"))?
            .ok_or_else(|| invalid("original collection row missing"))?;
        let original: lab_core::handoff::ImportedObligationData =
            serde_json::from_value(row.data.clone()).map_err(storage)?;
        let attempt = original
            .source
            .attempts
            .iter()
            .find(|a| a.source_attempt_id == source_attempt)
            .ok_or_else(|| invalid("original collection attempt missing"))?;
        need(
            row.version == 1
                && original.imported_id == imported_id
                && original.handoff_id == h.handoff_id,
            "original collection row differs",
        )?;
        let staged_pointer=self.entity(&format!("{}:{}",core::staged::runtime::CURRENT,h.handoff_id))?;
        let legacy_pointer=self.entity(&format!("{}:{}",core::CURRENT_PREFIX,h.handoff_id))?;
        need(!(staged_pointer.is_some()&&legacy_pointer.is_some()),"ambiguous original collection reserve policies")?;
        let pointer=staged_pointer.or(legacy_pointer).ok_or_else(||invalid("collection reserve enrollment missing"))?;
        let pointer: core::CurrentData = serde_json::from_value(pointer.data).map_err(storage)?;
        // Withdrawal/expiry blocks new work, never access to a prior reserve.
        let (d, status) = self.retained_collection_policy(&pointer.policy_sha256)?;
        let count = d
            .source
            .executions
            .iter()
            .map(|e| e.attempts.len() as u64)
            .sum::<u64>();
        need(count > 0, "original attempt partition empty")?;
        let maximum = lab_artifacts::PublicationLimits {
            maximum_payload_bytes: status.plan.old_collection_growth.maximum_payload_bytes / count,
            maximum_files: status.plan.old_collection_growth.maximum_files / count,
        };
        let binding = sagrada_lab::sha256(&record(&(
            "original_collection_v2",
            self.info()?.generation,
            h.handoff_id,
            imported_id,
            source_attempt,
            original.source.source_rows_sha256.clone(),
            lab_core::exposure::digest(attempt)?,
            status.stable_identity_sha256.clone(),
            maximum,
        ))?);
        self.private_archives
            .bind_protected_publication_v2(
                lab_artifacts::ProtectedPublicationPoolV2::OldCollection,
                &binding,
                maximum,
            )
            .map_err(storage)
    }
    /// Reuse the actual immutable execution allocation and retained policy for
    /// production custody. This is not a new allocation or a start authority.
    pub(crate) fn retained_lifecycle_allocation_v2(
        &self,
        execution_id: &str,
    ) -> Result<(lab_core::Entity, core::AllocationData, RetainedCollectionPolicy,
        lab_artifacts::PartitionedPublicationStatusV2), LabError> {
        let e = self
            .entity(&format!("existing_host_allocation:{execution_id}"))?
            .ok_or_else(|| invalid("lifecycle custody allocation missing"))?;
        let a: core::AllocationData = serde_json::from_value(e.data.clone()).map_err(storage)?;
        let (_, execution) = ex::execution(&SqlReader(&self.connection), execution_id)?;
        let (_, scope) = ex::scope(&SqlReader(&self.connection), &execution.scope_id)?;
        let bound = scope
            .existing_host_policy
            .ok_or_else(|| invalid("lifecycle scope was not locally qualified"))?;
        let (d, status) = self.retained_collection_policy(&a.policy_sha256)?;
        need(
            e.version == 1
                && a.execution_id == execution_id
                && bound.policy_sha256 == a.policy_sha256
                && a.lifecycle_retention_bytes == d.document.retained_bytes_per_execution,
            "lifecycle custody binding differs",
        )?;
        Ok((e, a, d, status))
    }
    fn lifecycle_binding_v2(
        &self,
        execution_id: &str,
    ) -> Result<lab_artifacts::BoundPublicationV2, LabError> {
        let (e, a, _, status) = self.retained_lifecycle_allocation_v2(execution_id)?;
        let maximum = lab_artifacts::PublicationLimits {
            maximum_payload_bytes: a.lifecycle_retention_bytes,
            maximum_files: 64.min(status.plan.new_lifecycle_growth.maximum_files),
        };
        let binding = sagrada_lab::sha256(&record(&(
            "native_lifecycle_v2",
            self.info()?.generation,
            e,
            status.stable_identity_sha256.clone(),
        ))?);
        self.private_archives
            .bind_protected_publication_v2(
                lab_artifacts::ProtectedPublicationPoolV2::NewLifecycle,
                &binding,
                maximum,
            )
            .map_err(storage)
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_fixture_publish_old_collection_v2(
        &self,
        imported_id: &str,
        source_attempt: &str,
        bytes: &[u8],
    ) -> Result<String, LabError> {
        need(bytes.len() <= MAX_EVIDENCE, "fixture collection byte bound")?;
        let binding = self.old_collection_binding_v2(imported_id, source_attempt)?;
        Ok(self
            .private_archives
            .put_bound_v2(bytes, &binding)
            .map_err(storage)?
            .sha256)
    }
    #[cfg(feature = "activation-test-fixtures")]
    pub fn test_fixture_publish_lifecycle_v2(
        &self,
        execution_id: &str,
        bytes: &[u8],
    ) -> Result<String, LabError> {
        need(bytes.len() <= MAX_EVIDENCE, "fixture collection byte bound")?;
        let binding = self.lifecycle_binding_v2(execution_id)?;
        Ok(self
            .private_archives
            .put_bound_v2(bytes, &binding)
            .map_err(storage)?
            .sha256)
    }
    pub fn existing_host_admission(&self, c: &Envelope) -> Result<PolicyAdmission, LabError> {
        lab_core::validate_envelope(c)?;
        need(
            core::is_command(&c.command_type),
            "not an existing-host command",
        )?;
        if let Some(r) = self.receipt(&c.command_id)? {
            if r.request_hash != request_hash(c)? {
                return Err(LabError::Conflict("existing-host command identity changed".into()));
            }
            return Ok(PolicyAdmission::Retained(r));
        }
        let info = self.info()?;
        if c.expected_head.as_ref().is_some_and(|head| head != &info.head) {
            return Err(LabError::Conflict("existing-host expected head changed".into()));
        }
        Ok(PolicyAdmission::Pending(PolicySnapshot {
            command: c.clone(),
            generation: info.generation,
            artifact_root: self.artifacts.root().into(),
            archives: self.private_archives.clone(),
            bindings: core::capture(c, &SqlReader(&self.connection))?,
            canonical_storage: if matches!(core::request(c)?, core::Command::Enroll(_)) {
                storage_v3::capture(self)?
            } else { None },
        }))
    }
    pub fn execute_existing_host_policy(
        &mut self,
        v: VerifiedPolicyCommand,
    ) -> Result<crate::Receipt, LabError> {
        need(
            v.generation == self.info()?.generation
                && v.artifact_root == self.artifacts.root()
                && v.archive_root == self.private_archives.root(),
            "existing-host capability belongs to another Store",
        )?;
        if let Some(r) = self.receipt(&v.command.command_id)? {
            need(
                r.request_hash == request_hash(&v.command)?,
                "existing-host command identity changed",
            )?;
            return Ok(r);
        }
        let direct = ex::decide(&v.command, &SqlReader(&self.connection), &v.evidence)?;
        if v.origin.is_some() {
            let replay = if core::staged::runtime::is_command(&v.command.command_type) {staged_admission::enrollment_replay(&v.command,&direct.writes,&SqlReader(&self.connection),&self.private_archives,&v.generation)?}else{enrollment_replay(
                &v.command,
                &direct.writes,
                &SqlReader(&self.connection),
                &self.private_archives,
                &v.generation,
            )?};
            need(replay == direct, "existing-host retained proof differs")?;
        }
        self.commit_start_bound_guarded(&v.command, &v.evidence, v.deadline, None, v.guard.as_deref())
            .map(|(r, _)| r)
    }
}


#[cfg(test)]
#[path = "existing_host_fresh_tests.rs"]
mod fresh_original_tests;

#[cfg(all(test,feature="activation-test-fixtures"))]
#[path="existing_host/staged_seed_fixture.rs"]
pub(crate) mod staged_seed_fixture;

mod resource_planning;
