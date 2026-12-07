//! Existing-allocation Tiny effects, separate from issuer liability bounds.
//! Only the Store's fixed resource verifier can supply enrollment/use evidence.
//! This policy changes no inherited debit, hold, uncertainty, margin or funding.
use crate::{activation as a, execution as ex, *};
pub mod operating_window;
pub mod staged;

pub const PROFILE: &str = "existing_host_local_effects_v1";
pub const PROFILE_V2: &str = "existing_host_local_effects_v2";
pub const PRODUCTION_PROOF: &str = "fixed_existing_host_effects_v1";
pub const PRODUCTION_PROOF_V2: &str = "fixed_existing_host_effects_v2";
pub const PROFILE_V4: &str = "existing_host_paired_window_effects_v4";
pub const PRODUCTION_PROOF_V3: &str = "fixed_existing_host_window_effects_v3";
pub const PROFILE_V3: &str = "existing_host_paired_tiny_effects_v3";
pub const FIXTURE_PROOF: &str = "test_fixture_existing_host_effects_v1";
pub const CURRENT_PREFIX: &str = "existing_host_policy_current";
/// Candidate-profile custody partition, not money or additional disk authority.
/// Payload/temp plus file count are mechanically guarded; the larger partition
/// must separately be covered by actual OS block/inode quota and metadata proof.
pub const PROOF_PUBLICATION_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const PROOF_PUBLICATION_MAX_FILES: u64 = 4096;
pub const PROOF_PUBLICATION_PARTITION_BYTES: u64 = 96 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub schema_version: u32,
    pub profile: String,
    pub handoff_id: String,
    pub source_inventory_sha256: String,
    pub budget_id: String,
    pub activation_id: String,
    pub activation_current_version: u64,
    pub capability_id: String,
    pub target_enrollment_sha256: String,
    pub adapter_release_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "a::present_digest")]
    pub evaluation_release_sha256: Option<String>,
    pub sender_config_sha256: String,
    pub standing_authority_sha256: String,
    pub collector_release_sha256: String,
    pub resource_evidence_sha256: String,
    pub maximum_timeout_seconds: u32,
    pub maximum_input_bytes: u64,
    pub maximum_output_bytes: u64,
    pub maximum_scope_entries: u32,
    pub scratch_limit_bytes: u64,
    pub retention_allocation_bytes: u64,
    pub proof_publication_partition_bytes: u64,
    pub retained_bytes_per_execution: u64,
    pub command_metadata_bytes: u64,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
    pub authorized_host_until_unix_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_v2: Option<StorageBindingV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operating_window: Option<operating_window::Binding>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageBindingV2 {
    pub schema_version: u32,
    pub plan_sha256: String,
    pub collector_configuration_sha256: String,
    pub reserved_baseline_preparation_collection_bytes: u64,
    pub new_lifecycle_capacity_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentObservationV2 {
    pub schema_version: u32,
    pub nonce_sha256: String,
    pub command_request_sha256: String,
    pub generation: String,
    pub policy_sha256: String,
    pub package_sha256: String,
    pub resource_proof_sha256: String,
    pub observed_at_unix_seconds: u64,
    pub original: handoff::PrivateArchiveIdentity,
}

/// Identities of owned actual measurements, not boolean owner attestations.
/// The fixed verifier must close scratch+canonical retention and paid-backup
/// effects, not infer an aggregate quota from RLIMIT_FSIZE or declared outputs.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceProof {
    pub profile: String,
    pub host_identity_sha256: String,
    pub process_namespace_sha256: String,
    pub immutable_runtime_sha256: String,
    pub protected_path_network_sha256: String,
    pub tmpfs_quota_sha256: String,
    pub allocated_volume_sha256: String,
    pub retention_backup_closure_sha256: String,
    pub publication_guard_identity_sha256: String,
    /// Stable enrolled resource-package hash. A fresh per-call original is
    /// separately bound by UseData.evidence_original and cannot be inferred
    /// from this unchanged hash or a restamped observation timestamp.
    pub original_evidence_sha256: String,
    pub enforced_scratch_bytes: u64,
    pub measured_free_bytes: u64,
    pub minimum_headroom_bytes: u64,
    pub observed_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyData {
    pub policy_sha256: String,
    pub document: PolicyDocument,
    pub source: lab_accounting::legacy_exposure::SourceInventory,
    pub resource_proof: ResourceProof,
    pub evidence_original: handoff::PrivateArchiveIdentity,
    pub origin: handoff::PrivateArchiveIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_observation_v2: Option<EnrollmentObservationV2>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CurrentData {
    pub handoff_id: String,
    pub policy_sha256: String,
    pub active: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageData {
    pub policy_sha256: String,
    pub reserved_retention_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationData {
    pub policy_sha256: String,
    pub execution_id: String,
    pub lifecycle_retention_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeBinding {
    pub policy_sha256: String,
    pub current_version: u64,
    pub activation: a::ActiveBinding,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UseData {
    pub command_request_sha256: String,
    pub generation: String,
    pub policy: ScopeBinding,
    pub sender_config_sha256: String,
    pub resource_proof: ResourceProof,
    pub evidence_original: handoff::PrivateArchiveIdentity,
    pub origin: handoff::PrivateArchiveIdentity,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentBindings {
    pub source: exposure::Bindings,
    pub activation_current: Entity,
    pub activation: Entity,
    pub policy_current: Option<Entity>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentEvidence {
    pub bindings: EnrollmentBindings,
    pub data: PolicyData,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    pub policy_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    pub policy_sha256: String,
}
pub enum Command {
    Enroll(EnrollRequest),
    Revoke(RevokeRequest),
}

pub fn is_command(kind: &str) -> bool {
    matches!(
        kind,
        "authority.existing_host_enroll" | "authority.existing_host_revoke"
    )
}
pub fn request(c: &Envelope) -> Result<Command, LabError> {
    match c.command_type.as_str() {
        "authority.existing_host_enroll" => {
            let p: EnrollRequest = payload(&c.payload)?;
            validate_digest(&p.policy_sha256)?;
            Ok(Command::Enroll(p))
        }
        "authority.existing_host_revoke" => {
            let p: RevokeRequest = payload(&c.payload)?;
            validate_digest(&p.policy_sha256)?;
            Ok(Command::Revoke(p))
        }
        _ => Err(invalid("not an existing-host policy command")),
    }
}
pub fn validate(c: &Envelope) -> Result<(), LabError> {
    request(c).map(|_| ())
}
fn supplied(c: &Envelope, r: &impl StateReader) -> Result<(), LabError> {
    for (k, v) in &c.preconditions {
        if read(r, k)?.map_or(0, |e| e.version) != *v {
            return Err(conflict("existing-host entity version changed"));
        }
    }
    Ok(())
}
pub fn capture(c: &Envelope, r: &impl StateReader) -> Result<EnrollmentBindings, LabError> {
    validate(c)?;
    capture_selection(c, r, matches!(request(c)?, Command::Enroll(_)), CURRENT_PREFIX)
}
fn capture_selection(c:&Envelope,r:&impl StateReader,enrolling:bool,pointer_prefix:&str)->Result<EnrollmentBindings,LabError>{
    supplied(c, r)?;
    let (opening, h) = handoff::current(r)?
        .ok_or_else(|| conflict("existing-host policy requires inherited opening"))?;
    let hp = required(r, handoff::CURRENT_KEY)?;
    require_precondition(c, &hp.key)?;
    require_precondition(c, &opening.key)?;
    let mut obligations = Vec::new();
    for id in &h.imported_execution_ids {
        let e = required(r, &key("imported_obligation", id))?;
        require_precondition(c, &e.key)?;
        obligations.push(e);
    }
    obligations.sort_by(|l, r| l.key.cmp(&r.key));
    let (budget, _) = ex::budget(r, &h.document.budget_id)?;
    require_precondition(c, &budget.key)?;
    let ec = read(r, &key("inherited_exposure_current", &h.handoff_id))?;
    require_precondition(c, &key("inherited_exposure_current", &h.handoff_id))?;
    let previous = if let Some(e) = &ec {
        let p: exposure::CurrentData = parse_stored(&e.data)?;
        let e = required(r, &key("inherited_exposure", &p.mapping_sha256))?;
        require_precondition(c, &e.key)?;
        Some(e)
    } else {
        None
    };
    let (ap, ad) = if enrolling { a::require_active(r)?
            .ok_or_else(|| conflict("existing-host policy requires Tiny activation"))?
    } else {
            let ap = required(r, &key("authority_activation_current", &h.handoff_id))?;
            let data: a::CurrentData = parse_stored(&ap.data)?;
            let ae = required(r, &key("authority_activation", &data.activation_id))?;
            (ap, parse_stored(&ae.data)?)
    };
    let ae = required(r, &key("authority_activation", &ad.activation_id))?;
    require_precondition(c, &ap.key)?;
    require_precondition(c, &ae.key)?;
    let pk = key(pointer_prefix, &h.handoff_id);
    require_precondition(c, &pk)?;
    let pc = read(r, &pk)?;
    Ok(EnrollmentBindings {
        source: exposure::Bindings {
            handoff_pointer: hp,
            opening,
            obligations,
            budget,
            current: ec,
            previous,
        },
        activation_current: ap,
        activation: ae,
        policy_current: pc,
    })
}

impl PolicyDocument {
    pub fn valid_release_roles(&self) -> bool {
        if (self.schema_version == 4) != self.operating_window.is_some() { return false; }
        match (self.schema_version, self.profile.as_str(), self.evaluation_release_sha256.as_deref()) {
            (1, PROFILE, None) | (2, PROFILE_V2, None) => true,
            (3, PROFILE_V3, Some(a::MIXED_DRAW)) | (4, PROFILE_V4, Some(a::MIXED_DRAW)) => self.adapter_release_sha256 == a::MIXED_TRAIN,
            _ => false,
        }
    }

    /// Pure declaration comparison, not an execution authority check.
    pub fn within_capability(&self, cap: &a::Capability) -> bool {
        matches!(cap, a::Capability::Tiny {
            capability_id, adapter_release_sha256, evaluation_release_sha256, target_enrollment_sha256,
            maximum_timeout_seconds, maximum_input_bytes, maximum_output_bytes, ..
        } if capability_id == &self.capability_id && adapter_release_sha256 == &self.adapter_release_sha256
            && evaluation_release_sha256 == &self.evaluation_release_sha256
            && target_enrollment_sha256 == &self.target_enrollment_sha256
            && self.maximum_timeout_seconds <= *maximum_timeout_seconds
            && self.maximum_input_bytes <= *maximum_input_bytes
            && self.maximum_output_bytes <= *maximum_output_bytes)
    }
}

pub fn validate_policy(d: &PolicyDocument, proof: &ResourceProof) -> Result<(), LabError> {
    if !d.valid_release_roles() {
        return Err(invalid("existing-host release roles differ from policy version"));
    }
    if let Some(window) = &d.operating_window {
        window.validate()?;
        if d.valid_from_unix_seconds < window.valid_from_unix_seconds
            || d.valid_until_unix_seconds > window.valid_until_unix_seconds
            || !matches!(proof.profile.as_str(), PRODUCTION_PROOF_V3 | FIXTURE_PROOF)
        { return Err(invalid("existing-host V4 window/proof binding differs")); }
    } else if proof.profile == PRODUCTION_PROOF_V3 {
        return Err(invalid("window resource proof requires V4 policy"));
    }
    let v2 = match (&d.storage_v2, d.schema_version, d.profile.as_str()) {
        (None, 1, PROFILE) => false,
        (Some(s), 2, PROFILE_V2) | (Some(s), 3, PROFILE_V3) | (Some(s), 4, PROFILE_V4) => {
            validate_digest(&s.plan_sha256)?;
            validate_digest(&s.collector_configuration_sha256)?;
            if s.schema_version != 2
                || s.reserved_baseline_preparation_collection_bytes
                    != d.proof_publication_partition_bytes
                || d.retention_allocation_bytes
                    .checked_sub(s.reserved_baseline_preparation_collection_bytes)
                    != Some(s.new_lifecycle_capacity_bytes)
                || s.new_lifecycle_capacity_bytes == 0
            {
                return Err(invalid("existing-host V2 storage partition differs"));
            }
            true
        }
        _ => return Err(invalid("existing-host policy version differs")),
    };
    if d.activation_current_version == 0
        || !(1..=3600).contains(&d.maximum_timeout_seconds)
        || d.maximum_input_bytes == 0
        || d.maximum_output_bytes == 0
        || d.maximum_input_bytes > crate::tiny::MAX_ARTIFACT_BYTES
        || d.maximum_output_bytes > crate::tiny::MAX_ARTIFACT_BYTES
        || !(1..=16).contains(&d.maximum_scope_entries)
        || d.scratch_limit_bytes == 0
        || d.retention_allocation_bytes == 0
        || (!v2 && d.proof_publication_partition_bytes != PROOF_PUBLICATION_PARTITION_BYTES)
        || d.retention_allocation_bytes
            .checked_sub(d.proof_publication_partition_bytes)
            .is_none_or(|remaining| {
                remaining < d.retained_bytes_per_execution || remaining < d.command_metadata_bytes
            })
        || d.retained_bytes_per_execution == 0
        || d.command_metadata_bytes == 0
        || d.retained_bytes_per_execution > d.retention_allocation_bytes
        || d.command_metadata_bytes > d.retention_allocation_bytes
        || d.valid_from_unix_seconds >= d.valid_until_unix_seconds
        || d.valid_until_unix_seconds
            .checked_add(u64::from(d.maximum_timeout_seconds))
            .is_none_or(|end| end > d.authorized_host_until_unix_seconds)
        || proof.enforced_scratch_bytes != d.scratch_limit_bytes
        || proof
            .measured_free_bytes
            .checked_sub(proof.minimum_headroom_bytes)
            .is_none_or(|free| free < d.retention_allocation_bytes)
        || proof.original_evidence_sha256 != d.resource_evidence_sha256
        || !matches!(
            proof.profile.as_str(),
            PRODUCTION_PROOF | PRODUCTION_PROOF_V2 | PRODUCTION_PROOF_V3 | FIXTURE_PROOF
        )
    {
        return Err(invalid(
            "existing-host resource/lease closure is unsupported",
        ));
    }
    for value in [
        &d.handoff_id,
        &d.activation_id,
        &d.capability_id,
        &d.budget_id,
    ] {
        validate_id(value)?;
    }
    for value in [
        &d.source_inventory_sha256,
        &d.target_enrollment_sha256,
        &d.adapter_release_sha256,
        &d.sender_config_sha256,
        &d.standing_authority_sha256,
        &d.collector_release_sha256,
        &d.resource_evidence_sha256,
        &proof.host_identity_sha256,
        &proof.process_namespace_sha256,
        &proof.immutable_runtime_sha256,
        &proof.protected_path_network_sha256,
        &proof.tmpfs_quota_sha256,
        &proof.allocated_volume_sha256,
        &proof.retention_backup_closure_sha256,
        &proof.publication_guard_identity_sha256,
    ] {
        validate_digest(value)?;
    }
    let minimum = d
        .maximum_input_bytes
        .checked_add(d.maximum_output_bytes)
        .ok_or_else(|| invalid("existing-host byte closure overflow"))?;
    if d.retained_bytes_per_execution < minimum {
        return Err(invalid(
            "existing-host retention allowance omits inputs/outputs",
        ));
    }
    Ok(())
}

pub fn current(r: &impl StateReader) -> Result<Option<(Entity, Entity, PolicyData)>, LabError> {
    let Some((_, h)) = handoff::current(r)? else {
        return Ok(None);
    };
    let Some(p) = read(r, &key(CURRENT_PREFIX, &h.handoff_id))? else {
        return Ok(None);
    };
    let c: CurrentData = parse_stored(&p.data)?;
    if c.handoff_id != h.handoff_id || !c.active {
        return Err(conflict("existing-host policy revoked or misattributed"));
    }
    let entity = required(r, &key("existing_host_policy", &c.policy_sha256))?;
    let d: PolicyData = parse_stored(&entity.data)?;
    validate_policy(&d.document, &d.resource_proof)?;
    if entity.version != 1
        || d.policy_sha256 != c.policy_sha256
        || exposure::digest(&d.document)? != c.policy_sha256
        || d.document.handoff_id != h.handoff_id
        || d.document.budget_id != h.document.budget_id
        || d.source.binding.source_authority_sha256 != h.document.source_authority_sha256
        || d.source.binding.snapshot_sha256 != h.document.source_original_sha256
        || d.source.binding.source_head_sha256 != h.document.source_head
        || d.source.binding.source_sequence != h.document.source_sequence
        || exposure::digest(&d.source)? != d.document.source_inventory_sha256
    {
        return Err(corrupt("existing-host policy source identity differs"));
    }
    Ok(Some((p, entity, d)))
}
fn active_policy(
    c: &Envelope,
    r: &impl StateReader,
) -> Result<(ScopeBinding, PolicyData), LabError> {
    supplied(c, r)?;
    let (p, e, d) = current(r)?.ok_or_else(|| conflict("existing-host policy is not enrolled"))?;
    // Immutable historical rows were completely captured and CAS-bound at
    // enrollment. Per-use CAS binds their exact opening aggregate, not a new
    // historical scan. A future command changing their admission meaning must
    // invalidate this aggregate binding before allowing more work.
    let (opening, _) =
        handoff::current(r)?.ok_or_else(|| conflict("existing-host opening missing"))?;
    require_precondition(c, handoff::CURRENT_KEY)?;
    require_precondition(c, &opening.key)?;
    for k in [
        &p.key,
        &e.key,
        &key("budget", &d.document.budget_id),
        &key("existing_host_storage", &d.policy_sha256),
    ] {
        require_precondition(c, k)?;
    }
    let (ap, ad) =
        a::require_active(r)?.ok_or_else(|| conflict("existing-host activation missing"))?;
    require_precondition(c, &ap.key)?;
    if ad.activation_id != d.document.activation_id
        || ap.version != d.document.activation_current_version
    {
        return Err(conflict("existing-host activation changed"));
    }
    let (_, budget) = ex::budget(r, &d.document.budget_id)?;
    lab_accounting::indexed_budget_totals(&budget.authority, &budget.totals)
        .and_then(|b| b.check_existing_claim())
        .map_err(|_| conflict("existing-host budget unavailable"))?;
    let cap = ad
        .document
        .capabilities
        .iter()
        .find(|cap| cap.id() == d.document.capability_id)
        .ok_or_else(|| conflict("existing-host Tiny capability missing"))?;
    if !d.document.within_capability(cap) {
        return Err(conflict("existing-host capability/limits differ"));
    }
    let binding = ScopeBinding {
        policy_sha256: d.policy_sha256.clone(),
        current_version: p.version,
        activation: a::ActiveBinding {
            handoff_id: d.document.handoff_id.clone(),
            activation_id: ad.activation_id,
            current_version: ap.version,
            capability_id: cap.id().into(),
            target_enrollment_sha256: cap.target().into(),
            source_fence_fingerprint_sha256: ad.fence.source_fence_fingerprint_sha256,
        },
    };
    Ok((binding, d))
}
fn bound_scope(c: &Envelope, r: &impl StateReader) -> Result<Option<ex::ScopeData>, LabError> {
    let id = match ex::request(c)? {
        ex::Command::Submit(p) => Some(p.scope_id),
        ex::Command::Claim(p) | ex::Command::ConsumeStart(p) => {
            let (_, attempt) = ex::attempt(r, &p.attempt_id)?;
            Some(ex::execution(r, &attempt.execution_id)?.1.scope_id)
        }
        _ => None,
    };
    id.map(|id| ex::scope(r, &id).map(|(_, scope)| scope))
        .transpose()
}
pub fn selected(
    c: &Envelope,
    r: &impl StateReader,
) -> Result<Option<(ScopeBinding, PolicyData)>, LabError> {
    if !matches!(
        c.command_type.as_str(),
        "execution.scope_admit" | "execution.submit" | "attempt.claim" | "attempt.consume_start"
    ) {
        return Ok(None);
    }
    let explicit = c
        .preconditions
        .keys()
        .any(|k| k.starts_with(&format!("{CURRENT_PREFIX}:")));
    if matches!(crate::admin_registry::classify(c,r,None)?,
        Some(crate::admin_registry::AdministrativeFamily::Submit
            |crate::admin_registry::AdministrativeFamily::Claim
            |crate::admin_registry::AdministrativeFamily::ConsumeStart)) {
        if explicit {
            return Err(conflict("administrative registry cannot select existing-host policy"));
        }
        return Ok(None);
    }
    let present = match handoff::current(r)? {
        Some((_, h)) => read(r, &key(CURRENT_PREFIX, &h.handoff_id))?.is_some(),
        None => false,
    };
    if !present && !explicit {
        return Ok(None);
    }
    let scope = if c.command_type == "execution.scope_admit" {
        None
    } else {
        bound_scope(c, r)?
    };
    let bound = scope.as_ref().and_then(|s| s.existing_host_policy.as_ref());
    if bound.is_none() && !explicit {
        return Ok(None);
    }
    let (binding, data) = active_policy(c, r)?;
    if let Some(old) = bound {
        if old != &binding {
            return Err(conflict("existing-host scope policy changed"));
        }
        let scope = scope.as_ref().unwrap();
        check_scope(c, r, &scope.scope_id, &scope.document, None)?;
    } else if c.command_type != "execution.scope_admit" {
        return Err(conflict(
            "scope was not admitted under existing-host policy",
        ));
    }
    Ok(Some((binding, data)))
}
pub fn check_scope(
    c: &Envelope,
    r: &impl StateReader,
    scope_id: &str,
    doc: &ex::ScopeDocument,
    proposed: Option<&BTreeMap<String, a::EffectBinding>>,
) -> Result<ScopeBinding, LabError> {
    let (binding, data) = active_policy(c, r)?;
    check_scope_document(c,r,scope_id,doc,proposed,binding,&data.document)
}
fn check_scope_document(_c:&Envelope,r:&impl StateReader,scope_id:&str,doc:&ex::ScopeDocument,proposed:Option<&BTreeMap<String,a::EffectBinding>>,binding:ScopeBinding,document:&PolicyDocument)->Result<ScopeBinding,LabError>{
    if doc.budget_id != document.budget_id
        || doc.entries.is_empty()
        || doc.entries.len() > document.maximum_scope_entries as usize
    {
        return Err(conflict("existing-host scope selection exceeds policy"));
    }
    for entry in &doc.entries {
        if entry.remote_tiny_transport.is_some() {
            return Err(conflict(
                "existing-host policy excludes remote Tiny transport",
            ));
        }
        let effect = match proposed {
            Some(effects) => effects
                .get(&entry.specification_sha256)
                .cloned()
                .ok_or_else(|| invalid("existing-host exact effect missing"))?,
            None => {
                a::selected(r, scope_id, &entry.specification_sha256)?
                    .ok_or_else(|| conflict("existing-host operational scope missing"))?
                    .effect
            }
        };
        if effect.specification_sha256 != entry.specification_sha256
            || effect.instrument_sha256 != entry.instrument_sha256
            || effect.request_sha256 != entry.request_sha256
            || effect.resource_class != ex::ResourceClass::Cpu
            || effect.reservation_nano_usd != entry.maximum_reservation_nano_usd
            || a::check_effect(r, &effect)? != binding.activation
        {
            return Err(conflict(
                "existing-host entire selection is not the exact activated Tiny effect",
            ));
        }
        let a::Effect::Tiny {
            instrument,
            operation,
            request_bytes,
        } = effect.effect
        else {
            return Err(conflict(
                "existing-host policy excludes paid/provider/remote/generic effects",
            ));
        };
        let input = instrument
            .inputs
            .iter()
            .try_fold(request_bytes, |n, i| n.checked_add(i.size_bytes))
            .ok_or_else(|| invalid("existing-host input overflow"))?;
        let output = instrument
            .outputs
            .iter()
            .try_fold(0u64, |n, o| n.checked_add(o.maximum_bytes))
            .ok_or_else(|| invalid("existing-host output overflow"))?;
        if a::release_for_operation(&document.adapter_release_sha256,
            document.evaluation_release_sha256.as_deref(), &operation)
            != Some(instrument.adapter_release_sha256.as_str())
            || instrument.timeout_seconds > document.maximum_timeout_seconds
            || input > document.maximum_input_bytes
            || output > document.maximum_output_bytes
        {
            return Err(conflict(
                "existing-host Tiny runtime/input/output closure differs",
            ));
        }
    }
    Ok(binding)
}
pub fn charge_storage(
    c: &Envelope,
    r: &impl StateReader,
    binding: &ScopeBinding,
    proposed: &[Entity],
) -> Result<Vec<Entity>, LabError> {
    let (_, _, policy) = current(r)?.ok_or_else(|| conflict("existing-host policy missing"))?;
    if policy.policy_sha256 != binding.policy_sha256 {
        return Err(conflict("existing-host policy changed"));
    }
    charge_storage_document(c,r,binding,proposed,&policy.document)
}
fn charge_storage_document(c:&Envelope,r:&impl StateReader,binding:&ScopeBinding,proposed:&[Entity],document:&PolicyDocument)->Result<Vec<Entity>,LabError>{
    let e = required(r, &key("existing_host_storage", &binding.policy_sha256))?;
    require_precondition(c, &e.key)?;
    let mut data: StorageData = parse_stored(&e.data)?;
    if data.policy_sha256 != binding.policy_sha256 {
        return Err(corrupt("existing-host storage owner differs"));
    }
    let mut writes = Vec::new();
    let mut increase = document.command_metadata_bytes;
    if let ex::Command::Submit(p) = ex::request(c)? {
        if proposed
            .iter()
            .any(|e| e.key == key("execution", &p.execution_id) && e.version == 1)
        {
            if read(r, crate::operating_policy::result_storage::MIGRATION_KEY)?.is_some() {
                return Err(conflict("public result pool already migrated to policy-bound Tiny accounting"));
            }
            let k = key("existing_host_allocation", &p.execution_id);
            require_precondition(c, &k)?;
            absent(r, &k)?;
            increase = increase
                .checked_add(document.retained_bytes_per_execution)
                .ok_or_else(|| conflict("existing-host retention reservation overflow"))?;
            writes.push(created(
                "existing_host_allocation",
                &p.execution_id,
                to_value(AllocationData {
                    policy_sha256: binding.policy_sha256.clone(),
                    execution_id: p.execution_id.clone(),
                    lifecycle_retention_bytes: document.retained_bytes_per_execution,
                })?,
            ));
        }
    } else if matches!(
        c.command_type.as_str(),
        "attempt.claim" | "attempt.consume_start"
    ) {
        let p: ex::AttemptRequest = payload(&c.payload)?;
        let (_, attempt) = ex::attempt(r, &p.attempt_id)?;
        let e = required(r, &key("existing_host_allocation", &attempt.execution_id))?;
        require_precondition(c, &e.key)?;
        let allocation: AllocationData = parse_stored(&e.data)?;
        if allocation.policy_sha256 != binding.policy_sha256
            || allocation.execution_id != attempt.execution_id
            || allocation.lifecycle_retention_bytes != document.retained_bytes_per_execution
        {
            return Err(corrupt("existing-host lifecycle allocation differs"));
        }
    }
    data.reserved_retention_bytes = data
        .reserved_retention_bytes
        .checked_add(increase)
        .ok_or_else(|| conflict("existing-host retention reservation overflow"))?;
    let lifecycle_limit = document
        .retention_allocation_bytes
        .checked_sub(document.proof_publication_partition_bytes)
        .ok_or_else(|| corrupt("existing-host proof partition differs"))?;
    if data.reserved_retention_bytes > lifecycle_limit {
        return Err(conflict(
            "existing-host aggregate retention allocation exhausted",
        ));
    }
    writes.push(changed(e, to_value(data)?)?);
    Ok(writes)
}
pub fn charge_window_start(c: &Envelope, r: &impl StateReader, policy: &PolicyData,
    use_data: Option<&UseData>, preflight: bool, proposed: &[Entity]) -> Result<Vec<Entity>, LabError>
{
    let Some(window) = &policy.document.operating_window else { return Ok(vec![]); };
    if c.command_type != "attempt.consume_start" { return Ok(vec![]); }
    let (generation, observed_at) = if let Some(fresh) = use_data {
        (fresh.generation.as_str(), fresh.resource_proof.observed_at_unix_seconds)
    } else if preflight {
        // Preflight proposes only; the committed transition still requires fresh evidence.
        (window.generation.as_str(), policy.resource_proof.observed_at_unix_seconds)
    } else { return Err(invalid("window start requires qualified fresh resource evidence")); };
    operating_window::consume(c, r, window, generation, observed_at, proposed)
}

pub fn check_use(c: &Envelope, r: &impl StateReader, use_data: &UseData) -> Result<(), LabError> {
    let (binding, data) =
        selected(c, r)?.ok_or_else(|| invalid("existing-host use without policy selection"))?;
    validate_policy(&data.document, &use_data.resource_proof)?;
    let mut stable = use_data.resource_proof.clone();
    stable.observed_at_unix_seconds = data.resource_proof.observed_at_unix_seconds;
    // Current free space is a measurement, while the allocation/volume/quota
    // and minimum headroom are immutable. validate_policy checks the fresh
    // measurement still covers the entire reserved allocation conservatively.
    stable.measured_free_bytes = data.resource_proof.measured_free_bytes;
    if c.command_type != "attempt.consume_start"
        || use_data.command_request_sha256 != request_hash(c)?
        || use_data.policy != binding
        || use_data.sender_config_sha256 != data.document.sender_config_sha256
        || stable != data.resource_proof
        || !(data.document.valid_from_unix_seconds..data.document.valid_until_unix_seconds)
            .contains(&use_data.resource_proof.observed_at_unix_seconds)
    {
        return Err(conflict(
            "existing-host fresh use proof differs from exact policy/command",
        ));
    }
    validate_id(&use_data.generation)?;
    if data.document.operating_window.as_ref().is_some_and(|w| w.generation != use_data.generation) {
        return Err(conflict("existing-host window generation differs"));
    }
    validate_digest(&use_data.origin.sha256)?;
    Ok(())
}
/// Keep owned collector originals private even if a second copy is uploaded
/// to the public artifact store under the same content hash.
pub fn private_marks(
    r: &impl StateReader,
    originals: &[&handoff::PrivateArchiveIdentity],
) -> Result<Vec<Entity>, LabError> {
    let mut seen = BTreeSet::new();
    let mut writes = Vec::new();
    for o in originals {
        validate_digest(&o.sha256)?;
        if o.bytes > 1024 * 1024 || !seen.insert(o.sha256.clone()) {
            return Err(invalid("existing-host private custody identity differs"));
        }
        let k = key("private_archive", &o.sha256);
        let data =
            json!({"sha256":o.sha256,"bytes":o.bytes,"classification":"legacy_private_archive_v1"});
        if let Some(e) = read(r, &k)? {
            if e.data != data {
                return Err(conflict("existing-host private classification differs"));
            }
        } else {
            writes.push(created("private_archive", &o.sha256, data));
        }
    }
    Ok(writes)
}
pub fn decide(
    c: &Envelope,
    r: &impl StateReader,
    evidence: Option<&EnrollmentEvidence>,
) -> Result<Transition, LabError> {
    let b = capture(c, r)?;
    match request(c)? {
        Command::Enroll(p) => {
            let e = evidence
                .ok_or_else(|| invalid("fixed existing-host verifier evidence required"))?;
            if e.bindings != b
                || e.data.policy_sha256 != p.policy_sha256
                || exposure::digest(&e.data.document)? != p.policy_sha256
                || e.data.source != exposure::source_inventory(&b.source)?
            {
                return Err(conflict("existing-host enrollment snapshot/source changed"));
            }
            validate_policy(&e.data.document, &e.data.resource_proof)?;
            let h: handoff::HandoffData = parse_stored(&b.source.opening.data)?;
            let ad: a::ActivationData = parse_stored(&b.activation.data)?;
            let d = &e.data.document;
            match (&d.storage_v2, &e.data.enrollment_observation_v2) {
                (None, None) => (),
                (Some(_), Some(o)) => {
                    for hash in [
                        &o.nonce_sha256,
                        &o.command_request_sha256,
                        &o.policy_sha256,
                        &o.package_sha256,
                        &o.resource_proof_sha256,
                        &o.original.sha256,
                    ] {
                        validate_digest(hash)?;
                    }
                    validate_id(&o.generation)?;
                    if o.schema_version != 2
                        || o.command_request_sha256 != request_hash(c)?
                        || o.policy_sha256 != p.policy_sha256
                        || o.package_sha256 != d.resource_evidence_sha256
                        || o.resource_proof_sha256 != exposure::digest(&e.data.resource_proof)?
                        || o.observed_at_unix_seconds
                            != e.data.resource_proof.observed_at_unix_seconds
                        || o.original.sha256 == e.data.evidence_original.sha256
                    {
                        return Err(invalid("fresh enrollment original attribution differs"));
                    }
                }
                _ => return Err(invalid("fresh enrollment original version differs")),
            }
            if d.handoff_id != h.handoff_id
                || d.budget_id != h.document.budget_id
                || d.source_inventory_sha256 != exposure::digest(&e.data.source)?
                || d.activation_id != ad.activation_id
                || d.activation_current_version != b.activation_current.version
            {
                return Err(conflict("existing-host policy opening/activation differs"));
            }
            if !(d.valid_from_unix_seconds..d.valid_until_unix_seconds).contains(&e.data.resource_proof.observed_at_unix_seconds)
                || !ad.document.capabilities.iter().any(|cap| d.within_capability(cap)) {
                return Err(conflict("existing-host enrollment lacks the exact activated Tiny capability"));
            }
            // No policy replacement resets a prior retention allocation.
            if b.policy_current.is_some() || read(r,&key(staged::runtime::CURRENT,&h.handoff_id))?.is_some() {
                return Err(conflict(
                    "existing-host policy already enrolled; explicit successor migration required",
                ));
            }
            for kind in ["existing_host_policy", "existing_host_storage"] {
                let k = key(kind, &p.policy_sha256);
                require_precondition(c, &k)?;
                absent(r, &k)?;
            }
            if e.data.evidence_original.sha256 != d.resource_evidence_sha256 {
                return Err(invalid("existing-host closure evidence identity differs"));
            }
            let mut writes = vec![
                created("existing_host_policy", &p.policy_sha256, to_value(&e.data)?),
                created(
                    CURRENT_PREFIX,
                    &d.handoff_id,
                    to_value(CurrentData {
                        handoff_id: d.handoff_id.clone(),
                        policy_sha256: p.policy_sha256.clone(),
                        active: true,
                    })?,
                ),
                created(
                    "existing_host_storage",
                    &p.policy_sha256,
                    to_value(StorageData {
                        policy_sha256: p.policy_sha256.clone(),
                        reserved_retention_bytes: 0,
                    })?,
                ),
            ];
            if let Some(window) = &d.operating_window {
                let observed = e.data.enrollment_observation_v2.as_ref()
                    .ok_or_else(|| invalid("window requires attributed enrollment observation"))?;
                writes.extend(operating_window::enroll(c, r, window,
                    &observed.generation, observed.observed_at_unix_seconds)?);
            }
            writes.extend(private_marks(
                r,
                &[&e.data.evidence_original, &e.data.origin],
            )?);
            if let Some(o) = &e.data.enrollment_observation_v2 {
                writes.extend(private_marks(r, &[&o.original])?);
            }
            Ok(Transition {
                writes,
                outcome: json!({"existing_host_policy_enrolled":true,"financial_bound":false,"funding_changed":false,"holds_released":false,"modal_qualified":false,"dispatch_authorized":false}),
            })
        }
        Command::Revoke(p) => {
            let (e, _, data) =
                current(r)?.ok_or_else(|| conflict("existing-host policy missing"))?;
            if data.policy_sha256 != p.policy_sha256 {
                return Err(conflict("existing-host revocation owner differs"));
            }
            Ok(Transition {
                writes: vec![changed(
                    e,
                    to_value(CurrentData {
                        handoff_id: data.document.handoff_id,
                        policy_sha256: p.policy_sha256,
                        active: false,
                    })?,
                )?],
                outcome: json!({"existing_host_policy_active":false,"financial_bound":false,"holds_released":false,"dispatch_authorized":false}),
            })
        }
    }
}
