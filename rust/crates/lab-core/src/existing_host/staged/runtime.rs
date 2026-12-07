//! Versioned staged policy transitions. Store-owned evidence is mandatory.
use super::*;
use crate::existing_host as old;
use crate::{activation as a, execution as ex, *};
pub const CURRENT: &str = "existing_host_staged_policy_current";
pub const POLICY: &str = "existing_host_staged_policy";
pub const USE: &str = "existing_host_staged_use";
pub const REVOKE: &str = "authority.existing_host_revoke_staged";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyDataV5 {
    pub policy_sha256: String,
    pub document: PolicyEnvelopeV5,
    pub source: lab_accounting::legacy_exposure::SourceInventory,
    pub resource_proof: ResourceProofV1,
    pub evidence_original: handoff::PrivateArchiveIdentity,
    pub origin: handoff::PrivateArchiveIdentity,
    pub enrollment_observation_v2: old::EnrollmentObservationV2,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentEvidence {
    pub bindings: old::EnrollmentBindings,
    pub data: PolicyDataV5,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UseDataV1 {
    pub command_request_sha256: String,
    pub generation: String,
    pub policy: old::ScopeBinding,
    pub sender_config_sha256: String,
    pub resource_proof: ResourceProofV1,
    pub evidence_original: handoff::PrivateArchiveIdentity,
    pub origin: handoff::PrivateArchiveIdentity,
}
pub fn is_command(k: &str) -> bool {
    matches!(k, ENROLL_COMMAND | REVOKE)
}
pub fn request(c: &Envelope) -> Result<old::EnrollRequest, LabError> {
    if !is_command(&c.command_type) {
        return Err(invalid("not staged policy command"));
    }
    let p: old::EnrollRequest = payload(&c.payload)?;
    validate_digest(&p.policy_sha256)?;
    Ok(p)
}
pub fn capture(c: &Envelope, r: &impl StateReader) -> Result<old::EnrollmentBindings, LabError> {
    request(c)?;
    let b = old::capture_selection(c, r, c.command_type == ENROLL_COMMAND, CURRENT)?;
    if c.command_type == ENROLL_COMMAND {
        let h: handoff::HandoffData = parse_stored(&b.source.opening.data)?;
        require_precondition(c, &key(old::CURRENT_PREFIX, &h.handoff_id))?;
        if read(r, &key(old::CURRENT_PREFIX, &h.handoff_id))?.is_some() {
            return Err(conflict("legacy policy requires explicit migration"));
        }
    }
    Ok(b)
}
pub fn capture_start(c:&Envelope,r:&impl StateReader)->Result<old::EnrollmentBindings,LabError>{
 if c.command_type!="attempt.consume_start" || selected(c,r)?.is_none(){return Err(invalid("staged start selection missing"));}
 old::capture_selection(c,r,false,CURRENT)
}
pub fn validate_policy(p: &PolicyEnvelopeV5, proof: &ResourceProofV1) -> Result<(), LabError> {
    EnrollmentEvidenceV1 {
        schema_version: 1,
        profile: "existing_host_staged_enrollment_evidence_v1".into(),
        policy: p.clone(),
        resource: proof.clone(),
    }
    .validate_shape()?;
    let d = &p.window_policy;
    let w = d
        .operating_window
        .as_ref()
        .ok_or_else(|| invalid("staged window missing"))?;
    w.validate()?;
    let s = d
        .storage_v2
        .as_ref()
        .ok_or_else(|| invalid("staged storage missing"))?;
    for hash in [
        &s.plan_sha256,
        &s.collector_configuration_sha256,
        &d.source_inventory_sha256,
        &d.target_enrollment_sha256,
        &d.adapter_release_sha256,
        &d.sender_config_sha256,
        &d.standing_authority_sha256,
        &d.collector_release_sha256,
        &d.resource_evidence_sha256,
    ] {
        validate_digest(hash)?;
    }
    for id in [
        &d.handoff_id,
        &d.activation_id,
        &d.capability_id,
        &d.budget_id,
    ] {
        validate_id(id)?;
    }
    if s.schema_version != 2
        || s.reserved_baseline_preparation_collection_bytes != d.proof_publication_partition_bytes
        || d.retention_allocation_bytes
            .checked_sub(s.reserved_baseline_preparation_collection_bytes)
            != Some(s.new_lifecycle_capacity_bytes)
        || s.new_lifecycle_capacity_bytes == 0
        || d.activation_current_version == 0
        || !(1..=3600).contains(&d.maximum_timeout_seconds)
        || d.maximum_input_bytes == 0
        || d.maximum_output_bytes == 0
        || d.maximum_input_bytes > crate::tiny::MAX_ARTIFACT_BYTES
        || d.maximum_output_bytes > crate::tiny::MAX_ARTIFACT_BYTES
        || !(1..=16).contains(&d.maximum_scope_entries)
        || d.scratch_limit_bytes == 0
        || d.retention_allocation_bytes == 0
        || d.retention_allocation_bytes
            .checked_sub(d.proof_publication_partition_bytes)
            .is_none_or(|v| v < d.retained_bytes_per_execution || v < d.command_metadata_bytes)
        || d.retained_bytes_per_execution == 0
        || d.command_metadata_bytes == 0
        || d.retained_bytes_per_execution > d.retention_allocation_bytes
        || d.command_metadata_bytes > d.retention_allocation_bytes
        || d.valid_from_unix_seconds >= d.valid_until_unix_seconds
        || d.valid_from_unix_seconds < w.valid_from_unix_seconds
        || d.valid_until_unix_seconds > w.valid_until_unix_seconds
        || d.valid_until_unix_seconds
            .checked_add(u64::from(d.maximum_timeout_seconds))
            .is_none_or(|v| v > d.authorized_host_until_unix_seconds)
        || proof
            .measured_free_bytes
            .checked_sub(proof.minimum_headroom_bytes)
            .is_none_or(|v| v < d.retention_allocation_bytes)
        || d.maximum_input_bytes
            .checked_add(d.maximum_output_bytes)
            .is_none_or(|v| v > d.retained_bytes_per_execution)
    {
        return Err(invalid("staged resource/lease closure differs"));
    }
    Ok(())
}
pub fn current(r: &impl StateReader) -> Result<Option<(Entity, Entity, PolicyDataV5)>, LabError> {
    let Some((_, h)) = handoff::current(r)? else {
        return Ok(None);
    };
    let Some(pointer) = read(r, &key(CURRENT, &h.handoff_id))? else {
        return Ok(None);
    };
    let c: old::CurrentData = parse_stored(&pointer.data)?;
    if !c.active || c.handoff_id != h.handoff_id {
        return Err(conflict("staged policy revoked or misattributed"));
    }
    if read(r, &key(old::CURRENT_PREFIX, &h.handoff_id))?.is_some() {
        return Err(conflict("legacy and staged policies cannot coexist"));
    }
    let e = required(r, &key(POLICY, &c.policy_sha256))?;
    let d: PolicyDataV5 = parse_stored(&e.data)?;
    validate_policy(&d.document, &d.resource_proof)?;
    let p = &d.document.window_policy;
    if e.version != 1
        || d.policy_sha256 != c.policy_sha256
        || exposure::digest(&d.document)? != c.policy_sha256
        || p.handoff_id != h.handoff_id
        || p.budget_id != h.document.budget_id
        || d.source.binding.source_authority_sha256 != h.document.source_authority_sha256
        || d.source.binding.snapshot_sha256 != h.document.source_original_sha256
        || d.source.binding.source_head_sha256 != h.document.source_head
        || d.source.binding.source_sequence != h.document.source_sequence
        || exposure::digest(&d.source)? != p.source_inventory_sha256
    {
        return Err(corrupt("staged policy source differs"));
    }
    Ok(Some((pointer, e, d)))
}
fn active(
    c: &Envelope,
    r: &impl StateReader,
) -> Result<(old::ScopeBinding, PolicyDataV5), LabError> {
    old::supplied(c, r)?;
    let (p, e, data) = current(r)?.ok_or_else(|| conflict("staged policy missing"))?;
    let d = &data.document.window_policy;
    let (opening, _) = handoff::current(r)?.ok_or_else(|| conflict("staged opening missing"))?;
    for k in [
        handoff::CURRENT_KEY,
        &opening.key,
        &p.key,
        &e.key,
        &key("budget", &d.budget_id),
        &key("existing_host_storage", &data.policy_sha256),
    ] {
        require_precondition(c, k)?;
    }
    let (ap, ad) = a::require_active(r)?.ok_or_else(|| conflict("staged activation missing"))?;
    require_precondition(c, &ap.key)?;
    if ad.activation_id != d.activation_id || ap.version != d.activation_current_version {
        return Err(conflict("staged activation changed"));
    }
    let (_, budget) = ex::budget(r, &d.budget_id)?;
    lab_accounting::indexed_budget_totals(&budget.authority, &budget.totals)
        .and_then(|b| b.check_existing_claim())
        .map_err(|_| conflict("staged budget unavailable"))?;
    let cap = ad
        .document
        .capabilities
        .iter()
        .find(|cap| cap.id() == d.capability_id)
        .ok_or_else(|| conflict("staged capability missing"))?;
    if !d.within_capability(cap) {
        return Err(conflict("staged capability differs"));
    }
    let binding = old::ScopeBinding {
        policy_sha256: data.policy_sha256.clone(),
        current_version: p.version,
        activation: a::ActiveBinding {
            handoff_id: d.handoff_id.clone(),
            activation_id: ad.activation_id,
            current_version: ap.version,
            capability_id: cap.id().into(),
            target_enrollment_sha256: cap.target().into(),
            source_fence_fingerprint_sha256: ad.fence.source_fence_fingerprint_sha256,
        },
    };
    Ok((binding, data))
}
pub fn selected(
    c: &Envelope,
    r: &impl StateReader,
) -> Result<Option<(old::ScopeBinding, PolicyDataV5)>, LabError> {
    let staged_recovery=c.command_type=="execution.recover" && a::require_active(r)?.is_some_and(|(_,a)|matches!((a.document.schema_version,a.document.profile.as_str()),(3,a::STAGED_TINY_PROFILE)|(4,a::COMPOSITE_PROFILE)));
    if !staged_recovery && !matches!(
        c.command_type.as_str(),
        "execution.scope_admit" | "execution.submit" | "attempt.claim" | "attempt.consume_start"
    ) {
        return Ok(None);
    }
    let explicit = c
        .preconditions
        .keys()
        .any(|k| k.starts_with(&format!("{CURRENT}:")));
    if matches!(
        crate::admin_registry::classify(c, r, None)?,
        Some(
            crate::admin_registry::AdministrativeFamily::Submit
                | crate::admin_registry::AdministrativeFamily::Claim
                | crate::admin_registry::AdministrativeFamily::ConsumeStart
        )
    ) {
        if explicit {
            return Err(conflict("registry cannot select staged policy"));
        }
        return Ok(None);
    }
    let present = match handoff::current(r)? {
        Some((_, h)) => read(r, &key(CURRENT, &h.handoff_id))?.is_some(),
        None => false,
    };
    if !present && !explicit {
        return Ok(None);
    }
    let scope = if c.command_type == "execution.scope_admit" {
        None
    } else {
        if staged_recovery {let ex::Command::Recover(request)=ex::request(c)? else{unreachable!()};let (_,execution)=ex::execution(r,&request.execution_id)?;Some(ex::scope(r,&execution.scope_id)?.1)} else {old::bound_scope(c, r)?}
    };
    let bound = scope.as_ref().and_then(|s| s.existing_host_policy.as_ref());
    if bound.is_none() && !explicit {
        return Ok(None);
    }
    let (binding, data) = active(c, r)?;
    if let Some(old_binding) = bound {
        if old_binding != &binding {
            return Err(conflict("staged scope policy changed"));
        }
        let s = scope.as_ref().unwrap();
        check_scope(c, r, &s.scope_id, &s.document, None)?;
    } else if c.command_type != "execution.scope_admit" {
        return Err(conflict("scope not admitted staged"));
    }
    Ok(Some((binding, data)))
}
pub fn check_scope(
    c: &Envelope,
    r: &impl StateReader,
    id: &str,
    doc: &ex::ScopeDocument,
    proposed: Option<&BTreeMap<String, a::EffectBinding>>,
) -> Result<old::ScopeBinding, LabError> {
    let (b, d) = active(c, r)?;
    old::check_scope_document(c, r, id, doc, proposed, b, &d.document.window_policy)
}
pub fn check_use(c: &Envelope, r: &impl StateReader, u: &UseDataV1) -> Result<(), LabError> {
    let (b, d) = selected(c, r)?.ok_or_else(|| invalid("staged use without selected policy"))?;
    validate_policy(&d.document, &u.resource_proof)?;
    let mut stable = u.resource_proof.clone();
    stable.observed_at_unix_seconds = d.resource_proof.observed_at_unix_seconds;
    stable.measured_free_bytes = d.resource_proof.measured_free_bytes;
    stable.engine_volume.measured_free_bytes=d.resource_proof.engine_volume.measured_free_bytes;
    stable.engine_volume.measured_free_inodes=d.resource_proof.engine_volume.measured_free_inodes;
    if let (Some(fresh),Some(enrolled))=(&mut stable.memory_capacity,&d.resource_proof.memory_capacity){fresh.minimum_mem_available_bytes=enrolled.minimum_mem_available_bytes;}
    let p = &d.document.window_policy;
    if c.command_type != "attempt.consume_start"
        || u.command_request_sha256 != request_hash(c)?
        || u.policy != b
        || u.sender_config_sha256 != p.sender_config_sha256
        || stable != d.resource_proof
        || !(p.valid_from_unix_seconds..p.valid_until_unix_seconds)
            .contains(&u.resource_proof.observed_at_unix_seconds)
        || p.operating_window
            .as_ref()
            .is_none_or(|w| w.generation != u.generation)
    {
        return Err(conflict("staged use differs from exact policy/request"));
    }
    validate_id(&u.generation)?;
    validate_digest(&u.origin.sha256)?;
    Ok(())
}
pub fn charge(
    c: &Envelope,
    r: &impl StateReader,
    b: &old::ScopeBinding,
    data: &PolicyDataV5,
    u: Option<&UseDataV1>,
    preflight: bool,
    proposed: &[Entity],
) -> Result<Vec<Entity>, LabError> {
    let mut writes = old::charge_storage_document(c, r, b, proposed, &data.document.window_policy)?;
    if c.command_type == "attempt.consume_start" && !preflight {
        let u = u.ok_or_else(|| invalid("fresh staged use required"))?;
        let w = data
            .document
            .window_policy
            .operating_window
            .as_ref()
            .ok_or_else(|| invalid("staged window missing"))?;
        writes.extend(old::operating_window::consume(
            c,
            r,
            w,
            &u.generation,
            u.resource_proof.observed_at_unix_seconds,
            proposed,
        )?);
    }
    Ok(writes)
}
pub fn decide(
    c: &Envelope,
    r: &impl StateReader,
    evidence: Option<&EnrollmentEvidence>,
) -> Result<Transition, LabError> {
    let p = request(c)?;
    let b = capture(c, r)?;
    if c.command_type == REVOKE {
        let (pointer, _, data) = current(r)?.ok_or_else(|| conflict("staged policy missing"))?;
        if data.policy_sha256 != p.policy_sha256 {
            return Err(conflict("staged revocation owner differs"));
        }
        return Ok(Transition {
            writes: vec![changed(
                pointer,
                to_value(old::CurrentData {
                    handoff_id: data.document.window_policy.handoff_id,
                    policy_sha256: p.policy_sha256,
                    active: false,
                })?,
            )?],
            outcome: json!({"staged_policy_active":false,"holds_released":false,"dispatch_authorized":false}),
        });
    }
    let e = evidence.ok_or_else(|| invalid("owned staged verifier evidence required"))?;
    if e.bindings != b
        || e.data.policy_sha256 != p.policy_sha256
        || exposure::digest(&e.data.document)? != p.policy_sha256
        || e.data.source != exposure::source_inventory(&b.source)?
    {
        return Err(conflict("staged enrollment snapshot/source changed"));
    }
    validate_policy(&e.data.document, &e.data.resource_proof)?;
    let h: handoff::HandoffData = parse_stored(&b.source.opening.data)?;
    let ad: a::ActivationData = parse_stored(&b.activation.data)?;
    let d = &e.data.document.window_policy;
    let o = &e.data.enrollment_observation_v2;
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
        || o.observed_at_unix_seconds != e.data.resource_proof.observed_at_unix_seconds
        || o.original.sha256 == e.data.evidence_original.sha256
        || e.data.evidence_original.sha256 != d.resource_evidence_sha256
    {
        return Err(invalid("staged fresh enrollment attribution differs"));
    }
    if d.handoff_id != h.handoff_id
        || d.budget_id != h.document.budget_id
        || d.source_inventory_sha256 != exposure::digest(&e.data.source)?
        || d.activation_id != ad.activation_id
        || d.activation_current_version != b.activation_current.version
        || !(d.valid_from_unix_seconds..d.valid_until_unix_seconds)
            .contains(&e.data.resource_proof.observed_at_unix_seconds)
        || !ad
            .document
            .capabilities
            .iter()
            .any(|cap| d.within_capability(cap))
    {
        return Err(conflict("staged enrollment opening/activation differs"));
    }
    require_precondition(c, &key(old::CURRENT_PREFIX, &h.handoff_id))?;
    if b.policy_current.is_some() || read(r, &key(old::CURRENT_PREFIX, &h.handoff_id))?.is_some() {
        return Err(conflict("policy successor requires explicit migration"));
    }
    for kind in [POLICY, "existing_host_storage"] {
        let k = key(kind, &p.policy_sha256);
        require_precondition(c, &k)?;
        absent(r, &k)?;
    }
    let mut writes = vec![
        created(POLICY, &p.policy_sha256, to_value(&e.data)?),
        created(
            CURRENT,
            &d.handoff_id,
            to_value(old::CurrentData {
                handoff_id: d.handoff_id.clone(),
                policy_sha256: p.policy_sha256.clone(),
                active: true,
            })?,
        ),
        created(
            "existing_host_storage",
            &p.policy_sha256,
            to_value(old::StorageData {
                policy_sha256: p.policy_sha256.clone(),
                reserved_retention_bytes: 0,
            })?,
        ),
    ];
    let window = d
        .operating_window
        .as_ref()
        .ok_or_else(|| invalid("staged window missing"))?;
    writes.extend(old::operating_window::enroll(
        c,
        r,
        window,
        &o.generation,
        o.observed_at_unix_seconds,
    )?);
    writes.extend(old::private_marks(
        r,
        &[&e.data.evidence_original, &e.data.origin, &o.original],
    )?);
    Ok(Transition {
        writes,
        outcome: json!({"staged_policy_enrolled":true,"financial_bound":false,"funding_changed":false,"holds_released":false,"dispatch_authorized":false}),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn staged_command_accepts_only_policy_identity_not_caller_proof() {
        let mut c:Envelope=serde_json::from_value(json!({"schema_version":2,"command_id":"staged-command","expected_head":null,"preconditions":{},"type":ENROLL_COMMAND,"payload":{"policy_sha256":"a".repeat(64)}})).unwrap();
        request(&c).unwrap();
        assert!(ex::is_command(ENROLL_COMMAND));
        c.payload["resource_proof"] = json!({"profile":PROOF_PROFILE});
        assert!(request(&c).is_err());
    }
}
