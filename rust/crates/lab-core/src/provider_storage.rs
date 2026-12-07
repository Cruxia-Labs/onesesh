//! Finite provider-result custody reservations. These are storage allocations,
//! never financial, transport, tool, continuation or scientific authority.
use crate::{execution as ex, investigator as inv, Envelope, LabError, StateReader, Transition};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;

pub const COMMAND: &str = "provider_storage.reserve";
pub const CLOSE_COMMAND: &str = "provider_storage.close_terminal";
pub const MAX_ENTRIES: usize = 16;
pub const MAX_PRIVATE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_METADATA_BYTES: u64 = 64 * 1024;
pub const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
pub const MAX_PLAN_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits { pub maximum_payload_bytes: u64, pub maximum_files: u64 }
impl Limits {
    pub fn checked_add(self, other: Self) -> Result<Self, LabError> {
        Ok(Self {
            maximum_payload_bytes: self.maximum_payload_bytes.checked_add(other.maximum_payload_bytes)
                .ok_or_else(|| invalid("provider storage byte overflow"))?,
            maximum_files: self.maximum_files.checked_add(other.maximum_files)
                .ok_or_else(|| invalid("provider storage file overflow"))?,
        })
    }
    pub fn contains(self, other: Self) -> bool {
        other.maximum_payload_bytes <= self.maximum_payload_bytes && other.maximum_files <= self.maximum_files
    }
}
pub const ZERO: Limits = Limits { maximum_payload_bytes: 0, maximum_files: 0 };
/// Frozen schema-one semantics. Existing allocations and their publication
/// binding identities retain this exact ceiling; no recovery upgrade is inferred.
pub const LEGACY_PER_EXECUTION: Limits = Limits {
    maximum_payload_bytes: 2 * (3 * MAX_PRIVATE_BYTES + MAX_METADATA_BYTES + MAX_RECEIPT_BYTES),
    maximum_files: 10,
};
pub const PUBLICATION_PROFILE_V2: &str = "provider_full_result_one_lost_publication_v2";
/// Five full result objects plus ONE additional largest-object publication.
/// This is prospective room for a durable intact debit whose object publication
/// was lost. It grants no transport resend, refund, or torn-journal repair.
pub const PER_EXECUTION: Limits = Limits {
    maximum_payload_bytes: 2 * (4 * MAX_PRIVATE_BYTES + MAX_METADATA_BYTES + MAX_RECEIPT_BYTES),
    maximum_files: 12,
};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub execution_id: String,
    pub attempt_id: String,
    pub scope_id: String,
    pub scope_sha256: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub investigator_id: String,
    pub investigator_request_version: u64,
    pub request_bytes: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_profile: Option<String>,
    pub authority_generation: String,
    pub canonical_plan_sha256: String,
    pub guard_identity_sha256: String,
    pub pool: Limits,
    pub tiny_reserved: Limits,
    /// Actual guard charge when the first logical allocation was admitted.
    /// Later plans retain it, rather than charging our own publications again.
    pub baseline_charged: Limits,
    pub entries: Vec<Entry>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_profile: Option<String>,
    pub plan_sha256: String,
    pub authority_generation: String,
    pub canonical_plan_sha256: String,
    pub guard_identity_sha256: String,
    pub entry: Entry,
    pub maximum: Limits,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub authority_generation: String,
    pub canonical_plan_sha256: String,
    pub guard_identity_sha256: String,
    pub pool: Limits,
    pub tiny_reserved: Limits,
    pub baseline_charged: Limits,
    pub reserved: Limits,
    pub allocations: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request { pub plan_sha256: String }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CloseRequest {
    pub execution_id: String,
    pub charged: Limits,
}
#[derive(Clone, Debug)]
pub struct Evidence { pub plan: Plan }
fn invalid(s: &str) -> LabError { LabError::Invalid(s.into()) }
fn conflict(s: &str) -> LabError { LabError::Conflict(s.into()) }
fn record<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    crate::canonical_record_bytes(&serde_json::to_value(v).map_err(|_| invalid("provider storage encoding"))?)
}
pub fn plan_digest(plan: &Plan) -> Result<String, LabError> {
    use sha2::{Digest, Sha256};
    Ok(format!("{:x}", Sha256::digest(record(plan)?)))
}
pub fn is_command(kind: &str) -> bool { kind == COMMAND }
pub fn request(c: &Envelope) -> Result<Request, LabError> {
    if !is_command(&c.command_type) { return Err(invalid("not a provider storage command")); }
    let p: Request = serde_json::from_value(c.payload.clone()).map_err(|_| invalid("provider storage request fields"))?;
    crate::validate_digest(&p.plan_sha256)?;
    Ok(p)
}
pub fn validate(c: &Envelope) -> Result<(), LabError> { request(c).map(|_| ()) }
impl Plan {
    pub fn per_execution(&self) -> Result<Limits, LabError> {
        match (self.schema_version,self.publication_profile.as_deref()) {
            (1,None)=>Ok(LEGACY_PER_EXECUTION),
            (2,Some(PUBLICATION_PROFILE_V2))=>Ok(PER_EXECUTION),
            _=>Err(invalid("provider storage publication profile differs")),
        }
    }
}
pub fn validate_plan(p: &Plan) -> Result<(), LabError> {
    p.per_execution()?;
    if p.entries.is_empty() || p.entries.len() > MAX_ENTRIES
        || record(p)?.len() > MAX_PLAN_BYTES {
        return Err(invalid("provider storage plan bound"));
    }
    crate::validate_id(&p.authority_generation)?;
    for d in [&p.canonical_plan_sha256, &p.guard_identity_sha256] { crate::validate_digest(d)?; }
    let mut previous: Option<&str> = None;
    let mut attempts = BTreeSet::new();
    for e in &p.entries {
        for id in [&e.execution_id, &e.attempt_id, &e.scope_id, &e.investigator_id] { crate::validate_id(id)?; }
        for d in [&e.scope_sha256, &e.specification_sha256, &e.instrument_sha256, &e.request_sha256] { crate::validate_digest(d)?; }
        if previous.is_some_and(|id| id >= e.execution_id.as_str()) || !attempts.insert(&e.attempt_id)
            || e.investigator_request_version != 1 || e.request_bytes == 0 || e.request_bytes > MAX_PRIVATE_BYTES {
            return Err(invalid("provider storage entry order or ownership"));
        }
        previous = Some(&e.execution_id);
    }
    if !p.pool.contains(p.tiny_reserved.checked_add(p.baseline_charged)?) {
        return Err(invalid("provider storage root capacity"));
    }
    Ok(())
}
pub fn usage_key(guard: &str) -> String { format!("provider_storage_usage:{guard}") }
pub fn allocation_key(execution: &str) -> String { format!("provider_storage_allocation:{execution}") }
pub fn closure_key(execution: &str) -> String { format!("provider_storage_closure:{execution}") }

/// Close a terminal allocation after the store has authenticated its durable
/// storage charge and fenced publishers. Retain its original allocation for
/// provenance. Nothing here settles the provider's bill.
pub fn close_terminal(
    command: &Envelope,
    reader: &impl StateReader,
    observed_charge: Limits,
) -> Result<Transition, LabError> {
    crate::validate_envelope(command)?;
    if command.command_type != CLOSE_COMMAND {
        return Err(invalid("not a terminal provider storage close command"));
    }
    let request: CloseRequest = crate::payload(&command.payload)?;
    crate::validate_id(&request.execution_id)?;
    if request.charged != observed_charge {
        return Err(conflict("provider storage charge differs from durable publication"));
    }
    for (key, version) in &command.preconditions {
        if crate::read(reader, key)?.map_or(0, |row| row.version) != *version {
            return Err(conflict("provider storage close precondition changed"));
        }
    }
    let allocation_key = allocation_key(&request.execution_id);
    let allocation_entity = crate::required(reader, &allocation_key)?;
    let allocation: Allocation = crate::parse_stored(&allocation_entity.data)?;
    let usage_key = usage_key(&allocation.guard_identity_sha256);
    let usage_entity = crate::required(reader, &usage_key)?;
    let mut usage: Usage = crate::parse_stored(&usage_entity.data)?;
    let (execution_entity, execution) = ex::execution(reader, &request.execution_id)?;
    let (attempt_entity, attempt) = ex::attempt(reader, &allocation.entry.attempt_id)?;
    let close_key = closure_key(&request.execution_id);
    let paused = crate::required(reader, "lab:control")?;
    let capacity_key = "resource_capacity:investigator";
    let capacity_entity = crate::required(reader, capacity_key)?;
    let capacity: ex::CapacityData = crate::parse_stored(&capacity_entity.data)?;
    for key in [allocation_key.as_str(), usage_key.as_str(), execution_entity.key.as_str(),
        attempt_entity.key.as_str(), close_key.as_str(), "lab:control", capacity_key] {
        crate::require_precondition(command, key)?;
    }
    crate::absent(reader, &close_key)?;
    if allocation_entity.version != 1
        || paused.data != json!({"paused":true})
        || capacity.active_attempt_ids.contains(&attempt.attempt_id)
        || execution.hard_conflict
        || allocation.entry != entry(reader, &request.execution_id, false)?
        || allocation.guard_identity_sha256 != usage.guard_identity_sha256
        || allocation.canonical_plan_sha256 != usage.canonical_plan_sha256
        || allocation.authority_generation != usage.authority_generation
        || !allocation.maximum.contains(observed_charge)
        || !usage.reserved.contains(allocation.maximum)
    {
        return Err(conflict("provider storage close requires a paused and fenced terminal allocation"));
    }
    let collection_id = attempt.collection_id.as_deref()
        .ok_or_else(|| conflict("provider storage close lacks a retained outcome"))?;
    if attempt.status == ex::AttemptStatus::CancelledUnsent {
        let key = format!("provider_unsent:{collection_id}");
        crate::require_precondition(command, &key)?;
        let proof: crate::provider::UnsentEvidence = crate::parse_stored(&crate::required(reader, &key)?.data)?;
        if proof.attempt_id != attempt.attempt_id || proof.execution_id != execution.execution_id
            || proof.request_sha256 != allocation.entry.request_sha256 || observed_charge != ZERO {
            return Err(conflict("cancelled provider storage has no matching zero-charge proof"));
        }
    } else {
        let (entity, collection) = crate::provider::collection(reader, collection_id)?;
        crate::require_precondition(command, &entity.key)?;
        let binding = collection.binding;
        if binding.outcome.attempt_status() != Some(attempt.status)
            || binding.attempt_id != attempt.attempt_id || binding.execution_id != execution.execution_id
            || binding.request_sha256 != allocation.entry.request_sha256 {
            return Err(conflict("provider storage collection does not match the terminal attempt"));
        }
    }
    let released = Limits {
        maximum_payload_bytes: allocation.maximum.maximum_payload_bytes - observed_charge.maximum_payload_bytes,
        maximum_files: allocation.maximum.maximum_files - observed_charge.maximum_files,
    };
    usage.reserved.maximum_payload_bytes -= released.maximum_payload_bytes;
    usage.reserved.maximum_files -= released.maximum_files;
    let closure = json!({"execution_id":request.execution_id,"attempt_id":attempt.attempt_id,
        "collection_id":collection_id,"charged":observed_charge,"released":released});
    Ok(Transition {
        writes: vec![
            crate::changed(usage_entity, crate::to_value(usage)?)?,
            crate::created("provider_storage_closure", &request.execution_id, closure),
        ],
        outcome: json!({"storage_closed":true,"released":released,"funds_changed":false,"dispatch_authorized":false}),
    })
}
pub fn entry(reader: &impl StateReader, id: &str, before_send: bool) -> Result<Entry, LabError> {
    let (_, execution) = ex::execution(reader, id)?;
    let (_, attempt) = ex::attempt(reader, &execution.current_attempt_id)?;
    if execution.resource_class != ex::ResourceClass::Investigator || execution.first_attempt_id != attempt.attempt_id
        || (before_send && !matches!(attempt.status, ex::AttemptStatus::Queued | ex::AttemptStatus::Dispatching)) {
        return Err(conflict("provider storage requires an original reserved investigator attempt"));
    }
    let owner = crate::required(reader, &format!("investigator_request:{id}"))?;
    let request: inv::InvestigatorRequestData = crate::parse_stored(&owner.data)?;
    if owner.version != 1 || request.execution_id != id || request.attempt_id != attempt.attempt_id
        || request.request_sha256 != execution.request_sha256 {
        return Err(conflict("provider storage request owner differs"));
    }
    if before_send { inv::require_execution_owner(reader, &execution, &attempt)?; }
    Ok(Entry { execution_id: id.into(), attempt_id: attempt.attempt_id,
        scope_id: execution.scope_id, scope_sha256: execution.scope_sha256,
        specification_sha256: execution.specification_sha256, instrument_sha256: execution.instrument_sha256,
        request_sha256: execution.request_sha256, investigator_id: request.investigator_id,
        investigator_request_version: owner.version, request_bytes: request.request_bytes })
}
pub fn decide(c: &Envelope, reader: &impl StateReader, evidence: &Evidence) -> Result<Transition, LabError> {
    crate::validate_envelope(c)?;
    let request = request(c)?;
    let p = &evidence.plan;
    validate_plan(p)?;
    let maximum=p.per_execution()?;
    if plan_digest(p)? != request.plan_sha256 { return Err(invalid("provider storage plan identity")); }
    for (key, version) in &c.preconditions {
        if crate::read(reader, key)?.map_or(0, |e| e.version) != *version {
            return Err(conflict("provider storage precondition changed"));
        }
    }
    let plan_key = format!("provider_storage_plan:{}", request.plan_sha256);
    crate::require_precondition(c, &plan_key)?;
    crate::absent(reader, &plan_key)?;
    let key = usage_key(&p.guard_identity_sha256);
    crate::require_precondition(c, &key)?;
    let prior = crate::read(reader, &key)?;
    let mut usage = match &prior {
        Some(e) => crate::parse_stored::<Usage>(&e.data)?,
        None => Usage { authority_generation: p.authority_generation.clone(), canonical_plan_sha256: p.canonical_plan_sha256.clone(),
            guard_identity_sha256: p.guard_identity_sha256.clone(), pool: p.pool, tiny_reserved: p.tiny_reserved,
            baseline_charged: p.baseline_charged, reserved: ZERO, allocations: 0 },
    };
    if usage.authority_generation != p.authority_generation || usage.canonical_plan_sha256 != p.canonical_plan_sha256
        || usage.guard_identity_sha256 != p.guard_identity_sha256 || usage.pool != p.pool
        || usage.tiny_reserved != p.tiny_reserved || usage.baseline_charged != p.baseline_charged {
        return Err(conflict("provider storage aggregate identity changed"));
    }
    let mut writes = Vec::new();
    for e in &p.entries {
        let k = allocation_key(&e.execution_id);
        crate::require_precondition(c, &k)?;
        crate::absent(reader, &k)?;
        for k in [format!("execution:{}",e.execution_id), format!("attempt:{}",e.attempt_id),
            format!("investigator_request:{}",e.execution_id), format!("investigator_session:{}",e.investigator_id)] {
            crate::require_precondition(c, &k)?;
        }
        if entry(reader, &e.execution_id, true)? != *e { return Err(conflict("provider storage exact reserved execution changed")); }
        usage.reserved = usage.reserved.checked_add(maximum)?;
        usage.allocations = usage.allocations.checked_add(1).ok_or_else(|| invalid("provider allocation count overflow"))?;
        let a = Allocation { publication_profile:p.publication_profile.clone(), plan_sha256: request.plan_sha256.clone(), authority_generation: p.authority_generation.clone(),
            canonical_plan_sha256: p.canonical_plan_sha256.clone(), guard_identity_sha256: p.guard_identity_sha256.clone(),
            entry: e.clone(), maximum };
        writes.push(crate::created("provider_storage_allocation", &e.execution_id, serde_json::to_value(a).map_err(|_| invalid("provider allocation encoding"))?));
    }
    if !usage.pool.contains(usage.baseline_charged.checked_add(usage.tiny_reserved)?.checked_add(usage.reserved)?) {
        return Err(conflict("provider storage cumulative reserve exhausted"));
    }
    let value = serde_json::to_value(&usage).map_err(|_| invalid("provider usage encoding"))?;
    writes.push(match prior { Some(e) => crate::changed(e, value)?, None => crate::created("provider_storage_usage", &p.guard_identity_sha256, value) });
    writes.push(crate::created("provider_storage_plan", &request.plan_sha256, serde_json::to_value(p).map_err(|_| invalid("provider plan encoding"))?));
    let mut outcome=json!({"plan_sha256":request.plan_sha256,"allocated_executions":p.entries.len(),
        "cumulative_allocations":usage.allocations,"reserved":usage.reserved,"storage_only":true,
        "dispatch_authorized":false,"funds_changed":false,"physical_capacity_qualified":false});
    if p.schema_version==2 {
        outcome["allocated_execution_ids"]=json!(p.entries.iter().map(|e|&e.execution_id).collect::<Vec<_>>());
    }
    Ok(Transition { writes, outcome })
}
