//! One finite, private observation of an imported obligation, not its resolution.
//!
//! These pure contracts neither authorize a read/send nor prove producer origin,
//! publication, source closure, settlement or available storage. A qualified
//! Store caller must bind actual bytes and enforce observation-ID uniqueness,
//! allocation, custody and current permission before retaining an observation.
//! Repetition requires a separately admitted provision; changing an ID alone
//! supplies neither capacity nor permission. Store admission is required for
//! the two closed commands; ordinary core decide cannot mint their evidence.
use super::*;
use crate::handoff::ImportedObligationData;

pub const PLAN_PROFILE: &str = "finite_imported_observation_plan_v1";
pub const MANIFEST_PROFILE: &str = "finite_imported_observation_manifest_v1";
pub const MAX_ROLE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
pub const MIN_MANIFEST_BYTES: u64 = 4096;
pub const MAX_ROLES: usize = 4;
pub const RESERVE_COMMAND: &str = "reconciliation_observation.reserve";
pub const RECORD_COMMAND: &str = "reconciliation_observation.record";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub observation_id: String,
    pub document_sha256: String,
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, RESERVE_COMMAND | RECORD_COMMAND)
}
pub fn request(command: &Envelope) -> Result<Request, LabError> {
    if !is_command(&command.command_type) { return Err(invalid("not a finite observation command")); }
    let r: Request = serde_json::from_value(command.payload.clone())
        .map_err(|_| invalid("finite observation command fields"))?;
    validate_id(&r.observation_id)?;
    validate_digest(&r.document_sha256)?;
    Ok(r)
}
pub fn validate(command: &Envelope) -> Result<(), LabError> { request(command).map(|_| ()) }

/// Closed role set. A role's bytes must follow its pinned instrument schema;
/// the label does not make arbitrary bytes qualified or safe to disclose.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum PrivateRole {
    BillingEvidence,
    InstrumentReport,
    ProducerReceipt,
    SourceRecord,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Visibility { PrivateOnly }

/// A complete projection is distinct from complete original source bytes.
/// Neither representation permits a truncated artifact to masquerade as whole.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Representation { ExactOriginal, InstrumentProjection }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OriginalBinding {
    pub handoff_id: String,
    pub imported_execution_id: String,
    pub source_execution_id: String,
    pub source_attempt_id: String,
    pub imported_obligation_sha256: String,
    pub source_rows_sha256: String,
    pub artifact_inventory_sha256: String,
    pub receipt_inventory_sha256: String,
    pub source_attempt_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoleBound {
    pub role: PrivateRole,
    pub representation: Representation,
    pub content_schema_sha256: String,
    pub maximum_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema_version: u32,
    pub profile: String,
    pub visibility: Visibility,
    pub authority_generation: String,
    pub observation_id: String,
    pub original: OriginalBinding,
    pub producer_release_sha256: String,
    pub instrument_release_sha256: String,
    pub instrument_contract_sha256: String,
    /// Ordered, distinct roles; one complete object per role in this observation.
    pub roles: Vec<RoleBound>,
    pub maximum_manifest_bytes: u64,
}

/// Computed maxima only, not a funded/physically reserved publication allowance.
/// Counts each role and the manifest conservatively, even if bytes deduplicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provision {
    pub plan_sha256: String,
    pub maximum_unique_payload_bytes: u64,
    pub maximum_unique_files: u64,
    pub maximum_charged_payload_bytes: u64,
    pub maximum_charged_files: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompleteObject {
    pub role: PrivateRole,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason { NotPresent, AccessRefused, ProducerUnqualified }

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UncertainReason { ReadInterrupted, AttributionUnresolved, ProducerOutcomeUnknown }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Disposition {
    /// All planned bounded observation objects are present. This never means the
    /// imported execution completed, its invoice settled, or its future is known.
    // A struct variant makes Serde enforce deny_unknown_fields here too. A unit
    // variant silently discarded extra fields in an internally tagged object.
    Observed {},
    Unavailable { role: PrivateRole, reason: UnavailableReason },
    /// No partial bytes for this role can be accepted as a complete object.
    Oversized { role: PrivateRole, observed_at_least_bytes: u64 },
    Uncertain { reason: UncertainReason },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub profile: String,
    pub visibility: Visibility,
    pub authority_generation: String,
    pub observation_id: String,
    pub plan_sha256: String,
    pub disposition: Disposition,
    /// Partial collection may contain complete objects for other roles. Partial
    /// object bytes, raw exception prose and unrestricted diagnostic keys are not
    /// part of this contract. An instrument report has its own pinned schema.
    pub objects: Vec<CompleteObject>,
}

fn source_id(id: &str) -> Result<(), LabError> {
    // Retain the imported codec's ID rules; do not reinterpret old source IDs as
    // native command IDs or silently rewrite them to a new encoding.
    if id.is_empty() || id.len() > 256 || id.contains('\0') {
        return Err(invalid("invalid imported observation source ID"));
    }
    Ok(())
}

/// Bind to an actual retained imported row supplied by the caller. A syntactically
/// valid row or release hash alone is not source/producer authentication.
pub fn validate_plan(plan: &Plan, original: &ImportedObligationData)
    -> Result<Provision, LabError>
{
    if plan.schema_version != 1 || plan.profile != PLAN_PROFILE
        || plan.roles.is_empty() || plan.roles.len() > MAX_ROLES
        || !(MIN_MANIFEST_BYTES..=MAX_MANIFEST_BYTES).contains(&plan.maximum_manifest_bytes) {
        return Err(invalid("invalid finite observation plan"));
    }
    validate_id(&plan.authority_generation)?;
    validate_id(&plan.observation_id)?;
    let b = &plan.original;
    source_id(&b.source_execution_id)?;
    source_id(&b.source_attempt_id)?;
    for h in [&b.handoff_id, &b.imported_execution_id, &b.imported_obligation_sha256,
        &b.source_rows_sha256, &b.artifact_inventory_sha256, &b.receipt_inventory_sha256,
        &b.source_attempt_sha256, &plan.producer_release_sha256,
        &plan.instrument_release_sha256, &plan.instrument_contract_sha256] {
        validate_digest(h)?;
    }
    if [&b.handoff_id, &b.imported_execution_id, &b.source_execution_id,
        &b.source_attempt_id].iter().any(|id| id.as_str() == plan.observation_id) {
        return Err(invalid("observation identity reuses an original identity"));
    }
    let mut attempts = original.source.attempts.iter()
        .filter(|a| a.source_attempt_id == b.source_attempt_id);
    let attempt = attempts.next()
        .ok_or_else(|| invalid("observation original attempt missing"))?;
    if attempts.next().is_some()
        || b.handoff_id != original.handoff_id
        || b.imported_execution_id != original.imported_id
        || b.source_execution_id != original.source.source_execution_id
        || b.imported_obligation_sha256 != crate::exposure::digest(original)?
        || b.source_rows_sha256 != original.source.source_rows_sha256
        || b.artifact_inventory_sha256 != original.source.artifact_references_sha256
        || b.receipt_inventory_sha256 != attempt.receipt_inventory_sha256
        || b.source_attempt_sha256 != crate::exposure::digest(attempt)? {
        return Err(invalid("observation original binding differs"));
    }
    let mut previous = None;
    let mut bytes = plan.maximum_manifest_bytes;
    for role in &plan.roles {
        if previous.is_some_and(|p| p >= role.role)
            || role.maximum_bytes == 0 || role.maximum_bytes > MAX_ROLE_BYTES {
            return Err(invalid("invalid private observation role bound"));
        }
        validate_digest(&role.content_schema_sha256)?;
        bytes = bytes.checked_add(role.maximum_bytes)
            .ok_or_else(|| invalid("observation provision overflow"))?;
        previous = Some(role.role);
    }
    let files = plan.roles.len() as u64 + 1;
    Ok(Provision {
        plan_sha256: crate::exposure::digest(plan)?,
        maximum_unique_payload_bytes: bytes,
        maximum_unique_files: files,
        maximum_charged_payload_bytes: bytes.checked_mul(2)
            .ok_or_else(|| invalid("observation provision overflow"))?,
        maximum_charged_files: files * 2,
    })
}

/// Produce exact canonical manifest bytes only after structural/source joins.
/// The caller still verifies actual private bytes and the qualified producer.
/// This function does not publish, record an outcome, or mutate the imported row.
pub fn manifest_bytes(plan: &Plan, original: &ImportedObligationData, manifest: &Manifest)
    -> Result<Vec<u8>, LabError>
{
    let provision = validate_plan(plan, original)?;
    if manifest.schema_version != 1 || manifest.profile != MANIFEST_PROFILE
        || manifest.authority_generation != plan.authority_generation
        || manifest.observation_id != plan.observation_id
        || manifest.plan_sha256 != provision.plan_sha256
        || manifest.objects.len() > plan.roles.len() {
        return Err(invalid("finite observation manifest binding differs"));
    }
    let declarations: BTreeMap<_, _> = plan.roles.iter().map(|r| (r.role, r)).collect();
    let mut previous = None;
    let mut hashes = BTreeMap::new();
    for object in &manifest.objects {
        let role = declarations.get(&object.role)
            .ok_or_else(|| invalid("undeclared observation role"))?;
        validate_digest(&object.sha256)?;
        if previous.is_some_and(|p| p >= object.role)
            || object.size_bytes == 0 || object.size_bytes > role.maximum_bytes
            || hashes.insert(&object.sha256, object.size_bytes)
                .is_some_and(|size| size != object.size_bytes) {
            return Err(invalid("invalid complete observation object"));
        }
        previous = Some(object.role);
    }
    match &manifest.disposition {
        Disposition::Observed {} => {
            if manifest.objects.len() != plan.roles.len() {
                return Err(invalid("observed disposition lacks planned objects"));
            }
        }
        Disposition::Unavailable { role, .. } | Disposition::Oversized { role, .. } => {
            let bound = declarations.get(role)
                .ok_or_else(|| invalid("unavailable observation role undeclared"))?;
            if manifest.objects.iter().any(|o| o.role == *role) {
                return Err(invalid("unavailable role has an accepted complete object"));
            }
            if let Disposition::Oversized { observed_at_least_bytes, .. } = &manifest.disposition {
                if *observed_at_least_bytes <= bound.maximum_bytes {
                    return Err(invalid("oversized observation does not exceed its bound"));
                }
            }
        }
        Disposition::Uncertain { .. } => (),
    }
    let bytes = canonical_record_bytes(&serde_json::to_value(manifest)
        .map_err(|_| invalid("observation manifest encoding failed"))?)?;
    if bytes.len() as u64 > plan.maximum_manifest_bytes {
        return Err(invalid("observation manifest exceeds its provision"));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "reconciliation_observation_tests.rs"]
mod tests;
