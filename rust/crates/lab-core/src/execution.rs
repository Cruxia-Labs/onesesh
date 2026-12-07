//! Closed authority, reservation, local completion and explicit recovery.
//! No provider effect, reusable permit, model acceptance or scientific claim.
//! Artifact evidence is reconstructed by the owning store, never caller JSON.
use super::*;
use crate::science::{self, GrantBinding};
use lab_accounting::{self as accounting, Authority, ExecutionLedger, IndexedBudget, Money};

pub const MAX_SCOPE_ENTRIES: usize = 32;
pub const MAX_OBJECT_BYTES: u64 = 16 * 1024 * 1024;
pub const LOCAL_COST_PROFILE: &str = "local_zero_external_v1";
pub const MAX_ATTEMPTS: usize = 64;
pub const MAX_OUTPUTS: usize = 32;
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ResourceClass {
    Investigator,
    Cpu,
    Gpu,
}
impl ResourceClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Investigator => "investigator",
            Self::Cpu => "cpu",
            Self::Gpu => "gpu",
        }
    }
    pub fn capacity(self) -> usize {
        match self {
            Self::Investigator | Self::Cpu => 2,
            Self::Gpu => 1,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDocument {
    pub schema_version: u32,
    pub budget_id: String,
    pub ceiling_nano_usd: Money,
    pub released_nano_usd: Money,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeEntry {
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub resource_class: ResourceClass,
    pub maximum_reservation_nano_usd: Money,
    pub grant_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_model_id: Option<String>,
    /// Explicit transport/target/reservation admission. None preserves legacy
    /// local semantics and cannot silently become a remote invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_tiny_transport: Option<crate::remote::Instrument>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeDocument {
    pub schema_version: u32,
    pub investigation_id: String,
    pub plan_sha256: String,
    pub budget_id: String,
    pub entries: Vec<ScopeEntry>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObjectBinding {
    pub artifact_sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LocalOutcome {
    Completed,
    Failed,
    Refused,
}
impl LocalOutcome {
    fn accounting(self) -> accounting::Status {
        match self {
            Self::Completed => accounting::Status::Completed,
            Self::Failed => accounting::Status::Failed,
            Self::Refused => accounting::Status::Refused,
        }
    }
    fn attempt(self) -> AttemptStatus {
        match self {
            Self::Completed => AttemptStatus::Completed,
            Self::Failed => AttemptStatus::Failed,
            Self::Refused => AttemptStatus::Refused,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutputBinding {
    pub slot: String,
    pub artifact_sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocalCollectionBinding {
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub receipt_sha256: String,
    pub outcome: LocalOutcome,
    pub outputs: Vec<OutputBinding>,
    pub checker_sha256: String,
    pub cost_profile: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocalCollectionData {
    pub collection_id: String,
    pub binding: LocalCollectionBinding,
    pub model_acceptance: bool,
    pub scientific_claim: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CostDocument {
    pub schema_version: u32,
    pub execution_id: String,
    pub attempt_id: String,
    pub cumulative_nano_usd: Money,
    pub source_reference: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CostObservationData {
    pub observation_id: String,
    pub artifact_sha256: String,
    pub document: CostDocument,
    pub billing_verified: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionConflictData {
    pub conflict_id: String,
    pub execution_id: String,
    pub artifact_sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Evidence {
    CalibrationStartSource { base: Box<Evidence>, source_sha256: String, source_head: String, source_sequence: u64, observed: u64, until: u64 },
    OlmoReplacementSource { base:Box<Evidence>, data:crate::olmo::RoleSourceUse },
    OlmoImageStatus(crate::olmo_import_status::Evidence),
    OlmoImageArchive(crate::olmo_import_archive::Evidence),
    OlmoImageCpu(crate::olmo_image_cpu::Evidence),
    OlmoSetupOwner,
    AdminRegistry { evidence: crate::admin_registry::Evidence },
    ReservedPaid { evidence: crate::reserved_paid::Evidence },
    Sandbox {
        evidence: crate::sandbox::Evidence,
    },
    ExistingHostStagedPolicy { evidence:crate::existing_host::staged::runtime::EnrollmentEvidence },
    ExistingHostStagedUse { base:Box<Evidence>, use_data:crate::existing_host::staged::runtime::UseDataV1 },
    ExistingHostPolicy {
        evidence: crate::existing_host::EnrollmentEvidence,
    },
    ExistingHostUse {
        base: Box<Evidence>,
        use_data: crate::existing_host::UseData,
    },
    Approval {
        approval_sha256: String,
        document: ApprovalDocument,
    },
    Scope {
        scope_sha256: String,
        document: ScopeDocument,
    },
    OperationalScope {
        scope_sha256: String,
        document: ScopeDocument,
        effects: BTreeMap<String, crate::activation::EffectBinding>,
    },
    Objects {
        objects: Vec<ObjectBinding>,
    },
    /// Derived only after the Store checks the exact qualified numerical
    /// instrument/request and every nested input's owned bytes and grant.
    TinyObjects {
        objects: Vec<ObjectBinding>,
        instrument: crate::tiny::TinyInstrument,
    },
    RemoteObjects {
        objects: Vec<ObjectBinding>,
        instrument: crate::remote::Instrument,
    },
    RemoteTinyObjects {
        objects: Vec<ObjectBinding>,
        instrument: crate::tiny::TinyInstrument,
        transport: crate::remote::Instrument,
    },
    RemoteTiny {
        evidence: crate::worker_gate::Evidence,
    },
    RemoteObservation {
        observation: crate::remote::ObservationData,
    },
    LocalCollection {
        binding: LocalCollectionBinding,
    },
    Cost {
        artifact_sha256: String,
        document: CostDocument,
    },
    Conflict {
        artifact_sha256: String,
        size_bytes: u64,
    },
    StateOnly,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inputs {
    AdminRegistry { scope_sha256: Option<String> },
    Approval {
        approval_sha256: String,
    },
    Scope {
        scope_sha256: String,
    },
    Objects {
        specification_sha256: String,
        instrument_sha256: String,
        request_sha256: String,
        grant_bindings: Vec<GrantBinding>,
        resource_class: ResourceClass,
        source_model: Option<crate::models::SourceModelBinding>,
    },
    LocalCollection {
        attempt_id: String,
        collection_id: String,
    },
    Cost {
        artifact_sha256: String,
    },
    Conflict {
        artifact_sha256: String,
    },
    StateOnly,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BudgetData {
    pub budget_id: String,
    pub approval_sha256: String,
    pub authority: Authority,
    pub totals: IndexedBudget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<crate::handoff::OpeningBinding>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeData {
    pub scope_id: String,
    pub scope_sha256: String,
    pub document: ScopeDocument,
    pub grant_bindings: Vec<GrantBinding>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub source_models: BTreeMap<String, crate::models::SourceModelBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_host_policy: Option<crate::existing_host::ScopeBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tiny_policy_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionData {
    pub execution_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<String>,
    pub scope_id: String,
    pub scope_sha256: String,
    pub plan_sha256: String,
    pub budget_id: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub resource_class: ResourceClass,
    pub reservation_nano_usd: Money,
    pub first_attempt_id: String,
    pub current_attempt_id: String,
    pub first_collection_id: Option<String>,
    pub hard_conflict: bool,
    pub replication_of: Option<String>,
    pub grant_bindings: Vec<GrantBinding>,
    pub ledger: ExecutionLedger,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_model: Option<crate::models::SourceModelBinding>,
    /// Explicit paid administrative purpose; omitted for every historical record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioning: Option<crate::reserved_paid::ProvisioningBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_registry: Option<crate::admin_registry::Binding>,
}
impl ExecutionData {
    /// Science consumers must never interpret an administrative owner as an
    /// investigation or silently accept absent scientific ownership.
    pub fn scientific_owner(&self) -> Result<&str, LabError> {
        if self.admin_registry.is_some() { return Err(conflict("administrative execution is not scientific")); }
        let id = self.investigation_id.as_deref().ok_or_else(|| corrupt("scientific execution owner absent"))?;
        validate_id(id)?; Ok(id)
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    Queued,
    Dispatching,
    StartConsumed,
    Completed,
    Incomplete,
    Failed,
    Refused,
    CancelledUnsent,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttemptData {
    pub attempt_id: String,
    pub execution_id: String,
    pub status: AttemptStatus,
    pub worker_id: Option<String>,
    pub consumption_command_id: Option<String>,
    pub collection_id: Option<String>,
    pub recovery_reason: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkerData {
    pub worker_id: String,
    pub active_attempt_id: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapacityData {
    pub resource_class: ResourceClass,
    pub active_attempt_ids: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SemanticData {
    pub semantic_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<String>,
    pub specification_sha256: String,
    pub execution_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StartBinding {
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<String>,
    pub budget_id: String,
    pub scope_id: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub resource_class: ResourceClass,
    pub reservation_nano_usd: Money,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRequest {
    pub budget_id: String,
    pub approval_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "crate::olmo_import_policy::present")]
    pub import_policy_selection: Option<crate::olmo_import_policy::Selection>,
    pub scope_id: String,
    pub investigation_id: String,
    pub scope_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_enrollment_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tiny_policy_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SubmitRequest {
    pub execution_id: String,
    pub attempt_id: String,
    pub scope_id: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub resource_class: ResourceClass,
    pub reservation_nano_usd: Money,
    pub replication_of: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttemptRequest {
    pub attempt_id: String,
    pub worker_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollectLocalRequest {
    pub attempt_id: String,
    pub collection_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettleLocalRequest {
    pub execution_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecoverRequest {
    pub execution_id: String,
    pub attempt_id: String,
    pub reason: String,
    pub additional_reservation_nano_usd: Money,
    /// Opt in to the current provisioned CPU policy for a zero-reservation retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tiny_policy_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CostRequest {
    pub execution_id: String,
    pub attempt_id: String,
    pub observation_id: String,
    pub artifact_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConflictRequest {
    pub execution_id: String,
    pub conflict_id: String,
    pub artifact_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Install(AuthorityRequest),
    Release(AuthorityRequest),
    ScopeAdmit(ScopeRequest),
    Submit(SubmitRequest),
    Claim(AttemptRequest),
    ConsumeStart(AttemptRequest),
    CollectLocal(CollectLocalRequest),
    SettleLocal(SettleLocalRequest),
    Recover(RecoverRequest),
    ObserveCost(CostRequest),
    Conflict(ConflictRequest),
}

fn account<T>(value: Result<T, accounting::AccountingError>) -> Result<T, LabError> {
    value.map_err(|e| match e {
        accounting::AccountingError::Invalid(_) => invalid("invalid accounting input"),
        accounting::AccountingError::Overflow => corrupt("accounting aggregate overflow"),
        _ => conflict("released accounting authority or obligation prevents transition"),
    })
}
fn digests(values: &[&str]) -> Result<(), LabError> {
    for value in values {
        validate_digest(value)?;
    }
    Ok(())
}
fn validate_grant_ids(ids: &[String]) -> Result<(), LabError> {
    if ids.len() > science::MAX_GRANTS {
        return Err(invalid("execution grants exceed 64"));
    }
    let mut seen = BTreeSet::new();
    for id in ids {
        validate_id(id)?;
        if !seen.insert(id) {
            return Err(invalid("duplicate execution grant"));
        }
    }
    Ok(())
}
fn check_entry_coverage(
    document: &ScopeDocument,
    bindings: &[GrantBinding],
) -> Result<(), LabError> {
    for entry in &document.entries {
        let ids: BTreeSet<_> = entry.grant_ids.iter().collect();
        let granted: BTreeSet<_> = bindings
            .iter()
            .filter(|binding| ids.contains(&binding.grant_id))
            .map(|binding| binding.artifact_sha256.as_str())
            .collect();
        for hash in [&entry.specification_sha256, &entry.instrument_sha256] {
            if !granted.contains(hash.as_str()) {
                return Err(conflict("scope entry lacks an exact object grant"));
            }
        }
        if !granted.contains(entry.request_sha256.as_str())
            && entry.resource_class != ResourceClass::Investigator
        {
            return Err(conflict("scope entry lacks an exact request grant"));
        }
    }
    Ok(())
}
fn check_private_scoped_requests(
    reader: &impl StateReader,
    document: &ScopeDocument,
    bindings: &[GrantBinding],
) -> Result<(), LabError> {
    for entry in &document.entries {
        check_private_scoped_request(reader, &document.investigation_id, entry, bindings)?;
    }
    Ok(())
}

/// Admission checks every offered entry. A later execution checks only its
/// selected entry: unrelated private turns may since have been consumed.
fn check_private_scoped_request(
    reader: &impl StateReader,
    investigation_id: &str,
    entry: &ScopeEntry,
    bindings: &[GrantBinding],
) -> Result<(), LabError> {
    let granted = bindings.iter().any(|b| {
        entry.grant_ids.contains(&b.grant_id) && b.artifact_sha256 == entry.request_sha256
    });
    if !granted {
        if entry.resource_class != ResourceClass::Investigator {
            return Err(conflict("private request requires investigator resource"));
        }
        let turn = crate::investigator_tools::private_request_source(
            reader,
            investigation_id,
            &entry.request_sha256,
        )?;
        if turn
            .grants
            .iter()
            .any(|source| !bindings.contains(source) || !entry.grant_ids.contains(&source.grant_id))
        {
            return Err(conflict(
                "private request scope omits carried source grants",
            ));
        }
    }
    Ok(())
}

fn validate_approval(document: &ApprovalDocument) -> Result<(), LabError> {
    if document.schema_version != 1 {
        return Err(invalid("unsupported authority approval schema"));
    }
    validate_id(&document.budget_id)?;
    account(Authority::new(
        document.ceiling_nano_usd,
        document.released_nano_usd,
    ))?;
    Ok(())
}
fn validate_scope(document: &ScopeDocument) -> Result<(), LabError> {
    if document.schema_version != 1
        || document.entries.is_empty()
        || document.entries.len() > MAX_SCOPE_ENTRIES
    {
        return Err(invalid("scope must contain 1..32 versioned entries"));
    }
    validate_id(&document.investigation_id)?;
    validate_id(&document.budget_id)?;
    validate_digest(&document.plan_sha256)?;
    let mut specs = BTreeSet::new();
    let mut grants = BTreeSet::new();
    for entry in &document.entries {
        digests(&[
            &entry.specification_sha256,
            &entry.instrument_sha256,
            &entry.request_sha256,
        ])?;
        validate_grant_ids(&entry.grant_ids)?;
        if let Some(id) = &entry.source_model_id {
            validate_id(id)?;
            if entry.resource_class != ResourceClass::Cpu {
                return Err(invalid("source model requires CPU resource"));
            }
        }
        if let Some(transport) = &entry.remote_tiny_transport {
            crate::remote::validate_tiny_transport(transport)?;
            if entry.resource_class != ResourceClass::Cpu
                || transport.target.resource_class != ResourceClass::Cpu
                || transport.specification_sha256 != entry.specification_sha256
                || transport.request_sha256 != entry.request_sha256
                || transport.reservation_nano_usd > entry.maximum_reservation_nano_usd
            {
                return Err(invalid("remote Tiny scope transport binding differs"));
            }
        }
        if !specs.insert(&entry.specification_sha256) {
            return Err(invalid("scope specification entries must be unique"));
        }
        grants.extend(entry.grant_ids.iter());
    }
    if grants.len() > science::MAX_GRANTS {
        return Err(invalid("scope grant union exceeds 64"));
    }
    Ok(())
}
pub fn decode_approval(bytes: &[u8]) -> Result<ApprovalDocument, LabError> {
    let document: ApprovalDocument = payload(&decode_record_json(bytes)?)?;
    validate_approval(&document)?;
    Ok(document)
}
pub fn decode_scope(bytes: &[u8]) -> Result<ScopeDocument, LabError> {
    let document: ScopeDocument = payload(&decode_record_json(bytes)?)?;
    validate_scope(&document)?;
    Ok(document)
}
fn validate_cost(document: &CostDocument) -> Result<(), LabError> {
    if document.schema_version != 1
        || document.source_reference.trim().is_empty()
        || document.source_reference.len() > 4096
    {
        return Err(invalid("invalid cost observation document"));
    }
    validate_id(&document.execution_id)?;
    validate_id(&document.attempt_id)?;
    Ok(())
}
pub fn decode_cost(bytes: &[u8]) -> Result<CostDocument, LabError> {
    let document: CostDocument = payload(&decode_record_json(bytes)?)?;
    validate_cost(&document)?;
    Ok(document)
}
pub fn is_command(kind: &str) -> bool {
    crate::admin_registry::is_command(kind)
        || crate::reserved_paid::is_command(kind)
        || crate::sandbox::is_command(kind)
        || crate::existing_host::staged::runtime::is_command(kind)
        || crate::existing_host::is_command(kind)
        || crate::remote::is_command(kind)
        || crate::worker_gate::is_command(kind)
        || matches!(
            kind,
            "authority.install"
                | "authority.release"
                | "execution.scope_admit"
                | "execution.submit"
                | "attempt.claim"
                | "attempt.consume_start"
                | "attempt.collect_local"
                | "execution.settle_local"
                | "execution.recover"
                | "observation.cost"
                | "execution.conflict"
        )
}
pub fn request(envelope: &Envelope) -> Result<Command, LabError> {
    Ok(match envelope.command_type.as_str() {
        "authority.install" | "authority.release" => {
            let p: AuthorityRequest = payload(&envelope.payload)?;
            validate_id(&p.budget_id)?;
            validate_digest(&p.approval_sha256)?;
            if envelope.command_type == "authority.install" {
                Command::Install(p)
            } else {
                Command::Release(p)
            }
        }
        "execution.scope_admit" => {
            let p: ScopeRequest = payload(&envelope.payload)?;
            validate_id(&p.scope_id)?;
            validate_id(&p.investigation_id)?;
            validate_digest(&p.scope_sha256)?;
            if let Some(id) = &p.sandbox_enrollment_sha256 {
                validate_digest(id)?;
            }
            if let Some(digest) = &p.local_tiny_policy_sha256 {
                validate_digest(digest)?;
            }
            Command::ScopeAdmit(p)
        }
        "execution.submit" => {
            let p: SubmitRequest = payload(&envelope.payload)?;
            for id in [&p.execution_id, &p.attempt_id, &p.scope_id] {
                validate_id(id)?;
            }
            digests(&[
                &p.specification_sha256,
                &p.instrument_sha256,
                &p.request_sha256,
            ])?;
            if let Some(id) = &p.replication_of {
                validate_id(id)?;
                if id == &p.execution_id {
                    return Err(invalid("execution cannot replicate itself"));
                }
            }
            Command::Submit(p)
        }
        "attempt.claim" | "attempt.consume_start" => {
            let p: AttemptRequest = payload(&envelope.payload)?;
            validate_id(&p.attempt_id)?;
            validate_id(&p.worker_id)?;
            if envelope.command_type == "attempt.claim" {
                Command::Claim(p)
            } else {
                Command::ConsumeStart(p)
            }
        }
        "attempt.collect_local" => {
            let p: CollectLocalRequest = payload(&envelope.payload)?;
            validate_id(&p.attempt_id)?;
            validate_id(&p.collection_id)?;
            Command::CollectLocal(p)
        }
        "execution.settle_local" => {
            let p: SettleLocalRequest = payload(&envelope.payload)?;
            validate_id(&p.execution_id)?;
            Command::SettleLocal(p)
        }
        "execution.recover" => {
            let p: RecoverRequest = payload(&envelope.payload)?;
            validate_id(&p.execution_id)?;
            validate_id(&p.attempt_id)?;
            if p.reason.trim().is_empty() || p.reason.len() > 4096 {
                return Err(invalid("recovery requires a bounded explicit reason"));
            }
            if let Some(policy) = &p.local_tiny_policy_sha256 {
                validate_digest(policy)?;
                if p.additional_reservation_nano_usd != Money::ZERO {
                    return Err(invalid("local Tiny recovery requires zero additional reservation"));
                }
            }
            Command::Recover(p)
        }
        "observation.cost" => {
            let p: CostRequest = payload(&envelope.payload)?;
            for id in [&p.execution_id, &p.attempt_id, &p.observation_id] {
                validate_id(id)?;
            }
            validate_digest(&p.artifact_sha256)?;
            Command::ObserveCost(p)
        }
        "execution.conflict" => {
            let p: ConflictRequest = payload(&envelope.payload)?;
            validate_id(&p.execution_id)?;
            validate_id(&p.conflict_id)?;
            validate_digest(&p.artifact_sha256)?;
            Command::Conflict(p)
        }
        _ => return Err(invalid("unsupported execution command")),
    })
}
pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    if crate::admin_registry::is_command(&envelope.command_type) { return crate::admin_registry::validate(envelope); }
    if crate::reserved_paid::is_command(&envelope.command_type) {
        return crate::reserved_paid::validate(envelope);
    }
    if crate::sandbox::is_command(&envelope.command_type) {
        return crate::sandbox::validate(envelope);
    }
    if crate::worker_gate::is_command(&envelope.command_type) {
        return crate::worker_gate::request(envelope).map(|_| ());
    }
    if crate::existing_host::staged::runtime::is_command(&envelope.command_type) {return crate::existing_host::staged::runtime::request(envelope).map(|_|());}
    if crate::existing_host::is_command(&envelope.command_type) {
        return crate::existing_host::validate(envelope);
    }
    if crate::remote::is_command(&envelope.command_type) {
        return crate::remote::validate(envelope);
    }
    request(envelope).map(|_| ())
}
fn stored_valid(result: Result<(), LabError>) -> Result<(), LabError> {
    result.map_err(|_| corrupt("stored execution metadata is inconsistent"))
}
fn check_bindings_shape(bindings: &[GrantBinding]) -> Result<(), LabError> {
    if bindings.len() > science::MAX_GRANTS {
        return Err(invalid("bound grants exceed 64"));
    }
    let mut previous = None;
    for binding in bindings {
        validate_id(&binding.grant_id)?;
        validate_digest(&binding.artifact_sha256)?;
        if binding.version == 0
            || binding.version > i64::MAX as u64
            || previous.is_some_and(|v: &str| v >= binding.grant_id.as_str())
        {
            return Err(invalid("bound grants must be sorted unique versions"));
        }
        previous = Some(binding.grant_id.as_str());
    }
    Ok(())
}
fn execution_grant(
    reader: &impl StateReader,
    scope: Option<(&str, &str)>,
    investigation_id: &str,
    entry: &ScopeEntry,
    id: &str,
) -> Result<GrantBinding, LabError> {
    if let Some((entity, grant)) = crate::tiny_input_grant::get(reader, id)? {
        if !grant.active
            || grant.investigation_id != investigation_id
            || grant.instrument_sha256 != entry.instrument_sha256
            || entry.resource_class != ResourceClass::Cpu
            || entry.remote_tiny_transport.is_some()
            || [&entry.specification_sha256, &entry.instrument_sha256, &entry.request_sha256]
                .contains(&&grant.input.artifact_sha256)
        {
            return Err(conflict("Tiny archive grant unavailable for execution"));
        }
        if read(reader, &key("scientific_grant", id))?.is_some() {
            return Err(conflict("ambiguous execution grant identity"));
        }
        return Ok(GrantBinding {
            grant_id: id.into(),
            artifact_sha256: grant.input.artifact_sha256,
            version: entity.version,
        });
    }
    let (entity, data) = science::scientific_grant(reader, id)?;
    crate::catechism_calibration::custody::check_execution_custody(reader, scope, investigation_id, entry, &entity, &data)?;
    if !data.active || data.investigation_id != investigation_id {
        return Err(conflict("execution source grant revoked or changed"));
    }
    reader.require_live_execution_source(&data.artifact_sha256, entry.resource_class)?;
    Ok(GrantBinding {
        grant_id: id.into(),
        artifact_sha256: data.artifact_sha256,
        version: entity.version,
    })
}

pub(crate) fn execution_grant_key(reader: &impl StateReader, id: &str) -> Result<String, LabError> {
    Ok(key(if crate::tiny_input_grant::get(reader, id)?.is_some() {
        crate::tiny_input_grant::KIND
    } else {
        "scientific_grant"
    }, id))
}

pub(crate) fn current_grants(
    reader: &impl StateReader,
    investigation_id: &str,
    entry: &ScopeEntry,
    bindings: &[GrantBinding],
) -> Result<(), LabError> {
    current_scoped_grants(reader, None, investigation_id, entry, bindings)
}
pub(crate) fn current_scoped_grants(
    reader: &impl StateReader, scope: Option<(&str, &str)>, investigation_id: &str,
    entry: &ScopeEntry, bindings: &[GrantBinding],
) -> Result<(), LabError> {
    for binding in bindings {
        if execution_grant(reader, scope, investigation_id, entry, &binding.grant_id)? != *binding {
            return Err(conflict("execution source grant revoked or changed"));
        }
    }
    Ok(())
}
pub fn budget(reader: &impl StateReader, id: &str) -> Result<(Entity, BudgetData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("budget", id))?;
    let data: BudgetData = parse_stored(&entity.data)?;
    stored_valid((|| {
        if data.budget_id != id {
            return Err(invalid("budget identity differs"));
        }
        validate_digest(&data.approval_sha256)?;
        account(accounting::indexed_budget_totals(
            &data.authority,
            &data.totals,
        ))?;
        crate::handoff::check_budget_binding(reader, &data)?;
        Ok(())
    })())?;
    Ok((entity, data))
}
pub fn scope(reader: &impl StateReader, id: &str) -> Result<(Entity, ScopeData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("execution_scope", id))?;
    let data: ScopeData = parse_stored(&entity.data)?;
    stored_valid((|| {
        if data.scope_id != id {
            return Err(invalid("scope identity differs"));
        }
        validate_digest(&data.scope_sha256)?;
        validate_scope(&data.document)?;
        check_bindings_shape(&data.grant_bindings)?;
        check_entry_coverage(&data.document, &data.grant_bindings)?;
        let expected_sources: BTreeSet<_> = data
            .document
            .entries
            .iter()
            .filter(|entry| entry.source_model_id.is_some())
            .map(|entry| entry.specification_sha256.as_str())
            .collect();
        if expected_sources != data.source_models.keys().map(String::as_str).collect() {
            return Err(invalid("scope model-source closure differs"));
        }
        for entry in &data.document.entries {
            if let Some(id) = &entry.source_model_id {
                let source = &data.source_models[&entry.specification_sha256];
                crate::models::validate_source_binding(source)?;
                if &source.model_id != id {
                    return Err(invalid("scope model-source identity differs"));
                }
            }
        }
        let expected: BTreeSet<_> = data
            .document
            .entries
            .iter()
            .flat_map(|entry| entry.grant_ids.iter())
            .collect();
        if expected
            != data
                .grant_bindings
                .iter()
                .map(|binding| &binding.grant_id)
                .collect()
        {
            return Err(invalid("scope grant closure differs"));
        }
        Ok(())
    })())?;
    Ok((entity, data))
}
pub fn execution(reader: &impl StateReader, id: &str) -> Result<(Entity, ExecutionData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("execution", id))?;
    let data: ExecutionData = parse_stored(&entity.data)?;
    stored_valid((|| {
        if data.execution_id != id
            || data.ledger.id() != id
            || data.ledger.attempts().len() > MAX_ATTEMPTS
            || data.ledger.attempts()[0].id() != data.first_attempt_id
            || data.ledger.attempts().last().unwrap().id() != data.current_attempt_id
            || data.ledger.status() != data.ledger.attempts().last().unwrap().status()
            || data.ledger.accepted_result_id().is_some()
            || (data.hard_conflict && !data.ledger.needs_reconciliation())
        {
            return Err(invalid("execution ledger identity differs"));
        }
        if data.admin_registry.is_some() { crate::admin_registry::validate_execution(&data)?; }
        else { data.scientific_owner()?; }
        for value in [
            &data.scope_id,
            &data.budget_id,
            &data.first_attempt_id,
            &data.current_attempt_id,
        ] {
            validate_id(value)?;
        }
        digests(&[
            &data.scope_sha256,
            &data.plan_sha256,
            &data.specification_sha256,
            &data.instrument_sha256,
            &data.request_sha256,
        ])?;
        check_bindings_shape(&data.grant_bindings)?;
        if let Some(source) = &data.source_model {
            crate::models::validate_source_binding(source)?;
        }
        if let Some(purpose) = &data.provisioning {
            crate::reserved_paid::validate_binding(purpose)?;
            if data.resource_class != ResourceClass::Cpu || data.source_model.is_some() {
                return Err(corrupt("provisioning is an explicit CPU administrative purpose"));
            }
        }
        if data.ledger.original_reservation() != data.reservation_nano_usd
            || data.ledger.attempts()[0].reservation() != data.reservation_nano_usd
        {
            return Err(invalid("execution reservation differs"));
        }
        if let Some(origin) = &data.replication_of {
            validate_id(origin)?;
            if origin == id {
                return Err(invalid("self replication"));
            }
        }
        if let Some(collection_id) = &data.first_collection_id {
            if data.admin_registry.is_some() {
                let collection = crate::admin_registry::observation(reader, collection_id)?;
                if collection.execution_id != id || matches!(collection.outcome,crate::admin_registry::Outcome::Pending|crate::admin_registry::Outcome::Unknown) {
                    return Err(corrupt("administrative collection belongs to another execution or is pending"));
                }
            } else if data.provisioning.is_some() {
                let collection = crate::reserved_paid::observation(reader, collection_id)?;
                if collection.execution_id != id || collection.outcome == crate::reserved_paid::Outcome::Uncertain {
                    return Err(corrupt("provisioning collection belongs to another execution"));
                }
            } else if data.resource_class == ResourceClass::Investigator {
                let (_, collection) = crate::provider::collection(reader, collection_id)?;
                if collection.binding.execution_id != id || !collection.binding.outcome.is_known() {
                    return Err(invalid(
                        "first provider collection belongs to another execution or is uncertain",
                    ));
                }
            } else if let Some((status,_,_))=crate::qwen_mounted_cpu::channel::collected(reader,collection_id,&data)? {
                let expected=if status==AttemptStatus::Completed{accounting::Status::Completed}else{accounting::Status::Failed};
                if data.ledger.status()!=expected{return Err(corrupt("mounted collection and ledger disagree")); }
            } else if crate::calibration_disposition::collected(reader, collection_id, &data)?.is_some() {
                // The typed receipt validates the original failed attempt.
            } else if let Some(c) = crate::calibration_collection::collected(reader, collection_id, &data)? {
                let status = if c.exit_code == Some(0) { accounting::Status::Completed } else { accounting::Status::Failed };
                if !data.ledger.attempts().iter().any(|a| a.id()==c.attempt_id && a.status()==status) {
                    return Err(corrupt("terminal calibration differs from its paid ledger"));
                }
            } else if let Some(stage) = crate::parent_failure::failed_stage(reader, collection_id, &data)? {
                if !data.ledger.attempts().iter().any(|a| a.id() == stage.attempt_id && a.status() == accounting::Status::Failed) {
                    return Err(corrupt("OLMo failure and execution ledger disagree"));
                }
            } else if let Some(stage) = crate::olmo::collected_stage(reader, collection_id, &data)? {
                if !data.ledger.attempts().iter().any(|a|
                    a.id() == stage.attempt_id && a.status() == accounting::Status::Completed
                ) {
                    return Err(corrupt("OLMo collection has no completed attempt on this execution"));
                }
            } else {
                let (_, collection) = owned_collection(reader, collection_id)?;
                if collection.binding.execution_id != id {
                    return Err(invalid("first collection belongs to another execution"));
                }
            }
        }
        Ok(())
    })())?;
    Ok((entity, data))
}
pub fn attempt(reader: &impl StateReader, id: &str) -> Result<(Entity, AttemptData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("attempt", id))?;
    let data: AttemptData = parse_stored(&entity.data)?;
    if data.attempt_id != id
        || validate_id(&data.execution_id).is_err()
        || data
            .worker_id
            .as_ref()
            .is_some_and(|id| validate_id(id).is_err())
        || (data.status == AttemptStatus::Queued) != data.worker_id.is_none()
        || data
            .consumption_command_id
            .as_ref()
            .is_some_and(|id| validate_id(id).is_err())
        || matches!(
            data.status,
            AttemptStatus::Queued | AttemptStatus::Dispatching
        ) != data.consumption_command_id.is_none()
        || matches!(
            data.status,
            AttemptStatus::Completed
                | AttemptStatus::Incomplete
                | AttemptStatus::Failed
                | AttemptStatus::Refused
                | AttemptStatus::CancelledUnsent
        ) != data.collection_id.is_some()
        || data
            .recovery_reason
            .as_ref()
            .is_some_and(|r| r.trim().is_empty() || r.len() > 4096)
    {
        return Err(corrupt("attempt identity or owner differs"));
    }
    let (_, execution) = execution(reader, &data.execution_id)?;
    let expected = match data.status {
        AttemptStatus::Queued => accounting::Status::Queued,
        AttemptStatus::Dispatching => accounting::Status::Dispatching,
        AttemptStatus::StartConsumed => accounting::Status::Uncertain,
        AttemptStatus::Completed | AttemptStatus::Incomplete => accounting::Status::Completed,
        AttemptStatus::Failed => accounting::Status::Failed,
        AttemptStatus::Refused => accounting::Status::Refused,
        AttemptStatus::CancelledUnsent => accounting::Status::CancelledUnsent,
    };
    let ledger_attempt = execution
        .ledger
        .attempts()
        .iter()
        .find(|a| a.id() == id)
        .ok_or_else(|| corrupt("attempt missing from execution ledger"))?;
    if ledger_attempt.status() != expected
        || (id == execution.current_attempt_id && execution.ledger.status() != expected)
        || (id == execution.first_attempt_id) != data.recovery_reason.is_none()
    {
        return Err(corrupt("attempt and execution ledger disagree"));
    }
    if let Some(collection_id) = &data.collection_id {
        if data.status == AttemptStatus::CancelledUnsent {
            let proof: crate::provider::UnsentEvidence =
                parse_stored(&required(reader, &key("provider_unsent", collection_id))?.data)?;
            if execution.resource_class != ResourceClass::Investigator
                || proof.attempt_id != id
                || proof.execution_id != data.execution_id
                || Some(proof.worker_id.as_str()) != data.worker_id.as_deref()
                || Some(proof.consumption_command_id.as_str()) != data.consumption_command_id.as_deref()
                || proof.request_sha256 != execution.request_sha256
                || validate_digest(&proof.proof_sha256).is_err()
            {
                return Err(corrupt("unsent closure and attempt bindings disagree"));
            }
        } else if execution.admin_registry.is_some() {
            let o=crate::admin_registry::observation(reader,collection_id)?;
            let status=match o.outcome{crate::admin_registry::Outcome::Published=>AttemptStatus::Completed,
                crate::admin_registry::Outcome::Failed=>AttemptStatus::Failed,crate::admin_registry::Outcome::Refused=>AttemptStatus::Refused,
                crate::admin_registry::Outcome::Pending|crate::admin_registry::Outcome::Unknown=>return Err(corrupt("pending administrative receipt is not terminal collection"))};
            if o.attempt_id!=id||o.execution_id!=data.execution_id||status!=data.status
                ||Some(o.worker_id.as_str())!=data.worker_id.as_deref()
                ||Some(o.consumption_command_id.as_str())!=data.consumption_command_id.as_deref()
                ||o.request_sha256!=execution.request_sha256
                ||Some(o.enrollment_id.as_str())!=execution.admin_registry.as_ref().map(|b|b.enrollment_id.as_str()){
                return Err(corrupt("administrative collection/attempt ownership differs"));
            }
        } else if execution.provisioning.is_some() {
            let o = crate::reserved_paid::observation(reader, collection_id)?;
            let status = match o.outcome {
                crate::reserved_paid::Outcome::Completed => AttemptStatus::Completed,
                crate::reserved_paid::Outcome::Failed => AttemptStatus::Failed,
                crate::reserved_paid::Outcome::Refused => AttemptStatus::Refused,
                crate::reserved_paid::Outcome::Uncertain => return Err(corrupt("uncertain provisioning cannot be collected")),
            };
            if o.attempt_id != id || o.execution_id != data.execution_id || status != data.status
                || Some(o.worker_id.as_str()) != data.worker_id.as_deref()
                || Some(o.consumption_command_id.as_str()) != data.consumption_command_id.as_deref() {
                return Err(corrupt("provisioning collection and attempt bindings disagree"));
            }
        } else if execution.resource_class == ResourceClass::Investigator {
            let (_, collection) = crate::provider::collection(reader, collection_id)?;
            if collection.binding.attempt_id != id
                || collection.binding.execution_id != data.execution_id
                || collection.binding.outcome.attempt_status() != Some(data.status)
                || Some(collection.binding.worker_id.as_str()) != data.worker_id.as_deref()
                || Some(collection.binding.consumption_command_id.as_str())
                    != data.consumption_command_id.as_deref()
            {
                return Err(corrupt("provider collection and attempt bindings disagree"));
            }
        } else if let Some(d) = crate::calibration_disposition::collected(reader, collection_id, &execution)? {
            if d.attempt_id != id || data.status != AttemptStatus::Failed
                || data.worker_id.as_ref() != Some(&d.worker_id)
                || data.consumption_command_id.as_ref() != Some(&d.consumption_command_id) {
                return Err(corrupt("pre-provider CPU disposition differs from its attempt"));
            }
        } else if let Some(c) = crate::calibration_collection::collected(reader, collection_id, &execution)? {
            if c.attempt_id != id || c.attempt_status() != data.status
                || data.worker_id.as_deref() != Some(&c.worker_id)
                || data.consumption_command_id.as_deref() != Some(&c.consumption_command_id) {
                return Err(corrupt("calibration collection and attempt bindings disagree"));
            }
         } else if let Some((status,worker,consumed))=crate::qwen_mounted_cpu::channel::collected(reader,collection_id,&execution)? {
            if status!=data.status || Some(&worker)!=data.worker_id.as_ref() || Some(&consumed)!=data.consumption_command_id.as_ref(){return Err(corrupt("mounted attempt collection ownership differs"));}
        } else if let Some(stage) = crate::parent_failure::failed_stage(reader, collection_id, &execution)? {
            if data.status != AttemptStatus::Failed || stage.attempt_id != id
                || data.worker_id.as_ref() != Some(&stage.worker_id)
                || data.consumption_command_id.as_ref() != Some(&stage.consumption_command_id) {
                return Err(corrupt("OLMo failure and attempt bindings disagree"));
            }
        } else if let Some(stage) = crate::olmo::collected_stage(reader, collection_id, &execution)? {
            if stage.attempt_id != id || data.status != AttemptStatus::Completed
                || Some(stage.worker_id.as_str()) != data.worker_id.as_deref()
                || Some(stage.consumption_command_id.as_str()) != data.consumption_command_id.as_deref()
            {
                return Err(corrupt("OLMo collection and attempt bindings disagree"));
            }
        } else {
            let (_, collection) = owned_collection(reader, collection_id)?;
            if collection.binding.attempt_id != id
                || collection.binding.execution_id != data.execution_id
                || collection.binding.outcome.attempt() != data.status
                || Some(collection.binding.worker_id.as_str()) != data.worker_id.as_deref()
                || Some(collection.binding.consumption_command_id.as_str())
                    != data.consumption_command_id.as_deref()
            {
                return Err(corrupt("collection and attempt bindings disagree"));
            }
        }
    }
    Ok((entity, data))
}
fn validate_collection_binding(binding: &LocalCollectionBinding) -> Result<(), LabError> {
    for id in [
        &binding.execution_id,
        &binding.attempt_id,
        &binding.worker_id,
        &binding.consumption_command_id,
    ] {
        validate_id(id)?;
    }
    digests(&[
        &binding.specification_sha256,
        &binding.instrument_sha256,
        &binding.request_sha256,
        &binding.receipt_sha256,
        &binding.checker_sha256,
    ])?;
    if binding.consumption_sequence == 0
        || binding.consumption_sequence > i64::MAX as u64
        || binding.cost_profile != LOCAL_COST_PROFILE
        || binding.outputs.len() > MAX_OUTPUTS
    {
        return Err(invalid("invalid bounded local collection"));
    }
    let mut slots = BTreeSet::new();
    for output in &binding.outputs {
        validate_id(&output.slot)?;
        validate_digest(&output.artifact_sha256)?;
        if output.size_bytes > MAX_OBJECT_BYTES || !slots.insert(&output.slot) {
            return Err(invalid("invalid local output identity or size"));
        }
    }
    Ok(())
}
pub fn local_collection(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, LocalCollectionData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("local_collection", id))?;
    let data: LocalCollectionData = parse_stored(&entity.data)?;
    if data.collection_id != id || data.model_acceptance || data.scientific_claim {
        return Err(corrupt(
            "local collection cannot establish a model or scientific claim",
        ));
    }
    stored_valid(validate_collection_binding(&data.binding))?;
    Ok((entity, data))
}
/// A verified owned numerical result may have a local or remote transport. The
/// cost profile remains explicit; callers cannot turn a remote hold into zero.
pub fn owned_collection(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, LocalCollectionData), LabError> {
    if read(reader, &key("local_collection", id))?.is_some() {
        local_collection(reader, id)
    } else {
        crate::worker_gate::collection(reader, id)
    }
}
pub fn cost_observation(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, CostObservationData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("cost_observation", id))?;
    let data: CostObservationData = parse_stored(&entity.data)?;
    if data.observation_id != id || data.billing_verified {
        return Err(corrupt("cost observation is not verified billing"));
    }
    stored_valid(validate_cost(&data.document))?;
    stored_valid(validate_digest(&data.artifact_sha256))?;
    Ok((entity, data))
}
pub fn execution_conflict(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, ExecutionConflictData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("execution_conflict", id))?;
    let data: ExecutionConflictData = parse_stored(&entity.data)?;
    if data.conflict_id != id || data.size_bytes == 0 || data.size_bytes > MAX_OBJECT_BYTES {
        return Err(corrupt("invalid execution conflict reference"));
    }
    stored_valid(validate_id(&data.execution_id))?;
    stored_valid(validate_digest(&data.artifact_sha256))?;
    Ok((entity, data))
}
pub fn semantic_sha256(
    investigation_id: &str,
    specification_sha256: &str,
) -> Result<String, LabError> {
    validate_id(investigation_id)?;
    validate_digest(specification_sha256)?;
    Ok(format!(
        "{:x}",
        Sha256::digest(canonical_bytes(
            &json!({"investigation_id":investigation_id,"specification_sha256":specification_sha256})
        )?)
    ))
}
pub fn start_binding(reader: &impl StateReader, id: &str) -> Result<StartBinding, LabError> {
    let (_, attempt) = attempt(reader, id)?;
    let (_, execution) = execution(reader, &attempt.execution_id)?;
    if execution.current_attempt_id != id
        || !matches!(
            attempt.status,
            AttemptStatus::Dispatching | AttemptStatus::StartConsumed
        )
    {
        return Err(conflict("attempt is not the current active start"));
    }
    let reservation = execution.ledger.attempts().last().unwrap().reservation();
    Ok(StartBinding {
        execution_id: execution.execution_id,
        attempt_id: attempt.attempt_id,
        worker_id: attempt
            .worker_id
            .ok_or_else(|| conflict("attempt has no claimed worker"))?,
        investigation_id: execution.investigation_id,
        budget_id: execution.budget_id,
        scope_id: execution.scope_id,
        specification_sha256: execution.specification_sha256,
        instrument_sha256: execution.instrument_sha256,
        request_sha256: execution.request_sha256,
        resource_class: execution.resource_class,
        reservation_nano_usd: reservation,
    })
}
pub fn capture(envelope: &Envelope, reader: &impl StateReader) -> Result<Inputs, LabError> {
    capture_impl(envelope,reader,None,None)
}
pub fn capture_administrative(envelope:&Envelope,reader:&impl StateReader,runtime:&crate::admin_registry::AdministrativeCoreContext)->Result<Inputs,LabError>{
    // Enrollment artifact capture is read-only; its final typed decision still
    // requires the administrative projection rather than a caller family flag.
    if envelope.command_type!="reserved_paid.enroll"&&crate::admin_registry::classify(envelope,reader,None)?.is_none(){
        return Err(invalid("command is outside the administrative registry family"));
    }
    crate::admin_registry::require_context(reader,runtime)?;
    capture_impl(envelope,reader,Some(runtime),None)
}
/// Preparation for a privately enrolled one-attempt CPU operation. The ordinary
/// endpoint calls capture() and cannot select this path.
pub fn capture_calibration(envelope: &Envelope, reader: &impl StateReader, generation: &str,
    ticket: &crate::calibration_admission::Ticket, expected_pin: &str) -> Result<Inputs,LabError> {
    let selected = ticket.verify_command(expected_pin, generation, envelope, reader)?;
    capture_impl(envelope, reader, None, Some(&selected))
}

fn capture_impl(envelope:&Envelope,reader:&impl StateReader,runtime:Option<&crate::admin_registry::AdministrativeCoreContext>,calibration:Option<&crate::calibration_admission::CheckedSlot>)->Result<Inputs,LabError>{
    validate_envelope(envelope)?;
    crate::admin_registry::require_administrative_context(envelope,reader,runtime)?;
    if crate::admin_registry::is_command(&envelope.command_type) {
        return Ok(Inputs::AdminRegistry {scope_sha256:envelope.payload.get("scope_sha256").and_then(Value::as_str).map(str::to_owned)});
    }
    if crate::reserved_paid::is_command(&envelope.command_type) {
        return Ok(Inputs::StateOnly);
    }
    if crate::sandbox::is_command(&envelope.command_type) {
        crate::sandbox::capture(envelope, reader)?;
        return Ok(Inputs::StateOnly);
    }
    if crate::worker_gate::is_command(&envelope.command_type) {
        crate::worker_gate::capture(envelope, reader)?;
        return Ok(Inputs::StateOnly);
    }
    if crate::existing_host::staged::runtime::is_command(&envelope.command_type) {crate::existing_host::staged::runtime::capture(envelope,reader)?;return Ok(Inputs::StateOnly);}
    if crate::existing_host::is_command(&envelope.command_type) {
        crate::existing_host::capture(envelope, reader)?;
        return Ok(Inputs::StateOnly);
    }
    if crate::remote::is_command(&envelope.command_type) {
        crate::remote::capture(envelope, reader)?;
        return Ok(Inputs::StateOnly);
    }
    let inputs = match request(envelope)? {
        Command::Install(p) | Command::Release(p) => Inputs::Approval {
            approval_sha256: p.approval_sha256,
        },
        Command::ScopeAdmit(p) => Inputs::Scope {
            scope_sha256: p.scope_sha256,
        },
        Command::Submit(p) => {
            if crate::admin_registry::scope(reader,&p.scope_id)?.is_some() {
                let inputs=Inputs::Objects{specification_sha256:p.specification_sha256,instrument_sha256:p.instrument_sha256,
                    request_sha256:p.request_sha256,grant_bindings:vec![],resource_class:p.resource_class,source_model:None};
                return Ok(inputs);
            }
            let (_, scope) = scope(reader, &p.scope_id)?;
            let entry = entry_for(&scope, &p.specification_sha256)?;
            let selected: BTreeSet<_> = entry.grant_ids.iter().collect();
            let grant_bindings = scope
                .grant_bindings
                .iter()
                .filter(|binding| selected.contains(&binding.grant_id))
                .cloned()
                .collect();
            Inputs::Objects {
                specification_sha256: p.specification_sha256.clone(),
                instrument_sha256: p.instrument_sha256,
                request_sha256: p.request_sha256,
                grant_bindings,
                resource_class: p.resource_class,
                source_model: scope.source_models.get(&p.specification_sha256).cloned(),
            }
        }
        Command::Claim(p) | Command::ConsumeStart(p) => {
            let (_, a) = attempt(reader, &p.attempt_id)?;
            let (_, e) = execution(reader, &a.execution_id)?;
            Inputs::Objects {
                specification_sha256: e.specification_sha256,
                instrument_sha256: e.instrument_sha256,
                request_sha256: e.request_sha256,
                grant_bindings: e.grant_bindings,
                resource_class: e.resource_class,
                source_model: e.source_model,
            }
        }
        Command::Recover(p) => {
            let (_, e) = execution(reader, &p.execution_id)?;
            Inputs::Objects {
                specification_sha256: e.specification_sha256,
                instrument_sha256: e.instrument_sha256,
                request_sha256: e.request_sha256,
                grant_bindings: e.grant_bindings,
                resource_class: e.resource_class,
                source_model: e.source_model,
            }
        }
        Command::CollectLocal(p) => {
            let (_, a) = attempt(reader, &p.attempt_id)?;
            if execution(reader, &a.execution_id)?.1.provisioning.is_some() {
                return Err(conflict("provisioning cannot use local zero-cost collection"));
            }
            if read(reader, &key("remote_tiny_collection", &p.collection_id))?.is_some() {
                return Err(invalid(
                    "collection ID already belongs to remote Tiny result",
                ));
            }
            let (_, a) = attempt(reader, &p.attempt_id)?;
            if a.status != AttemptStatus::StartConsumed || a.collection_id.is_some() {
                return Err(conflict(
                    "collection requires an uncollected consumed attempt",
                ));
            }
            Inputs::LocalCollection {
                attempt_id: p.attempt_id,
                collection_id: p.collection_id,
            }
        }
        Command::ObserveCost(p) => {
            let (_, a) = attempt(reader, &p.attempt_id)?;
            if a.execution_id != p.execution_id {
                return Err(conflict("cost attempt belongs to another execution"));
            }
            Inputs::Cost {
                artifact_sha256: p.artifact_sha256,
            }
        }
        Command::Conflict(p) => {
            execution(reader, &p.execution_id)?;
            Inputs::Conflict {
                artifact_sha256: p.artifact_sha256,
            }
        }
        Command::SettleLocal(_) => {
            decide(envelope, reader, &Evidence::StateOnly)?;
            Inputs::StateOnly
        }
    };
    if let Inputs::Objects {
        specification_sha256,
        instrument_sha256,
        request_sha256,
        ..
    } = &inputs
    {
        let hashes: BTreeSet<_> = [specification_sha256, instrument_sha256, request_sha256]
            .into_iter()
            .collect();
        let provisional = Evidence::Objects {
            objects: hashes
                .into_iter()
                .map(|hash| ObjectBinding {
                    artifact_sha256: hash.clone(),
                    size_bytes: 1,
                })
                .collect(),
        };
        // State-only admission check before opening any object body. This
        // provisional result is discarded; only owned-byte verification can
        // create the store's commit capability.
        decide_impl(envelope, reader, &provisional, true,runtime,calibration)?;
    }
    Ok(inputs)
}

pub(crate) fn check_objects(evidence: &Evidence, hashes: &[&str]) -> Result<(), LabError> {
    let objects = match evidence {
        Evidence::Objects { objects }
        | Evidence::TinyObjects { objects, .. }
        | Evidence::RemoteTinyObjects { objects, .. }
        | Evidence::RemoteObjects { objects, .. } => objects,
        _ => return Err(invalid("owned execution objects required")),
    };
    let expected: BTreeSet<&str> = hashes.iter().copied().collect();
    let mut actual = BTreeSet::new();
    for object in objects {
        validate_digest(&object.artifact_sha256)?;
        if object.size_bytes == 0
            || object.size_bytes > MAX_OBJECT_BYTES
            || !actual.insert(object.artifact_sha256.as_str())
        {
            return Err(invalid("owned execution object binding invalid"));
        }
    }
    if actual != expected {
        return Err(conflict("execution object identities differ"));
    }
    Ok(())
}
fn preconditions(envelope: &Envelope, reader: &impl StateReader) -> Result<(), LabError> {
    for (k, v) in &envelope.preconditions {
        if read(reader, k)?.map_or(0, |e| e.version) != *v {
            return Err(conflict("entity-version precondition failed"));
        }
    }
    Ok(())
}
pub(crate) fn entry_for<'a>(scope: &'a ScopeData, spec: &str) -> Result<&'a ScopeEntry, LabError> {
    scope
        .document
        .entries
        .iter()
        .find(|entry| entry.specification_sha256 == spec)
        .ok_or_else(|| conflict("specification is outside the admitted execution scope"))
}
fn exact_entry(
    entry: &ScopeEntry,
    instrument: &str,
    request: &str,
    resource: ResourceClass,
    reservation: Money,
) -> Result<(), LabError> {
    if entry.instrument_sha256 != instrument
        || entry.request_sha256 != request
        || entry.resource_class != resource
        || entry.maximum_reservation_nano_usd != reservation
    {
        return Err(conflict(
            "execution differs from scoped instrument, request, resource or worst-case reservation",
        ));
    }
    Ok(())
}
fn execution_gate_bound(
    reader: &impl StateReader,
    e: &ExecutionData,
) -> Result<(Entity, BudgetData), LabError> {
    crate::handoff::check_handoff_budget(reader, &e.budget_id)?;
    crate::handoff::check_new_effect(reader, e.resource_class)?;
    crate::activation::execution_binding(reader, e)?;
    scientific_execution_gate(reader, e)
}

/// Used after the replacement producer has verified the newly selected
/// per-attempt activation. The original execution and its grants remain fixed.
pub(crate) fn scientific_execution_gate(
    reader: &impl StateReader,
    e: &ExecutionData,
) -> Result<(Entity, BudgetData), LabError> {
    crate::reserved_paid::check_execution_without_command(reader, e)?;
    if e.admin_registry.is_some() { return crate::admin_registry::execution_gate(reader,e); }
    if e.hard_conflict {
        return Err(conflict("execution has a retained hard conflict"));
    }
    let scientific_owner=e.scientific_owner()?;
    execution_gate(reader, scientific_owner)?;
    let (_, i) = investigation(reader, scientific_owner)?;
    if i.accepted_plan_sha256.as_deref() != Some(e.plan_sha256.as_str()) {
        return Err(conflict("accepted execution plan changed"));
    }
    let (_, scope) = scope(reader, &e.scope_id)?;
    if scope.scope_sha256 != e.scope_sha256
        || scope.document.investigation_id != scientific_owner
        || scope.document.plan_sha256 != e.plan_sha256
        || scope.document.budget_id != e.budget_id
    {
        return Err(conflict("execution scope binding changed"));
    }
    let entry = entry_for(&scope, &e.specification_sha256)?;
    exact_entry(
        entry,
        &e.instrument_sha256,
        &e.request_sha256,
        e.resource_class,
        e.reservation_nano_usd,
    )?;
    check_private_scoped_request(
        reader,
        &scope.document.investigation_id,
        entry,
        &scope.grant_bindings,
    )?;
    let selected: BTreeSet<_> = entry.grant_ids.iter().collect();
    let expected: Vec<_> = scope
        .grant_bindings
        .iter()
        .filter(|b| selected.contains(&b.grant_id))
        .cloned()
        .collect();
    if e.grant_bindings != expected {
        return Err(corrupt("execution grant closure differs from scope"));
    }
    if e.source_model.as_ref() != scope.source_models.get(&e.specification_sha256) {
        return Err(corrupt("execution input model differs from scope"));
    }
    if let Some(source) = &e.source_model {
        crate::models::check_source_binding(reader, source)?;
    }
    current_scoped_grants(reader, Some((&scope.scope_id, &scope.scope_sha256)), scientific_owner, entry, &e.grant_bindings)?;
    if e.resource_class == ResourceClass::Investigator {
        let (_, current_attempt) = attempt(reader, &e.current_attempt_id)?;
        crate::investigator::require_execution_owner(reader, e, &current_attempt)?;
    } else if e.resource_class == ResourceClass::Cpu && e.provisioning.is_none() {
        crate::experiments::require_execution_recipient(reader, e)?;
    }
    let budget = budget(reader, &e.budget_id)?;
    account(
        account(accounting::indexed_budget_totals(
            &budget.1.authority,
            &budget.1.totals,
        ))?
        .check_existing_claim(),
    )?;
    Ok(budget)
}
/// Recheck the existing consumed attempt without projecting another accounting
/// start. Remote compute admission is a distinct, later irreversible boundary.
pub(crate) fn recheck_consumed_start(
    reader: &impl StateReader,
    envelope: &Envelope,
    attempt_id: &str,
    worker_id: &str,
) -> Result<(), LabError> {
    recheck_consumed_start_with_slot(reader,envelope,attempt_id,worker_id,None)
}

/// A held consumption is evidence of a past action. Only the private, one-shot
/// sender may use this live check before its first dispatch.
pub fn recheck_calibration_start(
    reader: &impl StateReader, consumed: &Envelope, ticket: &crate::calibration_admission::Ticket,
    pin: &str, generation: &str,
) -> Result<(), LabError> {
    let selected = ticket.retained_start(pin, generation, consumed, reader)?;
    recheck_consumed_start_with_slot(reader, consumed, &ticket.attempt_id, &ticket.worker_id, Some(&selected))
}

/// Ordinary and exceptional claims count the same imported and native work.
/// A new claim needs one free slot. An already-counted start needs none.
pub(crate) fn check_slot_capacity(
    active_count: usize, imported_count: usize, ordinary_limit: usize,
    resource: ResourceClass, attempt_id: &str, claiming: bool,
    selected: Option<&crate::calibration_admission::CheckedSlot>,
) -> Result<(), LabError> {
    let limit = match selected {
        Some(slot) => slot.limit(attempt_id, resource, ordinary_limit)?,
        None => ordinary_limit,
    };
    let total = active_count.checked_add(imported_count)
        .ok_or_else(|| corrupt("combined capacity overflow"))?;
    if total > limit || (claiming && total == limit) {
        return Err(conflict(if claiming { "resource capacity is fully held" }
            else { "resource capacity including imported work is fully held" }));
    }
    Ok(())
}

fn recheck_consumed_start_with_slot(
    reader: &impl StateReader, envelope: &Envelope, attempt_id: &str, worker_id: &str,
    selected: Option<&crate::calibration_admission::CheckedSlot>,
) -> Result<(), LabError> {
    let (entity, a) = attempt(reader, attempt_id)?;
    require_precondition(envelope, &entity.key)?;
    let (_, e) = execution(reader, &a.execution_id)?;
    execution_gate_bound(reader, &e)?;
    let (_, active) = capacity(reader, e.resource_class)?;
    let imported = crate::handoff::imported_capacity_count(reader, e.resource_class)?;
    let worker = required(reader, &key("worker", worker_id))?;
    let worker: WorkerData = parse_stored(&worker.data)?;
    let ordinary_limit = crate::operating_policy::capacity(reader, e.resource_class)?;
    check_slot_capacity(active.active_attempt_ids.len(), imported, ordinary_limit, e.resource_class,
        attempt_id, false, selected)?;
    if a.status != AttemptStatus::StartConsumed
        || e.current_attempt_id != attempt_id
        || a.worker_id.as_deref() != Some(worker_id)
        || worker.worker_id != worker_id
        || worker.active_attempt_id.as_deref() != Some(attempt_id)
        || !active.active_attempt_ids.iter().any(|id| id == attempt_id)
    {
        return Err(conflict(
            "remote compute start lost current worker/capacity ownership",
        ));
    }
    Ok(())
}

pub(crate) fn capacity(
    reader: &impl StateReader,
    resource: ResourceClass,
) -> Result<(Option<Entity>, CapacityData), LabError> {
    let entity = read(reader, &key("resource_capacity", resource.as_str()))?;
    let data = match &entity {
        Some(entity) => parse_stored::<CapacityData>(&entity.data)?,
        None => CapacityData {
            resource_class: resource,
            active_attempt_ids: vec![],
        },
    };
    let mut ids = BTreeSet::new();
    if data.resource_class != resource || data.active_attempt_ids.len() > resource.capacity() {
        return Err(corrupt("resource capacity record invalid"));
    }
    for id in &data.active_attempt_ids {
        if validate_id(id).is_err() || !ids.insert(id) {
            return Err(corrupt("resource capacity identity invalid"));
        }
        if resource==ResourceClass::Cpu && crate::olmo_path_operation::owns_capacity(reader,id)? {continue;}
        let (_, a) = attempt(reader, id)?;
        let (_, e) = execution(reader, &a.execution_id)?;
        if !matches!(
            a.status,
            AttemptStatus::Dispatching | AttemptStatus::StartConsumed
        ) || e.resource_class != resource
        {
            return Err(corrupt("capacity does not match active attempt"));
        }
    }
    Ok((entity, data))
}

pub(crate) fn budget_delta(
    reader: &impl StateReader,
    old: &ExecutionData,
    new: &ExecutionData,
) -> Result<Entity, LabError> {
    if old.budget_id != new.budget_id || old.execution_id != new.execution_id {
        return Err(corrupt("accounting delta changed execution identity"));
    }
    let (entity, mut budget) = budget(reader, &old.budget_id)?;
    budget.totals = account(accounting::replace_contribution(
        &budget.totals,
        Some(&account(accounting::execution_contribution(&old.ledger))?),
        Some(&account(accounting::execution_contribution(&new.ledger))?),
    ))?;
    changed(entity, to_value(budget)?)
}
fn all_locally_collected(
    reader: &impl StateReader,
    execution: &ExecutionData,
    require_settled: bool,
) -> Result<(), LabError> {
    if execution.first_collection_id.is_none() {
        return Err(conflict("execution has no retained local collection"));
    }
    for ledger_attempt in execution.ledger.attempts() {
        let (_, attempt) = attempt(reader, ledger_attempt.id())?;
        let id = attempt
            .collection_id
            .as_ref()
            .ok_or_else(|| conflict("every prior attempt must be collected"))?;
        let (_, collection) = local_collection(reader, id)?;
        if collection.binding.cost_profile != LOCAL_COST_PROFILE
            || !ledger_attempt.status().is_terminal()
            || (require_settled && !ledger_attempt.settled())
            || ledger_attempt.known_cost() != Some(Money::ZERO)
        {
            return Err(conflict(
                "local settlement/recovery requires collected zero-cost terminal attempts",
            ));
        }
    }
    Ok(())
}

pub fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    decide_impl(envelope, reader, evidence, false,None,None)
}
pub fn decide_administrative(envelope:&Envelope,reader:&impl StateReader,evidence:&Evidence,runtime:&crate::admin_registry::AdministrativeCoreContext)->Result<Transition,LabError>{
    if crate::admin_registry::classify(envelope,reader,Some(evidence))?.is_none(){return Err(invalid("command is outside the administrative registry family"));}
    crate::admin_registry::require_context(reader,runtime)?;
    decide_impl(envelope,reader,evidence,false,Some(runtime),None)
}
/// Recheck the ticket in the same transaction as the ordinary financial and
/// ownership transition. Only its named claim and start get one effective slot.
pub fn decide_calibration(envelope:&Envelope, reader:&impl StateReader, evidence:&Evidence,
    generation:&str, ticket:&crate::calibration_admission::Ticket, expected_pin:&str) -> Result<Transition,LabError> {
    let selected=ticket.verify_command(expected_pin,generation,envelope,reader)?;
    let (base,source) = match evidence {
        Evidence::CalibrationStartSource { base, source_sha256, source_head, source_sequence, observed, until } => {
            validate_digest(source_sha256)?;
            validate_digest(source_head)?;
            if envelope.command_type!="attempt.consume_start" || *source_sequence==0 || observed>=until
                || !matches!(base.as_ref(),Evidence::StateOnly|Evidence::Objects{..}) {
                return Err(invalid("misplaced calibration source evidence"));
            }
            (base.as_ref(),Some(source_sha256))
        }
        other => (other,None),
    };
    let mut transition=decide_impl(envelope,reader,base,false,None,Some(&selected))?;
    if transition.outcome["reused"] == true {
        return Err(conflict("calibration ticket requires its enrolled new execution"));
    }
    let marker_key=key("calibration_ticket_use",&envelope.command_id);
    absent(reader,&marker_key)?;
    let mut marker=json!({"ticket_sha256":expected_pin,"request_hash":selected.request_hash,"attempt_id":ticket.attempt_id});
    if let Some(pin)=source { marker["source_sha256"]=json!(pin); }
    transition.writes.push(created("calibration_ticket_use",&envelope.command_id,marker));
    transition.outcome["calibration_ticket_sha256"]=json!(expected_pin);
    Ok(transition)
}
fn decide_impl(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
    preflight: bool,
    runtime:Option<&crate::admin_registry::AdministrativeCoreContext>,
    calibration:Option<&crate::calibration_admission::CheckedSlot>,
) -> Result<Transition, LabError> {
    crate::admin_registry::require_administrative_context(envelope,reader,runtime)?;
    if let Evidence::OlmoReplacementSource{base,data}=evidence{
        if envelope.command_type!="attempt.consume_start" || !matches!(base.as_ref(),Evidence::Objects{..}|Evidence::StateOnly) {
            return Err(invalid("role source attached to another operation or evidence"));
        }
        let t=decide_impl(envelope,reader,base,preflight,runtime,calibration)?;
        return crate::olmo::record_role_source(envelope,reader,t,data);
    }
    if crate::olmo_image_cpu::is_command(&envelope.command_type) {
        validate_envelope(envelope)?;
        let Evidence::OlmoImageCpu(proof) = evidence else {
            return Err(invalid("image CPU check requires verified native custody"));
        };
        return crate::olmo_image_cpu::transition(envelope, reader, proof);
    }
    if crate::olmo_import_archive::is_command(&envelope.command_type) {
        validate_envelope(envelope)?;
        let Evidence::OlmoImageArchive(proof) = evidence else {
            return Err(invalid("image archive requires independently verified custody"));
        };
        return crate::olmo_import_archive::transition(envelope, reader, proof);
    }
    if crate::olmo_import_status::is_command(&envelope.command_type) {
        validate_envelope(envelope)?;
        let Evidence::OlmoImageStatus(proof) = evidence else {
            return Err(invalid("image status requires verified original custody"));
        };
        return crate::olmo_import_status::transition(envelope, reader, proof);
    }
    if crate::olmo_setup::is_command(&envelope.command_type) {
        if !matches!(evidence,Evidence::OlmoSetupOwner) { return Err(invalid("setup needs the supervised admission path")); }
        return crate::olmo_setup::decide(envelope,reader);
    }
    if crate::admin_registry::is_command(&envelope.command_type) {
        validate_envelope(envelope)?;
        return crate::admin_registry::decide(envelope,reader,match evidence{Evidence::AdminRegistry{evidence}=>Some(evidence),_=>None},
            runtime.ok_or_else(||invalid("administrative core context required"))?);
    }
    if crate::reserved_paid::is_command(&envelope.command_type) {
        validate_envelope(envelope)?;
        let proof=match evidence {
            Evidence::ReservedPaid { evidence } => Some(evidence), _ => None,
        };
        return match runtime {Some(cap)=>crate::reserved_paid::decide_administrative(envelope,reader,proof,cap),None=>crate::reserved_paid::decide(envelope,reader,proof)};
    }
    if crate::sandbox::is_command(&envelope.command_type) {
        validate_envelope(envelope)?;
        return crate::sandbox::decide(
            envelope,
            reader,
            match evidence {
                Evidence::Sandbox { evidence } => Some(evidence),
                _ => None,
            },
        );
    }
    if crate::existing_host::staged::runtime::is_command(&envelope.command_type) {validate_envelope(envelope)?;return crate::existing_host::staged::runtime::decide(envelope,reader,match evidence{Evidence::ExistingHostStagedPolicy{evidence}=>Some(evidence),_=>None});}
    if crate::existing_host::is_command(&envelope.command_type) {
        validate_envelope(envelope)?;
        return crate::existing_host::decide(
            envelope,
            reader,
            match evidence {
                Evidence::ExistingHostPolicy { evidence } => Some(evidence),
                _ => None,
            },
        );
    }
    let (evidence, staged_use)=match evidence{Evidence::ExistingHostStagedUse{base,use_data}=>(base.as_ref(),Some(use_data)),other=>(other,None)};
    let staged=crate::existing_host::staged::runtime::selected(envelope,reader)?;
    // require_administrative_context above already checked generation and
    // stored owner/producer. A context alone cannot exempt ordinary Tiny work.
    let administrative_staged_exemption=runtime.is_some() && matches!(crate::admin_registry::classify(envelope,reader,Some(evidence))?,Some(crate::admin_registry::AdministrativeFamily::Submit|crate::admin_registry::AdministrativeFamily::Claim|crate::admin_registry::AdministrativeFamily::ConsumeStart));
    if !administrative_staged_exemption {
        let policy_tiny = crate::operating_policy::local_tiny_selected(envelope, reader)?;
        if envelope.command_type == "execution.recover"
            && envelope.payload.get("local_tiny_policy_sha256").is_some_and(|p| !p.is_null())
            && !policy_tiny
        {
            return Err(conflict("explicit local Tiny recovery requires a selected operating policy"));
        }
        if policy_tiny && staged.is_some() {
            return Err(conflict("local Tiny operating policy excludes predecessor staging"));
        }
        crate::activation::require_staged_admission(envelope, reader, staged.is_some() || policy_tiny, evidence)?;
    }
    if staged_use.is_some()&&(staged.is_none()||envelope.command_type!="attempt.consume_start"){return Err(invalid("staged proof outside selected start"));}
    if staged.is_some()&&envelope.command_type=="attempt.consume_start"&&!preflight{crate::existing_host::staged::runtime::check_use(envelope,reader,staged_use.ok_or_else(||invalid("fresh staged proof required"))?)?;}
    let (evidence, existing_use) = match evidence {
        Evidence::ExistingHostUse { base, use_data } => (base.as_ref(), Some(use_data)),
        other => (other, None),
    };
    let local = if crate::exposure::is_new_work(&envelope.command_type) {
        crate::existing_host::selected(envelope, reader)?
    } else {
        None
    };
    if staged.is_some()&&local.is_some(){return Err(conflict("legacy and staged admission overlap"));}
    if existing_use.is_some()
        && (local.is_none() || envelope.command_type != "attempt.consume_start")
    {
        return Err(invalid(
            "existing-host use proof outside selected Tiny start",
        ));
    }
    if local.is_some() && envelope.command_type == "attempt.consume_start" && !preflight {
        crate::existing_host::check_use(
            envelope,
            reader,
            existing_use.ok_or_else(|| invalid("fresh existing-host effect proof required"))?,
        )?;
    }
    let mut transition = if envelope.command_type=="execution.submit"
        && envelope.payload.get("scope_id").and_then(Value::as_str).map(|id|crate::admin_registry::scope(reader,id)).transpose()?.flatten().is_some() {
        validate_envelope(envelope)?;crate::admin_registry::submit(envelope,reader,evidence)?
    }else{decide_base(envelope, reader, evidence,calibration)?};
    transition
        .writes
        .extend(crate::sandbox::charge_new_execution(
            envelope,
            reader,
            &transition.writes,
        )?);
    transition.writes.extend(crate::reserved_paid::charge(envelope, reader, &transition.writes)?);
    if let Some((binding,policy))=staged {
        transition.writes.extend(crate::existing_host::staged::runtime::charge(envelope,reader,&binding,&policy,staged_use,preflight,&transition.writes)?);
        transition.outcome["admission_assurance"]=json!(crate::existing_host::staged::POLICY_PROFILE);
        transition.outcome["financial_bound"]=json!(false);transition.outcome["modal_qualified"]=json!(false);
        if let Some(data)=staged_use {let k=key(crate::existing_host::staged::runtime::USE,&envelope.command_id);require_precondition(envelope,&k)?;absent(reader,&k)?;transition.writes.push(created(crate::existing_host::staged::runtime::USE,&envelope.command_id,to_value(data)?));transition.writes.extend(crate::existing_host::private_marks(reader,&[&data.evidence_original,&data.origin])?);}
    }
    if let Some((binding, policy)) = local {
        let window = crate::existing_host::charge_window_start(envelope, reader, &policy, existing_use, preflight, &transition.writes)?;
        transition.writes.extend(window);
        let storage =
            crate::existing_host::charge_storage(envelope, reader, &binding, &transition.writes)?;
        transition.writes.extend(storage);
        transition.outcome["admission_assurance"] = json!(crate::existing_host::PROFILE);
        transition.outcome["financial_bound"] = json!(false);
        transition.outcome["modal_qualified"] = json!(false);
        if let Some(data) = existing_use {
            let k = key("existing_host_use", &envelope.command_id);
            require_precondition(envelope, &k)?;
            absent(reader, &k)?;
            transition.writes.push(created(
                "existing_host_use",
                &envelope.command_id,
                to_value(data)?,
            ));
            transition
                .writes
                .extend(crate::existing_host::private_marks(
                    reader,
                    &[&data.evidence_original, &data.origin],
                )?);
        }
    }
    Ok(transition)
}
fn decide_base(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
    calibration:Option<&crate::calibration_admission::CheckedSlot>,
) -> Result<Transition, LabError> {
    validate_envelope(envelope)?;
    preconditions(envelope, reader)?;
    crate::exposure::new_work_window(reader, envelope)?;
    if crate::worker_gate::is_command(&envelope.command_type) {
        let evidence = match evidence {
            Evidence::RemoteTiny { evidence } => Some(evidence),
            _ => None,
        };
        return crate::worker_gate::decide(envelope, reader, evidence);
    }
    if crate::remote::is_command(&envelope.command_type) {
        let observation = match evidence {
            Evidence::RemoteObservation { observation } => Some(observation),
            _ => None,
        };
        return crate::remote::decide(envelope, reader, observation);
    }
    let request = request(envelope)?;
    match request {
        Command::Install(p) | Command::Release(p) => {
            crate::handoff::check_handoff_budget(reader, &p.budget_id)?;
            if envelope.command_type == "authority.install"
                && crate::handoff::current(reader)?.is_some()
            {
                return Err(conflict(
                    "a handoff opening cannot install another authority",
                ));
            }
            let Evidence::Approval {
                approval_sha256,
                document,
            } = evidence
            else {
                return Err(invalid("verified approval artifact required"));
            };
            validate_approval(document)?;
            validate_digest(approval_sha256)?;
            if approval_sha256 != &p.approval_sha256 || document.budget_id != p.budget_id {
                return Err(conflict("approval does not bind budget request"));
            }
            let budget_key = key("budget", &p.budget_id);
            require_precondition(envelope, &budget_key)?;
            let new_authority = account(Authority::new(
                document.ceiling_nano_usd,
                document.released_nano_usd,
            ))?;
            let entity = if envelope.command_type == "authority.install" {
                absent(reader, &budget_key)?;
                created(
                    "budget",
                    &p.budget_id,
                    to_value(BudgetData {
                        budget_id: p.budget_id.clone(),
                        approval_sha256: p.approval_sha256,
                        authority: new_authority,
                        totals: IndexedBudget::empty(),
                        opening: None,
                    })?,
                )
            } else {
                let (entity, mut old) = budget(reader, &p.budget_id)?;
                if old.authority.ceiling() != new_authority.ceiling()
                    || old.authority.released() > new_authority.released()
                {
                    return Err(conflict(
                        "release cannot change ceiling or reduce released authority",
                    ));
                }
                old.authority = new_authority;
                old.approval_sha256 = p.approval_sha256;
                changed(entity, to_value(old)?)?
            };
            Ok(Transition {
                outcome: json!({"budget_id":p.budget_id,"version":entity.version,"dispatch_authorized":false}),
                writes: vec![entity],
            })
        }
        Command::ScopeAdmit(p) => {
            if crate::admin_registry::scope(reader,&p.scope_id)?.is_some(){return Err(conflict("scope ID belongs to administrative ownership"));}
            let (scope_sha256, document, effects) = match evidence {
                Evidence::Scope {
                    scope_sha256,
                    document,
                } => (scope_sha256, document, None),
                Evidence::OperationalScope {
                    scope_sha256,
                    document,
                    effects,
                } => (scope_sha256, document, Some(effects)),
                _ => return Err(invalid("verified versioned scope artifact required")),
            };
            validate_scope(document)?;
            let sandbox = crate::sandbox::check_scope(envelope, reader, document)?;
            if p.sandbox_enrollment_sha256.as_deref()
                != sandbox.as_ref().map(|d| d.enrollment_id.as_str())
            {
                return Err(invalid(
                    "Sandbox scope requires its exact explicit enrollment selection",
                ));
            }
            crate::handoff::check_handoff_budget(reader, &document.budget_id)?;
            crate::investigator_tools::study::guard(reader,"study_guard_scope",&p.scope_id)?;
            for entry in &document.entries {
                crate::investigator_tools::study::guard(reader,"study_guard_spec",&entry.specification_sha256)?;
                crate::handoff::check_new_effect(reader, entry.resource_class)?;
            }
            validate_digest(scope_sha256)?;
            if p.scope_sha256 != *scope_sha256 || p.investigation_id != document.investigation_id {
                return Err(conflict("execution scope artifact differs"));
            }
            let (investigation_entity, investigation) = investigation(reader, &p.investigation_id)?;
            if investigation.accepted_plan_sha256.as_deref() != Some(document.plan_sha256.as_str())
            {
                return Err(conflict("scope does not bind current accepted plan"));
            }
            let (budget_entity, _) = budget(reader, &document.budget_id)?;
            for entity_key in [
                &key("execution_scope", &p.scope_id),
                &investigation_entity.key,
                &budget_entity.key,
            ] {
                require_precondition(envelope, entity_key)?;
            }
            absent(reader, &key("execution_scope", &p.scope_id))?;
            let mut by_id = BTreeMap::new();
            for entry in &document.entries {
                for id in &entry.grant_ids {
                    let binding = execution_grant(reader, Some((&p.scope_id, &p.scope_sha256)), &p.investigation_id, entry, id)?;
                    require_precondition(envelope, &execution_grant_key(reader, id)?)?;
                    by_id.insert(id, binding);
                }
            }
            let bindings: Vec<_> = by_id.into_values().collect();
            check_entry_coverage(document, &bindings)?;
            check_private_scoped_requests(reader, document, &bindings)?;
            let mut source_models = BTreeMap::new();
            for entry in &document.entries {
                if let Some(id) = &entry.source_model_id {
                    if entry.resource_class != ResourceClass::Cpu {
                        return Err(invalid("accepted input model requires CPU tiny scope"));
                    }
                    let bound = crate::models::capture_source_binding(reader, id)?;
                    require_precondition(envelope, &key("accepted_model", id))?;
                    require_precondition(envelope, &bound.source_key)?;
                    source_models.insert(entry.specification_sha256.clone(), bound);
                }
            }
            let selected = if let Some(selection) = p.import_policy_selection {
                if p.sandbox_enrollment_sha256.is_some() || p.local_tiny_policy_sha256.is_some() {
                    return Err(conflict("import policy cannot mix selection families"));
                }
                selection.check_scope(envelope, document, &p.scope_id)?;
                Some(crate::activation::PolicySelection::Import(selection))
            } else { None };
            let operational = crate::activation::scope_admission_selected(
                reader, envelope, &p.scope_id, &document.entries, effects, selected.as_ref(),
            )?;
            let paid_scope = crate::reserved_paid::check_scope(envelope, reader, document, effects)?;
            let local_tiny_policy_sha256 = crate::operating_policy::local_tiny_scope(envelope, reader, document, effects)?;
            let data = ScopeData {
                scope_id: p.scope_id.clone(),
                scope_sha256: p.scope_sha256,
                document: document.clone(),
                grant_bindings: bindings,
                source_models,
                local_tiny_policy_sha256,
                existing_host_policy: if crate::existing_host::staged::runtime::selected(envelope,reader)?.is_some() {Some(crate::existing_host::staged::runtime::check_scope(envelope,reader,&p.scope_id,document,effects)?)} else if crate::existing_host::selected(envelope, reader)?.is_some()
                {
                    Some(crate::existing_host::check_scope(
                        envelope,
                        reader,
                        &p.scope_id,
                        document,
                        effects,
                    )?)
                } else {
                    None
                },
            };
            let entity = created("execution_scope", &p.scope_id, to_value(data)?);
            Ok(Transition {
                outcome: json!({"scope_id":p.scope_id,"version":entity.version,"dispatch_authorized":false}),
                writes: std::iter::once(entity).chain(operational).chain(paid_scope).collect(),
            })
        }
        Command::Submit(p) => {
            crate::investigator_tools::study::guard(reader,"study_guard_execution",&p.execution_id)?;
            crate::investigator_tools::study::guard(reader,"study_guard_spec",&p.specification_sha256)?;
            check_objects(
                evidence,
                &[
                    &p.specification_sha256,
                    &p.instrument_sha256,
                    &p.request_sha256,
                ],
            )?;
            let (scope_entity, scope) = scope(reader, &p.scope_id)?;
            let entry = entry_for(&scope, &p.specification_sha256)?;
            exact_entry(
                entry,
                &p.instrument_sha256,
                &p.request_sha256,
                p.resource_class,
                p.reservation_nano_usd,
            )?;
            check_private_scoped_request(
                reader,
                &scope.document.investigation_id,
                entry,
                &scope.grant_bindings,
            )?;
            let selected: BTreeSet<_> = entry.grant_ids.iter().collect();
            let bindings: Vec<_> = scope
                .grant_bindings
                .iter()
                .filter(|binding| selected.contains(&binding.grant_id))
                .cloned()
                .collect();
            // A semantic duplicate does not authorize opening revoked inputs.
            // This check also runs during capture's state-only preflight.
            current_scoped_grants(reader, Some((&scope.scope_id, &scope.scope_sha256)), &scope.document.investigation_id, entry, &bindings)?;
            if let Some(source) = scope.source_models.get(&p.specification_sha256) {
                crate::models::check_source_binding(reader, source)?;
            }
            let semantic =
                semantic_sha256(&scope.document.investigation_id, &p.specification_sha256)?;
            let semantic_key = key("execution_spec", &semantic);
            let existing = read(reader, &semantic_key)?;
            if let Some(existing) = &existing {
                let index: SemanticData = parse_stored(&existing.data)?;
                if index.semantic_sha256 != semantic
                    || index.investigation_id.as_deref() != Some(scope.document.investigation_id.as_str())
                    || index.specification_sha256 != p.specification_sha256
                {
                    return Err(corrupt("semantic execution index differs"));
                }
                let (_, original) = execution(reader, &index.execution_id)?;
                if original.investigation_id != index.investigation_id
                    || original.specification_sha256 != index.specification_sha256
                {
                    return Err(corrupt("semantic execution target differs"));
                }
                if p.replication_of.is_none() {
                    if original.instrument_sha256 != p.instrument_sha256
                        || original.request_sha256 != p.request_sha256
                        || original.resource_class != p.resource_class
                        || original.source_model.as_ref()
                            != scope.source_models.get(&p.specification_sha256)
                    {
                        return Err(conflict(
                            "same specification has a different original execution binding",
                        ));
                    }
                    return Ok(Transition {
                        writes: vec![],
                        outcome: json!({"execution_id":original.execution_id,"attempt_id":original.first_attempt_id,"reused":true,"dispatch_authorized":false}),
                    });
                }
            }
            if let Some(origin) = &p.replication_of {
                if existing.is_none() {
                    return Err(conflict(
                        "replication source has no admitted semantic origin",
                    ));
                }
                let (_, original) = execution(reader, origin)?;
                if original.scientific_owner()? != scope.document.investigation_id
                    || original.specification_sha256 != p.specification_sha256
                {
                    return Err(conflict(
                        "replication source differs in investigation or specification",
                    ));
                }
            }
            execution_gate(reader, &scope.document.investigation_id)?;
            crate::handoff::check_handoff_budget(reader, &scope.document.budget_id)?;
            crate::handoff::check_new_effect(reader, p.resource_class)?;
            let (_, investigation) = investigation(reader, &scope.document.investigation_id)?;
            if investigation.accepted_plan_sha256.as_deref()
                != Some(scope.document.plan_sha256.as_str())
            {
                return Err(conflict("execution plan changed"));
            }
            let (budget_entity, mut budget) = budget(reader, &scope.document.budget_id)?;
            for entity_key in [
                &scope_entity.key,
                &budget_entity.key,
                &key("execution", &p.execution_id),
                &key("attempt", &p.attempt_id),
            ] {
                require_precondition(envelope, entity_key)?;
            }
            absent(reader, &key("execution", &p.execution_id))?;
            absent(reader, &key("attempt", &p.attempt_id))?;
            for binding in &bindings {
                require_precondition(envelope, &execution_grant_key(reader, &binding.grant_id)?)?;
            }
            account(
                account(accounting::indexed_budget_totals(
                    &budget.authority,
                    &budget.totals,
                ))?
                .check_reservation(p.reservation_nano_usd),
            )?;
            let ledger = account(accounting::new_first_execution(
                p.execution_id.clone(),
                p.attempt_id.clone(),
                p.reservation_nano_usd,
            ))?;
            let contribution = account(accounting::execution_contribution(&ledger))?;
            budget.totals = account(accounting::replace_contribution(
                &budget.totals,
                None,
                Some(&contribution),
            ))?;
            let operational =
                crate::activation::selected(reader, &scope.scope_id, &p.specification_sha256)?;
            crate::calibration_admission::check_selected_effect(
                operational.as_ref().map(|b| &b.effect.effect), calibration.is_some())?;
            if let Some(bound) = &operational {
                if let Some(crate::activation::PolicySelection::Import(selection)) = &bound.policy_selection {
                    let original = selection.execution();
                    if p.execution_id != original || p.attempt_id != format!("{original}-attempt") || p.replication_of.is_some() {
                        return Err(conflict("selected import requires its single original execution and attempt"));
                    }
                }
                require_precondition(
                    envelope,
                    &key("authority_activation_current", &bound.activation.handoff_id),
                )?;
                require_precondition(envelope, &key("operational_execution", &p.execution_id))?;
                absent(reader, &key("operational_execution", &p.execution_id))?;
            }
            let data = ExecutionData {
                execution_id: p.execution_id.clone(),
                investigation_id: Some(scope.document.investigation_id.clone()),
                scope_id: p.scope_id,
                scope_sha256: scope.scope_sha256,
                plan_sha256: scope.document.plan_sha256,
                budget_id: scope.document.budget_id,
                specification_sha256: p.specification_sha256.clone(),
                instrument_sha256: p.instrument_sha256,
                request_sha256: p.request_sha256,
                resource_class: p.resource_class,
                reservation_nano_usd: p.reservation_nano_usd,
                first_attempt_id: p.attempt_id.clone(),
                current_attempt_id: p.attempt_id.clone(),
                first_collection_id: None,
                hard_conflict: false,
                replication_of: p.replication_of,
                grant_bindings: bindings,
                ledger,
                source_model: scope.source_models.get(&p.specification_sha256).cloned(),
                provisioning: operational.as_ref().and_then(|b| match &b.effect.effect {
                    crate::activation::Effect::Provisioning { instrument, .. } => Some(instrument.purpose.clone()),
                    _ => None,
                }),
                admin_registry: None,
            };
            let attempt = AttemptData {
                attempt_id: p.attempt_id.clone(),
                execution_id: p.execution_id.clone(),
                status: AttemptStatus::Queued,
                worker_id: None,
                consumption_command_id: None,
                collection_id: None,
                recovery_reason: None,
            };
            let numerical = match evidence {
                Evidence::TinyObjects { instrument, .. }
                | Evidence::RemoteTinyObjects { instrument, .. } => Some(instrument),
                _ => None,
            };
            let mut writes = if let Some(instrument) = numerical {
                if p.resource_class != ResourceClass::Cpu {
                    return Err(conflict("qualified tiny input requires CPU execution"));
                }
                // The execution and digest-based denial become visible in one
                // commit. This does not revoke the grants used by the worker.
                crate::disclosure::tiny_input_restrictions(
                    reader,
                    instrument,
                    &data.grant_bindings,
                )?
            } else {
                Vec::new()
            };
            if let Some(admitted) = operational {
                writes.push(created(
                    "operational_execution",
                    &p.execution_id,
                    to_value(crate::activation::OperationalExecution {
                        execution_id: p.execution_id.clone(),
                        admitted,
                    })?,
                ));
            }
            if let Some(instrument) = numerical.filter(|instrument| matches!(instrument.adapter_release_sha256.as_str(),
                crate::activation::POLICY_TRAIN | crate::activation::POLICY_DRAW)) {
                writes.extend(crate::operating_policy::reserve_tiny_result(envelope, reader, &data, instrument)?);
            }
            writes.extend([
                changed(budget_entity, to_value(budget)?)?,
                created("execution", &p.execution_id, to_value(data)?),
                created("attempt", &p.attempt_id, to_value(attempt)?),
            ]);
            if existing.is_none() {
                writes.push(created(
                    "execution_spec",
                    &semantic,
                    to_value(SemanticData {
                        semantic_sha256: semantic.clone(),
                        investigation_id: Some(scope.document.investigation_id),
                        specification_sha256: p.specification_sha256,
                        execution_id: p.execution_id.clone(),
                    })?,
                ));
            }
            Ok(Transition {
                writes,
                outcome: json!({"execution_id":p.execution_id,"attempt_id":p.attempt_id,"reused":false,"status":"queued","reservation_nano_usd":p.reservation_nano_usd,"dispatch_authorized":false}),
            })
        }
        Command::Claim(p) | Command::ConsumeStart(p) => {
            let (attempt_entity, mut attempt) = attempt(reader, &p.attempt_id)?;
            require_precondition(envelope, &attempt_entity.key)?;
            let (execution_entity, mut execution) = execution(reader, &attempt.execution_id)?;
            if execution.current_attempt_id != p.attempt_id {
                return Err(conflict("only the current attempt can start"));
            }
            check_objects(
                evidence,
                &[
                    &execution.specification_sha256,
                    &execution.instrument_sha256,
                    &execution.request_sha256,
                ],
            )?;
            let (budget_entity, mut budget) = execution_gate_bound(reader, &execution)?;
            crate::reserved_paid::check_execution(envelope, reader, &execution)?;
            let bound = crate::activation::execution_binding(reader, &execution)?;
            crate::calibration_admission::check_selected_effect(
                bound.as_ref().map(|b| &b.effect.effect), calibration.is_some())?;
            if let Some(bound) = bound {
                if let Some(crate::activation::PolicySelection::Import(selection)) = &bound.policy_selection {
                    selection.check_worker(&execution.execution_id, &p.attempt_id, &p.worker_id)?;
                }
                if let Some(crate::activation::PolicySelection::Publication(selection)) = &bound.policy_selection {
                    let semantic = selection.run_id(&execution.specification_sha256)?;
                    crate::admin_registry_policy::Selection::check_actors(&semantic,&execution.execution_id,&p.attempt_id,Some(&p.worker_id))?;
                }
                require_precondition(
                    envelope,
                    &key("authority_activation_current", &bound.activation.handoff_id),
                )?;
            }
            let (capacity_entity, mut capacity) = capacity(reader, execution.resource_class)?;
            let worker_key = key("worker", &p.worker_id);
            let worker = read(reader, &worker_key)?;
            let old_contribution = account(accounting::execution_contribution(&execution.ledger))?;
            let mut extra = vec![];
            let policy_limit = crate::operating_policy::capacity(reader, execution.resource_class)?;
            let status = if envelope.command_type == "attempt.claim" {
                if attempt.status != AttemptStatus::Queued {
                    return Err(conflict("attempt has already been claimed"));
                }
                if execution.provisioning.is_some() {
                    crate::reserved_paid::check_provisioning_capacity(reader, &capacity.active_attempt_ids)?;
                }
                if execution.admin_registry.is_some() {
                    extra.extend(crate::admin_registry::claim_slot(envelope,reader,&execution,&p.attempt_id)?);
                }
                if let Some(entity) = &worker {
                    let data: WorkerData = parse_stored(&entity.data)?;
                    if data.worker_id != p.worker_id {
                        return Err(corrupt("worker identity differs"));
                    }
                    if data.active_attempt_id.is_some() {
                        return Err(conflict("worker already owns an unresolved active attempt"));
                    }
                }
                let imported =
                    crate::handoff::imported_capacity_count(reader, execution.resource_class)?;
                check_slot_capacity(capacity.active_attempt_ids.len(), imported, policy_limit,
                    execution.resource_class, &p.attempt_id, true, calibration)?;
                execution.ledger = account(accounting::project_current_claim(
                    &execution.ledger,
                    &p.attempt_id,
                ))?;
                attempt.worker_id = Some(p.worker_id.clone());
                attempt.status = AttemptStatus::Dispatching;
                capacity.active_attempt_ids.push(p.attempt_id.clone());
                capacity.active_attempt_ids.sort();
                let encoded = to_value(capacity)?;
                extra.push(match capacity_entity {
                    Some(entity) => changed(entity, encoded)?,
                    None => created(
                        "resource_capacity",
                        execution.resource_class.as_str(),
                        encoded,
                    ),
                });
                let worker_data = to_value(WorkerData {
                    worker_id: p.worker_id.clone(),
                    active_attempt_id: Some(p.attempt_id.clone()),
                })?;
                extra.push(match worker {
                    Some(entity) => changed(entity, worker_data)?,
                    None => created("worker", &p.worker_id, worker_data),
                });
                "dispatching"
            } else {
                let imported =
                    crate::handoff::imported_capacity_count(reader, execution.resource_class)?;
                check_slot_capacity(capacity.active_attempt_ids.len(), imported, policy_limit,
                    execution.resource_class, &p.attempt_id, false, calibration)?;
                if attempt.status != AttemptStatus::Dispatching
                    || attempt.worker_id.as_deref() != Some(p.worker_id.as_str())
                {
                    return Err(conflict("start requires this worker's unconsumed attempt"));
                }
                let worker = worker.ok_or_else(|| conflict("claimed worker ownership missing"))?;
                let worker: WorkerData = parse_stored(&worker.data)?;
                if worker.worker_id != p.worker_id
                    || worker.active_attempt_id.as_deref() != Some(p.attempt_id.as_str())
                    || !capacity.active_attempt_ids.contains(&p.attempt_id)
                {
                    return Err(conflict("start ownership or capacity changed"));
                }
                execution.ledger = account(accounting::project_current_start_consumed(
                    &execution.ledger,
                    &p.attempt_id,
                ))?;
                attempt.status = AttemptStatus::StartConsumed;
                attempt.consumption_command_id = Some(envelope.command_id.clone());
                "start_consumed"
            };
            let new_contribution = account(accounting::execution_contribution(&execution.ledger))?;
            budget.totals = account(accounting::replace_contribution(
                &budget.totals,
                Some(&old_contribution),
                Some(&new_contribution),
            ))?;
            let mut outcome = json!({"attempt_id":p.attempt_id,"worker_id":p.worker_id,
                "status":status,"dispatch_authorized":false,"external_outcome":"unresolved"});
            if status == "start_consumed" && execution.resource_class == ResourceClass::Investigator
            {
                let owner_entity = required(
                    reader,
                    &key("investigator_request", &execution.execution_id),
                )?;
                let owner: crate::investigator::InvestigatorRequestData =
                    parse_stored(&owner_entity.data)?;
                let (investigator_entity, _) =
                    crate::investigator::session(reader, &owner.investigator_id)?;
                let next_execution_version = execution_entity
                    .version
                    .checked_add(1)
                    .ok_or_else(|| conflict("execution version overflow"))?;
                let next_attempt_version = attempt_entity
                    .version
                    .checked_add(1)
                    .ok_or_else(|| conflict("attempt version overflow"))?;
                outcome["provider_collection_preconditions"] = to_value(BTreeMap::from([
                    (execution_entity.key.clone(), next_execution_version),
                    (attempt_entity.key.clone(), next_attempt_version),
                    (owner_entity.key, owner_entity.version),
                    (investigator_entity.key, investigator_entity.version),
                ]))?;
            }
            let mut writes = vec![
                changed(execution_entity, to_value(execution)?)?,
                changed(attempt_entity, to_value(attempt)?)?,
            ];
            if status == "start_consumed" {
                let e: ExecutionData = parse_stored(&writes[0].data)?;
                let a: AttemptData = parse_stored(&writes[1].data)?;
                if let Some(binding) = crate::operating_policy::consume(envelope, reader, &e, &a)? {
                    outcome["operating_policy_use"] = binding.data.clone();
                    writes.push(binding);
                }
                if let Some(stage) = crate::olmo::consume(envelope,reader,&e,&a)? {
                    writes.push(stage);
                }
                if let Evidence::RemoteTinyObjects {
                    instrument,
                    transport,
                    ..
                } = evidence
                {
                    let e: ExecutionData = parse_stored(&writes[0].data)?;
                    let a: AttemptData = parse_stored(&writes[1].data)?;
                    writes.push(crate::worker_gate::consumed_dispatch(
                        reader, envelope, &e, &a, instrument, transport,
                    )?);
                    writes.extend(crate::worker_gate::dispatch_private_marks(
                        reader, transport,
                    )?);
                }
                if let Evidence::RemoteObjects { instrument, .. } = evidence {
                    // Append to the same existing start transaction, never a
                    // second mutation or a manufactured legacy envelope.
                    let e: ExecutionData = parse_stored(&writes[0].data)?;
                    let a: AttemptData = parse_stored(&writes[1].data)?;
                    writes.push(crate::remote::consumed_dispatch(
                        reader, envelope, &e, &a, instrument,
                    )?);
                }
            }
            // Claim/start change capacity, not monetary liability. If a future
            // qualified accounting transition changes the contribution, retain
            // that delta atomically instead of silently assuming equality.
            let old_budget: BudgetData = parse_stored(&budget_entity.data)?;
            if budget.totals != old_budget.totals {
                writes.push(changed(budget_entity, to_value(budget)?)?);
            }
            writes.extend(extra);
            Ok(Transition { writes, outcome })
        }
        Command::CollectLocal(p) => {
            if read(reader, &key("remote_tiny_dispatch", &p.attempt_id))?.is_some() {
                return Err(invalid(
                    "remote Tiny cannot use local completion or zero-cost accounting",
                ));
            }
            if read(reader, &key("remote_tiny_collection", &p.collection_id))?.is_some() {
                return Err(invalid(
                    "collection ID already belongs to remote Tiny result",
                ));
            }
            if read(reader, &key("remote_dispatch", &p.attempt_id))?.is_some() {
                return Err(invalid(
                    "remote dispatch cannot use local completion/zero-cost accounting",
                ));
            }
            let Evidence::LocalCollection { binding } = evidence else {
                return Err(invalid("genuine consumed local completion required"));
            };
            validate_collection_binding(binding)?;
            let (attempt_entity, mut attempt) = attempt(reader, &p.attempt_id)?;
            let original=execution(reader,&attempt.execution_id)?.1;
            if original.provisioning.is_some()||original.admin_registry.is_some() {
                return Err(conflict("administrative work cannot use local zero-cost collection"));
            }
            require_precondition(envelope, &attempt_entity.key)?;
            let collection_key = key("local_collection", &p.collection_id);
            require_precondition(envelope, &collection_key)?;
            absent(reader, &collection_key)?;
            let (execution_entity, mut execution) = execution(reader, &attempt.execution_id)?;
            if execution.resource_class != ResourceClass::Cpu
                || attempt.status != AttemptStatus::StartConsumed
                || attempt.collection_id.is_some()
                || execution.current_attempt_id != p.attempt_id
                || binding.execution_id != execution.execution_id
                || binding.attempt_id != p.attempt_id
                || Some(binding.worker_id.as_str()) != attempt.worker_id.as_deref()
                || Some(binding.consumption_command_id.as_str())
                    != attempt.consumption_command_id.as_deref()
                || binding.specification_sha256 != execution.specification_sha256
                || binding.instrument_sha256 != execution.instrument_sha256
                || binding.request_sha256 != execution.request_sha256
            {
                return Err(conflict(
                    "local completion does not match the consumed operation",
                ));
            }
            let worker_entity = required(reader, &key("worker", &binding.worker_id))?;
            let mut worker: WorkerData = parse_stored(&worker_entity.data)?;
            let (capacity_entity, mut capacity) = capacity(reader, execution.resource_class)?;
            if worker.worker_id != binding.worker_id
                || worker.active_attempt_id.as_deref() != Some(p.attempt_id.as_str())
                || !capacity.active_attempt_ids.contains(&p.attempt_id)
            {
                return Err(conflict(
                    "local completion lost exact worker/capacity ownership",
                ));
            }
            let old = execution.clone();
            execution.ledger = account(accounting::project_local_collection(
                &execution.ledger,
                &p.attempt_id,
                binding.outcome.accounting(),
                execution.hard_conflict,
            ))?;
            if execution.first_collection_id.is_none() {
                execution.first_collection_id = Some(p.collection_id.clone());
            }
            attempt.status = binding.outcome.attempt();
            attempt.collection_id = Some(p.collection_id.clone());
            worker.active_attempt_id = None;
            capacity.active_attempt_ids.retain(|id| id != &p.attempt_id);
            let budget = budget_delta(reader, &old, &execution)?;
            let collection = LocalCollectionData {
                collection_id: p.collection_id.clone(),
                binding: binding.clone(),
                model_acceptance: false,
                scientific_claim: false,
            };
            let mut writes = crate::disclosure::local_restrictions(reader, binding)?;
            writes.extend(vec![
                budget,
                changed(execution_entity, to_value(execution)?)?,
                changed(attempt_entity, to_value(attempt)?)?,
                changed(worker_entity, to_value(worker)?)?,
                changed(
                    capacity_entity.ok_or_else(|| corrupt("missing active capacity"))?,
                    to_value(capacity)?,
                )?,
                created("local_collection", &p.collection_id, to_value(collection)?),
            ]);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":p.attempt_id,"collection_id":p.collection_id,"outcome":binding.outcome,"collected":true,"settled":false,"capacity_released":true,"model_acceptance":false,"scientific_claim":false,"dispatch_authorized":false}),
            })
        }
        Command::SettleLocal(p) => {
            let (_, remote_check) = execution(reader, &p.execution_id)?;
            if remote_check.provisioning.is_some() {
                return Err(conflict("provisioning cannot use local zero-cost settlement"));
            }
            for a in remote_check.ledger.attempts() {
                if read(reader, &key("remote_tiny_dispatch", a.id()))?.is_some() {
                    return Err(invalid("remote Tiny cannot use local zero-cost settlement"));
                }
                if read(reader, &key("remote_dispatch", a.id()))?.is_some() {
                    return Err(invalid(
                        "remote dispatch cannot use local zero-cost settlement",
                    ));
                }
            }
            if !matches!(evidence, Evidence::StateOnly) {
                return Err(invalid("local settlement uses retained collection facts"));
            }
            let (entity, mut execution) = execution(reader, &p.execution_id)?;
            if execution.resource_class == ResourceClass::Investigator {
                return Err(conflict(
                    "provider work cannot use local zero-cost settlement",
                ));
            }
            require_precondition(envelope, &entity.key)?;
            if execution.hard_conflict || execution.ledger.needs_reconciliation() {
                return Err(conflict("conflicting or uncertain work cannot settle"));
            }
            all_locally_collected(reader, &execution, false)?;
            if execution.ledger.attempts().iter().all(|a| a.settled())
                && execution.ledger.nominal_reservation() == Money::ZERO
            {
                return Ok(Transition {
                    writes: vec![],
                    outcome: json!({"execution_id":p.execution_id,"settled":true,"reused":true,"external_cost_nano_usd":0,"model_acceptance":false,"dispatch_authorized":false}),
                });
            }
            let old = execution.clone();
            execution.ledger = account(accounting::project_settlement(
                &execution.ledger,
                Money::ZERO,
            ))?;
            let budget = budget_delta(reader, &old, &execution)?;
            Ok(Transition {
                writes: vec![budget, changed(entity, to_value(execution)?)?],
                outcome: json!({"execution_id":p.execution_id,"settled":true,"reused":false,"external_cost_nano_usd":0,"model_acceptance":false,"dispatch_authorized":false}),
            })
        }
        Command::Recover(p) => {
            let (entity, mut execution) = execution(reader, &p.execution_id)?;
            if execution.provisioning.is_some() {
                return Err(conflict("provisioning recovery is not qualified; retain original operation"));
            }
            if execution.resource_class == ResourceClass::Investigator {
                return Err(conflict("provider work cannot use local recovery"));
            }
            require_precondition(envelope, &entity.key)?;
            if !matches!(
                execution.ledger.status(),
                accounting::Status::Failed | accounting::Status::Refused
            ) || execution.hard_conflict
                || execution.ledger.needs_reconciliation()
                || execution.ledger.attempts().len() >= MAX_ATTEMPTS
            {
                return Err(conflict(
                    "recovery requires an unambiguous terminal failure/refusal below attempt limit",
                ));
            }
            check_objects(
                evidence,
                &[
                    &execution.specification_sha256,
                    &execution.instrument_sha256,
                    &execution.request_sha256,
                ],
            )?;
            all_locally_collected(reader, &execution, true)?;
            let (budget_entity, budget) = execution_gate_bound(reader, &execution)?;
            require_precondition(envelope, &budget_entity.key)?;
            require_precondition(envelope, &key("attempt", &p.attempt_id))?;
            absent(reader, &key("attempt", &p.attempt_id))?;
            for grant in &execution.grant_bindings {
                require_precondition(envelope, &execution_grant_key(reader, &grant.grant_id)?)?;
            }
            let old = execution.clone();
            let totals = account(accounting::indexed_budget_totals(
                &budget.authority,
                &budget.totals,
            ))?;
            execution.ledger = account(accounting::project_recovery(
                &execution.ledger,
                &totals,
                p.attempt_id.clone(),
                &p.reason,
                p.additional_reservation_nano_usd,
            ))?;
            execution.current_attempt_id = p.attempt_id.clone();
            let hold = execution.ledger.attempts().last().unwrap().reservation();
            let attempt = AttemptData {
                attempt_id: p.attempt_id.clone(),
                execution_id: p.execution_id.clone(),
                status: AttemptStatus::Queued,
                worker_id: None,
                consumption_command_id: None,
                collection_id: None,
                recovery_reason: Some(p.reason),
            };
            let budget = budget_delta(reader, &old, &execution)?;
            let mut writes = if let Some(policy) = &p.local_tiny_policy_sha256 {
                crate::operating_policy::reserve_recovery_result(envelope, reader, &execution, &p.attempt_id, policy)?
            } else {
                Vec::new()
            };
            writes.extend([budget, changed(entity, to_value(execution)?)?,
                created("attempt", &p.attempt_id, to_value(attempt)?)]);
            Ok(Transition {
                writes,
                outcome: json!({"execution_id":p.execution_id,"attempt_id":p.attempt_id,"recovery":true,"reservation_nano_usd":hold,"dispatch_authorized":false}),
            })
        }
        Command::ObserveCost(p) => {
            let Evidence::Cost {
                artifact_sha256,
                document,
            } = evidence
            else {
                return Err(invalid("owned cost observation document required"));
            };
            validate_cost(document)?;
            if artifact_sha256 != &p.artifact_sha256
                || document.execution_id != p.execution_id
                || document.attempt_id != p.attempt_id
            {
                return Err(conflict("cost document binding differs"));
            }
            let (entity, mut execution) = execution(reader, &p.execution_id)?;
            require_precondition(envelope, &entity.key)?;
            let observation_key = key("cost_observation", &p.observation_id);
            require_precondition(envelope, &observation_key)?;
            absent(reader, &observation_key)?;
            let (_, attempt) = attempt(reader, &p.attempt_id)?;
            if attempt.execution_id != p.execution_id {
                return Err(conflict("cost attempt belongs to another execution"));
            }
            if matches!(attempt.status, AttemptStatus::Queued | AttemptStatus::Dispatching)
                || attempt.consumption_command_id.is_none()
            {
                return Err(conflict(
                    "cost observation requires an attempt whose start has been consumed",
                ));
            }
            let old = execution.clone();
            execution.ledger = account(
                execution
                    .ledger
                    .with_cost_observation(&p.attempt_id, document.cumulative_nano_usd),
            )?;
            let budget = budget_delta(reader, &old, &execution)?;
            let data = CostObservationData {
                observation_id: p.observation_id.clone(),
                artifact_sha256: p.artifact_sha256,
                document: document.clone(),
                billing_verified: false,
            };
            Ok(Transition {
                writes: vec![
                    budget,
                    changed(entity, to_value(execution)?)?,
                    created("cost_observation", &p.observation_id, to_value(data)?),
                ],
                outcome: json!({"execution_id":p.execution_id,"attempt_id":p.attempt_id,"observation_id":p.observation_id,"recorded":true,"billing_verified":false,"dispatch_authorized":false}),
            })
        }
        Command::Conflict(p) => {
            let Evidence::Conflict {
                artifact_sha256,
                size_bytes,
            } = evidence
            else {
                return Err(invalid("owned conflict reference required"));
            };
            if artifact_sha256 != &p.artifact_sha256
                || *size_bytes == 0
                || *size_bytes > MAX_OBJECT_BYTES
            {
                return Err(conflict("conflict artifact binding differs"));
            }
            let (entity, mut execution) = execution(reader, &p.execution_id)?;
            require_precondition(envelope, &entity.key)?;
            let conflict_key = key("execution_conflict", &p.conflict_id);
            require_precondition(envelope, &conflict_key)?;
            absent(reader, &conflict_key)?;
            let old = execution.clone();
            execution.hard_conflict = true;
            execution.ledger = execution.ledger.with_conflicting_fact();
            let budget = budget_delta(reader, &old, &execution)?;
            let data = ExecutionConflictData {
                conflict_id: p.conflict_id.clone(),
                execution_id: p.execution_id.clone(),
                artifact_sha256: p.artifact_sha256,
                size_bytes: *size_bytes,
            };
            Ok(Transition {
                writes: vec![
                    budget,
                    changed(entity, to_value(execution)?)?,
                    created("execution_conflict", &p.conflict_id, to_value(data)?),
                ],
                outcome: json!({"execution_id":p.execution_id,"conflict_id":p.conflict_id,"hard_conflict":true,"requires_reconciliation":true,"dispatch_authorized":false}),
            })
        }
    }
}
