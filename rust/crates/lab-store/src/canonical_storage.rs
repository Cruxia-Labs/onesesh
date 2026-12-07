//! Mechanical publication bounds on the three held Store roots. No DB/WAL,
//! physical capacity, producer proof, execution or financial authority is added.
//! Installed geometry is immutable. A failed partial installation is retained;
//! same-plan reconciliation never deletes markers or refunds publication.
pub(crate) mod migration;
mod preparation_expansion;
pub mod stopped_checkpoint;
pub(crate) mod terminal;
pub(crate) use preparation_expansion::next_plan as expanded_archive_plan;
pub use preparation_expansion::{ArchiveBootstrap, PreparedArchiveExpansion};
use crate::{storage, SqlReader, Store, StoreInfo};
use lab_artifacts::{ArchiveStore, ArtifactRef, ArtifactStore, BoundPublicationV2,
    PartitionedPublicationPlanV2, PartitionedPublicationStatusV2, ProtectedPublicationPoolV2,
    PreparedPublicationEpochV2, PublicationLimits, RootIdentity, SealedPublicationJournal};
use lab_core::{execution, LabError};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "canonical_three_root_publication_v1";
const MAX_PLAN_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootAllocation {
    pub identity: RootIdentity,
    pub baseline_ceiling: PublicationLimits,
    pub preparation_growth: PublicationLimits,
    pub old_collection_growth: PublicationLimits,
    pub new_lifecycle_growth: PublicationLimits,
}
impl RootAllocation {
    pub(crate) fn plan(&self, identity: &str) -> PartitionedPublicationPlanV2 {
        PartitionedPublicationPlanV2 {
            allocation_identity_sha256: identity.into(), baseline_ceiling: self.baseline_ceiling,
            preparation_growth: self.preparation_growth, old_collection_growth: self.old_collection_growth,
            new_lifecycle_growth: self.new_lifecycle_growth,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LegacyRootAllocation {
    pub identity: RootIdentity,
    /// Exact selected legacy-private plan, including its retained archive epoch.
    pub plan: PartitionedPublicationPlanV2,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootPublicationLimits {
    pub artifacts: PublicationLimits,
    pub provider_private: PublicationLimits,
    pub legacy_private: PublicationLimits,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalStoragePlanV1 {
    pub schema_version: u32,
    pub profile: String,
    pub generation: String,
    pub existing_host_policy_sha256: String,
    pub artifacts: RootAllocation,
    pub provider_private: RootAllocation,
    pub legacy_private: LegacyRootAllocation,
    /// Finite provision for this selected Tiny policy, not an active job count.
    pub maximum_tiny_allocations: u64,
    /// Charged two-copy bytes/names. An unused root share is exactly (0,0).
    /// Provider calls require a separate allocation from the unassigned pool.
    pub tiny_per_execution: RootPublicationLimits,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CanonicalStorageStatusV1 {
    pub plan_sha256: String,
    pub plan: CanonicalStoragePlanV1,
    pub artifacts: PartitionedPublicationStatusV2,
    pub provider_private: PartitionedPublicationStatusV2,
    pub legacy_private: PartitionedPublicationStatusV2,
    /// Prospective Tiny provision, even before any execution or publication.
    pub tiny_reserved: RootPublicationLimits,
}

pub struct PreparedProviderFileExpansion {
    pub ledger: StoreInfo,
    pub old_plan_sha256: String,
    pub new_plan_sha256: String,
    pub new_plan_bytes: Vec<u8>,
    pub artifacts: PreparedPublicationEpochV2,
    pub provider_private: PreparedPublicationEpochV2,
}

#[derive(Clone, Copy)]
enum FileExpansionRoot {
    Public,
    Provider,
}

fn invalid(s: &str) -> LabError { LabError::Invalid(s.into()) }
fn need(ok: bool, s: &str) -> Result<(), LabError> {
    if ok { Ok(()) } else { Err(invalid(s)) }
}
fn record<T: Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(storage)?)
}
fn multiply(l: PublicationLimits, count: u64) -> Result<PublicationLimits, LabError> {
    need((l.maximum_payload_bytes == 0) == (l.maximum_files == 0), "partial zero Tiny share")?;
    if l.maximum_payload_bytes != 0 { need(l.maximum_files >= 2, "Tiny file share is too small")?; }
    Ok(PublicationLimits {
        maximum_payload_bytes: l.maximum_payload_bytes.checked_mul(count)
            .ok_or_else(|| invalid("canonical Tiny byte provision overflow"))?,
        maximum_files: l.maximum_files.checked_mul(count)
            .ok_or_else(|| invalid("canonical Tiny file provision overflow"))?,
    })
}
fn fits(a: PublicationLimits, b: PublicationLimits) -> bool {
    a.maximum_payload_bytes <= b.maximum_payload_bytes && a.maximum_files <= b.maximum_files
}
impl CanonicalStoragePlanV1 {
    pub fn validate(&self) -> Result<RootPublicationLimits, LabError> {
        need(self.schema_version == 1 && self.profile == PROFILE && self.maximum_tiny_allocations > 0,
            "canonical storage plan version or allocation count differs")?;
        lab_core::validate_id(&self.generation)?;
        lab_core::validate_digest(&self.existing_host_policy_sha256)?;
        let identities = [self.artifacts.identity, self.provider_private.identity, self.legacy_private.identity];
        need(identities.iter().all(|i| i.inode != 0)
            && identities[0] != identities[1] && identities[0] != identities[2] && identities[1] != identities[2],
            "canonical roots are absent or aliased")?;
        // New guard identity is the complete private plan's content hash.
        self.artifacts.plan(&"1".repeat(64)).validate().map_err(storage)?;
        self.provider_private.plan(&"1".repeat(64)).validate().map_err(storage)?;
        self.legacy_private.plan.validate().map_err(storage)?;
        let tiny_reserved = RootPublicationLimits {
            artifacts: multiply(self.tiny_per_execution.artifacts, self.maximum_tiny_allocations)?,
            provider_private: multiply(self.tiny_per_execution.provider_private, self.maximum_tiny_allocations)?,
            legacy_private: multiply(self.tiny_per_execution.legacy_private, self.maximum_tiny_allocations)?,
        };
        need(self.tiny_per_execution.artifacts.maximum_payload_bytes > 0
            && fits(tiny_reserved.artifacts, self.artifacts.new_lifecycle_growth)
            && fits(tiny_reserved.provider_private, self.provider_private.new_lifecycle_growth)
            && fits(tiny_reserved.legacy_private, self.legacy_private.plan.new_lifecycle_growth),
            "canonical root cannot cover all prospective Tiny allocations")?;
        need(record(self)?.len() <= MAX_PLAN_BYTES, "canonical plan exceeds byte bound")?;
        Ok(tiny_reserved)
    }
}

fn identities(plan: &CanonicalStoragePlanV1, a: &ArtifactStore, p: &ArtifactStore,
    l: &ArchiveStore, generation: &str) -> Result<(), LabError>
{
    need(plan.generation == generation && a.publication_root_identity().map_err(storage)? == plan.artifacts.identity
        && p.publication_root_identity().map_err(storage)? == plan.provider_private.identity
        && l.publication_root_identity().map_err(storage)? == plan.legacy_private.identity,
        "canonical generation or held root identity differs")
}

/// Shared verification for current and retained replay callers. Reads no path
/// selected by a request and performs no installation or repair.
pub(crate) fn status(a: &ArtifactStore, p: &ArtifactStore, l: &ArchiveStore, generation: &str)
    -> Result<CanonicalStorageStatusV1, LabError>
{
    let artifacts = a.partitioned_publication_status().map_err(storage)?;
    let provider_private = p.partitioned_publication_status().map_err(storage)?;
    let legacy_private = l.partitioned_publication_status().map_err(storage)?;
    let hash = artifacts.plan.allocation_identity_sha256.clone();
    let plan = load_current_plan(l, &hash, generation)?;
    identities(&plan, a, p, l, generation)?;
    checked_status(hash, plan, artifacts, provider_private, legacy_private)
}

pub(super) fn load_current_plan(l: &ArchiveStore, hash: &str, generation: &str) -> Result<CanonicalStoragePlanV1, LabError> {
    let raw = l.read(&hash).map_err(storage)?;
    need(raw.len() <= MAX_PLAN_BYTES, "canonical retained plan exceeds bound")?;
    let plan: CanonicalStoragePlanV1 = serde_json::from_value(lab_core::decode_record_json(&raw)?)
        .map_err(|_| invalid("canonical retained plan fields differ"))?;
    need(record(&plan)? == raw && sagrada_lab::sha256(&raw) == hash, "canonical retained plan encoding differs")?;
    need(plan.generation == generation, "canonical retained plan generation differs")?;
    Ok(plan)
}

fn checked_status(hash: String, plan: CanonicalStoragePlanV1,
    artifacts: PartitionedPublicationStatusV2, provider_private: PartitionedPublicationStatusV2,
    legacy_private: PartitionedPublicationStatusV2) -> Result<CanonicalStorageStatusV1, LabError> {
    let tiny_reserved = plan.validate()?;
    need(artifacts.plan == plan.artifacts.plan(&hash)
        && provider_private.plan == plan.provider_private.plan(&hash)
        && legacy_private.plan == plan.legacy_private.plan, "canonical installed geometry differs")?;
    Ok(CanonicalStorageStatusV1 { plan_sha256: hash, plan, artifacts, provider_private, legacy_private, tiny_reserved })
}

/// Pins from an independently verified stopped-state inventory and source plan.
/// These inputs are only accepted by the inert restore entry point.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedStoragePins {
    pub canonical_plan_sha256: String,
    pub artifacts_journal_sha256: String,
    pub provider_journal_sha256: String,
    pub archive_journal_sha256: String,
}

pub(crate) struct SealedStorage {
    current: CanonicalStorageStatusV1,
    pub(crate) artifacts: SealedPublicationJournal,
    pub(crate) provider: SealedPublicationJournal,
    archive: SealedPublicationJournal,
}

impl SealedStorage {
    pub(crate) fn verify(pins: &SealedStoragePins, a: &ArtifactStore, p: &ArtifactStore,
        l: &ArchiveStore, generation: &str) -> Result<Self, LabError> {
        let hash = &pins.canonical_plan_sha256;
        let plan = load_current_plan(l, hash, generation)?;
        let artifacts = a.sealed_publication_journal(plan.artifacts.identity, &pins.artifacts_journal_sha256)
            .map_err(storage)?;
        let provider = p.sealed_publication_journal(plan.provider_private.identity, &pins.provider_journal_sha256)
            .map_err(storage)?;
        let archive = l.sealed_publication_journal(plan.legacy_private.identity, &pins.archive_journal_sha256)
            .map_err(storage)?;
        let current = checked_status(hash.clone(), plan, artifacts.status(), provider.status(), archive.status())?;
        Ok(Self { current, artifacts, provider, archive })
    }
}

/// Read-only view for reducer replay. Current publishers still bind the actual
/// installed guard; historical epochs cannot issue publication capabilities.
pub(crate) fn replay_status(a: &ArtifactStore, p: &ArtifactStore, l: &ArchiveStore,
    generation: &str, selected: &str, sealed: Option<&SealedStorage>) -> Result<CanonicalStorageStatusV1, LabError>
{
    let mut current = match sealed {
        Some(sealed) => sealed.current.clone(),
        None => status(a, p, l, generation)?,
    };
    if selected == current.plan_sha256 {
        return Ok(current);
    }
    let archive_identity = |plan: &PartitionedPublicationPlanV2| match sealed {
        Some(sealed) => sealed.archive.retained_preparation_identity(plan),
        None => l.retained_preparation_identity_v3(plan),
    }.map_err(storage);
    let previous = Store::previous_result_plan(l, selected, &current, &archive_identity)?;
    let public_plan = previous.artifacts.plan(selected);
    let provider_plan = previous.provider_private.plan(selected);
    let (public_identity, provider_identity) = match sealed {
        Some(sealed) => (sealed.artifacts.retained_result_identity(&public_plan),
            sealed.provider.retained_result_identity(&provider_plan)),
        None => (a.retained_publication_identity_v2(&public_plan),
            p.retained_publication_identity_v2(&provider_plan)),
    };
    current.artifacts.stable_identity_sha256 = public_identity.map_err(storage)?;
    current.provider_private.stable_identity_sha256 = provider_identity.map_err(storage)?;
    if previous.legacy_private.plan != current.legacy_private.plan {
        current.legacy_private.stable_identity_sha256 = archive_identity(&previous.legacy_private.plan)?;
        current.legacy_private.plan = previous.legacy_private.plan.clone();
    }
    current.artifacts.plan = public_plan;
    current.provider_private.plan = provider_plan;
    current.plan_sha256 = selected.into();
    current.plan = previous;
    Ok(current)
}

impl Store {
    /// Prepare both successor journals at the same paused writer tip. The
    /// installation operator must preserve predecessors, keep the writer
    /// fenced and recheck the plan, modes and publisher policies before activation.
    pub fn prepare_provider_file_expansion(
        &self,
        expected: &StoreInfo,
        new_file_ceiling: u64,
    ) -> Result<PreparedProviderFileExpansion, LabError> {
        self.prepare_file_expansion(expected, FileExpansionRoot::Provider, new_file_ceiling)
    }

    /// Derive both V2 headers for a public NewLifecycle filename increase.
    /// The payload allowance and every owner binding stay in their original pools.
    pub fn prepare_public_file_expansion(
        &self,
        expected: &StoreInfo,
        new_file_ceiling: u64,
    ) -> Result<PreparedProviderFileExpansion, LabError> {
        self.prepare_file_expansion(expected, FileExpansionRoot::Public, new_file_ceiling)
    }

    fn prepare_file_expansion(
        &self, expected: &StoreInfo, target: FileExpansionRoot, new_file_ceiling: u64,
    ) -> Result<PreparedProviderFileExpansion, LabError> {
        need(self.info()? == *expected && std::sync::Arc::strong_count(&self._writer_lock) == 1,
            "publication expansion requires the exclusive expected writer")?;
        let pause = self.entity("lab:control")?.ok_or_else(|| invalid("publication expansion requires pause"))?;
        need(pause.data == serde_json::json!({"paused": true}), "publication expansion requires pause")?;
        let outstanding: bool = self.connection.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM entities WHERE kind='attempt'
                  AND json_extract(data_json,'$.status') IN ('queued','dispatching','start_consumed')
                UNION ALL
                SELECT 1 FROM entities a WHERE a.kind='provider_storage_allocation'
                  AND NOT EXISTS (SELECT 1 FROM entities c WHERE c.key=
                    'provider_storage_closure:' || json_extract(a.data_json,'$.entry.execution_id'))
            )", [], |row| row.get(0),
        ).map_err(storage)?;
        need(!outstanding, "publication expansion has attempts or provider allocations to reconcile")?;

        let current = self.canonical_storage_status()?;
        let mut next = current.plan.clone();
        let selected = match target {
            FileExpansionRoot::Public => &mut next.artifacts.new_lifecycle_growth,
            FileExpansionRoot::Provider => &mut next.provider_private.new_lifecycle_growth,
        };
        need(new_file_ceiling > selected.maximum_files,
            "publication expansion must increase the selected file ceiling")?;
        selected.maximum_files = new_file_ceiling;
        next.validate()?;
        let new_plan_bytes = record(&next)?;
        let new_plan_sha256 = sagrada_lab::sha256(&new_plan_bytes);
        let artifacts = self.artifacts.prepare_publication_epoch_v2(
            &current.artifacts.plan, &next.artifacts.plan(&new_plan_sha256),
        ).map_err(storage)?;
        let provider_private = self.private_artifacts.prepare_publication_epoch_v2(
            &current.provider_private.plan, &next.provider_private.plan(&new_plan_sha256),
        ).map_err(storage)?;
        need(self.info()? == *expected && self.canonical_storage_status()? == current,
            "publication expansion inputs changed during preparation")?;
        Ok(PreparedProviderFileExpansion {
            ledger: expected.clone(),
            old_plan_sha256: current.plan_sha256,
            new_plan_sha256,
            new_plan_bytes,
            artifacts,
            provider_private,
        })
    }

    pub fn retain_provider_file_expansion_plan(
        &self,
        expected: &StoreInfo,
        new_file_ceiling: u64,
    ) -> Result<PreparedProviderFileExpansion, LabError> {
        self.retain_file_expansion_plan(expected, FileExpansionRoot::Provider, new_file_ceiling)
    }

    /// Retain the canonical successor document for a fenced two-marker install.
    pub fn retain_public_file_expansion_plan(
        &self,
        expected: &StoreInfo,
        new_file_ceiling: u64,
    ) -> Result<PreparedProviderFileExpansion, LabError> {
        self.retain_file_expansion_plan(expected, FileExpansionRoot::Public, new_file_ceiling)
    }

    fn retain_file_expansion_plan(
        &self, expected: &StoreInfo, target: FileExpansionRoot, new_file_ceiling: u64,
    ) -> Result<PreparedProviderFileExpansion, LabError> {
        let prepared = self.prepare_file_expansion(expected, target, new_file_ceiling)?;
        let published = self.private_archives.put(&prepared.new_plan_bytes).map_err(storage)?;
        need(published.sha256 == prepared.new_plan_sha256 && self.info()? == *expected,
            "retained expansion plan identity changed")?;
        Ok(prepared)
    }

    /// Explicit paused maintenance. Every value is selected; no capacity defaults,
    /// source proof, authority command or SQL row is installed. Partial failures
    /// preserve guards and the charged private plan for same-plan reconciliation.
    pub fn install_canonical_storage_guards_v1(&mut self, expected: &StoreInfo,
        plan: &CanonicalStoragePlanV1) -> Result<CanonicalStorageStatusV1, LabError>
    {
        let before = self.info()?;
        need(&before == expected, "canonical guard Store tip changed")?;
        let pause = self.entity("lab:control")?.ok_or_else(|| invalid("canonical guard requires explicit pause"))?;
        need(pause.kind == "lab" && pause.version > 0 && pause.data == serde_json::json!({"paused":true}),
            "canonical guard requires explicit pause")?;
        plan.validate()?;
        identities(plan, &self.artifacts, &self.private_artifacts, &self.private_archives, &before.generation)?;
        let raw = record(plan)?;
        let hash = sagrada_lab::sha256(&raw);
        // Reject every already-observable conflicting/corrupt marker before
        // publishing another plan. Missing roots can be completed only with
        // this exact immutable candidate; failures still preserve partial work.
        for (present, selected) in [
            (self.artifacts.partitioned_publication_status_if_installed().map_err(storage)?, plan.artifacts.plan(&hash)),
            (self.private_artifacts.partitioned_publication_status_if_installed().map_err(storage)?, plan.provider_private.plan(&hash)),
            (self.private_archives.partitioned_publication_status_if_installed().map_err(storage)?, plan.legacy_private.plan.clone()),
        ] {
            if let Some(status) = present {
                need(status.plan == selected, "canonical guard already binds another immutable plan")?;
            }
        }
        self.private_archives.install_partitioned_publication_allowance_v2(&plan.legacy_private.plan)
            .map_err(storage)?;
        let original = self.private_archives.put(&raw).map_err(storage)?;
        need(original.sha256 == hash, "canonical plan publication differs")?;
        self.artifacts.install_partitioned_publication_allowance_v2(&plan.artifacts.plan(&hash)).map_err(storage)?;
        self.private_artifacts.install_partitioned_publication_allowance_v2(&plan.provider_private.plan(&hash)).map_err(storage)?;
        let result = status(&self.artifacts, &self.private_artifacts, &self.private_archives, &before.generation)?;
        need(self.info()? == before && self.entity("lab:control")? == Some(pause),
            "canonical Store changed; preserve partially installed guards")?;
        Ok(result)
    }

    pub fn canonical_storage_status(&self) -> Result<CanonicalStorageStatusV1, LabError> {
        status(&self.artifacts, &self.private_artifacts, &self.private_archives, &self.info()?.generation)
    }

    pub(crate) fn check_policy_result_storage(
        archives: &ArchiveStore,
        status: &CanonicalStorageStatusV1,
        policy: &lab_core::operating_policy::Document,
    ) -> Result<(), LabError> {
        let selection = policy.result_storage.as_ref()
            .ok_or_else(|| invalid("successor result storage missing"))?;
        let bounded = match &selection.variable_pool {
            None => selection.maximum_executions <= status.plan.maximum_tiny_allocations,
            Some(terms) => {
                let zero = PublicationLimits { maximum_payload_bytes: 0, maximum_files: 0 };
                status.plan.tiny_per_execution.provider_private == zero
                    && status.plan.tiny_per_execution.legacy_private == zero
                    && migration::local_limits(terms.legacy_share) == status.plan.tiny_per_execution.artifacts
                    && selection.effective_pool().is_some_and(|limits|
                        fits(migration::local_limits(limits), status.plan.artifacts.new_lifecycle_growth))
            }
        };
        need(bounded && policy.generation == status.plan.generation,
            "successor result storage differs from the installed canonical plan")?;
        Self::check_result_plan(archives, &selection.plan_sha256, status)
    }

    /// Replay a retained Tiny policy across checked filename increases.
    /// Installation separately requires the current host geometry.
    fn check_result_plan(archives: &ArchiveStore, selected: &str, status: &CanonicalStorageStatusV1) -> Result<(), LabError> {
        lab_core::validate_digest(selected)?;
        if selected == status.plan_sha256 {
            return Ok(());
        }
        Self::previous_result_plan(archives, selected, status,
            |plan| archives.retained_preparation_identity_v3(plan).map_err(storage)).map(|_| ())
    }

    fn previous_result_plan(archives: &ArchiveStore, selected: &str, status: &CanonicalStorageStatusV1,
        archive_identity: impl Fn(&PartitionedPublicationPlanV2) -> Result<String, LabError>)
        -> Result<CanonicalStoragePlanV1, LabError>
    {
        let raw = archives.read(selected).map_err(storage)?;
        need(raw.len() <= MAX_PLAN_BYTES && sagrada_lab::sha256(&raw) == selected,
            "retained result plan digest differs")?;
        let previous: CanonicalStoragePlanV1 = serde_json::from_value(lab_core::decode_record_json(&raw)?)
            .map_err(|_| invalid("retained result plan fields differ"))?;
        previous.validate()?;
        need(record(&previous)? == raw, "retained result plan encoding differs")?;
        let mut comparable = status.plan.clone();
        let old_public_files = previous.artifacts.new_lifecycle_growth.maximum_files;
        let public_files = comparable.artifacts.new_lifecycle_growth.maximum_files;
        let old_provider_files = previous.provider_private.new_lifecycle_growth.maximum_files;
        let provider_files = comparable.provider_private.new_lifecycle_growth.maximum_files;
        let old_archive = &previous.legacy_private.plan;
        let current_archive = &status.plan.legacy_private.plan;
        let archive_advanced = current_archive != old_archive;
        need(old_public_files <= public_files && old_provider_files <= provider_files
            && (old_public_files < public_files || old_provider_files < provider_files || archive_advanced),
            "retained result plan does not precede current storage")?;
        comparable.artifacts.new_lifecycle_growth.maximum_files = old_public_files;
        comparable.provider_private.new_lifecycle_growth.maximum_files = old_provider_files;
        if archive_advanced {
            // The checked V3 lineage must contain these exact old plan fields. Historical
            // resolution grants no publication binding on either predecessor.
            archive_identity(old_archive)?;
            comparable.legacy_private.plan = old_archive.clone();
        }
        need(comparable == previous, "unrelated retained result plan change")?;
        Ok(previous)
    }

    pub(crate) fn canonical_local_publisher(&self, execution_id: &str)
        -> Result<Option<LocalPublisher>, LabError>
    {
        if self.entity(&lab_core::operating_policy::result_storage::closure::closure_key(execution_id))?.is_some() {
            return Err(LabError::Conflict("terminal Tiny public storage is closed".into()));
        }
        let (_, execution) = execution::execution(&SqlReader(&self.connection), execution_id)?;
        let instrument = self.artifacts.read(&execution.instrument_sha256).map_err(storage)?;
        let successor = crate::local::is_tiny(&instrument)
            && matches!(lab_core::tiny::decode_instrument(&instrument)?.adapter_release_sha256.as_str(),
                crate::tiny_release::POLICY_TRAIN | crate::tiny_release::POLICY_DRAW);
        // Compatibility is limited to roots with NO new guard. An incomplete,
        // corrupt or differently selected guard never becomes legacy fallback.
        let public = self.artifacts.partitioned_publication_status_if_installed().map_err(storage)?;
        let private = self.private_artifacts.partitioned_publication_status_if_installed().map_err(storage)?;
        if public.is_none() && private.is_none() && !successor { return Ok(None); }
        let status = self.canonical_storage_status()?;
        use lab_core::operating_policy::{Document, ResultAllocation, RESULT_ALLOCATION};
        let recovered = self.entity(&format!("{}:{}", lab_core::operating_policy::RECOVERY_RESULT_ALLOCATION,
            execution.current_attempt_id))?;
        let kind = if recovered.is_some() { lab_core::operating_policy::RECOVERY_RESULT_ALLOCATION } else { RESULT_ALLOCATION };
        let allocation_entity = match recovered {
            Some(row) => Some(row),
            None => self.entity(&format!("{RESULT_ALLOCATION}:{execution_id}"))?,
        };
        if let Some(entity) = allocation_entity {
            let allocation: ResultAllocation = serde_json::from_value(entity.data.clone()).map_err(storage)?;
            lab_core::validate_id(&allocation.policy_id)?;
            let policy = self.entity(&format!("operating_policy:{}", allocation.policy_id))?
                .ok_or_else(|| invalid("retained allocation policy is missing"))?;
            let document: Document = serde_json::from_value(policy.data).map_err(storage)?;
            document.validate()?;
            Self::check_policy_result_storage(&self.private_archives, &status, &document)?;
            let selection = document.result_storage
                .ok_or_else(|| invalid("retained policy result storage missing"))?;
            need(successor && entity.version == 1 && entity.kind == kind
                && policy.version == 1 && policy.kind == "operating_policy"
                && document.policy_id == allocation.policy_id
                && allocation.execution_id == execution_id
                && allocation.instrument_sha256 == execution.instrument_sha256
                && allocation.plan_sha256 == selection.plan_sha256
                && (1..=selection.maximum_executions).contains(&allocation.ordinal),
                "retained successor result allocation differs from canonical storage")?;
            if let Some(terms) = selection.variable_pool {
                return self.variable_local_publisher(&status, &entity, &allocation, &terms).map(Some);
            }
            need(allocation.publication_limits.is_none(), "legacy Tiny allocation unexpectedly has variable bounds")?;
            return self.bind_local_publisher(&status, &execution.instrument_sha256, &entity, "policy_tiny_publication_v1").map(Some);
        }
        need(!successor, "successor Tiny completion lacks retained result allocation")?;
        let (_, scope) = execution::scope(&SqlReader(&self.connection), &execution.scope_id)?;
        need(scope.existing_host_policy.is_some(), "guarded local completion lacks qualified execution allocation")?;
        let (entity, allocation, policy, _) = self.retained_lifecycle_allocation_v2(execution_id)?;
        need(status.plan.existing_host_policy_sha256 == allocation.policy_sha256,
            "canonical Tiny allocation names another policy")?;
        let lifecycle = policy.document.retention_allocation_bytes
            .checked_sub(policy.document.proof_publication_partition_bytes)
            .ok_or_else(|| invalid("canonical Tiny policy partition differs"))?;
        need(allocation.lifecycle_retention_bytes > 0, "canonical Tiny allocation is empty")?;
        // Metadata charges can only reduce this count, so omit them from this
        // conservative maximum. BoundPublication alone is NOT a reservation.
        let maximum = lifecycle / allocation.lifecycle_retention_bytes;
        let shares = status.plan.tiny_per_execution;
        let total = shares.artifacts.maximum_payload_bytes
            .checked_add(shares.provider_private.maximum_payload_bytes)
            .and_then(|n| n.checked_add(shares.legacy_private.maximum_payload_bytes))
            .ok_or_else(|| invalid("canonical Tiny share overflow"))?;
        need(maximum > 0 && status.plan.maximum_tiny_allocations >= maximum
            && total <= allocation.lifecycle_retention_bytes,
            "canonical Tiny shares do not cover every retained policy allocation")?;
        self.bind_local_publisher(&status, &execution.instrument_sha256, &entity, "canonical_tiny_publication_v1").map(Some)
    }

    pub(crate) fn check_policy_tiny_publication(
        &self, instrument_sha256: &str,
    ) -> Result<(), LabError> {
        let policy = self.operating_policy()?
            .ok_or_else(|| invalid("successor Tiny requires operating policy"))?;
        let status = self.canonical_storage_status()?;
        Self::check_policy_result_storage(&self.private_archives, &status, &policy)?;
        self.local_publication_bound(&status, instrument_sha256)?;
        Ok(())
    }

    fn local_publication_bound(
        &self, status: &CanonicalStorageStatusV1, instrument_sha256: &str,
    ) -> Result<PublicationLimits, LabError> {
        let bytes = self.artifacts.read(instrument_sha256).map_err(storage)?;
        let required = crate::local::publication_bound(&bytes)?;
        need(fits(required, status.plan.tiny_per_execution.artifacts),
            "canonical Tiny share cannot hold declared complete outputs and receipt")?;
        Ok(required)
    }

    fn variable_local_publisher(
        &self, status: &CanonicalStorageStatusV1, entity: &lab_core::Entity,
        allocation: &lab_core::operating_policy::ResultAllocation,
        terms: &lab_core::operating_policy::result_storage::VariablePool,
    ) -> Result<LocalPublisher, LabError> {
        let required = self.local_publication_bound(status, &allocation.instrument_sha256)?;
        need(allocation.ordinal > terms.legacy_allocations
            && allocation.publication_limits.map(migration::local_limits) == Some(required),
            "variable Tiny allocation differs from the verified numerical contract")?;
        // File expansions change the guard identity while preserving the enrolled
        // accounting origin and its charge records.
        let binding = publication_binding("policy_tiny_publication_v2", &status.plan.generation, entity,
            &terms.publication_plan_sha256, &terms.publication_guard_sha256)?;
        self.local_publisher(required, required, &binding)
    }

    /// Bind the physical publisher to an already validated allocation entity.
    /// Allocation selection and pool accounting belong to the caller.
    fn bind_local_publisher(
        &self,
        status: &CanonicalStorageStatusV1,
        instrument_sha256: &str,
        allocation: &lab_core::Entity,
        profile: &str,
    ) -> Result<LocalPublisher, LabError> {
        let share = status.plan.tiny_per_execution.artifacts;
        let required = self.local_publication_bound(status, instrument_sha256)?;
        let mut plan = status.plan_sha256.clone();
        let mut guard = status.artifacts.stable_identity_sha256.clone();
        if profile == "policy_tiny_publication_v1" {
            use lab_core::operating_policy::result_storage::{Migration, MIGRATION_KEY};
            if let Some(row) = self.entity(MIGRATION_KEY)? {
                let opening: Migration = serde_json::from_value(row.data).map_err(storage)?;
                plan = opening.accounting.publication_plan_sha256;
                guard = opening.accounting.publication_guard_sha256;
            }
        }
        let binding = publication_binding(profile, &status.plan.generation, allocation, &plan, &guard)?;
        self.local_publisher(share, required, &binding)
    }

    fn local_publisher(&self, share: PublicationLimits, required: PublicationLimits, binding: &str)
        -> Result<LocalPublisher, LabError>
    {
        let bound = self.artifacts.bind_protected_publication_v2(
            ProtectedPublicationPoolV2::NewLifecycle, binding, share).map_err(storage)?;
        Ok(LocalPublisher { artifacts: self.artifacts.clone(), bound, maximum: share, required,
            _writer_lock: self._writer_lock.clone() })
    }
}

fn publication_binding(profile: &str, generation: &str, allocation: &lab_core::Entity, plan: &str, guard: &str)
    -> Result<String, LabError>
{
    Ok(sagrada_lab::sha256(&record(&(profile, generation, allocation, plan, guard))?))
}

/// Held-root capability created only from the real retained numerical allocation.
/// It grants custody of bounded local completion bytes, never numerical execution.
pub(crate) struct LocalPublisher {
    _writer_lock: std::sync::Arc<std::fs::File>,
    artifacts: ArtifactStore,
    bound: BoundPublicationV2,
    maximum: PublicationLimits,
    required: PublicationLimits,
}
impl LocalPublisher {
    /// Before a new consumed start, including recovery, preserve enough current
    /// capacity for a complete new worst-case report. Collection itself must
    /// still accept already-retained exact duplicates after an interrupted write.
    pub(crate) fn check_start_capacity(&self) -> Result<(), LabError> {
        let remaining = self.artifacts.protected_publication_remaining_v2(&self.bound).map_err(storage)?;
        need(fits(self.required, remaining), "canonical Tiny start publication allowance exhausted")
    }
    pub(crate) fn check_batch(&self, bytes: u64, files: u64) -> Result<(), LabError> {
        let charge = PublicationLimits {
            maximum_payload_bytes: bytes.checked_mul(2).ok_or_else(|| invalid("local publication bytes overflow"))?,
            maximum_files: files.checked_mul(2).ok_or_else(|| invalid("local publication names overflow"))?,
        };
        need(fits(charge, self.maximum), "complete local publication exceeds selected lifecycle share")
    }
    pub(crate) fn put(&self, bytes: &[u8]) -> Result<ArtifactRef, LabError> {
        self.artifacts.put_bound_v2(bytes, &self.bound).map_err(storage)
    }
}

#[cfg(test)]
#[path = "canonical_storage_tests.rs"]
pub(crate) mod tests;

#[cfg(target_os="linux")]
pub(crate) use preparation_expansion::ohio_1477;
pub use lab_artifacts::PreparedPublicationEpochV2 as PreparedNameJournal;
