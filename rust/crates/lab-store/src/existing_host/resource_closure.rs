//! Closed, owned resource-proof assembly. This is the production integration
//! seam, not a ResourceProof constructor or a new observation acquisition.
use super::*;
use super::storage_v3::OwnedWindowSelection;
use crate::activation::{VerifiedCommittedPairedActivation,FixedOperationalVerifier,PairedTargetCustody};
use crate::tiny_host_observer::ObservedResponse;
#[path="resource_closure_worker.rs"]
mod worker;
use worker::InstalledWorkerContract;
#[path="resource_closure_engine.rs"]
mod engine;
use engine::SupervisedEngineContract;
#[path="resource_closure_policy.rs"]
mod policy;
pub(crate) use policy::SelectedStagedPolicy;
pub(in crate::existing_host) use policy::StagedPolicyAdmission;
#[path="resource_closure_scope.rs"]
mod scope;
#[path="resource_closure_final.rs"]
mod final_assembly;
pub(crate) use final_assembly::{plan_stable_resource_package,plan_physical_volume_identity,StableResourceDescriptor};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyResourceAllowance {
    schema_version: u32,
    profile: String,
    worker_manifest_sha256: String,
    target_enrollment_sha256: String,
    supervisor_configuration_sha256: String,
    non_worker_memory_reserve_bytes: u64,
    disk_geometry: super::physical_capacity::Profile,
}

impl PolicyResourceAllowance {
    fn load(
        archives: &lab_artifacts::ArchiveStore,
        policy: &lab_core::operating_policy::Document,
    ) -> Result<Self, LabError> {
        let digest = policy.host_resource_allowance_sha256.as_deref()
            .ok_or_else(|| invalid("operating policy resource allowance missing"))?;
        let raw = archives.read(digest).map_err(storage)?;
        Self::selected(policy, &raw)
    }

    fn selected(policy: &lab_core::operating_policy::Document, raw: &[u8]) -> Result<Self, LabError> {
        policy.validate()?;
        need(raw.len() <= 64 * 1024 && policy.host_resource_allowance_sha256.as_deref()
            == Some(sagrada_lab::sha256(raw).as_str()), "resource allowance differs from operating policy")?;
        let value = lab_core::decode_record_json(raw)?;
        need(record(&value)? == raw, "resource allowance encoding differs")?;
        let allowance: Self = serde_json::from_value(value).map_err(storage)?;
        for digest in [&allowance.worker_manifest_sha256, &allowance.target_enrollment_sha256,
            &allowance.supervisor_configuration_sha256] {
            lab_core::validate_digest(digest)?;
        }
        need(allowance.schema_version == 1 && allowance.profile == "policy_worker_resource_allowance_v1"
            && allowance.non_worker_memory_reserve_bytes > 0, "resource allowance profile or reserve differs")?;
        allowance.disk_geometry.bounds()?;
        need(allowance.disk_geometry.generation == policy.generation,
            "resource allowance generation differs from operating policy")?;
        Ok(allowance)
    }
}

pub(crate) fn validate_retained_policy_allowance(
    archives: &lab_artifacts::ArchiveStore,
    policy: &lab_core::operating_policy::Document,
    plan: &crate::canonical_storage::CanonicalStoragePlanV1,
    gpu_storage_epoch: Option<(&str, &str)>,
) -> Result<(), LabError> {
    let allowance = PolicyResourceAllowance::load(archives, policy)?;
    check_retained_geometry(archives, &allowance.disk_geometry, plan, gpu_storage_epoch)
}

pub(crate) fn check_retained_geometry(
    archives: &lab_artifacts::ArchiveStore,
    geometry: &physical_capacity::Profile,
    current: &crate::canonical_storage::CanonicalStoragePlanV1,
    gpu_storage_epoch: Option<(&str, &str)>,
) -> Result<(), LabError> {
    // Only the enrolled GPU handoff supplies this pin. The older Tiny result plan
    // can have other historical epochs and is checked separately by the caller.
    if let Some((pin, installed_pin)) = gpu_storage_epoch {
        let previous = crate::canonical_storage::load_current_plan(archives, pin, &current.generation)?;
        previous.validate()?;
        let (expected, _, expected_pin) = crate::canonical_storage::expanded_archive_plan(
            &previous, pin, current.legacy_private.plan.preparation_growth.maximum_files,
        )?;
        need(expected == *current && expected_pin == installed_pin,
             "GPU handoff differs beyond the enrolled preparation name expansion")?;
        archives.retained_preparation_identity_v3(&previous.legacy_private.plan).map_err(crate::storage)?;
        return check_policy_geometry(geometry, &previous);
    }
    check_policy_geometry(geometry, current)
}

fn check_policy_geometry(
    geometry: &physical_capacity::Profile,
    plan: &crate::canonical_storage::CanonicalStoragePlanV1,
) -> Result<(), LabError> {
    let legacy = &geometry.legacy_private.allocation;
    let legacy_plan = &plan.legacy_private.plan;
    need(geometry.artifacts.allocation == plan.artifacts
        && geometry.provider_private.allocation == plan.provider_private
        && legacy.identity == plan.legacy_private.identity
        && legacy.baseline_ceiling == legacy_plan.baseline_ceiling
        && legacy.preparation_growth == legacy_plan.preparation_growth
        && legacy.old_collection_growth == legacy_plan.old_collection_growth
        && legacy.new_lifecycle_growth == legacy_plan.new_lifecycle_growth,
        "successor resource allowance differs from installed storage geometry")
}

impl Store {
    /// Retain one policy's validated resource evidence while the lab is paused.
    /// Installation remains an independent canonical command.
    pub fn stage_policy_resource_allowance(
        &self,
        expected: &crate::StoreInfo,
        document: &lab_core::operating_policy::Document,
        raw: &[u8],
    ) -> Result<serde_json::Value, LabError> {
        let before = self.info()?;
        let pause = self.entity("lab:control")?
            .ok_or_else(|| invalid("lab pause missing"))?;
        need(&before == expected && pause.data == serde_json::json!({"paused": true}),
             "policy resource staging requires expected paused Store")?;
        let (_, active) = lab_core::activation::require_active(&crate::SqlReader(&self.connection))?
            .ok_or_else(|| invalid("policy resource staging requires active authority"))?;
        document.validate_activation(&active.document)?;
        let status = self.canonical_storage_status()?;
        Self::check_policy_result_storage(&self.private_archives, &status, document)?;
        let allowance = PolicyResourceAllowance::selected(document, raw)?;
        check_policy_geometry(&allowance.disk_geometry, &status.plan)?;
        let reference = self.private_archives.put(raw).map_err(storage)?;
        need(self.private_archives.read(&reference.sha256).map_err(storage)? == raw,
             "retained policy resource bytes differ")?;
        Ok(serde_json::json!({
            "store": before, "policy_id": document.policy_id,
            "allowance_sha256": reference.sha256, "canonical_transition": false
        }))
    }
}

/// Immutable selection captured from the authoritative store before host I/O.
pub(crate) struct SelectedPolicyResources {
    policy: lab_core::operating_policy::Document,
    pointer_version: u64,
    request_sha256: String,
    allowance: PolicyResourceAllowance,
    storage_plan: crate::canonical_storage::CanonicalStoragePlanV1,
    workspace: super::physical_acquisition::WorkspaceCapture,
}

impl SelectedPolicyResources {
    pub(crate) fn capture(store: &Store, command: &Envelope, inspector: &super::ExistingHostStorageInspectorV3) -> Result<Self, LabError> {
        need(command.command_type == "attempt.consume_start",
            "policy resource selection requires a start command")?;
        let policy = store.operating_policy()?
            .ok_or_else(|| invalid("current operating policy missing"))?;
        let pointer = store.entity("operating_policy_current:active")?
            .ok_or_else(|| invalid("current operating policy pointer missing"))?;
        need(command.preconditions.get(&pointer.key) == Some(&pointer.version),
            "start must select the current operating policy version")?;
        let allowance = PolicyResourceAllowance::load(&store.private_archives, &policy)?;
        let storage = store.canonical_storage_status()?;
        let database = store.database_capacity_status()?
            .ok_or_else(|| invalid("policy start requires installed database capacity controls"))?;
        let expected = &allowance.disk_geometry.database.profile;
        need(database.authority_generation == policy.generation
            && database.installed_head == expected.expected_head
            && store.database_capacity.as_ref().map(|guard| guard.profile()) == Some(expected)
            && database.limits == expected.limits()?,
            "policy disk geometry differs from installed database capacity controls")?;
        let workspace = inspector.capture_policy_workspace(&allowance.disk_geometry)?;
        Ok(Self {
            workspace, policy, pointer_version: pointer.version, request_sha256: request_hash(command)?,
            allowance, storage_plan: storage.plan,
        })
    }

    fn check_reader(&self, reader: &impl StateReader, command: &Envelope) -> Result<(), LabError> {
        let pointer = reader.entity("operating_policy_current:active")?
            .ok_or_else(|| invalid("current operating policy pointer missing"))?;
        need(pointer.version == self.pointer_version
            && lab_core::operating_policy::current(reader)?.as_ref() == Some(&self.policy)
            && request_hash(command)? == self.request_sha256,
            "policy resource selection changed before start")?;
        Ok(())
    }
}

/// Retains the authenticated read and the selected worker/engine contracts.
/// Resource capacity and start admission are checked separately.
pub(crate) struct ObservedPolicyWorker {
    collector: std::sync::Arc<crate::tiny_host_observer::FixedTinyCollector>,
    observation: crate::tiny_host_observer::FreshObservation,
    worker: InstalledWorkerContract,
    engine: SupervisedEngineContract,
    selection: SelectedPolicyResources,
    coordinator_image: crate::held_self_image::HeldSelfImage,
}

impl ObservedPolicyWorker {
    pub(crate) fn acquire(
        collector: std::sync::Arc<crate::tiny_host_observer::FixedTinyCollector>,
        command: &Envelope,
        generation: &str,
        activation_sha256: &str,
        target_sha256: &str,
        selection: SelectedPolicyResources,
    ) -> Result<Self, LabError> {
        need(command.command_type == "attempt.consume_start", "policy resource observation requires a start command")?;
        need(selection.policy.generation == generation && selection.policy.activation_sha256 == activation_sha256
            && selection.request_sha256 == request_hash(command)?,
            "resource observation differs from operating policy activation")?;
        let allowance = &selection.allowance;
        need(allowance.target_enrollment_sha256 == target_sha256,
            "collector target differs from policy resource allowance")?;
        let geometry = &allowance.disk_geometry;
        let coordinator_image = crate::held_self_image::HeldSelfImage::inspect(
            &geometry.installed_daemon_sha256, &geometry.boot_id,
        )?;
        let observation = collector.observe(command, generation, activation_sha256, target_sha256)?;
        crate::held_self_image::join_peer(
            coordinator_image.fact(), &geometry.installed_daemon_sha256,
            &geometry.boot_id, observation.response(),
        )?;
        super::canonical_acquisition::inspect(
            geometry, &selection.storage_plan, observation.response(), observation.original_bytes(),
        )?;
        let worker = worker::derive_policy_worker(observation.response(), &allowance.worker_manifest_sha256)?;
        need(worker.configuration_digest() == allowance.supervisor_configuration_sha256,
            "observed supervisor configuration differs from policy resource allowance")?;
        let engine = engine::derive(observation.response(), &worker)?;
        let observed = Self { collector, observation, worker, engine, selection, coordinator_image };
        let allowance = &observed.selection.allowance;
        observed.check_memory_capacity(allowance.non_worker_memory_reserve_bytes)?;
        super::physical_acquisition::check_policy_volume_headroom(
            &allowance.disk_geometry, observed.observation.response(),
        )?;
        observed.recheck()?;
        Ok(observed)
    }

    pub(crate) fn recheck(&self) -> Result<(), LabError> {
        self.coordinator_image.check()?;
        self.collector.recheck_observation(&self.observation)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).map_err(storage)?;
        let geometry = &self.selection.allowance.disk_geometry;
        self.selection.workspace.check(geometry)?;
        check_geometry_interval(
            geometry.valid_from_unix_seconds,
            geometry.valid_until_unix_seconds,
            now.as_secs(),
        )
    }

    pub(crate) fn check_sender_configuration(&self, verified_digest: &str) -> Result<(), LabError> {
        use crate::tiny_release::{MixedSenderConfig, POLICY_SENDER_PATH};
        let (raw, sender) = MixedSenderConfig::load(std::path::Path::new(POLICY_SENDER_PATH))?;
        need(sagrada_lab::sha256(&raw) == verified_digest
            && sender.supervisor_sha256 == self.worker.configuration_digest(),
            "protected Tiny sender does not select the observed supervisor")?;
        self.recheck()
    }

    pub(crate) fn check_start_selection(
        &self,
        reader: &impl StateReader,
        command: &Envelope,
    ) -> Result<(), LabError> {
        self.recheck()?;
        self.selection.check_reader(reader, command)?;
        self.recheck()
    }

    /// Evaluate the authenticated host sample against the selected non-worker
    /// allowance. The worker and scratch limits come from the verified image
    /// and service contract. Swap is excluded from available memory.
    fn check_memory_capacity(
        &self,
        non_worker_reserve_bytes: u64,
    ) -> Result<(), LabError> {
        self.recheck()?;
        let available = scope::observed_minimum_memory(self.observation.response())?;
        check_memory_headroom(
            available,
            self.worker.memory_bytes(),
            self.worker.scratch_bytes()?,
            non_worker_reserve_bytes,
        )?;
        self.recheck()
    }

    pub(crate) fn original_bytes(&self) -> &[u8] {
        self.observation.original_bytes()
    }

    pub(crate) fn worker_digest(&self) -> Result<String, LabError> {
        self.worker.stable_contract_digest()
    }

    pub(crate) fn engine_digest(&self) -> Result<String, LabError> {
        self.engine.stable_boundary_digest()
    }
}

fn check_geometry_interval(from: u64, until: u64, now: u64) -> Result<(), LabError> {
    need((from..until).contains(&now), "selected disk geometry is outside its validity interval")
}

#[cfg(test)]
#[test]
fn geometry_validity_is_half_open() {
    assert!(check_geometry_interval(10, 20, 9).is_err());
    assert!(check_geometry_interval(10, 20, 10).is_ok());
    assert!(check_geometry_interval(10, 20, 19).is_ok());
    assert!(check_geometry_interval(10, 20, 20).is_err());
}

fn check_memory_headroom(available: u64, worker: u64, scratch: u64, reserve: u64) -> Result<(), LabError> {
    let required = worker.checked_add(scratch).and_then(|n| n.checked_add(reserve))
        .ok_or_else(|| invalid("policy worker memory bound overflow"))?;
    need(reserve > 0 && available >= required, "policy worker memory headroom is insufficient")
}

#[cfg(test)]
#[test]
fn policy_worker_memory_requires_worker_scratch_and_host_reserve() {
    let worker = 2 * 1024 * 1024 * 1024;
    let scratch = 80 * 1024 * 1024;
    let reserve = 512 * 1024 * 1024;
    let required = worker + scratch + reserve;
    assert!(check_memory_headroom(required, worker, scratch, reserve).is_ok());
    assert!(check_memory_headroom(required - 1, worker, scratch, reserve).is_err());
    assert!(check_memory_headroom(required, worker, scratch, 0).is_err());
    assert!(check_memory_headroom(u64::MAX, worker, scratch, u64::MAX).is_err());
}

#[derive(Debug,Serialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum RequiredInput {
    AuthenticatedHostAllocation,
    // Before dispatch: qualified installed enforcement, not a future worker PID.
    InstalledCreateInspectStartContract,
    CurrentEngineAndInstalledRuntime,
    ProtectedPathsNetworkAndCredentialBoundary,
    QualifiedScratchLifecycleAccounting,
    JoinedPhysicalVolumesAndHeadroom,
    AuthorizedWriterAndBackupDispositions,
    StableEnrollmentResourcePackage,
    StagedProductionProfileAndDecoder,
    ProtectedPairedTarget,
    CurrentStorePermissionFundingAndStartConsumption,
}
#[derive(Debug,Serialize)]
pub(crate) struct MissingObligation {
    pub field:&'static str,
    pub required_input:RequiredInput,
    pub exact_selection:String,
}
#[derive(Debug,Serialize)]
pub(crate) struct EvidenceReference {pub role:String,pub sha256:String,pub bytes:u64}
#[derive(Debug,Serialize)]
pub(crate) struct ResourceFields {
    // These values have precise existing meanings; no synthetic digest stands
    // in for the other ResourceProof fields.
    pub publication_guard_identity_sha256:String,
    pub allocated_volume_sha256:Option<String>,
    pub measured_free_bytes:Option<u64>,
    pub minimum_headroom_bytes:Option<u64>,
    pub observed_at_unix_seconds:Option<u64>,
    pub volume_evidence:Option<AllocatedVolumeEvidence>,
    pub installed_worker_contract_sha256:Option<String>,
    pub installed_worker_contract:Option<InstalledWorkerContract>,
    pub supervised_engine_contract:Option<SupervisedEngineContract>,
    pub acquired_sources:Vec<EvidenceReference>,
}
/// Closed, versioned component for allocated-volume identity. Full two-volume
/// identities and inode/byte headrooms are retained; primary bytes alone do not
/// assert journal closure. This is not the stable enrollment package.
#[derive(Debug,Serialize)]
pub(crate) struct AllocatedVolumeEvidence {
    schema_version:u32,profile:&'static str,
    generation:String,boot_id:String,geometry_sha256:String,
    canonical_plan_sha256:String,native_original_sha256:String,
    database_before_sha256:String,database_after_sha256:String,
    primary:physical_capacity::Volume,journal:physical_capacity::Volume,
    available_primary:physical_capacity::Space,available_journal:physical_capacity::Space,
    required_primary:physical_capacity::Space,required_journal:physical_capacity::Space,
    observed_at_unix_seconds:u64,
}
/// No Clone/Deserialize or public field constructor. The original acquisition
/// remains owned through target attachment and final freshness checks.
pub(crate) struct ResourceClosureAssembly {
    owned:OwnedWindowSelection,
    fields:ResourceFields,
    paired:Option<PairedTargetCustody>,
    scope:Option<scope::HeldSupervisedScope>,
}
impl ResourceClosureAssembly {
    pub(in crate::existing_host) fn from_owned(owned:OwnedWindowSelection)->Result<Self,LabError> {
        owned.check_current()?;
        let fields=derive_fields(owned.preparation_report(),owned.acquired_response(),owned.acquired_publication_guard()?)?;
        owned.check_current()?;
        Ok(Self {owned,fields,paired:None,scope:None})
    }
    /// Acquire only the missing protected target custody against the SAME
    /// response. This never asks the collector for a second observation.
    pub(crate) fn attach_paired_target(mut self,snapshot:std::sync::Arc<VerifiedCommittedPairedActivation>,verifier:&FixedOperationalVerifier)->Result<Self,LabError> {
        self.owned.check_current()?;
        need(self.paired.is_none(),"paired target already attached to resource assembly")?;
        let resource_command=self.owned.acquired_command()?;
        self.paired=Some(PairedTargetCustody::acquire(snapshot,verifier,&resource_command,self.owned.acquired_response())?);
        self.check_current(verifier)?;
        Ok(self)
    }
    /// Attach the existing fixed installed enforcement contract after protected
    /// target custody. No caller package hash or second collector acquisition.
    pub(crate) fn attach_installed_worker_contract(mut self,verifier:&FixedOperationalVerifier)->Result<Self,LabError> {
        self.check_current(verifier)?;
        need(self.paired.is_some()&&self.fields.installed_worker_contract.is_none(),"installed contract requires paired custody and single attachment")?;
        let contract=worker::derive(self.owned.acquired_response())?;
        self.fields.installed_worker_contract_sha256=Some(sagrada_lab::sha256(&record(&contract)?));
        self.fields.installed_worker_contract=Some(contract);
        self.check_current(verifier)?;
        Ok(self)
    }
    /// Compose authenticated acquired evidence, never caller-authored reports.
    pub(crate) fn attach_supervised_engine_contract(mut self,verifier:&FixedOperationalVerifier)->Result<Self,LabError> {
        self.check_current(verifier)?;
        need(self.paired.is_some()&&self.fields.supervised_engine_contract.is_none(),"supervised engine requires protected target and single attachment")?;
        let worker=self.fields.installed_worker_contract.as_ref().ok_or_else(||invalid("supervised engine requires installed worker contract"))?;
        self.fields.supervised_engine_contract=Some(engine::derive(self.owned.acquired_response(),worker)?);
        self.check_current(verifier)?;
        Ok(self)
    }
    pub(crate) fn attach_selected_scope(mut self,selected:&SelectedStagedPolicy,verifier:&FixedOperationalVerifier)->Result<Self,LabError> {
        self.check_current(verifier)?;
        need(self.paired.is_some()&&self.fields.supervised_engine_contract.is_some()&&self.scope.is_none(),"scope attachment requires composed engine and single selection")?;
        self.scope=Some(scope::HeldSupervisedScope::acquire(&self.owned,selected)?);
        self.check_current(verifier)?;Ok(self)
    }
    /// Keep this owner through future commit/send admission. Converting fields
    /// to JSON loses custody and cannot provide this check.
    pub(crate) fn check_reader(&self,r:&impl lab_core::StateReader,generation:&str)->Result<(),LabError>{
        if let Some(paired)=&self.paired {paired.check_reader(r,generation)?;} Ok(())
    }
    pub(crate) fn check_current(&self,verifier:&FixedOperationalVerifier)->Result<(),LabError> {
        self.owned.check_current()?;
        if let Some(paired)=&self.paired {paired.check_current(verifier,self.owned.acquired_response())?;}
        self.owned.check_current()
    }
    pub(crate) fn retained_preparation_bytes(&self)->Result<Vec<u8>,LabError>{self.owned.check_current()?;Ok(self.owned.original_bytes().to_vec())}
    pub(crate) fn retained_observation(&self)->Result<(Vec<u8>,Vec<u8>,std::time::Instant),LabError>{self.owned.retained_observation()}
    pub(crate) fn fields(&self)->&ResourceFields {&self.fields}
    pub(crate) fn missing(&self)->Vec<MissingObligation> {
        missing_fields(&self.fields,self.owned.selected_binding(),self.owned.acquired_response(),self.paired.is_some())
    }
    pub(crate) fn selected_binding(&self)->&core::operating_window::Binding {self.owned.selected_binding()}
}
fn derive_fields(report:&StoragePreparationReportV3,response:&ObservedResponse,publication:String)->Result<ResourceFields,LabError> {
    lab_core::validate_digest(&publication)?;
    need(report.attribution.collector_response_sha256==sagrada_lab::sha256(&record(response)?)
        &&report.attribution.generation==response.generation&&report.attribution.boot_id==response.boot_id,
        "resource assembly response attribution differs")?;
    let mut fields=ResourceFields {publication_guard_identity_sha256:publication,allocated_volume_sha256:None,
        measured_free_bytes:None,minimum_headroom_bytes:None,observed_at_unix_seconds:None,volume_evidence:None,installed_worker_contract_sha256:None,installed_worker_contract:None,supervised_engine_contract:None,
        acquired_sources:response.originals.iter().map(|(role,v)|EvidenceReference {role:role.clone(),sha256:v.sha256.clone(),bytes:v.bytes}).collect()};
    if let Some(physical)=&report.physical_acquisition {
        need(physical.collector_response_sha256==report.attribution.collector_response_sha256
            &&physical.native_original_sha256==report.attribution.native_original_sha256,
            "resource assembly physical attribution differs")?;
        if let (Some(m),Some(volumes))=(&physical.measurement,&physical.volumes) {
            need(m.generation==response.generation&&m.boot_id==response.boot_id
                &&m.primary==volumes.primary&&m.journal==volumes.journal
                &&m.available_primary==volumes.available_primary&&m.available_journal==volumes.available_journal,
                "resource assembly volume join differs")?;
            if matches!(physical.assessment.comparison,physical_capacity::Comparison::ArithmeticFitsUnqualified) {
                let a=&physical.assessment.bounds;
                let component=AllocatedVolumeEvidence {schema_version:1,profile:"owned_existing_host_allocated_volume_component_v1",
                    generation:m.generation.clone(),boot_id:m.boot_id.clone(),geometry_sha256:report.attribution.geometry_sha256.clone(),
                    canonical_plan_sha256:report.attribution.canonical_plan_sha256.clone(),native_original_sha256:physical.native_original_sha256.clone(),
                    database_before_sha256:physical.database_before_sha256.clone(),database_after_sha256:physical.database_after_sha256.clone(),
                    primary:m.primary.clone(),journal:m.journal.clone(),available_primary:m.available_primary,available_journal:m.available_journal,
                    required_primary:a.conservative_primary_headroom,required_journal:a.conservative_journal_headroom,observed_at_unix_seconds:m.observed_at_unix_seconds};
                fields.allocated_volume_sha256=Some(sagrada_lab::sha256(&record(&component)?));
                fields.measured_free_bytes=Some(m.available_primary.bytes);
                fields.minimum_headroom_bytes=Some(a.conservative_primary_headroom.bytes);
                fields.observed_at_unix_seconds=Some(m.observed_at_unix_seconds);
                fields.volume_evidence=Some(component);
            }
        }
    }
    Ok(fields)
}
fn missing_fields(fields:&ResourceFields,window:&core::operating_window::Binding,r:&ObservedResponse,paired:bool)->Vec<MissingObligation> {
    use RequiredInput::*;
    let selected=format!("generation={} boot={} target={} window_manifest={}",r.generation,r.boot_id,r.target_sha256,window.manifest_sha256);
    let mut missing=vec![
        ("finite supervised host allocation/competing writer scope",AuthenticatedHostAllocation),
        ("host protected-path/network/credential scope (worker limits are separately pinned)",ProtectedPathsNetworkAndCredentialBoundary),
        ("engine metadata/writable-layer and lifecycle retention allowance beyond pinned worker tmpfs/shm",QualifiedScratchLifecycleAccounting),
        ("selected finite writer/backup disposition through collection and retention",AuthorizedWriterAndBackupDispositions),
        ("original_evidence_sha256",StableEnrollmentResourcePackage),
        ("new staged production profile and decoder",StagedProductionProfileAndDecoder),
        ("final commit/send",CurrentStorePermissionFundingAndStartConsumption),
    ];
    if fields.supervised_engine_contract.is_none() {missing.push(("owned supervised engine/runtime component",CurrentEngineAndInstalledRuntime));}
    if fields.installed_worker_contract.is_none() {missing.push(("installed worker enforcement component (distinct from legacy measured namespace field)",InstalledCreateInspectStartContract));}
    if fields.volume_evidence.is_none() {missing.push(("allocated_volume_sha256 + measured_free_bytes + minimum_headroom_bytes + observed_at_unix_seconds",JoinedPhysicalVolumesAndHeadroom));}
    if !paired {missing.push(("protected sender/target custody",ProtectedPairedTarget));}
    // Diagnostic unknowns are not generic blockers. For example retained RSS or
    // meminfo omissions are not substituted for a fixed-profile obligation.
    missing.into_iter().map(|(field,required_input)|MissingObligation {field,required_input,exact_selection:selected.clone()}).collect()
}
#[cfg(test)]
#[path="resource_closure_tests.rs"]
mod tests;

/// Pure retained-content rederivation only; cannot mint an owned guard or
/// reconstruct historical FD custody. Caller separately verifies Store origin.
pub(crate) fn verify_retained_measured_components(response:&ObservedResponse,client:&crate::tiny_host_observer::ClientEnrollment,
    proof:&core::staged::ResourceProofV1,sender_configuration_sha256:&str)->Result<(),LabError>{
    scope::verify_retained_components(response,client,proof)?;
    let worker=worker::derive(response)?;
    let engine=engine::derive(response,&worker)?;
    need(proof.installed_worker==worker.staged_contract(sender_configuration_sha256)?&&proof.supervised_engine_boundary_sha256==engine.stable_boundary_digest()?,
        "retained installed worker or engine contract differs")
}

pub(crate) fn verify_retained_physical_components(response:&ObservedResponse,client:&crate::tiny_host_observer::ClientEnrollment,proof:&core::staged::ResourceProofV1,
 preparation:&[u8],policy:&core::staged::PolicyEnvelopeV5)->Result<(),LabError>{final_assembly::verify_retained_physical(response,client,proof,preparation,policy)}

/// Prepare stable artifact bytes from retained content plus declared geometry.
/// This produces no owned token. Activation/enrollment still independently
/// acquires and checks the current protected sources before accepting the bytes.
pub(crate) fn plan_resource_package_from_retained(response:&ObservedResponse,client:&crate::tiny_host_observer::ClientEnrollment,
 geometry:&physical_capacity::Profile,publication_guard:&str,window:&core::operating_window::Binding,sender_configuration_sha256:&str)->Result<Vec<u8>,LabError>{
 geometry.bounds()?;
 need(response.generation==geometry.generation&&response.boot_id==geometry.boot_id&&window.generation==geometry.generation,"planned geometry identity differs")?;
 let worker=worker::derive(response)?;let installed=worker.staged_contract(sender_configuration_sha256)?;
 let engine=engine::derive(response,&worker)?.stable_boundary_digest()?;
 let(scope,engine_volume,runtime_volume)=scope::planning_hashes(response,client)?;
 let geometry_sha=sagrada_lab::sha256(&record(geometry)?);
 let physical=plan_physical_volume_identity(&geometry.generation,&geometry.boot_id,&geometry_sha,&geometry.primary,&geometry.worker_journal.volume)?;
 plan_stable_resource_package(&StableResourceDescriptor{generation:&geometry.generation,boot_id:&geometry.boot_id,worker:&installed,
  engine_boundary_sha256:&engine,scope_sha256:&scope,engine_volume_sha256:&engine_volume,runtime_volume_sha256:&runtime_volume,
  physical_volume_sha256:&physical,publication_guard_sha256:publication_guard,window})
}

/// Pure planning metadata from retained installed-package declarations. This does
/// not authenticate the declared sender or manufacture live target custody.
pub(crate) fn plan_installed_worker_contract(response:&ObservedResponse,sender_configuration_sha256:&str)
 ->Result<core::staged::InstalledWorkerContractV1,LabError>{
 worker::derive(response)?.staged_contract(sender_configuration_sha256)
}
