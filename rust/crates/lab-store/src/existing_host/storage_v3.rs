//! Closed storage preparation, not a resource proof or event transition.
//! Stable selection precedes the policy/canonical plan; the command-bound
//! post-install observation is a separate original. Never hash it into policy.
use super::*;
use crate::{activation::FixedOperationalVerifier, canonical_storage::{CanonicalStoragePlanV1,
    CanonicalStorageStatusV1}, tiny_host_observer::{FreshObservation, ObservedResponse}};
use std::{path::Path, sync::Arc};

pub const CONFIGURATION_PROFILE: &str = "fixed_existing_host_collector_configuration_v3";
const ORIGINAL_PROFILE: &str = "existing_host_storage_preparation_original_v3";
const CONFIGURATION_LIMIT: usize = 128 * 1024;
const ORIGINAL_LIMIT: usize = 512 * 1024;

/// A stable three-root selection. `legacy` retains its exact V2 one-root meaning.
/// Neither this parsed data nor its digest authenticates physical capacity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorConfigurationV3 {
    pub schema_version: u32,
    pub profile: String,
    pub legacy: CollectorConfigurationV2,
    pub geometry: physical_capacity::Profile,
}
impl CollectorConfigurationV3 {
    pub fn storage_binding(&self) -> Result<core::StorageBindingV2, LabError> {
        need(self.schema_version == 3 && self.profile == CONFIGURATION_PROFILE
            && self.legacy.profile == "fixed_existing_host_collector_configuration_v2",
            "V3 collector selection version differs")?;
        self.geometry.bounds()?;
        let mut binding = self.legacy.storage_binding()?;
        let a = &self.geometry.legacy_private.allocation;
        let p = &self.legacy.storage;
        need(a.baseline_ceiling == p.baseline_ceiling && a.preparation_growth == p.preparation_growth
            && a.old_collection_growth == p.old_collection_growth
            && a.new_lifecycle_growth == p.new_lifecycle_growth,
            "V3 legacy geometry differs from exact V2 selection")?;
        let raw = record(self)?;
        need(raw.len() <= CONFIGURATION_LIMIT, "V3 collector selection exceeds bound")?;
        // plan_sha256 still means the independent legacy-private plan. Only the
        // explicitly versioned collector configuration is new.
        binding.collector_configuration_sha256 = sagrada_lab::sha256(&raw);
        Ok(binding)
    }
    fn policy(&self, d: &core::PolicyDocument) -> Result<(), LabError> {
        let c = &self.legacy;
        need(d.schema_version == 3 && d.valid_release_roles()
            && d.storage_v2.as_ref() == Some(&self.storage_binding()?)
            && d.handoff_id == c.handoff_id && d.activation_id == c.activation_id
            && d.target_enrollment_sha256 == c.target_enrollment_sha256
            && d.collector_release_sha256 == c.collector_release_sha256
            && d.standing_authority_sha256 == c.standing_authority_sha256,
            "V3 storage policy selection differs")
    }
    fn staged_policy(&self, d: &core::PolicyDocument) -> Result<(), LabError> {
        let c = &self.legacy;
        need(d.schema_version == 4 && d.valid_release_roles()
            && d.storage_v2.as_ref() == Some(&self.storage_binding()?)
            && d.handoff_id == c.handoff_id && d.activation_id == c.activation_id
            && d.target_enrollment_sha256 == c.target_enrollment_sha256
            && d.collector_release_sha256 == c.collector_release_sha256
            && d.standing_authority_sha256 == c.standing_authority_sha256,
            "staged V4 storage policy selection differs")
    }
}

/// File custody only. This selection cannot construct an execution verifier.
pub struct InstalledCollectorConfigurationV3 {
    configuration: CollectorConfigurationV3,
    raw: Vec<u8>,
    path: PathBuf,
    #[cfg(target_os = "linux")]
    identity: crate::retired_source_checker::FileIdentity,
}
impl InstalledCollectorConfigurationV3 {
    pub fn load(path: &Path, expected_sha256: &str) -> Result<Self, LabError> {
        lab_core::validate_digest(expected_sha256)?;
        #[cfg(not(target_os = "linux"))]
        { let _ = path; Err(invalid("V3 collector selection requires Linux")) }
        #[cfg(target_os = "linux")]
        {
            let (raw, identity) = crate::root_observation::protected_config(path, CONFIGURATION_LIMIT)?;
            need(sagrada_lab::sha256(&raw) == expected_sha256, "V3 collector selection digest differs")?;
            let configuration: CollectorConfigurationV3 = parse(&raw)?;
            need(record(&configuration)? == raw, "V3 collector selection is not canonical")?;
            configuration.storage_binding()?;
            Ok(Self {configuration, raw, path: path.into(), identity})
        }
    }
    pub fn configuration(&self) -> &CollectorConfigurationV3 { &self.configuration }
    pub(crate) fn recheck(&self) -> Result<(), LabError> {
        #[cfg(not(target_os = "linux"))]
        { Err(invalid("V3 collector selection requires Linux")) }
        #[cfg(target_os = "linux")]
        {
            let (raw, identity) = crate::root_observation::protected_config(&self.path, CONFIGURATION_LIMIT)?;
            need(raw == self.raw && identity == self.identity, "V3 collector selection changed")
        }
    }
}

/// Read-only preactivation source, independent of the retirement checker or
/// active Store authority. Only protected files and actual self custody load it.
pub struct ExistingHostStorageInspectorV3 {
    installed: InstalledCollectorConfigurationV3,
    collector: Arc<crate::tiny_host_observer::FixedTinyCollector>,
    client_path: PathBuf,
    client_original: Vec<u8>,
    image: Arc<crate::held_self_image::HeldSelfImage>,
    workspace:Option<crate::provider_workspace::Capacity>,
}
impl ExistingHostStorageInspectorV3 {
    pub fn load(path: &Path, sha256: &str, collector_client_path: &Path) -> Result<Self, LabError> {
        Self::from_installed(InstalledCollectorConfigurationV3::load(path,sha256)?,collector_client_path)
    }
    pub(crate) fn from_installed(installed: InstalledCollectorConfigurationV3, client_path: &Path)
        -> Result<Self, LabError> {
        installed.recheck()?;
        let c=installed.configuration();
        let collector=crate::tiny_host_observer::FixedTinyCollector::load(client_path,&c.legacy.channel_enrollment_sha256)?;
        let client_original=protected_client(client_path)?;
        need(sagrada_lab::sha256(&client_original)==c.legacy.channel_enrollment_sha256,
            "V3 inspector client selection differs")?;
        let client:crate::tiny_host_observer::ClientEnrollment=parse(&client_original)?;
        need(matches!(client.schema_version,2|3|4|5|6)&&client.generation==c.geometry.generation
            &&client.boot_id==c.geometry.boot_id&&client.activation_sha256==c.legacy.activation_id
            &&client.target_sha256==c.legacy.target_enrollment_sha256
            &&client.collector_release_sha256==c.legacy.collector_release_sha256,
            "V3 inspector channel attribution differs")?;
        let image=Arc::new(crate::held_self_image::HeldSelfImage::inspect(
            &c.geometry.installed_daemon_sha256,&c.geometry.boot_id)?);
        Ok(Self {installed,collector:Arc::new(collector),client_path:client_path.into(),client_original,image,workspace:None})
    }
    pub(crate) fn policy_collector(&self) -> Result<Arc<crate::tiny_host_observer::FixedTinyCollector>, LabError> {
        self.installed.recheck()?;
        self.image.check()?;
        Ok(self.collector.clone())
    }
    pub(super) fn capture_policy_workspace(
        &self,
        geometry: &super::physical_capacity::Profile,
    ) -> Result<physical_acquisition::WorkspaceCapture, LabError> {
        let workspace = self.workspace.as_ref()
            .ok_or_else(|| invalid("policy worker requires installed provider workspace limits"))?;
        physical_acquisition::capture_workspace(workspace, geometry)
    }
    /// Share the existing dispatch guard. No slot is consumed or renewed.
    pub fn with_provider_workspace_capacity(mut self,capacity:crate::provider_workspace::Capacity)->Result<Self,LabError> {
        need(self.workspace.is_none(),"inspection workspace guard is already selected")?;
        self.installed.recheck()?;self.image.check()?;
        physical_acquisition::capture_workspace(&capacity,&self.installed.configuration().geometry)?;
        self.workspace=Some(capacity);Ok(self)
    }
    /// Inspect an already initialized private workspace independently of a
    /// configured provider. The protected V3 selection is the sole geometry
    /// source; opening it cannot install, relabel or replenish its journal.
    pub fn with_provider_workspace_root(self,root:&Path)->Result<Self,LabError> {
        need(self.workspace.is_none(),"inspection workspace guard is already selected")?;
        self.installed.recheck()?;self.image.check()?;
        let capacity=crate::provider_workspace::Capacity::load_selected(root,&self.installed.configuration().geometry)?;
        self.with_provider_workspace_capacity(capacity)
    }
    pub fn with_provider_workspace_root_and_verifier(self,root:&Path,verifier:&crate::activation::FixedOperationalVerifier)->Result<Self,LabError>{
        if !crate::provider_workspace::Capacity::mapped_header_selected(root)? {return self.with_provider_workspace_root(root)}
        self.installed.recheck()?;self.image.check()?;
        let capacity=crate::provider_workspace::Capacity::load_mapped_selected(root,&self.installed.configuration().geometry,verifier)?;
        self.with_provider_workspace_capacity(capacity)
    }
    pub(crate) fn installed(&self)->&InstalledCollectorConfigurationV3 {&self.installed}
    pub(crate) fn client_path(&self)->&Path {&self.client_path}
    pub(crate) fn observe(&self, command:&Envelope,generation:&str,activation:&str,target:&str,channel:&str)
        ->Result<(FreshObservation,Vec<u8>,Arc<crate::held_self_image::HeldSelfImage>),LabError> {
        self.installed.recheck()?;self.image.check()?;
        let c=self.installed.configuration();
        need(generation==c.geometry.generation&&activation==c.legacy.activation_id
            &&target==c.legacy.target_enrollment_sha256&&channel==c.legacy.channel_enrollment_sha256
            &&protected_client(&self.client_path)?==self.client_original,"V3 inspector request selection differs")?;
        let source=self.collector.observe(command,generation,activation,target)?;
        self.image.check()?;self.installed.recheck()?;
        need(protected_client(&self.client_path)?==self.client_original,"V3 inspector client changed")?;
        crate::held_self_image::join_peer(self.image.fact(),&c.geometry.installed_daemon_sha256,
            &c.geometry.boot_id,source.response())?;
        need(source.is_fresh(),"V3 inspector observation expired")?;
        Ok((source,self.client_original.clone(),self.image.clone()))
    }
}
fn protected_client(path:&Path)->Result<Vec<u8>,LabError> {
    #[cfg(target_os="linux")]
    { crate::root_observation::protected_config(path,16*1024).map(|(bytes,_)|bytes) }
    #[cfg(not(target_os="linux"))]
    { let _=path;Err(invalid("V3 inspector requires Linux")) }
}

/// Prospective storage inspection only: no opening, activation capture, scope
/// allocation or event evidence. It owns a Store-selected immutable snapshot.
pub struct StorageInspectionSnapshotV3 {
    command: Envelope, generation: String, policy_sha256: String,
    policy: core::PolicyDocument, status: CanonicalStorageStatusV1,
    physical_before: physical_acquisition::DatabaseCapture,
    execution_deadline: Option<Instant>,
    staged_policy: Option<core::staged::PolicyEnvelopeV5>,
}
impl StorageInspectionSnapshotV3 {
    pub fn prepare_storage_v3_inspection(&self, inspector:&ExistingHostStorageInspectorV3)
        ->Result<PreparedStorageAcquisitionV3,LabError> {
        self.physical_before.current()?;
        need(self.execution_deadline.is_none_or(|deadline|Instant::now()<deadline),
            "verified start deadline expired before collector acquisition")?;
        let installed=inspector.installed();installed.recheck()?;
        let c=installed.configuration();
        selected_policy(c,&self.command,&self.generation,&self.policy_sha256,&self.policy,&self.status.plan,self.staged_policy.as_ref())?;
        let workspace=inspector.workspace.as_ref().map(|guard|physical_acquisition::capture_workspace(guard,&c.geometry)).transpose()?;
        let (source,client,image)=inspector.observe(&self.command,&self.generation,
            &c.legacy.activation_id,&c.legacy.target_enrollment_sha256,&c.legacy.channel_enrollment_sha256)?;
        let mut prepared=prepare_selected(&self.command,&self.generation,&self.policy_sha256,&self.policy,&self.status,c,source,client,Some(image),self.staged_policy.as_ref())?;
        self.physical_before.current()?;
        if let Some(workspace)=&workspace {workspace.check(&c.geometry)?;}
        prepared.workspace=workspace;
        prepared.physical_deadline=Some(self.execution_deadline.map_or(self.physical_before.deadline(),
            |deadline|deadline.min(self.physical_before.deadline())));
        prepared.physical_before=Some(self.physical_before.clone());
        need(prepared.is_fresh(),"physical start or acquisition deadline expired")?;
        Ok(prepared)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapturedRoots {
    artifacts: String, provider_private: String, legacy_private: String,
}
impl CapturedRoots {
    fn from_status(s: &CanonicalStorageStatusV1) -> Self {
        Self {artifacts:s.artifacts.stable_identity_sha256.clone(),
            provider_private:s.provider_private.stable_identity_sha256.clone(),
            legacy_private:s.legacy_private.stable_identity_sha256.clone()}
    }
}
fn present_staged_policy<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<core::staged::PolicyEnvelopeV5>,D::Error> {
    core::staged::PolicyEnvelopeV5::deserialize(d).map(Some)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparationOriginal {
    schema_version: u32,
    profile: String,
    command: Envelope,
    generation: String,
    policy_sha256: String,
    policy: core::PolicyDocument,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="present_staged_policy")]
    staged_policy: Option<core::staged::PolicyEnvelopeV5>,
    configuration: CollectorConfigurationV3,
    canonical_plan: CanonicalStoragePlanV1,
    captured_roots: CapturedRoots,
    collector_client_json: String,
    /// Exact complete collector response, including every original. It is not
    /// an authorization merely because this historical record can be decoded.
    collector_response_json: String,
}

/// Version four carries a separate caller fact. The embedded V3 shape and
/// complete collector response are unchanged, including its unavailable field.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparationOriginalV4 {
    schema_version: u32,
    profile: String,
    storage_preparation_v3: PreparationOriginal,
    rust_caller_executable: crate::held_self_image::SelfImageFact,
}

/// Version five adds actual Store guard observations around the same collector
/// acquisition. Embedded V3/V4 bytes retain their original meaning.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparationOriginalV5 {
    schema_version:u32,
    profile:String,
    storage_preparation_v4:PreparationOriginalV4,
    physical_acquisition:physical_acquisition::Inputs,
}

#[derive(Debug, Serialize)]
pub struct StoragePreparationReportV3 {
    pub schema_version: u32,
    pub profile: &'static str,
    pub original_sha256: String,
    pub original_bytes: u64,
    pub policy_sha256: String,
    pub collector_configuration_sha256: String,
    pub attribution: canonical_acquisition::Attribution,
    pub operationally_qualified: bool,
    pub physical_capacity_reserved: bool,
    pub canonical_transition: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rust_caller_executable: Option<crate::held_self_image::SelfImageFact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_acquisition: Option<physical_acquisition::Report>,
}

/// Owns the same live observation/deadline. No proof conversion, Clone or
/// deserializer exists. The report and original are inspection data only.
pub struct PreparedStorageAcquisitionV3 {
    source: FreshObservation,
    original: Vec<u8>,
    report: StoragePreparationReportV3,
    image: Option<Arc<crate::held_self_image::HeldSelfImage>>,
    physical_before: Option<physical_acquisition::DatabaseCapture>,
    physical_deadline: Option<std::time::Instant>,
    physical_capture_interval: Option<OwnedCaptureInterval>,
    workspace: Option<physical_acquisition::WorkspaceCapture>,
}
impl PreparedStorageAcquisitionV3 {
    /// The original clock deadline plus current self-image custody, if acquired.
    pub fn is_fresh(&self) -> bool {
        self.source.is_fresh() && self.image.as_ref().is_none_or(|image| image.check().is_ok())
            && self.physical_deadline.is_none_or(|deadline|std::time::Instant::now()<deadline)
            && self.workspace.as_ref().is_none_or(|workspace|workspace.is_current())
    }
    pub fn original_bytes(&self) -> &[u8] { &self.original }
    pub fn report(&self) -> &StoragePreparationReportV3 { &self.report }
}

pub(crate) fn capture(store: &Store) -> Result<Option<CanonicalStorageStatusV1>, LabError> {
    let public = store.artifacts.partitioned_publication_status_if_installed().map_err(storage)?;
    let private = store.private_artifacts.partitioned_publication_status_if_installed().map_err(storage)?;
    if public.is_none() && private.is_none() { return Ok(None); }
    // Any partial, corrupt or incompatible new guard must refuse; never .ok().
    store.canonical_storage_status().map(Some)
}

fn selected_policy(configuration:&CollectorConfigurationV3,command:&Envelope,generation:&str,policy_sha256:&str,
    policy:&core::PolicyDocument,plan:&CanonicalStoragePlanV1,staged:Option<&core::staged::PolicyEnvelopeV5>)->Result<(),LabError> {
    if let Some(envelope)=staged {
        envelope.validate_shape()?;lab_core::validate_envelope(command)?;
        configuration.staged_policy(policy)?;
        need(record(&envelope.window_policy)?==record(policy)?&&sagrada_lab::sha256(&record(envelope)?)==policy_sha256
            &&plan.existing_host_policy_sha256==policy_sha256&&plan.generation==generation
            &&configuration.geometry.generation==generation&&plan.legacy_private.plan==configuration.legacy.storage,
            "staged physical selected policy differs")?;
        if command.command_type==core::staged::ENROLL_COMMAND {
            need(core::staged::runtime::request(command)?.policy_sha256==policy_sha256,"staged physical request differs")?;
        } else {need(command.command_type=="attempt.consume_start","staged physical command differs")?;}
        Ok(())
    } else {selected(configuration,command,generation,policy_sha256,policy,plan)}
}

fn selected(configuration: &CollectorConfigurationV3, command: &Envelope, generation: &str,
    policy_sha256: &str, policy: &core::PolicyDocument, plan: &CanonicalStoragePlanV1) -> Result<(), LabError> {
    lab_core::validate_envelope(command)?;
    lab_core::validate_digest(policy_sha256)?;
    configuration.policy(policy)?;
    need(configuration.geometry.generation == generation && plan.generation == generation
        && sagrada_lab::sha256(&record(policy)?) == policy_sha256
        && plan.existing_host_policy_sha256 == policy_sha256
        && plan.legacy_private.plan == configuration.legacy.storage,
        "V3 storage generation, policy or legacy plan differs")?;
    if command.command_type == "authority.existing_host_enroll" {
        let core::Command::Enroll(request) = core::request(command)? else {unreachable!()};
        need(request.policy_sha256 == policy_sha256, "V3 enrollment policy differs")?;
    } else {
        need(command.command_type == "attempt.consume_start", "V3 storage preparation command differs")?;
    }
    Ok(())
}

fn validate_original(o: &PreparationOriginal, raw: &[u8]) -> Result<StoragePreparationReportV3, LabError> {
    need((o.schema_version==3&&o.profile==ORIGINAL_PROFILE&&o.staged_policy.is_none())
        ||(o.schema_version==6&&o.profile=="existing_host_staged_storage_preparation_original_v6"&&o.staged_policy.is_some()),
        "V3 preparation original version differs")?;
    selected_policy(&o.configuration, &o.command, &o.generation, &o.policy_sha256, &o.policy, &o.canonical_plan,o.staged_policy.as_ref())?;
    let response: ObservedResponse = parse(o.collector_response_json.as_bytes())?;
    let client: crate::tiny_host_observer::ClientEnrollment = parse(o.collector_client_json.as_bytes())?;
    match client.schema_version {
        4 => crate::tiny_host_observer::verify_retained_v4(o.collector_response_json.as_bytes(), &client)?,
        5 => crate::tiny_host_observer::verify_retained_v5(o.collector_response_json.as_bytes(), &client)?,
        6 => crate::tiny_host_observer::verify_retained_v6(o.collector_response_json.as_bytes(), &client)?,
        _ => {} // Exact legacy version/profile allowlist below remains mandatory.
    }
    let c = &o.configuration.legacy;
    need(record(&client)? == o.collector_client_json.as_bytes()
        && sagrada_lab::sha256(o.collector_client_json.as_bytes()) == c.channel_enrollment_sha256
        && matches!(client.schema_version,2|3|4|5|6)
        && client.profile == format!("fixed_tiny_collector_client_v{}",client.schema_version)
        && response.schema_version==client.schema_version
        && client.generation == o.generation && client.boot_id == o.configuration.geometry.boot_id
        && client.activation_sha256 == c.activation_id && client.target_sha256 == c.target_enrollment_sha256
        && client.collector_configuration_sha256 == response.collector_configuration_sha256
        && client.collector_release_sha256 == c.collector_release_sha256
        && response.command_request_sha256 == request_hash(&o.command)?
        && response.activation_sha256 == c.activation_id
        && response.target_sha256 == c.target_enrollment_sha256
        && response.collector_release_sha256 == c.collector_release_sha256,
        "V3 preparation response request or selection differs")?;
    let (observation, attribution) = canonical_acquisition::inspect(&o.configuration.geometry,
        &o.canonical_plan, &response, o.collector_response_json.as_bytes())?;
    for (actual, captured) in observation.roots.iter().zip([
        &o.captured_roots.artifacts, &o.captured_roots.provider_private, &o.captured_roots.legacy_private]) {
        lab_core::validate_digest(captured)?;
        need(actual.status.stable_identity_sha256 == *captured, "V3 captured Store guard differs")?;
    }
    Ok(StoragePreparationReportV3 {schema_version:3,profile:"existing_host_storage_preparation_report_v3",
        original_sha256:sagrada_lab::sha256(raw),original_bytes:raw.len() as u64,
        policy_sha256:o.policy_sha256.clone(),
        collector_configuration_sha256:o.configuration.storage_binding()?.collector_configuration_sha256,
        attribution,operationally_qualified:false,physical_capacity_reserved:false,canonical_transition:false,
        rust_caller_executable:None,physical_acquisition:None})
}

/// Validate historical inspection bytes, not a fresh observation, trusted
/// source, resource proof or authoritative event replay. This grants nothing.
pub fn validate_storage_preparation_original_v3(bytes: &[u8]) -> Result<StoragePreparationReportV3, LabError> {
    need(!bytes.is_empty() && bytes.len() <= ORIGINAL_LIMIT, "V3 preparation original exceeds bound")?;
    let o: PreparationOriginal = parse(bytes)?;
    need(record(&o)? == bytes, "V3 preparation original is not canonical")?;
    validate_original(&o, bytes)
}

/// Historical inspection consistency only; this cannot reconstruct a held
/// executable or observation. V3 bytes keep their original version and meaning.
pub fn validate_storage_preparation_original(bytes: &[u8]) -> Result<StoragePreparationReportV3, LabError> {
    need(!bytes.is_empty() && bytes.len() <= ORIGINAL_LIMIT, "storage preparation original exceeds bound")?;
    let value = lab_core::decode_record_json(bytes)?;
    if value["schema_version"] == 3 { return validate_storage_preparation_original_v3(bytes); }
    if value["schema_version"] == 5 {
        let o:PreparationOriginalV5=serde_json::from_value(value).map_err(storage)?;
        need(o.profile=="existing_host_storage_preparation_original_v5"&&record(&o)?==bytes,
            "physical preparation original version differs")?;
        let mut report=validate_storage_preparation_original(&record(&o.storage_preparation_v4)?)?;
        let v3=&o.storage_preparation_v4.storage_preparation_v3;
        let response:ObservedResponse=parse(v3.collector_response_json.as_bytes())?;
        let client:crate::tiny_host_observer::ClientEnrollment=parse(v3.collector_client_json.as_bytes())?;
        let physical=physical_acquisition::historical(&v3.configuration.geometry,&v3.canonical_plan,
            &response,v3.collector_response_json.as_bytes(),&client,&o.storage_preparation_v4.rust_caller_executable,
            &o.physical_acquisition)?;
        report.schema_version=5;report.profile="existing_host_storage_preparation_report_v5";
        report.original_sha256=sagrada_lab::sha256(bytes);report.original_bytes=bytes.len() as u64;
        report.physical_acquisition=Some(physical);
        return Ok(report);
    }
    let o: PreparationOriginalV4 = serde_json::from_value(value).map_err(storage)?;
    need(o.schema_version == 4 && o.profile == "existing_host_storage_preparation_original_v4"
        && record(&o)? == bytes, "caller-image preparation original version differs")?;
    let old_raw = record(&o.storage_preparation_v3)?;
    let mut report = validate_original(&o.storage_preparation_v3, &old_raw)?;
    let response: ObservedResponse = parse(o.storage_preparation_v3.collector_response_json.as_bytes())?;
    let geometry = &o.storage_preparation_v3.configuration.geometry;
    crate::held_self_image::join_peer(&o.rust_caller_executable,
        &geometry.installed_daemon_sha256, &geometry.boot_id, &response)?;
    report.schema_version = 4;
    report.profile = "existing_host_storage_preparation_report_v4";
    report.original_sha256 = sagrada_lab::sha256(bytes);
    report.original_bytes = bytes.len() as u64;
    report.rust_caller_executable = Some(o.rust_caller_executable);
    Ok(report)
}

fn prepare(command: &Envelope, generation: &str, policy_sha256: &str, policy: &core::PolicyDocument,
    status: &CanonicalStorageStatusV1, config: &CollectorConfigurationV3,
    source: FreshObservation, client_original: Vec<u8>, image: Option<Arc<crate::held_self_image::HeldSelfImage>>)
    -> Result<PreparedStorageAcquisitionV3, LabError> {
    prepare_selected(command,generation,policy_sha256,policy,status,config,source,client_original,image,None)
}
fn prepare_selected(command: &Envelope, generation: &str, policy_sha256: &str, policy: &core::PolicyDocument,
    status: &CanonicalStorageStatusV1, config: &CollectorConfigurationV3,
    source: FreshObservation, client_original: Vec<u8>, image: Option<Arc<crate::held_self_image::HeldSelfImage>>, staged:Option<&core::staged::PolicyEnvelopeV5>)
    -> Result<PreparedStorageAcquisitionV3, LabError> {
    selected_policy(config, command, generation, policy_sha256, policy, &status.plan,staged)?;
    let binding = canonical_acquisition::bind(&config.geometry, &status.plan, &source)?;
    need(binding.is_fresh(), "V3 storage acquisition expired")?;
    let base = PreparationOriginal {schema_version:if staged.is_some(){6}else{3},profile:if staged.is_some(){"existing_host_staged_storage_preparation_original_v6"}else{ORIGINAL_PROFILE}.into(),
        staged_policy:staged.cloned(),
        command:command.clone(),generation:generation.into(),policy_sha256:policy_sha256.into(),policy:policy.clone(),
        configuration:config.clone(),canonical_plan:status.plan.clone(),captured_roots:CapturedRoots::from_status(status),
        collector_client_json:String::from_utf8(client_original).map_err(|_|invalid("V3 collector client text differs"))?,
        collector_response_json:String::from_utf8(source.original_bytes().to_vec())
            .map_err(|_|invalid("V3 collector original text differs"))?};
    let original = if let Some(image) = &image {
        image.check()?;
        crate::held_self_image::join_peer(image.fact(), &config.geometry.installed_daemon_sha256,
            &config.geometry.boot_id, source.response())?;
        record(&PreparationOriginalV4 {schema_version:4,profile:"existing_host_storage_preparation_original_v4".into(),
            storage_preparation_v3:base,rust_caller_executable:image.fact().clone()})?
    } else { record(&base)? };
    let report = validate_storage_preparation_original(&original)?;
    need(source.is_fresh(), "V3 storage acquisition expired during preparation")?;
    if let Some(image) = &image { image.check()?; }
    Ok(PreparedStorageAcquisitionV3 {source,original,report,image,physical_before:None,physical_deadline:None,physical_capture_interval:None,workspace:None})
}

fn acquire(command: &Envelope, generation: &str, policy_sha256: &str, policy: &core::PolicyDocument,
    status: Option<&CanonicalStorageStatusV1>, operational: &FixedOperationalVerifier,
    installed: &InstalledCollectorConfigurationV3) -> Result<PreparedStorageAcquisitionV3, LabError> {
    installed.recheck()?;
    let config = &installed.configuration;
    let status = status.ok_or_else(||invalid("V3 canonical Store selection is not installed"))?;
    selected(config, command, generation, policy_sha256, policy, &status.plan)?;
    let (source, client_original, image) = operational.observe_existing_host_storage_v3(command, generation,
        &config.legacy.activation_id, &config.legacy.target_enrollment_sha256,
        &config.legacy.channel_enrollment_sha256)?;
    installed.recheck()?;
    prepare(command,generation,policy_sha256,policy,status,config,source,client_original,Some(image))
}

impl PolicySnapshot {
    /// Fresh inspection only. Existing verify() still requires complete effects
    /// closure and continues to reject every production resource-proof profile.
    pub fn prepare_storage_v3(&self, operational: &FixedOperationalVerifier) -> Result<PreparedStorageAcquisitionV3, LabError> {
        let core::Command::Enroll(request) = core::request(&self.command)? else {
            return Err(invalid("V3 storage preparation requires enrollment"));
        };
        let bytes = self.archives.read(&request.policy_sha256).map_err(storage)?;
        let policy: core::PolicyDocument = parse(&bytes)?;
        need(record(&policy)? == bytes, "V3 retained policy is not canonical")?;
        acquire(&self.command,&self.generation,&request.policy_sha256,&policy,
            self.canonical_storage.as_ref(),operational,operational.existing_host_storage_v3()?)
    }
}
impl StartContext {
    pub(crate) fn prepare_storage_v3(&self, command: &Envelope, generation: &str,
        operational: &FixedOperationalVerifier)
        -> Result<PreparedStorageAcquisitionV3, LabError> {
        acquire(command,generation,&self.data.policy_sha256,&self.data.document,
            self.canonical_storage.as_ref(),operational,operational.existing_host_storage_v3()?)
    }
}
fn validate_start_owner(request:&ex::AttemptRequest,attempt:&ex::AttemptData,worker:&ex::WorkerData,
    current_attempt:&str,class:ex::ResourceClass)->Result<(),LabError>{
    need(attempt.attempt_id==request.attempt_id&&current_attempt==request.attempt_id
        &&class==ex::ResourceClass::Cpu&&attempt.status==ex::AttemptStatus::Dispatching
        &&attempt.worker_id.as_deref()==Some(request.worker_id.as_str())
        &&attempt.consumption_command_id.is_none()&&worker.worker_id==request.worker_id
        &&worker.active_attempt_id.as_deref()==Some(request.attempt_id.as_str()),
        "physical start capture requires the current unconsumed CPU attempt and worker")
}
impl Store {
    /// Internal before-capture for the eventual guarded start producer. Accepts
    /// an already verified selection, never caller-chosen policy/hash metadata.
    pub(crate) fn prepare_existing_host_start_physical_v3(&self,verified:&crate::execution::VerifiedExecutionCommand)
        ->Result<StorageInspectionSnapshotV3,LabError>{
        let (command,generation,artifacts,context,deadline)=verified.physical_start_selection()?;
        need(generation==self.info()?.generation&&artifacts==self.artifacts.root()
            &&context.archives.root()==self.private_archives.root(),"physical start selection belongs to another Store")?;
        let mut snapshot=self.capture_existing_host_start_physical_v3(command)?;
        let selected=core::selected(command,&SqlReader(&self.connection))?
            .ok_or_else(||invalid("physical start policy no longer selected"))?;
        need(record(&selected.0)?==record(&context.policy)?&&record(&selected.1)?==record(&context.data)?
            &&Instant::now()<deadline,"physical start verified policy changed or expired")?;
        snapshot.execution_deadline=Some(deadline);
        Ok(snapshot)
    }
    pub(crate) fn prepare_staged_existing_host_start_physical_v3(&self,verified:&crate::execution::VerifiedExecutionCommand)
        ->Result<StorageInspectionSnapshotV3,LabError>{
        let (command,generation,artifacts,deadline)=verified.staged_physical_start_selection()?;
        need(generation==self.info()?.generation&&artifacts==self.artifacts.root()&&Instant::now()<deadline,
            "staged physical verified selection belongs to another Store or expired")?;
        let selected=self.select_staged_existing_host_start(command)?.ok_or_else(||invalid("staged physical start policy missing"))?;
        selected.recheck(self)?;
        let mut snapshot=self.capture_existing_host_start_physical_v3(command)?;
        need(snapshot.staged_policy.as_ref()==Some(selected.policy())&&snapshot.policy_sha256==selected.policy_hash(),
            "staged physical current policy changed")?;
        need(Instant::now()<deadline,"staged physical deadline expired during capture")?;
        snapshot.execution_deadline=Some(deadline);Ok(snapshot)
    }
    fn capture_existing_host_start_physical_v3(&self,command:&Envelope)->Result<StorageInspectionSnapshotV3,LabError>{
        lab_core::validate_envelope(command)?;
        let ex::Command::ConsumeStart(request)=ex::request(command)? else {
            return Err(invalid("physical start capture requires consume_start"));
        };
        need(self.receipt(&command.command_id)?.is_none(),"physical start already has a retained outcome")?;
        let info=self.info()?;
        need(command.expected_head.as_ref().is_none_or(|h|h==&info.head),"physical start expected head changed")?;
        for (key,version) in &command.preconditions {
            need(self.entity(key)?.map_or(0,|e|e.version)==*version,"physical start precondition changed")?;
        }
        need(command.preconditions.contains_key(&format!("attempt:{}",request.attempt_id)),
            "physical start attempt precondition missing")?;
        let reader=SqlReader(&self.connection);
        let (_,attempt)=ex::attempt(&reader,&request.attempt_id)?;
        let (_,execution)=ex::execution(&reader,&attempt.execution_id)?;
        let worker=self.entity(&format!("worker:{}",request.worker_id))?
            .ok_or_else(||invalid("physical start claimed worker missing"))?;
        let worker:ex::WorkerData=serde_json::from_value(worker.data).map_err(storage)?;
        validate_start_owner(&request,&attempt,&worker,&execution.current_attempt_id,execution.resource_class)?;
        let (policy_sha256,policy,staged_policy)=if let Some(selected)=self.select_staged_existing_host_start(command)? {
            selected.recheck(self)?;
            (selected.policy_hash().to_owned(),selected.policy().window_policy.clone(),Some(selected.policy().clone()))
        } else {
            let (_,data)=core::selected(command,&reader)?.ok_or_else(||invalid("physical start requires active selected policy"))?;
            (data.policy_sha256,data.document,None)
        };
        let status=capture(self)?.ok_or_else(||invalid("physical start canonical Store selection missing"))?;
        need(status.plan.existing_host_policy_sha256==policy_sha256,"physical start canonical policy differs")?;
        let bytes=self.private_archives.read(&policy_sha256).map_err(storage)?;
        let expected=if let Some(envelope)=&staged_policy{record(envelope)?}else{record(&policy)?};
        need(expected==bytes&&sagrada_lab::sha256(&bytes)==policy_sha256,"physical start archived policy differs")?;
        let physical_before=physical_acquisition::capture(self)?;
        Ok(StorageInspectionSnapshotV3 {command:command.clone(),generation:info.generation,
            policy_sha256,policy,status,physical_before,execution_deadline:None,staged_policy})
    }
    pub fn prepare_existing_host_storage_inspection_v3(&self, command:&Envelope)
        ->Result<StorageInspectionSnapshotV3,LabError> {
        lab_core::validate_envelope(command)?;
        let request=if command.command_type==core::staged::ENROLL_COMMAND {core::staged::runtime::request(command)?}
        else {let core::Command::Enroll(request)=core::request(command)? else {return Err(invalid("storage inspection requires prospective enrollment"));};request};
        let info=self.info()?;
        need(command.expected_head.as_ref().is_none_or(|h|h==&info.head),"storage inspection expected head changed")?;
        for (key,version) in &command.preconditions {
            need(self.entity(key)?.map_or(0,|e|e.version)==*version,"storage inspection precondition changed")?;
        }
        let status=capture(self)?.ok_or_else(||invalid("V3 canonical Store selection is not installed"))?;
        need(status.plan.existing_host_policy_sha256==request.policy_sha256,
            "storage inspection canonical policy differs")?;
        let bytes=self.private_archives.read(&request.policy_sha256).map_err(storage)?;
        let (policy,staged_policy)=if command.command_type==core::staged::ENROLL_COMMAND {
            let envelope:core::staged::PolicyEnvelopeV5=parse(&bytes)?;envelope.validate_shape()?;
            need(record(&envelope)?==bytes,"staged physical policy encoding differs")?;
            (envelope.window_policy.clone(),Some(envelope))
        } else {(parse::<core::PolicyDocument>(&bytes)?,None)};
        need((staged_policy.is_some()||record(&policy)?==bytes)&&sagrada_lab::sha256(&bytes)==request.policy_sha256,
            "storage inspection policy identity differs")?;
        let physical_before=physical_acquisition::capture(self)?;
        Ok(StorageInspectionSnapshotV3 {command:command.clone(),generation:info.generation,
            policy_sha256:request.policy_sha256,policy,status,physical_before,execution_deadline:None,staged_policy})
    }
    /// Finish under the same Store writer lock used to capture the snapshot.
    /// Read-only guard status is sampled again; no checkpoint, publication or
    /// authority transition occurs. The original acquisition deadline survives.
    pub fn finalize_storage_physical_inspection(&self, mut prepared:PreparedStorageAcquisitionV3)
        ->Result<PreparedStorageAcquisitionV3,LabError> {
        need(prepared.is_fresh(),"physical preparation expired before Store finalization")?;
        let before=prepared.physical_before.take().ok_or_else(||invalid("physical preparation has no Store capture"))?;
        let image=prepared.image.as_ref().ok_or_else(||invalid("physical preparation has no held caller image"))?;
        image.check()?;
        let v4:PreparationOriginalV4=parse(&prepared.original)?;
        let v3=&v4.storage_preparation_v3;
        let current=match v3.command.command_type.as_str() {
            "authority.existing_host_enroll"|core::staged::ENROLL_COMMAND=>self.prepare_existing_host_storage_inspection_v3(&v3.command)?,
            "attempt.consume_start"=>self.capture_existing_host_start_physical_v3(&v3.command)?,
            _=>return Err(invalid("physical finalization command differs")),
        };
        need(current.generation==v3.generation&&current.policy_sha256==v3.policy_sha256
            &&record(&current.status.plan)?==record(&v3.canonical_plan)?
            &&record(&CapturedRoots::from_status(&current.status))?==record(&v3.captured_roots)?,
            "physical Store selection changed after acquisition")?;
        let client:crate::tiny_host_observer::ClientEnrollment=parse(v3.collector_client_json.as_bytes())?;
        let (inputs,_)=physical_acquisition::live(&v3.configuration.geometry,&v3.canonical_plan,
            &prepared.source,&client,image.fact(),&before,&current.physical_before,prepared.workspace.as_ref())?;
        let original=record(&PreparationOriginalV5 {schema_version:5,
            profile:"existing_host_storage_preparation_original_v5".into(),storage_preparation_v4:v4,
            physical_acquisition:inputs})?;
        // Only this successful live Store join can retain the typed capture
        // interval. Historical Inputs cannot populate this owned field.
        let interval=OwnedCaptureInterval {
            before_unix_seconds:before.observed_at_unix_seconds(),
            after_unix_seconds:current.physical_before.observed_at_unix_seconds(),
        };
        need(interval.before_unix_seconds<=interval.after_unix_seconds,
            "physical capture clock moved backward")?;
        let capture_deadline=before.deadline().min(current.physical_before.deadline());
        prepared.physical_deadline=Some(prepared.physical_deadline
            .ok_or_else(||invalid("physical preparation lacks original capture deadline"))?
            .min(capture_deadline));
        prepared.physical_capture_interval=Some(interval);
        prepared.report=validate_storage_preparation_original(&original)?;
        prepared.original=original;
        need(prepared.is_fresh(),"physical preparation expired during Store finalization")?;
        Ok(prepared)
    }
    /// Bounded Preparation custody may consume its installed publication counters.
    /// No policy enrollment, canonical event, financial authority or verifier is
    /// created. Canonical guards must already select these bytes.
    pub fn stage_existing_host_policy_v3(&self, bytes: &[u8], installed: &InstalledCollectorConfigurationV3)
        -> Result<String, LabError> {
        installed.recheck()?;
        let policy: core::PolicyDocument = parse(bytes)?;
        need(record(&policy)? == bytes, "V3 policy is not canonical")?;
        let config = &installed.configuration;
        config.policy(&policy)?;
        let status = capture(self)?.ok_or_else(||invalid("V3 canonical Store selection is not installed"))?;
        need(status.plan.existing_host_policy_sha256 == sagrada_lab::sha256(bytes)
            && status.plan.generation == config.geometry.generation
            && status.plan.artifacts == config.geometry.artifacts.allocation
            && status.plan.provider_private == config.geometry.provider_private.allocation
            && status.plan.legacy_private.identity == config.geometry.legacy_private.allocation.identity
            && status.plan.legacy_private.plan == config.legacy.storage,
            "V3 staging differs from captured Store selection")?;
        Ok(put(&self.private_archives,bytes)?.sha256)
    }
}

#[cfg(test)]
#[path = "storage_v3_tests.rs"]
pub(crate) mod tests;

// Owned selection remains separate from production effect proof and admission.
struct OwnedCaptureInterval {before_unix_seconds:u64,after_unix_seconds:u64}
#[path="storage_window_selection.rs"]
mod storage_window_selection;
pub(crate) use storage_window_selection::OwnedWindowSelection;

#[cfg(all(test, target_os="linux", target_arch="x86_64"))]
#[path="storage_owned_window_linux_tests.rs"]
mod owned_window_linux_tests;

#[cfg(test)]
#[path="storage_start_physical_tests.rs"]
mod storage_start_physical_tests;

#[cfg(all(test,target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_fixture_physics.rs"]
mod staged_fixture_physics;

#[cfg(all(test,target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_fixture_channel.rs"]
mod staged_fixture_channel;

#[cfg(all(test,target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_fixture_mount.rs"]
mod staged_fixture_mount;

#[cfg(all(test,target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_transport_linux_tests.rs"]
mod staged_transport_linux_tests;

#[cfg(all(test,target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_lifecycle_assertions.rs"]
mod staged_lifecycle_assertions;

#[cfg(all(test,target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_fixture_setup.rs"]
mod staged_fixture_setup;

#[cfg(all(test,feature="activation-test-fixtures",target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_lifecycle_linux_tests.rs"]
mod staged_lifecycle_linux_tests;

#[cfg(all(test,feature="activation-test-fixtures",target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_http_support.rs"]
mod staged_http_support;
#[cfg(all(test,feature="activation-test-fixtures",target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_http_linux_tests.rs"]
mod staged_http_linux_tests;

#[cfg(all(test,feature="activation-test-fixtures",target_os="linux",target_arch="x86_64"))]
#[path="storage_staged_paid_fixture.rs"]
mod staged_paid_fixture;
