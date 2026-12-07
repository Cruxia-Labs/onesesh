//! Fixed, administrator-enrolled operational proof boundary. Ordinary upload
//! and callback APIs cannot manufacture a commit-capable activation proof.
//! Linux retirement is independently verifiable; actual imported liability and
//! target mapping remains unsupported until its fixed source predicates qualify.
use crate::retired_source_checker::{
    ExpectedBindings, FixedRetiredSourceChecker, FreshObservation,
};
use crate::{request_hash, storage, SqlReader, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{activation as core, Entity, Envelope, LabError, StateReader};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[cfg(feature = "activation-test-fixtures")]
#[path = "activation_paired_fixture.rs"]
mod paired_fixture;

const FIXTURE: &str = "test_fixture_only_v1";
const LINUX: &str = "fixed_linux_retirement_v1";
const LINUX_CHECKER: &str = "fixed_linux_retirement_checker_v1";
pub const REPLACEMENT_OLMO: &str = "lightsail_replacement_olmo_activation_v1";
pub const REPLACEMENT_ROLE: &str = "lightsail_replacement_olmo_role_start_v1";
use crate::replacement_fence_wire::{Verified as ReplacementAccess, Window as ReplacementWindow};
const MAX_CONTROL: usize = 1024 * 1024;
pub(crate) mod calibration_target;
pub(crate) mod calibration_operating;
#[path = "activation_production.rs"]
mod production;
pub use production::fixed_mixed_archive::verify_archived_mixed_tiny_sources;
#[path = "activation_mixed_preflight.rs"]
mod mixed_preflight;
#[path = "activation_paired_target.rs"]
mod paired_target;
#[path = "activation_committed.rs"]
mod committed;
pub use committed::{CommittedPairedActivation,VerifiedCommittedPairedActivation};
pub(crate) use paired_target::PairedTargetCustody;
pub use mixed_preflight::{CollectorInspection, MixedHostInspection, MixedTargetCheck, MixedTargetPreflight};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FilePin {
    pub path: PathBuf,
    pub sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryIdentity {
    pub path: PathBuf,
    pub device: u64,
    pub inode: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TargetEnrollment {
    pub capability_id: String,
    pub adapter_config: FilePin,
    pub work_root: DirectoryIdentity,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub schema_version: u32,
    pub profile: String,
    pub handoff_id: String,
    pub source_records_sha256: String,
    pub targets: Vec<TargetEnrollment>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PythonProfile {
    pub executable: PathBuf,
    pub executable_sha256: String,
    pub source_root: PathBuf,
    pub source_hashes: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub profile: String,
    pub document: FilePin,
    pub enrollment: FilePin,
    pub retirement_plan: FilePin,
    pub retirement_receipt: FilePin,
    pub retirement_completion: FilePin,
    pub capture_root: PathBuf,
    pub work_root: PathBuf,
    #[serde(default)]
    pub python: Option<PythonProfile>,
    #[serde(default)]
    pub fixture_access: Option<FilePin>,
    #[serde(default)]
    pub checker_client: Option<FilePin>,
    #[serde(default)]
    pub production_provenance: BTreeMap<String, FilePin>,
    #[serde(default)]
    pub target_layout: Option<FilePin>,
    #[serde(default)]
    pub host_collector_client: Option<FilePin>,
}

#[derive(Clone)]
pub struct FixedOperationalVerifier {
    config: Config,
    config_pin: FilePin,
    replacement_store: Option<Arc<BoundReplacementStore>>,
    checker: Option<Arc<FixedRetiredSourceChecker>>,
    host_collector: Option<Arc<crate::tiny_host_observer::FixedTinyCollector>>,
    existing_host_storage_v3: Option<Arc<crate::existing_host::ExistingHostStorageInspectorV3>>,
}
struct BoundReplacementStore {
    anchor: crate::replacement_store_anchor::StoreAnchor,
    manager_input: Vec<u8>,
}
pub enum ActivationAdmission {
    Retained(crate::Receipt),
    Pending(ActivationSnapshot),
}
pub struct ActivationSnapshot {
    command: Envelope,
    /// A replacement may revoke its predecessor only after freshly checking
    /// that the selected successor can still attest access to the same source.
    gpu_revoke_successor: Option<String>,
    generation: String,
    opening: lab_core::handoff::HandoffData,
    source_records: Vec<Entity>,
    public: ArtifactStore,
    private: ArtifactStore,
    archives: ArchiveStore,
}
pub struct VerifiedActivationCommand {
    command: Envelope,
    generation: String,
    private_root: PathBuf,
    archive_root: PathBuf,
    committed: CommitEvidence,
    current_access: Option<CurrentAccessObservation>,
    replacement_access: Option<ReplacementAccess>,
}
pub(crate) struct CommitEvidence {
    pub(crate) evidence: core::Evidence,
    pub(crate) origin_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    schema_version: u32,
    profile: String,
    command: Envelope,
    generation: String,
    opening_sha256: String,
    source_records_sha256: String,
    references: BTreeMap<String, core::PrivateRef>,
    evidence: core::Evidence,
}
/// A fresh current-fence and exact sender binding. No public constructor and no
/// serialization/recovery constructor. It can be used only for the request hash
/// and Store generation which the fixed verifier actually inspected.
pub(crate) struct FreshStartProof {
    pub(crate) request_hash: String,
    pub(crate) generation: String,
    pub(crate) activation: core::ActiveBinding,
    pub(crate) sender_config_sha256: String,
    pub(crate) expires: Instant,
    pub(crate) current_access: Option<CurrentAccessObservation>,
    pub(crate) role_access: Option<crate::replacement_fence_wire::Verified>,
}

/// An explicit verified current-access action. No public constructor,
/// serialization, Clone, or conversion into activation or execution authority.
pub struct CurrentAccessObservation {
    observation: FreshObservation,
    fence: core::FenceBinding,
    request_hash: String,
    generation: String,
    activation_sha256: String,
}
impl CurrentAccessObservation {
    pub fn fence(&self) -> &core::FenceBinding {
        &self.fence
    }
    pub fn response_sha256(&self) -> &str {
        self.observation.response_sha256()
    }
    pub fn is_fresh(&self) -> bool {
        self.observation.is_fresh()
    }
    pub fn activation_sha256(&self) -> &str {
        &self.activation_sha256
    }
    pub(crate) fn expires_at(&self) -> Instant {
        self.observation.expires_at()
    }
    pub(crate) fn matches(&self, command: &Envelope, generation: &str) -> Result<(), LabError> {
        need(
            self.request_hash == request_hash(command)?
                && self.generation == generation
                && self.is_fresh(),
            "current access is expired or belongs to another command",
        )
    }
}
fn validate_config(config: &Config) -> Result<(), LabError> {
    match (config.schema_version, config.profile.as_str()) {
        (1, FIXTURE) => {
            need(
                cfg!(feature = "activation-test-fixtures"),
                "fixture activation is absent from production build",
            )?;
            need(
                config.python.is_none()
                    && config.fixture_access.is_some()
                    && config.checker_client.is_none()
                    && config.host_collector_client.is_none(),
                "fixture verifier fields differ",
            )
        }
        (1, LINUX) => need(
            config.python.is_some()
                && config.fixture_access.is_none()
                && config.checker_client.is_none()
                && config.host_collector_client.is_none(),
            "legacy Linux verifier fields differ",
        ),
        (2, LINUX_CHECKER) => need(
            config.python.is_none()
                && config.fixture_access.is_none()
                && config.checker_client.is_some(),
            "fixed checker verifier fields differ",
        ),
        (3, REPLACEMENT_OLMO) | (4, REPLACEMENT_ROLE) => need(config.python.is_none() && config.fixture_access.is_none()
            && config.checker_client.is_none() && config.host_collector_client.is_none()
            && config.target_layout.is_some(), "replacement verifier fields differ"),
        _ => Err(invalid("unsupported operational verifier profile")),
    }
}
fn selected_account_matches(release: &Value, route: &str, account: &str) -> bool {
    release
        .get("account_references")
        .and_then(Value::as_object)
        .is_some_and(|accounts| accounts.get(route).and_then(Value::as_str) == Some(account))
}
fn linux_binding(
    expected: &ExpectedBindings,
    doc: &core::ActivationDocument,
    controls: &BTreeMap<String, Vec<u8>>,
) -> Result<core::FenceBinding, LabError> {
    need(
        doc.provenance_profile == LINUX
            && core::document_id(doc)? == expected.activation_sha256
            && doc.enrollment_sha256 == expected.enrollment_sha256
            && doc.target_generation == expected.target_generation
            && doc.target_release_sha256 == expected.target_release_sha256
            && doc.verifier_sha256 == expected.checker_release_sha256
            && doc.retirement_plan_sha256 == expected.retirement_plan_sha256
            && doc.retirement_receipt_sha256 == expected.retirement_receipt_sha256
            && doc.retirement_completion_sha256 == expected.retirement_completion_sha256,
        "checker enrollment differs from exact activation document",
    )?;
    for (name, digest) in [
        ("document", &expected.activation_sha256),
        ("enrollment", &expected.enrollment_sha256),
        ("retirement_plan", &expected.retirement_plan_sha256),
        ("retirement_receipt", &expected.retirement_receipt_sha256),
        (
            "retirement_completion",
            &expected.retirement_completion_sha256,
        ),
    ] {
        need(
            controls.get(name).is_some_and(|b| hash(b) == *digest),
            "checker control digest differs",
        )?;
    }
    let receipt = lab_core::decode_record_json(&controls["retirement_receipt"])?;
    need(
        receipt.get("profile") == Some(&json!("legacy_source_retirement_v1"))
            && receipt.get("plan_sha256") == Some(&json!(doc.retirement_plan_sha256))
            && receipt.get("capture_manifest_sha256") == Some(&json!(doc.capture_manifest_sha256))
            && receipt.get("target_generation") == Some(&json!(doc.target_generation))
            && receipt.get("target_release_sha256") == Some(&json!(doc.target_release_sha256))
            && receipt.get("boot_id") == Some(&json!(expected.boot_id))
            && receipt.get("fence_fingerprint")
                == Some(&json!(expected.source_fence_fingerprint_sha256)),
        "checker retirement attribution differs",
    )?;
    Ok(core::FenceBinding {
        retirement_plan_sha256: doc.retirement_plan_sha256.clone(),
        source_fence_fingerprint_sha256: expected.source_fence_fingerprint_sha256.clone(),
        boot_id: expected.boot_id.clone(),
        target_generation: doc.target_generation.clone(),
        target_release_sha256: doc.target_release_sha256.clone(),
    })
}

fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn need(b: bool, s: &str) -> Result<(), LabError> {
    if b {
        Ok(())
    } else {
        Err(invalid(s))
    }
}
fn hash(b: &[u8]) -> String {
    sagrada_lab::sha256(b)
}
fn record<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn parse<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, LabError> {
    serde_json::from_value(lab_core::decode_record_json(b)?)
        .map_err(|_| invalid("operational control fields differ"))
}
fn paths(path: &Path) -> Result<(), LabError> {
    need(path.is_absolute(), "absolute operational path required")?;
    let mut at = PathBuf::from("/");
    for c in path.components().skip(1) {
        let std::path::Component::Normal(part) = c else {
            return Err(invalid("normalized operational path required"));
        };
        at.push(part);
        let m = fs::symlink_metadata(&at).map_err(|_| invalid("operational path unavailable"))?;
        need(
            !m.file_type().is_symlink(),
            "operational path contains symlink",
        )?;
    }
    Ok(())
}
fn regular(path: &Path, max: usize, private: bool) -> Result<Vec<u8>, LabError> {
    paths(path)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| invalid("operational file unavailable"))?;
    let before = f.metadata().map_err(storage)?;
    need(
        before.is_file() && before.nlink() == 1 && before.len() <= max as u64,
        "invalid operational file",
    )?;
    if private {
        need(
            before.uid() == unsafe { libc::geteuid() }
                && matches!(before.mode() & 0o7777, 0o400 | 0o600),
            "owner-private operational file required",
        )?;
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut f)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(storage)?;
    let after = f.metadata().map_err(storage)?;
    let named = fs::symlink_metadata(path).map_err(storage)?;
    need(
        bytes.len() <= max
            && before.len() == bytes.len() as u64
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && named.dev() == after.dev()
            && named.ino() == after.ino()
            && named.mode() == after.mode(),
        "operational file changed",
    )?;
    Ok(bytes)
}
pub(crate) fn pinned(pin: &FilePin, max: usize) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&pin.sha256)?;
    let b = regular(&pin.path, max, true)?;
    need(hash(&b) == pin.sha256, "operational file digest differs")?;
    Ok(b)
}
fn directory(path: &Path) -> Result<DirectoryIdentity, LabError> {
    paths(path)?;
    let m = fs::symlink_metadata(path).map_err(storage)?;
    need(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o7777 == 0o700,
        "private operational directory required",
    )?;
    Ok(DirectoryIdentity {
        path: path.into(),
        device: m.dev(),
        inode: m.ino(),
    })
}
pub fn source_records_sha256(records: &[Entity]) -> Result<String, LabError> {
    Ok(hash(&record(records)?))
}
pub fn target_sha256(target: &TargetEnrollment) -> Result<String, LabError> {
    Ok(hash(&record(target)?))
}

impl FixedOperationalVerifier {
    pub fn load(path: &Path) -> Result<Self, LabError> {
        Self::load_selected(path, None)
    }
    /// The old local checker cannot supply the source proof for this profile.
    /// Fresh replacement evidence is required by the selected Store operation.
    #[cfg(target_os="linux")]
    pub fn load_olmo_replacement(path:&Path)->Result<Self,LabError>{Self::load_selected(path,Some(REPLACEMENT_OLMO))}
    #[cfg(target_os="linux")]
    pub fn load_olmo_role_replacement(path:&Path)->Result<Self,LabError>{Self::load_selected(path,Some(REPLACEMENT_ROLE))}
    fn load_selected(path:&Path,replacement:Option<&str>)->Result<Self,LabError>{
        let bytes = regular(path, MAX_CONTROL, true)?;
        let config: Config = parse(&bytes)?;
        validate_config(&config)?;
        need(match replacement {Some(s)=>config.profile==s,None=>!matches!(config.profile.as_str(),REPLACEMENT_OLMO|REPLACEMENT_ROLE)},
            "unexpected source verifier selection")?;
        let checker = config
            .checker_client
            .as_ref()
            .map(|pin| FixedRetiredSourceChecker::load(&pin.path, &pin.sha256).map(Arc::new))
            .transpose()?;
        let host_collector = config.host_collector_client.as_ref()
            .map(|pin| crate::tiny_host_observer::FixedTinyCollector::load(&pin.path, &pin.sha256).map(Arc::new))
            .transpose()?;
        directory(&config.work_root)?;
        directory(&config.capture_root)?;
        let this = Self {
            checker,
            host_collector,
            existing_host_storage_v3: None,
            replacement_store: None,
            config,
            config_pin: FilePin {
                path: path.into(),
                sha256: hash(&bytes),
            },
        };
        this.controls()?;
        Ok(this)
    }
    fn controls(&self) -> Result<BTreeMap<String, Vec<u8>>, LabError> {
        pinned(&self.config_pin, MAX_CONTROL)?;
        let mut out = BTreeMap::new();
        for (name, pin) in [
            ("document", &self.config.document),
            ("enrollment", &self.config.enrollment),
            ("retirement_plan", &self.config.retirement_plan),
            ("retirement_receipt", &self.config.retirement_receipt),
            ("retirement_completion", &self.config.retirement_completion),
        ] {
            out.insert(name.into(), pinned(pin, MAX_CONTROL)?);
        }
        Ok(out)
    }
    pub(crate) fn workspace_layout_pin(&self) -> Result<FilePin, LabError> {
        self.controls()?;
        self.config.target_layout.clone().ok_or_else(||invalid("workspace namespace layout is absent"))
    }
    pub fn document_sha256(&self) -> &str {
        &self.config.document.sha256
    }
    /// Digest of the exact configuration read by this verifier.
    pub fn configuration_sha256(&self) -> &str {
        &self.config_pin.sha256
    }
    pub fn profile(&self) -> &str {
        &self.config.profile
    }
    #[cfg(target_os = "linux")]
    pub fn bind_replacement_store(mut self, store: &crate::Store, manager_input: &[u8],
        manager_sha: &str) -> Result<Self, LabError> {
        need(matches!(self.profile(), REPLACEMENT_OLMO | REPLACEMENT_ROLE)
            && self.replacement_store.is_none() && manager_input.len() <= MAX_CONTROL
            && hash(manager_input) == manager_sha, "replacement manager selection differs")?;
        let manager = lab_core::decode_record_json(manager_input)?;
        need(manager["storage"].is_object(), "manager disk enrollment absent")?;
        if self.profile() == REPLACEMENT_OLMO {
            need(parse::<FilePin>(&record(&manager["operational_verifier"])?)? == self.config_pin,
                "replacement manager selected another operational verifier")?;
        }
        self.replacement_store = Some(Arc::new(BoundReplacementStore {
            anchor: store.observed_replacement_store()?,
            manager_input: manager_input.to_vec(),
        }));
        Ok(self)
    }
    /// Explicit protected storage selection only. This adds no verifier or
    /// operational grant; production existing-host proof remains unavailable.
    pub fn with_existing_host_storage_v3(self,
        installed: crate::existing_host::InstalledCollectorConfigurationV3) -> Result<Self, LabError> {
        let path=self.config.host_collector_client.as_ref()
            .ok_or_else(||invalid("V3 storage collector channel is absent"))?.path.clone();
        let inspector=Arc::new(crate::existing_host::ExistingHostStorageInspectorV3::from_installed(installed,&path)?);
        self.with_existing_host_inspector_v3(inspector)
    }
    pub fn with_existing_host_inspector_v3(mut self,
        inspector: Arc<crate::existing_host::ExistingHostStorageInspectorV3>) -> Result<Self, LabError> {
        need(self.existing_host_storage_v3.is_none(), "V3 storage selection already attached")?;
        let installed=inspector.installed();
        installed.recheck()?;
        let configuration = installed.configuration();
        let controls = self.controls()?;
        let document: core::ActivationDocument = parse(&controls["document"])?;
        core::validate_document(&document)?;
        let enrollment: Enrollment = parse(&controls["enrollment"])?;
        let c = &configuration.legacy;
        need(self.config.profile == LINUX_CHECKER && self.host_collector.is_some()
            && self.config.host_collector_client.as_ref().is_some_and(|p|p.sha256 == c.channel_enrollment_sha256
                && p.path == inspector.client_path())
            && core::document_id(&document)? == c.activation_id
            && document.target_generation == configuration.geometry.generation
            && document.handoff_id == c.handoff_id
            && hash(&controls["enrollment"]) == document.enrollment_sha256
            && enrollment.targets.iter().any(|t|target_sha256(t).ok().as_ref() == Some(&c.target_enrollment_sha256)
                && document.capabilities.iter().any(|cap|cap.id() == t.capability_id && cap.target() == c.target_enrollment_sha256)),
            "V3 storage selection differs from operational collector")?;
        self.existing_host_storage_v3 = Some(inspector);
        Ok(self)
    }
    pub fn has_existing_host_storage_v3(&self) -> bool { self.existing_host_storage_v3.is_some() }
    pub(crate) fn existing_host_storage_v3(&self)
        -> Result<&crate::existing_host::InstalledCollectorConfigurationV3, LabError> {
        self.existing_host_storage_v3.as_ref().map(|i|i.installed())
            .ok_or_else(||invalid("V3 storage selection is not configured"))
    }
    pub(crate) fn observe_existing_host_storage_v3(&self, command: &Envelope, generation: &str,
        activation: &str, target: &str, channel: &str)
        -> Result<(crate::tiny_host_observer::FreshObservation, Vec<u8>,
            Arc<crate::held_self_image::HeldSelfImage>), LabError> {
        let inspector=self.existing_host_storage_v3.as_ref()
            .ok_or_else(||invalid("V3 storage inspector is absent"))?;
        let controls = self.controls()?;
        let document: core::ActivationDocument = parse(&controls["document"])?;
        core::validate_document(&document)?;
        let enrollment: Enrollment = parse(&controls["enrollment"])?;
        need(core::document_id(&document)? == activation && document.target_generation == generation
            && hash(&controls["enrollment"]) == document.enrollment_sha256
            && enrollment.targets.iter().any(|t|target_sha256(t).ok().as_deref() == Some(target)
                && document.capabilities.iter().any(|cap|cap.id() == t.capability_id && cap.target() == target)),
            "V3 storage request differs from selected operational target")?;
        let pin = self.config.host_collector_client.as_ref()
            .ok_or_else(||invalid("V3 storage collector channel is absent"))?;
        need(pin.sha256 == channel, "V3 storage collector channel differs")?;
        need(pin.path == inspector.client_path(), "V3 collector client path differs")?;
        let observed = inspector.observe(command,generation,activation,target,channel)?;
        self.controls()?;
        Ok(observed)
    }
    /// Current source proof for the selected administrative owner control.
    /// This authenticates no registry sender, cost policy or external effect.
    pub(crate) fn observe_administrative_control(
        &self,
        command: &Envelope,
        generation: &str,
        active: &core::ActivationData,
    ) -> Result<CurrentAccessObservation, LabError> {
        need(self.config.profile == LINUX_CHECKER
            && command.command_type == "lab.pause"
            && command.payload == json!({"paused":false}),
            "administrative resume requires the selected current-source checker")?;
        let before = self.controls()?;
        let document: core::ActivationDocument = parse(&before["document"])?;
        core::validate_document(&document)?;
        need(document == active.document
            && core::document_id(&document)? == active.activation_id
            && self.document_sha256() == active.activation_id
            && document.target_generation == generation,
            "administrative control activation differs")?;
        let observation = self.observe_linux_access(command, &document)?;
        observation.matches(command, generation)?;
        need(observation.fence == active.fence && self.controls()? == before,
            "administrative current-source fence changed")?;
        Ok(observation)
    }

    /// The private request type is constructed only after the Store captured
    /// administrative ownership and the typed registry verifier checked its
    /// actual selected evidence. This grants no sender or cost capability.
    pub(crate) fn observe_administrative_registry(
        &self, request: &crate::admin_registry_execution::RegistrySourceRequest,
        active: &core::ActivationData,
    ) -> Result<CurrentAccessObservation, LabError> {
        let command=request.command(); let generation=request.generation();
        need(self.config.profile == LINUX_CHECKER,
            "registry requires the selected current-source checker")?;
        let before=self.controls()?;
        let document:core::ActivationDocument=parse(&before["document"])?;
        core::validate_document(&document)?;
        need(document == active.document && core::document_id(&document)? == active.activation_id
            && self.document_sha256() == active.activation_id && document.target_generation == generation,
            "registry activation differs")?;
        let observed=self.observe_linux_access(command,&document)?;
        observed.matches(command,generation)?;
        need(observed.fence == active.fence && self.controls()? == before,
            "registry current-source fence changed")?;
        Ok(observed)
    }

    /// Retained original bytes only. They cannot recreate freshness or a permit.
    pub(crate) fn administrative_control_originals(
        &self,
        observed: &CurrentAccessObservation,
    ) -> Result<(Vec<u8>, Vec<u8>), LabError> {
        let pin = self.config.checker_client.as_ref()
            .ok_or_else(|| invalid("administrative checker source absent"))?;
        observed.observation.administrative_originals(&pin.sha256, &observed.request_hash)
    }
    fn current_fence(
        &self,
        doc: &core::ActivationDocument,
    ) -> Result<core::FenceBinding, LabError> {
        if self.config.profile == FIXTURE {
            need(
                cfg!(feature = "activation-test-fixtures") && doc.provenance_profile == FIXTURE,
                "fixture proof cannot attest Linux retirement",
            )?;
            let f: core::FenceBinding = parse(&pinned(
                self.config
                    .fixture_access
                    .as_ref()
                    .ok_or_else(|| invalid("fixture access missing"))?,
                MAX_CONTROL,
            )?)?;
            need(
                f.retirement_plan_sha256 == doc.retirement_plan_sha256
                    && f.target_generation == doc.target_generation
                    && f.target_release_sha256 == doc.target_release_sha256,
                "fixture access attribution differs",
            )?;
            return Ok(f);
        }
        // This closed source probe may attest current retired access. It does
        // not turn unsupported external liability/target mapping into authority.
        self.inspect_linux_access(doc)
    }
    fn inspect_linux_access(
        &self,
        doc: &core::ActivationDocument,
    ) -> Result<core::FenceBinding, LabError> {
        let controls = self.controls()?;
        need(
            doc.provenance_profile == LINUX && self.config.profile == LINUX,
            "retirement profile differs",
        )?;
        let receipt = lab_core::decode_record_json(&controls["retirement_receipt"])?;
        need(
            receipt.get("profile") == Some(&json!("legacy_source_retirement_v1"))
                && receipt.get("plan_sha256") == Some(&json!(doc.retirement_plan_sha256))
                && receipt.get("capture_manifest_sha256")
                    == Some(&json!(doc.capture_manifest_sha256))
                && receipt.get("target_generation") == Some(&json!(doc.target_generation))
                && receipt.get("target_release_sha256") == Some(&json!(doc.target_release_sha256)),
            "retained retirement attribution differs",
        )?;
        // The qualified Python inspector needs root and rejects the legacy UID.
        // Do not run an HTTP daemon as root or pretend a JSON digest is a live
        // access observation. A fixed broker for the distinct target UID is a
        // separately required installation boundary, not an arbitrary callback.
        Err(LabError::Conflict("retirement origin retained; fixed privileged current-access broker and actual liability mapping are not yet qualified".into()))
    }
    fn observe_linux_access(
        &self,
        command: &Envelope,
        doc: &core::ActivationDocument,
    ) -> Result<CurrentAccessObservation, LabError> {
        need(
            self.config.profile == LINUX_CHECKER && self.config.schema_version == 2,
            "fixed checker configuration required",
        )?;
        let checker = self
            .checker
            .as_ref()
            .ok_or_else(|| invalid("fixed checker unavailable"))?;
        let before = self.controls()?;
        let fence = linux_binding(checker.expected(), doc, &before)?;
        let request = request_hash(command)?;
        let observation = checker.observe(&request)?;
        need(
            self.controls()? == before,
            "operational controls changed during current observation",
        )?;
        need(
            observation.is_fresh(),
            "current observation expired during control validation",
        )?;
        Ok(CurrentAccessObservation {
            observation,
            fence,
            request_hash: request,
            generation: doc.target_generation.clone(),
            activation_sha256: core::document_id(doc)?,
        })
    }
    fn target(
        &self,
        doc: &core::ActivationDocument,
        enrollment: &Enrollment,
        id: &str,
    ) -> Result<(TargetEnrollment, Vec<u8>), LabError> {
        let target = enrollment
            .targets
            .iter()
            .find(|t| t.capability_id == id)
            .ok_or_else(|| invalid("target enrollment missing"))?;
        let capability = doc
            .capabilities
            .iter()
            .find(|c| c.id() == id)
            .ok_or_else(|| invalid("capability missing"))?;
        need(
            target_sha256(target)? == capability.target(),
            "target enrollment identity differs",
        )?;
        need(
            directory(&target.work_root.path)? == target.work_root,
            "worker target directory changed",
        )?;
        #[cfg(feature = "activation-test-fixtures")]
        if self.config.profile == FIXTURE && doc.provenance_profile == FIXTURE
            && matches!(capability, core::Capability::Tiny { evaluation_release_sha256: Some(_), .. })
        {
            // Separate inert fixture path; production refusal below stays intact.
            need(target.adapter_config.path != Path::new(crate::tiny_release::FIXED_SENDER_PATH)
                && target.adapter_config.path != Path::new(crate::tiny_release::MIXED_SENDER_PATH),
                "paired fixture cannot read a production sender path")?;
            let raw = pinned(&target.adapter_config, MAX_CONTROL)?;
            paired_fixture::validate(&self.config.profile, &doc.provenance_profile,
                doc.schema_version, &doc.profile, capability, target, &raw)?;
            return Ok((target.clone(), raw));
        }
        if production::uses_staged_mixed_target(doc) && matches!(capability,core::Capability::Tiny{..}) {
            // Separate explicit profile; production_shape stays the final
            // qualified-release gate. Legacy paired documents never enter.
            return production::qualified_staged_target(self,doc,enrollment,id);
        }
        need(!matches!(capability, core::Capability::Tiny { evaluation_release_sha256: Some(_), .. })
            && target.adapter_config.path != Path::new(crate::tiny_release::MIXED_SENDER_PATH),
            "mixed host activation requires a separately qualified target")?;
        let bytes = if target.adapter_config.path == Path::new(crate::tiny_release::FIXED_SENDER_PATH) {
            need(self.config.profile == LINUX_CHECKER && doc.provenance_profile == LINUX
                && matches!(capability, core::Capability::Tiny { .. }),
                "fixed host enrollment requires the production Tiny verifier")?;
            let (raw, config) = crate::tiny_release::FixedSenderConfig::load(&target.adapter_config.path)?;
            need(config.profile == crate::tiny_release::FIXED_V2
                && hash(&raw) == target.adapter_config.sha256, "fixed host enrollment or sender pin differs")?;
            raw
        } else {
            pinned(&target.adapter_config, MAX_CONTROL)?
        };
        let value = lab_core::decode_record_json(&bytes)?;
        need(value.get("profile").and_then(Value::as_str) != Some(crate::tiny_release::MIXED_SENDER_PROFILE),
            "mixed host sender cannot use legacy target enrollment")?;
        if matches!(value.get("profile").and_then(Value::as_str), Some(crate::tiny_release::FIXED_V2 | "fixed_host_tiny_sender_v1")) {
            need(target.adapter_config.path == Path::new(crate::tiny_release::FIXED_SENDER_PATH),
                "fixed host sender path differs")?;
        }
        need(
            value.get("work_root").and_then(Value::as_str) == target.work_root.path.to_str(),
            "adapter target path differs",
        )?;
        if let core::Capability::Olmo { campaign,.. } = capability {
            olmo_target_is_public(value["schema"].as_str(), value.get("public_inspector_marker_input").is_some())?;
            need(doc.profile == core::OLMO_PROFILE && matches!(self.config.profile.as_str(),LINUX_CHECKER|REPLACEMENT_OLMO|REPLACEMENT_ROLE)
                && value["campaign"] == serde_json::to_value(campaign).map_err(storage)?,
                "OLMo target header or independently selected campaign differs")?;
            return Ok((target.clone(),bytes));
        }
        let release = value
            .get("release")
            .ok_or_else(|| invalid("adapter release missing"))?;
        let expected = match capability {
            core::Capability::CatechismCalibration { .. } => {
                return Err(invalid("calibration requires its qualified dedicated sender target verifier"));
            }
            core::Capability::Olmo { .. } => return Err(invalid("OLMo subject must use its dedicated target verifier")),
            core::Capability::Provider {
                adapter_release_sha256,
                ..
            }
            | core::Capability::Tiny {
                adapter_release_sha256,
                ..
            } => adapter_release_sha256,
        };
        need(
            release.get("release_sha256").and_then(Value::as_str) == Some(expected.as_str()),
            "configured adapter release differs",
        )?;
        if let core::Capability::Provider {
            account_reference,
            route,
            ..
        } = capability
        {
            if doc.provenance_profile == FIXTURE {
                need(
                    value
                        .get("credentials")
                        .is_none_or(|v| v.as_object().is_some_and(|m| m.is_empty()))
                        && value.get("fixture_file").and_then(Value::as_str).is_some()
                        && release.get("schema_version") == Some(&json!(1)),
                    "fixture capability cannot enroll live credentials",
                )?;
            } else {
                need(
                    selected_account_matches(release, route, account_reference),
                    "live account enrollment differs",
                )?;
            }
        }
        Ok((target.clone(), bytes))
    }
    pub(crate) fn start_proof(
        &self,
        command: &Envelope,
        generation: &str,
        bound: &core::AdmittedEffect,
        data: &core::ActivationData,
        sender_sha: &str,
    ) -> Result<FreshStartProof, LabError> {
        need(!matches!(self.config.profile.as_str(),REPLACEMENT_OLMO|REPLACEMENT_ROLE),
            "replacement campaign needs its dedicated role proof")?;
        need(
            data.activation_id == bound.activation.activation_id,
            "operational activation differs",
        )?;
        let controls = self.controls()?;
        let d: core::ActivationDocument = parse(&controls["document"])?;
        let e: Enrollment = parse(&controls["enrollment"])?;
        need(
            d == data.document && core::document_id(&d)? == self.config.document.sha256,
            "configured activation differs",
        )?;
        if matches!(&bound.effect.effect, core::Effect::CatechismCalibration { .. }) {
            return Err(invalid("calibration cannot start via a legacy sender proof"));
        } else if let core::Effect::AdminRegistry { .. } = &bound.effect.effect {
            return Err(invalid(
                "administrative registry start requires the qualified typed source bridge",
            ));
        } else if let core::Effect::Olmo {role,..} = &bound.effect.effect {
            let [core::Capability::Olmo {capability_id,campaign,target_enrollment_sha256}] = d.capabilities.as_slice()
                else {return Err(invalid("OLMo start requires a dedicated campaign activation"))};
            need(d.profile == core::OLMO_PROFILE && self.config.profile == LINUX_CHECKER
                && capability_id == &bound.activation.capability_id
                && target_enrollment_sha256 == &bound.activation.target_enrollment_sha256
                && campaign.stages.get(role).is_some_and(|stage|stage.sender_release_sha256==sender_sha),
                "Fresh OLMo sender is outside the enrolled role and target")?;
            production::verify_start_target(self,&d,&e,capability_id)?;
        } else if let core::Effect::Provisioning { instrument, .. } = &bound.effect.effect {
            lab_core::reserved_paid::validate_instrument(instrument)?;
            need(sender_sha == instrument.purpose.sender_config_sha256
                && bound.activation.target_enrollment_sha256 == instrument.purpose.enrollment_id,
                "provisioning fixed sender differs from paid enrollment")?;
            // Source retirement/fence stays original. This does not qualify an
            // SDK sender or manufacture a provider tariff upper bound.
        } else if let core::Effect::SandboxTiny { transport, .. } = &bound.effect.effect {
            lab_core::remote::validate_sandbox_instrument(transport)?;
            need(
                bound.activation.target_enrollment_sha256 == transport.target.deployment_sha256
                    && sender_sha == transport.target.sender_config_sha256,
                "Sandbox source proof differs from the separately enrolled target",
            )?;
            // This verifier supplies the unchanged current retirement/source
            // fence. The Sandbox loader supplies its distinct actual sender,
            // SDK/account/resource/custody qualification; local Tiny enrollment
            // is not being represented as a remote target.
        } else {
            let (target, _) = self.target(&d, &e, &bound.activation.capability_id)?;
            if self.config.profile == LINUX_CHECKER {
                production::verify_start_target(self, &d, &e, &bound.activation.capability_id)?;
            }
            need(
                target.adapter_config.sha256 == sender_sha,
                "actual sender configuration differs from activated target",
            )?;
        }
        let current_access = if self.config.profile == LINUX_CHECKER {
            Some(self.observe_linux_access(command, &d)?)
        } else {
            None
        };
        let (fence, expires) = match &current_access {
            Some(observed) => {
                observed.matches(command, generation)?;
                (observed.fence.clone(), observed.expires_at())
            }
            None => (
                self.current_fence(&d)?,
                Instant::now() + Duration::from_secs(30),
            ),
        };
        need(fence == data.fence, "current source fence changed")?;
        Ok(FreshStartProof {
            role_access: None,
            request_hash: request_hash(command)?,
            generation: generation.into(),
            activation: bound.activation.clone(),
            sender_config_sha256: sender_sha.into(),
            expires,
            current_access,
        })
    }
    #[cfg(target_os="linux")]
    pub(crate) fn role_start_proof(&self,c:&Envelope,generation:&str,b:&core::AdmittedEffect,
        data:&core::ActivationData,witness:crate::replacement_storage::cloud_fence::RoleStartWitness)
        ->Result<(FreshStartProof,lab_core::olmo::RoleSourceUse),LabError>{
        need(c.command_type=="attempt.consume_start","replacement role start command required")?;
        self.role_effect_proof(c,generation,b,data,witness)
    }
    #[cfg(target_os="linux")]
    pub(crate) fn role_bootstrap_proof(&self,c:&Envelope,generation:&str,b:&core::AdmittedEffect,
        data:&core::ActivationData,witness:crate::replacement_storage::cloud_fence::RoleStartWitness)
        ->Result<(FreshStartProof,lab_core::olmo::RoleSourceUse),LabError>{
        need(c.command_type=="remote_sandbox.bootstrap_consume" && witness.data.role.numerical(),
            "replacement numerical stdin command required")?;
        self.role_effect_proof(c,generation,b,data,witness)
    }
    #[cfg(target_os="linux")]
    fn role_effect_proof(&self,c:&Envelope,generation:&str,b:&core::AdmittedEffect,
        data:&core::ActivationData,witness:crate::replacement_storage::cloud_fence::RoleStartWitness)
        ->Result<(FreshStartProof,lab_core::olmo::RoleSourceUse),LabError>{
        need(self.profile()==REPLACEMENT_ROLE && data.activation_id==b.activation.activation_id
            ,"dedicated replacement role verifier required")?;
        let access=witness.observation;
        access.check(c)?;
        let window=access.selected_window()?;
        let selected=self.controls()?;
        let d:core::ActivationDocument=parse(&selected["document"])?;
        let e:Enrollment=parse(&selected["enrollment"])?;
        need(d==data.document && core::document_id(&d)?==self.config.document.sha256
            && window.schema=="olmo-replacement-role-window/1" && window.generation==generation
            && window.original_fence==data.fence && window.activation_sha256==data.activation_id
            && window.activation_sha256==witness.data.activation_sha256,
            "replacement role source or current activation differs")?;
        let [core::Capability::Olmo{capability_id,target_enrollment_sha256,campaign}]=d.capabilities.as_slice()
            else{return Err(invalid("one active OLMo capability required"))};
        need(matches!(b.effect.effect,core::Effect::Olmo{role,..} if role==witness.data.role)
            && target_enrollment_sha256==&b.activation.target_enrollment_sha256 && capability_id==&b.activation.capability_id
            && campaign.stages.contains_key(&witness.data.role) && witness.selected_sender==witness.data.sender_release_sha256,
            "incorrect role or sender deployment")?;
        production::check_role_store(self, &window)?;
        production::verify_start_target(self,&d,&e,capability_id)?;
        access.check(c)?;
        let proof=FreshStartProof{request_hash:request_hash(c)?,generation:generation.to_owned(),activation:b.activation.clone(),
            sender_config_sha256:witness.data.sender_release_sha256.clone(),expires:access.expires(),current_access:None,role_access:Some(access)};
        Ok((proof,witness.data))
    }
}

fn olmo_target_is_public(schema: Option<&str>, has_marker: bool) -> Result<bool, LabError> {
    match (schema, has_marker) {
        (Some("olmo-three-update-target/1"), false) => Ok(false),
        (Some("olmo-three-update-target/2"), true) => Ok(true),
        _ => Err(invalid("OLMo target version and marker enrollment differ")),
    }
}

#[cfg(test)]
#[test]
fn olmo_public_inspector_target_header_matches_its_originals() {
    assert!(!olmo_target_is_public(Some("olmo-three-update-target/1"), false).unwrap());
    assert!(olmo_target_is_public(Some("olmo-three-update-target/2"), true).unwrap());
    assert!(olmo_target_is_public(Some("olmo-three-update-target/1"), true).is_err());
    assert!(olmo_target_is_public(Some("olmo-three-update-target/2"), false).is_err());
    assert!(olmo_target_is_public(Some("olmo-three-update-target/3"), true).is_err());
}

impl ActivationSnapshot {
    fn matches_opening(&self, doc: &core::ActivationDocument) -> Result<bool, LabError> {
        Ok(doc.handoff_id == self.opening.handoff_id
            && doc.source_authority_sha256 == self.opening.document.source_authority_sha256
            && doc.target_generation == self.generation
            && doc.target_generation == self.opening.document.target_generation
            && doc.target_store_identity_sha256 == self.opening.document.target_store_identity_sha256
            && doc.target_release_sha256 == self.opening.document.target_release_sha256
            && doc.budget_id == self.opening.document.budget_id
            && doc.obligation_mapping_sha256 == source_records_sha256(&self.source_records)?)
    }
    /// Explicit verification action on a prepared activation snapshot. It
    /// performs no authority commit and offers no conversion into one.
    pub fn observe_current_access(
        &self,
        verifier: &FixedOperationalVerifier,
    ) -> Result<CurrentAccessObservation, LabError> {
        let core::Command::Activate(request) = core::request(&self.command)? else {
            return Err(invalid(
                "current observation requires an activation snapshot",
            ));
        };
        self.observe_selected_access(verifier, &request.activation_sha256)
    }
    fn observe_selected_access(
        &self, verifier: &FixedOperationalVerifier, selected: &str,
    ) -> Result<CurrentAccessObservation, LabError> {
        need(
            selected == verifier.document_sha256(),
            "activation is not enrolled",
        )?;
        let controls = verifier.controls()?;
        let doc: core::ActivationDocument = parse(&controls["document"])?;
        core::validate_document(&doc)?;
        need(
            core::document_id(&doc)? == selected
                && self.matches_opening(&doc)?,
            "current observation opening or source records differ",
        )?;
        let receipt = lab_core::decode_record_json(&controls["retirement_receipt"])?;
        need(
            receipt.get("source_database_sha256")
                == Some(&json!(self.opening.document.source_original_sha256))
                && receipt.get("source_logical_sha256")
                    == Some(&json!(self.opening.document.source_logical_sha256))
                && receipt.get("source_event_head")
                    == Some(&json!(self.opening.document.source_head))
                && receipt.get("source_event_count")
                    == Some(&json!(self.opening.document.source_sequence)),
            "retirement refers to another original opening",
        )?;
        let enrollment: Enrollment = parse(&controls["enrollment"])?;
        need(
            enrollment.schema_version == 1
                && enrollment.profile == "linux_operational_enrollment_v1"
                && enrollment.handoff_id == doc.handoff_id
                && enrollment.source_records_sha256 == doc.obligation_mapping_sha256
                && enrollment.targets.len() == doc.capabilities.len(),
            "current observation target enrollment differs",
        )?;
        let mut ids = BTreeSet::new();
        for target in &enrollment.targets {
            need(
                ids.insert(&target.capability_id),
                "duplicate target enrollment",
            )?;
            verifier.target(&doc, &enrollment, &target.capability_id)?;
        }
        let observed = verifier.observe_linux_access(&self.command, &doc)?;
        need(
            verifier.controls()? == controls,
            "current observation controls changed",
        )?;
        observed.matches(&self.command, &self.generation)?;
        Ok(observed)
    }
    pub fn verify(
        self,
        verifier: &FixedOperationalVerifier,
    ) -> Result<VerifiedActivationCommand, LabError> {
        need(!matches!(verifier.profile(),REPLACEMENT_OLMO|REPLACEMENT_ROLE),"replacement source proof required")?;
        if let Some(id) = self.gpu_revoke_successor.as_deref() {
            let observation = self.observe_selected_access(verifier, id)?;
            let mut verified = self.verify_inner(None,None)?;
            observation.matches(&verified.command, &verified.generation)?;
            verified.current_access = Some(observation);
            return Ok(verified);
        }
        self.verify_inner(Some(verifier),None)
    }
    #[cfg(target_os="linux")]
    pub fn verify_replacement(self,verifier:&FixedOperationalVerifier,access:ReplacementAccess)->Result<VerifiedActivationCommand,LabError>{
        need(verifier.profile()==REPLACEMENT_OLMO,"wrong replacement verifier")?;
        access.check(&self.command)?;
        let window=access.selected_window()?;
        need(window.activation_sha256==verifier.document_sha256() && window.generation==self.generation,
            "replacement source proof belongs to another activation")?;
        match core::request(&self.command)? {
            core::Command::Revoke(_) => {
                need(self.gpu_revoke_successor.as_ref()==Some(&window.activation_sha256),
                    "replacement source proof is not selected for this revoke")?;
                production::preflight_replacement(&self,verifier,&window)?;
                self.verify_inner(None,Some(access))
            }
            core::Command::Activate(p) if p.activation_sha256==window.activation_sha256 =>
                production::verify_selected(self,verifier,Some(access)),
            _=>Err(invalid("replacement verifier covers only OLMo activation and its preceding revocation")),
        }
    }
    pub fn requires_successor_observation(&self) -> bool {
        self.gpu_revoke_successor.is_some()
    }
    pub fn verify_control(self) -> Result<VerifiedActivationCommand, LabError> {
        need(!self.requires_successor_observation(), "GPU successor source-fence observation required before revocation")?;
        self.verify_inner(None,None)
    }
    fn verify_inner(
        self,
        selected: Option<&FixedOperationalVerifier>,
        replacement: Option<ReplacementAccess>,
    ) -> Result<VerifiedActivationCommand, LabError> {
        if matches!(core::request(&self.command)?, core::Command::Activate(_))
            && selected.is_some_and(|v| v.config.profile == LINUX_CHECKER)
        {
            return production::verify(self, selected.unwrap());
        }
        let controls = if matches!(core::request(&self.command)?, core::Command::Activate(_)) {
            selected
                .ok_or_else(|| invalid("fixed operational verifier required"))?
                .controls()?
        } else {
            BTreeMap::new()
        };
        let source_sha = source_records_sha256(&self.source_records)?;
        let mut refs = BTreeMap::new();
        let evidence = match core::request(&self.command)? {
            core::Command::Activate(p) => {
                let verifier =
                    selected.ok_or_else(|| invalid("fixed operational verifier required"))?;
                need(
                    p.activation_sha256 == verifier.document_sha256(),
                    "activation digest is not administrator-enrolled",
                )?;
                let doc: core::ActivationDocument = parse(&controls["document"])?;
                core::validate_document(&doc)?;
                let enrollment: Enrollment = parse(&controls["enrollment"])?;
                let verifier_sha = hash(&record(
                    &json!({"schema_version":1,"profile":verifier.config.profile,"target_release_sha256":doc.target_release_sha256,"python":verifier.config.python}),
                )?);
                need(
                    doc.verifier_sha256 == verifier_sha,
                    "fixed verifier identity differs",
                )?;
                need(
                    doc.handoff_id == self.opening.handoff_id
                        && doc.source_authority_sha256
                            == self.opening.document.source_authority_sha256
                        && doc.target_generation == self.generation
                        && doc.retirement_plan_sha256 == hash(&controls["retirement_plan"])
                        && doc.retirement_receipt_sha256 == hash(&controls["retirement_receipt"])
                        && doc.retirement_completion_sha256
                            == hash(&controls["retirement_completion"])
                        && doc.enrollment_sha256 == hash(&controls["enrollment"])
                        && doc.obligation_mapping_sha256 == source_sha,
                    "activation enrolled source or proof differs",
                )?;
                need(
                    enrollment.schema_version == 1
                        && enrollment.handoff_id == self.opening.handoff_id
                        && enrollment.source_records_sha256 == source_sha
                        && enrollment.targets.len() == doc.capabilities.len(),
                    "enrollment omits imported source or target",
                )?;
                let mut targets = BTreeSet::new();
                for t in &enrollment.targets {
                    need(
                        targets.insert(&t.capability_id),
                        "duplicate enrolled target",
                    )?;
                    let (_, bytes) = verifier.target(&doc, &enrollment, &t.capability_id)?;
                    let r = self.archives.put(&bytes).map_err(storage)?;
                    refs.insert(
                        format!("target_{}", t.capability_id),
                        core::PrivateRef {
                            sha256: r.sha256,
                            size_bytes: r.bytes,
                        },
                    );
                }
                let fence = verifier.current_fence(&doc)?;
                if verifier.config.profile == LINUX {
                    // Current retirement can be checked now, but fixed actual
                    // cost/target predicates are a separate pending integration.
                    return Err(LabError::Conflict("Linux retirement checked; actual imported liability and target mapping profile is not yet qualified".into()));
                }
                need(
                    enrollment.profile == "test_fixture_operational_enrollment_v1"
                        && doc.provenance_profile == FIXTURE
                        && cfg!(feature = "activation-test-fixtures"),
                    "fixture provenance differs",
                )?;
                fixture_joins(&controls, &doc, &fence, &self.opening)?;
                for (name, bytes) in &controls {
                    let r = self.archives.put(bytes).map_err(storage)?;
                    refs.insert(
                        name.clone(),
                        core::PrivateRef {
                            sha256: r.sha256,
                            size_bytes: r.bytes,
                        },
                    );
                }
                let inventory = inventory(&self.opening, &self.archives)?;
                need(
                    hash(&inventory.0) == doc.custody_index_sha256,
                    "custody inventory differs from original audit",
                )?;
                let manifest = regular(
                    &verifier.config.capture_root.join("capture.manifest.json"),
                    MAX_CONTROL,
                    true,
                )?;
                need(
                    hash(&manifest) == doc.capture_manifest_sha256,
                    "captured source manifest differs",
                )?;
                let m: Value = lab_core::decode_record_json(&manifest)?;
                need(
                    m.get("profile") == Some(&json!("test_fixture_capture_v1"))
                        && m.get("source_database_sha256")
                            == Some(&json!(self.opening.document.source_original_sha256))
                        && m.get("inventory_sha256") == Some(&json!(doc.custody_index_sha256)),
                    "fixture capture does not bind original source inventory",
                )?;
                let r = self.archives.put(&manifest).map_err(storage)?;
                refs.insert(
                    "capture_manifest".into(),
                    core::PrivateRef {
                        sha256: r.sha256,
                        size_bytes: r.bytes,
                    },
                );
                for item in inventory.1 {
                    let b = regular(
                        &verifier
                            .config
                            .capture_root
                            .join("artifacts")
                            .join(&item.sha256),
                        128 * 1024 * 1024,
                        true,
                    )?;
                    need(
                        hash(&b) == item.sha256 && b.len() as u64 == item.size_bytes,
                        "captured registered artifact missing or corrupt",
                    )?;
                    let r = self.archives.put(&b).map_err(storage)?;
                    refs.insert(
                        format!("legacy_{}", item.sha256),
                        core::PrivateRef {
                            sha256: r.sha256,
                            size_bytes: r.bytes,
                        },
                    );
                }
                core::Evidence::Activate {
                    document: doc,
                    fence,
                    origin_sha256: String::new(),
                    private_objects: vec![],
                }
            }
            core::Command::Revoke(p) => {
                let bytes = self
                    .private
                    .read(&p.reason_sha256)
                    .or_else(|_| self.public.read(&p.reason_sha256))
                    .map_err(storage)?;
                self.private.put(&bytes).map_err(storage)?;
                need(
                    !bytes.is_empty() && bytes.len() <= MAX_CONTROL,
                    "bounded private revocation reason required",
                )?;
                refs.insert(
                    "reason".into(),
                    core::PrivateRef {
                        sha256: p.reason_sha256.clone(),
                        size_bytes: bytes.len() as u64,
                    },
                );
                core::Evidence::Revoke {
                    reason_sha256: p.reason_sha256,
                    size_bytes: bytes.len() as u64,
                    origin_sha256: String::new(),
                    private_objects: vec![],
                }
            }
            core::Command::Observe(p) => {
                let imported = self
                    .source_records
                    .iter()
                    .find(|e| e.key == format!("imported_obligation:{}", p.imported_id))
                    .ok_or_else(|| invalid("original imported owner unavailable"))?
                    .clone();
                // Read the original private archive, not a reconstructed legacy
                // Runtime. It is retained evidence, never a fresh remote read.
                for (name, sha) in [
                    ("original", &self.opening.document.source_original_sha256),
                    ("audit", &self.opening.document.source_audit_sha256),
                ] {
                    let b = self.archives.read(sha).map_err(storage)?;
                    refs.insert(
                        name.into(),
                        core::PrivateRef {
                            sha256: sha.clone(),
                            size_bytes: b.len() as u64,
                        },
                    );
                }
                let closure = retained_receipts(
                    &self.opening,
                    &imported,
                    &p.source_attempt_id,
                    &self.archives,
                    selected.map(|v| v.config.capture_root.as_path()),
                )?;
                for (name, body) in closure {
                    let r = self.archives.put(&body).map_err(storage)?;
                    refs.insert(
                        name,
                        core::PrivateRef {
                            sha256: r.sha256,
                            size_bytes: r.bytes,
                        },
                    );
                }
                core::Evidence::Observe {
                    imported,
                    original_attempt_id: p.source_attempt_id,
                    origin_sha256: String::new(),
                    private_objects: vec![],
                }
            }
        };
        if let Some(access)=&replacement {
            need(matches!(&evidence,core::Evidence::Revoke {..}),"replacement control must revoke the selected predecessor")?;
            production::retain_replacement(&self.archives,&mut refs,access)?;
            access.check(&self.command)?;
        }
        let origin = Origin {
            schema_version: 1,
            profile: if replacement.is_some(){REPLACEMENT_OLMO.into()} else if matches!(&evidence, core::Evidence::Activate { .. }) {
                selected
                    .ok_or_else(|| invalid("verifier missing"))?
                    .config
                    .profile
                    .clone()
            } else {
                "retained_imported_control_v1".into()
            },
            command: self.command.clone(),
            generation: self.generation.clone(),
            opening_sha256: self.opening.handoff_id.clone(),
            source_records_sha256: source_sha,
            references: refs,
            evidence,
        };
        let raw = record(&origin)?;
        let saved = self.private.put(&raw).map_err(storage)?;
        let evidence = final_evidence(&origin, &saved.sha256, raw.len() as u64)?;
        Ok(VerifiedActivationCommand {
            command: self.command,
            generation: self.generation,
            private_root: self.private.root().into(),
            archive_root: self.archives.root().into(),
            committed: CommitEvidence {
                evidence,
                origin_sha256: saved.sha256,
            },
            current_access: None,
            replacement_access: replacement,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryItem {
    sha256: String,
    size_bytes: u64,
    #[serde(rename = "media_type")]
    _media_type: String,
    #[serde(rename = "visibility")]
    _visibility: String,
    #[serde(rename = "purpose")]
    _purpose: String,
}
fn inventory(
    opening: &lab_core::handoff::HandoffData,
    archives: &ArchiveStore,
) -> Result<(Vec<u8>, Vec<InventoryItem>), LabError> {
    use serde_json::value::RawValue;
    let bytes = archives
        .read(&opening.document.source_audit_sha256)
        .map_err(storage)?;
    let top: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(&bytes).map_err(storage)?;
    let object: BTreeMap<String, Box<RawValue>> = serde_json::from_str(
        top.get("artifacts")
            .ok_or_else(|| invalid("original artifact inventory missing"))?
            .get(),
    )
    .map_err(storage)?;
    let raw = object
        .get("inventory")
        .ok_or_else(|| invalid("original inventory missing"))?
        .get()
        .as_bytes()
        .to_vec();
    let expected: String = serde_json::from_str(
        object
            .get("inventory_sha256")
            .ok_or_else(|| invalid("original inventory hash missing"))?
            .get(),
    )
    .map_err(storage)?;
    need(
        hash(&raw) == expected,
        "original inventory codec identity differs",
    )?;
    let rows: Vec<InventoryItem> = serde_json::from_slice(&raw).map_err(storage)?;
    need(
        rows.len() <= 4096
            && rows
                .iter()
                .try_fold(0u64, |s, r| s.checked_add(r.size_bytes))
                .is_some_and(|n| n <= 512 * 1024 * 1024),
        "original inventory exceeds bounded custody",
    )?;
    Ok((raw, rows))
}
fn retained_receipts(
    opening: &lab_core::handoff::HandoffData,
    imported: &Entity,
    attempt_id: &str,
    archives: &ArchiveStore,
    capture: Option<&Path>,
) -> Result<BTreeMap<String, Vec<u8>>, LabError> {
    let source: lab_core::handoff::ImportedObligationData =
        serde_json::from_value(imported.data.clone()).map_err(storage)?;
    let attempt = source
        .source
        .attempts
        .iter()
        .find(|a| a.source_attempt_id == attempt_id)
        .ok_or_else(|| invalid("original attempt absent"))?;
    let original = archives
        .read(&opening.document.source_export_sha256)
        .map_err(storage)?;
    need(
        original.len() > 20 && original[18..20] == [1, 1],
        "original derivative is not independent DELETE snapshot",
    )?;
    let path = archives.root().join(&opening.document.source_export_sha256);
    // The immutable derivative was fully checked by the original handoff; this
    // connection is read-only and never opens the canonical legacy path.
    let connection = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(storage)?;
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(storage)?;
    let owner: String = connection
        .query_row(
            "SELECT execution_id FROM attempts WHERE id=?1",
            [attempt_id],
            |r| r.get(0),
        )
        .map_err(storage)?;
    need(
        owner == source.source.source_execution_id,
        "original receipt attempt owner differs",
    )?;
    let mut statement=connection.prepare("SELECT id,status,receipt,artifacts,fingerprint,accepted,anomaly,actual_cost_nano_usd FROM outcomes WHERE attempt_id=?1 ORDER BY id LIMIT 1025").map_err(storage)?;
    let rows = statement
        .query_map([attempt_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<i64>>(7)?,
            ))
        })
        .map_err(storage)?;
    let mut kept = Vec::new();
    let mut ids = Vec::new();
    let mut assets = BTreeSet::new();
    for row in rows {
        let (id, status, receipt, artifacts, fingerprint, accepted, anomaly, cost) =
            row.map_err(storage)?;
        need(
            kept.len() < 1024
                && receipt.len() <= 16 * 1024 * 1024
                && artifacts.len() <= MAX_CONTROL,
            "selected receipt closure exceeds bound",
        )?;
        let refs: Vec<String> = serde_json::from_str(&artifacts).map_err(storage)?;
        for sha in refs {
            lab_core::validate_digest(&sha)?;
            assets.insert(sha);
        }
        ids.push(id.clone());
        kept.push(json!({"id":id,"status":status,"receipt_json":receipt,"artifacts_json":artifacts,"fingerprint":fingerprint,"accepted":accepted,"anomaly":anomaly,"actual_cost_nano_usd":cost}));
    }
    need(
        hash(&record(&ids)?) == attempt.receipt_inventory_sha256,
        "selected original receipt inventory differs",
    )?;
    let (_, inventory) = inventory(opening, archives)?;
    let index: BTreeMap<_, _> = inventory
        .into_iter()
        .map(|i| (i.sha256.clone(), i))
        .collect();
    let mut out = BTreeMap::new();
    out.insert("selected_original_receipts".into(),record(&json!({"schema_version":1,"profile":"retained_legacy_receipt_closure_v1","source_export_sha256":opening.document.source_export_sha256,"imported_id":source.imported_id,"source_attempt_id":attempt_id,"receipt_inventory_sha256":attempt.receipt_inventory_sha256,"outcomes":kept}))?);
    for sha in assets {
        let item = index
            .get(&sha)
            .ok_or_else(|| invalid("selected original asset not registered"))?;
        let body = match archives.read(&sha) {
            Ok(b) => b,
            Err(_) => regular(
                &capture
                    .ok_or_else(|| invalid("selected original asset custody missing"))?
                    .join("artifacts")
                    .join(&sha),
                128 * 1024 * 1024,
                true,
            )?,
        };
        need(
            hash(&body) == sha && body.len() as u64 == item.size_bytes,
            "selected original asset custody differs",
        )?;
        out.insert(format!("selected_asset_{sha}"), body);
    }
    drop(statement);
    drop(connection);
    need(
        archives
            .read(&opening.document.source_export_sha256)
            .map_err(storage)?
            == original,
        "original derivative changed during selected receipt read",
    )?;
    Ok(out)
}
fn fixture_joins(
    controls: &BTreeMap<String, Vec<u8>>,
    doc: &core::ActivationDocument,
    fence: &core::FenceBinding,
    opening: &lab_core::handoff::HandoffData,
) -> Result<(), LabError> {
    let plan = lab_core::decode_record_json(&controls["retirement_plan"])?;
    need(
        plan == json!({"schema_version":1,"profile":"test_fixture_retirement_plan_v1","source_authority_sha256":doc.source_authority_sha256,"target_generation":doc.target_generation,"target_release_sha256":doc.target_release_sha256}),
        "fixture plan differs",
    )?;
    let receipt = lab_core::decode_record_json(&controls["retirement_receipt"])?;
    need(
        receipt
            == json!({"schema_version":1,"profile":"test_fixture_retirement_v1","plan_sha256":doc.retirement_plan_sha256,"capture_manifest_sha256":doc.capture_manifest_sha256,"source_database_sha256":opening.document.source_original_sha256,"source_logical_sha256":opening.document.source_logical_sha256,"source_event_head":opening.document.source_head,"source_event_count":opening.document.source_sequence,"fence":fence}),
        "fixture retirement receipt differs",
    )?;
    let terminal = lab_core::decode_record_json(&controls["retirement_completion"])?;
    need(
        terminal
            == json!({"schema_version":1,"profile":"test_fixture_retirement_completion_v1","retirement_receipt_sha256":doc.retirement_receipt_sha256,"terminal":"completed","exit_code":0}),
        "fixture retirement outer completion differs",
    )
}
fn final_evidence(origin: &Origin, sha: &str, size: u64) -> Result<core::Evidence, LabError> {
    let mut refs: BTreeMap<String, u64> = origin
        .references
        .values()
        .map(|r| (r.sha256.clone(), r.size_bytes))
        .collect();
    refs.insert(sha.into(), size);
    let objects: Vec<_> = refs
        .into_iter()
        .map(|(sha256, size_bytes)| core::PrivateRef { sha256, size_bytes })
        .collect();
    Ok(match &origin.evidence {
        core::Evidence::Activate {
            document, fence, ..
        } => core::Evidence::Activate {
            document: document.clone(),
            fence: fence.clone(),
            origin_sha256: sha.into(),
            private_objects: objects,
        },
        core::Evidence::Revoke {
            reason_sha256,
            size_bytes,
            ..
        } => core::Evidence::Revoke {
            reason_sha256: reason_sha256.clone(),
            size_bytes: *size_bytes,
            origin_sha256: sha.into(),
            private_objects: objects,
        },
        core::Evidence::Observe {
            imported,
            original_attempt_id,
            ..
        } => core::Evidence::Observe {
            imported: imported.clone(),
            original_attempt_id: original_attempt_id.clone(),
            origin_sha256: sha.into(),
            private_objects: objects,
        },
    })
}
pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    generation: &str,
    origin_sha: &str,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    let bytes = private.read(origin_sha).map_err(storage)?;
    let origin: Origin = parse(&bytes)?;
    need(
        origin.schema_version == 1 && origin.command == *command && origin.generation == generation,
        "operational origin attribution differs",
    )?;
    if origin.profile == FIXTURE && !cfg!(feature = "activation-test-fixtures") {
        return Err(invalid("fixture authority cannot open in production build"));
    }
    let (_, opening) = lab_core::handoff::current(reader)?
        .ok_or_else(|| invalid("operational opening missing"))?;
    need(
        origin.opening_sha256 == opening.handoff_id,
        "operational origin source differs",
    )?;
    let mut records = vec![];
    for id in &opening.imported_execution_ids {
        records.push(
            reader
                .entity(&format!("imported_obligation:{id}"))?
                .ok_or_else(|| invalid("imported original missing"))?,
        );
    }
    records.sort_by(|a, b| a.key.cmp(&b.key));
    need(
        source_records_sha256(&records)? == origin.source_records_sha256,
        "operational original records changed",
    )?;
    for reference in origin.references.values() {
        let body = archives
            .read(&reference.sha256)
            .or_else(|_| private.read(&reference.sha256))
            .map_err(storage)?;
        need(
            body.len() as u64 == reference.size_bytes,
            "operational origin custody changed",
        )?;
    }
    if origin.profile == calibration_operating::PROFILE {
        calibration_operating::replay(&origin,reader,private,archives)?;
        return core::decide(command,reader,&final_evidence(&origin,origin_sha,bytes.len() as u64)?);
    }
    if origin.profile == REPLACEMENT_OLMO {
        let window = production::retained_replacement(&origin, archives)?;
        let pointer = reader.entity(&format!("authority_activation_current:{}", opening.handoff_id))?
            .ok_or_else(||invalid("replacement predecessor pointer absent"))?;
        let id = pointer.data["activation_id"].as_str().ok_or_else(||invalid("replacement predecessor identity absent"))?;
        let prior = reader.entity(&format!("authority_activation:{id}"))?
            .ok_or_else(||invalid("replacement predecessor absent"))?;
        need(prior.data["fence"] == serde_json::to_value(&window.original_fence).map_err(storage)?
            && prior.data["document"]["retirement_receipt_sha256"] == window.retirement_receipt_sha256
            && id != window.activation_sha256 && pointer.data["handoff_id"] == opening.handoff_id,
            "replacement observation changes the recorded historical fence")?;
        match (&origin.evidence, core::request(command)?) {
            (core::Evidence::Revoke{..}, core::Command::Revoke(r)) if r.activation_id == id && pointer.data["active"] == true => (),
            (core::Evidence::Activate{..}, core::Command::Activate(r)) if r.activation_sha256 == window.activation_sha256 && pointer.data["active"] == false => (),
            _ => return Err(invalid("replacement source observation attached to another phase")),
        }
    }
    if let core::Evidence::Activate {
        document, fence, ..
    } = &origin.evidence
    {
        if matches!(origin.profile.as_str(), LINUX_CHECKER | REPLACEMENT_OLMO) {
            production::replay(&origin, &opening, archives)?;
            return core::decide(
                command,
                reader,
                &final_evidence(&origin, origin_sha, bytes.len() as u64)?,
            );
        }
        need(
            origin.profile == FIXTURE,
            "unsupported retained operational proof profile",
        )?;
        let mut controls = BTreeMap::new();
        for name in [
            "document",
            "enrollment",
            "retirement_plan",
            "retirement_receipt",
            "retirement_completion",
        ] {
            let r = origin
                .references
                .get(name)
                .ok_or_else(|| invalid("operational proof member missing"))?;
            controls.insert(name.into(), archives.read(&r.sha256).map_err(storage)?);
        }
        let actual: core::ActivationDocument = parse(&controls["document"])?;
        need(
            actual == *document && core::document_id(document)? == hash(&controls["document"]),
            "operational document evidence differs",
        )?;
        let e: Enrollment = parse(&controls["enrollment"])?;
        need(
            e.source_records_sha256 == origin.source_records_sha256
                && hash(&controls["enrollment"]) == document.enrollment_sha256,
            "retained enrollment differs",
        )?;
        fixture_joins(&controls, document, fence, &opening)?;
        let (inv, rows) = inventory(&opening, archives)?;
        need(
            hash(&inv) == document.custody_index_sha256,
            "retained inventory differs",
        )?;
        for row in rows {
            let r = origin
                .references
                .get(&format!("legacy_{}", row.sha256))
                .ok_or_else(|| invalid("retained original asset missing"))?;
            need(
                r.sha256 == row.sha256 && r.size_bytes == row.size_bytes,
                "retained original asset identity differs",
            )?;
        }
    }
    if let core::Evidence::Observe {
        imported,
        original_attempt_id,
        ..
    } = &origin.evidence
    {
        let closure = retained_receipts(&opening, imported, original_attempt_id, archives, None)?;
        for (name, body) in closure {
            let reference = origin
                .references
                .get(&name)
                .ok_or_else(|| invalid("retained observation closure member missing"))?;
            need(
                reference.sha256 == hash(&body) && reference.size_bytes == body.len() as u64,
                "retained observation closure differs",
            )?;
        }
    }
    core::decide(
        command,
        reader,
        &final_evidence(&origin, origin_sha, bytes.len() as u64)?,
    )
}
pub(crate) fn prior_role_source_window(private:&ArtifactStore,archives:&ArchiveStore,active:&core::ActivationData)->Result<Option<ReplacementWindow>,LabError>{
        let raw=private.read(&active.origin_sha256).map_err(storage)?;
        let origin:Origin=parse(&raw)?;
        if origin.profile != REPLACEMENT_OLMO{return Ok(None);}
        need(origin.command.payload["activation_sha256"]==active.activation_id,
            "campaign requires its original replacement activation source proof")?;
        Ok(Some(production::retained_replacement(&origin,archives)?))
}
impl Store {
    pub fn activation_source_records(&self) -> Result<Vec<Entity>, LabError> {
        let (_, h) = lab_core::handoff::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("imported opening missing"))?;
        let mut rows = vec![];
        for id in &h.imported_execution_ids {
            rows.push(
                self.entity(&format!("imported_obligation:{id}"))?
                    .ok_or_else(|| invalid("imported source missing"))?,
            );
        }
        rows.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(rows)
    }
    pub fn activation_admission(
        &self,
        command: &Envelope,
    ) -> Result<ActivationAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        #[cfg(target_os="linux")]
        if let Some(gate) = &self.gpu_activation_gate { gate.validate_command(command)?; }
        need(
            core::is_command(&command.command_type),
            "not an operational control",
        )?;
        if let Some(r) = self.receipt(&command.command_id)? {
            need(
                r.request_hash == request_hash(command)?,
                "command identity differs",
            )?;
            return Ok(ActivationAdmission::Retained(r));
        }
        #[cfg(target_os="linux")]
        if let Some(gate) = &self.gpu_activation_gate { gate.check_next(command, &self.info()?)?; }
        let (_, opening) = lab_core::handoff::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("imported opening missing"))?;
        #[cfg(target_os = "linux")]
        let gpu_revoke_successor = self.gpu_activation_gate.as_ref()
            .filter(|_| command.command_type == "authority.handoff_revoke")
            .map(|g| g.policy_document["activation_sha256"].as_str().ok_or_else(||invalid("missing GPU successor identity")).map(str::to_owned))
            .transpose()?;
        #[cfg(not(target_os = "linux"))]
        let gpu_revoke_successor = None;
        Ok(ActivationAdmission::Pending(ActivationSnapshot {
            command: command.clone(),
            gpu_revoke_successor,
            generation: self.info()?.generation,
            opening,
            source_records: self.activation_source_records()?,
            public: self.artifacts.clone(),
            private: self.private_artifacts.clone(),
            archives: self.private_archives.clone(),
        }))
    }
    pub fn retain_activation_reason(&self, bytes: &[u8]) -> Result<String, LabError> {
        #[cfg(target_os="linux")]
        if let Some(gate) = &self.gpu_activation_gate { gate.validate_reason(bytes, &self.info()?)?; }
        need(
            !bytes.is_empty() && bytes.len() <= MAX_CONTROL,
            "bounded private reason required",
        )?;
        Ok(self.private_artifacts.put(bytes).map_err(storage)?.sha256)
    }
    pub fn execute_activation(
        &mut self,
        verified: VerifiedActivationCommand,
    ) -> Result<crate::Receipt, LabError> {
        need(
            self.info()?.generation == verified.generation
                && self.private_artifacts.root() == verified.private_root
                && self.private_archives.root() == verified.archive_root,
            "operational proof belongs to another Store",
        )?;
        if let Some(r) = self.receipt(&verified.command.command_id)? {
            need(
                r.request_hash == request_hash(&verified.command)?,
                "command identity differs",
            )?;
            return Ok(r);
        }
        #[cfg(target_os = "linux")]
        if let Some(gate) = self.gpu_activation_gate.as_ref().filter(|_| verified.command.command_type == "authority.handoff_revoke") {
            let expected=gate.policy_document["activation_sha256"].as_str();
            let regional=verified.replacement_access.as_ref().map(|r|r.selected_window()).transpose()?;
            need(verified.current_access.as_ref().is_some_and(|a|Some(a.activation_sha256())==expected)
                    || regional.as_ref().is_some_and(|w|Some(w.activation_sha256.as_str())==expected),
                "GPU revocation lacks the selected successor's fresh source-fence proof")?;
        }
        if let Some(observation) = &verified.current_access {
            observation.matches(&verified.command, &verified.generation)?;
        }
        if let Some(observation)=&verified.replacement_access {observation.check(&verified.command)?;}
        if self.calibration_scope().is_some() {
            let raw=self.private_artifacts.read(&verified.committed.origin_sha256).map_err(storage)?;
            let origin:Origin=parse(&raw)?;
            need(origin.profile==calibration_operating::PROFILE && verified.replacement_access.is_some(),
                "calibration activation requires its own fresh source and target proof")?;
        }
        let transition = replay(
            &verified.command,
            &SqlReader(&self.connection),
            &verified.generation,
            &verified.committed.origin_sha256,
            &self.private_artifacts,
            &self.private_archives,
        )?;
        let direct = core::decide(
            &verified.command,
            &SqlReader(&self.connection),
            &verified.committed.evidence,
        )?;
        need(transition == direct, "operational proof/custody differs")?;
        if let Some(observation) = &verified.current_access {
            observation.matches(&verified.command, &verified.generation)?;
        }
        self.execute_activation_bound(
            &verified.command,
            &verified.committed,
            verified.current_access.as_ref(),
            verified.replacement_access.as_ref(),
        )
    }
}

#[cfg(test)]
mod current_access_tests {
    use super::*;

    #[test]
    fn gpu_activation_revoke_cannot_take_the_ordinary_control_only_path() {
        let temp = tempfile::tempdir().unwrap();
        let (_, _, _, original, handoff) = crate::activation_provenance::generated_fixture();
        let generation = original.target_generation.clone();
        let store = Store::create(&temp.path().join("generated.db"), &generation).unwrap();
        let opening = serde_json::from_value(json!({
            "handoff_id":handoff,"document":original,
            "authority":{"ceiling_nano_usd":100,"released_nano_usd":100},
            "opening_totals":{"nominal_reservation_nano_usd":"0","reserved_nano_usd":"0","spent_nano_usd":"0"},
            "imported_execution_ids":[],"restrictions_id":handoff,"private_objects":[]
        })).unwrap();
        let snapshot = ActivationSnapshot {
            command: Envelope {
                schema_version:2,command_id:"generated-revoke".into(),command_type:"authority.handoff_revoke".into(),
                expected_head:None,preconditions:BTreeMap::new(),
                payload:json!({"activation_id":"a".repeat(64),"reason_sha256":"b".repeat(64)}),
            },
            gpu_revoke_successor: Some("c".repeat(64)),generation,opening,source_records:vec![],
            public:store.artifacts.clone(),private:store.private_artifacts.clone(),archives:store.private_archives.clone(),
        };
        assert!(snapshot.requires_successor_observation());
        assert!(matches!(snapshot.verify_control(),Err(LabError::Invalid(m)) if m=="GPU successor source-fence observation required before revocation"));
        assert_eq!(store.info().unwrap().sequence,0);
    }

    fn pin() -> FilePin {
        FilePin {
            path: PathBuf::from("/generated/control.json"),
            sha256: "a".repeat(64),
        }
    }
    fn config() -> Config {
        Config {
            schema_version: 2,
            profile: LINUX_CHECKER.into(),
            document: pin(),
            enrollment: pin(),
            retirement_plan: pin(),
            retirement_receipt: pin(),
            retirement_completion: pin(),
            capture_root: PathBuf::from("/generated/capture"),
            work_root: PathBuf::from("/generated/work"),
            python: None,
            fixture_access: None,
            checker_client: Some(pin()),
            production_provenance: BTreeMap::new(),
            target_layout: None,
            host_collector_client: None,
        }
    }
    // Synthetic identities exercise only the pure consistency checks. They do
    // not manufacture a FreshObservation, root peer, or operational authority.
    fn joined() -> (
        core::ActivationDocument,
        ExpectedBindings,
        BTreeMap<String, Vec<u8>>,
    ) {
        let plan = record(&json!({"kind":"generated_retirement_plan"})).unwrap();
        let completion = record(&json!({"kind":"generated_outer_completion"})).unwrap();
        let enrollment = record(&json!({"kind":"generated_target_enrollment"})).unwrap();
        let receipt=record(&json!({"profile":"legacy_source_retirement_v1","plan_sha256":hash(&plan),
            "capture_manifest_sha256":"1".repeat(64),"target_generation":"generated", "target_release_sha256":"2".repeat(64),
            "boot_id":"11111111-2222-3333-4444-555555555555","fence_fingerprint":"3".repeat(64)})).unwrap();
        let doc:core::ActivationDocument=serde_json::from_value(json!({
            "schema_version":1,"profile":core::PROFILE,"provenance_profile":LINUX,
            "handoff_id":"4".repeat(64),"source_authority_sha256":"5".repeat(64),"target_generation":"generated",
            "target_store_identity_sha256":"6".repeat(64),"target_release_sha256":"2".repeat(64),"budget_id":"alpha",
            "retirement_plan_sha256":hash(&plan),"retirement_receipt_sha256":hash(&receipt),
            "retirement_completion_sha256":hash(&completion),"capture_manifest_sha256":"1".repeat(64),
            "custody_index_sha256":"7".repeat(64),"obligation_mapping_sha256":"8".repeat(64),
            "enrollment_sha256":hash(&enrollment),"verifier_sha256":"9".repeat(64),"capabilities":[]
        })).unwrap();
        let expected = ExpectedBindings {
            activation_sha256: core::document_id(&doc).unwrap(),
            enrollment_sha256: doc.enrollment_sha256.clone(),
            target_generation: doc.target_generation.clone(),
            target_release_sha256: doc.target_release_sha256.clone(),
            checker_config_sha256: "a".repeat(64),
            checker_release_sha256: doc.verifier_sha256.clone(),
            daemon_executable_sha256: "b".repeat(64),
            boot_id: "11111111-2222-3333-4444-555555555555".into(),
            retirement_plan_sha256: doc.retirement_plan_sha256.clone(),
            retirement_receipt_sha256: doc.retirement_receipt_sha256.clone(),
            retirement_completion_sha256: doc.retirement_completion_sha256.clone(),
            source_fence_fingerprint_sha256: "3".repeat(64),
        };
        let controls = BTreeMap::from([
            ("document".into(), record(&doc).unwrap()),
            ("enrollment".into(), enrollment),
            ("retirement_plan".into(), plan),
            ("retirement_receipt".into(), receipt),
            ("retirement_completion".into(), completion),
        ]);
        (doc, expected, controls)
    }
    #[test]
    fn checker_profile_is_versioned_and_cannot_relabel_legacy_config() {
        let good = config();
        assert!(validate_config(&good).is_ok());
        let mut changed = config();
        changed.schema_version = 1;
        assert!(validate_config(&changed).is_err());
        let mut changed = config();
        changed.profile = LINUX.into();
        assert!(validate_config(&changed).is_err());
        let mut changed = config();
        changed.fixture_access = Some(pin());
        assert!(validate_config(&changed).is_err());
        let mut changed = config();
        changed.checker_client = None;
        assert!(validate_config(&changed).is_err());
        let mut changed = config();
        changed.python = Some(PythonProfile {
            executable: "/generated/python".into(),
            executable_sha256: "c".repeat(64),
            source_root: "/generated/src".into(),
            source_hashes: BTreeMap::new(),
        });
        assert!(validate_config(&changed).is_err());
        changed.schema_version = 1;
        changed.profile = LINUX.into();
        changed.checker_client = None;
        assert!(validate_config(&changed).is_ok());
    }
    #[test]
    fn gpu_activation_replacement_profile_has_no_legacy_client_or_alternate_verifier() {
        let mut selected = config();
        selected.schema_version=3;
        selected.profile=REPLACEMENT_OLMO.into();
        selected.target_layout=Some(pin());
        assert!(validate_config(&selected).is_err());
        selected.checker_client=None;
        assert!(validate_config(&selected).is_ok());
        selected.host_collector_client=Some(pin());
        assert!(validate_config(&selected).is_err());
        selected.host_collector_client=None;
        selected.schema_version=2;
        assert!(validate_config(&selected).is_err());
    }
    #[test]
    fn old_fixture_profile_keeps_its_feature_boundary() {
        let mut old = config();
        old.schema_version = 1;
        old.profile = FIXTURE.into();
        old.checker_client = None;
        old.fixture_access = Some(pin());
        assert_eq!(
            validate_config(&old).is_ok(),
            cfg!(feature = "activation-test-fixtures")
        );
        old.checker_client = Some(pin());
        assert!(validate_config(&old).is_err());
    }
    #[test]
    fn selected_route_cannot_borrow_another_accounts_identity() {
        let release = json!({"account_references":{"anthropic_direct":"fable-account","openrouter_inferencenet":"kimi-account"}});
        assert!(selected_account_matches(
            &release,
            "anthropic_direct",
            "fable-account"
        ));
        assert!(selected_account_matches(
            &release,
            "openrouter_inferencenet",
            "kimi-account"
        ));
        assert!(!selected_account_matches(
            &release,
            "anthropic_direct",
            "kimi-account"
        ));
        assert!(!selected_account_matches(
            &release,
            "openrouter_inferencenet",
            "fable-account"
        ));
        assert!(!selected_account_matches(
            &release,
            "missing",
            "kimi-account"
        ));
        assert!(!selected_account_matches(
            &json!({"account_references":["fable-account"]}),
            "anthropic_direct",
            "fable-account"
        ));
    }
    #[test]
    fn pure_preflight_joins_every_original_control_before_socket_observation() {
        let (doc, expected, controls) = joined();
        let fence = linux_binding(&expected, &doc, &controls).unwrap();
        assert_eq!(fence.target_release_sha256, doc.target_release_sha256);
        assert_ne!(
            expected.daemon_executable_sha256,
            expected.target_release_sha256
        );
        for field in [
            "activation_sha256",
            "enrollment_sha256",
            "target_generation",
            "target_release_sha256",
            "checker_release_sha256",
            "retirement_plan_sha256",
            "retirement_receipt_sha256",
            "retirement_completion_sha256",
            "boot_id",
            "source_fence_fingerprint_sha256",
        ] {
            let mut value = serde_json::to_value(&expected).unwrap();
            value[field] = json!(if field == "target_generation" {
                "other".into()
            } else {
                "f".repeat(64)
            });
            let wrong: ExpectedBindings = serde_json::from_value(value).unwrap();
            assert!(linux_binding(&wrong, &doc, &controls).is_err(), "{field}");
        }
        for name in [
            "document",
            "enrollment",
            "retirement_plan",
            "retirement_receipt",
            "retirement_completion",
        ] {
            let mut changed = controls.clone();
            changed.get_mut(name).unwrap().push(b' ');
            assert!(linux_binding(&expected, &doc, &changed).is_err(), "{name}");
        }
    }
    #[test]
    fn runtime_config_hash_cannot_replace_fixed_checker_implementation_identity() {
        let (mut doc, mut expected, mut controls) = joined();
        doc.verifier_sha256 = expected.checker_config_sha256.clone();
        expected.activation_sha256 = core::document_id(&doc).unwrap();
        controls.insert("document".into(), record(&doc).unwrap());
        assert!(linux_binding(&expected, &doc, &controls).is_err());
    }
}

#[cfg(test)]
pub(crate) fn retained_mixed_fixture_corpus(store:&ArchiveStore,episode:&Path,source:&Path,work_root:&Path)->Result<(Vec<u8>,Vec<u8>),LabError>{
    production::fixed_mixed_archive::retained_fixture_corpus(store,episode,source,work_root)
}

pub(crate) use production::fixed_mixed_archive::verify_memory_sources;
