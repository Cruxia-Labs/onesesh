//! Shared fixed Tiny release qualification used by both activation and sender.
//! Loading authenticates selected bytes and private workspace identity; it does
//! not dispatch, grant isolation, install authority or establish scientific truth.
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
const MAX_CONFIG: usize = 128 * 1024;
const MAX_SOURCE: usize = 1024 * 1024;
const MAX_INTERPRETER: usize = 64 * 1024 * 1024;
fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn unavailable(s: &str) -> LabError {
    LabError::Storage(s.into())
}
fn sha(b: &[u8]) -> String {
    sagrada_lab::sha256(b)
}
pub const SOURCE_FILES: [&str; 9] = [
    "__init__.py",
    "contracts.py",
    "rust_tiny_local_v1.py",
    "rust_tiny_bridge_v1.py",
    "backends/__init__.py",
    "backends/tiny_worker.py",
    "backends/tiny_revision.py",
    "backends/tiny_data.py",
    "backends/tiny_evaluation_check_v1.py",
];
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema_version: u32,
    pub adapter: String,
    pub executable: String,
    pub python: String,
    pub interpreter_sha256: String,
    pub torch_version: String,
    pub numpy_version: String,
    pub source_sha256: BTreeMap<String, String>,
    pub release_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub source_root: String,
    pub work_root: String,
    pub release: Release,
}

pub const FIXED_SENDER_PATH: &str = "/etc/onesesh-tiny-sender-v1.json";
pub const FIXED_V2: &str = "fixed_host_tiny_sender_v2";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedSenderConfig {
    pub schema_version: u32,
    pub profile: String,
    pub supervisor_sha256: String,
    pub work_root: PathBuf,
    pub release: Release,
    pub target_evidence_sha256: Option<String>,
}

impl FixedSenderConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, LabError> {
        let value = lab_core::decode_record_json(bytes)?;
        let has_evidence = value.get("target_evidence_sha256").is_some();
        let config: Self = serde_json::from_value(value)
            .map_err(|_| invalid("fixed sender configuration fields differ"))?;
        match (config.schema_version, config.profile.as_str()) {
            (1, "fixed_host_tiny_sender_v1") if !has_evidence => (),
            (2, FIXED_V2) => lab_core::validate_digest(
                config
                    .target_evidence_sha256
                    .as_deref()
                    .ok_or_else(|| invalid("fixed sender target evidence is required"))?,
            )?,
            _ => return Err(invalid("unsupported fixed tiny sender configuration")),
        }
        lab_core::validate_digest(&config.supervisor_sha256)?;
        validate_release(&config.release)?;
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<(Vec<u8>, Self), LabError> {
        let bytes = fixed_config_bytes(path, FIXED_SENDER_PATH)?;
        let config = Self::parse(&bytes)?;
        check_fixed_journal(&config.work_root)?;
        Ok((bytes, config))
    }
}

// Both prior sender schemas use the original endpoint. This third schema is
// specific to the qualified two-release image and the separate V2 endpoint.
pub const MIXED_SENDER_PATH: &str = "/etc/onesesh-tiny-sender-v2.json";
pub const MIXED_SENDER_PROFILE: &str = "fixed_mixed_tiny_sender_v3";
pub const MIXED_IMAGE: &str =
    "sha256:affc6950dfad976bac62d3e00adf08e95dd852730932bf5628c0f1d11cdcf857";
pub const MIXED_TRAIN: &str = lab_core::activation::MIXED_TRAIN;
pub const MIXED_DRAW: &str = lab_core::activation::MIXED_DRAW;

pub const POLICY_SENDER_PATH: &str = "/etc/onesesh-tiny-sender-policy-v1.json";
pub const POLICY_SENDER_PROFILE: &str = "fixed_policy_tiny_sender_v1";
pub const POLICY_IMAGE: &str =
    "sha256:85cbd3d0c962c0cb1824d14861b6b8fbe7022c3d2bb8517224d136d32e60e07f";
pub use lab_core::activation::{POLICY_DRAW, POLICY_TRAIN};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MixedSenderConfig {
    pub schema_version: u32,
    pub profile: String,
    pub supervisor_sha256: String,
    pub target_evidence_sha256: String,
    pub image_id: String,
    pub work_root: PathBuf,
    pub training_release: Release,
    pub draw_release: Release,
}

impl MixedSenderConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, LabError> {
        let config: Self = serde_json::from_value(lab_core::decode_record_json(bytes)?)
            .map_err(|_| invalid("mixed sender configuration fields differ"))?;
        let expected = match (config.schema_version, config.profile.as_str()) {
            (3, MIXED_SENDER_PROFILE) => (MIXED_IMAGE, MIXED_TRAIN, MIXED_DRAW),
            (4, POLICY_SENDER_PROFILE) => (POLICY_IMAGE, POLICY_TRAIN, POLICY_DRAW),
            _ => return Err(invalid("unsupported mixed sender profile")),
        };
        if (config.image_id.as_str(), config.training_release.release_sha256.as_str(),
            config.draw_release.release_sha256.as_str()) != expected
        {
            return Err(invalid("mixed sender image or release differs from its profile"));
        }
        lab_core::validate_digest(&config.supervisor_sha256)?;
        lab_core::validate_digest(&config.target_evidence_sha256)?;
        validate_release(&config.training_release)?;
        // The pinned preimage commits to every source, version and interpreter.
        check_release_hash(&config.draw_release)?;
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<(Vec<u8>, Self), LabError> {
        let policy = path.as_os_str() == POLICY_SENDER_PATH;
        let required_path = if policy { POLICY_SENDER_PATH } else { MIXED_SENDER_PATH };
        let bytes = fixed_config_bytes(path, required_path)?;
        let config = Self::parse(&bytes)?;
        if policy != (config.profile == POLICY_SENDER_PROFILE) {
            return Err(invalid("mixed sender profile does not match its protected path"));
        }
        check_fixed_journal(&config.work_root)?;
        Ok((bytes, config))
    }
}

fn fixed_config_bytes(path: &Path, required_path: &str) -> Result<Vec<u8>, LabError> {
    if !cfg!(target_os = "linux")
        || unsafe { libc::geteuid() } == 0
        || path.as_os_str() != required_path
    {
        return Err(invalid(
            "fixed tiny sender requires the selected Linux service profile",
        ));
    }
    resolved(path)?;
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|_| unavailable("fixed sender configuration unavailable"))?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(invalid(
                "fixed sender configuration must be administrator-owned",
            ));
        }
    }
    regular(path, MAX_CONFIG, false)
}

fn check_fixed_journal(work_root: &Path) -> Result<(), LabError> {
    private_dir(work_root)?;
    for parent in work_root.ancestors().skip(1) {
        let meta = fs::symlink_metadata(parent)
            .map_err(|_| unavailable("fixed sender journal parent unavailable"))?;
        if (meta.uid() != 0 && meta.uid() != unsafe { libc::geteuid() }) || meta.mode() & 0o022 != 0
        {
            return Err(invalid(
                "fixed sender journal requires protected parent directories",
            ));
        }
    }
    Ok(())
}

fn bounded_text(value: &str, max: usize) -> Result<(), LabError> {
    if value.is_empty() || value.len() > max || value.contains('\0') {
        return Err(invalid("tiny adapter metadata text is invalid"));
    }
    Ok(())
}
pub fn validate_release(release: &Release) -> Result<(), LabError> {
    if release.schema_version != 1 || release.adapter != "rust_tiny_local_v1" {
        return Err(invalid("unsupported tiny adapter release"));
    }
    bounded_text(&release.executable, 4096)?;
    bounded_text(&release.python, 2000)?;
    bounded_text(&release.torch_version, 200)?;
    bounded_text(&release.numpy_version, 200)?;
    lab_core::validate_digest(&release.interpreter_sha256)?;
    lab_core::validate_digest(&release.release_sha256)?;
    let actual: BTreeSet<_> = release.source_sha256.keys().map(String::as_str).collect();
    if actual != SOURCE_FILES.into_iter().collect() {
        return Err(invalid("tiny adapter source closure differs"));
    }
    for hash in release.source_sha256.values() {
        lab_core::validate_digest(hash)?;
    }
    check_release_hash(release)
}

fn check_release_hash(release: &Release) -> Result<(), LabError> {
    let mut metadata = serde_json::to_value(release)
        .map_err(|_| invalid("tiny release metadata cannot encode"))?;
    metadata.as_object_mut().unwrap().remove("release_sha256");
    if sha(&lab_core::canonical_record_bytes(&metadata)?) != release.release_sha256 {
        return Err(invalid("tiny adapter release hash differs"));
    }
    Ok(())
}

fn resolved(path: &Path) -> Result<(), LabError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid("tiny adapter path must be absolute and resolved"));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)
            .map_err(|_| unavailable("tiny adapter path unavailable"))?;
        if metadata.file_type().is_symlink() {
            return Err(invalid("tiny adapter path contains a symbolic link"));
        }
    }
    Ok(())
}
fn private_dir(path: &Path) -> Result<(), LabError> {
    resolved(path)?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| unavailable("tiny work directory unavailable"))?;
    // SAFETY: geteuid has no arguments or memory effects.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err(invalid("tiny work directory must be owner-private 0700"));
    }
    Ok(())
}
fn regular(path: &Path, limit: usize, private: bool) -> Result<Vec<u8>, LabError> {
    resolved(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| unavailable("tiny adapter file unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| unavailable("tiny adapter metadata unavailable"))?;
    let owner = unsafe { libc::geteuid() };
    let mode = metadata.permissions().mode() & 0o777;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.len() > limit as u64
        || (private && (metadata.uid() != owner || mode != 0o600))
        || (!private && ((metadata.uid() != owner && metadata.uid() != 0) || mode & 0o022 != 0))
    {
        return Err(invalid(
            "tiny adapter file is not a bounded owned regular file",
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable("tiny adapter read failed"))?;
    if bytes.len() > limit || bytes.len() as u64 != metadata.len() {
        return Err(invalid("tiny adapter file changed or exceeded bound"));
    }
    Ok(bytes)
}

/// Only the fixed loader constructs this selected release; no callable code or
/// privileged capabilities are accepted from a request.
pub struct LoadedRelease {
    config_sha256: String,
    release: Release,
    work_root: PathBuf,
    sources: BTreeMap<String, Vec<u8>>,
    interpreter: Vec<u8>,
}
impl LoadedRelease {
    pub fn config_sha256(&self) -> &str {
        &self.config_sha256
    }
    pub fn release(&self) -> &Release {
        &self.release
    }
    pub fn work_root(&self) -> &Path {
        &self.work_root
    }
    pub fn sources(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.sources
    }
    pub fn interpreter(&self) -> &[u8] {
        &self.interpreter
    }
    pub fn into_parts(self) -> (String, Release, PathBuf, BTreeMap<String, Vec<u8>>) {
        (
            self.config_sha256,
            self.release,
            self.work_root,
            self.sources,
        )
    }

    pub fn load(config_path: &Path) -> Result<Self, LabError> {
        let bytes = regular(config_path, MAX_CONFIG, true)?;
        let config: Config = serde_json::from_value(lab_core::decode_record_json(&bytes)?)
            .map_err(|_| invalid("tiny adapter config fields differ"))?;
        if config.schema_version != 1 {
            return Err(invalid("unsupported tiny adapter configuration"));
        }
        validate_release(&config.release)?;
        let source_root = PathBuf::from(config.source_root);
        resolved(&source_root)?;
        if !source_root.is_dir() {
            return Err(invalid("tiny source root is not a directory"));
        }
        let work_root = PathBuf::from(config.work_root);
        private_dir(&work_root)?;
        let interpreter = regular(
            Path::new(&config.release.executable),
            MAX_INTERPRETER,
            false,
        )?;
        if sha(&interpreter) != config.release.interpreter_sha256 {
            return Err(invalid("tiny interpreter hash differs"));
        }
        let mut sources = BTreeMap::new();
        for name in SOURCE_FILES {
            let bytes = regular(
                &source_root.join("research_lab").join(name),
                MAX_SOURCE,
                false,
            )?;
            if sha(&bytes) != config.release.source_sha256[name] {
                return Err(invalid("tiny source release hash differs"));
            }
            sources.insert(name.to_owned(), bytes);
        }
        Ok(Self {
            config_sha256: sha(&bytes),
            release: config.release,
            work_root,
            sources,
            interpreter,
        })
    }
}
