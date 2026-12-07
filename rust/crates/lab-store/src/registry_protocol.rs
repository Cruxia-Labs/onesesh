//! Pure V3 registry-worker records. Parsed/encoded frames are UNTRUSTED DATA.
//! No socket, clock, Store, source issuer, credential, send permit or paid effect
//! exists here. A caller must separately authenticate the actual selected peer
//! and derive consumption from its owned committed Store receipt.
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{canonical_artifact_record_bytes_v1, canonical_record_bytes,
    decode_artifact_record_json_v1, decode_record_json, validate_digest, validate_id, LabError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const REQUEST_MAX: usize = 32_768;
pub(crate) const RESPONSE_MAX: usize = 4 * 1024 * 1024;
pub(crate) const SELECTION_MAX: usize = 1024 * 1024;
pub(crate) const WORKER_SOURCE: &str = "aa52f2fe31db7fdc1cabea80458fa8a021279f9b3764953f94348dd55c020b4c";
pub(crate) const BASE_SOURCE: &str = "8619c816de83d78bac70d1cd1365c7602876d206515aaa1e928db242c3f05e23";
pub(crate) const TRANSFER_SOURCE: &str = "5258a05a4a42da76a5f6358cddf952ed6b6672941bb540ca3067cd890a1762eb";
pub(crate) const DECLARED_ANCHOR: &str = "9b2fd28315802484a026c949b7577e305288b05ecff5a8f5f45f76a4e01d1667";
pub(crate) const EMBEDDED_SUPERVISOR: &str = "b3b92808d8d99e10e8042141055d799803838815457e3bf69ce5c008bfaa9e1a";
const INIT_SOURCE: &str = "df9025f3026131db723b164bf8796ef9156ceedd5af30e0a5cfa4b48c48dc852";
const CONTRACTS_SOURCE: &str = "796d0d5a2ef89162fa101d0b7c8478d035caee2106966a0a2df1d4494b909a93";
pub(crate) const WORKER_SELECTION_PATH: &str = "/etc/research-lab/admin-registry-worker-v1.json";
const OWNER_UNIT: &str = "research-lab-administrative-control-2894-01.service";
const REGISTRY: &str = "005535963664.dkr.ecr.us-east-2.amazonaws.com";
const REPOSITORY: &str = "005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker";
const SOURCES: [&str; 5] = ["__init__.py", "contracts.py", "docker_registry_transfer.py",
    "docker_registry_transfer_cloud_v2.py", "rust_registry_publication_worker_v1.py"];
const STAGES: [&str; 5] = ["version", "source_inspect", "tag", "destination_inspect", "push"];

fn refused() -> LabError { LabError::Invalid("registry worker protocol refused".into()) }
fn need(ok: bool) -> Result<(), LabError> { if ok { Ok(()) } else { Err(refused()) } }
fn sha(raw: &[u8]) -> String { sagrada_lab::sha256(raw) }
fn value<T: Serialize>(v: &T) -> Result<Value, LabError> { serde_json::to_value(v).map_err(|_| refused()) }
fn from_value<T: DeserializeOwned>(v: Value) -> Result<T, LabError> { serde_json::from_value(v).map_err(|_| refused()) }
fn small<T: Serialize>(v: &T, maximum: usize) -> Result<Vec<u8>, LabError> {
    let raw = canonical_record_bytes(&value(v)?)?;
    need(!raw.is_empty() && raw.len() <= maximum)?; Ok(raw)
}
fn canonical_value(raw: &[u8], maximum: usize) -> Result<Value, LabError> {
    need(maximum > 0 && maximum <= RESPONSE_MAX && !raw.is_empty() && raw.len() <= maximum)?;
    let v = if maximum <= SELECTION_MAX { decode_record_json(raw)? } else { decode_artifact_record_json_v1(raw)? };
    need(v.is_object())?;
    let encoded = if maximum <= SELECTION_MAX { canonical_record_bytes(&v)? } else { canonical_artifact_record_bytes_v1(&v)? };
    need(encoded == raw)?; Ok(v)
}
fn parsed<T: DeserializeOwned>(raw: &[u8], maximum: usize) -> Result<T, LabError> { from_value(canonical_value(raw, maximum)?) }
fn positive(v: u64) -> Result<(), LabError> { need(v > 0 && v <= i64::MAX as u64) }
fn absolute(s: &str) -> Result<(), LabError> {
    need(s.starts_with('/') && s.len() <= 4096 && s.chars().all(|c| !matches!(c,'\0'|'\r'|'\n'))
        && s.split('/').count() <= 32 && s.split('/').skip(1).all(|p| !p.is_empty() && p != "." && p != ".."))
}
fn boot(s: &str) -> Result<(), LabError> {
    need(s.len() == 36 && s.bytes().enumerate().all(|(i, c)| if [8,13,18,23].contains(&i) { c == b'-' }
        else { c.is_ascii_digit() || (b'a'..=b'f').contains(&c) }))
}
fn image(s: &str) -> Result<(), LabError> { validate_digest(s.strip_prefix("sha256:").ok_or_else(refused)?) }
fn exact_keys<T>(v: &BTreeMap<String, T>, keys: &[&str]) -> Result<(), LabError> {
    need(v.keys().map(String::as_str).collect::<BTreeSet<_>>() == keys.iter().copied().collect::<BTreeSet<_>>())
}
fn namespaces(v: &BTreeMap<String, String>) -> Result<(), LabError> {
    exact_keys(v, &["mnt", "net", "pid", "user"])?;
    for (key, v) in v {
        let middle = v.strip_prefix(&format!("{key}:[")).and_then(|s| s.strip_suffix(']')).ok_or_else(refused)?;
        need(!middle.is_empty() && middle.len() <= 20 && middle.bytes().all(|c| c.is_ascii_digit()))?;
        positive(middle.parse().map_err(|_| refused())?)?;
    } Ok(())
}

/// Header-only size check for a channel's already bounded four-byte header.
/// Ancillary/truncation flags and closing unexpected FDs belong to its owner.
pub(crate) fn frame_prefix_length(header: &[u8], maximum: usize) -> Result<usize, LabError> {
    need(header.len() == 4 && maximum > 0 && maximum <= RESPONSE_MAX)?;
    let len = u32::from_be_bytes(header.try_into().map_err(|_| refused())?) as usize;
    need(len > 0 && len <= maximum)?; Ok(len)
}
pub(crate) fn decode_exact_frame(frame: &[u8], maximum: usize) -> Result<&[u8], LabError> {
    need(frame.len() >= 4)?; let len = frame_prefix_length(&frame[..4], maximum)?;
    need(frame.len() == len.checked_add(4).ok_or_else(refused)?)?;
    canonical_value(&frame[4..], maximum)?; Ok(&frame[4..])
}
pub(crate) fn encode_frame(body: &[u8], maximum: usize) -> Result<Vec<u8>, LabError> {
    canonical_value(body, maximum)?; let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()); out.extend_from_slice(body); Ok(out)
}
/// Effective response bound is both the selected core allowance and V3's cap.
pub(crate) fn response_limit(selected: u64) -> Result<usize, LabError> {
    need((1..=16 * 1024 * 1024).contains(&selected))?; Ok(selected.min(RESPONSE_MAX as u64) as usize)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FilePin {
    pub(crate) path: String, pub(crate) sha256: String, pub(crate) dev: u64, pub(crate) ino: u64,
    pub(crate) uid: u64, pub(crate) gid: u64, pub(crate) mode: u64, pub(crate) nlink: u64,
    pub(crate) size: u64, pub(crate) mtime_ns: u64, pub(crate) ctime_ns: u64,
}
impl FilePin {
    pub(crate) fn validate(&self, maximum: u64) -> Result<(), LabError> {
        absolute(&self.path)?; validate_digest(&self.sha256)?;
        need(self.uid == 0 && self.gid == 0 && self.nlink == 1 && self.size <= maximum
            && [0o400,0o444,0o555,0o644,0o755].contains(&self.mode))
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryPin { pub(crate) dev: u64, pub(crate) ino: u64, pub(crate) uid: u64, pub(crate) gid: u64, pub(crate) mode: u64 }
impl DirectoryPin { pub(crate) fn validate(&self) -> Result<(), LabError> { positive(self.ino) } }
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerSelection {
    pub(crate) unit_name: String, pub(crate) pid: u64, pub(crate) start_ticks: u64, pub(crate) uid: u64, pub(crate) gid: u64,
    pub(crate) executable: FilePin, pub(crate) argv: Vec<String>, pub(crate) cgroup: String,
    pub(crate) namespaces: BTreeMap<String, String>, pub(crate) unit_files: Vec<FilePin>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DockerSocket { pub(crate) dev: u64, pub(crate) ino: u64, pub(crate) uid: u64, pub(crate) gid: u64, pub(crate) mode: u64, pub(crate) kernel_inode: u64 }
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DockerSelection {
    pub(crate) unit_name: String, pub(crate) pid: u64, pub(crate) start_ticks: u64, pub(crate) uid: u64, pub(crate) gid: u64,
    pub(crate) executable: FilePin, pub(crate) argv: Vec<String>, pub(crate) cgroup: String,
    pub(crate) namespaces: BTreeMap<String, String>, pub(crate) unit_files: Vec<FilePin>,
    pub(crate) socket: DockerSocket, pub(crate) cgroup_directory: DirectoryPin,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialSelection {
    pub(crate) principal_sha256: String, pub(crate) credential_enrollment_sha256: String,
    pub(crate) registry_domain: String, pub(crate) expires_unix_seconds: u64, pub(crate) credential_sha256: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credential { pub(crate) file: FilePin, pub(crate) selected: CredentialSelection }
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Target {
    pub(crate) source_image_id: String, pub(crate) manifest_digest: String, pub(crate) config_digest: String,
    pub(crate) destination: String, pub(crate) platform: String,
}
impl Target {
    pub(crate) fn validate(&self) -> Result<(), LabError> {
        for s in [&self.source_image_id, &self.manifest_digest, &self.config_digest] { image(s)?; }
        need(self.source_image_id == self.manifest_digest && self.platform == "linux/amd64"
            && self.destination == format!("{REPOSITORY}:transfer-{}", &self.manifest_digest[7..]))
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectedTarget {
    pub(crate) source_image_id: String, pub(crate) manifest_digest: String, pub(crate) config_digest: String,
    pub(crate) destination: String, pub(crate) platform: String,
    pub(crate) manifest_file: FilePin, pub(crate) config_file: FilePin, pub(crate) maximum_layer_bytes: u64,
}
impl SelectedTarget {
    pub(crate) fn target(&self) -> Target { Target { source_image_id:self.source_image_id.clone(), manifest_digest:self.manifest_digest.clone(),
        config_digest:self.config_digest.clone(), destination:self.destination.clone(), platform:self.platform.clone() } }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub(crate) generation: String, pub(crate) specification_id: String, pub(crate) request_sha256: String,
    pub(crate) declaration_sha256: String, pub(crate) instrument_sha256: String, pub(crate) enrollment_id: String,
    pub(crate) cost_policy_sha256: String, pub(crate) owner_id: String, pub(crate) directive_sha256: String,
}
impl Binding {
    fn validate(&self) -> Result<(), LabError> {
        validate_id(&self.generation)?; validate_id(&self.owner_id)?;
        for s in [&self.specification_id,&self.request_sha256,&self.declaration_sha256,&self.instrument_sha256,
            &self.enrollment_id,&self.cost_policy_sha256,&self.directive_sha256] { validate_digest(s)?; } Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bounds {
    pub(crate) preparation_seconds: u64, pub(crate) transfer_seconds: u64, pub(crate) total_seconds: u64,
    pub(crate) maximum_output_bytes: u64, pub(crate) release_before_unix_seconds: u64,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Window { pub(crate) not_before_unix_seconds: u64, pub(crate) expires_unix_seconds: u64 }
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectionDocument {
    pub(crate) schema_version: u32, pub(crate) profile: String, pub(crate) operation_id: String,
    pub(crate) generation: String, pub(crate) boot_id: String, pub(crate) sources: BTreeMap<String, FilePin>,
    pub(crate) tools: BTreeMap<String, FilePin>, pub(crate) owner: OwnerSelection, pub(crate) docker: DockerSelection,
    pub(crate) credential: Credential, pub(crate) target: SelectedTarget, pub(crate) binding: Binding,
    pub(crate) bounds: Bounds, pub(crate) evidence: BTreeMap<String, FilePin>,
    pub(crate) directories: BTreeMap<String, DirectoryPin>, pub(crate) window: Window,
}
/// Validated record syntax/bindings, not physical custody or eligibility.
pub(crate) struct WorkerSelection { document: SelectionDocument, raw: Vec<u8>, sha256: String }
impl WorkerSelection {
    pub(crate) fn document(&self) -> &SelectionDocument { &self.document }
    pub(crate) fn raw(&self) -> &[u8] { &self.raw }
    pub(crate) fn sha256(&self) -> &str { &self.sha256 }
    pub(crate) fn check_wall_time(&self, now: u64) -> Result<(), LabError> {
        let d = &self.document; positive(now)?;
        need(now >= d.window.not_before_unix_seconds && now < d.bounds.release_before_unix_seconds
            && now.checked_add(1).ok_or_else(refused)? < d.window.expires_unix_seconds.min(d.credential.selected.expires_unix_seconds))
    }
}

fn process_selection(unit: &str, pid: u64, start: u64, exe: &FilePin, argv: &[String], cgroup: &str,
    ns: &BTreeMap<String,String>, files: &[FilePin], docker: bool) -> Result<(), LabError> {
    need(pid > 0 && pid <= i32::MAX as u64)?; positive(start)?; exe.validate(128 * 1024 * 1024)?;
    need(!argv.is_empty() && argv.len() <= 32 && argv[0] == exe.path
        && argv.iter().all(|s| !s.is_empty() && s.len() <= 8192 && !s.contains('\0')))?;
    namespaces(ns)?; need(cgroup == format!("0::/system.slice/{unit}\n") && (1..=10).contains(&files.len()))?;
    let fragments: Vec<String> = if docker { vec![format!("/etc/systemd/system/{unit}"),format!("/usr/lib/systemd/system/{unit}")] }
        else { vec![format!("/etc/systemd/system/{unit}")] };
    let mut seen = BTreeSet::new();
    for (i, pin) in files.iter().enumerate() {
        pin.validate(1024 * 1024)?; need(seen.insert(pin.path.as_str()))?;
        if i == 0 { need(fragments.contains(&pin.path))?; }
        else { let (parent, leaf) = pin.path.rsplit_once('/').ok_or_else(refused)?;
            need(fragments.iter().any(|p| parent == format!("{p}.d")) && leaf.ends_with(".conf"))?; }
    } Ok(())
}
pub(crate) fn parse_worker_selection(raw: &[u8]) -> Result<WorkerSelection, LabError> {
    let d: SelectionDocument = parsed(raw, SELECTION_MAX)?;
    need(d.schema_version == 1 && d.profile == "rust_registry_publication_worker_v1")?;
    validate_digest(&d.operation_id)?; validate_id(&d.generation)?; boot(&d.boot_id)?;
    exact_keys(&d.sources, &SOURCES)?; exact_keys(&d.tools, &["python","docker"])?;
    let inventory: BTreeMap<_,_> = d.sources.iter().map(|(name,pin)| (name.clone(),pin.sha256.clone())).collect();
    let root = format!("/opt/research-lab-registry-publication-worker-sha256-{}/research_lab/",sha(&small(&inventory,REQUEST_MAX)?));
    for (name,pin) in &d.sources { pin.validate(256 * 1024)?; need(pin.mode == 0o444 && pin.path == format!("{root}{name}"))?; }
    for (name,expected) in [("__init__.py",INIT_SOURCE),("contracts.py",CONTRACTS_SOURCE),("docker_registry_transfer.py",BASE_SOURCE),
        ("docker_registry_transfer_cloud_v2.py",TRANSFER_SOURCE),("rust_registry_publication_worker_v1.py",WORKER_SOURCE)] {
        need(d.sources[name].sha256 == expected)?;
    }
    for p in d.tools.values() { p.validate(128 * 1024 * 1024)?; }
    need(d.tools["docker"].path == "/usr/bin/docker")?;
    let o=&d.owner; need(o.unit_name == OWNER_UNIT && o.uid == 11001 && o.gid == 11001
        && o.argv.get(1).map(String::as_str) == Some("serve-administrative-registry-v1"))?;
    process_selection(OWNER_UNIT,o.pid,o.start_ticks,&o.executable,&o.argv,&o.cgroup,&o.namespaces,&o.unit_files,false)?;
    let p=&d.docker; need(p.unit_name == "docker.service" && p.uid == 0 && p.gid == 0)?;
    process_selection("docker.service",p.pid,p.start_ticks,&p.executable,&p.argv,&p.cgroup,&p.namespaces,&p.unit_files,true)?;
    need(p.socket.uid == 0 && p.socket.mode & 0o170000 == 0o140000 && p.socket.mode & 0o007 == 0)?;
    p.cgroup_directory.validate()?;
    d.credential.file.validate(32768)?; let c=&d.credential.selected;
    for s in [&c.principal_sha256,&c.credential_enrollment_sha256,&c.credential_sha256] { validate_digest(s)?; }
    positive(c.expires_unix_seconds)?; need(c.registry_domain == REGISTRY && d.credential.file.mode == 0o400)?;
    let t=&d.target; t.target().validate()?; t.manifest_file.validate(1024*1024)?; t.config_file.validate(1024*1024)?;
    need((1..=16*1024*1024*1024).contains(&t.maximum_layer_bytes)
        && t.manifest_file.sha256 == t.manifest_digest[7..] && t.config_file.sha256 == t.config_digest[7..])?;
    d.binding.validate()?; need(d.binding.generation == d.generation)?;
    let b=&d.bounds; need((1..=120).contains(&b.preparation_seconds) && (1..=900).contains(&b.transfer_seconds)
        && (1024..=2*1024*1024).contains(&b.maximum_output_bytes)
        && b.total_seconds >= b.preparation_seconds.checked_add(b.transfer_seconds).ok_or_else(refused)? && b.total_seconds <= 1050)?;
    positive(b.release_before_unix_seconds)?;
    exact_keys(&d.evidence,&["permission","allocation","source_fence","principal","credential_enrollment","exclusive_custody"])?;
    for p in d.evidence.values() { p.validate(1024*1024)?; }
    need(d.evidence["principal"].sha256 == c.principal_sha256 && d.evidence["credential_enrollment"].sha256 == c.credential_enrollment_sha256)?;
    positive(d.window.not_before_unix_seconds)?;
    need(d.window.expires_unix_seconds > d.window.not_before_unix_seconds
        && b.release_before_unix_seconds.checked_add(b.transfer_seconds).ok_or_else(refused)? <= d.window.expires_unix_seconds.min(c.expires_unix_seconds))?;
    exact_keys(&d.directories,&["operation","socket","workspace"])?;
    for p in d.directories.values() { p.validate()?; }
    let op=&d.directories["operation"]; let sock=&d.directories["socket"];
    need(op.uid == 0 && op.gid == 0 && op.mode == 0o700 && &d.directories["workspace"] == op
        && sock.uid == 0 && sock.gid == 11001 && sock.mode == 0o710)?;
    Ok(WorkerSelection { document:d, raw:raw.to_vec(), sha256:sha(raw) })
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Context {
    pub(crate) generation: String, pub(crate) session_sha256: String, pub(crate) execution_id: String,
    pub(crate) attempt_id: String, pub(crate) worker_id: String, pub(crate) specification_id: String,
    pub(crate) request_sha256: String, pub(crate) declaration_sha256: String, pub(crate) instrument_sha256: String,
    pub(crate) enrollment_id: String, pub(crate) cost_policy_sha256: String, pub(crate) owner_id: String, pub(crate) directive_sha256: String,
}
impl Context {
    pub(crate) fn validate_for(&self, selected: &WorkerSelection) -> Result<(), LabError> {
        for s in [&self.generation,&self.execution_id,&self.attempt_id,&self.worker_id,&self.owner_id] { validate_id(s)?; }
        for s in [&self.session_sha256,&self.specification_id,&self.request_sha256,&self.declaration_sha256,
            &self.instrument_sha256,&self.enrollment_id,&self.cost_policy_sha256,&self.directive_sha256] { validate_digest(s)?; }
        let b=Binding { generation:self.generation.clone(),specification_id:self.specification_id.clone(),request_sha256:self.request_sha256.clone(),
            declaration_sha256:self.declaration_sha256.clone(),instrument_sha256:self.instrument_sha256.clone(),enrollment_id:self.enrollment_id.clone(),
            cost_policy_sha256:self.cost_policy_sha256.clone(),owner_id:self.owner_id.clone(),directive_sha256:self.directive_sha256.clone() };
        need(b == selected.document.binding)
    }
    pub(crate) fn sha256(&self) -> Result<String, LabError> { Ok(sha(&small(self, REQUEST_MAX)?)) }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerIdentity {
    pub(crate) pid: u64, pub(crate) start_ticks: u64, pub(crate) worker_source_sha256: String,
    pub(crate) python_sha256: String, pub(crate) argv_sha256: String, pub(crate) uid: u64, pub(crate) gid: u64,
    pub(crate) boot_id: String, pub(crate) cgroup: String, pub(crate) namespaces: BTreeMap<String,String>,
}
impl WorkerIdentity {
    fn validate(&self, selected: &WorkerSelection) -> Result<(), LabError> {
        let d=&selected.document; need(self.pid>0 && self.pid <= i32::MAX as u64 && self.uid == 0 && self.gid == 0)?;
        positive(self.start_ticks)?; boot(&self.boot_id)?; namespaces(&self.namespaces)?;
        need(self.boot_id == d.boot_id && self.worker_source_sha256 == WORKER_SOURCE && self.python_sha256 == d.tools["python"].sha256)?;
        validate_digest(&self.argv_sha256)?;
        let argv=[d.tools["python"].path.as_str(),"-I","-S","-B",d.sources["rust_registry_publication_worker_v1.py"].path.as_str()];
        let mut bytes=Vec::new(); for s in argv { bytes.extend_from_slice(s.as_bytes()); bytes.push(0); }
        need(self.argv_sha256 == sha(&bytes) && self.cgroup.starts_with("0::/") && self.cgroup.ends_with('\n')
            && self.cgroup.len() <= 4096 && self.cgroup.bytes().filter(|c| *c == b'\n').count() == 1 && !self.cgroup.contains('\0'))
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hello { pub(crate) schema_version: u32, pub(crate) kind: String, pub(crate) challenge: String,
    pub(crate) selection_sha256: String, pub(crate) worker: WorkerIdentity }
pub(crate) fn parse_hello(raw: &[u8], selected: &WorkerSelection, expected_worker: &WorkerIdentity) -> Result<Hello, LabError> {
    let hello:Hello=parsed(raw,REQUEST_MAX)?; validate_digest(&hello.challenge)?; hello.worker.validate(selected)?;
    need(hello.schema_version == 1 && hello.kind == "hello" && hello.selection_sha256 == selected.sha256
        && &hello.worker == expected_worker)?; Ok(hello)
}
fn check_hello(hello:&Hello,selected:&WorkerSelection)->Result<(),LabError> {
    validate_digest(&hello.challenge)?; hello.worker.validate(selected)?;
    need(hello.schema_version==1 && hello.kind=="hello" && hello.selection_sha256==selected.sha256)
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrepareFrame { pub(crate) schema_version:u32, pub(crate) kind:String, pub(crate) challenge:String,
    pub(crate) selection_sha256:String, pub(crate) context:Context }
pub(crate) fn encode_prepare(selected:&WorkerSelection,hello:&Hello,context:&Context)->Result<Vec<u8>,LabError> {
    check_hello(hello,selected)?; context.validate_for(selected)?;
    small(&PrepareFrame{schema_version:1,kind:"prepare".into(),challenge:hello.challenge.clone(),
        selection_sha256:selected.sha256.clone(),context:context.clone()},REQUEST_MAX)
}
pub(crate) fn parse_prepare(raw:&[u8],selected:&WorkerSelection,hello:&Hello)->Result<PrepareFrame,LabError> {
    check_hello(hello,selected)?; let p:PrepareFrame=parsed(raw,REQUEST_MAX)?; p.context.validate_for(selected)?;
    need(p.schema_version==1 && p.kind=="prepare" && p.challenge==hello.challenge && p.selection_sha256==selected.sha256)?; Ok(p)
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PreparedWire { schema_version:u32,kind:String,preparation_sha256:String,profile:String,challenge:String,
    selection_sha256:String,context:Context,target:Target,worker:WorkerIdentity,deadline_unix_seconds:u64 }
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PreparedBody { schema_version:u32,profile:String,challenge:String,selection_sha256:String,context:Context,
    target:Target,worker:WorkerIdentity,deadline_unix_seconds:u64 }
/// Only validated comparison data; this is not PreparedRegistrySend/a permit.
pub(crate) struct PreparedFrame { body:PreparedBody, preparation_sha256:String, raw:Vec<u8>, original:Vec<u8>, validated_at:u64 }
impl PreparedFrame {
    pub(crate) fn selection_sha256(&self)->&str { &self.body.selection_sha256 }
    pub(crate) fn preparation_sha256(&self)->&str { &self.preparation_sha256 }
    pub(crate) fn context(&self)->&Context { &self.body.context }
    pub(crate) fn target(&self)->&Target { &self.body.target }
    pub(crate) fn worker(&self)->&WorkerIdentity { &self.body.worker }
    pub(crate) fn raw(&self)->&[u8] { &self.raw }
    pub(crate) fn prepared_original(&self)->&[u8] { &self.original }
    pub(crate) fn deadline_unix_seconds(&self)->u64 { self.body.deadline_unix_seconds }
}
pub(crate) fn parse_prepared(raw:&[u8],selected:&WorkerSelection,hello:&Hello,context:&Context,now:u64)->Result<PreparedFrame,LabError> {
    check_hello(hello,selected)?; context.validate_for(selected)?; selected.check_wall_time(now)?;
    let p:PreparedWire=parsed(raw,REQUEST_MAX)?; p.target.validate()?;
    need(p.schema_version==1 && p.kind=="prepared" && p.profile=="prepared_registry_publication_v1"
        && p.challenge==hello.challenge && p.selection_sha256==selected.sha256 && p.context==*context
        && p.target==selected.document.target.target() && p.worker==hello.worker
        && p.deadline_unix_seconds==selected.document.bounds.release_before_unix_seconds && now<p.deadline_unix_seconds)?;
    let body=PreparedBody{schema_version:p.schema_version,profile:p.profile,challenge:p.challenge,selection_sha256:p.selection_sha256,
        context:p.context,target:p.target,worker:p.worker,deadline_unix_seconds:p.deadline_unix_seconds};
    let original=small(&body,REQUEST_MAX)?; need(sha(&original)==p.preparation_sha256)?;
    Ok(PreparedFrame{body,preparation_sha256:p.preparation_sha256,raw:raw.to_vec(),original,validated_at:now})
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Consumption { pub(crate) command_id:String,pub(crate) request_hash:String,pub(crate) sequence:u64,pub(crate) head:String }
impl Consumption { pub(crate) fn validate(&self)->Result<(),LabError> { validate_id(&self.command_id)?;validate_digest(&self.request_hash)?;positive(self.sequence)?;validate_digest(&self.head) } }
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReleaseWire { schema_version:u32,kind:String,challenge:String,selection_sha256:String,preparation_sha256:String,
    context_sha256:String,consumption:Consumption }
pub(crate) struct ReleaseFrame { wire:ReleaseWire,raw:Vec<u8> }
impl ReleaseFrame { pub(crate) fn raw(&self)->&[u8] { &self.raw } pub(crate) fn consumption(&self)->&Consumption { &self.wire.consumption } }
pub(crate) fn encode_release(prepared:&PreparedFrame,consumption:&Consumption,now:u64)->Result<Vec<u8>,LabError> {
    consumption.validate()?;positive(now)?;need(now>=prepared.validated_at && now<prepared.body.deadline_unix_seconds)?;
    small(&ReleaseWire{schema_version:1,kind:"release".into(),challenge:prepared.body.challenge.clone(),selection_sha256:prepared.body.selection_sha256.clone(),
        preparation_sha256:prepared.preparation_sha256.clone(),context_sha256:prepared.body.context.sha256()?,consumption:consumption.clone()},REQUEST_MAX)
}
pub(crate) fn parse_release(raw:&[u8],prepared:&PreparedFrame)->Result<ReleaseFrame,LabError> {
    let p:ReleaseWire=parsed(raw,REQUEST_MAX)?;p.consumption.validate()?;
    need(p.schema_version==1 && p.kind=="release" && p.challenge==prepared.body.challenge && p.selection_sha256==prepared.body.selection_sha256
        && p.preparation_sha256==prepared.preparation_sha256 && p.context_sha256==prepared.body.context.sha256()?)?;
    Ok(ReleaseFrame{wire:p,raw:raw.to_vec()})
}

/// Private raw artifact data. Intentionally no Debug implementation/body logs.
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawObject { pub(crate) base64:String,pub(crate) sha256:String,pub(crate) size_bytes:u64 }
impl RawObject {
    pub(crate) fn bytes(&self,maximum:usize)->Result<Vec<u8>,LabError> {
        need(maximum<=RESPONSE_MAX && self.size_bytes<=maximum as u64 && self.base64.len()<=maximum.div_ceil(3)*4)?;
        validate_digest(&self.sha256)?;let raw=STANDARD.decode(&self.base64).map_err(|_|refused())?;
        need(raw.len() as u64==self.size_bytes && sha(&raw)==self.sha256 && STANDARD.encode(&raw)==self.base64)?;Ok(raw)
    }
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct OriginalReference { pub(crate) sha256:String,pub(crate) size_bytes:u64,pub(crate) dev:u64,pub(crate) ino:u64 }
impl OriginalReference { fn validate(&self)->Result<(),LabError> { validate_digest(&self.sha256)?;positive(self.ino)?;need(self.size_bytes>0 && self.size_bytes<=RESPONSE_MAX as u64) } }
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessResult { pub(crate) returncode:Option<i32>,pub(crate) failure:Option<String>,pub(crate) stdout:RawObject,pub(crate) stderr:RawObject }
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct StageReceipt { pub(crate) stage:String,pub(crate) request:RawObject,pub(crate) result:Option<ProcessResult> }
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransferProjection {
    pub(crate) source_image_id:String,pub(crate) expected_manifest_digest:String,pub(crate) destination:String,pub(crate) platform:String,
    pub(crate) push_invocations:u64,pub(crate) readback_required:bool,pub(crate) publication_accepted:bool,
    pub(crate) image_qualified:bool,pub(crate) daemon_activity_stopped:bool,pub(crate) inspection_contract:String,
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransferReport {
    pub(crate) schema_version:u32,pub(crate) profile:String,pub(crate) selection_sha256:String,pub(crate) worker:WorkerIdentity,
    pub(crate) preparation_sha256:String,pub(crate) accepted_release:OriginalReference,pub(crate) challenge:String,pub(crate) target:Target,
    pub(crate) transfer_entered:bool,pub(crate) outcome:String,pub(crate) failure_code:Option<String>,pub(crate) projection:Option<TransferProjection>,
    pub(crate) receipts:Vec<StageReceipt>,pub(crate) cleanup_complete:bool,pub(crate) readback_required:bool,
    pub(crate) publication_accepted:bool,pub(crate) daemon_activity_stopped:bool,pub(crate) automatic_retry:bool,pub(crate) financial_authority:bool,
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WithheldReport { pub(crate) schema_version:u32,pub(crate) profile:String,pub(crate) outcome:String,
    pub(crate) private_originals_withheld:bool,pub(crate) report:OriginalReference,pub(crate) readback_required:bool,
    pub(crate) publication_accepted:bool,pub(crate) automatic_retry:bool }
/// Neither variant authenticates provenance, proves publication or settles cost.
pub(crate) enum UntrustedFinal { Transfer{report:TransferReport,raw:Vec<u8>},Withheld{report:WithheldReport,raw:Vec<u8>} }
impl UntrustedFinal {
    pub(crate) fn raw(&self)->&[u8] { match self { Self::Transfer{raw,..}|Self::Withheld{raw,..}=>raw } }
    pub(crate) fn requires_authenticated_readback(&self)->bool { true }
}

fn expected_args(stage:usize,target:&Target)->Vec<String> {
    let words:Vec<&str>=match stage {
        0=>vec!["version","--format","{{json .}}"],
        1=>vec!["image","inspect","--platform","linux/amd64","--format","{{json .}}",&target.source_image_id],
        2=>vec!["image","tag",&target.source_image_id,&target.destination],
        3=>vec!["image","inspect","--platform","linux/amd64","--format","{{json .}}",&target.destination],
        _=>vec!["image","push","--platform","linux/amd64",&target.destination],
    };words.into_iter().map(str::to_owned).collect()
}
fn validate_receipts(report:&TransferReport,selected:&WorkerSelection,candidate:bool)->Result<(),LabError> {
    need(report.receipts.len()<=5 && (!candidate || report.receipts.len()==5))?;
    let mut total=0usize;let mut workspace:Option<String>=None;
    for (index,item) in report.receipts.iter().enumerate() {
        need(item.stage==STAGES[index])?;let request=item.request.bytes(REQUEST_MAX)?;
        #[derive(Deserialize)] #[serde(deny_unknown_fields)] struct Request { argv:Vec<String> }
        let request:Request=parsed(&request,REQUEST_MAX)?;
        let prefix=format!("/srv/research-lab-private/admin-registry-worker-{}/docker-transfer-cloud400-",selected.document.operation_id);
        need(request.argv.len()>=5 && request.argv[0]=="/usr/bin/docker" && request.argv[1]=="--config"
            && request.argv[3]=="--host" && request.argv[4]=="unix:///var/run/docker.sock")?;
        absolute(&request.argv[2])?;let suffix=request.argv[2].strip_prefix(&prefix).ok_or_else(refused)?;
        need(!suffix.is_empty() && suffix.len()<=64 && suffix.bytes().all(|c| c.is_ascii_alphanumeric() || c==b'_' || c==b'-'))?;
        if let Some(old)=&workspace { need(old==&request.argv[2])?; } else { workspace=Some(request.argv[2].clone()); }
        need(&request.argv[5..]==expected_args(index,&report.target).as_slice())?;
        match &item.result {
            None=>need(!candidate && index+1==report.receipts.len())?,
            Some(result)=>{
                need(result.returncode.map(|v|(-255..=255).contains(&v)).unwrap_or(true)
                    && result.failure.as_deref().map(|v|["timeout","output_limit","process_error","cleanup_error"].contains(&v)).unwrap_or(true)
                    && (result.returncode.is_some() || result.failure.is_some()))?;
                let out=result.stdout.bytes(selected.document.bounds.maximum_output_bytes as usize)?;
                let err=result.stderr.bytes(selected.document.bounds.maximum_output_bytes as usize)?;
                total=total.checked_add(out.len()).and_then(|v|v.checked_add(err.len())).ok_or_else(refused)?;
                need(total<=selected.document.bounds.maximum_output_bytes as usize)?;
                if candidate || index+1<report.receipts.len() { need(result.returncode==Some(0) && result.failure.is_none())?; }
            }
        }
    } Ok(())
}
pub(crate) fn parse_final(raw:&[u8],selected:&WorkerSelection,prepared:&PreparedFrame,release:&ReleaseFrame,selected_response_limit:u64)->Result<UntrustedFinal,LabError> {
    let limit=response_limit(selected_response_limit)?;let v=canonical_value(raw,limit)?;
    // Revalidate the exact release association even though its struct fields
    // are private. No final report can change this operation's accepted bytes.
    let checked=parse_release(release.raw(),prepared)?;need(checked.wire==release.wire)?;
    need(prepared.body.selection_sha256==selected.sha256 && prepared.body.target==selected.document.target.target())?;
    match v.get("profile").and_then(Value::as_str) {
        Some("registry_publication_private_report_withheld_v1")=>{
            let r:WithheldReport=from_value(v)?;r.report.validate()?;
            need(r.schema_version==1 && r.outcome=="unknown" && r.private_originals_withheld && r.readback_required
                && !r.publication_accepted && !r.automatic_retry)?;
            Ok(UntrustedFinal::Withheld{report:r,raw:raw.to_vec()})
        }
        Some("owned_root_registry_transfer_report_v1")=>{
            // Serde Option permits an omitted field by default. V3 emits these
            // nullable members explicitly; omission must not become null.
            need(v.get("failure_code").is_some() && v.get("projection").is_some())?;
            for item in v.get("receipts").and_then(Value::as_array).ok_or_else(refused)? {
                let result=item.get("result").ok_or_else(refused)?;
                if !result.is_null() { need(result.get("returncode").is_some() && result.get("failure").is_some())?; }
            }
            let r:TransferReport=from_value(v)?;r.accepted_release.validate()?;
            need(r.schema_version==1 && r.selection_sha256==selected.sha256 && r.worker==prepared.body.worker
                && r.preparation_sha256==prepared.preparation_sha256 && r.challenge==prepared.body.challenge
                && r.target==prepared.body.target && r.accepted_release.sha256==sha(release.raw())
                && r.accepted_release.size_bytes==release.raw().len() as u64 && r.transfer_entered
                && r.readback_required && !r.publication_accepted && !r.daemon_activity_stopped && !r.automatic_retry && !r.financial_authority)?;
            let candidate=r.outcome=="transfer_candidate";
            need(candidate || r.outcome=="unknown")?;
            if candidate {
                need(r.failure_code.is_none() && r.cleanup_complete)?;let p=r.projection.as_ref().ok_or_else(refused)?;
                need(p.source_image_id==r.target.source_image_id && p.expected_manifest_digest==r.target.manifest_digest
                    && p.destination==r.target.destination && p.platform==r.target.platform && p.push_invocations==1
                    && p.readback_required && !p.publication_accepted && !p.image_qualified && !p.daemon_activity_stopped
                    && p.inspection_contract=="cloud29-single-manifest-v2")?;
            } else { need(r.projection.is_none() && r.failure_code.as_deref()==Some("transfer_refused_or_unknown"))?; }
            validate_receipts(&r,selected,candidate)?;Ok(UntrustedFinal::Transfer{report:r,raw:raw.to_vec()})
        }
        _=>Err(refused()),
    }
}

#[derive(Clone,Copy,PartialEq,Eq)]
pub(crate) enum StaticDescriptorDomain { SenderReleaseV1,SenderDefinitionV1,CostPolicyV1 }
impl StaticDescriptorDomain { fn profile(self)->&'static str { match self {
    Self::SenderReleaseV1=>"registry_sender_release_v1",Self::SenderDefinitionV1=>"fixed_admin_registry_sender_v1",Self::CostPolicyV1=>"fixed_admin_registry_cost_policy_v1" } } }
/// Domain/header hash only. Sender/Root must separately define and validate each
/// complete closed descriptor schema. This does not validate/issue eligibility.
pub(crate) fn canonical_static_descriptor_hash(domain:StaticDescriptorDomain,raw:&[u8])->Result<String,LabError> {
    let v=canonical_value(raw,SELECTION_MAX)?;
    need(v.get("schema_version").and_then(Value::as_u64)==Some(1)
        && v.get("profile").and_then(Value::as_str)==Some(domain.profile()))?;Ok(sha(raw))
}
/// V3 has no read/reconnect/collection opcode. No push-password substitution.
pub(crate) fn unsupported_read_actor()->Result<(),LabError> {
    Err(LabError::Invalid("registry read actor protocol is not implemented or qualified".into()))
}

// Pure shared metadata validation only. None of these comparison records is a
// source/kernel observation, qualification, receipt or effect permit.
pub(crate) fn validate_boot_id(value:&str)->Result<(),LabError>{boot(value)}
pub(crate) fn validate_read_owner(o:&OwnerSelection)->Result<(),LabError>{
    need(o.unit_name==OWNER_UNIT&&o.uid==11001&&o.gid==11001&&o.argv.len()>=2
        &&o.argv[1]=="serve-administrative-registry-v1")?;
    process_selection(OWNER_UNIT,o.pid,o.start_ticks,&o.executable,&o.argv,&o.cgroup,&o.namespaces,&o.unit_files,false)
}
pub(crate) fn validate_read_actor_identity(i:&WorkerIdentity,source:&FilePin,python:&FilePin,expected_boot:&str)->Result<(),LabError>{
    source.validate(128*1024)?;python.validate(128*1024*1024)?;
    need(i.pid>0&&i.pid<=i32::MAX as u64&&i.uid==0&&i.gid==0&&i.boot_id==expected_boot
        &&i.worker_source_sha256==source.sha256&&i.python_sha256==python.sha256)?;
    positive(i.start_ticks)?;boot(&i.boot_id)?;namespaces(&i.namespaces)?;
    let mut argv=vec![];for word in [python.path.as_str(),"-I","-S","-B",source.path.as_str()]{argv.extend_from_slice(word.as_bytes());argv.push(0);}
    need(i.argv_sha256==sha(&argv)&&i.cgroup.starts_with("0::/")&&i.cgroup.ends_with('\n')&&i.cgroup.len()<=4096
        &&i.cgroup.bytes().filter(|c|*c==b'\n').count()==1&&!i.cgroup.contains('\0'))
}

#[cfg(test)]
#[path = "registry_protocol_tests.rs"]
mod tests;
