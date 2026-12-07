//! Explicit read-only inspection of the fixed Tiny host collector.
//! Only a live protected root socket exchange creates a fresh observation.
//! Findings never construct activation, resource or spending authority.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
use crate::retired_source_checker::FileIdentity;
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, path::{Path, PathBuf}, time::{Duration, Instant}};

const CONFIG_LIMIT: usize = 16384;
const REQUEST_LIMIT: usize = 4096;
const RESPONSE_LIMIT: usize = 131072;
const SOCKET: &str = "/run/onesesh-tiny-collector-v1/check.sock";
const FRESHNESS: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientEnrollment {
    pub schema_version: u32,
    pub profile: String,
    pub socket_path: PathBuf,
    pub socket_identity: FileIdentity,
    pub socket_directory_identity: FileIdentity,
    pub client_uid: u32,
    pub client_gid: u32,
    pub timeout_seconds: u32,
    pub collector_configuration_sha256: String,
    pub collector_release_sha256: String,
    pub boot_id: String,
    pub generation: String,
    pub activation_sha256: String,
    pub target_sha256: String,
    #[serde(default, skip_serializing_if="Option::is_none",deserialize_with="nonnull_scope_selection")]
    pub supervised_scope_selection:Option<lab_core::existing_host::staged::scope::ScopeSelectionV1>,
}

fn nonnull_scope_selection<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<lab_core::existing_host::staged::scope::ScopeSelectionV1>,D::Error>{lab_core::existing_host::staged::scope::ScopeSelectionV1::deserialize(d).map(Some)}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema_version: u32,
    profile: &'static str,
    nonce: String,
    command_request_sha256: String,
    generation: String,
    activation_sha256: String,
    target_sha256: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus { Matched, Mismatch, Unavailable }

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub status: FindingStatus,
    pub code: String,
    pub original_roles: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Findings {
    pub physical_journal: Finding,
    pub service_package: Finding,
    pub coordinator_peer: Finding,
    pub image: Finding,
    pub canonical_storage: Finding,
    pub operating_window: Finding,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "nonnull_finding")]
    pub worker_service: Option<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "nonnull_finding")]
    pub host_resources: Option<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "nonnull_finding")]
    pub docker_endpoint: Option<Finding>,
}

// An omitted old-wire field is allowed; explicit null is never equivalent to absence.
fn nonnull_finding<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Finding>, D::Error> {
    Finding::deserialize(d).map(Some)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Original {
    pub sha256: String,
    pub bytes: u64,
    pub body_base64: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedResponse {
    pub schema_version: u32,
    pub profile: String,
    pub nonce: String,
    pub command_request_sha256: String,
    pub generation: String,
    pub activation_sha256: String,
    pub target_sha256: String,
    pub collector_configuration_sha256: String,
    pub collector_release_sha256: String,
    pub boot_id: String,
    pub started_monotonic_ns: u64,
    pub completed_monotonic_ns: u64,
    pub findings: Findings,
    pub originals: BTreeMap<String, Original>,
}

pub struct FreshObservation {
    response: ObservedResponse,
    bytes: Vec<u8>,
    expires: Instant,
}
impl FreshObservation {
    pub fn response(&self) -> &ObservedResponse { &self.response }
    pub fn original_bytes(&self) -> &[u8] { &self.bytes }
    pub fn is_fresh(&self) -> bool { Instant::now() < self.expires }
}

pub struct FixedTinyCollector {
    enrollment: ClientEnrollment,
    path: PathBuf,
    expected_sha256: String,
    #[cfg(target_os = "linux")]
    identity: FileIdentity,
}

fn require(value: bool, message: &str) -> Result<(), LabError> {
    if value { Ok(()) } else { Err(LabError::Invalid(message.into())) }
}
fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value)
        .map_err(|_| LabError::Invalid("collector encoding failed".into()))?)
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8], maximum: usize) -> Result<T, LabError> {
    require(!bytes.is_empty() && bytes.len() <= maximum, "collector object exceeds bound")?;
    let value = lab_core::decode_record_json(bytes)?;
    require(lab_core::canonical_record_bytes(&value)? == bytes, "collector object is not canonical")?;
    serde_json::from_value(value).map_err(|_| LabError::Invalid("collector fields differ".into()))
}
fn validate_enrollment(e: &ClientEnrollment) -> Result<(), LabError> {
    if let Some(selection)=&e.supervised_scope_selection{require(e.schema_version==6,"scope selection requires collector6")?;selection.validate()?;}
    require(((e.schema_version == 1 && e.profile == "fixed_tiny_collector_client_v1")
        || (e.schema_version == 2 && e.profile == "fixed_tiny_collector_client_v2")
        || (e.schema_version == 3 && e.profile == "fixed_tiny_collector_client_v3")
        || (e.schema_version == 4 && e.profile == "fixed_tiny_collector_client_v4")
        || (e.schema_version == 5 && e.profile == "fixed_tiny_collector_client_v5")
        || (e.schema_version == 6 && e.profile == "fixed_tiny_collector_client_v6"))
        && e.socket_path == Path::new(SOCKET)
        && e.client_uid != 0 && e.client_gid != 0
        && e.socket_identity.inode != 0 && e.socket_directory_identity.inode != 0
        && (1..=30).contains(&e.timeout_seconds), "collector client enrollment differs")?;
    lab_core::validate_id(&e.generation)?;
    require(e.boot_id.len() == 36 && e.boot_id.bytes().enumerate().all(|(i, c)|
        if [8, 13, 18, 23].contains(&i) { c == b'-' } else {
            c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
        }), "collector boot identity differs")?;
    for digest in [&e.collector_configuration_sha256, &e.collector_release_sha256,
                   &e.activation_sha256, &e.target_sha256] { lab_core::validate_digest(digest)?; }
    Ok(())
}

fn validate_response(bytes: &[u8], request: &Request, e: &ClientEnrollment,
                     began: u64, ended: u64) -> Result<ObservedResponse, LabError> {
    let r: ObservedResponse = parse(bytes, RESPONSE_LIMIT)?;
    require(r.schema_version == e.schema_version
        && r.profile == format!("fixed_tiny_preactivation_response_v{}", e.schema_version)
        && r.nonce == request.nonce && r.command_request_sha256 == request.command_request_sha256
        && r.generation == request.generation && r.activation_sha256 == request.activation_sha256
        && r.target_sha256 == request.target_sha256
        && r.collector_configuration_sha256 == e.collector_configuration_sha256
        && r.collector_release_sha256 == e.collector_release_sha256 && r.boot_id == e.boot_id
        && began <= r.started_monotonic_ns && r.started_monotonic_ns <= r.completed_monotonic_ns
        && r.completed_monotonic_ns <= ended
        && ended.checked_sub(r.started_monotonic_ns).is_some_and(|n| n <= 30_000_000_000),
        "collector response attribution or clock differs")?;
    require(r.findings.worker_service.is_some() == matches!(e.schema_version,4|5|6), "collector worker service version differs")?;
    require(r.findings.host_resources.is_some() == (matches!(e.schema_version,5|6)), "collector resource version differs")?;
    require(r.findings.docker_endpoint.is_some() == (e.schema_version == 6), "collector endpoint version differs")?;
    require(r.originals.len() <= if e.schema_version == 6 {14} else if e.schema_version == 5 {12} else if e.schema_version == 4 {10} else if e.schema_version == 3 {6} else if e.schema_version == 2 {5} else {4}, "collector original count exceeds bound")?;
    for (role, original) in &r.originals {
        require(["physical_journal", "coordinator_peer", "worker_manifest", "worker_files"].contains(&role.as_str())
            || (e.schema_version >= 2 && role == "canonical_storage")
            || (e.schema_version >= 3 && role == "operating_window_inspection")
            || (matches!(e.schema_version,4|5|6) && collector_v4::ROLES.contains(&role.as_str()))
            || (matches!(e.schema_version,5|6) && collector_v5::ROLES.contains(&role.as_str()))
            || (e.schema_version == 6 && collector_v6::ROLES.contains(&role.as_str())),
            "collector original role differs")?;
        lab_core::validate_digest(&original.sha256)?;
        let raw = STANDARD.decode(&original.body_base64)
            .map_err(|_| LabError::Invalid("collector original encoding differs".into()))?;
        require(raw.len() as u64 == original.bytes && raw.len() <= if matches!(e.schema_version,4|5|6) {32768} else {RESPONSE_LIMIT}
            && (!matches!(e.schema_version,4|5|6) || !raw.is_empty())
            && STANDARD.encode(&raw) == original.body_base64
            && sagrada_lab::sha256(&raw) == original.sha256, "collector original identity differs")?;
    }
    let mut referenced = BTreeSet::new();
    for (finding, matched, mismatch, unavailable) in [
        (&r.findings.physical_journal, "held_journal_observed", "physical_observer_refused", "physical_observer_unavailable"),
        (&r.findings.service_package, "protected_package_observed", "package_identity_differs", "package_unavailable"),
        (&r.findings.coordinator_peer, "enrolled_main_process_observed", "", ""),
        (&r.findings.image, "", "", "image_observation_unavailable"),
        (&r.findings.canonical_storage,
            if e.schema_version >= 2 {"held_canonical_storage_observed"} else {""},
            if e.schema_version >= 2 {"canonical_storage_observer_refused"} else {""},
            "canonical_storage_observation_unavailable"),
        (&r.findings.operating_window, if e.schema_version>=3 {"installed_window_inspected"} else {""},
            if e.schema_version>=3 {"installed_window_refused"} else {""}, "operating_window_unqualified"),
    ] {
        if matches!(e.schema_version,4|5|6) && std::ptr::eq(finding, &r.findings.image) { continue; }
        let code = match finding.status {
            FindingStatus::Matched => matched,
            FindingStatus::Mismatch => mismatch,
            FindingStatus::Unavailable => unavailable,
        };
        require(!code.is_empty() && finding.code == code && finding.original_roles.len() <= 8
            && finding.original_roles.iter().collect::<BTreeSet<_>>().len() == finding.original_roles.len()
            && finding.original_roles.iter().all(|role| r.originals.contains_key(role))
            && (finding.status != FindingStatus::Matched || !finding.original_roles.is_empty()),
            "collector finding is unsupported or lacks its original")?;
        referenced.extend(finding.original_roles.iter().map(String::as_str));
    }
    if matches!(e.schema_version,4|5|6) {
        if matches!(e.schema_version,5|6) {
            if e.schema_version == 6 { collector_v6::validate(&r,e)?; referenced.extend(r.findings.docker_endpoint.as_ref().unwrap().original_roles.iter().map(String::as_str)); } else {collector_v5::validate(&r,e)?;}
            referenced.extend(r.findings.host_resources.as_ref().unwrap().original_roles.iter().map(String::as_str));
        } else { collector_v4::validate(&r, e)?; }
        referenced.extend(r.findings.image.original_roles.iter().map(String::as_str));
        referenced.extend(r.findings.worker_service.as_ref().unwrap().original_roles.iter().map(String::as_str));
    }
    fn roles(f: &Finding) -> BTreeSet<&str> { f.original_roles.iter().map(String::as_str).collect() }
    require(roles(&r.findings.coordinator_peer) == BTreeSet::from(["coordinator_peer"])
        && roles(&r.findings.physical_journal).is_subset(&BTreeSet::from(["physical_journal"]))
        && roles(&r.findings.service_package) == if r.findings.service_package.status == FindingStatus::Matched {
            BTreeSet::from(["worker_manifest", "worker_files"])
        } else { BTreeSet::new() }
        && (matches!(e.schema_version,4|5|6) || r.findings.image.original_roles.is_empty())
        && if e.schema_version >= 2 {
            roles(&r.findings.canonical_storage).is_subset(&BTreeSet::from(["canonical_storage"]))
        } else { r.findings.canonical_storage.original_roles.is_empty() }
        && roles(&r.findings.operating_window)==if e.schema_version>=3&&r.findings.operating_window.status==FindingStatus::Matched {
            BTreeSet::from(["operating_window_inspection"])
        }else{BTreeSet::new()}
        && referenced == r.originals.keys().map(String::as_str).collect(),
        "collector finding original roles differ")?;
    if e.schema_version>=3 {
        if let Some(physical)=r.originals.get("physical_journal") {
            let raw=STANDARD.decode(&physical.body_base64).map_err(|_|LabError::Invalid("native original encoding differs".into()))?;
            crate::existing_host::physical_acquisition::validate_native_v3(&raw)?;
        }
    }
    if let Some(canonical_original) = r.originals.get("canonical_storage") {
        let physical_original = r.originals.get("physical_journal")
            .ok_or_else(|| LabError::Invalid("canonical observation lacks native original".into()))?;
        let native_raw=STANDARD.decode(&physical_original.body_base64)
            .map_err(|_| LabError::Invalid("native original encoding differs".into()))?;
        let native: serde_json::Value = parse(&native_raw, RESPONSE_LIMIT)?;
        let selected: serde_json::Value = parse(&STANDARD.decode(&canonical_original.body_base64)
            .map_err(|_| LabError::Invalid("canonical original encoding differs".into()))?, RESPONSE_LIMIT)?;
        let expected_native = native_version(e.schema_version)?;
        let native_version=native["schema_version"]==expected_native
            &&native["profile"]==format!("fixed_tiny_storage_observation_v{}",expected_native);
        if native["schema_version"]==3 {
            crate::existing_host::physical_acquisition::validate_native_v3(&native_raw)?;
        }
        require(native_version
            && native["collector_configuration_sha256"] == e.collector_configuration_sha256
            && native.get("canonical_storage") == Some(&selected)
            && selected["code"] == r.findings.canonical_storage.code
            && selected["status"] == serde_json::to_value(&r.findings.canonical_storage.status)
                .map_err(|_| LabError::Invalid("canonical status differs".into()))?,
            "canonical subrecord differs from acquired native original")?;
        if r.findings.canonical_storage.status == FindingStatus::Matched {
            require(selected["observation"]["physical_capacity_reserved"] == false
                && selected["observation"]["operationally_qualified"] == false,
                "observation cannot assert operational or physical qualification")?;
        }
    }
    if r.originals.contains_key("operating_window_inspection") {
        let raw=window_inspection_bytes(&r,e)?;
        crate::existing_host::operating_window_inspection::validate(&raw,&r.generation,&r.boot_id)?;
    }
    Ok(r)
}

impl FixedTinyCollector {
    pub fn load(path: &Path, expected_sha256: &str) -> Result<Self, LabError> {
        lab_core::validate_digest(expected_sha256)?;
        #[cfg(not(target_os = "linux"))]
        { let _ = path; Err(LabError::Conflict("fixed collector requires Linux".into())) }
        #[cfg(target_os = "linux")]
        {
            let (bytes, identity) = crate::root_observation::protected_config(path, CONFIG_LIMIT)?;
            require(sagrada_lab::sha256(&bytes) == expected_sha256, "collector enrollment digest differs")?;
            let enrollment = parse(&bytes, CONFIG_LIMIT)?;
            validate_enrollment(&enrollment)?;
            Ok(Self { enrollment, path: path.into(), expected_sha256: expected_sha256.into(), identity })
        }
    }

    #[cfg(target_os = "linux")]
    fn check_enrolled_endpoint(&self) -> Result<(), LabError> {
        use crate::root_observation as io;
        let e = &self.enrollment;
        io::client_identity(e.client_uid, e.client_gid)?;
        let (bytes, identity) = io::protected_config(&self.path, CONFIG_LIMIT)?;
        require(identity == self.identity && sagrada_lab::sha256(&bytes) == self.expected_sha256,
            "collector enrollment changed")?;
        io::socket_identity(&e.socket_path, &e.socket_identity, &e.socket_directory_identity, e.client_gid)
    }

    pub(crate) fn recheck_observation(&self, observation: &FreshObservation) -> Result<(), LabError> {
        let e = &self.enrollment;
        let r = observation.response();
        require(observation.is_fresh()
            && r.generation == e.generation
            && r.activation_sha256 == e.activation_sha256
            && r.target_sha256 == e.target_sha256
            && r.boot_id == e.boot_id
            && r.collector_configuration_sha256 == e.collector_configuration_sha256
            && r.collector_release_sha256 == e.collector_release_sha256,
            "collector observation expired or belongs to another enrollment")?;
        #[cfg(target_os = "linux")]
        {
            self.check_enrolled_endpoint()?;
            require(observation.is_fresh(), "collector observation expired during endpoint check")
        }
        #[cfg(not(target_os = "linux"))]
        Err(LabError::Conflict("fixed collector requires Linux".into()))
    }

    pub fn observe(&self, command: &lab_core::Envelope, generation: &str,
                   activation_sha256: &str, target_sha256: &str) -> Result<FreshObservation, LabError> {
        lab_core::validate_envelope(command)?;
        let e = &self.enrollment;
        require(e.generation == generation && e.activation_sha256 == activation_sha256
            && e.target_sha256 == target_sha256, "collector selection differs from activation")?;
        #[cfg(not(target_os = "linux"))]
        { Err(LabError::Conflict("fixed collector requires Linux".into())) }
        #[cfg(target_os = "linux")]
        {
            use crate::root_observation as io;
            let anchor = Instant::now();
            let began = io::monotonic_ns()?;
            let deadline = anchor + Duration::from_secs(e.timeout_seconds.into());
            self.check_enrolled_endpoint()?;
            let request = Request { schema_version: 1, profile: "fixed_tiny_preactivation_request_v1",
                nonce: io::nonce()?, command_request_sha256: lab_core::request_hash(command)?,
                generation: generation.into(), activation_sha256: activation_sha256.into(), target_sha256: target_sha256.into() };
            let stream = io::connect(&e.socket_path, deadline)?;
            let peer = io::root_peer(&stream)?;
            self.check_enrolled_endpoint()?;
            let bytes = io::exchange(&stream, &canonical(&request)?, deadline, REQUEST_LIMIT, RESPONSE_LIMIT)?;
            require(io::root_peer(&stream)? == peer, "collector peer changed")?;
            self.check_enrolled_endpoint()?;
            let ended = io::monotonic_ns()?;
            let response = validate_response(&bytes, &request, e, began, ended)?;
            io::remaining(deadline)?;
            Ok(FreshObservation { response, bytes, expires: anchor + FRESHNESS })
        }
    }
}

#[cfg(test)]
#[path = "tiny_host_observer_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "existing_host/canonical_acquisition_observer_tests.rs"]
mod canonical_acquisition_tests;
#[cfg(test)]
#[path = "existing_host/storage_v3_observer_tests.rs"]
mod storage_v3_tests;

#[cfg(all(test, target_os="linux", target_arch="x86_64"))]
#[path="tiny_host_observer_owned_window_test_support.rs"]
pub(crate) mod owned_window_test_support;

// Explicit wire mapping. Collectors4/5 add readiness, not a new native protocol.
pub(crate) fn native_version(client: u32) -> Result<u32, LabError> {
    match client {1 => Ok(1), 2 => Ok(2), 3 | 4 | 5 | 6 => Ok(3), _ => Err(LabError::Invalid("collector version differs".into()))}
}

/// Historical consistency only. This cannot create a FreshObservation or renew a deadline.
pub(crate) fn verify_retained_v4(bytes: &[u8], e: &ClientEnrollment) -> Result<(), LabError> {
    require(e.schema_version == 4, "retained readiness requires collector4")?;
    validate_enrollment(e)?;
    let r: ObservedResponse = parse(bytes, RESPONSE_LIMIT)?;
    let q = Request {schema_version:1, profile:"fixed_tiny_preactivation_request_v1",
        nonce:r.nonce.clone(), command_request_sha256:r.command_request_sha256.clone(),
        generation:e.generation.clone(), activation_sha256:e.activation_sha256.clone(), target_sha256:e.target_sha256.clone()};
    validate_response(bytes, &q, e, r.started_monotonic_ns, r.completed_monotonic_ns)?;
    Ok(())
}
#[path = "tiny_host_observer_v4.rs"]
mod collector_v4;
#[cfg(test)]
#[path = "tiny_host_observer_v4_tests.rs"]
mod collector_v4_tests;

#[path="tiny_host_observer_v5.rs"]
mod collector_v5;

#[cfg(test)]
#[path="tiny_host_observer_v5_tests.rs"]
mod collector_v5_tests;

/// Historical consistency only. This cannot create a FreshObservation or renew a deadline.
pub(crate) fn verify_retained_v5(bytes: &[u8], e: &ClientEnrollment) -> Result<(), LabError> {
    require(e.schema_version == 5, "retained readiness requires collector5")?;
    validate_enrollment(e)?;
    let r: ObservedResponse = parse(bytes, RESPONSE_LIMIT)?;
    let q = Request {schema_version:1, profile:"fixed_tiny_preactivation_request_v1",
        nonce:r.nonce.clone(), command_request_sha256:r.command_request_sha256.clone(),
        generation:e.generation.clone(), activation_sha256:e.activation_sha256.clone(), target_sha256:e.target_sha256.clone()};
    validate_response(bytes, &q, e, r.started_monotonic_ns, r.completed_monotonic_ns)?;
    Ok(())
}

#[path="tiny_host_observer_v6.rs"]
mod collector_v6;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path="tiny_host_observer_v6_tests.rs"]
mod collector_v6_tests;
/// Historical consistency only. This cannot create a FreshObservation or renew a deadline.
pub(crate) fn verify_retained_v6(bytes: &[u8], e: &ClientEnrollment) -> Result<(), LabError> {
    require(e.schema_version == 6, "retained readiness requires collector6")?;
    validate_enrollment(e)?;
    let r: ObservedResponse = parse(bytes, RESPONSE_LIMIT)?;
    let q = Request {schema_version:1, profile:"fixed_tiny_preactivation_request_v1",
        nonce:r.nonce.clone(), command_request_sha256:r.command_request_sha256.clone(),
        generation:e.generation.clone(), activation_sha256:e.activation_sha256.clone(), target_sha256:e.target_sha256.clone()};
    validate_response(bytes, &q, e, r.started_monotonic_ns, r.completed_monotonic_ns)?;
    Ok(())
}

/// Retained projection consistency only; preserves the caller's original bytes.
pub(crate) fn window_inspection_bytes(r:&ObservedResponse,e:&ClientEnrollment)->Result<Vec<u8>,LabError>{
    let o=r.originals.get("operating_window_inspection").ok_or_else(||LabError::Invalid("window original missing".into()))?;
    let raw=STANDARD.decode(&o.body_base64).map_err(|_|LabError::Invalid("window encoding differs".into()))?;
    require(raw.len()as u64==o.bytes&&sagrada_lab::sha256(&raw)==o.sha256,"window original identity differs")?;
    let v=lab_core::decode_record_json(&raw)?;require(canonical(&v)?==raw,"window original codec differs")?;
    if v["schema_version"]==3 || v["schema_version"]==4 {
        require(e.schema_version==6,"scope wrapper requires collector6")?;
        let selected=e.supervised_scope_selection.as_ref().ok_or_else(||LabError::Invalid("protected scope selection missing".into()))?;
        let checked=lab_core::existing_host::staged::scope::verify_safe_projection(&v,selected)?;
        canonical(checked.inspection())
    }else{require(e.supervised_scope_selection.is_none(),"selected scope wrapper missing")?;Ok(raw)}
}
