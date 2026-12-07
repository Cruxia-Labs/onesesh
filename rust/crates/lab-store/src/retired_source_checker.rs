//! One fixed, authenticated, read-only Linux observation. This client creates
//! neither activation authority nor a StartPermit. Its fresh result cannot be
//! constructed from caller JSON or retained reply bytes.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const REQUEST_LIMIT: usize = 4096;
const RESPONSE_LIMIT: usize = 16384;
const CONFIG_LIMIT: usize = 16384;
const FRESHNESS_NS: u64 = 30_000_000_000;
const REQUEST_PROFILE: &str = "retired_source_check_request_v1";
const RESPONSE_PROFILE: &str = "retired_source_check_response_v1";
const CLIENT_PROFILE: &str = "retired_source_checker_client_v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileIdentity {
    pub device: u64,
    pub inode: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExpectedBindings {
    pub activation_sha256: String,
    pub enrollment_sha256: String,
    pub target_generation: String,
    /// Existing qualified-release identity; deliberately not the executable SHA.
    pub target_release_sha256: String,
    pub checker_config_sha256: String,
    pub checker_release_sha256: String,
    pub daemon_executable_sha256: String,
    pub boot_id: String,
    pub retirement_plan_sha256: String,
    pub retirement_receipt_sha256: String,
    pub retirement_completion_sha256: String,
    pub source_fence_fingerprint_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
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
    pub expected: ExpectedBindings,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Request {
    schema_version: u32,
    profile: String,
    operation: String,
    nonce: String,
    command_request_sha256: String,
    activation_sha256: String,
    enrollment_sha256: String,
    target_generation: String,
    target_release_sha256: String,
    checker_config_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObservedResponse {
    pub schema_version: u32,
    pub profile: String,
    pub status: String,
    pub nonce: String,
    pub command_request_sha256: String,
    pub activation_sha256: String,
    pub enrollment_sha256: String,
    pub checker_config_sha256: String,
    pub checker_release_sha256: String,
    pub target_generation: String,
    pub target_release_sha256: String,
    pub daemon_executable_sha256: String,
    pub boot_id: String,
    pub retirement_plan_sha256: String,
    pub retirement_receipt_sha256: String,
    pub retirement_completion_sha256: String,
    pub source_fence_fingerprint_sha256: String,
    pub access_observation_sha256: String,
    pub started_monotonic_ns: u64,
    pub completed_monotonic_ns: u64,
    pub current_selected_access_closed: bool,
    pub full_archive_rehashed: bool,
    pub outer_terminal_authenticated_by_enrollment: bool,
    pub authority_activated: bool,
    pub dispatch_authorized: bool,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedResponse {
    schema_version: u32,
    profile: String,
    status: String,
    nonce: String,
    command_request_sha256: String,
    code: String,
}

/// Only `observe` can construct this value. Typed response metadata alone is
/// not a proof and does not acquire freshness. No Clone/Deserialize is provided.
pub struct FreshObservation {
    response: ObservedResponse,
    response_bytes: Vec<u8>,
    response_sha256: String,
    client_enrollment_sha256: String,
    client_enrollment_bytes: Vec<u8>,
    expires: Instant,
}
impl FreshObservation {
    pub fn response(&self) -> &ObservedResponse {
        &self.response
    }
    pub fn response_bytes(&self) -> &[u8] {
        &self.response_bytes
    }
    pub fn response_sha256(&self) -> &str {
        &self.response_sha256
    }
    pub fn client_enrollment_sha256(&self) -> &str {
        &self.client_enrollment_sha256
    }
    /// The original protected enrollment was read again after the authenticated
    /// response, with the same inode and digest as at enrollment and before send.
    pub(crate) fn administrative_originals(&self, selected: &str, request: &str) -> Result<(Vec<u8>, Vec<u8>), LabError> {
        require(selected == self.client_enrollment_sha256 && hash(&self.client_enrollment_bytes) == selected
            && hash(&self.response_bytes) == self.response_sha256, "administrative checker originals changed")?;
        let verified = verify_retained_response(&self.client_enrollment_bytes, &self.response_bytes, request)?;
        require(verified == self.response, "administrative checker original attribution differs")?;
        Ok((self.client_enrollment_bytes.clone(), self.response_bytes.clone()))
    }
    pub fn is_fresh(&self) -> bool {
        Instant::now() < self.expires
    }
    /// Transfer the original local deadline inside the trusted Store only.
    /// Reading it cannot refresh an observation or construct a public proof.
    pub(crate) fn expires_at(&self) -> Instant {
        self.expires
    }
}

/// Enrolled once from a root-protected immutable non-secret client config.
/// The private root server config is never supplied by the HTTP caller.
pub struct FixedRetiredSourceChecker {
    enrollment: ClientEnrollment,
    path: PathBuf,
    expected_sha256: String,
    #[cfg(target_os = "linux")]
    file_identity: FileIdentity,
}
fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn require(value: bool, message: &str) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn unavailable() -> LabError {
    LabError::Conflict(
        "retired-source observation unavailable; no operational proof created".into(),
    )
}
fn hash(bytes: &[u8]) -> String {
    sagrada_lab::sha256(bytes)
}
fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(
        &serde_json::to_value(value).map_err(|_| invalid("checker encoding failed"))?,
    )
}
fn closed<T: serde::de::DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T, LabError> {
    require(
        !bytes.is_empty() && bytes.len() <= limit,
        "checker object exceeds bound",
    )?;
    let value = lab_core::decode_record_json(bytes)?;
    require(
        lab_core::canonical_record_bytes(&value)? == bytes,
        "checker object is not canonical",
    )?;
    serde_json::from_value(value).map_err(|_| invalid("checker object fields differ"))
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}
fn validate_enrollment(config: &ClientEnrollment) -> Result<(), LabError> {
    require(
        config.schema_version == 1 && config.profile == CLIENT_PROFILE,
        "unsupported checker client profile",
    )?;
    require(
        config.client_uid != 0
            && config.client_gid != 0
            && config.client_uid != 10001
            && config.client_gid != 10001,
        "checker client requires a distinct non-root identity",
    )?;
    require(
        (1..=50).contains(&config.timeout_seconds),
        "checker deadline exceeds fixed bound",
    )?;
    require(
        config.socket_path.is_absolute()
            && config
                .socket_path
                .file_name()
                .is_some_and(|name| name == "check.sock")
            && config
                .socket_path
                .components()
                .skip(1)
                .all(|p| matches!(p, std::path::Component::Normal(_))),
        "checker socket path differs",
    )?;
    require(
        config.socket_identity.inode > 0 && config.socket_directory_identity.inode > 0,
        "checker socket identities missing",
    )?;
    let e = &config.expected;
    for digest in [
        &e.activation_sha256,
        &e.enrollment_sha256,
        &e.target_release_sha256,
        &e.checker_config_sha256,
        &e.checker_release_sha256,
        &e.daemon_executable_sha256,
        &e.retirement_plan_sha256,
        &e.retirement_receipt_sha256,
        &e.retirement_completion_sha256,
        &e.source_fence_fingerprint_sha256,
    ] {
        lab_core::validate_digest(digest)?;
    }
    lab_core::validate_id(&e.target_generation)?;
    require(uuid(&e.boot_id), "checker boot identity invalid")
}
fn request(config: &ClientEnrollment, command: &str, nonce: String) -> Result<Request, LabError> {
    lab_core::validate_digest(command)?;
    lab_core::validate_digest(&nonce)?;
    let e = &config.expected;
    Ok(Request {
        schema_version: 1,
        profile: REQUEST_PROFILE.into(),
        operation: "inspect_retired_access".into(),
        nonce,
        command_request_sha256: command.into(),
        activation_sha256: e.activation_sha256.clone(),
        enrollment_sha256: e.enrollment_sha256.clone(),
        target_generation: e.target_generation.clone(),
        target_release_sha256: e.target_release_sha256.clone(),
        checker_config_sha256: e.checker_config_sha256.clone(),
    })
}
fn response(
    bytes: &[u8],
    request: &Request,
    expected: &ExpectedBindings,
    start_ns: u64,
    end_ns: u64,
) -> Result<ObservedResponse, LabError> {
    let value: serde_json::Value = closed(bytes, RESPONSE_LIMIT)?;
    if value.get("status").and_then(serde_json::Value::as_str) == Some("refused") {
        let refusal: RefusedResponse =
            serde_json::from_value(value).map_err(|_| invalid("checker refusal fields differ"))?;
        require(
            refusal.schema_version == 1
                && refusal.profile == RESPONSE_PROFILE
                && refusal.status == "refused"
                && refusal.nonce == request.nonce
                && refusal.command_request_sha256 == request.command_request_sha256
                && matches!(
                    refusal.code.as_str(),
                    "invalid_request"
                        | "binding_mismatch"
                        | "peer_refused"
                        | "source_changed"
                        | "inspection_failed"
                        | "deadline"
                        | "busy"
                        | "configuration_changed"
                ),
            "checker refusal binding differs",
        )?;
        return Err(unavailable());
    }
    let r: ObservedResponse =
        serde_json::from_value(value).map_err(|_| invalid("checker response fields differ"))?;
    require(
        r.schema_version == 1
            && r.profile == RESPONSE_PROFILE
            && r.status == "observed"
            && r.nonce == request.nonce
            && r.command_request_sha256 == request.command_request_sha256
            && r.activation_sha256 == expected.activation_sha256
            && r.enrollment_sha256 == expected.enrollment_sha256
            && r.checker_config_sha256 == expected.checker_config_sha256
            && r.checker_release_sha256 == expected.checker_release_sha256
            && r.target_generation == expected.target_generation
            && r.target_release_sha256 == expected.target_release_sha256
            && r.daemon_executable_sha256 == expected.daemon_executable_sha256
            && r.boot_id == expected.boot_id
            && r.retirement_plan_sha256 == expected.retirement_plan_sha256
            && r.retirement_receipt_sha256 == expected.retirement_receipt_sha256
            && r.retirement_completion_sha256 == expected.retirement_completion_sha256
            && r.source_fence_fingerprint_sha256 == expected.source_fence_fingerprint_sha256,
        "checker response attribution differs",
    )?;
    lab_core::validate_digest(&r.access_observation_sha256)?;
    require(
        r.current_selected_access_closed
            && !r.full_archive_rehashed
            && r.outer_terminal_authenticated_by_enrollment
            && !r.authority_activated
            && !r.dispatch_authorized,
        "checker response overclaims authority",
    )?;
    require(
        start_ns <= r.started_monotonic_ns
            && r.started_monotonic_ns <= r.completed_monotonic_ns
            && r.completed_monotonic_ns <= end_ns
            && end_ns <= i64::MAX as u64,
        "checker observation clock interval differs",
    )?;
    require(
        end_ns - r.completed_monotonic_ns < FRESHNESS_NS,
        "checker observation already stale",
    )?;
    Ok(r)
}

fn fresh_until(anchor: Instant, response_age_ns: u64, now: Instant) -> Result<Instant, LabError> {
    require(
        response_age_ns < FRESHNESS_NS,
        "checker observation already stale",
    )?;
    let expires = anchor
        .checked_add(Duration::from_nanos(FRESHNESS_NS - response_age_ns))
        .ok_or_else(unavailable)?;
    require(
        now < expires,
        "checker validation completed after observation expired",
    )?;
    Ok(expires)
}

/// Recheck only retained byte attribution, never current access or freshness.
/// Returning response data cannot construct FreshObservation or a StartPermit.
pub(crate) fn verify_retained_response(
    client: &[u8],
    raw: &[u8],
    command: &str,
) -> Result<ObservedResponse, LabError> {
    let config: ClientEnrollment = closed(client, CONFIG_LIMIT)?;
    validate_enrollment(&config)?;
    let observed: ObservedResponse = closed(raw, RESPONSE_LIMIT)?;
    let request = request(&config, command, observed.nonce.clone())?;
    response(
        raw,
        &request,
        &config.expected,
        observed.started_monotonic_ns,
        observed.completed_monotonic_ns,
    )
}

impl FixedRetiredSourceChecker {
    pub fn load(path: &Path, expected_sha256: &str) -> Result<Self, LabError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (path, expected_sha256);
            Err(invalid("retired-source checker client requires Linux"))
        }
        #[cfg(target_os = "linux")]
        {
            lab_core::validate_digest(expected_sha256)?;
            let (bytes, file_identity) = linux::protected_config(path)?;
            require(
                hash(&bytes) == expected_sha256,
                "checker client enrollment digest differs",
            )?;
            let enrollment: ClientEnrollment = closed(&bytes, CONFIG_LIMIT)?;
            validate_enrollment(&enrollment)?;
            linux::client_identity(&enrollment)?;
            linux::socket_identity(&enrollment)?;
            Ok(Self {
                enrollment,
                path: path.into(),
                expected_sha256: expected_sha256.into(),
                file_identity,
            })
        }
    }
    pub fn expected(&self) -> &ExpectedBindings {
        &self.enrollment.expected
    }
    pub fn observe(&self, command_request_sha256: &str) -> Result<FreshObservation, LabError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = command_request_sha256;
            Err(invalid("retired-source checker client requires Linux"))
        }
        #[cfg(target_os = "linux")]
        {
            let call_start = Instant::now();
            let deadline = call_start + Duration::from_secs(self.enrollment.timeout_seconds.into());
            let start_ns = linux::monotonic_ns()?;
            linux::client_identity(&self.enrollment)?;
            let (config_bytes, config_identity) = linux::protected_config(&self.path)?;
            require(
                hash(&config_bytes) == self.expected_sha256
                    && config_identity == self.file_identity,
                "checker client enrollment changed",
            )?;
            linux::socket_identity(&self.enrollment)?;
            let request = request(&self.enrollment, command_request_sha256, linux::nonce()?)?;
            let raw = canonical(&request)?;
            require(raw.len() <= REQUEST_LIMIT, "checker request exceeds bound")?;
            let stream = linux::connect(&self.enrollment.socket_path, deadline)?;
            let peer = linux::root_peer(&stream)?;
            linux::socket_identity(&self.enrollment)?;
            let bytes = linux::exchange(&stream, &raw, deadline)?;
            require(linux::root_peer(&stream)? == peer, "checker peer changed")?;
            linux::socket_identity(&self.enrollment)?;
            let (config_bytes, config_identity) = linux::protected_config(&self.path)?;
            require(
                hash(&config_bytes) == self.expected_sha256
                    && config_identity == self.file_identity,
                "checker client enrollment changed",
            )?;
            linux::client_identity(&self.enrollment)?;
            linux::remaining(deadline)?;
            let completion_anchor = Instant::now();
            let end_ns = linux::monotonic_ns()?;
            let observed = response(
                &bytes,
                &request,
                &self.enrollment.expected,
                start_ns,
                end_ns,
            )?;
            let expires = fresh_until(
                completion_anchor,
                end_ns - observed.completed_monotonic_ns,
                Instant::now(),
            )?;
            linux::remaining(deadline)?;
            Ok(FreshObservation {
                response: observed,
                response_sha256: hash(&bytes),
                response_bytes: bytes,
                client_enrollment_sha256: self.expected_sha256.clone(),
                client_enrollment_bytes: config_bytes,
                expires,
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::root_observation as shared;
    pub(super) use shared::{connect, monotonic_ns, nonce, remaining, root_peer};
    pub(super) fn client_identity(c: &ClientEnrollment) -> Result<(), LabError> {
        shared::client_identity(c.client_uid, c.client_gid)
    }
    pub(super) fn protected_config(path: &Path) -> Result<(Vec<u8>, FileIdentity), LabError> {
        shared::protected_config(path, CONFIG_LIMIT)
    }
    pub(super) fn socket_identity(c: &ClientEnrollment) -> Result<(), LabError> {
        shared::socket_identity(&c.socket_path, &c.socket_identity,
            &c.socket_directory_identity, c.client_gid)
    }
    pub(super) fn exchange(stream: &std::os::unix::net::UnixStream, raw: &[u8],
                          deadline: Instant) -> Result<Vec<u8>, LabError> {
        shared::exchange(stream, raw, deadline, REQUEST_LIMIT, RESPONSE_LIMIT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    fn fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../../fixtures/retired-source-checker-v1.json"
        ))
        .unwrap()
    }
    fn parts() -> (ClientEnrollment, Request, Vec<u8>) {
        let f = fixture();
        (
            serde_json::from_value(f["enrollment"].clone()).unwrap(),
            serde_json::from_value(f["request"].clone()).unwrap(),
            canonical(&f["response"]).unwrap(),
        )
    }
    #[test]
    fn shared_fixture_roundtrips_exact_request_and_response_without_fresh_capability() {
        let (c, r, body) = parts();
        validate_enrollment(&c).unwrap();
        assert_eq!(
            canonical(&request(&c, &r.command_request_sha256, r.nonce.clone()).unwrap()).unwrap(),
            canonical(&r).unwrap()
        );
        let observed = response(&body, &r, &c.expected, 1_000_000_000, 1_300_000_000).unwrap();
        assert_eq!(canonical(&observed).unwrap(), body);
        assert_ne!(
            observed.target_release_sha256,
            observed.daemon_executable_sha256
        );
        // Pure decoding returns metadata only. FreshObservation has no public constructor.
    }
    #[test]
    fn administrative_originals_use_authenticated_root_enrollment_without_reopening_as_daemon() {
        let (c, request, body) = parts();
        let client = canonical(&c).unwrap();
        let selected = hash(&client);
        let mut observed = FreshObservation {
            response: response(&body, &request, &c.expected, 1_000_000_000, 1_300_000_000).unwrap(),
            response_sha256: hash(&body), response_bytes: body.clone(), client_enrollment_sha256: selected.clone(),
            client_enrollment_bytes: client.clone(), expires: Instant::now(),
        };
        assert_eq!(observed.administrative_originals(&selected, &request.command_request_sha256).unwrap(), (client, body));
        assert!(observed.administrative_originals(&"f".repeat(64), &request.command_request_sha256).is_err());
        assert!(observed.administrative_originals(&selected, &"f".repeat(64)).is_err());
        observed.client_enrollment_bytes.push(b' ');
        assert!(observed.administrative_originals(&selected, &request.command_request_sha256).is_err());
    }
    #[test]
    fn changed_nonce_request_or_any_enrolled_identity_is_rejected() {
        let (c, r, _) = parts();
        for key in [
            "nonce",
            "command_request_sha256",
            "activation_sha256",
            "enrollment_sha256",
            "checker_config_sha256",
            "checker_release_sha256",
            "target_generation",
            "target_release_sha256",
            "daemon_executable_sha256",
            "boot_id",
            "retirement_plan_sha256",
            "retirement_receipt_sha256",
            "retirement_completion_sha256",
            "source_fence_fingerprint_sha256",
        ] {
            let mut v = fixture()["response"].clone();
            v[key] = json!("0".repeat(64));
            assert!(
                response(
                    &canonical(&v).unwrap(),
                    &r,
                    &c.expected,
                    1_000_000_000,
                    1_300_000_000
                )
                .is_err(),
                "accepted altered {key}"
            );
        }
    }
    #[test]
    fn closed_canonical_codec_and_flags_do_not_accept_overclaims() {
        let (c, r, body) = parts();
        let mut newline = body.clone();
        newline.push(b'\n');
        assert!(response(&newline, &r, &c.expected, 0, 2_000_000_000).is_err());
        let duplicate =
            String::from_utf8(body.clone())
                .unwrap()
                .replacen('{', "{\"schema_version\":1,", 1);
        assert!(response(duplicate.as_bytes(), &r, &c.expected, 0, 2_000_000_000).is_err());
        for (key, value) in [
            ("dispatch_authorized", json!(true)),
            ("authority_activated", json!(true)),
            ("full_archive_rehashed", json!(true)),
            ("outer_terminal_authenticated_by_enrollment", json!(false)),
            ("current_selected_access_closed", json!(false)),
            ("extra", json!("unexpected")),
            ("schema_version", json!(true)),
            ("started_monotonic_ns", json!(1.0)),
        ] {
            let mut v = fixture()["response"].clone();
            v[key] = value;
            let raw = serde_json::to_vec(&v).unwrap();
            assert!(
                response(&raw, &r, &c.expected, 0, 2_000_000_000).is_err(),
                "accepted {key}"
            );
        }
    }
    #[test]
    fn timestamps_cannot_precede_call_reverse_exceed_completion_or_revive_old_observation() {
        let (c, r, body) = parts();
        assert!(response(&body, &r, &c.expected, 1_100_000_001, 1_300_000_000).is_err());
        assert!(response(&body, &r, &c.expected, 1_000_000_000, 1_199_999_999).is_err());
        assert!(response(&body, &r, &c.expected, 1_000_000_000, 31_200_000_000).is_err());
        let mut v = fixture()["response"].clone();
        v["completed_monotonic_ns"] = json!(1_000_000_000);
        assert!(response(
            &canonical(&v).unwrap(),
            &r,
            &c.expected,
            1_000_000_000,
            1_300_000_000
        )
        .is_err());
    }
    #[test]
    fn validation_delay_cannot_refresh_an_old_successful_observation() {
        let anchor = Instant::now();
        assert!(fresh_until(anchor, 0, anchor + Duration::from_secs(31)).is_err());
        assert!(fresh_until(anchor, 29_000_000_000, anchor + Duration::from_secs(2)).is_err());
        assert_eq!(
            fresh_until(anchor, 1_000_000_000, anchor + Duration::from_secs(2)).unwrap(),
            anchor + Duration::from_secs(29)
        );
    }
    #[test]
    fn authenticated_refusal_is_never_a_fresh_observation() {
        let (c, r, _) = parts();
        for code in [
            "invalid_request",
            "binding_mismatch",
            "peer_refused",
            "source_changed",
            "inspection_failed",
            "deadline",
            "busy",
            "configuration_changed",
        ] {
            let v = json!({"schema_version":1,"profile":RESPONSE_PROFILE,"status":"refused","nonce":r.nonce,"command_request_sha256":r.command_request_sha256,"code":code});
            assert!(matches!(
                response(&canonical(&v).unwrap(), &r, &c.expected, 0, 1),
                Err(LabError::Conflict(_))
            ));
        }
        let v = json!({"schema_version":1,"profile":RESPONSE_PROFILE,"status":"refused","nonce":r.nonce,"command_request_sha256":r.command_request_sha256,"code":"private exception text"});
        assert!(matches!(
            response(&canonical(&v).unwrap(), &r, &c.expected, 0, 1),
            Err(LabError::Invalid(_))
        ));
    }
    #[test]
    fn enrollment_excludes_root_legacy_identity_unsupported_path_and_unbounded_timeout() {
        let (c, _, _) = parts();
        for uid in [0, 10001] {
            let mut v = c.clone();
            v.client_uid = uid;
            assert!(validate_enrollment(&v).is_err());
        }
        for gid in [0, 10001] {
            let mut v = c.clone();
            v.client_gid = gid;
            assert!(validate_enrollment(&v).is_err());
        }
        for timeout in [0, 51] {
            let mut v = c.clone();
            v.timeout_seconds = timeout;
            assert!(validate_enrollment(&v).is_err());
        }
        for path in [
            "relative/check.sock",
            "/run/../check.sock",
            "/run/checker/other.sock",
        ] {
            let mut v = c.clone();
            v.socket_path = path.into();
            assert!(validate_enrollment(&v).is_err());
        }
    }
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn public_client_load_is_explicitly_unsupported_off_linux() {
        assert!(FixedRetiredSourceChecker::load(Path::new("/not/read"), &"a".repeat(64)).is_err());
    }
    #[cfg(target_os = "linux")]
    mod linux_socket {
        use super::*;
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::thread;
        fn server_reply(mut server: UnixStream, reply: Vec<u8>, extra: bool) {
            let mut prefix = [0; 4];
            server.read_exact(&mut prefix).unwrap();
            let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
            server.read_exact(&mut body).unwrap();
            let mut end = [0; 1];
            assert_eq!(server.read(&mut end).unwrap(), 0);
            server
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            server.write_all(&reply).unwrap();
            if extra {
                server.write_all(b"x").unwrap();
            }
        }
        #[test]
        fn exact_linux_frame_and_eof_are_required() {
            for extra in [false, true] {
                let (client, server) = UnixStream::pair().unwrap();
                client.set_nonblocking(true).unwrap();
                let worker = thread::spawn(move || server_reply(server, b"{}".to_vec(), extra));
                let result =
                    linux::exchange(&client, b"{}", Instant::now() + Duration::from_secs(1));
                assert_eq!(result.is_ok(), !extra);
                worker.join().unwrap();
            }
        }
        #[test]
        fn linux_partial_frame_timeout_is_bounded_without_retry() {
            let (client, mut server) = UnixStream::pair().unwrap();
            client.set_nonblocking(true).unwrap();
            let worker = thread::spawn(move || {
                let mut request = Vec::new();
                server.read_to_end(&mut request).unwrap();
                server.write_all(&10u32.to_be_bytes()).unwrap();
                server.write_all(b"{").unwrap();
                thread::sleep(Duration::from_millis(150));
            });
            assert!(
                linux::exchange(&client, b"{}", Instant::now() + Duration::from_millis(30))
                    .is_err()
            );
            worker.join().unwrap();
        }
        #[test]
        fn linux_peer_check_uses_kernel_identity_and_rejects_nonroot() {
            let (a, _b) = UnixStream::pair().unwrap();
            let result = linux::root_peer(&a);
            assert_eq!(
                result.is_ok(),
                unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0
            );
        }
        #[test]
        fn linux_nonce_uses_os_randomness() {
            let a = linux::nonce().unwrap();
            let b = linux::nonce().unwrap();
            lab_core::validate_digest(&a).unwrap();
            assert_ne!(a, b);
        }
    }
}
