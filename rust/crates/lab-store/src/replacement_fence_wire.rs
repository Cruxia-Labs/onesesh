//! Serializable replacement-fence records and deterministic archival checks.
use crate::{canonical_record_bytes, request_hash, storage, Envelope, LabError};
use lab_core::activation::FenceBinding;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

fn require(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Invalid(message.into()))
    }
}
fn hexadecimal(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) const MAX_WINDOW: usize = 32_768;
pub(crate) const MAX_OBSERVATION: usize = 16_384;
pub(crate) const MAX_AGE: u64 = 120;
const ROLES: [&str; 5] = [
    "source_instance",
    "target_instance",
    "source_data_disk",
    "working_data_disk",
    "captured_system_disk",
];

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub schema: String,
    pub generation: String,
    pub activation_sha256: String,
    pub machine_id: String,
    pub boot_id: String,
    pub release_sha256: String,
    pub ebs_serial: String,
    pub retirement_receipt_sha256: String,
    pub original_fence: FenceBinding,
    pub capture_enrollment_sha256: String,
    pub setup_snapshot_sha256: String,
    pub exclusive_control_scope_sha256: String,
    pub observer_release_sha256: String,
    pub resource_set_sha256: String,
    pub region: String,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub(crate) schema: String,
    pub(crate) nonce: String,
    pub(crate) action_sha256: String,
    pub(crate) activation_sha256: String,
    pub(crate) generation: String,
    pub(crate) head: String,
    pub(crate) window_sha256: String,
    pub(crate) boot_id: String,
    pub(crate) release_sha256: String,
    pub(crate) issued_unix_seconds: u64,
    pub(crate) expires_unix_seconds: u64,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Attachment {
    name: Option<String>,
    path: String,
    size_gib: u64,
    system: bool,
    instance_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reading {
    name: String,
    arn: String,
    zone: String,
    state: String,
    attachments: Vec<Attachment>,
    request_id: String,
    server_date_unix_seconds: u64,
    response_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    schema: String,
    challenge_sha256: String,
    pub(crate) observed_unix_seconds: u64,
    region: String,
    resources: BTreeMap<String, Reading>,
}

pub(crate) fn wire<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
pub(crate) fn parsed<T: DeserializeOwned>(raw: &[u8], limit: usize) -> Result<T, LabError> {
    require(
        !raw.is_empty() && raw.len() <= limit,
        "incorrect replacement-fence record size",
    )?;
    let v = lab_core::decode_record_json(raw)?;
    require(
        canonical_record_bytes(&v)? == raw,
        "replacement-fence record encoding differs",
    )?;
    serde_json::from_value(v).map_err(|_| storage("incorrect replacement-fence record fields"))
}
fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
pub(crate) fn utc() -> Result<u64, LabError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(storage)?
        .as_secs())
}

impl Window {
    pub(crate) fn validate(&self) -> Result<(), LabError> {
        self.validate_for(Purpose::Olmo)
    }
    pub(crate) fn validate_for(&self, purpose: Purpose) -> Result<(), LabError> {
        for pin in [
            &self.activation_sha256,
            &self.release_sha256,
            &self.retirement_receipt_sha256,
            &self.original_fence.retirement_plan_sha256,
            &self.original_fence.source_fence_fingerprint_sha256,
            &self.original_fence.target_release_sha256,
            &self.capture_enrollment_sha256,
            &self.setup_snapshot_sha256,
            &self.exclusive_control_scope_sha256,
            &self.observer_release_sha256,
            &self.resource_set_sha256,
        ] {
            lab_core::validate_digest(pin)?;
        }
        lab_core::validate_id(&self.generation)?;
        require(
            purpose.window(&self.schema) && self.region == "us-east-2"
                && self.original_fence.target_generation == self.generation
                && uuid(&self.original_fence.boot_id)
                && uuid(&self.boot_id)
                && self.boot_id != self.original_fence.boot_id
                && hexadecimal(&self.machine_id, 32)
                && self
                    .ebs_serial
                    .strip_prefix("vol")
                    .is_some_and(|d| hexadecimal(d, 17))
                && self.valid_from_unix_seconds < self.valid_until_unix_seconds,
            "invalid replacement-fence window",
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Purpose { Olmo, Calibration }
impl Purpose {
    fn window(self, value: &str) -> bool {
        match self {
            Self::Olmo => matches!(value, "olmo-replacement-fence-window/1" | "olmo-replacement-role-window/1"),
            Self::Calibration => value == "catechism-calibration-source-window/1",
        }
    }
    pub(crate) fn challenge(self) -> &'static str {
        match self {
            Self::Olmo => "olmo-replacement-fence-challenge/1",
            Self::Calibration => "catechism-calibration-source-challenge/1",
        }
    }
    fn observation(self) -> &'static str {
        match self {
            Self::Olmo => "olmo-replacement-fence-observation/1",
            Self::Calibration => "catechism-calibration-source-observation/1",
        }
    }
}

impl Challenge {
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
    pub fn bytes(&self) -> Result<Vec<u8>, LabError> {
        wire(self)
    }
    pub fn digest(&self) -> Result<String, LabError> {
        Ok(sagrada_lab::sha256(&self.bytes()?))
    }
    pub fn action_sha256(&self) -> &str {
        &self.action_sha256
    }
    pub(crate) fn check(&self, w: &Window, window_sha: &str) -> Result<(), LabError> {
        self.check_for(w, window_sha, Purpose::Olmo)
    }
    pub(crate) fn check_for(&self, w: &Window, window_sha: &str, purpose: Purpose) -> Result<(), LabError> {
        w.validate_for(purpose)?;
        for s in [
            &self.nonce,
            &self.action_sha256,
            &self.head,
            &self.window_sha256,
        ] {
            lab_core::validate_digest(s)?;
        }
        require(
            self.schema == purpose.challenge()
                && self.window_sha256 == window_sha
                && self.generation == w.generation
                && self.activation_sha256 == w.activation_sha256
                && self.boot_id == w.boot_id
                && self.release_sha256 == w.release_sha256
                && w.valid_from_unix_seconds <= self.issued_unix_seconds
                && self.expires_unix_seconds <= w.valid_until_unix_seconds
                && self
                    .expires_unix_seconds
                    .checked_sub(self.issued_unix_seconds)
                    .is_some_and(|d| (1..=MAX_AGE).contains(&d)),
            "replacement challenge binding or interval differs",
        )
    }
}

pub(crate) fn check_cloud(
    w: &Window,
    c: &Challenge,
    reading: &Observation,
) -> Result<(), LabError> {
    check_cloud_for(w, c, reading, Purpose::Olmo)
}
pub(crate) fn check_cloud_for(
    w: &Window, c: &Challenge, reading: &Observation, purpose: Purpose,
) -> Result<(), LabError> {
    require(
        reading.schema == purpose.observation()
            && reading.challenge_sha256 == c.digest()?
            && reading.region == w.region
            && c.issued_unix_seconds <= reading.observed_unix_seconds
            && reading.observed_unix_seconds < c.expires_unix_seconds
            && reading.resources.len() == ROLES.len(),
        "replacement cloud observation scope differs",
    )?;
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut arns = BTreeSet::new();
    let mut signatures = BTreeMap::new();
    for (i, role) in ROLES.iter().enumerate() {
        let row = reading
            .resources
            .get(*role)
            .ok_or_else(|| storage("missing replacement cloud resource"))?;
        lab_core::validate_digest(&row.response_sha256)?;
        lab_core::validate_id(&row.name)?;
        let kind = if i < 2 { "Instance" } else { "Disk" };
        let state = match i {
            0 => "stopped",
            1 => "running",
            _ => "in-use",
        };
        let parts: Vec<_> = row.arn.split(':').collect();
        require(
            parts.len() == 6
                && parts[..4] == ["arn", "aws", "lightsail", w.region.as_str()]
                && parts[4].len() == 12
                && parts[4].bytes().all(|b| b.is_ascii_digit())
                && parts[5]
                    .split_once('/')
                    .is_some_and(|(k, id)| k == kind && uuid(id))
                && row.zone == format!("{}a", w.region)
                && row.state == state
                && uuid(&row.request_id)
                && ids.insert(&row.request_id)
                && names.insert(&row.name)
                && arns.insert(&row.arn)
                && c.issued_unix_seconds <= row.server_date_unix_seconds
                && row.server_date_unix_seconds <= reading.observed_unix_seconds,
            "replacement cloud resource identity, state or time differs",
        )?;
        signatures.insert(*role,json!({"name":row.name,"arn":row.arn,"zone":row.zone,"state":row.state,"attachments":row.attachments}));
    }
    let src = &reading.resources["source_instance"];
    let dst = &reading.resources["target_instance"];
    for (host, disks) in [
        (src, &["source_data_disk"][..]),
        (dst, &["working_data_disk", "captured_system_disk"][..]),
    ] {
        require(
            host.attachments.len() == 1 + disks.len()
                && host.attachments.windows(2).all(|a| a[0].path < a[1].path)
                && host
                    .attachments
                    .iter()
                    .filter(|a| a.system && a.name.is_none())
                    .count()
                    == 1
                && host.attachments.iter().all(|a| {
                    a.instance_name == host.name && a.size_gib > 0 && a.path.starts_with("/dev/")
                }),
            "replacement host disk membership differs",
        )?;
        for role in disks {
            let disk = &reading.resources[*role];
            require(
                disk.attachments.len() == 1
                    && !disk.attachments[0].system
                    && disk.attachments[0].name.as_ref() == Some(&disk.name)
                    && host.attachments.contains(&disk.attachments[0]),
                "replacement disk readbacks disagree",
            )?;
        }
    }
    require(
        sagrada_lab::sha256(&wire(&signatures)?) == w.resource_set_sha256,
        "replacement topology differs from the enrolled control plane",
    )
}

/// Re-evaluates static provenance only. This code never reads a manager inbox,
/// sees a live mount, or grants permission to submit a command.
pub fn verify_retained(
    window: &[u8],
    challenge: &[u8],
    observation: &[u8],
    request: &str,
    head: &str,
) -> Result<(), LabError> {
    let w: Window = parsed(window, MAX_WINDOW)?;
    let c: Challenge = parsed(challenge, 4096)?;
    c.check(&w, &sagrada_lab::sha256(window))?;
    require(
        c.action_sha256 == request && c.head == head,
        "replacement transcript belongs to another request or prior head",
    )?;
    check_cloud(&w, &c, &parsed(observation, MAX_OBSERVATION)?)
}

/// Constructible only by finishing the pending handle against the protected
/// host receiver and the same open Store. Retain the originals privately.
pub struct Verified {
    pub(crate) window: Vec<u8>,
    pub(crate) challenge: Vec<u8>,
    pub(crate) response: Vec<u8>,
    pub(crate) request: String,
    pub(crate) head: String,
    pub(crate) expires: Instant,
    pub(crate) from: u64,
    pub(crate) until: u64,
}
impl Verified {
    pub(crate) fn is_fresh(&self) -> bool {
        utc().is_ok_and(|now| self.from <= now && now < self.until) && Instant::now() < self.expires
    }
    pub(crate) fn selected_window(&self) -> Result<Window, LabError> {
        parsed(&self.window, MAX_WINDOW)
    }
    pub fn originals(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.window, &self.challenge, &self.response)
    }
    pub fn check(&self, c: &Envelope) -> Result<(), LabError> {
        let now = utc()?;
        require(
            request_hash(c)? == self.request
                && c.expected_head.as_ref() == Some(&self.head)
                && self.from <= now
                && now < self.until
                && Instant::now() < self.expires,
            "replacement source proof expired or belongs to another command",
        )
    }
    pub(crate) fn expires(&self) -> Instant {
        self.expires
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Value {
        serde_json::from_str(include_str!(
            "replacement_storage/cloud_fence_generated.json"
        ))
        .unwrap()
    }
    fn verify(v: &Value) -> Result<(), LabError> {
        verify_retained(
            &wire(&v["window"])?,
            &wire(&v["challenge"])?,
            &wire(&v["observation"])?,
            v["challenge"]["action_sha256"].as_str().unwrap(),
            v["challenge"]["head"].as_str().unwrap(),
        )
    }
    #[test]
    fn gpu_activation_fence_accepts_controller_observation_and_rejects_changed_resource_or_time() {
        let generated = sample();
        verify(&generated).unwrap();
        for (path, change) in [
            (
                "/observation/resources/source_instance/state",
                json!("running"),
            ),
            (
                "/observation/resources/working_data_disk/attachments/0/path",
                json!("/dev/xvdf"),
            ),
            (
                "/observation/resources/source_data_disk/arn",
                generated["observation"]["resources"]["working_data_disk"]["arn"].clone(),
            ),
            (
                "/observation/resources/target_instance/request_id",
                generated["observation"]["resources"]["source_instance"]["request_id"].clone(),
            ),
            (
                "/observation/resources/source_instance/server_date_unix_seconds",
                json!(0),
            ),
            (
                "/observation/observed_unix_seconds",
                generated["challenge"]["expires_unix_seconds"].clone(),
            ),
            ("/observation/challenge_sha256", json!("a".repeat(64))),
            ("/challenge/nonce", json!("f".repeat(64))),
            ("/window/resource_set_sha256", json!("0".repeat(64))),
            (
                "/window/boot_id",
                generated["window"]["original_fence"]["boot_id"].clone(),
            ),
        ] {
            let mut v = generated.clone();
            *v.pointer_mut(path).unwrap() = change;
            assert!(verify(&v).is_err(), "accepted changed {path}");
        }
        let mut v = generated.clone();
        v["observation"]["resources"]
            .as_object_mut()
            .unwrap()
            .remove("captured_system_disk");
        assert!(verify(&v).is_err());
        let mut v = generated.clone();
        v["observation"]["extra"] = json!("unselected");
        assert!(verify(&v).is_err());
    }
    #[test]
    fn gpu_activation_retained_transcript_cannot_move_to_another_action_or_tip() {
        let v = sample();
        let w = wire(&v["window"]).unwrap();
        let c = wire(&v["challenge"]).unwrap();
        let o = wire(&v["observation"]).unwrap();
        let a = v["challenge"]["action_sha256"].as_str().unwrap();
        let h = v["challenge"]["head"].as_str().unwrap();
        assert!(verify_retained(&w, &c, &o, &"0".repeat(64), h).is_err());
        assert!(verify_retained(&w, &c, &o, a, &"0".repeat(64)).is_err());
        let mut alternate = o;
        alternate.push(b'\n');
        assert!(verify_retained(&w, &c, &alternate, a, h).is_err());
    }
}
