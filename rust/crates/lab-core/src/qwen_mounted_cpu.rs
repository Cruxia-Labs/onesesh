//! Workload identity and ordering for a read-only Qwen verification and calibration.
//! The ordinary execution machinery owns financial reservations, claims and consumption.
//! Public model hashes are constants; a volume ID and the two real receipts are late bound.
use crate::{
    calibration_admission::{Stage, Ticket},
    canonical_record_bytes, changed, conflict, created, key, parse_stored, read, required,
    validate_digest, validate_id, Entity, Envelope, LabError, StateReader, Transition,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const DECISION: &str = "4ea1d1bc588cfa8b69a1db2c4fae724af862ff506177259f5ac39fce0fef87b4";
pub const MANIFEST: &str = "fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0";
pub const SCIENCE_REQUEST: &str =
    "15a75930d88a96f62fea990f02547159989a1a511fb256c15126c2ac126d504f";
pub const SCIENCE_SPEC: &str = "6e1e1242b2fc9037706061800453fa061aec0257fbc61d95fc2e3ce134d899a7";
pub const ASSET_BYTES: u64 = 15_238_339_496;
pub const MOUNT: &str = "/model-source/qwen";
pub const REGISTRY: &str = "qwen_asset_volume:main";
pub const CONSUMER: &str = "qwen_volume_consumer";
pub const REPORT: &str = "qwen_cold_read";
const ORIGINAL_ATTEMPT: &str =
    "attempt_e39da543e24c05602cbfb683f9780e36ab2264392ea070700b425115e235563b";

fn pin(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn need(ok: bool, why: &'static str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict(why))
    }
}
fn volume_id(v: &str) -> bool {
    v.strip_prefix("vo-")
        .is_some_and(|s| s.len() == 22 && s.bytes().all(|c| c.is_ascii_alphanumeric()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Verify,
    Calibrate,
}
impl Role {
    pub fn reservation(self) -> i64 {
        match self {
            Self::Verify => 250_000_000,
            Self::Calibrate => 2_290_000_000,
        }
    }
    pub fn limits(self) -> (u32, u32) {
        match self {
            Self::Verify => (2048, 900),
            Self::Calibrate => (65536, 3600),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileObservation {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Only this exact public model may yield a successful cold verification.
/// This checks the file facts. The verified native collector separately establishes provenance.
pub fn verify_report(
    volume: &str,
    selection: &str,
    manifest: &[u8],
    report: &[u8],
) -> Result<String, LabError> {
    validate_digest(selection)?;
    need(
        volume_id(volume) && pin(manifest) == MANIFEST,
        "different Qwen volume or public manifest",
    )?;
    let original = crate::decode_record_json(manifest)?;
    let value = crate::decode_record_json(report)?;
    need(
        canonical_record_bytes(&value)? == report,
        "noncanonical mounted report",
    )?;
    let files: Vec<FileObservation> = serde_json::from_value(original["files"].clone())
        .map_err(|_| conflict("invalid selected manifest"))?;
    let expected = json!({"schema":"catechism-qwen-mounted-assets/1","role":"verify","manifest_sha256":MANIFEST,
        "volume_id":volume,"read_only":true,"verified_files":9,"size_bytes":ASSET_BYTES,"files":files,"selection_sha256":selection});
    need(
        files.len() == 9
            && files
                .iter()
                .try_fold(0_u64, |s, f| s.checked_add(f.size_bytes))
                == Some(ASSET_BYTES)
            && original["model"] == "Qwen/Qwen2.5-7B-Instruct"
            && original["revision"] == "a09a35458c702b33eeacc393d103063234e8bc28"
            && value == expected,
        "mounted file inventory or selected run differs",
    )?;
    Ok(pin(report))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    pub schema: String,
    pub decision_sha256: String,
    pub generation: String,
    pub investigation_id: String,
    pub volume_id: String,
    pub seed_original_sha256: String,
}
impl Pair {
    pub fn digest(&self) -> Result<String, LabError> {
        need(
            self.schema == "catechism-qwen-mounted-pair/1"
                && self.decision_sha256 == DECISION
                && volume_id(&self.volume_id),
            "different mounted program",
        )?;
        validate_digest(&self.decision_sha256)?;
        validate_digest(&self.seed_original_sha256)?;
        validate_id(&self.generation)?;
        validate_id(&self.investigation_id)?;
        Ok(pin(&canonical_record_bytes(&json!(self))?))
    }
    pub fn ids(&self, role: Role) -> Result<(String, String), LabError> {
        let tag = pin(&canonical_record_bytes(
            &json!({"pair_sha256":self.digest()?,"role":role,"schema":"catechism-qwen-mounted-job/1"}),
        )?);
        Ok((format!("exec_{tag}"), format!("attempt_{tag}")))
    }
    pub fn check_ticket(&self, t: &Ticket, role: Role) -> Result<(), LabError> {
        let (exec, attempt) = self.ids(role)?;
        need(
            t.decision_sha256 == self.decision_sha256
                && t.generation == self.generation
                && t.investigation_id == self.investigation_id
                && t.budget_id == "legacy"
                && t.execution_id == exec
                && t.attempt_id == attempt
                && t.reservation_nano_usd == role.reservation(),
            "ticket does not own this mounted role",
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Consumer {
    schema: String,
    volume_id: String,
    pair_sha256: String,
    role: Role,
    execution_id: String,
    active_attempt_id: Option<String>,
    reservation_pending: bool,
    collection_id: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColdRead {
    pub schema: String,
    pub pair_sha256: String,
    pub volume_id: String,
    pub seed_original_sha256: String,
    pub selection_sha256: String,
    pub manifest_sha256: String,
    pub report_sha256: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub collection_id: String,
}
fn consumer_key(v: &str) -> String {
    key(CONSUMER, v)
}
fn cold_key(v: &str) -> String {
    key(REPORT, v)
}
fn observed_version(command: &Envelope, row: &str, version: u64) -> Result<(), LabError> {
    need(
        command.preconditions.get(row) == Some(&version),
        "mounted job lacks current ownership and funding preconditions",
    )
}

pub fn read_cold(
    reader: &impl StateReader,
    pair: &Pair,
) -> Result<Option<(Entity, ColdRead, String)>, LabError> {
    let k = cold_key(&pair.volume_id);
    let Some(row) = read(reader, &k)? else {
        return Ok(None);
    };
    let c: ColdRead = parse_stored(&row.data)?;
    let (e, a) = pair.ids(Role::Verify)?;
    validate_digest(&c.report_sha256)?;
    validate_digest(&c.selection_sha256)?;
    need(
        row.version == 1
            && c.schema == "catechism-qwen-cold-read/1"
            && c.pair_sha256 == pair.digest()?
            && c.volume_id == pair.volume_id
            && c.seed_original_sha256 == pair.seed_original_sha256
            && c.manifest_sha256 == MANIFEST
            && c.execution_id == e
            && c.attempt_id == a
            && c.collection_id == crate::calibration_collection::collection_id(&a)?,
        "unrelated or revised cold verification",
    )?;
    let head = reader
        .entity_source_head(&row.key, channel::COLLECT)?
        .ok_or_else(|| conflict("cold result lacks a completed job receipt"))?;
    validate_digest(&head)?;
    Ok(Some((row, c, head)))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRef {
    pub report_sha256: String,
    pub collection_head: String,
}

/// Validate the mounted consumer prerequisites in the same transaction as the ordinary step.
/// `expiry` is the trusted remaining operating/host authorization. A full job must fit.
pub fn prerequisites(
    reader: &impl StateReader,
    cmd: &Envelope,
    pair: &Pair,
    t: &Ticket,
    role: Role,
    stage: Stage,
    verified: Option<&VerificationRef>,
    now: u64,
    expiry: u64,
) -> Result<(), LabError> {
    let registry = crate::qwen_volume::enrollment(reader)?
        .ok_or_else(|| conflict("no positively seeded volume"))?;
    let registry_version = required(reader, REGISTRY)?.version;
    pair.check_ticket(t, role)?;
    need(
        registry.volume_id == pair.volume_id
            && registry.manifest_sha256 == MANIFEST
            && registry.seed_original_sha256 == pair.seed_original_sha256
            && !registry.new_consumers_fenced
            && now > 0
            && now
                .checked_add(u64::from(role.limits().1))
                .is_some_and(|v| v <= expiry.min(registry.retire_at_unix_seconds)),
        "volume is unavailable for a full selected job",
    )?;
    observed_version(cmd, REGISTRY, registry_version)?;
    crate::qwen_volume::original_liability(reader)?;
    let prior_id = crate::calibration_collection::collection_id(ORIGINAL_ATTEMPT)?;
    let prior = required(reader, &key(crate::calibration_collection::KIND, &prior_id))?;
    need(
        prior.version == 1
            && prior.data["attempt_id"] == ORIGINAL_ATTEMPT
            && prior.data["investigation_id"] == pair.investigation_id
            && prior.data["schema"] == crate::calibration_collection::OPERATIONAL_SCHEMA
            && prior.data["provider_terminal"] == "sandbox_timeout"
            && prior.data["outputs"] == json!({})
            && prior.data.get("exit_code") == Some(&Value::Null),
        "prior scientific attempt has no retained operational timeout",
    )?;
    let cold = read_cold(reader, pair)?;
    match (role, cold, verified) {
        (Role::Verify, None, None) => observed_version(cmd, &cold_key(&pair.volume_id), 0)?,
        (Role::Calibrate, Some((row, c, head)), Some(v))
            if c.report_sha256 == v.report_sha256 && head == v.collection_head =>
        {
            observed_version(cmd, &row.key, row.version)?
        }
        _ => {
            return Err(conflict(
                "numeric calibration requires the enrolled independent cold read",
            ))
        }
    }
    let k = consumer_key(&pair.volume_id);
    let row = read(reader, &k)?;
    observed_version(cmd, &k, row.as_ref().map_or(0, |r| r.version))?;
    let owner = row.map(|r| parse_stored::<Consumer>(&r.data)).transpose()?;
    match (stage, owner) {
        (Stage::Submit, None) if role == Role::Verify => Ok(()),
        (Stage::Submit, Some(o))
            if role == Role::Calibrate
                && o.schema == "qwen-volume-consumer/1"
                && o.volume_id == pair.volume_id
                && o.execution_id == pair.ids(Role::Verify)?.0
                && o.role == Role::Verify
                && o.pair_sha256 == pair.digest()?
                && o.active_attempt_id.is_none()
                && !o.reservation_pending
                && o.collection_id
                    == Some(crate::calibration_collection::collection_id(
                        &pair.ids(Role::Verify)?.1,
                    )?) =>
        {
            Ok(())
        }
        (Stage::Claim | Stage::ConsumeStart, Some(o))
            if o.schema == "qwen-volume-consumer/1"
                && o.pair_sha256 == pair.digest()?
                && o.role == role
                && o.volume_id == pair.volume_id
                && o.execution_id == t.execution_id
                && o.active_attempt_id.as_deref() == Some(t.attempt_id.as_str())
                && o.reservation_pending
                && o.collection_id.is_none() =>
        {
            Ok(())
        }
        _ => Err(conflict("volume has another or already used consumer")),
    }
}

pub fn record_submission(
    t: &Ticket,
    role: Role,
    pair: &Pair,
    reader: &impl StateReader,
    step: &mut Transition,
) -> Result<(), LabError> {
    pair.check_ticket(t, role)?;
    need(
        step.writes.iter().any(|e| {
            e.key == key("attempt", &t.attempt_id)
                && e.version == 1
                && e.data["status"] == "queued"
                && e.data["execution_id"] == t.execution_id
        }) && step.writes.iter().any(|e| {
            e.key == key("execution", &t.execution_id)
                && e.version == 1
                && e.data["current_attempt_id"] == t.attempt_id
                && e.data["reservation_nano_usd"] == t.reservation_nano_usd
        }) && step
            .writes
            .iter()
            .any(|e| e.key == key("budget", &t.budget_id)),
        "ordinary submission has not reserved its named worker",
    )?;
    let owner = Consumer {
        schema: "qwen-volume-consumer/1".into(),
        volume_id: pair.volume_id.clone(),
        pair_sha256: pair.digest()?,
        role,
        execution_id: t.execution_id.clone(),
        active_attempt_id: Some(t.attempt_id.clone()),
        reservation_pending: true,
        collection_id: None,
    };
    let v = serde_json::to_value(&owner).map_err(|_| conflict("invalid consumer"))?;
    let e = match read(reader, &consumer_key(&pair.volume_id))? {
        Some(row) => changed(row, v)?,
        None => created(CONSUMER, &pair.volume_id, v),
    };
    step.writes.push(e);
    Ok(())
}

/// Extend the ordinary verified terminal projection in its transaction. Only the
/// verified cold result may establish the condition needed for the numerical run.
pub fn record_terminal(
    role: Role,
    pair: &Pair,
    t: &Ticket,
    selection_pin: &str,
    reader: &impl StateReader,
    step: &mut Transition,
    cold_original: Option<(&[u8], &[u8])>,
) -> Result<(), LabError> {
    pair.check_ticket(t, role)?;
    let k = consumer_key(&pair.volume_id);
    let current = required(reader, &k)?;
    let mut consumer: Consumer = parse_stored(&current.data)?;
    let id = crate::calibration_collection::collection_id(&t.attempt_id)?;
    need(
        consumer.schema == "qwen-volume-consumer/1"
            && consumer.volume_id == pair.volume_id
            && consumer.pair_sha256 == pair.digest()?
            && consumer.execution_id == t.execution_id
            && consumer.active_attempt_id.as_deref() == Some(t.attempt_id.as_str())
            && consumer.role == role
            && consumer.reservation_pending
            && consumer.collection_id.is_none(),
        "terminal job does not own mounted capacity",
    )?;
    need(
        step.outcome["collection_id"] == id
            && step.outcome["attempt_id"] == t.attempt_id
            && step.outcome["capacity_released"] == true
            && step.outcome["settled"] == false
            && step.outcome["holds_released"] == false
            && step.outcome["scientific_claim"] == false,
        "an uncertain or settled result cannot close a mounted consumer",
    )?;
    let row = step
        .writes
        .iter()
        .find(|e| e.key == key(channel::TERMINAL, &id))
        .ok_or_else(|| conflict("terminal transition lacks an owned collection"))?;
    let d = &row.data;
    need(
        row.version == 1
            && d["execution_id"] == t.execution_id
            && d["attempt_id"] == t.attempt_id
            && d["ticket_sha256"] == t.digest()?
            && d["cost_profile"] == crate::calibration_collection::COST
            && d["investigation_id"] == t.investigation_id,
        "different mounted terminal source",
    )?;
    let success = d["exit_code"].as_i64() == Some(0);
    match (role, success, cold_original) {
        (Role::Verify, true, Some((manifest, original))) => {
            let h = verify_report(&pair.volume_id, selection_pin, manifest, original)?;
            need(
                d["outputs"]["result"]["sha256"] == h,
                "cold read did not return the verified complete report",
            )?;
            crate::absent(reader, &cold_key(&pair.volume_id))?;
            let report = ColdRead {
                schema: "catechism-qwen-cold-read/1".into(),
                pair_sha256: pair.digest()?,
                volume_id: pair.volume_id.clone(),
                seed_original_sha256: pair.seed_original_sha256.clone(),
                manifest_sha256: MANIFEST.into(),
                report_sha256: h,
                selection_sha256: selection_pin.into(),
                execution_id: t.execution_id.clone(),
                attempt_id: t.attempt_id.clone(),
                collection_id: id.clone(),
            };
            step.writes
                .push(created(REPORT, &pair.volume_id, json!(report)));
        }
        (Role::Verify, false, None) | (Role::Calibrate, _, None) => (),
        _ => return Err(conflict("wrong result for enrolled mounted role")),
    }
    consumer.reservation_pending = false;
    consumer.active_attempt_id = None;
    consumer.collection_id = Some(id);
    step.writes.push(changed(current, json!(consumer))?);
    Ok(())
}

/// The ordinary worker wire is built by the approved instrument. This validation
/// checks the complete outer selection, including its immutable numerical input.
pub fn verify_selection(
    pair: &Pair,
    role: Role,
    raw: &[u8],
    science_request: &[u8],
    expected_guest_sha256: &str,
    cold: Option<&VerificationRef>,
) -> Result<String, LabError> {
    pair.digest()?;
    need(
        expected_guest_sha256 == role.guest_sha256(),
        "unqualified mounted guest",
    )?;
    let v = crate::decode_record_json(raw)?;
    let science = crate::decode_record_json(science_request)?;
    need(
        pin(science_request) == SCIENCE_REQUEST
            && canonical_record_bytes(&science)? == science_request
            && canonical_record_bytes(&v)? == raw,
        "mounted selection changed original numerical bytes",
    )?;
    let (m, d) = role.limits();
    let report = cold.map(|v| v.report_sha256.as_str());
    if let Some(v) = cold {
        validate_digest(&v.report_sha256)?;
        validate_digest(&v.collection_head)?;
    }
    need(
        (role == Role::Calibrate) == cold.is_some()
            && v == json!({
                "schema":"catechism-qwen-mounted-selection/1","role":role,"volume_id":pair.volume_id,"science":science,
                "science_sha256":SCIENCE_REQUEST,"manifest_sha256":MANIFEST,"verification_sha256":report,
                "guest_sha256":expected_guest_sha256,"mount_path":MOUNT,"timeout_seconds":d,"memory_mib":m,
                "maximum_nano_usd":role.reservation(),
            }),
        "mounted role or worker limits differ",
    )?;
    Ok(pin(raw))
}

#[cfg(test)]
mod tests;

impl Role {
    pub fn guest_sha256(self) -> &'static str {
        match self {
            Self::Verify => "b49cd9df67a5707178cf6427c8686b602ef91bb052243a80898ff37ec9b0a5f9",
            Self::Calibrate => "ad30fb8b437fee2cd397c007f7a3fb0dc247642593ce2853b30633d0eaa05757",
        }
    }
}

/// Every field and byte of the released SandboxCreate template is fixed except the
/// two volume IDs, the derived sandbox name, and the numerical role’s input report hash.
/// Identify every original offset before writing substitutions. A sentinel in
/// replacement data must never alter a static guest-program argument.
pub fn create_bytes(role: Role, volume: &str, report: Option<&str>) -> Result<Vec<u8>, LabError> {
    need(
        volume_id(volume) && (role == Role::Calibrate) == report.is_some(),
        "invalid mounted wire authority",
    )?;
    if let Some(h) = report {
        validate_digest(h)?;
    }
    let template: &[u8] = match role {
        Role::Verify => include_bytes!("qwen_mounted_cpu/verify.pb"),
        Role::Calibrate => include_bytes!("qwen_mounted_cpu/calibrate.pb"),
    };
    let original = b"vo-abcdefghijklmnopqrstuv";
    let token = b"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let locations = |pattern: &[u8]| {
        template
            .windows(pattern.len())
            .enumerate()
            .filter_map(|(i, b)| (b == pattern).then_some(i))
            .collect::<Vec<_>>()
    };
    let ids = locations(original);
    let reports = locations(token);
    need(
        ids.len() == 2 && reports.len() == usize::from(report.is_some()),
        "incorrect mounted protobuf template",
    )?;
    let mut result = template.to_vec();
    for pos in ids {
        result[pos..pos + original.len()].copy_from_slice(volume.as_bytes())
    }
    if let Some(hash) = report {
        let pos = reports[0];
        result[pos..pos + token.len()].copy_from_slice(hash.as_bytes())
    }
    let existing = selection_for(
        role,
        std::str::from_utf8(original).expect("static volume is ASCII"),
        report.map(|_| std::str::from_utf8(token).expect("static digest is ASCII")),
    )?;
    let selected = selection_for(role, volume, report)?;
    let old_name = format!(
        "catechism-mounted-{}",
        &pin(&canonical_record_bytes(&existing)?)[..32]
    );
    let new_name = format!(
        "catechism-mounted-{}",
        &pin(&canonical_record_bytes(&selected)?)[..32]
    );
    let names = locations(old_name.as_bytes());
    need(names.len() == 1, "unexpected native sandbox name")?;
    let pos = names[0];
    result[pos..pos + old_name.len()].copy_from_slice(new_name.as_bytes());
    Ok(result)
}

pub const PROFILE: &str = "supervised_catechism_qwen_mounted_cpu_v9";
pub const SPEC_SCHEMA: &str = "catechism-qwen-mounted-operation/1";
pub const INSTRUMENT_SCHEMA: &str = "catechism-qwen-mounted-instrument/1";
fn selection_for(role: Role, volume: &str, report: Option<&str>) -> Result<Value, LabError> {
    let (memory, seconds) = role.limits();
    Ok(
        json!({"schema":"catechism-qwen-mounted-selection/1","role":role,"volume_id":volume,"science":crate::decode_record_json(channel::SCIENCE_BYTES)?,
        "science_sha256":SCIENCE_REQUEST,"manifest_sha256":MANIFEST,"verification_sha256":report,"guest_sha256":role.guest_sha256(),"mount_path":MOUNT,
        "timeout_seconds":seconds,"memory_mib":memory,"maximum_nano_usd":role.reservation()}),
    )
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Specification {
    pub schema: String,
    pub role: Role,
    pub pair: Pair,
    pub original_specification_sha256: String,
    pub original_selection_sha256: String,
    pub verification: Option<VerificationRef>,
}
#[derive(Clone, Debug)]
pub struct Prepared {
    pub spec: Specification,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub create_sha256: String,
}
impl Prepared {
    pub fn from_artifacts(
        spec: &[u8],
        instrument: &[u8],
        request: &[u8],
    ) -> Result<Self, LabError> {
        let raw = crate::decode_record_json(spec)?;
        need(
            canonical_record_bytes(&raw)? == spec,
            "noncanonical mounted specification",
        )?;
        let s: Specification =
            serde_json::from_value(raw).map_err(|_| conflict("different mounted specification"))?;
        need(
            s.schema == SPEC_SCHEMA
                && s.original_specification_sha256 == SCIENCE_SPEC
                && s.original_selection_sha256 == SCIENCE_REQUEST,
            "mounted job changed the scientific condition",
        )?;
        let science = crate::decode_record_json(request)?;
        let selector = verify_selection(
            &s.pair,
            s.role,
            request,
            &canonical_record_bytes(&science["science"])?,
            s.role.guest_sha256(),
            s.verification.as_ref(),
        )?;
        let wire = create_bytes(
            s.role,
            &s.pair.volume_id,
            s.verification.as_ref().map(|c| c.report_sha256.as_str()),
        )?;
        let (mem, secs) = s.role.limits();
        let expected = json!({"schema":INSTRUMENT_SCHEMA,"profile":PROFILE,"role":s.role,"selection_sha256":selector,
            "create_request_sha256":pin(&wire),"create_request_bytes":wire.len(),"cpu_milli":1000,"memory_mib":mem,"timeout_seconds":secs,
            "maximum_attempts":1,"automatic_retries":0,"image_id":"im-zeAJkAAdoEOMkx3M56Pc0j","app_id":"ap-pcH2icmrbpDyehSFPv7l41",
            "workspace_id":crate::qwen_volume::WORKSPACE,"volume_id":s.pair.volume_id,"mount_path":MOUNT,"read_only":true,
            "allow_background_commits":false,"network":"blocked","identity_token":false,"guest_sha256":s.role.guest_sha256()});
        need(
            canonical_record_bytes(&expected)? == instrument,
            "mounted worker image, provider request, or resource ceilings differ",
        )?;
        Ok(Self {
            spec: s,
            specification_sha256: pin(spec),
            instrument_sha256: pin(instrument),
            request_sha256: selector,
            create_sha256: pin(&wire),
        })
    }
}

pub mod channel;
pub fn stage(c: &Envelope) -> Result<Stage, LabError> {
    match c.command_type.as_str() {
        "qwen_mounted.submit" => Ok(Stage::Submit),
        "qwen_mounted.claim" => Ok(Stage::Claim),
        "qwen_mounted.consume" => Ok(Stage::ConsumeStart),
        _ => Stage::from_command(c),
    }
}
