//! Closed artifact contract for the supervised Qwen CPU calibration.
//! The sender independently renders and checks the enrolled SandboxCreate bytes.
use crate::{
    calibration_admission::Ticket, canonical_bytes, decode_record_json, invalid, validate_digest,
    LabError,
};
pub mod custody;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Activation and its host enrollment both commit back to this sender.
/// All independently selectable policy fields must match before the first send.
pub fn policy_intent_sha256(document: &crate::operating_policy::Document) -> Result<String, LabError> {
    let mut fields=serde_json::to_value(document).map_err(|_| invalid("invalid calibration policy"))?;
    let object=fields.as_object_mut().ok_or_else(||invalid("expected a calibration policy"))?;
    for name in ["activation_sha256","host_enrollment_sha256"] {
        let removed=object.remove(name).ok_or_else(||invalid("policy lacks a resolved reference"))?;
        validate_digest(removed.as_str().ok_or_else(||invalid("invalid policy reference"))?)?;
    }
    let intent=json!({"schema":"catechism-calibration-policy-intent/1","policy_before_enrollment":fields});
    Ok(format!("{:x}",Sha256::digest(crate::canonical_record_bytes(&intent)?)))
}

pub const PROFILE: &str = "catechism-qwen25-7b-cpu/1";
const IMAGE: &str = "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d";
const ASSETS: &str = "fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0";
const BUNDLE: &str = "c3fa23dceef482363674673a56da768e46d3c3506304024747fd6a51fc37ddbf";
const LAUNCHER: &str = "1350a71b1e700566eba3483936f7983096e09055ccc117fc2529a013bc45c75a";
pub const RESERVATION: i64 = 2_290_000_000;

struct Selection {
    execution: String,
    attempt: String,
}

fn require(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "calibration artifact differs from the enrolled CPU profile",
        ))
    }
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn field<'a>(doc: &'a Value, key: &str) -> Result<&'a str, LabError> {
    doc[key]
        .as_str()
        .ok_or_else(|| invalid("missing calibration field"))
}
fn checked_id<'a>(doc: &'a Value, field_name: &str, prefix: &str) -> Result<&'a str, LabError> {
    let id = field(doc, field_name)?;
    let suffix = id
        .strip_prefix(prefix)
        .ok_or_else(|| invalid("invalid calibration ID"))?;
    require(
        (32..=64).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
    )?;
    Ok(id)
}
fn canonical(raw: &[u8]) -> Result<Value, LabError> {
    let value = decode_record_json(raw)?;
    require(canonical_bytes(&value)? == raw)?;
    Ok(value)
}
fn validate(spec: &[u8], instrument: &[u8], request: &[u8]) -> Result<Selection, LabError> {
    let selector = canonical(request)?;
    let execution = checked_id(&selector, "execution_id", "exec_")?;
    let attempt = checked_id(&selector, "attempt_id", "attempt_")?;
    require(
        selector
            == json!({
                "schema":"catechism-cloud-calibration/1", "execution_id":execution, "attempt_id":attempt,
                "image_manifest_sha256":IMAGE, "public_manifest_sha256":ASSETS, "bundle_manifest_sha256":BUNDLE,
                "launcher_sha256":LAUNCHER, "minimum_free_bytes":15_238_339_496u64+1_073_741_824
            }),
    )?;
    let subject = canonical(spec)?;
    let plan_sha = field(&subject, "expected_external_plan_sha256")?;
    validate_digest(plan_sha)?;
    require(
        subject
            == json!({
                "schema":"catechism-qwen-calibration-specification/1",
                "model":"Qwen/Qwen2.5-7B-Instruct", "revision":"a09a35458c702b33eeacc393d103063234e8bc28",
                "public_manifest_sha256":ASSETS, "expected_external_plan_sha256":plan_sha, "sensor_seed":80327,
                "stop_token_id":151645, "max_new_tokens_per_turn":128, "inference_seconds_per_turn":300,
                "numerical_address_space_mib":57344
            }),
    )?;
    let tool = canonical(instrument)?;
    let wire = field(&tool, "sandbox_create_sha256")?;
    validate_digest(wire)?;
    require(
        tool == json!({
            "schema":"catechism-cloud-instrument/1", "profile":PROFILE,
            "app_id":"ap-pcH2icmrbpDyehSFPv7l41", "image_id":"im-zeAJkAAdoEOMkx3M56Pc0j",
            "image_manifest_sha256":IMAGE, "bundle_manifest_sha256":BUNDLE, "launcher_sha256":LAUNCHER,
            "selection_sha256":hash(request), "sandbox_create_sha256":wire, "cpu_milli":1000,
            "memory_mib":65536, "timeout_seconds":3600, "automatic_retries":0, "maximum_attempts":1,
            "network":"blocked", "identity_token":false, "guest_uid":10001, "guest_gid":10001,
            "volume_ids":[], "open_ports":[]
        }),
    )?;
    Ok(Selection {
        execution: execution.into(),
        attempt: attempt.into(),
    })
}

/// Recognize this instrument without changing admission for historical instruments.
/// Recognized but malformed inputs are errors, including noncanonical wire records.
pub fn recognizes(spec: &[u8], instrument: &[u8], request: &[u8]) -> Result<bool, LabError> {
    if !decode_record_json(instrument).ok().is_some_and(|doc| {
        doc["profile"] == PROFILE || doc["schema"] == "catechism-cloud-instrument/1"
    }) {
        return Ok(false);
    }
    validate(spec, instrument, request)?;
    Ok(true)
}

pub fn verify_ticket_inputs(
    ticket: &Ticket,
    specification: &[u8],
    instrument: &[u8],
    request: &[u8],
) -> Result<(), LabError> {
    let selection = validate(specification, instrument, request)?;
    require(
        ticket.execution_id == selection.execution
            && ticket.attempt_id == selection.attempt
            && ticket.specification_sha256 == hash(specification)
            && ticket.instrument_sha256 == hash(instrument)
            && ticket.request_sha256 == hash(request)
            && ticket.reservation_nano_usd == RESERVATION,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const SPEC: &[u8] = include_bytes!("../tests/fixtures/calibration_cpu/specification.json");
    const TOOL: &[u8] = include_bytes!("../tests/fixtures/calibration_cpu/instrument.json");
    const REQUEST: &[u8] = include_bytes!("../tests/fixtures/calibration_cpu/request.json");

    #[test]
    fn admits_python_fixture_and_rejects_changed_workload_or_resources() {
        assert!(recognizes(SPEC, TOOL, REQUEST).unwrap());
        for (key, value) in [
            ("memory_mib", json!(65537)),
            ("timeout_seconds", json!(3601)),
            ("maximum_attempts", json!(2)),
            ("identity_token", json!(true)),
            ("network", json!("open")),
            ("guest_uid", json!(0)),
            ("volume_ids", json!(["vol-other"])),
        ] {
            let mut tool = canonical(TOOL).unwrap();
            tool[key] = value;
            assert!(
                recognizes(SPEC, &canonical_bytes(&tool).unwrap(), REQUEST).is_err(),
                "{key}"
            );
        }
        let mut wrong = canonical(REQUEST).unwrap();
        wrong["attempt_id"] = json!("attempt_ffffffffffffffffffffffffffffffff");
        assert!(recognizes(SPEC, TOOL, &canonical_bytes(&wrong).unwrap()).is_err());
        let mut scientific = canonical(SPEC).unwrap();
        scientific["sensor_seed"] = json!(1);
        assert!(recognizes(&canonical_bytes(&scientific).unwrap(), TOOL, REQUEST).is_err());
        assert!(!recognizes(SPEC, br#"{"profile":"legacy"}"#, REQUEST).unwrap());
    }
}
