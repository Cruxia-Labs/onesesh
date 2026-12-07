//! A consumed wire command is an immutable fact. Only the first transition
//! can obtain the verified sender, bounded deadline and a single create frame.
use super::{core, invalid, storage};
use crate::{
    activation::{self, TargetEnrollment},
    calibration_source::{self, StartContext},
    replacement_fence_wire as fence, Receipt, StoreInfo,
};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{calibration_admission::Ticket, Entity, Envelope, LabError, StateReader};
use serde::{Deserialize, Serialize};
mod tls;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRecord {
    schema: String,
    claim: Envelope,
    target: TargetEnrollment,
    prior_activation_id: String,
    window_sha256: String,
    challenge_sha256: String,
    observation_sha256: String,
    provider_wire_sha256: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    tls_witness_sha256: Option<String>,
    tip: StoreInfo,
}
fn yes(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "calibration source does not match the original consume",
        ))
    }
}
fn bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(storage)?)
}
fn private(archives: &ArchiveStore, pin: &str, max: usize) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(pin)?;
    let raw = archives.read(pin).map_err(storage)?;
    yes(!raw.is_empty() && raw.len() <= max && sagrada_lab::sha256(&raw) == pin)?;
    Ok(raw)
}

/// Reconstruct the verified sources against the prefix being replayed. A
/// historical interval authenticates that decision and never renews it.
pub(super) fn replay_source(
    cmd: &Envelope,
    r: &impl StateReader,
    writes: &[Entity],
    artifacts: &ArtifactStore,
    archives: &ArchiveStore,
    prefix: &StoreInfo,
    connection: &rusqlite::Connection,
    base: core::Evidence,
) -> Result<core::Evidence, LabError> {
    if cmd.command_type != "attempt.consume_start" {
        return Ok(base);
    }
    let Some(marker) = writes.iter().find(|e| e.kind == "calibration_ticket_use") else {
        return Ok(base);
    };
    let operational = super::capture_operational_start(cmd, r)?;
    let Some(pin) = marker.data.get("source_sha256") else {
        yes(!operational.is_some_and(|(b, _)| {
            matches!(
                b.effect.effect,
                lab_core::activation::Effect::CatechismCalibration { .. }
            )
        }))?;
        return Ok(base);
    };
    let source_pin = pin
        .as_str()
        .ok_or_else(|| invalid("calibration source hash missing"))?;
    let raw = private(archives, source_pin, 65536)?;
    let record: SourceRecord =
        serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(storage)?;
    yes(bytes(&record)? == raw
        && record.schema == if record.tls_witness_sha256.is_some() {"catechism-calibration-start-source/2"} else {"catechism-calibration-start-source/1"}
        && &record.tip == prefix)?;
    let ticket = crate::calibration_admission::retained_ticket(
        archives,
        marker.data["ticket_sha256"]
            .as_str()
            .ok_or_else(|| invalid("calibration ticket hash missing"))?,
    )?;
    let receipt = crate::read_receipt(connection, &record.claim.command_id)?
        .ok_or_else(|| invalid("original calibration claim unavailable"))?;
    let (bound, active) =
        operational.ok_or_else(|| invalid("calibration requires an operational activation"))?;
    let prior_data = r
        .entity(&format!(
            "authority_activation:{}",
            record.prior_activation_id
        ))?
        .ok_or_else(|| invalid("original fence origin unavailable"))?;
    let prior_active: lab_core::activation::ActivationData =
        serde_json::from_value(prior_data.data).map_err(storage)?;
    yes(prior_data.version == 1
        && prior_active.activation_id == record.prior_activation_id
        && lab_core::activation::document_id(&prior_active.document)?
            == record.prior_activation_id)?;
    let prior = activation::calibration_operating::prior_window(artifacts, archives, &prior_active)?;
    let ctx = StartContext {
        ticket: &ticket,
        active: &active,
        admitted: &bound,
        target: &record.target,
        claim: &record.claim,
        receipt: &receipt,
        consume: cmd,
        tip: prefix,
    };
    let w = private(archives, &record.window_sha256, fence::MAX_WINDOW)?;
    let c = private(archives, &record.challenge_sha256, 4096)?;
    let o = private(archives, &record.observation_sha256, fence::MAX_OBSERVATION)?;
    calibration_source::verify_records(
        &ctx,
        &prior,
        &record.window_sha256,
        &record.challenge_sha256,
        calibration_source::Originals {
            window: &w,
            challenge: &c,
            observation: &o,
        },
    )?;
    let policy = lab_core::operating_policy::current(r)?
        .ok_or_else(|| invalid("calibration policy missing"))?;
    let policy_pin = lab_core::catechism_calibration::policy_intent_sha256(&policy)?;
    let config = private(archives, &record.target.adapter_config.sha256, 65536)?;
    let wire = private(archives, &record.provider_wire_sha256, 32768)?;
    let lower_pin = activation::calibration_target::verify_retained_target(
        &record.target,
        &config,
        &ticket,
        &policy_pin,
        &wire,
    )?;
    private(archives, &lower_pin, 32768)?;
    let recovery=lab_core::calibration_replacement::retained(r,&ticket.attempt_id)?;
    let decision=recovery.as_ref().filter(|v|v.selection.predecessor.is_some()).map(|v|v.selection.decision_sha256.as_str());
    tls::replay(archives,record.tls_witness_sha256.as_deref(),decision,&c,&ticket,&config)?;
    source_evidence(base, source_pin, &record.tip, &c, &o)
}

fn source_evidence(
    base: core::Evidence,
    pin: &str,
    tip: &StoreInfo,
    c: &[u8],
    o: &[u8],
) -> Result<core::Evidence, LabError> {
    let c: fence::Challenge = fence::parsed(c, 4096)?;
    let r: fence::Observation = fence::parsed(o, fence::MAX_OBSERVATION)?;
    Ok(core::Evidence::CalibrationStartSource {
        base: Box::new(base),
        source_sha256: pin.to_owned(),
        source_head: tip.head.clone(),
        source_sequence: tip.sequence,
        observed: r.observed_unix_seconds,
        until: c.expires_unix_seconds,
    })
}

pub(crate) fn check_create_reply(
    raw: &[u8],
    expected: &serde_json::Value,
    workspace: &str,
) -> Result<(), LabError> {
    let reply = lab_core::decode_artifact_record_json_v1(raw)?;
    let bindings = expected
        .as_object()
        .ok_or_else(|| invalid("invalid calibration reply bindings"))?;
    yes(lab_core::canonical_artifact_record_bytes_v1(&reply)? == raw
        && reply["schema"] == "catechism-calibration-create-original/1"
        && bindings
            .iter()
            .all(|(key, value)| reply.get(key) == Some(value)))?;
    match reply["state"].as_str() {
        Some("created") => {
            let sandbox = reply["sandbox_id"]
                .as_str()
                .and_then(|s| s.strip_prefix("sb-"))
                .unwrap_or("");
            yes(!sandbox.is_empty()
                && sandbox.len() <= 128
                && sandbox
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                && reply["create_intent_recorded"] == true
                && reply["reason"] == "created"
                && reply["expected_workspace_id"] == workspace
                && reply["verified_workspace_id"] == workspace)
        }
        Some("unknown") => yes(reply["expected_workspace_id"] == workspace),
        Some("prior_intent") => yes(reply["reason"] == "reconciliation_required"),
        _ => Err(invalid("unrecognized calibration sender state")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn create_reply_binds_original_frame_receipt_owner_and_workspace() {
        let expected =
            json!({"frame_sha256":"frame", "attempt_id":"attempt", "consumption_head":"tip"});
        let workspace = "ac-first";
        let mut reply = expected.clone();
        for (key, value) in
            json!({"schema":"catechism-calibration-create-original/1","state":"created",
            "sandbox_id":"sb-created","reason":"created","create_intent_recorded":true,
            "expected_workspace_id":workspace,"verified_workspace_id":workspace})
            .as_object()
            .unwrap()
        {
            reply[key] = value.clone();
        }
        let raw = bytes(&reply).unwrap();
        check_create_reply(&raw, &expected, workspace).unwrap();
        assert!(check_create_reply(&raw[..raw.len() - 1], &expected, workspace).is_err());
        let mut padded = raw.clone();
        padded.push(b' ');
        assert!(check_create_reply(&padded, &expected, workspace).is_err());
        for key in [
            "frame_sha256",
            "attempt_id",
            "consumption_head",
            "verified_workspace_id",
            "sandbox_id",
            "state",
        ] {
            let mut changed = reply.clone();
            changed[key] = json!("wrong");
            assert!(
                check_create_reply(&bytes(&changed).unwrap(), &expected, workspace).is_err(),
                "{key}"
            );
        }
        let mut prior = expected.clone();
        prior["schema"] = reply["schema"].clone();
        prior["state"] = json!("prior_intent");
        prior["reason"] = json!("reconciliation_required");
        check_create_reply(&bytes(&prior).unwrap(), &expected, workspace).unwrap();
        prior["state"] = json!("created");
        assert!(check_create_reply(&bytes(&prior).unwrap(), &expected, workspace).is_err());
    }
}

#[cfg(target_os = "linux")]
mod live;
#[cfg(target_os = "linux")]
impl super::VerifiedExecutionCommand {
    pub(crate) fn calibration_command(&self) -> &Envelope { &self.command }
}
#[cfg(target_os = "linux")]
pub(crate) use live::{CalibrationAdmission, CalibrationPermit};
