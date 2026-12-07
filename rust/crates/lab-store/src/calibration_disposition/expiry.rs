//! Qualify a replacement whose sender timed out before Modal sandbox creation.
//! TLS setup may have reached the provider. The two retained journal entries
//! and the enrolled sender implementation distinguish that from a compute call.
use super::{forensics::Verified, *};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::calibration_replacement as replacement;
use serde_json::Value;

const INVENTORY: &str = "3ebd8674726e56101443736055be1b62dab6b28ebb38e05e619297853d399782";
const ARCHIVE: &str = "0c5b7f441593fd2158730ad8366da6f4b1e074d0fd4a21314f5baea2d68161d3";
const REVIEWED_FILES: &str = "6ab0e1a9ae4864e496979a926e0de7dcb716a64ed06f6c9b31d2a4669e40f482";

fn require(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Conflict(
            "unverified replacement pre-create expiry".into(),
        ))
    }
}
fn text(v: &Value) -> Result<&str, LabError> {
    v.as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| storage("missing pre-create expiry binding"))
}
fn canonical(v: &Value) -> Result<Vec<u8>, LabError> {
    serde_json::to_vec(v).map_err(storage)
}
fn bytes(archives: &ArchiveStore, pin: &Value, max: usize) -> Result<Vec<u8>, LabError> {
    let pin = text(pin)?;
    lab_core::validate_digest(pin)?;
    let b = archives.read(pin).map_err(storage)?;
    require(!b.is_empty() && b.len() <= max && sagrada_lab::sha256(&b) == pin)?;
    Ok(b)
}
fn doc(b: &[u8]) -> Result<Value, LabError> {
    serde_json::from_slice(b).map_err(storage)
}

fn verify_result_and_intent(
    result: &Value,
    binding: &Value,
    workspace: &str,
    frame: &[u8],
    wire: &[u8],
    intent_pin: &Value,
) -> Result<(), LabError> {
    let obj = binding
        .as_object()
        .ok_or_else(|| storage("missing original dispatch binding"))?;
    let mut expected = obj.clone();
    expected.extend(json!({"schema":"catechism-calibration-create-original/1","account":{},"operation":{},
        "verified_workspace_id":null,"expected_workspace_id":workspace,"create_intent_recorded":false,
        "state":"unknown","reason":"expired","sandbox_id":null}).as_object().unwrap().clone());
    require(result == &Value::Object(expected))?;
    let raw = |b: &[u8]| json!({"raw_base64":STANDARD.encode(b),"sha256":sagrada_lab::sha256(b),"size_bytes":b.len()});
    let mut intent = obj.clone();
    intent.extend(json!({"schema":"catechism-calibration-sidecar-request/1", "frame":raw(frame), "request":raw(wire)}).as_object().unwrap().clone());
    require(intent_pin == &sagrada_lab::sha256(&canonical(&Value::Object(intent))?))
}

pub(super) fn verify(
    c: &Envelope,
    packet: &[u8],
    zero: Option<&[u8]>,
    r: &impl StateReader,
    generation: &str,
    db: &Connection,
    archives: &ArchiveStore,
    through: u64,
) -> Result<Verified, LabError> {
    let q = core::request(c)?;
    require(packet.len() <= 128 * 1024 && sagrada_lab::sha256(packet) == q.proof_sha256)?;
    let p = doc(packet)?;
    let custody = &p["custody"];
    let lookup = &p["lookup"];
    let review = &p["review"];
    let replacement = replacement::retained(r, &q.attempt_id)?
        .ok_or_else(|| storage("missing retained calibration replacement"))?;
    let t = replacement.successor;
    let digest = t.digest()?;
    require(
        p["schema"] == "catechism-calibration-precreate-expiry-proof/1"
            && p["ticket_sha256"] == digest
            && t.generation == generation
            && t.attempt_id == q.attempt_id
            && t.attempt_id != replacement.original_attempt_id,
    )?;
    let original = |role: &str| {
        let supplied = &p["receipts"][role];
        let (cmd, rc) = crate::sandbox::calibration_collection::committed(
            db,
            text(&supplied["command_id"])?,
            generation,
            through,
        )?;
        require(supplied == &serde_json::to_value(&rc).map_err(storage)?)?;
        Ok::<_, LabError>((cmd, rc))
    };
    let (submit, sr) = original("submit")?;
    let (claim, cr) = original("claim")?;
    let (consume, receipt) = original("consume")?;
    let (pause, pr) = original("pause")?;
    require(
        submit.command_type == replacement::COMMAND
            && sr.outcome["attempt_id"] == t.attempt_id
            && sr.outcome["original_attempt_id"] == replacement.original_attempt_id
            && sr.outcome["execution_id"] == t.execution_id
            && claim.command_id == format!("calibration-{digest}-claim")
            && cr.outcome["worker_id"] == t.worker_id
            && cr.outcome["attempt_id"] == t.attempt_id
            && consume.command_id == format!("calibration-{digest}-start")
            && receipt.outcome["calibration_ticket_sha256"] == digest
            && receipt.outcome["attempt_id"] == t.attempt_id
            && sr.sequence.checked_add(1) == Some(cr.sequence)
            && cr.sequence.checked_add(1) == Some(receipt.sequence)
            && receipt.sequence.checked_add(1) == Some(pr.sequence)
            && pause.command_type == "lab.pause"
            && pause.payload == json!({"paused":true}),
    )?;
    let marker = r
        .entity(&format!("calibration_ticket_use:{}", consume.command_id))?
        .ok_or_else(|| storage("missing frozen dispatch source"))?;
    let source = doc(&bytes(archives, &marker.data["source_sha256"], 65536)?)?;
    let target = &source["target"];
    let cfg = &target["adapter_config"]["sha256"];
    let config = doc(&bytes(archives, cfg, 128 * 1024)?)?;
    let lower = &config["selection"];
    let window = doc(&bytes(archives, &source["window_sha256"], 65536)?)?;
    let sidecar = &config["systemd"]["sidecar"];
    let render = &p["render"];
    let placed = &p["installation"];
    let launch = &p["launch"];
    require(
        source["schema"] == "catechism-calibration-start-source/1"
            && lower["schema"] == "catechism-calibration-create-sender-selection/3"
            && lower["replacement"]["selection"]
                == serde_json::to_value(&replacement.selection).map_err(storage)?
            && lower["ticket"]["calibration_ticket_sha256"] == digest
            && source["tip"]["head"] == cr.head
            && source["tip"]["sequence"] == cr.sequence
            && window["boot_id"] == custody["boot_id"]
            && config["systemd"]["daemon"]["executable"]["sha256"] == window["release_sha256"]
            && placed["action"] == "readback"
            && placed["archive_sha256"] == ARCHIVE
            && placed["inventory_sha256"] == INVENTORY
            && placed["config_sha256"] == *cfg
            && render["config_sha256"] == *cfg
            && render["ticket_sha256"] == digest
            && render["runtime_inventory_sha256"] == INVENTORY
            && render["schema"] == "catechism-private-sender-render/1"
            && placed["unit_sha256"] == sidecar["fragment"]["sha256"]
            && render["fragment_sha256"] == placed["unit_sha256"]
            && sidecar["executable"]["path"]
                == format!("/opt/research-lab-catechism-senders/{INVENTORY}/bin/python3.12")
            && sidecar["argv"].as_array().and_then(|a| a.last()) == Some(&render["lower_sha256"])
            && render["lower_sha256"] == sagrada_lab::sha256(&canonical(lower)?)
            && render["policy_intent_sha256"] == lower["policy_intent_sha256"],
    )?;
    require(
        custody["schema"] == "catechism-calibration-expiry-custody/1"
            && custody["attempt_id"] == t.attempt_id
            && custody["entries"] == json!([".intent", ".result"])
            && custody["same_guest_inode"] == true
            && custody["stable_directory"] == true
            && custody["uid"] == sidecar["uid"]
            && custody["gid"] == sidecar["gid"]
            && custody["mode"] == 0o700
            && custody["dev"].as_u64().is_some_and(|v| v > 0)
            && custody["dev"] == target["work_root"]["device"]
            && custody["ino"].as_u64().is_some_and(|v| v > 0)
            && custody["ino"] == target["work_root"]["inode"]
            && custody["ino"] == placed["new_journal_inode"]
            && placed["new_journal_inode"] != placed["original_journal_inode"]
            && launch["journal_inode"] == custody["ino"]
            && custody["sender_pid"].as_u64().is_some_and(|v| v > 1)
            && launch["pid"] == custody["sender_pid"]
            && custody["sender_ticks"].as_u64().is_some_and(|v| v > 0)
            && text(&launch["ticks"])?.parse::<u64>().ok() == custody["sender_ticks"].as_u64()
            && text(&launch["invocation_id"])?.len() == 32
            && launch["invocation_id"] == custody["invocation_id"]
            && custody["consumption_head"] == receipt.head,
    )?;
    let result_raw = bytes(archives, &custody["result_sha256"], 65536)?;
    let result = doc(&result_raw)?;
    let frame = bytes(archives, &custody["frame_sha256"], 65536)?;
    let header = doc(&frame)?;
    let wire = bytes(archives, &source["provider_wire_sha256"], 32768)?;
    let inner = doc(&STANDARD
        .decode(text(&header["frame_base64"])?)
        .map_err(storage)?)?;
    let ticket = &lower["ticket"];
    require(
        lookup == &json!({"state":"unknown","create_original_sha256":custody["result_sha256"]})
            && header["schema"] == "catechism-calibration-sidecar-request/1"
            && header["ticket"] == *ticket
            && header["consumption"] == json!({"receipt":receipt,"command":consume})
            && header.get("create") == Some(&Value::Null)
            && header.get("task") == Some(&Value::Null)
            && inner["phase"] == "create"
            && inner["authority_generation"] == generation
            && inner["attempt_id"] == t.attempt_id
            && inner["worker_id"] == t.worker_id
            && inner["consumption_command_id"] == receipt.command_id
            && inner["consumption_sequence"] == receipt.sequence
            && inner["prepared_proto_base64"] == STANDARD.encode(&wire)
            && inner["prepared_proto_sha256"] == source["provider_wire_sha256"]
            && custody["create_request_sha256"] == source["provider_wire_sha256"]
            && receipt.outcome["operating_policy_use"]["policy_sha256"]
                == sagrada_lab::sha256(&lab_core::canonical_record_bytes(
                    &header["policy_document"],
                )?),
    )?;
    let binding = json!({"frame_sha256":custody["frame_sha256"],"authority_generation":generation,
        "execution_id":t.execution_id,"attempt_id":t.attempt_id,"consumption_command_id":receipt.command_id,
        "consumption_sequence":receipt.sequence,"consumption_request_hash":receipt.request_hash,"consumption_head":receipt.head,
        "sender_selection_sha256":render["lower_sha256"],"selection_sha256":t.request_sha256,
        "calibration_ticket_sha256":digest,"policy_sha256":receipt.outcome["operating_policy_use"]["policy_sha256"],
        "policy_intent_sha256":lower["policy_intent_sha256"],"create_request_sha256":source["provider_wire_sha256"]});
    verify_result_and_intent(
        &result,
        &binding,
        text(&lower["expected_workspace_id"])?,
        &frame,
        &wire,
        &custody["intent_sha256"],
    )?;
    require(
        review["schema"] == "catechism-calibration-precreate-independent-review/1"
            && review["scope"] == "replacement_modal_sandbox_compute_only"
            && review["network_contact"] == "undetermined"
            && review["token_info_rpc_entered"] == false
            && review["sandbox_create_rpc_entered"] == false
            && review["sandbox_compute_nano_usd"] == 0
            && review["sender_archive_sha256"] == ARCHIVE
            && review["sender_inventory_sha256"] == INVENTORY
            && sagrada_lab::sha256(&canonical(&review["source_sha256"])?) == REVIEWED_FILES
            && review["custody_sha256"] == sagrada_lab::sha256(&canonical(custody)?)
            && review["result_sha256"] == custody["result_sha256"]
            && review["attempt_id"] == t.attempt_id
            && review["assumptions"]
                == json!([
                    "sole enrolled sender",
                    "enrolled code and SDK intact",
                    "no privileged journal rewrite"
                ]),
    )?;
    if let Some(z) = zero {
        require(
            z.len() <= 16384 && q.zero_charge_sha256.as_deref() == Some(&sagrada_lab::sha256(z)),
        )?;
        let id = core::command_id(core::PRECREATE, &t.attempt_id)?;
        let (disp, rc) =
            crate::sandbox::calibration_collection::committed(db, &id, generation, through)?;
        require(
            disp.command_type == core::PRECREATE
                && disp.payload["proof_sha256"] == q.proof_sha256
                && doc(z)?
                    == json!({"schema":"catechism-calibration-zero-sandbox-compute/1","scope":"this_replacement_modal_sandbox_compute_only",
                "attempt_id":t.attempt_id,"proof_sha256":q.proof_sha256,"review_sha256":sagrada_lab::sha256(&canonical(review)?),
                "reason":"SandboxCreate_never_entered","attributable_nano_usd":0,"network_contact":"undetermined",
                "disposition_command_id":rc.command_id,"disposition_sequence":rc.sequence,"disposition_head":rc.head}),
        )?;
    } else {
        require(q.zero_charge_sha256.is_none())?;
    }
    Ok(Verified {
        ticket: t,
        consume,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_rpc_maps_and_the_original_synced_intent_are_both_required() {
        let binding = json!({"attempt_id":"replacement"});
        let frame = b"selected frame";
        let wire = b"selected create";
        let raw = |b: &[u8]| json!({"raw_base64":STANDARD.encode(b),"sha256":sagrada_lab::sha256(b),"size_bytes":b.len()});
        let intent = json!({"attempt_id":"replacement","schema":"catechism-calibration-sidecar-request/1","frame":raw(frame),"request":raw(wire)});
        let pin = json!(sagrada_lab::sha256(&canonical(&intent).unwrap()));
        let result = json!({"attempt_id":"replacement","schema":"catechism-calibration-create-original/1",
            "account":{},"operation":{},"verified_workspace_id":null,"expected_workspace_id":"wk",
            "create_intent_recorded":false,"state":"unknown","reason":"expired","sandbox_id":null});
        let check = |r: &Value, frame: &[u8], wire: &[u8], pin: &Value| {
            verify_result_and_intent(r, &binding, "wk", frame, wire, pin)
        };
        assert!(check(&result, frame, wire, &pin).is_ok());
        for (field, v) in [
            ("account", json!({"rpc_entered":false})),
            ("operation", json!({"rpc_entered":true})),
            ("reason", json!("rpc_unknown")),
            ("sandbox_id", json!("sb-result")),
            ("create_intent_recorded", json!(true)),
        ] {
            let mut changed = result.clone();
            changed[field] = v;
            assert!(check(&changed, frame, wire, &pin).is_err());
        }
        assert!(check(&result, b"another", wire, &pin).is_err());
        assert!(check(&result, frame, b"another", &pin).is_err());
        assert!(check(&result, frame, wire, &Value::Null).is_err());
    }
}
