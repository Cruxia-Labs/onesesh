//! Read-only recovery from an HTTP disconnect. The sender owns the indexed
//! result file; the Rust archive owns the original outbound frame.
use super::{check, same_writer, Controller};
use crate::calibration_controller::{LookupReport, LookupState};
use crate::execution::calibration_start::check_create_reply;
use crate::modal_sidecar::{monotonic_ns, IoOutcome};
use crate::sandbox::calibration_collection::committed;
use crate::{storage, Receipt, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::ArchiveStore;
use lab_core::{calibration_admission::Stage, Envelope, LabError};
use serde_json::{json, Value};

pub struct Lookup {
    owner: Controller,
    archives: ArchiveStore,
    consume: Envelope,
    receipt: Receipt,
}

impl Controller {
    /// Read the original command and its receipt by the selected ticket's
    /// deterministic ID, independently of any prior operator chat or reply.
    pub fn consumption(&self, store: &Store) -> Result<Option<Envelope>, LabError> {
        same_writer(&self.writer, store)?;
        let id = format!("calibration-{}-start", self.enrollment.ticket_sha256);
        if store.receipt(&id)?.is_none() {
            return Ok(None);
        }
        let tip = store.info()?;
        let (original, receipt) = committed(&store.connection, &id, &tip.generation, tip.sequence)?;
        self.shape(&original, Stage::ConsumeStart)?;
        check(receipt.outcome["calibration_ticket_sha256"] == self.enrollment.ticket_sha256)?;
        Ok(Some(original))
    }

    pub fn lookup(&self, store: &Store, consume: &Envelope) -> Result<Lookup, LabError> {
        check(self.consumption(store)?.as_ref() == Some(consume))?;
        let receipt = store
            .receipt(&consume.command_id)?
            .ok_or_else(|| LabError::Conflict("missing original start".into()))?;
        Ok(Lookup {
            owner: self.clone(),
            archives: store.private_archives.clone(),
            consume: consume.clone(),
            receipt,
        })
    }
}

impl Lookup {
    /// Only queries the enrolled private sender's local result file. A missing
    /// original retains the full external obligation and grants no new permit.
    pub fn receive(self) -> Result<LookupReport, LabError> {
        let peer = &self.owner.peer;
        let (ticket, wire) = peer.selected_create();
        let consumption = json!({"command":self.consume,"receipt":self.receipt});
        let deadline = monotonic_ns()?
            .checked_add(30_000_000_000)
            .ok_or_else(|| LabError::Conflict("calibration lookup deadline overflow".into()))?;
        let q = lab_core::canonical_record_bytes(
            &json!({"schema":"catechism-calibration-create-lookup/1",
            "ticket":ticket,"consumption":consumption,"deadline_monotonic_ns":deadline}),
        )?;
        check(q.len() <= 65536)?;
        let socket = peer.connect(deadline)?;
        let mut packet = (q.len() as u32).to_be_bytes().to_vec();
        packet.extend_from_slice(&q);
        check(socket.write(&packet, deadline) == packet.len())?;
        let (framed, fds, result) = socket.read_frame_fd(4 * 1024 * 1024, deadline, true);
        check(result == IoOutcome::ResponseComplete && fds.is_empty() && framed.len() > 4)?;
        peer.check()?;
        check(monotonic_ns()? < deadline)?;
        let raw = &framed[4..];
        let reply: Value = serde_json::from_slice(raw).map_err(storage)?;
        check(
            serde_json::to_vec(&reply).map_err(storage)? == raw
                && reply.as_object().is_some_and(|v| v.len() == 4)
                && reply["schema"] == "catechism-calibration-create-lookup-result/1"
                && reply["query_sha256"] == sagrada_lab::sha256(&q)
                && reply.get("original").is_some()
                && reply.get("original_sha256").is_some(),
        )?;
        if reply["original"].is_null() {
            check(reply["original_sha256"].is_null())?;
            return Ok(LookupReport {
                state: LookupState::NoVerifiedOriginal,
                create_original_sha256: None,
            });
        }
        let doc = &reply["original"];
        let original = serde_json::to_vec(doc).map_err(storage)?;
        let pin = sagrada_lab::sha256(&original);
        check(pin == reply["original_sha256"])?;
        let frame_pin = doc["frame_sha256"]
            .as_str()
            .ok_or_else(|| LabError::Conflict("missing calibration frame digest".into()))?;
        lab_core::validate_digest(frame_pin)?;
        let frame = self.archives.read(frame_pin).map_err(storage)?;
        check(sagrada_lab::sha256(&frame) == frame_pin)?;
        let header = lab_core::decode_record_json(&frame)?;
        let policy = peer.policy_document();
        let policy_raw =
            lab_core::canonical_record_bytes(&serde_json::to_value(policy).map_err(storage)?)?;
        check(
            header["schema"] == "catechism-calibration-sidecar-request/1"
                && &header["ticket"] == ticket
                && header["consumption"] == consumption
                && header["policy_document"] == serde_json::to_value(policy).map_err(storage)?
                && self.receipt.outcome["operating_policy_use"]["policy_sha256"]
                    == sagrada_lab::sha256(&policy_raw)
                && header["create"].is_null()
                && header["task"].is_null(),
        )?;
        let encoded = header["frame_base64"]
            .as_str()
            .ok_or_else(|| LabError::Conflict("missing original calibration frame".into()))?;
        let inner = lab_core::decode_record_json(&STANDARD.decode(encoded).map_err(storage)?)?;
        check(
            inner["phase"] == "create"
                && inner["prepared_proto_base64"] == STANDARD.encode(wire)
                && inner["prepared_proto_sha256"] == sagrada_lab::sha256(wire)
                && inner["consumption_sequence"] == self.receipt.sequence
                && [
                    "authority_generation",
                    "attempt_id",
                    "worker_id",
                    "consumption_command_id",
                ]
                .iter()
                .all(|k| inner[k] == ticket[k]),
        )?;
        let lower = lab_core::decode_record_json(&peer.sender_selection_original()?)?;
        let intent = lower["policy_intent_sha256"].as_str().ok_or_else(|| {
            LabError::Conflict("missing enrolled calibration policy intent".into())
        })?;
        lab_core::validate_digest(intent)?;
        let bindings = json!({"frame_sha256":frame_pin,"authority_generation":ticket["authority_generation"],
            "execution_id":ticket["execution_id"],"attempt_id":ticket["attempt_id"],
            "consumption_command_id":self.consume.command_id,"consumption_sequence":self.receipt.sequence,
            "consumption_request_hash":self.receipt.request_hash,"consumption_head":self.receipt.head,
            "sender_selection_sha256":peer.selection_sha256(),"selection_sha256":ticket["request_sha256"],
            "calibration_ticket_sha256":self.owner.enrollment.ticket_sha256,
            "policy_sha256":self.receipt.outcome["operating_policy_use"]["policy_sha256"],
            "policy_intent_sha256":intent,"create_request_sha256":sagrada_lab::sha256(wire)});
        check_create_reply(&original, &bindings, peer.workspace_id())?;
        let state = match doc["state"].as_str() {
            Some("created") => LookupState::Created,
            Some("unknown") => LookupState::Unknown,
            _ => {
                return Err(LabError::Conflict(
                    "unexpected calibration journal state".into(),
                ))
            }
        };
        check(self.archives.put(&original).map_err(storage)?.sha256 == pin)?;
        Ok(LookupReport {
            state,
            create_original_sha256: Some(pin),
        })
    }
}
