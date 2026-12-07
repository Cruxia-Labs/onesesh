use super::*;
use crate::activation::calibration_target::{CalibrationPeer, CalibrationSourceChallenge};
use crate::execution::{StartAdmission, StartPermit, VerifiedExecutionCommand};
use crate::modal_sidecar::{monotonic_ns, IoOutcome};
use crate::Store;
use serde_json::json;
use std::sync::Arc;
use std::time::Instant;

pub(crate) enum CalibrationAdmission {
    Retained(Receipt),
    Fresh {
        receipt: Receipt,
        permit: CalibrationPermit,
    },
}
pub(crate) struct CalibrationPermit {
    permit: StartPermit,
    peer: Arc<CalibrationPeer>,
    command: Envelope,
    receipt: Receipt,
    archives: ArchiveStore,
    observed: u64,
    until: u64,
}
impl Store {
    fn owned_calibration<'a>(
        &self,
        verified: &'a VerifiedExecutionCommand,
        claim: &Envelope,
        peer: &CalibrationPeer,
    ) -> Result<(Ticket, Receipt, StoreInfo), LabError> {
        self.check_execution_capability(verified)?;
        yes(verified.command.command_type == "attempt.consume_start"
            && verified.command.payload == claim.payload
            && self
                .calibration_ticket
                .as_ref()
                .is_some_and(|s| s.names_job(&verified.command)))?;
        let pin = peer.selected_create().0["calibration_ticket_sha256"]
            .as_str()
            .ok_or_else(|| invalid("missing selected ticket"))?;
        let ticket = self.archived_calibration_ticket(pin)?;
        yes(ticket.generation == verified.generation
            && verified
                .request_bytes
                .as_ref()
                .is_some_and(|v| sagrada_lab::sha256(v) == ticket.request_sha256))?;
        let receipt = self
            .receipt(&claim.command_id)?
            .ok_or_else(|| invalid("missing owned calibration claim"))?;
        Ok((ticket, receipt, self.info()?))
    }
    pub(crate) fn issue_calibration_source(
        &self,
        verified: &VerifiedExecutionCommand,
        claim: &Envelope,
        peer: &CalibrationPeer,
        window: &activation::FilePin,
        prior_activation_id: &str,
    ) -> Result<CalibrationSourceChallenge, LabError> {
        let (ticket, receipt, tip) = self.owned_calibration(verified, claim, peer)?;
        let (admitted, active) = verified
            .operational_start
            .as_ref()
            .ok_or_else(|| invalid("active calibration required"))?;
        CalibrationSourceChallenge::issue(
            self,
            &StartContext {
                ticket: &ticket,
                active,
                admitted,
                target: peer.target(),
                claim,
                receipt: &receipt,
                consume: &verified.command,
                tip: &tip,
            },
            window,
            prior_activation_id,
        )
    }

    pub(crate) fn consume_calibration_start(
        &mut self,
        mut verified: VerifiedExecutionCommand,
        claim: &Envelope,
        witness: &CalibrationSourceChallenge,
        peer: Arc<CalibrationPeer>,
    ) -> Result<CalibrationAdmission, LabError> {
        self.check_execution_capability(&verified)?;
        if let Some(receipt) = self.receipt(&verified.command.command_id)? {
            yes(verified.command.command_type == "attempt.consume_start"
                && receipt.request_hash == lab_core::request_hash(&verified.command)?
                && receipt.outcome["calibration_ticket_sha256"]
                    == peer.selected_create().0["calibration_ticket_sha256"])?;
            return Ok(CalibrationAdmission::Retained(receipt));
        }
        let (ticket, claim_receipt, tip) = self.owned_calibration(&verified, claim, &peer)?;
        let (admitted, active) = verified
            .operational_start
            .as_ref()
            .ok_or_else(|| invalid("active calibration required"))?;
        let ctx = StartContext {
            ticket: &ticket,
            active,
            admitted,
            target: peer.target(),
            claim,
            receipt: &claim_receipt,
            consume: &verified.command,
            tip: &tip,
        };
        let mut source = witness.finish(self, &ctx, &peer)?;
        let archive = &self.private_archives;
        // Hash-bound private inputs are published before the SQLite transaction.
        // An interruption leaves unreferenced objects and no new permission.
        yes(archive
            .put(&peer.service_original()?)
            .map_err(storage)?
            .sha256
            == peer.configuration_sha256())?;
        let lower = peer.sender_selection_original()?;
        yes(archive.put(&lower).map_err(storage)?.sha256 == peer.selection_sha256())?;
        let recovery = lab_core::calibration_replacement::retained(&crate::SqlReader(&self.connection), &ticket.attempt_id)?;
        let ready = recovery.as_ref().filter(|b| b.selection.predecessor.is_some())
            .map(|b| tls::capture(archive,&ticket,&b.selection.decision_sha256,&source.challenge,&peer)).transpose()?;
        if let Some((_,expires,_)) = &ready { source.proof.expires = source.proof.expires.min(*expires); }
        let data = SourceRecord {
            schema: if ready.is_some() {"catechism-calibration-start-source/2".into()} else {"catechism-calibration-start-source/1".into()},
            tls_witness_sha256:ready.as_ref().map(|(pin,_,_)|pin.clone()),
            claim: claim.clone(),
            target: peer.target().clone(),
            prior_activation_id: source.prior_activation_id,
            tip: tip.clone(),
            window_sha256: archive.put(&source.window).map_err(storage)?.sha256,
            challenge_sha256: archive.put(&source.challenge).map_err(storage)?.sha256,
            observation_sha256: archive.put(&source.response).map_err(storage)?.sha256,
            provider_wire_sha256: archive
                .put(peer.selected_create().1)
                .map_err(storage)?
                .sha256,
        };
        let reference = archive.put(&bytes(&data)?).map_err(storage)?;
        let evidence = source_evidence(
            verified.evidence,
            &reference.sha256,
            &tip,
            &source.challenge,
            &source.response,
        )?;
        let core::Evidence::CalibrationStartSource {
            observed, until, ..
        } = &evidence
        else {
            unreachable!()
        };
        let (observed, until) = (*observed, ready.map_or(*until,|(_,_,limit)|(*until).min(limit)));
        verified.evidence = evidence;
        verified.deadline = verified.deadline.min(source.proof.expires);
        verified.fresh_start = Some(source.proof);
        let command = verified.command.clone();
        match self.consume_start_inner(verified)? {
            StartAdmission::Retained(receipt) => Ok(CalibrationAdmission::Retained(receipt)),
            StartAdmission::Fresh { receipt, permit } => {
                yes(self
                    .entity(&format!("calibration_ticket_use:{}", command.command_id))?
                    .is_some_and(|e| e.data["source_sha256"] == reference.sha256))?;
                let permit = CalibrationPermit {
                    permit,
                    peer,
                    command,
                    receipt: receipt.clone(),
                    archives: self.private_archives.clone(),
                    observed,
                    until,
                };
                Ok(CalibrationAdmission::Fresh { receipt, permit })
            }
        }
    }
}
impl CalibrationPermit {
    /// Consumes self even on a short write, timeout, or ambiguous provider
    /// outcome. A later call can only observe the original sender journal.
    pub(crate) fn send_once(self) -> Result<lab_artifacts::ArtifactRef, LabError> {
        let bounded = || -> Result<(), LabError> {
            let now = fence::utc()?;
            yes(Instant::now() < self.permit.deadline && self.observed <= now && now < self.until)?;
            self.permit.check_sender(self.peer.configuration_sha256())?;
            self.peer.check()
        };
        bounded()?;
        let (t, wire) = self.peer.selected_create();
        let ticket = self.permit.ticket();
        let policy = ticket
            .operating_policy
            .as_ref()
            .ok_or_else(|| invalid("missing calibration policy consumption"))?;
        yes(ticket.attempt_id == t["attempt_id"]
            && ticket.authority_generation == t["authority_generation"]
            && ticket.worker_id == t["worker_id"]
            && ticket.consumption_command_id == self.command.command_id
            && ticket.consumption_sequence == self.receipt.sequence
            && policy.execution_id == t["execution_id"]
            && self.receipt.outcome["calibration_ticket_sha256"]
                == t["calibration_ticket_sha256"]
            && sagrada_lab::sha256(&self.permit.invocation.request_bytes) == t["request_sha256"])?;
        let consumption = json!({"command":self.command,"receipt":self.receipt});
        let (frame, deadline) = crate::sandbox::native_create::create_frame_for(
            "catechism-calibration-sidecar-request/1",
            t,
            wire,
            &consumption,
            self.permit.deadline,
        )?;
        let document = self.peer.policy_document();
        let full = sagrada_lab::sha256(&bytes(document)?);
        yes(full == policy.policy_sha256
            && document.generation == ticket.authority_generation
            && document.policy_id == policy.policy_id)?;
        let mut outer = lab_core::decode_record_json(&frame)?;
        outer["policy_document"] = serde_json::to_value(document).map_err(storage)?;
        let frame = bytes(&outer)?;
        let frame_pin = self.archives.put(&frame).map_err(storage)?.sha256;
        let mut packet = Vec::with_capacity(frame.len() + 4);
        packet.extend_from_slice(&u32::try_from(frame.len()).map_err(storage)?.to_be_bytes());
        packet.extend_from_slice(&frame);
        let socket = self.peer.connect(deadline)?;
        bounded()?;
        let written = socket.write(&packet, deadline);
        if written != packet.len() {
            return Err(LabError::Conflict(format!("calibration frame {frame_pin} sent {written} of {} bytes; reconcile the consumed start", packet.len())));
        }
        let (framed, fds, outcome) = socket.read_frame_fd(4 * 1024 * 1024, deadline, true);
        if outcome != IoOutcome::ResponseComplete || !fds.is_empty() || framed.len() <= 4 {
            let prefix = if framed.is_empty() {
                "no reply bytes".to_owned()
            } else {
                self.archives.put(&framed).map_err(storage)?.sha256
            };
            return Err(LabError::Conflict(format!("unverified calibration reply to {frame_pin} ({outcome:?}, {} descriptors) retained as {prefix}; reconcile the consumed start", fds.len())));
        }
        let raw = &framed[4..];
        let original = self.archives.put(raw).map_err(storage)?;
        let bindings = json!({
            "frame_sha256":frame_pin, "authority_generation":ticket.authority_generation,
            "attempt_id":ticket.attempt_id, "execution_id":policy.execution_id,
            "consumption_command_id":self.command.command_id, "consumption_sequence":self.receipt.sequence,
            "consumption_head":self.receipt.head, "consumption_request_hash":self.receipt.request_hash,
            "policy_sha256":full,"policy_intent_sha256":lab_core::catechism_calibration::policy_intent_sha256(document)?,
            "sender_selection_sha256":self.peer.selection_sha256(), "selection_sha256":t["request_sha256"],
            "calibration_ticket_sha256":t["calibration_ticket_sha256"], "create_request_sha256":sagrada_lab::sha256(wire)
        });
        if monotonic_ns()? >= deadline
            || self.peer.check().is_err()
            || check_create_reply(raw, &bindings, self.peer.workspace_id()).is_err()
        {
            return Err(LabError::Conflict(format!(
                "unverified calibration reply retained at {}; reconcile the consumed start",
                original.sha256
            )));
        }
        Ok(original)
    }
}
