//! Static verification of the CPU calibration's source observation.
//! The caller obtains the current tip, admitted effect, claim receipt and
//! selected ticket from the sole writer. The enrolled sender and fenced
//! predecessor come from private startup, never from the guest or the HTTP body.
//! These functions do not open a host, authenticate a peer or issue a permit.
use crate::activation::{target_sha256, TargetEnrollment};
use crate::replacement_fence_wire::{self as fence, Challenge, Observation, Purpose, Window};
use crate::{Receipt, StoreInfo};
use lab_core::activation::{self, ActivationData, AdmittedEffect, Capability, Effect};
use lab_core::calibration_admission::{Stage, Ticket};
use lab_core::{execution::ResourceClass, request_hash, validate_digest, Envelope, LabError};
use serde_json::json;

fn require(value: bool, msg: &'static str) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(LabError::Conflict(msg.into()))
    }
}

pub(crate) struct StartContext<'a> {
    pub ticket: &'a Ticket,
    pub active: &'a ActivationData,
    pub admitted: &'a AdmittedEffect,
    pub target: &'a TargetEnrollment,
    pub claim: &'a Envelope,
    pub receipt: &'a Receipt,
    pub consume: &'a Envelope,
    pub tip: &'a StoreInfo,
}

impl StartContext<'_> {
    /// The consume command keeps its existing hash. The observer signs off on a
    /// separately versioned identification of that action and its context.
    pub(crate) fn action_sha256(&self) -> Result<String, LabError> {
        let t = self.ticket;
        let ticket = t.digest()?;
        let document = &self.active.document;
        activation::validate_document(document)?;
        let [Capability::CatechismCalibration {
            capability_id,
            scope_id,
            execution_id,
            attempt_id,
            worker_id,
            specification_sha256,
            instrument_sha256,
            request_sha256,
            target_enrollment_sha256,
        }] = document.capabilities.as_slice()
        else {
            return Err(LabError::Conflict(
                "source proof requires dedicated calibration".into(),
            ));
        };
        let bound = &self.admitted.activation;
        let effect = &self.admitted.effect;
        validate_digest(&self.target.adapter_config.sha256)?;
        validate_digest(&self.tip.head)?;
        validate_digest(&self.receipt.head)?;
        require(
            document.profile == activation::CALIBRATION_PROFILE
                && self.tip.schema_version == crate::SCHEMA_VERSION
                && document.target_generation == self.tip.generation
                && t.generation == self.tip.generation
                && self.active.activation_id == activation::document_id(document)?
                && bound.activation_id == self.active.activation_id
                && bound.current_version > 0
                && bound.handoff_id == document.handoff_id
                && bound.source_fence_fingerprint_sha256
                    == self.active.fence.source_fence_fingerprint_sha256
                && scope_id == &t.scope_id
                && execution_id == &t.execution_id
                && attempt_id == &t.attempt_id
                && worker_id == &t.worker_id
                && specification_sha256 == &t.specification_sha256
                && instrument_sha256 == &t.instrument_sha256
                && request_sha256 == &t.request_sha256
                && document.budget_id == t.budget_id
                && t.reservation_nano_usd == activation::CALIBRATION_RESERVATION_NANO_USD
                && effect.reservation_nano_usd.get() == t.reservation_nano_usd
                && effect.resource_class == ResourceClass::Cpu
                && effect.specification_sha256 == t.specification_sha256
                && effect.instrument_sha256 == t.instrument_sha256
                && effect.request_sha256 == t.request_sha256
                && self.admitted.policy_selection.is_none()
                && matches!(effect.effect, Effect::CatechismCalibration { request_bytes }
                if (1..=lab_core::execution::MAX_OBJECT_BYTES).contains(&request_bytes))
                && &bound.capability_id == capability_id
                && &self.target.capability_id == capability_id
                && &bound.target_enrollment_sha256 == target_enrollment_sha256
                && target_sha256(self.target)? == *target_enrollment_sha256,
            "source proof differs from enrolled calibration or sender",
        )?;
        let r = self.receipt;
        require(
            t.prepare(Stage::Claim, self.claim.preconditions.clone())? == *self.claim
                && t.prepare(Stage::ConsumeStart, self.consume.preconditions.clone())?
                    == *self.consume
                && r.command_id == self.claim.command_id
                && r.request_hash == request_hash(self.claim)?
                && r.sequence > 0
                && r.sequence <= self.tip.sequence
                && (r.sequence < self.tip.sequence || r.head == self.tip.head)
                && r.outcome["attempt_id"] == t.attempt_id
                && r.outcome["worker_id"] == t.worker_id
                && r.outcome["status"] == "dispatching"
                && r.outcome["dispatch_authorized"] == false
                && r.outcome["external_outcome"] == "unresolved"
                && r.outcome["calibration_ticket_sha256"] == ticket,
            "source proof lacks the enrolled original claim receipt",
        )?;
        Ok(sagrada_lab::sha256(&fence::wire(&json!({
            "schema":"catechism-calibration-start-action/1", "tip":self.tip,
            "ticket_sha256": ticket, "activation_sha256": self.active.activation_id,
            "target_enrollment_sha256": target_enrollment_sha256,
            "sender_release_sha256": self.target.adapter_config.sha256,
            "claim_receipt_sha256": sagrada_lab::sha256(&fence::wire(r)?),
            "consume_request_sha256": request_hash(self.consume)?,
        }))?))
    }
}

pub(crate) struct Originals<'a> {
    pub window: &'a [u8],
    pub challenge: &'a [u8],
    pub observation: &'a [u8],
}

/// Validated timestamps from the recorded witness. A valid wall-clock check
/// can supplement an independently authenticated in-process monotonic deadline.
pub(crate) struct ObservedInterval {
    observed: u64,
    expires: u64,
}
impl ObservedInterval {
    pub(crate) fn check_wall_time(&self, now: u64) -> Result<(), LabError> {
        require(
            self.observed <= now && now < self.expires,
            "calibration source observation is outside its live interval",
        )
    }
}

/// `prior` is the independently retained replacement activation window from
/// Ohio's verified lineage. The other two pins identify the approved window
/// and the single original challenge from the trusted issuer. Replay may check
/// a historical record, but never supplies the in-process live witness.
pub(crate) fn verify_records(
    ctx: &StartContext<'_>,
    prior: &Window,
    window_pin: &str,
    issued_challenge_pin: &str,
    raw: Originals<'_>,
) -> Result<ObservedInterval, LabError> {
    let expected_action = ctx.action_sha256()?;
    let w: Window = fence::parsed(raw.window, fence::MAX_WINDOW)?;
    crate::activation::calibration_operating::check_interval(prior, &w)?;
    let c: Challenge = fence::parsed(raw.challenge, 4096)?;
    let r: Observation = fence::parsed(raw.observation, fence::MAX_OBSERVATION)?;
    validate_digest(window_pin)?;
    validate_digest(issued_challenge_pin)?;
    require(
        sagrada_lab::sha256(raw.window) == window_pin
            && sagrada_lab::sha256(raw.challenge) == issued_challenge_pin,
        "calibration window or originally issued challenge differs",
    )?;
    c.check_for(&w, window_pin, Purpose::Calibration)?;
    let doc = &ctx.active.document;
    require(
        prior.generation == w.generation
            && w.generation == ctx.tip.generation
            && w.activation_sha256 == ctx.active.activation_id
            && w.original_fence == ctx.active.fence
            && w.original_fence == prior.original_fence
            && w.retirement_receipt_sha256 == prior.retirement_receipt_sha256
            && w.retirement_receipt_sha256 == doc.retirement_receipt_sha256
            && w.machine_id == prior.machine_id
            && w.ebs_serial == prior.ebs_serial
            && w.region == prior.region
            && w.resource_set_sha256 == prior.resource_set_sha256
            && w.capture_enrollment_sha256 == prior.capture_enrollment_sha256
            && w.setup_snapshot_sha256 == prior.setup_snapshot_sha256
            && c.action_sha256() == expected_action
            && c.head == ctx.tip.head,
        "calibration challenge changed the source, action or ledger head",
    )?;
    fence::check_cloud_for(&w, &c, &r, Purpose::Calibration)?;
    Ok(ObservedInterval {
        observed: r.observed_unix_seconds,
        expires: c.expires_unix_seconds,
    })
}

#[cfg(test)]
mod tests;
