//! One named replacement for a proved, settled pre-transport calibration failure.
//! The numerical selector remains historical; transport gets a fresh identity.
//! The private Store supplies both tickets and the independently enrolled selection.
use crate::{
    activation, calibration_admission::Ticket, calibration_disposition, canonical_record_bytes,
    execution, key, operating_policy, parse_stored, read, validate_digest, Envelope, LabError,
    StateReader, Transition,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

pub const COMMAND: &str = "calibration.replace_attempt";
pub const KIND: &str = "catechism_calibration_replacement";
const SCHEMA: &str = "catechism-calibration-replacement/1";

fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(crate::conflict(
            "calibration replacement authority or predecessor differs",
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub schema: String,
    pub original_ticket_sha256: String,
    pub replacement_ticket_sha256: String,
    pub original_consumption_head: String,
    pub disposition_proof_sha256: String,
    pub zero_charge_sha256: String,
    pub decision_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<Predecessor>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Predecessor {
    pub ticket: Ticket,
    pub consumption_head: String,
}

pub fn chained_attempt_id(original: &str, predecessor: &str, head: &str) -> Result<String, LabError> {
    for pin in [original, predecessor, head] { validate_digest(pin)?; }
    let raw=canonical_record_bytes(&json!({"schema":"catechism-calibration-replacement-attempt/2",
        "original_ticket_sha256":original, "predecessor_ticket_sha256":predecessor,"predecessor_consumption_head":head}))?;
    Ok(format!("attempt_{:x}",Sha256::digest(raw)))
}

pub fn attempt_id(
    original_ticket_sha256: &str,
    original_consumption_head: &str,
) -> Result<String, LabError> {
    validate_digest(original_ticket_sha256)?;
    validate_digest(original_consumption_head)?;
    let raw = canonical_record_bytes(&json!({
        "schema":"catechism-calibration-replacement-attempt/1",
        "original_ticket_sha256":original_ticket_sha256,
        "original_consumption_head":original_consumption_head,
    }))?;
    Ok(format!("attempt_{:x}", Sha256::digest(raw)))
}

impl Selection {
    fn validate(&self) -> Result<(), LabError> {
        for pin in [
            &self.original_ticket_sha256,
            &self.replacement_ticket_sha256,
            &self.original_consumption_head,
            &self.disposition_proof_sha256,
            &self.zero_charge_sha256,
            &self.decision_sha256,
        ] {
            validate_digest(pin)?;
        }
        need(match &self.predecessor {
            None => self.schema==SCHEMA,
            Some(previous) => {
                previous.ticket.validate()?;
                validate_digest(&previous.consumption_head)?;
                self.schema=="catechism-calibration-replacement/2" && previous.consumption_head!=self.original_consumption_head
            }
        } && self.original_ticket_sha256 != self.replacement_ticket_sha256)
    }

    pub fn previous_ticket<'a>(&'a self, original:&'a Ticket) -> &'a Ticket {
        self.predecessor.as_ref().map_or(original,|p|&p.ticket)
    }

    pub fn check_tickets(&self, old: &Ticket, new: &Ticket) -> Result<(), LabError> {
        self.validate()?;
        old.validate()?;
        new.validate()?;
        let initial=old;
        let old=self.previous_ticket(initial);
        let next_id=match &self.predecessor {
            None=>attempt_id(&self.original_ticket_sha256,&self.original_consumption_head)?,
            Some(p)=>{
                // The only qualifying intermediate is the original's first named replacement.
                need(p.ticket.attempt_id==attempt_id(&initial.digest()?,&self.original_consumption_head)?
                    && initial.execution_id==p.ticket.execution_id && initial.decision_sha256==p.ticket.decision_sha256
                    && initial.specification_sha256==p.ticket.specification_sha256 && initial.request_sha256==p.ticket.request_sha256
                    && initial.instrument_sha256==p.ticket.instrument_sha256 && initial.attempt_id!=p.ticket.attempt_id)?;
                chained_attempt_id(&initial.digest()?,&p.ticket.digest()?,&p.consumption_head)?
            }
        };
        need(
            self.original_ticket_sha256 == initial.digest()?
                && self.replacement_ticket_sha256 == new.digest()?
                && new.decision_sha256 == old.decision_sha256
                && self.decision_sha256 != old.decision_sha256
                && old.attempt_id != new.attempt_id
                && new.attempt_id==next_id
                && old.policy_id != new.policy_id
                && new.policy_pointer_version > old.policy_pointer_version
                && new.native_version_before_claim > old.native_version_before_claim
                && new.budget_version_before_submit > old.budget_version_before_submit
                && new.reservation_nano_usd == activation::CALIBRATION_RESERVATION_NANO_USD
                && new.unprovisioned_nano_usd <= old.unprovisioned_nano_usd,
        )?;
        // All fields are compared by default. A future ticket addition must be
        // preserved unless a new, explicitly qualified contract changes it.
        let mut expected = old.clone();
        expected.attempt_id.clone_from(&new.attempt_id);
        expected.policy_id.clone_from(&new.policy_id);
        expected.policy_pointer_version = new.policy_pointer_version;
        expected.native_version_before_claim = new.native_version_before_claim;
        expected.budget_version_before_submit = new.budget_version_before_submit;
        expected.unprovisioned_nano_usd = new.unprovisioned_nano_usd;
        need(expected.digest()? == new.digest()?)
    }

    pub fn verify_inputs(
        &self,
        old: &Ticket,
        new: &Ticket,
        specification: &[u8],
        instrument: &[u8],
        request: &[u8],
    ) -> Result<(), LabError> {
        self.check_tickets(old, new)?;
        crate::catechism_calibration::verify_ticket_inputs(old, specification, instrument, request)
    }

    pub fn prepare(&self, old: &Ticket, new: &Ticket, head: &str) -> Result<Envelope, LabError> {
        self.check_tickets(old, new)?;
        validate_digest(head)?;
        let mut payload=json!({"execution_id":new.execution_id,"original_attempt_id":old.attempt_id,
            "attempt_id":new.attempt_id,"replacement_ticket_sha256":self.replacement_ticket_sha256});
        if let Some(p)=&self.predecessor { payload["predecessor_attempt_id"]=json!(p.ticket.attempt_id); }
        let c = Envelope {
            schema_version: 2,
            command_id: format!("calibration-replace-{}", &new.attempt_id[8..]),
            command_type: COMMAND.into(),
            expected_head: Some(head.into()),
            preconditions: Default::default(),
            payload,
        };
        request(&c)?;
        Ok(c)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub execution_id: String,
    pub original_attempt_id: String,
    pub predecessor_attempt_id: Option<String>,
    pub attempt_id: String,
    pub replacement_ticket_sha256: String,
}

pub fn request(c: &Envelope) -> Result<Request, LabError> {
    let q: Request = serde_json::from_value(c.payload.clone())
        .map_err(|_| crate::invalid("invalid calibration replacement request"))?;
    for id in [&q.execution_id, &q.original_attempt_id, &q.attempt_id] {
        crate::validate_id(id)?;
    }
    if let Some(id)=&q.predecessor_attempt_id {
        crate::validate_id(id)?;
        need(id!=&q.attempt_id && id!=&q.original_attempt_id)?;
    }
    validate_digest(&q.replacement_ticket_sha256)?;
    let suffix = q
        .attempt_id
        .strip_prefix("attempt_")
        .ok_or_else(|| crate::invalid("invalid replacement attempt"))?;
    validate_digest(suffix)?;
    need(
        c.command_type == COMMAND
            && c.expected_head.is_some()
            && c.preconditions.is_empty()
            && q.original_attempt_id != q.attempt_id
            && c.command_id == format!("calibration-replace-{suffix}"),
    )?;
    Ok(q)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub selection: Selection,
    pub original_attempt_id: String,
    pub attempt_id: String,
    pub execution_id: String,
    pub original: Ticket,
    pub successor: Ticket,
    pub admitted: activation::AdmittedEffect,
    pub policy_sha256: String,
    pub release_sha256: String,
}

fn proved(
    r: &impl StateReader,
    selection: &Selection,
    old: &Ticket,
) -> Result<calibration_disposition::Disposition, LabError> {
    let first=old;
    let old=selection.previous_ticket(first);
    let (proof, head)=if let Some(p)=&selection.predecessor {
        let row=crate::required(r,&key(KIND,&old.attempt_id))?;
        let prior:Binding=parse_stored(&row.data)?;
        // Bound the chain before traversing any stored link.
        need(prior.selection.predecessor.is_none() && prior.original==*first && prior.successor==*old
            && prior.selection.original_consumption_head==selection.original_consumption_head
            && prior.selection.decision_sha256!=selection.decision_sha256)?;
        need(retained(r,&old.attempt_id)?.is_some())?;
        (calibration_disposition::precreate(r,&old.attempt_id)?, &p.consumption_head)
    } else { (calibration_disposition::retained(r,&old.attempt_id)?, &selection.original_consumption_head) };
    let proof=proof.ok_or_else(||crate::conflict("missing settled predecessor disposition"))?;
    need(
        proof.capacity_released
            && proof.cost_settled
            && proof.execution_id == old.execution_id
            && proof.ticket_sha256 == old.digest()?
            && &proof.consumption_head == head
            && proof.proof_sha256 == selection.disposition_proof_sha256
            && proof.zero_charge_sha256.as_ref() == Some(&selection.zero_charge_sha256)
            && proof.worker_id == old.worker_id
            && proof.consumption_command_id
                == format!("calibration-{}-start", old.digest()?),
    )?;
    Ok(proof)
}

/// Requesting a new activation may occur while the old coordinator is paused.
/// Both lifecycle and accounting evidence are required even at this point.
pub fn reconciled_predecessor(
    r: &impl StateReader,
    selection: &Selection,
    old: &Ticket,
    new: &Ticket,
) -> Result<(), LabError> {
    selection.check_tickets(old, new)?;
    let proof = proved(r, selection, old)?;
    let (_, run) = execution::execution(r, &old.execution_id)?;
    let previous=selection.previous_ticket(old);
    let (_, attempt) = execution::attempt(r, &previous.attempt_id)?;
    let attempts = run.ledger.attempts();
    let first_disposition=calibration_disposition::command_id(calibration_disposition::COMMAND,&old.attempt_id)?;
    need(
        run.current_attempt_id == previous.attempt_id
            && run.first_attempt_id == old.attempt_id
            && run.first_collection_id.as_ref() == Some(&first_disposition)
            && !run.hard_conflict
            && !run.ledger.needs_reconciliation()
            && attempts.len() == 1 + usize::from(selection.predecessor.is_some())
            && attempts[0].id() == old.attempt_id
            && attempts.last().is_some_and(|a| a.id()==previous.attempt_id)
            && attempts.iter().all(|a| a.settled() && a.known_cost()==Some(lab_accounting::Money::ZERO) && a.status()==lab_accounting::Status::Failed)
            && run.ledger.status() == lab_accounting::Status::Failed
            && run.ledger.nominal_reservation() == lab_accounting::Money::ZERO
            && run.ledger.settled_spend() == lab_accounting::Money::ZERO
            && run.ledger.original_reservation() == run.reservation_nano_usd
            && run.reservation_nano_usd.get() == old.reservation_nano_usd
            && attempt.status == execution::AttemptStatus::Failed
            && attempt.consumption_command_id.as_ref() == Some(&proof.consumption_command_id)
            && attempt.collection_id.as_ref() == Some(&proof.command_id)
            && read(r, &key("attempt", &new.attempt_id))?.is_none()
            && read(r, &key(KIND, &new.attempt_id))?.is_none()
            && read(r, &key("operating_policy_use", &new.attempt_id))?.is_none(),
    )
}

pub fn retained(r: &impl StateReader, attempt: &str) -> Result<Option<Binding>, LabError> {
    let Some(row) = read(r, &key(KIND, attempt))? else {
        return Ok(None);
    };
    let b: Binding = parse_stored(&row.data)?;
    need(
        row.version == 1
            && b.attempt_id == attempt
            && b.attempt_id == b.successor.attempt_id
            && b.original_attempt_id == b.original.attempt_id
            && b.execution_id == b.original.execution_id,
    )?;
    b.selection.check_tickets(&b.original, &b.successor)?;
    proved(r, &b.selection, &b.original)?;
    validate_digest(&b.policy_sha256)?;
    validate_digest(&b.release_sha256)?;
    need(
        matches!(
            b.admitted.effect.effect,
            activation::Effect::CatechismCalibration { .. }
        ) && b.admitted.effect.specification_sha256 == b.original.specification_sha256
            && b.admitted.effect.instrument_sha256 == b.original.instrument_sha256
            && b.admitted.effect.request_sha256 == b.original.request_sha256
            && b.admitted.effect.resource_class == execution::ResourceClass::Cpu
            && b.admitted.effect.reservation_nano_usd.get() == b.original.reservation_nano_usd
            && b.admitted.activation.capability_id == activation::CALIBRATION_CAPABILITY
            && b.admitted.policy_selection.is_none(),
    )?;
    Ok(Some(b))
}

pub fn verify_enrolled_inputs(
    r: &impl StateReader,
    t: &Ticket,
    spec: &[u8],
    instrument: &[u8],
    request: &[u8],
) -> Result<(), LabError> {
    match retained(r, &t.attempt_id)? {
        Some(b) => b
            .selection
            .verify_inputs(&b.original, t, spec, instrument, request),
        None => crate::catechism_calibration::verify_ticket_inputs(t, spec, instrument, request),
    }
}

pub(crate) fn check_execution(b: &Binding, e: &execution::ExecutionData) -> Result<(), LabError> {
    let t = &b.successor;
    need(
        e.execution_id == b.execution_id
            && e.first_attempt_id == b.original_attempt_id
            && e.current_attempt_id == b.attempt_id
            && e.investigation_id.as_ref() == Some(&t.investigation_id)
            && e.scope_id == t.scope_id
            && e.budget_id == t.budget_id
            && e.plan_sha256 == t.plan_sha256
            && e.specification_sha256 == t.specification_sha256
            && e.instrument_sha256 == t.instrument_sha256
            && e.request_sha256 == t.request_sha256
            && e.resource_class == execution::ResourceClass::Cpu
            && e.reservation_nano_usd.get() == t.reservation_nano_usd
            && e.ledger.attempts().len() == 2 + usize::from(b.selection.predecessor.is_some())
            && e.ledger.attempts()[0].id() == b.original_attempt_id
            && b.selection.predecessor.as_ref().is_none_or(|p| e.ledger.attempts()[1].id()==p.ticket.attempt_id)
            && e.ledger.attempts().last().is_some_and(|a|a.id()==b.attempt_id),
    )
}

/// The caller must supply immutable, privately selected inputs, the enrolled
/// allocation derived from the new activation, and an observed commit time.
/// Replay uses the same original bytes, allocation and retained time.
pub fn decide(
    c: &Envelope,
    r: &impl StateReader,
    selection: &Selection,
    old: &Ticket,
    new: &Ticket,
    specification: &[u8],
    instrument: &[u8],
    selector: &[u8],
    at: u64,
) -> Result<Transition, LabError> {
    let head = c
        .expected_head
        .as_deref()
        .ok_or_else(|| crate::invalid("missing replacement head"))?;
    need(selection.prepare(old, new, head)? == *c)?;
    selection.verify_inputs(old, new, specification, instrument, selector)?;
    reconciled_predecessor(r,selection,old,new)?;
    let proof = proved(r, selection, old)?;
    let initial=old;
    let old=selection.previous_ticket(initial);
    crate::absent(r, &key(KIND,&initial.attempt_id))?;
    let (execution_row, mut run) = execution::execution(r, &old.execution_id)?;
    let (_, attempt) = execution::attempt(r, &old.attempt_id)?;
    need(
        run.resource_class == execution::ResourceClass::Cpu
            && run.scientific_owner()? == old.investigation_id
            && run.scope_id == old.scope_id
            && run.budget_id == old.budget_id
            && run.plan_sha256 == old.plan_sha256
            && run.specification_sha256 == old.specification_sha256
            && run.instrument_sha256 == old.instrument_sha256
            && run.request_sha256 == old.request_sha256
            && !run.hard_conflict
            && run.admin_registry.is_none()
            && run.provisioning.is_none()
            && run.replication_of.is_none()
            && attempt.status == execution::AttemptStatus::Failed
            && attempt.worker_id.as_ref() == Some(&old.worker_id)
            && attempt.consumption_command_id.as_ref() == Some(&proof.consumption_command_id)
            && attempt.recovery_reason==if selection.predecessor.is_some() {run.first_collection_id.clone()} else {None},
    )?;
    let original: activation::OperationalExecution =
        parse_stored(&crate::required(r, &key("operational_execution", &old.execution_id))?.data)?;
    let previous = if selection.predecessor.is_some() {
        retained(r,&old.attempt_id)?.ok_or_else(||crate::conflict("missing prior recovery admission"))?.admitted
    } else {original.admitted};
    let original_use = operating_policy::consumed(r, &old.attempt_id)?
        .ok_or_else(|| crate::conflict("missing original policy use"))?;
    need(
        original.execution_id == old.execution_id
            && original_use.policy_id == old.policy_id
            && original_use.consumption_command_id == proof.consumption_command_id
            && original_use.execution_id == old.execution_id
            && previous.policy_selection.is_none()
            && previous.effect.resource_class == run.resource_class
            && previous.effect.reservation_nano_usd == run.reservation_nano_usd
            && previous.effect.specification_sha256 == run.specification_sha256
            && previous.effect.instrument_sha256 == run.instrument_sha256
            && previous.effect.request_sha256 == run.request_sha256
            && matches!(
                previous.effect.effect,
                activation::Effect::CatechismCalibration { .. }
            ),
    )?;
    let (_, active) = activation::require_active(r)?
        .ok_or_else(|| crate::conflict("no replacement activation"))?;
    let current =
        operating_policy::current(r)?.ok_or_else(|| crate::conflict("no replacement policy"))?;
    current.validate_activation(&active.document)?;
    let [activation::Capability::CatechismCalibration {
        attempt_id: enrolled,
        execution_id,
        scope_id,
        worker_id,
        ..
    }] = active.document.capabilities.as_slice()
    else {
        return Err(crate::conflict(
            "replacement needs a single selected CPU capability",
        ));
    };
    need(
        active.document.profile == activation::CALIBRATION_PROFILE
            && active.document.target_generation == new.generation
            && enrolled == &new.attempt_id
            && execution_id == &new.execution_id
            && scope_id == &new.scope_id
            && worker_id == &new.worker_id
            && active.activation_id != previous.activation.activation_id
            && current.activation_sha256 == active.activation_id
            && current.policy_id == new.policy_id
            && current.budget_id == new.budget_id,
    )?;
    r.calibration_funding()
        .ok_or_else(|| crate::conflict("missing replacement allocation"))?
        .replacement_allocation(new, &active.origin_sha256, at)?;
    let admitted = activation::AdmittedEffect {
        activation: activation::check_effect(r, &previous.effect)?,
        effect: previous.effect,
        policy_selection: None,
    };
    new.check_capacity(r, false)?;
    crate::handoff::check_handoff_budget(r, &new.budget_id)?;
    crate::handoff::check_new_effect(r, execution::ResourceClass::Cpu)?;
    let (budget_row, budget) = execution::scientific_execution_gate(r, &run)?;
    need(budget_row.version == new.budget_version_before_submit)?;
    let totals = lab_accounting::indexed_budget_totals(&budget.authority, &budget.totals)
        .map_err(|_| crate::conflict("invalid indexed replacement budget"))?;
    let prior = run.clone();
    run.ledger = lab_accounting::project_recovery(
        &prior.ledger,
        &totals,
        new.attempt_id.clone(),
        &proof.command_id,
        run.reservation_nano_usd,
    )
    .map_err(|_| crate::conflict("unavailable replacement reservation"))?;
    run.current_attempt_id.clone_from(&new.attempt_id);
    let binding = Binding {
        selection: selection.clone(),
        original_attempt_id: initial.attempt_id.clone(),
        attempt_id: new.attempt_id.clone(),
        execution_id: new.execution_id.clone(),
        original: initial.clone(),
        successor: new.clone(),
        admitted,
        policy_sha256: format!(
            "{:x}",
            Sha256::digest(canonical_record_bytes(&crate::to_value(&current)?)?)
        ),
        release_sha256: active.document.target_release_sha256,
    };
    check_execution(&binding, &run)?;
    let next = execution::AttemptData {
        attempt_id: new.attempt_id.clone(),
        execution_id: new.execution_id.clone(),
        status: execution::AttemptStatus::Queued,
        worker_id: None,
        consumption_command_id: None,
        collection_id: None,
        recovery_reason: Some(proof.command_id.clone()),
    };
    let mut outcome=json!({"execution_id":new.execution_id,"original_attempt_id":initial.attempt_id,"attempt_id":new.attempt_id,
        "original_disposition":calibration_disposition::command_id(calibration_disposition::COMMAND,&initial.attempt_id)?,
        "allocation_checked_at_unix_seconds":at,"reservation_nano_usd":new.reservation_nano_usd,"recovery":true,"dispatch_authorized":false});
    if selection.predecessor.is_some() {
        outcome["predecessor_attempt_id"]=json!(old.attempt_id);
        outcome["predecessor_disposition"]=json!(proof.command_id);
    }
    Ok(Transition {
        writes: vec![
            execution::budget_delta(r, &prior, &run)?,
            crate::changed(execution_row, crate::to_value(run)?)?,
            crate::created("attempt", &new.attempt_id, crate::to_value(next)?),
            crate::created(KIND, &new.attempt_id, crate::to_value(binding)?),
        ],
        outcome,
    })
}

#[cfg(test)]
mod tests;
