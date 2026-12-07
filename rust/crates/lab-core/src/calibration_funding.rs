//! A finite allocation for one generated calibration, derived by the Store
//! from the already committed activation origin. This never qualifies the
//! inherited portfolio, installs authority, or releases an earlier hold.
use crate::{
    activation,
    calibration_admission::{Stage, Ticket},
    execution,
    exposure::AdmissionWindow,
    operating_policy, Envelope, LabError, StateReader,
};

#[derive(Clone)]
pub struct FundingBasis {
    ticket: Ticket,
    ticket_sha256: String,
    scope: Envelope,
    policy: operating_policy::Document,
    origin: String,
    from: u64,
    until: u64,
}

fn require(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(crate::conflict(
            "calibration allocation or retained obligations differ",
        ))
    }
}

impl FundingBasis {
    /// The Store authenticates these originals by the activation row's retained
    /// origin hash. A wire request has no path to provide this projection.
    pub fn from_retained(
        ticket: Ticket,
        scope: Envelope,
        policy: operating_policy::Document,
        activation: &activation::ActivationData,
        decision: &str,
        from: u64,
        until: u64,
    ) -> Result<Self, LabError> {
        let activation::Capability::CatechismCalibration {
            capability_id,
            scope_id,
            execution_id,
            attempt_id,
            worker_id,
            specification_sha256,
            instrument_sha256,
            request_sha256,
            ..
        } = activation
            .document
            .capabilities
            .as_slice()
            .first()
            .ok_or_else(|| crate::conflict("missing calibration allocation"))?
        else {
            return Err(crate::conflict("different activation family"));
        };
        let ticket_sha256 = ticket.digest()?;
        policy.validate_activation(&activation.document)?;
        require(
            activation.document.profile == activation::CALIBRATION_PROFILE
                && activation.document.capabilities.len() == 1
                && capability_id == activation::CALIBRATION_CAPABILITY
                && policy.capabilities.as_slice() == [activation::CALIBRATION_CAPABILITY]
                && policy.maximum_cpu_jobs == 2
                && policy.maximum_gpu_jobs == 0
                && policy.activation_sha256 == activation.activation_id
                && policy.policy_id == ticket.policy_id
                && policy.generation == ticket.generation
                && policy.budget_id == ticket.budget_id
                && ticket.decision_sha256 == decision
                && ticket.scope_id == *scope_id
                && ticket.execution_id == *execution_id
                && ticket.attempt_id == *attempt_id
                && ticket.worker_id == *worker_id
                && ticket.specification_sha256 == *specification_sha256
                && ticket.instrument_sha256 == *instrument_sha256
                && ticket.request_sha256 == *request_sha256
                && ticket.reservation_nano_usd == activation::CALIBRATION_RESERVATION_NANO_USD
                && ticket.reservation_nano_usd <= ticket.unprovisioned_nano_usd
                && ticket.unprovisioned_nano_usd <= 5_000_000_000
                && from > 0
                && from < until
                && scope.command_type == "execution.scope_admit"
                && scope.payload["scope_id"] == ticket.scope_id
                && scope.payload["investigation_id"] == ticket.investigation_id,
        )?;
        crate::validate_digest(&activation.origin_sha256)?;
        crate::validate_envelope(&scope)?;
        Ok(Self {
            ticket,
            ticket_sha256,
            scope,
            policy,
            origin: activation.origin_sha256.clone(),
            from,
            until,
        })
    }

    pub fn ticket_digest(&self) -> &str {
        &self.ticket_sha256
    }

    pub(crate) fn replacement_allocation(&self, ticket: &Ticket, origin: &str, at: u64) -> Result<(), LabError> {
        require(self.ticket_sha256 == ticket.digest()? && self.origin == origin
            && self.decision_matches(ticket) && self.from <= at && at < self.until)
    }

    fn decision_matches(&self, ticket: &Ticket) -> bool {
        self.ticket.decision_sha256 == ticket.decision_sha256
            && self.policy.policy_id == ticket.policy_id && self.policy.budget_id == ticket.budget_id
    }

    pub fn names(&self, c: &Envelope) -> bool {
        matches!(
            c.command_type.as_str(),
            "execution.scope_admit"
                | "execution.submit"
                | "attempt.claim"
                | "attempt.consume_start"
        ) && (c.command_id == self.scope.command_id
            || c.payload["scope_id"] == self.ticket.scope_id
            || c.payload["attempt_id"] == self.ticket.attempt_id
            || c.payload["execution_id"] == self.ticket.execution_id
            || c.payload["worker_id"] == self.ticket.worker_id)
    }

    fn check(&self, r: &impl StateReader, c: &Envelope) -> Result<AdmissionWindow, LabError> {
        let t = &self.ticket;
        let (pointer, active) = activation::require_active(r)?
            .ok_or_else(|| crate::conflict("calibration activation absent"))?;
        require(
            active.origin_sha256 == self.origin
                && active.activation_id == self.policy.activation_sha256
                && c.preconditions.get(&pointer.key) == Some(&pointer.version)
                && operating_policy::current(r)?.as_ref() == Some(&self.policy)
                && crate::required(r, "operating_policy_current:active")?.version
                    == t.policy_pointer_version,
        )?;
        let scope = c.command_type == "execution.scope_admit";
        let stage = if scope {
            require(c == &self.scope)?;
            None
        } else {
            let s = Stage::from_command(c)?;
            t.verify(
                &self.ticket_sha256,
                &active.document.target_generation,
                s,
                c,
                r,
            )?;
            Some(s)
        };
        let (budget, data) = execution::budget(r, &t.budget_id)?;
        crate::handoff::check_handoff_budget(r, &t.budget_id)?;
        let totals = lab_accounting::indexed_budget_totals(&data.authority, &data.totals)
            .map_err(|_| crate::conflict("invalid calibration budget totals"))?;
        let reservation = i128::from(t.reservation_nano_usd);
        if scope || stage == Some(Stage::Submit) {
            require(
                budget.version == t.budget_version_before_submit
                    && c.preconditions.get(&budget.key) == Some(&budget.version)
                    && totals.available_nano_usd.get() >= reservation,
            )?;
        } else {
            let (_, run) = execution::execution(r, &t.execution_id)?;
            let contribution = lab_accounting::execution_contribution(&run.ledger)
                .map_err(|_| crate::conflict("invalid calibration hold"))?;
            require(
                Some(budget.version) == t.budget_version_before_submit.checked_add(1)
                    && run.current_attempt_id == t.attempt_id
                    && run.budget_id == t.budget_id
                    && run.resource_class == execution::ResourceClass::Cpu
                    && run.reservation_nano_usd.get() == t.reservation_nano_usd
                    && contribution.reserved_nano_usd.get() == reservation
                    && contribution.spent_nano_usd.get() == 0
                    && totals.reserved_nano_usd.get() >= reservation
                    && totals.available_nano_usd.get() >= 0,
            )?;
        }
        Ok(AdmissionWindow::Calibration {
            from: self.from,
            until: self.until,
        })
    }
}

pub(crate) fn selected(
    r: &impl StateReader,
    c: &Envelope,
) -> Result<Option<AdmissionWindow>, LabError> {
    r.calibration_funding()
        .filter(|b| b.names(c))
        .map(|b| b.check(r, c))
        .transpose()
}

#[cfg(test)]
mod tests;
