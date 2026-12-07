//! Prepare one public control envelope from the narrowly selected ledger rows.
use super::*;
use crate::sandbox::calibration_collection::committed;
use lab_core::calibration_admission::Stage;

impl Store {
    pub fn selected_calibration_command(&self, name: &str) -> Result<Envelope, LabError> {
        let stage = match name {
            "submit" => Stage::Submit,
            "claim" => Stage::Claim,
            "consume" => Stage::ConsumeStart,
            _ => return Err(LabError::NotFound("unknown calibration stage".into())),
        };
        let scope = self
            .calibration_scope()
            .ok_or_else(|| LabError::Conflict("calibration episode unavailable".into()))?;
        let prep = scope
            .preparation
            .as_ref()
            .ok_or_else(|| LabError::Conflict("operating preparation unavailable".into()))?;
        let ticket = &prep.ticket;
        if stage==Stage::Submit {
            if let Some(recovery)=&prep.replacement {
                let tip=self.info()?;
                let c=recovery.selection.prepare(&recovery.original_ticket,ticket,&tip.head)?;
                if self.receipt(&c.command_id)?.is_some(){
                    let (original,receipt)=committed(&self.connection,&c.command_id,&tip.generation,tip.sequence)?;
                    let prior=original.expected_head.as_deref().ok_or_else(||storage("missing replacement head"))?;
                    require(original==recovery.selection.prepare(&recovery.original_ticket,ticket,prior)?
                        && receipt.outcome["attempt_id"]==ticket.attempt_id)?;
                    return Ok(original);
                }
                return Ok(c);
            }
        }
        let identity = ticket.prepare(stage, BTreeMap::new())?.command_id;
        if self.receipt(&identity)?.is_some() {
            let tip = self.info()?;
            let (original, receipt) =
                committed(&self.connection, &identity, &tip.generation, tip.sequence)?;
            require(
                original == ticket.prepare(stage, original.preconditions.clone())?
                    && receipt.outcome["calibration_ticket_sha256"] == ticket.digest()?,
            )?;
            return Ok(original);
        }
        let mut keys = vec![
            "resource_capacity:cpu".to_owned(),
            "imported_capacity:cpu".to_owned(),
            "operating_policy_current:active".to_owned(),
            format!(
                "authority_activation_current:{}",
                prep.activation.handoff_id
            ),
            format!("attempt:{}", ticket.attempt_id),
        ];
        match stage {
            Stage::Submit => {
                let (row, data) = lab_core::execution::scope(
                    &crate::SqlReader(&self.connection),
                    &ticket.scope_id,
                )?;
                require(
                    data.scope_sha256 == SCOPE
                        && data.document.investigation_id == scope.investigation_id(),
                )?;
                keys.extend([
                    row.key,
                    format!("budget:{}", ticket.budget_id),
                    format!("execution:{}", ticket.execution_id),
                    format!("operational_execution:{}", ticket.execution_id),
                ]);
                keys.extend(
                    data.grant_bindings
                        .iter()
                        .map(|g| format!("scientific_grant:{}", g.grant_id)),
                );
            }
            Stage::ConsumeStart => keys.push(format!("operating_policy_use:{}", ticket.attempt_id)),
            Stage::Claim => {}
        }
        let versions = keys
            .into_iter()
            .map(|key| {
                let version = self.entity(&key)?.map_or(0, |row| row.version);
                Ok((key, version))
            })
            .collect::<Result<BTreeMap<_, _>, LabError>>()?;
        ticket.prepare(stage, versions)
    }
}
