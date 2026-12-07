//! Owner-visible snapshot of the six OLMo setup operations. Resource observations and
//! the accounting contributions of the attempts that produced them are independent.
use super::{read_entity, read_info, storage, SqlReader, Store, StoreInfo};
use lab_accounting::{execution_contribution, ExecutionLedger};
use lab_core::{olmo_setup as setup, olmo_setup_effect::Step, LabError};
use rusqlite::TransactionBehavior;
use serde_json::{json, Value};

fn attempt(observed: bool, unresolved: bool) -> &'static str {
    if observed {
        "observed"
    } else if unresolved {
        "unresolved"
    } else {
        "consumed"
    }
}

fn obligation(role: &str, ledger: &ExecutionLedger) -> Result<Value, LabError> {
    let amounts = execution_contribution(ledger).map_err(storage)?;
    Ok(json!({
        "role": role, "status": ledger.status(), "needs_reconciliation": ledger.needs_reconciliation(),
        "held_nano_usd": amounts.reserved_nano_usd.get().to_string(),
        "settled_nano_usd": amounts.spent_nano_usd.get().to_string(),
    }))
}

fn setup_view(data: &setup::Data) -> Result<Value, LabError> {
    if data.actions.len() > setup::STAGES.len()
        || data
            .actions
            .iter()
            .zip(setup::STAGES)
            .any(|(a, step)| a.step != step)
    {
        return Err(storage(
            "OLMo setup actions differ from their canonical order",
        ));
    }
    let mut steps = Vec::with_capacity(setup::STAGES.len());
    let mut verified = 0usize;
    for (index, step) in setup::STAGES.iter().enumerate() {
        let original = data.actions.get(index);
        let original_status = original.map_or("not_started", |a| {
            attempt(
                a.operator_result_sha256.is_some(),
                a.unresolved_note.is_some(),
            )
        });
        let recovery = match step {
            Step::SeedAssets => data.seed_recovery.as_ref().map(|r| {
                (
                    setup::recovery::PRIOR_ID,
                    attempt(
                        r.operator_result_sha256.is_some(),
                        r.unresolved_note.is_some(),
                    ),
                )
            }),
            Step::Prepare => data.root_recovery.as_ref().map(|r| {
                (
                    setup::root_recovery::OLD_PREPARE,
                    attempt(
                        r.prepare.operator_result_sha256.is_some(),
                        r.prepare.unresolved_note.is_some(),
                    ),
                )
            }),
            _ => None,
        };
        if let Some((predecessor, _)) = recovery {
            if original.is_none_or(|a| a.consumption_command_id != predecessor) {
                return Err(storage(
                    "OLMo recovery is missing its original consumed operation",
                ));
            }
        }
        let recovery_status = recovery.map(|(_, status)| status);
        // Use the same completion predicate as the scientific GPU setup gate.
        let via = original.filter(|a| data.observed(a)).map(|a| {
            if a.operator_result_sha256.is_some() {
                "original"
            } else {
                "recovery"
            }
        });
        let via = via.or_else(|| {
            data.volume_markers
                .as_ref()?
                .verified_setup_step(*step)
                .then_some("corrected_workspace")
        });
        let via=via.or_else(||{let role=match step { Step::Prepare=>"prepare",Step::Verify=>"verify",_=>return None};
          data.public_workspace.as_ref()?.verified(role).then_some("public_workspace")});
        let via = via.or_else(|| {
            let role = match step {
                Step::Prepare => "prepare",
                Step::Verify => "verify",
                _ => return None,
            };
            data.bound_workspaces.values().any(|e| e.verified(role)).then_some("bound_workspace")
        });
        verified += usize::from(via.is_some());
        steps.push(json!({"step":step, "original":original_status, "recovery":recovery_status, "verified_via":via}));
    }
    let mut obligations = vec![
        obligation("storage", &data.storage)?,
        obligation("prepare", &data.prepare)?,
        obligation("verify", &data.verify)?,
    ];
    if let Some(recovery) = &data.root_recovery {
        obligations.push(obligation("prepare_recovery", &recovery.ledger)?);
    }
    if let Some(diagnostic) = &data.mount_layout {
        obligations.push(obligation("mount_layout", &diagnostic.ledger)?);
    }
    if let Some(corrected) = &data.volume_markers {
        for (role, a) in &corrected.actions {
            obligations.push(obligation(&format!("corrected_{role}"), &a.ledger)?);
        }
    }
    if let Some(public)=&data.public_workspace {
        for (role,action) in &public.actions { obligations.push(obligation(&format!("public_workspace_{role}"), &action.ledger)?); }
        if let Some(d)=&data.paired_volume { obligations.push(obligation("paired_volume", &d.ledger)?); }
    }
    if let Some(diagnostic) = &data.marker_observation {
        obligations.push(obligation(setup::marker_observation::ROLE, &diagnostic.action.ledger)?);
    }
    for (release_sha, enrollment) in &data.bound_workspaces {
        for (role, action) in &enrollment.actions {
            let mut row = obligation(&format!("bound_workspace_{role}"), &action.ledger)?;
            row["release_sha256"] = json!(release_sha);
            obligations.push(row);
        }
    }
    Ok(
        json!({"verified_steps":verified, "total_steps":setup::STAGES.len(), "steps":steps, "obligations":obligations}),
    )
}

/// Render already-read state. A missing setup row reports unavailable setup, with no inferred counts.
pub fn project(
    info: &StoreInfo,
    paused: Option<bool>,
    data: Option<&setup::Data>,
) -> Result<Value, LabError> {
    if data.is_some_and(|d| d.allocation.generation != info.generation) {
        return Err(storage(
            "OLMo setup allocation belongs to another authority generation",
        ));
    }
    Ok(
        json!({"schema":"olmo-setup-progress/1","generation":info.generation,"head":info.head,
        "sequence":info.sequence,"paused":paused,"setup":data.map(setup_view).transpose()?}),
    )
}

impl Store {
    /// Read the head, pause and setup from the same SQLite snapshot; no writes, repairs,
    /// provider lookups, or archive reads are necessary to display this projection.
    pub fn olmo_setup_progress(&mut self) -> Result<Value, LabError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(storage)?;
        let info = read_info(&tx)?;
        let paused = read_entity(&tx, "lab:control")?
            .map(|e| {
                e.data
                    .get("paused")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| storage("Invalid lab pause record"))
            })
            .transpose()?;
        let setup = setup::current(&SqlReader(&tx))?;
        let view = project(&info, paused, setup.as_ref())?;
        tx.commit().map_err(storage)?;
        Ok(view)
    }
}

impl Store {
    pub fn olmo_mount_layout_progress(&self) -> Result<Value, LabError> {
        use lab_core::olmo_setup::mount_layout as diag;
        let info = self.info()?;
        let data =
            setup::current(&SqlReader(&self.connection))?.ok_or_else(|| storage("no setup"))?;
        let paused = self
            .entity("lab:control")?
            .and_then(|e| e.data["paused"].as_bool())
            .ok_or_else(|| storage("missing pause"))?;
        let d = data.mount_layout.as_ref();
        let terminal = d.and_then(|d| d.terminal.as_ref());
        let status = match (d, terminal) {
            (None, _) => "not_started",
            (_, Some(_)) => "terminal_recorded",
            (Some(d), _) if d.uncertain => "uncertain",
            _ => "consumed",
        };
        let contribution = d
            .map(|d| execution_contribution(&d.ledger))
            .transpose()
            .map_err(storage)?;
        Ok(
            json!({"schema":"olmo-mount-layout-progress/1","generation":info.generation,"sequence":info.sequence,"head":info.head,"paused":paused,
            "origin_head":diag::CLOSED,"status":status,"held_nano_usd":contribution.as_ref().map_or(0,|c|c.reserved_nano_usd.get()),
            "settled_nano_usd":contribution.as_ref().map_or(0,|c|c.spent_nano_usd.get()),
            "sandbox_id":terminal.map(|t|&t["sandbox_id"]),"task_id":terminal.map(|t|&t["task_id"]),
            "success":terminal.map(|t|&t["success"]),"original_sha256":terminal.map(|t|&t["original_sha256"]),"report":terminal.map(|t|&t["report"])}),
        )
    }
}

impl Store {
    /// Snapshot under the sole-writer Store handle. Excludes marker challenges and signed SDK frames.
    pub fn olmo_corrected_storage_progress(&self) -> Result<Value, LabError> {
        let tip = self.info()?;
        let control = self
            .entity("lab:control")?
            .ok_or_else(|| storage("missing lab control"))?;
        let paused = control.data["paused"]
            .as_bool()
            .ok_or_else(|| storage("invalid lab control"))?;
        let d = setup::current(&SqlReader(&self.connection))?
            .ok_or_else(|| storage("no OLMo setup"))?;
        let enrolled = d.volume_markers.as_ref();
        let mut actions = Vec::new();
        for role in ["scratch", "publication", "prepare", "verify"] {
            let action = enrolled.and_then(|e| e.actions.get(role));
            let status = match action {
                None => "not_started",
                Some(a) if a.terminal.as_ref().is_some_and(|t| t["success"] == false) => "failed",
                Some(a) if a.verified_observation_sha256.is_some() => "observed",
                Some(a) if a.incomplete_observation_sha256.is_some() => "incomplete",
                Some(a) if a.uncertain => "uncertain",
                _ => "consumed",
            };
            let ledger = action.map(|a| obligation(role, &a.ledger)).transpose()?;
            actions.push(json!({"role":role,"state":status,"uncertainty_recorded":action.map(|a|a.uncertain),
                "consumption_command_id":action.map(|_|setup::volume_markers::consume_id(role)),
                "consumption_request_sha256":action.map(|a|&a.consumption_request_sha256),
                "observation_sha256":action.and_then(|a|a.terminal.as_ref().and_then(|t|t["original_sha256"].as_str()).or(a.verified_observation_sha256.as_deref()).or(a.incomplete_observation_sha256.as_deref())),
                "failure_diagnostic":action.and_then(|a|a.terminal.as_ref()?.get("failure_diagnostic")),
                "obligation":ledger}));
        }
        Ok(
            json!({"schema":"olmo-corrected-storage-progress/1","generation":tip.generation,"sequence":tip.sequence,"head":tip.head,"paused":paused,
            "selection_sha256":enrolled.map(|e|&e.release.selection_sha256),"actions":actions}),
        )
    }
}
