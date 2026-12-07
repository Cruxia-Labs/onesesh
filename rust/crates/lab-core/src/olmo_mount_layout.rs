//! A separate one-use diagnostic of the mounted namespace. It cannot repair a volume,
//! satisfy a setup step, settle a bill, or change an earlier attempt.
use super::*;

pub const CLOSED: &str = "3cc50eb8f6c8a142e2ec19016fbd5f1c912e07d76d996cfb65f1ac095466756a";
pub const OPEN: &str = "olmo-mount-layout-open-01";
pub const CLOSE: &str = "olmo-mount-layout-close-01";
pub const CONSUME: &str = "olmo_setup.consume_mount_layout";
pub const OBSERVE: &str = "olmo_setup.observe_mount_layout";
pub const NOTE: &str = "olmo_setup.note_mount_layout";
pub const CONSUME_ID: &str = "olmo-mount-layout-consume-01";
pub const OBSERVE_ID: &str = "olmo-mount-layout-observed-01";
pub const NOTE_ID: &str = "olmo-mount-layout-uncertain-01";
pub const RECOVERY_OBSERVE_ID: &str = "olmo-mount-layout-recovered-observation-01";
pub const RECOVERY_CLOSED: &str =
    "5af94f710fdde156a3dda3ccf65325ff0a3c2bf0b87a2c962e4ef5acf23fd47a";
pub const RECOVERY_CONSUMPTION: &str =
    "bfaaaf61538cbc0aea434d004cf79dac354d9f81e1d7d6d4bd4c8431804266e9";
pub const RECOVERY_TERMINAL_SHA: &str =
    "fc00198cf4344b99a684383140a2ddf1a966fe197a6540dadbf77353a334d6aa";

pub const REQUEST_SHA: &str = "43fe90c5710ac02bfef1f2fee2f83e9037f478bf6ef4b42230e81617e4689616";
pub const GUEST_SHA: &str = "b4bff87bb47f28152d268cfb263dc4264fbd3fc8ea54cbf8ac6422483cf6a942";
pub const UNTIL: u64 = 1795905720;
pub const EXECUTION: &str = "olmo-setup-mount-layout";
pub const GENERATION: &str = "rust-paused-authority-2881";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub request_sha256: String,
    pub guest_sha256: String,
    pub ledger: ExecutionLedger,
    pub consumption_head: Option<String>,
    pub uncertain: bool,
    pub terminal: Option<Value>,
}

pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | OBSERVE | NOTE)
}

fn ensure(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict(
            "mount diagnostic identity, prior attempt or scope differs",
        ))
    }
}

fn recovered_binding(
    c: &Envelope,
    close: &str,
    consumption: &str,
    terminal: &str,
) -> Result<(), LabError> {
    ensure(
        c.expected_head.as_deref() == Some(close)
            && c.payload["consumption_head"] == consumption
            && c.payload["original"]["consumption_head"] == consumption
            && c.preconditions.get("lab:control") == Some(&278)
            && reserved_paid::digest(&c.payload["original"])? == terminal,
    )
}

pub fn validate(c: &Envelope) -> Result<(), LabError> {
    validate_digest(c.expected_head.as_deref().unwrap_or_default())?;
    ensure(
        c.preconditions.len() == 3
            && [KEY, "lab:control", "budget:legacy"]
                .iter()
                .all(|k| c.preconditions.get(*k).is_some_and(|v| *v > 0)),
    )?;
    match (c.command_type.as_str(), c.command_id.as_str()) {
        (CONSUME, CONSUME_ID) => {
            ensure(c.payload == json!({"request_sha256":REQUEST_SHA,"guest_sha256":GUEST_SHA}))
        }
        (OBSERVE, OBSERVE_ID | RECOVERY_OBSERVE_ID) | (NOTE, NOTE_ID) => {
            if c.command_id == RECOVERY_OBSERVE_ID {
                recovered_binding(
                    c,
                    RECOVERY_CLOSED,
                    RECOVERY_CONSUMPTION,
                    RECOVERY_TERMINAL_SHA,
                )?;
            }

            let h = c.payload["consumption_head"].as_str().unwrap_or_default();
            validate_digest(h)?;
            if c.command_type == NOTE {
                ensure(c.payload == json!({"consumption_head":h,"reason":"incomplete_observation"}))
            } else {
                ensure(
                    c.payload
                        .as_object()
                        .is_some_and(|v| v.len() == 2 && v.contains_key("original"))
                        && c.payload["original"]["consumption_head"] == h
                        && canonical_record_bytes(&c.payload["original"])?.len() <= 65536,
                )
            }
        }
        _ => Err(invalid("unselected mount-layout command")),
    }
}

pub(super) fn transition(
    c: &Envelope,
    r: &impl StateReader,
    entity: Entity,
    mut data: Data,
) -> Result<Transition, LabError> {
    ensure(
        data.allocation.generation == GENERATION
            && data.allocation.scope_sha256 == SCOPE
            && data.actions.len() == 5
            && data.root_recovery.as_ref().is_some_and(|rr| {
                rr.prepare.operator_result_sha256.is_none() && rr.prepare.unresolved_note.is_some()
            }),
    )?;
    if c.command_id == RECOVERY_OBSERVE_ID {
        let ctrl = required(r, "lab:control")?;
        ensure(
            ctrl.version == 278
                && ctrl.data == json!({"paused":true})
                && r.entity_source_head("lab:control", "lab.pause")?.as_deref()
                    == Some(RECOVERY_CLOSED),
        )?;
    }
    let mut writes = Vec::new();
    let outcome = if c.command_type == CONSUME {
        let ctrl = required(r, "lab:control")?;
        ensure(
            data.mount_layout.is_none()
                && entity.version == 15
                && ctrl.version == 277
                && active(r)? == data.activation_id
                && c.expected_head == r.entity_source_head("lab:control", "lab.pause")?,
        )?;
        let (be, mut budget) = execution::budget(r, "legacy")?;
        ensure(budget.approval_sha256 == data.allocation.budget_approval_sha256)?;
        let amount = account(Money::new(CPU_EACH))?;
        account(
            account(accounting::indexed_budget_totals(
                &budget.authority,
                &budget.totals,
            ))?
            .check_reservation(amount),
        )?;
        let queued = account(accounting::new_first_execution(
            EXECUTION.into(),
            CONSUME_ID.into(),
            amount,
        ))?;
        let ledger = account(accounting::project_first_start_consumed(&account(
            accounting::project_first_claim(&queued),
        )?))?;
        budget.totals = account(accounting::replace_contribution(
            &budget.totals,
            None,
            Some(&account(accounting::execution_contribution(&ledger))?),
        ))?;
        writes.push(changed(be, to_value(budget)?)?);
        data.mount_layout = Some(Diagnostic {
            request_sha256: REQUEST_SHA.into(),
            guest_sha256: GUEST_SHA.into(),
            ledger,
            consumption_head: None,
            uncertain: false,
            terminal: None,
        });
        json!({"execution_id":EXECUTION,"attempt_id":CONSUME_ID,"reservation_nano_usd":CPU_EACH,"holds_released":false,"request_sha256":REQUEST_SHA,"guest_sha256":GUEST_SHA})
    } else {
        let previous = r.entity_source_head(KEY, CONSUME)?;
        let diag = data
            .mount_layout
            .as_mut()
            .ok_or_else(|| conflict("diagnostic not consumed"))?;
        let head = c.payload["consumption_head"].as_str().unwrap_or_default();
        ensure(
            diag.consumption_head
                .as_ref()
                .or(previous.as_ref())
                .is_some_and(|h| h == head),
        )?;
        diag.consumption_head = Some(head.into());
        ensure(
            diag.terminal.is_none()
                && diag.request_sha256 == REQUEST_SHA
                && diag.guest_sha256 == GUEST_SHA,
        )?;
        let status = if c.command_type == NOTE {
            ensure(!diag.uncertain)?;
            diag.uncertain = true;
            accounting::Status::Uncertain
        } else {
            let original = &c.payload["original"];
            let terminal = effect::mount_wire::verify_diagnostic(original)?;
            let status = if terminal["success"] == true {
                accounting::Status::Completed
            } else {
                accounting::Status::Failed
            };
            diag.terminal = Some(terminal);
            status
        };
        // The charge is unknown even when the exact task and both streams are verified.
        let old = account(accounting::execution_contribution(&diag.ledger))?;
        diag.ledger = account(accounting::project_remote_collection(
            &diag.ledger,
            CONSUME_ID,
            status,
            false,
        ))?;
        ensure(account(accounting::execution_contribution(&diag.ledger))? == old)?;
        json!({"execution_id":EXECUTION,"attempt_id":CONSUME_ID,"terminal":diag.terminal,"uncertain":diag.terminal.is_none(),"holds_released":false,"cost_settled":false})
    };
    writes.push(changed(entity, to_value(&data)?)?);
    Ok(Transition { writes, outcome })
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn mount_layout_recovered_collection_binds_closed_cut_original_and_consumption() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_mount_layout_sdk_v1.json"
        ))
        .unwrap();
        let original = &fixtures["success"];
        let consumption = original["consumption_head"].as_str().unwrap();
        let digest = reserved_paid::digest(original).unwrap();
        let close = "1".repeat(64);
        let c = Envelope {
            schema_version: 2,
            command_id: RECOVERY_OBSERVE_ID.into(),
            command_type: OBSERVE.into(),
            expected_head: Some(close.clone()),
            preconditions: [
                ("lab:control".into(), 278),
                ("budget:legacy".into(), 1),
                (KEY.into(), 16),
            ]
            .into(),
            payload: json!({"consumption_head":consumption,"original":original}),
        };
        recovered_binding(&c, &close, consumption, &digest).unwrap();
        assert!(validate(&c).is_err()); // generated response has no operational authority
        assert!(recovered_binding(&c, &"0".repeat(64), consumption, &digest).is_err());
        assert!(recovered_binding(&c, &close, &"0".repeat(64), &digest).is_err());
        let mut changed = c.clone();
        changed.payload["original"] = fixtures["failure"].clone();
        assert!(recovered_binding(&changed, &close, consumption, &digest).is_err());
        changed = c;
        changed.preconditions.insert("lab:control".into(), 277);
        assert!(recovered_binding(&changed, &close, consumption, &digest).is_err());
    }
}
