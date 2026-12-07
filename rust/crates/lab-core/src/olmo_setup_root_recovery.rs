//! Exactly one corrected writer-root preparation and one cold verification.
//! The original failed prepare and its financial contribution remain intact.
use super::*;

pub const CONSUME: &str = "olmo_setup.consume_root_recovery";
pub const OBSERVE: &str = "olmo_setup.observe_root_recovery";
pub const NOTE: &str = "olmo_setup.note_root_recovery";
pub const OLD_PREPARE: &str = "olmo-setup-prepare-original";
pub const OPEN: &str = "olmo-setup-root-window-open-01";
pub const CLOSED: &str = "c59e28d09eeec0a9eed6b04f04e83cffe6c2350372f9066be06a1143494724ae";
pub const OPEN_CONTROL_VERSION: u64 = 275;
pub const ORIGINAL: &str = "1afc9a08914e55d7f7b83ebad87c237aef8ddaeda4351eced554b4f4032fd38c";
pub const FAILURE: &str = "1b297d089c8feace57527b0e375f1e9dbcb8fa2c365ac55944255c99ac502ea0";
const FAILED_SB: &str = "sb-kCDcjP04uKBqioz3Zv85Hc";
const FAILED_TASK: &str = "ta-01M88FRV58PCYYEQ48RAW9GZ9S";
// This source is independently reopened by the supervised SDK producer.
pub const PROVIDER_SHA: &str = "f715126b6564d0cf46976edd6c6634b3a15eaf0f9be933c2b19e47ac417d081c";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    pub opening_head: String,
    pub prepare: Action,
    pub ledger: ExecutionLedger,
}

pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | OBSERVE | NOTE)
}

fn require(value: bool) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(conflict(
            "root recovery selection, state or original evidence differs",
        ))
    }
}

fn ids(step: Step) -> Result<[&'static str; 3], LabError> {
    match step {
        Step::Prepare => Ok([
            "olmo-setup-root-prepare-01",
            "olmo-setup-root-prepare-observed-01",
            "olmo-setup-root-prepare-uncertain-01",
        ]),
        Step::Verify => Ok([
            "olmo-setup-root-verify-01",
            "olmo-setup-root-verify-observed-01",
            "olmo-setup-root-verify-uncertain-01",
        ]),
        _ => Err(invalid("root recovery accepts only the two CPU actions")),
    }
}

pub(super) fn validate(c: &Envelope) -> Result<(), LabError> {
    let head = c
        .expected_head
        .as_deref()
        .ok_or_else(|| invalid("root recovery requires its current head"))?;
    validate_digest(head)?;
    match c.command_type.as_str() {
        CONSUME => {
            let q: Consume = payload(&c.payload)?;
            validate_digest(&q.selection_sha256)?;
            require(c.command_id == ids(q.step)?[0])
        }
        OBSERVE => {
            let q: Observe = payload(&c.payload)?;
            let ids = ids(q.step)?;
            require(
                c.command_id == ids[1]
                    && q.consumption_command_id == ids[0]
                    && q.original["consumption_command_id"] == ids[0],
            )?;
            validate_digest(
                q.original["consumption_head"]
                    .as_str()
                    .ok_or_else(|| invalid("missing original consume head"))?,
            )
        }
        NOTE => {
            let q: Note = payload(&c.payload)?;
            let ids = ids(q.step)?;
            require(c.command_id == ids[2] && q.consumption_command_id == ids[0])
        }
        _ => Err(invalid("unsupported root recovery command")),
    }
}

fn check_origin(data: &Data) -> Result<(), LabError> {
    let mut baseline = data.clone();
    baseline.root_recovery = None;
    if data.actions.len() == 6 {
        require(
            data.root_recovery.is_some()
                && data.actions[5].step == Step::Verify
                && data.actions[5].consumption_command_id == ids(Step::Verify)?[0],
        )?;
        baseline.actions.pop();
        baseline.verify = ledger("verify", CPU_EACH)?;
    }
    require(reserved_paid::digest(&baseline)? == ORIGINAL)
}

pub fn selection(data: &Data, step: Step) -> Result<Value, LabError> {
    selection_for_profile(data, step, crate::operator_identity::FIXTURE_PROFILE)
}

pub fn selection_for_profile(data: &Data, step: Step, profile: &str) -> Result<Value, LabError> {
    ids(step)?;
    check_origin(data)?;
    require(crate::operator_identity::matches_historical_or_fixture_profile(profile))?;
    if step == Step::Verify {
        require(
            data.root_recovery
                .as_ref()
                .is_some_and(|r| r.prepare.operator_result_sha256.is_some()),
        )?;
    }
    let ctx = data.context();
    Ok(
        json!({"schema":"olmo-root-recovery-selection/1","step":step,"context":ctx,
               "environment":"main","workspace_name":profile,"workspace_id_sha256":effect::WORKSPACE_SHA,
               "sdk_version":"1.4.2","image_manifest_sha256":olmo::WORKER_IMAGE,
               "original_prepare_consumption_command_id":OLD_PREPARE,"original_prepare_failure_sha256":FAILURE,
               "operator_source_sha256":PROVIDER_SHA,"operation":effect::mount_wire::operation(step,&ctx)?}),
    )
}

fn new_action(step: Step, selected: &str) -> Result<Action, LabError> {
    Ok(Action {
        step,
        consumption_command_id: ids(step)?[0].into(),
        selection_sha256: selected.into(),
        operator_result_sha256: None,
        unresolved_note: None,
        sandbox_id: None,
        task_id: None,
    })
}

fn consume(
    data: &mut Data,
    step: Step,
    selected: &str,
    opening: &str,
    budget: &mut execution::BudgetData,
) -> Result<bool, LabError> {
    let totals = account(accounting::indexed_budget_totals(
        &budget.authority,
        &budget.totals,
    ))?;
    let action = new_action(step, selected)?;
    if step == Step::Prepare {
        require(data.root_recovery.is_none() && data.actions.len() == 5)?;
        let amount = account(Money::new(CPU_EACH))?;
        account(totals.check_reservation(amount))?;
        let queued = account(accounting::new_first_execution(
            "olmo-setup-root-prepare".into(),
            action.consumption_command_id.clone(),
            amount,
        ))?;
        let ledger = account(accounting::project_first_start_consumed(&account(
            accounting::project_first_claim(&queued),
        )?))?;
        let contribution = account(accounting::execution_contribution(&ledger))?;
        budget.totals = account(accounting::replace_contribution(
            &budget.totals,
            None,
            Some(&contribution),
        ))?;
        data.root_recovery = Some(Recovery {
            opening_head: opening.into(),
            prepare: action,
            ledger,
        });
        Ok(true)
    } else {
        require(
            step == Step::Verify
                && data.actions.len() == 5
                && data.verify == ledger("verify", CPU_EACH)?
                && data
                    .root_recovery
                    .as_ref()
                    .is_some_and(|r| r.prepare.operator_result_sha256.is_some()),
        )?;
        account(totals.check_existing_claim())?;
        // The verifier was reserved at original allocation. It has never been claimed.
        data.verify = account(accounting::project_first_start_consumed(&account(
            accounting::project_first_claim(&data.verify),
        )?))?;
        data.actions.push(action);
        Ok(false)
    }
}

fn outstanding(
    data: &mut Data,
    step: Step,
) -> Result<(&mut Action, &mut ExecutionLedger), LabError> {
    let r = data
        .root_recovery
        .as_mut()
        .ok_or_else(|| conflict("missing corrected prepare"))?;
    let (a, l) = match step {
        Step::Prepare => (&mut r.prepare, &mut r.ledger),
        Step::Verify => (
            data.actions
                .get_mut(5)
                .ok_or_else(|| conflict("verifier was never consumed"))?,
            &mut data.verify,
        ),
        _ => return Err(invalid("unsupported CPU role")),
    };
    require(
        a.step == step
            && a.consumption_command_id == ids(step)?[0]
            && a.operator_result_sha256.is_none()
            && a.unresolved_note.is_none(),
    )?;
    Ok((a, l))
}

pub(super) fn transition(
    c: &Envelope,
    r: &impl StateReader,
    entity: Entity,
    mut data: Data,
) -> Result<Transition, LabError> {
    require_precondition(c, "lab:control")?;
    require_precondition(c, "budget:legacy")?;
    check_origin(&data)?;
    let mut writes = Vec::new();
    let outcome = match c.command_type.as_str() {
        CONSUME => {
            let q: Consume = payload(&c.payload)?;
            let ctrl = required(r, "lab:control")?;
            require(ctrl.version == OPEN_CONTROL_VERSION && active(r)? == data.activation_id)?;
            require(
                q.selection_sha256
                    == reserved_paid::digest(&selection_for_profile(
                        &data,
                        q.step,
                        r.operator_profile(),
                    )?)?,
            )?;
            let (be, mut b) = execution::budget(r, "legacy")?;
            require(b.approval_sha256 == data.allocation.budget_approval_sha256)?;
            let opening = r
                .entity_source_head("lab:control", "lab.pause")?
                .ok_or_else(|| conflict("missing original current opening"))?;
            if q.step == Step::Prepare {
                require(c.expected_head.as_deref() == Some(&opening))?;
            } else {
                require(
                    data.root_recovery
                        .as_ref()
                        .is_some_and(|x| x.opening_head == opening),
                )?;
            }
            let additional = consume(&mut data, q.step, &q.selection_sha256, &opening, &mut b)?;
            if additional {
                writes.push(changed(be, to_value(&b)?)?);
            }
            json!({"step":q.step,"selection_sha256":q.selection_sha256,"outcome":"unresolved","new_reservation_nano_usd":if additional{CPU_EACH}else{0},"holds_released":false,"dispatch_authorized":false})
        }
        OBSERVE => {
            let q: Observe = payload(&c.payload)?;
            let sel = selection_for_profile(&data, q.step, r.operator_profile())?;
            let hash = reserved_paid::digest(&sel)?;
            require(
                q.original["selection_sha256"] == hash
                    && r.entity_source_head(KEY, CONSUME)?.as_deref()
                        == q.original["consumption_head"].as_str(),
            )?;
            let (sb, ta) =
                effect::mount_wire::verify_result(q.step, &data.context(), &sel, &q.original)?;
            require(sb != FAILED_SB && ta != FAILED_TASK)?;
            if q.step == Step::Verify {
                let pred = &data
                    .root_recovery
                    .as_ref()
                    .ok_or_else(|| conflict("missing corrected prepare"))?
                    .prepare;
                require(
                    pred.sandbox_id.as_deref() != Some(sb.as_str())
                        && pred.task_id.as_deref() != Some(ta.as_str()),
                )?;
            }
            let (a, l) = outstanding(&mut data, q.step)?;
            require(a.selection_sha256 == hash)?;
            let original = reserved_paid::digest(&q.original)?;
            let old = account(accounting::execution_contribution(l))?;
            *l = account(accounting::project_provider_collection(
                l,
                l.attempts()[0].id(),
                accounting::Status::Completed,
                false,
            ))?;
            require(old == account(accounting::execution_contribution(l))?)?;
            a.operator_result_sha256 = Some(original.clone());
            a.sandbox_id = Some(sb.clone());
            a.task_id = Some(ta.clone());
            json!({"step":q.step,"operator_result_sha256":original,"sandbox_id":sb,"task_id":ta,"holds_released":false,"dispatch_authorized":false})
        }
        NOTE => {
            let q: Note = payload(&c.payload)?;
            let (a, _) = outstanding(&mut data, q.step)?;
            a.unresolved_note = Some(q.reason);
            json!({"step":q.step,"outcome":"unresolved","operator_report":q.reason,"holds_released":false,"dispatch_authorized":false})
        }
        _ => return Err(invalid("unsupported root recovery")),
    };
    writes.push(changed(entity, to_value(&data)?)?);
    Ok(Transition { writes, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn original() -> Data {
        let original: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo-seed-recovery-original-1394.json"
        ))
        .unwrap();
        let mut d: Data = serde_json::from_value(original["setup"]["data"].clone()).unwrap();
        d.seed_recovery = Some(recovery::Recovery {
            consumption_command_id: recovery::CONSUME_ID.into(),
            selection_sha256: "d07c48f9fb2d9547d61a35bf1f3e9ba6e9fb27eea6cfd5c5da4ecf5b084c7853"
                .into(),
            empty_listing_sha256: recovery::LIST.into(),
            operator_result_sha256: Some(
                "12fa67954f7522898b3106dcfba190ad62ca41403dac6733224cb84d27fb4ae7".into(),
            ),
            unresolved_note: None,
        });
        d.prepare = accounting::project_first_start_consumed(
            &accounting::project_first_claim(&d.prepare).unwrap(),
        )
        .unwrap();
        d.actions.push(Action {
            step: Step::Prepare,
            consumption_command_id: OLD_PREPARE.into(),
            selection_sha256: "b70aeb5fadeb22d167d134e5a549f555a30b7325c950261570932e1360ef54c7"
                .into(),
            operator_result_sha256: None,
            unresolved_note: Some(UnresolvedReason::IncompleteObservation),
            sandbox_id: None,
            task_id: None,
        });
        assert_eq!(reserved_paid::digest(&d).unwrap(), ORIGINAL);
        d
    }
    fn budget(d: &Data, cap: i64) -> execution::BudgetData {
        serde_json::from_value(
            json!({"budget_id":"legacy","approval_sha256":d.allocation.budget_approval_sha256,
            "authority":{"ceiling_nano_usd":cap,"released_nano_usd":cap},
            "totals":d.add_contributions(IndexedBudget::empty()).unwrap()}),
        )
        .unwrap()
    }
    #[test]
    fn preserved_failed_prepare_and_single_new_hold_no_duplicate_verification() {
        let mut d = original();
        check_origin(&d).unwrap();
        assert!(!d.observed(&d.actions[4]));
        let original_prepare = d.prepare.clone();
        let existing = d.add_contributions(IndexedBudget::empty()).unwrap();
        let mut b = budget(&d, STORAGE + 3 * CPU_EACH);
        let opening = "a".repeat(64);
        let selection = "b".repeat(64);
        let mut insufficient = budget(&d, STORAGE + 3 * CPU_EACH - 1);
        assert!(consume(
            &mut d,
            Step::Prepare,
            &selection,
            &opening,
            &mut insufficient
        )
        .is_err());
        assert_eq!(b.totals, existing);
        assert!(consume(&mut d, Step::Prepare, &selection, &opening, &mut b).unwrap());
        let all = d.add_contributions(IndexedBudget::empty()).unwrap();
        assert_eq!(b.totals, all);
        assert_ne!(all, existing);
        assert_eq!(d.prepare, original_prepare);
        assert_eq!(
            d.root_recovery
                .as_ref()
                .unwrap()
                .ledger
                .nominal_reservation()
                .get(),
            CPU_EACH
        );
        assert!(consume(&mut d, Step::Prepare, &selection, &opening, &mut b).is_err());
        assert!(consume(&mut d, Step::Verify, &selection, &opening, &mut b).is_err());
        // Only a verified observation can populate this field in the live reducer.
        d.root_recovery
            .as_mut()
            .unwrap()
            .prepare
            .operator_result_sha256 = Some("c".repeat(64));
        assert!(d.observed(&d.actions[4]));
        check_origin(&d).unwrap();
        assert!(!consume(&mut d, Step::Verify, &selection, &opening, &mut b).unwrap());
        assert!(consume(&mut d, Step::Verify, &selection, &opening, &mut b).is_err());
        assert_eq!(b.totals, all);
        assert_eq!(d.prepare, original_prepare);
        assert_eq!(d.add_contributions(IndexedBudget::empty()).unwrap(), all);
        assert!(d.actions[4].operator_result_sha256.is_none());
        assert!(d.actions[4].unresolved_note.is_some());
        assert_eq!(
            d.actions[5].consumption_command_id,
            ids(Step::Verify).unwrap()[0]
        );
        let roundtrip: Data = serde_json::from_value(to_value(&d).unwrap()).unwrap();
        check_origin(&roundtrip).unwrap();
    }

    #[test]
    fn admission_is_bound_to_original_scope_and_exact_command_ids() {
        let d = original();
        for edit in ["volume", "failure", "seed"] {
            let mut changed = d.clone();
            match edit {
                "volume" => {
                    changed
                        .volume_ids
                        .insert("scratch".into(), "vo-other".into());
                }
                "failure" => changed.actions[4].unresolved_note = None,
                _ => {
                    changed
                        .seed_recovery
                        .as_mut()
                        .unwrap()
                        .operator_result_sha256 = None
                }
            }
            assert!(check_origin(&changed).is_err());
        }
        let cmd = Envelope {
            schema_version: 2,
            command_id: ids(Step::Prepare).unwrap()[0].into(),
            command_type: CONSUME.into(),
            expected_head: Some("e".repeat(64)),
            preconditions: BTreeMap::new(),
            payload: json!({"step":"prepare","selection_sha256":"a".repeat(64)}),
        };
        validate(&cmd).unwrap();
        for field in ["id", "step", "head"] {
            let mut bad = cmd.clone();
            match field {
                "id" => bad.command_id = OLD_PREPARE.into(),
                "step" => bad.payload["step"] = json!("verify"),
                _ => bad.expected_head = None,
            }
            assert!(validate(&bad).is_err());
        }
        let mut note = cmd.clone();
        note.command_type = NOTE.into();
        note.command_id = ids(Step::Verify).unwrap()[2].into();
        note.payload = json!({"step":"verify","consumption_command_id":ids(Step::Prepare).unwrap()[0],"reason":"worker_failure"});
        assert!(validate(&note).is_err());
    }
}
