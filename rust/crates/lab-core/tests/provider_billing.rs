//! Pure reducer fixtures, not live transport or Store receipt-verification proof.
use lab_accounting::{self as accounting, Authority, Money};
use lab_core::{
    billing, execution as ex, provider, Entity, Envelope, LabError, StateReader, Transition,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, Default)]
struct Memory(BTreeMap<String, Entity>);
impl StateReader for Memory {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        Ok(self.0.get(key).cloned())
    }
}
fn money(value: i64) -> Money {
    Money::new(value).unwrap()
}
fn hash(c: char) -> String {
    c.to_string().repeat(64)
}
impl Memory {
    fn put(&mut self, kind: &str, id: &str, version: u64, data: impl serde::Serialize) {
        let key = format!("{kind}:{id}");
        self.0.insert(
            key.clone(),
            Entity {
                key,
                kind: kind.into(),
                version,
                data: serde_json::to_value(data).unwrap(),
            },
        );
    }
    fn apply(&mut self, transition: Transition) {
        for entity in transition.writes {
            self.0.insert(entity.key.clone(), entity);
        }
    }
    fn command(&self, kind: &str, payload: Value) -> Envelope {
        let mut command = Envelope {
            schema_version: 2,
            command_id: "test-command".into(),
            expected_head: None,
            preconditions: BTreeMap::new(),
            command_type: kind.into(),
            payload,
        };
        for key in billing::required_precondition_keys(&command, self).unwrap() {
            command
                .preconditions
                .insert(key.clone(), self.0.get(&key).map_or(0, |e| e.version));
        }
        command
    }
    fn accept(&self, id: &str) -> Envelope {
        self.command(
            "provider.billing_accept",
            json!({"billing_id":id,"collection_id":"collection"}),
        )
    }
    fn settle(&self, id: &str) -> Envelope {
        self.command(
            "execution.settle_provider",
            json!({"execution_id":"execution","billing_id":id}),
        )
    }
    fn update_execution(&mut self, edit: impl FnOnce(&mut ex::ExecutionData)) {
        let (entity, old) = ex::execution(self, "execution").unwrap();
        let mut next = old.clone();
        edit(&mut next);
        let (budget_entity, mut budget) = ex::budget(self, "budget").unwrap();
        budget.totals = accounting::replace_contribution(
            &budget.totals,
            Some(&accounting::execution_contribution(&old.ledger).unwrap()),
            Some(&accounting::execution_contribution(&next.ledger).unwrap()),
        )
        .unwrap();
        self.put("execution", "execution", entity.version + 1, next);
        self.put("budget", "budget", budget_entity.version + 1, budget);
    }
}
fn fixture(outcome: provider::ProviderOutcome, amount: i64) -> (Memory, billing::BillingEvidence) {
    let mut memory = Memory::default();
    let mut ledger =
        accounting::new_first_execution("execution".into(), "attempt".into(), money(100)).unwrap();
    ledger = accounting::project_first_claim(&ledger).unwrap();
    ledger = accounting::project_first_start_consumed(&ledger).unwrap();
    if outcome.is_known() {
        ledger = accounting::project_provider_collection(
            &ledger,
            "attempt",
            outcome.accounting_status(),
            false,
        )
        .unwrap();
    }
    let execution = ex::ExecutionData {
        execution_id: "execution".into(),
        investigation_id: Some("investigation".into()),
        scope_id: "scope".into(),
        scope_sha256: hash('a'),
        plan_sha256: hash('b'),
        budget_id: "budget".into(),
        specification_sha256: hash('c'),
        instrument_sha256: hash('d'),
        request_sha256: hash('e'),
        resource_class: ex::ResourceClass::Investigator,
        reservation_nano_usd: money(100),
        first_attempt_id: "attempt".into(),
        current_attempt_id: "attempt".into(),
        first_collection_id: outcome.is_known().then(|| "collection".into()),
        hard_conflict: false,
        replication_of: None,
        grant_bindings: vec![],
        source_model: None,
        provisioning: None,
        admin_registry: None,
        ledger,
    };
    let attempt = ex::AttemptData {
        attempt_id: "attempt".into(),
        execution_id: "execution".into(),
        status: outcome
            .attempt_status()
            .unwrap_or(ex::AttemptStatus::StartConsumed),
        worker_id: Some("worker".into()),
        consumption_command_id: Some("consume".into()),
        collection_id: outcome.is_known().then(|| "collection".into()),
        recovery_reason: None,
    };
    let mut slots = vec!["transport_metadata", "raw_body", "normalized_report"];
    if outcome.is_known() {
        slots.push("continuation");
    }
    let binding = provider::ProviderCollectionBinding {
        authority_generation: "generation".into(),
        investigator_id: "investigator".into(),
        investigator_request_version: 1,
        execution_id: "execution".into(),
        attempt_id: "attempt".into(),
        worker_id: "worker".into(),
        specification_sha256: hash('c'),
        instrument_sha256: hash('d'),
        request_sha256: hash('e'),
        consumption_command_id: "consume".into(),
        consumption_sequence: 10,
        receipt_sha256: hash('1'),
        receipt_bytes: 100,
        artifacts: slots
            .into_iter()
            .enumerate()
            .map(|(i, slot)| provider::ArtifactBinding {
                slot: slot.into(),
                artifact_sha256: hash(char::from(b'2' + i as u8)),
                size_bytes: 100,
            })
            .collect(),
        route: billing::ROUTE.into(),
        model: "moonshotai/kimi-k3".into(),
        continuation_format: "openai_chat_v1".into(),
        outcome,
        transport_profile: provider::LIVE_TRANSPORT_PROFILE.into(),
        adapter_release_sha256: hash('f'),
        observed_tool_call_count: 0,
        account_reference: Some("account-channel".into()),
    };
    memory.put(
        "provider_collection",
        "collection",
        1,
        provider::CollectionData {
            collection_id: "collection".into(),
            binding: binding.clone(),
            live_qualified: false,
            tools_authorized: false,
            continuation_authorized: false,
            payload_complete: matches!(
                outcome,
                provider::ProviderOutcome::Completed | provider::ProviderOutcome::Refused
            ),
        },
    );
    memory.put("attempt", "attempt", 2, attempt);
    memory.put(
        "budget",
        "budget",
        1,
        ex::BudgetData {
            opening: None,
            budget_id: "budget".into(),
            approval_sha256: hash('a'),
            authority: Authority::new(money(500), money(500)).unwrap(),
            totals: accounting::execution_contribution(&execution.ledger).unwrap(),
        },
    );
    memory.put("execution", "execution", 2, execution);
    // Sentinels prove billing does not change capacity, worker or investigator.
    memory.put(
        "resource_capacity",
        "investigator",
        1,
        ex::CapacityData {
            resource_class: ex::ResourceClass::Investigator,
            active_attempt_ids: if outcome.is_known() {
                vec![]
            } else {
                vec!["attempt".into()]
            },
        },
    );
    memory.put(
        "worker",
        "worker",
        1,
        ex::WorkerData {
            worker_id: "worker".into(),
            active_attempt_id: (!outcome.is_known()).then(|| "attempt".into()),
        },
    );
    let evidence = billing::BillingEvidence {
        collection_id: "collection".into(),
        collection_version: 1,
        binding,
        provider_request_id: "generated-provider-response".into(),
        provider_name: billing::PROVIDER_NAME.into(),
        charge_lexeme: format!("{amount}e-9"),
        amount_nano_usd: money(amount),
        verifier_profile: billing::VERIFIER_PROFILE.into(),
        contract_sha256: hash('7'),
        receipt_sha256: hash('8'),
        receipt_bytes: 300,
    };
    (memory, evidence)
}
fn run_accept(memory: &mut Memory, evidence: &billing::BillingEvidence) {
    let c = memory.accept("bill");
    memory.apply(billing::decide(&c, memory, evidence).unwrap());
}

#[test]
fn completed_refused_and_incomplete_settle_only_after_accepting_an_exact_charge() {
    for outcome in [
        provider::ProviderOutcome::Completed,
        provider::ProviderOutcome::Refused,
        provider::ProviderOutcome::Incomplete,
    ] {
        let (mut m, e) = fixture(outcome, 75);
        let untouched = [
            "attempt:attempt",
            "provider_collection:collection",
            "resource_capacity:investigator",
            "worker:worker",
        ]
        .map(|k| m.0[k].clone());
        run_accept(&mut m, &e);
        let (_, execution) = ex::execution(&m, "execution").unwrap();
        assert_eq!(execution.ledger.attempts()[0].known_cost(), Some(money(75)));
        assert!(!execution.ledger.attempts()[0].settled());
        assert_eq!(
            accounting::execution_totals(&execution.ledger)
                .unwrap()
                .effective_hold_nano_usd
                .get(),
            100
        );
        for entity in &untouched {
            assert_eq!(&m.0[&entity.key], entity);
        }
        assert!(provider::require_not_private(&m, &e.receipt_sha256).is_err());
        let transition = billing::decide(&m.settle("bill"), &m, &e).unwrap();
        assert_eq!(transition.outcome["settled"], true);
        m.apply(transition);
        let (_, execution) = ex::execution(&m, "execution").unwrap();
        assert!(execution.ledger.attempts()[0].settled());
        assert_eq!(execution.ledger.settled_spend(), money(75));
        let (_, budget) = ex::budget(&m, "budget").unwrap();
        assert_eq!(budget.totals.reserved_nano_usd.get(), 0);
        assert_eq!(budget.totals.spent_nano_usd.get(), 75);
        let duplicate = billing::decide(&m.settle("bill"), &m, &e).unwrap();
        assert!(duplicate.writes.is_empty());
        assert_eq!(duplicate.outcome["reused"], true);
    }
}
#[test]
fn uncertain_charge_retains_status_capacity_and_hold_and_cannot_settle() {
    let (mut m, e) = fixture(provider::ProviderOutcome::Uncertain, 250);
    let before = m.0["attempt:attempt"].clone();
    let capacity = m.0["resource_capacity:investigator"].clone();
    run_accept(&mut m, &e);
    assert_eq!(m.0["attempt:attempt"], before);
    assert_eq!(m.0["resource_capacity:investigator"], capacity);
    let (_, execution) = ex::execution(&m, "execution").unwrap();
    assert!(execution.ledger.needs_reconciliation());
    assert_eq!(
        accounting::execution_totals(&execution.ledger)
            .unwrap()
            .effective_hold_nano_usd
            .get(),
        250
    );
    assert!(billing::decide(&m.settle("bill"), &m, &e).is_err());
}
#[test]
fn charge_semantic_duplicate_reuses_original_identity_without_extra_debit() {
    let (mut m, e) = fixture(provider::ProviderOutcome::Completed, 30);
    run_accept(&mut m, &e);
    let before = m.0.clone();
    let t = billing::decide(&m.accept("different-name"), &m, &e).unwrap();
    assert_eq!(t.outcome["settlement_performed"], false);
    assert!(t.outcome.get("settled").is_none());
    assert!(t.writes.is_empty());
    assert_eq!(t.outcome["billing_id"], "bill");
    assert_eq!(t.outcome["reused"], true);
    assert_eq!(m.0, before);
    let mut conflicting = e.clone();
    conflicting.amount_nano_usd = money(31);
    conflicting.charge_lexeme = "31e-9".into();
    assert!(billing::decide(&m.accept("conflicting"), &m, &conflicting).is_err());
    assert_eq!(m.0, before);
}
#[test]
fn changed_account_alias_cannot_reassign_a_provider_charge() {
    let (mut m, e) = fixture(provider::ProviderOutcome::Completed, 30);
    run_accept(&mut m, &e);
    let (mut other, mut alias) = fixture(provider::ProviderOutcome::Completed, 30);
    alias.binding.account_reference = Some("renamed-account-channel".into());
    let mut collection: provider::CollectionData =
        serde_json::from_value(other.0["provider_collection:collection"].data.clone()).unwrap();
    collection.binding = alias.binding.clone();
    other.put("provider_collection", "collection", 1, collection);
    for (k, v) in &m.0 {
        if k.starts_with("provider_billing:") || k.starts_with("provider_charge:") {
            other.0.insert(k.clone(), v.clone());
        }
    }
    let before = other.0.clone();
    assert!(billing::decide(&other.accept("second"), &other, &alias).is_err());
    assert_eq!(other.0, before);
}
#[test]
fn verified_overrun_is_retained_and_settled_without_inventing_a_funding_gate() {
    let (mut m, e) = fixture(provider::ProviderOutcome::Completed, 600);
    run_accept(&mut m, &e);
    let (_, budget) = ex::budget(&m, "budget").unwrap();
    let totals = accounting::indexed_budget_totals(&budget.authority, &budget.totals).unwrap();
    assert_eq!(totals.available_nano_usd.get(), -100);
    assert!(totals.check_existing_claim().is_err());
    m.apply(billing::decide(&m.settle("bill"), &m, &e).unwrap());
    let (_, budget) = ex::budget(&m, "budget").unwrap();
    assert_eq!(budget.totals.spent_nano_usd.get(), 600);
    assert_eq!(
        accounting::indexed_budget_totals(&budget.authority, &budget.totals)
            .unwrap()
            .available_nano_usd
            .get(),
        -100
    );
}
#[test]
fn higher_observation_or_explicit_conflict_prevents_settlement_and_stale_write() {
    for conflict in [false, true] {
        let (mut m, e) = fixture(provider::ProviderOutcome::Completed, 50);
        run_accept(&mut m, &e);
        let stale = m.settle("bill");
        m.update_execution(|execution| {
            if conflict {
                execution.hard_conflict = true;
                execution.ledger = execution.ledger.with_conflicting_fact();
            } else {
                execution.ledger = execution
                    .ledger
                    .with_cost_observation("attempt", money(80))
                    .unwrap();
            }
        });
        let before = m.0.clone();
        assert!(billing::decide(&stale, &m, &e).is_err());
        assert!(billing::decide(&m.settle("bill"), &m, &e).is_err());
        assert_eq!(m.0, before);
        let duplicate = billing::decide(&m.accept("same-fact"), &m, &e).unwrap();
        assert!(duplicate.writes.is_empty());
    }
}
#[test]
fn late_cost_after_settlement_remains_unpaid_and_duplicate_billing_cannot_erase_it() {
    let (mut m, e) = fixture(provider::ProviderOutcome::Completed, 50);
    run_accept(&mut m, &e);
    m.apply(billing::decide(&m.settle("bill"), &m, &e).unwrap());
    m.update_execution(|execution| {
        execution.ledger = execution
            .ledger
            .with_cost_observation("attempt", money(90))
            .unwrap()
    });
    let (_, before) = ex::budget(&m, "budget").unwrap();
    assert_eq!(before.totals.reserved_nano_usd.get(), 40);
    assert!(billing::decide(&m.accept("duplicate"), &m, &e)
        .unwrap()
        .writes
        .is_empty());
    assert!(billing::decide(&m.settle("bill"), &m, &e).is_err());
    assert_eq!(ex::budget(&m, "budget").unwrap().1, before);
}
#[test]
fn pause_and_missing_scientific_grants_do_not_block_private_accounting() {
    let (mut m, e) = fixture(provider::ProviderOutcome::Completed, 0);
    m.put("lab", "control", 1, json!({"paused":true}));
    // Fixture contains no investigation/source grants; billing must not fetch
    // those bodies or conflate their revocation with incurred liability.
    run_accept(&mut m, &e);
    m.apply(billing::decide(&m.settle("bill"), &m, &e).unwrap());
    assert_eq!(
        ex::budget(&m, "budget")
            .unwrap()
            .1
            .totals
            .spent_nano_usd
            .get(),
        0
    );
}
#[test]
fn closed_fields_generic_path_wrong_profile_and_stale_acceptance_are_rejected() {
    let (mut m, e) = fixture(provider::ProviderOutcome::Completed, 50);
    let c = m.accept("bill");
    assert!(lab_core::decide(&c, &m).is_err());
    let mut forged = c.clone();
    forged.payload["amount_nano_usd"] = json!(0);
    assert!(billing::validate(&forged).is_err());
    let mut fixture = e.clone();
    fixture.binding.transport_profile = provider::FIXED_TRANSPORT_PROFILE.into();
    fixture.binding.account_reference = None;
    assert!(billing::decide(&c, &m, &fixture).is_err());
    let mut wrong = e.clone();
    wrong.binding.worker_id = "another".into();
    assert!(billing::decide(&c, &m, &wrong).is_err());
    m.update_execution(|execution| {
        execution.ledger = execution
            .ledger
            .with_cost_observation("attempt", money(80))
            .unwrap()
    });
    assert!(billing::decide(&c, &m, &e).is_err());
    run_accept(&mut m, &e);
    assert_eq!(
        ex::execution(&m, "execution").unwrap().1.ledger.attempts()[0].known_cost(),
        Some(money(80))
    );
}

#[test]
fn a_current_charge_cannot_settle_an_execution_with_another_attempt() {
    let (mut m, e) = fixture(provider::ProviderOutcome::Completed, 50);
    m.update_execution(|execution| {
        execution.first_attempt_id = "prior-attempt".into();
        execution.ledger = accounting::ExecutionLedger::new(
            "execution".into(),
            money(100),
            money(100),
            Money::ZERO,
            accounting::Status::Completed,
            vec![
                accounting::AttemptLedger::new(
                    "prior-attempt".into(),
                    money(100),
                    accounting::Status::Failed,
                    true,
                    Some(Money::ZERO),
                )
                .unwrap(),
                accounting::AttemptLedger::new(
                    "attempt".into(),
                    money(100),
                    accounting::Status::Completed,
                    false,
                    None,
                )
                .unwrap(),
            ],
            false,
            None,
        )
        .unwrap();
    });
    let mut attempt: ex::AttemptData =
        serde_json::from_value(m.0["attempt:attempt"].data.clone()).unwrap();
    attempt.recovery_reason =
        Some("Generated pure reducer fixture; no provider recovery performed".into());
    m.put("attempt", "attempt", 3, attempt);
    run_accept(&mut m, &e);
    let before = m.0.clone();
    assert!(billing::decide(&m.settle("bill"), &m, &e).is_err());
    assert_eq!(m.0, before);
}
