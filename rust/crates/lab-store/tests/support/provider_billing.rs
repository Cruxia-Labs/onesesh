//! Trusted synthetic transport observations exercise private accounting custody.
//! No test sends HTTP or establishes a real provider/account charge.
use super::*;
use lab_store::billing::{BillingAdmission, VerifiedBillingCommand};

const ROUTE: &str = "openrouter_inferencenet";

fn billing_command(f: &Fixture, id: &str, kind: &str, billing_id: &str) -> Envelope {
    let payload = if kind == "provider.billing_accept" {
        json!({"billing_id":billing_id,"collection_id":"collection"})
    } else {
        json!({"billing_id":billing_id,"execution_id":"e"})
    };
    command(
        &f.store,
        id,
        kind,
        payload,
        &[
            "provider_collection:collection",
            "execution:e",
            "attempt:a",
            "budget:b",
            &format!("provider_billing:{billing_id}"),
        ],
    )
}
fn proof(f: &Fixture, command: &Envelope) -> Result<VerifiedBillingCommand, LabError> {
    match f.store.billing_admission(command)? {
        BillingAdmission::Pending(snapshot) => snapshot.verify(),
        _ => panic!("new billing proof expected"),
    }
}
fn accept(f: &mut Fixture) -> Receipt {
    let cmd = billing_command(f, "bill", "provider.billing_accept", "bill");
    let verified = proof(f, &cmd).unwrap();
    f.store.execute_billing(verified).unwrap()
}
fn settle(f: &mut Fixture) -> Result<Receipt, LabError> {
    let cmd = billing_command(f, "settle", "execution.settle_provider", "bill");
    let verified = proof(f, &cmd)?;
    f.store.execute_billing(verified)
}
fn charged_report(
    invocation: &ProviderInvocation,
    token: &str,
    outcome: &str,
    defect: &str,
) -> ProviderReport {
    let route = invocation.instrument.as_ref().unwrap().route.as_str();
    let mut report = fixture_report(invocation, route, "completed");
    report.account_reference = invocation
        .instrument
        .as_ref()
        .unwrap()
        .account_reference
        .clone();
    let mut raw: Value = serde_json::from_slice(&report.transport.body).unwrap();
    raw["id"] = json!("charge-generated");
    raw["usage"] = json!({});
    if route == ROUTE && outcome != "completed" {
        raw["choices"] = json!([{"index":0,"finish_reason":if outcome=="refused" {"content_filter"} else {"length"},
            "message":{"role":"assistant","content":"Complete retained generated response"}}]);
        if outcome == "uncertain" {
            raw["choices"][0]["message"]["role"] = json!("unsupported-role");
        }
    }
    match defect {
        "provider" => raw["provider"] = json!("OtherProvider"),
        "model" => raw["model"] = json!("other-model"),
        "currency" => raw["currency"] = json!("EUR"),
        "usage_currency" => raw["usage"] = json!({"currency":"EUR"}),
        "id" => raw["id"] = json!("invalid id"),
        _ => {}
    }
    let usage = if defect == "missing" {
        "{}".to_owned()
    } else if defect == "duplicate" {
        format!("{{\"cost\":{token},\"cost\":{token}}}")
    } else if defect == "usage_currency" {
        format!("{{\"cost\":{token},\"currency\":\"EUR\"}}")
    } else {
        format!("{{\"cost\":{token}}}")
    };
    let usage_before = serde_json::to_string(&raw["usage"]).unwrap();
    let body = serde_json::to_string(&raw).unwrap().replace(
        &format!("\"usage\":{usage_before}"),
        &format!("\"usage\":{usage}"),
    );
    report.transport.body = body.into_bytes();
    report.transport.headers = BTreeMap::from([("request-id".into(), "charge-generated".into())]);
    if defect == "different_transport_id" {
        report
            .transport
            .headers
            .insert("request-id".into(), "transport-generated".into());
    }
    if defect == "http" {
        report.transport.status = 429;
    }
    let mut normalized: Value = serde_json::from_slice(&report.normalized_report).unwrap();
    normalized["provider_request_id"] = if defect == "normalized_id" {
        json!("different-id")
    } else if defect == "different_transport_id" {
        json!("transport-generated")
    } else if defect == "missing_normalized_id" {
        Value::Null
    } else {
        raw["id"].clone()
    };
    normalized["response_sha256"] = json!(sagrada_lab::sha256(&report.transport.body));
    normalized["response_status"] = json!(report.transport.status);
    normalized["usage"] = json!({}); // Not a monetary authority; the verifier uses the raw lexeme.
    if outcome != "completed" || defect == "http" {
        let actual_outcome = if defect == "http" {
            "uncertain"
        } else {
            outcome
        };
        normalized["outcome"] = json!(actual_outcome);
        normalized["tool_calls"] = json!([]);
        if actual_outcome == "uncertain" {
            // Production normalizer retains an already extracted response id
            // when a later unsupported message is encountered.
            normalized["returned_model"] = Value::Null;
            normalized["finish_reason"] = Value::Null;
            normalized["text"] = json!("");
            normalized["error_code"] = json!("unsupported_or_malformed_message");
            normalized["continuation_sha256"] = Value::Null;
            report.private_continuation = None;
        } else {
            let message = &raw["choices"][0]["message"];
            let continuation = serde_json::to_vec(message).unwrap();
            normalized["finish_reason"] = raw["choices"][0]["finish_reason"].clone();
            normalized["text"] = message["content"].clone();
            normalized["continuation_sha256"] = json!(sagrada_lab::sha256(&continuation));
            report.private_continuation = Some(continuation);
        }
    }
    report.normalized_report = serde_json::to_vec(&normalized).unwrap();
    report
}
fn collected(root: &Path, token: &str, outcome: &str, defect: &str) -> Fixture {
    let route = if defect == "fable" {
        "anthropic_direct"
    } else {
        ROUTE
    };
    let profile = if defect == "fixture" {
        "bridge"
    } else {
        "live_contract"
    };
    let mut f = Fixture::new(root, route, profile, "investigator");
    let permit = start(&mut f);
    let completion = permit
        .invoke_provider(|invocation| Ok(charged_report(&invocation, token, outcome, defect)))
        .unwrap();
    collect(&mut f, completion);
    f
}

#[test]
fn original_raw_decimal_acceptance_then_settlement_preserves_receipts_and_replays() {
    for outcome in ["completed", "refused", "incomplete"] {
        let root = tempfile::tempdir().unwrap();
        let mut f = collected(root.path(), "1.20e-8", outcome, "");
        let collection = f
            .store
            .entity("provider_collection:collection")
            .unwrap()
            .unwrap();
        let investigator = f
            .store
            .entity("investigator_session:agent")
            .unwrap()
            .unwrap();
        let result = accept(&mut f);
        assert_eq!(result.outcome["amount_nano_usd"], 12);
        assert_held(&f);
        let bill = f.store.entity("provider_billing:bill").unwrap().unwrap();
        assert_eq!(bill.data["evidence"]["charge_lexeme"], "1.20e-8");
        let receipt_sha = bill.data["evidence"]["receipt_sha256"].as_str().unwrap();
        assert!(f.store.require_public_artifact(receipt_sha).is_err());
        assert!(f.store.artifacts().read(receipt_sha).is_err());
        let settled = settle(&mut f).unwrap();
        assert_eq!(settled.outcome["settled_spend_nano_usd"], 12);
        let progress = f.store.episode_progress("s", "i", None).unwrap();
        let projected = &progress["executions"]["items"][0];
        assert_eq!(projected["reservation_nano_usd"], "100");
        assert_eq!(projected["effective_hold_nano_usd"], "0");
        assert_eq!(projected["settled_spend_nano_usd"], "12");
        assert_eq!(projected["attempts"][0]["known_cost_nano_usd"], "12");
        assert_eq!(projected["attempts"][0]["settled"], true);
        let budget = f.store.entity("budget:b").unwrap().unwrap();
        assert_eq!(budget.data["totals"]["reserved_nano_usd"], "0");
        assert_eq!(budget.data["totals"]["spent_nano_usd"], "12");
        assert_eq!(
            f.store
                .entity("provider_collection:collection")
                .unwrap()
                .unwrap(),
            collection
        );
        assert_eq!(
            f.store
                .entity("investigator_session:agent")
                .unwrap()
                .unwrap(),
            investigator
        );
        let alias = billing_command(&f, "bill-alias", "provider.billing_accept", "alias");
        let before = f.store.info().unwrap();
        let alias_proof = proof(&f, &alias).unwrap();
        let reused = f.store.execute_billing(alias_proof).unwrap();
        assert_eq!(reused.outcome["billing_id"], "bill");
        assert_eq!(reused.outcome["reused"], true);
        assert!(f.store.entity("provider_billing:alias").unwrap().is_none());
        assert_eq!(f.store.entity("budget:b").unwrap().unwrap(), budget);
        assert_eq!(f.store.info().unwrap().sequence, before.sequence + 1);
        assert_eq!(
            match f.store.billing_admission(&alias).unwrap() {
                BillingAdmission::Retained(r) => r,
                _ => panic!("retained"),
            },
            reused
        );
        f.store.verify().unwrap();
        let info = f.store.info().unwrap();
        drop(f.store);
        f.store = Store::open(&root.path().join("lab.db"), GENERATION).unwrap();
        assert_eq!(f.store.info().unwrap(), info);
    }
}

#[test]
fn zero_is_explicit_and_uncertain_charge_never_releases_capacity_or_hold() {
    for outcome in ["completed", "uncertain"] {
        let root = tempfile::tempdir().unwrap();
        let mut f = collected(root.path(), "0", outcome, "");
        let capacity = f
            .store
            .entity("resource_capacity:investigator")
            .unwrap()
            .unwrap();
        let attempt = f.store.entity("attempt:a").unwrap().unwrap();
        accept(&mut f);
        assert_held(&f);
        assert_eq!(
            f.store
                .entity("resource_capacity:investigator")
                .unwrap()
                .unwrap(),
            capacity
        );
        assert_eq!(f.store.entity("attempt:a").unwrap().unwrap(), attempt);
        if outcome == "uncertain" {
            assert!(settle(&mut f).is_err());
            assert_held(&f);
        } else {
            assert_eq!(settle(&mut f).unwrap().outcome["settled_spend_nano_usd"], 0);
        }
        f.store.verify().unwrap();
    }
}

#[test]
fn unsupported_or_ambiguous_charge_never_creates_billing_or_drops_hold() {
    for (token, defect) in [
        ("0", "missing"),
        ("0", "duplicate"),
        ("0", "currency"),
        ("0", "usage_currency"),
        ("0", "provider"),
        ("0", "model"),
        ("0", "id"),
        ("0", "normalized_id"),
        ("0", "missing_normalized_id"),
        ("0", "fixture"),
        ("0", "fable"),
        ("0", "http"),
        ("true", ""),
        ("\"0\"", ""),
        ("-0", ""),
        ("0.0000000001", ""),
        ("1e-1000", ""),
        ("1e1001", ""),
    ] {
        let root = tempfile::tempdir().unwrap();
        let f = collected(root.path(), token, "completed", defect);
        let cmd = billing_command(&f, "bill", "provider.billing_accept", "bill");
        let before = f.store.info().unwrap();
        assert!(proof(&f, &cmd).is_err(), "{token}/{defect}");
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f.store.entity("provider_billing:bill").unwrap().is_none());
        assert_held(&f);
    }
}

#[test]
fn verified_snapshot_cannot_cross_later_cost_and_higher_liability_cannot_settle() {
    let root = tempfile::tempdir().unwrap();
    let mut f = collected(root.path(), "0.000000012", "completed", "");
    let cmd = billing_command(&f, "bill", "provider.billing_accept", "bill");
    assert!(f.store.execute(&cmd).is_err());
    let verified = proof(&f, &cmd).unwrap();
    observe_provider_cost(&mut f, "higher-cost", 150);
    let before = f.store.info().unwrap();
    assert!(f.store.execute_billing(verified).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    accept(&mut f);
    assert_eq!(
        f.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "150"
    );
    assert!(settle(&mut f).is_err());
    f.store.verify().unwrap();
}

#[test]
fn published_billing_proof_cannot_cross_a_new_execution_conflict() {
    let root = tempfile::tempdir().unwrap();
    let mut f = collected(root.path(), "1e-8", "completed", "");
    let bill = billing_command(&f, "bill", "provider.billing_accept", "bill");
    let verified = proof(&f, &bill).unwrap();
    let hash = f
        .store
        .artifacts()
        .put(b"Generated conflicting acknowledgement reference")
        .unwrap()
        .sha256;
    let conflict = command(
        &f.store,
        "conflict",
        "execution.conflict",
        json!({"execution_id":"e","conflict_id":"conflict","artifact_sha256":hash}),
        &["execution:e", "execution_conflict:conflict"],
    );
    execute(&mut f.store, &conflict);
    let before = f.store.info().unwrap();
    assert!(f.store.execute_billing(verified).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.entity("provider_billing:bill").unwrap().is_none());
    // A fresh liability observation remains useful; it cannot clear the conflict.
    accept(&mut f);
    assert!(settle(&mut f).is_err());
    assert_eq!(
        f.store.entity("execution:e").unwrap().unwrap().data["hard_conflict"],
        true
    );
    assert_held(&f);
    f.store.verify().unwrap();
}

#[test]
fn accepting_overrun_is_not_blocked_by_budget_and_pause_revocation_do_not_discard_cost() {
    let root = tempfile::tempdir().unwrap();
    let mut f = collected(root.path(), "0.000002", "completed", "");
    ordinary(
        &mut f.store,
        "pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    let source = f.source.clone();
    grant(&mut f.store, "source", &source, false);
    accept(&mut f);
    let budget = f.store.entity("budget:b").unwrap().unwrap();
    assert_eq!(budget.data["totals"]["reserved_nano_usd"], "2000");
    assert_eq!(budget.data["totals"]["spent_nano_usd"], "0");
    assert_eq!(
        settle(&mut f).unwrap().outcome["settled_spend_nano_usd"],
        2000
    );
    f.store.verify().unwrap();
}

#[test]
fn corrupt_private_charge_receipt_blocks_restart_without_repair() {
    let root = tempfile::tempdir().unwrap();
    let mut f = collected(root.path(), "1e-8", "completed", "");
    accept(&mut f);
    let bill = f.store.entity("provider_billing:bill").unwrap().unwrap();
    let digest = bill.data["evidence"]["receipt_sha256"].as_str().unwrap();
    let artifact = root.path().join("lab.db.provider-private").join(digest);
    drop(f.store);
    std::fs::write(&artifact, b"corrupt").unwrap();
    assert!(Store::open(&root.path().join("lab.db"), GENERATION).is_err());
    assert_eq!(std::fs::read(artifact).unwrap(), b"corrupt");
}

#[test]
fn transport_request_identity_and_generation_charge_identity_remain_distinct() {
    let root = tempfile::tempdir().unwrap();
    let mut f = collected(root.path(), "1e-8", "completed", "different_transport_id");
    accept(&mut f);
    let bill = f.store.entity("provider_billing:bill").unwrap().unwrap();
    assert_eq!(
        bill.data["evidence"]["provider_request_id"],
        "charge-generated"
    );
    assert_eq!(
        settle(&mut f).unwrap().outcome["settled_spend_nano_usd"],
        10
    );
    f.store.verify().unwrap();
}

#[test]
fn two_prepared_billing_aliases_reuse_one_charge_without_stale_budget_help() {
    let root = tempfile::tempdir().unwrap();
    let mut f = collected(root.path(), "1.2e-8", "completed", "");
    observe_provider_cost(&mut f, "prior-equal-observation", 12);
    let first = billing_command(&f, "first-bill", "provider.billing_accept", "first");
    let second = billing_command(&f, "second-bill", "provider.billing_accept", "second");
    let first_proof = proof(&f, &first).unwrap();
    let second_proof = proof(&f, &second).unwrap();
    let budget = f.store.entity("budget:b").unwrap().unwrap();
    let execution = f.store.entity("execution:e").unwrap().unwrap();
    f.store.execute_billing(first_proof).unwrap();
    assert_eq!(f.store.entity("budget:b").unwrap().unwrap(), budget);
    assert_eq!(f.store.entity("execution:e").unwrap().unwrap(), execution);
    let reused = f.store.execute_billing(second_proof).unwrap();
    assert_eq!(reused.outcome["billing_id"], "first");
    assert_eq!(reused.outcome["reused"], true);
    assert!(f.store.entity("provider_billing:second").unwrap().is_none());
    assert_eq!(f.store.entity("budget:b").unwrap().unwrap(), budget);
    assert_eq!(f.store.entity("execution:e").unwrap().unwrap(), execution);
    f.store.verify().unwrap();
}

#[cfg(feature="activation-test-fixtures")]
#[test]
fn serial_kimi_admission_requires_attributable_settlement_and_matching_key_usage() {
    let dir=tempfile::tempdir().unwrap();
    let account="generated-alpha-account";
    let mut f=Fixture::new(dir.path(),ROUTE,"live_contract","investigator");
    assert!(f.store.fixture_kimi_reservation_available(account).is_err());
    f.store.fixture_kimi_reservation_available("independent-account").unwrap();
    f.store.fixture_kimi_serial_balance(account,0).unwrap();
    let permit=start(&mut f);
    assert!(f.store.fixture_kimi_serial_balance(account,0).is_err());
    f.store.fixture_kimi_serial_balance("independent-account",0).unwrap();
    let completion=permit.invoke_provider(|i|Ok(charged_report(&i,"0.000000025","completed",""))).unwrap();
    collect(&mut f,completion);
    assert!(f.store.fixture_kimi_serial_balance(account,25).is_err());
    accept(&mut f);
    assert!(f.store.fixture_kimi_serial_balance(account,25).is_err());
    settle(&mut f).unwrap();
    f.store.fixture_kimi_serial_balance(account,25).unwrap();
    f.store.fixture_kimi_reservation_available(account).unwrap();
    assert!(f.store.fixture_kimi_serial_balance(account,0).is_err());
    assert!(f.store.fixture_kimi_serial_balance(account,26).is_err());
    f.store.fixture_kimi_serial_balance("independent-account",0).unwrap();

    let other=tempfile::tempdir().unwrap();
    let mut uncertain=collected(other.path(),"0","uncertain","");
    accept(&mut uncertain);
    assert!(settle(&mut uncertain).is_err());
    assert!(uncertain.store.fixture_kimi_serial_balance(account,0).is_err());
}

#[cfg(feature="activation-test-fixtures")]
#[test]
fn serial_kimi_zero_charge_still_needs_an_account_read_after_settlement() {
    let root=tempfile::tempdir().unwrap();
    let mut f=collected(root.path(),"0","completed","");
    accept(&mut f);
    let account="generated-alpha-account";
    let before=f.store.info().unwrap();
    settle(&mut f).unwrap();
    f.store.fixture_kimi_serial_balance(account,0).unwrap();
    assert!(f.store.fixture_kimi_meter_order(account,&before.generation,before.sequence,&before.head).is_err());
    f.store.fixture_kimi_meter_order("other-account",&before.generation,before.sequence,&before.head).unwrap();
    let after=f.store.info().unwrap();
    f.store.fixture_kimi_meter_order(account,&after.generation,after.sequence,&after.head).unwrap();
    assert!(f.store.fixture_kimi_meter_order(account,"different",after.sequence,&after.head).is_err());
    assert!(f.store.fixture_kimi_meter_order(account,&after.generation,after.sequence,&before.head).is_err());
    assert!(f.store.fixture_kimi_meter_order(account,&after.generation,after.sequence+1,&after.head).is_err());
}
