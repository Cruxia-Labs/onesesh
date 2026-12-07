use super::*;
use crate::{exposure, handoff, Entity};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone)]
struct Ledger {
    selected: FundingBasis,
    rows: BTreeMap<String, Entity>,
}
impl StateReader for Ledger {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        Ok(self.rows.get(key).cloned())
    }
    fn calibration_funding(&self) -> Option<&FundingBasis> {
        Some(&self.selected)
    }
}
fn pin(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
fn hash(v: &Value) -> String {
    format!(
        "{:x}",
        Sha256::digest(crate::canonical_record_bytes(v).unwrap())
    )
}
fn ledger() -> Ledger {
    let p = pin("fixture-source");
    let authority =
        json!({"ceiling_nano_usd":10_000_000_000_i64, "released_nano_usd":5_000_000_000_i64});
    let totals = json!({"reserved_nano_usd":"2000000000","nominal_reservation_nano_usd":"2000000000","spent_nano_usd":"100000000"});
    let hd = json!({"schema_version":1,"profile":handoff::PROFILE,"source_authority_sha256":p,
        "source_original_sha256":p,"source_export_sha256":p,"source_audit_sha256":p,"source_logical_sha256":p,"source_schema_sha256":p,
        "source_head":p,"source_codec":"test","source_sequence":1,"target_generation":"gen","target_store_identity_sha256":p,
        "target_release_sha256":p,"budget_id":"alpha","reconciliation_owner":"test-owner","verifier_sha256":p,
        "authority_receipt_sha256":null,"fence_receipt_sha256":null});
    let hi = hash(&hd);
    let ap = format!("authority_activation_current:{hi}");
    let doc: activation::ActivationDocument = serde_json::from_value(json!({"schema_version":8,"profile":activation::CALIBRATION_PROFILE,
        "provenance_profile":"fixed_linux_retirement_v1","handoff_id":hi,"source_authority_sha256":p,
        "target_generation":"gen","target_store_identity_sha256":p,"target_release_sha256":p,"budget_id":"alpha",
        "retirement_plan_sha256":p,"retirement_receipt_sha256":p,"retirement_completion_sha256":p,"capture_manifest_sha256":p,
        "custody_index_sha256":p,"obligation_mapping_sha256":p,"enrollment_sha256":p,"verifier_sha256":p,"capabilities":[{
        "kind":"catechism_calibration","capability_id":activation::CALIBRATION_CAPABILITY,"scope_id":"scope","execution_id":"job",
        "attempt_id":"try","worker_id":"worker","specification_sha256":p,"instrument_sha256":p,"request_sha256":p,"target_enrollment_sha256":p}]})).unwrap();
    let ai = activation::document_id(&doc).unwrap();
    let activation = activation::ActivationData {
        activation_id: ai.clone(),
        document: doc,
        origin_sha256: pin("private-original"),
        fence: activation::FenceBinding {
            retirement_plan_sha256: p.clone(),
            source_fence_fingerprint_sha256: p.clone(),
            boot_id: "boot".into(),
            target_generation: "gen".into(),
            target_release_sha256: p.clone(),
        },
    };
    let policy: operating_policy::Document = serde_json::from_value(json!({"schema_version":1,"profile":operating_policy::PROFILE,
        "policy_id":"study","generation":"gen","activation_sha256":ai,"release_sha256":p,
        "host_enrollment_sha256":p,"authority_reference_sha256":p,"budget_id":"alpha","capabilities":[activation::CALIBRATION_CAPABILITY],
        "maximum_investigators":2,"maximum_cpu_jobs":2,"maximum_gpu_jobs":0})).unwrap();
    let imported = json!({"active_obligation_ids":[p],"handoff_id":hi,"resource_class":"cpu"});
    let ticket:Ticket=serde_json::from_value(json!({"decision_sha256":p,"generation":"gen","investigation_id":"i",
        "plan_sha256":p,"budget_id":"alpha","scope_id":"scope","execution_id":"job","attempt_id":"try","worker_id":"worker",
        "specification_sha256":p,"instrument_sha256":p,"request_sha256":p,"unprovisioned_nano_usd":2_290_100_000_i64,
        "reservation_nano_usd":activation::CALIBRATION_RESERVATION_NANO_USD,"prior_native_attempt":"held",
        "native_version_before_claim":2,"budget_version_before_submit":4,"imported_cpu_sha256":hash(&imported),
        "policy_id":"study","policy_pointer_version":7})).unwrap();
    let scope = Envelope {
        schema_version: 2,
        command_id: "fixed-scope".into(),
        expected_head: None,
        preconditions: BTreeMap::from([(ap.clone(), 8), ("budget:alpha".into(), 4)]),
        command_type: "execution.scope_admit".into(),
        payload: json!({"scope_id":"scope","scope_sha256":p,"investigation_id":"i"}),
    };
    let selected =
        FundingBasis::from_retained(ticket, scope, policy.clone(), &activation, &p, 50, 100)
            .unwrap();
    let mut rows = BTreeMap::new();
    let mut add = |key: String, version, data| {
        rows.insert(
            key.clone(),
            Entity {
                kind: key.split(':').next().unwrap().into(),
                key,
                version,
                data,
            },
        );
    };
    let pointer = json!({"handoff_id":hi,"source_authority_sha256":p,"budget_id":"alpha","target_generation":"gen"});
    add(handoff::CURRENT_KEY.into(), 1, pointer.clone());
    add(format!("authority_source:{p}"), 1, pointer);
    add(
        format!("authority_handoff:{hi}"),
        1,
        json!({"handoff_id":hi,"document":hd,"opening_totals":totals,
        "authority":authority,"imported_execution_ids":[],"restrictions_id":hi,"private_objects":[]}),
    );
    add(
        ap,
        8,
        json!({"handoff_id":hi,"activation_id":ai,"active":true}),
    );
    add(format!("authority_activation:{ai}"), 1, json!(activation));
    add(
        "operating_policy_current:active".into(),
        7,
        json!({"policy_id":"study"}),
    );
    add("operating_policy:study".into(), 1, json!(policy));
    add(
        "budget:alpha".into(),
        4,
        json!({"budget_id":"alpha","approval_sha256":p,"totals":totals,"authority":authority,
        "opening":{"handoff_id":hi,"source_authority_sha256":p,"snapshot_sha256":p}}),
    );
    add("imported_capacity:cpu".into(), 1, imported);
    add(
        "resource_capacity:cpu".into(),
        2,
        json!({"active_attempt_ids":["held"],"resource_class":"cpu"}),
    );
    add(
        "execution_scope:scope".into(),
        1,
        json!({"document":{"investigation_id":"i","plan_sha256":p,"budget_id":"alpha"}}),
    );
    Ledger { rows, selected }
}

#[test]
fn exact_scope_and_submit_obey_an_independent_half_open_window_and_preserve_holds() {
    let l = ledger();
    let scope = l.selected.scope.clone();
    let before = l.rows.clone();
    let window = exposure::new_work_window(&l, &scope).unwrap().unwrap();
    assert_eq!(window.valid_until_unix_seconds(), 100);
    for (instant, valid) in [(49, false), (50, true), (99, true), (100, false)] {
        assert_eq!(exposure::check_time(&window, instant).is_ok(), valid);
    }
    let mut versions = scope.preconditions.clone();
    versions.extend([
        ("resource_capacity:cpu".into(), 2),
        ("imported_capacity:cpu".into(), 1),
        ("operating_policy_current:active".into(), 7),
        ("execution_scope:scope".into(), 1),
        ("execution:job".into(), 0),
        ("attempt:try".into(), 0),
    ]);
    let submit = l.selected.ticket.prepare(Stage::Submit, versions).unwrap();
    assert_eq!(
        exposure::new_work_window(&l, &submit).unwrap(),
        Some(window)
    );
    assert_eq!(before, l.rows);
}
#[test]
fn financial_selection_checks_current_authority_and_never_pays_for_another_job() {
    let mut l = ledger();
    let scope = l.selected.scope.clone();
    let key = scope
        .preconditions
        .keys()
        .find(|k| k.starts_with("authority_activation_current:"))
        .unwrap()
        .clone();
    let mut modified = scope.clone();
    modified.payload["scope_id"] = json!("another");
    assert!(exposure::new_work_window(&l, &modified).is_err());
    modified.command_id = "another-scope".into();
    assert!(!l.selected.names(&modified));
    l.rows.get_mut(&key).unwrap().version += 1;
    assert!(exposure::new_work_window(&l, &scope).is_err());
    l.rows.get_mut(&key).unwrap().version -= 1;
    l.rows
        .get_mut("operating_policy_current:active")
        .unwrap()
        .version += 1;
    assert!(exposure::new_work_window(&l, &scope).is_err());
    l.rows
        .get_mut("operating_policy_current:active")
        .unwrap()
        .version -= 1;
    let a = format!(
        "authority_activation:{}",
        l.selected.policy.activation_sha256
    );
    l.rows.get_mut(&a).unwrap().data["origin_sha256"] = json!(pin("different-origin"));
    assert!(exposure::new_work_window(&l, &scope).is_err());
}
#[test]
fn decreased_headroom_or_a_released_prior_hold_cannot_admit_work() {
    let mut l = ledger();
    let scope = l.selected.scope.clone();
    let data = &mut l.rows.get_mut("budget:alpha").unwrap().data;
    data["totals"]["reserved_nano_usd"] = json!("3000000000");
    assert!(exposure::new_work_window(&l, &scope).is_err());
    let data = &mut l.rows.get_mut("budget:alpha").unwrap().data;
    data["totals"]["nominal_reservation_nano_usd"] = json!("0");
    data["totals"]["reserved_nano_usd"] = json!("0");
    assert!(exposure::new_work_window(&l, &scope).is_err());
}

#[test]
fn claimed_and_consumed_work_remain_bound_to_the_single_reservation_and_worker() {
    let mut l = ledger();
    let t = l.selected.ticket.clone();
    let paid = lab_accounting::Money::new(t.reservation_nano_usd).unwrap();
    let run =
        lab_accounting::new_first_execution(t.execution_id.clone(), t.attempt_id.clone(), paid)
            .unwrap();
    let b = l.rows.get_mut("budget:alpha").unwrap();
    b.version += 1;
    b.data["totals"]["nominal_reservation_nano_usd"] = json!("4290000000");
    b.data["totals"]["reserved_nano_usd"] = json!("4290000000");
    let attempt = json!({"attempt_id":"try","execution_id":"job","status":"queued","worker_id":null,"consumption_command_id":null});
    let data = json!({"execution_id":"job","investigation_id":"i","scope_id":"scope","scope_sha256":t.plan_sha256,
        "plan_sha256":t.plan_sha256,"budget_id":"alpha","specification_sha256":t.specification_sha256,
        "instrument_sha256":t.instrument_sha256,"request_sha256":t.request_sha256,"resource_class":"cpu",
        "reservation_nano_usd":paid,"first_attempt_id":"try","current_attempt_id":"try","first_collection_id":null,
        "hard_conflict":false,"replication_of":null,"grant_bindings":[],"ledger":run});
    l.rows.insert(
        "execution:job".into(),
        crate::created("execution", "job", data),
    );
    l.rows.insert(
        "attempt:try".into(),
        crate::created("attempt", "try", attempt),
    );
    let mut versions = l.selected.scope.preconditions.clone();
    versions.extend([
        ("budget:alpha".into(), 5),
        ("resource_capacity:cpu".into(), 2),
        ("imported_capacity:cpu".into(), 1),
        ("operating_policy_current:active".into(), 7),
        ("attempt:try".into(), 1),
    ]);
    let claim = t.prepare(Stage::Claim, versions.clone()).unwrap();
    assert!(matches!(
        exposure::new_work_window(&l, &claim).unwrap(),
        Some(AdmissionWindow::Calibration { .. })
    ));
    let a = l.rows.get_mut("attempt:try").unwrap();
    a.version = 2;
    a.data["status"] = json!("dispatching");
    a.data["worker_id"] = json!("worker");
    let c = l.rows.get_mut("resource_capacity:cpu").unwrap();
    c.version = 3;
    c.data["active_attempt_ids"] = json!(["held", "try"]);
    versions.insert("resource_capacity:cpu".into(), 3);
    versions.insert("attempt:try".into(), 2);
    let consume = t.prepare(Stage::ConsumeStart, versions).unwrap();
    assert!(matches!(
        exposure::new_work_window(&l, &consume).unwrap(),
        Some(AdmissionWindow::Calibration { .. })
    ));
    let before = l.rows.clone();
    let mut wrong = consume.clone();
    wrong.payload["worker_id"] = json!("other-worker");
    assert!(exposure::new_work_window(&l, &wrong).is_err());
    assert_eq!(l.rows, before);
    l.rows.get_mut("execution:job").unwrap().data["ledger"]["settled_spend_nano_usd"] = json!(1);
    assert!(exposure::new_work_window(&l, &consume).is_err());
}
