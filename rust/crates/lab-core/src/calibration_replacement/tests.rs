use super::*;
use std::collections::BTreeMap;
const SPEC: &[u8] = include_bytes!("../../tests/fixtures/calibration_cpu/specification.json");
const INSTRUMENT: &[u8] = include_bytes!("../../tests/fixtures/calibration_cpu/instrument.json");
const REQUEST: &[u8] = include_bytes!("../../tests/fixtures/calibration_cpu/request.json");
fn sha(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn pair() -> (Selection, Ticket, Ticket) {
    let previous = Ticket {
        decision_sha256: sha(b"first authority"),
        generation: "generation".into(),
        investigation_id: "investigation".into(),
        plan_sha256: sha(b"plan"),
        budget_id: "budget".into(),
        scope_id: "scope".into(),
        execution_id: "exec_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        attempt_id: "attempt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        worker_id: "worker".into(),
        specification_sha256: sha(SPEC),
        instrument_sha256: sha(INSTRUMENT),
        request_sha256: sha(REQUEST),
        reservation_nano_usd: activation::CALIBRATION_RESERVATION_NANO_USD,
        unprovisioned_nano_usd: activation::CALIBRATION_RESERVATION_NANO_USD,
        prior_native_attempt: "other".into(),
        native_version_before_claim: 12,
        budget_version_before_submit: 48,
        imported_cpu_sha256: sha(b"archived occupancy"),
        policy_id: "first_policy".into(),
        policy_pointer_version: 9,
    };
    let head = sha(b"consumed");
    let original_ticket_sha256 = previous.digest().unwrap();
    let recovery = Ticket {
        attempt_id: attempt_id(&original_ticket_sha256, &head).unwrap(),
        native_version_before_claim: 14,
        budget_version_before_submit: 50,
        policy_id: "second_policy".into(),
        policy_pointer_version: 10,
        ..previous.clone()
    };
    (
        Selection {
            schema: SCHEMA.into(),
            original_ticket_sha256,
            replacement_ticket_sha256: recovery.digest().unwrap(),
            original_consumption_head: head,
            disposition_proof_sha256: sha(b"pretransport"),
            zero_charge_sha256: sha(b"charge"),
            decision_sha256: sha(b"conditional permission"),
            predecessor: None,
        },
        previous,
        recovery,
    )
}
struct Rows(BTreeMap<String, crate::Entity>);

#[test]
fn chained_recovery_keeps_initial_science_and_binds_the_paid_predecessor() {
    let (first,science,paid)=pair();
    let head=sha(b"paid predecessor expired");
    let conditional=Ticket{
        attempt_id:chained_attempt_id(&science.digest().unwrap(),&paid.digest().unwrap(),&head).unwrap(),
        native_version_before_claim:paid.native_version_before_claim+1,
        budget_version_before_submit:paid.budget_version_before_submit+1,
        policy_pointer_version:paid.policy_pointer_version+1, policy_id:"third_policy".into(), ..paid.clone()
    };
    let mut s=Selection{schema:"catechism-calibration-replacement/2".into(), decision_sha256:sha(b"new decision"),
        predecessor:Some(Predecessor{ticket:paid.clone(),consumption_head:head.clone()}),replacement_ticket_sha256:conditional.digest().unwrap(),
        disposition_proof_sha256:sha(b"precreate proof"),zero_charge_sha256:sha(b"second zero"),..first.clone()};
    let v1=serde_json::to_value(&first).unwrap();
    assert!(v1.get("predecessor").is_none());
    assert!(s.verify_inputs(&science,&conditional,SPEC,INSTRUMENT,REQUEST).is_ok());
    let submit=s.prepare(&science,&conditional,&sha(b"current")).unwrap();
    assert_eq!(submit.payload["original_attempt_id"],science.attempt_id);
    assert_eq!(submit.payload["predecessor_attempt_id"],paid.attempt_id);
    assert!(s.verify_inputs(&paid,&conditional,SPEC,INSTRUMENT,REQUEST).is_err());
    assert!(proved(&Rows(BTreeMap::new()),&s,&science).is_err());
    s.predecessor.as_mut().unwrap().consumption_head=sha(b"different receipt");
    assert!(s.check_tickets(&science,&conditional).is_err());
    s.schema=SCHEMA.into(); assert!(s.check_tickets(&science,&conditional).is_err());
}
impl StateReader for Rows {
    fn entity(&self, key: &str) -> Result<Option<crate::Entity>, LabError> {
        Ok(self.0.get(key).cloned())
    }
}

#[test]
fn immutable_science_distinct_attempt_and_no_public_authorizer() {
    let (s, old, new) = pair();
    s.verify_inputs(&old, &new, SPEC, INSTRUMENT, REQUEST)
        .unwrap();
    assert!(
        crate::catechism_calibration::verify_ticket_inputs(&new, SPEC, INSTRUMENT, REQUEST)
            .is_err()
    );
    let c = s.prepare(&old, &new, &sha(b"current ledger")).unwrap();
    crate::validate_envelope(&c).unwrap();
    assert!(crate::decide(&c, &Rows(BTreeMap::new())).is_err());
    assert_ne!(
        c.command_id,
        old.prepare(crate::calibration_admission::Stage::Submit, BTreeMap::new())
            .unwrap()
            .command_id
    );
    let mut changed = new.clone();
    changed.request_sha256 = sha(b"other");
    let forged = Selection {
        replacement_ticket_sha256: changed.digest().unwrap(),
        ..s.clone()
    };
    assert!(forged
        .verify_inputs(&old, &changed, SPEC, INSTRUMENT, REQUEST)
        .is_err());
    let mut changed = new;
    changed.attempt_id = old.attempt_id.clone();
    let forged = Selection {
        replacement_ticket_sha256: changed.digest().unwrap(),
        ..s
    };
    assert!(forged.check_tickets(&old, &changed).is_err());
}

#[test]
fn affirmative_owned_terminal_and_zero_liability_both_required() {
    let (s, old, _) = pair();
    let mut rows = Rows(BTreeMap::new());
    assert!(proved(&rows, &s, &old).is_err());
    let command_id =
        calibration_disposition::command_id(calibration_disposition::COMMAND, &old.attempt_id)
            .unwrap();
    let mut d = calibration_disposition::Disposition {
        attempt_id: old.attempt_id.clone(),
        execution_id: old.execution_id.clone(),
        worker_id: old.worker_id.clone(),
        command_id,
        proof_sha256: s.disposition_proof_sha256.clone(),
        ticket_sha256: s.original_ticket_sha256.clone(),
        consumption_command_id: format!("calibration-{}-start", s.original_ticket_sha256),
        consumption_head: s.original_consumption_head.clone(),
        consumption_sequence: 91,
        capacity_released: true,
        cost_settled: false,
        zero_charge_sha256: None,
    };
    let mut row = crate::created(
        calibration_disposition::KIND,
        &old.attempt_id,
        crate::to_value(&d).unwrap(),
    );
    rows.0.insert(row.key.clone(), row.clone());
    assert!(proved(&rows, &s, &old).is_err());
    d.cost_settled = true;
    d.zero_charge_sha256 = Some(s.zero_charge_sha256.clone());
    row.version = 2;
    row.data = crate::to_value(&d).unwrap();
    rows.0.insert(row.key.clone(), row.clone());
    assert_eq!(proved(&rows, &s, &old).unwrap().consumption_sequence, 91);
    for field in [
        "proof_sha256",
        "consumption_head",
        "zero_charge_sha256",
        "ticket_sha256",
    ] {
        let mut other = row.clone();
        other.data[field] = json!(sha(b"different"));
        rows.0.insert(other.key.clone(), other);
        assert!(proved(&rows, &s, &old).is_err(), "{field}");
    }
}
