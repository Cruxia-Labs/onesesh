use super::*;
use lab_core::activation::{ActivationDocument, ActiveBinding, EffectBinding};
use serde_json::Value;
use std::collections::BTreeMap;

fn hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

struct Fixture {
    prior: Window,
    active: ActivationData,
    target: TargetEnrollment,
    admitted: AdmittedEffect,
    ticket: Ticket,
    claim: Envelope,
    consume: Envelope,
    receipt: Receipt,
    tip: StoreInfo,
}
impl Fixture {
    fn new(sample: &Value) -> Self {
        let prior: Window = serde_json::from_value(sample["window"].clone()).unwrap();
        let id = activation::CALIBRATION_CAPABILITY;
        let ticket = Ticket {
            decision_sha256: hash(1),
            generation: prior.generation.clone(),
            investigation_id: "i".into(),
            plan_sha256: hash(2),
            budget_id: "budget".into(),
            scope_id: "scope".into(),
            execution_id: "execution".into(),
            attempt_id: "attempt".into(),
            worker_id: "worker".into(),
            specification_sha256: hash(3),
            instrument_sha256: hash(4),
            request_sha256: hash(5),
            reservation_nano_usd: activation::CALIBRATION_RESERVATION_NANO_USD,
            unprovisioned_nano_usd: 3_000_000_000,
            prior_native_attempt: "old".into(),
            native_version_before_claim: 4,
            budget_version_before_submit: 5,
            imported_cpu_sha256: hash(8),
            policy_id: "policy".into(),
            policy_pointer_version: 3,
        };
        let target = serde_json::from_value(
            json!({"capability_id":id,"adapter_config":{"path":"/generated/cfg","sha256":hash(9)},
            "work_root":{"path":"/generated/work","device":1,"inode":4}}),
        )
        .unwrap();
        let target_id = target_sha256(&target).unwrap();
        let document = ActivationDocument {
            schema_version: 8,
            profile: activation::CALIBRATION_PROFILE.into(),
            provenance_profile: "fixed_linux_retirement_v1".into(),
            handoff_id: hash(10),
            source_authority_sha256: hash(11),
            target_generation: prior.generation.clone(),
            target_store_identity_sha256: hash(12),
            target_release_sha256: prior.original_fence.target_release_sha256.clone(),
            budget_id: ticket.budget_id.clone(),
            retirement_plan_sha256: prior.original_fence.retirement_plan_sha256.clone(),
            retirement_receipt_sha256: prior.retirement_receipt_sha256.clone(),
            retirement_completion_sha256: hash(13),
            capture_manifest_sha256: hash(14),
            custody_index_sha256: hash(15),
            obligation_mapping_sha256: hash(16),
            enrollment_sha256: hash(17),
            verifier_sha256: hash(18),
            capabilities: vec![Capability::CatechismCalibration {
                capability_id: id.into(),
                target_enrollment_sha256: target_id.clone(),
                scope_id: ticket.scope_id.clone(),
                execution_id: ticket.execution_id.clone(),
                attempt_id: ticket.attempt_id.clone(),
                worker_id: ticket.worker_id.clone(),
                specification_sha256: ticket.specification_sha256.clone(),
                instrument_sha256: ticket.instrument_sha256.clone(),
                request_sha256: ticket.request_sha256.clone(),
            }],
        };
        let active = ActivationData {
            activation_id: activation::document_id(&document).unwrap(),
            fence: prior.original_fence.clone(),
            document,
            origin_sha256: hash(19),
        };
        let admitted = AdmittedEffect {
            activation: ActiveBinding {
                handoff_id: active.document.handoff_id.clone(),
                activation_id: active.activation_id.clone(),
                current_version: 1,
                capability_id: id.into(),
                target_enrollment_sha256: target_id,
                source_fence_fingerprint_sha256: active
                    .fence
                    .source_fence_fingerprint_sha256
                    .clone(),
            },
            effect: EffectBinding {
                specification_sha256: ticket.specification_sha256.clone(),
                instrument_sha256: ticket.instrument_sha256.clone(),
                request_sha256: ticket.request_sha256.clone(),
                resource_class: ResourceClass::Cpu,
                reservation_nano_usd: lab_accounting::Money::new(ticket.reservation_nano_usd)
                    .unwrap(),
                effect: Effect::CatechismCalibration { request_bytes: 222 },
            },
            policy_selection: None,
        };
        let claim = ticket.prepare(Stage::Claim, BTreeMap::new()).unwrap();
        let consume = ticket
            .prepare(Stage::ConsumeStart, BTreeMap::new())
            .unwrap();
        let tip = StoreInfo {
            schema_version: crate::SCHEMA_VERSION,
            generation: prior.generation.clone(),
            sequence: 100,
            head: hash(21),
        };
        let receipt = Receipt {
            command_id: claim.command_id.clone(),
            request_hash: request_hash(&claim).unwrap(),
            sequence: 99,
            head: hash(20),
            outcome: json!({"attempt_id":ticket.attempt_id,"worker_id":ticket.worker_id,
            "status":"dispatching","external_outcome":"unresolved","dispatch_authorized":false,"calibration_ticket_sha256":ticket.digest().unwrap()}),
        };
        Self {
            prior,
            active,
            target,
            admitted,
            ticket,
            claim,
            consume,
            receipt,
            tip,
        }
    }
    fn context(&self) -> StartContext<'_> {
        StartContext {
            active: &self.active,
            admitted: &self.admitted,
            ticket: &self.ticket,
            target: &self.target,
            claim: &self.claim,
            receipt: &self.receipt,
            consume: &self.consume,
            tip: &self.tip,
        }
    }
}

struct Transcript {
    window: Vec<u8>,
    challenge: Vec<u8>,
    reading: Vec<u8>,
}
impl Transcript {
    fn from_values(w: &Value, mut c: Value, mut r: Value) -> Self {
        let window = fence::wire(w).unwrap();
        c["window_sha256"] = json!(sagrada_lab::sha256(&window));
        let challenge = fence::wire(&c).unwrap();
        r["challenge_sha256"] = json!(sagrada_lab::sha256(&challenge));
        Self {
            window,
            challenge,
            reading: fence::wire(&r).unwrap(),
        }
    }
    fn verify(&self, f: &Fixture) -> Result<ObservedInterval, LabError> {
        verify_records(
            &f.context(),
            &f.prior,
            &sagrada_lab::sha256(&self.window),
            &sagrada_lab::sha256(&self.challenge),
            Originals {
                window: &self.window,
                challenge: &self.challenge,
                observation: &self.reading,
            },
        )
    }
}
#[test]
fn calibration_source_observation_is_bound_to_command_tip_sender_claim_and_purpose() {
    let sample: Value = serde_json::from_str(include_str!(
        "../replacement_storage/cloud_fence_generated.json"
    ))
    .unwrap();
    let mut fixture = Fixture::new(&sample);
    let mut w = sample["window"].clone();
    w["schema"] = json!("catechism-calibration-source-window/1");
    w["activation_sha256"] = json!(fixture.active.activation_id);
    let mut c = sample["challenge"].clone();
    c["schema"] = json!("catechism-calibration-source-challenge/1");
    c["activation_sha256"] = w["activation_sha256"].clone();
    c["action_sha256"] = json!(fixture.context().action_sha256().unwrap());
    c["head"] = json!(fixture.tip.head);
    let mut r = sample["observation"].clone();
    r["schema"] = json!("catechism-calibration-source-observation/1");
    let transcript = Transcript::from_values(&w, c.clone(), r.clone());
    let interval = transcript.verify(&fixture).unwrap();
    let observed = r["observed_unix_seconds"].as_u64().unwrap();
    let expires = c["expires_unix_seconds"].as_u64().unwrap();
    assert!(interval.check_wall_time(observed - 1).is_err());
    interval.check_wall_time(observed).unwrap();
    assert!(interval.check_wall_time(expires).is_err());
    assert!(fence::verify_retained(
        &transcript.window,
        &transcript.challenge,
        &transcript.reading,
        c["action_sha256"].as_str().unwrap(),
        &fixture.tip.head
    )
    .is_err());
    for (field, value) in [
        ("window", "olmo-replacement-role-window/1"),
        ("challenge", "olmo-replacement-fence-challenge/1"),
        ("observation", "olmo-replacement-fence-observation/1"),
    ] {
        let (mut wrong_w, mut wrong_c, mut wrong_r) = (w.clone(), c.clone(), r.clone());
        let dst = match field {
            "window" => &mut wrong_w,
            "challenge" => &mut wrong_c,
            _ => &mut wrong_r,
        };
        dst["schema"] = json!(value);
        assert!(Transcript::from_values(&wrong_w, wrong_c, wrong_r)
            .verify(&fixture)
            .is_err());
    }
    let mut changed_reading = r.clone();
    changed_reading["resources"]["source_instance"]["state"] = json!("running");
    assert!(Transcript::from_values(&w, c.clone(), changed_reading)
        .verify(&fixture)
        .is_err());
    let original_head = std::mem::replace(&mut fixture.tip.head, hash(34));
    assert!(transcript.verify(&fixture).is_err());
    fixture.tip.head = original_head;
    let original_outcome = fixture.receipt.outcome.clone();
    fixture.receipt.outcome["worker_id"] = json!("other");
    assert!(transcript.verify(&fixture).is_err());
    fixture.receipt.outcome = original_outcome;
    fixture.receipt.head = hash(31);
    assert!(transcript.verify(&fixture).is_err());
    fixture.receipt.head = hash(20);
    fixture
        .consume
        .preconditions
        .insert("lab:control".into(), 7);
    assert!(transcript.verify(&fixture).is_err());
    fixture.consume.preconditions.clear();
    fixture.target.adapter_config.sha256 = hash(32);
    assert!(transcript.verify(&fixture).is_err());
    fixture.target.adapter_config.sha256 = hash(9);
    fixture.admitted.effect.effect = Effect::Olmo {
        role: lab_core::olmo::Role::Inspector,
        request_bytes: 222,
    };
    assert!(transcript.verify(&fixture).is_err());
}

#[test]
fn unused_calibration_release_keeps_its_interval_host_and_observer() {
    let sample: Value = serde_json::from_str(include_str!(
        "../replacement_storage/cloud_fence_generated.json"
    )).unwrap();
    let mut prior: Window = serde_json::from_value(sample["window"].clone()).unwrap();
    prior.schema = "catechism-calibration-source-window/1".into();
    let mut next = prior.clone();
    next.activation_sha256 = hash(48);
    next.release_sha256 = hash(49);
    use crate::activation::calibration_operating::check_interval;
    check_interval(&prior, &next).unwrap();
    let mut extended = next.clone();
    extended.valid_until_unix_seconds += 1;
    assert!(check_interval(&prior, &extended).is_err());
    let mut changed = next.clone();
    changed.observer_release_sha256 = hash(50);
    assert!(check_interval(&prior, &changed).is_err());
    let mut moved = next;
    moved.ebs_serial.push('1');
    assert!(check_interval(&prior, &moved).is_err());
}
