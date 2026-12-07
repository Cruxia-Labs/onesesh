use super::*;

const SPEC: &[u8] =
    include_bytes!("../../../../lab-core/tests/fixtures/calibration_cpu/specification.json");
const TOOL: &[u8] =
    include_bytes!("../../../../lab-core/tests/fixtures/calibration_cpu/instrument.json");
const REQUEST: &[u8] =
    include_bytes!("../../../../lab-core/tests/fixtures/calibration_cpu/request.json");
const WIRE: &[u8] = b"generated offline provider request";

fn fixture() -> (Value, Ticket, String) {
    let spec: Value = parse(SPEC).unwrap();
    let mut tool: Value = parse(TOOL).unwrap();
    let req: Value = parse(REQUEST).unwrap();
    tool["sandbox_create_sha256"] = json!(hash(WIRE));
    let t = Ticket {
        decision_sha256: "1".repeat(64),
        generation: "gen".into(),
        investigation_id: "investigation".into(),
        plan_sha256: "2".repeat(64),
        budget_id: "alpha".into(),
        scope_id: "scope".into(),
        execution_id: req["execution_id"].as_str().unwrap().into(),
        attempt_id: req["attempt_id"].as_str().unwrap().into(),
        worker_id: "calibration".into(),
        specification_sha256: hash(SPEC),
        instrument_sha256: hash(&record(&tool).unwrap()),
        request_sha256: hash(REQUEST),
        reservation_nano_usd: lab_core::catechism_calibration::RESERVATION,
        unprovisioned_nano_usd: 2_290_771_426,
        prior_native_attempt: "previous".into(),
        native_version_before_claim: 1,
        budget_version_before_submit: 1,
        imported_cpu_sha256: "3".repeat(64),
        policy_id: "policy".into(),
        policy_pointer_version: 1,
    };
    let ticket_pin = t.digest().unwrap();
    let policy = "4".repeat(64);
    let exe = "/opt/calibration/python";
    let selection = json!({"schema":"catechism-calibration-create-sender-selection/2",
        "expected_workspace_id":"ac-abc","expected_workspace_name":"generated",
        "expected_client_reference_sha256":"5".repeat(64),"rpc_sources":{
            "rust_modal_sandbox_rpc_v1.py":"6".repeat(64),"rust_modal_sandbox_sidecar_v1.py":"7".repeat(64),
            "rust_modal_sidecar_v1.py":"8".repeat(64),"modal_rpc.py":"9".repeat(64)},
        "ticket":{"authority_generation":t.generation,"execution_id":t.execution_id,"attempt_id":t.attempt_id,
            "worker_id":t.worker_id,"consumption_command_id":format!("calibration-{ticket_pin}-start"),
            "calibration_ticket_sha256":ticket_pin,"specification_sha256":t.specification_sha256,
            "instrument_sha256":t.instrument_sha256,"request_sha256":t.request_sha256},
        "policy_id":t.policy_id,"policy_intent_sha256":policy,"policy_version":1,"journal_device":2,"journal_inode":3});
    let pin = hash(&record(&selection).unwrap());
    (
        json!({"schema":"catechism-calibration-sender-service/1","socket_path":SOCKET,
        "journal_path":"/srv/research-lab-private/catechism/calibration","systemd":{
            "sidecar":{"executable":{"path":exe},"argv":[exe,"-I","-B","-m",MODULE,"3","4",pin]}
        },"selection":selection,"specification":spec,"instrument":tool,"request":req}),
        t,
        policy,
    )
}

#[test]
fn target_binds_service_argv_lower_selection_and_provider_bytes() {
    let (config, ticket, policy) = fixture();
    let raw = record(&config).unwrap();
    check_service(&raw, &hash(&raw), &ticket, &policy, WIRE).unwrap();
    assert!(check_service(&raw, &hash(&raw), &ticket, &policy, b"another request").is_err());
    assert!(check_service(&raw, &"1".repeat(64), &ticket, &policy, WIRE).is_err());
    let mut noncanonical = raw;
    noncanonical.push(b' ');
    assert!(check_service(&noncanonical, &hash(&noncanonical), &ticket, &policy, WIRE).is_err());
}

#[test]
fn replacement_target_binds_pinned_scientific_inputs_to_a_distinct_sender_attempt() {
    let (mut config, original, policy) = fixture();
    let old_pin = original.digest().unwrap();
    let head = "e".repeat(64);
    let mut successor = original.clone();
    successor.attempt_id = lab_core::calibration_replacement::attempt_id(&old_pin, &head).unwrap();
    successor.policy_id = "successor-policy".into();
    successor.policy_pointer_version += 1;
    successor.native_version_before_claim += 1;
    successor.budget_version_before_submit += 1;
    let pin = successor.digest().unwrap();
    let lower = &mut config["selection"];
    lower["schema"] = json!("catechism-calibration-create-sender-selection/3");
    lower["replacement"] = json!({"original_ticket":original,"selection":{
        "schema":"catechism-calibration-replacement/1","original_ticket_sha256":old_pin,
        "replacement_ticket_sha256":pin,"original_consumption_head":head,"decision_sha256":"a".repeat(64),
        "disposition_proof_sha256":"b".repeat(64),"zero_charge_sha256":"c".repeat(64)}});
    lower["ticket"]["attempt_id"] = json!(successor.attempt_id);
    lower["ticket"]["consumption_command_id"] = json!(format!("calibration-{pin}-start"));
    lower["ticket"]["calibration_ticket_sha256"] = json!(pin);
    lower["policy_id"] = json!(successor.policy_id);
    lower["policy_version"] = json!(successor.policy_pointer_version);
    let lower_pin = hash(&record(lower).unwrap());
    *config["systemd"]["sidecar"]["argv"].as_array_mut().unwrap().last_mut().unwrap() = json!(lower_pin);
    let raw = record(&config).unwrap();
    check_service(&raw, &hash(&raw), &successor, &policy, WIRE).unwrap();
    assert!(check_service(&raw, &hash(&raw), &original, &policy, WIRE).is_err());
    config["selection"]["replacement"]["selection"]["original_consumption_head"] = json!("9".repeat(64));
    let lower_pin = hash(&record(&config["selection"]).unwrap());
    *config["systemd"]["sidecar"]["argv"].as_array_mut().unwrap().last_mut().unwrap() = json!(lower_pin);
    let changed = record(&config).unwrap();
    assert!(check_service(&changed, &hash(&changed), &successor, &policy, WIRE).is_err());
}

#[test]
fn target_refuses_misbound_launch_scientific_inputs_and_ticket() {
    let (config, ticket, policy) = fixture();
    for (ptr, value) in [
        (
            "/systemd/sidecar/argv/4",
            json!("research_lab.olmo_probe_sender"),
        ),
        ("/systemd/sidecar/argv/7", json!("0".repeat(64))),
        ("/systemd/sidecar/argv/5", json!("5")),
        ("/socket_path", json!("/tmp/other.sock")),
        ("/journal_path", json!("/var/lib/../another")),
        ("/selection/ticket/worker_id", json!("other")),
        ("/selection/policy_version", json!(2)),
        ("/request/execution_id", json!("other")),
        ("/specification/sensor_seed", json!(100)),
    ] {
        let mut changed = config.clone();
        *changed.pointer_mut(ptr).unwrap() = value;
        // Re-pin the lower document even for altered tickets: a consistent
        // launch hash alone must not supersede the original scientific ticket.
        changed["systemd"]["sidecar"]["argv"][7] = if ptr == "/systemd/sidecar/argv/7" {
            json!("0".repeat(64))
        } else {
            json!(hash(&record(&changed["selection"]).unwrap()))
        };
        let raw = record(&changed).unwrap();
        assert!(
            check_service(&raw, &hash(&raw), &ticket, &policy, WIRE).is_err(),
            "{ptr}"
        );
    }
}

#[test]
fn policy_intent_materializes_actual_sender_enrollment_and_activation_without_hash_recursion() {
    use lab_core::{
        activation as ac, catechism_calibration::policy_intent_sha256, operating_policy as op,
    };
    let (mut config, ticket, _) = fixture();
    let cap = ac::CALIBRATION_CAPABILITY;
    let pin = |v: &str| hash(v.as_bytes());
    let mut policy:op::Document=serde_json::from_value(json!({"schema_version":1,"profile":op::PROFILE,
        "policy_id":ticket.policy_id,"generation":ticket.generation,"activation_sha256":"0".repeat(64),
        "host_enrollment_sha256":"0".repeat(64),"budget_id":ticket.budget_id,"release_sha256":pin("release"),
        "authority_reference_sha256":pin("source-authority"),"capabilities":[cap],"maximum_investigators":1,
        "maximum_cpu_jobs":1,"maximum_gpu_jobs":0})).unwrap();
    let intent = policy_intent_sha256(&policy).unwrap();
    config["selection"]["policy_intent_sha256"] = json!(intent);
    config["systemd"]["sidecar"]["argv"][7] = json!(hash(&record(&config["selection"]).unwrap()));
    let raw = record(&config).unwrap();
    let target: super::super::TargetEnrollment =
        serde_json::from_value(json!({"capability_id":cap,
        "adapter_config":{"path":"/etc/selected.json","sha256":hash(&raw)},
        "work_root":{"path":config["journal_path"],"device":2,"inode":3}}))
        .unwrap();
    let enrollment: super::super::Enrollment =
        serde_json::from_value(json!({"schema_version":1,"profile":"fixture",
        "handoff_id":pin("handoff"),"source_records_sha256":pin("source"),"targets":[target]}))
        .unwrap();
    policy.host_enrollment_sha256 = hash(&record(&enrollment).unwrap());
    let activation:ac::ActivationDocument=serde_json::from_value(json!({"schema_version":8,"profile":ac::CALIBRATION_PROFILE,
        "provenance_profile":"fixed_linux_retirement_v1","handoff_id":pin("handoff"),"source_authority_sha256":policy.authority_reference_sha256,
        "target_generation":ticket.generation,"target_store_identity_sha256":pin("store"),"target_release_sha256":policy.release_sha256,
        "budget_id":ticket.budget_id,"retirement_plan_sha256":pin("retirement"),"retirement_receipt_sha256":pin("receipt"),
        "retirement_completion_sha256":pin("completion"),"capture_manifest_sha256":pin("capture"),"custody_index_sha256":pin("custody"),
        "obligation_mapping_sha256":pin("obligations"),"enrollment_sha256":policy.host_enrollment_sha256,"verifier_sha256":pin("verifier"),
        "capabilities":[{"kind":"catechism_calibration","capability_id":cap,"scope_id":ticket.scope_id,"execution_id":ticket.execution_id,
        "attempt_id":ticket.attempt_id,"worker_id":ticket.worker_id,"specification_sha256":ticket.specification_sha256,
        "instrument_sha256":ticket.instrument_sha256,"request_sha256":ticket.request_sha256,"target_enrollment_sha256":super::super::target_sha256(&target).unwrap()}]})).unwrap();
    policy.activation_sha256 = ac::document_id(&activation).unwrap();
    policy.validate_activation(&activation).unwrap();
    assert_eq!(policy_intent_sha256(&policy).unwrap(), intent);
    verify_retained_target(&target, &raw, &ticket, &intent, WIRE).unwrap();
    let mut changed = policy.clone();
    changed.maximum_cpu_jobs = 2;
    assert!(verify_retained_target(
        &target,
        &raw,
        &ticket,
        &policy_intent_sha256(&changed).unwrap(),
        WIRE
    )
    .is_err());
    changed = policy.clone();
    changed.host_enrollment_sha256 = pin("other enrollment");
    assert_eq!(policy_intent_sha256(&changed).unwrap(), intent);
    assert!(changed.validate_activation(&activation).is_err());
}
