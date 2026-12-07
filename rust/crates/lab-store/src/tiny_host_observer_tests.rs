use super::*;
use serde_json::{json, Value};

fn fixture() -> (ClientEnrollment, Request, Value) {
    let enrollment = ClientEnrollment {
        schema_version: 1, profile: "fixed_tiny_collector_client_v1".into(),
        socket_path: SOCKET.into(), socket_identity: FileIdentity { device: 1, inode: 2 },
        socket_directory_identity: FileIdentity { device: 1, inode: 3 },
        client_uid: 11001, client_gid: 11001, timeout_seconds: 30,
        collector_configuration_sha256: "a".repeat(64), collector_release_sha256: "b".repeat(64),
        boot_id: "12345678-1234-1234-1234-123456789abc".into(), generation: "generation-1".into(),
        activation_sha256: "c".repeat(64), target_sha256: "d".repeat(64), supervised_scope_selection:None,
    };
    let request = Request { schema_version: 1, profile: "fixed_tiny_preactivation_request_v1",
        nonce: "e".repeat(64), command_request_sha256: "f".repeat(64),
        generation: enrollment.generation.clone(), activation_sha256: enrollment.activation_sha256.clone(),
        target_sha256: enrollment.target_sha256.clone() };
    let raw = b"retained synthetic peer original";
    let response = json!({"schema_version":1,"profile":"fixed_tiny_preactivation_response_v1",
        "nonce":request.nonce,"command_request_sha256":request.command_request_sha256,
        "generation":request.generation,"activation_sha256":request.activation_sha256,"target_sha256":request.target_sha256,
        "collector_configuration_sha256":enrollment.collector_configuration_sha256,
        "collector_release_sha256":enrollment.collector_release_sha256,"boot_id":enrollment.boot_id,
        "started_monotonic_ns":101,"completed_monotonic_ns":109,
        "findings":{
            "coordinator_peer":{"status":"matched","code":"enrolled_main_process_observed","original_roles":["coordinator_peer"]},
            "physical_journal":{"status":"unavailable","code":"physical_observer_unavailable","original_roles":[]},
            "service_package":{"status":"mismatch","code":"package_identity_differs","original_roles":[]},
            "image":{"status":"unavailable","code":"image_observation_unavailable","original_roles":[]},
            "canonical_storage":{"status":"unavailable","code":"canonical_storage_observation_unavailable","original_roles":[]},
            "operating_window":{"status":"unavailable","code":"operating_window_unqualified","original_roles":[]}},
        "originals":{"coordinator_peer":{"sha256":sagrada_lab::sha256(raw),"bytes":raw.len(),"body_base64":STANDARD.encode(raw)}}});
    (enrollment, request, response)
}

#[test]
fn inspection_retains_exact_original_and_separate_unavailable_findings() {
    let (e, q, value) = fixture();
    validate_enrollment(&e).unwrap();
    let raw = canonical(&value).unwrap();
    let r = validate_response(&raw, &q, &e, 100, 110).unwrap();
    assert_eq!(r.findings.physical_journal.status, FindingStatus::Unavailable);
    assert_eq!(r.findings.service_package.status, FindingStatus::Mismatch);
    assert_eq!(STANDARD.decode(&r.originals["coordinator_peer"].body_base64).unwrap(),
        b"retained synthetic peer original");
}

#[test]
fn response_rejects_changed_attribution_clock_or_original() {
    let (e, q, value) = fixture();
    for pointer in ["/nonce", "/command_request_sha256", "/generation", "/activation_sha256",
        "/target_sha256", "/collector_configuration_sha256", "/collector_release_sha256", "/boot_id",
        "/originals/coordinator_peer/sha256", "/originals/coordinator_peer/body_base64"] {
        let mut changed = value.clone();
        *changed.pointer_mut(pointer).unwrap() = json!("changed");
        assert!(validate_response(&canonical(&changed).unwrap(), &q, &e, 100, 110).is_err(), "{pointer}");
    }
    for (pointer, changed_value) in [("/started_monotonic_ns",99), ("/completed_monotonic_ns",111),
        ("/completed_monotonic_ns",100), ("/originals/coordinator_peer/bytes",1)] {
        let mut changed = value.clone();
        *changed.pointer_mut(pointer).unwrap() = json!(changed_value);
        assert!(validate_response(&canonical(&changed).unwrap(), &q, &e, 100, 110).is_err(), "{pointer}");
    }
    assert!(validate_response(&canonical(&value).unwrap(), &q, &e, 100, 30_000_000_102).is_err());
}

#[test]
fn a_valid_peer_original_cannot_stand_in_for_storage_or_package_evidence() {
    let (e, q, value) = fixture();
    for (name, code) in [("physical_journal","held_journal_observed"),("service_package","protected_package_observed"),
        ("image","image_observation_unavailable"),("canonical_storage","canonical_storage_observation_unavailable"),
        ("operating_window","operating_window_unqualified")] {
        let mut changed = value.clone();
        changed["findings"][name] = json!({"status":"matched","code":code,"original_roles":["coordinator_peer"]});
        assert!(validate_response(&canonical(&changed).unwrap(), &q, &e, 100, 110).is_err(), "{name}");
    }
    let mut changed = value.clone();
    changed["originals"]["unrelated"] = changed["originals"]["coordinator_peer"].clone();
    assert!(validate_response(&canonical(&changed).unwrap(), &q, &e, 100, 110).is_err());
    let mut changed = value.clone();
    changed["findings"]["coordinator_peer"]["original_roles"] = json!([]);
    assert!(validate_response(&canonical(&changed).unwrap(), &q, &e, 100, 110).is_err());
}

#[test]
fn closed_bounded_canonical_wire_and_fixed_enrollment_are_required() {
    let (mut e, q, value) = fixture();
    let mut noncanonical = canonical(&value).unwrap(); noncanonical.push(b'\n');
    assert!(validate_response(&noncanonical, &q, &e, 100, 110).is_err());
    let mut unknown = value.clone(); unknown["authority"] = json!(true);
    assert!(validate_response(&canonical(&unknown).unwrap(), &q, &e, 100, 110).is_err());
    assert!(validate_response(&vec![b' '; RESPONSE_LIMIT+1], &q, &e, 100, 110).is_err());
    e.socket_path = "/tmp/untrusted.sock".into(); assert!(validate_enrollment(&e).is_err());
    e.socket_path = SOCKET.into(); e.client_uid = 0; assert!(validate_enrollment(&e).is_err());
    e.client_uid = 11001; e.timeout_seconds = 31; assert!(validate_enrollment(&e).is_err());
}

fn v2_fixture() -> (ClientEnrollment, Request, Value) {
    let (mut e,q,mut r)=fixture();e.schema_version=2;e.profile="fixed_tiny_collector_client_v2".into();
    r["schema_version"]=json!(2);r["profile"]=json!("fixed_tiny_preactivation_response_v2");
    let canonical=json!({"status":"matched","code":"held_canonical_storage_observed",
        "observation":{"schema_version":1,"profile":"held_canonical_storage_observation_v1",
            "physical_capacity_reserved":false,"operationally_qualified":false}});
    let native=json!({"schema_version":2,"profile":"fixed_tiny_storage_observation_v2",
        "collector_configuration_sha256":e.collector_configuration_sha256,
        "status":"unavailable","code":"physical_observer_unavailable","first":null,"last":null,
        "canonical_storage":canonical});
    for (role,value) in [("physical_journal",native),("canonical_storage",canonical)] {
        let raw=super::canonical(&value).unwrap();
        r["originals"][role]=json!({"sha256":sagrada_lab::sha256(&raw),"bytes":raw.len(),"body_base64":STANDARD.encode(&raw)});
    }
    r["findings"]["physical_journal"]["original_roles"]=json!(["physical_journal"]);
    r["findings"]["canonical_storage"]=json!({"status":"matched","code":"held_canonical_storage_observed",
        "original_roles":["canonical_storage"]});
    (e,q,r)
}
#[test]
fn v2_canonical_acquisition_requires_opt_in_and_native_original_join() {
    let (e,q,r)=v2_fixture();validate_enrollment(&e).unwrap();
    validate_response(&canonical(&r).unwrap(),&q,&e,100,110).unwrap();
    let (old,_,_)=fixture();assert!(validate_response(&canonical(&r).unwrap(),&q,&old,100,110).is_err());
    for pointer in ["/originals/physical_journal","/originals/canonical_storage"] {
        let mut x=r.clone();x.pointer_mut(pointer).unwrap().take();
        assert!(validate_response(&canonical(&x).unwrap(),&q,&e,100,110).is_err());
    }
    let mut x=r.clone();
    let raw=canonical(&json!({"status":"matched","code":"held_canonical_storage_observed",
        "observation":{"physical_capacity_reserved":false,"operationally_qualified":false}})).unwrap();
    x["originals"]["canonical_storage"]=json!({"sha256":sagrada_lab::sha256(&raw),"bytes":raw.len(),"body_base64":STANDARD.encode(&raw)});
    assert!(validate_response(&canonical(&x).unwrap(),&q,&e,100,110).is_err());
}
#[test]
fn v2_observed_storage_cannot_claim_reservation_or_operational_qualification() {
    let (e,q,r)=v2_fixture();
    for field in ["physical_capacity_reserved","operationally_qualified"] {
        let mut x=r.clone();
        let raw=STANDARD.decode(x["originals"]["physical_journal"]["body_base64"].as_str().unwrap()).unwrap();
        let mut native:Value=serde_json::from_slice(&raw).unwrap();native["canonical_storage"]["observation"][field]=json!(true);
        for (role,value) in [("canonical_storage",native["canonical_storage"].clone()),("physical_journal",native)] {
            let raw=canonical(&value).unwrap();
            x["originals"][role]=json!({"sha256":sagrada_lab::sha256(&raw),"bytes":raw.len(),"body_base64":STANDARD.encode(&raw)});
        }
        assert!(validate_response(&canonical(&x).unwrap(),&q,&e,100,110).is_err(),"{field}");
    }
}
