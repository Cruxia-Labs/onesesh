// These tests reuse the serial account fixture. The registered wires contain only
// public, generated research inputs. Nothing here opens a real credential.
fn ordered_web_off_fixture(wire: &[u8], owner: &str) -> (Proof, EnrollmentDocument) {
    let face = 50_000_000_000_i64;
    let (mut p, mut d) = serial_fixture_profile(true, true, |account| {
        account["key_face_nano_usd"] = json!(face);
    });
    let mut response: Value = serde_json::from_slice(&STANDARD.decode(&p.response).unwrap()).unwrap();
    response["data"]["limit"] = json!(50);
    response["data"]["limit_remaining"] = json!(50);
    let response = serde_json::to_vec(&response).unwrap();
    p.response = STANDARD.encode(&response);

    let mut acquisition: Value = serde_json::from_slice(&STANDARD.decode(&p.acquisition).unwrap()).unwrap();
    acquisition["profile"] = json!("openrouter_key_acquisition_v2");
    acquisition["collector_sha256"] = json!(ANCHORED_COLLECTOR_SHA);
    acquisition["response_sha256"] = json!(sha(&response));
    acquisition["ledger_before_request"] = json!({"generation":d.generation,"sequence":1,"head":sha(b"synthetic head")});
    let acquisition = record(&acquisition).unwrap();
    p.acquisition = STANDARD.encode(&acquisition);
    p.selector = STANDARD.encode(record(&json!({"acquisition_sha256":sha(&acquisition),"response_sha256":sha(&response)})).unwrap());

    let mut issuer: Value = serde_json::from_slice(&STANDARD.decode(&p.issuer).unwrap()).unwrap();
    issuer["aggregate_reservation_nano_usd"] = json!(12 * face);
    let issuer = record(&issuer).unwrap();
    p.issuer = STANDARD.encode(&issuer);
    p.initial_request = STANDARD.encode(wire);
    p.profile = serial::ORDERED_PROOF.into();
    d.maximum_reservation_nano_usd = Money::new(face).unwrap();
    d.aggregate_reservation_nano_usd = Money::new(6 * face).unwrap();
    d.maximum_request_bytes = 4 * 1024 * 1024;
    let Selection::KimiSessionProviderV1 {
        initial_request_sha256, investigator_id, context_id, maximum_turns, issuer_sha256,
        issuer_aggregate_reservation_nano_usd, ..
    } = &mut d.selection else { unreachable!() };
    *initial_request_sha256 = sha(wire);
    *investigator_id = format!("m4-{owner}-investigator");
    *context_id = format!("m4-{owner}-context");
    *maximum_turns = 6;
    *issuer_sha256 = sha(&issuer);
    *issuer_aggregate_reservation_nano_usd = Money::new(12 * face).unwrap();

    let mut template = serde_json::to_value(&d).unwrap();
    template.as_object_mut().unwrap().remove("cost_policy_sha256");
    let template = record(&template).unwrap();
    d.cost_policy_sha256 = sha(&template);
    p.session_policy = STANDARD.encode(&template);
    p.enrollment_sha256 = lab_core::reserved_paid::digest(&d).unwrap();
    (p, d)
}

fn roundtrip_kimi_paid_archive(
    p: &Proof, d: &EnrollmentDocument, original: &[u8]
) -> Vec<u8> {
    let bytes = lab_core::reserved_paid::qualification_original_bytes_v1(p).unwrap();
    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("archive");
    let store = lab_artifacts::ArchiveStore::create(&directory).unwrap();
    let saved = store.put(&bytes).unwrap();
    drop(store);
    let reopened = lab_artifacts::ArchiveStore::open(&directory).unwrap().read(&saved.sha256).unwrap();
    assert_eq!(reopened, bytes);
    let (checked, _) = verified(&reopened, d).unwrap();
    assert!(checked.requires_web_off);
    assert_eq!(checked.serial.unwrap().anchor.unwrap().sequence, 1);
    let decoded = lab_core::reserved_paid::decode_qualification_original_v1(&reopened).unwrap();
    assert_eq!(STANDARD.decode(decoded["initial_request"].as_str().unwrap()).unwrap(), original);
    reopened
}

#[test]
#[ignore = "supply the two exact registered public Kimi wires"]
fn registered_kimi_study_wires_reopen_with_ordered_serial_proof() {
    let directory = std::env::var_os("LAB_KIMI_REGISTERED_INPUTS").expect("registered Kimi inputs");
    for (owner, filename, length, hash) in [
        ("u3", "u3.json", 674_184, "73aff09072e5525c682a492c8a5cf9ed760ccebf26d41b41109ec794f7605838"),
        ("u4", "u4.json", 13_013, "418fe131b950648c7c611ab80eaaeed7925b03bbc548082faf430bd2c67f2d25"),
    ] {
        let wire = std::fs::read(Path::new(&directory).join(filename)).unwrap();
        assert_eq!((wire.len(), sha(&wire).as_str()), (length, hash));
        let (mut p, d) = ordered_web_off_fixture(&wire, owner);
        let archived = roundtrip_kimi_paid_archive(&p, &d, &wire);
        assert_eq!(record(&p).unwrap(), archived, "exact bytes remain historical-codec compatible");
        eprintln!("registered Kimi {owner}: wire_bytes={length}, synthetic_proof_bytes={}", archived.len());
        p.initial_request = STANDARD.encode(b"substitution");
        let substituted = lab_core::reserved_paid::qualification_original_bytes_v1(&p).unwrap();
        assert!(verify_original(&substituted, &d).is_err());
    }
}

#[test]
fn large_synthetic_kimi_paid_original_survives_archive_reopen() {
    let (small, _) = serial_fixture_profile(true, true, |_| {});
    let mut opening: Value = serde_json::from_slice(&STANDARD.decode(&small.initial_request).unwrap()).unwrap();
    opening["messages"][0]["content"] = json!("e".repeat(800_000));
    let wire = serde_json::to_vec(&opening).unwrap();
    let (p, d) = ordered_web_off_fixture(&wire, "synthetic");
    assert!(record(&p).is_err(), "this case must cross the generic record limit");
    let archived = roundtrip_kimi_paid_archive(&p, &d, &wire);
    assert!(archived.len() > 1024 * 1024);
}
