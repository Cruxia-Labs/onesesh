use lab_core::{science::GrantBinding, tiny::*};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn hash(c: char) -> String {
    c.to_string().repeat(64)
}
fn descriptor(roles: &[&str]) -> TinyInstrument {
    TinyInstrument {
        schema_version: 1,
        profile: PROFILE.into(),
        adapter_release_sha256: hash('a'),
        timeout_seconds: 3600,
        inputs: roles
            .iter()
            .enumerate()
            .map(|(index, role)| TinyInput {
                role: (*role).into(),
                artifact_sha256: hash(char::from(b'1' + index as u8)),
                size_bytes: 128,
                grant_id: format!("grant_{role}"),
            })
            .collect(),
        outputs: vec![TinyOutput {
            slot: "adapter_result".into(),
            maximum_bytes: 4096,
            required_on_success: true,
        }],
    }
}
fn request(instrument: &TinyInstrument, operation: &str, parameters: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"schema_version":1,"backend":BACKEND,"operation":operation,
        "files":instrument.inputs.iter().map(|input|json!({"name":input.role,"path":format!("{}.artifact",input.role),"sha":input.artifact_sha256})).collect::<Vec<_>>(),"parameters":parameters})).unwrap()
}
fn grants(instrument: &TinyInstrument) -> Vec<GrantBinding> {
    instrument
        .inputs
        .iter()
        .map(|input| GrantBinding {
            grant_id: input.grant_id.clone(),
            artifact_sha256: input.artifact_sha256.clone(),
            version: 1,
        })
        .collect()
}

fn prospective_case() -> (TinyInstrument, Value, Value) {
    let packet: Value =
        serde_json::from_slice(include_bytes!("../src/evaluation/python_fixture.json")).unwrap();
    let release = packet["release"].clone();
    let mut request = packet["request"].clone();
    let mut instrument = descriptor(&["evaluation_data", "parent_checkpoint", "parent_manifest"]);
    instrument.adapter_release_sha256 = release["release_sha256"].as_str().unwrap().into();
    for (i, file) in instrument
        .inputs
        .iter_mut()
        .zip(request["files"].as_array().unwrap())
    {
        assert_eq!(i.role, file["name"]);
        i.artifact_sha256 = file["sha"].as_str().unwrap().into();
    }
    // Only the input grammar is being exercised. The Python-generated example
    // remains fixture-only; this new descriptor is never a scored draw.
    let parameters = &mut request["parameters"];
    parameters["draw_descriptor"]["purpose"] = json!("episode");
    parameters["draw_descriptor"]["seed"] = json!(7145599);
    refresh_draw(parameters);
    (instrument, request, release)
}

fn refresh_draw(parameters: &mut Value) {
    let raw = lab_core::canonical_record_bytes(&parameters["draw_descriptor"]).unwrap();
    parameters["draw_descriptor_sha256"] = json!(format!("{:x}", Sha256::digest(raw)));
}

#[test]
fn selected_draw_binds_full_python_description_or_exact_archived_preimage() {
    let (instrument, request, mut release) = prospective_case();
    let raw = serde_json::to_vec(&request).unwrap();
    let wire = serde_json::to_vec_pretty(&release).unwrap();
    let original = validate_request(&instrument, &raw).unwrap();
    assert_eq!(
        validate_request_for_release(&instrument, &raw, &wire).unwrap(),
        original
    );
    let rejected = |s: &Value, bytes: &[u8]| {
        validate_request_for_release(&instrument, &serde_json::to_vec(s).unwrap(), bytes).is_err()
    };
    let mut stripped = request.clone();
    for key in lab_core::evaluation::prospective::EXTENSION {
        stripped["parameters"].as_object_mut().unwrap().remove(key);
    }
    // The legacy request grammar genuinely accepts this byte sequence. Only
    // the independently selected release can expose a fully stripped downgrade.
    assert!(validate_request(&instrument, &serde_json::to_vec(&stripped).unwrap()).is_ok());
    assert!(rejected(&stripped, &wire));
    release.as_object_mut().unwrap().remove("release_sha256");
    let archive = lab_core::canonical_record_bytes(&release).unwrap();
    assert_eq!(
        validate_request_for_release(&instrument, &raw, &archive).unwrap(),
        original
    );
    assert!(rejected(
        &request,
        &serde_json::to_vec_pretty(&release).unwrap()
    ));
    for (key, replacement) in [
        ("release_sha256", json!(null)),
        ("release_sha256", json!(hash('b'))),
        ("adapter", json!("rust_tiny_local_v1")),
        ("schema_version", json!(1)),
        ("extra", json!(true)),
    ] {
        let mut other = release.clone();
        other[key] = replacement;
        assert!(rejected(&request, &serde_json::to_vec(&other).unwrap()));
    }
    // Re-pinning forged metadata still cannot satisfy the checked source closure.
    release["source_sha256"]["rust_tiny_stdio_v2.py"] = json!(hash('a'));
    let changed = lab_core::canonical_record_bytes(&release).unwrap();
    let mut other = instrument.clone();
    other.adapter_release_sha256 = format!("{:x}", Sha256::digest(&changed));
    assert!(validate_request_for_release(&other, &raw, &changed).is_err());
}

#[test]
fn reserved_draw_fields_cannot_fall_back_or_select_fixture_draws() {
    let (instrument, request, _) = prospective_case();
    let original_fixture: Value =
        serde_json::from_slice(include_bytes!("../src/evaluation/python_fixture.json")).unwrap();
    let refused =
        |v: &Value| validate_request(&instrument, &serde_json::to_vec(v).unwrap()).is_err();
    assert!(refused(&original_fixture["request"]));
    for key in lab_core::evaluation::prospective::EXTENSION {
        let mut partial = request.clone();
        partial["parameters"].as_object_mut().unwrap().remove(key);
        assert!(refused(&partial));
        let mut null = request.clone();
        null["parameters"][key] = Value::Null;
        assert!(refused(&null));
    }
    for (key, value) in [
        ("seed", json!(true)),
        ("seed", json!(4294967296u64)),
        ("seed", json!(26100804)),
        ("seed", json!(940000002)),
        ("purpose", json!("fixture")),
        ("world_count", json!(255)),
        ("profile", json!("other")),
        ("boundary_sha256", json!("wrong")),
        ("extra", json!(true)),
    ] {
        let mut bad = request.clone();
        bad["parameters"]["draw_descriptor"][key] = value;
        refresh_draw(&mut bad["parameters"]);
        assert!(refused(&bad));
    }
    let mut bad = request.clone();
    bad["parameters"]["extra"] = json!(1);
    assert!(refused(&bad));
    bad = request.clone();
    bad["parameters"]["evaluation_identity"] = json!(1);
    assert!(refused(&bad));
    bad = request;
    bad["files"].as_array_mut().unwrap().swap(0, 1);
    assert!(refused(&bad));
}

#[test]
fn selected_legacy_packet_retains_old_request_identity_and_rejects_draw_markers() {
    let (mut instrument, mut req, mut release) = prospective_case();
    release.as_object_mut().unwrap().remove("release_sha256");
    release["schema_version"] = json!(1);
    release["adapter"] = json!("rust_tiny_local_v1");
    let sources = release["source_sha256"].as_object_mut().unwrap();
    for extra in [
        "rust_tiny_stdio_v1.py",
        "rust_tiny_stdio_v2.py",
        "rust_tiny_package_v1.py",
        "backends/tiny_prospective_development_v1.py",
        "backends/tiny_draw_worker_v1.py",
        "backends/tiny_draw_metrics_v1.py",
    ] {
        sources.remove(extra).unwrap();
    }
    let preimage = lab_core::canonical_record_bytes(&release).unwrap();
    instrument.adapter_release_sha256 = format!("{:x}", Sha256::digest(&preimage));
    assert!(validate_request_for_release(
        &instrument,
        &serde_json::to_vec(&req).unwrap(),
        &preimage
    )
    .is_err());
    for key in lab_core::evaluation::prospective::EXTENSION {
        req["parameters"].as_object_mut().unwrap().remove(key);
    }
    let raw = serde_json::to_vec_pretty(&req).unwrap();
    let old = validate_request(&instrument, &raw).unwrap();
    release["release_sha256"] = json!(instrument.adapter_release_sha256);
    assert_eq!(
        validate_request_for_release(&instrument, &raw, &preimage).unwrap(),
        old
    );
    assert_eq!(
        validate_request_for_release(&instrument, &raw, &serde_json::to_vec(&release).unwrap())
            .unwrap(),
        old
    );
}

#[test]
fn strict_instrument_rejects_unknown_profiles_fields_and_invalid_bounds() {
    let instrument = descriptor(&["training_data", "checkpoint"]);
    let original = serde_json::to_value(&instrument).unwrap();
    assert_eq!(
        decode_instrument(&serde_json::to_vec(&original).unwrap()).unwrap(),
        instrument
    );
    for (key, value) in [
        ("schema_version", json!(2)),
        ("profile", json!("generic_shell")),
        ("adapter_release_sha256", json!("unbound")),
        ("timeout_seconds", json!(0)),
        ("timeout_seconds", json!(3601)),
        ("extra", json!(true)),
        ("inputs", json!([])),
    ] {
        let mut changed = original.clone();
        changed[key] = value;
        assert!(
            decode_instrument(&serde_json::to_vec(&changed).unwrap()).is_err(),
            "{key}"
        );
    }
    for field in ["role", "grant_id"] {
        let mut changed = original.clone();
        changed["inputs"][1][field] = changed["inputs"][0][field].clone();
        assert!(decode_instrument(&serde_json::to_vec(&changed).unwrap()).is_err());
    }
    for size in [0, MAX_ARTIFACT_BYTES + 1] {
        let mut changed = original.clone();
        changed["inputs"][0]["size_bytes"] = json!(size);
        assert!(decode_instrument(&serde_json::to_vec(&changed).unwrap()).is_err());
    }
    let mut changed = original.clone();
    changed["inputs"][0]["size_bytes"] = json!(MAX_ARTIFACT_BYTES);
    assert!(decode_instrument(&serde_json::to_vec(&changed).unwrap()).is_err());
    let mut changed = original.clone();
    changed["inputs"][0]["role"] = json!("confirmation_data");
    assert!(decode_instrument(&serde_json::to_vec(&changed).unwrap()).is_err());
    let mut changed = original.clone();
    changed["outputs"] = json!([{"slot":"a","maximum_bytes":MAX_ARTIFACT_BYTES,"required_on_success":true},{"slot":"b","maximum_bytes":1,"required_on_success":false}]);
    assert!(decode_instrument(&serde_json::to_vec(&changed).unwrap()).is_err());
    let mut changed = original;
    let duplicate = changed["outputs"][0].clone();
    changed["outputs"].as_array_mut().unwrap().push(duplicate);
    assert!(decode_instrument(&serde_json::to_vec(&changed).unwrap()).is_err());
}

#[test]
fn float_parameters_are_inspected_without_reencoding_original_identity() {
    let instrument = descriptor(&["training_data", "checkpoint"]);
    let raw = request(
        &instrument,
        "fork",
        json!({"learning_rate":0.001,"expected_binding":{},"updates":8}),
    );
    let alternate = String::from_utf8(raw.clone())
        .unwrap()
        .replace("0.001", "1e-3")
        .into_bytes();
    let first = validate_request(&instrument, &raw).unwrap();
    let second = validate_request(&instrument, &alternate).unwrap();
    assert_eq!(first.parameters, second.parameters);
    assert_ne!(first.request_sha256, second.request_sha256);
    assert_eq!(first.request_sha256, format!("{:x}", Sha256::digest(&raw)));
    assert_eq!(first.request_bytes, raw.len() as u64);
    assert!(
        lab_core::decode_record_json(&raw).is_err(),
        "daemon integer codec must remain unchanged"
    );
    // Numeric admissibility is deliberately decided by the fixed Python adapter.
    let structural_only = request(&instrument, "fork", json!({"learning_rate":0.12345}));
    assert!(validate_request(&instrument, &structural_only).is_ok());
}

#[test]
fn all_operations_enforce_exact_role_closure_and_development_evaluation() {
    for (operation, roles, parameters) in [
        (
            "initialize",
            vec!["training_data", "parent_manifest", "parent_checkpoint"],
            json!({}),
        ),
        ("train", vec!["training_data", "checkpoint"], json!({})),
        (
            "fork",
            vec!["training_data", "checkpoint"],
            json!({"learning_rate":0.0005}),
        ),
        (
            "evaluate",
            vec!["evaluation_data", "parent_manifest", "parent_checkpoint"],
            json!({"evaluation_name":"dev"}),
        ),
        (
            "evaluate",
            vec!["evaluation_data", "training_data", "checkpoint"],
            json!({"evaluation_name":"dev"}),
        ),
    ] {
        let instrument = descriptor(&roles);
        let raw = request(&instrument, operation, parameters);
        validate_request(&instrument, &raw).unwrap();
        let mut missing: Value = serde_json::from_slice(&raw).unwrap();
        missing["files"].as_array_mut().unwrap().pop();
        assert!(validate_request(&instrument, &serde_json::to_vec(&missing).unwrap()).is_err());
    }
    let instrument = descriptor(&["evaluation_data", "training_data", "checkpoint"]);
    for name in ["confirmation", "test", "dev_later", ""] {
        assert!(validate_request(
            &instrument,
            &request(&instrument, "evaluate", json!({"evaluation_name":name}))
        )
        .is_err());
    }
    for operation in ["initialize", "train", "fork"] {
        assert!(
            validate_request(&instrument, &request(&instrument, operation, json!({}))).is_err()
        );
    }
    let parent = descriptor(&["training_data", "parent_checkpoint", "parent_manifest"]);
    assert!(validate_request(
        &parent,
        &request(&parent, "evaluate", json!({"evaluation_name":"dev"}))
    )
    .is_err());
}

#[test]
fn request_paths_hashes_duplicates_outer_fields_and_nonfinite_data_fail_closed() {
    let instrument = descriptor(&["training_data", "checkpoint"]);
    let raw = request(&instrument, "train", json!({"updates":1}));
    let original: Value = serde_json::from_slice(&raw).unwrap();
    let duplicated_parameter = String::from_utf8(raw.clone())
        .unwrap()
        .replace("\"updates\":1", "\"updates\":1,\"updates\":2");
    assert!(validate_request(&instrument, duplicated_parameter.as_bytes()).is_err());
    for path in [
        "/private/checkpoint.artifact",
        "nested/../checkpoint.artifact",
        "./checkpoint.artifact",
        "checkpoint",
        "checkpoint.artifact/",
        "checkpoint\\artifact",
    ] {
        let mut changed = original.clone();
        changed["files"][1]["path"] = json!(path);
        assert!(validate_request(&instrument, &serde_json::to_vec(&changed).unwrap()).is_err());
    }
    let mut changed = original.clone();
    changed["files"][0]["sha"] = json!(hash('f'));
    assert!(validate_request(&instrument, &serde_json::to_vec(&changed).unwrap()).is_err());
    let mut changed = original.clone();
    let duplicate = changed["files"][0].clone();
    changed["files"].as_array_mut().unwrap().push(duplicate);
    assert!(validate_request(&instrument, &serde_json::to_vec(&changed).unwrap()).is_err());
    for (field, value) in [
        ("schema_version", json!(true)),
        ("backend", json!("shell")),
        ("operation", json!("arbitrary")),
        ("parameters", json!([])),
        ("command", json!("launch")),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        assert!(validate_request(&instrument, &serde_json::to_vec(&changed).unwrap()).is_err());
    }
    for raw in [
        b"{\"parameters\":{\"a\":1,\"a\":2}}".as_slice(),
        b"{\"parameters\":NaN}",
        b"{\"parameters\":1e999}",
        b"[]",
        b"{} {}",
    ] {
        assert!(validate_request(&instrument, raw).is_err());
    }
    let mut deep = String::from("{\"parameters\":");
    deep.push_str(&"[".repeat(70));
    deep.push('0');
    deep.push_str(&"]".repeat(70));
    deep.push('}');
    assert!(validate_request(&instrument, deep.as_bytes()).is_err());
    assert!(validate_request(&instrument, &vec![b' '; MAX_REQUEST_BYTES + 1]).is_err());
}

#[test]
fn nested_inputs_require_exact_named_versioned_grants_without_alias_bypass() {
    let instrument = descriptor(&["training_data", "checkpoint"]);
    let bindings = grants(&instrument);
    validate_grants(&instrument, &bindings).unwrap();
    let mut missing = bindings.clone();
    missing.pop();
    assert!(validate_grants(&instrument, &missing).is_err());
    let mut wrong = bindings.clone();
    wrong[0].grant_id = "unrelated".into();
    assert!(validate_grants(&instrument, &wrong).is_err());
    let mut wrong = bindings.clone();
    wrong[0].artifact_sha256 = hash('f');
    assert!(validate_grants(&instrument, &wrong).is_err());
    let mut wrong = bindings.clone();
    wrong[0].version = 0;
    assert!(validate_grants(&instrument, &wrong).is_err());
    let mut wrong = bindings.clone();
    wrong.push(wrong[0].clone());
    assert!(validate_grants(&instrument, &wrong).is_err());
    let mut extra = bindings.clone();
    extra.push(GrantBinding {
        grant_id: "scope_instrument".into(),
        artifact_sha256: hash('d'),
        version: 2,
    });
    validate_grants(&instrument, &extra).unwrap();
    let mut changed = instrument.clone();
    changed.inputs[0].size_bytes = MAX_ARTIFACT_BYTES + 1;
    assert!(validate_grants(&changed, &bindings).is_err());
}
