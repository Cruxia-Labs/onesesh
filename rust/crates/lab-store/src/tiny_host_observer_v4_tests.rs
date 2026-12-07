//! Cross-language generated sources, never live acquisition or authority.
use super::*;
use serde_json::{json, Value};
fn fixture() -> (ClientEnrollment, Request, Value) {
    let v: Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/collector4/generated-packet.json"
    ))
    .unwrap();
    let e: ClientEnrollment = serde_json::from_value(v["client"].clone()).unwrap();
    let q = &v["request"];
    let q = Request {
        schema_version: 1,
        profile: "fixed_tiny_preactivation_request_v1",
        nonce: q["nonce"].as_str().unwrap().into(),
        command_request_sha256: q["command_request_sha256"].as_str().unwrap().into(),
        generation: e.generation.clone(),
        activation_sha256: e.activation_sha256.clone(),
        target_sha256: e.target_sha256.clone(),
    };
    (e, q, v["response"].clone())
}
fn check(e: &ClientEnrollment, q: &Request, r: &Value) -> Result<ObservedResponse, LabError> {
    validate_enrollment(e)?;
    validate_response(
        &canonical(r)?,
        q,
        e,
        r["started_monotonic_ns"].as_u64().unwrap(),
        r["completed_monotonic_ns"].as_u64().unwrap(),
    )
}
fn raw(r: &Value, role: &str) -> Vec<u8> {
    STANDARD
        .decode(r["originals"][role]["body_base64"].as_str().unwrap())
        .unwrap()
}
fn object(r: &Value, role: &str) -> Value {
    serde_json::from_slice(&raw(r, role)).unwrap()
}
fn put_raw(r: &mut Value, role: &str, b: &[u8]) {
    r["originals"][role] =
        json!({"sha256":sagrada_lab::sha256(b),"bytes":b.len(),"body_base64":STANDARD.encode(b)});
}
fn put(r: &mut Value, role: &str, v: &Value) {
    put_raw(r, role, &canonical(v).unwrap());
}
fn bind_source(report: &mut Value, raw: &[u8]) {
    report["source_body_sha256"] = json!(sagrada_lab::sha256(raw));
    report["source_body_bytes"] = json!(raw.len());
}
fn unavailable(r: &mut Value, name: &str, code: &str) {
    r["findings"][name] = json!({"status":"unavailable","code":code,"original_roles":[]});
}
fn only_peer(r: &mut Value) {
    let peer = r["originals"]["coordinator_peer"].clone();
    r["originals"] = json!({"coordinator_peer":peer});
    unavailable(r, "image", "image_observation_unavailable");
    unavailable(r, "service_package", "package_unavailable");
    unavailable(r, "operating_window", "operating_window_unqualified");
    unavailable(
        r,
        "worker_service",
        "worker_service_observation_unavailable",
    );
}
#[test]
fn collector4_python_fixture_rederives_service_and_truthful_image_mismatch() {
    let (e, q, r) = fixture();
    let actual = check(&e, &q, &r).unwrap();
    assert_eq!(
        actual.findings.worker_service.unwrap().status,
        FindingStatus::Matched
    );
    assert_eq!(actual.findings.image.status, FindingStatus::Mismatch);
    let s = object(&r, "worker_service_inspection");
    assert_eq!(s["component"]["instance_state"], "not_instantiated");
    assert_eq!(
        s["component"]["slice_enforcement"],
        "checked_when_instantiated"
    );
    assert_eq!(s["operationally_qualified"], false);
    verify_retained_v4(&canonical(&r).unwrap(), &e).unwrap();
}
#[test]
fn collector4_worker_field_presence_is_closed_and_old_bytes_roundtrip() {
    let (e, q, r) = fixture();
    for v in [Value::Null, json!({})] {
        let mut x = r.clone();
        x["findings"]["worker_service"] = v;
        assert!(check(&e, &q, &x).is_err());
    }
    let mut x = r.clone();
    x["findings"]
        .as_object_mut()
        .unwrap()
        .remove("worker_service");
    assert!(check(&e, &q, &x).is_err());
    for version in [1, 2, 3] {
        let mut x = r.clone();
        only_peer(&mut x);
        x["schema_version"] = json!(version);
        x["profile"] = json!(format!("fixed_tiny_preactivation_response_v{version}"));
        x["findings"]
            .as_object_mut()
            .unwrap()
            .remove("worker_service");
        let mut client = e.clone();
        client.schema_version = version;
        client.profile = format!("fixed_tiny_collector_client_v{version}");
        let accepted = check(&client, &q, &x).unwrap();
        assert_eq!(canonical(&accepted).unwrap(), canonical(&x).unwrap());
        for extra in [Value::Null, r["findings"]["worker_service"].clone()] {
            x["findings"]["worker_service"] = extra;
            assert!(check(&client, &q, &x).is_err());
        }
        assert!(check(&client, &q, &r).is_err());
    }
}
#[test]
fn collector4_rejects_image_boolean_claims_even_with_rehashed_originals() {
    let (e, q, r) = fixture();
    let report = object(&r, "image_inspection");
    for key in report["checks"].as_object().unwrap().keys() {
        let mut x = r.clone();
        let mut p = report.clone();
        p["checks"][key] = json!(!p["checks"][key].as_bool().unwrap());
        put(&mut x, "image_inspection", &p);
        assert!(check(&e, &q, &x).is_err(), "{key}");
    }
    let mut x = r.clone();
    let mut p = report.clone();
    p["status"] = json!("matched");
    p["checks"]["environment_matches"] = json!(true);
    put(&mut x, "image_inspection", &p);
    x["findings"]["image"]["status"] = json!("matched");
    x["findings"]["image"]["code"] = json!("image_configuration_matched");
    assert!(check(&e, &q, &x).is_err());
}
#[test]
fn collector4_image_retains_noncanonical_finite_json_but_refuses_duplicate_keys() {
    let (e, q, r) = fixture();
    let source = object(&r, "image_original");
    let mut x = r.clone();
    let mut source = source.clone();
    source["UnrelatedFiniteMetadata"] = json!(1.25);
    let b = serde_json::to_vec_pretty(&source).unwrap();
    put_raw(&mut x, "image_original", &b);
    let mut p = object(&x, "image_inspection");
    bind_source(&mut p, &b);
    put(&mut x, "image_inspection", &p);
    check(&e, &q, &x).unwrap();
    for b in [
        b"{\"Config\":{},\"Config\":{}}".as_slice(),
        b"{\"Config\":{},\"x\":NaN}",
        b"{\"Config\":{},\"x\":1e999}",
    ] {
        put_raw(&mut x, "image_original", b);
        bind_source(&mut p, b);
        put(&mut x, "image_inspection", &p);
        assert!(check(&e, &q, &x).is_err());
    }
}
#[test]
fn collector4_service_changed_raw_manager_cannot_keep_matched_summary() {
    let (e, q, r) = fixture();
    let mut x = r.clone();
    let mut s = object(&r, "worker_service_original");
    for name in ["manager_properties_first", "manager_properties_last"] {
        let b = STANDARD
            .decode(s[name]["onesesh-tiny-host-v2.socket"].as_str().unwrap())
            .unwrap();
        let changed = String::from_utf8(b)
            .unwrap()
            .replace("DropInPaths=\n", "DropInPaths=/tmp/unreviewed.conf\n");
        s[name]["onesesh-tiny-host-v2.socket"] = json!(STANDARD.encode(changed));
    }
    let b = canonical(&s).unwrap();
    put_raw(&mut x, "worker_service_original", &b);
    let mut wrapper = object(&r, "worker_service_inspection");
    bind_source(&mut wrapper["component"], &b);
    put(&mut x, "worker_service_inspection", &wrapper);
    assert!(check(&e, &q, &x).is_err());
    assert!(verify_retained_v4(&canonical(&x).unwrap(), &e).is_err());
}
#[test]
fn collector4_unit_held_inode_and_package_group_are_rederived() {
    let (e, q, r) = fixture();
    for (field, value) in [
        ("inode", json!(99999)),
        ("gid", json!(1)),
        ("mode", json!(0o100644)),
    ] {
        let mut x = r.clone();
        let mut s = object(&r, "worker_service_original");
        s["unit_files"]["onesesh-tiny-host-v2.socket"]["stamp"][field] = value;
        let b = canonical(&s).unwrap();
        put_raw(&mut x, "worker_service_original", &b);
        let mut p = object(&r, "worker_service_inspection");
        bind_source(&mut p["component"], &b);
        put(&mut x, "worker_service_inspection", &p);
        assert!(check(&e, &q, &x).is_err(), "{field}");
    }
    let mut x = r.clone();
    let mut m = object(&r, "worker_manifest");
    m["daemon_gid"] = json!(11002);
    put(&mut x, "worker_manifest", &m);
    let mut p = object(&r, "worker_service_inspection");
    p["package_join"]["worker_manifest_sha256"] =
        x["originals"]["worker_manifest"]["sha256"].clone();
    put(&mut x, "worker_service_inspection", &p);
    assert!(check(&e, &q, &x).is_err());
}
#[test]
fn collector4_package_absence_preserves_complete_unavailable_join() {
    let (e, q, mut r) = fixture();
    for k in ["worker_manifest", "worker_files"] {
        r["originals"].as_object_mut().unwrap().remove(k);
    }
    unavailable(&mut r, "service_package", "package_unavailable");
    let mut p = object(&r, "worker_service_inspection");
    p["package_join"] = json!({"status":"unavailable","worker_manifest_sha256":null,"worker_files_sha256":null,"unit_checks":[],"socket_group_matches":null});
    put(&mut r, "worker_service_inspection", &p);
    r["findings"]["worker_service"]["status"] = json!("unavailable");
    r["findings"]["worker_service"]["code"] = json!("worker_service_join_unavailable");
    check(&e, &q, &r).unwrap();
    p["package_join"]["status"] = json!("matched");
    put(&mut r, "worker_service_inspection", &p);
    assert!(check(&e, &q, &r).is_err());
}
#[test]
fn collector4_private_extras_authority_and_component_clock_are_refused() {
    let (e, q, r) = fixture();
    for (role, pointer, value) in [
        ("image_inspection", "/dispatch_authority", json!(true)),
        (
            "worker_service_inspection",
            "/capacity_reserved",
            json!(true),
        ),
        (
            "worker_service_inspection",
            "/component/installed_package_joined",
            json!(true),
        ),
    ] {
        let mut x = r.clone();
        let mut p = object(&r, role);
        *p.pointer_mut(pointer).unwrap() = value;
        put(&mut x, role, &p);
        assert!(check(&e, &q, &x).is_err(), "{pointer}");
    }
    let mut x = r.clone();
    let mut p = object(&r, "worker_service_inspection");
    p["component"]["private_admin_body"] = json!("forbidden");
    put(&mut x, "worker_service_inspection", &p);
    assert!(check(&e, &q, &x).is_err());
}
#[test]
fn collector4_roles_pairs_hashes_and_bounds_are_closed() {
    let (e, q, r) = fixture();
    for role in [
        "image_original",
        "image_inspection",
        "worker_service_original",
        "worker_service_inspection",
    ] {
        let mut x = r.clone();
        x["originals"].as_object_mut().unwrap().remove(role);
        assert!(check(&e, &q, &x).is_err());
        let mut x = r.clone();
        x["originals"][role]["sha256"] = json!("0".repeat(64));
        assert!(check(&e, &q, &x).is_err());
    }
    let mut x = r.clone();
    x["findings"]["image"]["original_roles"] =
        json!(["worker_service_original", "worker_service_inspection"]);
    assert!(check(&e, &q, &x).is_err());
    let mut x = r.clone();
    put_raw(&mut x, "image_original", &vec![b' '; 32769]);
    assert!(check(&e, &q, &x).is_err());
    assert!(validate_response(&vec![b' '; 131073], &q, &e, 1, 2).is_err());
    let mut x = r.clone();
    for k in ["image_original", "image_inspection"] {
        x["originals"].as_object_mut().unwrap().remove(k);
    }
    unavailable(&mut x, "image", "image_original_exceeds_bound");
    check(&e, &q, &x).unwrap();
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn collector4_native3_mapping_rejects_native4_and_changed_native_status() {
    let (e, q, mut r) = fixture();
    only_peer(&mut r);
    let c = json!({"status":"unavailable","code":"canonical_storage_observation_unavailable","observation":null});
    let mut n = json!({"schema_version":3,"profile":"fixed_tiny_storage_observation_v3","collector_configuration_sha256":e.collector_configuration_sha256,
        "status":"unavailable","code":"physical_observer_unavailable","first":null,"last":null,"canonical_storage":c,
        "physical_volumes":{"status":"unavailable","code":"physical_volume_observation_unavailable","first":null,"last":null}});
    put(&mut r, "physical_journal", &n);
    put(&mut r, "canonical_storage", &c);
    r["findings"]["physical_journal"]["original_roles"] = json!(["physical_journal"]);
    r["findings"]["canonical_storage"]["original_roles"] = json!(["canonical_storage"]);
    check(&e, &q, &r).unwrap();
    verify_retained_v4(&canonical(&r).unwrap(), &e).unwrap();
    for (status, code) in [
        ("matched", "held_journal_observed"),
        ("mismatch", "physical_observer_refused"),
    ] {
        let mut x = r.clone();
        let mut changed = n.clone();
        changed["status"] = json!(status);
        changed["code"] = json!(code);
        x["findings"]["physical_journal"]["status"] = json!(status);
        x["findings"]["physical_journal"]["code"] = json!(code);
        if status == "mismatch" {
            changed["first"] = json!({});
            changed["last"] = json!({});
        }
        put(&mut x, "physical_journal", &changed);
        assert!(check(&e, &q, &x).is_err());
    }
    let mut x = r.clone();
    let mut changed = n.clone();
    changed["canonical_storage"]["private_body"] = json!("forbidden");
    put(&mut x, "canonical_storage", &changed["canonical_storage"]);
    put(&mut x, "physical_journal", &changed);
    assert!(check(&e, &q, &x).is_err());
    n["schema_version"] = json!(4);
    n["profile"] = json!("fixed_tiny_storage_observation_v4");
    put(&mut r, "physical_journal", &n);
    assert!(check(&e, &q, &r).is_err());
    n["schema_version"] = json!(3);
    n["profile"] = json!("fixed_tiny_storage_observation_v3");
    n["code"] = json!("physical_observer_refused");
    put(&mut r, "physical_journal", &n);
    assert!(check(&e, &q, &r).is_err());
}

#[test]
fn collector4_image_requires_current_retained_window_not_a_fresh_grant() {
    let (e, q, r) = fixture();
    let mut x = r.clone();
    x["originals"]
        .as_object_mut()
        .unwrap()
        .remove("operating_window_inspection");
    unavailable(&mut x, "operating_window", "operating_window_unqualified");
    assert!(check(&e, &q, &x).is_err());
    let mut x = r.clone();
    let mut w = object(&x, "operating_window_inspection");
    w["observed_at_unix_seconds"] = w["starts"]["valid_until_unix_seconds"].clone();
    w["window_status"] = json!("expired");
    put(&mut x, "operating_window_inspection", &w);
    assert!(check(&e, &q, &x).is_err());
    for role in ["image_original", "image_inspection"] {
        x["originals"].as_object_mut().unwrap().remove(role);
    }
    unavailable(&mut x, "image", "image_observation_unavailable");
    check(&e, &q, &x).unwrap();
    verify_retained_v4(&canonical(&r).unwrap(), &e).unwrap();
}

#[test]
fn collector4_component_clock_boundaries_are_inclusive_and_contained() {
    let (e, q, mut r) = fixture();
    // Put the lower bound at the first real component start, so lower-1 is
    // positive and specifically tests containment rather than a zero refusal.
    let image_start = object(&r, "image_inspection")["started_monotonic_ns"]
        .as_u64()
        .unwrap();
    let service_start = object(&r, "worker_service_inspection")["component"]
        ["started_monotonic_ns"]
        .as_u64()
        .unwrap();
    let lower = image_start.min(service_start);
    let upper = r["completed_monotonic_ns"].as_u64().unwrap();
    assert!(lower > 1 && lower < upper);
    r["started_monotonic_ns"] = json!(lower);
    check(&e, &q, &r).unwrap();
    for role in ["image_inspection", "worker_service_inspection"] {
        for (start, end, accepted) in [
            (lower, upper, true),
            (lower, lower, true),
            (upper, upper, true),
            (lower.checked_sub(1).unwrap(), upper, false),
            (lower, upper.checked_add(1).unwrap(), false),
            (upper, lower, false),
        ] {
            let mut x = r.clone();
            let mut report = object(&r, role);
            let component = if role == "image_inspection" {
                &mut report
            } else {
                &mut report["component"]
            };
            component["started_monotonic_ns"] = json!(start);
            component["completed_monotonic_ns"] = json!(end);
            put(&mut x, role, &report);
            assert_eq!(
                check(&e, &q, &x).is_ok(),
                accepted,
                "{role}: [{start},{end}] within [{lower},{upper}]"
            );
            assert_eq!(
                verify_retained_v4(&canonical(&x).unwrap(), &e).is_ok(),
                accepted,
                "retained {role}: [{start},{end}]"
            );
        }
    }
}

#[test]
fn worker_package_requires_matching_successor_paths_and_image() {
    let (enrollment, _, mut response) = fixture();
    let mut manifest = object(&response, "worker_manifest");
    let mut measured = object(&response, "worker_files");
    let old = "onesesh-tiny-host-v2";
    let new = "onesesh-tiny-host-policy-v1";
    manifest["profile"] = json!("fixed_policy_worker_service_release_v1");
    manifest["image_id"] = json!(crate::tiny_release::POLICY_IMAGE);
    manifest["supervisor_executable"] =
        json!(manifest["supervisor_executable"].as_str().unwrap().replace(old, new));
    for document in [&mut manifest, &mut measured] {
        let files = document["files"].as_object_mut().unwrap();
        *files = std::mem::take(files)
            .into_iter()
            .map(|(path, value)| (path.replace(old, new), value))
            .collect();
    }
    put(&mut response, "worker_manifest", &manifest);
    put(&mut response, "worker_files", &measured);
    let decoded = serde_json::from_value(response.clone()).unwrap();
    assert!(super::collector_v4::service::package(&decoded, &enrollment).is_ok());
    manifest["image_id"] = json!(crate::tiny_release::MIXED_IMAGE);
    put(&mut response, "worker_manifest", &manifest);
    let decoded = serde_json::from_value(response).unwrap();
    assert!(super::collector_v4::service::package(&decoded, &enrollment).is_err());
}
