//! Cross-language generated sources, never live acquisition or authority.
use super::*;
use serde_json::{json, Value};
fn fixture() -> (ClientEnrollment, Request, Value) {
    let v: Value =
        serde_json::from_slice(include_bytes!("../tests/fixtures/collector5/observed.json"))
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
const SOURCE: &str = "host_resources_original";
const REPORT: &str = "host_resources_inspection";
#[test]
fn collector5_generated_observed_and_partial_rederive() {
    let (e, q, r) = fixture();
    check(&e, &q, &r).unwrap();
    let partial: Value =
        serde_json::from_slice(include_bytes!("../tests/fixtures/collector5/partial.json"))
            .unwrap();
    check(&e, &q, &partial["response"]).unwrap();
    let p = object(&partial["response"], REPORT);
    assert_eq!(p["status"], "partial");
    assert_eq!(
        p["roles"]["docker"]["sampled_constraints"]["sampled_memory_limit_headroom_bytes"],
        Value::Null
    );
    assert_eq!(
        p["roles"]["docker"]["sampled_constraints"]["memory_hierarchy_complete"],
        false
    );
    assert_eq!(p["dispatch_authority"], false);
}
#[test]
fn collector5_field_version_and_reference_closure() {
    let (e, q, r) = fixture();
    for value in [Value::Null, json!({})] {
        let mut x = r.clone();
        x["findings"]["host_resources"] = value;
        assert!(check(&e, &q, &x).is_err());
    }
    let mut x = r.clone();
    x["findings"]
        .as_object_mut()
        .unwrap()
        .remove("host_resources");
    assert!(check(&e, &q, &x).is_err());
    for role in [SOURCE, REPORT] {
        let mut x = r.clone();
        x["originals"].as_object_mut().unwrap().remove(role);
        assert!(check(&e, &q, &x).is_err());
    }
    let mut x = r.clone();
    x["originals"]["unknown"] = x["originals"][SOURCE].clone();
    assert!(check(&e, &q, &x).is_err());
    let mut x = r.clone();
    x["extra"] = json!(true);
    assert!(check(&e, &q, &x).is_err());
    let mut x = r.clone();
    x["findings"]["unknown"] = x["findings"]["host_resources"].clone();
    assert!(check(&e, &q, &x).is_err());
    let mut e4 = e.clone();
    e4.schema_version = 4;
    e4.profile = "fixed_tiny_collector_client_v4".into();
    let mut x = r.clone();
    x["schema_version"] = json!(4);
    x["profile"] = json!("fixed_tiny_preactivation_response_v4");
    assert!(check(&e4, &q, &x).is_err());
    assert_eq!(native_version(5).unwrap(), 3);
}
#[test]
fn collector5_refusal_has_no_hidden_original_pair() {
    let (e, q, mut r) = fixture();
    r["findings"]["host_resources"] = json!({"status":"mismatch","code":"host_resources_observation_refused","original_roles":[]});
    assert!(check(&e, &q, &r).is_err());
    for role in [SOURCE, REPORT] {
        r["originals"].as_object_mut().unwrap().remove(role);
    }
    check(&e, &q, &r).unwrap();
}
#[test]
fn collector5_projection_tampering_and_stale_interval() {
    let (e, q, r) = fixture();
    for (k, v) in [
        ("dispatch_authority", json!(true)),
        ("network_isolation_verified", json!(true)),
        ("unknown_scope", json!([])),
        ("source_body_bytes", json!(1)),
        ("started_monotonic_ns", json!(0)),
        ("completed_monotonic_ns", json!(i64::MAX)),
        ("unexpected", json!(1)),
    ] {
        let mut x = r.clone();
        let mut p = object(&x, REPORT);
        p[k] = v;
        put(&mut x, REPORT, &p);
        assert!(check(&e, &q, &x).is_err(), "{k}");
    }
    let mut x = r.clone();
    let mut p = object(&x, REPORT);
    p["host_last"]["boot_id"] = json!("99999999-9999-9999-9999-999999999999");
    put(&mut x, REPORT, &p);
    assert!(check(&e, &q, &x).is_err());
}
#[test]
fn collector5_original_rebinding_does_not_trust_projection() {
    let (e, q, r) = fixture();
    for field in ["extra", "kernel", "process", "property"] {
        let mut x = r.clone();
        let mut s = object(&x, SOURCE);
        match field {
            "extra" => s["forged"] = json!(true),
            "kernel" => {
                s["cgroups_last"]["/system.slice/docker.service"]["originals"]["memory.current"] =
                    json!(STANDARD.encode(b"0\n"))
            }
            "process" => s["processes"]["docker"]["identity"]["start_ticks"] = json!(12),
            _ => s["properties_last"]["exit_code"] = json!(1),
        }
        let raw = canonical(&s).unwrap();
        put_raw(&mut x, SOURCE, &raw);
        let mut p = object(&x, REPORT);
        bind_source(&mut p, &raw);
        put(&mut x, REPORT, &p);
        assert!(check(&e, &q, &x).is_err(), "{field}");
    }
}
#[test]
fn collector5_wire_bounds_are_not_relaxed() {
    let (e, q, r) = fixture();
    let mut x = r.clone();
    put_raw(&mut x, SOURCE, &vec![b' '; 32769]);
    assert!(check(&e, &q, &x).is_err());
    let mut x = r.clone();
    x["originals"][SOURCE]["sha256"] = json!("0".repeat(64));
    assert!(check(&e, &q, &x).is_err());
    let mut wire = canonical(&r).unwrap();
    wire.resize(131073, b' ');
    assert!(validate_response(&wire, &q, &e, 1, u64::MAX).is_err());
    let mut x = r.clone();
    let mut body = raw(&x, SOURCE);
    body.push(b' ');
    put_raw(&mut x, SOURCE, &body);
    assert!(check(&e, &q, &x).is_err());
}

#[test]
#[ignore = "requires explicit owner-local resource fixture; never bundled or disclosed"]
fn collector5_owner_local_retained_pair_consistency() {
    let path = std::env::var("COLLECTOR5_OWNER_LOCAL_PAIR").unwrap();
    let retained: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let source = STANDARD
        .decode(retained["private_original_base64"].as_str().unwrap())
        .unwrap();
    let report = &retained["projection"];
    let (mut e, q, mut r) = fixture();
    e.boot_id = report["host_last"]["boot_id"].as_str().unwrap().into();
    r["boot_id"] = json!(e.boot_id);
    r["started_monotonic_ns"] = report["started_monotonic_ns"].clone();
    r["completed_monotonic_ns"] = report["completed_monotonic_ns"].clone();
    // Only the resource pair is retained live evidence. This enclosing response
    // is an explicit offline fixture, never a fresh observation or join claim.
    r["originals"] = json!({});
    put_raw(&mut r, "coordinator_peer", b"generated fixture peer");
    for (finding, code) in [
        ("physical_journal", "physical_observer_unavailable"),
        (
            "canonical_storage",
            "canonical_storage_observation_unavailable",
        ),
        ("service_package", "package_unavailable"),
        ("operating_window", "operating_window_unqualified"),
        ("image", "image_observation_unavailable"),
        ("worker_service", "worker_service_observation_unavailable"),
    ] {
        r["findings"][finding] = json!({"status":"unavailable","code":code,"original_roles":[]});
    }
    put_raw(&mut r, SOURCE, &source);
    put(&mut r, REPORT, report);
    r["findings"]["host_resources"] = json!({"status":"unavailable","code":"host_resources_partial","original_roles":[SOURCE,REPORT]});
    check(&e, &q, &r).unwrap();
    verify_retained_v5(&canonical(&r).unwrap(), &e).unwrap();
}

#[test]
fn collector5_optional_admin_stopped_is_not_a_fencing_claim() {
    let (e, q, _) = fixture();
    let v: Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/collector5/optional-admin-stopped.json"
    ))
    .unwrap();
    check(&e, &q, &v["response"]).unwrap();
    let p = object(&v["response"], REPORT);
    assert_eq!(p["status"], "observed");
    assert_eq!(
        p["roles"]["administrative_competitor"]["state"],
        "not_running"
    );
    assert_eq!(p["complete_competing_scope_verified"], false);
    assert_eq!(p["operationally_qualified"], false);
}
