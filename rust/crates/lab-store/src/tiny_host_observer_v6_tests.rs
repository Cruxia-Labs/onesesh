//! Cross-language generated sources, never live acquisition or authority.
use super::*;
use serde_json::{json, Value};
fn fixture() -> (ClientEnrollment, Request, Value) {
    let v: Value =
        serde_json::from_slice(include_bytes!("../tests/fixtures/collector6/observed.json"))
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

#[test]
fn collector6_generated_relation_rederived() {
    let (e, q, r) = fixture();
    check(&e, &q, &r).unwrap();
    assert_eq!(native_version(6).unwrap(), 3);
    assert_eq!(r["originals"].as_object().unwrap().len(), 14);
}
#[test]
fn collector6_rejects_changed_projection_and_original() {
    let (e, q, r) = fixture();
    for key in [
        "dispatch_authority",
        "qualified_engine_access_boundary",
        "response_authorship_independently_verified",
    ] {
        let mut x = r.clone();
        let mut report = object(&x, "docker_endpoint_inspection");
        report[key] = json!(true);
        put(&mut x, "docker_endpoint_inspection", &report);
        assert!(check(&e, &q, &x).is_err(), "{key}");
    }
    let mut x = r.clone();
    let mut source = object(&x, "docker_endpoint_original");
    source["boot_id"] = json!("00000000-0000-0000-0000-000000000000");
    put(&mut x, "docker_endpoint_original", &source);
    assert!(check(&e, &q, &x).is_err());
    let mut x = r.clone();
    x["findings"]["docker_endpoint"] = Value::Null;
    assert!(check(&e, &q, &x).is_err());
    let mut x = r.clone();
    x["originals"]
        .as_object_mut()
        .unwrap()
        .remove("docker_endpoint_original");
    assert!(check(&e, &q, &x).is_err());
}
#[test]
fn collector6_explicit_unavailable_is_not_positive() {
    let (e, q, mut r) = fixture();
    for k in collector_v6::ROLES {
        r["originals"].as_object_mut().unwrap().remove(k);
    }
    r["findings"]["docker_endpoint"] = json!({"status":"unavailable","code":"docker_endpoint_observation_unavailable","original_roles":[]});
    check(&e, &q, &r).unwrap();
}
#[test]
fn collector6_rehashing_source_cannot_preserve_forged_success() {
    let (e, q, r) = fixture();
    for field in ["Listen", "ExecStart"] {
        let mut x = r.clone();
        let mut s = object(&x, "docker_endpoint_original");
        let unit = if field == "Listen" {
            "docker.socket"
        } else {
            "docker.service"
        };
        for phase in ["properties_first", "properties_last"] {
            let raw = STANDARD.decode(s[phase][unit].as_str().unwrap()).unwrap();
            let text = String::from_utf8(raw).unwrap();
            let changed = text
                .lines()
                .map(|line| {
                    if line.starts_with(&format!("{field}=")) {
                        format!("{field}=unsupported")
                    } else {
                        line.into()
                    }
                })
                .collect::<Vec<String>>()
                .join("\n")
                + "\n";
            s[phase][unit] = json!(STANDARD.encode(changed));
        }
        let raw = canonical(&s).unwrap();
        put_raw(&mut x, "docker_endpoint_original", &raw);
        let mut report = object(&x, "docker_endpoint_inspection");
        report["source_body_sha256"] = json!(sagrada_lab::sha256(&raw));
        report["source_body_bytes"] = json!(raw.len());
        put(&mut x, "docker_endpoint_inspection", &report);
        assert!(check(&e, &q, &x).is_err(), "{field}");
    }
}
#[test]
fn collector6_field_cannot_be_smuggled_into_old_wire() {
    let (e, _, _) = fixture();
    let mut old: Value =
        serde_json::from_slice(include_bytes!("../tests/fixtures/collector5/observed.json"))
            .unwrap();
    old["response"]["findings"]["docker_endpoint"] = json!({"status":"unavailable","code":"docker_endpoint_observation_unavailable","original_roles":[]});
    let old_e: ClientEnrollment = serde_json::from_value(old["client"].clone()).unwrap();
    assert!(verify_retained_v5(&canonical(&old["response"]).unwrap(), &old_e).is_err());
    assert_eq!(e.schema_version, 6);
}

#[test]
fn collector6_generated_unresolved_order_matches_python() {
    let (e, q, _) = fixture();
    let r: Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/collector6/unresolved.json"
    ))
    .unwrap();
    check(&e, &q, &r).unwrap();
    let report = object(&r, "docker_endpoint_inspection");
    assert_eq!(
        report["missing_relations"],
        json!([
            "docker.service:loaded_identity",
            "docker.socket:loaded_identity"
        ])
    );
}
#[test]
fn collector6_versioned_lifecycle_matrix_matches_python() {
    let (e, q, base) = fixture();
    let cases: Vec<Value> = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/collector6/lifecycle.json"
    ))
    .unwrap();
    assert_eq!(cases.len(), 20);
    for case in cases {
        let mut r = base.clone();
        put(&mut r, "docker_endpoint_original", &case["source"]);
        put(&mut r, "docker_endpoint_inspection", &case["report"]);
        let matched = case["report"]["status"] == "matched";
        r["findings"]["docker_endpoint"]["status"] =
            json!(if matched { "matched" } else { "unavailable" });
        r["findings"]["docker_endpoint"]["code"] = json!(if matched {
            "docker_endpoint_relation_observed"
        } else {
            "docker_endpoint_relation_unresolved"
        });
        check(&e, &q, &r)
            .unwrap_or_else(|err| panic!("{} v{}: {err:?}", case["name"], case["version"]));
        let expected =
            case["name"] == "listening" || (case["name"] == "running" && case["version"] == 2);
        assert_eq!(matched, expected, "{} v{}", case["name"], case["version"]);
    }
}
#[test]
fn collector6_projection_version_is_exact_not_inferred() {
    let (e, q, r) = fixture();
    for version in [json!(0), json!(3), json!(true), json!("2")] {
        let mut x = r.clone();
        let mut p = object(&x, "docker_endpoint_inspection");
        p["schema_version"] = version;
        put(&mut x, "docker_endpoint_inspection", &p);
        assert!(check(&e, &q, &x).is_err());
    }
    let mut x = r.clone();
    let mut p = object(&x, "docker_endpoint_inspection");
    p["schema_version"] = json!(2);
    put(&mut x, "docker_endpoint_inspection", &p);
    assert!(check(&e, &q, &x).is_err());
}
#[test]
fn collector6_scoped_wrapper_retains_original_and_checks_protected_selection() {
    let v: Value =
        serde_json::from_slice(include_bytes!("../tests/fixtures/collector6/scoped.json")).unwrap();
    let mut e: ClientEnrollment = serde_json::from_value(v["client"].clone()).unwrap();
    let r = &v["response"];
    let q = Request {
        schema_version: 1,
        profile: "fixed_tiny_preactivation_request_v1",
        nonce: r["nonce"].as_str().unwrap().into(),
        command_request_sha256: r["command_request_sha256"].as_str().unwrap().into(),
        generation: e.generation.clone(),
        activation_sha256: e.activation_sha256.clone(),
        target_sha256: e.target_sha256.clone(),
    };
    let retained = check(&e, &q, r).unwrap();
    assert_eq!(serde_json::to_value(&retained).unwrap(), *r);
    let inner = window_inspection_bytes(&retained, &e).unwrap();
    let parsed: Value = serde_json::from_slice(&inner).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    e.supervised_scope_selection
        .as_mut()
        .unwrap()
        .scope_reference
        .sha256 = "b".repeat(64);
    assert!(check(&e, &q, r).is_err());
    e.supervised_scope_selection = None;
    assert!(check(&e, &q, r).is_err());
}
#[test]
fn collector6_scope_selection_cannot_appear_on_old_version() {
    let v: Value =
        serde_json::from_slice(include_bytes!("../tests/fixtures/collector6/scoped.json")).unwrap();
    let mut e: ClientEnrollment = serde_json::from_value(v["client"].clone()).unwrap();
    e.schema_version = 5;
    e.profile = "fixed_tiny_collector_client_v5".into();
    assert!(validate_enrollment(&e).is_err());
    let mut v = v["client"].clone();
    v["supervised_scope_selection"] = Value::Null;
    assert!(serde_json::from_value::<ClientEnrollment>(v).is_err());
}

#[test]
fn collector6_engine_scoped_wrapper_preserves_original_and_selected_allowance() {
 let v:Value=serde_json::from_slice(include_bytes!("../tests/fixtures/collector6/engine_scoped.json")).unwrap();
 let mut e:ClientEnrollment=serde_json::from_value(v["client"].clone()).unwrap();let r=&v["response"];
 let q=Request{schema_version:1,profile:"fixed_tiny_preactivation_request_v1",nonce:r["nonce"].as_str().unwrap().into(),command_request_sha256:r["command_request_sha256"].as_str().unwrap().into(),generation:e.generation.clone(),activation_sha256:e.activation_sha256.clone(),target_sha256:e.target_sha256.clone()};
 let retained=check(&e,&q,r).unwrap();assert_eq!(serde_json::to_value(&retained).unwrap(),*r);assert!(!window_inspection_bytes(&retained,&e).unwrap().is_empty());
 e.supervised_scope_selection.as_mut().unwrap().engine_allowance_reference.as_mut().unwrap().sha256="b".repeat(64);assert!(check(&e,&q,r).is_err());
}

#[test]
fn collector6_engine_memory_wrapper_preserves_original_and_selected_allowance() {
 let v:Value=serde_json::from_slice(include_bytes!("../tests/fixtures/collector6/engine_memory_scoped.json")).unwrap();
 let mut e:ClientEnrollment=serde_json::from_value(v["client"].clone()).unwrap();let r=&v["response"];
 let q=Request{schema_version:1,profile:"fixed_tiny_preactivation_request_v1",nonce:r["nonce"].as_str().unwrap().into(),command_request_sha256:r["command_request_sha256"].as_str().unwrap().into(),generation:e.generation.clone(),activation_sha256:e.activation_sha256.clone(),target_sha256:e.target_sha256.clone()};
 let retained=check(&e,&q,r).unwrap();assert_eq!(serde_json::to_value(&retained).unwrap(),*r);assert!(!window_inspection_bytes(&retained,&e).unwrap().is_empty());
 e.supervised_scope_selection.as_mut().unwrap().engine_allowance_reference.as_mut().unwrap().sha256="b".repeat(64);assert!(check(&e,&q,r).is_err());
}
