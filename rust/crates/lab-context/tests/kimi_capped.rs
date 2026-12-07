use lab_context::{compile, compile_kimi_capped_v1, kimi_capped, Input};
use lab_core::investigator_tools::ToolPolicy;
use serde_json::{json, Value};

fn input() -> Input {
    let mut input: Input =
        serde_json::from_slice(include_bytes!("../fixtures/input.json")).unwrap();
    input.route = "openrouter_inferencenet".into();
    input
}

#[test]
fn existing_request_and_manifest_preserve_identity_under_default_selection() {
    let original = compile(input()).unwrap();
    assert_eq!(
        original.request_bytes,
        include_bytes!("../fixtures/kimi-request.json")
    );
    assert_eq!(
        original.request_sha256,
        "5fdd8be595288d90e13980a1804fbc5cc54435fb07aafd149474271a7c4acdf4"
    );
    assert!(kimi_capped::validate_wire(&original.request_bytes).is_err());
    let capped = compile_kimi_capped_v1(input()).unwrap();
    assert_eq!(
        capped.request_sha256,
        "708af37bf816ade9f979c47d90acd6dcc4027f00a62f7731f36648f553046578"
    );
    let manifest: Value = serde_json::from_slice(&capped.manifest_bytes).unwrap();
    assert_eq!(manifest["request_profile"], kimi_capped::PROFILE);
    assert_eq!(manifest["request_sha256"], capped.request_sha256);
    assert_eq!(manifest["dispatch_authorized"], false);
    assert_ne!(capped.manifest_sha256, original.manifest_sha256);
    let mut direct = input();
    direct.route = "anthropic_direct".into();
    assert!(compile_kimi_capped_v1(direct).is_err());
}

#[test]
fn verifier_requires_exact_decimal_tokens_and_all_route_restrictions() {
    let base = String::from_utf8(compile_kimi_capped_v1(input()).unwrap().request_bytes).unwrap();
    for (old, new) in [
        ("\"prompt\":0.5", "\"prompt\":0.50000000000000000001"),
        ("\"prompt\":0.5", "\"prompt\":5e-1"),
        ("\"prompt\":0.5", "\"prompt\":\"0.5\""),
        ("\"completion\":22", "\"completion\":22.0"),
        ("\"completion\":22", "\"completion\":23"),
        ("\"completion\":22", "\"completion\":22,\"completion\":22"),
        (
            "\"data_collection\":\"deny\"",
            "\"data_collection\":\"allow\"",
        ),
        ("[\"InferenceNet\"]", "[\"InferenceNet\",\"other\"]"),
        ("\"allow_fallbacks\":false", "\"allow_fallbacks\":true"),
        (
            "\"require_parameters\":true",
            "\"require_parameters\":false",
        ),
        ("\"stream\":false", "\"stream\":false,\"plugins\":[]"),
        ("\"stream\":false", "\"stream\":false,\"tools\":null"),
        ("\"stream\":false", "\"stream\":false,\"tools\":[]"),
        ("\"role\":\"user\"", "\"role\":\"assistant\""),
    ] {
        assert!(base.contains(old));
        assert!(
            kimi_capped::validate_wire(base.replace(old, new).as_bytes()).is_err(),
            "{new}"
        );
    }
}

#[test]
fn client_function_catalog_reaches_final_prepared_bytes() {
    let mut source = input();
    source.inventory[0].id = "grant:g1".into();
    source.ordered_ids[0] = "grant:g1".into();
    source.pinned_ids[0] = "grant:g1".into();
    source.tool_policy = Some(ToolPolicy {
        schema_version: 1,
        profile: "lab_read_tools_v1".into(),
        evidence_grant_ids: vec!["g1".into()],
        executions: vec![],
        max_result_bytes: 65536,
        experiment_permit_ids: vec![],
        record_ids: vec![],
    });
    let result = compile_kimi_capped_v1(source).unwrap();
    let mut request: Value = serde_json::from_slice(&result.request_bytes).unwrap();
    assert_eq!(request["tools"][0]["function"]["name"], "evidence_lookup");
    assert_eq!(
        request["provider"]["max_price"],
        json!({"prompt":0.5,"completion":22})
    );
    for tool in [
        json!({"type":"web_search"}),
        json!({"type":"function","function":{"name":"x","parameters":{},"description":null}}),
    ] {
        request["tools"] = json!([tool]);
        assert!(kimi_capped::validate_wire(&serde_json::to_vec(&request).unwrap()).is_err());
    }
}

#[test]
fn session_opt_out_is_explicit_and_preserves_the_legacy_request() {
    let legacy = lab_context::compile_kimi_session_capped_v1(input()).unwrap();
    let successor = lab_context::compile_kimi_session_web_off_v2(input()).unwrap();
    let mut request: Value = serde_json::from_slice(&successor.request_bytes).unwrap();
    assert_eq!(request.as_object_mut().unwrap().remove("plugins"), Some(json!([{"id":"web","enabled":false}])));
    assert_eq!(request, serde_json::from_slice::<Value>(&legacy.request_bytes).unwrap());
    let manifest: Value = serde_json::from_slice(&successor.manifest_bytes).unwrap();
    assert_eq!(manifest["request_profile"], kimi_capped::WEB_OFF_SESSION_PROFILE);
    assert_ne!(successor.request_sha256, legacy.request_sha256);
    assert!(kimi_capped::session_opening_tokens(&successor.request_bytes).is_ok());
    assert!(kimi_capped::maximum_completion_tokens(&successor.request_bytes).is_err());
    assert!(kimi_capped::profiled_session_tokens(&legacy.request_bytes, true).is_err());
    assert!(kimi_capped::profiled_session_tokens(&successor.request_bytes, false).is_err());
    for invalid in [Value::Null, json!([]), json!([{"id":"web","enabled":true}]),
                    json!([{"id":"web","enabled":false,"engine":"auto"}]),
                    json!([{"id":"web","enabled":false},{"id":"web","enabled":true}])] {
        request["plugins"] = invalid;
        assert!(kimi_capped::maximum_session_completion_tokens(&serde_json::to_vec(&request).unwrap()).is_err());
    }
}
