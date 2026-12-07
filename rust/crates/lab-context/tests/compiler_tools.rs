use lab_context::{compile, continuation, Input, TOOLS_SYSTEM_INSTRUCTION};

#[test]
fn fable_output_limit_recovery_preserves_the_owned_message_prefix() {
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    let request = br#"{"model":"claude-fable-5-1","stream":false,"max_tokens":512,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"call","name":"record_prediction","input":{"value":1.0}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"call","content":"forecast recorded"}]}]}"#;
    let report = json!({
        "schema_version":1, "request_sha256":format!("{:x}", Sha256::digest(request)),
        "response_status":200, "route":"anthropic_direct", "requested_model":"claude-fable-5-1",
        "returned_model":"claude-fable-5-1", "outcome":"incomplete", "finish_reason":"max_tokens",
        "text":"", "tool_calls":[], "usage":{"output_tokens":512,"output_tokens_details":{"thinking_tokens":512}}
    });
    let encode = |value: &Value| serde_json::to_vec(value).unwrap();
    let composed = continuation::compose_fable_output_limit_recovery(request, &encode(&report), 4096).unwrap();
    let mut expected: Value = serde_json::from_slice(request).unwrap();
    expected["max_tokens"] = json!(4096);
    assert_eq!(serde_json::from_slice::<Value>(&composed.request_bytes).unwrap(), expected);
    assert!(String::from_utf8(composed.request_bytes).unwrap().contains(r#""value":1.0"#));
    assert!(continuation::compose_fable_output_limit_recovery(request, &encode(&report), 512).is_err());
    for (field, replacement) in [
        ("outcome", json!("refused")), ("finish_reason", json!("pause_turn")),
        ("request_sha256", json!("bad")), ("text", json!("partial answer")),
        ("tool_calls", json!([{"name":"record_prediction"}])),
    ] {
        let mut rejected = report.clone();
        rejected[field] = replacement;
        assert!(continuation::compose_fable_output_limit_recovery(request, &encode(&rejected), 4096).is_err());
    }
}
use lab_core::investigator_tools::ToolPolicy;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn fixture() -> Input {
    let mut value: Input =
        serde_json::from_slice(include_bytes!("../fixtures/input.json")).unwrap();
    value.inventory[0].id = "grant:g1".into();
    value.ordered_ids[0] = "grant:g1".into();
    value.pinned_ids[0] = "grant:g1".into();
    value.tool_policy = Some(ToolPolicy {
        schema_version: 1,
        profile: "lab_read_tools_v1".into(),
        evidence_grant_ids: vec!["g1".into()],
        executions: vec![],
        max_result_bytes: 65536,
        experiment_permit_ids: vec![],
        record_ids: vec![],
    });
    value
}
#[test]
fn initial_request_actually_advertises_exact_catalog_and_manifest() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut input = fixture();
        input.route = route.into();
        let expected = continuation::catalog(input.tool_policy.as_ref().unwrap(), route).unwrap();
        let output = compile(input).unwrap();
        let request: Value = serde_json::from_slice(&output.request_bytes).unwrap();
        let manifest: Value = serde_json::from_slice(&output.manifest_bytes).unwrap();
        assert_eq!(request["tools"], expected);
        let expected_hash = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&expected).unwrap())
        );
        assert_eq!(manifest["tool_catalog"]["sha256"], expected_hash);
        assert_eq!(manifest["tool_catalog"]["dispatch_authorized"], false);
        let system = if route == "anthropic_direct" {
            &request["system"]
        } else {
            &request["messages"][0]["content"]
        };
        assert_eq!(system, TOOLS_SYSTEM_INSTRUCTION);
    }
}
#[test]
fn initial_catalog_cannot_bypass_absent_or_excluded_evidence() {
    let mut absent = fixture();
    absent.tool_policy.as_mut().unwrap().evidence_grant_ids = vec!["missing".into()];
    assert!(compile(absent).is_err());
    let mut excluded = fixture();
    excluded.ordered_ids.remove(0);
    excluded.pinned_ids.clear();
    excluded.excluded_ids.push("grant:g1".into());
    excluded.inventory[0].content = None;
    assert!(compile(excluded).is_err());
}

#[test]
fn schema_five_retains_the_hosted_study_compiler_identity_for_both_routes() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut input = fixture();
        input.route = route.into();
        let grants: Vec<_> = (1..=5).map(|index| format!("g{index}")).collect();
        let original = input.inventory[0].clone();
        input.inventory = grants.iter().map(|grant| {
            let mut material = original.clone();
            material.id = format!("grant:{grant}");
            material
        }).collect();
        input.ordered_ids = input.inventory.iter().map(|material| material.id.clone()).collect();
        input.excluded_ids.clear();
        let tool_policy = input.tool_policy.as_mut().unwrap();
        tool_policy.schema_version = 5;
        tool_policy.profile = lab_core::investigator_tools::study::PROFILE.into();
        tool_policy.evidence_grant_ids = grants;
        tool_policy.max_result_bytes = 1_048_576;

        let compiled = compile(input).unwrap();
        let request: Value = serde_json::from_slice(&compiled.request_bytes).unwrap();
        let manifest: Value = serde_json::from_slice(&compiled.manifest_bytes).unwrap();
        assert_eq!(manifest["compiler_version"], "lab-context.fresh-originals.v1");
        assert_eq!(manifest["system"]["sha256"],
            "878b268ef27eb56ce66402f64db3742151f27858956338d6a660f50a793e3bb2");
        let tools: Vec<_> = request["tools"].as_array().unwrap().iter().map(|tool| {
            if route == "anthropic_direct" { tool["name"].as_str().unwrap() }
            else { tool["function"]["name"].as_str().unwrap() }
        }).collect();
        assert_eq!(tools, ["evidence_lookup", "submit_forecast", "record_notebook"]);
        assert_eq!(manifest["tool_catalog"]["dispatch_authorized"], false);
    }
}
