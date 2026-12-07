//! Pure composition only: fixture responses are not provider qualification.
use lab_context::continuation::{
    catalog, compose, compose_with_policy, ComposeInput, OwnedToolResult,
};
use lab_core::investigator_tools::ToolPolicy;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn policy(permit: Option<&str>) -> ToolPolicy {
    ToolPolicy {
        schema_version: 2,
        profile: "lab_owned_experiments_v1".into(),
        evidence_grant_ids: vec!["original".into()],
        executions: vec![],
        max_result_bytes: 1048576,
        experiment_permit_ids: permit.into_iter().map(str::to_owned).collect(),
        record_ids: vec![],
    }
}
fn fixture(route: &str, new_call: bool) -> ComposeInput {
    let (name, args) = if new_call {
        ("submit_experiment", json!({"permit_id":"new-permit"}))
    } else {
        ("evidence_lookup", json!({"grant_id":"original"}))
    };
    fixture_with_call(route, policy(None), name, args)
}

fn fixture_with_call(route: &str, source_policy: ToolPolicy, name: &str, args: Value) -> ComposeInput {
    let model = if route == "anthropic_direct" {
        "claude-fable-5-1"
    } else {
        "moonshotai/kimi-k3"
    };
    let mut request = json!({"model":model,"max_tokens":128,"stream":false,
        "tools":catalog(&source_policy,route).unwrap(),"messages":[{"role":"user","content":"Question"}]});
    let continuation = if route == "anthropic_direct" {
        json!({"role":"assistant","content":[{"type":"thinking","thinking":"PRIVATE-THINKING","signature":"PRIVATE-SIGNATURE"},
            {"type":"tool_use","id":"owned-call","name":name,"input":args}]})
    } else {
        request["provider"] = json!({"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny"});
        if name == "record_prediction" {
            request["provider"]["max_price"] = json!({"prompt": 0.5, "completion": 22});
        }
        json!({"role":"assistant","content":null,"reasoning":"PRIVATE-THINKING","tool_calls":[
            {"id":"owned-call","type":"function","function":{"name":name,"arguments":serde_json::to_string(&args).unwrap()}}]})
    };
    let request_bytes = serde_json::to_vec(&request).unwrap();
    // Whitespace is intentional: the private fragment must survive unchanged.
    let private_continuation = serde_json::to_string_pretty(&continuation)
        .unwrap()
        .into_bytes();
    let normalized_report=serde_json::to_vec(&json!({"schema_version":1,"request_sha256":sha(&request_bytes),
        "response_sha256":"a".repeat(64),"response_status":200,"route":route,"requested_model":model,"returned_model":model,
        "provider_request_id":"fixture","finish_reason":if route=="anthropic_direct"{"tool_use"}else{"tool_calls"},
        "outcome":"completed","text":"","tool_calls":[{"id":"owned-call","name":name,"arguments":args}],
        "usage":{},"error_code":null,"continuation_sha256":sha(&private_continuation)})).unwrap();
    let result_bytes=br#"{"status":"completed","content":{"full_output":"complete result","number":1.2345678901234567},"exposed_evidence":[]}"#.to_vec();
    ComposeInput {
        route: route.into(),
        request_bytes,
        normalized_report,
        private_continuation,
        policy: source_policy,
        results: vec![OwnedToolResult {
            call_id: "owned-call".into(),
            result_bytes,
        }],
    }
}

#[test]
fn catalog_changes_only_in_future_request_both_families() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let input = fixture(route, false);
        let frozen = input.request_bytes.clone();
        let result = input.results[0].result_bytes.clone();
        let original = compose(input.clone()).unwrap();
        let next = compose_with_policy(input.clone(), policy(Some("new-permit"))).unwrap();
        assert_eq!(input.request_bytes, frozen);
        let old: Value = serde_json::from_slice(&original.request_bytes).unwrap();
        let future: Value = serde_json::from_slice(&next.request_bytes).unwrap();
        assert_eq!(old["messages"], future["messages"]);
        assert_eq!(
            future["tools"],
            catalog(&policy(Some("new-permit")), route).unwrap()
        );
        assert_eq!(old["tools"], catalog(&policy(None), route).unwrap());
        let output = std::str::from_utf8(&next.request_bytes).unwrap();
        assert!(output.contains(std::str::from_utf8(&input.private_continuation).unwrap()));
        let supplied = if route == "anthropic_direct" {
            future["messages"][2]["content"][0]["content"]
                .as_str()
                .unwrap()
        } else {
            future["messages"][2]["content"].as_str().unwrap()
        };
        assert_eq!(supplied.as_bytes(), result);
        let manifest: Value = serde_json::from_slice(&next.manifest_bytes).unwrap();
        let legacy: Value = serde_json::from_slice(&original.manifest_bytes).unwrap();
        assert_eq!(manifest["schema_version"], 2);
        assert_eq!(legacy["schema_version"], 1);
        assert_eq!(
            manifest["source_tool_policy_sha256"],
            legacy["tool_policy_sha256"]
        );
        assert_ne!(
            manifest["source_tool_policy_sha256"],
            manifest["future_tool_policy_sha256"]
        );
        assert!(legacy.get("future_tool_policy_sha256").is_none());
        assert_eq!(manifest["delivery"], "not_attempted");
        assert_eq!(manifest["dispatch_authorized"], false);
        let visible = std::str::from_utf8(&next.manifest_bytes).unwrap();
        assert!(!visible.contains("PRIVATE-") && !visible.contains("complete result"));
    }
}

#[test]
fn future_permission_cannot_authorize_old_call_or_skip_owned_results() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        assert!(compose_with_policy(fixture(route, true), policy(Some("new-permit"))).is_err());
        let mut missing = fixture(route, false);
        missing.results.clear();
        assert!(compose_with_policy(missing, policy(Some("new-permit"))).is_err());
        let mut unowned = fixture(route, false);
        unowned.results[0].call_id = "someone-else".into();
        assert!(compose_with_policy(unowned, policy(Some("new-permit"))).is_err());
        let mut next = policy(Some("new-permit"));
        next.experiment_permit_ids.push("new-permit".into());
        assert!(compose_with_policy(fixture(route, false), next).is_err());
    }
}

#[test]
fn future_result_limit_does_not_reinterpret_previous_full_result() {
    let mut next = policy(Some("new-permit"));
    next.max_result_bytes = 1;
    let old = fixture("anthropic_direct", false);
    assert!(old.results[0].result_bytes.len() > 1);
    assert!(compose_with_policy(old, next).is_ok());
}

#[test]
fn read_only_system_profile_cannot_gain_experiment_authority_by_catalog_change() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut input = fixture(route, false);
        input.policy.schema_version = 1;
        input.policy.profile = "lab_read_tools_v1".into();
        // The read-only catalog is identical, but its retained instruction
        // profile cannot be promoted without separately qualified preparation.
        assert!(compose_with_policy(input, policy(Some("new-permit"))).is_err());
    }
}


#[test]
fn completed_forecast_offers_the_admitted_tool_arguments_and_keeps_choice_with_the_scientist() {
    use lab_context::continuation::compose_with_permit_offer;

    let plan = "a".repeat(64);
    let permit = "new-investigation-train-permit";
    let mut cold = policy(None);
    cold.schema_version = 4;
    cold.profile = "lab_prediction_tools_v1".into();
    let mut after = cold.clone();
    after.experiment_permit_ids.push(permit.into());

    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut source = fixture_with_call(route, cold.clone(), "record_prediction",
            json!({"plan_grant_id":"original","direction":"lower"}));
        let result = json!({"status":"completed","content":{"plan_sha256":plan,"direction":"lower",
            "recorded_before_named_submissions":true,"draw_allocated":false},"exposed_evidence":[]});
        source.results[0].result_bytes = serde_json::to_vec(&result).unwrap();
        let original: Value = serde_json::from_slice(&source.request_bytes).unwrap();
        assert!(!original.to_string().contains(permit));
        let proposed = compose_with_permit_offer(source.clone(), after.clone(), &plan, 2).unwrap();
        let request: Value = serde_json::from_slice(&proposed.request_bytes).unwrap();
        let manifest: Value = serde_json::from_slice(&proposed.manifest_bytes).unwrap();
        assert_eq!(manifest["permit_offer"], json!({"permit_id":permit,"plan_sha256":plan,"responses_remaining_before_offer":2,"responses_remaining_after_offer":1}));
        assert_eq!(manifest["dispatch_authorized"], false);
        assert_eq!(request["messages"][0],original["messages"][0]);
        let messages = request["messages"].as_array().unwrap();
        let last = messages.last().unwrap();
        let offered = request["tools"].as_array().unwrap();
        let (note, schema, complete) = if route == "anthropic_direct" {
            let tool = offered.iter().find(|t| t["name"]=="submit_experiment").unwrap();
            (&last["content"][1]["text"], &tool["input_schema"], &last["content"][0]["content"])
        } else {
            assert_eq!(request["provider"], original["provider"]);
            assert_eq!(lab_context::kimi_capped::maximum_session_completion_tokens(
                &proposed.request_bytes).unwrap(), 128);
            let tool = offered.iter().find(|t| t["function"]["name"]=="submit_experiment").unwrap();
            (&last["content"], &tool["function"]["parameters"], &messages[messages.len()-2]["content"])
        };
        let note = note.as_str().unwrap();
        let args = format!(r#"{{"permit_id":"{permit}"}}"#);
        assert!(note.contains("one response left for reading the results"));
        assert!(note.contains("call the submit_experiment tool") && note.contains(&args) && note.contains("decline"));
        assert_eq!(schema["properties"]["permit_id"]["enum"], json!([permit]));
        assert_eq!(complete.as_str().unwrap().as_bytes(),source.results[0].result_bytes);
        assert!(proposed.request_bytes.windows(source.private_continuation.len()).any(|bytes| bytes == source.private_continuation));

        let last = compose_with_permit_offer(source.clone(), after.clone(), &plan, 1).unwrap();
        let last_wire = String::from_utf8(last.request_bytes).unwrap();
        let last_manifest: Value = serde_json::from_slice(&last.manifest_bytes).unwrap();
        assert!(last_wire.contains("last available response") && last_wire.contains("paid enrollment covering another response"));
        assert_eq!(last_manifest["permit_offer"]["responses_remaining_after_offer"], 0);
        assert_eq!(last_manifest["dispatch_authorized"], false);
        let previous = compose_with_policy(source.clone(),after.clone()).unwrap();
        assert!(!String::from_utf8(previous.request_bytes).unwrap().contains("If you choose to request the run"));
        assert!(compose_with_permit_offer(source.clone(),cold.clone(),&plan,2).is_err());
        let mut extra = after.clone();
        extra.experiment_permit_ids.push("other".into());
        assert!(compose_with_permit_offer(source.clone(),extra,&plan,2).is_err());
        assert!(compose_with_permit_offer(source.clone(),after.clone(),&"b".repeat(64),2).is_err());
        source.results[0].result_bytes = serde_json::to_vec(&json!({"status":"refused","content":{},"exposed_evidence":[]})).unwrap();
        assert!(compose_with_permit_offer(source,after.clone(),&plan,2).is_err());
    }
}
