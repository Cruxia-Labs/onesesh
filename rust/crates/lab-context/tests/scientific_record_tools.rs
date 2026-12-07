//! Both provider encodings use complete generated record snapshots. No network.
use lab_context::{
    compile,
    continuation::{catalog, compose, compose_with_policy, ComposeInput, OwnedToolResult},
    Input, SCIENTIFIC_SYSTEM_INSTRUCTION,
};
use lab_core::investigator_tools::{ToolPolicy, SCIENTIFIC_PROFILE};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn policy() -> ToolPolicy {
    ToolPolicy {
        schema_version: 3,
        profile: SCIENTIFIC_PROFILE.into(),
        evidence_grant_ids: vec![],
        executions: vec![],
        max_result_bytes: 65536,
        experiment_permit_ids: vec![],
        record_ids: vec!["named-record".into()],
    }
}
fn input(route: &str, record: &str) -> ComposeInput {
    let model = if route == "anthropic_direct" {
        "claude-fable-5-1"
    } else {
        "moonshotai/kimi-k3"
    };
    let args = json!({"record_id":record});
    let mut request = json!({"model":model,"max_tokens":512,"stream":false,"tools":catalog(&policy(),route).unwrap(),
        "messages":[{"role":"user","content":"Read the named interpretation and its concerns"}]});
    let continuation = if route == "anthropic_direct" {
        request["system"] = json!(SCIENTIFIC_SYSTEM_INSTRUCTION);
        json!({"role":"assistant","content":[{"type":"thinking","thinking":"private reasoning","signature":"private signature"},
            {"type":"tool_use","id":"record-read","name":"scientific_record","input":args}]})
    } else {
        request["provider"] = json!({"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny"});
        json!({"role":"assistant","content":null,"reasoning":"private reasoning","tool_calls":[{"id":"record-read","type":"function",
            "function":{"name":"scientific_record","arguments":serde_json::to_string(&args).unwrap()}}]})
    };
    let request_bytes = serde_json::to_vec(&request).unwrap();
    let private_continuation = serde_json::to_string_pretty(&continuation)
        .unwrap()
        .into_bytes();
    let normalized_report=serde_json::to_vec(&json!({"schema_version":1,"request_sha256":sha(&request_bytes),"response_sha256":"a".repeat(64),
        "response_status":200,"route":route,"requested_model":model,"returned_model":model,"provider_request_id":"fixed-fixture",
        "finish_reason":if route=="anthropic_direct"{"tool_use"}else{"tool_calls"},"outcome":"completed","text":"",
        "tool_calls":[{"id":"record-read","name":"scientific_record","arguments":args}],"usage":{},"error_code":null,
        "continuation_sha256":sha(&private_continuation)})).unwrap();
    let body = json!({"status":"completed","content":{"document_json":"{\"statement\":\"Complete interpretation with unicode α and no confidence claim\"}",
        "review_state":{"version":4,"open_review_ids":["one","two"]},"open_reviews":[{"review_id":"one","reason":"source correction"},{"review_id":"two","reason":"new contradiction"}],
        "complete_record_document":true,"complete_open_review_metadata":true,"supporting_corpus_included":false,
        "review_snapshot_notice":"As of retrieval; later reviews do not rewrite this snapshot.","scientific_validity_established":false},"exposed_evidence":["b".repeat(64)]});
    ComposeInput {
        route: route.into(),
        request_bytes,
        normalized_report,
        private_continuation,
        policy: policy(),
        results: vec![OwnedToolResult {
            call_id: "record-read".into(),
            result_bytes: serde_json::to_vec(&body).unwrap(),
        }],
    }
}
#[test]
fn complete_as_of_record_result_reaches_both_routes_without_private_manifest_leakage() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let input = input(route, "named-record");
        let original = input.request_bytes.clone();
        let expected = input.results[0].result_bytes.clone();
        let result = compose(input.clone()).unwrap();
        assert_eq!(input.request_bytes, original);
        assert!(std::str::from_utf8(&result.request_bytes)
            .unwrap()
            .contains(std::str::from_utf8(&input.private_continuation).unwrap()));
        let value: Value = serde_json::from_slice(&result.request_bytes).unwrap();
        let supplied = if route == "anthropic_direct" {
            value["messages"][2]["content"][0]["content"]
                .as_str()
                .unwrap()
        } else {
            value["messages"][2]["content"].as_str().unwrap()
        };
        assert_eq!(supplied.as_bytes(), expected);
        let manifest = String::from_utf8(result.manifest_bytes).unwrap();
        assert!(!manifest.contains("Complete interpretation"));
        assert!(!manifest.contains("private reasoning"));
        assert!(!manifest.contains("new contradiction"));
    }
}
#[test]
fn named_scope_and_full_result_limit_fail_closed_without_truncation() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        assert!(compose(input(route, "not-scoped")).is_err());
        let mut absent = input(route, "named-record");
        absent.results.clear();
        assert!(compose(absent).is_err());
        let mut large = input(route, "named-record");
        let mut content: Value = serde_json::from_slice(&large.results[0].result_bytes).unwrap();
        content["content"]["document_json"] = json!("x".repeat(65536));
        large.results[0].result_bytes = serde_json::to_vec(&content).unwrap();
        assert!(compose(large).is_err());
    }
}
#[test]
fn future_record_scope_changes_only_next_catalog_and_cannot_upgrade_old_profiles() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let input = input(route, "named-record");
        let mut next = policy();
        next.record_ids.push("newly-published".into());
        let ordinary: Value =
            serde_json::from_slice(&compose(input.clone()).unwrap().request_bytes).unwrap();
        let future: Value = serde_json::from_slice(
            &compose_with_policy(input.clone(), next.clone())
                .unwrap()
                .request_bytes,
        )
        .unwrap();
        assert_eq!(ordinary["messages"], future["messages"]);
        assert_eq!(future["tools"], catalog(&next, route).unwrap());
        let mut old = policy();
        old.schema_version = 2;
        old.profile = "lab_owned_experiments_v1".into();
        old.record_ids.clear();
        assert!(compose_with_policy(input, old).is_err());
    }
}
#[test]
fn fresh_request_uses_scientific_instruction_and_exposes_only_named_catalog() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut input: Input =
            serde_json::from_slice(include_bytes!("../fixtures/input.json")).unwrap();
        input.route = route.into();
        input.tool_policy = Some(policy());
        let output = compile(input).unwrap();
        let request: Value = serde_json::from_slice(&output.request_bytes).unwrap();
        assert_eq!(request["tools"], catalog(&policy(), route).unwrap());
        let system = if route == "anthropic_direct" {
            &request["system"]
        } else {
            &request["messages"][0]["content"]
        };
        assert_eq!(system, SCIENTIFIC_SYSTEM_INSTRUCTION);
        assert!(!String::from_utf8(output.request_bytes)
            .unwrap()
            .contains("Complete interpretation"));
    }
}
