use lab_context::continuation::{
    catalog, compose, compose_owner_followup, validate_offered, ComposeInput, OwnedToolResult,
};
use lab_core::investigator_tools::{ExecutionReadScope, ToolPolicy};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn policy() -> ToolPolicy {
    ToolPolicy {
        schema_version: 1,
        profile: "lab_read_tools_v1".into(),
        evidence_grant_ids: vec!["evidence".into()],
        executions: vec![ExecutionReadScope {
            execution_id: "experiment".into(),
            grant_ids: vec!["output".into()],
        }],
        max_result_bytes: 1024 * 1024,
        experiment_permit_ids: vec![],
        record_ids: vec![],
    }
}
fn model(route: &str) -> &'static str {
    if route == "anthropic_direct" {
        "claude-fable-5-1"
    } else {
        "moonshotai/kimi-k3"
    }
}
fn call(id: &str, name: &str, arguments: Value) -> Value {
    json!({"id":id,"name":name,"arguments":arguments})
}
fn result(id: &str, status: &str, content: Value) -> OwnedToolResult {
    OwnedToolResult {
        call_id: id.into(),
        result_bytes: serde_json::to_vec(&json!({"status":status,"content":content,
        "exposed_evidence":if status=="completed"{vec!["a".repeat(64)]}else{Vec::<String>::new()}}))
        .unwrap(),
    }
}
fn fixture(route: &str, calls: Vec<Value>, results: Vec<OwnedToolResult>) -> ComposeInput {
    let mut request = json!({"model":model(route),"max_tokens":512,"stream":false,
        "messages":[{"role":"user","content":"Original question and admitted context"}],"tools":catalog(&policy(),route).unwrap()});
    let continuation = if route == "anthropic_direct" {
        request["system"] = json!("Original system instruction");
        let mut content = vec![
            json!({"type":"thinking","thinking":"PRIVATE_THINKING","signature":"PRIVATE_SIGNATURE"}),
            json!({"type":"text","text":"Visible request"}),
        ];
        content.extend(calls.iter().map(|call|json!({"type":"tool_use","id":call["id"],"name":call["name"],"input":call["arguments"]})));
        json!({"role":"assistant","content":content})
    } else {
        request["provider"] = json!({"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny"});
        request["messages"] = json!([{"role":"system","content":"Original system instruction"},
            {"role":"user","content":"Original question and admitted context"}]);
        json!({"role":"assistant","content":"Visible request","reasoning":"PRIVATE_THINKING",
            "reasoning_details":[{"type":"reasoning.encrypted","data":"PRIVATE_SIGNATURE"}],
            "tool_calls":calls.iter().map(|call|json!({"id":call["id"],"type":"function","function":{
                "name":call["name"],"arguments":serde_json::to_string(&call["arguments"]).unwrap()}})).collect::<Vec<_>>()})
    };
    let request_bytes = serde_json::to_vec(&request).unwrap();
    let private_continuation = serde_json::to_vec(&continuation).unwrap();
    let normalized_report=serde_json::to_vec(&json!({"schema_version":1,"request_sha256":sha(&request_bytes),
        "response_sha256":"b".repeat(64),"response_status":200,"route":route,"requested_model":model(route),
        "returned_model":model(route),"provider_request_id":"request-fixture","finish_reason":if route=="anthropic_direct"{"tool_use"}else{"tool_calls"},
        "outcome":"completed","text":"Visible request","tool_calls":calls,"usage":{"input_tokens":9},
        "error_code":null,"continuation_sha256":sha(&private_continuation)})).unwrap();
    ComposeInput {
        route: route.into(),
        request_bytes,
        normalized_report,
        private_continuation,
        policy: policy(),
        results,
    }
}
fn standard(route: &str) -> ComposeInput {
    fixture(
        route,
        vec![
            call(
                "read-one",
                "evidence_lookup",
                json!({"grant_id":"evidence"}),
            ),
            call(
                "read-two",
                "experiment_result",
                json!({"execution_id":"experiment","attempt_id":"attempt","collection_id":"collection"}),
            ),
        ],
        vec![
            result(
                "read-two",
                "completed",
                json!({"artifacts":[{"content":"FULL_EXPERIMENT_OUTPUT"}]}),
            ),
            result(
                "read-one",
                "completed",
                json!({"artifacts":[{"content":"FULL_EVIDENCE_CONTENT"}]}),
            ),
        ],
    )
}

fn comparison_reports() -> [lab_context::continuation::MatchedReport; 2] {
    ["parent", "child"].map(|arm| {
        let bytes = format!("{{ \"split\": \"dev\", \"metrics\": {{\"post_edit_mse\": 2.50e-1}}, \"valid_post_edit_scalars\": 17, \"test_note\": \"{arm}\" }}\n").into_bytes();
        lab_context::continuation::MatchedReport {
            source: lab_core::investigator_tools::matched_reports::ReportSource {
                arm, execution_id: format!("exec-{arm}"), collection_id: format!("collection-{arm}"),
                evaluation_id: format!("evaluation-{arm}"), grant_id: format!("grant-{arm}"), grant_version: 2,
                sha256: sha(&bytes), size_bytes: bytes.len() as u64,
            }, bytes,
        }
    })
}

#[test]
fn matched_reports_are_full_granted_originals_after_owned_results_with_exact_manifest_locations() {
    use lab_context::continuation::compose_with_matched_reports;
    let input = standard("anthropic_direct");
    let prior = compose(input.clone()).unwrap();
    let baseline: Value = serde_json::from_slice(&prior.request_bytes).unwrap();
    let reports = comparison_reports();
    let originals = reports.each_ref().map(|r| r.bytes.clone());
    let composed = compose_with_matched_reports(input, reports).unwrap();
    let request: Value = serde_json::from_slice(&composed.request_bytes).unwrap();
    let manifest: Value = serde_json::from_slice(&composed.manifest_bytes).unwrap();
    let old = baseline["messages"][2]["content"].as_array().unwrap();
    let new = request["messages"][2]["content"].as_array().unwrap();
    assert_eq!(old, &new[..old.len()]);
    assert_eq!(request["messages"][1], baseline["messages"][1]);
    assert_eq!(request["tools"], baseline["tools"]);
    assert!(new[old.len()..].iter().all(|b| b["type"] == "text" && b.get("tool_use_id").is_none()));
    for (i, report) in manifest["matched_evaluation_reports"].as_array().unwrap().iter().enumerate() {
        let index = report["request_block_index"].as_u64().unwrap() as usize;
        assert_eq!(new[index]["text"].as_str().unwrap().as_bytes(), originals[i]);
        assert_eq!(report["source"]["sha256"], sha(&originals[i]));
        assert_eq!(report["request_jsonpath"], format!("$.messages[2].content[{index}].text"));
    }
    assert_eq!(manifest["occurrences"].as_array().unwrap().len(), old.len());
    assert_eq!(manifest["dispatch_authorized"], false);
}

#[test]
fn kimi_matched_reports_follow_all_owned_tool_messages_on_the_same_restricted_route() {
    use lab_context::continuation::compose_with_matched_reports;
    // This fixed HTTP observation is also checked by the production Python normalizer.
    let fixture: Value = serde_json::from_slice(include_bytes!("../fixtures/kimi-matched-source.json")).unwrap();
    let mut input = standard("openrouter_inferencenet");
    assert_eq!(input.request_bytes, serde_json::to_vec(&fixture["request"]).unwrap());
    input.normalized_report = serde_json::to_vec(&fixture["normalized_report"]).unwrap();
    input.private_continuation = serde_json::to_vec(&fixture["private_continuation"]).unwrap();
    assert_eq!(fixture["normalized_report"]["response_sha256"],
        sha(&serde_json::to_vec(&fixture["transport"]["body"]).unwrap()));
    let baseline = compose(input.clone()).unwrap();
    let mut reports = comparison_reports();
    // Check byte offsets, JSON escaping, and exact original whitespace across a Unicode boundary.
    let text = String::from_utf8(reports[0].bytes.clone()).unwrap().replace("parent", "parent Ω");
    reports[0].bytes = text.into_bytes();
    reports[0].source.size_bytes = reports[0].bytes.len() as u64;
    reports[0].source.sha256 = sha(&reports[0].bytes);
    let originals = reports.each_ref().map(|r| r.bytes.clone());
    let composed = compose_with_matched_reports(input.clone(), reports).unwrap();
    let request: Value = serde_json::from_slice(&composed.request_bytes).unwrap();
    let prior: Value = serde_json::from_slice(&baseline.request_bytes).unwrap();
    let manifest: Value = serde_json::from_slice(&composed.manifest_bytes).unwrap();
    let prior_manifest: Value = serde_json::from_slice(&baseline.manifest_bytes).unwrap();
    let messages = request["messages"].as_array().unwrap();
    let last = messages.len() - 1;
    assert_eq!(messages[..last], prior["messages"].as_array().unwrap()[..]);
    assert_eq!(request["tools"], prior["tools"]);
    assert_eq!(request["provider"], prior["provider"]);
    assert_eq!(request["model"], "moonshotai/kimi-k3");
    assert_eq!(manifest["occurrences"], prior_manifest["occurrences"]);
    assert_eq!(manifest["private_continuation"]["sha256"], sha(&input.private_continuation));
    assert_eq!(messages[last]["role"], "user");
    assert!(messages[last].get("tool_call_id").is_none());
    assert_eq!(manifest["schema_version"], 4);
    assert_eq!(manifest["dispatch_authorized"], false);
    assert_eq!(manifest["delivery"], "not_attempted");
    let text = messages[last]["content"].as_str().unwrap();
    let inventory = manifest["matched_evaluation_reports"].as_array().unwrap();
    assert_eq!(inventory.len(), 2);
    for (arm, row) in inventory.iter().enumerate() {
        let start = row["utf8_start"].as_u64().unwrap() as usize;
        let end = row["utf8_end"].as_u64().unwrap() as usize;
        assert_eq!(row["request_message_index"], last);
        assert_eq!(row["request_jsonpath"], format!("$.messages[{last}].content"));
        assert_eq!(&text.as_bytes()[start..end], &originals[arm]);
        assert_eq!(row["source"]["sha256"], sha(&originals[arm]));
    }
    let mut mismatched = input.clone();
    mismatched.results[0].call_id = "other-investigator".into();
    assert!(compose_with_matched_reports(mismatched, comparison_reports()).is_err());
    let mut substituted = input;
    let mut request: Value = serde_json::from_slice(&substituted.request_bytes).unwrap();
    request["provider"]["allow_fallbacks"] = json!(true);
    substituted.request_bytes = serde_json::to_vec(&request).unwrap();
    rebind(&mut substituted);
    assert!(compose_with_matched_reports(substituted, comparison_reports()).is_err());
}

#[test]
fn capped_kimi_sessions_keep_the_exact_original_route_and_prices_on_ordinary_and_matched_returns() {
    use lab_context::continuation::compose_with_matched_reports;
    let mut input = standard("openrouter_inferencenet");
    let mut request: Value = serde_json::from_slice(&input.request_bytes).unwrap();
    request["provider"]["max_price"] = json!({"prompt":0.5,"completion":22});
    input.request_bytes = serde_json::to_vec(&request).unwrap();
    rebind(&mut input);
    for composed in [compose(input.clone()).unwrap(),
                     compose_with_matched_reports(input.clone(), comparison_reports()).unwrap()] {
        let actual: Value = serde_json::from_slice(&composed.request_bytes).unwrap();
        assert_eq!(actual["provider"], request["provider"]);
        assert_eq!(actual["model"], "moonshotai/kimi-k3");
    }
    let rounded = String::from_utf8(input.request_bytes.clone()).unwrap()
        .replace("\"prompt\":0.5", "\"prompt\":0.500000000000000001");
    input.request_bytes = rounded.into_bytes();
    rebind(&mut input);
    assert!(compose_with_matched_reports(input, comparison_reports()).is_err());
}

#[test]
fn matched_reports_refuse_mismatched_bytes_role_grant_missing_metric_or_unowned_result() {
    use lab_context::continuation::compose_with_matched_reports;
    let input = standard("anthropic_direct");
    let mut incomplete = input.clone();
    incomplete.results.pop();
    assert!(compose_with_matched_reports(incomplete, comparison_reports()).is_err());
    for problem in ["wrong_hash", "wrong_size", "wrong_arm", "same_grant", "missing_endpoint"] {
        let mut reports = comparison_reports();
        match problem {
            "wrong_hash" => reports[1].source.sha256 = "0".repeat(64),
            "wrong_size" => reports[0].source.size_bytes += 1,
            "wrong_arm" => reports.swap(0, 1),
            "same_grant" => reports[1].source.grant_id = reports[0].source.grant_id.clone(),
            _ => {
                reports[0].bytes = b"{}".to_vec();
                reports[0].source.sha256 = sha(&reports[0].bytes);
                reports[0].source.size_bytes = 2;
            }
        }
        assert!(compose_with_matched_reports(input.clone(), reports).is_err(), "{problem}");
    }
}

#[test]
fn fable_owner_followup_preserves_history_and_advertises_the_fixed_permit() {
    let mut input = fixture("anthropic_direct", vec![], vec![]);
    input.policy.schema_version = 4;
    input.policy.profile = lab_core::investigator_tools::prediction::PROFILE.into();
    let mut prior: Value = serde_json::from_slice(&input.request_bytes).unwrap();
    prior["tools"] = catalog(&input.policy, &input.route).unwrap();
    input.request_bytes = serde_json::to_vec(&prior).unwrap();
    let mut report: Value = serde_json::from_slice(&input.normalized_report).unwrap();
    report["finish_reason"] = json!("end_turn");
    report["request_sha256"] = json!(sha(&input.request_bytes));
    input.normalized_report = serde_json::to_vec(&report).unwrap();
    let body = b"Use the fixed permit if the retained evidence warrants the experiment.";
    let mut policy = input.policy.clone();
    policy.experiment_permit_ids = vec!["fixed-training".into()];
    let composed = compose_owner_followup(input.clone(), body, policy.clone()).unwrap();
    let new: Value = serde_json::from_slice(&composed.request_bytes).unwrap();
    let manifest: Value = serde_json::from_slice(&composed.manifest_bytes).unwrap();
    assert_eq!(new["system"], prior["system"]);
    assert_eq!(new["messages"][0], prior["messages"][0]);
    assert_eq!(new["messages"][1], serde_json::from_slice::<Value>(&input.private_continuation).unwrap());
    assert_eq!(new["messages"][2], json!({"role":"user","content":std::str::from_utf8(body).unwrap()}));
    assert_eq!(new["tools"], catalog(&policy, &input.route).unwrap());
    assert!(new["tools"].as_array().unwrap().iter().any(|tool| tool["name"] == "submit_experiment"));
    assert_eq!(manifest["owner_message_sha256"], sha(body));
    assert_eq!(manifest["dispatch_authorized"], false);
    assert!(compose(input.clone()).is_err());
    report["finish_reason"] = json!("max_tokens");
    input.normalized_report = serde_json::to_vec(&report).unwrap();
    assert!(compose_owner_followup(input, body, policy).is_err());
}

#[test]
fn kimi_owner_followup_preserves_tool_history_full_outcome_and_private_return() {
    use lab_context::continuation::compose_owner_followup_with_evidence;
    let mut tools = standard("openrouter_inferencenet");
    let mut request: Value = serde_json::from_slice(&tools.request_bytes).unwrap();
    request["provider"]["max_price"] = json!({"prompt":0.5,"completion":22});
    request["plugins"] = json!([{"id":"web","enabled":false}]);
    tools.request_bytes = serde_json::to_vec(&request).unwrap();
    rebind(&mut tools);
    let with_results = compose(tools).unwrap();
    let mut turn = fixture("openrouter_inferencenet", vec![], vec![]);
    turn.request_bytes = with_results.request_bytes;
    let mut report: Value = serde_json::from_slice(&turn.normalized_report).unwrap();
    report["finish_reason"] = json!("stop");
    turn.normalized_report = serde_json::to_vec(&report).unwrap();
    let prior: Value = serde_json::from_slice(&turn.request_bytes).unwrap();
    let history = prior["messages"].as_array().unwrap();
    assert_eq!(history.last().unwrap()["role"], "tool");
    let evidence = "α \"source\"\n".repeat(16000);
    let grant = lab_core::science::GrantBinding {
        artifact_sha256: sha(evidence.as_bytes()), grant_id: "shared-outcomes".into(), version: 3,
    };
    for calls in [None, Some(Value::Null), Some(json!([]))] {
        let mut assistant: Value = serde_json::from_slice(&turn.private_continuation).unwrap();
        assistant.as_object_mut().unwrap().remove("tool_calls");
        if let Some(calls) = calls { assistant["tool_calls"] = calls; }
        turn.private_continuation = serde_json::to_vec(&assistant).unwrap();
        rebind(&mut turn);
        let next = compose_owner_followup_with_evidence(turn.clone(), b"Revise.", turn.policy.clone(),
            Some((&grant, evidence.as_bytes()))).unwrap();
        assert_eq!(lab_context::kimi_capped::profiled_session_tokens(&next.request_bytes, true).unwrap(), 512);
        let wire: Value = serde_json::from_slice(&next.request_bytes).unwrap();
        let messages = wire["messages"].as_array().unwrap();
        assert_eq!(&messages[..history.len()], history);
        assert_eq!(messages[history.len()], assistant);
        assert_eq!(wire["provider"], prior["provider"]);
        assert_eq!(wire["plugins"], prior["plugins"]);
        let manifest: Value = serde_json::from_slice(&next.manifest_bytes).unwrap();
        let loc = &manifest["evidence"];
        assert_eq!(loc["grant"]["artifact_sha256"], grant.artifact_sha256);
        let user = messages[loc["request_message_index"].as_u64().unwrap() as usize]["content"].as_str().unwrap().as_bytes();
        assert_eq!(&user[loc["utf8_start"].as_u64().unwrap() as usize..loc["utf8_end"].as_u64().unwrap() as usize], evidence.as_bytes());
        assert!(!String::from_utf8(next.manifest_bytes).unwrap().contains("PRIVATE_"));
        let mut revision = turn.clone();
        revision.request_bytes = next.request_bytes;
        rebind(&mut revision);
        let returned = compose_owner_followup(revision.clone(), b"Return to the revised conclusion.", revision.policy.clone()).unwrap();
        assert_eq!(lab_context::kimi_capped::profiled_session_tokens(&returned.request_bytes, true).unwrap(), 512);
        for replacement in [json!({"role":"tool","tool_call_id":"unowned","content":"x"}), assistant.clone()] {
            let mut bad = wire.clone();
            *bad["messages"].as_array_mut().unwrap().last_mut().unwrap() = replacement;
            assert!(lab_context::kimi_capped::profiled_session_tokens(&serde_json::to_vec(&bad).unwrap(), true).is_err());
        }
    }
    assert!(compose_owner_followup_with_evidence(turn.clone(), b"Revise.", turn.policy.clone(),
        Some((&grant, &evidence.as_bytes()[1..]))).is_err());
    for key in ["finish_reason", "returned_model", "route"] {
        let mut bad = turn.clone();
        let mut report: Value = serde_json::from_slice(&bad.normalized_report).unwrap();
        report[key] = json!("different");
        bad.normalized_report = serde_json::to_vec(&report).unwrap();
        assert!(compose_owner_followup(bad, b"Revise.", turn.policy.clone()).is_err());
    }
}
fn rebind(input: &mut ComposeInput) {
    let mut report: Value = serde_json::from_slice(&input.normalized_report).unwrap();
    report["request_sha256"] = json!(sha(&input.request_bytes));
    report["continuation_sha256"] = json!(sha(&input.private_continuation));
    input.normalized_report = serde_json::to_vec(&report).unwrap();
}

#[test]
fn kimi_indexed_tool_continuation_retains_history_and_delivers_results_by_id() {
    let mut input = standard("openrouter_inferencenet");
    let ordinary = compose(input.clone()).unwrap();
    let mut indexed: Value = serde_json::from_slice(&input.private_continuation).unwrap();
    indexed["tool_calls"][0]["index"] = json!(0);
    indexed["tool_calls"][1]["index"] = json!(1);
    input.private_continuation = serde_json::to_vec(&indexed).unwrap();
    rebind(&mut input);
    validate_offered(&input).unwrap();
    assert_eq!(compose(input.clone()).unwrap().request_bytes, ordinary.request_bytes);
    for invalid in [json!(0), json!(1.0), json!("1"), json!(true), Value::Null] {
        indexed["tool_calls"][1]["index"] = invalid;
        input.private_continuation = serde_json::to_vec(&indexed).unwrap();
        rebind(&mut input);
        assert!(validate_offered(&input).is_err());
    }
}

#[test]
fn direct_tool_caller_is_retained_in_evidence_and_omitted_on_the_wire() {
    let mut input = standard("anthropic_direct");
    let clean = compose(input.clone()).unwrap();
    let mut private: Value = serde_json::from_slice(&input.private_continuation).unwrap();
    private["content"][2]["caller"] = json!({"type":"direct"});
    input.private_continuation = serde_json::to_vec(&private).unwrap();
    rebind(&mut input);
    validate_offered(&input).unwrap();
    let replay = compose(input.clone()).unwrap();
    assert_eq!(replay.request_bytes, clean.request_bytes);
    let manifest: Value = serde_json::from_slice(&replay.manifest_bytes).unwrap();
    assert_eq!(manifest["private_continuation"]["sha256"], sha(&input.private_continuation));
    private["content"][2]["caller"] = json!({"type":"unknown"});
    input.private_continuation = serde_json::to_vec(&private).unwrap();
    rebind(&mut input);
    assert!(compose(input).is_err());
}

#[test]
fn admitted_experiment_catalog_and_complete_result_preserve_both_routes() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut input = fixture(
            route,
            vec![call(
                "experiment-call",
                "submit_experiment",
                json!({"permit_id":"p1"}),
            )],
            vec![result(
                "experiment-call",
                "completed",
                json!({"outputs":[{"content":"FULL_TINY_RESULT"}]}),
            )],
        );
        input.policy.schema_version = 2;
        input.policy.profile = "lab_owned_experiments_v1".into();
        input.policy.experiment_permit_ids = vec!["p1".into()];
        let mut request: Value = serde_json::from_slice(&input.request_bytes).unwrap();
        request["tools"] = catalog(&input.policy, route).unwrap();
        input.request_bytes = serde_json::to_vec(&request).unwrap();
        rebind(&mut input);
        validate_offered(&input).unwrap();
        let composed = compose(input).unwrap();
        assert!(String::from_utf8(composed.request_bytes)
            .unwrap()
            .contains("FULL_TINY_RESULT"));
    }
}

#[test]
fn an_unoffered_experiment_cannot_receive_a_claimed_success() {
    let mut input = fixture(
        "anthropic_direct",
        vec![call(
            "experiment-call",
            "submit_experiment",
            json!({"permit_id":"outside"}),
        )],
        vec![result(
            "experiment-call",
            "completed",
            json!({"outputs":[]}),
        )],
    );
    input.policy.schema_version = 2;
    input.policy.profile = "lab_owned_experiments_v1".into();
    input.policy.experiment_permit_ids = vec!["p1".into()];
    let mut request: Value = serde_json::from_slice(&input.request_bytes).unwrap();
    request["tools"] = catalog(&input.policy, &input.route).unwrap();
    input.request_bytes = serde_json::to_vec(&request).unwrap();
    rebind(&mut input);
    assert!(compose(input).is_err());
}

#[test]
fn both_routes_preserve_owned_full_ordered_results_and_private_continuation() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let input = standard(route);
        let original: Value = serde_json::from_slice(&input.request_bytes).unwrap();
        let original_count = original["messages"].as_array().unwrap().len();
        let continuation = input.private_continuation.clone();
        let next = compose(input).unwrap();
        let body: Value = serde_json::from_slice(&next.request_bytes).unwrap();
        assert_eq!(
            body["messages"][original_count],
            serde_json::from_slice::<Value>(&continuation).unwrap()
        );
        assert!(next
            .request_bytes
            .windows(continuation.len())
            .any(|window| window == continuation));
        for index in 0..original_count {
            assert_eq!(body["messages"][index], original["messages"][index]);
        }
        for field in [
            "model",
            "max_tokens",
            "tools",
            "provider",
            "system",
            "stream",
        ] {
            assert_eq!(body[field], original[field]);
        }
        let delivered = if route == "anthropic_direct" {
            let message = &body["messages"][original_count + 1];
            assert_eq!(message["role"], "user");
            assert_eq!(message["content"][0]["tool_use_id"], "read-one");
            assert_eq!(message["content"][1]["tool_use_id"], "read-two");
            vec![
                message["content"][0]["content"].as_str().unwrap(),
                message["content"][1]["content"].as_str().unwrap(),
            ]
        } else {
            assert_eq!(body["messages"][original_count + 1]["role"], "tool");
            assert_eq!(
                body["messages"][original_count + 1]["tool_call_id"],
                "read-one"
            );
            assert_eq!(
                body["messages"][original_count + 2]["tool_call_id"],
                "read-two"
            );
            vec![
                body["messages"][original_count + 1]["content"]
                    .as_str()
                    .unwrap(),
                body["messages"][original_count + 2]["content"]
                    .as_str()
                    .unwrap(),
            ]
        };
        assert!(delivered[0].contains("FULL_EVIDENCE_CONTENT"));
        assert!(delivered[1].contains("FULL_EXPERIMENT_OUTPUT"));
        let manifest: Value = serde_json::from_slice(&next.manifest_bytes).unwrap();
        assert_eq!(manifest["occurrences"][0]["call_id"], "read-one");
        assert_eq!(manifest["occurrences"][1]["call_id"], "read-two");
        assert_eq!(manifest["next_request"]["sha256"], sha(&next.request_bytes));
        assert_eq!(manifest["delivery"], "not_attempted");
        assert_eq!(manifest["dispatch_authorized"], false);
        let visible = String::from_utf8(next.manifest_bytes).unwrap();
        for secret in [
            "PRIVATE_THINKING",
            "PRIVATE_SIGNATURE",
            "FULL_EVIDENCE_CONTENT",
            "FULL_EXPERIMENT_OUTPUT",
            "Original system instruction",
        ] {
            assert!(!visible.contains(secret));
        }
    }
}

#[test]
fn raw_private_float_lexemes_function_arguments_and_result_bytes_survive() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut input = fixture(
            route,
            vec![call("unknown", "unqualified", json!({"rate":1.23e-12}))],
            vec![result(
                "unknown",
                "refused",
                json!({"reason":"Unknown instrument"}),
            )],
        );
        let raw = String::from_utf8(input.private_continuation)
            .unwrap()
            .replace("1.23e-12", "1.2300e-12");
        input.private_continuation = raw.as_bytes().to_vec();
        input.results[0].result_bytes=br#"{ "status":"refused", "content":{"value":1.2300e-12,"reason":"No instrument"}, "exposed_evidence":[] }"#.to_vec();
        rebind(&mut input);
        let exact_result = String::from_utf8(input.results[0].result_bytes.clone()).unwrap();
        let composed = compose(input).unwrap();
        assert!(composed
            .request_bytes
            .windows(raw.len())
            .any(|window| window == raw.as_bytes()));
        let request: Value = serde_json::from_slice(&composed.request_bytes).unwrap();
        let last = request["messages"].as_array().unwrap().last().unwrap();
        let content = if route == "anthropic_direct" {
            last["content"][0]["content"].as_str().unwrap()
        } else {
            last["content"].as_str().unwrap()
        };
        assert_eq!(content, exact_result);
    }
}

#[test]
fn exact_catalog_and_route_settings_are_required() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut input = standard(route);
        let mut body: Value = serde_json::from_slice(&input.request_bytes).unwrap();
        body["tools"] = json!([]);
        input.request_bytes = serde_json::to_vec(&body).unwrap();
        rebind(&mut input);
        assert!(compose(input).is_err());
    }
    let mut input = standard("openrouter_inferencenet");
    let mut body: Value = serde_json::from_slice(&input.request_bytes).unwrap();
    body["provider"]["allow_fallbacks"] = json!(true);
    input.request_bytes = serde_json::to_vec(&body).unwrap();
    rebind(&mut input);
    assert!(compose(input).is_err());
}

#[test]
fn missing_duplicate_foreign_and_pointer_only_results_are_rejected() {
    let input = standard("anthropic_direct");
    let mut changed = input.clone();
    changed.results.pop();
    assert!(compose(changed).is_err());
    let mut changed = input.clone();
    changed.results[1].call_id = changed.results[0].call_id.clone();
    assert!(compose(changed).is_err());
    let mut changed = input.clone();
    changed.results[0].call_id = "another-owned-batch".into();
    assert!(compose(changed).is_err());
    let mut changed = input;
    changed.results[0].result_bytes =
        br#"{"status":"completed","artifact_sha256":"pointer","exposed_evidence":[]}"#.to_vec();
    assert!(compose(changed).is_err());
}

#[test]
fn unknown_and_invalid_calls_need_explicit_empty_exposure_refusal() {
    for arguments in [
        json!({"grant_id":"foreign"}),
        json!({"grant_id":"evidence","extra":true}),
        json!({"grant_id":17}),
    ] {
        let input = fixture(
            "anthropic_direct",
            vec![call("unavailable", "evidence_lookup", arguments)],
            vec![result(
                "unavailable",
                "refused",
                json!({"reason":"Not permitted"}),
            )],
        );
        compose(input.clone()).unwrap();
        let mut changed = input;
        changed.results[0] = result(
            "unavailable",
            "completed",
            json!({"content":"pretend evidence"}),
        );
        assert!(compose(changed).is_err());
    }
}

#[test]
fn report_must_match_private_assistant_and_complete_owned_response() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let input = standard(route);
        for outcome in ["refused", "incomplete", "uncertain"] {
            let mut changed = input.clone();
            let mut report: Value = serde_json::from_slice(&changed.normalized_report).unwrap();
            report["outcome"] = json!(outcome);
            changed.normalized_report = serde_json::to_vec(&report).unwrap();
            assert!(compose(changed).is_err());
        }
        let mut changed = input.clone();
        let mut report: Value = serde_json::from_slice(&changed.normalized_report).unwrap();
        report["tool_calls"][0]["arguments"] = json!({"grant_id":"other"});
        changed.normalized_report = serde_json::to_vec(&report).unwrap();
        assert!(compose(changed).is_err());
        let mut changed = input;
        changed.private_continuation.extend_from_slice(b"garbage");
        assert!(compose(changed).is_err());
    }
}

#[test]
fn duplicate_private_and_result_keys_are_rejected_without_partial_output() {
    let mut input = standard("anthropic_direct");
    input.results[0].result_bytes =
        br#"{"status":"completed","status":"refused","content":"x","exposed_evidence":[]}"#
            .to_vec();
    assert!(compose(input).is_err());
    let mut input = standard("openrouter_inferencenet");
    let private = String::from_utf8(input.private_continuation).unwrap();
    input.private_continuation = private
        .replacen(
            "\"role\":\"assistant\"",
            "\"role\":\"user\",\"role\":\"assistant\"",
            1,
        )
        .into_bytes();
    rebind(&mut input);
    assert!(compose(input).is_err());
}

#[test]
fn aggregate_encoded_request_overflow_never_truncates_into_success() {
    let calls = (0..3)
        .map(|i| {
            call(
                &format!("call{i}"),
                "evidence_lookup",
                json!({"grant_id":"evidence"}),
            )
        })
        .collect();
    let results = (0..3)
        .map(|i| {
            result(
                &format!("call{i}"),
                "completed",
                json!({"content":"\"".repeat(400000)}),
            )
        })
        .collect();
    let input = fixture("anthropic_direct", calls, results);
    assert!(input
        .results
        .iter()
        .all(|item| item.result_bytes.len() < 1024 * 1024));
    assert!(compose(input).is_err());
}

#[test]
fn repeated_composition_is_deterministic_and_never_authorizes_dispatch() {
    let input = standard("openrouter_inferencenet");
    let first = compose(input.clone()).unwrap();
    assert_eq!(first, compose(input).unwrap());
    let manifest: Value = serde_json::from_slice(&first.manifest_bytes).unwrap();
    assert_eq!(manifest["dispatch_authorized"], false);
    assert_eq!(manifest["delivery"], "not_attempted");
}

#[test]
fn offered_validation_precedes_results_and_reuses_exact_response_checks() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut input = standard(route);
        input.results.clear();
        validate_offered(&input).unwrap();
        assert!(compose(input.clone()).is_err());

        let mut mismatched = input.clone();
        let mut report: Value = serde_json::from_slice(&mismatched.normalized_report).unwrap();
        report["tool_calls"][0]["arguments"] = json!({"grant_id":"foreign"});
        mismatched.normalized_report = serde_json::to_vec(&report).unwrap();
        assert!(validate_offered(&mismatched).is_err());

        let mut altered_catalog = input.clone();
        let mut request: Value = serde_json::from_slice(&altered_catalog.request_bytes).unwrap();
        request["tools"] = json!([]);
        altered_catalog.request_bytes = serde_json::to_vec(&request).unwrap();
        rebind(&mut altered_catalog);
        assert!(validate_offered(&altered_catalog).is_err());

        // Pending result material is deliberately outside offered validation.
        // Only composition checks completeness and encoded next-request limits.
        input.results.push(OwnedToolResult {
            call_id: "not-yet-resolved".into(),
            result_bytes: Vec::new(),
        });
        validate_offered(&input).unwrap();
    }
}

#[test]
fn kimi_web_opt_out_survives_owned_tool_and_matched_report_delivery() {
    let mut input = standard("openrouter_inferencenet");
    let mut req: Value = serde_json::from_slice(&input.request_bytes).unwrap();
    req["provider"]["max_price"] = json!({"prompt":0.5,"completion":22});
    req["plugins"] = json!([{"id":"web","enabled":false}]);
    input.request_bytes = serde_json::to_vec(&req).unwrap();
    rebind(&mut input);
    for result in [compose(input.clone()).unwrap(),
                   lab_context::continuation::compose_with_matched_reports(input.clone(), comparison_reports()).unwrap()] {
        let next: Value = serde_json::from_slice(&result.request_bytes).unwrap();
        assert_eq!(next["plugins"], req["plugins"]);
        assert_eq!(next["provider"], req["provider"]);
        assert!(lab_context::kimi_capped::profiled_session_tokens(&result.request_bytes, true).is_ok());
        assert!(lab_context::kimi_capped::session_opening_tokens(&result.request_bytes).is_err());
    }
}
