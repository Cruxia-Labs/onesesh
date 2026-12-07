//! Genuine Store admission/verification/commit races with generated inert
//! transport, owned documents and the real shared reassessment implementation.
//! No network, provider qualification, numerical execution or historical data.
use super::*;
use lab_core::{investigator_tools as tools, records};
use lab_store::records::RecordAdmission;

fn record_command(store: &mut Store, id: &str, document: Value, extra: &[&str]) {
    let hash = retained_json(store, &document);
    let grant_id = format!("record-{id}");
    grant(store, &grant_id, &hash, true);
    let mut keys = vec![
        "scientific_registry:i".to_string(),
        format!("scientific_record:{id}"),
        format!("scientific_grant:{grant_id}"),
        "scientific_grant:source".into(),
    ];
    keys.extend(extra.iter().map(|v| v.to_string()));
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let c = command(
        store,
        &format!("publish-{id}"),
        "record.publish",
        json!({"record_id":id,"investigation_id":"i","document_sha256":hash,"grant_ids":[grant_id,"source"]}),
        &keys,
    );
    let proof = match store.record_admission(&c).unwrap() {
        RecordAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("fresh record proof"),
    };
    store.execute_record(proof).unwrap();
}
pub(super) fn prepare_context(store: &mut Store, context: &mut Envelope) {
    record_command(
        store,
        "support",
        json!({"schema_version":1,"kind":"observation","statement":"Generated source observation, not a scientific finding",
        "sources":[{"kind":"artifact","grant_id":"source"}],"dependencies":[],"revises":null}),
        &[],
    );
    record_command(
        store,
        "r",
        json!({"schema_version":1,"kind":"interpretation","statement":"Complete interpretation retained verbatim: α is not a confidence score.",
        "sources":[],"dependencies":[{"record_id":"support","version":1,"kind":"declared"}],"revises":null}),
        &["scientific_grant:record-support"],
    );
    context.payload["tool_policy"] = json!({"schema_version":3,"profile":"lab_scientific_tools_v1","evidence_grant_ids":["source"],
        "executions":[],"max_result_bytes":1048576,"record_ids":["r"]});
    add_scope_keys(store, context);
}
fn add_scope_keys(store: &Store, c: &mut Envelope) {
    for key in [
        "scientific_record:r",
        "scientific_grant:source",
        "scientific_grant:record-support",
        "scientific_grant:record-r",
    ] {
        c.preconditions
            .insert(key.into(), store.entity(key).unwrap().unwrap().version);
    }
}
fn concern(store: &mut Store, id: &str) {
    let hash = store
        .artifacts()
        .put(format!("Generated reason for concern {id}").as_bytes())
        .unwrap()
        .sha256;
    let grant_id = format!("reason-{id}");
    grant(store, &grant_id, &hash, true);
    let c = command(
        store,
        &format!("concern-{id}"),
        "record.reassess",
        json!({"assessment_id":id,"investigation_id":"i","changed_record_ids":["support"],"reason_sha256":hash,"grant_ids":[grant_id]}),
        &[
            "scientific_registry:i",
            &format!("scientific_assessment:{id}"),
            &format!("scientific_grant:{grant_id}"),
        ],
    );
    let proof = match store.record_admission(&c).unwrap() {
        RecordAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("fresh assessment"),
    };
    store.execute_record(proof).unwrap();
}
fn record_report(i: &ProviderInvocation, route: &str) -> ProviderReport {
    let mut report = read_tool_report(i, route);
    let mut continuation: Value =
        serde_json::from_slice(report.private_continuation.as_ref().unwrap()).unwrap();
    if route == "anthropic_direct" {
        continuation["content"][1]["name"] = json!("scientific_record");
        continuation["content"][1]["input"] = json!({"record_id":"r"});
    } else {
        continuation["tool_calls"][0]["function"]["name"] = json!("scientific_record");
        continuation["tool_calls"][0]["function"]["arguments"] = json!("{\"record_id\":\"r\"}");
    }
    let continuation = serde_json::to_vec(&continuation).unwrap();
    let mut normalized: Value = serde_json::from_slice(&report.normalized_report).unwrap();
    normalized["tool_calls"][0]["name"] = json!("scientific_record");
    normalized["tool_calls"][0]["arguments"] = json!({"record_id":"r"});
    normalized["continuation_sha256"] = json!(sagrada_lab::sha256(&continuation));
    report.normalized_report = serde_json::to_vec(&normalized).unwrap();
    report.private_continuation = Some(continuation);
    report
}
fn ready(root: &Path, route: &str) -> Fixture {
    let mut f = Fixture::new(root, route, "record_tools", "investigator");
    let mut c = f.open_command();
    add_scope_keys(&f.store, &mut c);
    let proof = investigator_proof(&f.store, &c).unwrap();
    f.store.execute_investigator(proof).unwrap();
    let mut c = f.bind_command();
    add_scope_keys(&f.store, &mut c);
    let proof = investigator_proof(&f.store, &c).unwrap();
    f.store.execute_investigator(proof).unwrap();
    let c = f.attempt_command("claim", "attempt.claim");
    execute(&mut f.store, &c);
    let c = f.attempt_command("consume", "attempt.consume_start");
    let proof = execution_proof(&f.store, &c).unwrap();
    let permit = match f.store.consume_start(proof).unwrap() {
        StartAdmission::Fresh { permit, .. } => permit,
        _ => panic!("fresh start"),
    };
    let completion = permit
        .invoke_provider(|i| Ok(record_report(&i, route)))
        .unwrap();
    collect(&mut f, completion);
    let c = open_tools(&f);
    let proof = tool_proof(&f.store, &c).unwrap();
    f.store.execute_investigator_tools(proof).unwrap();
    f
}
fn result_id() -> String {
    tools::result_id(&tools::batch_id("collection"), 0)
}
fn resolve_record(f: &Fixture, id: &str) -> Envelope {
    let mut c = resolve_tool(f);
    c.command_id = id.into();
    add_scope_keys(&f.store, &mut c);
    let state = f
        .store
        .entity("scientific_review_state:r")
        .unwrap()
        .unwrap();
    c.preconditions.insert(state.key.clone(), state.version);
    for id in state.data["open_review_ids"].as_array().unwrap() {
        let key = format!("scientific_review:{}", id.as_str().unwrap());
        c.preconditions
            .insert(key.clone(), f.store.entity(&key).unwrap().unwrap().version);
    }
    c
}
fn assert_no_result(f: &Fixture) {
    assert!(f
        .store
        .entity(&format!("investigator_tool_result:{}", result_id()))
        .unwrap()
        .is_none());
    assert_held(f);
}

#[test]
fn verified_record_result_rejects_new_concern_then_fresh_read_has_the_complete_set() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = ready(dir.path(), route);
        concern(&mut f.store, "first");
        let stale = resolve_record(&f, "resolve-before-second");
        let verified = tool_proof(&f.store, &stale).unwrap();
        let before_budget = f.store.entity("budget:b").unwrap();
        concern(&mut f.store, "second");
        let before = f.store.info().unwrap();
        assert!(f.store.execute_investigator_tools(verified).is_err());
        assert_eq!(f.store.info().unwrap(), before);
        assert_no_result(&f);
        assert_eq!(f.store.entity("budget:b").unwrap(), before_budget);
        let fresh = resolve_record(&f, "resolve-after-second");
        let verified = tool_proof(&f.store, &fresh).unwrap();
        let receipt = f.store.execute_investigator_tools(verified).unwrap();
        let result = f
            .store
            .entity(&format!("investigator_tool_result:{}", result_id()))
            .unwrap()
            .unwrap();
        assert_eq!(
            result.data["record_exposures"][0]["open_reviews"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let observed: std::collections::BTreeSet<_> = result.data["record_exposures"][0]
            ["open_reviews"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["review_id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            observed,
            [
                records::review_id("first", "r"),
                records::review_id("second", "r")
            ]
            .into_iter()
            .collect()
        );
        // A third concern after exact result commitment does not rewrite the
        // already-retained as-of snapshot or prevent truthful next-turn use.
        concern(&mut f.store, "third");
        let c = next_turn(&f);
        let verified = tool_proof(&f.store, &c).unwrap();
        f.store.execute_investigator_tools(verified).unwrap();
        let turn = f
            .store
            .entity("investigator_prepared_turn:turn-one")
            .unwrap()
            .unwrap();
        assert_eq!(
            turn.data["record_exposures"],
            result.data["record_exposures"]
        );
        assert_eq!(f.store.entity(&result.key).unwrap(), Some(result.clone()));
        match f.store.investigator_tools_admission(&fresh).unwrap() {
            lab_store::investigator_tools::ToolAdmission::Retained(r) => assert_eq!(r, receipt),
            _ => panic!("retained receipt"),
        };
        f.store.verify().unwrap();
        drop(f);
        let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
        assert_eq!(store.entity(&result.key).unwrap(), Some(result));
        store.verify().unwrap();
    }
}
#[test]
fn verified_result_cannot_commit_after_original_transitive_source_grant_is_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = ready(dir.path(), "anthropic_direct");
    concern(&mut f.store, "existing");
    let c = resolve_record(&f, "before-revoke");
    let verified = tool_proof(&f.store, &c).unwrap();
    // Revoke the supporting record's document grant, not the queried record's
    // own grant: the dependency/exposure closure must carry this restriction.
    let support = f
        .store
        .entity("scientific_record:support")
        .unwrap()
        .unwrap()
        .data["document"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    grant(&mut f.store, "record-support", &support, false);
    let before = f.store.info().unwrap();
    assert!(f.store.execute_investigator_tools(verified).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert_no_result(&f);
    let fresh = resolve_record(&f, "fresh-after-revoke");
    assert!(tool_proof(&f.store, &fresh).is_err());
    assert_eq!(
        f.store
            .entity("scientific_grant:record-r")
            .unwrap()
            .unwrap()
            .data["active"],
        true
    );
    f.store.verify().unwrap();
}
