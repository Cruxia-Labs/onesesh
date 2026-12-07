//! Real private compilation and authoritative retention over disposable stores.
//! These tests never send a provider request or manufacture a verified token.
use lab_core::{Envelope, LabError};
use lab_store::{
    context::{ContextAdmission, VerifiedContextCommand},
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};

const HISTORY: &[u8] = include_bytes!("../../sagrada-lab/fixtures/empty-history.json");
const REQUEST: &[u8] = include_bytes!("../../sagrada-lab/fixtures/assert-request.json");
const GENERATION: &str = "context-tests";

fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .iter()
            .map(|key| {
                (
                    (*key).into(),
                    store.entity(key).unwrap().map_or(0, |e| e.version),
                )
            })
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let cmd = command(store, id, kind, payload, keys);
    store.execute(&cmd).unwrap();
}
fn science(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) -> Receipt {
    let cmd = command(store, id, kind, payload, keys);
    let token = match store.scientific_admission(&cmd).unwrap() {
        ScientificAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        _ => panic!("new science expected"),
    };
    store.execute_scientific(token).unwrap()
}
fn initialized(root: &std::path::Path) -> Store {
    let mut store = Store::create(&root.join("lab.db"), GENERATION).unwrap();
    ordinary(
        &mut store,
        "session",
        "session.create",
        json!({"session_id":"s"}),
        &[],
    );
    ordinary(
        &mut store,
        "investigation",
        "investigation.create",
        json!({"session_id":"s","investigation_id":"i","question":"Which scientific view is current?"}),
        &[],
    );
    ordinary(
        &mut store,
        "first",
        "message.append",
        json!({"session_id":"s","message_id":"m","content":"Inspect the retained evidence ✓"}),
        &[],
    );
    let history = store.artifacts().put(HISTORY).unwrap();
    science(
        &mut store,
        "genesis",
        "science.initialize",
        json!({"investigation_id":"i","history_sha256":history.sha256}),
        &["scientific_head:i"],
    );
    let source = store
        .artifacts()
        .put(b"Generated development evidence, not a scientific finding.")
        .unwrap();
    science(
        &mut store,
        "grant-source",
        "science.grant",
        json!({"grant_id":"source","investigation_id":"i","artifact_sha256":source.sha256,"active":true}),
        &["scientific_grant:source"],
    );
    store
}
fn context(store: &Store, id: &str) -> Envelope {
    let mut cmd = command(
        store,
        &format!("retain-{id}"),
        "context.retain",
        json!({
        "context_id":id,"investigation_id":"i","message_ids":["m"],"inventory_grant_ids":["source"],"include_scientific_head":true,
        "route":"anthropic_direct","max_output_tokens":512,"max_source_bytes":1048576,"ordered_ids":["scientific_head","grant:source"],"pinned_ids":["scientific_head"],"excluded_ids":[]}),
        &[
            &format!("research_context:{id}"),
            "message:m",
            "scientific_head:i",
            "scientific_grant:source",
        ],
    );
    let head = store.entity("scientific_head:i").unwrap().unwrap();
    for binding in head.data["grant_bindings"].as_array().unwrap() {
        let key = format!("scientific_grant:{}", binding["grant_id"].as_str().unwrap());
        cmd.preconditions
            .insert(key.clone(), store.entity(&key).unwrap().unwrap().version);
    }
    cmd
}
fn compile(store: &Store, cmd: &Envelope) -> VerifiedContextCommand {
    match store.context_admission(cmd).unwrap() {
        ContextAdmission::Pending(snapshot) => snapshot.compile().unwrap(),
        _ => panic!("new context expected"),
    }
}
fn retain(store: &mut Store, cmd: &Envelope) -> Receipt {
    let token = compile(store, cmd);
    store.execute_context(token).unwrap()
}

#[test]
fn structured_study_context_replays_exact_original_bytes_and_receipt() {
    let root = tempfile::tempdir().unwrap();
    let mut store = initialized(root.path());
    let mut grants = vec!["source".to_owned()];
    for index in 1..5 {
        let id = format!("study-source-{index}");
        let artifact = store.artifacts().put(id.as_bytes()).unwrap();
        science(&mut store, &format!("grant-{id}"), "science.grant",
            json!({"grant_id":id,"investigation_id":"i","artifact_sha256":artifact.sha256,"active":true}),
            &[&format!("scientific_grant:{id}")]);
        grants.push(id);
    }
    let mut request = context(&store, "structured-study");
    request.payload["inventory_grant_ids"] = json!(grants);
    let mut ordered = vec!["scientific_head".into()];
    for id in &grants {
        ordered.push(format!("grant:{id}"));
        request.preconditions.insert(format!("scientific_grant:{id}"), 1);
    }
    request.payload["ordered_ids"] = json!(ordered);
    request.payload["tool_policy"] = json!({
        "schema_version":5,"profile":lab_core::investigator_tools::study::PROFILE,
        "evidence_grant_ids":grants,"executions":[],"max_result_bytes":1_048_576
    });
    let receipt = retain(&mut store, &request);
    let before = store.info().unwrap();
    let key = "research_context:structured-study";
    let original = store.entity(key).unwrap();
    drop(store);

    let restored = Store::open(&root.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(restored.info().unwrap(), before);
    assert_eq!(restored.entity(key).unwrap(), original);
    assert_eq!(restored.receipt(&request.command_id).unwrap(), Some(receipt));
}

fn advance_science(store: &mut Store) {
    ordinary(
        store,
        "plan",
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":"a".repeat(64)}),
        &["investigation:i"],
    );
    ordinary(
        store,
        "execution-mode",
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        &["investigation:i"],
    );
    let request = store.artifacts().put(REQUEST).unwrap();
    science(
        store,
        "grant-request",
        "science.grant",
        json!({"grant_id":"request","investigation_id":"i","artifact_sha256":request.sha256,"active":true}),
        &["scientific_grant:request"],
    );
    science(
        store,
        "admit-change",
        "science.admit",
        json!({"preparation_id":"p","investigation_id":"i","request_sha256":request.sha256,"grant_ids":["request"]}),
        &[
            "scientific_preparation:p",
            "scientific_head:i",
            "scientific_grant:request",
        ],
    );
    let request = sagrada_lab::decode_request(REQUEST).unwrap();
    let change = sagrada_lab::evaluate_change(HISTORY, &request).unwrap();
    let artifact = store
        .artifacts()
        .put(&sagrada_lab::encode_change(&change).unwrap())
        .unwrap();
    science(
        store,
        "activate-change",
        "science.activate",
        json!({"preparation_id":"p","candidate_sha256":artifact.sha256}),
        &["scientific_preparation:p"],
    );
}
fn revoke_source(store: &mut Store) {
    let hash = store
        .entity("scientific_grant:source")
        .unwrap()
        .unwrap()
        .data["artifact_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    science(
        store,
        "revoke-source",
        "science.grant",
        json!({"grant_id":"source","investigation_id":"i","artifact_sha256":hash,"active":false}),
        &["scientific_grant:source"],
    );
}

#[test]
fn late_message_between_snapshot_and_commit_preserves_cutoff_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    ordinary(
        &mut store,
        "queue",
        "queue.enqueue",
        json!({"item_id":"pending","investigation_id":"i","operation":"fixture","arguments":{},"after":[]}),
        &[],
    );
    let cmd = context(&store, "a");
    let token = compile(&store, &cmd);
    ordinary(
        &mut store,
        "late",
        "message.append",
        json!({"session_id":"s","message_id":"late","content":"A later topic must not enter the frozen request."}),
        &[],
    );
    let session = store.entity("session:s").unwrap();
    let message = store.entity("message:late").unwrap();
    let queue = store.entity("queue:pending").unwrap();
    let receipt = store.execute_context(token).unwrap();
    let view = store.context_view("a").unwrap().read().unwrap();
    store.recheck_context_view(&view.entity).unwrap();
    assert_eq!(
        view.entity.data["bindings"]["input_cutoff_session_version"],
        json!(2)
    );
    assert!(!String::from_utf8_lossy(&view.request_bytes).contains("A later topic"));
    assert_eq!(view.entity.data["delivery"], json!("not_attempted"));
    assert_eq!(store.entity("session:s").unwrap(), session);
    assert_eq!(store.entity("message:late").unwrap(), message);
    assert_eq!(store.entity("queue:pending").unwrap(), queue);
    let info = store.info().unwrap();
    store.verify().unwrap();
    drop(store);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    let restored = store.context_view("a").unwrap().read().unwrap();
    assert_eq!(restored.request_bytes, view.request_bytes);
    assert_eq!(restored.manifest_bytes, view.manifest_bytes);
    assert_eq!(
        store.receipt(&cmd.command_id).unwrap().unwrap().head,
        receipt.head
    );
    assert_eq!(store.info().unwrap(), info);
}

#[test]
fn scientific_revision_between_compilation_and_commit_rejects_without_recompilation() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    let cmd = context(&store, "stale");
    let token = compile(&store, &cmd);
    let before_objects = std::fs::read_dir(store.artifacts().root()).unwrap().count();
    advance_science(&mut store);
    let info = store.info().unwrap();
    assert!(matches!(
        store.execute_context(token),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(store.info().unwrap(), info);
    assert!(store.entity("research_context:stale").unwrap().is_none());
    assert!(store.receipt(&cmd.command_id).unwrap().is_none());
    assert!(std::fs::read_dir(store.artifacts().root()).unwrap().count() >= before_objects);
    store.verify().unwrap();
}

#[test]
fn revoked_grant_between_compile_and_commit_cannot_retain_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    let cmd = context(&store, "revoked");
    let token = compile(&store, &cmd);
    revoke_source(&mut store);
    let info = store.info().unwrap();
    assert!(store.execute_context(token).is_err());
    assert_eq!(store.info().unwrap(), info);
    assert!(store.entity("research_context:revoked").unwrap().is_none());
    store.verify().unwrap();
}

#[test]
fn old_request_remains_exact_after_real_revision_but_revocation_removes_body_access() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    let first = context(&store, "first");
    let receipt = retain(&mut store, &first);
    let old = store.context_view("first").unwrap().read().unwrap();
    advance_science(&mut store);
    let next = context(&store, "next");
    retain(&mut store, &next);
    let newer = store.context_view("next").unwrap().read().unwrap();
    assert_ne!(newer.request_bytes, old.request_bytes);
    let old_again = store.context_view("first").unwrap().read().unwrap();
    assert_eq!(old_again.request_bytes, old.request_bytes);
    assert_eq!(old_again.manifest_bytes, old.manifest_bytes);
    assert_eq!(old_again.entity, old.entity);
    let captured_before_revoke = store.context_view("first").unwrap();
    revoke_source(&mut store);
    assert!(store.context_view("first").is_err());
    assert!(store.context_view("next").is_err());
    let private_read = captured_before_revoke.read().unwrap();
    assert!(store.recheck_context_view(&private_read.entity).is_err());
    // Receipts remain available and unchanged even though artifact access is revoked.
    match store.context_admission(&first).unwrap() {
        ContextAdmission::Retained(r) => assert_eq!(
            serde_json::to_vec(&r).unwrap(),
            serde_json::to_vec(&receipt).unwrap()
        ),
        _ => panic!("receipt lost"),
    }
    store.verify().unwrap();
    drop(store);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert!(store.context_view("first").is_err());
    assert_eq!(
        store.entity("research_context:first").unwrap().unwrap(),
        old.entity
    );
}

#[test]
fn missing_or_corrupt_retained_artifacts_fail_restart_without_repair() {
    for field in ["request_sha256", "manifest_sha256"] {
        for missing in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut store = initialized(dir.path());
            let cmd = context(&store, "a");
            retain(&mut store, &cmd);
            let row = store.entity("research_context:a").unwrap().unwrap();
            let path = store
                .artifacts()
                .root()
                .join(row.data[field].as_str().unwrap());
            if missing {
                std::fs::remove_file(&path).unwrap();
            } else {
                std::fs::write(&path, b"corrupt retained context").unwrap();
            }
            assert!(store.context_view("a").unwrap().read().is_err());
            assert!(store.verify().is_err());
            drop(store);
            assert!(Store::open(&dir.path().join("lab.db"), GENERATION).is_err());
            if missing {
                assert!(!path.exists());
            } else {
                assert_eq!(std::fs::read(&path).unwrap(), b"corrupt retained context");
            }
        }
    }
}

#[test]
fn caller_flags_generic_execution_and_cross_store_tokens_cannot_bypass_compilation() {
    let first_dir = tempfile::tempdir().unwrap();
    let second_dir = tempfile::tempdir().unwrap();
    let mut first = initialized(first_dir.path());
    let mut second = initialized(second_dir.path());
    let cmd = context(&first, "a");
    let info = first.info().unwrap();
    assert!(first.execute(&cmd).is_err());
    for field in ["verified", "request_sha256", "compiler_version", "bindings"] {
        let mut forged = cmd.clone();
        forged.payload[field] = json!(true);
        assert!(first.context_admission(&forged).is_err());
    }
    assert_eq!(first.info().unwrap(), info);
    let token = compile(&first, &cmd);
    let second_info = second.info().unwrap();
    assert!(second.execute_context(token).is_err());
    assert_eq!(second.info().unwrap(), second_info);
}

#[test]
fn duplicate_preparation_retains_one_receipt_and_changed_command_identity_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    let cmd = context(&store, "a");
    let first = compile(&store, &cmd);
    let second = compile(&store, &cmd);
    let receipt = store.execute_context(first).unwrap();
    let info = store.info().unwrap();
    let duplicate = store.execute_context(second).unwrap();
    assert_eq!(
        serde_json::to_vec(&receipt).unwrap(),
        serde_json::to_vec(&duplicate).unwrap()
    );
    assert_eq!(store.info().unwrap(), info);
    let mut changed = cmd.clone();
    changed.payload["route"] = json!("openrouter_inferencenet");
    assert!(matches!(
        store.context_admission(&changed),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(store.info().unwrap(), info);
}
