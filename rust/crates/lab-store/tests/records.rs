//! Real Store and shared-library record workflow; generated text only. No model,
//! provider, numerical, cloud or historical operation is executed here.
use lab_core::{records, Envelope, LabError};
use lab_store::{
    records::{RecordAdmission, VerifiedRecordCommand},
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
const GEN: &str = "durable-science-tests";
fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: Vec<String>) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .into_iter()
            .map(|k| {
                let version = store.entity(&k).unwrap().map_or(0, |e| e.version);
                (k, version)
            })
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let c = command(
        store,
        id,
        kind,
        payload,
        keys.iter().map(|s| (*s).into()).collect(),
    );
    store.execute(&c).unwrap();
}
fn new_store(path: &std::path::Path) -> Store {
    let mut s = Store::create(&path.join("lab.db"), GEN).unwrap();
    ordinary(
        &mut s,
        "session",
        "session.create",
        json!({"session_id":"s"}),
        &[],
    );
    ordinary(
        &mut s,
        "investigation",
        "investigation.create",
        json!({"session_id":"s","investigation_id":"i","question":"Generated durable scientific records"}),
        &[],
    );
    s
}
fn retain(store: &Store, value: &Value) -> String {
    store
        .artifacts()
        .put(&lab_core::canonical_record_bytes(value).unwrap())
        .unwrap()
        .sha256
}
fn grant(store: &mut Store, id: &str, hash: &str, active: bool) {
    let version = store
        .entity(&format!("scientific_grant:{id}"))
        .unwrap()
        .map_or(0, |e| e.version);
    let c = command(
        store,
        &format!("grant-{id}-{version}"),
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        vec![format!("scientific_grant:{id}")],
    );
    let p = match store.scientific_admission(&c).unwrap() {
        ScientificAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!(),
    };
    store.execute_scientific(p).unwrap();
}
fn all_grant_keys(store: &Store) -> Vec<String> {
    let mut keys = BTreeSet::new();
    if let Some(registry) = store.entity("scientific_registry:i").unwrap() {
        for id in registry.data["record_ids"].as_array().unwrap() {
            let r = store
                .entity(&format!("scientific_record:{}", id.as_str().unwrap()))
                .unwrap()
                .unwrap();
            for g in r.data["grant_bindings"].as_array().unwrap() {
                keys.insert(format!(
                    "scientific_grant:{}",
                    g["grant_id"].as_str().unwrap()
                ));
            }
        }
    }
    keys.into_iter().collect()
}
fn record_doc(statement: &str, deps: &[(&str, &str)], revises: Option<&str>) -> Value {
    json!({"schema_version":1,"kind":"interpretation","statement":statement,"sources":[],"dependencies":deps.iter().map(|(id,kind)|json!({"record_id":id,"version":1,"kind":kind})).collect::<Vec<_>>(),"revises":revises})
}
fn publication(store: &mut Store, id: &str, doc: Value) -> Envelope {
    let hash = retain(store, &doc);
    let grant_id = format!("g-{id}");
    grant(store, &grant_id, &hash, true);
    let mut keys = all_grant_keys(store);
    keys.extend([
        "scientific_registry:i".into(),
        format!("scientific_record:{id}"),
        format!("scientific_grant:{grant_id}"),
    ]);
    command(
        store,
        &format!("publish-{id}"),
        "record.publish",
        json!({"record_id":id,"investigation_id":"i","document_sha256":hash,"grant_ids":[grant_id]}),
        keys,
    )
}
fn proof(store: &Store, c: &Envelope) -> Result<VerifiedRecordCommand, LabError> {
    match store.record_admission(c)? {
        RecordAdmission::Pending(s) => s.verify(),
        _ => panic!("fresh proof expected"),
    }
}
fn apply(store: &mut Store, c: &Envelope) -> Receipt {
    let p = proof(store, c).unwrap();
    store.execute_record(p).unwrap()
}
fn publish(
    store: &mut Store,
    id: &str,
    statement: &str,
    deps: &[(&str, &str)],
    revises: Option<&str>,
) -> Receipt {
    let c = publication(store, id, record_doc(statement, deps, revises));
    apply(store, &c)
}
fn reassess(store: &mut Store, id: &str, changed: &[&str]) -> Envelope {
    let hash = store
        .artifacts()
        .put(format!("Generated review reason {id}").as_bytes())
        .unwrap()
        .sha256;
    let g = format!("reason-{id}");
    grant(store, &g, &hash, true);
    command(
        store,
        &format!("reassess-{id}"),
        "record.reassess",
        json!({"assessment_id":id,"investigation_id":"i","changed_record_ids":changed,"reason_sha256":hash,"grant_ids":[g]}),
        vec![
            "scientific_registry:i".into(),
            format!("scientific_assessment:{id}"),
            format!("scientific_grant:{g}"),
        ],
    )
}
fn resolve(store: &mut Store, review_id: &str, label: &str) -> Envelope {
    let hash = retain(
        store,
        &json!({"schema_version":1,"disposition":"acknowledged_no_change","rationale":"Generated explicit review; not a truth verdict","superseding_record_id":null}),
    );
    let g = format!("decision-{label}");
    grant(store, &g, &hash, true);
    command(
        store,
        &format!("close-{label}"),
        "record.review",
        json!({"review_id":review_id,"decision_sha256":hash,"grant_ids":[g]}),
        vec![
            "scientific_registry:i".into(),
            format!("scientific_review:{review_id}"),
            format!("scientific_grant:{g}"),
        ],
    )
}
fn open(store: &Store, id: &str) -> Vec<String> {
    serde_json::from_value(
        store
            .entity(&format!("scientific_review_state:{id}"))
            .unwrap()
            .unwrap()
            .data["open_review_ids"]
            .clone(),
    )
    .unwrap()
}

#[test]
fn real_library_revision_retains_records_exact_typed_reviews_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    // Exploration is the default. Recording does not grant execution authority.
    let mode = store.entity("investigation:i").unwrap();
    publish(&mut store, "a", "Original observation", &[], None);
    publish(
        &mut store,
        "b",
        "Interpretation",
        &[("a", "declared")],
        None,
    );
    publish(
        &mut store,
        "c",
        "Proposed next decision",
        &[("b", "inferred")],
        None,
    );
    publish(&mut store, "unrelated", "Independent account", &[], None);
    let protected = store.entity("scientific_record:a").unwrap();
    let c = publication(
        &mut store,
        "a2",
        record_doc("A corrected observation", &[], Some("a")),
    );
    let receipt = apply(&mut store, &c);
    assert_eq!(receipt.outcome["affected_record_ids"], json!(["b", "c"]));
    assert_eq!(store.entity("scientific_record:a").unwrap(), protected);
    assert!(open(&store, "unrelated").is_empty());
    assert_eq!(store.entity("investigation:i").unwrap(), mode);
    let aid = records::revision_assessment_id("a2");
    let assessment = store
        .entity(&format!("scientific_assessment:{aid}"))
        .unwrap()
        .unwrap();
    let input = store
        .artifacts()
        .read(assessment.data["input"]["sha256"].as_str().unwrap())
        .unwrap();
    let report = store
        .artifacts()
        .read(assessment.data["report"]["sha256"].as_str().unwrap())
        .unwrap();
    let parsed = sagrada_lab::decode_reassessment_request(&input).unwrap();
    assert_eq!(
        report,
        sagrada_lab::encode_reassessment_report(&sagrada_lab::reassessment(&parsed).unwrap())
            .unwrap()
    );
    let b = store
        .entity(&format!("scientific_review:{}", open(&store, "b")[0]))
        .unwrap()
        .unwrap();
    assert_eq!(b.data["reasons"][0]["dependency_kind"], "declared");
    let c_review = store
        .entity(&format!("scientific_review:{}", open(&store, "c")[0]))
        .unwrap()
        .unwrap();
    assert_eq!(c_review.data["reasons"][0]["via_record_id"], "b");
    assert_eq!(c_review.data["reasons"][0]["dependency_kind"], "inferred");
    let before = store.info().unwrap();
    let view = store.record_view("a").unwrap();
    assert!(view.document_json.contains("Original observation"));
    assert_eq!(before, store.info().unwrap());
    match store.record_admission(&c).unwrap() {
        RecordAdmission::Retained(r) => assert_eq!(r, receipt),
        _ => panic!(),
    };
    assert_eq!(before, store.info().unwrap());
    drop(store);
    let reopened = Store::open(&dir.path().join("lab.db"), GEN).unwrap();
    assert_eq!(open(&reopened, "b"), vec![records::review_id(&aid, "b")]);
    assert_eq!(reopened.entity("scientific_record:a").unwrap(), protected);
    reopened.verify().unwrap();
}
#[test]
fn concurrent_dependency_insertion_rejects_old_graph_and_fresh_snapshot_includes_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    publish(&mut store, "a", "Observation", &[], None);
    publish(
        &mut store,
        "b",
        "Interpretation",
        &[("a", "declared")],
        None,
    );
    let revise = publication(&mut store, "a2", record_doc("Corrected", &[], Some("a")));
    let verified = proof(&store, &revise).unwrap();
    publish(
        &mut store,
        "late",
        "Concurrent dependent",
        &[("a", "mechanically_captured")],
        None,
    );
    let before = store.info().unwrap();
    assert!(store.execute_record(verified).is_err());
    assert_eq!(before, store.info().unwrap());
    assert!(store.entity("scientific_record:a2").unwrap().is_none());
    let mut fresh = revise;
    fresh.command_id = "revise-after-phantom".into();
    fresh.preconditions.insert(
        "scientific_registry:i".into(),
        store
            .entity("scientific_registry:i")
            .unwrap()
            .unwrap()
            .version,
    );
    let receipt = apply(&mut store, &fresh);
    assert_eq!(receipt.outcome["affected_record_ids"], json!(["b", "late"]));
}
#[test]
fn resolving_one_review_cannot_clear_a_concurrent_new_trigger() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    publish(&mut store, "a", "Observation", &[], None);
    publish(
        &mut store,
        "b",
        "Interpretation",
        &[("a", "declared")],
        None,
    );
    publish(&mut store, "a2", "Correction", &[], Some("a"));
    let first = open(&store, "b")[0].clone();
    let decision = resolve(&mut store, &first, "one");
    let verified = proof(&store, &decision).unwrap();
    let second = reassess(&mut store, "second", &["a"]);
    apply(&mut store, &second);
    assert_eq!(open(&store, "b").len(), 2);
    assert!(store.execute_record(verified).is_err());
    let mut fresh = decision;
    fresh.command_id = "close-one-after-second".into();
    fresh.preconditions.insert(
        "scientific_registry:i".into(),
        store
            .entity("scientific_registry:i")
            .unwrap()
            .unwrap()
            .version,
    );
    apply(&mut store, &fresh);
    assert_eq!(open(&store, "b"), vec![records::review_id("second", "b")]);
    assert_eq!(
        store
            .entity(&format!("scientific_review:{first}"))
            .unwrap()
            .unwrap()
            .data["status"],
        "closed"
    );
    drop(store);
    let store = Store::open(&dir.path().join("lab.db"), GEN).unwrap();
    assert_eq!(open(&store, "b"), vec![records::review_id("second", "b")]);
}
#[test]
fn metadata_reassessment_survives_revocation_but_body_reads_and_stale_commits_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    publish(&mut store, "a", "Sensitive declared observation", &[], None);
    publish(&mut store, "b", "Interpretation", &[("a", "unknown")], None);
    let doc = store.entity("scientific_record:a").unwrap().unwrap().data["document"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let later = publication(
        &mut store,
        "later",
        record_doc("Derived before revocation", &[("a", "declared")], None),
    );
    let verified = proof(&store, &later).unwrap();
    grant(&mut store, "g-a", &doc, false);
    assert!(store.execute_record(verified).is_err());
    assert!(store.record_view("a").is_err());
    assert!(store.record_view("b").is_err());
    assert!(store.entity("scientific_record:a").unwrap().is_some());
    let notice = reassess(&mut store, "revoked-source", &["a"]);
    apply(&mut store, &notice);
    assert_eq!(open(&store, "b").len(), 1);
    drop(store);
    let store = Store::open(&dir.path().join("lab.db"), GEN).unwrap();
    assert_eq!(open(&store, "b").len(), 1);
    assert!(store.record_view("b").is_err());
}

#[test]
fn episode_open_review_binds_exact_paths_reason_and_authority() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    publish(&mut store, "a", "Observation", &[], None);
    publish(&mut store, "b", "Method", &[("a", "declared")], None);
    publish(&mut store, "c", "Decision", &[("b", "inferred")], None);
    let prior = store.info().unwrap().head;
    let cmd = reassess(&mut store, "check", &["a"]);
    apply(&mut store, &cmd);
    let id = records::review_id("check", "c");
    let head = store.info().unwrap().head;
    let read = |s: &Store, owner, record, head| s.episode_open_review(GEN, owner, "i", record, &id, head);
    let view = read(&store, "s", "c", &head).unwrap();
    assert_eq!(view["assessment_id"], "check");
    assert_eq!(view.get("trigger_record_id"), Some(&Value::Null));
    assert_eq!(view["reason_source"], json!({"grant_id":"reason-check", "version":1,
        "artifact_sha256":cmd.payload["reason_sha256"]}));
    assert_eq!(view["reasons"], json!([{"changed_record_id":"a","via_record_id":"b","dependency_kind":"inferred"}]));
    assert_eq!(store.info().unwrap().head, head);
    assert!(matches!(read(&store, "other", "c", &head), Err(LabError::NotFound(_))));
    assert!(matches!(read(&store, "s", "b", &head), Err(LabError::NotFound(_))));
    assert!(matches!(read(&store, "s", "c", &prior), Err(LabError::Conflict(_))));
    drop(store);
    let mut store = Store::open(&dir.path().join("lab.db"), GEN).unwrap();
    assert_eq!(read(&store, "s", "c", &head).unwrap(), view);
    let reason = cmd.payload["reason_sha256"].as_str().unwrap();
    grant(&mut store, "reason-check", reason, false);
    grant(&mut store, "reason-check", reason, true);
    assert!(matches!(read(&store, "s", "c", &store.info().unwrap().head), Err(LabError::NotFound(_))));
    assert_eq!(open(&store, "c"), vec![id]);
}

#[test]
fn episode_open_review_rechecks_implicit_trigger_and_closure() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    publish(&mut store, "a", "Measurement", &[], None);
    publish(&mut store, "b", "Decision", &[("a", "declared")], None);
    publish(&mut store, "revision", "Corrected measurement", &[], Some("a"));
    let id = open(&store, "b")[0].clone();
    let read = |s: &Store, r: &str| s.episode_open_review(GEN, "s", "i", "b", r, &s.info().unwrap().head);
    let automatic = read(&store, &id).unwrap();
    assert!(automatic["reason_source"].is_null());
    assert_eq!(automatic["trigger_record_id"], "revision");
    assert_eq!(automatic["reasons"][0]["changed_record_id"], "a");
    assert_eq!(automatic["record_id"], "b");
    let explicit = reassess(&mut store, "other", &["a"]);
    apply(&mut store, &explicit);
    let second = records::review_id("other", "b");
    let decision = resolve(&mut store, &second, "done");
    apply(&mut store, &decision);
    assert!(matches!(read(&store, &second), Err(LabError::NotFound(_))));
    let corrected = store.entity("scientific_record:revision").unwrap().unwrap().data["document"]["sha256"]
        .as_str().unwrap().to_owned();
    grant(&mut store, "g-revision", &corrected, false);
    assert!(store.record_view("b").is_ok());
    assert!(matches!(read(&store, &id), Err(LabError::NotFound(_))));
}
#[test]
fn stale_support_publication_is_retained_with_an_open_review() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    publish(&mut store, "a", "Observation", &[], None);
    publish(&mut store, "a2", "Correction", &[], Some("a"));
    let receipt = publish(
        &mut store,
        "historical",
        "Interpretation deliberately refers to superseded support",
        &[("a", "declared")],
        None,
    );
    assert_eq!(
        receipt.outcome["affected_record_ids"],
        json!(["historical"])
    );
    assert_eq!(open(&store, "historical").len(), 1);
}
#[test]
fn capabilities_and_verdicts_cannot_be_forged_and_corrupt_reports_do_not_repair() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    let publish_a = publication(&mut store, "a", record_doc("Observation", &[], None));
    let verified = proof(&store, &publish_a).unwrap();
    let other = tempfile::tempdir().unwrap();
    let mut second = new_store(other.path());
    assert!(second.execute_record(verified).is_err());
    assert!(store.execute(&publish_a).is_err());
    let mut forged = publish_a.clone();
    forged.payload["affected_record_ids"] = json!([]);
    assert!(store.record_admission(&forged).is_err());
    apply(&mut store, &publish_a);
    publish(
        &mut store,
        "b",
        "Interpretation",
        &[("a", "declared")],
        None,
    );
    publish(&mut store, "a2", "Correction", &[], Some("a"));
    let id = records::revision_assessment_id("a2");
    let sha = store
        .entity(&format!("scientific_assessment:{id}"))
        .unwrap()
        .unwrap()
        .data["report"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let path = store.artifacts().root().join(sha);
    std::fs::write(&path, b"corrupted disposable scientific report").unwrap();
    drop(store);
    assert!(Store::open(&dir.path().join("lab.db"), GEN).is_err());
    assert_eq!(
        std::fs::read(path).unwrap(),
        b"corrupted disposable scientific report"
    );
}
#[test]
fn malformed_or_missing_dependencies_and_changed_record_identity_fail_without_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    let invalid = publication(
        &mut store,
        "orphan",
        record_doc("Missing source", &[("absent", "declared")], None),
    );
    let before = store.info().unwrap();
    assert!(proof(&store, &invalid).is_err());
    assert_eq!(before, store.info().unwrap());
    let c = publication(&mut store, "a", record_doc("Original", &[], None));
    apply(&mut store, &c);
    let mut changed = c;
    changed.payload["record_id"] = json!("other");
    assert!(store.record_admission(&changed).is_err());
}

fn context_command(store: &Store, id: &str, source: &str) -> Envelope {
    command(
        store,
        &format!("context-{id}"),
        "context.retain",
        json!({
            "context_id":id,"investigation_id":"i","message_ids":["m"],
            "inventory_grant_ids":[source],"include_scientific_head":false,
            "route":"anthropic_direct","max_output_tokens":512,"max_source_bytes":1048576,
            "ordered_ids":[format!("grant:{source}")],"pinned_ids":[],"excluded_ids":[]
        }),
        vec![
            format!("research_context:{id}"),
            "message:m".into(),
            format!("scientific_grant:{source}"),
        ],
    )
}
fn context_proof(store: &Store, c: &Envelope) -> lab_store::context::VerifiedContextCommand {
    match store.context_admission(c).unwrap() {
        lab_store::context::ContextAdmission::Pending(snapshot) => snapshot.compile().unwrap(),
        _ => panic!("new context expected"),
    }
}
#[test]
fn document_alias_and_prepublication_context_cannot_bypass_original_source_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store(dir.path());
    ordinary(
        &mut store,
        "message",
        "message.append",
        json!({"session_id":"s","message_id":"m","content":"Read admitted scientific evidence"}),
        &[],
    );
    let source = store
        .artifacts()
        .put(b"Generated source retained under its original permission")
        .unwrap()
        .sha256;
    grant(&mut store, "origin", &source, true);
    let mut document = record_doc("An interpretation derived from the source", &[], None);
    document["sources"] = json!([{"kind":"artifact","grant_id":"origin"}]);
    let mut publish = publication(&mut store, "derived", document);
    publish.payload["grant_ids"] = json!(["g-derived", "origin"]);
    publish
        .preconditions
        .insert("scientific_grant:origin".into(), 1);
    let doc_hash = publish.payload["document_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    grant(&mut store, "ordinary-alias", &doc_hash, true);
    // Both request proofs predate the lab learning this artifact's provenance.
    let retained = context_command(&store, "before-publish", "ordinary-alias");
    let verified = context_proof(&store, &retained);
    store.execute_context(verified).unwrap();
    let pending = context_command(&store, "pending-before-publish", "ordinary-alias");
    let pending = context_proof(&store, &pending);
    apply(&mut store, &publish);
    assert!(store.record_view("derived").is_ok());
    assert!(store.context_view("before-publish").is_ok());
    let index = store
        .entity(&format!("derived_artifact_requirements:{doc_hash}"))
        .unwrap()
        .unwrap();
    assert!(index.data["grant_requirements"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["grant_id"] == "origin" && v["version"] == 1 && v["investigation_id"] == "i"));
    grant(&mut store, "origin", &source, false);
    let before = store.info().unwrap();
    assert!(store.execute_context(pending).is_err());
    assert!(store.context_view("before-publish").is_err());
    assert!(store.record_view("derived").is_err());
    let later = context_command(&store, "after-revocation", "ordinary-alias");
    assert!(store.context_admission(&later).is_err());
    assert_eq!(store.info().unwrap(), before);
    // The alias itself was not revoked. Original source authority still wins.
    assert_eq!(
        store
            .entity("scientific_grant:ordinary-alias")
            .unwrap()
            .unwrap()
            .data["active"],
        true
    );
    assert_eq!(store.entity(&index.key).unwrap(), Some(index));
    drop(store);
    let reopened = Store::open(&dir.path().join("lab.db"), GEN).unwrap();
    assert!(reopened.record_view("derived").is_err());
    assert!(reopened.context_view("before-publish").is_err());
    reopened.verify().unwrap();
}
