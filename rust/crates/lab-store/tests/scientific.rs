use lab_core::{Envelope, LabError};
use lab_store::{
    scientific::{ScientificAdmission, VerifiedScientificCommand},
    Receipt, Store,
};
use serde_json::{json, Value};

const HISTORY: &[u8] = include_bytes!("../../sagrada-lab/fixtures/empty-history.json");
const REQUEST: &[u8] = include_bytes!("../../sagrada-lab/fixtures/assert-request.json");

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
    let c = command(store, id, kind, payload, keys);
    store.execute(&c).unwrap();
}
fn proof(store: &Store, c: &Envelope) -> VerifiedScientificCommand {
    match store.scientific_admission(c).unwrap() {
        ScientificAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        ScientificAdmission::Retained(_) => panic!("expected new admission"),
    }
}
fn apply(store: &mut Store, c: &Envelope) -> Receipt {
    let p = proof(store, c);
    store.execute_scientific(p).unwrap()
}
fn initialized(root: &std::path::Path) -> Store {
    let mut store = Store::create(&root.join("lab.db"), "science-tests").unwrap();
    ordinary(
        &mut store,
        "s",
        "session.create",
        json!({"session_id":"s"}),
        &[],
    );
    ordinary(
        &mut store,
        "i",
        "investigation.create",
        json!({"session_id":"s","investigation_id":"i","question":"Native revision integration?"}),
        &[],
    );
    ordinary(
        &mut store,
        "plan",
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":"a".repeat(64)}),
        &["investigation:i"],
    );
    ordinary(
        &mut store,
        "mode",
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        &["investigation:i"],
    );
    let history = store.artifacts().put(HISTORY).unwrap();
    let request = store.artifacts().put(REQUEST).unwrap();
    let c = command(
        &store,
        "init",
        "science.initialize",
        json!({"investigation_id":"i","history_sha256":history.sha256}),
        &["scientific_head:i"],
    );
    apply(&mut store, &c);
    let c = command(
        &store,
        "grant",
        "science.grant",
        json!({"grant_id":"request","investigation_id":"i","artifact_sha256":request.sha256,"active":true}),
        &["scientific_grant:request"],
    );
    apply(&mut store, &c);
    store
}
fn admit(store: &mut Store, id: &str) {
    let c = command(
        store,
        &format!("admit-{id}"),
        "science.admit",
        json!({"preparation_id":id,"investigation_id":"i","request_sha256":sagrada_lab::sha256(REQUEST),"grant_ids":["request"]}),
        &[
            &format!("scientific_preparation:{id}"),
            "scientific_head:i",
            "scientific_grant:request",
        ],
    );
    apply(store, &c);
}
fn candidate(store: &Store) -> String {
    let request = sagrada_lab::decode_request(REQUEST).unwrap();
    let change = sagrada_lab::evaluate_change(HISTORY, &request).unwrap();
    store
        .artifacts()
        .put(&sagrada_lab::encode_change(&change).unwrap())
        .unwrap()
        .sha256
}
fn activation(store: &Store, id: &str, prep: &str, candidate: &str) -> Envelope {
    command(
        store,
        id,
        "science.activate",
        json!({"preparation_id":prep,"candidate_sha256":candidate}),
        &[&format!("scientific_preparation:{prep}")],
    )
}
fn revoke(store: &mut Store) {
    let c = command(
        store,
        "revoke",
        "science.grant",
        json!({"grant_id":"request","investigation_id":"i","artifact_sha256":sagrada_lab::sha256(REQUEST),"active":false}),
        &["scientific_grant:request"],
    );
    apply(store, &c);
}

fn evidence_grant(store: &Store, name: &str, digest: &str, active: bool) -> Envelope {
    command(
        store,
        &format!("grant-{name}-{active}"),
        "science.grant",
        json!({"grant_id":name,"investigation_id":"i","artifact_sha256":digest,"active":active}),
        &[&format!("scientific_grant:{name}")],
    )
}

#[test]
fn unpublished_derived_document_and_aliases_require_every_original_source_on_restart() {
    for withdrawn in ["request", "other"] {
        let dir = tempfile::tempdir().unwrap();
        let mut store = initialized(dir.path());
        let other = store.artifacts().put(b"second evidence input").unwrap().sha256;
        let source = evidence_grant(&store, "other", &other, true);
        apply(&mut store, &source);
        let derived = store.artifacts().put(b"derived scientific interpretation").unwrap().sha256;
        let alias = evidence_grant(&store, "first-alias", &derived, true);
        apply(&mut store, &alias);
        let mut grant = evidence_grant(&store, "document", &derived, true);
        grant.payload["source_grant_ids"] = json!(["other", "request"]);
        for source in ["other", "request"] {
            grant.preconditions.insert(format!("scientific_grant:{source}"), 1);
        }
        let receipt = apply(&mut store, &grant);
        let alias = evidence_grant(&store, "late-alias", &derived, true);
        apply(&mut store, &alias);
        // Stop immediately after grants, before record.publish. Retry/reopen must leave
        // the same digest-wide restrictions in force, including across legacy aliases.
        drop(store);
        let mut store = Store::open(&dir.path().join("lab.db"), "science-tests").unwrap();
        let exposed = |store: &Store, id| store.episode_evidence("science-tests", "s", "i", id, 1);
        assert_eq!(exposed(&store, "document").unwrap().artifact_sha256, derived);
        store.require_readable_artifact(&derived).unwrap();
        let digest = if withdrawn == "other" { other } else { sagrada_lab::sha256(REQUEST) };
        let revoke = evidence_grant(&store, withdrawn, &digest, false);
        apply(&mut store, &revoke);
        for id in ["document", "first-alias", "late-alias"] {
            assert!(matches!(exposed(&store, id), Err(LabError::Conflict(_))));
        }
        assert!(matches!(store.require_readable_artifact(&derived), Err(LabError::Conflict(_))));
        assert!(matches!(store.scientific_admission(&grant).unwrap(),
            ScientificAdmission::Retained(replayed) if replayed.head == receipt.head));
        let mut regrant = evidence_grant(&store, withdrawn, &digest, true);
        regrant.command_id = "restore-source".into();
        apply(&mut store, &regrant);
        assert!(store.require_readable_artifact(&derived).is_err());
        store.verify().unwrap();
    }
}

#[test]
fn derived_grant_requires_exact_same_investigation_sources_at_commit() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    let derived = store.artifacts().put(b"dependent interpretation").unwrap().sha256;
    let mut grant = evidence_grant(&store, "document", &derived, true);
    grant.payload["source_grant_ids"] = json!(["request"]);
    assert!(store.scientific_admission(&grant).is_err());
    grant.preconditions.insert("scientific_grant:request".into(), 1);
    ordinary(&mut store, "j", "investigation.create",
        json!({"session_id":"s","investigation_id":"j","question":"Separate evidence?"}), &[]);
    let mut other_investigation = grant.clone();
    other_investigation.payload["investigation_id"] = json!("j");
    let foreign = proof(&store, &other_investigation);
    assert!(matches!(store.execute_scientific(foreign), Err(LabError::Conflict(_))));
    let ready = proof(&store, &grant);
    revoke(&mut store);
    let before = store.info().unwrap();
    assert!(matches!(store.execute_scientific(ready), Err(LabError::Conflict(_))));
    assert_eq!(store.info().unwrap(), before);
    assert!(store.entity("scientific_grant:document").unwrap().is_none());
    assert!(store.entity(&format!("derived_artifact_requirements:{derived}")).unwrap().is_none());
}

#[test]
fn real_activation_replay_restart_and_next_request_keep_unrelated_work() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    ordinary(
        &mut store,
        "queue",
        "queue.enqueue",
        json!({"item_id":"held","investigation_id":"i","operation":"fixture","arguments":{},"after":[]}),
        &[],
    );
    let queue = store.entity("queue:held").unwrap();
    admit(&mut store, "p");
    let c = activation(&store, "activate", "p", &candidate(&store));
    let receipt = apply(&mut store, &c);
    let head = store.scientific_head("i").unwrap();
    assert_eq!(head.version, 2);
    assert_eq!(store.entity("queue:held").unwrap(), queue);
    let digest = head.data["history_sha256"].as_str().unwrap();
    let history = store.artifacts().read(digest).unwrap();
    assert_eq!(
        sagrada_lab::decode_history(&history).unwrap().records.len(),
        1
    );
    // A genuine next request binds the committed history, not a fresh genesis.
    let mut request_value: Value = serde_json::from_slice(REQUEST).unwrap();
    request_value["history_sha256"] = json!(digest);
    request_value["operation"]["Assert"]["concept"]["id"] =
        json!("00000000-0000-0000-0000-000000000002");
    let request: sagrada_lab::NativeChangeRequest = serde_json::from_value(request_value).unwrap();
    let request_bytes = sagrada_lab::encode_request(&request).unwrap();
    let next = store.artifacts().put(&request_bytes).unwrap();
    let grant = command(
        &store,
        "grant-next",
        "science.grant",
        json!({"grant_id":"next","investigation_id":"i","artifact_sha256":next.sha256,"active":true}),
        &["scientific_grant:next"],
    );
    apply(&mut store, &grant);
    let next_admit = command(
        &store,
        "admit-next",
        "science.admit",
        json!({"preparation_id":"next","investigation_id":"i","request_sha256":next.sha256,"grant_ids":["next"]}),
        &[
            "scientific_preparation:next",
            "scientific_head:i",
            "scientific_grant:next",
            "scientific_grant:request",
        ],
    );
    apply(&mut store, &next_admit);
    let preparation = store
        .entity("scientific_preparation:next")
        .unwrap()
        .unwrap();
    assert_eq!(preparation.data["history_sha256"], digest);
    assert_eq!(
        preparation.data["grant_bindings"].as_array().unwrap().len(),
        2
    );
    let info = store.info().unwrap();
    match store.scientific_admission(&c).unwrap() {
        ScientificAdmission::Retained(r) => assert_eq!(
            serde_json::to_vec(&r).unwrap(),
            serde_json::to_vec(&receipt).unwrap()
        ),
        _ => panic!("not retained"),
    }
    assert_eq!(store.info().unwrap(), info);
    store.verify().unwrap();
    drop(store);
    let store = Store::open(&dir.path().join("lab.db"), "science-tests").unwrap();
    assert_eq!(
        store.receipt("activate").unwrap().unwrap().head,
        receipt.head
    );
    assert_eq!(store.scientific_head("i").unwrap(), head);
    assert_eq!(store.info().unwrap(), info);
}

#[test]
fn generic_commands_and_forged_proofs_cannot_commit() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    admit(&mut store, "p");
    let mut c = activation(&store, "forged", "p", &candidate(&store));
    let info = store.info().unwrap();
    assert!(store.execute(&c).is_err());
    c.payload["verified"] = json!(true);
    assert!(store.scientific_admission(&c).is_err());
    assert_eq!(store.info().unwrap(), info);
}

#[test]
fn revoked_between_verification_and_commit_cannot_activate_or_escape_via_view() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    admit(&mut store, "p");
    let c = activation(&store, "activation", "p", &candidate(&store));
    let verified = proof(&store, &c);
    revoke(&mut store);
    let info = store.info().unwrap();
    assert!(store.execute_scientific(verified).is_err());
    assert_eq!(store.info().unwrap(), info);
    assert_eq!(store.scientific_head("i").unwrap().version, 1);
    assert!(store.scientific_admission(&c).is_err());
}

#[test]
fn two_prepared_siblings_only_one_activates_and_unused_objects_remain() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    admit(&mut store, "one");
    admit(&mut store, "two");
    let first = candidate(&store);
    let second = candidate(&store);
    let c1 = activation(&store, "activate-one", "one", &first);
    let c2 = activation(&store, "activate-two", "two", &second);
    let p1 = proof(&store, &c1);
    let p2 = proof(&store, &c2);
    store.execute_scientific(p1).unwrap();
    let info = store.info().unwrap();
    assert!(store.execute_scientific(p2).is_err());
    assert_eq!(store.info().unwrap(), info);
    assert!(!store.artifacts().read(&second).unwrap().is_empty());
    assert_eq!(
        store
            .entity("scientific_preparation:two")
            .unwrap()
            .unwrap()
            .data["status"],
        "admitted"
    );
    store.verify().unwrap();
}

#[test]
fn publication_without_commit_is_an_unused_object_not_an_active_revision() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    admit(&mut store, "p");
    let digest = candidate(&store);
    let c = activation(&store, "lost-before-commit", "p", &digest);
    let info = store.info().unwrap();
    drop(proof(&store, &c));
    drop(store);
    let mut store = Store::open(&dir.path().join("lab.db"), "science-tests").unwrap();
    assert_eq!(store.info().unwrap(), info);
    assert!(store.receipt(&c.command_id).unwrap().is_none());
    assert_eq!(store.scientific_head("i").unwrap().version, 1);
    // Explicitly submitting the same unsent fixed command can be verified and
    // committed; no external effect or automatic provider retry exists here.
    apply(&mut store, &c);
    store.verify().unwrap();
}

#[test]
fn corrupt_accepted_artifact_fails_audit_and_restart_without_repair() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    admit(&mut store, "p");
    let digest = candidate(&store);
    let c = activation(&store, "activation", "p", &digest);
    apply(&mut store, &c);
    let file = store.artifacts().root().join(&digest);
    std::fs::write(&file, b"corrupt").unwrap();
    let info = store.info().unwrap();
    assert!(store.verify().is_err());
    assert_eq!(store.info().unwrap(), info);
    assert_eq!(std::fs::read(&file).unwrap(), b"corrupt");
    drop(store);
    assert!(Store::open(&dir.path().join("lab.db"), "science-tests").is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"corrupt");
}

#[test]
fn activated_view_keeps_upstream_grants_and_revocation_does_not_erase_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = initialized(dir.path());
    admit(&mut store, "p");
    let c = activation(&store, "activation", "p", &candidate(&store));
    let receipt = apply(&mut store, &c);
    revoke(&mut store);
    let info = store.info().unwrap();
    assert!(store.scientific_head("i").is_err());
    match store.scientific_admission(&c).unwrap() {
        ScientificAdmission::Retained(r) => assert_eq!(r.head, receipt.head),
        _ => panic!("missing receipt"),
    }
    assert_eq!(store.info().unwrap(), info);
    store.verify().unwrap();
}

#[test]
fn capability_cannot_cross_store_and_changed_command_id_request_conflicts() {
    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let mut one = initialized(d1.path());
    let mut two = initialized(d2.path());
    admit(&mut one, "p");
    admit(&mut two, "p");
    let c = activation(&one, "activation", "p", &candidate(&one));
    let p = proof(&one, &c);
    assert!(two.execute_scientific(p).is_err());
    apply(&mut one, &c);
    let mut changed = c.clone();
    changed.payload["candidate_sha256"] = json!("0".repeat(64));
    assert!(matches!(
        one.scientific_admission(&changed),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(two.scientific_head("i").unwrap().version, 1);
}

#[test]
fn missing_admission_input_does_not_create_preparation_or_mutate_head() {
    let dir = tempfile::tempdir().unwrap();
    let store = initialized(dir.path());
    let request = sagrada_lab::sha256(REQUEST);
    std::fs::remove_file(store.artifacts().root().join(request)).unwrap();
    let c = command(
        &store,
        "admit",
        "science.admit",
        json!({"preparation_id":"p","investigation_id":"i","request_sha256":sagrada_lab::sha256(REQUEST),"grant_ids":["request"]}),
        &[
            "scientific_preparation:p",
            "scientific_head:i",
            "scientific_grant:request",
        ],
    );
    let info = store.info().unwrap();
    let admission = store.scientific_admission(&c).unwrap();
    if let ScientificAdmission::Pending(snapshot) = admission {
        assert!(snapshot.verify().is_err());
    } else {
        panic!("unexpected retained receipt");
    }
    assert_eq!(store.info().unwrap(), info);
    assert!(store.entity("scientific_preparation:p").unwrap().is_none());
}
