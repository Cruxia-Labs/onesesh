use lab_core::Envelope;
use lab_store::{scientific::ScientificAdmission, Store};
use serde_json::{json, Value};

fn command(id: &str, kind: &str, payload: Value, versions: &[(&str, u64)]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        command_type: kind.into(),
        expected_head: None,
        preconditions: versions.iter().map(|&(k, v)| (k.to_owned(), v)).collect(),
        payload,
    }
}

fn grant(store: &mut Store, id: &str, data: Value, version: u64) {
    let key = format!("scientific_grant:{}", data["grant_id"].as_str().unwrap());
    let mut versions = vec![(key.as_str(), version)];
    if data.get("source_grant_ids").is_some() {
        versions.push(("scientific_grant:source", 1));
    }
    let request = command(id, "science.grant", data, &versions);
    let ScientificAdmission::Pending(snapshot) = store.scientific_admission(&request).unwrap()
    else {
        panic!("expected fresh scientific command")
    };
    store
        .execute_scientific(snapshot.verify().unwrap())
        .unwrap();
}

fn origin(kind: &str, left: &str, right: &str) -> String {
    let raw = serde_json::to_vec(&json!(["catechism-codex/1", kind, left, right])).unwrap();
    format!("cx-{kind}-{}", sagrada_lab::sha256(&raw))
}

fn page(
    phase: &str,
    previous: Option<&str>,
    cursor: &str,
    version: u64,
    items: Value,
    omissions: Value,
) -> Envelope {
    let stream = origin("capture-stream", "session", "question");
    let id = origin("capture-page", &stream, cursor);
    command(
        &id,
        "codex.capture_page",
        json!({"session_id":"session","investigation_id":"question",
        "stream_id":stream,"phase":phase,"previous_cursor":previous,"cursor":cursor,
        "items":items,"omissions":omissions}),
        &[(&format!("codex_capture_stream:{stream}"), version)],
    )
}

#[test]
fn captured_grants_remain_scoped_and_cursor_receipts_survive_restart_and_revocation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("lab.db");
    let generation = "codex-test";
    let mut store = Store::create(&path, generation).unwrap();
    store
        .execute(&command(
            "s",
            "session.create",
            json!({"session_id":"session"}),
            &[],
        ))
        .unwrap();
    store.execute(&command("q", "investigation.create",
        json!({"session_id":"session","investigation_id":"question","question":"What did we select?"}), &[])).unwrap();
    let source = store
        .artifacts()
        .put(b"owner-selected synthetic source")
        .unwrap()
        .sha256;
    let summary = store
        .artifacts()
        .put(b"owner-selected synthetic summary")
        .unwrap()
        .sha256;
    grant(
        &mut store,
        "alias-grant",
        json!({"grant_id":"alias","investigation_id":"question",
        "artifact_sha256":source,"active":true}),
        0,
    );
    grant(
        &mut store,
        "source-grant",
        json!({"grant_id":"source","investigation_id":"question",
        "artifact_sha256":source,"active":true,"provider_disclosure":false}),
        0,
    );
    grant(
        &mut store,
        "summary-grant",
        json!({"grant_id":"summary","investigation_id":"question",
        "artifact_sha256":summary,"active":true,"provider_disclosure":false,"source_grant_ids":["source"]}),
        0,
    );
    assert!(store
        .entity("scientific_grant:alias")
        .unwrap()
        .unwrap()
        .data
        .get("provider_disclosure")
        .is_none());
    assert!(store.require_readable_artifact(&source).is_err());
    assert!(store.require_readable_artifact(&summary).is_err());
    assert!(store
        .episode_evidence(generation, "session", "question", "alias", 1)
        .is_err());
    assert_eq!(
        store
            .episode_evidence(generation, "session", "question", "summary", 1)
            .unwrap()
            .artifact_sha256,
        summary
    );

    let selected = json!([{"item_id":"source-id","grant_id":"source","grant_version":1,"artifact_sha256":source}]);
    let omitted = json!([{"item_id":"skipped","reason":"uncovered_range"}]);
    let opening = page("backfill", None, "p1", 0, selected.clone(), omitted);
    let mut noncanonical = opening.clone();
    noncanonical.command_id = "wrong".into();
    assert!(store.execute(&noncanonical).is_err());
    let mut noncanonical = opening.clone();
    noncanonical.payload["stream_id"] = json!("different-stream");
    assert!(store.execute(&noncanonical).is_err());
    let original = store.execute(&opening).unwrap();
    let overlap = page("backfill", Some("p1"), "p2", 1, selected.clone(), json!([]));
    let receipt = store.execute(&overlap).unwrap();
    assert_eq!(receipt.outcome["overlapping_items"], 1);
    assert_eq!(receipt.outcome["new_items"], 0);
    let live = page("live", Some("p2"), "p3", 2, json!([]), json!([]));
    assert_eq!(store.execute(&live).unwrap().outcome["stream_version"], 3);
    let pos = store.info().unwrap();
    for improper in [
        page("backfill", Some("p3"), "p4", 3, json!([]), json!([])),
        page("live", Some("p3"), "p1", 3, json!([]), json!([])),
        page("live", Some("p2"), "p4", 3, json!([]), json!([])),
        page(
            "live",
            Some("p3"),
            "p4",
            3,
            json!([]),
            json!([{"item_id":"unsafe","reason":"unavailable","body":"synthetic body"}]),
        ),
    ] {
        assert!(store.execute(&improper).is_err());
        assert_eq!(store.info().unwrap(), pos);
    }
    grant(
        &mut store,
        "withdraw",
        json!({"grant_id":"source","investigation_id":"question",
        "artifact_sha256":source,"active":false}),
        1,
    );
    assert!(store
        .episode_evidence(generation, "session", "question", "summary", 1)
        .is_err());
    let invalid = page("live", Some("p3"), "p4", 3, selected, json!([]));
    assert!(store.execute(&invalid).is_err());
    drop(store);
    let mut store = Store::open(&path, generation).unwrap();
    let before = store.info().unwrap();
    assert_eq!(store.execute(&opening).unwrap(), original);
    assert_eq!(store.info().unwrap(), before);
    assert_eq!(
        store
            .entity(&format!(
                "codex_capture_stream:{}",
                origin("capture-stream", "session", "question")
            ))
            .unwrap()
            .unwrap()
            .version,
        3
    );
    grant(
        &mut store,
        "reinstate",
        json!({"grant_id":"source","investigation_id":"question",
        "artifact_sha256":source,"active":true}),
        2,
    );
    assert_eq!(
        store
            .episode_evidence(generation, "session", "question", "source", 3)
            .unwrap()
            .provider_disclosure,
        Some(false)
    );
    assert!(store
        .episode_evidence(generation, "session", "question", "summary", 1)
        .is_err());
    store.verify().unwrap();
}

#[test]
fn rust_reopens_an_interrupted_selection_before_or_after_source_bytes_arrive() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("lab.db");
    let generation = "codex-test";
    let mut store = Store::create(&path, generation).unwrap();
    store
        .execute(&command(
            "s",
            "session.create",
            json!({"session_id":"s"}),
            &[],
        ))
        .unwrap();
    for inv in ["i", "j"] {
        store
            .execute(&command(
                inv,
                "investigation.create",
                json!({"session_id":"s","investigation_id":inv,"question":"Select evidence"}),
                &[],
            ))
            .unwrap();
    }
    let bytes = b"generated scoped evidence";
    let digest = sagrada_lab::sha256(bytes);
    let selected = origin("selected-item", "i", "x");
    let id = origin("prepare-item", "i", "x");
    let preparation = command(
        &id,
        "codex.prepare_selected_item",
        json!({"session_id":"s","investigation_id":"i",
        "item_id":"x","grant_id":selected,"artifact_sha256":digest,"size_bytes":bytes.len()}),
        &[(&format!("codex_item_preparation:{selected}"), 0)],
    );
    let retained = store.execute(&preparation).unwrap();
    assert_eq!(retained.outcome["source_bytes_verified"], false);
    drop(store);
    let mut store = Store::open(&path, generation).unwrap();
    assert_eq!(store.execute(&preparation).unwrap(), retained);
    let mut wrong = preparation.clone();
    wrong.payload["artifact_sha256"] = json!("1".repeat(64));
    assert!(store.execute(&wrong).is_err());
    assert!(store.require_readable_artifact(&digest).is_err());
    assert!(store
        .require_artifact_upload(&digest, bytes.len() as u64 + 1)
        .is_err());
    store
        .require_artifact_upload(&digest, bytes.len() as u64)
        .unwrap();
    store.artifacts().put(bytes).unwrap();
    drop(store);
    let mut store = Store::open(&path, generation).unwrap();
    assert!(store.require_readable_artifact(&digest).is_err());
    assert!(store
        .episode_evidence(generation, "s", "i", &selected, 1)
        .is_err());
    for (investigation, grant_id, local) in [
        ("i", "alias", true),
        ("j", "x-alias", true),
        ("j", "plain", false),
    ] {
        let mut data = json!({"grant_id":grant_id,"investigation_id":investigation,"artifact_sha256":digest,"active":true});
        if local {
            data["provider_disclosure"] = json!(false);
        }
        let req = command(
            grant_id,
            "science.grant",
            data,
            &[(&format!("scientific_grant:{grant_id}"), 0)],
        );
        match store.scientific_admission(&req) {
            Ok(ScientificAdmission::Pending(snapshot)) => match snapshot.verify() {
                Ok(proof) => assert!(store.execute_scientific(proof).is_err()),
                Err(_) => {}
            },
            Err(_) => {}
            _ => panic!("unexpected receipt"),
        }
    }
    grant(
        &mut store,
        "allow",
        json!({"grant_id":selected,"investigation_id":"i","artifact_sha256":digest,
        "active":true,"provider_disclosure":false}),
        0,
    );
    assert_eq!(
        store
            .episode_evidence(generation, "s", "i", &selected, 1)
            .unwrap()
            .artifact_sha256,
        digest
    );
    assert!(store
        .episode_evidence(generation, "s", "j", &selected, 1)
        .is_err());
    assert!(store.require_readable_artifact(&digest).is_err());
    store.verify().unwrap();
}
