//! Real disposable Store boundaries, without a sender or external effects.
//! Pure core administrative context must never qualify a Store operation.
use lab_core::Envelope;
use lab_store::Store;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn command(id: &str, kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}

fn administrative_commands() -> Vec<Envelope> {
    vec![
        command("scope", "admin_registry.scope_admit", json!({
            "scope_id":"publication", "scope_sha256":"a".repeat(64)
        })),
        command("observe", "admin_registry.observe", json!({
            "attempt_id":"attempt", "observation_id":"observation"
        })),
        command("read", "admin_registry.read_admit", json!({
            "attempt_id":"attempt", "read_id":"read",
            "original_observation_id":"observation"
        })),
    ]
}

fn assert_ordinary_paths_refuse_without_commit(store: &mut Store) {
    let before = serde_json::to_value(store.info().unwrap()).unwrap();
    for original in administrative_commands() {
        // Include structurally valid commands as well as attempted JSON
        // qualification. A rejection of malformed input alone is insufficient.
        lab_core::validate_envelope(&original).unwrap();
        for forged in [false, true] {
            let mut request = original.clone();
            if forged {
                request.command_id.push_str("-forged");
                request.payload.as_object_mut().unwrap().insert(
                    "administrative_runtime".into(),
                    json!({"qualified":true,"generation":"boundary-tests"}),
                );
            }
            assert!(store.execute(&request).is_err(), "generic command admitted");
            assert!(store.execution_admission(&request).is_err(),
                "generic execution preparation admitted administrative work");
            assert!(store.receipt(&request.command_id).unwrap().is_none());
            assert_eq!(serde_json::to_value(store.info().unwrap()).unwrap(), before);
        }
    }
    assert!(store.entity("admin_registry_scope:publication").unwrap().is_none());
    assert!(store.entity("admin_registry_observation:observation").unwrap().is_none());
    assert!(store.entity("admin_registry_read:read").unwrap().is_none());
    store.verify().unwrap();
}

#[test]
fn generic_store_paths_cannot_authorize_administration_before_or_during_pause() {
    for paused in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = Store::create(&root.path().join("lab.db"), "boundary-tests").unwrap();
        if paused {
            let mut pause = command("pause", "lab.pause", json!({"paused":true}));
            pause.preconditions.insert("lab:control".into(),
                store.entity("lab:control").unwrap().map_or(0, |e| e.version));
            store.execute(&pause).unwrap();
        }
        assert_ordinary_paths_refuse_without_commit(&mut store);
    }
}

#[test]
fn refusal_has_no_hidden_receipt_or_recovery_effect_after_store_reopen() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("lab.db");
    let mut store = Store::create(&path, "boundary-tests").unwrap();
    let before = serde_json::to_value(store.info().unwrap()).unwrap();
    assert_ordinary_paths_refuse_without_commit(&mut store);
    drop(store);
    let mut reopened = Store::open(&path, "boundary-tests").unwrap();
    assert_eq!(serde_json::to_value(reopened.info().unwrap()).unwrap(), before);
    assert_ordinary_paths_refuse_without_commit(&mut reopened);
}
