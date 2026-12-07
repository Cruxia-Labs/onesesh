//! Exercise the real local lifecycle and the closure reducer against its retained
//! facts. Only the two migrated allocator rows and observed charge are fixtures.
include!("support/model_fixture.rs");
use lab_core::provider_storage::{Limits, ZERO};
use lab_core::{
    operating_policy::result_storage::{closure, VariablePool, MIGRATION_KEY},
    Entity, StateReader,
};

struct State<'a> {
    store: &'a Store,
    rows: BTreeMap<String, Entity>,
}
impl StateReader for State<'_> {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        if let Some(e) = self.rows.get(key) {
            Ok(Some(e.clone()))
        } else {
            self.store.entity(key)
        }
    }
}
fn row(key: &str, data: Value) -> Entity {
    Entity {
        key: key.into(),
        kind: key.split_once(':').unwrap().0.into(),
        version: 1,
        data,
    }
}

#[test]
fn completed_tiny_closure_fences_gross_reservations_and_uses_exact_unchanged_collection() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    f.collected();
    let settle = command(
        &f.store,
        "settle",
        "execution.settle_local",
        json!({"execution_id":"e"}),
        &["execution:e".into()],
    );
    execute(&mut f.store, &settle).unwrap();
    ordinary(
        &mut f.store,
        "pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    let collection = f.store.entity("local_collection:c").unwrap().unwrap();
    let b = &collection.data["binding"];
    let execution = f.store.entity("execution:e").unwrap().unwrap();
    let maximum = Limits {
        maximum_payload_bytes: 25165824,
        maximum_files: 32,
    };
    let charged = Limits {
        maximum_payload_bytes: 170902,
        maximum_files: 12,
    };
    let origin = VariablePool {
        schema_version: 2,
        legacy_allocations: 1,
        legacy_share: maximum,
        pool: maximum,
        unattributed_charged: ZERO,
        publication_plan_sha256: PLAN.into(),
        publication_guard_sha256: RELEASE.into(),
    };
    let req = closure::Request {
        execution_id: "e".into(),
        collection_id: "c".into(),
        receipt_sha256: b["receipt_sha256"].as_str().unwrap().into(),
        publication_binding_sha256: NUMERICAL.into(),
        charged,
    };
    let alloc = "policy_tiny_result_allocation:e";
    let usage = format!("policy_tiny_result_usage:{PLAN}");
    let closure_key = closure::closure_key("e");
    let rows = [
        row(
            alloc,
            json!({"execution_id":"e","instrument_sha256":b["instrument_sha256"],"plan_sha256":PLAN,
            "policy_id":"legacy","ordinal":1}),
        ),
        row(
            MIGRATION_KEY,
            json!({"plan_sha256":PLAN,"accounting":origin}),
        ),
        row(
            &usage,
            json!({"schema_version":2,"used":1,"reserved":maximum}),
        ),
    ];
    let state = State {
        store: &f.store,
        rows: rows.into_iter().map(|r| (r.key.clone(), r)).collect(),
    };
    let keys = [
        alloc,
        usage.as_str(),
        MIGRATION_KEY,
        "execution:e",
        "attempt:a",
        "local_collection:c",
        closure_key.as_str(),
        "lab:control",
        "resource_capacity:cpu",
    ];
    let c = Envelope {
        schema_version: 2,
        command_id: "close".into(),
        expected_head: None,
        command_type: closure::COMMAND.into(),
        preconditions: keys
            .iter()
            .map(|k| {
                (
                    k.to_string(),
                    state.entity(k).unwrap().map_or(0, |r| r.version),
                )
            })
            .collect(),
        payload: serde_json::to_value(&req).unwrap(),
    };
    assert!(lab_core::decide(&c, &state).is_err());
    let transition = closure::close(&c, &state, &req).unwrap();
    assert_eq!(transition.writes.len(), 2);
    assert_eq!(
        transition.writes[0].data,
        json!({"schema_version":3,"used":1,"reserved":maximum,
        "released":{"maximum_files":20,"maximum_payload_bytes":24994922}})
    );
    assert_eq!(transition.writes[1].data["custody"], c.payload);
    // The original allocation still closes against its exact historical
    // binding after later jobs have taken the total past the opening file cap.
    let mut expanded = State { store: state.store, rows: state.rows.clone() };
    expanded.rows.get_mut(&usage).unwrap().data = json!({
        "schema_version":4, "used":2, "expanded_public_file_ceiling":64,
        "reserved":{"maximum_files":48,"maximum_payload_bytes":maximum.maximum_payload_bytes}
    });
    let closed = closure::close(&c, &expanded, &req).unwrap();
    assert_eq!(closed.writes[0].data["schema_version"], 4);
    assert_eq!(closed.writes[0].data["expanded_public_file_ceiling"], 64);
    assert_eq!(closed.writes[0].data["reserved"], expanded.rows[&usage].data["reserved"]);
    assert_eq!(closed.writes[1].data, transition.writes[1].data);
    let mut wrong = req.clone();
    wrong.publication_binding_sha256 = RELEASE.into();
    assert!(closure::close(&c, &state, &wrong).is_err());
    let mut false_charge = req.clone();
    false_charge.charged.maximum_files = 11;
    assert!(closure::close(&c, &state, &false_charge).is_err());
    for (key, old, changed) in [
        ("lab:control", "paused", json!(false)),
        ("resource_capacity:cpu", "active_attempt_ids", json!(["a"])),
        ("execution:e", "hard_conflict", json!(true)),
        ("attempt:a", "collection_id", json!("wrong")),
    ] {
        let mut invalid = State {
            store: state.store,
            rows: state.rows.clone(),
        };
        let mut e = invalid.entity(key).unwrap().unwrap();
        e.data[old] = changed;
        invalid.rows.insert(key.into(), e);
        assert!(closure::close(&c, &invalid, &req).is_err(), "{key}");
    }
    let mut state = state;
    state
        .rows
        .extend(transition.writes.into_iter().map(|e| (e.key.clone(), e)));
    let mut repeat = c.clone();
    for (key, v) in &mut repeat.preconditions {
        *v = state.entity(key).unwrap().map_or(0, |e| e.version);
    }
    assert!(closure::close(&repeat, &state, &req).is_err());
    assert_eq!(f.store.entity("execution:e").unwrap(), Some(execution));
    assert_eq!(
        f.store.entity("local_collection:c").unwrap(),
        Some(collection)
    );
    assert!(f.store.execute(&c).is_err());
    f.store.verify().unwrap();
}

/// The real pre-commit envelope from hosted tip 498. Its digest binds every precondition.
#[test]
fn retained_hosted_closure_envelope_accepts_its_marker_and_rejects_other_kinds() {
    let mut c: Envelope = serde_json::from_str(r#"{
    "command_id": "close-tiny-public-v1-first-hosted-tiny-child-dev",
    "expected_head": "a42948cbd6218a224784b5a4756288643ef8131ff088c7bbc51c26c7c854898c",
    "payload": {
        "charged": {
            "maximum_files": 12,
            "maximum_payload_bytes": 170902
        },
        "collection_id": "tinycollect-189aedb4b8564cab3df03bc7690c13d967ba9a2e4d442f4820a39514f3da5c2b",
        "execution_id": "first-hosted-tiny-child-dev",
        "publication_binding_sha256": "f2b11b4a48a7a49f06cd17e3f84f7f51d5fb964f9314a56b03e2c02350d522ee",
        "receipt_sha256": "2d131c84b7591f3fb40547bf7d2795bc3fa4574621326d4fc5b8d3f98b054816"
    },
    "preconditions": {
        "attempt:first-hosted-tiny-child-dev-attempt-1": 4,
        "execution:first-hosted-tiny-child-dev": 5,
        "lab:control": 112,
        "local_collection:tinycollect-189aedb4b8564cab3df03bc7690c13d967ba9a2e4d442f4820a39514f3da5c2b": 1,
        "policy_tiny_result_allocation:first-hosted-tiny-child-dev": 1,
        "policy_tiny_result_closure:first-hosted-tiny-child-dev": 0,
        "policy_tiny_result_migration:active": 1,
        "policy_tiny_result_usage:f08466d4ce0d6b556a1a6fa8160ffa7ca323e7d252ab6fd9bb0b3530fb9dffef": 9,
        "resource_capacity:cpu": 16
    },
    "schema_version": 2,
    "type": "tiny_storage.close_completed_v1"
}"#).unwrap();
    assert_eq!(lab_core::request_hash(&c).unwrap(), "cf644f79f1d06e956bc8497c615c90f8731ea96f0a97c64bcf96920b55a88643");
    lab_core::validate_envelope(&c).unwrap();
    c.preconditions.insert("policy_tiny_result_closures:other".into(), 0);
    assert!(lab_core::validate_envelope(&c).is_err());
}
