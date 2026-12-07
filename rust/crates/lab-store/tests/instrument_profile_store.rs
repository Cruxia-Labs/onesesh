use lab_core::{
    execution::ResourceClass,
    instrument_profile::{
        compute_profile_sha256, EnrolledInstrumentProfile, InstrumentProfileSpec, ProfileResources,
        ProfileRetryPolicy, ProfileStatus, ENROLL, RETIRE, SCHEMA,
    },
    Envelope, LabError,
};
use lab_store::Store;
use serde_json::json;
use std::collections::BTreeMap;

fn sample_spec(profile_id: &str) -> InstrumentProfileSpec {
    InstrumentProfileSpec {
        schema: SCHEMA.into(),
        profile_id: profile_id.into(),
        display_tag: "catechism-qwen25-7b-l4/1".into(),
        backend_kind: "modal_sandbox_l4".into(),
        resource_class: ResourceClass::Gpu,
        image_digest: "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d".into(),
        bundle_sha256: "919816a0c9b92eea44985396fde768b394a984a9e6036e60947d1730dc200ae9".into(),
        bundle_bytes: 1339935,
        launcher_sha256: "379248a4fc05b3d607535ca54b096a93d9550739c3ac9c4c8fb444446c4f55e5".into(),
        launcher_bytes: 6351,
        asset_manifest_sha256: Some(
            "fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0".into(),
        ),
        mount_path: Some("/model-source/qwen".into()),
        resources: ProfileResources {
            milli_cpu: 4000,
            memory_mib: 32768,
            gpu_type: Some("L4".into()),
            gpu_count: 1,
            timeout_seconds: 900,
            maximum_reservation_nano_usd: 500_000_000,
        },
        retry_policy: ProfileRetryPolicy {
            automatic_retries: 0,
            maximum_attempts: 1,
            network_access: "blocked".into(),
        },
    }
}

#[test]
fn profile_enroll_and_retire_persist_project_and_replay_in_store() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("lab.sqlite3");
    let mut store = Store::create(&db, "onesesh-local-alpha").unwrap();

    let spec = sample_spec("catechism-qwen25-7b-l4-v1");
    let sha = compute_profile_sha256(&spec).unwrap();
    let key = "instrument_profile:catechism-qwen25-7b-l4-v1";

    let receipt = store
        .execute(&Envelope {
            schema_version: 2,
            command_id: "enroll-1".into(),
            expected_head: None,
            preconditions: BTreeMap::from([(key.into(), 0)]),
            command_type: ENROLL.into(),
            payload: json!({
                "spec": spec,
                "expected_profile_sha256": sha,
            }),
        })
        .unwrap();
    assert_eq!(receipt.sequence, 1);

    let entity = store.entity(key).unwrap().unwrap();
    assert_eq!(entity.version, 1);
    let enrolled: EnrolledInstrumentProfile = serde_json::from_value(entity.data).unwrap();
    assert_eq!(enrolled.status, ProfileStatus::Active);
    assert_eq!(enrolled.profile_sha256, sha);

    // Retire and reopen with full audit replay
    let retire_receipt = store
        .execute(&Envelope {
            schema_version: 2,
            command_id: "retire-1".into(),
            expected_head: Some(receipt.head.clone()),
            preconditions: BTreeMap::from([(key.into(), 1)]),
            command_type: RETIRE.into(),
            payload: json!({
                "profile_id": "catechism-qwen25-7b-l4-v1",
                "reason": "replaced by v2 profile",
            }),
        })
        .unwrap();
    assert_eq!(retire_receipt.sequence, 2);
    drop(store);

    let reopened = Store::open(&db, "onesesh-local-alpha").unwrap();
    reopened.verify().unwrap();
    let entity2 = reopened.entity(key).unwrap().unwrap();
    assert_eq!(entity2.version, 2);
    let retired: EnrolledInstrumentProfile = serde_json::from_value(entity2.data).unwrap();
    assert_eq!(retired.status, ProfileStatus::Retired);

    // Enrolling another distinct profile works with zero Rust edits
    let mut reopened = reopened;
    let spec2 = sample_spec("catechism-qwen25-7b-l4-v2");
    let sha2 = compute_profile_sha256(&spec2).unwrap();
    let r3 = reopened
        .execute(&Envelope {
            schema_version: 2,
            command_id: "enroll-2".into(),
            expected_head: None,
            preconditions: BTreeMap::from([("instrument_profile:catechism-qwen25-7b-l4-v2".into(), 0)]),
            command_type: ENROLL.into(),
            payload: json!({
                "spec": spec2,
                "expected_profile_sha256": sha2,
            }),
        })
        .unwrap();
    assert_eq!(r3.sequence, 3);
    assert!(matches!(
        reopened.execute(&Envelope {
            schema_version: 2,
            command_id: "enroll-2-conflict".into(),
            expected_head: None,
            preconditions: BTreeMap::from([("instrument_profile:catechism-qwen25-7b-l4-v2".into(), 0)]),
            command_type: ENROLL.into(),
            payload: json!({
                "spec": sample_spec("catechism-qwen25-7b-l4-v2"),
                "expected_profile_sha256": sha2,
            }),
        }),
        Err(LabError::Conflict(_))
    ));
}
