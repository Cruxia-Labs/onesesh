//! Rehearse retention of the exact offline-prepared pretrained language inputs.
//! The store and grants are disposable. No GPU, worker, budget or send is opened.
use lab_core::Envelope;
use lab_store::{scientific::ScientificAdmission, Store};
use serde_json::{json, Value};
use std::{env, fs, path::PathBuf};

#[test]
#[ignore = "supply the directory produced by deploy/prepare_olmo_lifecycle_v1.py"]
fn real_pretrained_inputs_survive_scientific_grant_and_plan_reopen() {
    let inputs = PathBuf::from(env::var_os("OLMO_INPUT_PACKAGE").expect("OLMO_INPUT_PACKAGE"));
    let read = |name| fs::read(inputs.join(name)).unwrap();
    let plan = read("plan.json");
    let writer = read("writer-command.json");
    let observation = read("source-cache.json");
    let parse = |raw: &[u8]| serde_json::from_slice::<Value>(raw).unwrap();
    let p = parse(&plan);
    let w = parse(&writer);
    let observed = parse(&observation);
    let plan_sha = sagrada_lab::sha256(&plan);
    assert_eq!(plan_sha, "970de8204654e52eb6d5873a200b0524b2778abf3ed8d3d8a6f6998c4f21f746");
    assert_eq!(p["writer_command_sha256"], sagrada_lab::sha256(&writer));
    assert_eq!(observed["plan_sha256"], plan_sha);
    assert_eq!(w["route"], "pinned_pretrained");
    assert_eq!(w["arm"], "native");
    assert_eq!(p["updates"], 3);

    let scratch = tempfile::tempdir().unwrap();
    let db = scratch.path().join("lab.db");
    let generation = "disposable-olmo-preparation";
    let mut store = Store::create(&db, generation).unwrap();
    let command = |id: &str, kind: &str, payload: Value, versions: &[(&str,u64)]| Envelope {
        schema_version: 2, command_id: id.into(), command_type: kind.into(), payload,
        expected_head: None,
        preconditions: versions.iter().map(|(k,v)| (k.to_string(), *v)).collect(),
    };
    store.execute(&command("create-session", "session.create", json!({"session_id":"s"}), &[])).unwrap();
    store.execute(&command("create-investigation", "investigation.create",
        json!({"session_id":"s","investigation_id":"language","question":"Can the pinned three-update language worker be reopened?"}), &[])).unwrap();
    let manifest = w["construction"]["manifest_json"].as_str().unwrap().as_bytes();
    assert_eq!(p["asset_manifest_sha256"], sagrada_lab::sha256(manifest));
    let stored = [
        ("olmo-plan", plan.as_slice()),
        ("olmo-writer", writer.as_slice()),
        ("olmo-manifest", manifest),
        ("olmo-cache-observation", observation.as_slice()),
    ];
    for (id, bytes) in stored {
        let object = store.artifacts().put(bytes).unwrap();
        let key = format!("scientific_grant:{id}");
        let cmd = command(id, "science.grant", json!({"grant_id":id,"investigation_id":"language",
            "active":true,"artifact_sha256":object.sha256}), &[(&key, 0)]);
        let ScientificAdmission::Pending(snapshot) = store.scientific_admission(&cmd).unwrap() else {
            panic!("expected new admission");
        };
        store.execute_scientific(snapshot.verify().unwrap()).unwrap();
    }
    let investigation = "investigation:language";
    let version = store.entity(investigation).unwrap().unwrap().version;
    let accept = command("accept-original-language-plan", "plan.accept",
                         json!({"investigation_id":"language","plan_sha256":plan_sha}),
                         &[(investigation, version)]);
    let receipt = store.execute(&accept).unwrap();
    let tip = store.info().unwrap();
    drop(store);
    let mut reopened = Store::open(&db, generation).unwrap();
    reopened.verify().unwrap();
    for (id, bytes) in stored {
        let hash = sagrada_lab::sha256(bytes);
        let grant = reopened.entity(&format!("scientific_grant:{id}")).unwrap().unwrap();
        assert_eq!(grant.data["artifact_sha256"], hash);
        assert_eq!(reopened.artifacts().read(&hash).unwrap(), bytes);
    }
    assert_eq!(reopened.receipt(&accept.command_id).unwrap().unwrap(), receipt);
    assert_eq!(reopened.execute(&accept).unwrap(), receipt);
    let mut swapped = accept;
    swapped.payload["plan_sha256"] = json!(sagrada_lab::sha256(&writer));
    assert!(reopened.execute(&swapped).is_err());
    assert_eq!(reopened.info().unwrap(), tip);
    println!("{}", json!({"disposable":true, "plan_sha256":plan_sha, "retained_grants":4,
        "sequence":tip.sequence,"head":tip.head,"reopened":true,"provider_effects":0}));
}
