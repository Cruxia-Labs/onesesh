//! Explicit fixture-source conformance and real Store lifecycle/fault cases.
//! These do not establish provider origin, image qualification or real learning.
#![cfg(feature = "activation-test-fixtures")]
#[path = "support/sandbox_fixture.rs"]
mod support;
use lab_core::{execution as ex, remote, sandbox as sb, worker_gate as gate};
use lab_store::{
    sandbox::SandboxBootstrapPreparation,
    worker_gate::{ComputeAdmission, FixedWorkerVerifier},
    Store,
};
use serde_json::{json, Value};
use support::*;

#[test]
fn sandbox_v2_is_explicit_and_v1_bytes_round_trip_without_added_fields() {
    let root = tempfile::tempdir().unwrap();
    let f = SandboxFixture::new(root.path());
    remote::validate_sandbox_instrument(&f.transport).unwrap();
    assert!(remote::validate_instrument(&f.transport).is_err());
    let mut v = serde_json::to_value(&f.transport).unwrap();
    assert!(v["target"].get("function_id").is_none());
    assert!(v["target"]["sandbox"].is_object());
    v["target"]["function_id"] = json!("fu-forbidden");
    let mixed: remote::Instrument = serde_json::from_value(v).unwrap();
    assert!(remote::validate_sandbox_instrument(&mixed).is_err());
    let mut old = f.transport.clone();
    old.schema_version = 1;
    old.profile = remote::PROFILE.into();
    old.transport_profile = remote::TRANSPORT_PROFILE.into();
    old.target.function_id = "fu-legacy".into();
    old.target.sandbox = None;
    let raw = lab_core::canonical_record_bytes(&serde_json::to_value(&old).unwrap()).unwrap();
    assert!(!String::from_utf8(raw.clone())
        .unwrap()
        .contains("\"sandbox\""));
    let decoded = remote::decode_instrument(&raw).unwrap().unwrap();
    assert_eq!(
        lab_core::canonical_record_bytes(&serde_json::to_value(decoded).unwrap()).unwrap(),
        raw
    );
    let mut identity = f.identity.clone();
    let value = serde_json::to_value(&identity).unwrap();
    assert!(value.get("call_id").is_none() && value.get("input_id").is_none());
    identity.call_id = "fc-mixed".into();
    assert!(gate::validate_identity(&identity).is_err());
    identity = f.identity.clone();
    identity.schema_version = 1;
    identity.profile = "rust_remote_tiny_worker_identity_v1".into();
    identity.call_id = "fc-old".into();
    identity.input_id = "in-old".into();
    identity.sandbox = None;
    let raw = lab_core::canonical_record_bytes(&serde_json::to_value(&identity).unwrap()).unwrap();
    let round: gate::WorkerIdentity = serde_json::from_slice(&raw).unwrap();
    gate::validate_identity(&round).unwrap();
    assert_eq!(
        lab_core::canonical_record_bytes(&serde_json::to_value(round).unwrap()).unwrap(),
        raw
    );
    assert!(!String::from_utf8(raw).unwrap().contains("\"sandbox\""));
}

#[test]
fn reopening_terminal_collector_recovers_originals_without_advancing_authority() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    f.ready();
    assert!(f.store.sandbox_terminal_originals("a").is_err());
    f.phase("status-pending", "status", "pending", None, true);
    assert!(f.store.sandbox_terminal_originals("a").is_err());
    f.phase("status-terminal", "status", "terminal", None, true);
    let before = f.store.info().unwrap();
    drop(f);
    let reopened = Store::open(&root.path().join("lab.db"), GENERATION).unwrap();
    let originals = reopened.sandbox_terminal_originals("a").unwrap();
    assert_eq!(originals.identity.sandbox_id, "sb-fixture");
    assert_eq!(originals.identity.task_id, "ta-fixture");
    assert_eq!(originals.bootstrap.prepared, reference(&originals.stdin));
    assert_eq!(originals.terminal.raw_response, Some(reference(&originals.wait)));
    let bytes = originals.private_collection_bytes().unwrap();
    let envelope: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(envelope["schema"], "sandbox-terminal-originals/1");
    assert_eq!(envelope["identity"]["task_id"], "ta-fixture");
    assert_eq!(envelope["bootstrap"]["prepared"]["sha256"], reference(&originals.stdin).sha256);
    assert_eq!(bytes, lab_core::canonical_record_bytes(&envelope).unwrap());
    assert!(reopened.sandbox_terminal_originals("another-attempt").is_err());
    assert!(reopened.check_native_checkpoint_stdout("a", b"{}", &[]).is_err());
    assert_eq!(reopened.info().unwrap(), before);
}

#[test]
fn sandbox_creation_and_missing_task_are_pending_and_reads_do_not_repair() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    f.start();
    let head = f.store.info().unwrap().head;
    assert_eq!(
        f.store.remote_tiny_readiness(&f.identity).unwrap()["state"],
        "pending"
    );
    assert_eq!(f.store.info().unwrap().head, head);
    f.phase("create", "create", "created", None, true);
    f.phase("task-pending", "task", "pending", None, true);
    assert!(sb::phase(&TestReader(&f.store), "a", "task")
        .unwrap()
        .is_none());
    assert!(f
        .verifier()
        .authenticate_sandbox_worker(&f.store, f.identity.clone(), CAPABILITY)
        .is_err());
    f.phase("task", "task", "task_observed", Some("ta-fixture"), true);
    assert!(f
        .verifier()
        .authenticate_sandbox_worker(&f.store, f.identity.clone(), CAPABILITY)
        .is_err());
    f.bootstrap();
    f.phase("boot", "bootstrap", "bootstrapped", None, true);
    f.ack();
    let _owned_channel = f.channel();
    let head = f.store.info().unwrap().head;
    f.store.remote_tiny_readiness(&f.identity).unwrap();
    assert_eq!(f.store.info().unwrap().head, head);
}

struct TestReader<'a>(&'a Store);
impl lab_core::StateReader for TestReader<'_> {
    fn entity(&self, key: &str) -> Result<Option<lab_core::Entity>, lab_core::LabError> {
        self.0.entity(key)
    }
}

#[test]
fn sandbox_owned_read_probes_survive_store_close_without_mutation_or_authority() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    f.start();
    f.phase("create", "create", "created", None, true);
    let pause = command(
        &f.store,
        "pause-probe",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control".into()],
    );
    f.store.execute(&pause).unwrap();
    let head = f.store.info().unwrap().head;
    let task = f.store.prepare_sandbox_task_read("a").unwrap();
    let status = f.store.prepare_sandbox_status_read("a").unwrap();
    assert_eq!(task.phase(), "task");
    assert_eq!(status.phase(), "status");
    assert_eq!(task.attempt_id(), "a");
    assert_eq!(status.attempt_id(), "a");
    let task_ref = task.prepared_reference();
    let status_ref = status.prepared_reference();
    assert!(task_ref.size_bytes > 0 && status_ref.size_bytes > 0);
    assert_ne!(task_ref.sha256, status_ref.sha256);
    assert_eq!(f.store.info().unwrap().head, head);
    let db = f.root.join("lab.db");
    drop(f);

    // Moving both probes after closing Store proves that the external-I/O
    // selection owns its data and cannot hold the coordinator's writer guard.
    // This fixture does not invoke a provider or qualify a production runtime.
    let refs = std::thread::spawn(move || {
        assert_eq!(task.phase(), "task");
        assert_eq!(status.phase(), "status");
        (task.prepared_reference(), status.prepared_reference())
    })
    .join()
    .unwrap();
    assert_eq!(refs.0, task_ref);
    assert_eq!(refs.1, status_ref);
    let reopened = Store::open(&db, GENERATION).unwrap();
    assert_eq!(reopened.info().unwrap().head, head);
    reopened.verify().unwrap();
}

#[test]
fn sandbox_bootstrap_snapshot_does_not_hold_store_during_a_bounded_external_wait() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    f.start();
    f.phase("create", "create", "created", None, true);
    f.phase("task", "task", "task_observed", Some("ta-fixture"), true);
    let (packet, proto) = f.store.sandbox_fixture_bootstrap_bytes("a").unwrap();
    let c = command(
        &f.store,
        "prepared-bootstrap",
        "remote_sandbox.bootstrap_consume",
        json!({"attempt_id":"a","prepared_sha256":sagrada_lab::sha256(&proto),"payload_sha256":sagrada_lab::sha256(&packet)}),
        &f.keys(&["sandbox_bootstrap_intent:a".into(), "attempt:a".into()]),
    );
    let head = f.store.info().unwrap().head;
    let snapshot = match f.store.sandbox_bootstrap_preparation(&c).unwrap() {
        SandboxBootstrapPreparation::Pending(snapshot) => snapshot,
        SandboxBootstrapPreparation::Retained(_) => {
            panic!("unconsumed preparation cannot be retained")
        }
    };
    assert_eq!(f.store.info().unwrap().head, head);
    assert!(f
        .store
        .entity("sandbox_bootstrap_intent:a")
        .unwrap()
        .is_none());
    let shared = std::sync::Arc::new(std::sync::Mutex::new(f.store));
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let (release, waiting) = std::sync::mpsc::sync_channel(1);
    // This inert barrier proves owned preparation/Store availability, not a
    // privileged-checker or provider qualification. No proof is fabricated.
    let outside = std::thread::spawn(move || {
        entered.send(()).unwrap();
        waiting
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(snapshot.attempt_id(), "a");
        snapshot
    });
    ready
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    {
        let mut store = shared.lock().unwrap();
        let message = command(
            &store,
            "during-bootstrap-check",
            "session.create",
            json!({"session_id":"during-bootstrap-check"}),
            &["session:during-bootstrap-check".into()],
        );
        store.execute(&message).unwrap();
        let pause = command(
            &store,
            "pause-bootstrap-check",
            "lab.pause",
            json!({"paused":true}),
            &["lab:control".into()],
        );
        store.execute(&pause).unwrap();
        assert!(store.sandbox_bootstrap_preparation(&c).is_err());
        assert!(store
            .entity("sandbox_bootstrap_intent:a")
            .unwrap()
            .is_none());
        let execution: ex::ExecutionData =
            serde_json::from_value(store.entity("execution:e").unwrap().unwrap().data).unwrap();
        assert_eq!(execution.ledger.nominal_reservation().get(), 100);
        assert_eq!(execution.ledger.attempts()[0].known_cost(), None);
    }
    release.send(()).unwrap();
    drop(outside.join().unwrap());
    shared.lock().unwrap().verify().unwrap();
}

#[test]
fn sandbox_bootstrap_preparation_reconciles_retained_receipt_while_paused_without_a_checker() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    f.start();
    f.phase("create", "create", "created", None, true);
    f.phase("task", "task", "task_observed", Some("ta-fixture"), true);
    let c = f.bootstrap();
    let retained = f.store.receipt(&c.command_id).unwrap().unwrap();
    let pause = command(
        &f.store,
        "pause-retained-bootstrap",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control".into()],
    );
    f.store.execute(&pause).unwrap();
    let head = f.store.info().unwrap().head;
    match f.store.sandbox_bootstrap_preparation(&c).unwrap() {
        SandboxBootstrapPreparation::Retained(receipt) => assert_eq!(receipt, retained),
        SandboxBootstrapPreparation::Pending(_) => {
            panic!("retained receipt must not produce a source-check preparation")
        }
    }
    let mut changed = c;
    changed.payload["prepared_sha256"] = json!("f".repeat(64));
    assert!(f.store.sandbox_bootstrap_preparation(&changed).is_err());
    assert_eq!(f.store.info().unwrap().head, head);
    f.store.verify().unwrap();
}

#[test]
fn sandbox_late_or_failed_phase_cannot_authorize_bootstrap_or_compute() {
    for phase in ["create", "task"] {
        let root = tempfile::tempdir().unwrap();
        let mut f = SandboxFixture::new(root.path());
        f.start();
        f.phase("create", "create", "created", None, phase != "create");
        f.phase(
            "task",
            "task",
            "task_observed",
            Some("ta-fixture"),
            phase != "task",
        );
        assert!(f.store.sandbox_fixture_bootstrap_bytes("a").is_err());
        assert!(f
            .verifier()
            .authenticate_sandbox_worker(&f.store, f.identity.clone(), CAPABILITY)
            .is_err());
        let e: ex::ExecutionData =
            serde_json::from_value(f.store.entity("execution:e").unwrap().unwrap().data).unwrap();
        assert_eq!(e.ledger.attempts()[0].known_cost(), None);
        assert_eq!(e.ledger.nominal_reservation().get(), 100);
    }
}

#[test]
fn sandbox_uses_fresh_one_use_compute_and_retained_receipt_never_reissues() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    f.ready();
    f.prepare();
    let (command, grant) = f.compute();
    let value = serde_json::to_value(&grant).unwrap();
    assert_eq!(grant.schema_version, 2);
    assert!(value.get("call_id").is_none());
    assert_eq!(value["sandbox"]["task_id"], "ta-fixture");
    let channel = f.channel();
    assert!(matches!(
        f.store
            .consume_remote_tiny_compute(&command, channel)
            .unwrap(),
        ComputeAdmission::Retained(_)
    ));
    let next = f.compute_command("new-compute-nonce");
    let channel = f.channel();
    assert!(f.store.consume_remote_tiny_compute(&next, channel).is_err());
    let db = f.root.join("lab.db");
    drop(f);
    let reopened = Store::open(&db, GENERATION).unwrap();
    reopened.verify().unwrap();
}

#[test]
fn sandbox_pause_and_revocation_block_new_compute_and_keep_the_hold() {
    for revoked in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut f = SandboxFixture::new(root.path());
        f.ready();
        f.prepare();
        if revoked {
            let hash = f.request.clone();
            grant(&mut f.store, "request", &hash, false);
        } else {
            let c = command(
                &f.store,
                "pause",
                "lab.pause",
                json!({"paused":true}),
                &["lab:control".into()],
            );
            f.store.execute(&c).unwrap();
        }
        let c = f.compute_command("compute");
        let channel = f.channel();
        assert!(f.store.consume_remote_tiny_compute(&c, channel).is_err());
        let e: ex::ExecutionData =
            serde_json::from_value(f.store.entity("execution:e").unwrap().unwrap().data).unwrap();
        assert_eq!(e.ledger.nominal_reservation().get(), 100);
        assert_eq!(e.ledger.attempts()[0].known_cost(), None);
    }
}

#[test]
fn sandbox_full_custody_collection_survives_pause_restart_and_keeps_unknown_cost() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    f.ready();
    f.prepare();
    let (_, g) = f.compute();
    let (manifest, numerical, outputs) = f.bundle(&g);
    f.stage(&g, &outputs);
    let c = command(
        &f.store,
        "pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control".into()],
    );
    f.store.execute(&c).unwrap();
    let verifier = f.verifier();
    let channel = f.channel();
    let complete = verifier
        .receive_result(&channel, &manifest, numerical, outputs)
        .unwrap();
    let c = f.collect_command();
    f.store.collect_remote_tiny(&c, complete).unwrap();
    let row = f.store.entity("remote_tiny_collection:c").unwrap().unwrap();
    assert_eq!(
        row.data["qualification_profile"],
        gate::SANDBOX_FIXTURE_QUALIFICATION
    );
    assert_eq!(row.data["binding"]["cost_profile"], gate::COST_PROFILE);
    let e: ex::ExecutionData =
        serde_json::from_value(f.store.entity("execution:e").unwrap().unwrap().data).unwrap();
    assert_eq!(e.ledger.nominal_reservation().get(), 100);
    assert_eq!(e.ledger.attempts()[0].known_cost(), None);
    let db = f.root.join("lab.db");
    drop(f);
    let reopened = Store::open(&db, GENERATION).unwrap();
    reopened.verify().unwrap();
}

#[test]
fn sandbox_forged_owner_json_and_wrong_capability_cannot_create_proofs() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    f.ready();
    assert!(f.verifier().require_qualified_sandbox().is_err());
    assert!(FixedWorkerVerifier::unavailable()
        .require_qualified_sandbox()
        .is_err());
    assert!(f
        .verifier()
        .authenticate_sandbox_worker(&f.store, f.identity.clone(), &"0".repeat(64))
        .is_err());
    let mut wrong = f.identity.clone();
    wrong.sandbox.as_mut().unwrap().task_id = "ta-other".into();
    assert!(f
        .verifier()
        .authenticate_sandbox_worker(&f.store, wrong, CAPABILITY)
        .is_err());
    let c = command(
        &f.store,
        "forged",
        "remote_sandbox.observe",
        json!({"attempt_id":"a","observation_id":"forged","phase":"task"}),
        &[
            sb::phase_key("a", "task").unwrap(),
            "sandbox_observation:forged".into(),
        ],
    );
    let head = f.store.info().unwrap().head;
    assert!(f.store.execute(&c).is_err());
    assert_eq!(f.store.info().unwrap().head, head);
    let usage: Value = f
        .store
        .entity(&format!(
            "sandbox_usage:{}",
            f.transport.target.deployment_sha256
        ))
        .unwrap()
        .unwrap()
        .data;
    assert_eq!(usage["allocated_nano_usd"], "100");
}

#[test]
fn sandbox_scope_cannot_cross_fund_from_another_installed_budget() {
    let root = tempfile::tempdir().unwrap();
    let mut f = SandboxFixture::new(root.path());
    let approval=f.store.artifacts().put(&lab_core::canonical_record_bytes(&json!({
        "schema_version":1,"budget_id":"other","ceiling_nano_usd":10000,"released_nano_usd":10000
    })).unwrap()).unwrap().sha256;
    let c = command(
        &f.store,
        "install-other",
        "authority.install",
        json!({"budget_id":"other","approval_sha256":approval}),
        &["budget:other".into()],
    );
    run(&mut f.store, &c);
    let mut scope: ex::ScopeData = serde_json::from_value(
        f.store
            .entity("execution_scope:scope")
            .unwrap()
            .unwrap()
            .data,
    )
    .unwrap();
    scope.document.budget_id = "other".into();
    let scope_hash = f
        .store
        .artifacts()
        .put(
            &lab_core::canonical_record_bytes(&serde_json::to_value(&scope.document).unwrap())
                .unwrap(),
        )
        .unwrap()
        .sha256;
    let mut keys = [
        "execution_scope:scope-other",
        "investigation:i",
        "budget:other",
        "scientific_grant:spec",
        "scientific_grant:instrument",
        "scientific_grant:request",
        "scientific_grant:training",
        "scientific_grant:checkpoint",
    ]
    .map(String::from)
    .to_vec();
    keys.extend(f.keys(&[]));
    keys.sort();
    keys.dedup();
    let c = command(
        &f.store,
        "scope-other",
        "execution.scope_admit",
        json!({"scope_id":"scope-other","investigation_id":"i","scope_sha256":scope_hash,"sandbox_enrollment_sha256":f.transport.target.deployment_sha256}),
        &keys,
    );
    let head = f.store.info().unwrap().head;
    let original = f.store.entity("budget:b").unwrap().unwrap();
    let other = f.store.entity("budget:other").unwrap().unwrap();
    let error = match f.store.execution_admission(&c) {
        Err(error) => error,
        Ok(lab_store::execution::ExecutionAdmission::Pending(snapshot)) => {
            match snapshot.verify() {
                Err(error) => error,
                Ok(verified) => f.store.execute_execution(verified).unwrap_err(),
            }
        }
        Ok(lab_store::execution::ExecutionAdmission::Retained(_)) => {
            panic!("unexpected cross-budget retained receipt")
        }
    };
    assert!(error.to_string().contains("budget"));
    assert_eq!(f.store.info().unwrap().head, head);
    assert_eq!(f.store.entity("budget:b").unwrap().unwrap(), original);
    assert_eq!(f.store.entity("budget:other").unwrap().unwrap(), other);
    assert!(f
        .store
        .entity("execution_scope:scope-other")
        .unwrap()
        .is_none());
}
