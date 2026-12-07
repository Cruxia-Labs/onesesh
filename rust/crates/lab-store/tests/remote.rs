//! Actual disposable SQLite commits/replay through the normal Store. All bytes
//! and callbacks are inert; no numerical, network, credential or provider proof.
use lab_core::{remote as core, Envelope, LabError};
use lab_store::{
    execution::{ExecutionAdmission, VerifiedExecutionCommand},
    remote::{
        EmbeddingReport, OwnedDispatch, RemoteAdapterBinding, RemoteObservation, RemoteSendPermit,
        RemoteStartAdmission,
    },
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{mpsc, Arc, Barrier, Mutex},
    thread,
    time::Duration,
};

const GENERATION: &str = "remote-kernel-tests";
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
fn grant(store: &mut Store, id: &str, grant_id: &str, hash: &str, active: bool) {
    let c = command(
        store,
        id,
        "science.grant",
        json!({"grant_id":grant_id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[&format!("scientific_grant:{grant_id}")],
    );
    let verified = match store.scientific_admission(&c).unwrap() {
        ScientificAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("fresh grant expected"),
    };
    store.execute_scientific(verified).unwrap();
}
fn proof(store: &Store, c: &Envelope) -> VerifiedExecutionCommand {
    match store.execution_admission(c).unwrap() {
        ExecutionAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("fresh execution proof expected"),
    }
}
fn perform(store: &mut Store, c: &Envelope) -> Result<Receipt, LabError> {
    match store.execution_admission(c)? {
        ExecutionAdmission::Pending(s) => store.execute_execution(s.verify()?),
        ExecutionAdmission::Retained(r) => Ok(r),
    }
}
fn retain_json(store: &Store, doc: Value) -> String {
    store
        .artifacts()
        .put(&lab_core::canonical_record_bytes(&doc).unwrap())
        .unwrap()
        .sha256
}
fn reference(bytes: &[u8]) -> core::ObjectRef {
    core::ObjectRef {
        sha256: sagrada_lab::sha256(bytes),
        size_bytes: bytes.len() as u64,
    }
}
struct Fixture {
    store: Store,
    instrument: core::Instrument,
    request: String,
    invocation: Vec<u8>,
    prepared: Vec<u8>,
}
impl Fixture {
    fn new(path: &Path) -> Self {
        let mut store = Store::create(&path.join("lab.db"), GENERATION).unwrap();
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
            json!({"session_id":"s","investigation_id":"i","question":"Inert remote authority kernel"}),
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
        let spec = store
            .artifacts()
            .put(b"Generated inert scientific specification")
            .unwrap()
            .sha256;
        let request = store
            .artifacts()
            .put(b"Original inert scientific request; no numerical execution")
            .unwrap()
            .sha256;
        let invocation = b"Original inert invocation; contains no credential".to_vec();
        let prepared = b"Original inert prepared transport bytes; NOT a Modal protobuf".to_vec();
        let instrument = core::Instrument {
            schema_version: 1,
            profile: core::PROFILE.into(),
            transport_profile: core::TRANSPORT_PROFILE.into(),
            target: core::Target {
                sender_config_sha256: "1".repeat(64),
                deployment_sha256: "2".repeat(64),
                function_id: "fu-inert".into(),
                sandbox: None,
                worker_release_sha256: "3".repeat(64),
                image_manifest_sha256: "4".repeat(64),
                resource_profile_sha256: "5".repeat(64),
                output_checker_sha256: "6".repeat(64),
                resource_class: lab_core::execution::ResourceClass::Cpu,
                outputs: vec![core::OutputSlot {
                    slot: "full_result".into(),
                    maximum_bytes: 1024,
                    required_on_success: true,
                }],
            },
            specification_sha256: spec.clone(),
            request_sha256: request.clone(),
            reservation_nano_usd: lab_accounting::Money::new(100).unwrap(),
            invocation: reference(&invocation),
            prepared_request: reference(&prepared),
        };
        let instrument_hash = retain_json(&store, serde_json::to_value(&instrument).unwrap());
        for (id, hash) in [
            ("spec", &spec),
            ("instrument", &instrument_hash),
            ("request", &request),
        ] {
            grant(&mut store, &format!("grant-{id}"), id, hash, true);
        }
        let approval = retain_json(
            &store,
            json!({"schema_version":1,"budget_id":"b","ceiling_nano_usd":1000,"released_nano_usd":1000}),
        );
        let c = command(
            &store,
            "install",
            "authority.install",
            json!({"budget_id":"b","approval_sha256":approval}),
            &["budget:b"],
        );
        perform(&mut store, &c).unwrap();
        let scope = retain_json(
            &store,
            json!({"schema_version":1,"investigation_id":"i","plan_sha256":"a".repeat(64),"budget_id":"b",
            "entries":[{"specification_sha256":spec,"instrument_sha256":instrument_hash,"request_sha256":request,"resource_class":"cpu",
                "maximum_reservation_nano_usd":100,"grant_ids":["spec","instrument","request"]}]}),
        );
        let c = command(
            &store,
            "scope",
            "execution.scope_admit",
            json!({"scope_id":"scope","investigation_id":"i","scope_sha256":scope}),
            &[
                "execution_scope:scope",
                "investigation:i",
                "budget:b",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        );
        perform(&mut store, &c).unwrap();
        let c = command(
            &store,
            "submit",
            "execution.submit",
            json!({"execution_id":"e","attempt_id":"a","scope_id":"scope",
            "specification_sha256":spec,"instrument_sha256":instrument_hash,"request_sha256":request,"resource_class":"cpu","reservation_nano_usd":100,"replication_of":null}),
            &[
                "execution_scope:scope",
                "budget:b",
                "execution:e",
                "attempt:a",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        );
        perform(&mut store, &c).unwrap();
        let c = command(
            &store,
            "claim",
            "attempt.claim",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a"],
        );
        perform(&mut store, &c).unwrap();
        Self {
            store,
            instrument,
            request,
            invocation,
            prepared,
        }
    }
    fn consume(&self, id: &str) -> Envelope {
        command(
            &self.store,
            id,
            "attempt.consume_start",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a", "remote_dispatch:a"],
        )
    }
    fn owned(&self) -> OwnedDispatch {
        OwnedDispatch {
            invocation: self.invocation.clone(),
            prepared_request: self.prepared.clone(),
        }
    }
    fn adapter(&self) -> RemoteAdapterBinding {
        RemoteAdapterBinding::unqualified_embedding(&self.instrument).unwrap()
    }
    fn start(&mut self) -> (Envelope, Receipt, RemoteSendPermit) {
        let c = self.consume("consume");
        let p = proof(&self.store, &c);
        let adapter = self.adapter();
        let owned = self.owned();
        match self
            .store
            .consume_remote_start(p, Some(&adapter), owned)
            .unwrap()
        {
            RemoteStartAdmission::Fresh { receipt, permit } => (c, receipt, permit),
            _ => panic!("one fresh send expected"),
        }
    }
    fn observe_command(&self, id: &str) -> Envelope {
        command(
            &self.store,
            id,
            "remote.observe",
            json!({"attempt_id":"a","observation_id":"o"}),
            &["remote_dispatch:a", "remote_observation:o"],
        )
    }
    fn worker_start(&self) -> Envelope {
        command(
            &self.store,
            "compute",
            "remote.worker_start",
            json!({"attempt_id":"a","worker_id":"w","worker_instance_id":"instance","observation_id":"o"}),
            &["attempt:a", "remote_dispatch:a"],
        )
    }
    fn held(&self) {
        let b = self.store.entity("budget:b").unwrap().unwrap();
        assert_eq!(b.data["totals"]["reserved_nano_usd"], "100");
        assert_eq!(b.data["totals"]["spent_nano_usd"], "0");
        assert_eq!(
            self.store
                .entity("resource_capacity:cpu")
                .unwrap()
                .unwrap()
                .data["active_attempt_ids"],
            json!(["a"])
        );
    }
}
fn unknown(permit: RemoteSendPermit, adapter: &RemoteAdapterBinding) -> RemoteObservation {
    permit
        .invoke(adapter, |_| {
            Ok(EmbeddingReport {
                raw_response: b"Inert opaque observation".to_vec(),
                diagnostic_code: "unqualified_return".into(),
            })
        })
        .unwrap()
}

#[test]
fn no_adapter_old_path_wrong_target_and_corrupt_bytes_cannot_allocate_a_remote_start() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let c = f.consume("consume");
    let before = f.store.info().unwrap();
    let p = proof(&f.store, &c);
    assert!(f.store.consume_start(p).is_err());
    let p = proof(&f.store, &c);
    let owned = f.owned();
    assert!(f.store.consume_remote_start(p, None, owned).is_err());
    let mut changed = f.instrument.clone();
    changed.target.outputs[0].maximum_bytes += 1;
    let wrong = RemoteAdapterBinding::unqualified_embedding(&changed).unwrap();
    let p = proof(&f.store, &c);
    let owned = f.owned();
    assert!(f
        .store
        .consume_remote_start(p, Some(&wrong), owned)
        .is_err());
    let p = proof(&f.store, &c);
    let mut corrupt = f.owned();
    corrupt.prepared_request.push(0);
    let adapter = f.adapter();
    assert!(f
        .store
        .consume_remote_start(p, Some(&adapter), corrupt)
        .is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.entity("remote_dispatch:a").unwrap().is_none());
    assert!(f.store.receipt("consume").unwrap().is_none());
    f.held();
    f.store.verify().unwrap();
}

#[test]
fn fresh_consumption_commits_one_dispatch_with_the_existing_receipt_and_never_renews() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let c = f.consume("consume");
    let p1 = proof(&f.store, &c);
    let p2 = proof(&f.store, &c);
    let before = f.store.info().unwrap();
    let adapter = f.adapter();
    let owned = f.owned();
    let (r, permit) = match f
        .store
        .consume_remote_start(p1, Some(&adapter), owned)
        .unwrap()
    {
        RemoteStartAdmission::Fresh { receipt, permit } => (receipt, permit),
        _ => panic!("fresh expected"),
    };
    assert_eq!(r.sequence, before.sequence + 1);
    assert_eq!(
        f.store.entity("remote_dispatch:a").unwrap().unwrap().data["consumption_command_id"],
        "consume"
    );
    let committed = f.store.info().unwrap();
    match f
        .store
        .consume_remote_start(
            p2,
            None,
            OwnedDispatch {
                invocation: vec![],
                prepared_request: vec![],
            },
        )
        .unwrap()
    {
        RemoteStartAdmission::Retained(retained) => assert_eq!(retained, r),
        _ => panic!("duplicate minted permission"),
    }
    let adapter = f.adapter();
    let expected = f.prepared.clone();
    let observed = permit
        .invoke(&adapter, |invocation| {
            assert_eq!(invocation.prepared_request_bytes, expected);
            assert_eq!(invocation.ticket.consumption_sequence, r.sequence);
            assert_eq!(invocation.ticket.attempt.data["status"], "start_consumed");
            Ok(EmbeddingReport {
                raw_response: vec![],
                diagnostic_code: "empty_unknown".into(),
            })
        })
        .unwrap();
    drop(observed);
    assert_eq!(f.store.info().unwrap(), committed);
    f.held();
    f.store.verify().unwrap();
}

#[test]
fn dropped_permit_and_reopen_recover_metadata_without_a_send_or_compute_grant() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let old_receipt = f.store.receipt("install").unwrap().unwrap();
    let (c, r, permit) = f.start();
    drop(permit);
    let committed = f.store.info().unwrap();
    drop(f);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(store.remote_reconciliation(&c).unwrap().consumption, r);
    assert_eq!(store.receipt("install").unwrap().unwrap(), old_receipt);
    assert!(matches!(
        store.execution_admission(&c).unwrap(),
        ExecutionAdmission::Retained(_)
    ));
    let again = command(
        &store,
        "another-start",
        "attempt.consume_start",
        json!({"attempt_id":"a","worker_id":"w"}),
        &["attempt:a", "remote_dispatch:a"],
    );
    assert!(store.execution_admission(&again).is_err());
    assert_eq!(store.info().unwrap(), committed);
    assert_eq!(
        store.entity("execution:e").unwrap().unwrap().data["ledger"]["status"],
        "uncertain"
    );
    assert_eq!(
        store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "100"
    );
    store.verify().unwrap();
}

#[test]
fn actual_sqlite_writer_contention_and_competing_verified_requests_issue_one_permit() {
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture::new(dir.path());
    let c = f.consume("consume");
    let p1 = proof(&f.store, &c);
    let p2 = proof(&f.store, &c);
    let instrument = f.instrument.clone();
    let invocation = f.invocation.clone();
    let prepared = f.prepared.clone();
    let blocker = rusqlite::Connection::open(dir.path().join("lab.db")).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let store = Arc::new(Mutex::new(f.store));
    let barrier = Arc::new(Barrier::new(3));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let mut handles = Vec::new();
    for proof in [p1, p2] {
        let store = store.clone();
        let barrier = barrier.clone();
        let entered = entered_tx.clone();
        let done = done_tx.clone();
        let instrument = instrument.clone();
        let invocation = invocation.clone();
        let prepared = prepared.clone();
        handles.push(thread::spawn(move || {
            let adapter = RemoteAdapterBinding::unqualified_embedding(&instrument).unwrap();
            barrier.wait();
            entered.send(()).unwrap();
            let result = store
                .lock()
                .unwrap()
                .consume_remote_start(
                    proof,
                    Some(&adapter),
                    OwnedDispatch {
                        invocation,
                        prepared_request: prepared,
                    },
                )
                .unwrap();
            let (fresh, receipt) = match result {
                RemoteStartAdmission::Fresh { receipt, permit } => {
                    drop(permit);
                    (true, receipt)
                }
                RemoteStartAdmission::Retained(receipt) => (false, receipt),
            };
            done.send((fresh, receipt)).unwrap();
        }));
    }
    barrier.wait();
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_err());
    blocker.execute_batch("ROLLBACK").unwrap();
    let first = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(usize::from(first.0) + usize::from(second.0), 1);
    assert_eq!(first.1, second.1);
    for handle in handles {
        handle.join().unwrap();
    }
    let store = store.lock().unwrap();
    store.verify().unwrap();
    assert_eq!(
        store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "100"
    );
}

#[test]
fn stale_pause_mode_plan_and_grants_block_preverified_remote_consumption() {
    for gate in ["pause", "mode", "plan", "grant"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path());
        let c = f.consume("consume");
        let verified = proof(&f.store, &c);
        match gate {
            "pause" => ordinary(
                &mut f.store,
                "pause",
                "lab.pause",
                json!({"paused":true}),
                &["lab:control"],
            ),
            "mode" => ordinary(
                &mut f.store,
                "explore",
                "investigation.mode",
                json!({"investigation_id":"i","mode":"exploration"}),
                &["investigation:i"],
            ),
            "plan" => ordinary(
                &mut f.store,
                "new-plan",
                "plan.accept",
                json!({"investigation_id":"i","plan_sha256":"b".repeat(64)}),
                &["investigation:i"],
            ),
            "grant" => grant(&mut f.store, "revoke", "request", &f.request, false),
            _ => unreachable!(),
        }
        let before = f.store.info().unwrap();
        let adapter = f.adapter();
        let owned = f.owned();
        assert!(
            f.store
                .consume_remote_start(verified, Some(&adapter), owned)
                .is_err(),
            "gate {gate}"
        );
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f.store.entity("remote_dispatch:a").unwrap().is_none());
        assert_eq!(
            f.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "dispatching"
        );
        f.held();
        f.store.verify().unwrap();
    }
}

#[test]
fn unknown_observation_commits_while_paused_revoked_and_cannot_be_promoted_to_ack() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let (_, _, permit) = f.start();
    let observed = unknown(permit, &f.adapter());
    ordinary(
        &mut f.store,
        "pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    grant(&mut f.store, "revoke", "request", &f.request, false);
    let c = f.observe_command("observe");
    let r = f.store.record_remote_observation(&c, observed).unwrap();
    assert_eq!(r.outcome["external_outcome"], "unknown");
    assert_eq!(r.outcome["accepted_ack"], false);
    assert_eq!(r.outcome["provider_origin_verified"], false);
    let before = f.store.info().unwrap();
    let start = f.worker_start();
    assert!(f.store.consume_remote_worker_start(&start).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    f.held();
    f.store.verify().unwrap();
    drop(f);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(store.receipt("observe").unwrap().unwrap(), r);
    store.verify().unwrap();
}

#[test]
fn owner_json_cannot_mint_observation_or_ack_and_unqualified_result_cannot_start_compute() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let (_, _, permit) = f.start();
    let observed = unknown(permit, &f.adapter());
    let c = f.observe_command("observe");
    let before = f.store.info().unwrap();
    assert!(f.store.execute(&c).is_err());
    assert!(perform(&mut f.store, &c).is_err());
    let mut forged = c.clone();
    forged.payload["accepted_ack"] = json!(true);
    assert!(f.store.execution_admission(&forged).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    f.store.record_remote_observation(&c, observed).unwrap();
    let start = f.worker_start();
    let before = f.store.info().unwrap();
    assert!(f.store.consume_remote_worker_start(&start).is_err());
    assert!(lab_core::exposure::is_new_work("remote.worker_start"));
    assert_eq!(f.store.info().unwrap(), before);
    f.held();
    f.store.verify().unwrap();
}

#[test]
fn callback_wait_holds_no_writer_and_failure_retains_committed_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let (c, _, permit) = f.start();
    let adapter = f.adapter();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        permit.invoke(&adapter, |_| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            Err(LabError::Conflict("inert trusted embedding failed".into()))
        })
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    ordinary(
        &mut f.store,
        "parallel-input",
        "session.create",
        json!({"session_id":"parallel"}),
        &[],
    );
    release_tx.send(()).unwrap();
    assert!(handle.join().unwrap().is_err());
    assert_eq!(
        f.store
            .remote_reconciliation(&c)
            .unwrap()
            .dispatch
            .attempt_id,
        "a"
    );
    f.held();
    f.store.verify().unwrap();
}

#[test]
fn observation_from_another_store_and_local_zero_settlement_are_rejected() {
    let one = tempfile::tempdir().unwrap();
    let two = tempfile::tempdir().unwrap();
    let mut first = Fixture::new(one.path());
    let mut second = Fixture::new(two.path());
    let (_, _, p1) = first.start();
    let observation = unknown(p1, &first.adapter());
    let (_, _, p2) = second.start();
    drop(p2);
    let c = second.observe_command("observe");
    let before = second.store.info().unwrap();
    assert!(second
        .store
        .record_remote_observation(&c, observation)
        .is_err());
    let settle = command(
        &second.store,
        "settle-local",
        "execution.settle_local",
        json!({"execution_id":"e"}),
        &["execution:e", "budget:b"],
    );
    assert!(perform(&mut second.store, &settle).is_err());
    assert_eq!(second.store.info().unwrap(), before);
    second.held();
    second.store.verify().unwrap();
}

#[test]
fn consumed_remote_attempt_explicitly_rejects_local_collection() {
    struct CurrentStore<'a>(&'a Store);
    impl lab_core::StateReader for CurrentStore<'_> {
        fn entity(&self, key: &str) -> Result<Option<lab_core::Entity>, LabError> {
            self.0.entity(key)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let (_, consumed, permit) = f.start();
    drop(permit);
    let collect = command(
        &f.store,
        "collect-local",
        "attempt.collect_local",
        json!({"attempt_id":"a","collection_id":"local"}),
        &["attempt:a", "execution:e", "local_collection:local"],
    );
    let before = f.store.info().unwrap();
    let budget = f.store.entity("budget:b").unwrap();
    let attempt = f.store.entity("attempt:a").unwrap();
    let execution = f.store.entity("execution:e").unwrap();
    assert!(perform(&mut f.store, &collect).is_err());

    // An identity-compatible caller claim is still no local completion. Check
    // the reducer's remote-specific guard as well as the normal Store refusal.
    let instrument_sha256 = execution.as_ref().unwrap().data["instrument_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let claimed_local = lab_core::execution::Evidence::LocalCollection {
        binding: lab_core::execution::LocalCollectionBinding {
            execution_id: "e".into(),
            attempt_id: "a".into(),
            worker_id: "w".into(),
            specification_sha256: f.instrument.specification_sha256.clone(),
            instrument_sha256,
            request_sha256: f.request.clone(),
            consumption_command_id: consumed.command_id,
            consumption_sequence: consumed.sequence,
            receipt_sha256: sagrada_lab::sha256(b"Untrusted local receipt claim"),
            outcome: lab_core::execution::LocalOutcome::Completed,
            outputs: vec![],
            checker_sha256: sagrada_lab::sha256(lab_store::local::CHECKER_ID.as_bytes()),
            cost_profile: lab_store::local::COST_PROFILE.into(),
        },
    };
    assert!(matches!(
        lab_core::execution::decide(&collect, &CurrentStore(&f.store), &claimed_local),
        Err(LabError::Invalid(reason))
            if reason == "remote dispatch cannot use local completion/zero-cost accounting"
    ));
    assert_eq!(f.store.info().unwrap(), before);
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
    assert_eq!(f.store.entity("attempt:a").unwrap(), attempt);
    assert_eq!(f.store.entity("execution:e").unwrap(), execution);
    assert!(f.store.receipt("collect-local").unwrap().is_none());
    assert!(f.store.entity("local_collection:local").unwrap().is_none());
    f.held();
    f.store.verify().unwrap();
}

#[test]
fn damaged_private_response_or_prepared_original_refuses_observation_without_mutation() {
    for target in ["response", "prepared"] {
        for damage in ["missing", "corrupt"] {
            let dir = tempfile::tempdir().unwrap();
            let mut f = Fixture::new(dir.path());
            let (_, consumed, permit) = f.start();
            let observed = unknown(permit, &f.adapter());
            let (hash, original) = if target == "response" {
                let bytes = b"Inert opaque observation".to_vec();
                (sagrada_lab::sha256(&bytes), bytes)
            } else {
                (
                    f.instrument.prepared_request.sha256.clone(),
                    f.prepared.clone(),
                )
            };
            let path = dir.path().join("lab.db.provider-private").join(hash);
            assert_eq!(std::fs::read(&path).unwrap(), original);
            // Explicit immutable-artifact fault injection; no database rows or
            // receipts are fabricated or changed through a second writer.
            if damage == "missing" {
                std::fs::remove_file(&path).unwrap();
            } else {
                std::fs::write(&path, b"Damaged inert private original").unwrap();
            }
            let c = f.observe_command("observe");
            let before = f.store.info().unwrap();
            let keys = [
                "budget:b",
                "execution:e",
                "attempt:a",
                "worker:w",
                "resource_capacity:cpu",
                "remote_dispatch:a",
            ];
            let retained: Vec<_> = keys
                .iter()
                .map(|key| f.store.entity(key).unwrap())
                .collect();
            assert!(
                f.store.record_remote_observation(&c, observed).is_err(),
                "{target}/{damage}"
            );
            assert_eq!(f.store.info().unwrap(), before);
            for (key, original) in keys.iter().zip(retained) {
                assert_eq!(f.store.entity(key).unwrap(), original);
            }
            assert_eq!(f.store.receipt("consume").unwrap().unwrap(), consumed);
            assert!(f.store.receipt("observe").unwrap().is_none());
            assert!(f.store.entity("remote_observation:o").unwrap().is_none());
            if damage == "missing" {
                assert!(!path.exists());
            } else {
                assert_eq!(
                    std::fs::read(&path).unwrap(),
                    b"Damaged inert private original"
                );
            }
            f.held();
            if target == "response" {
                // The response remains an uncommitted orphan, never an accepted
                // observation; existing authoritative history is still valid.
                f.store.verify().unwrap();
            } else {
                // A consumed dispatch's missing/corrupt original is an explicit
                // integrity failure, never a repaired artifact or a new permit.
                assert!(f.store.verify().is_err());
            }
        }
    }
}
