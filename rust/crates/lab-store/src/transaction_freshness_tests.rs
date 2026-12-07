//! Real disposable SQLite transactions with test-only clock control.
//! No checker response or CurrentAccessObservation is manufactured. Activation
//! reducer context is generated directly; these cases qualify transaction gates
//! and rollback, not original custody, a real checker, or Linux activation.
use super::*;
use crate::{activation, activation_provenance, TransactionFreshness};
use lab_core::{activation as activation_core, handoff as handoff_core};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

#[derive(Clone)]
pub(crate) struct ScriptedClock(Arc<Mutex<(VecDeque<Instant>, Instant, usize)>>);
impl ScriptedClock {
    fn new(times: &[Instant]) -> Self {
        assert!(!times.is_empty());
        Self(Arc::new(Mutex::new((
            times.iter().copied().collect(),
            times[0],
            0,
        ))))
    }
    pub(crate) fn now(&self) -> Instant {
        let mut state = self.0.lock().unwrap();
        if let Some(now) = state.0.pop_front() {
            state.1 = now;
        }
        state.2 += 1;
        state.1
    }
    fn set(&self, now: Instant) {
        let mut state = self.0.lock().unwrap();
        state.0.clear();
        state.1 = now;
    }
    fn samples(&self) -> usize {
        self.0.lock().unwrap().2
    }
}

fn gate(clock: &ScriptedClock, expires: Instant) -> TransactionFreshness<'_> {
    TransactionFreshness {
        expires,
        current_access: None,
        replacement_access: None,
        calibration_wall: None,
        resource_guard: None,
        serial_kimi: None,
        clock: Some(clock),
    }
}

fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        command_type: kind.into(),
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
        payload,
    }
}

// Compare all authoritative tables, including denormalized projections. Private
// staged files are outside this claim and are deliberately not deleted/repaired.
fn rows(store: &Store) -> Vec<(String, Vec<Vec<rusqlite::types::Value>>)> {
    let names: Vec<String> = store.connection.prepare(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    names
        .into_iter()
        .map(|name| {
            let mut stmt = store
                .connection
                .prepare(&format!(
                    "SELECT * FROM \"{}\" ORDER BY rowid",
                    name.replace('"', "\"\"")
                ))
                .unwrap();
            let count = stmt.column_count();
            let data = stmt
                .query_map([], |row| {
                    (0..count)
                        .map(|i| row.get(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            (name, data)
        })
        .collect()
}

fn expired(result: Result<(crate::Receipt, bool), LabError>) {
    assert!(
        matches!(result, Err(LabError::Conflict(ref why))
        if why == "transaction preparation expired; no authoritative changes committed"),
        "unexpected result: {result:?}"
    );
}

struct ActivationCase {
    _temp: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    command: Envelope,
    evidence: activation::CommitEvidence,
}
impl ActivationCase {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("generated.db");
        let (_, mut doc, fence, opening, handoff_id) = activation_provenance::generated_fixture();
        doc.capabilities = vec![activation_core::Capability::Tiny {
            evaluation_release_sha256: None,
            capability_id: "generated-tiny".into(),
            adapter_release_sha256: "c".repeat(64),
            target_enrollment_sha256: "d".repeat(64),
            maximum_timeout_seconds: 1,
            maximum_input_bytes: 1,
            maximum_output_bytes: 1,
            maximum_reservation_nano_usd: lab_accounting::Money::ZERO,
        }];
        let store = Store::create(&path, &doc.target_generation).unwrap();
        let document_bytes =
            lab_core::canonical_record_bytes(&serde_json::to_value(&opening).unwrap()).unwrap();
        let private_objects = [
            &handoff_id,
            &opening.source_original_sha256,
            &opening.source_export_sha256,
            &opening.source_audit_sha256,
        ]
        .into_iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|sha256| {
            let bytes = if sha256 == handoff_id {
                document_bytes.len() as u64
            } else {
                1
            };
            handoff_core::PrivateArchiveIdentity { sha256, bytes }
        })
        .collect();
        // Use the actual handoff reducer to obtain a coherent generated state,
        // but do not claim this is verified/committed historical provenance.
        let opening_evidence = handoff_core::Evidence {
            handoff_sha256: handoff_id,
            document: opening,
            opening: handoff_core::OpeningInput {
                authority: lab_accounting::Authority::new(
                    lab_accounting::Money::new(100).unwrap(),
                    lab_accounting::Money::new(100).unwrap(),
                )
                .unwrap(),
                executions: vec![],
                restrictions: handoff_core::RestrictionsInput {
                    target_inventory_sha256: "a".repeat(64),
                    mapping_evidence_sha256: None,
                    blocked_resource_classes: vec![
                        lab_core::execution::ResourceClass::Investigator,
                        lab_core::execution::ResourceClass::Cpu,
                        lab_core::execution::ResourceClass::Gpu,
                    ],
                    all_new_effects_blocked: true,
                    unresolved_external_liabilities: true,
                },
            },
            private_objects,
        };
        let mut seed = command(
            &store,
            "generated-opening",
            "authority.handoff_install",
            json!({"handoff_sha256":opening_evidence.handoff_sha256}),
            &[],
        );
        seed.expected_head = Some(store.info().unwrap().head);
        seed.preconditions = handoff_core::required_precondition_keys(&opening_evidence)
            .into_iter()
            .map(|k| (k, 0))
            .collect();
        let transition = handoff_core::decide(
            &seed,
            &crate::SqlReader(&store.connection),
            &opening_evidence,
        )
        .unwrap();
        // The seed is reducer context only: it deliberately has no verified
        // handoff origin. Its relational rows are coherent; no Store::verify
        // or historical replay claim is made for this activation fixture.
        let event = crate::Event {
            schema_version: crate::SCHEMA_VERSION,
            generation: doc.target_generation.clone(),
            sequence: 1,
            previous_head: store.info().unwrap().head,
            request_hash: request_hash(&seed).unwrap(),
            command: seed,
            writes: transition.writes,
            outcome: transition.outcome,
            handoff_origin_sha256: None,
            activation_origin_sha256: None,
            exposure_origin_sha256: None,
            exposure_checked_at_unix_seconds: None,
            olmo_gpu_funding_opening: None,
            administrative_control_origin_sha256: None,
            administrative_registry_origin_sha256: None,
        };
        let event_json = crate::encoded(&event).unwrap();
        let head = crate::event_hash(event_json.as_bytes());
        store.connection.execute("INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head) VALUES(1,?1,?2,?3,?4,?5)",
            params![event.command.command_id,event.request_hash,event.previous_head,event_json,head]).unwrap();
        store
            .connection
            .execute(
                "UPDATE store_meta SET sequence=1,head=?1 WHERE singleton=1",
                [&head],
            )
            .unwrap();
        for entity in event.writes {
            store.connection.execute(
                "INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,?3,?4,1)",
                params![entity.key,entity.kind,i64::try_from(entity.version).unwrap(),serde_json::to_string(&entity.data).unwrap()],
            ).unwrap();
            crate::project(&store.connection, &entity, 1).unwrap();
        }
        let activation_id = activation_core::document_id(&doc).unwrap();
        let activation_key = format!("authority_activation:{activation_id}");
        let current_key = format!("authority_activation_current:{}", doc.handoff_id);
        let handoff_key = format!("authority_handoff:{}", doc.handoff_id);
        let budget_key = format!("budget:{}", doc.budget_id);
        let cmd = command(
            &store,
            "activate",
            "authority.handoff_activate",
            json!({"activation_sha256":activation_id}),
            &[
                &activation_key,
                &current_key,
                &handoff_key,
                &budget_key,
                "lab:control",
            ],
        );
        let origin = "b".repeat(64);
        let evidence = activation::CommitEvidence {
            evidence: activation_core::Evidence::Activate {
                document: doc,
                fence,
                origin_sha256: origin.clone(),
                private_objects: vec![],
            },
            origin_sha256: origin,
        };
        Self {
            _temp: temp,
            path,
            store,
            command: cmd,
            evidence,
        }
    }
    fn commit(
        &mut self,
        freshness: TransactionFreshness<'_>,
    ) -> Result<(crate::Receipt, bool), LabError> {
        self.store.commit_bound_all(
            &self.command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&self.evidence),
            None,
            Some(freshness),
        )
    }
}

// A second real SQLite writer forces the selected connection through its busy
// handler. Only tests install this handler; no callback is added to production.
fn block_writer(
    store: &mut Store,
    path: &std::path::Path,
    on_busy: impl FnOnce() + Send + 'static,
) -> (thread::JoinHandle<()>, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let blocker = Connection::open(path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (release_tx, release_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let released = release_rx.recv_timeout(Duration::from_secs(10));
        blocker.execute_batch("ROLLBACK").unwrap();
        done_tx.send(()).unwrap();
        released.expect("selected writer never reached its busy handler");
    });
    let observed = Arc::new(AtomicBool::new(false));
    let observed_in_handler = observed.clone();
    let mut on_busy = Some(on_busy);
    store
        .connection
        .busy_handler(Some(move |_| {
            let Some(effect) = on_busy.take() else {
                return false;
            };
            observed_in_handler.store(true, Ordering::SeqCst);
            effect();
            release_tx.send(()).unwrap();
            done_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            true
        }))
        .unwrap();
    (handle, observed)
}

#[test]
fn activation_fresh_commit_and_expired_duplicate_preserve_the_original_receipt() {
    let mut f = ActivationCase::new();
    let now = Instant::now();
    let expires = now + Duration::from_secs(30);
    let fresh = ScriptedClock::new(&[now]);
    let (receipt, first) = f.commit(gate(&fresh, expires)).unwrap();
    assert!(first);
    assert_eq!(fresh.samples(), 3);
    assert_eq!(receipt.outcome["lab_paused"], true);
    assert_eq!(receipt.outcome["funding_changed"], false);
    assert_eq!(receipt.outcome["dispatch_authorized"], false);
    let after = rows(&f.store);
    let stale = ScriptedClock::new(&[expires]);
    let (duplicate, first) = f.commit(gate(&stale, expires)).unwrap();
    assert!(!first);
    assert_eq!(duplicate, receipt);
    assert_eq!(
        stale.samples(),
        0,
        "retained receipts do not renew or require proof"
    );
    assert_eq!(rows(&f.store), after);
    f.command.payload["activation_sha256"] = json!("f".repeat(64));
    assert!(matches!(
        f.commit(gate(&stale, expires)),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(rows(&f.store), after);
}

#[test]
fn activation_expired_at_writer_acquisition_has_no_authoritative_changes() {
    let mut f = ActivationCase::new();
    let before = rows(&f.store);
    let expires = Instant::now();
    let clock = ScriptedClock::new(&[expires]);
    expired(f.commit(gate(&clock, expires)));
    assert_eq!(clock.samples(), 1);
    assert_eq!(rows(&f.store), before);
}

#[test]
fn activation_expiring_while_waiting_for_real_sqlite_writer_refuses() {
    let mut f = ActivationCase::new();
    let before = rows(&f.store);
    let now = Instant::now();
    let expires = now + Duration::from_secs(30);
    let clock = ScriptedClock::new(&[now]);
    let during_wait = clock.clone();
    let (blocker, waited) = block_writer(&mut f.store, &f.path, move || during_wait.set(expires));
    expired(f.commit(gate(&clock, expires)));
    blocker.join().unwrap();
    assert!(waited.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(clock.samples(), 1);
    assert_eq!(rows(&f.store), before);
}

#[test]
fn activation_expiring_after_writes_rolls_back_every_authoritative_table() {
    let mut f = ActivationCase::new();
    let before = rows(&f.store);
    let changes = f.store.connection.total_changes();
    let now = Instant::now();
    let expires = now + Duration::from_secs(30);
    let clock = ScriptedClock::new(&[now, expires]);
    expired(f.commit(gate(&clock, expires)));
    assert_eq!(clock.samples(), 2);
    assert!(
        f.store.connection.total_changes() > changes,
        "must reach SQL writes before refusal"
    );
    assert_eq!(rows(&f.store), before);
}

fn execute(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let cmd = command(store, id, kind, payload, keys);
    store.execute(&cmd).unwrap();
}
fn perform(store: &mut Store, cmd: &Envelope) {
    let ExecutionAdmission::Pending(snapshot) = store.execution_admission(cmd).unwrap() else {
        panic!()
    };
    store.execute_execution(snapshot.verify().unwrap()).unwrap();
}
fn prepare(store: &Store, cmd: &Envelope) -> VerifiedExecutionCommand {
    let ExecutionAdmission::Pending(snapshot) = store.execution_admission(cmd).unwrap() else {
        panic!()
    };
    snapshot.verify().unwrap()
}

// Same ordinary inert CPU lifecycle as tests/execution.rs, through real owned
// artifact/grant/admission paths. No imported authority, checker or adapter call.
fn execution_case(path: &std::path::Path) -> (Store, Envelope) {
    let mut store = Store::create(path, "transaction-execution").unwrap();
    execute(
        &mut store,
        "session",
        "session.create",
        json!({"session_id":"s"}),
        &[],
    );
    execute(
        &mut store,
        "investigation",
        "investigation.create",
        json!({"session_id":"s","investigation_id":"i","question":"Generated no-send test"}),
        &[],
    );
    let plan = "a".repeat(64);
    execute(
        &mut store,
        "plan",
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":plan}),
        &["investigation:i"],
    );
    execute(
        &mut store,
        "mode",
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        &["investigation:i"],
    );
    let hashes: Vec<_> = ["spec", "instrument", "request"]
        .iter()
        .map(|name| {
            store
                .artifacts()
                .put(format!("Generated inert {name}\n").as_bytes())
                .unwrap()
                .sha256
        })
        .collect();
    for (name, sha) in ["spec", "instrument", "request"].iter().zip(&hashes) {
        let cmd = command(
            &store,
            &format!("grant-{name}"),
            "science.grant",
            json!({"grant_id":name,"investigation_id":"i","artifact_sha256":sha,"active":true}),
            &[&format!("scientific_grant:{name}")],
        );
        let crate::scientific::ScientificAdmission::Pending(snapshot) =
            store.scientific_admission(&cmd).unwrap()
        else {
            panic!()
        };
        store
            .execute_scientific(snapshot.verify().unwrap())
            .unwrap();
    }
    let approval = store
        .artifacts()
        .put(
            &lab_core::canonical_record_bytes(&json!({
                "schema_version":1,"budget_id":"b","ceiling_nano_usd":100,"released_nano_usd":100
            }))
            .unwrap(),
        )
        .unwrap()
        .sha256;
    let cmd = command(
        &store,
        "install",
        "authority.install",
        json!({"budget_id":"b","approval_sha256":approval}),
        &["budget:b"],
    );
    perform(&mut store, &cmd);
    let scope = store.artifacts().put(&lab_core::canonical_record_bytes(&json!({
        "schema_version":1,"investigation_id":"i","plan_sha256":plan,"budget_id":"b",
        "entries":[{"specification_sha256":hashes[0],"instrument_sha256":hashes[1],"request_sha256":hashes[2],
            "resource_class":"cpu","maximum_reservation_nano_usd":7,"grant_ids":["spec","instrument","request"]}]
    })).unwrap()).unwrap().sha256;
    let cmd = command(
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
    perform(&mut store, &cmd);
    let cmd = command(
        &store,
        "submit",
        "execution.submit",
        json!({"execution_id":"e","attempt_id":"a","scope_id":"scope",
        "specification_sha256":hashes[0],"instrument_sha256":hashes[1],"request_sha256":hashes[2],"resource_class":"cpu",
        "reservation_nano_usd":7,"replication_of":null}),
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
    perform(&mut store, &cmd);
    let cmd = command(
        &store,
        "claim",
        "attempt.claim",
        json!({"attempt_id":"a","worker_id":"w"}),
        &["attempt:a"],
    );
    perform(&mut store, &cmd);
    let consume = command(
        &store,
        "consume",
        "attempt.consume_start",
        json!({"attempt_id":"a","worker_id":"w"}),
        &["attempt:a"],
    );
    (store, consume)
}

#[test]
fn consume_start_expiring_inside_real_sqlite_wait_preserves_claim_and_hold() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("generated.db");
    let (mut store, cmd) = execution_case(&path);
    let mut proof = prepare(&store, &cmd);
    let before = rows(&store);
    // Real clock and opaque execution proof; a five-second window allows the
    // preflight to reach SQLite. The actual busy entry is required below.
    let expires = Instant::now() + Duration::from_secs(5);
    proof.deadline = expires;
    let (blocker, waited) = block_writer(&mut store, &path, move || {
        thread::sleep(expires.saturating_duration_since(Instant::now()));
    });
    let result = store.consume_start(proof);
    blocker.join().unwrap();
    assert!(waited.load(std::sync::atomic::Ordering::SeqCst));
    assert!(matches!(result, Err(LabError::Conflict(ref why))
        if why == "transaction preparation expired; no authoritative changes committed"));
    assert_eq!(rows(&store), before);
    assert_eq!(
        store.entity("attempt:a").unwrap().unwrap().data["status"],
        "dispatching"
    );
    assert_eq!(
        store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "7"
    );
    store.verify().unwrap();
}

#[test]
fn consume_start_expiring_after_writes_rolls_back_and_cannot_issue_a_permit() {
    let temp = tempfile::tempdir().unwrap();
    let (mut store, cmd) = execution_case(&temp.path().join("generated.db"));
    let proof = prepare(&store, &cmd);
    let before = rows(&store);
    let changes = store.connection.total_changes();
    let now = Instant::now();
    let expires = now + Duration::from_secs(30);
    let clock = ScriptedClock::new(&[now, expires]);
    expired(store.commit_bound_all(
        &cmd,
        None,
        None,
        Some(&proof.evidence),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(gate(&clock, expires)),
    ));
    assert_eq!(clock.samples(), 2);
    assert!(store.connection.total_changes() > changes);
    assert_eq!(rows(&store), before);
    store.verify().unwrap();
}

#[test]
fn successful_start_and_expired_preverified_duplicate_issue_only_one_permit() {
    let temp = tempfile::tempdir().unwrap();
    let (mut store, cmd) = execution_case(&temp.path().join("generated.db"));
    let proof = prepare(&store, &cmd);
    let mut duplicate = prepare(&store, &cmd);
    let receipt = match store.consume_start(proof).unwrap() {
        StartAdmission::Fresh { receipt, permit } => {
            drop(permit);
            receipt
        }
        _ => panic!("first consumption must own the only permit"),
    };
    let after = rows(&store);
    duplicate.deadline = Instant::now() - Duration::from_secs(1);
    match store.consume_start(duplicate).unwrap() {
        StartAdmission::Retained(retained) => assert_eq!(retained, receipt),
        StartAdmission::Fresh { .. } => panic!("duplicate must not mint another permit"),
    }
    assert_eq!(rows(&store), after);
    assert_eq!(
        store.entity("attempt:a").unwrap().unwrap().data["status"],
        "start_consumed"
    );
    assert_eq!(
        store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "7"
    );
    store.verify().unwrap();
}

#[test]
fn activation_expiring_at_final_precommit_gate_rolls_back_every_table() {
    let mut f = ActivationCase::new();
    // ActivationCase intentionally supplies generated reducer context rather
    // than a qualified handoff archive. Establish its preexisting replay limit
    // so it cannot be confused with damage caused by this rollback.
    let fixture_replay_error = match f.store.verify() {
        Err(LabError::Storage(message)) => message,
        other => panic!("unexpected generated fixture verification: {other:?}"),
    };
    assert_eq!(fixture_replay_error, "handoff origin attribution differs from command");
    let before = rows(&f.store);
    let now = Instant::now();
    let expires = now + Duration::from_secs(30);
    let clock = ScriptedClock::new(&[now, now, expires]);
    expired(f.commit(gate(&clock, expires)));
    assert_eq!(clock.samples(), 3);
    assert_eq!(rows(&f.store), before);
    assert!(matches!(f.store.verify(), Err(LabError::Storage(message))
        if message == fixture_replay_error));
}
