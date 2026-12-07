//! Disposable custody and admission tests. No callback performs external work.
//! These exercise real store transitions, not caller-constructed verification.
use lab_core::{
    execution::{ApprovalDocument, ScopeDocument},
    Envelope, LabError,
};
use lab_store::{
    execution::{ExecutionAdmission, StartAdmission, VerifiedExecutionCommand},
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};
use std::path::Path;

const GENERATION: &str = "execution-tests";
const PLAN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn episode_progress_pages_real_executions_and_preserves_uncertain_holds() {
    use lab_store::episode_progress::Cursor;
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::with_budget(dir.path(), 10_000, 10_000, 100);
    ordinary(&mut f.store, "other-investigation", "investigation.create", json!({
        "session_id":"s","investigation_id":"other","question":"Another generated episode"
    }), &[]);
    let original = f.submit_command("submit-0", "e0", "a0", None);
    let receipt = perform(&mut f.store, &original).unwrap();
    for n in 1..35 {
        f.submit(&format!("submit-{n}"), &format!("e{n}"), &format!("a{n}"), Some("e0"));
    }
    let first = f.store.episode_progress("s", "i", None).unwrap();
    assert_eq!(first["executions"]["coverage"], "page");
    assert_eq!(first["executions"]["items"].as_array().unwrap().len(), 32);
    assert_eq!(first["executions"]["items"][0]["execution_id"], "e34");
    let cursor: Cursor = serde_json::from_value(first["executions"]["next_cursor"].clone()).unwrap();
    assert!(matches!(f.store.episode_progress("s", "other", Some(&cursor)), Err(LabError::Conflict(_))));
    let last = f.store.episode_progress("s", "i", Some(&cursor)).unwrap();
    assert_eq!(last["executions"]["coverage"], "page");
    assert_eq!(last["executions"]["has_more"], false);
    assert_eq!(last["executions"]["items"].as_array().unwrap().len(), 3);
    assert_eq!(last["executions"]["items"][2]["execution_id"], "e0");
    assert_eq!(perform(&mut f.store, &original).unwrap(), receipt);
    assert_eq!(f.store.episode_progress("s", "i", None).unwrap(), first);

    let claim = f.attempt_command("claim", "attempt.claim", "a0", "w");
    perform(&mut f.store, &claim).unwrap();
    assert!(matches!(f.store.episode_progress("s", "i", Some(&cursor)), Err(LabError::Conflict(_))));
    let consume = f.attempt_command("consume", "attempt.consume_start", "a0", "w");
    let token = proof(&f.store, &consume).unwrap();
    match f.store.consume_start(token).unwrap() {
        StartAdmission::Fresh { permit, .. } => drop(permit),
        _ => panic!("fresh inert permit expected"),
    }
    // A consumed start without a completion remains an open obligation; this
    // read neither retries it nor interprets the lack of a result as success.
    grant(&mut f.store, "revoke-request", "request", &f.request, false);
    let before = f.store.episode_progress("s", "i", None).unwrap();
    let row = &before["executions"]["items"][0];
    assert_eq!(row["execution_id"], "e0");
    assert_eq!(row["status"], "uncertain");
    assert_eq!(row["reservation_nano_usd"], "100");
    assert_eq!(row["effective_hold_nano_usd"], "100");
    assert_eq!(row["settled_spend_nano_usd"], "0");
    assert_eq!(row["has_open_obligation"], true);
    assert_eq!(row["attempts"][0]["status"], "start_consumed");
    assert_eq!(row["attempts"][0]["settled"], false);
    assert_eq!(row["attempts"][0]["known_cost_nano_usd"], Value::Null);
    assert_eq!(row["attempts"][0]["collection"], Value::Null);
    assert_eq!(row["recipient"]["kind"], "unbound");
    assert!(!before.to_string().contains(&f.request));
    let stale = f.attempt_command("bad-claim", "attempt.claim", "a1", "w");
    let mut stale = stale;
    stale.preconditions.insert("attempt:a1".into(), 99);
    assert!(perform(&mut f.store, &stale).is_err());
    assert_eq!(f.store.episode_progress("s", "i", None).unwrap(), before);
    f.store.verify().unwrap();
    drop(f);
    let reopened = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(reopened.episode_progress("s", "i", None).unwrap(), before);
}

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
    let cmd = command(store, id, kind, payload, keys);
    store.execute(&cmd).unwrap();
}

fn grant(store: &mut Store, command_id: &str, grant_id: &str, sha256: &str, active: bool) {
    let cmd = command(
        store,
        command_id,
        "science.grant",
        json!({
            "grant_id":grant_id,"investigation_id":"i","artifact_sha256":sha256,"active":active
        }),
        &[&format!("scientific_grant:{grant_id}")],
    );
    let token = match store.scientific_admission(&cmd).unwrap() {
        ScientificAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        _ => panic!("fresh grant expected"),
    };
    store.execute_scientific(token).unwrap();
}

fn proof(store: &Store, cmd: &Envelope) -> Result<VerifiedExecutionCommand, LabError> {
    match store.execution_admission(cmd)? {
        ExecutionAdmission::Pending(snapshot) => snapshot.verify(),
        ExecutionAdmission::Retained(_) => panic!("fresh verification expected"),
    }
}

fn perform(store: &mut Store, cmd: &Envelope) -> Result<Receipt, LabError> {
    match store.execution_admission(cmd)? {
        ExecutionAdmission::Retained(receipt) => Ok(receipt),
        ExecutionAdmission::Pending(snapshot) => store.execute_execution(snapshot.verify()?),
    }
}

fn retain_json(store: &Store, value: &Value) -> String {
    let bytes = lab_core::canonical_record_bytes(value).unwrap();
    store.artifacts().put(&bytes).unwrap().sha256
}

struct Fixture {
    store: Store,
    spec: String,
    instrument: String,
    request: String,
    request_bytes: Vec<u8>,
    maximum: i64,
}

impl Fixture {
    fn new(root: &Path) -> Self {
        Self::with_budget(root, 1_000, 1_000, 100)
    }

    fn with_budget(root: &Path, ceiling: i64, released: i64, maximum: i64) -> Self {
        let mut store = Store::create(&root.join("lab.db"), GENERATION).unwrap();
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
            json!({
                "session_id":"s","investigation_id":"i","question":"Can a bounded inert operation start exactly once locally?"
            }),
            &[],
        );
        ordinary(
            &mut store,
            "plan",
            "plan.accept",
            json!({
                "investigation_id":"i","plan_sha256":PLAN
            }),
            &["investigation:i"],
        );
        ordinary(
            &mut store,
            "mode",
            "investigation.mode",
            json!({
                "investigation_id":"i","mode":"execution"
            }),
            &["investigation:i"],
        );

        let request_bytes = b"Generated inert worker request\nUTF-8: \xe2\x9c\x93\nNo trainer, network, credentials or external effects.\n".to_vec();
        let spec = store
            .artifacts()
            .put(b"Generated specification v1: an inert admission fixture.")
            .unwrap()
            .sha256;
        let instrument = store
            .artifacts()
            .put(b"Generated instrument v1: a callback that returns its exact input.")
            .unwrap()
            .sha256;
        let request = store.artifacts().put(&request_bytes).unwrap().sha256;
        for (id, hash) in [
            ("spec", &spec),
            ("instrument", &instrument),
            ("request", &request),
        ] {
            grant(&mut store, &format!("grant-{id}"), id, hash, true);
        }

        let approval: ApprovalDocument = serde_json::from_value(json!({
            "schema_version":1,"budget_id":"b","ceiling_nano_usd":ceiling,"released_nano_usd":released
        })).unwrap();
        let approval_hash = retain_json(&store, &serde_json::to_value(approval).unwrap());
        let install = command(
            &store,
            "install",
            "authority.install",
            json!({
                "budget_id":"b","approval_sha256":approval_hash
            }),
            &["budget:b"],
        );
        perform(&mut store, &install).unwrap();
        let scope: ScopeDocument = serde_json::from_value(json!({
            "schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b",
            "entries":[{"specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,
                "resource_class":"cpu","maximum_reservation_nano_usd":maximum,
                "grant_ids":["spec","instrument","request"]}]
        })).unwrap();
        let scope_hash = retain_json(&store, &serde_json::to_value(scope).unwrap());
        let admit = command(
            &store,
            "scope",
            "execution.scope_admit",
            json!({
                "scope_id":"scope","investigation_id":"i","scope_sha256":scope_hash
            }),
            &[
                "execution_scope:scope",
                "investigation:i",
                "budget:b",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        );
        perform(&mut store, &admit).unwrap();
        Self {
            store,
            spec,
            instrument,
            request,
            request_bytes,
            maximum,
        }
    }

    fn submit_command(
        &self,
        id: &str,
        execution: &str,
        attempt: &str,
        replication: Option<&str>,
    ) -> Envelope {
        command(
            &self.store,
            id,
            "execution.submit",
            json!({
                "execution_id":execution,"attempt_id":attempt,"scope_id":"scope",
                "specification_sha256":self.spec,"instrument_sha256":self.instrument,"request_sha256":self.request,
                "resource_class":"cpu","reservation_nano_usd":self.maximum,"replication_of":replication
            }),
            &[
                "execution_scope:scope",
                "budget:b",
                &format!("execution:{execution}"),
                &format!("attempt:{attempt}"),
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        )
    }

    fn submit(
        &mut self,
        id: &str,
        execution: &str,
        attempt: &str,
        replication: Option<&str>,
    ) -> Receipt {
        let cmd = self.submit_command(id, execution, attempt, replication);
        perform(&mut self.store, &cmd).unwrap()
    }

    fn attempt_command(&self, id: &str, kind: &str, attempt: &str, worker: &str) -> Envelope {
        command(
            &self.store,
            id,
            kind,
            json!({"attempt_id":attempt,"worker_id":worker}),
            &[&format!("attempt:{attempt}")],
        )
    }

    fn claimed(&mut self) {
        self.submit("submit", "e", "a", None);
        let cmd = self.attempt_command("claim", "attempt.claim", "a", "w");
        perform(&mut self.store, &cmd).unwrap();
    }

    fn assert_held(&self, expected: i128) {
        let data = self.store.entity("budget:b").unwrap().unwrap().data;
        assert_eq!(
            data["totals"]["reserved_nano_usd"],
            json!(expected.to_string())
        );
        assert_eq!(
            data["totals"]["nominal_reservation_nano_usd"],
            json!(expected.to_string())
        );
        assert_eq!(data["totals"]["spent_nano_usd"], json!("0"));
    }
}

#[test]
fn semantic_duplicate_retains_one_reservation_and_explicit_replication_adds_another() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let original = f.submit_command("submit", "e", "a", None);
    let receipt = perform(&mut f.store, &original).unwrap();
    let budget = f.store.entity("budget:b").unwrap();
    let duplicate = f.submit("semantic-duplicate", "unused-e", "unused-a", None);
    assert_eq!(duplicate.outcome["reused"], json!(true));
    assert_eq!(duplicate.outcome["execution_id"], json!("e"));
    assert_eq!(duplicate.outcome["attempt_id"], json!("a"));
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
    assert!(f.store.entity("execution:unused-e").unwrap().is_none());
    assert!(f.store.entity("attempt:unused-a").unwrap().is_none());
    f.assert_held(100);
    let retained = perform(&mut f.store, &original).unwrap();
    assert_eq!(
        serde_json::to_vec(&retained).unwrap(),
        serde_json::to_vec(&receipt).unwrap()
    );

    let replica = f.submit("replicate", "replica", "replica-a", Some("e"));
    assert_eq!(replica.outcome["reused"], json!(false));
    assert_eq!(
        f.store.entity("execution:replica").unwrap().unwrap().data["replication_of"],
        json!("e")
    );
    f.assert_held(200);
    let changed = f.submit_command("submit", "e", "a", Some("replica"));
    let before = f.store.info().unwrap();
    assert!(matches!(
        f.store.execution_admission(&changed),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(f.store.info().unwrap(), before);
    f.store.verify().unwrap();
}

#[test]
fn competing_claims_recheck_worker_ownership_and_current_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.submit("s1", "e1", "a1", None);
    f.submit("s2", "e2", "a2", Some("e1"));
    f.submit("s3", "e3", "a3", Some("e1"));
    let c1 = f.attempt_command("c1", "attempt.claim", "a1", "w1");
    let race = f.attempt_command("race", "attempt.claim", "a1", "loser");
    let c2 = f.attempt_command("c2", "attempt.claim", "a2", "w2");
    let c3 = f.attempt_command("c3", "attempt.claim", "a3", "w3");
    let p1 = proof(&f.store, &c1).unwrap();
    let losing_proof = proof(&f.store, &race).unwrap();
    let p2 = proof(&f.store, &c2).unwrap();
    let p3 = proof(&f.store, &c3).unwrap();
    f.store.execute_execution(p1).unwrap();
    let first = f.store.info().unwrap();
    assert!(matches!(
        f.store.execute_execution(losing_proof),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(f.store.info().unwrap(), first);
    let same_worker = f.attempt_command("busy-worker", "attempt.claim", "a2", "w1");
    assert!(matches!(
        perform(&mut f.store, &same_worker),
        Err(LabError::Conflict(_))
    ));
    f.store.execute_execution(p2).unwrap();
    let full = f.store.info().unwrap();
    assert!(matches!(
        f.store.execute_execution(p3),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(f.store.info().unwrap(), full);
    assert_eq!(
        f.store
            .entity("resource_capacity:cpu")
            .unwrap()
            .unwrap()
            .data["active_attempt_ids"],
        json!(["a1", "a2"])
    );
    assert_eq!(
        f.store.entity("attempt:a3").unwrap().unwrap().data["status"],
        json!("queued")
    );
    assert!(f.store.entity("worker:w3").unwrap().is_none());
    assert!(f.store.entity("worker:loser").unwrap().is_none());
    f.assert_held(300);
    f.store.verify().unwrap();
}

#[test]
fn gate_changes_after_verified_claim_block_start_without_releasing_the_obligation() {
    for gate in ["pause", "revoke", "mode", "plan"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path());
        f.claimed();
        let cmd = f.attempt_command("consume", "attempt.consume_start", "a", "w");
        let token = proof(&f.store, &cmd).unwrap();
        match gate {
            "pause" => ordinary(
                &mut f.store,
                "pause",
                "lab.pause",
                json!({"paused":true}),
                &["lab:control"],
            ),
            "revoke" => grant(&mut f.store, "revoke", "request", &f.request, false),
            "mode" => ordinary(
                &mut f.store,
                "explore",
                "investigation.mode",
                json!({"investigation_id":"i","mode":"exploration"}),
                &["investigation:i"],
            ),
            "plan" => ordinary(
                &mut f.store,
                "change-plan",
                "plan.accept",
                json!({"investigation_id":"i","plan_sha256":"b".repeat(64)}),
                &["investigation:i"],
            ),
            _ => unreachable!(),
        }
        let before = f.store.info().unwrap();
        let budget = f.store.entity("budget:b").unwrap();
        assert!(
            matches!(f.store.consume_start(token), Err(LabError::Conflict(_))),
            "gate {gate}"
        );
        assert_eq!(f.store.info().unwrap(), before);
        assert_eq!(f.store.entity("budget:b").unwrap(), budget);
        assert!(f.store.receipt("consume").unwrap().is_none());
        assert_eq!(
            f.store.entity("attempt:a").unwrap().unwrap().data["status"],
            json!("dispatching")
        );
        assert_eq!(
            f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
            json!("a")
        );
        f.assert_held(100);
        f.store.verify().unwrap();
    }
}

#[test]
fn fresh_consumption_delivers_exact_bytes_once_and_preverified_duplicate_yields_only_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.claimed();
    let cmd = f.attempt_command("consume", "attempt.consume_start", "a", "w");
    let generic = proof(&f.store, &cmd).unwrap();
    let p1 = proof(&f.store, &cmd).unwrap();
    let p2 = proof(&f.store, &cmd).unwrap();
    let before = f.store.info().unwrap();
    assert!(matches!(
        f.store.execute_execution(generic),
        Err(LabError::Invalid(_))
    ));
    assert_eq!(f.store.info().unwrap(), before);
    let (receipt, permit) = match f.store.consume_start(p1).unwrap() {
        StartAdmission::Fresh { receipt, permit } => (receipt, permit),
        _ => panic!("first consumption must yield the only permit"),
    };
    let committed = f.store.info().unwrap();
    match f.store.consume_start(p2).unwrap() {
        StartAdmission::Retained(retained) => assert_eq!(
            serde_json::to_vec(&retained).unwrap(),
            serde_json::to_vec(&receipt).unwrap()
        ),
        StartAdmission::Fresh { .. } => {
            panic!("duplicate verification must never mint another permit")
        }
    }
    assert_eq!(f.store.info().unwrap(), committed);
    let mut calls = 0;
    let expected_request = f.request_bytes.clone();
    let returned = permit
        .invoke(|invocation| {
            calls += 1;
            assert_eq!(invocation.request_bytes, expected_request);
            assert_eq!(invocation.ticket.authority_generation, GENERATION);
            assert_eq!(invocation.ticket.attempt_id, "a");
            assert_eq!(invocation.ticket.worker_id, "w");
            assert_eq!(invocation.ticket.consumption_command_id, "consume");
            assert_eq!(invocation.ticket.consumption_sequence, receipt.sequence);
            assert_eq!(
                invocation.ticket.attempt.data["status"],
                json!("start_consumed")
            );
            assert_eq!(
                invocation.ticket.execution.data["request_sha256"],
                json!(f.request)
            );
            Ok(invocation.request_bytes)
        })
        .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(returned, f.request_bytes);
    assert_eq!(f.store.info().unwrap(), committed);
    f.assert_held(100);
    f.store.verify().unwrap();
}

#[test]
fn dropped_start_permit_survives_restart_as_unresolved_without_a_replacement_capability() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.claimed();
    let cmd = f.attempt_command("consume", "attempt.consume_start", "a", "w");
    let token = proof(&f.store, &cmd).unwrap();
    let receipt = match f.store.consume_start(token).unwrap() {
        StartAdmission::Fresh { receipt, permit } => {
            drop(permit);
            receipt
        }
        _ => panic!("fresh permit expected"),
    };
    let before = f.store.info().unwrap();
    drop(f);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    match store.execution_admission(&cmd).unwrap() {
        ExecutionAdmission::Retained(saved) => assert_eq!(saved, receipt),
        ExecutionAdmission::Pending(_) => panic!("restart must not prepare a second start"),
    }
    let new_identity = command(
        &store,
        "consume-again",
        "attempt.consume_start",
        json!({"attempt_id":"a","worker_id":"w"}),
        &["attempt:a"],
    );
    assert!(matches!(
        store.execution_admission(&new_identity),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(store.info().unwrap(), before);
    assert_eq!(
        store.entity("attempt:a").unwrap().unwrap().data["status"],
        json!("start_consumed")
    );
    assert_eq!(
        store.entity("execution:e").unwrap().unwrap().data["ledger"]["status"],
        json!("uncertain")
    );
    assert_eq!(
        store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        json!("100")
    );
    assert_eq!(
        store.entity("resource_capacity:cpu").unwrap().unwrap().data["active_attempt_ids"],
        json!(["a"])
    );
    store.verify().unwrap();
}

#[test]
fn adapter_failure_does_not_erase_committed_consumption_or_release_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.claimed();
    let cmd = f.attempt_command("consume", "attempt.consume_start", "a", "w");
    let token = proof(&f.store, &cmd).unwrap();
    let permit = match f.store.consume_start(token).unwrap() {
        StartAdmission::Fresh { permit, .. } => permit,
        _ => panic!("fresh permit expected"),
    };
    let committed = f.store.info().unwrap();
    let mut calls = 0;
    let result: Result<(), LabError> = permit.invoke(|_| {
        calls += 1;
        Err(LabError::Conflict(
            "inert callback failed after local consumption".into(),
        ))
    });
    assert!(matches!(result, Err(LabError::Conflict(_))));
    assert_eq!(calls, 1);
    assert_eq!(f.store.info().unwrap(), committed);
    assert!(matches!(
        f.store.execution_admission(&cmd),
        Ok(ExecutionAdmission::Retained(_))
    ));
    assert_eq!(
        f.store.entity("attempt:a").unwrap().unwrap().data["status"],
        json!("start_consumed")
    );
    f.assert_held(100);
    f.store.verify().unwrap();
}

#[test]
fn corrupt_or_missing_exact_request_is_rejected_without_an_admission_commit() {
    for missing in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let f = Fixture::new(dir.path());
        let cmd = f.submit_command("submit", "e", "a", None);
        let snapshot = match f.store.execution_admission(&cmd).unwrap() {
            ExecutionAdmission::Pending(snapshot) => snapshot,
            _ => panic!("new snapshot expected"),
        };
        let path = f.store.artifacts().root().join(&f.request);
        if missing {
            std::fs::remove_file(path).unwrap();
        } else {
            std::fs::write(path, b"damaged disposable object").unwrap();
        }
        let before = f.store.info().unwrap();
        assert!(snapshot.verify().is_err());
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f.store.entity("execution:e").unwrap().is_none());
        assert!(f.store.entity("attempt:a").unwrap().is_none());
        assert!(f.store.receipt("submit").unwrap().is_none());
        f.assert_held(0);
    }
}

#[test]
fn generic_forged_and_cross_store_admission_cannot_authorize_execution() {
    let left = tempfile::tempdir().unwrap();
    let right = tempfile::tempdir().unwrap();
    let mut a = Fixture::new(left.path());
    let mut b = Fixture::new(right.path());
    let cmd = a.submit_command("submit", "e", "a", None);
    let before_a = a.store.info().unwrap();
    assert!(a.store.execute(&cmd).is_err());
    assert_eq!(a.store.info().unwrap(), before_a);
    let mut forged = cmd.clone();
    forged.payload["verified"] = json!(true);
    assert!(matches!(
        a.store.execution_admission(&forged),
        Err(LabError::Invalid(_))
    ));
    assert_eq!(a.store.info().unwrap(), before_a);
    let capability = proof(&a.store, &cmd).unwrap();
    let before_b = b.store.info().unwrap();
    assert!(matches!(
        b.store.execute_execution(capability),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(b.store.info().unwrap(), before_b);
    assert_eq!(a.store.info().unwrap(), before_a);
    a.assert_held(0);
    b.assert_held(0);
}

#[test]
fn wide_reservations_remain_exact_and_concurrent_replication_cannot_overreserve() {
    let dir = tempfile::tempdir().unwrap();
    let maximum = 4_000_000_000_000_000_001_i64;
    let mut f = Fixture::with_budget(
        dir.path(),
        9_000_000_000_000_000_000,
        9_000_000_000_000_000_000,
        maximum,
    );
    f.submit("first", "e1", "a1", None);
    let second = f.submit_command("second", "e2", "a2", Some("e1"));
    let third = f.submit_command("third", "e3", "a3", Some("e1"));
    let second_token = proof(&f.store, &second).unwrap();
    let third_token = proof(&f.store, &third).unwrap();
    f.store.execute_execution(second_token).unwrap();
    let before = f.store.info().unwrap();
    assert!(matches!(
        f.store.execute_execution(third_token),
        Err(LabError::Conflict(_))
    ));
    let refreshed = f.submit_command("third-fresh-version", "e3", "a3", Some("e1"));
    assert!(matches!(
        perform(&mut f.store, &refreshed),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.entity("execution:e3").unwrap().is_none());
    f.assert_held(i128::from(maximum) * 2);
    let progress = f.store.episode_progress("s", "i", None).unwrap();
    for row in progress["executions"]["items"].as_array().unwrap() {
        // The contract preserves amounts beyond JavaScript's safe integer range.
        assert_eq!(row["reservation_nano_usd"], "4000000000000000001");
        assert_eq!(row["effective_hold_nano_usd"], "4000000000000000001");
        assert_eq!(row["settled_spend_nano_usd"], "0");
        assert_eq!(row["attempts"][0]["known_cost_nano_usd"], Value::Null);
    }
    f.store.verify().unwrap();
}

#[test]
fn staged_release_is_required_and_cannot_be_widened_by_an_operation_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::with_budget(dir.path(), 1_000, 50, 100);
    let cmd = f.submit_command("too-early", "e", "a", None);
    let before = f.store.info().unwrap();
    assert!(matches!(
        perform(&mut f.store, &cmd),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(f.store.info().unwrap(), before);
    let approval: ApprovalDocument = serde_json::from_value(json!({
        "schema_version":1,"budget_id":"b","ceiling_nano_usd":1_000,"released_nano_usd":200
    }))
    .unwrap();
    let hash = retain_json(&f.store, &serde_json::to_value(approval).unwrap());
    let release = command(
        &f.store,
        "release",
        "authority.release",
        json!({"budget_id":"b","approval_sha256":hash}),
        &["budget:b"],
    );
    perform(&mut f.store, &release).unwrap();
    f.submit("now-admitted", "e", "a", None);
    f.assert_held(100);
    let mut too_small = f.submit_command("undersized-hold", "replica", "replica-a", Some("e"));
    too_small.payload["reservation_nano_usd"] = json!(1);
    let before = f.store.info().unwrap();
    assert!(matches!(
        perform(&mut f.store, &too_small),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(f.store.info().unwrap(), before);
    f.assert_held(100);
    f.store.verify().unwrap();
}

#[test]
fn calibration_wire_commands_use_normal_ownership_reservation_and_retained_receipts() {
    use lab_core::calibration_admission::{Stage, Ticket};

    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::with_budget(dir.path(), 5_000_000_000, 2_290_771_426, 1_000_000_000);
    let approved = f.store.entity("budget:b").unwrap().unwrap();
    let ticket = Ticket {
        decision_sha256: PLAN.into(),
        generation: GENERATION.into(),
        investigation_id: "i".into(),
        plan_sha256: PLAN.into(),
        budget_id: "b".into(),
        scope_id: "scope".into(),
        execution_id: "selected-calibration".into(),
        attempt_id: "selected-calibration-attempt".into(),
        worker_id: "calibration-cpu".into(),
        specification_sha256: f.spec.clone(),
        instrument_sha256: f.instrument.clone(),
        request_sha256: f.request.clone(),
        reservation_nano_usd: f.maximum,
        unprovisioned_nano_usd: 2_290_771_426,
        prior_native_attempt: "prior".into(),
        native_version_before_claim: 74,
        budget_version_before_submit: approved.version,
        imported_cpu_sha256: "c".repeat(64),
        policy_id: "generated-policy".into(),
        policy_pointer_version: 51,
    };
    // This disposable fresh generation has available CPU capacity. Its scope uses a
    // generated inert instrument. It checks the ordinary authorized wire protocol;
    // the production closure checks an additional private owner, effect and slot.
    let source = f.submit_command("wire", &ticket.execution_id, &ticket.attempt_id, None);
    let submit = ticket.prepare(Stage::Submit, source.preconditions).unwrap();
    let reserved = perform(&mut f.store, &submit).unwrap();
    assert_eq!(
        reserved.request_hash,
        lab_core::request_hash(&submit).unwrap()
    );
    assert_eq!(reserved.outcome["dispatch_authorized"], false);
    f.assert_held(1_000_000_000);
    assert_eq!(perform(&mut f.store, &submit).unwrap(), reserved);

    let prepare = |f: &Fixture, stage, verb| {
        let source = f.attempt_command("wire", verb, &ticket.attempt_id, &ticket.worker_id);
        ticket.prepare(stage, source.preconditions).unwrap()
    };
    let claim = prepare(&f, Stage::Claim, "attempt.claim");
    let claimed = perform(&mut f.store, &claim).unwrap();
    assert_eq!(perform(&mut f.store, &claim).unwrap(), claimed);
    let start = prepare(&f, Stage::ConsumeStart, "attempt.consume_start");
    let verified = proof(&f.store, &start).unwrap();
    let consumed = match f.store.consume_start(verified).unwrap() {
        StartAdmission::Fresh { permit, receipt } => {
            drop(permit);
            receipt
        }
        _ => panic!("expected single fresh inert permit"),
    };
    assert_eq!(
        consumed.request_hash,
        lab_core::request_hash(&start).unwrap()
    );
    f.assert_held(1_000_000_000);
    f.store.verify().unwrap();
    drop(f);
    let restored = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    let duplicate = match restored.execution_admission(&start).unwrap() {
        ExecutionAdmission::Retained(r) => r,
        _ => panic!("restart must recover the original start receipt"),
    };
    assert_eq!(duplicate, consumed);
    assert_eq!(
        restored
            .entity("resource_capacity:cpu")
            .unwrap()
            .unwrap()
            .data["active_attempt_ids"],
        json!([ticket.attempt_id])
    );
    let mut changed = start.clone();
    changed.payload["worker_id"] = json!("unrelated-worker");
    assert!(matches!(
        restored.execution_admission(&changed),
        Err(LabError::Conflict(_))
    ));
}
