//! Real disposable Store custody and consumed-callback lifecycle qualification.
//! No model, provider, trainer, network or historical store is involved.
use lab_core::{execution as core, Envelope, LabError};
use lab_store::{
    execution::{ExecutionAdmission, StartAdmission, StartPermit},
    local::{LocalCollectionAdmission, LocalCompletion, LocalReport, OwnedOutput},
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const GENERATION: &str = "local-lifecycle-tests";
const PLAN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OUTPUT: &[u8] = b"Complete disposable operation output. No scientific claim.\n";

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
fn retained_json(store: &Store, value: &Value) -> String {
    store
        .artifacts()
        .put(&lab_core::canonical_record_bytes(value).unwrap())
        .unwrap()
        .sha256
}
fn perform(store: &mut Store, cmd: &Envelope) -> Result<Receipt, LabError> {
    match store.execution_admission(cmd)? {
        ExecutionAdmission::Retained(receipt) => Ok(receipt),
        ExecutionAdmission::Pending(snapshot) => store.execute_execution(snapshot.verify()?),
    }
}
fn grant(store: &mut Store, command_id: &str, id: &str, hash: &str, active: bool) {
    let cmd = command(
        store,
        command_id,
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[&format!("scientific_grant:{id}")],
    );
    match store.scientific_admission(&cmd).unwrap() {
        ScientificAdmission::Pending(snapshot) => {
            let proof = snapshot.verify().unwrap();
            store.execute_scientific(proof).unwrap();
        }
        _ => panic!("fresh grant expected"),
    }
}
struct Fixture {
    store: Store,
    spec: String,
    instrument: String,
    request: String,
    maximum: i64,
    resource: &'static str,
}
impl Fixture {
    fn new(root: &Path, maximum: i64) -> Self {
        Self::configured(root, maximum, "cpu", "local_owned_outputs_v1")
    }
    fn configured(root: &Path, maximum: i64, resource: &'static str, profile: &str) -> Self {
        Self::with_output(root, maximum, resource, profile, "result")
    }
    fn with_output(
        root: &Path,
        maximum: i64,
        resource: &'static str,
        profile: &str,
        slot: &str,
    ) -> Self {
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
            json!({"session_id":"s","investigation_id":"i","question":"Can the same local lifecycle retain complete output and recover without duplicate effects?"}),
            &[],
        );
        ordinary(
            &mut store,
            "plan",
            "plan.accept",
            json!({"investigation_id":"i","plan_sha256":PLAN}),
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
            .put(b"Disposable exact specification, version 1.")
            .unwrap()
            .sha256;
        let instrument = retained_json(
            &store,
            &json!({"schema_version":1,"profile":profile,"outputs":[{"slot":slot,"maximum_bytes":1024,"required_on_success":true}]}),
        );
        let request = store
            .artifacts()
            .put(b"Generated input. No external effects are requested.")
            .unwrap()
            .sha256;
        for (id, hash) in [
            ("spec", &spec),
            ("instrument", &instrument),
            ("request", &request),
        ] {
            grant(&mut store, &format!("grant-{id}"), id, hash, true);
        }
        let authority = if maximum == 0 { 0 } else { 1000 };
        let approval = retained_json(
            &store,
            &json!({"schema_version":1,"budget_id":"b","ceiling_nano_usd":authority,"released_nano_usd":authority}),
        );
        let cmd = command(
            &store,
            "install",
            "authority.install",
            json!({"budget_id":"b","approval_sha256":approval}),
            &["budget:b"],
        );
        perform(&mut store, &cmd).unwrap();
        let scope = retained_json(
            &store,
            &json!({"schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b","entries":[{"specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":resource,"maximum_reservation_nano_usd":maximum,"grant_ids":["spec","instrument","request"]}]}),
        );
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
        perform(&mut store, &cmd).unwrap();
        Self {
            store,
            spec,
            instrument,
            request,
            maximum,
            resource,
        }
    }
    fn submit(&mut self, id: &str, execution: &str, attempt: &str, replication: Option<&str>) {
        let cmd = self.submission(id, execution, attempt, replication);
        perform(&mut self.store, &cmd).unwrap();
    }
    fn submission(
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
            json!({"execution_id":execution,"attempt_id":attempt,"scope_id":"scope","specification_sha256":self.spec,"instrument_sha256":self.instrument,"request_sha256":self.request,"resource_class":self.resource,"reservation_nano_usd":self.maximum,"replication_of":replication}),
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
    fn start(&mut self, attempt: &str, worker: &str) -> StartPermit {
        let claim = command(
            &self.store,
            &format!("claim-{attempt}"),
            "attempt.claim",
            json!({"attempt_id":attempt,"worker_id":worker}),
            &[&format!("attempt:{attempt}")],
        );
        perform(&mut self.store, &claim).unwrap();
        let consume = command(
            &self.store,
            &format!("consume-{attempt}"),
            "attempt.consume_start",
            json!({"attempt_id":attempt,"worker_id":worker}),
            &[&format!("attempt:{attempt}")],
        );
        let proof = match self.store.execution_admission(&consume).unwrap() {
            ExecutionAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
            _ => panic!("fresh start expected"),
        };
        match self.store.consume_start(proof).unwrap() {
            StartAdmission::Fresh { permit, .. } => permit,
            _ => panic!("fresh permit expected"),
        }
    }
    fn completion(
        &mut self,
        attempt: &str,
        worker: &str,
        outcome: core::LocalOutcome,
    ) -> LocalCompletion {
        let request = self.store.artifacts().read(&self.request).unwrap();
        self.start(attempt, worker)
            .invoke_local(|invocation| {
                assert_eq!(invocation.request_bytes, request);
                Ok(LocalReport {
                    outcome,
                    outputs: vec![OwnedOutput {
                        slot: "result".into(),
                        bytes: OUTPUT.to_vec(),
                    }],
                    diagnostic_code: Some("disposable_fixture".into()),
                })
            })
            .unwrap()
    }
    fn collection_command(&self, id: &str, attempt: &str, collection: &str) -> Envelope {
        command(
            &self.store,
            id,
            "attempt.collect_local",
            json!({"attempt_id":attempt,"collection_id":collection}),
            &[
                &format!("attempt:{attempt}"),
                &format!("local_collection:{collection}"),
            ],
        )
    }
    fn collect(
        &mut self,
        id: &str,
        attempt: &str,
        collection: &str,
        completion: LocalCompletion,
    ) -> Receipt {
        let cmd = self.collection_command(id, attempt, collection);
        let proof = match self
            .store
            .local_collection_admission(&cmd, completion)
            .unwrap()
        {
            LocalCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
            _ => panic!("fresh collection expected"),
        };
        self.store.execute_execution(proof).unwrap()
    }
    fn settle(&mut self, id: &str, execution: &str) -> Receipt {
        let cmd = command(
            &self.store,
            id,
            "execution.settle_local",
            json!({"execution_id":execution}),
            &[&format!("execution:{execution}")],
        );
        perform(&mut self.store, &cmd).unwrap()
    }
    fn recover(&mut self, id: &str, execution: &str, attempt: &str, reservation: i64) -> Receipt {
        let cmd = self.recovery(id, execution, attempt, reservation);
        perform(&mut self.store, &cmd).unwrap()
    }
    fn recovery(&self, id: &str, execution: &str, attempt: &str, reservation: i64) -> Envelope {
        command(
            &self.store,
            id,
            "execution.recover",
            json!({"execution_id":execution,"attempt_id":attempt,"reason":"Explicit recovery after retained local failure","additional_reservation_nano_usd":reservation}),
            &[
                &format!("execution:{execution}"),
                "budget:b",
                &format!("attempt:{attempt}"),
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        )
    }
    fn held(&self, value: i64) {
        assert_eq!(
            self.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
            json!(value.to_string())
        );
    }
}

#[test]
fn genuine_consumed_callback_collects_complete_bytes_without_model_adoption() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 100);
    f.submit("submit", "e", "a", None);
    let completion = f.completion("a", "w", core::LocalOutcome::Completed);
    let cmd = f.collection_command("collect", "a", "c");
    // Public artifact verification cannot manufacture the opaque completion.
    assert!(perform(&mut f.store, &cmd).is_err());
    let result = f.collect("collect", "a", "c", completion);
    assert_eq!(result.outcome["model_acceptance"], false);
    assert_eq!(result.outcome["scientific_claim"], false);
    let collection = f.store.entity("local_collection:c").unwrap().unwrap();
    let output = collection.data["binding"]["outputs"][0]["artifact_sha256"]
        .as_str()
        .unwrap();
    assert_eq!(f.store.artifacts().read(output).unwrap(), OUTPUT);
    assert_eq!(
        collection.data["binding"]["outputs"][0]["size_bytes"],
        OUTPUT.len()
    );
    assert_eq!(
        f.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "completed"
    );
    assert_eq!(
        f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
        Value::Null
    );
    f.held(100);
    f.settle("settle", "e");
    f.held(0);
    let retained = perform(&mut f.store, &cmd).unwrap();
    assert_eq!(
        serde_json::to_vec(&retained).unwrap(),
        serde_json::to_vec(&result).unwrap()
    );
    let mut changed = cmd.clone();
    changed.payload["collection_id"] = json!("different");
    assert!(f.store.execution_admission(&changed).is_err());
    let fresh = f.collection_command("different-command", "a", "other");
    assert!(f.store.execution_admission(&fresh).is_err());
    f.store.verify().unwrap();
    drop(f);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    store.verify().unwrap();
    assert_eq!(
        store.entity("execution:e").unwrap().unwrap().data["first_collection_id"],
        "c"
    );
    assert_eq!(
        store.entity("execution:e").unwrap().unwrap().data["ledger"]["accepted_result_id"],
        Value::Null
    );
}

#[test]
fn output_contract_failure_or_adapter_error_retains_consumed_obligation() {
    for failure in [
        "missing",
        "extra",
        "oversized",
        "duplicate",
        "error",
        "panic",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), 100);
        f.submit("submit", "e", "a", None);
        let permit = f.start("a", "w");
        let observed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            permit.invoke_local(|_| {
                if failure == "error" {
                    return Err(LabError::Conflict(
                        "local fixture failed before report".into(),
                    ));
                }
                if failure == "panic" {
                    panic!("deliberate local fixture panic");
                }
                let outputs = match failure {
                    "missing" => vec![],
                    "extra" => vec![OwnedOutput {
                        slot: "undeclared".into(),
                        bytes: vec![1],
                    }],
                    "oversized" => vec![OwnedOutput {
                        slot: "result".into(),
                        bytes: vec![1; 1025],
                    }],
                    "duplicate" => vec![
                        OwnedOutput {
                            slot: "result".into(),
                            bytes: vec![1],
                        },
                        OwnedOutput {
                            slot: "result".into(),
                            bytes: vec![2],
                        },
                    ],
                    _ => unreachable!(),
                };
                Ok(LocalReport {
                    outcome: core::LocalOutcome::Completed,
                    outputs,
                    diagnostic_code: None,
                })
            })
        }));
        assert!(observed.is_err() || observed.unwrap().is_err());
        f.held(100);
        assert_eq!(
            f.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "start_consumed"
        );
        assert_eq!(
            f.store
                .entity("resource_capacity:cpu")
                .unwrap()
                .unwrap()
                .data["active_attempt_ids"],
            json!(["a"])
        );
        assert!(f.store.entity("local_collection:c").unwrap().is_none());
        f.store.verify().unwrap();
        drop(f);
        Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    }
}

#[test]
fn interrupted_publication_never_releases_hold_or_repairs_corrupt_unreferenced_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 100);
    f.submit("submit", "e", "a", None);
    let completion = f.completion("a", "w", core::LocalOutcome::Completed);
    let cmd = f.collection_command("collect", "a", "c");
    let snapshot = match f
        .store
        .local_collection_admission(&cmd, completion)
        .unwrap()
    {
        LocalCollectionAdmission::Pending(snapshot) => snapshot,
        _ => panic!("fresh publication expected"),
    };
    let digest = sagrada_lab::sha256(OUTPUT);
    let path = f.store.artifacts().root().join(digest);
    std::fs::write(&path, b"deliberately corrupt unreferenced target").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = f.store.info().unwrap();
    assert!(snapshot.publish().is_err());
    assert_eq!(f.store.info().unwrap(), before);
    f.held(100);
    assert_eq!(
        f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
        "a"
    );
    assert!(f.store.entity("local_collection:c").unwrap().is_none());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"deliberately corrupt unreferenced target"
    );
    f.store.verify().unwrap();
}

#[test]
fn corrupt_retained_output_or_completion_receipt_blocks_restart_without_repair() {
    for field in ["output", "receipt"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), 100);
        f.submit("submit", "e", "a", None);
        let completion = f.completion("a", "w", core::LocalOutcome::Completed);
        f.collect("collect", "a", "c", completion);
        f.settle("settle", "e");
        let collection = f.store.entity("local_collection:c").unwrap().unwrap();
        let hash = if field == "output" {
            collection.data["binding"]["outputs"][0]["artifact_sha256"]
                .as_str()
                .unwrap()
        } else {
            collection.data["binding"]["receipt_sha256"]
                .as_str()
                .unwrap()
        };
        let path = f.store.artifacts().root().join(hash);
        drop(f);
        std::fs::write(&path, b"retained bytes corrupted").unwrap();
        assert!(Store::open(&dir.path().join("lab.db"), GENERATION).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"retained bytes corrupted");
    }
}

#[test]
fn already_started_completion_collects_after_pause_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 100);
    f.submit("submit", "e", "a", None);
    let completion = f.completion("a", "w", core::LocalOutcome::Completed);
    ordinary(
        &mut f.store,
        "pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    grant(&mut f.store, "revoke", "request", &f.request, false);
    f.collect("collect", "a", "c", completion);
    f.settle("settle", "e");
    f.held(0);
    f.store.verify().unwrap();
    assert_eq!(
        f.store.entity("lab:control").unwrap().unwrap().data["paused"],
        true
    );
    assert_eq!(
        f.store
            .entity("scientific_grant:request")
            .unwrap()
            .unwrap()
            .data["active"],
        false
    );
}

// The pre-existing "request" alias remains active. Only the original source of
// a two-hop teaching document can be withdrawn during a prepared operation.
fn teaching_source(f: &mut Fixture) -> String {
    let source = f
        .store
        .artifacts()
        .put(b"generated source observation")
        .unwrap()
        .sha256;
    grant(&mut f.store, "grant-original", "original", &source, true);
    let interpretation = f
        .store
        .artifacts()
        .put(b"generated interpretation")
        .unwrap()
        .sha256;
    for (id, digest, upstream) in [
        ("interpretation", interpretation.as_str(), "original"),
        ("teaching", f.request.as_str(), "interpretation"),
    ] {
        let cmd = command(
            &f.store,
            &format!("grant-{id}"),
            "science.grant",
            json!({"grant_id":id,"investigation_id":"i","artifact_sha256":digest,
                "active":true,"source_grant_ids":[upstream]}),
            &[
                &format!("scientific_grant:{id}"),
                &format!("scientific_grant:{upstream}"),
            ],
        );
        let ScientificAdmission::Pending(snapshot) = f.store.scientific_admission(&cmd).unwrap()
        else {
            panic!("expected a fresh teaching-source grant")
        };
        f.store
            .execute_scientific(snapshot.verify().unwrap())
            .unwrap();
    }
    source
}

fn next_scope(f: &Fixture, id: &str) -> Envelope {
    let original = f.store.entity("execution_scope:scope").unwrap().unwrap();
    command(
        &f.store,
        id,
        "execution.scope_admit",
        json!({"scope_id":id,"investigation_id":"i","scope_sha256":original.data["scope_sha256"]}),
        &[
            &format!("execution_scope:{id}"),
            "investigation:i",
            "budget:b",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
        ],
    )
}

fn attempt_command(f: &Fixture, id: &str, kind: &str) -> Envelope {
    command(
        &f.store,
        id,
        kind,
        json!({"attempt_id":"a","worker_id":"w"}),
        &["attempt:a"],
    )
}

fn prepare(f: &Fixture, cmd: &Envelope) -> lab_store::execution::VerifiedExecutionCommand {
    let ExecutionAdmission::Pending(snapshot) = f.store.execution_admission(cmd).unwrap() else {
        panic!("expected a fresh command")
    };
    snapshot.verify().unwrap()
}

#[test]
fn withdrawal_of_teaching_ancestor_blocks_fresh_prepared_cpu_work() {
    for stage in ["scope", "submit", "claim", "consume", "recover"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), 0);
        let source = teaching_source(&mut f);
        let submit = f.submission("submit", "e", "a", None);
        if matches!(stage, "claim" | "consume" | "recover") {
            perform(&mut f.store, &submit).unwrap();
        }
        let claim = attempt_command(&f, "claim", "attempt.claim");
        if stage == "consume" {
            perform(&mut f.store, &claim).unwrap();
        }
        if stage == "recover" {
            let failed = f.completion("a", "w", core::LocalOutcome::Failed);
            f.collect("collect", "a", "c", failed);
            f.settle("settle", "e");
        }
        let cmd = match stage {
            "scope" => next_scope(&f, "second-scope"),
            "submit" => submit,
            "claim" => claim,
            "consume" => attempt_command(&f, "consume", "attempt.consume_start"),
            _ => f.recovery("recover", "e", "new-attempt", 0),
        };
        let ready = prepare(&f, &cmd);
        grant(&mut f.store, "withdraw", "original", &source, false);
        let before = f.store.info().unwrap();
        let err = if stage == "consume" {
            f.store.consume_start(ready).err()
        } else {
            f.store.execute_execution(ready).err()
        };
        assert!(
            matches!(err, Some(LabError::Conflict(ref s)) if s.contains("derived artifact source grant")),
            "{stage} returned {err:?}"
        );
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f.store.receipt(&cmd.command_id).unwrap().is_none());
        assert!(f.store.entity("attempt:new-attempt").unwrap().is_none());
        assert_eq!(
            f.store
                .entity("scientific_grant:request")
                .unwrap()
                .unwrap()
                .data["active"],
            true
        );
        f.held(0);
        f.store.verify().unwrap();
    }
}

#[test]
fn consumed_cpu_work_keeps_one_receipt_and_settles_after_teaching_ancestor_withdrawal() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 0);
    let source = teaching_source(&mut f);
    f.submit("submit", "e", "a", None);
    let claim = attempt_command(&f, "claim", "attempt.claim");
    perform(&mut f.store, &claim).unwrap();
    let consume = attempt_command(&f, "consume", "attempt.consume_start");
    let ready = prepare(&f, &consume);
    let duplicate = prepare(&f, &consume);
    let StartAdmission::Fresh { permit, receipt } = f.store.consume_start(ready).unwrap() else {
        panic!("expected one fresh start")
    };
    let completion = permit
        .invoke_local(|_| {
            Ok(LocalReport {
                outcome: core::LocalOutcome::Completed,
                outputs: vec![OwnedOutput {
                    slot: "result".into(),
                    bytes: OUTPUT.to_vec(),
                }],
                diagnostic_code: None,
            })
        })
        .unwrap();
    grant(&mut f.store, "withdraw", "original", &source, false);
    assert!(matches!(f.store.consume_start(duplicate).unwrap(),
        StartAdmission::Retained(r) if r == receipt));
    f.collect("collect", "a", "c", completion);
    f.settle("settle", "e");
    f.held(0);
    drop(f);
    let reopened = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    reopened.verify().unwrap();
    assert!(matches!(reopened.execution_admission(&consume).unwrap(),
        ExecutionAdmission::Retained(r) if r == receipt));
}

#[test]
fn historical_scope_admitted_after_withdrawal_reopens_without_authorizing_new_work() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 0);
    let source = teaching_source(&mut f);
    grant(&mut f.store, "withdraw", "original", &source, false);
    let original = next_scope(&f, "legacy-scope");
    let fresh = next_scope(&f, "fresh-scope");
    assert_eq!(
        f.store.info().unwrap().head,
        "4564464319ae02cd83167881b1d248876df5ca57ee7718a5b24909515a94c4dd"
    );
    drop(f);

    // Restore the exact last event, projection and receipt issued by the previous
    // executable. Its scope was admitted when only the direct grant remained active.
    let db = dir.path().join("lab.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(include_str!("fixtures/legacy_derived_scope.sql"))
        .unwrap();
    let mut store = Store::open(&db, GENERATION).unwrap();
    store.verify().unwrap();
    let before = store.info().unwrap();
    assert_eq!(
        before.head,
        "3c66efa41a1663dfd37c84896637de920565106b48944501d2275a8c9763d7d8"
    );
    assert!(matches!(store.execution_admission(&original).unwrap(),
        ExecutionAdmission::Retained(r) if r.sequence == 14 && r.head == before.head));
    assert!(matches!(perform(&mut store, &fresh),
        Err(LabError::Conflict(s)) if s.contains("derived artifact source grant")));
    assert_eq!(store.info().unwrap(), before);
}

#[test]
fn provider_only_restriction_preserves_authorized_numerical_reuse_of_derived_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::with_output(
        dir.path(),
        0,
        "cpu",
        "local_owned_outputs_v1",
        "checkpoint_output",
    );
    let source = teaching_source(&mut f);
    f.submit("submit-producer", "producer", "producer-attempt", None);
    let completion = f
        .start("producer-attempt", "w")
        .invoke_local(|_| {
            Ok(LocalReport {
                outcome: core::LocalOutcome::Completed,
                outputs: vec![OwnedOutput {
                    slot: "checkpoint_output".into(),
                    bytes: b"generated source observation".to_vec(),
                }],
                diagnostic_code: None,
            })
        })
        .unwrap();
    f.collect(
        "collect-producer",
        "producer-attempt",
        "producer-result",
        completion,
    );
    f.settle("settle-producer", "producer");
    assert!(f
        .store
        .entity(&format!("provider_restricted_artifact:{source}"))
        .unwrap()
        .is_some());
    assert!(
        matches!(f.store.episode_evidence(GENERATION, "s", "i", "request", 1),
        Err(LabError::Conflict(s)) if s.contains("provider context"))
    );
    assert!(matches!(f.store.require_readable_artifact(&f.request),
        Err(LabError::Conflict(s)) if s.contains("provider context")));

    let fresh = next_scope(&f, "numerical-reuse");
    perform(&mut f.store, &fresh).unwrap();
    f.submit("submit-reuse", "reuse", "reuse-attempt", Some("producer"));
    let request = f.store.artifacts().read(&f.request).unwrap();
    let completion = f
        .start("reuse-attempt", "w")
        .invoke_local(|invocation| {
            assert_eq!(invocation.request_bytes, request);
            Ok(LocalReport {
                outcome: core::LocalOutcome::Completed,
                outputs: vec![OwnedOutput {
                    slot: "checkpoint_output".into(),
                    bytes: OUTPUT.to_vec(),
                }],
                diagnostic_code: None,
            })
        })
        .unwrap();
    f.collect("collect-reuse", "reuse-attempt", "reuse-result", completion);
    f.settle("settle-reuse", "reuse");
    f.store.verify().unwrap();
}

#[test]
fn failed_local_attempt_settles_before_recovery_and_reuses_runtime_with_new_attempt() {
    for maximum in [0, 100] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), maximum);
        f.submit("submit", "e", "a", None);
        let completion = f.completion("a", "w", core::LocalOutcome::Failed);
        f.collect("collect", "a", "c", completion);
        let bad = command(
            &f.store,
            "early-recovery",
            "execution.recover",
            json!({"execution_id":"e","attempt_id":"a2","reason":"Explicit failure","additional_reservation_nano_usd":0}),
            &[
                "execution:e",
                "budget:b",
                "attempt:a2",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        );
        assert!(f.store.execution_admission(&bad).is_err());
        f.settle("settle", "e");
        f.held(0);
        let recovery = f.recover("recover", "e", "a2", 0);
        assert_eq!(recovery.outcome["execution_id"], "e");
        f.held(maximum);
        let completion = f.completion("a2", "w", core::LocalOutcome::Completed);
        f.collect("collect2", "a2", "c2", completion);
        f.settle("settle2", "e");
        f.held(0);
        let execution = f.store.entity("execution:e").unwrap().unwrap();
        assert_eq!(execution.data["first_attempt_id"], "a");
        assert_eq!(execution.data["current_attempt_id"], "a2");
        assert_eq!(execution.data["first_collection_id"], "c");
        assert_eq!(
            execution.data["ledger"]["attempts"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        f.store.verify().unwrap();
        drop(f);
        Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    }
}

#[test]
fn early_cost_observation_preserves_the_hold_and_start_eligibility() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 100);
    f.submit("submit", "e", "a", None);
    let artifact = retained_json(
        &f.store,
        &json!({"schema_version":1,"execution_id":"e","attempt_id":"a","cumulative_nano_usd":1,"source_reference":"generated observation"}),
    );
    let cmd = command(
        &f.store,
        "early-cost",
        "observation.cost",
        json!({"execution_id":"e","attempt_id":"a","observation_id":"early","artifact_sha256":artifact}),
        &["execution:e", "cost_observation:early"],
    );
    assert!(matches!(
        perform(&mut f.store, &cmd),
        Err(LabError::Conflict(message)) if message == "cost observation requires a consumed attempt"
    ));
    f.held(100);
    assert!(f.store.entity("cost_observation:early").unwrap().is_none());
    let completion = f.completion("a", "w", core::LocalOutcome::Completed);
    f.collect("collect", "a", "c", completion);
}

#[test]
fn consumed_attempt_retains_over_authority_cost_and_obligation_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 100);
    f.submit("submit", "e", "a", None);
    let completion = f.completion("a", "w", core::LocalOutcome::Completed);
    assert_eq!(f.store.entity("attempt:a").unwrap().unwrap().data["status"], "start_consumed");

    let artifact = retained_json(&f.store, &json!({
        "schema_version":1, "execution_id":"e", "attempt_id":"a",
        "cumulative_nano_usd":1200, "source_reference":"generated cost observation"
    }));
    let observation = command(&f.store, "cost", "observation.cost",
        json!({"execution_id":"e","attempt_id":"a","observation_id":"cost","artifact_sha256":artifact}),
        &["execution:e","cost_observation:cost"]);
    let receipt = perform(&mut f.store, &observation).unwrap();
    // Even a subsequently verified output cannot resolve contradictory billing.
    f.collect("collect", "a", "c", completion);
    let budget = f.store.entity("budget:b").unwrap().unwrap();
    assert_eq!(budget.data["authority"]["released_nano_usd"], 1000);
    assert_eq!(budget.data["totals"], json!({
        "spent_nano_usd":"0", "reserved_nano_usd":"1200", "nominal_reservation_nano_usd":"100"
    }));
    assert_eq!(f.store.entity("cost_observation:cost").unwrap().unwrap().data["billing_verified"], false);
    let settle = command(&f.store, "blocked-settle", "execution.settle_local",
        json!({"execution_id":"e"}), &["execution:e"]);
    let recovery = f.recovery("blocked-recovery", "e", "replacement", 100);
    let before = f.store.info().unwrap();
    assert!(matches!(perform(&mut f.store, &settle), Err(LabError::Conflict(_))));
    assert!(matches!(perform(&mut f.store, &recovery), Err(LabError::Conflict(_))));
    assert_eq!(f.store.info().unwrap(), before);
    let keys = ["budget:b","execution:e","attempt:a","cost_observation:cost"];
    let states = keys.map(|key| f.store.entity(key).unwrap());
    drop(f);
    let mut reopened = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    reopened.verify().unwrap();
    assert_eq!(perform(&mut reopened, &observation).unwrap(), receipt);
    assert_eq!(keys.map(|key| reopened.entity(key).unwrap()), states);
    assert!(reopened.entity("attempt:replacement").unwrap().is_none());
    assert_eq!(reopened.info().unwrap(), before);
}

#[test]
fn old_attempt_cost_and_conflict_keep_prior_result_and_current_obligation_visible() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 100);
    f.submit("submit", "e", "a", None);
    let completion = f.completion("a", "w", core::LocalOutcome::Failed);
    f.collect("collect", "a", "c", completion);
    f.settle("settle", "e");
    f.recover("recover", "e", "a2", 0);
    let completion = f.completion("a2", "w", core::LocalOutcome::Completed);
    for (id, cost) in [("high", 1200), ("lower", 10)] {
        let artifact = retained_json(
            &f.store,
            &json!({"schema_version":1,"execution_id":"e","attempt_id":"a","cumulative_nano_usd":cost,"source_reference":"operator retained observation; not verified billing"}),
        );
        let cmd = command(
            &f.store,
            id,
            "observation.cost",
            json!({"execution_id":"e","attempt_id":"a","observation_id":id,"artifact_sha256":artifact}),
            &["execution:e", &format!("cost_observation:{id}")],
        );
        perform(&mut f.store, &cmd).unwrap();
    }
    f.held(1300);
    assert_eq!(
        f.store
            .entity("cost_observation:high")
            .unwrap()
            .unwrap()
            .data["billing_verified"],
        false
    );
    let conflict = f
        .store
        .artifacts()
        .put(b"Generated contradictory observation requiring explicit reconciliation.")
        .unwrap()
        .sha256;
    let cmd = command(
        &f.store,
        "conflict",
        "execution.conflict",
        json!({"execution_id":"e","conflict_id":"contradiction","artifact_sha256":conflict}),
        &["execution:e", "execution_conflict:contradiction"],
    );
    perform(&mut f.store, &cmd).unwrap();
    f.collect("collect2", "a2", "c2", completion);
    f.held(1300);
    let execution = f.store.entity("execution:e").unwrap().unwrap();
    assert_eq!(execution.data["hard_conflict"], true);
    assert_eq!(execution.data["first_collection_id"], "c");
    assert_eq!(execution.data["ledger"]["needs_reconciliation"], true);
    let settle = command(
        &f.store,
        "blocked-settle",
        "execution.settle_local",
        json!({"execution_id":"e"}),
        &["execution:e"],
    );
    assert!(f.store.execution_admission(&settle).is_err());
    assert_eq!(
        f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
        Value::Null
    );
    f.store.verify().unwrap();
    drop(f);
    Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
}

#[test]
fn genuine_completion_cannot_be_attributed_to_another_started_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), 100);
    f.submit("submit", "e", "a", None);
    let completion = f.completion("a", "w", core::LocalOutcome::Completed);
    f.submit("replica", "e2", "a2", Some("e"));
    let other = f.start("a2", "w2");
    drop(other);
    let wrong = f.collection_command("wrong", "a2", "c");
    assert!(f
        .store
        .local_collection_admission(&wrong, completion)
        .is_err());
    f.held(200);
    assert!(f.store.entity("local_collection:c").unwrap().is_none());
    assert_eq!(
        f.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "start_consumed"
    );
    assert_eq!(
        f.store.entity("attempt:a2").unwrap().unwrap().data["status"],
        "start_consumed"
    );
    f.store.verify().unwrap();
}

#[test]
fn local_cpu_and_instrument_profile_are_checked_before_entering_callback() {
    for (resource, profile) in [
        ("gpu", "local_owned_outputs_v1"),
        ("investigator", "local_owned_outputs_v1"),
        ("cpu", "unqualified_local_profile_v2"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::configured(dir.path(), 100, resource, profile);
        f.submit("submit", "e", "a", None);
        if resource == "investigator" {
            // Schema9 rejects unowned investigator work before a callback
            // capability exists. The retained reservation is not cancelled.
            let claim = command(
                &f.store,
                "unowned",
                "attempt.claim",
                json!({"attempt_id":"a","worker_id":"w"}),
                &["attempt:a"],
            );
            assert!(perform(&mut f.store, &claim).is_err());
            assert_eq!(
                f.store.entity("attempt:a").unwrap().unwrap().data["status"],
                "queued"
            );
            assert!(f.store.entity("worker:w").unwrap().is_none());
            assert!(f.store.entity("local_collection:c").unwrap().is_none());
            f.held(100);
            f.store.verify().unwrap();
            continue;
        }
        let permit = f.start("a", "w");
        let mut entered = false;
        let result = permit.invoke_local(|_| {
            entered = true;
            Ok(LocalReport {
                outcome: core::LocalOutcome::Completed,
                outputs: vec![OwnedOutput {
                    slot: "result".into(),
                    bytes: OUTPUT.to_vec(),
                }],
                diagnostic_code: None,
            })
        });
        assert!(result.is_err());
        assert!(!entered, "callback was entered for {resource}/{profile}");
        f.held(100);
        assert_eq!(
            f.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "start_consumed"
        );
        assert_eq!(
            f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
            "a"
        );
        assert_eq!(
            f.store
                .entity(&format!("resource_capacity:{resource}"))
                .unwrap()
                .unwrap()
                .data["active_attempt_ids"],
            json!(["a"])
        );
        assert!(f.store.entity("local_collection:c").unwrap().is_none());
        f.store.verify().unwrap();
    }
}
