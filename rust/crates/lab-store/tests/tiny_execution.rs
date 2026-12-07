//! Actual custody/admission/consumption with disposable generated opaque inputs.
//! No numerical worker, provider or historical input is used. These fixtures
//! establish ownership and closure, not checkpoint validity or model quality.
use lab_core::{execution::LocalOutcome, Envelope, LabError};
use lab_store::{
    execution::{ExecutionAdmission, StartAdmission, StartPermit, VerifiedExecutionCommand},
    local::{LocalCollectionAdmission, LocalCompletion, LocalReport, OwnedOutput},
    scientific::ScientificAdmission,
    tiny_recovery::{collection_command, TinyCollectionPermit, TinyRecoveryAdmission},
    Receipt, Store,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const GENERATION: &str = "tiny-execution-tests";
const PLAN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RELEASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[String]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .iter()
            .map(|key| {
                (
                    key.clone(),
                    store
                        .entity(key)
                        .unwrap()
                        .map_or(0, |entity| entity.version),
                )
            })
            .collect(),
        command_type: kind.into(),
        payload,
    }
}

fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let keys = keys.iter().map(|s| (*s).into()).collect::<Vec<_>>();
    store
        .execute(&command(store, id, kind, payload, &keys))
        .unwrap();
}

fn proof(store: &Store, command: &Envelope) -> Result<VerifiedExecutionCommand, LabError> {
    match store.execution_admission(command)? {
        ExecutionAdmission::Pending(snapshot) => snapshot.verify(),
        ExecutionAdmission::Retained(_) => panic!("fresh verification required"),
    }
}

fn execute(store: &mut Store, command: &Envelope) -> Result<Receipt, LabError> {
    match store.execution_admission(command)? {
        ExecutionAdmission::Pending(snapshot) => store.execute_execution(snapshot.verify()?),
        ExecutionAdmission::Retained(receipt) => Ok(receipt),
    }
}

fn retain_json(store: &Store, document: &Value) -> String {
    store
        .artifacts()
        .put(&lab_core::canonical_record_bytes(document).unwrap())
        .unwrap()
        .sha256
}

fn grant(store: &mut Store, id: &str, grant_id: &str, hash: &str, active: bool) {
    let command = command(
        store,
        id,
        "science.grant",
        json!({"grant_id":grant_id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[format!("scientific_grant:{grant_id}")],
    );
    let verified = match store.scientific_admission(&command).unwrap() {
        ScientificAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        ScientificAdmission::Retained(_) => panic!("fresh grant required"),
    };
    store.execute_scientific(verified).unwrap();
}

#[derive(Clone, Copy)]
enum Shape {
    Exact,
    MissingNamedGrant,
    WrongNamedGrant,
    WrongSize,
    ExtraRequestFile,
    MissingAdapterResult,
    RequestBeyondAggregateBound,
}

struct Fixture {
    store: Store,
    spec: String,
    instrument: String,
    request: String,
    request_bytes: Vec<u8>,
    input_blobs: BTreeMap<String, Vec<u8>>,
    input_hashes: BTreeMap<String, String>,
    grant_ids: Vec<String>,
    resource: String,
}

impl Fixture {
    fn new(root: &Path) -> Self {
        Self::configured(root, "cpu", Shape::Exact)
    }

    fn configured(root: &Path, resource: &str, shape: Shape) -> Self {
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
                "session_id":"s","investigation_id":"i","question":"Does the exact tiny input closure remain owned at start?"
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

        let checkpoint = b"generated opaque checkpoint fixture\x00\xff".to_vec();
        let training = if matches!(shape, Shape::RequestBeyondAggregateBound) {
            vec![0x5a; lab_core::tiny::MAX_ARTIFACT_BYTES as usize - checkpoint.len()]
        } else {
            b"generated opaque training fixture\x00\x80\xfe".to_vec()
        };
        let input_blobs = BTreeMap::from([
            ("training_data".to_string(), training),
            ("checkpoint".to_string(), checkpoint),
        ]);
        let input_hashes: BTreeMap<_, _> = input_blobs
            .iter()
            .map(|(role, bytes)| (role.clone(), store.artifacts().put(bytes).unwrap().sha256))
            .collect();
        let mut instrument_document = json!({
            "schema_version":1,"profile":"tiny_revision_cpu_v1",
            "adapter_release_sha256":RELEASE,"timeout_seconds":30,
            "inputs":[
                {"role":"training_data","artifact_sha256":input_hashes["training_data"],
                 "size_bytes":input_blobs["training_data"].len(),"grant_id":"input-training"},
                {"role":"checkpoint","artifact_sha256":input_hashes["checkpoint"],
                 "size_bytes":input_blobs["checkpoint"].len(),"grant_id":"input-checkpoint"}
            ],
            "outputs":[
                {"slot":"adapter_result","maximum_bytes":8192,"required_on_success":true},
                {"slot":"manifest","maximum_bytes":8192,"required_on_success":true}
            ]
        });
        let mut request_document = json!({
            "schema_version":1,"backend":"tiny_revision_v1","operation":"train",
            "files":[
                {"name":"training_data","path":"training_data.artifact","sha":input_hashes["training_data"]},
                {"name":"checkpoint","path":"checkpoint.artifact","sha":input_hashes["checkpoint"]}
            ],
            "parameters":{"learning_rate":0.001,"updates":2}
        });
        match shape {
            Shape::WrongNamedGrant => instrument_document["inputs"][1]["grant_id"] = json!("input-alias"),
            Shape::WrongSize => instrument_document["inputs"][1]["size_bytes"] = json!(input_blobs["checkpoint"].len() + 1),
            Shape::ExtraRequestFile => request_document["files"].as_array_mut().unwrap().push(json!({
                "name":"evaluation_data","path":"evaluation_data.artifact","sha":input_hashes["training_data"]
            })),
            Shape::MissingAdapterResult => { instrument_document["outputs"].as_array_mut().unwrap().remove(0); },
            _ => (),
        }
        let request_bytes = serde_json::to_vec(&request_document).unwrap();
        let request = store.artifacts().put(&request_bytes).unwrap().sha256;
        let instrument = retain_json(&store, &instrument_document);
        let spec = store
            .artifacts()
            .put(b"Generated tiny owned-closure fixture; no numerical claim.")
            .unwrap()
            .sha256;
        let mut grants = vec![
            ("spec".to_string(), spec.clone()),
            ("instrument".to_string(), instrument.clone()),
            ("request".to_string(), request.clone()),
            (
                "input-training".to_string(),
                input_hashes["training_data"].clone(),
            ),
            (
                "input-checkpoint".to_string(),
                input_hashes["checkpoint"].clone(),
            ),
        ];
        if matches!(shape, Shape::WrongNamedGrant) {
            // The correct checkpoint grant also exists. Selecting a different
            // named grant cannot borrow its authority merely by hash coverage.
            grants.push(("input-alias".into(), input_hashes["training_data"].clone()));
        }
        for (id, hash) in &grants {
            grant(&mut store, &format!("grant-{id}"), id, hash, true);
        }
        let mut grant_ids: Vec<String> = grants.into_iter().map(|(id, _)| id).collect();
        if matches!(shape, Shape::MissingNamedGrant) {
            // The artifact and its grant exist but this execution's scope does
            // not capture the grant. Existence is not input permission.
            grant_ids.retain(|id| id != "input-checkpoint");
        }
        let approval = retain_json(
            &store,
            &json!({
                "schema_version":1,"budget_id":"b","ceiling_nano_usd":1000,"released_nano_usd":1000
            }),
        );
        let install = command(
            &store,
            "install",
            "authority.install",
            json!({
                "budget_id":"b","approval_sha256":approval
            }),
            &["budget:b".into()],
        );
        execute(&mut store, &install).unwrap();
        let scope = retain_json(
            &store,
            &json!({
                "schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b",
                "entries":[{"specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,
                    "resource_class":resource,"maximum_reservation_nano_usd":100,"grant_ids":grant_ids}]
            }),
        );
        let mut keys = vec![
            "execution_scope:scope".into(),
            "investigation:i".into(),
            "budget:b".into(),
        ];
        keys.extend(grant_ids.iter().map(|id| format!("scientific_grant:{id}")));
        let admit = command(
            &store,
            "scope",
            "execution.scope_admit",
            json!({
                "scope_id":"scope","investigation_id":"i","scope_sha256":scope
            }),
            &keys,
        );
        execute(&mut store, &admit).unwrap();
        Self {
            store,
            spec,
            instrument,
            request,
            request_bytes,
            input_blobs,
            input_hashes,
            grant_ids,
            resource: resource.into(),
        }
    }

    fn submit_command(&self) -> Envelope {
        let mut keys = vec![
            "execution_scope:scope".into(),
            "budget:b".into(),
            "execution:e".into(),
            "attempt:a".into(),
        ];
        keys.extend(
            self.grant_ids
                .iter()
                .map(|id| format!("scientific_grant:{id}")),
        );
        command(
            &self.store,
            "submit",
            "execution.submit",
            json!({
                "execution_id":"e","attempt_id":"a","scope_id":"scope",
                "specification_sha256":self.spec,"instrument_sha256":self.instrument,"request_sha256":self.request,
                "resource_class":self.resource,"reservation_nano_usd":100,"replication_of":null
            }),
            &keys,
        )
    }

    fn attempt_command(&self, id: &str, kind: &str) -> Envelope {
        command(
            &self.store,
            id,
            kind,
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a".into()],
        )
    }

    fn claimed(&mut self) {
        let submit = self.submit_command();
        execute(&mut self.store, &submit).unwrap();
        let claim = self.attempt_command("claim", "attempt.claim");
        execute(&mut self.store, &claim).unwrap();
    }

    fn permit(&mut self) -> StartPermit {
        let consume = self.attempt_command("consume", "attempt.consume_start");
        let verified = proof(&self.store, &consume).unwrap();
        assert_eq!(verified.tiny_release_sha256(), Some(RELEASE));
        match self.store.consume_start(verified).unwrap() {
            StartAdmission::Fresh { permit, .. } => permit,
            StartAdmission::Retained(_) => panic!("fresh permit required"),
        }
    }

    fn input_path(&self, role: &str) -> PathBuf {
        self.store.artifacts().root().join(&self.input_hashes[role])
    }

    fn assert_held_unconsumed(&self) {
        assert_eq!(
            self.store.entity("attempt:a").unwrap().unwrap().data["status"],
            json!("dispatching")
        );
        assert_eq!(
            self.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
            json!("100")
        );
        assert!(self.store.receipt("consume").unwrap().is_none());
    }
}

#[test]
fn exact_nested_input_closure_is_owned_and_delivered_through_the_tiny_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let permit = fixture.permit();
    let before = fixture.store.info().unwrap();
    let mut called = 0;
    let result = permit.invoke_tiny(|invocation| {
        called += 1;
        assert_eq!(invocation.request_bytes, fixture.request_bytes);
        assert_eq!(invocation.input_blobs, fixture.input_blobs);
        assert_eq!(invocation.instrument.adapter_release_sha256, RELEASE);
        assert_eq!(invocation.ticket.attempt_id, "a");
        assert_eq!(invocation.ticket.consumption_command_id, "consume");
        assert_eq!(
            invocation.ticket.attempt.data["status"],
            json!("start_consumed")
        );
        for input in &invocation.instrument.inputs {
            assert_eq!(
                sagrada_lab::sha256(&invocation.input_blobs[&input.role]),
                input.artifact_sha256
            );
            assert_eq!(
                invocation.input_blobs[&input.role].len() as u64,
                input.size_bytes
            );
        }
        // This test deliberately performs no numerical operation and must not
        // manufacture a successful model or runtime completion.
        Err(LabError::Invalid(
            "inert fixture stopped before numerical execution".into(),
        ))
    });
    assert!(matches!(result, Err(LabError::Invalid(_))));
    assert_eq!(called, 1);
    assert_eq!(fixture.store.info().unwrap(), before);
    assert_eq!(
        fixture.store.entity("execution:e").unwrap().unwrap().data["ledger"]["status"],
        json!("uncertain")
    );
    fixture.store.verify().unwrap();
}

#[test]
fn named_grant_closure_sizes_and_request_roles_are_checked_before_reservation() {
    for shape in [
        Shape::MissingNamedGrant,
        Shape::WrongNamedGrant,
        Shape::WrongSize,
        Shape::ExtraRequestFile,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::configured(dir.path(), "cpu", shape);
        let before = fixture.store.info().unwrap();
        let budget = fixture.store.entity("budget:b").unwrap();
        let submit = fixture.submit_command();
        assert!(execute(&mut fixture.store, &submit).is_err());
        assert_eq!(fixture.store.info().unwrap(), before);
        assert_eq!(fixture.store.entity("budget:b").unwrap(), budget);
        assert!(fixture.store.entity("execution:e").unwrap().is_none());
        assert!(fixture.store.entity("attempt:a").unwrap().is_none());
        assert!(fixture.store.receipt("submit").unwrap().is_none());
    }
}

#[test]
fn corrupt_or_missing_nested_input_fails_snapshot_verification_before_consumption() {
    for damage in ["missing", "corrupt"] {
        let dir = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(dir.path());
        fixture.claimed();
        let consume = fixture.attempt_command("consume", "attempt.consume_start");
        let snapshot = match fixture.store.execution_admission(&consume).unwrap() {
            ExecutionAdmission::Pending(snapshot) => snapshot,
            ExecutionAdmission::Retained(_) => panic!("fresh snapshot required"),
        };
        let path = fixture.input_path("checkpoint");
        if damage == "missing" {
            std::fs::remove_file(&path).unwrap();
        } else {
            std::fs::write(&path, b"corrupt generated fixture").unwrap();
        }
        let before = fixture.store.info().unwrap();
        assert!(snapshot.verify().is_err(), "{damage}");
        assert_eq!(fixture.store.info().unwrap(), before);
        fixture.assert_held_unconsumed();
        if damage == "missing" {
            assert!(!path.exists());
        } else {
            assert_eq!(std::fs::read(path).unwrap(), b"corrupt generated fixture");
        }
    }
}

#[test]
fn nested_grant_revoked_after_verified_snapshot_blocks_consumption_and_retains_hold() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let consume = fixture.attempt_command("consume", "attempt.consume_start");
    let verified = proof(&fixture.store, &consume).unwrap();
    assert_eq!(verified.tiny_release_sha256(), Some(RELEASE));
    grant(
        &mut fixture.store,
        "revoke-input",
        "input-checkpoint",
        &fixture.input_hashes["checkpoint"],
        false,
    );
    let before = fixture.store.info().unwrap();
    let budget = fixture.store.entity("budget:b").unwrap();
    assert!(matches!(
        fixture.store.consume_start(verified),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(fixture.store.info().unwrap(), before);
    assert_eq!(fixture.store.entity("budget:b").unwrap(), budget);
    fixture.assert_held_unconsumed();
    fixture.store.verify().unwrap();
}

#[test]
fn generic_callback_paths_cannot_enter_a_tiny_adapter_or_clear_its_obligation() {
    for generic_local in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(dir.path());
        fixture.claimed();
        let permit = fixture.permit();
        let before = fixture.store.info().unwrap();
        let mut called = false;
        if generic_local {
            assert!(matches!(
                permit.invoke_local(|_| {
                    called = true;
                    Err(LabError::Invalid("callback must not run".into()))
                }),
                Err(LabError::Invalid(_))
            ));
        } else {
            assert!(matches!(
                permit.invoke(|_| {
                    called = true;
                    Ok(())
                }),
                Err(LabError::Invalid(_))
            ));
        }
        assert!(!called);
        assert_eq!(fixture.store.info().unwrap(), before);
        assert_eq!(
            fixture.store.entity("attempt:a").unwrap().unwrap().data["status"],
            json!("start_consumed")
        );
        assert_eq!(
            fixture.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
            json!("100")
        );
        fixture.store.verify().unwrap();
    }
}

#[test]
fn tiny_profile_cannot_admit_non_cpu_execution_or_consume_a_start() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::configured(dir.path(), "gpu", Shape::Exact);
    let before = fixture.store.info().unwrap();
    let budget = fixture.store.entity("budget:b").unwrap();
    let submit = fixture.submit_command();
    assert!(matches!(
        execute(&mut fixture.store, &submit),
        Err(LabError::Invalid(_))
    ));
    assert_eq!(fixture.store.info().unwrap(), before);
    assert_eq!(fixture.store.entity("budget:b").unwrap(), budget);
    assert!(fixture.store.entity("execution:e").unwrap().is_none());
    assert!(fixture.store.entity("attempt:a").unwrap().is_none());
    assert!(fixture.store.receipt("consume").unwrap().is_none());
}

#[test]
fn required_adapter_result_and_combined_request_input_bound_are_admission_requirements() {
    for shape in [
        Shape::MissingAdapterResult,
        Shape::RequestBeyondAggregateBound,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::configured(dir.path(), "cpu", shape);
        let before = fixture.store.info().unwrap();
        let submit = fixture.submit_command();
        assert!(matches!(
            execute(&mut fixture.store, &submit),
            Err(LabError::Invalid(_))
        ));
        assert_eq!(fixture.store.info().unwrap(), before);
        assert!(fixture.store.entity("execution:e").unwrap().is_none());
        assert!(fixture.store.entity("attempt:a").unwrap().is_none());
        assert!(fixture.store.receipt("submit").unwrap().is_none());
    }
}

// Recovery fixtures below use an explicit inert failed report. They test the
// store's collection-only mechanics; no numerical adapter result is fabricated.
const RECOVERY_ADAPTER_OUTPUT: &[u8] =
    b"Generated inert recovery transport fixture; no numerical execution or model acceptance.\n";
const RECOVERY_MANIFEST_OUTPUT: &[u8] =
    b"Generated inert fixture manifest; intentionally no scientific finding.\n";

fn inert_recovery_report() -> LocalReport {
    LocalReport {
        outcome: LocalOutcome::Failed,
        outputs: vec![
            OwnedOutput {
                slot: "adapter_result".into(),
                bytes: RECOVERY_ADAPTER_OUTPUT.to_vec(),
            },
            OwnedOutput {
                slot: "manifest".into(),
                bytes: RECOVERY_MANIFEST_OUTPUT.to_vec(),
            },
        ],
        diagnostic_code: Some("inert_recovery_fixture_no_numerical_execution".into()),
    }
}

fn consume_without_running(fixture: &mut Fixture) -> (Envelope, Receipt) {
    let consume = fixture.attempt_command("consume", "attempt.consume_start");
    let verified = proof(&fixture.store, &consume).unwrap();
    match fixture.store.consume_start(verified).unwrap() {
        StartAdmission::Fresh { receipt, permit } => {
            // Losing this process-local permit must never enable a new start.
            drop(permit);
            (consume, receipt)
        }
        StartAdmission::Retained(_) => panic!("fresh consumption required"),
    }
}

fn recovery_permit(store: &Store, consume: &Envelope) -> TinyCollectionPermit {
    match store.tiny_recovery_admission(consume).unwrap() {
        TinyRecoveryAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        TinyRecoveryAdmission::Retained(_) => panic!("uncollected recovery required"),
    }
}

fn recovered_completion(
    store: &Store,
    consume: &Envelope,
    request: &[u8],
    inputs: &BTreeMap<String, Vec<u8>>,
) -> (Envelope, LocalCompletion) {
    let permit: TinyCollectionPermit = recovery_permit(store, consume);
    assert_eq!(permit.release_sha256(), RELEASE);
    permit
        .verify_completed(|invocation| {
            assert_eq!(invocation.request_bytes, request);
            assert_eq!(&invocation.input_blobs, inputs);
            assert_eq!(invocation.ticket.consumption_command_id, consume.command_id);
            assert_eq!(invocation.ticket.attempt.data["status"], "start_consumed");
            assert_eq!(invocation.ticket.authority_generation, GENERATION);
            assert_eq!(
                invocation.ticket.execution.data["request_sha256"],
                sagrada_lab::sha256(request)
            );
            Ok(inert_recovery_report())
        })
        .unwrap()
}

fn publish_completion(
    store: &Store,
    collect: &Envelope,
    completion: LocalCompletion,
) -> VerifiedExecutionCommand {
    match store
        .local_collection_admission(collect, completion)
        .unwrap()
    {
        LocalCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
        LocalCollectionAdmission::Retained(_) => panic!("uncommitted collection expected"),
    }
}

fn settle_recovered(store: &mut Store) -> Receipt {
    let settle = command(
        store,
        "settle-recovered",
        "execution.settle_local",
        json!({"execution_id":"e"}),
        &["execution:e".into()],
    );
    execute(store, &settle).unwrap()
}

fn artifact_inventory(store: &Store) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(store.artifacts().root())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            (
                entry.file_name().into_string().unwrap(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect()
}

#[test]
fn collection_only_recovery_requires_the_exact_original_consumption_and_never_rearms_start() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let not_consumed = fixture.attempt_command("consume", "attempt.consume_start");
    let before = fixture.store.info().unwrap();
    assert!(fixture
        .store
        .tiny_recovery_admission(&not_consumed)
        .is_err());
    assert_eq!(fixture.store.info().unwrap(), before);
    fixture.assert_held_unconsumed();

    let (consume, receipt) = consume_without_running(&mut fixture);
    let before = fixture.store.info().unwrap();
    for change in ["new_id", "worker", "attempt", "version", "command_type"] {
        let mut changed = consume.clone();
        match change {
            "new_id" => changed.command_id = "new-consumption-identity".into(),
            "worker" => changed.payload["worker_id"] = json!("different-worker"),
            "attempt" => changed.payload["attempt_id"] = json!("different-attempt"),
            "version" => {
                *changed.preconditions.get_mut("attempt:a").unwrap() += 1;
            }
            "command_type" => changed.command_type = "attempt.claim".into(),
            _ => unreachable!(),
        }
        assert!(
            fixture.store.tiny_recovery_admission(&changed).is_err(),
            "{change}"
        );
        assert_eq!(fixture.store.info().unwrap(), before);
    }
    let permit: TinyCollectionPermit = recovery_permit(&fixture.store, &consume);
    assert_eq!(permit.release_sha256(), RELEASE);
    let mut inspections = 0;
    assert!(permit
        .verify_completed(|invocation| {
            inspections += 1;
            assert_eq!(invocation.ticket.consumption_sequence, receipt.sequence);
            assert_eq!(invocation.input_blobs, fixture.input_blobs);
            Err(LabError::Conflict(
                "inert fixture has no terminal result".into(),
            ))
        })
        .is_err());
    assert_eq!(inspections, 1);
    assert_eq!(fixture.store.info().unwrap(), before);
    match fixture.store.execution_admission(&consume).unwrap() {
        ExecutionAdmission::Retained(retained) => assert_eq!(retained, receipt),
        ExecutionAdmission::Pending(_) => panic!("recovery must not prepare another start"),
    }
    let new_start = fixture.attempt_command("fresh-start-after-recovery", "attempt.consume_start");
    assert!(fixture.store.execution_admission(&new_start).is_err());
    assert_eq!(
        fixture.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "start_consumed"
    );
    assert_eq!(
        fixture.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "100"
    );
    fixture.store.verify().unwrap();
}

#[test]
fn paused_and_revoked_inputs_allow_collection_of_an_already_consumed_tiny_obligation() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let (consume, receipt) = consume_without_running(&mut fixture);
    ordinary(
        &mut fixture.store,
        "pause-after-consume",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    grant(
        &mut fixture.store,
        "revoke-request-after-consume",
        "request",
        &fixture.request,
        false,
    );
    grant(
        &mut fixture.store,
        "revoke-input-after-consume",
        "input-checkpoint",
        &fixture.input_hashes["checkpoint"],
        false,
    );
    let before = fixture.store.info().unwrap();
    let (collect, completion) = recovered_completion(
        &fixture.store,
        &consume,
        &fixture.request_bytes,
        &fixture.input_blobs,
    );
    assert_eq!(collect, collection_command(&consume, &receipt).unwrap());
    assert_eq!(fixture.store.info().unwrap(), before);
    let proof = publish_completion(&fixture.store, &collect, completion);
    let collected = fixture.store.execute_execution(proof).unwrap();
    assert_eq!(collected.outcome["model_acceptance"], false);
    assert_eq!(collected.outcome["scientific_claim"], false);
    assert_eq!(
        fixture.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "failed"
    );
    assert_eq!(
        fixture.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "100"
    );
    settle_recovered(&mut fixture.store);
    assert_eq!(
        fixture.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "0"
    );
    assert_eq!(
        fixture.store.entity("lab:control").unwrap().unwrap().data["paused"],
        true
    );
    assert_eq!(
        fixture
            .store
            .entity("scientific_grant:input-checkpoint")
            .unwrap()
            .unwrap()
            .data["active"],
        false
    );
    assert_eq!(
        fixture
            .store
            .entity("scientific_grant:request")
            .unwrap()
            .unwrap()
            .data["active"],
        false
    );
    assert_eq!(
        fixture.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
        Value::Null
    );
    assert_eq!(
        fixture.store.entity("execution:e").unwrap().unwrap().data["ledger"]["accepted_result_id"],
        Value::Null
    );
    fixture.store.verify().unwrap();
}

#[test]
fn competing_recovery_collectors_commit_one_exact_collection_and_return_retained_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let (consume, _) = consume_without_running(&mut fixture);
    // Both genuine collection-only capabilities are captured before either
    // collector commits. Neither capability can create a StartPermit.
    let first = recovery_permit(&fixture.store, &consume);
    let second = recovery_permit(&fixture.store, &consume);
    let (first_command, first_completion) = first
        .verify_completed(|_| Ok(inert_recovery_report()))
        .unwrap();
    let (second_command, second_completion) = second
        .verify_completed(|_| Ok(inert_recovery_report()))
        .unwrap();
    assert_eq!(first_command, second_command);
    let p1 = publish_completion(&fixture.store, &first_command, first_completion);
    let p2 = publish_completion(&fixture.store, &second_command, second_completion);
    let first_receipt = fixture.store.execute_execution(p1).unwrap();
    let committed = fixture.store.info().unwrap();
    let inventory = artifact_inventory(&fixture.store);
    let second_receipt = fixture.store.execute_execution(p2).unwrap();
    assert_eq!(
        serde_json::to_vec(&first_receipt).unwrap(),
        serde_json::to_vec(&second_receipt).unwrap()
    );
    assert_eq!(fixture.store.info().unwrap(), committed);
    assert_eq!(artifact_inventory(&fixture.store), inventory);
    match fixture.store.tiny_recovery_admission(&consume).unwrap() {
        TinyRecoveryAdmission::Retained(retained) => assert_eq!(retained, first_receipt),
        TinyRecoveryAdmission::Pending(_) => {
            panic!("completed collection must not reconstruct another permit")
        }
    }
    let collection_id = first_command.payload["collection_id"].as_str().unwrap();
    assert_eq!(
        fixture.store.entity("attempt:a").unwrap().unwrap().data["collection_id"],
        collection_id
    );
    assert_eq!(
        fixture.store.entity("execution:e").unwrap().unwrap().data["first_collection_id"],
        collection_id
    );
    settle_recovered(&mut fixture.store);
    fixture.store.verify().unwrap();
}

#[test]
fn published_but_uncommitted_tiny_collection_reopens_and_commits_without_reexecution() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let (consume, _) = consume_without_running(&mut fixture);
    let request = fixture.request_bytes.clone();
    let inputs = fixture.input_blobs.clone();
    let (collect, completion) = recovered_completion(&fixture.store, &consume, &request, &inputs);
    let before = fixture.store.info().unwrap();
    let original_objects = artifact_inventory(&fixture.store);
    // Actually publish every output and the completion receipt, then lose the
    // uncommitted proof and close the Store at this specific failure boundary.
    let uncommitted = publish_completion(&fixture.store, &collect, completion);
    assert_eq!(fixture.store.info().unwrap(), before);
    assert!(fixture
        .store
        .receipt(&collect.command_id)
        .unwrap()
        .is_none());
    assert_eq!(
        fixture
            .store
            .artifacts()
            .read(&sagrada_lab::sha256(RECOVERY_ADAPTER_OUTPUT))
            .unwrap(),
        RECOVERY_ADAPTER_OUTPUT
    );
    assert_eq!(
        fixture
            .store
            .artifacts()
            .read(&sagrada_lab::sha256(RECOVERY_MANIFEST_OUTPUT))
            .unwrap(),
        RECOVERY_MANIFEST_OUTPUT
    );
    let published_objects = artifact_inventory(&fixture.store);
    assert_eq!(published_objects.len(), original_objects.len() + 3);
    drop(uncommitted);
    drop(fixture);

    let mut store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(store.info().unwrap(), before);
    assert_eq!(artifact_inventory(&store), published_objects);
    assert_eq!(
        store.entity("attempt:a").unwrap().unwrap().data["status"],
        "start_consumed"
    );
    assert_eq!(
        store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "100"
    );
    let (recovered_command, completion) = recovered_completion(&store, &consume, &request, &inputs);
    assert_eq!(recovered_command, collect);
    let verified = publish_completion(&store, &recovered_command, completion);
    assert_eq!(artifact_inventory(&store), published_objects);
    let receipt = store.execute_execution(verified).unwrap();
    let after = store.info().unwrap();
    assert_eq!(after.sequence, before.sequence + 1);
    match store.tiny_recovery_admission(&consume).unwrap() {
        TinyRecoveryAdmission::Retained(retained) => assert_eq!(retained, receipt),
        TinyRecoveryAdmission::Pending(_) => panic!("restart collection must commit once"),
    }
    assert_eq!(store.info().unwrap(), after);
    settle_recovered(&mut store);
    assert_eq!(
        store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "0"
    );
    store.verify().unwrap();
    drop(store);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(
        store.receipt(&collect.command_id).unwrap().unwrap(),
        receipt
    );
    assert_eq!(artifact_inventory(&store), published_objects);
}

#[test]
fn recovery_policy_selector_cannot_grant_unscoped_or_paid_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let (consume, _) = consume_without_running(&mut fixture);
    let (collect, completion) = recovery_permit(&fixture.store, &consume)
        .verify_completed(|_| Ok(LocalReport {
            outcome: LocalOutcome::Refused, outputs: vec![],
            diagnostic_code: Some("worker_refused".into()),
        })).unwrap();
    let verified = publish_completion(&fixture.store, &collect, completion);
    fixture.store.execute_execution(verified).unwrap();
    settle_recovered(&mut fixture.store);
    let head = fixture.store.info().unwrap();
    let mut cmd = command(&fixture.store, "recover-scoped", "execution.recover",
        json!({"execution_id":"e","attempt_id":"a2","reason":"Qualified successor",
               "additional_reservation_nano_usd":0,"local_tiny_policy_sha256": PLAN}), &[]);
    let err = execute(&mut fixture.store, &cmd).unwrap_err();
    assert!(err.to_string().contains("explicit local Tiny recovery requires"), "{err}");
    cmd.payload["additional_reservation_nano_usd"] = json!(1);
    assert!(lab_core::execution::request(&cmd).unwrap_err().to_string().contains("zero additional reservation"));
    cmd.payload.as_object_mut().unwrap().remove("local_tiny_policy_sha256");
    assert!(lab_core::execution::request(&cmd).is_ok());
    assert_eq!(head, fixture.store.info().unwrap());
    assert!(fixture.store.entity("attempt:a2").unwrap().is_none());
}

#[test]
fn explicit_worker_refusal_collects_once_without_a_scientific_result() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let (consume, start) = consume_without_running(&mut fixture);
    let (collect, completion) = recovery_permit(&fixture.store, &consume)
        .verify_completed(|invocation| {
            assert_eq!(invocation.ticket.consumption_command_id, consume.command_id);
            // Simulate an affirmative worker report at the trusted adapter boundary.
            Ok(LocalReport {
                outcome: LocalOutcome::Refused,
                outputs: vec![],
                diagnostic_code: Some("fixture_worker_capacity_refusal".into()),
            })
        })
        .unwrap();
    assert_eq!(collect, collection_command(&consume, &start).unwrap());
    let proof = publish_completion(&fixture.store, &collect, completion);
    let receipt = fixture.store.execute_execution(proof).unwrap();
    assert_eq!(receipt.outcome["scientific_claim"], false);
    assert_eq!(receipt.outcome["model_acceptance"], false);
    assert_eq!(fixture.store.entity("attempt:a").unwrap().unwrap().data["status"], "refused");
    assert_eq!(fixture.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"], "100");
    match fixture.store.tiny_recovery_admission(&consume).unwrap() {
        TinyRecoveryAdmission::Retained(previous) => assert_eq!(previous, receipt),
        TinyRecoveryAdmission::Pending(_) => panic!("refusal was already collected"),
    }
    settle_recovered(&mut fixture.store);
    assert_eq!(fixture.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"], "0");
    fixture.store.verify().unwrap();
}

#[test]
fn supervised_no_start_is_attempt_bound_and_replays_as_a_distinct_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path());
    fixture.claimed();
    let (consume, start) = consume_without_running(&mut fixture);
    let decision = lab_store::local::SupervisedNoStart {
        authority_generation: GENERATION.into(),
        attempt_id: "a".into(),
        consumption_request_sha256: start.request_hash.clone(),
        decision_sha256: sagrada_lab::sha256(b"fixture decision"),
        evidence_manifest_sha256: sagrada_lab::sha256(b"fixture private evidence manifest"),
        verifier_release_sha256: sagrada_lab::sha256(b"fixture verifier"),
    };
    let mut wrong = decision.clone();
    wrong.consumption_request_sha256 = sagrada_lab::sha256(b"another consumed start");
    let (collect, completion) = recovery_permit(&fixture.store, &consume)
        .verify_supervised_no_start(|_| Ok(wrong)).unwrap();
    assert!(fixture.store.local_collection_admission(&collect, completion).is_err());
    assert!(fixture.store.receipt(&collect.command_id).unwrap().is_none());
    assert!(fixture.store.tiny_recovery_by_start(&consume.command_id, start.sequence + 1, &start.request_hash).is_err());
    assert!(fixture.store.tiny_recovery_by_start(&consume.command_id, start.sequence, &"0".repeat(64)).is_err());
    let TinyRecoveryAdmission::Pending(snapshot) = fixture.store
        .tiny_recovery_by_start(&consume.command_id, start.sequence, &start.request_hash).unwrap()
        else { panic!("expected pending collection"); };
    let (collect, completion) = snapshot.verify().unwrap()
        .verify_supervised_no_start(|_| Ok(decision.clone())).unwrap();
    let proof = publish_completion(&fixture.store, &collect, completion);
    let receipt = fixture.store.execute_execution(proof).unwrap();
    assert_eq!(receipt.outcome["scientific_claim"], false);
    let row = fixture.store.entity(&format!("local_collection:{}", collect.command_id))
        .unwrap().unwrap();
    let hash = row.data["binding"]["receipt_sha256"].as_str().unwrap();
    let body: Value = serde_json::from_slice(&fixture.store.artifacts().read(hash).unwrap()).unwrap();
    assert_eq!(body["schema_version"], 2);
    assert_eq!(body["supervised_no_start"]["decision_sha256"], decision.decision_sha256);
    assert_eq!(body["outputs"], json!([]));
    assert_eq!(body["outcome"], "refused");
    settle_recovered(&mut fixture.store);
    fixture.store.verify().unwrap();
}

#[test]
fn incomplete_reconciliation_keeps_the_consumed_hold_without_a_collection_record() {
    for outcome in ["missing_terminal", "incomplete_outputs"] {
        let dir = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(dir.path());
        fixture.claimed();
        let (consume, receipt) = consume_without_running(&mut fixture);
        let before = fixture.store.info().unwrap();
        let inventory = artifact_inventory(&fixture.store);
        let permit = recovery_permit(&fixture.store, &consume);
        let result = permit.verify_completed(|_| {
            if outcome == "missing_terminal" {
                Err(LabError::Conflict(
                    "generated fixture terminal result unavailable".into(),
                ))
            } else {
                // A purported success lacking required artifacts is rejected;
                // it cannot be downgraded silently into a collected result.
                Ok(LocalReport {
                    outcome: LocalOutcome::Completed,
                    outputs: vec![],
                    diagnostic_code: None,
                })
            }
        });
        assert!(result.is_err());
        assert_eq!(fixture.store.info().unwrap(), before);
        assert_eq!(artifact_inventory(&fixture.store), inventory);
        let collect = collection_command(&consume, &receipt).unwrap();
        assert!(fixture
            .store
            .receipt(&collect.command_id)
            .unwrap()
            .is_none());
        assert_eq!(
            fixture.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "start_consumed"
        );
        assert_eq!(
            fixture.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
            "100"
        );
        assert_eq!(
            fixture.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
            "a"
        );
        fixture.store.verify().unwrap();
    }
}

// A generated external-root initialization fixture preserves the historical
// permit custody tests. Checkpoint-based permits now require accepted lineage.
fn root_permit_fixture(path: &Path) -> Fixture {
    let mut f = Fixture::new(path);
    let manifest = f
        .store
        .artifacts()
        .put(b"generated external-root manifest; not a qualified tensor source")
        .unwrap();
    let instrument = retain_json(
        &f.store,
        &json!({"schema_version":1,"profile":"tiny_revision_cpu_v1","adapter_release_sha256":RELEASE,"timeout_seconds":30,
        "inputs":[
            {"role":"training_data","artifact_sha256":f.input_hashes["training_data"],"size_bytes":f.input_blobs["training_data"].len(),"grant_id":"input-training"},
            {"role":"parent_checkpoint","artifact_sha256":f.input_hashes["checkpoint"],"size_bytes":f.input_blobs["checkpoint"].len(),"grant_id":"input-checkpoint"},
            {"role":"parent_manifest","artifact_sha256":manifest.sha256,"size_bytes":manifest.bytes,"grant_id":"root-manifest"}],
        "outputs":[{"slot":"adapter_result","maximum_bytes":8192,"required_on_success":true},{"slot":"manifest","maximum_bytes":8192,"required_on_success":true}]}),
    );
    let request = retain_json(
        &f.store,
        &json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"initialize",
        "files":[{"name":"training_data","path":"training_data.artifact","sha":f.input_hashes["training_data"]},
            {"name":"parent_checkpoint","path":"parent_checkpoint.artifact","sha":f.input_hashes["checkpoint"]},
            {"name":"parent_manifest","path":"parent_manifest.artifact","sha":manifest.sha256}],
        "parameters":{"training_identity":PLAN,"arm":"residual","plan_digest":PLAN,"intervention_id":"root-intervention","parent_model_id":"external-root","updates":0}}),
    );
    for (id, hash) in [
        ("root-manifest", manifest.sha256),
        ("root-instrument", instrument.clone()),
        ("root-request", request.clone()),
    ] {
        grant(&mut f.store, &format!("grant-{id}"), id, &hash, true);
    }
    f.grant_ids = vec![
        "spec".into(),
        "root-manifest".into(),
        "root-instrument".into(),
        "root-request".into(),
        "input-training".into(),
        "input-checkpoint".into(),
    ];
    let scope = retain_json(
        &f.store,
        &json!({"schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b","entries":[{
        "specification_sha256":f.spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","maximum_reservation_nano_usd":100,"grant_ids":f.grant_ids}]}),
    );
    let mut keys = vec![
        "execution_scope:permit-scope".into(),
        "investigation:i".into(),
        "budget:b".into(),
    ];
    keys.extend(
        f.grant_ids
            .iter()
            .map(|id| format!("scientific_grant:{id}")),
    );
    let cmd = command(
        &f.store,
        "root-scope",
        "execution.scope_admit",
        json!({"scope_id":"permit-scope","investigation_id":"i","scope_sha256":scope}),
        &keys,
    );
    execute(&mut f.store, &cmd).unwrap();
    f
}

// The same opaque input fixture checks permit custody and transactional races.
// It does not establish checkpoint validity or numerical learning.
fn experiment_permit_command(f: &Fixture, id: &str, hypothesis: &str, slots: &[&str]) -> Envelope {
    let mut keys = vec![
        "experiment_permit:permit".into(),
        "execution_scope:permit-scope".into(),
        "investigation:i".into(),
    ];
    keys.extend(
        f.grant_ids
            .iter()
            .map(|id| format!("scientific_grant:{id}")),
    );
    command(
        &f.store,
        id,
        "experiment.permit_admit",
        json!({
            "permit_id":"permit","scope_id":"permit-scope","specification_sha256":f.spec,
            "hypothesis_grant_id":hypothesis,"intervention_grant_id":"spec",
            "evidence_grant_ids":[],"output_slots":slots
        }),
        &keys,
    )
}
fn experiment_proof(
    store: &Store,
    cmd: &Envelope,
) -> Result<lab_store::experiments::VerifiedExperimentCommand, LabError> {
    match store.experiment_admission(cmd)? {
        lab_store::experiments::ExperimentAdmission::Pending(snapshot) => snapshot.verify(),
        lab_store::experiments::ExperimentAdmission::Retained(_) => {
            panic!("fresh experiment proof required")
        }
    }
}
#[test]
fn permit_admission_classifies_checkpoint_before_any_execution_and_does_not_reserve() {
    let root = tempfile::tempdir().unwrap();
    let mut f = root_permit_fixture(root.path());
    let before = f.store.entity("budget:b").unwrap().unwrap();
    let cmd = experiment_permit_command(&f, "permit-admit", "spec", &["manifest"]);
    let proof = experiment_proof(&f.store, &cmd).unwrap();
    let receipt = f.store.execute_experiment(proof).unwrap();
    assert_eq!(f.store.entity("budget:b").unwrap().unwrap(), before);
    assert!(f.store.entity("experiment_permit:permit").unwrap().unwrap().data.get("replication_of").is_none());
    assert!(f.store.entity("execution:e").unwrap().is_none());
    assert!(f
        .store
        .entity(&format!(
            "provider_restricted_artifact:{}",
            f.input_hashes["checkpoint"]
        ))
        .unwrap()
        .is_some());
    assert_eq!(
        f.store
            .artifacts()
            .read(&f.input_hashes["checkpoint"])
            .unwrap(),
        f.input_blobs["checkpoint"]
    );
    match f.store.experiment_admission(&cmd).unwrap() {
        lab_store::experiments::ExperimentAdmission::Retained(r) => assert_eq!(r, receipt),
        _ => panic!("identical permit command must retain receipt"),
    }
    let mut changed = cmd.clone();
    changed.payload["output_slots"] = json!(["training"]);
    assert!(f.store.experiment_admission(&changed).is_err());
    let db = root.path().join("lab.db");
    drop(f);
    let reopened = Store::open(&db, GENERATION).unwrap();
    assert_eq!(reopened.receipt("permit-admit").unwrap(), Some(receipt));
}
#[test]
fn permit_snapshot_cannot_commit_after_exact_input_grant_is_revoked() {
    let root = tempfile::tempdir().unwrap();
    let mut f = root_permit_fixture(root.path());
    let cmd = experiment_permit_command(&f, "permit-admit", "spec", &["manifest"]);
    let proof = experiment_proof(&f.store, &cmd).unwrap();
    let checkpoint = f.input_hashes["checkpoint"].clone();
    grant(
        &mut f.store,
        "revoke-input",
        "input-checkpoint",
        &checkpoint,
        false,
    );
    let before = f.store.info().unwrap();
    assert!(f.store.execute_experiment(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f
        .store
        .entity("experiment_permit:permit")
        .unwrap()
        .is_none());
    assert!(f
        .store
        .entity(&format!("provider_restricted_artifact:{checkpoint}"))
        .unwrap()
        .is_none());
}

#[test]
fn replication_permit_rejects_changed_numerical_bindings_under_the_same_specification() {
    let root = tempfile::tempdir().unwrap();
    let mut f = root_permit_fixture(root.path());
    // The legacy scope and permit-scope use the same specification but different numerical inputs.
    let mut submit = f.submit_command();
    for id in ["instrument", "request"] {
        let key = format!("scientific_grant:{id}");
        submit.preconditions.insert(key.clone(), f.store.entity(&key).unwrap().unwrap().version);
    }
    execute(&mut f.store, &submit).unwrap();
    let semantic = lab_core::execution::semantic_sha256("i", &f.spec).unwrap();
    let mut permit = experiment_permit_command(&f, "replication-permit", "spec", &["manifest"]);
    permit.payload["replication_of"] = json!("e");
    permit.preconditions.insert("execution:e".into(), 1);
    permit.preconditions.insert(format!("execution_spec:{semantic}"), 1);
    let before = f.store.info().unwrap();
    assert!(matches!(experiment_proof(&f.store, &permit), Err(LabError::Conflict(reason))
        if reason.contains("differs from the original numerical execution")));
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.entity("experiment_permit:permit").unwrap().is_none());
}
#[test]
fn permit_public_dependencies_cannot_alias_the_checkpoint_it_newly_classifies() {
    let root = tempfile::tempdir().unwrap();
    let mut f = root_permit_fixture(root.path());
    let before = f.store.info().unwrap();
    let cmd = experiment_permit_command(&f, "permit-admit", "input-checkpoint", &["manifest"]);
    let proof = experiment_proof(&f.store, &cmd).unwrap();
    assert!(f.store.execute_experiment(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f
        .store
        .entity("experiment_permit:permit")
        .unwrap()
        .is_none());
}
#[test]
fn permit_output_policy_cannot_disclose_adapter_payload_or_checkpoint_slots() {
    for slot in ["adapter_result", "checkpoint_2"] {
        let root = tempfile::tempdir().unwrap();
        let f = root_permit_fixture(root.path());
        let before = f.store.info().unwrap();
        let cmd = experiment_permit_command(&f, "permit-admit", "spec", &[slot]);
        assert!(experiment_proof(&f.store, &cmd).is_err());
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f
            .store
            .entity("experiment_permit:permit")
            .unwrap()
            .is_none());
    }
}
#[test]
fn permit_verification_cannot_commit_to_another_store_with_matching_generated_ids() {
    let one = tempfile::tempdir().unwrap();
    let two = tempfile::tempdir().unwrap();
    let a = root_permit_fixture(one.path());
    let mut b = root_permit_fixture(two.path());
    let cmd = experiment_permit_command(&a, "permit-admit", "spec", &["manifest"]);
    let proof = experiment_proof(&a.store, &cmd).unwrap();
    let before = b.store.info().unwrap();
    assert!(b.store.execute_experiment(proof).is_err());
    assert_eq!(b.store.info().unwrap(), before);
}

#[test]
fn checkpoint_based_new_permit_requires_accepted_source_binding() {
    let root = tempfile::tempdir().unwrap();
    let f = Fixture::new(root.path());
    let mut cmd = experiment_permit_command(&f, "unbound-permit", "spec", &["manifest"]);
    cmd.payload["scope_id"] = json!("scope");
    cmd.preconditions.remove("execution_scope:permit-scope");
    cmd.preconditions.insert("execution_scope:scope".into(), 1);
    let before = f.store.info().unwrap();
    assert!(experiment_proof(&f.store, &cmd).is_err());
    assert_eq!(f.store.info().unwrap(), before);
}
