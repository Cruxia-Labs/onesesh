use lab_core::{execution::LocalOutcome, models, Envelope, LabError};
use lab_store::{
    execution::{ExecutionAdmission, StartAdmission, StartPermit, StartTicket},
    local::{LocalCollectionAdmission, LocalReport, OwnedOutput},
    models::{ModelAdmission, VerifiedModelCommand},
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

const GENERATION: &str = "model-acceptance-inert-tests";
const PLAN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RELEASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NUMERICAL: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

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
                    store.entity(key).unwrap().map_or(0, |e| e.version),
                )
            })
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let keys = keys.iter().map(|key| (*key).into()).collect::<Vec<_>>();
    store
        .execute(&command(store, id, kind, payload, &keys))
        .unwrap();
}
fn execute(store: &mut Store, cmd: &Envelope) -> Result<Receipt, LabError> {
    match store.execution_admission(cmd)? {
        ExecutionAdmission::Pending(snapshot) => store.execute_execution(snapshot.verify()?),
        ExecutionAdmission::Retained(receipt) => Ok(receipt),
    }
}
fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}
fn retain(store: &Store, value: &Value) -> String {
    store
        .artifacts()
        .put(&lab_core::canonical_record_bytes(value).unwrap())
        .unwrap()
        .sha256
}
fn grant(store: &mut Store, id: &str, grant_id: &str, hash: &str, active: bool) {
    let cmd = command(
        store,
        id,
        "science.grant",
        json!({"grant_id":grant_id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[format!("scientific_grant:{grant_id}")],
    );
    let proof = match store.scientific_admission(&cmd).unwrap() {
        ScientificAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        _ => panic!("fresh grant expected"),
    };
    store.execute_scientific(proof).unwrap();
}

struct Fixture {
    store: Store,
    request: String,
    binding: Value,
    input_hashes: BTreeMap<String, String>,
    grants: Vec<(String, String)>,
    tiny: bool,
}
impl Fixture {
    fn new(root: &Path, tiny: bool) -> Self {
        Self::with_training_digest(root, tiny, NUMERICAL)
    }
    fn with_training_digest(root: &Path, tiny: bool, training_digest: &str) -> Self {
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
            json!({"session_id":"s","investigation_id":"i","question":"Inert acceptance custody and race fixture"}),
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
        let input_blobs = BTreeMap::from([
            (
                "training_data".to_string(),
                b"inert training bytes; not a dataset".to_vec(),
            ),
            (
                "checkpoint".to_string(),
                b"inert source bytes; not a tensor archive".to_vec(),
            ),
        ]);
        let input_hashes: BTreeMap<_, _> = input_blobs
            .iter()
            .map(|(role, data)| (role.clone(), store.artifacts().put(data).unwrap().sha256))
            .collect();
        let binding = json!({"schema_version":1,"backend":"tiny_revision_v1","plan_digest":NUMERICAL,
            "intervention_id":"inert-intervention","parent_model_id":"inert-parent-label",
            "parent_checkpoint_sha256":input_hashes["checkpoint"],"parent_tensor_digest":NUMERICAL,
            "arm":"residual","layout_digest":NUMERICAL,"frozen_representation_digest":NUMERICAL,
            "runtime_digest":NUMERICAL,"training_data_digest":training_digest,"sampler_start_cursor":0,
            "batch_size":64,"optimizer_policy":"continue","max_updates":4096,"learning_rate":0.001,"optimizer":{"type":"Adam","lr":0.001}});
        let request = store.artifacts().put(&bytes(&json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train",
            "files":[{"name":"training_data","path":"training_data.artifact","sha":input_hashes["training_data"]},
                {"name":"checkpoint","path":"checkpoint.artifact","sha":input_hashes["checkpoint"]}],
            "parameters":{"training_identity":training_digest,"updates":2,"expected_binding":binding}}))).unwrap().sha256;
        let slots = [
            "checkpoint_2",
            "load_receipt_2",
            "binding",
            "training",
            "manifest",
            "local_checker",
            "adapter_result",
        ];
        let outputs: Vec<_> = slots
            .iter()
            .map(|slot| json!({"slot":slot,"maximum_bytes":32768,"required_on_success":true}))
            .collect();
        let instrument_document = if tiny {
            json!({"schema_version":1,"profile":"tiny_revision_cpu_v1","adapter_release_sha256":RELEASE,"timeout_seconds":30,
                "inputs":[{"role":"training_data","artifact_sha256":input_hashes["training_data"],"size_bytes":input_blobs["training_data"].len(),"grant_id":"input-training"},
                    {"role":"checkpoint","artifact_sha256":input_hashes["checkpoint"],"size_bytes":input_blobs["checkpoint"].len(),"grant_id":"input-checkpoint"}],"outputs":outputs})
        } else {
            json!({"schema_version":1,"profile":"local_owned_outputs_v1","outputs":outputs})
        };
        let instrument = retain(&store, &instrument_document);
        let spec = store
            .artifacts()
            .put(b"Generated structural acceptance fixture; no numerical claim.")
            .unwrap()
            .sha256;
        let grants: Vec<(String, String)> = vec![
            ("spec".into(), spec.clone()),
            ("instrument".into(), instrument.clone()),
            ("request".into(), request.clone()),
            (
                "input-training".into(),
                input_hashes["training_data"].clone(),
            ),
            (
                "input-checkpoint".into(),
                input_hashes["checkpoint"].clone(),
            ),
        ];
        for (id, hash) in &grants {
            grant(&mut store, &format!("grant-{id}"), id, hash, true);
        }
        let approval = retain(
            &store,
            &json!({"schema_version":1,"budget_id":"b","ceiling_nano_usd":1000,"released_nano_usd":1000}),
        );
        let install = command(
            &store,
            "install",
            "authority.install",
            json!({"budget_id":"b","approval_sha256":approval}),
            &["budget:b".into()],
        );
        execute(&mut store, &install).unwrap();
        let grant_ids = grants.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>();
        let scope = retain(
            &store,
            &json!({"schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b",
            "entries":[{"specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","maximum_reservation_nano_usd":100,"grant_ids":grant_ids}]}),
        );
        let grant_keys = grants
            .iter()
            .map(|(id, _)| format!("scientific_grant:{id}"))
            .collect::<Vec<_>>();
        let mut keys = vec![
            "execution_scope:scope".into(),
            "investigation:i".into(),
            "budget:b".into(),
        ];
        keys.extend(grant_keys.clone());
        let cmd = command(
            &store,
            "scope",
            "execution.scope_admit",
            json!({"scope_id":"scope","investigation_id":"i","scope_sha256":scope}),
            &keys,
        );
        execute(&mut store, &cmd).unwrap();
        let mut keys = vec![
            "execution_scope:scope".into(),
            "budget:b".into(),
            "execution:e".into(),
            "attempt:a".into(),
        ];
        keys.extend(grant_keys);
        let cmd = command(
            &store,
            "submit",
            "execution.submit",
            json!({"execution_id":"e","attempt_id":"a","scope_id":"scope",
            "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","reservation_nano_usd":100,"replication_of":null}),
            &keys,
        );
        execute(&mut store, &cmd).unwrap();
        Self {
            store,
            request,
            binding,
            input_hashes,
            grants,
            tiny,
        }
    }
    fn start(&mut self) -> StartPermit {
        let claim = command(
            &self.store,
            "claim",
            "attempt.claim",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a".into()],
        );
        execute(&mut self.store, &claim).unwrap();
        let consume = command(
            &self.store,
            "consume",
            "attempt.consume_start",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a".into()],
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
    fn collected(&mut self) {
        let permit = self.start();
        let report =
            |ticket| inert_report(ticket, &self.request, &self.binding, &self.input_hashes);
        let completion = if self.tiny {
            permit.invoke_tiny(|i| Ok(report(i.ticket))).unwrap()
        } else {
            permit.invoke_local(|i| Ok(report(i.ticket))).unwrap()
        };
        let cmd = command(
            &self.store,
            "collect",
            "attempt.collect_local",
            json!({"attempt_id":"a","collection_id":"c"}),
            &["attempt:a".into(), "local_collection:c".into()],
        );
        let proof = match self
            .store
            .local_collection_admission(&cmd, completion)
            .unwrap()
        {
            LocalCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
            _ => panic!("fresh collection expected"),
        };
        self.store.execute_execution(proof).unwrap();
    }
    fn model_command(&self) -> Envelope {
        let mut keys = vec![
            "accepted_model:m".into(),
            models::source_key("c", "checkpoint_2"),
            "local_collection:c".into(),
            "execution:e".into(),
            "attempt:a".into(),
        ];
        keys.extend(
            self.grants
                .iter()
                .map(|(id, _)| format!("scientific_grant:{id}")),
        );
        command(
            &self.store,
            "accept",
            "model.accept_tiny",
            json!({"model_id":"m","collection_id":"c","checkpoint_slot":"checkpoint_2"}),
            &keys,
        )
    }
    fn model_proof(&self) -> Result<VerifiedModelCommand, LabError> {
        match self.store.model_admission(&self.model_command())? {
            ModelAdmission::Pending(snapshot) => snapshot.verify(),
            _ => panic!("fresh model expected"),
        }
    }
    fn checkpoint_hash(&self) -> String {
        let collection = self.store.entity("local_collection:c").unwrap().unwrap();
        collection.data["binding"]["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["slot"] == "checkpoint_2")
            .unwrap()["artifact_sha256"]
            .as_str()
            .unwrap()
            .into()
    }
}

/// The Store trusts its in-process adapter callback. This intentionally inert
/// implementation exercises that trust boundary, not the numerical checker.
fn inert_report(
    ticket: StartTicket,
    request: &str,
    binding: &Value,
    inputs: &BTreeMap<String, String>,
) -> LocalReport {
    let checkpoint = b"inert checkpoint bytes; deliberately not a tensor archive".to_vec();
    let mut artifacts = BTreeMap::from([
        ("checkpoint_2".to_string(), checkpoint.clone()),
        (
            "load_receipt_2".to_string(),
            bytes(
                &json!({"schema_version":1,"verified":true,"backend":"tiny_revision_v1","tensor_digest":NUMERICAL,"runtime_digest":NUMERICAL,"payload_sha256":sagrada_lab::sha256(&checkpoint)}),
            ),
        ),
        ("binding".to_string(), bytes(binding)),
        (
            "training".to_string(),
            bytes(&json!({"completed_updates":2,"sampler_cursor":128,"updates_in_request":2})),
        ),
    ]);
    let metadata = |name: &str, data: &[u8]| json!({"name":name,"sha256":sagrada_lab::sha256(data),"size_bytes":data.len(),"media_type":"application/octet-stream","visibility":"model"});
    let manifest_rows = artifacts
        .iter()
        .map(|(name, data)| {
            let mut row = metadata(name, data);
            row["path"] = json!(format!("{name}.artifact"));
            row
        })
        .collect::<Vec<_>>();
    let worker_hashes = artifacts
        .iter()
        .map(|(name, data)| (name.clone(), sagrada_lab::sha256(data)))
        .collect::<BTreeMap<_, _>>();
    let manifest = bytes(
        &json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train","complete":true,"error":null,
        "request_sha256":request,"outputs":manifest_rows,"summary":{"binding_digest":sagrada_lab::sha256(&artifacts["binding"]),
        "runtime_digest":NUMERICAL,"optimizer_policy":"continue","completed_updates":2,"checkpoint_name":"checkpoint_2",
        "sampler_cursor":128,"updates_in_request":2,"model_tensor_digest":NUMERICAL}}),
    );
    let manifest_hash = sagrada_lab::sha256(&manifest);
    artifacts.insert("manifest".into(), manifest);
    artifacts.insert("local_checker".into(), bytes(&json!({"schema_version":1,"kind":"tiny_local_structure_v1","request_sha256":request,
        "manifest_sha256":manifest_hash,"input_sha256":inputs,"output_sha256":worker_hashes,"structural_load_verified":true,
        "evaluation_binding_verified":false,"model_accepted":false,"scientific_validity_established":false})));
    let rows = artifacts
        .iter()
        .map(|(name, data)| metadata(name, data))
        .collect::<Vec<_>>();
    artifacts.insert("adapter_result".into(), bytes(&json!({"schema_version":1,"kind":"tiny_adapter_result_v1",
        "execution_binding":{"schema_version":1,"authority_generation":ticket.authority_generation,"execution_id":"e","attempt_id":ticket.attempt_id,
            "worker_id":ticket.worker_id,"consumption_command_id":ticket.consumption_command_id,"consumption_sequence":ticket.consumption_sequence},
        "original_result_sha256":NUMERICAL,"request_sha256":request,"release_sha256":RELEASE,"manifest_sha256":manifest_hash,"outcome":"completed",
        "diagnostic_code":"inert_structural_fixture","child_started":true,"child_reaped":true,"checker_started":true,"checker_reaped":true,
        "structural_load_verified":true,"output_manifest_verified":true,"model_accepted":false,"scientific_validity_established":false,"elapsed_ns":0,
        "local_cost_nano_usd":0,"artifacts":rows})));
    LocalReport {
        outcome: LocalOutcome::Completed,
        outputs: artifacts
            .into_iter()
            .map(|(slot, bytes)| OwnedOutput { slot, bytes })
            .collect(),
        diagnostic_code: Some("inert_structural_fixture".into()),
    }
}
