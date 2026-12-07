//! Actual Store transitions with an explicitly simulated fixed channel. Opaque
//! generated numerical bytes establish lifecycle/custody, not model validity,
//! actual Modal origin, real training or production deployment qualification.
#![cfg(feature = "activation-test-fixtures")]
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{execution as ex, remote, worker_gate as core, Envelope};
use lab_store::{
    execution::ExecutionAdmission,
    remote::{EmbeddingReport, OwnedDispatch, RemoteAdapterBinding, RemoteStartAdmission},
    scientific::ScientificAdmission,
    worker_gate::{
        ComputeAdmission, ComputeGrant, FixedWorkerVerifier, OwnedRemoteOutput, ResultManifest,
        WorkerLaunch,
    },
    Receipt, Store,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
const GENERATION: &str = "remote-tiny-worker-tests";
const RELEASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[String]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .iter()
            .map(|k| (k.clone(), store.entity(k).unwrap().map_or(0, |x| x.version)))
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    store
        .execute(&command(
            store,
            id,
            kind,
            payload,
            &keys.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
        ))
        .unwrap();
}
fn run(store: &mut Store, c: &Envelope) -> Receipt {
    match store.execution_admission(c).unwrap() {
        ExecutionAdmission::Pending(s) => store.execute_execution(s.verify().unwrap()).unwrap(),
        ExecutionAdmission::Retained(r) => r,
    }
}
fn retain(store: &Store, bytes: &[u8]) -> String {
    store.artifacts().put(bytes).unwrap().sha256
}
fn retain_json(store: &Store, v: Value) -> String {
    retain(store, &lab_core::canonical_record_bytes(&v).unwrap())
}
fn grant(store: &mut Store, id: &str, hash: &str, active: bool) {
    let c = command(
        store,
        &format!("grant-{id}-{active}"),
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[format!("scientific_grant:{id}")],
    );
    let p = match store.scientific_admission(&c).unwrap() {
        ScientificAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("fresh grant"),
    };
    store.execute_scientific(p).unwrap();
}
fn reference(raw: &[u8]) -> remote::ObjectRef {
    remote::ObjectRef {
        sha256: sagrada_lab::sha256(raw),
        size_bytes: raw.len() as u64,
    }
}
struct Fixture {
    store: Store,
    transport: remote::Instrument,
    request: String,
    instrument: String,
    launch: Vec<u8>,
    prepared: Vec<u8>,
    identity: core::WorkerIdentity,
    root: std::path::PathBuf,
}
impl Fixture {
    fn new(root: &Path) -> Self {
        let mut store = Store::create(&root.join("lab.db"), GENERATION).unwrap();
        ordinary(
            &mut store,
            "s",
            "session.create",
            json!({"session_id":"s"}),
            &[],
        );
        ordinary(
            &mut store,
            "i",
            "investigation.create",
            json!({"session_id":"s","investigation_id":"i","question":"Reusable remote Tiny owned lifecycle fixture"}),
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
        let data = b"generated opaque training bytes";
        let checkpoint = b"generated opaque checkpoint bytes";
        let data_sha = retain(&store, data);
        let checkpoint_sha = retain(&store, checkpoint);
        let tiny = lab_core::tiny::TinyInstrument {
            schema_version: 1,
            profile: lab_core::tiny::PROFILE.into(),
            adapter_release_sha256: RELEASE.into(),
            timeout_seconds: 30,
            inputs: vec![
                lab_core::tiny::TinyInput {
                    role: "training_data".into(),
                    artifact_sha256: data_sha.clone(),
                    size_bytes: data.len() as u64,
                    grant_id: "training".into(),
                },
                lab_core::tiny::TinyInput {
                    role: "checkpoint".into(),
                    artifact_sha256: checkpoint_sha.clone(),
                    size_bytes: checkpoint.len() as u64,
                    grant_id: "checkpoint".into(),
                },
            ],
            outputs: vec![
                lab_core::tiny::TinyOutput {
                    slot: "adapter_result".into(),
                    maximum_bytes: 8192,
                    required_on_success: true,
                },
                lab_core::tiny::TinyOutput {
                    slot: "local_checker".into(),
                    maximum_bytes: 8192,
                    required_on_success: true,
                },
                lab_core::tiny::TinyOutput {
                    slot: "manifest".into(),
                    maximum_bytes: 8192,
                    required_on_success: true,
                },
                lab_core::tiny::TinyOutput {
                    slot: "training".into(),
                    maximum_bytes: 8192,
                    required_on_success: true,
                },
            ],
        };
        let instrument = retain_json(&store, serde_json::to_value(&tiny).unwrap());
        let request_bytes=serde_json::to_vec(&json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train","files":[
      {"name":"training_data","path":"training_data.artifact","sha":data_sha},{"name":"checkpoint","path":"checkpoint.artifact","sha":checkpoint_sha}],"parameters":{"learning_rate":0.001,"updates":2}})).unwrap();
        let request = retain(&store, &request_bytes);
        let spec = retain(
            &store,
            b"Generated exact numerical/transport lifecycle specification",
        );
        for (id, hash) in [
            ("spec", &spec),
            ("instrument", &instrument),
            ("request", &request),
            ("training", &data_sha),
            ("checkpoint", &checkpoint_sha),
        ] {
            grant(&mut store, id, hash, true);
        }
        let launch = serde_json::to_vec(&WorkerLaunch {
            schema_version: 1,
            profile: "rust_remote_tiny_launch_v1".into(),
            authority_generation: GENERATION.into(),
            execution_id: "e".into(),
            attempt_id: "a".into(),
            worker_id: "w".into(),
            request_nonce: "7".repeat(64),
            request_sha256: request.clone(),
            tiny_instrument_sha256: instrument.clone(),
            adapter_release_sha256: RELEASE.into(),
            worker_release_sha256: "3".repeat(64),
            image_manifest_sha256: "4".repeat(64),
            capability: "d".repeat(64),
        })
        .unwrap();
        let prepared = b"Generated prepared IPC fixture; not a real Modal protobuf".to_vec();
        let transport = remote::Instrument {
            schema_version: 1,
            profile: remote::PROFILE.into(),
            transport_profile: remote::TRANSPORT_PROFILE.into(),
            target: remote::Target {
                sender_config_sha256: "1".repeat(64),
                deployment_sha256: "2".repeat(64),
                function_id: "fu-fixture".into(),
                sandbox: None,
                worker_release_sha256: "3".repeat(64),
                image_manifest_sha256: "4".repeat(64),
                resource_profile_sha256: "5".repeat(64),
                output_checker_sha256: "6".repeat(64),
                resource_class: ex::ResourceClass::Cpu,
                outputs: tiny
                    .outputs
                    .iter()
                    .map(|x| remote::OutputSlot {
                        slot: x.slot.clone(),
                        maximum_bytes: x.maximum_bytes,
                        required_on_success: x.required_on_success,
                    })
                    .collect(),
            },
            specification_sha256: spec.clone(),
            request_sha256: request.clone(),
            reservation_nano_usd: lab_accounting::Money::new(100).unwrap(),
            invocation: reference(&launch),
            prepared_request: reference(&prepared),
        };
        let approval = retain_json(
            &store,
            json!({"schema_version":1,"budget_id":"b","ceiling_nano_usd":1000,"released_nano_usd":1000}),
        );
        let c = command(
            &store,
            "install",
            "authority.install",
            json!({"budget_id":"b","approval_sha256":approval}),
            &["budget:b".into()],
        );
        run(&mut store, &c);
        let scope = retain_json(
            &store,
            json!({"schema_version":1,"investigation_id":"i","plan_sha256":"a".repeat(64),"budget_id":"b","entries":[{
      "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","maximum_reservation_nano_usd":100,
      "grant_ids":["spec","instrument","request","training","checkpoint"],"remote_tiny_transport":transport}]}),
        );
        let keys = [
            "execution_scope:scope",
            "investigation:i",
            "budget:b",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
            "scientific_grant:training",
            "scientific_grant:checkpoint",
        ]
        .map(String::from);
        let c = command(
            &store,
            "scope",
            "execution.scope_admit",
            json!({"scope_id":"scope","investigation_id":"i","scope_sha256":scope}),
            &keys,
        );
        run(&mut store, &c);
        let keys = [
            "execution_scope:scope",
            "budget:b",
            "execution:e",
            "attempt:a",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
            "scientific_grant:training",
            "scientific_grant:checkpoint",
        ]
        .map(String::from);
        let c = command(
            &store,
            "submit",
            "execution.submit",
            json!({"execution_id":"e","attempt_id":"a","scope_id":"scope","specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","reservation_nano_usd":100,"replication_of":null}),
            &keys,
        );
        run(&mut store, &c);
        let c = command(
            &store,
            "claim",
            "attempt.claim",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a".into()],
        );
        run(&mut store, &c);
        let identity = core::WorkerIdentity {
            schema_version: 1,
            profile: "rust_remote_tiny_worker_identity_v1".into(),
            authority_generation: GENERATION.into(),
            execution_id: "e".into(),
            attempt_id: "a".into(),
            worker_id: "w".into(),
            worker_instance_id: "worker-instance".into(),
            call_id: "fc-fixture".into(),
            input_id: "in-fixture".into(),
            sandbox: None,
            request_nonce: "7".repeat(64),
        };
        Self {
            store,
            transport,
            request,
            instrument,
            launch,
            prepared,
            identity,
            root: root.to_owned(),
        }
    }
    fn verifier(&self) -> FixedWorkerVerifier {
        FixedWorkerVerifier::test_fixture(&self.transport.target, RELEASE).unwrap()
    }
    fn consume(&self) -> Envelope {
        command(
            &self.store,
            "consume",
            "attempt.consume_start",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a".into(), "remote_tiny_dispatch:a".into()],
        )
    }
    fn start(&mut self) -> lab_store::remote::RemoteSendPermit {
        let c = self.consume();
        let p = match self.store.execution_admission(&c).unwrap() {
            ExecutionAdmission::Pending(s) => s.verify().unwrap(),
            _ => panic!("fresh"),
        };
        let adapter = RemoteAdapterBinding::unqualified_embedding(&self.transport).unwrap();
        match self
            .store
            .consume_remote_tiny_start(
                p,
                Some(&adapter),
                OwnedDispatch {
                    invocation: self.launch.clone(),
                    prepared_request: self.prepared.clone(),
                },
            )
            .unwrap()
        {
            RemoteStartAdmission::Fresh { permit, .. } => permit,
            _ => panic!("fresh transport permit"),
        }
    }
    fn observe(&mut self) {
        let permit = self.start();
        let adapter = RemoteAdapterBinding::unqualified_embedding(&self.transport).unwrap();
        let root = self.root.clone();
        let observed=permit.invoke(&adapter,move|invocation|{
      let private=lab_artifacts::ArtifactStore::open(&root.join("lab.db.provider-private")).unwrap();
      let request=json!({"schema_version":1,"profile":"rust_modal_send_ipc_v1","exchange_nonce":"c".repeat(64),"authority_generation":GENERATION,"consumption_command_id":"consume","consumption_sequence":invocation.ticket.consumption_sequence,
        "attempt_id":"a","worker_id":"w","deadline_monotonic_ns":2,"prepared_request_base64":STANDARD.encode(&invocation.prepared_request_bytes),"invocation_base64":STANDARD.encode(&invocation.invocation_bytes)});
      let request=serde_json::to_vec(&request).unwrap();let req=private.put(&request).unwrap();let ack=b"simulated fixed-source raw ACK";
      let response=serde_json::to_vec(&json!({"schema_version":1,"profile":"rust_modal_send_result_ipc_v1","exchange_nonce":"c".repeat(64),"request_sha256":sagrada_lab::sha256(&invocation.prepared_request_bytes),"state":"accepted","reason":"single_input_acknowledged","call_id":"fc-fixture","input_id":"in-fixture","raw_ack_base64":STANDARD.encode(ack),"raw_ack_sha256":sagrada_lab::sha256(ack),"raw_ack_size":ack.len()})).unwrap();
      let mut frame=(response.len() as u32).to_be_bytes().to_vec();frame.extend(response);let response=private.put(&frame).unwrap();let ack=private.put(ack).unwrap();
      let raw=lab_core::canonical_record_bytes(&json!({"schema_version":1,"profile":"rust_modal_sidecar_original_v1","wire_request":{"sha256":req.sha256,"size_bytes":req.bytes},
        "wire_response":{"sha256":response.sha256,"size_bytes":response.bytes},"raw_ack":{"sha256":ack.sha256,"size_bytes":ack.bytes},"expected_peer":{"pid":1,"uid":1,"gid":1},"observed_peer":{"pid":1,"uid":1,"gid":1},"request_bytes_written":request.len()+4,
        "io_outcome":"response_complete","observed_monotonic_ns":1,"diagnostic_code":"modal_sidecar_ack_unqualified","external_outcome":"unknown"})).unwrap();
      Ok(EmbeddingReport{raw_response:raw,diagnostic_code:"modal_sidecar_ack_unqualified".into()})
    }).unwrap();
        let c = command(
            &self.store,
            "observe",
            "remote_tiny.observe",
            json!({"attempt_id":"a","observation_id":"o"}),
            &["remote_tiny_observation:o".into()],
        );
        self.store
            .record_remote_tiny_observation(&c, observed)
            .unwrap();
    }
    fn ack(&mut self) {
        let c = command(
            &self.store,
            "ack",
            "remote_tiny.ack_bind",
            json!({"attempt_id":"a","observation_id":"o"}),
            &[
                "remote_tiny_observation:o".into(),
                "remote_tiny_ack:a".into(),
            ],
        );
        self.store
            .bind_remote_tiny_ack(&c, &self.verifier())
            .unwrap();
    }
    fn prepare(&mut self) -> Envelope {
        let c = command(
            &self.store,
            "prepare",
            "remote_tiny.prepare_worker",
            json!({"preparation_id":"p","identity":self.identity}),
            &[
                "attempt:a".into(),
                "remote_tiny_preparation:p".into(),
                "remote_tiny_instance:worker-instance".into(),
            ],
        );
        self.store
            .prepare_remote_tiny_worker(
                &c,
                self.verifier()
                    .observe_worker(self.identity.clone())
                    .unwrap(),
            )
            .unwrap();
        c
    }
    fn compute_command(&self, id: &str) -> Envelope {
        command(
            &self.store,
            id,
            "remote_tiny.compute_start",
            json!({"attempt_id":"a","preparation_id":"p","start_nonce":"8".repeat(64)}),
            &[
                "attempt:a".into(),
                "remote_tiny_preparation:p".into(),
                "remote_tiny_compute:a".into(),
            ],
        )
    }
    fn compute(&mut self) -> (Envelope, ComputeGrant) {
        let c = self.compute_command("compute");
        let channel = self
            .verifier()
            .observe_worker(self.identity.clone())
            .unwrap();
        let grant = match self.store.consume_remote_tiny_compute(&c, channel).unwrap() {
            ComputeAdmission::Fresh { permit, .. } => permit.deliver().unwrap(),
            _ => panic!("one fresh compute permit"),
        };
        (c, grant)
    }
    fn held(&self) {
        let e: ex::ExecutionData =
            serde_json::from_value(self.store.entity("execution:e").unwrap().unwrap().data)
                .unwrap();
        assert_eq!(e.ledger.nominal_reservation().get(), 100);
        assert_eq!(e.ledger.attempts()[0].known_cost(), None);
    }
    fn bundle(
        &self,
        g: &ComputeGrant,
        outcome: ex::LocalOutcome,
    ) -> (Vec<u8>, Vec<u8>, Vec<OwnedRemoteOutput>) {
        let context: Value =
            serde_json::from_slice(&self.store.remote_tiny_context("p", &self.identity).unwrap())
                .unwrap();
        let training = lab_core::canonical_record_bytes(
            &json!({"fixture":true,"completed_updates":2,"scientific_validity_established":false}),
        )
        .unwrap();
        let raw_manifest=lab_core::canonical_record_bytes(&json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train","complete":outcome==ex::LocalOutcome::Completed,
            "error":if outcome==ex::LocalOutcome::Completed{Value::Null}else{json!({"type":"fixture_failure"})},"request_sha256":self.request,
            "outputs":[{"name":"training","path":"training.json","sha256":sagrada_lab::sha256(&training),"size_bytes":training.len(),"media_type":"application/json","visibility":"evidence"}],"summary":{"fixture":true}})).unwrap();
        let input_hashes: BTreeMap<_, _> = context["tiny_instrument"]["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    v["role"].as_str().unwrap().to_owned(),
                    v["artifact_sha256"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        let checker=lab_core::canonical_record_bytes(&json!({"schema_version":1,"kind":"tiny_local_structure_v1","request_sha256":self.request,"manifest_sha256":sagrada_lab::sha256(&raw_manifest),
            "input_sha256":input_hashes,"output_sha256":{"training":sagrada_lab::sha256(&training)},"structural_load_verified":true,"evaluation_binding_verified":false,"model_accepted":false,"scientific_validity_established":false})).unwrap();
        let mut outputs = vec![
            OwnedRemoteOutput {
                slot: "local_checker".into(),
                bytes: checker,
            },
            OwnedRemoteOutput {
                slot: "manifest".into(),
                bytes: raw_manifest,
            },
            OwnedRemoteOutput {
                slot: "training".into(),
                bytes: training,
            },
        ];
        let artifacts:Vec<_>=outputs.iter().map(|o|json!({"name":o.slot,"sha256":sagrada_lab::sha256(&o.bytes),"size_bytes":o.bytes.len(),"media_type":"application/json","visibility":"evidence"})).collect();
        let numerical = json!({"schema_version":1,"profile":"rust_remote_tiny_numerical_report_v1","execution_binding":context["execution_binding"],"request_sha256":self.request,"release_sha256":RELEASE,
      "manifest_sha256":sagrada_lab::sha256(&outputs[1].bytes),"outcome":outcome,"diagnostic_code":null,"child_started":true,"child_reaped":true,"checker_started":true,"checker_reaped":true,
      "structural_load_verified":true,"output_manifest_verified":true,"model_accepted":false,"scientific_validity_established":false,"elapsed_ns":1,"external_cost_known":false,
      "artifacts":artifacts});
        let numerical_bytes = lab_core::canonical_record_bytes(&numerical).unwrap();
        let mut adapter = numerical;
        let map = adapter.as_object_mut().unwrap();
        map.remove("profile");
        map.insert("kind".into(), json!("tiny_remote_adapter_result_v1"));
        map.insert(
            "original_result_sha256".into(),
            json!(sagrada_lab::sha256(&numerical_bytes)),
        );
        outputs.insert(
            0,
            OwnedRemoteOutput {
                slot: "adapter_result".into(),
                bytes: lab_core::canonical_record_bytes(&adapter).unwrap(),
            },
        );
        let refs = outputs
            .iter()
            .map(|o| ex::OutputBinding {
                slot: o.slot.clone(),
                artifact_sha256: sagrada_lab::sha256(&o.bytes),
                size_bytes: o.bytes.len() as u64,
            })
            .collect();
        let manifest = ResultManifest {
            schema_version: 1,
            profile: "rust_remote_tiny_result_v1".into(),
            identity: self.identity.clone(),
            preparation_id: "p".into(),
            start_nonce: g.start_nonce.clone(),
            compute_nonce: g.compute_nonce.clone(),
            request_sha256: self.request.clone(),
            tiny_instrument_sha256: self.instrument.clone(),
            adapter_release_sha256: RELEASE.into(),
            outcome,
            outputs: refs,
            diagnostic_code: None,
            numerical_report: reference(&numerical_bytes),
        };
        (
            serde_json::to_vec(&manifest).unwrap(),
            numerical_bytes,
            outputs,
        )
    }
    fn stage_command(&self, g: &ComputeGrant, output: &OwnedRemoteOutput) -> Envelope {
        command(
            &self.store,
            &format!("stage-{}", output.slot),
            "remote_tiny.output_stage",
            json!({"attempt_id":"a","preparation_id":"p","compute_nonce":g.compute_nonce,"slot":output.slot,
      "artifact_sha256":sagrada_lab::sha256(&output.bytes),"size_bytes":output.bytes.len()}),
            &[core::output_key("a", &output.slot).unwrap()],
        )
    }
    fn stage(&mut self, g: &ComputeGrant, outputs: &[OwnedRemoteOutput]) {
        for output in outputs {
            let c = self.stage_command(g, output);
            let channel = self
                .verifier()
                .observe_worker(self.identity.clone())
                .unwrap();
            self.store
                .stage_remote_tiny_output(&c, channel, output.bytes.clone())
                .unwrap();
        }
    }
    fn collect_command(&self) -> Envelope {
        command(
            &self.store,
            "collect",
            "remote_tiny.collect",
            json!({"attempt_id":"a","collection_id":"c"}),
            &[
                "attempt:a".into(),
                "execution:e".into(),
                "remote_tiny_collection:c".into(),
            ],
        )
    }
}

#[test]
fn readiness_is_pure_and_worker_before_ack_is_pending_not_a_compute_grant() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.observe();
    let before = f.store.info().unwrap();
    assert_eq!(
        f.store.remote_tiny_readiness(&f.identity).unwrap()["state"],
        "pending"
    );
    assert_eq!(f.store.info().unwrap(), before);
    f.held();
    let c = f.compute_command("without-ack");
    assert!(f
        .store
        .consume_remote_tiny_compute(&c, f.verifier().observe_worker(f.identity.clone()).unwrap())
        .is_err());
    assert_eq!(f.store.info().unwrap(), before);
    f.store.verify().unwrap();
}
#[test]
fn explicit_remote_selection_rejects_local_fallback_and_unavailable_ack_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let c = f.consume();
    let p = match f.store.execution_admission(&c).unwrap() {
        ExecutionAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!(),
    };
    let before = f.store.info().unwrap();
    assert!(f.store.consume_start(p).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    f.observe();
    let c = command(
        &f.store,
        "no-verifier",
        "remote_tiny.ack_bind",
        json!({"attempt_id":"a","observation_id":"o"}),
        &[
            "remote_tiny_observation:o".into(),
            "remote_tiny_ack:a".into(),
        ],
    );
    assert!(f
        .store
        .bind_remote_tiny_ack(&c, &FixedWorkerVerifier::unavailable())
        .is_err());
    f.held();
    f.store.verify().unwrap();
}
#[test]
fn prepared_context_and_input_reads_are_pure_and_compute_receipts_never_reissue_grants() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.observe();
    f.ack();
    let prep = f.prepare();
    let before = f.store.info().unwrap();
    let context = f.store.remote_tiny_context("p", &f.identity).unwrap();
    let v: Value = serde_json::from_slice(&context).unwrap();
    assert_eq!(v["execution_binding"]["consumption_command_id"], "consume");
    assert_eq!(
        sagrada_lab::sha256(
            &f.store
                .remote_tiny_input("p", &f.identity, "request")
                .unwrap()
        ),
        f.request
    );
    assert!(f
        .store
        .remote_tiny_input("p", &f.identity, "confirmation_data")
        .is_err());
    assert_eq!(f.store.info().unwrap(), before);
    let r = f
        .store
        .prepare_remote_tiny_worker(
            &prep,
            f.verifier().observe_worker(f.identity.clone()).unwrap(),
        )
        .unwrap();
    assert_eq!(r.sequence, before.sequence);
    let (c, g) = f.compute();
    assert_eq!(g.profile, "rust_remote_tiny_compute_grant_v1");
    assert_eq!(g.tiny_instrument_sha256, f.instrument);
    assert!(g.lease_duration_ns > 0 && g.lease_duration_ns <= core::MAX_START_LEASE_NS);
    assert!(matches!(
        f.store
            .consume_remote_tiny_compute(
                &c,
                f.verifier().observe_worker(f.identity.clone()).unwrap()
            )
            .unwrap(),
        ComputeAdmission::Retained(_)
    ));
    let again = f.compute_command("different-start");
    assert!(f
        .store
        .consume_remote_tiny_compute(
            &again,
            f.verifier().observe_worker(f.identity.clone()).unwrap()
        )
        .is_err());
    f.held();
    f.store.verify().unwrap();
    drop(f);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert!(store.receipt("compute").unwrap().is_some());
    store.verify().unwrap();
}
#[test]
fn pause_mode_plan_and_grant_changes_block_fresh_compute_without_releasing_obligations() {
    for gate in ["pause", "mode", "plan", "grant"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path());
        f.observe();
        f.ack();
        f.prepare();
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
                json!({"investigation_id":"i","plan_sha256":"c".repeat(64)}),
                &["investigation:i"],
            ),
            _ => grant(&mut f.store, "request", &f.request, false),
        };
        let before = f.store.info().unwrap();
        let c = f.compute_command("blocked");
        assert!(
            f.store
                .consume_remote_tiny_compute(
                    &c,
                    f.verifier().observe_worker(f.identity.clone()).unwrap()
                )
                .is_err(),
            "{gate}"
        );
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f.store.entity("remote_tiny_compute:a").unwrap().is_none());
        f.held();
        f.store.verify().unwrap();
    }
}

#[test]
fn full_result_is_staged_verified_and_collected_while_paused_with_unknown_cost_still_held() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.observe();
    f.ack();
    f.prepare();
    let (_, g) = f.compute();
    let (manifest, numerical, outputs) = f.bundle(&g, ex::LocalOutcome::Completed);
    f.stage(&g, &outputs);
    let before = f.store.info().unwrap();
    for o in &outputs {
        let status = f
            .store
            .remote_tiny_output_status(&f.identity, "p", &g.compute_nonce, &o.slot)
            .unwrap()
            .unwrap();
        assert_eq!(status.output.artifact_sha256, sagrada_lab::sha256(&o.bytes));
    }
    assert_eq!(f.store.info().unwrap(), before);
    ordinary(
        &mut f.store,
        "pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    grant(&mut f.store, "request", &f.request, false);
    let parsed: ResultManifest = serde_json::from_slice(&manifest).unwrap();
    let owned = f
        .store
        .remote_tiny_staged_outputs(&f.identity, "p", &g.compute_nonce, &parsed.outputs)
        .unwrap();
    let channel = f.verifier().observe_worker(f.identity.clone()).unwrap();
    let completion = f
        .verifier()
        .receive_result(&channel, &manifest, numerical, owned)
        .unwrap();
    let c = f.collect_command();
    let receipt = f.store.collect_remote_tiny(&c, completion).unwrap();
    assert_eq!(receipt.outcome["collected"], true);
    assert_eq!(receipt.outcome["cost_known"], false);
    assert_eq!(receipt.outcome["settled"], false);
    assert_eq!(
        f.store
            .entity("resource_capacity:cpu")
            .unwrap()
            .unwrap()
            .data["active_attempt_ids"],
        json!([])
    );
    f.held();
    f.store.verify().unwrap();
    let before = f.store.info().unwrap();
    let status = f
        .store
        .remote_tiny_completion_status(&f.identity, &sagrada_lab::sha256(&manifest))
        .unwrap()
        .unwrap();
    assert_eq!(status.collection_id, "c");
    assert_eq!(f.store.info().unwrap(), before);
    let settle = command(
        &f.store,
        "bad-zero",
        "execution.settle_local",
        json!({"execution_id":"e"}),
        &["execution:e".into()],
    );
    assert!(f.store.execution_admission(&settle).is_err());
    drop(f);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(store.receipt("collect").unwrap().unwrap(), receipt);
    store.verify().unwrap();
}

#[test]
fn failed_remote_result_does_not_invent_zero_and_does_not_reissue_compute() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.observe();
    f.ack();
    f.prepare();
    let (c, g) = f.compute();
    let (manifest, numerical, outputs) = f.bundle(&g, ex::LocalOutcome::Failed);
    f.stage(&g, &outputs);
    let channel = f.verifier().observe_worker(f.identity.clone()).unwrap();
    let completion = f
        .verifier()
        .receive_result(&channel, &manifest, numerical, outputs)
        .unwrap();
    let collect = f.collect_command();
    f.store.collect_remote_tiny(&collect, completion).unwrap();
    f.held();
    let e: ex::ExecutionData =
        serde_json::from_value(f.store.entity("execution:e").unwrap().unwrap().data).unwrap();
    assert_eq!(e.ledger.status(), lab_accounting::Status::Failed);
    assert!(matches!(
        f.store
            .consume_remote_tiny_compute(
                &c,
                f.verifier().observe_worker(f.identity.clone()).unwrap()
            )
            .unwrap(),
        ComputeAdmission::Retained(_)
    ));
    f.store.verify().unwrap();
}

#[test]
fn changed_output_bytes_nonce_or_missing_stage_cannot_become_a_collection() {
    for fault in ["bytes", "nonce", "unstaged", "numerical"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path());
        f.observe();
        f.ack();
        f.prepare();
        let (_, g) = f.compute();
        let (mut manifest, mut numerical, mut outputs) = f.bundle(&g, ex::LocalOutcome::Completed);
        if fault != "unstaged" {
            f.stage(&g, &outputs);
        }
        if fault == "bytes" {
            outputs[1].bytes.push(9);
        }
        if fault == "nonce" {
            let mut v: Value = serde_json::from_slice(&manifest).unwrap();
            v["compute_nonce"] = json!("9".repeat(64));
            manifest = serde_json::to_vec(&v).unwrap();
        }
        if fault == "numerical" {
            numerical.push(b' ');
        }
        let before = f.store.info().unwrap();
        let channel = f.verifier().observe_worker(f.identity.clone()).unwrap();
        match f
            .verifier()
            .receive_result(&channel, &manifest, numerical, outputs)
        {
            Err(_) => {}
            Ok(completion) => {
                let c = f.collect_command();
                assert!(
                    f.store.collect_remote_tiny(&c, completion).is_err(),
                    "{fault}"
                );
            }
        }
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f
            .store
            .entity("remote_tiny_collection:c")
            .unwrap()
            .is_none());
        f.held();
        f.store.verify().unwrap();
    }
}

#[test]
fn owner_json_cannot_bind_ack_or_compute_or_output_bytes_and_read_reconnect_does_not_repair() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    f.observe();
    let c = command(
        &f.store,
        "owner-ack",
        "remote_tiny.ack_bind",
        json!({"attempt_id":"a","observation_id":"o"}),
        &[
            "remote_tiny_observation:o".into(),
            "remote_tiny_ack:a".into(),
        ],
    );
    assert!(f.store.execute(&c).is_err());
    f.ack();
    f.prepare();
    let (_, g) = f.compute();
    let (_, _, outputs) = f.bundle(&g, ex::LocalOutcome::Completed);
    let stage = f.stage_command(&g, &outputs[0]);
    assert!(f.store.execute(&stage).is_err());
    let before = f.store.info().unwrap();
    assert!(f
        .store
        .remote_tiny_output_status(&f.identity, "p", &g.compute_nonce, "adapter_result")
        .unwrap()
        .is_none());
    assert_eq!(f.store.info().unwrap(), before);
    f.held();
    f.store.verify().unwrap();
}

#[test]
fn attempt_capability_packet_is_private_at_dispatch_and_absent_from_worker_context() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let permit = f.start();
    let hash = f.transport.invocation.sha256.clone();
    assert_eq!(
        f.store
            .entity(&format!("private_artifact:{hash}"))
            .unwrap()
            .unwrap()
            .data["classification"],
        "provider_private_v1"
    );
    assert_eq!(
        f.store.remote_tiny_capability_sha256("a").unwrap(),
        sagrada_lab::sha256("d".repeat(64).as_bytes())
    );
    assert_eq!(f.store.artifacts().put(&f.launch).unwrap().sha256, hash);
    let c = command(
        &f.store,
        "forged-cap-grant",
        "science.grant",
        json!({"grant_id":"cap","investigation_id":"i","artifact_sha256":hash,"active":true}),
        &["scientific_grant:cap".into()],
    );
    assert!(f.store.scientific_admission(&c).is_err());
    drop(permit);
    f.held();
    f.store.verify().unwrap();
    let other = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(other.path());
    f.observe();
    f.ack();
    f.prepare();
    let raw = f.store.remote_tiny_context("p", &f.identity).unwrap();
    let text = String::from_utf8(raw).unwrap();
    assert!(!text.contains("\"capability\""));
    assert!(!text.contains(&"d".repeat(64)));
    f.store.verify().unwrap();
}

#[test]
fn unreaped_workers_and_incomplete_success_provenance_cannot_release_capacity() {
    for fault in ["child", "checker", "manifest", "visibility"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path());
        f.observe();
        f.ack();
        f.prepare();
        let (_, g) = f.compute();
        let outcome = if fault == "child" || fault == "checker" {
            ex::LocalOutcome::Failed
        } else {
            ex::LocalOutcome::Completed
        };
        let (manifest, numerical, mut outputs) = f.bundle(&g, outcome);
        let mut report: Value = serde_json::from_slice(&numerical).unwrap();
        match fault {
            "child" => report["child_reaped"] = json!(false),
            "checker" => report["checker_reaped"] = json!(false),
            "manifest" => report["manifest_sha256"] = Value::Null,
            _ => report["artifacts"][0]["visibility"] = json!("x".repeat(201)),
        };
        let numerical = lab_core::canonical_record_bytes(&report).unwrap();
        let mut adapter = report;
        let map = adapter.as_object_mut().unwrap();
        map.remove("profile");
        map.insert("kind".into(), json!("tiny_remote_adapter_result_v1"));
        map.insert(
            "original_result_sha256".into(),
            json!(sagrada_lab::sha256(&numerical)),
        );
        outputs[0].bytes = lab_core::canonical_record_bytes(&adapter).unwrap();
        let mut document: ResultManifest = serde_json::from_slice(&manifest).unwrap();
        document.numerical_report = reference(&numerical);
        document.outputs = outputs
            .iter()
            .map(|o| ex::OutputBinding {
                slot: o.slot.clone(),
                artifact_sha256: sagrada_lab::sha256(&o.bytes),
                size_bytes: o.bytes.len() as u64,
            })
            .collect();
        let manifest = serde_json::to_vec(&document).unwrap();
        f.stage(&g, &outputs);
        let before = f.store.info().unwrap();
        let channel = f.verifier().observe_worker(f.identity.clone()).unwrap();
        let completion = f
            .verifier()
            .receive_result(&channel, &manifest, numerical, outputs)
            .unwrap();
        let c = f.collect_command();
        assert!(
            f.store.collect_remote_tiny(&c, completion).is_err(),
            "{fault}"
        );
        assert_eq!(f.store.info().unwrap(), before);
        f.held();
        assert_eq!(
            f.store
                .entity("resource_capacity:cpu")
                .unwrap()
                .unwrap()
                .data["active_attempt_ids"],
            json!(["a"])
        );
        f.store.verify().unwrap();
    }
}

#[test]
fn completed_remote_result_grants_are_captured_and_full_result_reaches_same_investigator_continuation(
) {
    use lab_store::{
        context::ContextAdmission,
        execution::StartAdmission,
        investigator::InvestigatorAdmission,
        investigator_tools::ToolAdmission,
        provider::{ProviderCollectionAdmission, ProviderReport, TransportAcknowledgement},
    };
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        for revoke in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut f = Fixture::new(dir.path());
            f.observe();
            f.ack();
            f.prepare();
            let (_, g) = f.compute();
            let (manifest, numerical, outputs) = f.bundle(&g, ex::LocalOutcome::Completed);
            f.stage(&g, &outputs);
            let channel = f.verifier().observe_worker(f.identity.clone()).unwrap();
            let complete = f
                .verifier()
                .receive_result(&channel, &manifest, numerical, outputs)
                .unwrap();
            let c = f.collect_command();
            f.store.collect_remote_tiny(&c, complete).unwrap();
            let collection: core::CollectionData = serde_json::from_value(
                f.store
                    .entity("remote_tiny_collection:c")
                    .unwrap()
                    .unwrap()
                    .data,
            )
            .unwrap();
            let visible = collection
                .binding
                .outputs
                .iter()
                .find(|o| o.slot == "manifest")
                .unwrap()
                .artifact_sha256
                .clone();
            grant(&mut f.store, "output-manifest", &visible, true);
            let history = retain(
                &f.store,
                include_bytes!("../../sagrada-lab/fixtures/empty-history.json"),
            );
            let c = command(
                &f.store,
                "initialize-science",
                "science.initialize",
                json!({"investigation_id":"i","history_sha256":history}),
                &["scientific_head:i".into()],
            );
            let verified = match f.store.scientific_admission(&c).unwrap() {
                ScientificAdmission::Pending(s) => s.verify().unwrap(),
                _ => panic!("fresh scientific history"),
            };
            f.store.execute_scientific(verified).unwrap();
            ordinary(
                &mut f.store,
                "human-question",
                "message.append",
                json!({"session_id":"s","message_id":"question","content":"Inspect the complete permitted result and state its limitations."}),
                &[],
            );
            let c = command(
                &f.store,
                "provider-context",
                "context.retain",
                json!({"context_id":"provider-context","investigation_id":"i","message_ids":["question"],
    "inventory_grant_ids":[],"include_scientific_head":true,"route":route,"max_output_tokens":256,"max_source_bytes":1048576,"ordered_ids":["scientific_head"],"pinned_ids":[],"excluded_ids":[],
    "tool_policy":{"schema_version":1,"profile":"lab_read_tools_v1","evidence_grant_ids":[],"executions":[{"execution_id":"e","grant_ids":["output-manifest"]}],"max_result_bytes":1048576}}),
                &[
                    "research_context:provider-context".into(),
                    "message:question".into(),
                    "scientific_head:i".into(),
                ],
            );
            let proof = match f.store.context_admission(&c).unwrap() {
                ContextAdmission::Pending(s) => s.compile().unwrap(),
                _ => panic!("fresh context"),
            };
            f.store.execute_context(proof).unwrap();
            let context = f
                .store
                .entity("research_context:provider-context")
                .unwrap()
                .unwrap();
            let request = context.data["request_sha256"].as_str().unwrap().to_owned();
            // The output grant is deliberately absent from general request context. It
            // must be captured from the completed experiment's result scope itself.
            assert!(!context.data["bindings"]["grant_bindings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["grant_id"] == "output-manifest"));
            let (model, format) = lab_core::investigator::route_identity(route).unwrap();
            let spec = retain_json(
                &f.store,
                json!({"schema_version":1,"kind":"investigator_provider_v1","route":route,"model":model,"continuation_format":format,"request_sha256":request}),
            );
            let instrument = retain_json(
                &f.store,
                json!({"schema_version":1,"profile":"investigator_provider_v1","route":route,"model":model,"continuation_format":format}),
            );
            for (id, hash) in [
                ("p-spec", &spec),
                ("p-instrument", &instrument),
                ("p-request", &request),
            ] {
                grant(&mut f.store, id, hash, true);
            }
            let scope = retain_json(
                &f.store,
                json!({"schema_version":1,"investigation_id":"i","plan_sha256":"a".repeat(64),"budget_id":"b","entries":[{
    "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"investigator","maximum_reservation_nano_usd":100,"grant_ids":["p-spec","p-instrument","p-request"]}]}),
            );
            let c = command(
                &f.store,
                "provider-scope",
                "execution.scope_admit",
                json!({"scope_id":"provider-scope","investigation_id":"i","scope_sha256":scope}),
                &[
                    "execution_scope:provider-scope".into(),
                    "investigation:i".into(),
                    "budget:b".into(),
                    "scientific_grant:p-spec".into(),
                    "scientific_grant:p-instrument".into(),
                    "scientific_grant:p-request".into(),
                ],
            );
            run(&mut f.store, &c);
            let c = command(
                &f.store,
                "provider-submit",
                "execution.submit",
                json!({"execution_id":"provider-e","attempt_id":"provider-a","scope_id":"provider-scope","specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"investigator","reservation_nano_usd":100,"replication_of":null}),
                &[
                    "execution_scope:provider-scope".into(),
                    "budget:b".into(),
                    "execution:provider-e".into(),
                    "attempt:provider-a".into(),
                    "scientific_grant:p-spec".into(),
                    "scientific_grant:p-instrument".into(),
                    "scientific_grant:p-request".into(),
                ],
            );
            run(&mut f.store, &c);
            let c = command(
                &f.store,
                "open-investigator",
                "investigator.open",
                json!({"investigator_id":"agent","context_id":"provider-context","allowance":3}),
                &[
                    "investigator_session:agent".into(),
                    "research_context:provider-context".into(),
                ],
            );
            let proof = match f.store.investigator_admission(&c).unwrap() {
                InvestigatorAdmission::Pending(s) => s.verify().unwrap(),
                _ => panic!("fresh investigator"),
            };
            f.store.execute_investigator(proof).unwrap();
            let c = command(
                &f.store,
                "bind-investigator",
                "investigator.bind_request",
                json!({"investigator_id":"agent","execution_id":"provider-e","attempt_id":"provider-a"}),
                &[
                    "investigator_session:agent".into(),
                    "investigator_request:provider-e".into(),
                    "research_context:provider-context".into(),
                    "execution:provider-e".into(),
                    "attempt:provider-a".into(),
                    "scientific_head:i".into(),
                    "scientific_grant:p-spec".into(),
                    "scientific_grant:p-instrument".into(),
                    "scientific_grant:p-request".into(),
                ],
            );
            let proof = match f.store.investigator_admission(&c).unwrap() {
                InvestigatorAdmission::Pending(s) => s.verify().unwrap(),
                _ => panic!("fresh binding"),
            };
            f.store.execute_investigator(proof).unwrap();
            let c = command(
                &f.store,
                "provider-claim",
                "attempt.claim",
                json!({"attempt_id":"provider-a","worker_id":"provider-w"}),
                &["attempt:provider-a".into()],
            );
            run(&mut f.store, &c);
            let c = command(
                &f.store,
                "provider-consume",
                "attempt.consume_start",
                json!({"attempt_id":"provider-a","worker_id":"provider-w"}),
                &["attempt:provider-a".into()],
            );
            let proof = match f.store.execution_admission(&c).unwrap() {
                ExecutionAdmission::Pending(s) => s.verify().unwrap(),
                _ => panic!("fresh provider consumption"),
            };
            let permit = match f.store.consume_start(proof).unwrap() {
                StartAdmission::Fresh { permit, .. } => permit,
                _ => panic!("fresh provider permit"),
            };
            let completion=permit.invoke_provider(|invocation|{
    let args=json!({"execution_id":"e","attempt_id":"a","collection_id":"c"});
    let continuation=if route=="anthropic_direct"{json!({"role":"assistant","content":[{"type":"tool_use","id":"remote-call","name":"experiment_result","input":args}]})}
      else{json!({"role":"assistant","content":null,"tool_calls":[{"id":"remote-call","type":"function","function":{"name":"experiment_result","arguments":serde_json::to_string(&args).unwrap()}}]})};
    let continuation=serde_json::to_vec(&continuation).unwrap();let raw=serde_json::to_vec(&json!({"fixture":true,"model":model})).unwrap();
    let normalized=json!({"schema_version":1,"request_sha256":sagrada_lab::sha256(&invocation.request_bytes),"response_sha256":sagrada_lab::sha256(&raw),"response_status":200,"route":route,"requested_model":model,"returned_model":model,
      "provider_request_id":"remote-owned-result-fixture","finish_reason":if route=="anthropic_direct"{"tool_use"}else{"tool_calls"},"outcome":"completed","text":"","tool_calls":[{"id":"remote-call","name":"experiment_result","arguments":args}],"usage":{},"error_code":null,"continuation_sha256":sagrada_lab::sha256(&continuation)});
    Ok(ProviderReport{account_reference:None,transport:TransportAcknowledgement{status:200,headers:BTreeMap::new(),body:raw},normalized_report:serde_json::to_vec(&normalized).unwrap(),private_continuation:Some(continuation),adapter_release_sha256:sagrada_lab::sha256(b"owned-remote-result-fixture"),transport_profile:"inert_fixture_v1".into()})
  }).unwrap();
            let c = command(
                &f.store,
                "provider-collect",
                "attempt.collect_provider",
                json!({"attempt_id":"provider-a","collection_id":"provider-c"}),
                &[
                    "attempt:provider-a".into(),
                    "execution:provider-e".into(),
                    "investigator_session:agent".into(),
                    "investigator_request:provider-e".into(),
                    "provider_collection:provider-c".into(),
                ],
            );
            let proof = match f
                .store
                .provider_collection_admission(&c, completion)
                .unwrap()
            {
                ProviderCollectionAdmission::Pending(s) => s.publish().unwrap(),
                _ => panic!("fresh provider result"),
            };
            f.store.execute_provider(proof).unwrap();
            let batch = lab_core::investigator_tools::batch_id("provider-c");
            let c = command(
                &f.store,
                "open-tools",
                "investigator.tools_open",
                json!({"investigator_id":"agent","source_collection_id":"provider-c"}),
                &[
                    "investigator_session:agent".into(),
                    format!("investigator_tool_batch:{batch}"),
                ],
            );
            let proof = match f.store.investigator_tools_admission(&c).unwrap() {
                ToolAdmission::Pending(s) => s.verify().unwrap(),
                _ => panic!("fresh tool batch"),
            };
            f.store.execute_investigator_tools(proof).unwrap();
            let result = lab_core::investigator_tools::result_id(&batch, 0);
            let c = command(
                &f.store,
                "resolve-tool",
                "investigator.tool_resolve",
                json!({"batch_id":batch,"call_index":0}),
                &[
                    "investigator_session:agent".into(),
                    format!("investigator_tool_result:{result}"),
                ],
            );
            let proof = match f.store.investigator_tools_admission(&c).unwrap() {
                ToolAdmission::Pending(s) => s.verify().unwrap(),
                _ => panic!("fresh owned result"),
            };
            if revoke {
                grant(&mut f.store, "output-manifest", &visible, false);
                let before = f.store.info().unwrap();
                assert!(f.store.execute_investigator_tools(proof).is_err());
                assert_eq!(f.store.info().unwrap(), before);
                f.store.verify().unwrap();
                continue;
            }
            f.store.execute_investigator_tools(proof).unwrap();
            let result_entity = f
                .store
                .entity(&format!("investigator_tool_result:{result}"))
                .unwrap()
                .unwrap();
            assert!(result_entity.data["grants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["grant_id"] == "output-manifest"));
            let private =
                lab_artifacts::ArtifactStore::open(&dir.path().join("lab.db.provider-private"))
                    .unwrap();
            let body: Value = serde_json::from_slice(
                &private
                    .read(result_entity.data["result_sha256"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(body["status"], "completed");
            assert_eq!(body["content"]["external_cost_known"], false);
            assert_eq!(body["content"]["settlement_inferred"], false);
            assert_eq!(body["content"]["outputs"].as_array().unwrap().len(), 1);
            assert_eq!(body["content"]["outputs"][0]["sha256"], visible);
            let c = command(
                &f.store,
                "prepare-next",
                "investigator.prepare_next",
                json!({"investigator_id":"agent","batch_id":batch,"prepared_turn_id":"next"}),
                &[
                    "investigator_session:agent".into(),
                    "investigator_prepared_turn:next".into(),
                ],
            );
            let proof = match f.store.investigator_tools_admission(&c).unwrap() {
                ToolAdmission::Pending(s) => s.verify().unwrap(),
                _ => panic!("fresh next turn"),
            };
            let next = f.store.execute_investigator_tools(proof).unwrap();
            let next_hash = next.outcome["request_sha256"].as_str().unwrap();
            let raw = private.read(next_hash).unwrap();
            let rendered = String::from_utf8(raw).unwrap();
            assert!(rendered.contains("remote-call"));
            assert!(rendered.contains("tiny_revision_v1"));
            assert!(rendered.contains("external_cost_known"));
            assert!(!rendered.contains("generated opaque checkpoint bytes"));
            assert!(!rendered.contains(&"d".repeat(64)));
            assert!(f.store.require_public_artifact(next_hash).is_err());
            assert_eq!(
                f.store
                    .entity("investigator_session:agent")
                    .unwrap()
                    .unwrap()
                    .data["consumed_responses"],
                1
            );
            f.held();
            f.store.verify().unwrap();
        }
    }
}
