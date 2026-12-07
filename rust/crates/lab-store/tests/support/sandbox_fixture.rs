//! Shared Store fixture, not a provider, TLS, tensor or scientific qualification.
//! Every Sandbox source is explicitly test-labeled and cannot cross handoff.
use lab_core::{execution as ex, remote, sandbox as sb, worker_gate as wg, Envelope};
use lab_store::{
    execution::ExecutionAdmission,
    remote::{OwnedDispatch, RemoteAdapterBinding, RemoteStartAdmission},
    scientific::ScientificAdmission,
    worker_gate::{
        ComputeAdmission, ComputeGrant, FixedWorkerVerifier, OwnedRemoteOutput, ResultManifest,
        WorkerLaunch,
    },
    Receipt, Store,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
pub const GENERATION: &str = "sandbox-owned-store-fixture";
pub const RELEASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const CAPABILITY: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
pub fn reference(b: &[u8]) -> remote::ObjectRef {
    remote::ObjectRef {
        sha256: sagrada_lab::sha256(b),
        size_bytes: b.len() as u64,
    }
}
pub fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[String]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .iter()
            .map(|k| (k.clone(), store.entity(k).unwrap().map_or(0, |e| e.version)))
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let c = command(
        store,
        id,
        kind,
        payload,
        &keys.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
    );
    store.execute(&c).unwrap();
}
pub fn run(store: &mut Store, c: &Envelope) -> Receipt {
    match store.execution_admission(c).unwrap() {
        ExecutionAdmission::Pending(s) => store.execute_execution(s.verify().unwrap()).unwrap(),
        ExecutionAdmission::Retained(r) => r,
    }
}
fn artifact(store: &Store, b: &[u8]) -> String {
    store.artifacts().put(b).unwrap().sha256
}
fn json_artifact(store: &Store, v: Value) -> String {
    artifact(store, &lab_core::canonical_record_bytes(&v).unwrap())
}
pub fn grant(store: &mut Store, id: &str, hash: &str, active: bool) {
    let c = command(
        store,
        &format!("grant-{id}-{active}"),
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[format!("scientific_grant:{id}")],
    );
    let v = match store.scientific_admission(&c).unwrap() {
        ScientificAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("fresh grant"),
    };
    store.execute_scientific(v).unwrap();
}
pub struct SandboxFixture {
    pub store: Store,
    pub root: PathBuf,
    pub transport: remote::Instrument,
    pub identity: wg::WorkerIdentity,
    pub request: String,
    pub instrument: String,
    pub launch: Vec<u8>,
    pub prepared: Vec<u8>,
}
impl SandboxFixture {
    pub fn new(root: &Path) -> Self {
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
            json!({"session_id":"s","investigation_id":"i","question":"Typed Sandbox lifecycle fixture; no capability claim"}),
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
        let data = b"generated fixture training bytes";
        let checkpoint = b"generated fixture checkpoint; not a tensor";
        let dh = artifact(&store, data);
        let ch = artifact(&store, checkpoint);
        let tiny = lab_core::tiny::TinyInstrument {
            schema_version: 1,
            profile: lab_core::tiny::PROFILE.into(),
            adapter_release_sha256: RELEASE.into(),
            timeout_seconds: 30,
            inputs: vec![
                lab_core::tiny::TinyInput {
                    role: "training_data".into(),
                    artifact_sha256: dh.clone(),
                    size_bytes: data.len() as u64,
                    grant_id: "training".into(),
                },
                lab_core::tiny::TinyInput {
                    role: "checkpoint".into(),
                    artifact_sha256: ch.clone(),
                    size_bytes: checkpoint.len() as u64,
                    grant_id: "checkpoint".into(),
                },
            ],
            outputs: ["adapter_result", "local_checker", "manifest", "training"]
                .into_iter()
                .map(|slot| lab_core::tiny::TinyOutput {
                    slot: slot.into(),
                    maximum_bytes: 8192,
                    required_on_success: true,
                })
                .collect(),
        };
        let instrument = json_artifact(&store, serde_json::to_value(&tiny).unwrap());
        // Numerical request bytes have their own existing JSON codec, including
        // the fixed floating learning rate. Coordinator records stay integer-
        // only; never weaken that codec to serialize a backend request.
        let request = artifact(&store, &serde_json::to_vec(
            &json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train","files":[
            {"name":"training_data","path":"training_data.artifact","sha":dh},{"name":"checkpoint","path":"checkpoint.artifact","sha":ch}],"parameters":{"learning_rate":0.001,"updates":2}}),
        ).unwrap());
        let spec = artifact(
            &store,
            b"opaque Sandbox numerical/custody fixture specification",
        );
        for (id, hash) in [
            ("spec", &spec),
            ("instrument", &instrument),
            ("request", &request),
            ("training", &dh),
            ("checkpoint", &ch),
        ] {
            grant(&mut store, id, hash, true);
        }
        let launch = lab_core::canonical_record_bytes(
            &serde_json::to_value(WorkerLaunch {
                schema_version: 2,
                profile: "rust_remote_tiny_launch_v2".into(),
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
                capability: CAPABILITY.into(),
            })
            .unwrap(),
        )
        .unwrap();
        let prepared =
            b"fixture create protobuf placeholder; never a production acquisition".to_vec();
        let transport = remote::Instrument {
            schema_version: 2,
            profile: remote::SANDBOX_PROFILE.into(),
            transport_profile: remote::SANDBOX_TRANSPORT_PROFILE.into(),
            target: remote::Target {
                sender_config_sha256: "1".repeat(64),
                deployment_sha256: "2".repeat(64),
                function_id: String::new(),
                sandbox: Some(remote::SandboxTargetV1 {
                    app_id: "ap-fixture".into(),
                    image_id: "im-fixture".into(),
                    definition_sha256: "6".repeat(64),
                    resource_profile_sha256: "5".repeat(64),
                    lifetime_seconds: 60,
                    network_policy_sha256: "7".repeat(64),
                }),
                worker_release_sha256: "3".repeat(64),
                image_manifest_sha256: "4".repeat(64),
                resource_profile_sha256: "5".repeat(64),
                output_checker_sha256: "8".repeat(64),
                resource_class: ex::ResourceClass::Cpu,
                outputs: tiny
                    .outputs
                    .iter()
                    .map(|s| remote::OutputSlot {
                        slot: s.slot.clone(),
                        maximum_bytes: s.maximum_bytes,
                        required_on_success: s.required_on_success,
                    })
                    .collect(),
            },
            specification_sha256: spec.clone(),
            request_sha256: request.clone(),
            reservation_nano_usd: lab_accounting::Money::new(100).unwrap(),
            invocation: reference(&launch),
            prepared_request: reference(&prepared),
        };
        let approval = json_artifact(
            &store,
            json!({"schema_version":1,"budget_id":"b","ceiling_nano_usd":10000,"released_nano_usd":10000}),
        );
        let c = command(
            &store,
            "install",
            "authority.install",
            json!({"budget_id":"b","approval_sha256":approval}),
            &["budget:b".into()],
        );
        run(&mut store, &c);
        let budget: ex::BudgetData =
            serde_json::from_value(store.entity("budget:b").unwrap().unwrap().data).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let document = sb::EnrollmentDocument {
            schema_version: 1,
            profile: sb::PROFILE.into(),
            generation: GENERATION.into(),
            handoff_id: None,
            activation_id: None,
            source_inventory_sha256: "0".repeat(64),
            budget_id: "b".into(),
            released_authority_nano_usd: budget.authority.released(),
            retained_spent_floor_nano_usd: budget.totals.spent_nano_usd,
            retained_hold_floor_nano_usd: budget.totals.reserved_nano_usd,
            maximum_reservation_nano_usd: lab_accounting::Money::new(100).unwrap(),
            aggregate_reservation_nano_usd: lab_accounting::Money::new(300).unwrap(),
            valid_from_unix_seconds: now - 1,
            valid_until_unix_seconds: now + 3600,
            numerical_release_sha256: RELEASE.into(),
            target: transport.target.clone(),
            installed_config_sha256: "1".repeat(64),
            account_workspace_id: "ac-fixture".into(),
            client_reference_sha256: "9".repeat(64),
            ingress_binding_sha256: "a".repeat(64),
            allocation_record_sha256: "c".repeat(64),
        };
        let recipe = transport.target.deployment_sha256.clone();
        let c = command(
            &store,
            "enroll",
            "remote_sandbox.enroll",
            json!({"recipe_sha256":recipe}),
            &[format!("sandbox_enrollment:{recipe}"), "budget:b".into()],
        );
        store.enroll_sandbox_fixture(&c, document).unwrap();
        let scope = json_artifact(
            &store,
            json!({"schema_version":1,"investigation_id":"i","plan_sha256":"a".repeat(64),"budget_id":"b","entries":[{"specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,
            "resource_class":"cpu","maximum_reservation_nano_usd":100,"grant_ids":["spec","instrument","request","training","checkpoint"],"remote_tiny_transport":transport}]}),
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
        let mut keys = keys.to_vec();
        keys.push(format!("sandbox_enrollment:{recipe}"));
        let c = command(
            &store,
            "scope",
            "execution.scope_admit",
            json!({"scope_id":"scope","investigation_id":"i","scope_sha256":scope,"sandbox_enrollment_sha256":recipe}),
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
        let mut keys = keys.to_vec();
        keys.extend([
            format!("sandbox_enrollment:{recipe}"),
            format!("sandbox_usage:{recipe}"),
        ]);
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
            &[
                "attempt:a".into(),
                "budget:b".into(),
                format!("sandbox_enrollment:{recipe}"),
            ],
        );
        run(&mut store, &c);
        let identity = wg::WorkerIdentity {
            schema_version: 2,
            profile: "rust_remote_tiny_worker_identity_v2".into(),
            authority_generation: GENERATION.into(),
            execution_id: "e".into(),
            attempt_id: "a".into(),
            worker_id: "w".into(),
            worker_instance_id: "worker-instance".into(),
            call_id: String::new(),
            input_id: String::new(),
            sandbox: Some(wg::SandboxIdentityV1 {
                sandbox_id: "sb-fixture".into(),
                task_id: "ta-fixture".into(),
            }),
            request_nonce: "7".repeat(64),
        };
        Self {
            store,
            root: root.to_owned(),
            transport,
            identity,
            request,
            instrument,
            launch,
            prepared,
        }
    }
    pub fn verifier(&self) -> FixedWorkerVerifier {
        FixedWorkerVerifier::test_sandbox_fixture(&self.transport.target, RELEASE).unwrap()
    }
    pub fn keys(&self, extra: &[String]) -> Vec<String> {
        let mut keys = vec![
            format!(
                "sandbox_enrollment:{}",
                self.transport.target.deployment_sha256
            ),
            "budget:b".into(),
        ];
        keys.extend_from_slice(extra);
        keys.sort();
        keys.dedup();
        keys
    }
    pub fn start(&mut self) -> Receipt {
        let keys = self.keys(&["attempt:a".into(), "remote_tiny_dispatch:a".into()]);
        let c = command(
            &self.store,
            "consume",
            "attempt.consume_start",
            json!({"attempt_id":"a","worker_id":"w"}),
            &keys,
        );
        let v = match self.store.execution_admission(&c).unwrap() {
            ExecutionAdmission::Pending(s) => s.verify().unwrap(),
            _ => panic!("fresh fixture"),
        };
        let adapter = RemoteAdapterBinding::test_sandbox_fixture(&self.transport.target).unwrap();
        match self
            .store
            .consume_remote_tiny_start(
                v,
                Some(&adapter),
                OwnedDispatch {
                    invocation: self.launch.clone(),
                    prepared_request: self.prepared.clone(),
                },
            )
            .unwrap()
        {
            RemoteStartAdmission::Fresh { receipt, permit } => {
                drop(permit);
                receipt
            }
            _ => panic!("fresh fixture ticket"),
        }
    }
    pub fn phase(
        &mut self,
        id: &str,
        phase: &str,
        state: &str,
        task: Option<&str>,
        on_time: bool,
    ) -> Receipt {
        let consumption = if phase == "bootstrap" {
            "bootstrap"
        } else {
            "consume"
        };
        let receipt = self.store.receipt(consumption).unwrap().unwrap();
        let prepared = if phase == "create" {
            reference(&self.prepared)
        } else if phase == "bootstrap" {
            let i: sb::PhaseIntent = serde_json::from_value(
                self.store
                    .entity("sandbox_bootstrap_intent:a")
                    .unwrap()
                    .unwrap()
                    .data,
            )
            .unwrap();
            i.prepared
        } else {
            reference(b"fixture-only read protobuf")
        };
        let c = command(
            &self.store,
            id,
            "remote_sandbox.observe",
            json!({"attempt_id":"a","observation_id":id,"phase":phase}),
            &[
                sb::phase_key("a", phase).unwrap(),
                format!("sandbox_observation:{id}"),
            ],
        );
        let data = sb::PhaseObservation {
            attempt_id: "a".into(),
            observation_id: id.into(),
            phase: phase.into(),
            state: state.into(),
            sandbox_id: Some("sb-fixture".into()),
            task_id: task.map(str::to_owned),
            prepared,
            source_original: reference(b"unused fixture origin placeholder"),
            raw_response: None,
            consumption_command_id: consumption.into(),
            consumption_sequence: receipt.sequence,
            on_time,
        };
        self.store
            .record_sandbox_fixture_phase(
                &c,
                data,
                Some(if phase == "bootstrap" {
                    Vec::new()
                } else {
                    b"fixture API original; not provider-origin proof".to_vec()
                }),
            )
            .unwrap()
    }
    pub fn bootstrap(&mut self) -> Envelope {
        let (packet, proto) = self.store.sandbox_fixture_bootstrap_bytes("a").unwrap();
        let keys = self.keys(&["sandbox_bootstrap_intent:a".into(), "attempt:a".into()]);
        let c = command(
            &self.store,
            "bootstrap",
            "remote_sandbox.bootstrap_consume",
            json!({"attempt_id":"a","prepared_sha256":sagrada_lab::sha256(&proto),"payload_sha256":sagrada_lab::sha256(&packet)}),
            &keys,
        );
        self.store.consume_sandbox_fixture_bootstrap(&c).unwrap();
        c
    }
    pub fn ready(&mut self) {
        self.start();
        self.phase("create", "create", "created", None, true);
        self.phase("task", "task", "task_observed", Some("ta-fixture"), true);
        self.bootstrap();
        self.phase("boot", "bootstrap", "bootstrapped", None, true);
        self.ack();
    }
    pub fn ack(&mut self) {
        let c = command(
            &self.store,
            "ack",
            "remote_tiny.ack_bind",
            json!({"attempt_id":"a","observation_id":"create"}),
            &[
                sb::phase_key("a", "create").unwrap(),
                "remote_tiny_ack:a".into(),
            ],
        );
        self.store
            .bind_remote_tiny_ack(&c, &self.verifier())
            .unwrap();
    }
    pub fn channel(&self) -> lab_store::worker_gate::WorkerChannelObservation {
        self.verifier()
            .authenticate_sandbox_worker(&self.store, self.identity.clone(), CAPABILITY)
            .unwrap()
    }
    pub fn prepare(&mut self) -> Envelope {
        let keys = self.keys(&[
            "attempt:a".into(),
            "remote_tiny_preparation:p".into(),
            "remote_tiny_instance:worker-instance".into(),
        ]);
        let c = command(
            &self.store,
            "prepare",
            "remote_tiny.prepare_worker",
            json!({"preparation_id":"p","identity":self.identity}),
            &keys,
        );
        let channel = self.channel();
        self.store.prepare_remote_tiny_worker(&c, channel).unwrap();
        c
    }
    pub fn compute_command(&self, id: &str) -> Envelope {
        let keys = self.keys(&[
            "attempt:a".into(),
            "remote_tiny_preparation:p".into(),
            "remote_tiny_compute:a".into(),
        ]);
        command(
            &self.store,
            id,
            "remote_tiny.compute_start",
            json!({"attempt_id":"a","preparation_id":"p","start_nonce":"8".repeat(64)}),
            &keys,
        )
    }
    pub fn compute(&mut self) -> (Envelope, ComputeGrant) {
        let c = self.compute_command("compute");
        let ch = self.channel();
        let g = match self.store.consume_remote_tiny_compute(&c, ch).unwrap() {
            ComputeAdmission::Fresh { permit, .. } => permit.deliver().unwrap(),
            _ => panic!("one fresh grant"),
        };
        (c, g)
    }
    pub fn bundle(&self, g: &ComputeGrant) -> (Vec<u8>, Vec<u8>, Vec<OwnedRemoteOutput>) {
        let context: Value =
            serde_json::from_slice(&self.store.remote_tiny_context("p", &self.identity).unwrap())
                .unwrap();
        let training = lab_core::canonical_record_bytes(
            &json!({"fixture":true,"completed_updates":2,"scientific_validity_established":false}),
        )
        .unwrap();
        let manifest=lab_core::canonical_record_bytes(&json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train","complete":true,"error":null,"request_sha256":self.request,"outputs":[{"name":"training","path":"training.json","sha256":sagrada_lab::sha256(&training),"size_bytes":training.len(),"media_type":"application/json","visibility":"evidence"}],"summary":{"fixture":true}})).unwrap();
        let inputs: BTreeMap<_, _> = context["tiny_instrument"]["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["role"].as_str().unwrap().to_owned(),
                    i["artifact_sha256"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        let checker=lab_core::canonical_record_bytes(&json!({"schema_version":1,"kind":"tiny_local_structure_v1","request_sha256":self.request,"manifest_sha256":sagrada_lab::sha256(&manifest),"input_sha256":inputs,"output_sha256":{"training":sagrada_lab::sha256(&training)},"structural_load_verified":true,"evaluation_binding_verified":false,"model_accepted":false,"scientific_validity_established":false})).unwrap();
        let mut outputs = vec![
            OwnedRemoteOutput {
                slot: "local_checker".into(),
                bytes: checker,
            },
            OwnedRemoteOutput {
                slot: "manifest".into(),
                bytes: manifest,
            },
            OwnedRemoteOutput {
                slot: "training".into(),
                bytes: training,
            },
        ];
        let artifacts:Vec<_>=outputs.iter().map(|o|json!({"name":o.slot,"sha256":sagrada_lab::sha256(&o.bytes),"size_bytes":o.bytes.len(),"media_type":"application/json","visibility":"evidence"})).collect();
        let numerical = json!({"schema_version":1,"profile":"rust_remote_tiny_numerical_report_v1","execution_binding":context["execution_binding"],"request_sha256":self.request,"release_sha256":RELEASE,"manifest_sha256":sagrada_lab::sha256(&outputs[1].bytes),"outcome":"completed","diagnostic_code":null,"child_started":true,"child_reaped":true,"checker_started":true,"checker_reaped":true,"structural_load_verified":true,"output_manifest_verified":true,"model_accepted":false,"scientific_validity_established":false,"elapsed_ns":1,"external_cost_known":false,"artifacts":artifacts});
        let nb = lab_core::canonical_record_bytes(&numerical).unwrap();
        let mut adapter = numerical;
        let map = adapter.as_object_mut().unwrap();
        map.remove("profile");
        map.insert("kind".into(), json!("tiny_remote_adapter_result_v1"));
        map.insert(
            "original_result_sha256".into(),
            json!(sagrada_lab::sha256(&nb)),
        );
        outputs.insert(
            0,
            OwnedRemoteOutput {
                slot: "adapter_result".into(),
                bytes: lab_core::canonical_record_bytes(&adapter).unwrap(),
            },
        );
        let manifest = ResultManifest {
            schema_version: 2,
            profile: "rust_remote_tiny_result_v2".into(),
            identity: self.identity.clone(),
            preparation_id: "p".into(),
            start_nonce: g.start_nonce.clone(),
            compute_nonce: g.compute_nonce.clone(),
            request_sha256: self.request.clone(),
            tiny_instrument_sha256: self.instrument.clone(),
            adapter_release_sha256: RELEASE.into(),
            outcome: ex::LocalOutcome::Completed,
            outputs: outputs
                .iter()
                .map(|o| ex::OutputBinding {
                    slot: o.slot.clone(),
                    artifact_sha256: sagrada_lab::sha256(&o.bytes),
                    size_bytes: o.bytes.len() as u64,
                })
                .collect(),
            diagnostic_code: None,
            numerical_report: reference(&nb),
        };
        (serde_json::to_vec(&manifest).unwrap(), nb, outputs)
    }
    pub fn stage(&mut self, g: &ComputeGrant, outputs: &[OwnedRemoteOutput]) {
        for o in outputs {
            let c = command(
                &self.store,
                &format!("stage-{}", o.slot),
                "remote_tiny.output_stage",
                json!({"attempt_id":"a","preparation_id":"p","compute_nonce":g.compute_nonce,"slot":o.slot,"artifact_sha256":sagrada_lab::sha256(&o.bytes),"size_bytes":o.bytes.len()}),
                &[wg::output_key("a", &o.slot).unwrap()],
            );
            let ch = self.channel();
            self.store
                .stage_remote_tiny_output(&c, ch, o.bytes.clone())
                .unwrap();
        }
    }
    pub fn collect_command(&self) -> Envelope {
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
