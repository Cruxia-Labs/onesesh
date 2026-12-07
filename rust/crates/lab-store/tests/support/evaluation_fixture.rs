use lab_core::evaluation;
use lab_store::evaluation::{EvaluationAdmission, VerifiedEvaluationCommand};

struct EvaluationFixture {
    f: Fixture,
    request: String,
    inputs: BTreeMap<String, String>,
    grants: Vec<(String, String)>,
    draw: Option<Value>,
    release: String,
}
impl EvaluationFixture {
    fn new(root: &Path, source_bound: bool) -> Self {
        Self::with_profile(root, source_bound, false)
    }
    fn with_profile(root: &Path, source_bound: bool, prospective: bool) -> Self {
        let release = prospective.then(|| {
            let meta: Value = serde_json::from_str(include_str!(
                "../../../lab-core/src/evaluation/python_fixture.json"
            ))
            .unwrap();
            let mut preimage = meta["release"].clone();
            let hash = preimage
                .as_object_mut()
                .unwrap()
                .remove("release_sha256")
                .unwrap();
            (preimage, hash.as_str().unwrap().to_owned())
        });
        Self::with_draw_release(root, source_bound, release)
    }
    fn with_draw_release(
        root: &Path,
        source_bound: bool,
        release_document: Option<(Value, String)>,
    ) -> Self {
        let prospective = release_document.is_some();
        const TRAIN: &str = "1bc64586e8a26f972812097b64d57e740b3c6e8e4a3ac920c9b046e1d99b4988";
        let mut f =
            Fixture::with_training_digest(root, true, if prospective { TRAIN } else { NUMERICAL });
        f.collected();
        let proof = f.model_proof().unwrap();
        f.store.execute_model(proof).unwrap();
        let model: models::AcceptedModelData =
            serde_json::from_value(f.store.entity("accepted_model:m").unwrap().unwrap().data)
                .unwrap();
        let data = f
            .store
            .artifacts()
            .put(b"generated inert dev bytes, not an actual numerical dataset")
            .unwrap();
        let inputs: BTreeMap<String, String> = BTreeMap::from([
            ("checkpoint".into(), model.checkpoint.sha256.clone()),
            ("training_data".into(), model.training_data.sha256.clone()),
            ("evaluation_data".into(), data.sha256.clone()),
        ]);
        let sizes = BTreeMap::from([
            ("checkpoint", model.checkpoint.size_bytes),
            ("training_data", model.training_data.size_bytes),
            ("evaluation_data", data.bytes),
        ]);
        let files: Vec<_> = inputs
            .iter()
            .map(|(role, hash)| json!({"name":role,"path":format!("{role}.artifact"),"sha":hash}))
            .collect();
        let expected: Value =
            serde_json::from_slice(&f.store.artifacts().read(&model.binding.sha256).unwrap())
                .unwrap();
        let mut params = json!({"evaluation_name":"dev","evaluation_identity":NUMERICAL,
            "training_identity":model.training_data_digest,"expected_binding":expected});
        let mut release = RELEASE.to_owned();
        let mut draw = None;
        if let Some((preimage, self_hash)) = release_document {
            // Only release metadata comes from the qualified environment.
            // All numerical objects and process receipts below are inert fixtures.
            release = retain(&f.store, &preimage);
            assert_eq!(release, self_hash);
            let descriptor = json!({"profile":evaluation::prospective::DRAW,"purpose":"episode","seed":u32::MAX,
                "boundary_sha256":NUMERICAL,"generator_sha256":preimage["source_sha256"]["backends/tiny_data.py"],
                "numpy_version":preimage["numpy_version"],"world_count":256,"primary_metric":"post_edit_mse"});
            params["evaluation_profile"] = json!(evaluation::prospective::DRAW);
            params["draw_descriptor_sha256"] = json!(sagrada_lab::sha256(
                &lab_core::canonical_record_bytes(&descriptor).unwrap()
            ));
            params["draw_descriptor"] = descriptor;
            draw = Some(params["draw_descriptor_sha256"].clone());
        }
        let request=f.store.artifacts().put(&bytes(&json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"evaluate","files":files,
            "parameters":params}))).unwrap().sha256;
        let input_rows:Vec<_>=inputs.iter().map(|(role,hash)|json!({"role":role,"artifact_sha256":hash,"size_bytes":sizes[role.as_str()],"grant_id":format!("eval-{role}")})).collect();
        let slots = [
            "evaluation",
            "predictions",
            "manifest",
            "local_checker",
            "adapter_result",
        ];
        let outputs: Vec<_> = slots
            .iter()
            .map(|slot| json!({"slot":slot,"maximum_bytes":32768,"required_on_success":true}))
            .collect();
        let instrument = retain(
            &f.store,
            &json!({"schema_version":1,"profile":"tiny_revision_cpu_v1","adapter_release_sha256":release,"timeout_seconds":30,"inputs":input_rows,"outputs":outputs}),
        );
        let spec = f
            .store
            .artifacts()
            .put(b"generated inert development evaluation; no numerical claim")
            .unwrap()
            .sha256;
        let mut grants = vec![
            ("eval-spec".to_string(), spec.clone()),
            ("eval-instrument".to_string(), instrument.clone()),
            ("eval-request".to_string(), request.clone()),
        ];
        grants.extend(
            inputs
                .iter()
                .map(|(role, hash)| (format!("eval-{role}"), hash.clone())),
        );
        for (id, hash) in &grants {
            grant(&mut f.store, &format!("grant-{id}"), id, hash, true);
        }
        let ids: Vec<_> = grants.iter().map(|(id, _)| id.clone()).collect();
        let mut entry = json!({"specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","maximum_reservation_nano_usd":100,"grant_ids":ids});
        if source_bound {
            entry["source_model_id"] = json!("m");
        }
        let scope = retain(
            &f.store,
            &json!({"schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b","entries":[entry]}),
        );
        let mut keys = vec![
            "execution_scope:eval-scope".into(),
            "investigation:i".into(),
            "budget:b".into(),
            "accepted_model:m".into(),
            models::source_key("c", "checkpoint_2"),
        ];
        keys.extend(ids.iter().map(|id| format!("scientific_grant:{id}")));
        let cmd = command(
            &f.store,
            "eval-scope",
            "execution.scope_admit",
            json!({"scope_id":"eval-scope","investigation_id":"i","scope_sha256":scope}),
            &keys,
        );
        execute(&mut f.store, &cmd).unwrap();
        keys.retain(|k| k != "investigation:i");
        keys.extend(["execution:eval-e".into(), "attempt:eval-a".into()]);
        let cmd = command(
            &f.store,
            "eval-submit",
            "execution.submit",
            json!({"execution_id":"eval-e","attempt_id":"eval-a","scope_id":"eval-scope","specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","reservation_nano_usd":100,"replication_of":null}),
            &keys,
        );
        execute(&mut f.store, &cmd).unwrap();
        Self {
            f,
            request,
            inputs,
            grants,
            draw,
            release,
        }
    }
    fn collect(&mut self, old_checker: bool) {
        let claim = command(
            &self.f.store,
            "eval-claim",
            "attempt.claim",
            json!({"attempt_id":"eval-a","worker_id":"eval-w"}),
            &["attempt:eval-a".into()],
        );
        execute(&mut self.f.store, &claim).unwrap();
        let consume = command(
            &self.f.store,
            "eval-consume",
            "attempt.consume_start",
            json!({"attempt_id":"eval-a","worker_id":"eval-w"}),
            &["attempt:eval-a".into()],
        );
        let proof = match self.f.store.execution_admission(&consume).unwrap() {
            ExecutionAdmission::Pending(s) => s.verify().unwrap(),
            _ => panic!(),
        };
        let permit = match self.f.store.consume_start(proof).unwrap() {
            StartAdmission::Fresh { permit, .. } => permit,
            _ => panic!(),
        };
        let complete = permit
            .invoke_tiny(|i| {
                Ok(report(
                    i.ticket,
                    &self.request,
                    &self.inputs,
                    old_checker,
                    self.draw.as_ref(),
                    &self.release,
                ))
            })
            .unwrap();
        let cmd = command(
            &self.f.store,
            "eval-collect",
            "attempt.collect_local",
            json!({"attempt_id":"eval-a","collection_id":"eval-c"}),
            &["attempt:eval-a".into(), "local_collection:eval-c".into()],
        );
        let proof = match self
            .f
            .store
            .local_collection_admission(&cmd, complete)
            .unwrap()
        {
            LocalCollectionAdmission::Pending(s) => s.publish().unwrap(),
            _ => panic!(),
        };
        self.f.store.execute_execution(proof).unwrap();
    }
    fn command(&self) -> Envelope {
        let mut keys = vec![
            "accepted_evaluation:ev".into(),
            evaluation::source_key("eval-c"),
            "local_collection:eval-c".into(),
            "execution:eval-e".into(),
            "attempt:eval-a".into(),
            "accepted_model:m".into(),
            models::source_key("c", "checkpoint_2"),
        ];
        keys.extend(
            self.grants
                .iter()
                .map(|(id, _)| format!("scientific_grant:{id}")),
        );
        command(
            &self.f.store,
            "eval-accept",
            "evaluation.accept_tiny",
            json!({"evaluation_id":"ev","collection_id":"eval-c"}),
            &keys,
        )
    }
    fn proof(&self) -> Result<VerifiedEvaluationCommand, LabError> {
        match self.f.store.evaluation_admission(&self.command())? {
            EvaluationAdmission::Pending(s) => s.verify(),
            _ => panic!("fresh evaluation expected"),
        }
    }
    fn output_hash(&self, slot: &str) -> String {
        self.f
            .store
            .entity("local_collection:eval-c")
            .unwrap()
            .unwrap()
            .data["binding"]["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["slot"] == slot)
            .unwrap()["artifact_sha256"]
            .as_str()
            .unwrap()
            .into()
    }
}
fn report(
    ticket: StartTicket,
    request: &str,
    inputs: &BTreeMap<String, String>,
    old_checker: bool,
    draw: Option<&Value>,
    release: &str,
) -> LocalReport {
    let metrics =
        json!({"addressed_mse":0.125,"overall_mse":0.25,"post_edit_mse":0.375,"unrelated_mse":0.5});
    let summary = json!({"model_tensor_digest":NUMERICAL,"data_digest":NUMERICAL,"split":"dev","dtype":"float64","metrics":metrics});
    let mut report = summary.clone();
    report["backend"] = json!("tiny_revision_v1");
    report["world_count"] = json!(256);
    report["valid_post_edit_scalars"] = json!(8192);
    report["limitations"] = json!(evaluation::PRODUCER_LIMITATIONS);
    let mut artifacts = BTreeMap::from([
        ("evaluation".to_string(), bytes(&report)),
        (
            "predictions".to_string(),
            b"opaque fixture, deliberately not an NPZ prediction archive".to_vec(),
        ),
    ]);
    let metadata = |name: &str, body: &[u8]| {
        let media = if name == "predictions" {
            "application/x-npz"
        } else {
            "application/json"
        };
        let visibility = if matches!(name, "predictions" | "evaluation") {
            "development"
        } else {
            "evidence"
        };
        json!({"name":name,"sha256":sagrada_lab::sha256(body),"size_bytes":body.len(),"media_type":media,"visibility":visibility})
    };
    let rows: Vec<_> = artifacts
        .iter()
        .map(|(name, body)| {
            let mut row = metadata(name, body);
            row["path"] = json!(if name == "predictions" {
                "predictions.npz"
            } else {
                "evaluation.json"
            });
            row
        })
        .collect();
    let hashes: BTreeMap<_, _> = artifacts
        .iter()
        .map(|(name, body)| (name.clone(), sagrada_lab::sha256(body)))
        .collect();
    let mut manifest = json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"evaluate","complete":true,"error":null,
        "request_sha256":request,"outputs":rows,"summary":summary});
    if draw.is_some() {
        manifest["worker_source_sha256"] = json!(evaluation::prospective::PRODUCER);
        manifest["isolation"] =
            json!("The caller supplies a private workspace, OS limits and credential isolation.");
    }
    let manifest = bytes(&manifest);
    let manifest_hash = sagrada_lab::sha256(&manifest);
    artifacts.insert("manifest".into(), manifest);
    let mut checker = json!({"schema_version":2,"kind":"tiny_local_development_metrics_v2","request_sha256":request,"manifest_sha256":manifest_hash,"input_sha256":inputs,"output_sha256":hashes,"structural_load_verified":false,"evaluation_binding_verified":true,"metrics_consistency_verified":true,"model_accepted":false,"scientific_validity_established":false});
    if let Some(descriptor) = draw.filter(|_| !old_checker) {
        checker["schema_version"] = json!(3);
        checker["kind"] = json!(evaluation::prospective::CHECKER);
        checker["draw_verification"] = json!({"profile":evaluation::prospective::DRAW,"purpose":"episode",
            "descriptor_sha256":descriptor,"data_artifact_sha256":inputs["evaluation_data"],"data_identity":NUMERICAL,
            "known_content_comparison":{"exact_world_disjoint":true,"exact_episode_disjoint":true,"counts":{"train":4096,"published_dev":256,"draw":256},
                "identities":{"train":"1bc64586e8a26f972812097b64d57e740b3c6e8e4a3ac920c9b046e1d99b4988",
                "published_dev":"556f51554a9c5992732e70e748295fc7471b461b92d29e02d7f6193d3f08fe85","draw":NUMERICAL}},
            "confirmation_comparison":"unknown","other_prior_draws_comparison":"unknown"});
    }
    if old_checker && draw.is_none() {
        checker["schema_version"] = json!(1);
        checker["kind"] = json!("tiny_local_structure_v1");
        checker
            .as_object_mut()
            .unwrap()
            .remove("metrics_consistency_verified");
    }
    artifacts.insert("local_checker".into(), bytes(&checker));
    let rows: Vec<_> = artifacts
        .iter()
        .map(|(name, body)| metadata(name, body))
        .collect();
    artifacts.insert("adapter_result".into(),bytes(&json!({"schema_version":1,"kind":"tiny_adapter_result_v1","execution_binding":{"schema_version":1,"authority_generation":ticket.authority_generation,"execution_id":"eval-e","attempt_id":ticket.attempt_id,"worker_id":ticket.worker_id,"consumption_command_id":ticket.consumption_command_id,"consumption_sequence":ticket.consumption_sequence},"original_result_sha256":NUMERICAL,"request_sha256":request,"release_sha256":release,"manifest_sha256":manifest_hash,"outcome":"completed","diagnostic_code":"inert_metric_custody_fixture","child_started":true,"child_reaped":true,"checker_started":true,"checker_reaped":true,"structural_load_verified":false,"output_manifest_verified":true,"model_accepted":false,"scientific_validity_established":false,"elapsed_ns":0,"local_cost_nano_usd":0,"artifacts":rows})));
    LocalReport {
        outcome: LocalOutcome::Completed,
        outputs: artifacts
            .into_iter()
            .map(|(slot, bytes)| OwnedOutput { slot, bytes })
            .collect(),
        diagnostic_code: Some("inert_metric_custody_fixture".into()),
    }
}
