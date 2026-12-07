//! Disposable structural-provenance fixtures only. The trusted callback below
//! deliberately returns generated opaque bytes, not a numerical checkpoint.
//! These tests qualify custody, binding and transactional gates; they establish
//! neither tensor load validity nor any learning/scientific result.
include!("support/model_fixture.rs");

#[test]
fn retained_structural_fixture_accepts_once_without_claiming_learning_or_releasing_hold() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    f.collected();
    let cmd = f.model_command();
    let budget = f.store.entity("budget:b").unwrap();
    let proof = f.model_proof().unwrap();
    let receipt = f.store.execute_model(proof).unwrap();
    let model = f.store.entity("accepted_model:m").unwrap().unwrap();
    assert_eq!(model.data["operational_plan_sha256"], PLAN);
    assert_eq!(model.data["numerical_plan_digest"], NUMERICAL);
    assert_eq!(model.data["checkpoint"]["sha256"], f.checkpoint_hash());
    assert_eq!(model.data["completed_updates"], 2);
    assert_eq!(model.data["scientific_claim"], false);
    assert_eq!(model.data["restart_equivalence_established"], false);
    assert_eq!(model.data["source"]["registry_edge_established"], false);
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
    assert_eq!(
        f.store.entity("local_collection:c").unwrap().unwrap().data["model_acceptance"],
        false
    );
    let before = f.store.info().unwrap();
    match f.store.model_admission(&cmd).unwrap() {
        ModelAdmission::Retained(retained) => assert_eq!(retained, receipt),
        _ => panic!("duplicate must return original receipt"),
    }
    assert_eq!(f.store.info().unwrap(), before);
    drop(f);
    let reopened = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(reopened.entity("accepted_model:m").unwrap().unwrap(), model);
    reopened.verify().unwrap();
}

#[test]
fn original_grant_revoked_after_artifact_verification_blocks_model_commit() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    f.collected();
    let proof = f.model_proof().unwrap();
    grant(
        &mut f.store,
        "revoke-training",
        "input-training",
        &f.input_hashes["training_data"],
        false,
    );
    let before = f.store.info().unwrap();
    let budget = f.store.entity("budget:b").unwrap();
    assert!(f.store.execute_model(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
    assert!(f.store.entity("accepted_model:m").unwrap().is_none());
    assert!(f.store.receipt("accept").unwrap().is_none());
}

#[test]
fn conflicting_execution_after_verification_blocks_stale_acceptance() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    f.collected();
    let proof = f.model_proof().unwrap();
    let artifact = f
        .store
        .artifacts()
        .put(b"Generated contradictory observation fixture")
        .unwrap()
        .sha256;
    let conflict = command(
        &f.store,
        "conflict",
        "execution.conflict",
        json!({"execution_id":"e","conflict_id":"contradiction","artifact_sha256":artifact}),
        &[
            "execution:e".into(),
            "execution_conflict:contradiction".into(),
        ],
    );
    execute(&mut f.store, &conflict).unwrap();
    let before = f.store.info().unwrap();
    assert!(f.store.execute_model(proof).is_err());
    assert!(f.model_proof().is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.entity("accepted_model:m").unwrap().is_none());
}

#[test]
fn corrupt_checkpoint_blocks_snapshot_verification_and_reopening_without_repair() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    f.collected();
    let snapshot = match f.store.model_admission(&f.model_command()).unwrap() {
        ModelAdmission::Pending(snapshot) => snapshot,
        _ => panic!("fresh snapshot required"),
    };
    let path = f.store.artifacts().root().join(f.checkpoint_hash());
    std::fs::write(&path, b"corrupted disposable checkpoint").unwrap();
    let before = f.store.info().unwrap();
    assert!(snapshot.verify().is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.entity("accepted_model:m").unwrap().is_none());
    drop(f);
    assert!(Store::open(&dir.path().join("lab.db"), GENERATION).is_err());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"corrupted disposable checkpoint"
    );
}

#[test]
fn accepted_checkpoint_corruption_is_detected_during_restart_replay() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    f.collected();
    let proof = f.model_proof().unwrap();
    f.store.execute_model(proof).unwrap();
    let path = f.store.artifacts().root().join(f.checkpoint_hash());
    std::fs::write(&path, b"corrupt accepted disposable checkpoint").unwrap();
    assert!(f.store.verify().is_err());
    drop(f);
    assert!(Store::open(&dir.path().join("lab.db"), GENERATION).is_err());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"corrupt accepted disposable checkpoint"
    );
}

#[test]
fn generic_collected_cpu_profile_cannot_impersonate_tiny_model_acceptance() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), false);
    f.collected();
    let before = f.store.info().unwrap();
    assert!(f.model_proof().is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.entity("accepted_model:m").unwrap().is_none());
    assert!(f.store.receipt("accept").unwrap().is_none());
}

fn source_scope(f: &mut Fixture, change: &str) -> Envelope {
    source_scope_configured(f, change, false).0
}
fn source_scope_configured(
    f: &mut Fixture,
    change: &str,
    remote: bool,
) -> (
    Envelope,
    Option<(
        lab_core::remote::Instrument,
        lab_store::remote::OwnedDispatch,
    )>,
) {
    f.collected();
    let accepted = f.model_proof().unwrap();
    f.store.execute_model(accepted).unwrap();
    let entity = f.store.entity("accepted_model:m").unwrap().unwrap();
    let source: models::AcceptedModelData = serde_json::from_value(entity.data).unwrap();
    let checkpoint = if change == "checkpoint" {
        f.input_hashes["checkpoint"].clone()
    } else {
        source.checkpoint.sha256.clone()
    };
    let checkpoint_size = f.store.artifacts().read(&checkpoint).unwrap().len();
    let mut expected: Value =
        serde_json::from_slice(&f.store.artifacts().read(&source.binding.sha256).unwrap()).unwrap();
    if change == "arm" {
        expected["arm"] = json!("dense");
    }
    let request=f.store.artifacts().put(&bytes(&json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train",
        "files":[{"name":"training_data","path":"training_data.artifact","sha":source.training_data.sha256},{"name":"checkpoint","path":"checkpoint.artifact","sha":checkpoint}],
        "parameters":{"training_identity":source.training_data_digest,"updates":2,"expected_binding":expected}}))).unwrap().sha256;
    let mut instrument_document = json!({"schema_version":1,"profile":"tiny_revision_cpu_v1","adapter_release_sha256":RELEASE,"timeout_seconds":30,
        "inputs":[{"role":"training_data","artifact_sha256":source.training_data.sha256,"size_bytes":source.training_data.size_bytes,"grant_id":"child-training"},
            {"role":"checkpoint","artifact_sha256":checkpoint,"size_bytes":checkpoint_size,"grant_id":"child-checkpoint"}],
        "outputs":[{"slot":"adapter_result","maximum_bytes":8192,"required_on_success":true},{"slot":"manifest","maximum_bytes":8192,"required_on_success":true}]});
    if remote {
        instrument_document["outputs"]
            .as_array_mut()
            .unwrap()
            .push(json!({"slot":"checkpoint_2","maximum_bytes":32768,"required_on_success":false}));
    }
    let instrument = retain(&f.store, &instrument_document);
    let spec = f
        .store
        .artifacts()
        .put(b"generated accepted-model reuse fixture; not numerical evidence")
        .unwrap()
        .sha256;
    let grants = vec![
        ("child-spec", spec.clone()),
        ("child-instrument", instrument.clone()),
        ("child-request", request.clone()),
        ("child-training", source.training_data.sha256),
        ("child-checkpoint", checkpoint),
    ];
    for (id, hash) in &grants {
        grant(&mut f.store, &format!("grant-{id}"), id, hash, true);
    }
    let grant_ids: Vec<_> = grants.iter().map(|(id, _)| id.to_string()).collect();
    let mut scope_document = json!({"schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b","entries":[{
        "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","maximum_reservation_nano_usd":100,"grant_ids":grant_ids,"source_model_id":"m"}]});
    let transport = if remote {
        let launch = serde_json::to_vec(&lab_store::worker_gate::WorkerLaunch {
            schema_version: 1,
            profile: "rust_remote_tiny_launch_v1".into(),
            authority_generation: GENERATION.into(),
            execution_id: "child".into(),
            attempt_id: "child-attempt".into(),
            worker_id: "child-worker".into(),
            request_nonce: "7".repeat(64),
            request_sha256: request.clone(),
            tiny_instrument_sha256: instrument.clone(),
            adapter_release_sha256: RELEASE.into(),
            worker_release_sha256: "3".repeat(64),
            image_manifest_sha256: "4".repeat(64),
            capability: "d".repeat(64),
        })
        .unwrap();
        let prepared = b"Inert accepted-source transport fixture; not Modal protobuf".to_vec();
        let object = |raw: &[u8]| lab_core::remote::ObjectRef {
            sha256: sagrada_lab::sha256(raw),
            size_bytes: raw.len() as u64,
        };
        let tiny =
            lab_core::tiny::decode_instrument(&f.store.artifacts().read(&instrument).unwrap())
                .unwrap();
        let value = lab_core::remote::Instrument {
            schema_version: 1,
            profile: lab_core::remote::PROFILE.into(),
            transport_profile: lab_core::remote::TRANSPORT_PROFILE.into(),
            target: lab_core::remote::Target {
                sender_config_sha256: "1".repeat(64),
                deployment_sha256: "2".repeat(64),
                function_id: "fu-inert-source".into(),
                sandbox: None,
                worker_release_sha256: "3".repeat(64),
                image_manifest_sha256: "4".repeat(64),
                resource_profile_sha256: "5".repeat(64),
                output_checker_sha256: "6".repeat(64),
                resource_class: lab_core::execution::ResourceClass::Cpu,
                outputs: tiny
                    .outputs
                    .iter()
                    .map(|x| lab_core::remote::OutputSlot {
                        slot: x.slot.clone(),
                        maximum_bytes: x.maximum_bytes,
                        required_on_success: x.required_on_success,
                    })
                    .collect(),
            },
            specification_sha256: spec.clone(),
            request_sha256: request.clone(),
            reservation_nano_usd: lab_accounting::Money::new(100).unwrap(),
            invocation: object(&launch),
            prepared_request: object(&prepared),
        };
        scope_document["entries"][0]["remote_tiny_transport"] =
            serde_json::to_value(&value).unwrap();
        Some((
            value,
            lab_store::remote::OwnedDispatch {
                invocation: launch,
                prepared_request: prepared,
            },
        ))
    } else {
        None
    };
    let scope = retain(&f.store, &scope_document);
    let mut keys = vec![
        "execution_scope:child-scope".into(),
        "investigation:i".into(),
        "budget:b".into(),
        "accepted_model:m".into(),
        models::source_key("c", "checkpoint_2"),
    ];
    keys.extend(grant_ids.iter().map(|id| format!("scientific_grant:{id}")));
    let scope_command = command(
        &f.store,
        "child-scope",
        "execution.scope_admit",
        json!({"scope_id":"child-scope","investigation_id":"i","scope_sha256":scope}),
        &keys,
    );
    execute(&mut f.store, &scope_command).unwrap();
    let mut keys = vec![
        "execution_scope:child-scope".into(),
        "budget:b".into(),
        "execution:child".into(),
        "attempt:child-attempt".into(),
    ];
    keys.extend(grant_ids.iter().map(|id| format!("scientific_grant:{id}")));
    (
        command(
            &f.store,
            "child-submit",
            "execution.submit",
            json!({"execution_id":"child","attempt_id":"child-attempt","scope_id":"child-scope","specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","reservation_nano_usd":100,"replication_of":null}),
            &keys,
        ),
        transport,
    )
}
fn child_proof(
    f: &Fixture,
    command: &Envelope,
) -> Result<lab_store::execution::VerifiedExecutionCommand, LabError> {
    match f.store.execution_admission(command)? {
        ExecutionAdmission::Pending(snapshot) => snapshot.verify(),
        _ => panic!("fresh child proof required"),
    }
}
#[test]
fn accepted_input_binding_is_frozen_and_fresh_grants_survive_historical_grant_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    let mut submit = source_scope(&mut f, "");
    let old = f.input_hashes["training_data"].clone();
    grant(
        &mut f.store,
        "historical-revoke",
        "input-training",
        &old,
        false,
    );
    // Unrelated historical grant changes do not become new-input permission.
    submit.preconditions.insert(
        "budget:b".into(),
        f.store.entity("budget:b").unwrap().unwrap().version,
    );
    let proof = child_proof(&f, &submit).unwrap();
    f.store.execute_execution(proof).unwrap();
    let child = f.store.entity("execution:child").unwrap().unwrap();
    assert_eq!(child.data["source_model"]["model_id"], "m");
    assert_eq!(child.data["source_model"]["completed_updates"], 2);
    assert_eq!(
        child.data["source_model"]["checkpoint"]["sha256"],
        f.checkpoint_hash()
    );
    let claim = command(
        &f.store,
        "child-claim",
        "attempt.claim",
        json!({"attempt_id":"child-attempt","worker_id":"child-worker"}),
        &["attempt:child-attempt".into()],
    );
    execute(&mut f.store, &claim).unwrap();
}

#[cfg(feature = "activation-test-fixtures")]
#[test]
fn accepted_parent_remains_a_numeric_input_after_remote_checkpoint_staging_but_not_provider_context(
) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use lab_store::{
        remote::{EmbeddingReport, RemoteAdapterBinding, RemoteStartAdmission},
        worker_gate::{ComputeAdmission, FixedWorkerVerifier},
    };
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    let (submit, remote) = source_scope_configured(&mut f, "", true);
    let (transport, owned) = remote.unwrap();
    let proof = child_proof(&f, &submit).unwrap();
    f.store.execute_execution(proof).unwrap();
    let claim = command(
        &f.store,
        "child-claim",
        "attempt.claim",
        json!({"attempt_id":"child-attempt","worker_id":"child-worker"}),
        &["attempt:child-attempt".into()],
    );
    execute(&mut f.store, &claim).unwrap();
    let consume = command(
        &f.store,
        "child-consume",
        "attempt.consume_start",
        json!({"attempt_id":"child-attempt","worker_id":"child-worker"}),
        &[
            "attempt:child-attempt".into(),
            "remote_tiny_dispatch:child-attempt".into(),
        ],
    );
    let proof = child_proof(&f, &consume).unwrap();
    let adapter = RemoteAdapterBinding::unqualified_embedding(&transport).unwrap();
    let permit = match f
        .store
        .consume_remote_tiny_start(proof, Some(&adapter), owned)
        .unwrap()
    {
        RemoteStartAdmission::Fresh { permit, .. } => permit,
        _ => panic!("fresh remote child"),
    };
    let private =
        lab_artifacts::ArtifactStore::open(&dir.path().join("lab.db.provider-private")).unwrap();
    let observed=permit.invoke(&adapter,move|invocation|{
        let request=serde_json::to_vec(&json!({"schema_version":1,"profile":"rust_modal_send_ipc_v1","exchange_nonce":"e".repeat(64),"authority_generation":GENERATION,
            "consumption_command_id":"child-consume","consumption_sequence":invocation.ticket.consumption_sequence,"attempt_id":"child-attempt","worker_id":"child-worker","deadline_monotonic_ns":2,
            "prepared_request_base64":STANDARD.encode(&invocation.prepared_request_bytes),"invocation_base64":STANDARD.encode(&invocation.invocation_bytes)})).unwrap();
        let req=private.put(&request).unwrap();let ack=b"simulated source-qualified child ACK";
        let response=serde_json::to_vec(&json!({"schema_version":1,"profile":"rust_modal_send_result_ipc_v1","exchange_nonce":"e".repeat(64),"request_sha256":sagrada_lab::sha256(&invocation.prepared_request_bytes),
            "state":"accepted","reason":"single_input_acknowledged","call_id":"fc-child","input_id":"in-child","raw_ack_base64":STANDARD.encode(ack),"raw_ack_sha256":sagrada_lab::sha256(ack),"raw_ack_size":ack.len()})).unwrap();
        let mut frame=(response.len() as u32).to_be_bytes().to_vec();frame.extend(response);let response=private.put(&frame).unwrap();let ack=private.put(ack).unwrap();
        let raw=lab_core::canonical_record_bytes(&json!({"schema_version":1,"profile":"rust_modal_sidecar_original_v1","wire_request":{"sha256":req.sha256,"size_bytes":req.bytes},"wire_response":{"sha256":response.sha256,"size_bytes":response.bytes},
            "raw_ack":{"sha256":ack.sha256,"size_bytes":ack.bytes},"expected_peer":{"pid":1,"uid":1,"gid":1},"observed_peer":{"pid":1,"uid":1,"gid":1},"request_bytes_written":request.len()+4,
            "io_outcome":"response_complete","observed_monotonic_ns":1,"diagnostic_code":"modal_sidecar_ack_unqualified","external_outcome":"unknown"})).unwrap();
        Ok(EmbeddingReport{raw_response:raw,diagnostic_code:"modal_sidecar_ack_unqualified".into()})
    }).unwrap();
    let c = command(
        &f.store,
        "child-observe",
        "remote_tiny.observe",
        json!({"attempt_id":"child-attempt","observation_id":"child-o"}),
        &["remote_tiny_observation:child-o".into()],
    );
    f.store
        .record_remote_tiny_observation(&c, observed)
        .unwrap();
    let verifier = FixedWorkerVerifier::test_fixture(&transport.target, RELEASE).unwrap();
    let c = command(
        &f.store,
        "child-ack",
        "remote_tiny.ack_bind",
        json!({"attempt_id":"child-attempt","observation_id":"child-o"}),
        &[
            "remote_tiny_observation:child-o".into(),
            "remote_tiny_ack:child-attempt".into(),
        ],
    );
    f.store.bind_remote_tiny_ack(&c, &verifier).unwrap();
    let identity = lab_core::worker_gate::WorkerIdentity {
        schema_version: 1,
        profile: "rust_remote_tiny_worker_identity_v1".into(),
        authority_generation: GENERATION.into(),
        execution_id: "child".into(),
        attempt_id: "child-attempt".into(),
        worker_id: "child-worker".into(),
        worker_instance_id: "child-instance".into(),
        call_id: "fc-child".into(),
        input_id: "in-child".into(),
        sandbox: None,
        request_nonce: "7".repeat(64),
    };
    let c = command(
        &f.store,
        "child-prepare",
        "remote_tiny.prepare_worker",
        json!({"preparation_id":"child-p","identity":identity}),
        &[
            "attempt:child-attempt".into(),
            "remote_tiny_preparation:child-p".into(),
            "remote_tiny_instance:child-instance".into(),
        ],
    );
    f.store
        .prepare_remote_tiny_worker(&c, verifier.observe_worker(identity.clone()).unwrap())
        .unwrap();
    let context: Value =
        serde_json::from_slice(&f.store.remote_tiny_context("child-p", &identity).unwrap())
            .unwrap();
    assert_eq!(context["source_model"]["model_id"], "m");
    let checkpoint = f.checkpoint_hash();
    let raw = f.store.artifacts().read(&checkpoint).unwrap();
    assert_eq!(
        f.store
            .remote_tiny_input("child-p", &identity, "checkpoint")
            .unwrap(),
        raw
    );
    let c = command(
        &f.store,
        "child-compute",
        "remote_tiny.compute_start",
        json!({"attempt_id":"child-attempt","preparation_id":"child-p","start_nonce":"8".repeat(64)}),
        &[
            "attempt:child-attempt".into(),
            "remote_tiny_preparation:child-p".into(),
            "remote_tiny_compute:child-attempt".into(),
        ],
    );
    let grant = match f
        .store
        .consume_remote_tiny_compute(&c, verifier.observe_worker(identity.clone()).unwrap())
        .unwrap()
    {
        ComputeAdmission::Fresh { permit, .. } => permit.deliver().unwrap(),
        _ => panic!("one compute grant"),
    };
    let key = lab_core::worker_gate::output_key("child-attempt", "checkpoint_2").unwrap();
    let c = command(
        &f.store,
        "child-stage",
        "remote_tiny.output_stage",
        json!({"attempt_id":"child-attempt","preparation_id":"child-p","compute_nonce":grant.compute_nonce,"slot":"checkpoint_2","artifact_sha256":checkpoint,"size_bytes":raw.len()}),
        &[key],
    );
    f.store
        .stage_remote_tiny_output(
            &c,
            verifier.observe_worker(identity.clone()).unwrap(),
            raw.clone(),
        )
        .unwrap();
    assert!(f
        .store
        .entity(&format!("private_artifact:{checkpoint}"))
        .unwrap()
        .is_none());
    assert!(f
        .store
        .entity(&format!("provider_restricted_artifact:{checkpoint}"))
        .unwrap()
        .is_some());
    assert_eq!(
        f.store
            .remote_tiny_input("child-p", &identity, "checkpoint")
            .unwrap(),
        raw
    );
    struct Lookup<'a>(&'a Store);
    impl lab_core::StateReader for Lookup<'_> {
        fn entity(&self, k: &str) -> Result<Option<lab_core::Entity>, LabError> {
            self.0.entity(k)
        }
    }
    assert!(lab_core::disclosure::require_disclosable(&Lookup(&f.store), &checkpoint).is_err());
    f.store.verify().unwrap();
    drop(f);
    Store::open(&dir.path().join("lab.db"), GENERATION)
        .unwrap()
        .verify()
        .unwrap();
}
#[test]
fn source_parent_bytes_and_complete_expected_binding_reject_before_reservation() {
    for change in ["checkpoint", "arm"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), true);
        let submit = source_scope(&mut f, change);
        let before = f.store.info().unwrap();
        let budget = f.store.entity("budget:b").unwrap();
        assert!(child_proof(&f, &submit).is_err());
        assert_eq!(f.store.info().unwrap(), before);
        assert_eq!(f.store.entity("budget:b").unwrap(), budget);
        assert!(f.store.entity("execution:child").unwrap().is_none());
    }
}
#[test]
fn fresh_source_grant_revoked_after_verification_rejects_submit_without_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    let submit = source_scope(&mut f, "");
    let proof = child_proof(&f, &submit).unwrap();
    let checkpoint = f.checkpoint_hash();
    grant(
        &mut f.store,
        "current-revoke",
        "child-checkpoint",
        &checkpoint,
        false,
    );
    let before = f.store.info().unwrap();
    let budget = f.store.entity("budget:b").unwrap();
    assert!(f.store.execute_execution(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
}
#[test]
fn fresh_source_grant_revoked_after_claim_blocks_start_and_preserves_hold() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), true);
    let submit = source_scope(&mut f, "");
    execute(&mut f.store, &submit).unwrap();
    let claim = command(
        &f.store,
        "child-claim",
        "attempt.claim",
        json!({"attempt_id":"child-attempt","worker_id":"child-worker"}),
        &["attempt:child-attempt".into()],
    );
    execute(&mut f.store, &claim).unwrap();
    let checkpoint = f.checkpoint_hash();
    grant(
        &mut f.store,
        "current-revoke",
        "child-checkpoint",
        &checkpoint,
        false,
    );
    let consume = command(
        &f.store,
        "child-start",
        "attempt.consume_start",
        json!({"attempt_id":"child-attempt","worker_id":"child-worker"}),
        &["attempt:child-attempt".into()],
    );
    let before = f.store.info().unwrap();
    let budget = f.store.entity("budget:b").unwrap();
    assert!(child_proof(&f, &consume).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
}

#[path = "support/evaluation_faults.rs"]
mod evaluation_faults;
