//! Resolver-boundary tests. Execution, artifacts, collection and immutable evaluation
//! come from the same opaque Store acceptance fixture used by model_acceptance.
//! The projected tool call and its recipient below stand in for capture. These
//! tests exercise disclosure; the opaque predictions are not numerical evidence.
use crate as lab_store;
use lab_artifacts::ArtifactStore;
use lab_core::{investigator_tools as tools, Entity};

include!("model_fixture.rs");
include!("evaluation_fixture.rs");

fn row(kind: &str, id: &str, data: Value) -> Entity {
    Entity {
        key: format!("{kind}:{id}"),
        kind: kind.into(),
        version: 1,
        data,
    }
}

fn captured(
    fixture: &EvaluationFixture,
    accepted: &evaluation::AcceptedEvaluationData,
    submit: bool,
) -> tools::Captured {
    let store = &fixture.f.store;
    let grant_id = "read-eval-report";
    let policy = json!({"schema_version":3, "profile":tools::SCIENTIFIC_PROFILE,
        "evidence_grant_ids":[], "executions":[{"execution_id":"eval-e","grant_ids":[grant_id]}],
        "experiment_permit_ids":["permit"],"max_result_bytes":1_048_576});
    let action = if submit {
        tools::ToolAction::SubmitExperiment {
            permit_id: "permit".into(),
        }
    } else {
        tools::ToolAction::Experiment {
            execution_id: "eval-e".into(),
            attempt_id: "eval-a".into(),
            collection_id: "eval-c".into(),
        }
    };
    let name = if submit {
        "submit_experiment"
    } else {
        "experiment_result"
    };
    let batch = row(
        "investigator_tool_batch",
        "batch",
        json!({
            "schema_version":1,"batch_id":"batch","investigator_id":"agent",
            "source_collection_id":"provider-c","source_execution_id":"provider-e","source_request_sha256":PLAN,
            "source_normalized_sha256":PLAN,"source_continuation_sha256":PLAN,"turn_index":0,"policy":policy,
            "calls":[{"call_id":"fixture-call","name":name,"arguments_sha256":PLAN,"action":action}],
            "live_qualified":false
        }),
    );
    let mut entities = vec![batch];
    for key in [
        "execution:eval-e",
        "attempt:eval-a",
        "local_collection:eval-c",
        "scientific_grant:read-eval-report",
    ] {
        entities.push(store.entity(key).unwrap().unwrap());
    }
    if submit {
        let execution: lab_core::execution::ExecutionData = super::parse(&entities[1]).unwrap();
        let output_policy = json!({"schema_version":1, "profile":"qualified_tiny_outputs_v1","slots":["evaluation"]});
        let policy_sha =
            sagrada_lab::sha256(&lab_core::canonical_record_bytes(&output_policy).unwrap());
        let grant = &execution.grant_bindings[0];
        let permit = json!({"schema_version":1,"permit_id":"permit","active":true,"investigation_id":"i",
            "scope_id":execution.scope_id,"scope_version":1,"scope_sha256":execution.scope_sha256,
            "plan_sha256":execution.plan_sha256,"budget_id":execution.budget_id,
            "specification_sha256":execution.specification_sha256,"instrument_sha256":execution.instrument_sha256,
            "request_sha256":execution.request_sha256,"reservation_nano_usd":execution.reservation_nano_usd,
            "hypothesis":grant,"intervention":grant,"evidence":[],"execution_grants":execution.grant_bindings,
            "source_model":execution.source_model,"output_policy":output_policy,"output_policy_sha256":policy_sha});
        let recipient = json!({"schema_version":1,"execution_id":"eval-e","first_attempt_id":"eval-a","permit_id":"permit",
            "permit_version":1,"investigator_id":"agent","investigation_id":"i","human_session_id":"s",
            "source_request_sha256":PLAN,"source_collection_id":"provider-c","source_normalized_sha256":PLAN,
            "batch_id":"batch","call_index":0,"call_id":"fixture-call","arguments_sha256":PLAN,"plan_sha256":execution.plan_sha256,
            "scope_id":execution.scope_id,"scope_sha256":execution.scope_sha256,"specification_sha256":execution.specification_sha256,
            "instrument_sha256":execution.instrument_sha256,"request_sha256":execution.request_sha256,"output_policy_sha256":policy_sha});
        entities.push(row("experiment_permit", "permit", permit));
        entities.push(row("experiment_recipient", "eval-e", recipient));
    }
    tools::Captured {
        matched_reports: vec![],
        start_policy: None,
        entities,
        submission_refusal: None,
        source_policy: None,
        future_policy: None,
        policy_entities: vec![],
        record_read: None,
        prospective_evaluation: Some(accepted.clone()),
        prospective_collection_ids: vec![],
        study_source_heads: Default::default(),
    }
}

fn evaluation(root: &Path) -> (EvaluationFixture, evaluation::AcceptedEvaluationData) {
    let release = include_bytes!("../../fixtures/tiny-mixed-draw-release.json");
    assert_eq!(
        sagrada_lab::sha256(release),
        lab_core::development_draw::RELEASE
    );
    let preimage = serde_json::from_slice(release).unwrap();
    accepted_fixture(EvaluationFixture::with_draw_release(
        root,
        true,
        Some((preimage, lab_core::development_draw::RELEASE.to_owned())),
    ))
}

fn accepted_fixture(
    mut fixture: EvaluationFixture,
) -> (EvaluationFixture, evaluation::AcceptedEvaluationData) {
    fixture.collect(false);
    let verified = fixture.proof().unwrap();
    fixture.f.store.execute_evaluation(verified).unwrap();
    let accepted: evaluation::AcceptedEvaluationData = super::parse(
        &fixture
            .f
            .store
            .entity("accepted_evaluation:ev")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(accepted.checker_profile, evaluation::prospective::CHECKER);
    assert_eq!(
        accepted
            .prospective_draw
            .as_ref()
            .unwrap()
            .descriptor
            .purpose,
        "episode"
    );
    grant(
        &mut fixture.f.store,
        "grant-owned-report",
        "read-eval-report",
        &accepted.report.sha256,
        true,
    );
    (fixture, accepted)
}

#[test]
fn correctly_accepted_cross_platform_v3_release_cannot_advertise_an_episode_result() {
    let home = tempfile::tempdir().unwrap();
    let (fixture, record) =
        accepted_fixture(EvaluationFixture::with_profile(home.path(), true, true));
    assert_ne!(
        record.adapter_release_sha256,
        lab_core::development_draw::RELEASE
    );
    let private = ArtifactStore::create(&home.path().join("resolver-private")).unwrap();
    for submit in [false, true] {
        let capture = captured(&fixture, &record, submit);
        assert!(result(&fixture, &private, capture, true).is_err());
    }
    assert!(std::fs::read_dir(private.root()).unwrap().next().is_none());
}

pub(super) fn accepted_result_fixture(root: &Path) -> (Store, evaluation::AcceptedEvaluationData) {
    let (fixture, accepted) = evaluation(root);
    (fixture.f.store, accepted)
}

fn result(
    fixture: &EvaluationFixture,
    private: &ArtifactStore,
    captured: tools::Captured,
    publish: bool,
) -> Result<tools::ResultData, LabError> {
    let command = command(
        &fixture.f.store,
        "resolve-owned",
        "investigator.tool_resolve",
        json!({"batch_id":"batch","call_index":0}),
        &[],
    );
    match super::resolve(
        &command,
        captured,
        &fixture.f.store.artifacts(),
        private,
        &std::collections::BTreeMap::new(),
        publish,
    )? {
        tools::Evidence::Resolve { result, .. } => Ok(result),
        _ => panic!("expected tool result"),
    }
}

#[test]
fn both_completed_reads_expose_only_the_permitted_report_from_the_accepted_v3_fixture() {
    let home = tempfile::tempdir().unwrap();
    let (fixture, accepted) = evaluation(home.path());
    let private = ArtifactStore::create(&home.path().join("resolver-private")).unwrap();
    for submit in [false, true] {
        let capture = captured(&fixture, &accepted, submit);
        let first = result(&fixture, &private, capture.clone(), true).unwrap();
        assert_eq!(first.status, "completed");
        assert_eq!(first.exposed_evidence, [accepted.report.sha256.clone()]);
        assert_eq!(first.experiment_exposures.len(), usize::from(submit));
        let body: Value =
            serde_json::from_slice(&private.read(&first.result_sha256).unwrap()).unwrap();
        let outputs = body["content"]["outputs"].as_array().unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0]["slot"], "evaluation");
        let bytes = outputs[0]["body"]["content"].as_str().unwrap().as_bytes();
        assert_eq!(
            bytes,
            fixture
                .f
                .store
                .artifacts()
                .read(&accepted.report.sha256)
                .unwrap()
        );
        assert_eq!(sagrada_lab::sha256(bytes), accepted.report.sha256);
        assert_eq!(result(&fixture, &private, capture, false).unwrap(), first);
    }
}

#[test]
fn neither_completed_read_accepts_a_v3_receipt_without_the_original_accepted_metrics() {
    let home = tempfile::tempdir().unwrap();
    let (fixture, accepted) = evaluation(home.path());
    let private = ArtifactStore::create(&home.path().join("resolver-private")).unwrap();
    for submit in [false, true] {
        for altered in ["missing", "metrics", "report", "release", "descriptor"] {
            let mut capture = captured(&fixture, &accepted, submit);
            let evaluation = capture.prospective_evaluation.as_mut().unwrap();
            match altered {
                "missing" => capture.prospective_evaluation = None,
                "metrics" => {
                    evaluation
                        .metrics
                        .insert("post_edit_mse".into(), "0.125".into());
                }
                "report" => evaluation.report.sha256 = accepted.predictions.sha256.clone(),
                "release" => evaluation.adapter_release_sha256 = RELEASE.into(),
                "descriptor" => {
                    evaluation
                        .prospective_draw
                        .as_mut()
                        .unwrap()
                        .descriptor
                        .purpose = "fixture".into()
                }
                _ => unreachable!(),
            }
            assert!(
                result(&fixture, &private, capture, true).is_err(),
                "{submit} {altered}"
            );
        }
    }
    assert!(std::fs::read_dir(private.root()).unwrap().next().is_none());
}

#[test]
fn both_report_only_reads_verify_the_original_undisclosed_predictions() {
    let home = tempfile::tempdir().unwrap();
    let (fixture, accepted) = evaluation(home.path());
    let private = ArtifactStore::create(&home.path().join("resolver-private")).unwrap();
    let predictions = fixture
        .f
        .store
        .artifacts()
        .root()
        .join(&accepted.predictions.sha256);
    std::fs::write(predictions, b"replaced predictions").unwrap();
    for submit in [false, true] {
        let capture = captured(&fixture, &accepted, submit);
        assert!(result(&fixture, &private, capture, true).is_err());
    }
    assert!(std::fs::read_dir(private.root()).unwrap().next().is_none());
}

#[test]
fn both_tool_paths_withhold_all_bodies_on_failed_or_conflicting_results() {
    let home = tempfile::tempdir().unwrap();
    let (fixture, accepted) = evaluation(home.path());
    let private = ArtifactStore::create(&home.path().join("resolver-private")).unwrap();
    for submit in [false, true] {
        for conflict in [false, true] {
            let mut capture = captured(&fixture, &accepted, submit);
            capture.prospective_evaluation = None;
            if conflict {
                capture
                    .entities
                    .iter_mut()
                    .find(|e| e.kind == "execution")
                    .unwrap()
                    .data["hard_conflict"] = json!(true);
            } else {
                capture
                    .entities
                    .iter_mut()
                    .find(|e| e.kind == "local_collection")
                    .unwrap()
                    .data["binding"]["outcome"] = json!("failed");
            }
            let resolved = result(&fixture, &private, capture, true);
            if !submit && conflict {
                assert!(resolved.is_err());
                continue;
            }
            let refused = resolved.unwrap();
            assert!(matches!(refused.status.as_str(), "uncertain" | "refused"));
            assert!(refused.exposed_evidence.is_empty());
            let body: Value =
                serde_json::from_slice(&private.read(&refused.result_sha256).unwrap()).unwrap();
            assert!(body["content"]["outputs"]
                .as_array()
                .is_none_or(Vec::is_empty));
        }
    }
}
