//! Generated opaque trusted-adapter fixtures. These qualify evaluation custody,
//! provenance and races, never numerical validity. Real metrics are qualified by
//! the separate fixed Python checker and actual-daemon numerical tests.
use super::*;
include!("evaluation_fixture.rs");

#[test]
fn evaluation_is_accepted_once_after_pause_with_decimal_metrics_and_exact_source() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = EvaluationFixture::new(dir.path(), true);
    f.collect(false);
    ordinary(
        &mut f.f.store,
        "pause-eval",
        "investigation.mode",
        json!({"investigation_id":"i","mode":"planning"}),
        &["investigation:i"],
    );
    let cmd = f.command();
    let budget = f.f.store.entity("budget:b").unwrap();
    let proof = f.proof().unwrap();
    let receipt = f.f.store.execute_evaluation(proof).unwrap();
    let accepted = f.f.store.entity("accepted_evaluation:ev").unwrap().unwrap();
    assert!(accepted.data.get("prospective_draw").is_none());
    let mut spurious = accepted.data.clone();
    spurious["prospective_draw"] = Value::Null;
    assert!(serde_json::from_value::<evaluation::AcceptedEvaluationData>(spurious).is_err());
    assert_eq!(accepted.data["metrics"]["post_edit_mse"], "0.375");
    assert_eq!(accepted.data["scientific_validity_established"], false);
    assert_eq!(accepted.data["source"]["kind"], "accepted_model");
    assert_eq!(accepted.data["source"]["binding"]["model_id"], "m");
    assert_eq!(
        accepted.data["report"]["sha256"],
        f.output_hash("evaluation")
    );
    assert_eq!(f.f.store.entity("budget:b").unwrap(), budget);
    let head = f.f.store.info().unwrap();
    match f.f.store.evaluation_admission(&cmd).unwrap() {
        EvaluationAdmission::Retained(r) => assert_eq!(r, receipt),
        _ => panic!(),
    };
    assert_eq!(f.f.store.info().unwrap(), head);
    let mut alias = f.command();
    alias.command_id = "evaluation-alias".into();
    alias.payload["evaluation_id"] = json!("other");
    alias.preconditions.remove("accepted_evaluation:ev");
    alias
        .preconditions
        .insert("accepted_evaluation:other".into(), 0);
    assert!(f.f.store.evaluation_admission(&alias).is_err());
    assert!(f.f.store.execute(&alias).is_err());
    drop(f);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(
        store.entity("accepted_evaluation:ev").unwrap().unwrap(),
        accepted
    );
    store.verify().unwrap();
}
#[test]
fn evaluation_revoked_selected_grant_after_verification_cannot_commit() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = EvaluationFixture::new(dir.path(), true);
    f.collect(false);
    let proof = f.proof().unwrap();
    grant(
        &mut f.f.store,
        "revoke-eval",
        "eval-checkpoint",
        &f.inputs["checkpoint"],
        false,
    );
    let before = f.f.store.info().unwrap();
    assert!(f.f.store.execute_evaluation(proof).is_err());
    assert_eq!(before, f.f.store.info().unwrap());
    assert!(f
        .f
        .store
        .entity("accepted_evaluation:ev")
        .unwrap()
        .is_none());
}
#[test]
fn evaluation_conflict_after_verification_preserves_hold_and_blocks_commit() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = EvaluationFixture::new(dir.path(), true);
    f.collect(false);
    let proof = f.proof().unwrap();
    let hash =
        f.f.store
            .artifacts()
            .put(b"inert conflicting evaluation observation")
            .unwrap()
            .sha256;
    let cmd = command(
        &f.f.store,
        "evaluation-conflict",
        "execution.conflict",
        json!({"execution_id":"eval-e","conflict_id":"eval-conflict","artifact_sha256":hash}),
        &[
            "execution:eval-e".into(),
            "execution_conflict:eval-conflict".into(),
        ],
    );
    execute(&mut f.f.store, &cmd).unwrap();
    let before = f.f.store.info().unwrap();
    let budget = f.f.store.entity("budget:b").unwrap();
    assert!(f.f.store.execute_evaluation(proof).is_err());
    assert!(f.proof().is_err());
    assert_eq!(before, f.f.store.info().unwrap());
    assert_eq!(budget, f.f.store.entity("budget:b").unwrap());
}
#[test]
fn old_checker_and_unbound_checkpoint_are_not_promoted_to_accepted_evaluations() {
    for (source_bound, old) in [(true, true), (false, false)] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = EvaluationFixture::new(dir.path(), source_bound);
        f.collect(old);
        let before = f.f.store.info().unwrap();
        assert!(f.proof().is_err());
        assert_eq!(before, f.f.store.info().unwrap());
    }
}
#[test]
fn evaluation_capability_cannot_cross_stores_or_take_caller_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = EvaluationFixture::new(dir.path(), true);
    f.collect(false);
    let proof = f.proof().unwrap();
    let other = tempfile::tempdir().unwrap();
    let mut store = Store::create(&other.path().join("lab.db"), GENERATION).unwrap();
    assert!(store.execute_evaluation(proof).is_err());
    let mut forged = f.command();
    forged.payload["metrics"] = json!({"post_edit_mse":0});
    assert!(f.f.store.evaluation_admission(&forged).is_err());
}
#[test]
fn corrupt_predictions_block_verification_and_accepted_replay_without_repair() {
    for accepted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = EvaluationFixture::new(dir.path(), true);
        f.collect(false);
        let snapshot = if accepted {
            let p = f.proof().unwrap();
            f.f.store.execute_evaluation(p).unwrap();
            None
        } else {
            match f.f.store.evaluation_admission(&f.command()).unwrap() {
                EvaluationAdmission::Pending(s) => Some(s),
                _ => panic!(),
            }
        };
        let path =
            f.f.store
                .artifacts()
                .root()
                .join(f.output_hash("predictions"));
        std::fs::write(&path, b"corrupt owned predictions").unwrap();
        if let Some(s) = snapshot {
            assert!(s.verify().is_err());
        }
        drop(f);
        assert!(Store::open(&dir.path().join("lab.db"), GENERATION).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"corrupt owned predictions");
    }
}

#[test]
fn prospective_receipt_is_persisted_and_replayed_only_under_the_new_profile() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = EvaluationFixture::with_profile(dir.path(), true, true);
    fixture.collect(false);
    let proof = fixture.proof().unwrap();
    fixture.f.store.execute_evaluation(proof).unwrap();
    let entity = fixture
        .f
        .store
        .entity("accepted_evaluation:ev")
        .unwrap()
        .unwrap();
    let record = &entity.data;
    assert_eq!(record["schema_version"], 2);
    assert_eq!(
        record["acceptance_profile"],
        evaluation::prospective::PROFILE
    );
    assert_eq!(record["checker_profile"], evaluation::prospective::CHECKER);
    let draw = &record["prospective_draw"];
    assert_eq!(
        draw["descriptor_sha256"],
        fixture.draw.as_ref().unwrap().clone()
    );
    assert_eq!(draw["confirmation_comparison"], "unknown");
    assert_eq!(draw["other_prior_draws_comparison"], "unknown");
    let mut downgrade = record.clone();
    downgrade["schema_version"] = json!(1);
    downgrade["acceptance_profile"] = json!(evaluation::PROFILE);
    let value: evaluation::AcceptedEvaluationData = serde_json::from_value(downgrade).unwrap();
    assert!(evaluation::validate_accepted(&value).is_err());
    for (field, slot) in [
        ("report", "evaluation"),
        ("predictions", "predictions"),
        ("manifest", "manifest"),
        ("local_checker", "local_checker"),
    ] {
        assert_eq!(record[field]["sha256"], fixture.output_hash(slot));
    }
    fixture.f.store.verify().unwrap();
}

#[test]
fn prospective_collection_requires_release_preimage_and_its_own_checker() {
    for historical_checker in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut fixture = EvaluationFixture::with_profile(dir.path(), true, true);
        fixture.collect(historical_checker);
        if !historical_checker {
            let path = fixture.f.store.artifacts().root().join(&fixture.release);
            std::fs::remove_file(path).unwrap();
        }
        let head = fixture.f.store.info().unwrap().head;
        assert!(fixture.proof().is_err());
        assert!(fixture
            .f
            .store
            .entity("accepted_evaluation:ev")
            .unwrap()
            .is_none());
        assert_eq!(fixture.f.store.info().unwrap().head, head);
    }
}
