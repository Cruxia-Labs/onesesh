use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use chrono::{DateTime, Utc};
use sagrada_core::{
    Concept, ConceptId, ConceptStatus, EvolutionOperation, OperationSource, Relation, RelationId,
    RelationType,
};
use sagrada_lab::{self as science, ChangeArtifact, NativeChangeRequest, NativeHistory};
use serde_json::Value;
use uuid::Uuid;

const FIXED_TIME: &str = "2026-10-25T00:00:00Z";

fn command(kind: &str, pairs: &[(&str, &Path)]) -> Output {
    let mut process = Command::new(env!("CARGO_BIN_EXE_sagrada-lab"));
    process.arg(kind);
    for (name, path) in pairs {
        process.arg(name).arg(path);
    }
    process.output().expect("run actual scientific client")
}

fn success(kind: &str, pairs: &[(&str, &Path)], output: &Path) -> Value {
    let response = command(kind, pairs);
    assert!(
        response.status.success(),
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    assert!(response.stderr.is_empty());
    let receipt: Value = serde_json::from_slice(&response.stdout).unwrap();
    let bytes = fs::read(output).unwrap();
    assert_eq!(receipt["operation"], kind);
    assert_eq!(receipt["output_sha256"], science::sha256(&bytes));
    assert_eq!(receipt["output_size_bytes"], bytes.len());
    assert_eq!(receipt["activation_authorized"], false);
    receipt
}

fn concept(number: u128, term: &str, definition: &str) -> Concept {
    Concept {
        id: ConceptId::from_uuid(Uuid::from_u128(number)),
        term: term.into(),
        definition: definition.into(),
        confidence: 0.8,
        status: ConceptStatus::Active,
        created_at: FIXED_TIME.parse::<DateTime<Utc>>().unwrap(),
        source_evidence: vec![],
    }
}

fn step(
    directory: &Path,
    index: usize,
    history: &NativeHistory,
    operation: EvolutionOperation,
) -> ChangeArtifact {
    let history_path = directory.join(format!("history-{index}.json"));
    let request_path = directory.join(format!("request-{index}.json"));
    let change_path = directory.join(format!("change-{index}.json"));
    let report_path = directory.join(format!("verification-{index}.json"));
    let history_bytes = science::encode_history(history).unwrap();
    let request = NativeChangeRequest {
        schema_version: 1,
        profile: science::NATIVE_PROFILE.into(),
        history_sha256: science::sha256(&history_bytes),
        operation,
        timestamp: FIXED_TIME.parse().unwrap(),
        source: OperationSource::UserExplicit,
    };
    let request_bytes = science::encode_request(&request).unwrap();
    fs::write(&history_path, &history_bytes).unwrap();
    fs::write(&request_path, &request_bytes).unwrap();
    success(
        "evaluate",
        &[
            ("--history", &history_path),
            ("--request", &request_path),
            ("--out", &change_path),
        ],
        &change_path,
    );
    let change_bytes = fs::read(&change_path).unwrap();
    let expected = science::verify_change(&history_bytes, &request, &change_bytes).unwrap();
    success(
        "verify",
        &[
            ("--history", &history_path),
            ("--request", &request_path),
            ("--change", &change_path),
            ("--out", &report_path),
        ],
        &report_path,
    );
    assert_eq!(
        fs::read(&report_path).unwrap(),
        science::encode_verified_change(&expected).unwrap()
    );
    assert_eq!(fs::read(&history_path).unwrap(), history_bytes);
    assert_eq!(fs::read(&request_path).unwrap(), request_bytes);
    let change = science::decode_change(&change_bytes).unwrap();
    assert_eq!(
        &change.history.records[..history.records.len()],
        history.records.as_slice()
    );
    change
}

#[test]
fn independent_client_runs_real_native_assert_refine_and_revision() {
    let temporary = tempfile::tempdir().unwrap();
    let a = concept(
        1,
        "provisional measurement",
        "The first measurement is provisional.",
    );
    let b = concept(
        2,
        "conflicting measurement",
        "A second measurement conflicts.",
    );
    let first = step(
        temporary.path(),
        0,
        &NativeHistory::default(),
        EvolutionOperation::Assert { concept: a.clone() },
    );
    let second = step(
        temporary.path(),
        1,
        &first.history,
        EvolutionOperation::Assert { concept: b.clone() },
    );
    let mut relation = Relation::new(a.id.clone(), b.id.clone(), RelationType::Contradicts, 0.75);
    relation.id = RelationId::from_uuid(Uuid::from_u128(3));
    let third = step(
        temporary.path(),
        2,
        &second.history,
        EvolutionOperation::Relate { relation },
    );
    let fourth = step(
        temporary.path(),
        3,
        &third.history,
        EvolutionOperation::Refine {
            concept_id: a.id.clone(),
            new_definition: "The first measurement includes its units.".into(),
            evidence: vec![],
        },
    );
    let refined = science::reconstruct(&science::encode_history(&fourth.history).unwrap()).unwrap();
    assert_eq!(
        refined.relations.len(),
        1,
        "Refine must not impersonate contradiction repair"
    );
    let fifth = step(
        temporary.path(),
        4,
        &fourth.history,
        EvolutionOperation::Revise {
            concept_id: a.id.clone(),
            new_definition: "Revised after resolving the declared conflict.".into(),
            conflict_set: vec![b.id.clone()],
            evidence: vec![],
        },
    );
    let resulting_bytes = science::encode_history(&fifth.history).unwrap();
    let state = science::reconstruct(&resulting_bytes).unwrap();
    assert_eq!(
        state.concepts[&a.id].definition,
        "Revised after resolving the declared conflict."
    );
    assert_eq!(state.concepts[&b.id], b);
    assert!(state.relations.is_empty());
    assert_eq!(fifth.history.records.len(), 5);
    assert_ne!(first.resulting_state_hash, fifth.resulting_state_hash);

    let history_path = temporary.path().join("final-history.json");
    let provenance_path = temporary.path().join("provenance.json");
    fs::write(&history_path, &resulting_bytes).unwrap();
    success(
        "provenance",
        &[("--history", &history_path), ("--out", &provenance_path)],
        &provenance_path,
    );
    let expected =
        science::encode_provenance(&science::provenance(&resulting_bytes).unwrap()).unwrap();
    assert_eq!(fs::read(&provenance_path).unwrap(), expected);
    assert_eq!(fs::read(&history_path).unwrap(), resulting_bytes);
}

#[test]
fn independent_reassessment_preserves_claims_and_dependency_meanings() {
    let temporary = tempfile::tempdir().unwrap();
    let source = include_bytes!("../../sagrada-lab/fixtures/reassessment-request.json");
    let request_path = temporary.path().join("reassessment.json");
    let output_path = temporary.path().join("report.json");
    fs::write(&request_path, source).unwrap();
    success(
        "reassess",
        &[("--request", &request_path), ("--out", &output_path)],
        &output_path,
    );
    let request = science::decode_reassessment_request(source).unwrap();
    let report = science::reassessment(&request).unwrap();
    assert!(!report.affected.is_empty());
    assert!(report
        .affected
        .iter()
        .all(|record| record.status == "needs_reassessment"));
    assert!(report
        .affected
        .iter()
        .flat_map(|record| &record.reasons)
        .any(|reason| reason.dependency_kind == science::DependencyKind::Inferred));
    assert_eq!(
        fs::read(&output_path).unwrap(),
        science::encode_reassessment_report(&report).unwrap()
    );
    assert_eq!(fs::read(&request_path).unwrap(), source);
}

fn shared_assertion(temporary: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let history = temporary.join("history.json");
    let request = temporary.join("request.json");
    let output = temporary.join("change.json");
    fs::write(
        &history,
        include_bytes!("../../sagrada-lab/fixtures/empty-history.json"),
    )
    .unwrap();
    fs::write(
        &request,
        include_bytes!("../../sagrada-lab/fixtures/assert-request.json"),
    )
    .unwrap();
    success(
        "evaluate",
        &[
            ("--history", &history),
            ("--request", &request),
            ("--out", &output),
        ],
        &output,
    );
    (history, request, output)
}

#[test]
fn tampered_result_is_rejected_without_publishing_a_report() {
    let temporary = tempfile::tempdir().unwrap();
    let (history, request, output) = shared_assertion(temporary.path());
    let mut artifact = science::decode_change(&fs::read(&output).unwrap()).unwrap();
    artifact.resulting_state_hash = "0".repeat(64);
    let tampered = temporary.path().join("tampered.json");
    fs::write(&tampered, science::encode_change(&artifact).unwrap()).unwrap();
    let report = temporary.path().join("report.json");
    let response = command(
        "verify",
        &[
            ("--history", &history),
            ("--request", &request),
            ("--change", &tampered),
            ("--out", &report),
        ],
    );
    assert!(!response.status.success());
    assert!(response.stdout.is_empty());
    let error: Value = serde_json::from_slice(&response.stderr).unwrap();
    assert_eq!(error["error"], "scientific_verification_failed");
    assert!(!report.exists());
}

#[test]
fn altered_justification_with_retained_chain_is_rejected_by_both_commands() {
    let temporary = tempfile::tempdir().unwrap();
    let (history, request, output) = shared_assertion(temporary.path());
    let original_artifact = fs::read(&output).unwrap();
    let original_history = fs::read(&history).unwrap();
    let original_request = fs::read(&request).unwrap();
    let mut artifact = science::decode_change(&original_artifact).unwrap();
    let retained_chain = artifact.history.records[0].chain_hash.clone();
    assert_ne!(
        artifact.history.records[0].justification.minimality_score,
        0.125
    );

    // Alter a finite supplied justification without altering its native chain.
    // Refresh only the outer provenance digest, so replay or matching outer
    // hashes alone cannot detect this corruption.
    artifact.history.records[0].justification.minimality_score = 0.125;
    let altered_history = science::encode_history(&artifact.history).unwrap();
    artifact.provenance.history_sha256 = science::sha256(&altered_history);
    assert_eq!(artifact.history.records[0].chain_hash, retained_chain);
    let altered_artifact = science::encode_change(&artifact).unwrap();
    let tampered_change = temporary.path().join("altered-justification.json");
    let tampered_history = temporary.path().join("altered-history.json");
    fs::write(&tampered_change, &altered_artifact).unwrap();
    fs::write(&tampered_history, &altered_history).unwrap();

    let verification = temporary.path().join("rejected-verification.json");
    let provenance = temporary.path().join("rejected-provenance.json");
    let checks = [
        (
            "verify",
            vec![
                ("--history", history.as_path()),
                ("--request", request.as_path()),
                ("--change", tampered_change.as_path()),
                ("--out", verification.as_path()),
            ],
            verification.as_path(),
        ),
        (
            "provenance",
            vec![
                ("--history", tampered_history.as_path()),
                ("--out", provenance.as_path()),
            ],
            provenance.as_path(),
        ),
    ];
    for (kind, pairs, report) in checks {
        let response = command(kind, &pairs);
        assert!(
            !response.status.success(),
            "{kind} accepted altered evidence"
        );
        assert!(response.stdout.is_empty());
        let error: Value = serde_json::from_slice(&response.stderr).unwrap();
        assert_eq!(error["error"], "native_operation_rejected");
        assert!(!report.exists(), "{kind} published a rejected report");
    }
    assert_eq!(fs::read(&output).unwrap(), original_artifact);
    assert_eq!(fs::read(&history).unwrap(), original_history);
    assert_eq!(fs::read(&request).unwrap(), original_request);
    assert_eq!(fs::read(&tampered_change).unwrap(), altered_artifact);
    assert_eq!(fs::read(&tampered_history).unwrap(), altered_history);
}

#[test]
fn existing_outputs_and_input_bytes_remain_unchanged() {
    let temporary = tempfile::tempdir().unwrap();
    let (history, request, output) = shared_assertion(temporary.path());
    let original = fs::read(&output).unwrap();
    let history_original = fs::read(&history).unwrap();
    let request_original = fs::read(&request).unwrap();
    let response = command(
        "evaluate",
        &[
            ("--history", &history),
            ("--request", &request),
            ("--out", &output),
        ],
    );
    assert!(!response.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&response.stderr).unwrap()["error"],
        "output_already_exists"
    );
    assert_eq!(fs::read(&output).unwrap(), original);
    assert_eq!(fs::read(&history).unwrap(), history_original);
    assert_eq!(fs::read(&request).unwrap(), request_original);
}

#[test]
fn unsupported_and_malformed_inputs_have_sanitized_errors() {
    let temporary = tempfile::tempdir().unwrap();
    let history = temporary.path().join("history.json");
    fs::write(
        &history,
        include_bytes!("../../sagrada-lab/fixtures/empty-history.json"),
    )
    .unwrap();
    let request = temporary.path().join("request.json");
    let output = temporary.path().join("output.json");
    let mut value: Value = serde_json::from_slice(include_bytes!(
        "../../sagrada-lab/fixtures/assert-request.json"
    ))
    .unwrap();
    value["profile"] = Value::String("private-input-must-not-appear-in-errors".into());
    fs::write(&request, serde_json::to_vec(&value).unwrap()).unwrap();
    let response = command(
        "evaluate",
        &[
            ("--history", &history),
            ("--request", &request),
            ("--out", &output),
        ],
    );
    assert!(!response.status.success());
    assert!(!String::from_utf8_lossy(&response.stderr).contains("private-input"));
    assert_eq!(
        serde_json::from_slice::<Value>(&response.stderr).unwrap()["error"],
        "scientific_profile_unsupported"
    );
    assert!(!output.exists());
    fs::write(&request, b"{\"schema_version\":1,\"schema_version\":1}").unwrap();
    let response = command(
        "evaluate",
        &[
            ("--history", &history),
            ("--request", &request),
            ("--out", &output),
        ],
    );
    assert!(!response.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&response.stderr).unwrap()["error"],
        "scientific_input_invalid"
    );
    assert!(!output.exists());
}
