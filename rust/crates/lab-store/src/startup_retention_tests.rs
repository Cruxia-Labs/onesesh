//! Disposable SQLite/private archive custody only. No systemd, SDK, financial
//! authority, provider effect or authentic source observation is manufactured.
use super::*;
use lab_artifacts::{PartitionedPublicationPlanV2, PublicationLimits};
use std::os::unix::fs::PermissionsExt;

fn plan(preparation_bytes: u64, preparation_files: u64) -> PartitionedPublicationPlanV2 {
    PartitionedPublicationPlanV2 {
        allocation_identity_sha256: "a".repeat(64),
        baseline_ceiling: PublicationLimits { maximum_payload_bytes: 1024 * 1024, maximum_files: 1024 },
        preparation_growth: PublicationLimits { maximum_payload_bytes: preparation_bytes, maximum_files: preparation_files },
        old_collection_growth: PublicationLimits { maximum_payload_bytes: 1024 * 1024, maximum_files: 16 },
        new_lifecycle_growth: PublicationLimits { maximum_payload_bytes: 1024 * 1024, maximum_files: 16 },
    }
}
fn fixture() -> (tempfile::TempDir, Store) {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::create(&temp.path().join("startup.db"), "startup-tests").unwrap();
    store.private_archives.put_with_partitioned_allowance(b"explicit fixture guard",
        &plan(256 * 1024 * 1024, 1024)).unwrap();
    (temp, store)
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: serde_json::Value, keys: &[&str]) {
    let command = Envelope { schema_version: 2, command_id: id.into(), expected_head: None,
        preconditions: keys.iter().map(|key| ((*key).into(), store.entity(key).unwrap().map_or(0, |e| e.version))).collect(),
        command_type: kind.into(), payload };
    store.execute(&command).unwrap();
}
fn corrupt_object(store: &Store, sha: &str) {
    // Deliberately corrupt a disposable private object, without asking the
    // production implementation to repair, overwrite or reset any allowance.
    let path = store.private_archives.root().join(sha);
    std::fs::write(&path, b"fixture-corrupt-private-object").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn raw_command(store: &Store, sha: &str) -> Envelope {
    Envelope { schema_version: 2, command_id: "untrusted-custody-command".into(),
        expected_head: Some(store.info().unwrap().head), preconditions: BTreeMap::new(),
        command_type: core::COMMAND.into(), payload: json!({"manifest_sha256":sha}) }
}

#[test]
fn preflight_never_installs_or_borrows_a_publication_guard() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::create(&temp.path().join("none.db"), "no-guard").unwrap();
    let before = store.info().unwrap();
    assert!(store.prepare_startup_failure_retention().is_err());
    assert_eq!(before, store.info().unwrap());
    assert!(store.private_archives.partitioned_publication_status().is_err());
    store.private_archives.put_with_publication_allowance(b"v1 fixture", PublicationLimits {
        maximum_payload_bytes: 256 * 1024 * 1024, maximum_files: 1024,
    }).unwrap();
    assert!(store.prepare_startup_failure_retention().is_err());
    assert!(store.private_archives.publication_allowance_status().is_ok());

    let small = Store::create(&temp.path().join("small.db"), "small-preparation").unwrap();
    small.private_archives.put_with_partitioned_allowance(b"fixture guard",
        &plan(128 * 1024 * 1024, 1024)).unwrap();
    let status = small.private_archives.partitioned_publication_status().unwrap();
    assert!(small.prepare_startup_failure_retention().is_err());
    assert_eq!(status, small.private_archives.partitioned_publication_status().unwrap());
    let names = Store::create(&temp.path().join("names.db"), "small-names").unwrap();
    names.private_archives.put_with_partitioned_allowance(b"fixture guard",
        &plan(256 * 1024 * 1024, 34)).unwrap();
    assert!(names.prepare_startup_failure_retention().is_err());
}

#[test]
fn paused_custody_classifies_full_closure_and_uses_current_cas_with_original_head_context() {
    let (_temp, mut store) = fixture();
    ordinary(&mut store, "pause", "lab.pause", json!({"paused":true}), &["lab:control"]);
    let observed = store.info().unwrap();
    let sink = store.prepare_startup_failure_retention().unwrap();
    let source = b"opaque private startup source, not a trusted observation";
    let supplied_manifest = b"opaque module-specific failure metadata";
    // A duplicate already stored publicly must still be blocked by canonical
    // administrative classification after the custody commit.
    let public_duplicate = store.artifacts.put(source).unwrap();
    ordinary(&mut store, "session", "session.create", json!({"session_id":"human"}), &["session:human"]);
    let before = store.info().unwrap();
    let usage = store.private_archives.partitioned_publication_status().unwrap();
    let parts = [StartupFailurePart::new("source-original", source).unwrap(),
        StartupFailurePart::new("startup-failure", supplied_manifest).unwrap()];
    let retained = store.retain_startup_failure(&sink, "main_ingress", &parts).unwrap();
    assert_eq!(retained.receipt().sequence, before.sequence + 1);
    let entity = store.entity(&format!("startup_failure:{}", retained.manifest().sha256)).unwrap().unwrap();
    let data: core::RetainedData = serde_json::from_value(entity.data).unwrap();
    assert_eq!(data.document.observed_head, observed.head);
    assert_eq!(data.document.observed_sequence, observed.sequence);
    assert_eq!(data.document.stage, "main_ingress");
    assert_eq!(store.entity("lab:control").unwrap().unwrap().data["paused"], true);
    assert!(store.entity("budget:alpha").unwrap().is_none());
    assert!(store.require_public_artifact(&public_duplicate.sha256).is_err());
    for (sha, size) in core::archive_references(&data).unwrap() {
        assert!(store.require_public_artifact(&sha).is_err());
        let classification = store.entity(&format!("private_archive:{sha}")).unwrap().unwrap();
        assert_eq!(classification.data["classification"], core::PRIVATE_CLASS);
        assert_eq!(classification.data["bytes"], size);
    }
    let after_usage = store.private_archives.partitioned_publication_status().unwrap();
    assert_eq!(after_usage.old_collection_charged, usage.old_collection_charged);
    assert_eq!(after_usage.new_lifecycle_charged, usage.new_lifecycle_charged);
    assert_eq!(after_usage.preparation_charged.maximum_files, usage.preparation_charged.maximum_files + 6);
    let receipt = retained.receipt().clone();
    ordinary(&mut store, "other-session", "session.create", json!({"session_id":"other"}), &["session:other"]);
    let repeat_head = store.info().unwrap();
    let repeated = store.retain_startup_failure(&sink, "main_ingress", &parts).unwrap();
    assert_eq!(repeated.receipt(), &receipt);
    assert_eq!(repeat_head, store.info().unwrap());
    assert_eq!(after_usage, store.private_archives.partitioned_publication_status().unwrap());
    let changed = store.retain_startup_failure(&sink, "main_listener", &parts).unwrap_err();
    assert_eq!(changed.diagnostic_code(), "changed_retention_request");
    assert_eq!(repeat_head, store.info().unwrap());
    store.verify().unwrap();
}

#[test]
fn raw_json_cannot_admit_private_custody_or_bypass_idempotency_conflicts() {
    let (_temp, mut store) = fixture();
    let c = raw_command(&store, &"0".repeat(64));
    assert!(store.execute(&c).is_err());
    assert!(lab_core::decide(&c, &SqlReader(&store.connection)).is_err());
    let sink = store.prepare_startup_failure_retention().unwrap();
    let parts = [StartupFailurePart::new("inspection-failure", b"bounded fixture bytes").unwrap()];
    let retained = store.retain_startup_failure(&sink, "inspection", &parts).unwrap();
    let evidence = core::Evidence { retained: build_retained(&sink, "inspection", &parts).unwrap() };
    let original = sink.progress.borrow().as_ref().unwrap().command.clone().unwrap();
    let mut changed = original.clone();
    changed.payload = json!({"manifest_sha256":"f".repeat(64)});
    let before = store.info().unwrap();
    let error = store.commit_bound_all_with_startup(&changed, None, None, None, None,
        None, None, None, None, None, None, None, None, None, None, None, Some(&evidence)).unwrap_err();
    assert!(matches!(error, LabError::Conflict(_)));
    assert_eq!(before, store.info().unwrap());
    assert_eq!(store.receipt(&original.command_id).unwrap().unwrap(), *retained.receipt());
    assert!(store.execute(&original).is_err());
    store.verify().unwrap();
}

#[test]
fn changed_guard_usage_or_another_store_cannot_reuse_startup_preparation() {
    let (_temp, mut store) = fixture();
    let sink = store.prepare_startup_failure_retention().unwrap();
    store.private_archives.put(b"unrelated preparation publication").unwrap();
    let before = store.info().unwrap();
    let status = store.private_archives.partitioned_publication_status().unwrap();
    let parts = [StartupFailurePart::new("inspection-failure", b"private fixture").unwrap()];
    let refused = store.retain_startup_failure(&sink, "inspection", &parts).unwrap_err();
    assert_eq!(refused.diagnostic_code(), "preparation_changed_or_unavailable");
    assert!(refused.publication_metadata().is_empty());
    assert_eq!(before, store.info().unwrap());
    assert_eq!(status, store.private_archives.partitioned_publication_status().unwrap());
    let (_other_temp, mut other) = fixture();
    let other_before = other.info().unwrap();
    assert!(other.retain_startup_failure(&sink, "inspection", &parts).is_err());
    assert_eq!(other_before, other.info().unwrap());
}

#[test]
fn invalid_names_stages_duplicates_and_aggregate_bounds_do_not_publish() {
    let (_temp, mut store) = fixture();
    let sink = store.prepare_startup_failure_retention().unwrap();
    let before = store.private_archives.partitioned_publication_status().unwrap();
    assert!(StartupFailurePart::new("credentials", b"never admitted").is_err());
    assert!(StartupFailurePart::new("source-original", b"").is_err());
    let large = vec![0u8; core::MAX_PART_BYTES as usize + 1];
    assert!(StartupFailurePart::new("source-original", &large).is_err());
    let duplicate = [StartupFailurePart::new("source-original", b"one").unwrap(),
        StartupFailurePart::new("source-original", b"two").unwrap()];
    assert!(store.retain_startup_failure(&sink, "inspection", &duplicate).is_err());
    let valid = [StartupFailurePart::new("source-original", b"source fixture").unwrap()];
    assert!(store.retain_startup_failure(&sink, "caller-defined-stage", &valid).is_err());
    let bounded = &large[..core::MAX_PART_BYTES as usize];
    let aggregate: Vec<_> = ["source-original", "identity-original", "identity-exchange", "failed-manager", "daemon-manager"]
        .iter().map(|name| StartupFailurePart::new(name, bounded).unwrap()).collect();
    assert!(store.retain_startup_failure(&sink, "inspection", &aggregate).is_err());
    assert_eq!(before, store.private_archives.partitioned_publication_status().unwrap());
    assert_eq!(store.info().unwrap().sequence, 0);
    // Validation refusal occurs before the one publication attempt is consumed.
    store.retain_startup_failure(&sink, "inspection", &valid).unwrap();
}

#[test]
fn full_part_set_is_admitted_before_it_can_reach_the_digest_helper() {
    // This exercises the pure helper boundary used before the sole digest
    // loop. It supplies no provider/manager proof or alternate hash callback.
    let count: Vec<_> = (0..core::MAX_PARTS + 1).map(|_| StartupFailurePart {
        name: "source-original", bytes: b"bounded fixture",
    }).collect();
    assert!(matches!(admit_parts(&count).err().unwrap(), LabError::Invalid(message)
        if message == "startup custody part count refused"));
    let duplicate = [StartupFailurePart { name: "source-original", bytes: b"one" },
        StartupFailurePart { name: "source-original", bytes: b"two" }];
    assert!(admit_parts(&duplicate).is_err());
    let invalid = [StartupFailurePart { name: "credentials", bytes: b"never selected" }];
    assert!(admit_parts(&invalid).is_err());
    let empty = [StartupFailurePart { name: "source-original", bytes: b"" }];
    assert!(admit_parts(&empty).is_err());
    let bytes = vec![0u8; core::MAX_PART_BYTES as usize + 1];
    let oversize = [StartupFailurePart { name: "source-original", bytes: &bytes }];
    assert!(admit_parts(&oversize).is_err());
    let aggregate: Vec<_> = ["source-original", "identity-original", "identity-exchange", "failed-manager", "daemon-manager"]
        .iter().map(|name| StartupFailurePart { name, bytes: &bytes[..core::MAX_PART_BYTES as usize] }).collect();
    assert!(admit_parts(&aggregate).is_err());
    let valid = [StartupFailurePart::new("source-original", b"bounded selected bytes").unwrap()];
    let references = hashed_part_references(admit_parts(&valid).unwrap());
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].sha256, sagrada_lab::sha256(b"bounded selected bytes"));
}

#[test]
fn second_part_failure_preserves_partial_metadata_and_never_republishes() {
    let (_temp, mut store) = fixture();
    let sink = store.prepare_startup_failure_retention().unwrap();
    let first = b"first private fixture";
    let second = b"second private fixture";
    let parts = [StartupFailurePart::new("identity-original", first).unwrap(),
        StartupFailurePart::new("source-original", second).unwrap()];
    corrupt_object(&store, &sagrada_lab::sha256(second));
    let before = store.info().unwrap();
    let error = store.retain_startup_failure(&sink, "inspection", &parts).unwrap_err();
    assert_eq!(error.diagnostic_code(), "private_publication_uncertain");
    assert_eq!(error.publication_metadata().len(), 3);
    assert_eq!(error.publication_metadata()[0].state, PublicationState::Published);
    assert_eq!(error.publication_metadata()[1].state, PublicationState::PublicationUncertain);
    assert_eq!(error.publication_metadata()[2].name, "custody-manifest");
    assert_eq!(error.publication_metadata()[2].state, PublicationState::NotAttempted);
    assert!(!error.canonical_commit_uncertain());
    assert_eq!(store.private_archives.read(&sagrada_lab::sha256(first)).unwrap(), first);
    assert_eq!(before, store.info().unwrap());
    let usage = store.private_archives.partitioned_publication_status().unwrap();
    assert_eq!(store.retain_startup_failure(&sink, "inspection", &parts).unwrap_err().diagnostic_code(), "publication_already_attempted");
    assert_eq!(usage, store.private_archives.partitioned_publication_status().unwrap());
    store.verify().unwrap();
}

#[test]
fn custody_manifest_is_last_and_corruption_cannot_create_a_canonical_record() {
    let (_temp, mut store) = fixture();
    let sink = store.prepare_startup_failure_retention().unwrap();
    let bytes = b"real disposable private payload";
    let parts = [StartupFailurePart::new("source-original", bytes).unwrap()];
    let expected = build_retained(&sink, "tls_preparation", &parts).unwrap();
    corrupt_object(&store, &expected.manifest.sha256);
    let error = store.retain_startup_failure(&sink, "tls_preparation", &parts).unwrap_err();
    assert_eq!(error.publication_metadata()[0].state, PublicationState::Published);
    assert_eq!(error.publication_metadata()[1].state, PublicationState::PublicationUncertain);
    assert_eq!(store.private_archives.read(&expected.document.parts[0].sha256).unwrap(), bytes);
    assert!(store.entity(&format!("startup_failure:{}", expected.manifest.sha256)).unwrap().is_none());
    assert_eq!(store.info().unwrap().sequence, 0);
}

#[test]
fn failed_canonical_commit_keeps_private_closure_and_refuses_automatic_commit_retry() {
    let (_temp, mut store) = fixture();
    let sink = store.prepare_startup_failure_retention().unwrap();
    store.connection.execute_batch("CREATE TEMP TRIGGER refuse_startup BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'private-sql-canary'); END;").unwrap();
    let parts = [StartupFailurePart::new("source-original", b"private body canary").unwrap()];
    let error = store.retain_startup_failure(&sink, "main_listener", &parts).unwrap_err();
    assert_eq!(error.diagnostic_code(), "canonical_commit_uncertain");
    assert!(error.canonical_commit_uncertain());
    assert!(error.publication_metadata().iter().all(|p| p.state == PublicationState::Published));
    assert!(!format!("{error:?} {error}").contains("private-sql-canary"));
    assert!(!format!("{error:?} {error}").contains("private body canary"));
    let usage = store.private_archives.partitioned_publication_status().unwrap();
    store.connection.execute_batch("DROP TRIGGER refuse_startup;").unwrap();
    assert_eq!(store.retain_startup_failure(&sink, "main_listener", &parts).unwrap_err().diagnostic_code(), "canonical_commit_not_retained");
    assert_eq!(usage, store.private_archives.partitioned_publication_status().unwrap());
    assert_eq!(store.info().unwrap().sequence, 0);
    store.verify().unwrap();
}

#[test]
fn replay_requires_all_originals_and_strict_canonical_manifest_fields() {
    let (_temp, mut store) = fixture();
    let sink = store.prepare_startup_failure_retention().unwrap();
    let parts = [StartupFailurePart::new("source-original", b"owned fixture source").unwrap()];
    let expected = build_retained(&sink, "inspection", &parts).unwrap();
    let mut unknown = serde_json::to_value(&expected.document).unwrap();
    unknown["accepted"] = json!(true);
    let unknown_bytes = lab_core::canonical_record_bytes(&unknown).unwrap();
    let unknown_ref = store.private_archives.put(&unknown_bytes).unwrap();
    let command = raw_command(&store, &unknown_ref.sha256);
    assert!(replay(&command, &SqlReader(&store.connection), &store.private_archives,
        &store.connection, "startup-tests", 0).is_err());
    let valid_bytes = record(&expected.document).unwrap();
    store.private_archives.put(&valid_bytes).unwrap();
    let command = raw_command(&store, &expected.manifest.sha256);
    assert!(replay(&command, &SqlReader(&store.connection), &store.private_archives,
        &store.connection, "startup-tests", 0).is_err()); // referenced source absent
    // These publications intentionally invalidate the previous preflight. A
    // fresh preflight may qualify custody under the remaining same guard.
    drop(sink);
    let sink = store.prepare_startup_failure_retention().unwrap();
    let retained = store.retain_startup_failure(&sink, "inspection", &parts).unwrap();
    store.verify().unwrap();
    corrupt_object(&store, &retained.parts()[0].sha256);
    let before = store.info().unwrap();
    assert!(store.verify().is_err());
    assert_eq!(store.retain_startup_failure(&sink, "inspection", &parts).unwrap_err().diagnostic_code(), "retained_originals_refused");
    assert_eq!(before, store.info().unwrap());
    assert!(store.require_public_artifact(&retained.parts()[0].sha256).is_err());
}
