//! Inert original-byte validation against a real disposable custody allowance.
use super::*;
use serde_json::{json, Value};

const GENERATION: &str = "inert-generation";
const CONFIGURATION: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const NONCE: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn parts() -> (
    Envelope,
    core::ResourceProof,
    Vec<u8>,
    core::EnrollmentObservationV2,
) {
    let command = Envelope {
        schema_version: 2,
        command_id: "inert-enroll".into(),
        expected_head: None,
        preconditions: Default::default(),
        command_type: "authority.existing_host_enroll".into(),
        payload: json!({"policy_sha256":"a".repeat(64)}),
    };
    let digest = "b".repeat(64);
    let proof = core::ResourceProof {
        profile: core::FIXTURE_PROOF.into(),
        host_identity_sha256: digest.clone(),
        process_namespace_sha256: digest.clone(),
        immutable_runtime_sha256: digest.clone(),
        protected_path_network_sha256: digest.clone(),
        tmpfs_quota_sha256: digest.clone(),
        allocated_volume_sha256: digest.clone(),
        retention_backup_closure_sha256: digest.clone(),
        publication_guard_identity_sha256: digest.clone(),
        original_evidence_sha256: digest,
        enforced_scratch_bytes: 64 * 1024 * 1024,
        measured_free_bytes: 1024 * 1024 * 1024,
        minimum_headroom_bytes: 16 * 1024 * 1024,
        observed_at_unix_seconds: 100,
    };
    let raw = record(&FreshEnrollmentRecordV2 {
        schema_version: 2,
        profile: "existing_host_fresh_enrollment_observation_v2".into(),
        nonce_sha256: NONCE.into(),
        command_request_sha256: request_hash(&command).unwrap(),
        generation: GENERATION.into(),
        policy_sha256: "a".repeat(64),
        package_sha256: proof.original_evidence_sha256.clone(),
        collector_configuration_sha256: CONFIGURATION.into(),
        proof: proof.clone(),
    })
    .unwrap();
    let binding = core::EnrollmentObservationV2 {
        schema_version: 2,
        nonce_sha256: NONCE.into(),
        command_request_sha256: request_hash(&command).unwrap(),
        generation: GENERATION.into(),
        policy_sha256: "a".repeat(64),
        package_sha256: proof.original_evidence_sha256.clone(),
        resource_proof_sha256: sagrada_lab::sha256(&record(&proof).unwrap()),
        observed_at_unix_seconds: proof.observed_at_unix_seconds,
        original: reference(&raw),
    };
    (command, proof, raw, binding)
}

fn reference(bytes: &[u8]) -> lab_core::handoff::PrivateArchiveIdentity {
    lab_core::handoff::PrivateArchiveIdentity {
        sha256: sagrada_lab::sha256(bytes),
        bytes: bytes.len() as u64,
    }
}

fn archive(path: &std::path::Path) -> ArchiveStore {
    let a = ArchiveStore::create(path).unwrap();
    a.put(b"INERT preexisting private original").unwrap();
    let limits = lab_artifacts::PublicationLimits {
        maximum_payload_bytes: 1024 * 1024,
        maximum_files: 64,
    };
    a.install_partitioned_publication_allowance_v2(&lab_artifacts::PartitionedPublicationPlanV2 {
        allocation_identity_sha256: "e".repeat(64),
        baseline_ceiling: limits,
        preparation_growth: limits,
        old_collection_growth: limits,
        new_lifecycle_growth: limits,
    })
    .unwrap();
    a
}

fn files(a: &ArchiveStore) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(a.root())
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().into_string().unwrap(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect()
}

#[test]
fn invalid_fresh_originals_leave_all_custody_bytes_and_allowances_unchanged() {
    let t = tempfile::tempdir().unwrap();
    let a = archive(&t.path().join("archive"));
    let (command, proof, raw, binding) = parts();
    let before = a.partitioned_publication_status().unwrap();
    let originals = files(&a);
    for field in [
        "command_request_sha256",
        "generation",
        "nonce_sha256",
        "collector_configuration_sha256",
        "package_sha256",
        "policy_sha256",
        "proof",
    ] {
        let mut value: Value = serde_json::from_slice(&raw).unwrap();
        if field == "proof" {
            value[field]["enforced_scratch_bytes"] = json!(1);
        } else {
            value[field] = json!("f".repeat(64));
        }
        let changed = record(&value).unwrap();
        // Keep the proposed content reference accurate: this must fail on attribution.
        let mut selected = binding.clone();
        selected.original = reference(&changed);
        assert!(
            retain_fresh_enrollment(
                &a,
                &changed,
                selected,
                &command,
                GENERATION,
                &proof,
                CONFIGURATION,
            )
            .is_err(),
            "{field}"
        );
        assert_eq!(
            a.partitioned_publication_status().unwrap(),
            before,
            "{field}"
        );
        assert_eq!(files(&a), originals, "{field}");
    }
    for changed in [
        [b" ".as_slice(), &raw].concat(),
        b"{}".to_vec(),
        vec![b' '; MAX_EVIDENCE + 1],
    ] {
        let mut selected = binding.clone();
        selected.original = reference(&changed);
        assert!(retain_fresh_enrollment(
            &a,
            &changed,
            selected,
            &command,
            GENERATION,
            &proof,
            CONFIGURATION,
        )
        .is_err());
        assert_eq!(a.partitioned_publication_status().unwrap(), before);
        assert_eq!(files(&a), originals);
    }
}

#[test]
fn wrong_binding_cannot_publish_an_otherwise_valid_original() {
    let t = tempfile::tempdir().unwrap();
    let a = archive(&t.path().join("archive"));
    let (command, proof, raw, binding) = parts();
    let before = a.partitioned_publication_status().unwrap();
    let originals = files(&a);
    let mut wrong_digest = binding.clone();
    wrong_digest.original.sha256 = "f".repeat(64);
    let mut wrong_size = binding.clone();
    wrong_size.original.bytes += 1;
    let mut wrong_nonce = binding;
    wrong_nonce.nonce_sha256 = "f".repeat(64);
    for selected in [wrong_digest, wrong_size, wrong_nonce] {
        assert!(retain_fresh_enrollment(
            &a,
            &raw,
            selected,
            &command,
            GENERATION,
            &proof,
            CONFIGURATION,
        )
        .is_err());
        assert_eq!(a.partitioned_publication_status().unwrap(), before);
        assert_eq!(files(&a), originals);
    }
}

#[test]
fn valid_original_is_published_once_and_replayed_without_recharging() {
    let t = tempfile::tempdir().unwrap();
    let a = archive(&t.path().join("archive"));
    let (command, proof, raw, binding) = parts();
    let before = a.partitioned_publication_status().unwrap();
    let stored = retain_fresh_enrollment(
        &a,
        &raw,
        binding.clone(),
        &command,
        GENERATION,
        &proof,
        CONFIGURATION,
    )
    .unwrap();
    assert_eq!(stored, binding);
    let published = a.partitioned_publication_status().unwrap();
    assert!(published.publication_attempts > before.publication_attempts);
    let originals = files(&a);
    for _ in 0..2 {
        let reopened = ArchiveStore::open(a.root()).unwrap();
        verify_fresh_enrollment(
            &reopened,
            &stored,
            &command,
            GENERATION,
            &proof,
            CONFIGURATION,
        )
        .unwrap();
        assert_eq!(reopened.read(&stored.original.sha256).unwrap(), raw);
        assert_eq!(
            reopened.partitioned_publication_status().unwrap(),
            published
        );
        assert_eq!(files(&reopened), originals);
    }
    assert_eq!(
        retain_fresh_enrollment(
            &a,
            &raw,
            binding,
            &command,
            GENERATION,
            &proof,
            CONFIGURATION
        )
        .unwrap(),
        stored
    );
    assert_eq!(a.partitioned_publication_status().unwrap(), published);
}

#[test]
fn replay_rejects_missing_corrupt_or_rebound_retained_originals() {
    for damage in ["missing", "corrupt", "rebound"] {
        let t = tempfile::tempdir().unwrap();
        let a = archive(&t.path().join("archive"));
        let (command, proof, raw, binding) = parts();
        let mut stored = retain_fresh_enrollment(
            &a,
            &raw,
            binding,
            &command,
            GENERATION,
            &proof,
            CONFIGURATION,
        )
        .unwrap();
        if damage == "rebound" {
            let mut value: Value = serde_json::from_slice(&raw).unwrap();
            value["generation"] = json!("another-generation");
            let bytes = record(&value).unwrap();
            stored.original = put(&a, &bytes).unwrap();
        } else if damage == "missing" {
            std::fs::remove_file(a.root().join(&stored.original.sha256)).unwrap();
        } else {
            std::fs::write(a.root().join(&stored.original.sha256), b"corrupt").unwrap();
        }
        let before = a.partitioned_publication_status().unwrap();
        let originals = files(&a);
        assert!(
            verify_fresh_enrollment(&a, &stored, &command, GENERATION, &proof, CONFIGURATION,)
                .is_err(),
            "{damage}"
        );
        assert_eq!(a.partitioned_publication_status().unwrap(), before);
        assert_eq!(files(&a), originals);
    }
}
