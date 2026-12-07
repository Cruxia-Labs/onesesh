//! Generated provider fixture storage only: no HTTP, credentials or cloud work.
use super::*;
use lab_artifacts::{ArchiveStore, ArtifactStore, PartitionedPublicationPlanV2, PublicationLimits};
use lab_store::canonical_storage::{
    CanonicalStoragePlanV1, LegacyRootAllocation, RootAllocation, RootPublicationLimits, PROFILE,
};

fn l(bytes: u64, files: u64) -> PublicationLimits {
    PublicationLimits {
        maximum_payload_bytes: bytes,
        maximum_files: files,
    }
}
fn roots(f: &Fixture) -> (ArtifactStore, ArchiveStore) {
    let parent = f.store.artifacts().root().parent().unwrap().to_owned();
    (
        ArtifactStore::open(&parent.join("lab.db.provider-private")).unwrap(),
        ArchiveStore::open(&parent.join("lab.db.legacy-private")).unwrap(),
    )
}
pub(super) fn install(f: &mut Fixture, allocations: u64) {
    let (private, archives) = roots(f);
    let public = f.store.artifacts();
    let root = |identity, new| RootAllocation {
        identity,
        baseline_ceiling: l(32 * 1024 * 1024, 4096),
        preparation_growth: l(32 * 1024 * 1024, 4096),
        old_collection_growth: l(32 * 1024 * 1024, 4096),
        new_lifecycle_growth: new,
    };
    let unit = lab_core::provider_storage::PER_EXECUTION;
    let plan = CanonicalStoragePlanV1 {
        schema_version: 1,
        profile: PROFILE.into(),
        generation: GENERATION.into(),
        existing_host_policy_sha256: "d".repeat(64),
        artifacts: root(public.root_identity().unwrap(), l(1024 * 1024, 64)),
        provider_private: root(
            private.root_identity().unwrap(),
            l(
                unit.maximum_payload_bytes * allocations + 4096,
                unit.maximum_files * allocations + 4,
            ),
        ),
        legacy_private: LegacyRootAllocation {
            identity: archives.root_identity().unwrap(),
            plan: PartitionedPublicationPlanV2 {
                allocation_identity_sha256: "e".repeat(64),
                baseline_ceiling: l(32 * 1024 * 1024, 4096),
                preparation_growth: l(32 * 1024 * 1024, 4096),
                old_collection_growth: l(32 * 1024 * 1024, 4096),
                new_lifecycle_growth: l(1024 * 1024, 64),
            },
        },
        maximum_tiny_allocations: 1,
        tiny_per_execution: RootPublicationLimits {
            artifacts: l(1024 * 1024, 64),
            provider_private: l(4096, 4),
            legacy_private: l(0, 0),
        },
    };
    ordinary(
        &mut f.store,
        "storage-pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    let tip = f.store.info().unwrap();
    f.store
        .install_canonical_storage_guards_v1(&tip, &plan)
        .unwrap();
    // Exercise the common DB/WAL gate in the same actual Store lifecycle.
    let db = rusqlite::Connection::open_with_flags(
        public.root().parent().unwrap().join("lab.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let page_size = u64::try_from(
        db.query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
            .unwrap(),
    )
    .unwrap();
    let page_count = u64::try_from(
        db.query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
            .unwrap(),
    )
    .unwrap();
    drop(db);
    f.store
        .install_database_capacity(&lab_store::database_capacity::Profile {
            schema_version: 1,
            profile: lab_store::database_capacity::PROFILE.into(),
            authority_generation: GENERATION.into(),
            expected_head: tip.head,
            page_size,
            ordinary_max_pages: page_count + 128,
            hard_max_pages: page_count + 256,
        })
        .unwrap();
    ordinary(
        &mut f.store,
        "storage-resume",
        "lab.pause",
        json!({"paused":false}),
        &["lab:control"],
    );
}
pub(super) fn reserve(f: &mut Fixture) -> Receipt {
    let proof = f
        .store
        .prepare_provider_storage("provider-storage-1", &["e".into()])
        .unwrap();
    f.store.execute_provider_storage(proof).unwrap()
}
pub(super) fn install_and_reserve(f: &mut Fixture) {
    install(f, 2);
    reserve(f);
}
fn consume(f: &mut Fixture) -> (Envelope, Receipt, lab_store::execution::StartPermit) {
    let claim = f.attempt_command("claim", "attempt.claim");
    execute(&mut f.store, &claim);
    let command = f.attempt_command("consume", "attempt.consume_start");
    let proof = execution_proof(&f.store, &command).unwrap();
    match f.store.consume_start(proof).unwrap() {
        StartAdmission::Fresh { receipt, permit } => (command, receipt, permit),
        _ => panic!("fresh"),
    }
}
fn additional(f: &mut Fixture, id: &str, attempt: &str, agent: &str) {
    let original = f.store.entity("execution:e").unwrap().unwrap();
    let command = command(
        &f.store,
        &format!("submit-{id}"),
        "execution.submit",
        json!({
        "execution_id":id,"attempt_id":attempt,"scope_id":"scope",
        "specification_sha256":original.data["specification_sha256"],"instrument_sha256":original.data["instrument_sha256"],
        "request_sha256":original.data["request_sha256"],"resource_class":"investigator","reservation_nano_usd":100,"replication_of":"e"}),
        &[
            "execution_scope:scope",
            "budget:b",
            "execution:e",
            &format!("execution:{id}"),
            &format!("attempt:{attempt}"),
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
            "scientific_grant:source",
        ],
    );
    execute(&mut f.store, &command);
    let command = super::command(
        &f.store,
        &format!("open-{id}"),
        "investigator.open",
        json!({"investigator_id":agent,"context_id":"c","allowance":3}),
        &[
            &format!("investigator_session:{agent}"),
            "research_context:c",
            "scientific_grant:source",
        ],
    );
    let proof = investigator_proof(&f.store, &command).unwrap();
    f.store.execute_investigator(proof).unwrap();
    let command = super::command(
        &f.store,
        &format!("bind-{id}"),
        "investigator.bind_request",
        json!({"investigator_id":agent,"execution_id":id,"attempt_id":attempt}),
        &[
            &format!("investigator_session:{agent}"),
            &format!("investigator_request:{id}"),
            "research_context:c",
            &format!("execution:{id}"),
            &format!("attempt:{attempt}"),
            "scientific_head:i",
            "scientific_grant:source",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
        ],
    );
    let proof = investigator_proof(&f.store, &command).unwrap();
    f.store.execute_investigator(proof).unwrap();
}

#[test]
fn guarded_provider_requires_committed_exact_allocation_before_consumption() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
    f.open();
    f.bind();
    install(&mut f, 1);
    let claim = f.attempt_command("claim", "attempt.claim");
    execute(&mut f.store, &claim);
    let command = f.attempt_command("consume", "attempt.consume_start");
    let before = f.store.info().unwrap();
    let proof = execution_proof(&f.store, &command).unwrap();
    assert!(f.store.consume_start(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.receipt("consume").unwrap().is_none());
    let retained = reserve(&mut f);
    assert_eq!(retained.outcome["allocated_execution_ids"], json!(["e"]));
    assert_eq!(
        f.store
            .provider_storage_receipt("provider-storage-1", &["e".into()])
            .unwrap(),
        Some(retained.clone())
    );
    let derived = f
        .store
        .provider_storage_retained_command("provider-storage-1", &["e".into()])
        .unwrap()
        .unwrap();
    assert_eq!(derived.command_type, lab_core::provider_storage::COMMAND);
    assert_eq!(
        lab_core::request_hash(&derived).unwrap(),
        retained.request_hash
    );
    assert!(f
        .store
        .provider_storage_receipt("provider-storage-1", &["different".into()])
        .is_err());
    assert!(f
        .store
        .provider_storage_receipt("provider-storage-1", &["e".into(), "e".into()])
        .is_err());
    assert!(f
        .store
        .prepare_provider_storage("renewal", &["e".into()])
        .is_err());
    let status = f.store.canonical_storage_status().unwrap();
    let proof = execution_proof(&f.store, &command).unwrap();
    let permit = match f.store.consume_start(proof).unwrap() {
        StartAdmission::Fresh { permit, .. } => permit,
        _ => panic!("fresh"),
    };
    let completion = permit
        .invoke_provider(|i| Ok(fixture_report(&i, "anthropic_direct", "completed")))
        .unwrap();
    collect(&mut f, completion);
    let after = f.store.canonical_storage_status().unwrap();
    assert_eq!(
        after.provider_private.preparation_charged,
        status.provider_private.preparation_charged
    );
    assert!(
        after
            .provider_private
            .new_lifecycle_charged
            .maximum_payload_bytes
            > 0
    );
    assert_eq!(
        after.provider_private.new_lifecycle_charged.maximum_files,
        10
    );
    assert_held(&f);
    f.store.verify().unwrap();
    drop(f.store);
    let reopened = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert!(reopened
        .provider_storage_receipt("provider-storage-1", &["e".into()])
        .unwrap()
        .is_some());
}

#[test]
fn protected_recovery_reuses_original_charge_and_allocation_after_reopen() {
    use lab_store::provider_recovery::ProviderRecoveryAdmission;
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
    f.open();
    f.bind();
    install_and_reserve(&mut f);
    let (consume, _, permit) = consume(&mut f);
    let completion = permit
        .invoke_provider(|i| Ok(fixture_report(&i, "anthropic_direct", "completed")))
        .unwrap();
    drop(completion);
    let before = f.store.canonical_storage_status().unwrap();
    let allocation = f.store.entity("provider_storage_allocation:e").unwrap();
    drop(f.store);
    f.store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    let recovery = match f.store.provider_recovery_admission(&consume).unwrap() {
        ProviderRecoveryAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("pending"),
    };
    let (command, completion) = recovery
        .verify_completed(|i| {
            assert!(i.start_deadline.is_none());
            Ok(fixture_report(&i, "anthropic_direct", "completed"))
        })
        .unwrap();
    let verified = match f
        .store
        .provider_collection_admission(&command, completion)
        .unwrap()
    {
        ProviderCollectionAdmission::Pending(s) => s.publish().unwrap(),
        _ => panic!("pending"),
    };
    f.store.execute_provider(verified).unwrap();
    assert_eq!(
        f.store.entity("provider_storage_allocation:e").unwrap(),
        allocation
    );
    assert_eq!(
        f.store
            .canonical_storage_status()
            .unwrap()
            .provider_private
            .new_lifecycle_charged,
        before.provider_private.new_lifecycle_charged
    );
    assert_held(&f);
    f.store.verify().unwrap();
}

#[test]
fn malformed_or_oversized_report_retains_original_body_and_unknown_hold() {
    for oversized in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
        f.open();
        f.bind();
        install_and_reserve(&mut f);
        let (_, _, permit) = consume(&mut f);
        let allocation = f.store.entity("provider_storage_allocation:e").unwrap();
        assert!(permit
            .invoke_provider(|i| {
                let mut r = fixture_report(&i, "anthropic_direct", "completed");
                r.normalized_report = if oversized {
                    vec![b'x'; lab_artifacts::MAX_ARTIFACT_BYTES + 1]
                } else {
                    b"malformed".to_vec()
                };
                Ok(r)
            })
            .is_err());
        let (private, _) = roots(&f);
        let raw = include_bytes!("../../fixtures/provider-v1/fable-raw.json");
        assert_eq!(private.read(&sagrada_lab::sha256(raw)).unwrap(), raw);
        assert_eq!(
            f.store.entity("provider_storage_allocation:e").unwrap(),
            allocation
        );
        assert_eq!(
            f.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "start_consumed"
        );
        assert!(f
            .store
            .entity("provider_collection:collection")
            .unwrap()
            .is_none());
        assert_held(&f);
    }
}

#[test]
fn unguarded_live_profile_has_no_callback_or_consumption() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(
        dir.path(),
        "anthropic_direct",
        "live_contract",
        "investigator",
    );
    f.open();
    f.bind();
    let claim = f.attempt_command("claim", "attempt.claim");
    execute(&mut f.store, &claim);
    let command = f.attempt_command("consume", "attempt.consume_start");
    let proof = execution_proof(&f.store, &command).unwrap();
    assert!(f.store.consume_start(proof).is_err());
    assert!(f.store.receipt("consume").unwrap().is_none());
}

#[test]
fn stale_allocations_refuse_and_later_plans_do_not_recharge_prior_publication() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
    f.open();
    f.bind();
    install(&mut f, 2);
    additional(&mut f, "second", "second-attempt", "second-agent");
    let first = f
        .store
        .prepare_provider_storage("first-storage", &["e".into()])
        .unwrap();
    let stale = f
        .store
        .prepare_provider_storage("second-storage", &["second".into()])
        .unwrap();
    f.store.execute_provider_storage(first).unwrap();
    assert!(f.store.execute_provider_storage(stale).is_err());
    assert!(f
        .store
        .entity("provider_storage_allocation:second")
        .unwrap()
        .is_none());
    let (_, _, permit) = consume(&mut f);
    let completion = permit
        .invoke_provider(|i| Ok(fixture_report(&i, "anthropic_direct", "completed")))
        .unwrap();
    collect(&mut f, completion);
    let current = f.store.canonical_storage_status().unwrap();
    assert!(
        current
            .provider_private
            .new_lifecycle_charged
            .maximum_payload_bytes
            > 0
    );
    let second = f
        .store
        .prepare_provider_storage("second-storage", &["second".into()])
        .unwrap();
    f.store.execute_provider_storage(second).unwrap();
    let usage = f
        .store
        .entity(&lab_core::provider_storage::usage_key(
            &current.provider_private.stable_identity_sha256,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(usage.data["allocations"], 2);
    assert_eq!(usage.data["baseline_charged"]["maximum_payload_bytes"], 0);
    additional(&mut f, "third", "third-attempt", "third-agent");
    assert!(f
        .store
        .prepare_provider_storage("third-storage", &["third".into()])
        .is_err());
    assert!(f
        .store
        .entity("provider_storage_allocation:third")
        .unwrap()
        .is_none());
    assert!(f.store.database_capacity_status().unwrap().is_some());
    f.store.verify().unwrap();
}

#[test]
fn versioned_provider_envelope_preserves_legacy_plan_and_allocation_encoding() {
    use lab_core::provider_storage as storage;
    assert_eq!(
        storage::LEGACY_PER_EXECUTION.maximum_payload_bytes,
        100_925_440
    );
    assert_eq!(storage::LEGACY_PER_EXECUTION.maximum_files, 10);
    assert_eq!(storage::PER_EXECUTION.maximum_payload_bytes, 134_479_872);
    assert_eq!(storage::PER_EXECUTION.maximum_files, 12);
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
    f.open();
    f.bind();
    install_and_reserve(&mut f);
    let allocation = f
        .store
        .entity("provider_storage_allocation:e")
        .unwrap()
        .unwrap();
    assert_eq!(
        allocation.data["publication_profile"],
        storage::PUBLICATION_PROFILE_V2
    );
    let plan_key = format!(
        "provider_storage_plan:{}",
        allocation.data["plan_sha256"].as_str().unwrap()
    );
    let new_plan = f.store.entity(&plan_key).unwrap().unwrap();
    let plan: storage::Plan = serde_json::from_value(new_plan.data.clone()).unwrap();
    assert_eq!(plan.schema_version, 2);
    assert_eq!(plan.per_execution().unwrap(), storage::PER_EXECUTION);
    // Exact historical field absence survives decoding/re-encoding. Schema one
    // always means the old 10-name ceiling, never today's prepare-time default.
    let mut historical = new_plan.data.clone();
    historical["schema_version"] = json!(1);
    historical
        .as_object_mut()
        .unwrap()
        .remove("publication_profile");
    let legacy: storage::Plan = serde_json::from_value(historical.clone()).unwrap();
    storage::validate_plan(&legacy).unwrap();
    assert_eq!(
        legacy.per_execution().unwrap(),
        storage::LEGACY_PER_EXECUTION
    );
    assert_eq!(serde_json::to_value(&legacy).unwrap(), historical);
    assert_ne!(
        storage::plan_digest(&legacy).unwrap(),
        storage::plan_digest(&plan).unwrap()
    );
    let mut mismatch = legacy.clone();
    mismatch.publication_profile = Some(storage::PUBLICATION_PROFILE_V2.into());
    assert!(storage::validate_plan(&mismatch).is_err());
    let mut mismatch = plan.clone();
    mismatch.publication_profile = None;
    assert!(storage::validate_plan(&mismatch).is_err());
    let mut historical_allocation = allocation.data.clone();
    historical_allocation
        .as_object_mut()
        .unwrap()
        .remove("publication_profile");
    historical_allocation["maximum"] = serde_json::to_value(storage::LEGACY_PER_EXECUTION).unwrap();
    let decoded: storage::Allocation =
        serde_json::from_value(historical_allocation.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(decoded).unwrap(),
        historical_allocation
    );
}

fn largest_body_report(invocation: &ProviderInvocation) -> ProviderReport {
    let mut report = fixture_report(invocation, "anthropic_direct", "completed");
    report
        .transport
        .body
        .resize(lab_artifacts::MAX_ARTIFACT_BYTES, b' ');
    let mut normalized: Value = serde_json::from_slice(&report.normalized_report).unwrap();
    normalized["response_sha256"] = json!(sagrada_lab::sha256(&report.transport.body));
    report.normalized_report = serde_json::to_vec(&normalized).unwrap();
    report
}

#[test]
fn one_lost_largest_publication_recovers_under_same_prospective_allocation() {
    use lab_core::provider_storage as storage;
    use lab_store::provider_recovery::ProviderRecoveryAdmission;
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
    f.open();
    f.bind();
    install(&mut f, 1);
    reserve(&mut f);
    let (consume, consumed, permit) = consume(&mut f);
    let mut sent = 0;
    let mut raw_sha = String::new();
    let completion = permit
        .invoke_provider(|invocation| {
            sent += 1;
            let report = largest_body_report(&invocation);
            raw_sha = sagrada_lab::sha256(&report.transport.body);
            Ok(report)
        })
        .unwrap();
    drop(completion);
    assert_eq!(sent, 1);
    let allocation = f
        .store
        .entity("provider_storage_allocation:e")
        .unwrap()
        .unwrap();
    let allocation_data: storage::Allocation =
        serde_json::from_value(allocation.data.clone()).unwrap();
    let usage_key = storage::usage_key(&allocation_data.guard_identity_sha256);
    let usage = f.store.entity(&usage_key).unwrap();
    let budget = f.store.entity("budget:b").unwrap();
    let (private, _) = roots(&f);
    let before = private.partitioned_publication_status().unwrap();
    assert_eq!(before.new_lifecycle_charged.maximum_files, 10);
    // State injection for one complete durable debit with its canonical object
    // absent: remove ONLY this disposable fixture object. The actual synced
    // guard bytes remain untouched, modelling the prepublication crash boundary.
    // This is not a torn-journal test or an actual interrupted provider call.
    let marker = private.root().join(".sagrada-publication-allowance-v2");
    let intact_guard = std::fs::read(&marker).unwrap();
    std::fs::remove_file(private.root().join(&raw_sha)).unwrap();
    assert_eq!(std::fs::read(&marker).unwrap(), intact_guard);
    assert_eq!(private.partitioned_publication_status().unwrap(), before);
    assert!(private.read(&raw_sha).is_err());
    drop(f.store);
    f.store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    let recovery = match f.store.provider_recovery_admission(&consume).unwrap() {
        ProviderRecoveryAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        _ => panic!("pending"),
    };
    let (command, completion) = recovery
        .verify_completed(|invocation| {
            assert!(invocation.start_deadline.is_none());
            assert_eq!(invocation.ticket.consumption_sequence, consumed.sequence);
            Ok(largest_body_report(&invocation))
        })
        .unwrap();
    let verified = match f
        .store
        .provider_collection_admission(&command, completion)
        .unwrap()
    {
        ProviderCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
        _ => panic!("pending"),
    };
    let receipt = f.store.execute_provider(verified).unwrap();
    assert_eq!(receipt.outcome["settled"], false);
    assert_eq!(sent, 1);
    assert_eq!(f.store.receipt("consume").unwrap(), Some(consumed));
    assert_eq!(
        f.store.entity("provider_storage_allocation:e").unwrap(),
        Some(allocation)
    );
    assert_eq!(f.store.entity(&usage_key).unwrap(), usage);
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
    let after = private.partitioned_publication_status().unwrap();
    assert_eq!(after.new_lifecycle_charged.maximum_files, 12);
    assert_eq!(
        after.new_lifecycle_charged.maximum_payload_bytes
            - before.new_lifecycle_charged.maximum_payload_bytes,
        2 * storage::MAX_PRIVATE_BYTES
    );
    assert_eq!(
        private.read(&raw_sha).unwrap().len(),
        lab_artifacts::MAX_ARTIFACT_BYTES
    );
    // Reopen the SAME mechanical binding from its exact committed allocation.
    // The next new object is refused even though the root still has the separate
    // prospective Tiny share. This neither allocates nor dispatches anything.
    let binding_sha = sagrada_lab::sha256(
        &lab_core::canonical_record_bytes(
            &serde_json::to_value(("provider_result_publication_v1", &allocation_data)).unwrap(),
        )
        .unwrap(),
    );
    let binding = private
        .bind_protected_publication_v2(
            lab_artifacts::ProtectedPublicationPoolV2::NewLifecycle,
            &binding_sha,
            l(
                allocation_data.maximum.maximum_payload_bytes,
                allocation_data.maximum.maximum_files,
            ),
        )
        .unwrap();
    assert_eq!(
        private.put_bound_v2(b"one more distinct object", &binding),
        Err(lab_artifacts::Error::AllowanceExceeded)
    );
    assert_eq!(private.partitioned_publication_status().unwrap(), after);
    assert_held(&f);
    f.store.verify().unwrap();
}
