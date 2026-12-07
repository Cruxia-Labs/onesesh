//! Disposable mechanical storage tests. Plans supply no physical or effect proof.
use super::*;
use lab_core::Envelope;
use serde_json::json;

fn limits(bytes: u64, files: u64) -> PublicationLimits {
    PublicationLimits { maximum_payload_bytes: bytes, maximum_files: files }
}
fn zero() -> PublicationLimits { limits(0, 0) }

#[test]
fn full_archive_name_expansion_bootstraps_without_rewriting_or_refunding_history() {
    let (tmp, mut store)=fixture();
    let db=tmp.path().join("lab.db");
    let marker=".sagrada-publication-allowance-v2";
    let mut p=plan(&store);
    p.legacy_private.plan.preparation_growth.maximum_files=4;
    pause(&mut store,"explicit-inactive-window",true);
    let before=store.info().unwrap();
    let old=store.install_canonical_storage_guards_v1(&before,&p).unwrap();
    let retained=store.private_archives.put(b"owned-private-evidence").unwrap();
    let public_marker=store.artifacts.root().join(marker);
    let provider_marker=store.private_artifacts.root().join(marker);
    let archive_marker=store.private_archives.root().join(marker);
    let full=store.canonical_storage_status().unwrap();
    assert_eq!(full.legacy_private.preparation_charged.maximum_files,4);
    assert!(store.private_archives.put(b"new-control").is_err());
    assert!(store.prepare_archive_name_expansion(&before,4).is_err());
    assert!(store.prepare_archive_name_expansion(&before,5).is_err());
    let original_marker=std::fs::read(&archive_marker).unwrap();
    let candidate=store.prepare_archive_name_expansion(&before,16).unwrap();
    let ticket=&candidate.bootstrap;
    assert_eq!(ticket.previous_plan_sha256,full.plan_sha256);
    assert_eq!(ticket.preparation_charged,full.legacy_private.preparation_charged);
    assert_eq!(std::fs::read(&archive_marker).unwrap(),original_marker);
    assert!(Store::bootstrap_archive_name_expansion(&db,ticket).is_err()); // live writer
    drop(store);
    assert!(Store::bootstrap_archive_name_expansion(&db,ticket).is_err()); // old epoch remains selected
    std::fs::write(&archive_marker,&candidate.legacy_private.journal_bytes).unwrap();
    let mut wrong=ticket.clone();wrong.artifacts_predecessor_sha256="0".repeat(64);
    assert!(Store::bootstrap_archive_name_expansion(&db,&wrong).is_err());
    wrong=ticket.clone();wrong.store.head="a".repeat(64);
    assert!(Store::bootstrap_archive_name_expansion(&db,&wrong).is_err());
    let original=Store::bootstrap_archive_name_expansion(&db,ticket).unwrap();
    assert_eq!(original.sha256,ticket.successor_plan_sha256);
    let once=std::fs::read(&archive_marker).unwrap();
    wrong=ticket.clone();wrong.archive_successor_sha256="0".repeat(64);
    assert!(Store::bootstrap_archive_name_expansion(&db,&wrong).is_err());
    assert_eq!(Store::bootstrap_archive_name_expansion(&db,ticket).unwrap(),original);
    assert_eq!(std::fs::read(&archive_marker).unwrap(),once);
    std::fs::write(&provider_marker,&candidate.provider_private.journal_bytes).unwrap();
    std::fs::write(&public_marker,&candidate.artifacts.journal_bytes).unwrap();
    let reopened=Store::open(&db,&before.generation).unwrap();
    let after=reopened.canonical_storage_status().unwrap();
    assert_eq!(after.plan_sha256,ticket.successor_plan_sha256);
    assert_eq!(reopened.info().unwrap(),before);
    assert_eq!(after.legacy_private.preparation_charged.maximum_files,6);
    assert_eq!(after.legacy_private.plan.preparation_growth.maximum_files,16);
    assert_eq!(after.legacy_private.old_collection_charged,full.legacy_private.old_collection_charged);
    assert_eq!(after.legacy_private.new_lifecycle_charged,full.legacy_private.new_lifecycle_charged);
    assert_eq!(reopened.private_archives.read(&retained.sha256).unwrap(),b"owned-private-evidence");
    assert_eq!(reopened.private_archives.read(&old.plan_sha256).unwrap(),record(&p).unwrap());
    let historical=replay_status(&reopened.artifacts,&reopened.private_artifacts,&reopened.private_archives,
                                 &before.generation,&old.plan_sha256, None).unwrap();
    assert_eq!(historical.legacy_private.plan,old.legacy_private.plan);
    assert_eq!(historical.legacy_private.stable_identity_sha256,old.legacy_private.stable_identity_sha256);
    assert_eq!(historical.artifacts.stable_identity_sha256,old.artifacts.stable_identity_sha256);
    assert_eq!(historical.provider_private.stable_identity_sha256,old.provider_private.stable_identity_sha256);
    gpu_allowance_after_expansion(&reopened, &old, &after);
    let later=reopened.prepare_provider_file_expansion(&before,48).unwrap();
    reopened.private_archives.put(&later.new_plan_bytes).unwrap();
    std::fs::write(&provider_marker,&later.provider_private.journal_bytes).unwrap();
    std::fs::write(&public_marker,&later.artifacts.journal_bytes).unwrap();
    assert_eq!(replay_status(&reopened.artifacts,&reopened.private_artifacts,&reopened.private_archives,
                   &before.generation,&old.plan_sha256, None).unwrap().plan,p);
}
fn gpu_allowance_after_expansion(store: &Store, old: &CanonicalStorageStatusV1, current: &CanonicalStorageStatusV1) {
    use crate::existing_host::{resource_closure::check_retained_geometry, storage_v3_test_support};
    let mut geometry = storage_v3_test_support::fixture_version(2).config.geometry;
    geometry.artifacts.allocation = old.plan.artifacts.clone();
    geometry.provider_private.allocation = old.plan.provider_private.clone();
    let archive = &old.plan.legacy_private;
    geometry.legacy_private.allocation = RootAllocation {
        identity: archive.identity,
        baseline_ceiling: archive.plan.baseline_ceiling,
        preparation_growth: archive.plan.preparation_growth,
        old_collection_growth: archive.plan.old_collection_growth,
        new_lifecycle_growth: archive.plan.new_lifecycle_growth,
    };
    let check = |geometry, plan, pin| check_retained_geometry(&store.private_archives, geometry, plan, pin);
    let handoff = Some((old.plan_sha256.as_str(), current.plan_sha256.as_str()));
    let unselected = "0".repeat(64);
    check(&geometry, &old.plan, None).unwrap();
    assert!(check(&geometry, &old.plan, handoff).is_err());
    check(&geometry, &current.plan, handoff).unwrap();
    assert!(check(&geometry, &current.plan, None).is_err());
    assert!(check(&geometry, &current.plan, Some((&current.plan_sha256, &current.plan_sha256))).is_err());
    assert!(check(&geometry, &current.plan, Some((&unselected, &current.plan_sha256))).is_err());
    assert!(check(&geometry, &current.plan, Some((&old.plan_sha256, &unselected))).is_err());
    let mut wrong = current.plan.clone();
    wrong.provider_private.new_lifecycle_growth.maximum_files += 2;
    assert!(check(&geometry, &wrong, handoff).is_err());
    let mut wrong = geometry.clone();
    wrong.legacy_private.allocation.preparation_growth.maximum_files -= 2;
    assert!(check(&wrong, &current.plan, handoff).is_err());
    let mut wrong = geometry.clone();
    wrong.legacy_private.allocation.preparation_growth.maximum_payload_bytes += 2;
    assert!(check(&wrong, &current.plan, handoff).is_err());

    // A hash-correct copy of the historical plan cannot establish ancestry on another root.
    let (_other_root, mut other) = fixture();
    pause(&mut other, "pause-unrelated-root", true);
    let other_plan = plan(&other);
    other.install_canonical_storage_guards_v1(&other.info().unwrap(), &other_plan).unwrap();
    let copied = other.private_archives.put(&record(&old.plan).unwrap()).unwrap();
    assert_eq!(copied.sha256, old.plan_sha256);
    assert!(check_retained_geometry(&other.private_archives, &geometry, &current.plan, handoff).is_err());
}

fn fixture() -> (tempfile::TempDir, Store) {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::create(&temp.path().join("lab.db"), "canonical-storage-tests").unwrap();
    (temp, store)
}
fn pause(store: &mut Store, id: &str, value: bool) {
    let c = Envelope { schema_version: 2, command_id: id.into(), expected_head: None,
        preconditions: [("lab:control".into(), store.entity("lab:control").unwrap().map_or(0, |e| e.version))].into(),
        command_type: "lab.pause".into(), payload: json!({"paused":value}) };
    store.execute(&c).unwrap();
}
fn geometry(identity: RootIdentity) -> RootAllocation {
    RootAllocation { identity, baseline_ceiling: limits(1024 * 1024, 64),
        preparation_growth: limits(8192, 16), old_collection_growth: limits(65536, 32),
        new_lifecycle_growth: limits(65536, 32) }
}
pub(crate) fn plan(store: &Store) -> CanonicalStoragePlanV1 {
    CanonicalStoragePlanV1 {
        schema_version: 1, profile: PROFILE.into(), generation: store.info().unwrap().generation,
        existing_host_policy_sha256: "a".repeat(64),
        artifacts: geometry(store.artifacts.root_identity().unwrap()),
        provider_private: geometry(store.private_artifacts.root_identity().unwrap()),
        legacy_private: LegacyRootAllocation {
            identity: store.private_archives.root_identity().unwrap(),
            plan: PartitionedPublicationPlanV2 { allocation_identity_sha256: "b".repeat(64),
                baseline_ceiling: limits(1024 * 1024, 64), preparation_growth: limits(65536, 32),
                old_collection_growth: limits(65536, 32), new_lifecycle_growth: limits(65536, 32) },
        },
        maximum_tiny_allocations: 2,
        tiny_per_execution: RootPublicationLimits { artifacts: limits(8192, 8),
            provider_private: zero(), legacy_private: zero() },
    }
}
fn names(root: &std::path::Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(root).unwrap().map(|e|
        e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort(); names
}

#[test]
fn three_real_roots_retain_one_exact_plan_without_canonical_transition() {
    let (_temp, mut store) = fixture(); pause(&mut store, "pause", true);
    let p = plan(&store); let before = store.info().unwrap();
    let s = store.install_canonical_storage_guards_v1(&before, &p).unwrap();
    assert_eq!(store.info().unwrap(), before);
    assert_eq!(s.artifacts.preparation_charged, zero());
    assert_eq!(s.provider_private.preparation_charged, zero());
    assert_eq!(s.legacy_private.preparation_charged.maximum_payload_bytes, 2 * record(&p).unwrap().len() as u64);
    assert_eq!(s.tiny_reserved.artifacts, limits(16384, 16));
    assert_eq!(s.tiny_reserved.provider_private, zero());
    assert_eq!(s.plan, p);
    assert_eq!(store.canonical_storage_status().unwrap(), s);
    assert_eq!(store.install_canonical_storage_guards_v1(&before, &p).unwrap(), s);
    store.verify().unwrap();
}

#[test]
fn provider_file_expansion_prepares_both_roots_at_one_paused_ledger_tip() {
    let (_temp, mut store) = fixture();
    let original_plan = plan(&store);
    let open_tip = store.info().unwrap();
    assert!(store.prepare_provider_file_expansion(&open_tip, 56).is_err());
    pause(&mut store, "pause", true);
    let tip = store.info().unwrap();
    store.install_canonical_storage_guards_v1(&tip, &original_plan).unwrap();
    let bound = store.private_artifacts.bind_protected_publication_v2(
        ProtectedPublicationPoolV2::NewLifecycle, &"c".repeat(64), limits(1024, 4),
    ).unwrap();
    let retained = store.private_artifacts.put_bound_v2(b"retained result", &bound).unwrap();
    let before = store.canonical_storage_status().unwrap();
    assert!(store.prepare_provider_file_expansion(&open_tip, 56).is_err());
    assert!(store.prepare_provider_file_expansion(&tip, 32).is_err());
    let expansion = store.prepare_provider_file_expansion(&tip, 56).unwrap();
    assert_eq!(expansion.old_plan_sha256, before.plan_sha256);
    assert_eq!(store.canonical_storage_status().unwrap(), before);
    assert_eq!(expansion.ledger, tip);

    let plan = store.private_archives.put(&expansion.new_plan_bytes).unwrap();
    assert_eq!(plan.sha256, expansion.new_plan_sha256);
    let marker = ".sagrada-publication-allowance-v2";
    std::fs::write(store.private_artifacts.root().join(marker), expansion.provider_private.journal_bytes).unwrap();
    assert!(store.canonical_storage_status().is_err());
    std::fs::write(store.artifacts.root().join(marker), expansion.artifacts.journal_bytes).unwrap();
    let after = store.canonical_storage_status().unwrap();
    assert_eq!(after.plan_sha256, expansion.new_plan_sha256);
    assert_eq!(after.provider_private.plan.new_lifecycle_growth.maximum_files, 56);
    assert_eq!(after.provider_private.new_lifecycle_charged, before.provider_private.new_lifecycle_charged);
    assert_eq!(store.private_artifacts.read(&retained.sha256).unwrap(), b"retained result");
    assert_eq!(store.private_archives.read(&before.plan_sha256).unwrap(), record(&original_plan).unwrap());
    Store::check_result_plan(&store.private_archives, &before.plan_sha256, &after).unwrap();
    Store::check_result_plan(&store.private_archives, &after.plan_sha256, &after).unwrap();
    let mut unrelated = original_plan.clone();
    unrelated.tiny_per_execution.artifacts.maximum_files += 1;
    let unrelated = store.private_archives.put(&record(&unrelated).unwrap()).unwrap();
    assert!(Store::check_result_plan(&store.private_archives, &unrelated.sha256, &after).is_err());
    assert!(Store::check_result_plan(&store.private_archives, &after.plan_sha256, &before).is_err());
    assert_eq!(after.tiny_reserved, before.tiny_reserved);
    assert_eq!(store.info().unwrap(), tip);
    store.verify().unwrap();
}

#[test]
fn public_name_expansion_preserves_charges_and_replays_across_provider_expansion() {
    let (tmp, mut store) = fixture();
    let original = plan(&store);
    pause(&mut store, "pause", true);
    let tip = store.info().unwrap();
    let first = store.install_canonical_storage_guards_v1(&tip, &original).unwrap();
    let marker = ".sagrada-publication-allowance-v2";
    let public_marker = store.artifacts.root().join(marker);
    let private_marker = store.private_artifacts.root().join(marker);
    let old_id = "c".repeat(64);
    let old = store.artifacts.bind_protected_publication_v2(
        ProtectedPublicationPoolV2::NewLifecycle, &old_id, limits(8, 2),
    ).unwrap();
    let saved = store.artifacts.put_bound_v2(b"1234", &old).unwrap();
    let other = store.private_artifacts.bind_protected_publication_v2(
        ProtectedPublicationPoolV2::OldCollection, &old_id, limits(16, 4),
    ).unwrap();
    store.private_artifacts.put_bound_v2(b"private", &other).unwrap();
    let stale = store.prepare_public_file_expansion(&tip, 48).unwrap();
    store.artifacts.put(b"late preparation").unwrap();
    let before = store.canonical_storage_status().unwrap();
    let held = store._writer_lock.clone();
    assert!(store.prepare_public_file_expansion(&tip, 48).is_err());
    drop(held);
    assert!(store.prepare_public_file_expansion(&tip, 32).is_err());
    assert!(store.prepare_public_file_expansion(&tip, 65_536).is_err());
    let grown = store.retain_public_file_expansion_plan(&tip, 48).unwrap();
    let public_preimage = std::fs::read(&public_marker).unwrap();
    assert_ne!(stale.artifacts.predecessor_sha256, grown.artifacts.predecessor_sha256);
    assert_eq!(grown.artifacts.predecessor_sha256, sagrada_lab::sha256(&public_preimage));
    assert_eq!(grown.artifacts.journal_bytes[288..], public_preimage[288..]);
    assert_eq!(grown.provider_private.journal_bytes[288..], std::fs::read(&private_marker).unwrap()[288..]);
    std::fs::write(&public_marker, &grown.artifacts.journal_bytes).unwrap();
    assert!(store.canonical_storage_status().is_err());
    std::fs::write(&private_marker, &grown.provider_private.journal_bytes).unwrap();
    let after = store.canonical_storage_status().unwrap();
    let mut expected = original.clone();
    expected.artifacts.new_lifecycle_growth.maximum_files = 48;
    assert_eq!(after.plan, expected);
    assert_eq!(after.artifacts.new_lifecycle_charged, before.artifacts.new_lifecycle_charged);
    assert_eq!(after.artifacts.preparation_charged, before.artifacts.preparation_charged);
    assert_eq!(after.provider_private.old_collection_charged, before.provider_private.old_collection_charged);
    assert_eq!(after.legacy_private.preparation_charged.maximum_files,
        before.legacy_private.preparation_charged.maximum_files + 2);
    assert!(store.artifacts.put_bound_v2(b"1234", &old).is_err());
    assert!(store.private_artifacts.put_bound_v2(b"private", &other).is_err());
    assert!(store.artifacts.bind_protected_publication_v2(ProtectedPublicationPoolV2::OldCollection,
        &old_id, limits(8,2)).is_err());
    assert!(store.artifacts.bind_protected_publication_v2(ProtectedPublicationPoolV2::NewLifecycle,
        &old_id, limits(16,4)).is_err());
    let resumed = store.artifacts.bind_protected_publication_v2(
        ProtectedPublicationPoolV2::NewLifecycle, &old_id, limits(8,2),
    ).unwrap();
    assert_eq!(store.artifacts.protected_publication_charged_v2(&resumed).unwrap(), limits(8,2));
    assert_eq!(store.artifacts.put_bound_v2(b"1234", &resumed).unwrap(), saved);
    assert!(store.artifacts.put_bound_v2(b"extra", &resumed).is_err());
    let new_owner = store.artifacts.bind_protected_publication_v2(
        ProtectedPublicationPoolV2::NewLifecycle, &"d".repeat(64), limits(32,4),
    ).unwrap();
    store.artifacts.put_bound_v2(b"new owner", &new_owner).unwrap();

    let provider = store.retain_provider_file_expansion_plan(&tip, 40).unwrap();
    std::fs::write(&private_marker, &provider.provider_private.journal_bytes).unwrap();
    std::fs::write(&public_marker, &provider.artifacts.journal_bytes).unwrap();
    let next = store.retain_public_file_expansion_plan(&tip, 64).unwrap();
    std::fs::write(&private_marker, &next.provider_private.journal_bytes).unwrap();
    std::fs::write(&public_marker, &next.artifacts.journal_bytes).unwrap();
    drop(store);
    let reopened = Store::open(&tmp.path().join("lab.db"), &tip.generation).unwrap();
    assert_eq!(reopened.info().unwrap(), tip);
    reopened.verify().unwrap();
    let selected = reopened.canonical_storage_status().unwrap();
    for previous in [&first, &after] {
        let historical = replay_status(&reopened.artifacts, &reopened.private_artifacts,
            &reopened.private_archives, &tip.generation, &previous.plan_sha256, None).unwrap();
        assert_eq!(historical.plan, previous.plan);
        assert_eq!(historical.artifacts.stable_identity_sha256, previous.artifacts.stable_identity_sha256);
        assert_eq!(historical.provider_private.stable_identity_sha256, previous.provider_private.stable_identity_sha256);
    }
    for forged in [
        { let mut p = original.clone(); p.artifacts.new_lifecycle_growth.maximum_payload_bytes += 1; p },
        { let mut p = original.clone(); p.provider_private.identity.inode += 9; p },
        { let mut p = original.clone(); p.artifacts.preparation_growth.maximum_files += 2; p },
        { let mut p = original.clone(); p.artifacts.new_lifecycle_growth.maximum_files = 66; p },
    ] {
        let hash = reopened.private_archives.put(&record(&forged).unwrap()).unwrap().sha256;
        assert!(Store::check_result_plan(&reopened.private_archives, &hash, &selected).is_err());
    }
}

#[test]
fn every_ordinary_root_publication_stays_in_preparation_and_exhaustion_preserves_other_pools() {
    let (_temp, mut store) = fixture(); pause(&mut store, "pause", true);
    let p = plan(&store); store.install_canonical_storage_guards_v1(&store.info().unwrap(), &p).unwrap();
    for root in [&store.artifacts, &store.private_artifacts] {
        root.put(&vec![17; 4096]).unwrap();
        assert!(root.put(b"new unprotected bytes").is_err());
        let s = root.partitioned_publication_status().unwrap();
        assert_eq!(s.preparation_charged, limits(8192, 2));
        assert_eq!(s.old_collection_charged, zero()); assert_eq!(s.new_lifecycle_charged, zero());
    }
    let s = store.private_archives.partitioned_publication_status().unwrap();
    let bytes_left = s.plan.preparation_growth.maximum_payload_bytes - s.preparation_charged.maximum_payload_bytes;
    store.private_archives.put(&vec![23; (bytes_left / 2) as usize]).unwrap();
    assert!(store.private_archives.put(b"new archive bytes").is_err());
    assert_eq!(store.private_archives.partitioned_publication_status().unwrap().old_collection_charged, zero());
    assert_eq!(store.private_archives.partitioned_publication_status().unwrap().new_lifecycle_charged, zero());
}

#[test]
fn unpaused_stale_generation_wrong_held_root_and_aliases_fail_before_publication() {
    let (_temp, mut store) = fixture(); let p = plan(&store);
    assert!(store.install_canonical_storage_guards_v1(&store.info().unwrap(), &p).is_err());
    pause(&mut store, "pause", true); let before = store.info().unwrap();
    let mut stale = before.clone(); stale.sequence += 1;
    assert!(store.install_canonical_storage_guards_v1(&stale, &p).is_err());
    let mut changed = p.clone(); changed.generation = "another".into();
    assert!(store.install_canonical_storage_guards_v1(&before, &changed).is_err());
    let mut changed = p.clone(); changed.provider_private.identity.inode += 1;
    assert!(store.install_canonical_storage_guards_v1(&before, &changed).is_err());
    let mut changed = p.clone(); changed.provider_private.identity = changed.artifacts.identity;
    assert!(store.install_canonical_storage_guards_v1(&before, &changed).is_err());
    assert!(names(store.artifacts.root()).is_empty());
    assert!(names(store.private_artifacts.root()).is_empty());
    assert!(names(store.private_archives.root()).is_empty());
    assert_eq!(store.info().unwrap(), before);
}

#[test]
fn exact_legacy_guard_is_preserved_and_v1_or_changed_geometry_is_not_migrated() {
    let (_temp, mut store) = fixture(); pause(&mut store, "pause", true);
    let p = plan(&store); let before = store.info().unwrap();
    let old = store.install_archive_guard_v2(&before, &p.legacy_private.plan).unwrap();
    store.private_archives.put(b"already retained preparation").unwrap();
    let s = store.install_canonical_storage_guards_v1(&before, &p).unwrap();
    assert_eq!(s.legacy_private.stable_identity_sha256, old.allowance.stable_identity_sha256);
    assert_eq!(s.legacy_private.plan, old.allowance.plan);
    let mut changed = p.clone(); changed.legacy_private.plan.preparation_growth.maximum_payload_bytes += 1;
    assert!(store.install_canonical_storage_guards_v1(&before, &changed).is_err());
    assert_eq!(store.canonical_storage_status().unwrap(), s);

    let (_temp2, mut other) = fixture(); pause(&mut other, "pause", true);
    other.private_archives.put_with_publication_allowance(b"v1", limits(65536, 64)).unwrap();
    let p2 = plan(&other);
    assert!(other.install_canonical_storage_guards_v1(&other.info().unwrap(), &p2).is_err());
    assert!(names(other.artifacts.root()).is_empty());
    assert!(names(other.private_artifacts.root()).is_empty());
}

#[test]
fn interrupted_partial_install_has_no_qualification_and_same_plan_reconciliation_preserves_charges() {
    let (temp, mut store) = fixture(); pause(&mut store, "pause", true);
    let p = plan(&store); let raw = record(&p).unwrap(); let hash = sagrada_lab::sha256(&raw);
    store.private_archives.install_partitioned_publication_allowance_v2(&p.legacy_private.plan).unwrap();
    store.private_archives.put(&raw).unwrap();
    store.artifacts.install_partitioned_publication_allowance_v2(&p.artifacts.plan(&hash)).unwrap();
    store.artifacts.put(b"interrupted preparation").unwrap();
    assert!(store.canonical_storage_status().is_err());
    let a = store.artifacts.partitioned_publication_status().unwrap();
    let l = store.private_archives.partitioned_publication_status().unwrap();
    drop(store);
    let mut reopened = Store::open(&temp.path().join("lab.db"), "canonical-storage-tests").unwrap();
    let s = reopened.install_canonical_storage_guards_v1(&reopened.info().unwrap(), &p).unwrap();
    assert_eq!(s.artifacts, a); assert_eq!(s.legacy_private, l);
    assert_eq!(s.provider_private.preparation_charged, zero());
    reopened.verify().unwrap();
}

#[test]
fn missing_corrupt_plan_or_changed_other_root_is_not_a_valid_complete_guard() {
    let (_temp, mut store) = fixture(); pause(&mut store, "pause", true);
    let p = plan(&store); let s = store.install_canonical_storage_guards_v1(&store.info().unwrap(), &p).unwrap();
    let file = store.private_archives.root().join(&s.plan_sha256);
    let original = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"corrupt").unwrap(); assert!(store.canonical_storage_status().is_err());
    std::fs::write(&file, &original).unwrap();
    assert!(status(&store.artifacts, &store.artifacts, &store.private_archives, &p.generation).is_err());
    assert!(status(&store.artifacts, &store.private_artifacts, &store.private_archives, "wrong").is_err());
    std::fs::remove_file(&file).unwrap(); assert!(store.canonical_storage_status().is_err());
}

#[test]
fn prospective_shares_must_fit_each_root_and_checked_arithmetic() {
    let (_temp, store) = fixture(); let p = plan(&store);
    for count in [0, u64::MAX] {
        let mut q = p.clone(); q.maximum_tiny_allocations = count; assert!(q.validate().is_err());
    }
    let mut q = p.clone(); q.tiny_per_execution.artifacts.maximum_files = 17;
    assert!(q.validate().is_err()); // Two future allocations exceed32 names.
    let mut q = p.clone(); q.tiny_per_execution.provider_private = limits(1, 0);
    assert!(q.validate().is_err());
    let mut q = p.clone(); q.tiny_per_execution.artifacts = zero(); assert!(q.validate().is_err());
}

#[test]
fn artifact_protected_methods_keep_held_inode_and_original_16mib_limit() {
    let (temp, mut store) = fixture(); pause(&mut store, "pause", true);
    let mut p = plan(&store); p.artifacts.new_lifecycle_growth = limits(64 * 1024 * 1024, 64);
    store.install_canonical_storage_guards_v1(&store.info().unwrap(), &p).unwrap();
    let identity = store.artifacts.root_identity().unwrap();
    let bound = store.artifacts.bind_protected_publication_v2(ProtectedPublicationPoolV2::NewLifecycle,
        &"c".repeat(64), limits(64 * 1024 * 1024, 64)).unwrap();
    let prior = store.artifacts.partitioned_publication_status().unwrap();
    assert_eq!(store.artifacts.put_bound_v2(&vec![0; lab_artifacts::MAX_ARTIFACT_BYTES + 1], &bound),
        Err(lab_artifacts::Error::TooLarge));
    assert_eq!(store.artifacts.partitioned_publication_status().unwrap(), prior);
    let path = store.artifacts.root().to_path_buf();
    let moved = temp.path().join("held-original-artifacts"); std::fs::rename(&path, &moved).unwrap();
    let replacement = ArtifactStore::create(&path).unwrap();
    assert_ne!(replacement.root_identity().unwrap(), identity);
    assert_eq!(store.artifacts.root_identity().unwrap(), identity);
    let r = store.artifacts.put_bound_v2(b"held original", &bound).unwrap();
    assert!(moved.join(&r.sha256).exists()); assert!(!path.join(&r.sha256).exists());
    assert!(replacement.put_bound_v2(b"wrong root", &bound).is_err());
}

#[test]
fn current_binding_headroom_is_monotonic_and_wrong_root_cannot_query_it() {
    let (_temp, mut store) = fixture(); pause(&mut store, "pause", true);
    let p = plan(&store); store.install_canonical_storage_guards_v1(&store.info().unwrap(), &p).unwrap();
    let binding = store.artifacts.bind_protected_publication_v2(ProtectedPublicationPoolV2::NewLifecycle,
        &"d".repeat(64), limits(100, 4)).unwrap();
    assert_eq!(store.artifacts.protected_publication_remaining_v2(&binding).unwrap(), limits(100, 4));
    store.artifacts.put_bound_v2(b"1234567890", &binding).unwrap();
    assert_eq!(store.artifacts.protected_publication_remaining_v2(&binding).unwrap(), limits(80, 2));
    store.artifacts.put_bound_v2(b"1234567890", &binding).unwrap();
    assert_eq!(store.artifacts.protected_publication_remaining_v2(&binding).unwrap(), limits(80, 2));
    assert!(store.private_artifacts.protected_publication_remaining_v2(&binding).is_err());
}

#[test]
fn absent_guard_and_corrupt_marker_are_never_conflated() {
    let (_temp, mut store) = fixture();
    assert_eq!(store.artifacts.partitioned_publication_status_if_installed().unwrap(), None);
    pause(&mut store, "pause", true); let p = plan(&store);
    store.install_canonical_storage_guards_v1(&store.info().unwrap(), &p).unwrap();
    std::fs::write(store.artifacts.root().join(".sagrada-publication-allowance-v2"), b"partial marker").unwrap();
    assert!(store.artifacts.partitioned_publication_status_if_installed().is_err());
    assert!(store.canonical_local_publisher("nonexistent").is_err());
}

#[test]
fn tiny_publication_sizing_includes_receipt_at_admission_and_collection() {
    let (_temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let mut plan = plan(&store);
    plan.artifacts.new_lifecycle_growth = limits(512 * 1024, 32);
    plan.tiny_per_execution.artifacts = limits(132 * 1024, 4);
    let status = store.install_canonical_storage_guards_v1(&store.info().unwrap(), &plan).unwrap();
    let instrument = |maximum_bytes| record(&json!({
        "schema_version": 1,
        "profile": crate::local::PROFILE,
        "outputs": [{"slot": "result", "maximum_bytes": maximum_bytes, "required_on_success": true}]
    })).unwrap();
    let exact = store.artifacts.put(&instrument(2048)).unwrap();
    let over = store.artifacts.put(&instrument(2049)).unwrap();
    assert_eq!(store.local_publication_bound(&status, &exact.sha256).unwrap(), limits(132 * 1024, 4));
    assert!(store.local_publication_bound(&status, &over.sha256).is_err());

    // Exercise only the publisher binding here. Admission and collection own
    // validation of the actual execution and retained allocation.
    let allocation = lab_core::Entity {
        key: "policy_tiny_result_allocation:fixture".into(),
        kind: "policy_tiny_result_allocation".into(),
        version: 1,
        data: json!({"ordinal": 1}),
    };
    let publisher = store.bind_local_publisher(
        &status, &exact.sha256, &allocation, "policy_tiny_publication_v1").unwrap();
    publisher.check_start_capacity().unwrap();
    let result = publisher.put(b"complete result bytes").unwrap();
    let charged = store.canonical_storage_status().unwrap().artifacts.new_lifecycle_charged;
    drop(publisher);
    drop(store);

    let store = Store::open(&_temp.path().join("lab.db"), &plan.generation).unwrap();
    let restored = store.canonical_storage_status().unwrap();
    let publisher = store.bind_local_publisher(
        &restored, &exact.sha256, &allocation, "policy_tiny_publication_v1").unwrap();
    assert!(publisher.check_start_capacity().is_err());
    assert_eq!(publisher.put(b"complete result bytes").unwrap(), result);
    assert_eq!(store.canonical_storage_status().unwrap().artifacts.new_lifecycle_charged, charged);
}

#[test]
fn variable_storage_opening_counts_only_authentic_legacy_binding_charges_once() {
    use lab_core::operating_policy::{Document, ResultAllocation, ResultStorage, result_storage::VariablePool};
    use lab_core::provider_storage::{Limits, ZERO};
    let (_temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let plan = plan(&store);
    let status = store.install_canonical_storage_guards_v1(&store.info().unwrap(), &plan).unwrap();
    let generation = status.plan.generation.clone();
    let allocation = ResultAllocation { execution_id: "a".into(), instrument_sha256: "a".repeat(64),
        plan_sha256: status.plan_sha256.clone(), policy_id: "legacy".into(), ordinal: 1, publication_limits: None };
    let old = lab_core::Entity { key: "policy_tiny_result_allocation:a".into(), kind:"policy_tiny_result_allocation".into(),
        version: 1, data: serde_json::to_value(&allocation).unwrap() };
    assert!(old.data.get("publication_limits").is_none());
    store.connection.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,1,?3,1)",
        rusqlite::params![old.key,old.kind,String::from_utf8(record(&old.data).unwrap()).unwrap()]).unwrap();
    let binding = publication_binding("policy_tiny_publication_v1",&generation,&old,&status.plan_sha256,
        &status.artifacts.stable_identity_sha256).unwrap();
    let before = |target: &str| store.artifacts.bind_protected_publication_v2(
        ProtectedPublicationPoolV2::NewLifecycle, target, plan.tiny_per_execution.artifacts).unwrap();
    store.artifacts.put_bound_v2(b"legacy", &before(&binding)).unwrap();
    store.artifacts.put_bound_v2(b"orphan", &before(&"f".repeat(64))).unwrap();
    let status = store.canonical_storage_status().unwrap();
    let core = |l: PublicationLimits| Limits { maximum_payload_bytes:l.maximum_payload_bytes, maximum_files:l.maximum_files };
    let terms = VariablePool { schema_version:2, legacy_allocations:1, legacy_share:core(plan.tiny_per_execution.artifacts),
        pool:core(plan.artifacts.new_lifecycle_growth), unattributed_charged:Limits {maximum_payload_bytes:12,maximum_files:2},
        publication_plan_sha256:status.plan_sha256.clone(),publication_guard_sha256:status.artifacts.stable_identity_sha256.clone() };
    let mut doc: Document = serde_json::from_value(json!({
        "schema_version":1,"profile":"supervised_operating_policy_v1","policy_id":"s","generation":generation,
        "activation_sha256":"a".repeat(64),"release_sha256":"b".repeat(64),"host_enrollment_sha256":"c".repeat(64),
        "budget_id":"alpha","authority_reference_sha256":"e".repeat(64),"capabilities":["tiny"],
        "maximum_investigators":1,"maximum_cpu_jobs":1,"maximum_gpu_jobs":0,"host_resource_allowance_sha256":"f".repeat(64)
    })).unwrap();
    doc.result_storage = Some(ResultStorage { expanded_public_file_ceiling: None, plan_sha256: status.plan_sha256.clone(), maximum_executions:10,
        variable_pool: Some(terms) });
    let verify = |d: &Document| -> Result<(), LabError> {
        d.validate()?;
        Store::check_policy_result_storage(&store.private_archives,&status,d)?;
        migration::verify_opening(&store.connection,&store.artifacts,&status,d)
    };
    verify(&doc).unwrap();
    let mut lost_charge = doc.clone();
    lost_charge.result_storage.as_mut().unwrap().variable_pool.as_mut().unwrap().unattributed_charged=ZERO;
    assert!(verify(&lost_charge).is_err());
    let mut enlarged = doc.clone();
    enlarged.result_storage.as_mut().unwrap().variable_pool.as_mut().unwrap().pool.maximum_files+=1;
    assert!(verify(&enlarged).is_err());
    let mut smaller = doc.clone();
    smaller.result_storage.as_mut().unwrap().variable_pool.as_mut().unwrap().legacy_share.maximum_files-=1;
    assert!(verify(&smaller).is_err());
    store.connection.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES('policy_tiny_result_usage:other','policy_tiny_result_usage',1,'{}',1)",[]).unwrap();
    assert!(verify(&doc).is_err());
    let mut more_names = doc.clone();
    let names = plan.artifacts.new_lifecycle_growth.maximum_files + 16;
    more_names.result_storage.as_mut().unwrap().expanded_public_file_ceiling = Some(names);
    more_names.validate().unwrap();
    assert!(Store::check_policy_result_storage(&store.private_archives, &status, &more_names).is_err());
    let expanded = store.retain_public_file_expansion_plan(&store.info().unwrap(), names).unwrap();
    let marker = ".sagrada-publication-allowance-v2";
    std::fs::write(store.artifacts.root().join(marker), expanded.artifacts.journal_bytes).unwrap();
    std::fs::write(store.private_artifacts.root().join(marker), expanded.provider_private.journal_bytes).unwrap();
    let physical = store.canonical_storage_status().unwrap();
    Store::check_policy_result_storage(&store.private_archives, &physical, &doc).unwrap();
    Store::check_policy_result_storage(&store.private_archives, &physical, &more_names).unwrap();
}

#[test]
fn variable_publisher_enforces_instrument_and_keeps_one_charge_after_epoch_change() {
    use lab_core::operating_policy::{ResultAllocation, result_storage::VariablePool};
    use lab_core::provider_storage::{Limits, ZERO};
    let (_temp, mut store) = fixture();
    pause(&mut store, "pause", true);
    let tip = store.info().unwrap();
    let mut p = plan(&store);
    p.artifacts.new_lifecycle_growth = limits(4 << 20,256);
    p.tiny_per_execution.artifacts = limits(1 << 20,32);
    let status = store.install_canonical_storage_guards_v1(&tip, &p).unwrap();
    let core = |l: PublicationLimits| Limits { maximum_payload_bytes: l.maximum_payload_bytes, maximum_files: l.maximum_files };
    let terms = VariablePool { schema_version:2, legacy_allocations:1, legacy_share:core(p.tiny_per_execution.artifacts),
        pool:core(p.artifacts.new_lifecycle_growth),unattributed_charged:ZERO,
        publication_plan_sha256:status.plan_sha256.clone(),publication_guard_sha256:status.artifacts.stable_identity_sha256.clone() };
    let content = record(&json!({"schema_version":1,"profile":crate::local::PROFILE,"outputs":[
        {"slot":"report","maximum_bytes":1024,"required_on_success":true}]})).unwrap();
    let instrument = store.artifacts.put(&content).unwrap();
    let required = store.local_publication_bound(&status,&instrument.sha256).unwrap();
    let mut a = ResultAllocation { execution_id:"b".into(),instrument_sha256:instrument.sha256.clone(),
        policy_id:"variable".into(),plan_sha256:status.plan_sha256.clone(),ordinal:2,publication_limits:Some(core(required)) };
    let entity = lab_core::Entity { key:"policy_tiny_result_allocation:b".into(),kind:"policy_tiny_result_allocation".into(),
        version:1,data:serde_json::to_value(&a).unwrap() };
    let publisher = store.variable_local_publisher(&status,&entity,&a,&terms).unwrap();
    assert_eq!(publisher.maximum,required);
    store.artifacts.put_bound_v2(b"report", &publisher.bound).unwrap();
    assert_eq!(store.artifacts.protected_publication_charged_v2(&publisher.bound).unwrap(), limits(12,2));
    a.publication_limits=Some(core(limits(required.maximum_payload_bytes-1,required.maximum_files)));
    assert!(store.variable_local_publisher(&status,&entity,&a,&terms).is_err());
    a.publication_limits=Some(core(required));
    assert!(store.prepare_provider_file_expansion(&tip,44).is_err());
    drop(publisher);
    let expansion=store.prepare_provider_file_expansion(&tip,44).unwrap();
    let _ = store.private_archives.put(&expansion.new_plan_bytes).unwrap();
    let name=".sagrada-publication-allowance-v2";
    std::fs::write(store.private_artifacts.root().join(name),expansion.provider_private.journal_bytes).unwrap();
    std::fs::write(store.artifacts.root().join(name),expansion.artifacts.journal_bytes).unwrap();
    let successor=store.canonical_storage_status().unwrap();
    assert_ne!(status.artifacts.stable_identity_sha256,successor.artifacts.stable_identity_sha256);
    let resumed=store.variable_local_publisher(&successor,&entity,&a,&terms).unwrap();
    assert_eq!(store.artifacts.protected_publication_charged_v2(&resumed.bound).unwrap(),limits(12,2));
}
