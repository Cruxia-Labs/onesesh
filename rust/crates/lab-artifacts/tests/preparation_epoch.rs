//! Disconnected archive fixtures exercise the normal writer and read-only collector.
use lab_artifacts::{
    observe_partitioned_publication_v2, prepare_preparation_name_expansion_v3,
    verify_sealed_publication_journal, ArchiveStore, Error,
    PartitionedPublicationPlanV2 as Plan, ProtectedPublicationPoolV2 as Pool, PublicationLimits,
};
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::MetadataExt};

const MARKER: &str = ".sagrada-publication-allowance-v2";

fn limits(bytes: u64, names: u64) -> PublicationLimits {
    PublicationLimits {
        maximum_payload_bytes: bytes,
        maximum_files: names,
    }
}
fn plan(names: u64) -> Plan {
    Plan {
        allocation_identity_sha256: "a".repeat(64),
        baseline_ceiling: limits(16384, 32),
        preparation_growth: limits(65536, names),
        old_collection_growth: limits(512, 8),
        new_lifecycle_growth: limits(512, 8),
    }
}
fn expand(p: &Plan, letter: &str, names: u64) -> Plan {
    let mut q = p.clone();
    q.allocation_identity_sha256 = letter.repeat(64);
    q.preparation_growth.maximum_files = names;
    q
}
fn setup(p: &Plan) -> (tempfile::TempDir, ArchiveStore) {
    let tmp = tempfile::tempdir().unwrap();
    let archive = ArchiveStore::create(&tmp.path().join("archive")).unwrap();
    archive.put(b"immutable historical baseline").unwrap();
    archive
        .install_partitioned_publication_allowance_v2(p)
        .unwrap();
    (tmp, archive)
}

#[test]
fn sealed_copy_checks_original_identity_and_epoch_without_enabling_publication() {
    let old = plan(32);
    let (tmp, source) = setup(&old);
    let original_root = source.root_identity().unwrap();
    let directory = fs::File::open(source.root()).unwrap();
    let uid = directory.metadata().unwrap().uid();
    source.put(b"first preparation").unwrap();
    let expanded = expand(&old, "b", 64);
    let candidate = prepare_preparation_name_expansion_v3(&directory, uid, &old, &expanded).unwrap();
    let source_marker = source.root().join(MARKER);
    fs::write(&source_marker, &candidate.journal_bytes).unwrap();
    source.put(b"second preparation").unwrap();
    let original_status = source.partitioned_publication_status().unwrap();

    let restored = ArchiveStore::create(&tmp.path().join("restored")).unwrap();
    let restored_marker = restored.root().join(MARKER);
    fs::copy(&source_marker, &restored_marker).unwrap();
    let bytes = fs::read(&restored_marker).unwrap();
    let pin = format!("{:x}", Sha256::digest(&bytes));
    assert_eq!(
        verify_sealed_publication_journal(&bytes, original_root, &pin).unwrap(),
        original_status
    );
    assert_eq!(
        verify_sealed_publication_journal(&bytes, restored.root_identity().unwrap(), &pin),
        Err(Error::AllowanceUnavailable)
    );
    assert_eq!(restored.partitioned_publication_status(), Err(Error::AllowanceUnavailable));
    assert_eq!(restored.put(b"third preparation"), Err(Error::AllowanceUnavailable));

    let mut corrupt = bytes.clone();
    corrupt[328] ^= 1; // First byte of the embedded original journal.
    assert_eq!(
        verify_sealed_publication_journal(&corrupt, original_root, &pin),
        Err(Error::AllowanceUnavailable)
    );
    let corrupt_pin = format!("{:x}", Sha256::digest(&corrupt));
    assert_eq!(
        verify_sealed_publication_journal(&corrupt, original_root, &corrupt_pin),
        Err(Error::AllowanceUnavailable)
    );
    assert_eq!(fs::read(&restored_marker).unwrap(), bytes);
    assert_eq!(fs::read(&source_marker).unwrap(), bytes);
}

#[test]
fn production_sized_cutover_keeps_all_rows_and_continues_with_the_same_writer() {
    let old = plan(256);
    let (_tmp, archive) = setup(&old);
    let marker = archive.root().join(MARKER);
    let binding = archive
        .bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), limits(256, 4))
        .unwrap();
    archive.put_bound_v2(b"older obligation", &binding).unwrap();
    for i in 0..128u32 {
        archive.put(&i.to_le_bytes()).unwrap();
    }
    assert_eq!(archive.put(b"full"), Err(Error::AllowanceExceeded));
    let before = fs::read(&marker).unwrap();
    let old_status = archive.partitioned_publication_status().unwrap();
    let next = expand(&old, "b", 260);
    let directory = fs::File::open(archive.root()).unwrap();
    let uid = directory.metadata().unwrap().uid();
    let candidate = prepare_preparation_name_expansion_v3(&directory, uid, &old, &next).unwrap();
    assert_eq!(fs::read(&marker).unwrap(), before);
    assert_eq!(&candidate.journal_bytes[328..], before);
    assert_eq!(
        candidate.predecessor_sha256,
        format!("{:x}", Sha256::digest(&before))
    );
    assert_eq!(
        candidate.predecessor_stable_identity_sha256,
        old_status.stable_identity_sha256
    );
    fs::write(&marker, &candidate.journal_bytes).unwrap();
    let grown = observe_partitioned_publication_v2(&directory, uid).unwrap();
    assert_eq!(grown.plan, next);
    assert_eq!(
        grown.stable_identity_sha256,
        candidate.successor_stable_identity_sha256
    );
    assert_eq!(
        grown.maximum_journal_bytes,
        old_status.maximum_journal_bytes + 328 + 512
    );
    assert_eq!(grown.publication_attempts, 129);
    assert_eq!(grown.preparation_charged, old_status.preparation_charged);
    assert_eq!(
        grown.old_collection_charged,
        old_status.old_collection_charged
    );
    assert_eq!(grown.baseline_files, old_status.baseline_files);
    assert_eq!(
        grown.baseline_payload_bytes,
        old_status.baseline_payload_bytes
    );
    assert_eq!(
        archive.put_bound_v2(b"older obligation", &binding),
        Err(Error::AllowanceUnavailable)
    );
    let inherited = archive
        .bind_protected_publication_v2(Pool::OldCollection, &"1".repeat(64), limits(256, 4))
        .unwrap();
    archive
        .put_bound_v2(b"older obligation", &inherited)
        .unwrap();
    archive.put(b"fresh1").unwrap();
    archive.put(b"fresh2").unwrap();
    assert_eq!(archive.put(b"full again"), Err(Error::AllowanceExceeded));
    let newer = expand(&next, "c", 264);
    let prior = fs::read(&marker).unwrap();
    let second = archive
        .prepare_preparation_name_expansion_v3(&next, &newer)
        .unwrap();
    assert_eq!(&second.journal_bytes[328..], prior);
    fs::write(&marker, &second.journal_bytes).unwrap();
    let reopened = ArchiveStore::open(archive.root()).unwrap();
    assert_eq!(
        reopened.retained_preparation_identity_v3(&old).unwrap(),
        candidate.predecessor_stable_identity_sha256
    );
    assert_eq!(
        reopened.retained_preparation_identity_v3(&next).unwrap(),
        candidate.successor_stable_identity_sha256
    );
    assert_eq!(
        reopened.retained_preparation_identity_v3(&newer).unwrap(),
        second.successor_stable_identity_sha256
    );
    assert!(reopened
        .retained_preparation_identity_v3(&plan(100))
        .is_err());
    reopened.put(b"final").unwrap();
    assert_eq!(
        reopened
            .partitioned_publication_status()
            .unwrap()
            .preparation_charged
            .maximum_files,
        262
    );
    assert_eq!(
        reopened.partitioned_publication_marker_sha256().unwrap(),
        format!("{:x}", Sha256::digest(fs::read(&marker).unwrap()))
    );
}

#[test]
fn only_a_new_bounded_name_cap_can_be_selected() {
    let p = plan(4);
    let (_tmp, a) = setup(&p);
    for q in [
        expand(&p, "b", 2),
        expand(&p, "b", 4),
        expand(&p, "a", 6),
        expand(&p, "b", 65536),
    ] {
        assert!(a.prepare_preparation_name_expansion_v3(&p, &q).is_err());
    }
    let mut extra_bytes = expand(&p, "b", 8);
    extra_bytes.preparation_growth.maximum_payload_bytes += 1;
    assert!(a
        .prepare_preparation_name_expansion_v3(&p, &extra_bytes)
        .is_err());
    let mut q = expand(&p, "b", 8);
    q.new_lifecycle_growth.maximum_files += 2;
    assert!(a.prepare_preparation_name_expansion_v3(&p, &q).is_err());
    let q = expand(&p, "b", 8);
    let first = a.prepare_preparation_name_expansion_v3(&p, &q).unwrap();
    fs::write(a.root().join(MARKER), first.journal_bytes).unwrap();
    assert!(a
        .prepare_preparation_name_expansion_v3(&q, &expand(&q, "a", 10))
        .is_err());
}

// Recompute the checksum+chain for a forged row so rejection tests semantic bounds.
fn reseal_row(raw: &mut [u8], at: usize) {
    let hash = Sha256::digest(&raw[at..at + 224]);
    raw[at + 224..at + 256].copy_from_slice(&hash);
}
fn reseal_outer(raw: &mut [u8]) {
    let mut hash = Sha256::new();
    hash.update(&raw[..256]);
    hash.update(&raw[288..328]);
    raw[256..288].copy_from_slice(&hash.finalize());
}
#[test]
fn cap_at_each_boundary_is_verified_and_torn_markers_fail_closed() {
    let p = plan(2);
    let (_tmp, a) = setup(&p);
    a.put(b"one").unwrap();
    let candidate = a
        .prepare_preparation_name_expansion_v3(&p, &expand(&p, "b", 6))
        .unwrap();
    let path = a.root().join(MARKER);
    fs::write(&path, &candidate.journal_bytes).unwrap();
    a.put(b"two").unwrap();
    let good = fs::read(&path).unwrap();
    let first_new = candidate.journal_bytes.len();
    let mut wrong = good.clone();
    wrong[first_new + 184..first_new + 192].copy_from_slice(&2u64.to_le_bytes());
    reseal_row(&mut wrong, first_new);
    let tail: Vec<_> = wrong[first_new + 224..first_new + 256].to_vec();
    wrong[224..256].copy_from_slice(&tail);
    reseal_outer(&mut wrong);
    fs::write(&path, wrong).unwrap();
    assert_eq!(
        a.partitioned_publication_status(),
        Err(Error::AllowanceUnavailable)
    );

    let mut bad_old = good.clone();
    let old_header = 328;
    let oldrow = old_header + 288;
    bad_old[oldrow + 184..oldrow + 192].copy_from_slice(&6u64.to_le_bytes());
    reseal_row(&mut bad_old, oldrow);
    let old_tail = bad_old[oldrow + 224..oldrow + 256].to_vec();
    bad_old[old_header + 224..old_header + 256].copy_from_slice(&old_tail);
    let old_head_sha = Sha256::digest(&bad_old[old_header..old_header + 256]);
    bad_old[old_header + 256..old_header + 288].copy_from_slice(&old_head_sha);
    let digest = Sha256::digest(&bad_old[old_header..first_new]);
    bad_old[296..328].copy_from_slice(&digest);
    bad_old[first_new + 192..first_new + 224].copy_from_slice(&old_tail);
    reseal_row(&mut bad_old, first_new);
    let new_tail = bad_old[first_new + 224..first_new + 256].to_vec();
    bad_old[224..256].copy_from_slice(&new_tail);
    reseal_outer(&mut bad_old);
    fs::write(&path, bad_old).unwrap();
    assert!(a.partitioned_publication_marker_sha256().is_err());
    for cut in [18, 288, 319, first_new - 10, good.len() - 1] {
        fs::write(&path, &good[..cut]).unwrap();
        assert!(a.put(b"three").is_err());
        assert_eq!(fs::read(&path).unwrap(), good[..cut]);
    }
}

#[test]
fn repeated_empty_cutovers_stop_at_the_documented_bound() {
    let mut p = plan(2);
    let (_tmp, archive) = setup(&p);
    let path = archive.root().join(MARKER);
    let base = archive
        .partitioned_publication_status()
        .unwrap()
        .maximum_journal_bytes;
    for i in 1..=lab_artifacts::MAX_PREPARATION_EPOCHS {
        let mut q = p.clone();
        q.allocation_identity_sha256 = format!("{i:064x}");
        q.preparation_growth.maximum_files += 2;
        let c = archive
            .prepare_preparation_name_expansion_v3(&p, &q)
            .unwrap();
        fs::write(&path, c.journal_bytes).unwrap();
        p = q;
    }
    let at_limit = archive.partitioned_publication_status().unwrap();
    assert_eq!(
        at_limit.maximum_journal_bytes,
        base + lab_artifacts::MAX_PREPARATION_EPOCH_OVERHEAD_BYTES
            + lab_artifacts::MAX_PREPARATION_EPOCHS * 256
    );
    let before = fs::read(&path).unwrap();
    assert!(archive
        .prepare_preparation_name_expansion_v3(
            &p,
            &expand(&p, "d", p.preparation_growth.maximum_files + 2)
        )
        .is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    archive
        .put(b"append at maximum acknowledged depth")
        .unwrap();
}

#[test]
fn exactly_one_verified_publication_closes_a_lost_cutover_acknowledgment() {
    let p = plan(2);
    let (_tmp, archive) = setup(&p);
    archive.put(b"older").unwrap();
    let candidate = archive
        .prepare_preparation_name_expansion_v3(&p, &expand(&p, "b", 10))
        .unwrap();
    let marker = archive.root().join(MARKER);
    fs::write(&marker, &candidate.journal_bytes).unwrap();
    let before = archive.partitioned_publication_marker_sha256().unwrap();
    assert!(archive
        .verify_preparation_publication_after_v3(
            &candidate.predecessor_sha256,
            &format!("{:x}", Sha256::digest(b"older")),
            5
        )
        .is_err());
    let selected = archive.put(b"new-plan").unwrap();
    archive
        .verify_preparation_publication_after_v3(&before, &selected.sha256, selected.bytes)
        .unwrap();
    assert!(archive
        .verify_preparation_publication_after_v3(&"0".repeat(64), &selected.sha256, selected.bytes)
        .is_err());
    assert!(archive
        .verify_preparation_publication_after_v3(&before, &selected.sha256, selected.bytes + 1)
        .is_err());
    fs::remove_file(archive.root().join(&selected.sha256)).unwrap();
    assert_eq!(
        archive.verify_preparation_publication_after_v3(&before, &selected.sha256, selected.bytes),
        Err(Error::Missing)
    );
    let another = archive.put(b"newer").unwrap();
    assert!(archive
        .verify_preparation_publication_after_v3(&before, &another.sha256, another.bytes)
        .is_err());
}
