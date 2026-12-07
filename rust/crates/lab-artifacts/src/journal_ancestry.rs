//! Verify two independently selected cuts of the same publication journal.
use super::*;

impl ArtifactStore {
    /// Verify that the current, pinned marker contains the exact earlier charge
    /// history under the same plan and root. Obtain the earlier attempt count
    /// from its independently verified status. Both digests cover full marker
    /// bytes. A charge can survive a failed publication and is never refunded
    /// by this check. The caller verifies any required object and ledger receipt.
    pub fn sealed_publication_descendant(
        &self,
        earlier_sha256: &str,
        earlier_attempts: u64,
        current_sha256: &str,
    ) -> Result<SealedPublicationJournal> {
        self.sealed_publication_interval(earlier_sha256, earlier_attempts, current_sha256)
            .map(|(_, current)| current)
    }

    /// Return the independently verified earlier charge status as well.
    pub fn sealed_publication_interval(
        &self,
        earlier_sha256: &str,
        earlier_attempts: u64,
        current_sha256: &str,
    ) -> Result<(PartitionedPublicationStatusV2, SealedPublicationJournal)> {
        digest_name(earlier_sha256)?;
        let _lock = root_lock(&self.directory, libc::LOCK_SH)?;
        let root = self.journal_root.resolve(&self.directory)?;
        let bytes = self.partitioned_marker_bytes(unsafe { libc::geteuid() })?;
        let current = decode_sealed_publication_journal(&bytes, root, current_sha256)?;
        let earlier = verify_ancestor(&current.head, &bytes, earlier_sha256, earlier_attempts)?;
        Ok((earlier, current))
    }
}

impl ArchiveStore {
    pub fn sealed_publication_interval(
        &self,
        earlier_sha256: &str,
        earlier_attempts: u64,
        current_sha256: &str,
    ) -> Result<(PartitionedPublicationStatusV2, SealedPublicationJournal)> {
        self.0
            .sealed_publication_interval(earlier_sha256, earlier_attempts, current_sha256)
    }
    /// The archive has the same charge journal and membership rules as the
    /// artifact store, including when its current epoch embeds predecessor epochs.
    pub fn sealed_publication_descendant(
        &self,
        earlier_sha256: &str,
        earlier_attempts: u64,
        current_sha256: &str,
    ) -> Result<SealedPublicationJournal> {
        self.0
            .sealed_publication_descendant(earlier_sha256, earlier_attempts, current_sha256)
    }
}

fn verify_ancestor(
    head: &PartitionedHead,
    bytes: &[u8],
    expected_sha256: &str,
    attempts: u64,
) -> Result<PartitionedPublicationStatusV2> {
    let (previous, cut) = ancestor_head(head, bytes, attempts)?;
    if prefix_digest(&previous, bytes, cut) != expected_sha256 {
        return Err(Error::AllowanceUnavailable);
    }
    Ok(previous.status())
}

fn prefix_digest(head: &PartitionedHead, bytes: &[u8], cut: usize) -> String {
    let mut hash = Sha256::new();
    hash.update(head.encode());
    hash.update(&bytes[PARTITIONED_HEADER..cut]);
    format!("{:x}", hash.finalize())
}

fn ancestor_head(
    head: &PartitionedHead,
    bytes: &[u8],
    attempts: u64,
) -> Result<(PartitionedHead, usize)> {
    let suffix_len = head
        .sequence
        .checked_sub(attempts)
        .and_then(|count| usize::try_from(count).ok())
        .and_then(|count| count.checked_mul(PARTITIONED_RECORD))
        .ok_or(Error::AllowanceUnavailable)?;
    let cut = bytes
        .len()
        .checked_sub(suffix_len)
        .ok_or(Error::AllowanceUnavailable)?;
    let records_start = match &head.parent {
        None => PARTITIONED_HEADER,
        Some(parent) => usize::try_from(parent.bytes)
            .ok()
            .and_then(|size| preparation_epoch::FRAME_SIZE.checked_add(size))
            .ok_or(Error::AllowanceUnavailable)?,
    };
    if cut < records_start {
        return Err(Error::AllowanceUnavailable);
    }

    // decode_sealed_publication_journal verified every row, pool, binding,
    // hash link and cumulative charge before this bounded pass. Roll back
    // only the in-memory header, retaining all embedded epochs and prior rows
    // byte for byte. The independent digest decides whether this is the cut.
    let mut previous = head.clone();
    previous.sequence = attempts;
    let suffix = &bytes[cut..];
    if let Some(first) = suffix.chunks_exact(PARTITIONED_RECORD).next() {
        previous.tail.copy_from_slice(&first[192..224]);
    }
    for row in suffix.chunks_exact(PARTITIONED_RECORD) {
        let pool = usize::try_from(number(row, 8)?).map_err(|_| Error::AllowanceUnavailable)?;
        let used = previous
            .used
            .get_mut(pool)
            .ok_or(Error::AllowanceUnavailable)?;
        used.maximum_payload_bytes = used
            .maximum_payload_bytes
            .checked_sub(number(row, 16)?)
            .ok_or(Error::AllowanceUnavailable)?;
        used.maximum_files = used
            .maximum_files
            .checked_sub(number(row, 24)?)
            .ok_or(Error::AllowanceUnavailable)?;
    }
    Ok((previous, cut))
}

/// Two independently pinned historical states on the same enrolled root.
/// The digest covers the entire marker, including allocation and usage.
#[derive(Clone, Copy)]
pub struct PublicationCut<'a> {
    pub digest: &'a str,
    pub attempts: u64,
}

impl ArtifactStore {
    /// Reconstruct the exact marker immediately before a v2 allocation-identity
    /// replacement and its selected earlier cut. Every row after replacement
    /// is verified under the successor plan. Only the allocation ID may differ.
    pub fn verified_identity_epoch(
        &self,
        original: &PartitionedPublicationPlanV2,
        successor: &PartitionedPublicationPlanV2,
        handoff: PublicationCut<'_>,
        stopped: PublicationCut<'_>,
        current: &str,
    ) -> Result<(
        PartitionedPublicationStatusV2,
        PartitionedPublicationStatusV2,
    )> {
        self.verified_identity_epoch_at(original,successor,handoff,stopped,current,None)
    }
    pub fn verified_identity_epoch_at(
        &self,
        original: &PartitionedPublicationPlanV2,
        successor: &PartitionedPublicationPlanV2,
        handoff: PublicationCut<'_>,
        stopped: PublicationCut<'_>,
        current: &str,
        later:Option<(&str,u64)>,
    ) -> Result<(
        PartitionedPublicationStatusV2,
        PartitionedPublicationStatusV2,
    )> {
        let mut expected = original.clone();
        expected.allocation_identity_sha256 = successor.allocation_identity_sha256.clone();
        if expected != *successor || original == successor {
            return Err(Error::AllowanceUnavailable);
        }
        let _lock = root_lock(&self.directory, libc::LOCK_SH)?;
        let root = self.journal_root.resolve(&self.directory)?;
        let bytes = self.partitioned_marker_bytes(unsafe { libc::geteuid() })?;
        let bytes=if let Some((tip,n))=later { prior_identity_journal(&bytes,root,tip,successor,current,n)? } else {bytes};
        let latest = decode_sealed_publication_journal(&bytes, root, current)?;
        if latest.head.plan != *successor || latest.head.parent.is_some() {
            return Err(Error::AllowanceUnavailable);
        }
        let (mut previous, cut) = ancestor_head(&latest.head, &bytes, stopped.attempts)?;
        previous.plan = original.clone();
        if prefix_digest(&previous, &bytes, cut) != stopped.digest {
            return Err(Error::AllowanceUnavailable);
        }
        let start = verify_ancestor(&previous, &bytes[..cut], handoff.digest, handoff.attempts)?;
        Ok((start, previous.status()))
    }
}

impl ArchiveStore {
    /// Verify the embedded old journal, the zero-row successor and its first
    /// charged publication. Later successor rows are accepted only as a verified
    /// continuation and cannot stand in for the initial plan publication.
    pub fn verified_name_epoch(
        &self,
        original: &PartitionedPublicationPlanV2,
        successor: &PartitionedPublicationPlanV2,
        handoff: PublicationCut<'_>,
        stopped: PublicationCut<'_>,
        current: &str,
        prior_identity: &str,
        empty_successor: &str,
        plan_object: &str,
        plan_len: u64,
    ) -> Result<(
        PartitionedPublicationStatusV2,
        PartitionedPublicationStatusV2,
    )> {
        self.verified_name_epoch_at(original,successor,handoff,stopped,current,prior_identity,empty_successor,plan_object,plan_len,None)
    }
    pub fn verified_name_epoch_at(
        &self,
        original: &PartitionedPublicationPlanV2,
        successor: &PartitionedPublicationPlanV2,
        handoff: PublicationCut<'_>,
        stopped: PublicationCut<'_>,
        current: &str,
        prior_identity: &str,
        empty_successor: &str,
        plan_object: &str,
        plan_len: u64,
        later:Option<&str>,
    ) -> Result<(
        PartitionedPublicationStatusV2,
        PartitionedPublicationStatusV2,
    )> {
        let _lock = root_lock(&self.0.directory, libc::LOCK_SH)?;
        let root = self.0.journal_root.resolve(&self.0.directory)?;
        let bytes = self
            .0
            .partitioned_marker_bytes(unsafe { libc::geteuid() })?;
        let bytes=if let Some(tip)=later {prior_archive_journal(&bytes,root,tip,current)?} else {bytes};
        let latest = decode_sealed_publication_journal(&bytes, root, current)?;
        let link = latest
            .head
            .parent
            .as_ref()
            .ok_or(Error::AllowanceUnavailable)?;
        let end = usize::try_from(link.bytes)
            .ok()
            .and_then(|n| preparation_epoch::FRAME_SIZE.checked_add(n))
            .ok_or(Error::AllowanceUnavailable)?;
        let prior = bytes
            .get(preparation_epoch::FRAME_SIZE..end)
            .ok_or(Error::AllowanceUnavailable)?;
        let old = decode_sealed_publication_journal(prior, root, stopped.digest)?;
        if latest.head.plan != *successor
            || old.head.plan != *original
            || old.head.sequence != stopped.attempts
            || old.head.stable_identity() != prior_identity
        {
            return Err(Error::AllowanceUnavailable);
        }
        let start = verify_ancestor(&old.head, prior, handoff.digest, handoff.attempts)?;
        verify_ancestor(&latest.head, &bytes, empty_successor, stopped.attempts)?;
        let first = bytes
            .get(end..)
            .and_then(|s| s.get(..PARTITIONED_RECORD))
            .ok_or(Error::AllowanceUnavailable)?;
        if number(first, 8)? != 0
            || &first[48..112] != plan_object.as_bytes()
            || number(first, 16)? != plan_len.checked_mul(2).ok_or(Error::AllowanceUnavailable)?
            || number(first, 24)? != 2
            || self.read(plan_object)?.len() as u64 != plan_len
        {
            return Err(Error::AllowanceUnavailable);
        }
        Ok((start, old.status()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(files: u64) -> PublicationLimits {
        PublicationLimits {
            maximum_payload_bytes: 128,
            maximum_files: files,
        }
    }
    fn plan() -> PartitionedPublicationPlanV2 {
        PartitionedPublicationPlanV2 {
            allocation_identity_sha256: digest(b"fixture storage plan"),
            baseline_ceiling: limits(16),
            preparation_growth: limits(16),
            old_collection_growth: limits(16),
            new_lifecycle_growth: limits(16),
        }
    }

    #[test]
    fn name_expansion_keeps_identity_only_and_embedded_ancestry_on_an_enrolled_clone() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("root");
        let old = plan();
        let original = ArtifactStore::create(&path).unwrap();
        original
            .install_partitioned_publication_allowance_v2(&old)
            .unwrap();
        let physical = original.root_identity().unwrap();
        let source = RootIdentity {
            device: physical.device ^ 1,
            inode: physical.inode,
        };
        let marker = path.join(PARTITIONED_NAME);
        let raw = std::fs::read(&marker).unwrap();
        let (mut h, _) = decode_partitioned(&raw, physical, Some(&old), 0).unwrap();
        h.device = source.device;
        std::fs::write(&marker, h.encode()).unwrap();
        let a = ArtifactStore::open_enrolled_clone(&path, physical, source).unwrap();
        let archive = ArchiveStore::open_enrolled_clone(&path, physical, source).unwrap();
        a.put(b"handed-off").unwrap();
        let handoff_sha = archive.partitioned_publication_marker_sha256().unwrap();
        let handoff = PublicationCut {
            digest: &handoff_sha,
            attempts: 1,
        };
        a.put(b"interrupted").unwrap();
        let stopped_sha = archive.partitioned_publication_marker_sha256().unwrap();
        let stopped = PublicationCut {
            digest: &stopped_sha,
            attempts: 2,
        };
        let before = std::fs::read(&marker).unwrap();
        let mut next = old.clone();
        next.allocation_identity_sha256 = digest(b"test successor allocation");
        let identity = a.prepare_publication_epoch_v2(&old, &next).unwrap();
        std::fs::write(&marker, identity.journal_bytes).unwrap();
        a.put(b"after adoption").unwrap();
        let current = archive.partitioned_publication_marker_sha256().unwrap();
        let (start, stop) = a
            .verified_identity_epoch(&old, &next, handoff, stopped, &current)
            .unwrap();
        assert_eq!(start.publication_attempts, 1);
        assert_eq!(stop.publication_attempts, 2);
        let other = PublicationCut {
            digest: handoff.digest,
            attempts: 2,
        };
        assert!(a
            .verified_identity_epoch(&old, &next, handoff, other, &current)
            .is_err());
        std::fs::write(&marker, before).unwrap();
        next.preparation_growth.maximum_files += 10;
        let expansion = archive
            .prepare_preparation_name_expansion_v3(&old, &next)
            .unwrap();
        let candidate = digest(&expansion.journal_bytes);
        std::fs::write(&marker, &expansion.journal_bytes).unwrap();
        let object = b"next plan";
        let object_sha = digest(object);
        let verify = |sha: &str, name: &str| {
            archive.verified_name_epoch(
                &old,
                &next,
                handoff,
                stopped,
                sha,
                &expansion.predecessor_stable_identity_sha256,
                &candidate,
                name,
                object.len() as u64,
            )
        };
        assert!(verify(&candidate, &object_sha).is_err());
        archive.put(object).unwrap();
        archive.put(b"later row").unwrap();
        let current = archive.partitioned_publication_marker_sha256().unwrap();
        assert!(verify(&current, &digest(b"later row")).is_err());
        assert_eq!(
            verify(&current, &object_sha)
                .unwrap()
                .1
                .publication_attempts,
            2
        );
    }

    #[test]
    fn stopped_journal_proves_all_three_charge_pools_and_rejects_another_history() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("artifacts");
        let store = ArtifactStore::create(&path).unwrap();
        store
            .install_partitioned_publication_allowance_v2(&plan())
            .unwrap();
        let marker = path.join(PARTITIONED_NAME);
        let empty = std::fs::read(&marker).unwrap();
        store.put(b"origin").unwrap();
        let origin = std::fs::read(&marker).unwrap();
        let original = digest(&origin);

        // Save a valid sibling with identical root, plan, length and charges.
        std::fs::write(&marker, &empty).unwrap();
        store.put(b"siblin").unwrap();
        let sibling = digest(&std::fs::read(&marker).unwrap());
        std::fs::write(&marker, &origin).unwrap();

        let prepared = store.put(b"prepared").unwrap();
        for (pool, payload) in [
            (ProtectedPublicationPoolV2::OldCollection, b"old"),
            (ProtectedPublicationPoolV2::NewLifecycle, b"new"),
        ] {
            let grant = store
                .bind_protected_publication_v2(pool, &digest(payload), limits(4))
                .unwrap();
            store.put_bound_v2(payload, &grant).unwrap();
        }
        let end = std::fs::read(&marker).unwrap();
        let current = digest(&end);
        let at =
            |prior: &str, count, now: &str| store.sealed_publication_descendant(prior, count, now);
        assert_eq!(
            at(&original, 1, &current).unwrap().status(),
            store.partitioned_publication_status().unwrap()
        );
        assert_eq!(
            at(&current, 4, &current)
                .unwrap()
                .status()
                .publication_attempts,
            4
        );
        assert_eq!(
            at(&digest(&empty), 0, &current)
                .unwrap()
                .status()
                .publication_attempts,
            4
        );
        assert!(at(&sibling, 1, &current).is_err());
        assert!(at(&original, 0, &current).is_err());
        assert!(at(&original, 5, &current).is_err());
        assert!(at(&original, 1, &original).is_err());
        assert_eq!(std::fs::read(&marker).unwrap(), end);
        // The journal is charged before CAS publication. A missing object
        // does not erase its charge or become a successful publication.
        std::fs::remove_file(path.join(&prepared.sha256)).unwrap();
        assert_eq!(store.read(&prepared.sha256), Err(Error::Missing));
        assert_eq!(
            at(&original, 1, &current)
                .unwrap()
                .status()
                .publication_attempts,
            4
        );
        let mut torn = end.clone();
        torn.pop();
        std::fs::write(&marker, &torn).unwrap();
        assert!(at(&original, 1, &digest(&torn)).is_err());
        assert_eq!(std::fs::read(&marker).unwrap(), torn);
    }

    #[test]
    fn enrolled_archive_preserves_embedded_epoch_and_refuses_an_epoch_change() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("archive");
        let live = ArtifactStore::create(&path).unwrap();
        let mut selected = plan();
        live.install_partitioned_publication_allowance_v2(&selected)
            .unwrap();
        let physical = live.root_identity().unwrap();
        let original_root = RootIdentity {
            device: physical.device ^ 1,
            inode: physical.inode,
        };
        let marker = path.join(PARTITIONED_NAME);
        let raw = std::fs::read(&marker).unwrap();
        let (mut head, _) = decode_partitioned(&raw, physical, Some(&selected), 0).unwrap();
        head.device = original_root.device;
        std::fs::write(&marker, head.encode()).unwrap();
        let archive = ArchiveStore::open_enrolled_clone(&path, physical, original_root).unwrap();
        archive.put(b"first allocated object").unwrap();
        let prior_epoch = archive.partitioned_publication_marker_sha256().unwrap();
        for label in [b"second", b"third!"] {
            let mut next = selected.clone();
            next.allocation_identity_sha256 = digest(label);
            next.preparation_growth.maximum_files += 2;
            let epoch = archive
                .prepare_preparation_name_expansion_v3(&selected, &next)
                .unwrap();
            std::fs::write(&marker, epoch.journal_bytes).unwrap();
            selected = next;
        }
        let cut = archive.partitioned_publication_marker_sha256().unwrap();
        archive.put(b"next private object").unwrap();
        let end = archive.partitioned_publication_marker_sha256().unwrap();
        let proof = archive
            .sealed_publication_descendant(&cut, 1, &end)
            .unwrap();
        assert_eq!(proof.status().publication_attempts, 2);
        assert!(archive
            .sealed_publication_descendant(&prior_epoch, 1, &end)
            .is_err());
        assert!(archive
            .sealed_publication_descendant(&cut, 0, &end)
            .is_err());
        assert!(live.sealed_publication_descendant(&cut, 1, &end).is_err());
    }
}

impl ArtifactStore {
    /// Locate a bounded suffix of a fully verified preparation journal. This never
    /// creates an artifact, exposes protected pool bytes, or refunds an interrupted put.
    pub fn preparation_publications_since(
        &self, earlier_sha256: &str, earlier_attempts: u64, maximum: usize,
    ) -> Result<Vec<ArtifactRef>> {
        if maximum > 16 { return Err(Error::AllowanceUnavailable); }
        digest_name(earlier_sha256)?;
        let _lock = root_lock(&self.directory, libc::LOCK_SH)?;
        let root = self.journal_root.resolve(&self.directory)?;
        let bytes = self.partitioned_marker_bytes(unsafe { libc::geteuid() })?;
        let (head, _) = decode_partitioned(&bytes, root, None, 0)?;
        let length = head.sequence.checked_sub(earlier_attempts).ok_or(Error::AllowanceUnavailable)?;
        if length > maximum as u64 { return Err(Error::AllowanceUnavailable); }
        verify_ancestor(&head, &bytes, earlier_sha256, earlier_attempts)?;
        let suffix = &bytes[bytes.len() - length as usize * PARTITIONED_RECORD..];
        suffix.chunks_exact(PARTITIONED_RECORD).map(|row| {
            let charge = number(row, 16)?;
            if number(row,8)? != 0 || charge % 2 != 0 || number(row,24)? != 2 {
                return Err(Error::AllowanceUnavailable);
            }
            // decode_partitioned verifies every row digest, link, owner, binding and charge.
            let sha256 = std::str::from_utf8(&row[48..112]).map_err(|_|Error::AllowanceUnavailable)?.to_owned();
            Ok(ArtifactRef { sha256, bytes: charge / 2 })
        }).collect()
    }
}

/// Exact prior v2 view reconstituted from today's verified journal. Caller supplies an
/// independently pinned pre-switch state and its measured sequence. No paths are reopened.
fn prior_identity_journal(current_bytes:&[u8],root:RootIdentity,current:&str,previous:&PartitionedPublicationPlanV2,
                          previous_pin:&str,attempts:u64)->Result<Vec<u8>> {
    let verified=decode_sealed_publication_journal(current_bytes,root,current)?;
    let mut allowed=verified.head.plan.clone();
    allowed.allocation_identity_sha256=previous.allocation_identity_sha256.clone();
    if allowed!=*previous || verified.head.plan==*previous || verified.head.parent.is_some(){return Err(Error::AllowanceUnavailable)}
    let (mut old,cut)=ancestor_head(&verified.head,current_bytes,attempts)?;
    old.plan=previous.clone();
    let mut result=old.encode().to_vec();
    result.extend_from_slice(&current_bytes[PARTITIONED_HEADER..cut]);
    decode_sealed_publication_journal(&result,root,previous_pin)?;
    Ok(result)
}
fn prior_archive_journal(current_bytes:&[u8],root:RootIdentity,current:&str,previous_pin:&str)->Result<Vec<u8>> {
    let h=decode_sealed_publication_journal(current_bytes,root,current)?;
    let n=usize::try_from(h.head.parent.as_ref().ok_or(Error::AllowanceUnavailable)?.bytes)
        .map_err(|_|Error::AllowanceUnavailable)?;
    let at=preparation_epoch::FRAME_SIZE;
    let previous=current_bytes.get(at..at.checked_add(n).ok_or(Error::AllowanceUnavailable)?).ok_or(Error::AllowanceUnavailable)?;
    decode_sealed_publication_journal(previous,root,previous_pin)?;
    Ok(previous.to_vec())
}

impl ArchiveStore {
    /// Check the exact prior charge bytes before permitting a first bootstrap publication.
    pub fn selected_embedded_epoch(&self, predecessor:&str, empty_successor:&str, at:u64)->Result<()> {
        let latest=self.partitioned_publication_marker_sha256()?;
        let _lock=root_lock(&self.0.directory,libc::LOCK_SH)?;
        let root=self.0.journal_root.resolve(&self.0.directory)?;
        let full=self.0.partitioned_marker_bytes(unsafe{libc::geteuid()})?;
        let h=decode_sealed_publication_journal(&full,root,&latest)?;
        let prior=prior_archive_journal(&full,root,&latest,predecessor)?;
        let old=decode_sealed_publication_journal(&prior,root,predecessor)?;
        if old.head.sequence!=at || h.head.sequence<at || h.head.sequence>at+1 {return Err(Error::AllowanceUnavailable)}
        verify_ancestor(&h.head,&full,empty_successor,at)?;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn archive_1477_proves_original_and_nested_epoch_and_refuses_foreign_frontier(){
    use std::fs;
    let d=tempfile::tempdir().unwrap();let path=d.path().join("cas");
    let a=ArtifactStore::create(&path).unwrap();let l=ArchiveStore::open(&path).unwrap();
    let cap=PublicationLimits{maximum_payload_bytes:100000,maximum_files:32};
    let old=PartitionedPublicationPlanV2{allocation_identity_sha256:digest(b"old"),baseline_ceiling:cap,
        preparation_growth:cap,old_collection_growth:cap,new_lifecycle_growth:cap};
    a.install_partitioned_publication_allowance_v2(&old).unwrap();
    let marker=path.join(PARTITIONED_NAME);
    a.put(b"historical").unwrap();let start=l.partitioned_publication_marker_sha256().unwrap();
    let h=PublicationCut{digest:&start,attempts:1};a.put(b"old unsettled effect").unwrap();
    let stop=l.partitioned_publication_marker_sha256().unwrap();let s=PublicationCut{digest:&stop,attempts:2};
    let before=fs::read(&marker).unwrap();
    let mut mid=old.clone();mid.allocation_identity_sha256=digest(b"first");
    fs::write(&marker,a.prepare_publication_epoch_v2(&old,&mid).unwrap().journal_bytes).unwrap();
    a.put(b"interrupted object").unwrap();let previous=l.partitioned_publication_marker_sha256().unwrap();
    let mut last=mid.clone();last.allocation_identity_sha256=digest(b"second");
    fs::write(&marker,a.prepare_publication_epoch_v2(&mid,&last).unwrap().journal_bytes).unwrap();
    a.put(b"preserved afterwards").unwrap();let end=l.partitioned_publication_marker_sha256().unwrap();
    let read=|cut,n|a.verified_identity_epoch_at(&old,&mid,h,s,cut,Some((&end,n)));
    assert_eq!(read(&previous,3).unwrap().1.publication_attempts,2);
    assert!(read(&previous,4).is_err());assert!(read(&stop,3).is_err());

    fs::write(&marker,before).unwrap();mid.preparation_growth.maximum_files+=8;
    let first=l.prepare_preparation_name_expansion_v3(&old,&mid).unwrap();
    let empty=digest(&first.journal_bytes);fs::write(&marker,first.journal_bytes).unwrap();
    let obj=l.put(b"first plan").unwrap();a.put(b"failed prepared command").unwrap();
    let previous=l.partitioned_publication_marker_sha256().unwrap();
    last.preparation_growth.maximum_files=mid.preparation_growth.maximum_files+10;
    let second=l.prepare_preparation_name_expansion_v3(&mid,&last).unwrap();let e2=digest(&second.journal_bytes);
    fs::write(&marker,second.journal_bytes).unwrap();
    l.selected_embedded_epoch(&previous,&e2,4).unwrap();
    assert!(l.selected_embedded_epoch(&stop,&e2,4).is_err());
    l.put(b"second plan").unwrap();l.selected_embedded_epoch(&previous,&e2,4).unwrap();
    l.put(b"independent later evidence").unwrap();assert!(l.selected_embedded_epoch(&previous,&e2,4).is_err());
    let end=l.partitioned_publication_marker_sha256().unwrap();
    let read=|cut|l.verified_name_epoch_at(&old,&mid,h,s,cut,&first.predecessor_stable_identity_sha256,&empty,&obj.sha256,obj.bytes,Some(&end));
    assert_eq!(read(&previous).unwrap().1.publication_attempts,2);
    assert!(read(&stop).is_err());
}
