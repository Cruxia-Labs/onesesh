//! A preparation-name cutover embeds the complete previous marker. Charge
//! records, publication purposes, roots and historical per-record ceilings
//! remain verifiable with the original codec at every boundary.
use super::*;

pub(super) const MAGIC: &[u8; 8] = b"SGPOOL3\0";
pub(super) const LINK_SIZE: usize = 8 + 32;
pub(super) const FRAME_SIZE: usize = PARTITIONED_HEADER + LINK_SIZE;
pub(super) const MAX_EPOCHS: usize = 16;

#[derive(Clone)]
pub(super) struct Parent {
    pub(super) bytes: u64,
    pub(super) hash: [u8; 32],
    // Ordered original plans and stable identities, including the direct parent.
    lineage: Vec<(PartitionedPublicationPlanV2, String)>,
}

impl Parent {
    pub(super) fn link(&self) -> Vec<u8> {
        let mut raw = self.bytes.to_le_bytes().to_vec();
        raw.extend_from_slice(&self.hash);
        raw
    }
    pub(super) fn depth(&self) -> usize {
        self.lineage.len()
    }
    fn at_cutover(
        before: &PartitionedHead,
        raw: &[u8],
        after: &PartitionedPublicationPlanV2,
    ) -> Result<Self> {
        let mut lineage = before
            .parent
            .as_ref()
            .map(|p| p.lineage.clone())
            .unwrap_or_default();
        let prior = &before.plan;
        let mut allowed = prior.clone();
        allowed.allocation_identity_sha256 = after.allocation_identity_sha256.clone();
        allowed.preparation_growth.maximum_files = after.preparation_growth.maximum_files;
        if lineage.len() >= MAX_EPOCHS
            || &allowed != after
            || after.preparation_growth.maximum_files <= prior.preparation_growth.maximum_files
            || after.allocation_identity_sha256 == prior.allocation_identity_sha256
            || lineage
                .iter()
                .any(|(p, _)| p.allocation_identity_sha256 == after.allocation_identity_sha256)
        {
            return Err(Error::AllowanceUnavailable);
        }
        lineage.push((prior.clone(), before.stable_identity()));
        Ok(Self {
            bytes: raw.len() as u64,
            hash: Sha256::digest(raw).into(),
            lineage,
        })
    }
}

pub(super) struct Prefix<'a> {
    pub(super) previous: Option<(PartitionedHead, BindingUses)>,
    pub(super) records: &'a [u8],
}

pub(super) fn decode_prefix<'a>(
    raw: &'a [u8],
    head: &mut PartitionedHead,
    root: RootIdentity,
    depth: usize,
) -> Result<Prefix<'a>> {
    if &raw[..8] == PARTITIONED_MAGIC {
        return Ok(Prefix {
            previous: None,
            records: &raw[PARTITIONED_HEADER..],
        });
    }
    let size = usize::try_from(number(raw, PARTITIONED_HEADER)?)
        .map_err(|_| Error::AllowanceUnavailable)?;
    let end = FRAME_SIZE
        .checked_add(size)
        .ok_or(Error::AllowanceUnavailable)?;
    let embedded = raw
        .get(FRAME_SIZE..end)
        .ok_or(Error::AllowanceUnavailable)?;
    if depth >= MAX_EPOCHS || embedded.len() < PARTITIONED_HEADER {
        return Err(Error::AllowanceUnavailable);
    }
    let (previous, bindings) = decode_partitioned(embedded, root, None, depth + 1)?;
    let parent = Parent::at_cutover(&previous, embedded, &head.plan)?;
    if parent.link() != raw[PARTITIONED_HEADER..FRAME_SIZE]
        || head.baseline_files != previous.baseline_files
        || head.baseline_bytes != previous.baseline_bytes
        || head.sequence < previous.sequence
    {
        return Err(Error::AllowanceUnavailable);
    }
    head.parent = Some(parent);
    Ok(Prefix {
        previous: Some((previous, bindings)),
        records: &raw[end..],
    })
}

fn verified_marker(
    directory: &File,
    owner_uid: u32,
    selected: Option<&PartitionedPublicationPlanV2>,
    journal_root: JournalRoot,
) -> Result<(PartitionedHead, Vec<u8>)> {
    if allowance_exists(directory)? {
        return Err(Error::AllowanceUnavailable);
    }
    let name = CString::new(PARTITIONED_NAME).map_err(|_| Error::AllowanceUnavailable)?;
    let mut file = open_at(
        directory,
        &name,
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        0,
    )
    .map_err(|_| Error::AllowanceUnavailable)?;
    let root = journal_root.resolve(directory)?;
    let raw = read_marker(&mut file, owner_uid)?;
    let (head, _) = decode_partitioned(&raw, root, selected, 0)?;
    Ok((head, raw))
}

impl ArchiveStore {
    /// Hash the complete physically selected journal, including its present
    /// charge frontier. A later publication changes this digest.
    pub fn partitioned_publication_marker_sha256(&self) -> Result<String> {
        let _lock = root_lock(&self.0.directory, libc::LOCK_SH)?;
        let (_, bytes) = verified_marker(&self.0.directory, unsafe { libc::geteuid() }, None, self.0.journal_root)?;
        Ok(digest(&bytes))
    }

    /// Verify the one charged publication following an externally retained
    /// marker digest. A durable charge alone is insufficient: the exact
    /// named object must also be present and readable. Does not publish it.
    pub fn verify_preparation_publication_after_v3(
        &self,
        before_sha256: &str,
        object_sha256: &str,
        object_len: u64,
    ) -> Result<()> {
        digest_name(before_sha256)?;
        digest_name(object_sha256)?;
        let _lock = root_lock(&self.0.directory, libc::LOCK_SH)?;
        let (mut head, mut raw) =
            verified_marker(&self.0.directory, unsafe { libc::geteuid() }, None, self.0.journal_root)?;
        let parent = head.parent.as_ref().ok_or(Error::AllowanceUnavailable)?;
        let current_rows_start = FRAME_SIZE
            .checked_add(usize::try_from(parent.bytes).map_err(|_| Error::AllowanceUnavailable)?)
            .ok_or(Error::AllowanceUnavailable)?;
        let last_at = raw
            .len()
            .checked_sub(PARTITIONED_RECORD)
            .ok_or(Error::AllowanceUnavailable)?;
        if last_at < current_rows_start {
            return Err(Error::AllowanceUnavailable);
        }
        let last = &raw[last_at..];
        let charge = object_len
            .checked_mul(2)
            .ok_or(Error::AllowanceUnavailable)?;
        if number(last, 8)? != 0
            || &last[48..112] != object_sha256.as_bytes()
            || number(last, 16)? != charge
        {
            return Err(Error::AllowanceUnavailable);
        }
        head.sequence = head
            .sequence
            .checked_sub(1)
            .ok_or(Error::AllowanceUnavailable)?;
        head.used[0].maximum_files = head.used[0]
            .maximum_files
            .checked_sub(2)
            .ok_or(Error::AllowanceUnavailable)?;
        head.used[0].maximum_payload_bytes = head.used[0]
            .maximum_payload_bytes
            .checked_sub(charge)
            .ok_or(Error::AllowanceUnavailable)?;
        head.tail.copy_from_slice(&last[192..224]);
        raw.truncate(last_at);
        raw[..PARTITIONED_HEADER].copy_from_slice(&head.encode());
        if digest(&raw) != before_sha256 {
            return Err(Error::AllowanceUnavailable);
        }
        if self.read(object_sha256)?.len() as u64 != object_len {
            return Err(Error::IntegrityMismatch);
        }
        Ok(())
    }

    /// Prepare candidate bytes against an actually installed archive. No writes,
    /// authority changes or service selection take place.
    pub fn prepare_preparation_name_expansion_v3(
        &self,
        predecessor: &PartitionedPublicationPlanV2,
        successor: &PartitionedPublicationPlanV2,
    ) -> Result<PreparedPublicationEpochV2> {
        check_root(&self.0.directory)?;
        prepare_preparation_name_expansion_at(
            &self.0.directory,
            unsafe { libc::geteuid() },
            predecessor,
            successor,
            self.0.journal_root,
        )
    }
    /// Exact current or proven ancestor. The candidate cannot manufacture the
    /// identity of a plan that never owned this archive.
    pub fn retained_preparation_identity_v3(
        &self,
        plan: &PartitionedPublicationPlanV2,
    ) -> Result<String> {
        let _lock = root_lock(&self.0.directory, libc::LOCK_SH)?;
        let (head, _) = verified_marker(&self.0.directory, unsafe { libc::geteuid() }, None, self.0.journal_root)?;
        head.retained_preparation_identity(plan)
    }
}

impl PartitionedHead {
    pub(super) fn retained_preparation_identity(&self, plan: &PartitionedPublicationPlanV2) -> Result<String> {
        plan.validate()?;
        if self.plan == *plan {
            return Ok(self.stable_identity());
        }
        self.parent
            .as_ref()
            .and_then(|p| p.lineage.iter().find(|(past, _)| past == plan).map(|(_, id)| id.clone()))
            .ok_or(Error::AllowanceUnavailable)
    }
}

/// Read-only preparation of a bounded archive preparation *name* increase.
/// The caller supplies and authenticates both plans and the held root. Bytes
/// returned here do not activate the candidate or change any allocation.
pub fn prepare_preparation_name_expansion_v3(
    directory: &File,
    owner_uid: u32,
    predecessor: &PartitionedPublicationPlanV2,
    successor: &PartitionedPublicationPlanV2,
) -> Result<PreparedPublicationEpochV2> {
    prepare_preparation_name_expansion_at(directory, owner_uid, predecessor, successor, JournalRoot::Native)
}

fn prepare_preparation_name_expansion_at(
    directory: &File, owner_uid: u32, predecessor: &PartitionedPublicationPlanV2,
    successor: &PartitionedPublicationPlanV2, journal_root: JournalRoot,
) -> Result<PreparedPublicationEpochV2> {
    predecessor.validate()?;
    successor.validate()?;
    let _lock = root_lock_owner(directory, libc::LOCK_SH, owner_uid)?;
    check_root_owner(directory, owner_uid)?;
    let (mut h, raw) = verified_marker(directory, owner_uid, Some(predecessor), journal_root)?;
    let root = journal_root.resolve(directory)?;
    let before_id = h.stable_identity();
    let link = Parent::at_cutover(&h, &raw, successor)?;
    let link_bytes = link.link();
    h.parent = Some(link);
    h.plan = successor.clone();
    let mut journal = h.encode();
    journal.extend_from_slice(&link_bytes);
    journal.extend_from_slice(&raw);
    // The common observer and writer must agree about the exact bytes and all
    // prior charges, including at the instant before the first new charge.
    let (candidate, _) = decode_partitioned(&journal, root, Some(successor), 0)?;
    check_root_owner(directory, owner_uid)?;
    Ok(PreparedPublicationEpochV2 {
        predecessor_sha256: digest(&raw),
        predecessor_stable_identity_sha256: before_id,
        successor_stable_identity_sha256: candidate.stable_identity(),
        journal_bytes: journal,
    })
}
