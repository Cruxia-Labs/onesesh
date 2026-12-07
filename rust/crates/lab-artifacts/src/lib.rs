//! Private, bounded, exact-byte artifact custody. No scientific or execution authority.
//!
//! Supported on Linux and macOS. The administrator chooses the root. A retained
//! directory descriptor anchors all object I/O; an untrusted same-UID process or
//! privileged administrator is outside this boundary. See the crate README.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("lab-artifacts requires qualified Linux or macOS filesystem semantics");

use std::ffi::{CStr, CString};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
/// Separate private administrative custody; never a provider/evidence upload bound.
pub const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

mod preparation_epoch;
mod journal_ancestry;
pub use journal_ancestry::PublicationCut;
#[cfg(test)]
mod enrolled_clone_tests;
pub use preparation_epoch::prepare_preparation_name_expansion_v3;
/// Bytes added to an archive marker by each authenticated preparation-name cutover.
pub const PREPARATION_EPOCH_FRAME_BYTES: u64 = preparation_epoch::FRAME_SIZE as u64;
/// Maximum depth accepted by the archive reader or preparation operator.
pub const MAX_PREPARATION_EPOCHS: u64 = preparation_epoch::MAX_EPOCHS as u64;
/// Physical space for epoch frames, separate from the V2 header and charge rows.
pub const MAX_PREPARATION_EPOCH_OVERHEAD_BYTES: u64 =
    PREPARATION_EPOCH_FRAME_BYTES * MAX_PREPARATION_EPOCHS;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub sha256: String,
    pub bytes: u64,
}

/// Errors intentionally contain no paths, input bytes or operating-system text.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("artifact root path is invalid")]
    InvalidRoot,
    #[error("artifact root is unavailable")]
    RootUnavailable,
    #[error("artifact root must be an owner-private directory")]
    InsecureRoot,
    #[error("artifact identity must be a lowercase SHA-256 digest")]
    InvalidDigest,
    #[error("artifact exceeds the byte limit")]
    TooLarge,
    #[error("artifact is missing")]
    Missing,
    #[error("artifact is not a private, singly-linked regular file")]
    InsecureObject,
    #[error("artifact read failed")]
    ReadFailed,
    #[error("artifact bytes do not match the retained identity")]
    IntegrityMismatch,
    #[error("artifact temporary write failed")]
    WriteFailed,
    #[error("atomic no-clobber artifact publication failed")]
    PublicationFailed,
    #[error("artifact publication durability is uncertain; reconcile before retry")]
    DurabilityUncertain,
    #[error("artifact publication allowance is unavailable or inconsistent")]
    AllowanceUnavailable,
    #[error("artifact publication allowance is exhausted")]
    AllowanceExceeded,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone)]
pub struct ArtifactStore {
    root: PathBuf,
    directory: Arc<File>,
    byte_limit: usize,
    journal_root: JournalRoot,
}

/// Identity of the held directory, not a path lookup or physical-capacity proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootIdentity {
    pub device: u64,
    pub inode: u64,
}

impl From<&Metadata> for RootIdentity {
    fn from(metadata: &Metadata) -> Self {
        Self { device: metadata.dev(), inode: metadata.ino() }
    }
}

#[derive(Clone, Copy)]
enum JournalRoot {
    Native,
    EnrolledClone { physical: RootIdentity, historical: RootIdentity },
}

impl JournalRoot {
    fn resolve(self, directory: &File) -> Result<RootIdentity> {
        let metadata = directory.metadata().map_err(|_| Error::RootUnavailable)?;
        let observed = RootIdentity::from(&metadata);
        match self {
            Self::Native => Ok(observed),
            Self::EnrolledClone { physical, historical } if observed == physical => Ok(historical),
            Self::EnrolledClone { .. } => Err(Error::AllowanceUnavailable),
        }
    }

    fn requires_marker(self) -> bool {
        matches!(self, Self::EnrolledClone { .. })
    }
}

impl ArtifactStore {
    /// Create one private root if absent, or validate an existing root without
    /// changing it. Parent directories must already exist. No recursive creation.
    pub fn create(path: &Path) -> Result<Self> {
        Self::connect(path, true, MAX_ARTIFACT_BYTES)
    }

    /// Open an existing root. This never creates, repairs or removes anything.
    pub fn open(path: &Path) -> Result<Self> {
        Self::connect(path, false, MAX_ARTIFACT_BYTES)
    }

    /// The caller must independently enroll and fence the selected volume, verify the
    /// captured journal and its continuity, and authorize this exact root mapping.
    /// Only an existing partitioned journal on an inode-preserving clone is accepted.
    pub fn open_enrolled_clone(path: &Path, expected_physical: RootIdentity,
        historical: RootIdentity) -> Result<Self> {
        Self::open(path)?.enroll_clone(expected_physical, historical)
    }

    fn enroll_clone(mut self, physical: RootIdentity, historical: RootIdentity) -> Result<Self> {
        if physical.inode == 0 || physical.inode != historical.inode || physical.device == historical.device {
            return Err(Error::AllowanceUnavailable);
        }
        self.journal_root = JournalRoot::EnrolledClone { physical, historical };
        self.partitioned_publication_status()?;
        Ok(self)
    }

    fn connect(path: &Path, create: bool, byte_limit: usize) -> Result<Self> {
        if !matches!(path.components().next_back(), Some(Component::Normal(_))) {
            return Err(Error::InvalidRoot);
        }
        let leaf = path.file_name().ok_or(Error::InvalidRoot)?;
        let leaf = CString::new(leaf.as_bytes()).map_err(|_| Error::InvalidRoot)?;
        let parent = path
            .parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()
            .map_err(|_| Error::RootUnavailable)?;
        let parent_handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&parent)
            .map_err(|_| Error::RootUnavailable)?;
        if create {
            // SAFETY: valid borrowed directory descriptor and NUL-terminated leaf.
            let status = unsafe { libc::mkdirat(parent_handle.as_raw_fd(), leaf.as_ptr(), 0o700) };
            if status == 0 {
                parent_handle
                    .sync_all()
                    .map_err(|_| Error::DurabilityUncertain)?;
            } else if io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists {
                return Err(Error::RootUnavailable);
            }
        }
        let directory = open_at(
            &parent_handle,
            &leaf,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
        .map_err(|_| Error::RootUnavailable)?;
        check_root(&directory)?;
        Ok(Self {
            root: parent.join(path.file_name().ok_or(Error::InvalidRoot)?),
            directory: Arc::new(directory),
            byte_limit,
            journal_root: JournalRoot::Native,
        })
    }

    /// The administrator-selected location, with its parent resolved at opening.
    /// Operations use the retained handle even if this displayed path is renamed.
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn root_identity(&self) -> Result<RootIdentity> {
        check_root(&self.directory)?;
        let m = self.directory.metadata().map_err(|_| Error::RootUnavailable)?;
        Ok(RootIdentity { device: m.dev(), inode: m.ino() })
    }

    /// Identity bound into the publication plan and journal, after checking the held
    /// physical directory. Physical custody comparisons must use `root_identity`.
    pub fn publication_root_identity(&self) -> Result<RootIdentity> {
        check_root(&self.directory)?;
        self.journal_root.resolve(&self.directory)
    }

    /// Reuse the exact V2 engine on this held directory and preserve this
    /// ArtifactStore's byte limit. No path is reopened or archive limit granted.
    pub fn install_partitioned_publication_allowance_v2(
        &self, plan: &PartitionedPublicationPlanV2,
    ) -> Result<PartitionedPublicationStatusV2> {
        ArchiveStore(self.clone()).install_partitioned_publication_allowance_v2(plan)
    }
    pub fn partitioned_publication_status(&self) -> Result<PartitionedPublicationStatusV2> {
        ArchiveStore(self.clone()).partitioned_publication_status()
    }
    pub fn prepare_publication_epoch_v2(
        &self,
        predecessor: &PartitionedPublicationPlanV2,
        successor: &PartitionedPublicationPlanV2,
    ) -> Result<PreparedPublicationEpochV2> {
        check_root(&self.directory)?;
        prepare_publication_epoch_at(
            &self.directory, unsafe { libc::geteuid() }, predecessor, successor, self.journal_root,
        )
    }
    /// Derive a retained epoch's identity using the unchanged root baseline.
    /// This is an audit value only and cannot bind a publisher.
    pub fn retained_publication_identity_v2(
        &self,
        predecessor: &PartitionedPublicationPlanV2,
    ) -> Result<String> {
        let _lock = root_lock(&self.directory, libc::LOCK_SH)?;
        let (head, _) = read_installed_partition(&self.directory, unsafe { libc::geteuid() }, self.journal_root)?;
        head.retained_result_identity(predecessor)
    }
    /// None means no allowance marker exists. A damaged V2 marker or existing
    /// incompatible V1 allowance is an error, never an unguarded fallback.
    pub fn partitioned_publication_status_if_installed(&self)
        -> Result<Option<PartitionedPublicationStatusV2>>
    {
        let _lock = root_lock(&self.directory, libc::LOCK_EX)?;
        if allowance_exists(&self.directory)? { return Err(Error::AllowanceUnavailable); }
        if !self.journal_root.requires_marker() && !partitioned_exists(&self.directory)? { return Ok(None); }
        let (head, _) = read_installed_partition(&self.directory, unsafe { libc::geteuid() }, self.journal_root)?;
        Ok(Some(head.status()))
    }
    pub fn bind_protected_publication_v2(
        &self, pool: ProtectedPublicationPoolV2, binding_sha256: &str,
        maximum: PublicationLimits,
    ) -> Result<BoundPublicationV2> {
        ArchiveStore(self.clone()).bind_protected_publication_v2(pool, binding_sha256, maximum)
    }
    pub fn put_bound_v2(&self, bytes: &[u8], binding: &BoundPublicationV2) -> Result<ArtifactRef> {
        ArchiveStore(self.clone()).put_bound_v2(bytes, binding)
    }
    /// Current mechanical headroom, not a new reservation. Caller admission must
    /// keep unrelated purposes within their separately assigned pool shares.
    pub fn protected_publication_remaining_v2(&self, b: &BoundPublicationV2) -> Result<PublicationLimits> {
        let (used, pool_remaining) = self.protected_publication_usage_v2(b)?;
        Ok(PublicationLimits {
            maximum_payload_bytes: b.maximum.maximum_payload_bytes.checked_sub(used.maximum_payload_bytes)
                .ok_or(Error::AllowanceUnavailable)?.min(pool_remaining.maximum_payload_bytes),
            maximum_files: b.maximum.maximum_files.checked_sub(used.maximum_files)
                .ok_or(Error::AllowanceUnavailable)?.min(pool_remaining.maximum_files),
        })
    }

    /// The durable charge attributed to one bound publication. Shared pool
    /// usage never changes this charge, including when the pool is exhausted.
    pub fn protected_publication_charged_v2(&self, b: &BoundPublicationV2) -> Result<PublicationLimits> {
        self.protected_publication_usage_v2(b).map(|(charged, _)| charged)
    }

    fn protected_publication_usage_v2(
        &self,
        b: &BoundPublicationV2,
    ) -> Result<(PublicationLimits, PublicationLimits)> {
        let _lock = root_lock(&self.directory, libc::LOCK_EX)?;
        let (h, bindings) = read_installed_partition(&self.directory, unsafe { libc::geteuid() }, self.journal_root)?;
        if b.root_identity != h.status().stable_identity_sha256 { return Err(Error::AllowanceUnavailable); }
        let cap = h.plan.pools()[b.pool];
        if b.maximum.maximum_payload_bytes > cap.maximum_payload_bytes || b.maximum.maximum_files > cap.maximum_files {
            return Err(Error::AllowanceUnavailable);
        }
        let used = match bindings.get(&b.binding) {
            Some(old) if old.pool == b.pool && old.maximum == b.maximum => old.used,
            Some(_) => return Err(Error::AllowanceUnavailable),
            None => zero_usage(),
        };
        let pool_remaining = PublicationLimits {
            maximum_payload_bytes: cap.maximum_payload_bytes.checked_sub(h.used[b.pool].maximum_payload_bytes)
                .ok_or(Error::AllowanceUnavailable)?,
            maximum_files: cap.maximum_files.checked_sub(h.used[b.pool].maximum_files)
                .ok_or(Error::AllowanceUnavailable)?,
        };
        Ok((used, pool_remaining))
    }

    /// Verify exact bytes and publish atomically without replacing any object.
    /// A verified duplicate returns the same reference. Corruption is not repaired.
    pub fn put(&self, bytes: &[u8]) -> Result<ArtifactRef> {
        // Shared root locks preserve ordinary concurrent publication, while
        // making first allowance installation exclusive with every writer.
        let shared = root_lock(&self.directory, libc::LOCK_SH)?;
        let v2 = self.journal_root.requires_marker() || partitioned_exists(&self.directory)?;
        if v2 {
            if allowance_exists(&self.directory)? {
                return Err(Error::AllowanceUnavailable);
            }
            drop(shared);
            return self.put_partitioned(bytes, None, None);
        }
        if allowance_exists(&self.directory)? {
            drop(shared);
            return self.put_with_publication_allowance(bytes, None);
        }
        self.put_unchecked(bytes)
    }

    fn put_unchecked(&self, bytes: &[u8]) -> Result<ArtifactRef> {
        if bytes.len() > self.byte_limit {
            return Err(Error::TooLarge);
        }
        check_root(&self.directory)?;
        let digest = digest(bytes);
        let reference = ArtifactRef {
            sha256: digest.clone(),
            bytes: bytes.len() as u64,
        };
        match self.read(&digest) {
            Ok(existing) => {
                let verified = exact_existing(existing, bytes, reference)?;
                // A prior attempt may have published and then reported an
                // uncertain sync. Duplicate put verifies and syncs the retained
                // object; a read alone never asserts its publication durability.
                self.sync_existing(&digest)?;
                return Ok(verified);
            }
            Err(Error::Missing) => {}
            Err(error) => return Err(error),
        }
        let target = digest_name(&digest)?;
        let mut temporary = Temporary::create(Arc::clone(&self.directory))?;
        temporary
            .file
            .write_all(bytes)
            .map_err(|_| Error::WriteFailed)?;
        temporary.file.sync_all().map_err(|_| Error::WriteFailed)?;
        check_object(
            &temporary.file.metadata().map_err(|_| Error::WriteFailed)?,
            self.byte_limit,
        )?;
        check_root(&self.directory)?;
        match publish(&self.directory, &temporary.name, &target) {
            Ok(()) => {
                temporary.published = true;
                // A failure here leaves the published object intact and reports
                // uncertainty. Neither deleting nor overwriting would reconcile it.
                self.directory
                    .sync_all()
                    .map_err(|_| Error::DurabilityUncertain)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // A concurrent publication won. Only this call's temporary file
                // is removed; the winning object is verified independently below.
                drop(temporary);
                self.directory
                    .sync_all()
                    .map_err(|_| Error::DurabilityUncertain)?;
            }
            Err(_) => return Err(Error::PublicationFailed),
        }
        exact_existing(self.read(&digest)?, bytes, reference)
    }

    fn put_with_publication_allowance(
        &self,
        bytes: &[u8],
        selected: Option<PublicationLimits>,
    ) -> Result<ArtifactRef> {
        if bytes.len() > self.byte_limit {
            return Err(Error::TooLarge);
        }
        let _lock = root_lock(&self.directory, libc::LOCK_EX)?;
        if self.journal_root.requires_marker() || partitioned_exists(&self.directory)? {
            return Err(Error::AllowanceUnavailable);
        }
        let (mut journal, mut head) = allowance(&self.directory, selected)?;
        let sha = digest(bytes);
        match self.read(&sha) {
            Ok(existing) => {
                let reference = exact_existing(
                    existing,
                    bytes,
                    ArtifactRef {
                        sha256: sha.clone(),
                        bytes: bytes.len() as u64,
                    },
                )?;
                self.sync_existing(&sha)?;
                return Ok(reference);
            }
            Err(Error::Missing) => (),
            Err(e) => return Err(e),
        }
        // Charge both a complete orphan temporary and a published copy, plus
        // two names. Never refund, even if put_unchecked subsequently fails.
        let charge = (bytes.len() as u64)
            .checked_mul(2)
            .ok_or(Error::AllowanceExceeded)?;
        let next_bytes = head
            .used_bytes
            .checked_add(charge)
            .ok_or(Error::AllowanceExceeded)?;
        let next_files = head
            .used_files
            .checked_add(2)
            .ok_or(Error::AllowanceExceeded)?;
        if next_bytes > head.limits.maximum_payload_bytes || next_files > head.limits.maximum_files
        {
            return Err(Error::AllowanceExceeded);
        }
        let mut rec = Vec::with_capacity(ALLOWANCE_RECORD);
        for n in [head.sequence + 1, charge, 2, next_bytes, next_files] {
            rec.extend_from_slice(&n.to_le_bytes());
        }
        rec.extend_from_slice(sha.as_bytes());
        rec.extend_from_slice(&head.tail);
        let checksum: [u8; 32] = Sha256::digest(&rec).into();
        rec.extend_from_slice(&checksum);
        let offset = ALLOWANCE_HEADER as u64 + head.sequence * ALLOWANCE_RECORD as u64;
        head.sequence += 1;
        head.used_bytes = next_bytes;
        head.used_files = next_files;
        head.tail = checksum;
        // Seal the expected next length/head first. A crash at either write or
        // sync leaves a valid charged record OR an unusable journal, never a
        // silently accepted shorter prefix. Publication follows both syncs.
        journal
            .seek(SeekFrom::Start(0))
            .map_err(|_| Error::AllowanceUnavailable)?;
        journal
            .write_all(&head.encode())
            .map_err(|_| Error::AllowanceUnavailable)?;
        journal
            .sync_all()
            .map_err(|_| Error::AllowanceUnavailable)?;
        journal
            .seek(SeekFrom::Start(offset))
            .map_err(|_| Error::AllowanceUnavailable)?;
        journal
            .write_all(&rec)
            .map_err(|_| Error::AllowanceUnavailable)?;
        journal
            .sync_all()
            .map_err(|_| Error::AllowanceUnavailable)?;
        self.put_unchecked(bytes)
    }

    fn sync_existing(&self, digest: &str) -> Result<()> {
        let file = open_at(
            &self.directory,
            &digest_name(digest)?,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        )
        .map_err(|_| Error::DurabilityUncertain)?;
        check_object(
            &file.metadata().map_err(|_| Error::DurabilityUncertain)?,
            self.byte_limit,
        )?;
        file.sync_all().map_err(|_| Error::DurabilityUncertain)?;
        self.directory
            .sync_all()
            .map_err(|_| Error::DurabilityUncertain)
    }

    /// Read one digest, verifying ownership, type, link count, size and SHA-256.
    /// Missing or corrupt objects remain untouched; no directory scan or repair.
    pub fn read(&self, sha256: &str) -> Result<Vec<u8>> {
        let name = digest_name(sha256)?;
        check_root(&self.directory)?;
        let file = open_at(
            &self.directory,
            &name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        )
        .map_err(|error| match error.raw_os_error() {
            Some(libc::ENOENT) => Error::Missing,
            Some(libc::ELOOP) => Error::InsecureObject,
            _ => Error::ReadFailed,
        })?;
        let before = file.metadata().map_err(|_| Error::ReadFailed)?;
        check_object(&before, self.byte_limit)?;
        let mut bytes = Vec::with_capacity(before.len() as usize);
        (&file)
            .take(self.byte_limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::ReadFailed)?;
        if bytes.len() > self.byte_limit {
            return Err(Error::TooLarge);
        }
        let after = file.metadata().map_err(|_| Error::ReadFailed)?;
        check_object(&after, self.byte_limit)?;
        if before.len() != bytes.len() as u64
            || before.len() != after.len()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || digest(&bytes) != sha256
        {
            return Err(Error::IntegrityMismatch);
        }
        Ok(bytes)
    }
}

/// Fixed larger custody for private legacy archives. The wrapped store is not
/// exposed, so ordinary artifact callers cannot raise their upload/read bound.
/// Archive objects confer no grants and must remain classified by the authority.
#[derive(Clone)]
pub struct ArchiveStore(ArtifactStore);
impl ArchiveStore {
    pub fn create(path: &Path) -> Result<Self> {
        Ok(Self(ArtifactStore::connect(path, true, MAX_ARCHIVE_BYTES)?))
    }
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self(ArtifactStore::connect(
            path,
            false,
            MAX_ARCHIVE_BYTES,
        )?))
    }
    pub fn root(&self) -> &Path {
        self.0.root()
    }
    /// Uses the same authenticated clone boundary as `ArtifactStore::open_enrolled_clone`
    /// and preserves the private archive's independent object-size ceiling.
    pub fn open_enrolled_clone(path: &Path, expected_physical: RootIdentity,
        historical: RootIdentity) -> Result<Self> {
        Ok(Self(Self::open(path)?.0.enroll_clone(expected_physical, historical)?))
    }
    pub fn publication_root_identity(&self) -> Result<RootIdentity> {
        self.0.publication_root_identity()
    }
    pub fn root_identity(&self) -> Result<RootIdentity> {
        self.0.root_identity()
    }
    pub fn partitioned_publication_status_if_installed(&self)
        -> Result<Option<PartitionedPublicationStatusV2>>
    {
        self.0.partitioned_publication_status_if_installed()
    }
    pub fn put(&self, bytes: &[u8]) -> Result<ArtifactRef> {
        self.0.put(bytes)
    }
    pub fn read(&self, sha256: &str) -> Result<Vec<u8>> {
        self.0.read(sha256)
    }
    /// Install or honor one never-refunded, root-wide publication allowance.
    /// Limits and initial inventory are immutable across policy/reopen changes.
    /// Once installed, even ordinary put calls on this root honor the guard.
    /// This bounds payload/temp bytes and file count, not OS blocks or billing.
    pub fn put_with_publication_allowance(
        &self,
        bytes: &[u8],
        limits: PublicationLimits,
    ) -> Result<ArtifactRef> {
        self.0.put_with_publication_allowance(bytes, Some(limits))
    }
    pub fn publication_allowance_status(&self) -> Result<PublicationStatus> {
        let _lock = root_lock(&self.0.directory, libc::LOCK_EX)?;
        if self.0.journal_root.requires_marker() || partitioned_exists(&self.0.directory)? {
            return Err(Error::AllowanceUnavailable);
        }
        let (_, head) = allowance(&self.0.directory, None)?;
        Ok(head.status())
    }
    /// V2 is a separate baseline-plus-growth format, never an implicit V1
    /// migration. Unspecified writes consume preparation only.
    pub fn put_with_partitioned_allowance(
        &self,
        bytes: &[u8],
        plan: &PartitionedPublicationPlanV2,
    ) -> Result<ArtifactRef> {
        self.0.put_partitioned(bytes, Some(plan), None)
    }
    /// Install the V2 mechanical allowance without publishing a seed object or
    /// charging any growth pool. A valid same-plan marker is preserved, synced
    /// and read back; V1, changed plans and damaged markers are never replaced.
    /// Baseline counts include existing private objects and stale temporaries,
    /// using their metadata only. This is not content verification, an OS
    /// quota, measured free space, execution authority or a financial bound.
    /// Failure can leave a new complete/partial marker; never delete it to retry.
    pub fn install_partitioned_publication_allowance_v2(
        &self,
        plan: &PartitionedPublicationPlanV2,
    ) -> Result<PartitionedPublicationStatusV2> {
        let _lock = root_lock(&self.0.directory, libc::LOCK_EX)?;
        let (file, head, _) = partitioned(&self.0.directory, Some(plan), self.0.journal_root)?;
        let expected = head.status();
        // A successful same-plan call also closes an earlier sync uncertainty
        // by syncing the actual retained marker and its directory.
        file.sync_all().map_err(|_| Error::DurabilityUncertain)?;
        self.0.directory.sync_all().map_err(|_| Error::DurabilityUncertain)?;
        let (readback, _) = read_installed_partition(&self.0.directory, unsafe { libc::geteuid() }, self.0.journal_root)?;
        let actual = readback.status();
        if actual != expected {
            return Err(Error::AllowanceUnavailable);
        }
        Ok(actual)
    }
    pub fn partitioned_publication_status(&self) -> Result<PartitionedPublicationStatusV2> {
        let _lock = root_lock(&self.0.directory, libc::LOCK_EX)?;
        let (h, _) = read_installed_partition(&self.0.directory, unsafe { libc::geteuid() }, self.0.journal_root)?;
        Ok(h.status())
    }
    /// Mechanical custody capability, NOT execution/scientific authority.
    /// The trusted Store must derive the binding and ceiling from an existing
    /// typed collection/allocation proof; do not expose this as a JSON route.
    pub fn bind_protected_publication_v2(
        &self,
        pool: ProtectedPublicationPoolV2,
        binding_sha256: &str,
        maximum: PublicationLimits,
    ) -> Result<BoundPublicationV2> {
        digest_name(binding_sha256)?;
        valid_limits(maximum)?;
        if binding_sha256 == "0".repeat(64) {
            return Err(Error::AllowanceUnavailable);
        }
        let _lock = root_lock(&self.0.directory, libc::LOCK_EX)?;
        let (h, bindings) = read_installed_partition(&self.0.directory, unsafe { libc::geteuid() }, self.0.journal_root)?;
        let index = pool.index();
        let cap = h.plan.pools()[index];
        if maximum.maximum_payload_bytes > cap.maximum_payload_bytes
            || maximum.maximum_files > cap.maximum_files
        {
            return Err(Error::AllowanceExceeded);
        }
        if let Some(b) = bindings.get(binding_sha256) {
            if b.pool != index || b.maximum != maximum {
                return Err(Error::AllowanceUnavailable);
            }
        }
        Ok(BoundPublicationV2 {
            pool: index,
            binding: binding_sha256.into(),
            maximum,
            root_identity: h.status().stable_identity_sha256,
        })
    }
    pub fn put_bound_v2(&self, bytes: &[u8], binding: &BoundPublicationV2) -> Result<ArtifactRef> {
        self.0.put_partitioned(bytes, None, Some(binding))
    }
}

/// A candidate plan is data, not collector authentication or disk authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionedPublicationPlanV2 {
    pub allocation_identity_sha256: String,
    pub baseline_ceiling: PublicationLimits,
    pub preparation_growth: PublicationLimits,
    pub old_collection_growth: PublicationLimits,
    pub new_lifecycle_growth: PublicationLimits,
}
impl PartitionedPublicationPlanV2 {
    fn pools(&self) -> [PublicationLimits; 3] {
        [
            self.preparation_growth,
            self.old_collection_growth,
            self.new_lifecycle_growth,
        ]
    }
    /// Structural limits only; no root, provenance or physical reservation.
    pub fn validate(&self) -> Result<()> {
        digest_name(&self.allocation_identity_sha256)?;
        valid_limits(self.baseline_ceiling)?;
        let (mut bytes, mut files) = (self.baseline_ceiling.maximum_payload_bytes, 0u64);
        for p in self.pools() {
            valid_limits(p)?;
            bytes = bytes
                .checked_add(p.maximum_payload_bytes)
                .ok_or(Error::AllowanceUnavailable)?;
            files = files
                .checked_add(p.maximum_files)
                .ok_or(Error::AllowanceUnavailable)?;
        }
        if bytes > 1024 * 1024 * 1024 * 1024 || files > MAX_ALLOWANCE_FILES {
            return Err(Error::AllowanceUnavailable);
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedPublicationPoolV2 {
    OldCollection,
    NewLifecycle,
}
impl ProtectedPublicationPoolV2 {
    fn index(self) -> usize {
        match self {
            Self::OldCollection => 1,
            Self::NewLifecycle => 2,
        }
    }
}
/// Not Clone or Deserialize. Cross-store/changed-plan use is refused.
pub struct BoundPublicationV2 {
    pool: usize,
    binding: String,
    maximum: PublicationLimits,
    root_identity: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionedPublicationStatusV2 {
    pub plan: PartitionedPublicationPlanV2,
    pub baseline_payload_bytes: u64,
    pub baseline_files: u64,
    pub preparation_charged: PublicationLimits,
    pub old_collection_charged: PublicationLimits,
    pub new_lifecycle_charged: PublicationLimits,
    pub publication_attempts: u64,
    pub maximum_journal_bytes: u64,
    pub stable_identity_sha256: String,
}

/// Historical journal evidence from a sealed backup. Both pins must come
/// from independently retained records. No directory, live capacity or
/// publication capability is associated with this value.
pub fn verify_sealed_publication_journal(
    bytes: &[u8],
    original_root: RootIdentity,
    expected_sha256: &str,
) -> Result<PartitionedPublicationStatusV2> {
    Ok(decode_sealed_publication_journal(bytes, original_root, expected_sha256)?.status())
}

fn decode_sealed_publication_journal(
    bytes: &[u8],
    original_root: RootIdentity,
    expected_sha256: &str,
) -> Result<SealedPublicationJournal> {
    if bytes.len() > MAX_PARTITIONED_MARKER_BYTES || digest(bytes) != expected_sha256 {
        return Err(Error::AllowanceUnavailable);
    }
    let (head, bindings) = decode_partitioned(bytes, original_root, None, 0)?;
    Ok(SealedPublicationJournal { head, bindings })
}

/// Accounting observations from independently authenticated backup bytes.
pub struct SealedPublicationJournal {
    head: PartitionedHead,
    bindings: BindingUses,
}

impl SealedPublicationJournal {
    pub fn status(&self) -> PartitionedPublicationStatusV2 {
        self.head.status()
    }

    pub fn retained_result_identity(&self, predecessor: &PartitionedPublicationPlanV2) -> Result<String> {
        self.head.retained_result_identity(predecessor)
    }

    pub fn retained_preparation_identity(&self, plan: &PartitionedPublicationPlanV2) -> Result<String> {
        self.head.retained_preparation_identity(plan)
    }

    pub fn charged(&self, pool: ProtectedPublicationPoolV2, binding: &str,
        maximum: PublicationLimits) -> Result<PublicationLimits> {
        binding_charge(&self.head, &self.bindings, pool.index(), binding, maximum)
    }
}

impl ArtifactStore {
    pub fn sealed_publication_journal(
        &self, original_root: RootIdentity, expected_sha256: &str,
    ) -> Result<SealedPublicationJournal> {
        let owner = unsafe { libc::geteuid() };
        let _lock = root_lock(&self.directory, libc::LOCK_SH)?;
        let bytes = self.partitioned_marker_bytes(owner)?;
        decode_sealed_publication_journal(&bytes, original_root, expected_sha256)
    }

    // Read under the caller's shared or exclusive directory lock.
    fn partitioned_marker_bytes(&self, owner: u32) -> Result<Vec<u8>> {
        if allowance_exists(&self.directory)? {
            return Err(Error::AllowanceUnavailable);
        }
        let mut file = open_at(&self.directory, &CString::new(PARTITIONED_NAME).unwrap(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC, 0)
            .map_err(|_| Error::AllowanceUnavailable)?;
        read_marker(&mut file, owner)
    }
}

impl ArchiveStore {
    pub fn sealed_publication_journal(
        &self, original_root: RootIdentity, expected_sha256: &str,
    ) -> Result<SealedPublicationJournal> {
        self.0.sealed_publication_journal(original_root, expected_sha256)
    }
}

/// Read the real V2 guard through a caller-held directory. The explicit owner
/// is selected by an independently protected collector configuration, not by an
/// artifact request. This grants no publication capability, changes no owner,
/// uses O_RDONLY and a nonblocking shared lock, and never creates/repairs a guard.
/// The caller must authenticate the directory identity and its own acquisition.
pub fn observe_partitioned_publication_v2(directory: &File, owner_uid: u32)
    -> Result<PartitionedPublicationStatusV2>
{
    let _lock = root_lock_owner(directory, libc::LOCK_SH, owner_uid)?;
    let (head, _) = read_installed_partition(directory, owner_uid, JournalRoot::Native)?;
    Ok(head.status())
}

// Caller holds the root lock. An inspection opens only an existing marker,
// including when a verifier receives a physically read-only view of the store.
fn read_installed_partition(directory: &File, owner_uid: u32, journal_root: JournalRoot)
    -> Result<(PartitionedHead, BindingUses)> {
    if allowance_exists(directory)? { return Err(Error::AllowanceUnavailable); }
    let root = journal_root.resolve(directory)?;
    let file = open_at(directory, &CString::new(PARTITIONED_NAME).unwrap(),
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC, 0)
        .map_err(|_| Error::AllowanceUnavailable)?;
    let (_, head, bindings) = read_partitioned(file, root, None, owner_uid)?;
    check_root_owner(directory, owner_uid)?;
    Ok((head, bindings))
}

/// Offline candidate for a publication epoch transition. Installation and
/// selection of both canonical roots belong to the coordinator.
pub struct PreparedPublicationEpochV2 {
    pub predecessor_sha256: String,
    pub predecessor_stable_identity_sha256: String,
    pub successor_stable_identity_sha256: String,
    pub journal_bytes: Vec<u8>,
}

/// Preserve the complete validated charge history, changing only the selected
/// plan identity and optionally raising the NewLifecycle file ceiling.
pub fn prepare_publication_epoch_v2(
    directory: &File,
    owner_uid: u32,
    predecessor: &PartitionedPublicationPlanV2,
    successor: &PartitionedPublicationPlanV2,
) -> Result<PreparedPublicationEpochV2> {
    prepare_publication_epoch_at(directory, owner_uid, predecessor, successor, JournalRoot::Native)
}

fn prepare_publication_epoch_at(directory: &File, owner_uid: u32,
    predecessor: &PartitionedPublicationPlanV2, successor: &PartitionedPublicationPlanV2,
    journal_root: JournalRoot) -> Result<PreparedPublicationEpochV2> {
    predecessor.validate()?;
    successor.validate()?;
    if predecessor.allocation_identity_sha256 == successor.allocation_identity_sha256
        || predecessor.baseline_ceiling != successor.baseline_ceiling
        || predecessor.preparation_growth != successor.preparation_growth
        || predecessor.old_collection_growth != successor.old_collection_growth
        || predecessor.new_lifecycle_growth.maximum_payload_bytes
            != successor.new_lifecycle_growth.maximum_payload_bytes
        || predecessor.new_lifecycle_growth.maximum_files > successor.new_lifecycle_growth.maximum_files
    {
        return Err(Error::AllowanceUnavailable);
    }

    let _lock = root_lock_owner(directory, libc::LOCK_SH, owner_uid)?;
    if allowance_exists(directory)? {
        return Err(Error::AllowanceUnavailable);
    }
    let root = journal_root.resolve(directory)?;
    let name = CString::new(PARTITIONED_NAME).map_err(|_| Error::AllowanceUnavailable)?;
    let file = open_at(directory, &name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC, 0)
        .map_err(|_| Error::AllowanceUnavailable)?;
    let (mut file, mut head, _) = read_partitioned(file, root, Some(predecessor), owner_uid)?;
    if head.parent.is_some() { return Err(Error::AllowanceUnavailable); }
    let before = head.encode();
    let predecessor_stable_identity_sha256 = digest(&head.stable());
    let max_bytes = PARTITIONED_HEADER as u64 + head.sequence * PARTITIONED_RECORD as u64;
    if file.seek(SeekFrom::Start(0)).map_err(|_| Error::AllowanceUnavailable)? != 0 {
        return Err(Error::AllowanceUnavailable);
    }
    let mut journal_bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut journal_bytes).map_err(|_| Error::AllowanceUnavailable)?;
    if journal_bytes.len() as u64 != max_bytes || !journal_bytes.starts_with(&before) {
        return Err(Error::AllowanceUnavailable);
    }
    let predecessor_sha256 = digest(&journal_bytes);
    head.plan = successor.clone();
    journal_bytes[..PARTITIONED_HEADER].copy_from_slice(&head.encode());
    check_root_owner(directory, owner_uid)?;
    Ok(PreparedPublicationEpochV2 {
        predecessor_sha256,
        predecessor_stable_identity_sha256,
        successor_stable_identity_sha256: digest(&head.stable()),
        journal_bytes,
    })
}

const PARTITIONED_NAME: &str = ".sagrada-publication-allowance-v2";
const PARTITIONED_MAGIC: &[u8; 8] = b"SGPOOL2\0";
const PARTITIONED_HEADER: usize = 288;
const PARTITIONED_RECORD: usize = 256;
#[derive(Clone)]
struct PartitionedHead {
    parent: Option<preparation_epoch::Parent>,
    plan: PartitionedPublicationPlanV2,
    baseline_bytes: u64,
    baseline_files: u64,
    device: u64,
    inode: u64,
    sequence: u64,
    used: [PublicationLimits; 3],
    tail: [u8; 32],
}
struct BindingUse {
    pool: usize,
    maximum: PublicationLimits,
    used: PublicationLimits,
}
type BindingUses = std::collections::BTreeMap<String, BindingUse>;
fn binding_charge(head: &PartitionedHead, bindings: &BindingUses, pool: usize,
    binding: &str, maximum: PublicationLimits) -> Result<PublicationLimits> {
    digest_name(binding)?;
    valid_limits(maximum)?;
    if binding == "0".repeat(64) {
        return Err(Error::AllowanceUnavailable);
    }
    let cap = head.plan.pools()[pool];
    if maximum.maximum_payload_bytes > cap.maximum_payload_bytes || maximum.maximum_files > cap.maximum_files {
        return Err(Error::AllowanceExceeded);
    }
    match bindings.get(binding) {
        Some(old) if old.pool == pool && old.maximum == maximum => Ok(old.used),
        Some(_) => Err(Error::AllowanceUnavailable),
        None => Ok(zero_usage()),
    }
}
fn zero_usage() -> PublicationLimits {
    PublicationLimits {
        maximum_payload_bytes: 0,
        maximum_files: 0,
    }
}
impl PartitionedHead {
    fn retained_result_identity(&self, predecessor: &PartitionedPublicationPlanV2) -> Result<String> {
        predecessor.validate()?;
        if self.parent.is_some() || predecessor.baseline_ceiling != self.plan.baseline_ceiling
            || predecessor.preparation_growth != self.plan.preparation_growth
            || predecessor.old_collection_growth != self.plan.old_collection_growth
            || predecessor.new_lifecycle_growth.maximum_payload_bytes
                != self.plan.new_lifecycle_growth.maximum_payload_bytes
            || predecessor.new_lifecycle_growth.maximum_files > self.plan.new_lifecycle_growth.maximum_files
        {
            return Err(Error::AllowanceUnavailable);
        }
        let mut historical = self.clone();
        historical.plan = predecessor.clone();
        Ok(historical.stable_identity())
    }

    fn stable(&self) -> Vec<u8> {
        let mut b = if self.parent.is_some() {
            preparation_epoch::MAGIC
        } else {
            PARTITIONED_MAGIC
        }
        .to_vec();
        for p in std::iter::once(self.plan.baseline_ceiling).chain(self.plan.pools()) {
            b.extend_from_slice(&p.maximum_payload_bytes.to_le_bytes());
            b.extend_from_slice(&p.maximum_files.to_le_bytes());
        }
        b.extend_from_slice(self.plan.allocation_identity_sha256.as_bytes());
        for n in [
            self.baseline_bytes,
            self.baseline_files,
            self.device,
            self.inode,
        ] {
            b.extend_from_slice(&n.to_le_bytes());
        }
        b
    }
    fn stable_identity(&self) -> String {
        let mut bytes = self.stable();
        if let Some(parent) = &self.parent {
            bytes.extend_from_slice(&parent.link());
        }
        digest(&bytes)
    }
    fn overhead(&self) -> usize {
        PARTITIONED_HEADER
            + self
                .parent
                .as_ref()
                .map_or(0, |p| p.depth() * preparation_epoch::FRAME_SIZE)
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = self.stable();
        b.extend_from_slice(&self.sequence.to_le_bytes());
        for p in self.used {
            b.extend_from_slice(&p.maximum_payload_bytes.to_le_bytes());
            b.extend_from_slice(&p.maximum_files.to_le_bytes());
        }
        b.extend_from_slice(&self.tail);
        let mut hash = Sha256::new();
        hash.update(&b);
        if let Some(parent) = &self.parent {
            hash.update(parent.link());
        }
        b.extend_from_slice(&hash.finalize());
        b
    }
    fn status(&self) -> PartitionedPublicationStatusV2 {
        let files = self
            .plan
            .pools()
            .iter()
            .map(|p| p.maximum_files)
            .sum::<u64>();
        PartitionedPublicationStatusV2 {
            plan: self.plan.clone(),
            baseline_payload_bytes: self.baseline_bytes,
            baseline_files: self.baseline_files,
            preparation_charged: self.used[0],
            old_collection_charged: self.used[1],
            new_lifecycle_charged: self.used[2],
            publication_attempts: self.sequence,
            maximum_journal_bytes: self.overhead() as u64 + (files / 2) * PARTITIONED_RECORD as u64,
            stable_identity_sha256: self.stable_identity(),
        }
    }
}

fn partitioned_exists(directory: &File) -> Result<bool> {
    let name = CString::new(PARTITIONED_NAME).map_err(|_| Error::AllowanceUnavailable)?;
    match open_at(
        directory,
        &name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(_) => Err(Error::AllowanceUnavailable),
    }
}
fn partitioned(
    directory: &File,
    selected: Option<&PartitionedPublicationPlanV2>,
    journal_root: JournalRoot,
) -> Result<(File, PartitionedHead, BindingUses)> {
    check_root(directory)?;
    if allowance_exists(directory)? {
        return Err(Error::AllowanceUnavailable);
    }
    let root = journal_root.resolve(directory)?;
    let name = CString::new(PARTITIONED_NAME).map_err(|_| Error::AllowanceUnavailable)?;
    let file = match open_at(
        directory,
        &name,
        libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) && !journal_root.requires_marker() => {
            let plan = selected.ok_or(Error::AllowanceUnavailable)?;
            plan.validate()?;
            let (base, files) = baseline(directory, plan.baseline_ceiling)?;
            let h = PartitionedHead {
                parent: None,
                plan: plan.clone(),
                baseline_bytes: base,
                baseline_files: files,
                device: root.device,
                inode: root.inode,
                sequence: 0,
                used: [zero_usage(); 3],
                tail: [0; 32],
            };
            let mut f = open_at(
                directory,
                &name,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
            .map_err(|_| Error::AllowanceUnavailable)?;
            if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
                return Err(Error::AllowanceUnavailable);
            }
            f.write_all(&h.encode())
                .map_err(|_| Error::AllowanceUnavailable)?;
            f.sync_all().map_err(|_| Error::AllowanceUnavailable)?;
            directory
                .sync_all()
                .map_err(|_| Error::AllowanceUnavailable)?;
            return Ok((f, h, BindingUses::new()));
        }
        Err(_) => return Err(Error::AllowanceUnavailable),
    };
    read_partitioned(file, root, selected, unsafe { libc::geteuid() })
}

// One parser for publishers and the read-only independently held collector.
fn read_partitioned(
    mut file: File,
    root: RootIdentity,
    selected: Option<&PartitionedPublicationPlanV2>,
    owner_uid: u32,
) -> Result<(File, PartitionedHead, BindingUses)> {
    let raw = read_marker(&mut file, owner_uid)?;
    let (h, bindings) = decode_partitioned(&raw, root, selected, 0)?;
    Ok((file, h, bindings))
}

const MAX_PARTITIONED_MARKER_BYTES: usize = PARTITIONED_HEADER
    + MAX_ALLOWANCE_FILES as usize * PARTITIONED_RECORD
    + preparation_epoch::MAX_EPOCHS * preparation_epoch::FRAME_SIZE;

fn read_marker(file: &mut File, owner_uid: u32) -> Result<Vec<u8>> {
    let meta = file.metadata().map_err(|_| Error::AllowanceUnavailable)?;
    check_object_owner(
        &meta,
        MAX_PARTITIONED_MARKER_BYTES,
        owner_uid,
    )
    .map_err(|_| Error::AllowanceUnavailable)?;
    let mut b = Vec::new();
    file.take(meta.len() + 1)
        .read_to_end(&mut b)
        .map_err(|_| Error::AllowanceUnavailable)?;
    if b.len() != meta.len() as usize {
        return Err(Error::AllowanceUnavailable);
    }
    Ok(b)
}

fn decode_partitioned(
    b: &[u8],
    root: RootIdentity,
    selected: Option<&PartitionedPublicationPlanV2>,
    depth: usize,
) -> Result<(PartitionedHead, BindingUses)> {
    if depth > preparation_epoch::MAX_EPOCHS || b.len() < PARTITIONED_HEADER {
        return Err(Error::AllowanceUnavailable);
    }
    let mut hash = Sha256::new();
    hash.update(&b[..256]);
    match &b[..8] {
        m if m == PARTITIONED_MAGIC => {}
        m if m == preparation_epoch::MAGIC => hash.update(
            b.get(PARTITIONED_HEADER..preparation_epoch::FRAME_SIZE)
                .ok_or(Error::AllowanceUnavailable)?,
        ),
        _ => return Err(Error::AllowanceUnavailable),
    }
    if hash.finalize().as_slice() != &b[256..PARTITIONED_HEADER] {
        return Err(Error::AllowanceUnavailable);
    }
    let limit = |at| -> Result<PublicationLimits> {
        Ok(PublicationLimits {
            maximum_payload_bytes: number(b, at)?,
            maximum_files: number(b, at + 8)?,
        })
    };
    let plan = PartitionedPublicationPlanV2 {
        baseline_ceiling: limit(8)?,
        preparation_growth: limit(24)?,
        old_collection_growth: limit(40)?,
        new_lifecycle_growth: limit(56)?,
        allocation_identity_sha256: std::str::from_utf8(&b[72..136])
            .map_err(|_| Error::AllowanceUnavailable)?
            .into(),
    };
    plan.validate()?;
    if selected.is_some_and(|p| p != &plan) {
        return Err(Error::AllowanceUnavailable);
    }
    let mut tail = [0; 32];
    tail.copy_from_slice(&b[224..256]);
    let mut h = PartitionedHead {
        parent: None,
        plan,
        baseline_bytes: number(b, 136)?,
        baseline_files: number(b, 144)?,
        device: number(b, 152)?,
        inode: number(b, 160)?,
        sequence: number(b, 168)?,
        used: [limit(176)?, limit(192)?, limit(208)?],
        tail,
    };
    let maxseq = h.plan.pools().iter().map(|p| p.maximum_files).sum::<u64>() / 2;
    if h.device != root.device
        || h.inode != root.inode
        || h.sequence > maxseq
        || h.baseline_bytes > h.plan.baseline_ceiling.maximum_payload_bytes
        || h.baseline_files > h.plan.baseline_ceiling.maximum_files
    {
        return Err(Error::AllowanceUnavailable);
    }
    let prefix = preparation_epoch::decode_prefix(b, &mut h, root, depth)?;
    let (start, mut used, mut previous, mut bindings) =
        if let Some((prior, mut bindings)) = prefix.previous {
            // The all-zero key represents the single unbound preparation pool.
            // Its cumulative usage survives; its admission limit changes at this verified boundary only.
            if let Some(bound) = bindings.get_mut(&"0".repeat(64)) {
                bound.maximum = h.plan.preparation_growth;
            }
            (prior.sequence, prior.used, prior.tail, bindings)
        } else {
            (0, [zero_usage(); 3], [0u8; 32], BindingUses::new())
        };
    if prefix.records.len() != (h.sequence - start) as usize * PARTITIONED_RECORD {
        return Err(Error::AllowanceUnavailable);
    }
    for (i, r) in prefix.records.chunks_exact(PARTITIONED_RECORD).enumerate() {
        let pool = usize::try_from(number(r, 8)?).map_err(|_| Error::AllowanceUnavailable)?;
        if pool >= 3 {
            return Err(Error::AllowanceUnavailable);
        }
        let charge = number(r, 16)?;
        let sha = std::str::from_utf8(&r[48..112]).map_err(|_| Error::AllowanceUnavailable)?;
        digest_name(sha).map_err(|_| Error::AllowanceUnavailable)?;
        let binding = std::str::from_utf8(&r[112..176]).map_err(|_| Error::AllowanceUnavailable)?;
        digest_name(binding).map_err(|_| Error::AllowanceUnavailable)?;
        let maximum = PublicationLimits {
            maximum_payload_bytes: number(r, 176)?,
            maximum_files: number(r, 184)?,
        };
        valid_limits(maximum)?;
        if (pool == 0 && (binding != "0".repeat(64) || maximum != h.plan.preparation_growth))
            || (pool > 0 && binding == "0".repeat(64))
        {
            return Err(Error::AllowanceUnavailable);
        }
        let p = &mut used[pool];
        p.maximum_payload_bytes = p
            .maximum_payload_bytes
            .checked_add(charge)
            .ok_or(Error::AllowanceUnavailable)?;
        p.maximum_files = p
            .maximum_files
            .checked_add(2)
            .ok_or(Error::AllowanceUnavailable)?;
        let cap = h.plan.pools()[pool];
        if p.maximum_payload_bytes > cap.maximum_payload_bytes
            || p.maximum_files > cap.maximum_files
            || maximum.maximum_payload_bytes > cap.maximum_payload_bytes
            || maximum.maximum_files > cap.maximum_files
        {
            return Err(Error::AllowanceUnavailable);
        }
        let entry = bindings.entry(binding.into()).or_insert(BindingUse {
            pool,
            maximum,
            used: zero_usage(),
        });
        if entry.pool != pool || entry.maximum != maximum {
            return Err(Error::AllowanceUnavailable);
        }
        entry.used.maximum_payload_bytes = entry
            .used
            .maximum_payload_bytes
            .checked_add(charge)
            .ok_or(Error::AllowanceUnavailable)?;
        entry.used.maximum_files = entry
            .used
            .maximum_files
            .checked_add(2)
            .ok_or(Error::AllowanceUnavailable)?;
        if entry.used.maximum_payload_bytes > maximum.maximum_payload_bytes
            || entry.used.maximum_files > maximum.maximum_files
            || number(r, 0)? != start + i as u64 + 1
            || number(r, 24)? != 2
            || number(r, 32)? != p.maximum_payload_bytes
            || number(r, 40)? != p.maximum_files
            || r[192..224] != previous
            || Sha256::digest(&r[..224]).as_slice() != &r[224..256]
        {
            return Err(Error::AllowanceUnavailable);
        }
        previous.copy_from_slice(&r[224..256]);
    }
    if used != h.used || previous != h.tail {
        return Err(Error::AllowanceUnavailable);
    }
    Ok((h, bindings))
}

impl ArtifactStore {
    fn put_partitioned(
        &self,
        bytes: &[u8],
        selected: Option<&PartitionedPublicationPlanV2>,
        binding: Option<&BoundPublicationV2>,
    ) -> Result<ArtifactRef> {
        if bytes.len() > self.byte_limit {
            return Err(Error::TooLarge);
        }
        let _lock = root_lock(&self.directory, libc::LOCK_EX)?;
        let (mut file, mut h, bindings) = partitioned(&self.directory, selected, self.journal_root)?;
        let (pool, id, maximum) = match binding {
            Some(b) => {
                if b.root_identity != h.status().stable_identity_sha256 {
                    return Err(Error::AllowanceUnavailable);
                }
                (b.pool, b.binding.clone(), b.maximum)
            }
            None => (0, "0".repeat(64), h.plan.preparation_growth),
        };
        let cap = h.plan.pools()[pool];
        if maximum.maximum_payload_bytes > cap.maximum_payload_bytes
            || maximum.maximum_files > cap.maximum_files
        {
            return Err(Error::AllowanceExceeded);
        }
        // A retained binding is immutable even for a byte-identical duplicate.
        // Stale capabilities cannot report success under another purpose/cap.
        if bindings
            .get(&id)
            .is_some_and(|old| old.pool != pool || old.maximum != maximum)
        {
            return Err(Error::AllowanceUnavailable);
        }
        let sha = digest(bytes);
        match self.read(&sha) {
            Ok(existing) => {
                let r = exact_existing(
                    existing,
                    bytes,
                    ArtifactRef {
                        sha256: sha.clone(),
                        bytes: bytes.len() as u64,
                    },
                )?;
                self.sync_existing(&sha)?;
                return Ok(r);
            }
            Err(Error::Missing) => (),
            Err(e) => return Err(e),
        }
        let charge = (bytes.len() as u64)
            .checked_mul(2)
            .ok_or(Error::AllowanceExceeded)?;
        let checked =
            |old: PublicationLimits, limit: PublicationLimits| -> Result<PublicationLimits> {
                let n = PublicationLimits {
                    maximum_payload_bytes: old
                        .maximum_payload_bytes
                        .checked_add(charge)
                        .ok_or(Error::AllowanceExceeded)?,
                    maximum_files: old
                        .maximum_files
                        .checked_add(2)
                        .ok_or(Error::AllowanceExceeded)?,
                };
                if n.maximum_payload_bytes > limit.maximum_payload_bytes
                    || n.maximum_files > limit.maximum_files
                {
                    return Err(Error::AllowanceExceeded);
                }
                Ok(n)
            };
        let next = checked(h.used[pool], cap)?;
        if let Some(old) = bindings.get(&id) {
            checked(old.used, maximum)?;
        } else {
            checked(zero_usage(), maximum)?;
        }
        let mut rec = Vec::with_capacity(PARTITIONED_RECORD);
        for n in [
            h.sequence + 1,
            pool as u64,
            charge,
            2,
            next.maximum_payload_bytes,
            next.maximum_files,
        ] {
            rec.extend_from_slice(&n.to_le_bytes());
        }
        rec.extend_from_slice(sha.as_bytes());
        rec.extend_from_slice(id.as_bytes());
        for n in [maximum.maximum_payload_bytes, maximum.maximum_files] {
            rec.extend_from_slice(&n.to_le_bytes());
        }
        rec.extend_from_slice(&h.tail);
        let hash: [u8; 32] = Sha256::digest(&rec).into();
        rec.extend_from_slice(&hash);
        let offset = h.overhead() as u64 + h.sequence * PARTITIONED_RECORD as u64;
        h.sequence += 1;
        h.used[pool] = next;
        h.tail = hash;
        file.seek(SeekFrom::Start(0))
            .map_err(|_| Error::AllowanceUnavailable)?;
        file.write_all(&h.encode())
            .map_err(|_| Error::AllowanceUnavailable)?;
        file.sync_all().map_err(|_| Error::AllowanceUnavailable)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| Error::AllowanceUnavailable)?;
        file.write_all(&rec)
            .map_err(|_| Error::AllowanceUnavailable)?;
        file.sync_all().map_err(|_| Error::AllowanceUnavailable)?;
        self.put_unchecked(bytes)
    }
}

const ALLOWANCE_NAME: &str = ".sagrada-publication-allowance-v1";
const ALLOWANCE_MAGIC: &[u8; 8] = b"SGPUBV1\0";
const ALLOWANCE_HEADER: usize = 144;
const ALLOWANCE_RECORD: usize = 168; // five u64, hex SHA, prior hash, checksum
const MAX_ALLOWANCE_FILES: u64 = 65_536;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationLimits {
    pub maximum_payload_bytes: u64,
    pub maximum_files: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationStatus {
    pub limits: PublicationLimits,
    pub baseline_payload_bytes: u64,
    pub baseline_files: u64,
    pub charged_payload_bytes: u64,
    pub charged_files: u64,
    pub publication_attempts: u64,
    pub maximum_journal_bytes: u64,
    pub stable_identity_sha256: String,
}
struct AllowanceHead {
    limits: PublicationLimits,
    baseline_bytes: u64,
    baseline_files: u64,
    device: u64,
    inode: u64,
    sequence: u64,
    used_bytes: u64,
    used_files: u64,
    tail: [u8; 32],
}
impl AllowanceHead {
    fn stable(&self) -> Vec<u8> {
        let mut b = ALLOWANCE_MAGIC.to_vec();
        for n in [
            self.limits.maximum_payload_bytes,
            self.limits.maximum_files,
            self.baseline_bytes,
            self.baseline_files,
            self.device,
            self.inode,
        ] {
            b.extend_from_slice(&n.to_le_bytes());
        }
        b
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = self.stable();
        for n in [self.sequence, self.used_bytes, self.used_files] {
            b.extend_from_slice(&n.to_le_bytes());
        }
        b.extend_from_slice(&self.tail);
        let hash = Sha256::digest(&b);
        b.extend_from_slice(&hash);
        b
    }
    fn status(&self) -> PublicationStatus {
        PublicationStatus {
            limits: self.limits,
            baseline_payload_bytes: self.baseline_bytes,
            baseline_files: self.baseline_files,
            charged_payload_bytes: self.used_bytes,
            charged_files: self.used_files,
            publication_attempts: self.sequence,
            maximum_journal_bytes: ALLOWANCE_HEADER as u64
                + (self.limits.maximum_files / 2) * ALLOWANCE_RECORD as u64,
            stable_identity_sha256: digest(&self.stable()),
        }
    }
}
fn root_lock(directory: &File, mode: libc::c_int) -> Result<File> {
    root_lock_owner(directory, mode, unsafe { libc::geteuid() })
}
fn root_lock_owner(directory: &File, mode: libc::c_int, owner_uid: u32) -> Result<File> {
    check_root_owner(directory, owner_uid)?;
    // A fresh open description is required: locking a shared Arc<File> would
    // not serialize threads/clones sharing the same open description.
    let dot = CString::new(".").map_err(|_| Error::AllowanceUnavailable)?;
    let lock = open_at(
        directory,
        &dot,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .map_err(|_| Error::AllowanceUnavailable)?;
    if unsafe { libc::flock(lock.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        return Err(Error::AllowanceUnavailable);
    }
    Ok(lock)
}
fn allowance_name() -> CString {
    CString::new(ALLOWANCE_NAME).expect("constant name")
}
fn allowance_exists(directory: &File) -> Result<bool> {
    match open_at(
        directory,
        &allowance_name(),
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(_) => Err(Error::AllowanceUnavailable),
    }
}
fn number(b: &[u8], at: usize) -> Result<u64> {
    let a: [u8; 8] = b
        .get(at..at + 8)
        .ok_or(Error::AllowanceUnavailable)?
        .try_into()
        .map_err(|_| Error::AllowanceUnavailable)?;
    Ok(u64::from_le_bytes(a))
}
fn valid_limits(l: PublicationLimits) -> Result<()> {
    if l.maximum_payload_bytes == 0
        || l.maximum_payload_bytes > 1024 * 1024 * 1024 * 1024
        || !(2..=MAX_ALLOWANCE_FILES).contains(&l.maximum_files)
    {
        return Err(Error::AllowanceUnavailable);
    }
    Ok(())
}
fn allowance(
    directory: &File,
    selected: Option<PublicationLimits>,
) -> Result<(File, AllowanceHead)> {
    check_root(directory)?;
    let root = directory
        .metadata()
        .map_err(|_| Error::AllowanceUnavailable)?;
    let name = allowance_name();
    let mut file = match open_at(
        directory,
        &name,
        libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            let limits = selected.ok_or(Error::AllowanceUnavailable)?;
            valid_limits(limits)?;
            let (baseline_bytes, baseline_files) = baseline(directory, limits)?;
            let mut f = open_at(
                directory,
                &name,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
            .map_err(|_| Error::AllowanceUnavailable)?;
            if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
                return Err(Error::AllowanceUnavailable);
            }
            let h = AllowanceHead {
                limits,
                baseline_bytes,
                baseline_files,
                device: root.dev(),
                inode: root.ino(),
                sequence: 0,
                used_bytes: baseline_bytes,
                used_files: baseline_files,
                tail: [0; 32],
            };
            f.write_all(&h.encode())
                .map_err(|_| Error::AllowanceUnavailable)?;
            f.sync_all().map_err(|_| Error::AllowanceUnavailable)?;
            directory
                .sync_all()
                .map_err(|_| Error::AllowanceUnavailable)?;
            return Ok((f, h));
        }
        Err(_) => return Err(Error::AllowanceUnavailable),
    };
    let meta = file.metadata().map_err(|_| Error::AllowanceUnavailable)?;
    check_object(
        &meta,
        ALLOWANCE_HEADER + MAX_ALLOWANCE_FILES as usize * ALLOWANCE_RECORD,
    )
    .map_err(|_| Error::AllowanceUnavailable)?;
    let mut b = Vec::new();
    (&mut file)
        .take(meta.len() + 1)
        .read_to_end(&mut b)
        .map_err(|_| Error::AllowanceUnavailable)?;
    if b.len() != meta.len() as usize
        || b.len() < ALLOWANCE_HEADER
        || &b[..8] != ALLOWANCE_MAGIC
        || Sha256::digest(&b[..112]).as_slice() != &b[112..144]
    {
        return Err(Error::AllowanceUnavailable);
    }
    let limits = PublicationLimits {
        maximum_payload_bytes: number(&b, 8)?,
        maximum_files: number(&b, 16)?,
    };
    valid_limits(limits)?;
    if selected.is_some_and(|l| l != limits) {
        return Err(Error::AllowanceUnavailable);
    }
    let mut tail = [0; 32];
    tail.copy_from_slice(&b[80..112]);
    let head = AllowanceHead {
        limits,
        baseline_bytes: number(&b, 24)?,
        baseline_files: number(&b, 32)?,
        device: number(&b, 40)?,
        inode: number(&b, 48)?,
        sequence: number(&b, 56)?,
        used_bytes: number(&b, 64)?,
        used_files: number(&b, 72)?,
        tail,
    };
    if head.device != root.dev()
        || head.inode != root.ino()
        || head.used_bytes > limits.maximum_payload_bytes
        || head.used_files > limits.maximum_files
        || head.sequence > limits.maximum_files / 2
        || b.len() != ALLOWANCE_HEADER + head.sequence as usize * ALLOWANCE_RECORD
    {
        return Err(Error::AllowanceUnavailable);
    }
    let (mut used_bytes, mut used_files, mut previous) =
        (head.baseline_bytes, head.baseline_files, [0u8; 32]);
    if used_bytes > limits.maximum_payload_bytes || used_files > limits.maximum_files {
        return Err(Error::AllowanceUnavailable);
    }
    for (i, r) in b[ALLOWANCE_HEADER..]
        .chunks_exact(ALLOWANCE_RECORD)
        .enumerate()
    {
        let charge = number(r, 8)?;
        used_bytes = used_bytes
            .checked_add(charge)
            .ok_or(Error::AllowanceUnavailable)?;
        used_files = used_files
            .checked_add(2)
            .ok_or(Error::AllowanceUnavailable)?;
        let sha = std::str::from_utf8(&r[40..104]).map_err(|_| Error::AllowanceUnavailable)?;
        digest_name(sha).map_err(|_| Error::AllowanceUnavailable)?;
        if number(r, 0)? != i as u64 + 1
            || number(r, 16)? != 2
            || number(r, 24)? != used_bytes
            || number(r, 32)? != used_files
            || r[104..136] != previous
            || Sha256::digest(&r[..136]).as_slice() != &r[136..168]
        {
            return Err(Error::AllowanceUnavailable);
        }
        previous.copy_from_slice(&r[136..168]);
    }
    if used_bytes != head.used_bytes || used_files != head.used_files || previous != head.tail {
        return Err(Error::AllowanceUnavailable);
    }
    Ok((file, head))
}
fn baseline(directory: &File, limits: PublicationLimits) -> Result<(u64, u64)> {
    // fdopendir owns a fresh descriptor and enumeration never follows a path.
    let dot = CString::new(".").map_err(|_| Error::AllowanceUnavailable)?;
    let fd = open_at(
        directory,
        &dot,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .map_err(|_| Error::AllowanceUnavailable)?;
    use std::os::fd::IntoRawFd;
    let raw = fd.into_raw_fd();
    let stream = unsafe { libc::fdopendir(raw) };
    if stream.is_null() {
        unsafe { libc::close(raw) };
        return Err(Error::AllowanceUnavailable);
    }
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            unsafe { libc::closedir(self.0) };
        }
    }
    let stream = Stream(stream);
    let (mut bytes, mut count) = (0u64, 0u64);
    loop {
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(target_os = "macos")]
        unsafe {
            *libc::__error() = 0;
        }
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            if io::Error::last_os_error().raw_os_error() != Some(0) {
                return Err(Error::AllowanceUnavailable);
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let text = name.to_str().map_err(|_| Error::AllowanceUnavailable)?;
        if text != ALLOWANCE_NAME && !text.starts_with(".pending-") && digest_name(text).is_err() {
            return Err(Error::AllowanceUnavailable);
        }
        if text == ALLOWANCE_NAME {
            continue;
        }
        let f = open_at(
            directory,
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        )
        .map_err(|_| Error::AllowanceUnavailable)?;
        let m = f.metadata().map_err(|_| Error::AllowanceUnavailable)?;
        check_object(&m, MAX_ARCHIVE_BYTES).map_err(|_| Error::AllowanceUnavailable)?;
        count = count.checked_add(1).ok_or(Error::AllowanceExceeded)?;
        bytes = bytes.checked_add(m.len()).ok_or(Error::AllowanceExceeded)?;
        if count > limits.maximum_files || bytes > limits.maximum_payload_bytes {
            return Err(Error::AllowanceExceeded);
        }
    }
    Ok((bytes, count))
}

fn exact_existing(existing: Vec<u8>, bytes: &[u8], reference: ArtifactRef) -> Result<ArtifactRef> {
    if existing != bytes {
        return Err(Error::IntegrityMismatch);
    }
    Ok(reference)
}

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn digest_name(value: &str) -> Result<CString> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::InvalidDigest);
    }
    CString::new(value).map_err(|_| Error::InvalidDigest)
}

fn check_root(directory: &File) -> Result<()> {
    check_root_owner(directory, unsafe { libc::geteuid() })
}
fn check_root_owner(directory: &File, owner_uid: u32) -> Result<()> {
    let metadata = directory.metadata().map_err(|_| Error::RootUnavailable)?;
    if !metadata.is_dir() || metadata.uid() != owner_uid || metadata.mode() & 0o7777 != 0o700 {
        return Err(Error::InsecureRoot);
    }
    Ok(())
}

fn check_object(metadata: &Metadata, byte_limit: usize) -> Result<()> {
    check_object_owner(metadata, byte_limit, unsafe { libc::geteuid() })
}
fn check_object_owner(metadata: &Metadata, byte_limit: usize, owner_uid: u32) -> Result<()> {
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Error::InsecureObject);
    }
    if metadata.len() > byte_limit as u64 {
        return Err(Error::TooLarge);
    }
    Ok(())
}

fn open_at(
    directory: &File,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    // SAFETY: directory stays open; name is NUL-terminated; mode is provided for
    // the variadic create case. A successful descriptor becomes uniquely owned.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags,
            mode as libc::c_uint,
        )
    };
    if descriptor < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: the successful openat descriptor is fresh and owned here.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }
}

fn publish(directory: &File, source: &CStr, target: &CStr) -> io::Result<()> {
    // Both qualified platforms support an atomic rename which refuses an
    // existing destination. No link/unlink interval and no replacing fallback.
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::renameat2(
            directory.as_raw_fd(),
            source.as_ptr(),
            directory.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let status = unsafe {
        libc::renameatx_np(
            directory.as_raw_fd(),
            source.as_ptr(),
            directory.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

struct Temporary {
    directory: Arc<File>,
    name: CString,
    file: File,
    published: bool,
}

impl Temporary {
    fn create(directory: Arc<File>) -> Result<Self> {
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::WriteFailed)?
            .as_nanos();
        for _ in 0..16 {
            let counter = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
            let name = CString::new(format!(
                ".pending-{:x}-{epoch:x}-{counter:x}",
                std::process::id()
            ))
            .map_err(|_| Error::WriteFailed)?;
            let file = match open_at(
                &directory,
                &name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            ) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(Error::WriteFailed),
            };
            let temporary = Self {
                directory,
                name,
                file,
                published: false,
            };
            // Only the newly created descriptor is normalized, never an existing
            // root or object. This gives exact 0600 even under a restrictive umask.
            if unsafe { libc::fchmod(temporary.file.as_raw_fd(), 0o600) } != 0 {
                return Err(Error::WriteFailed);
            }
            return Ok(temporary);
        }
        Err(Error::WriteFailed)
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if !self.published {
            // Cleanup is restricted to the fresh O_EXCL temporary owned by this
            // call. Crashed-call orphans and accepted objects are never removed.
            unsafe {
                libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }
}
