//! Reopen an enrolled, inode-preserving AWS disk clone at a trusted stopped cut.
//! Enrollment is supplied by the host administrator after verifying the snapshot
//! lineage and fencing the source. No request or stored scientific event selects it.
use super::*;
use lab_artifacts::{ArchiveStore, ArtifactStore, RootIdentity};
use lab_core::olmo_setup::root_recovery as cpu;
use crate::{activation::DirectoryIdentity, replacement_store_anchor::StoreAnchor};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
mod anchor;
pub(crate) use anchor::recheck_store_anchor;
mod gpu_activation;
mod name_recovery;
use name_recovery::GpuStorageCheckpoint;
pub use name_recovery::PreparationNameRecovery;
pub mod corrected_storage;
mod marker_observation;
mod bound_workspace;
pub mod workspace_capture;
#[cfg(test)]
pub(crate) use bound_workspace::replay_jobs as replay_bound_workspace_for_test;
mod public_workspace;
mod paired_volume;
mod mount_layout;
pub use mount_layout::validate_olmo_mount_layout_command;
mod gpu_campaign;
pub use gpu_campaign::{CampaignWindowEpoch,RemainingAuthority};
pub(crate) use gpu_campaign::GpuCampaignGate;
pub mod cloud_fence;
pub use gpu_activation::{BoundWorkspaceLineage, GpuActivationEnrollment, GpuActivationReadScope, GpuDiskCheckpoint};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PausedDiskEnrollment {
    pub cut: StoreInfo,
    pub machine_id: String,
    /// The NVMe EBS serial, e.g. vol followed by 17 lowercase hexadecimal digits.
    pub ebs_serial: String,
    pub mount: PathBuf,
    /// Absolute source path within ext4, as reported by mountinfo for the
    /// administrator's bind mount. Only this subtree need be visible to labd.
    pub filesystem_root: PathBuf,
    pub database: PathBuf,
    pub source_database: RootIdentity,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub database_sha256: String,
    pub capacity_control_sha256: String,
    pub journals: canonical_storage::SealedStoragePins,
}

/// A separately authenticated current checkpoint on the working clone. A
/// supervisor must reconcile its latest committed receipts before selecting
/// this tip and byte digest. Never derive a startup pin from an untrusted DB.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardDiskCheckpoint {
    pub tip: StoreInfo,
    pub database_sha256: String,
}

pub const CPU_WINDOW_CLOSE: &str = "olmo-setup-root-window-close-01";

/// The same scope applies to live requests and the committed suffix on restart.
pub fn validate_olmo_cpu_command(command: &Envelope) -> Result<(), LabError> {
    cpu_command_at(command, cpu::CLOSED, cpu::OPEN_CONTROL_VERSION - 1)
}

fn cpu_command_at(
    command: &Envelope,
    origin_head: &str,
    paused_version: u64,
) -> Result<(), LabError> {
    lab_core::validate_envelope(command)?;
    require(
        command.expected_head.is_some() && command.preconditions.values().all(|v| *v > 0),
        "CPU recovery commands require an expected head and nonzero entity versions",
    )?;
    if command.command_type == "lab.pause" {
        let version = match command.command_id.as_str() {
            cpu::OPEN
                if command.payload == json!({"paused":false})
                    && command.expected_head.as_deref() == Some(origin_head) =>
            {
                paused_version
            }
            CPU_WINDOW_CLOSE if command.payload == json!({"paused":true}) => paused_version
                .checked_add(1)
                .ok_or_else(|| storage("invalid control version"))?,
            _ => {
                return Err(LabError::Invalid(
                    "unselected CPU recovery pause transition".into(),
                ))
            }
        };
        require(
            command.preconditions.len() == 1
                && command.preconditions.get("lab:control") == Some(&version),
            "CPU recovery pause preconditions differ",
        )
    } else {
        // validate_envelope also checks exact per-step ID, payload and original.
        require(
            command.preconditions.len() == 3
                && ["lab:control", "budget:legacy", lab_core::olmo_setup::KEY]
                    .iter()
                    .all(|k| command.preconditions.contains_key(*k)),
            "unselected CPU recovery command",
        )?;
        match command.command_type.as_str() {
            cpu::CONSUME => Ok(()),
            cpu::OBSERVE => lab_core::validate_digest(
                command.payload["original"]["selection_sha256"]
                    .as_str()
                    .unwrap_or_default(),
            ),
            cpu::NOTE => require(
                command.payload["reason"] == "incomplete_observation",
                "unselected CPU uncertainty reason",
            ),
            _ => Err(LabError::Invalid("unselected CPU recovery command".into())),
        }
    }
}

fn require(ok: bool, reason: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Invalid(reason.into()))
    }
}

fn hexadecimal(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn mount_id(handle: &File) -> Result<u64, LabError> {
    let fields =
        fs::read_to_string(format!("/proc/self/fdinfo/{}", handle.as_raw_fd())).map_err(storage)?;
    fields
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| LabError::Storage("Linux mount identity unavailable".into()))
}

fn open_path(path: &Path) -> Result<File, LabError> {
    require(
        path.is_absolute() && path.canonicalize().map_err(storage)? == path,
        "replacement path has an alias",
    )?;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(storage)
}

fn mount_field(path: &Path) -> Result<String, LabError> {
    let raw = path
        .to_str()
        .ok_or_else(|| LabError::Invalid("invalid enrolled mount path".into()))?;
    require(
        path.is_absolute() && !raw.split('/').any(|p| matches!(p, "." | "..")),
        "invalid enrolled mount path",
    )?;
    Ok(raw
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012"))
}

fn check_ext4_mount(
    record: &str,
    filesystem_root: &Path,
    destination: &Path,
) -> Result<(), LabError> {
    let (left, right) = record
        .split_once(" - ")
        .ok_or_else(|| LabError::Storage("invalid mount record".into()))?;
    let mut left = left.split_ascii_whitespace();
    let root = mount_field(filesystem_root)?;
    let dest = mount_field(destination)?;
    require(
        left.nth(3) == Some(root.as_str())
            && left.next() == Some(dest.as_str())
            && left
                .next()
                .is_some_and(|modes| modes.split(',').any(|mode| mode == "rw"))
            && right.split_ascii_whitespace().next() == Some("ext4"),
        "recovery requires the exact writable ext4 mount and enrolled subtree",
    )
}

struct EnrolledMount {
    directory: File,
    device: u64,
    id: u64,
}

impl EnrolledMount {
    fn acquire(enrollment: &PausedDiskEnrollment) -> Result<Self, LabError> {
        Self::from_source(
            &enrollment.machine_id, &enrollment.ebs_serial, &enrollment.mount, &enrollment.filesystem_root,
        )
    }

    fn from_source(
        machine_id: &str, ebs_serial: &str, path: &Path, filesystem_root: &Path,
    ) -> Result<Self, LabError> {
        require(
            hexadecimal(machine_id, 32)
                && ebs_serial
                    .strip_prefix("vol")
                    .is_some_and(|serial| hexadecimal(serial, 17)),
            "invalid recovery machine or volume identity",
        )?;
        let machine = fs::read_to_string("/etc/machine-id").map_err(storage)?;
        require(
            machine.trim_end() == machine_id,
            "recovery machine differs",
        )?;
        let disk = fs::metadata(format!(
            "/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_{}",
            ebs_serial
        ))
        .map_err(storage)?;
        let directory = open_path(path)?;
        let metadata = directory.metadata().map_err(storage)?;
        require(
            disk.file_type().is_block_device()
                && metadata.is_dir()
                && disk.rdev() == metadata.dev(),
            "selected mount is not the enrolled disk",
        )?;
        let id = mount_id(&directory)?;
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").map_err(storage)?;
        let line = mountinfo
            .lines()
            .find(|line| {
                line.split_ascii_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                    == Some(id)
            })
            .ok_or_else(|| LabError::Storage("replacement mount disappeared".into()))?;
        check_ext4_mount(line, filesystem_root, path)?;
        Ok(Self {
            directory,
            device: metadata.dev(),
            id,
        })
    }

    fn check(&self, path: &Path) -> Result<fs::Metadata, LabError> {
        let file = open_path(path)?;
        let metadata = file.metadata().map_err(storage)?;
        require(
            metadata.dev() == self.device
                && mount_id(&file)? == self.id
                && mount_id(&self.directory)? == self.id,
            "object is outside the enrolled mount",
        )?;
        Ok(metadata)
    }

    fn publication_root(
        &self,
        path: &Path,
        historical: RootIdentity,
        enrollment: &PausedDiskEnrollment,
    ) -> Result<RootIdentity, LabError> {
        let metadata = self.check(path)?;
        self.check(&path.join(".sagrada-publication-allowance-v2"))?;
        require(
            metadata.is_dir()
                && metadata.uid() == enrollment.owner_uid
                && metadata.gid() == enrollment.owner_gid
                && metadata.ino() == historical.inode
                && historical.device == enrollment.source_database.device,
            "cloned storage root differs",
        )?;
        Ok(RootIdentity::from(&metadata))
    }
}

/// Read the original journals at a paused CPU close. The administrative caller
/// binds this head to the independently verified, six-step GPU snapshot.
pub fn inspect_olmo_cpu_storage_cut(
    e: &PausedDiskEnrollment,
    stopped: &ForwardDiskCheckpoint,
) -> Result<canonical_storage::stopped_checkpoint::StorageCut, LabError> {
    require((1401..=1408).contains(&stopped.tip.sequence), "incorrect original CPU handoff")?;
    inspect_stopped_storage(e, stopped, CPU_WINDOW_CLOSE)
}

/// Observe the three protected journals at the exact independently collected verification receipt.
pub fn inspect_olmo_bound_workspace_storage_cut(
    e: &PausedDiskEnrollment,
    stopped: &ForwardDiskCheckpoint,
    release: &lab_core::olmo_setup::bound_workspace::Release,
) -> Result<canonical_storage::stopped_checkpoint::StorageCut, LabError> {
    use lab_core::olmo_setup::bound_workspace as bound;
    release.validate_production()?;
    require(release.generation == stopped.tip.generation
        && gpu_activation::workspace_capture_sequence(release, stopped.tip.sequence),
        "stopped bound-workspace capture outside its two-worker sequence")?;
    inspect_stopped_storage(e, stopped, &bound::id(&release.sha256()?, "verify", "observed"))
}

fn inspect_stopped_storage(
    e: &PausedDiskEnrollment,
    stopped: &ForwardDiskCheckpoint,
    selected_receipt: &str,
) -> Result<canonical_storage::stopped_checkpoint::StorageCut, LabError> {
    let path = &e.database;
    require(
        e.cut.sequence == 1400
            && e.cut.head == cpu::CLOSED
            && stopped.tip.generation == e.cut.generation,
        "incorrect OLMo storage handoff origin or close",
    )?;
    let mount = EnrolledMount::acquire(e)?;
    let check_db = || {
        let db = mount.check(path)?;
        require(
            path.starts_with(&e.mount)
                && db.is_file()
                && db.nlink() == 1
                && db.ino() == e.source_database.inode
                && db.uid() == e.owner_uid
                && db.gid() == e.owner_gid
                && db.mode() & 0o7777 == 0o600,
            "incorrect handoff database identity",
        )
    };
    check_db()?;
    mount.check(&lock_path(path))?;
    for root in [
        artifact_path(path),
        provider_private_path(path),
        private_archive_path(path),
    ] {
        let dir = mount.check(&root)?;
        require(
            dir.is_dir() && dir.uid() == e.owner_uid && dir.gid() == e.owner_gid,
            "incorrect handoff storage root custody",
        )?;
        mount.check(&root.join(".sagrada-publication-allowance-v2"))?;
    }
    canonical_storage::stopped_checkpoint::observe_with_roots(
        path,
        &stopped.tip,
        &stopped.database_sha256,
        &e.journals,
        selected_receipt,
        |requested| {
            require(requested == path, "different stopped database")?;
            open_physical_roots(e, &mount)
        },
        |plan| {
            check_db()?;
            mount.publication_root(&artifact_path(path), plan.artifacts.identity, e)?;
            mount.publication_root(
                &provider_private_path(path),
                plan.provider_private.identity,
                e,
            )?;
            mount.publication_root(&private_archive_path(path), plan.legacy_private.identity, e)?;
            Ok(())
        },
    )
}

enum SetupHistory {
    Original,
    Diagnostic,
    Corrected(Box<lab_core::olmo_setup::volume_markers::Release>),
    MarkerObservation(Box<marker_observation::Releases>),
    BoundWorkspace(Box<marker_observation::Releases>, Box<lab_core::olmo_setup::bound_workspace::Release>),
    PublicWorkspace(Box<lab_core::olmo_setup::volume_markers::Release>, Box<lab_core::olmo_setup::paired_volume::Release>, Box<lab_core::olmo_setup::public_workspace::Release>),
    Paired(Box<lab_core::olmo_setup::volume_markers::Release>,Box<lab_core::olmo_setup::paired_volume::Release>),
}

pub(super) struct RecoveredStoreFiles {
    enrollment: PausedDiskEnrollment,
    forward: Option<ForwardDiskCheckpoint>,
    gpu: Option<(
        GpuActivationEnrollment,
        GpuStorageCheckpoint,
    )>,
    campaign: Option<GpuCampaignGate>,
    setup_history: SetupHistory,
    mount: EnrolledMount,
}

impl RecoveredStoreFiles {
    /// Called under the exclusive writer lock, before SQLite can recover or
    /// checkpoint anything. A crash with leftover sidecars goes to explicit
    /// inspection. Both profiles enroll only a cleanly stopped DB.
    pub(super) fn verify_stopped_database(&self, path: &Path) -> Result<(), LabError> {
        sealed_restore::absent_sidecars(path)?;
        let hash = self
            .forward
            .as_ref()
            .map_or(&self.enrollment.database_sha256, |pin| &pin.database_sha256);
        let metadata = sealed_restore::verify_database_bytes(path, hash)?;
        let current = self.mount.check(path)?;
        require(
            metadata.dev() == self.mount.device
                && metadata.ino() == self.enrollment.source_database.inode
                && current.dev() == metadata.dev()
                && current.ino() == metadata.ino(),
            "database changed before recovery lock acquisition",
        )
    }

    pub(super) fn open(
        &self,
        path: &Path,
        connection: &Connection,
        generation: &str,
    ) -> Result<
        (
            ArtifactStore,
            ArtifactStore,
            ArchiveStore,
            Option<database_capacity::Guard>,
        ),
        LabError,
    > {
        let e = &self.enrollment;
        let tip = read_info(connection)?;
        require(path == e.database, "recovery database path differs")?;
        if let Some(checkpoint) = &self.forward {
            require(
                checkpoint.tip == tip,
                "CPU recovery ledger differs from latest enrolled tip",
            )?;
            if let Some((gpu, _)) = &self.gpu {
                if self.campaign.is_none() {
                    gpu.check_history(connection, &e.cut, &tip)?;
                }
            } else {
                match &self.setup_history {
                    SetupHistory::MarkerObservation(releases) => releases.check_suffix(connection, &e.cut, &tip)?,
                    SetupHistory::BoundWorkspace(previous, release) =>
                        bound_workspace::check_suffix(connection, &e.cut, &tip, previous, release)?,
                    SetupHistory::PublicWorkspace(old,pair,release) => public_workspace::check_suffix(connection,&e.cut,&tip,old,pair,release)?,
                    SetupHistory::Paired(previous,release) => paired_volume::check_suffix(connection, &e.cut, &tip, previous, release)?,
                    SetupHistory::Original => check_cpu_suffix(connection, &e.cut, &tip)?,
                    SetupHistory::Diagnostic => mount_layout::check_suffix(connection, &e.cut, &tip)?,
                    SetupHistory::Corrected(release) => {
                        corrected_storage::check_suffix(connection, &e.cut, &tip, release)?
                    }
                }
            }
        } else {
            require(tip == e.cut, "recovery ledger cut differs")?;
        }
        if tip == e.cut {
            require(
                read_entity(connection, "lab:control")?
                    .is_some_and(|row| row.kind == "lab" && row.data == json!({"paused":true})),
                "recovery origin requires paused admission",
            )?;
        }
        let mut control_directory = path.as_os_str().to_owned();
        control_directory.push(".database-capacity-v1");
        self.mount
            .check(&PathBuf::from(control_directory).join("profile.json"))?;
        let guard = database_capacity::Guard::open_relocated(
            path,
            connection,
            generation,
            &database_capacity::DatabaseRelocation {
                original_control_sha256: &e.capacity_control_sha256,
                source: e.source_database,
                destination: RootIdentity {
                    device: self.mount.device,
                    inode: e.source_database.inode,
                },
                uid: e.owner_uid,
                gid: e.owner_gid,
            },
        )?;
        let (artifacts, private, archives) = open_physical_roots(e, &self.mount)?;
        if let Some((gpu, latest)) = &self.gpu {
            if let Some(proof) = &latest.name_recovery {
                proof.check_revoke(gpu, connection, &tip)?;
                proof.check_roots(&gpu.handoff, &e.journals, &latest.pins, &artifacts, &private, &archives)?;
            } else {
                gpu.check_storage(&e.journals, &latest.pins, &artifacts, &private, &archives)?;
            }
            if let Some(campaign) = &self.campaign {
                campaign.check_history(gpu, connection, &artifacts, &private, &archives, &e.cut, &tip)?;
            }
        } else {
            canonical_storage::SealedStorage::verify(
                &e.journals,
                &artifacts,
                &private,
                &archives,
                generation,
            )?;
        }
        Ok((artifacts, private, archives, Some(guard)))
    }
}

/// Resolve all three original journal roots on an enrolled mounted clone. A
/// stopped administrator separately holds the database writer lock and pins its
/// full bytes before using these handles to verify or prepare a storage epoch.
pub(crate) fn archive_name_recovery_roots(e: &PausedDiskEnrollment)
    -> Result<(ArtifactStore, ArtifactStore, ArchiveStore), LabError>
{
    let mount = EnrolledMount::acquire(e)?;
    let db = mount.check(&e.database)?;
    require(e.database.starts_with(&e.mount) && db.is_file() && db.nlink() == 1
        && db.dev() == mount.device && db.ino() == e.source_database.inode
        && db.uid() == e.owner_uid && db.gid() == e.owner_gid && db.mode() & 0o7777 == 0o600,
        "stopped archive recovery database identity or custody differs")?;
    open_physical_roots(e, &mount)
}

fn open_physical_roots(
    e: &PausedDiskEnrollment, mount: &EnrolledMount,
) -> Result<(ArtifactStore, ArtifactStore, ArchiveStore), LabError> {
    let path = &e.database;
    let a = artifact_path(path);
    let p = provider_private_path(path);
    let l = private_archive_path(path);
    let raw_archives = ArchiveStore::open(&l).map_err(storage)?;
    let plan = canonical_storage::load_current_plan(
        &raw_archives,
        &e.journals.canonical_plan_sha256,
        &e.cut.generation,
    )?;
    let public_id = mount
        .publication_root(&a, plan.artifacts.identity, e)?;
    let private_id = mount
        .publication_root(&p, plan.provider_private.identity, e)?;
    let archive_id = mount
        .publication_root(&l, plan.legacy_private.identity, e)?;
    // Device numbers can be reassigned at boot. EBS enrollment still
    // applies if Linux happens to assign the original number to this disk.
    Ok(if mount.device == e.source_database.device {
            (
                ArtifactStore::open(&a).map_err(storage)?,
                ArtifactStore::open(&p).map_err(storage)?,
                raw_archives,
            )
        } else {
            (
                ArtifactStore::open_enrolled_clone(&a, public_id, plan.artifacts.identity)
                    .map_err(storage)?,
                ArtifactStore::open_enrolled_clone(&p, private_id, plan.provider_private.identity)
                    .map_err(storage)?,
                ArchiveStore::open_enrolled_clone(&l, archive_id, plan.legacy_private.identity)
                    .map_err(storage)?,
            )
        })
}

fn check_cpu_suffix(
    connection: &Connection,
    origin: &StoreInfo,
    tip: &StoreInfo,
) -> Result<(), LabError> {
    // OPEN, CLOSE and up to one consumption, observation and uncertainty
    // record for each of the two fixed steps. Duplicate IDs have one receipt.
    let count = tip
        .sequence
        .checked_sub(origin.sequence)
        .filter(|n| *n <= 8);
    require(
        count.is_some()
            && tip.generation == origin.generation
            && tip.schema_version == origin.schema_version,
        "CPU recovery tip is outside the enrolled history",
    )?;
    let (origin_raw, head): (String, String) = connection
        .query_row(
            "SELECT event_json,head FROM events WHERE sequence=?1",
            [integer(origin.sequence)?],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(storage)?;
    let anchor: Event = serde_json::from_str(&origin_raw).map_err(storage)?;
    require(
        head == origin.head
            && event_hash(origin_raw.as_bytes()) == origin.head
            && anchor.command.command_type == "lab.pause"
            && anchor.command.payload == json!({"paused":true})
            && anchor.outcome["entity_key"] == "lab:control",
        "CPU recovery origin receipt differs",
    )?;
    let version = anchor.outcome["version"]
        .as_u64()
        .ok_or_else(|| storage("invalid paused origin version"))?;
    let mut stmt = connection
        .prepare(
            "SELECT event_json FROM events WHERE sequence>?1 AND sequence<=?2 ORDER BY sequence",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([integer(origin.sequence)?, integer(tip.sequence)?], |r| {
            r.get::<_, String>(0)
        })
        .map_err(storage)?;
    let mut seen = 0u64;
    for row in rows {
        let event: Event = serde_json::from_str(&row.map_err(storage)?).map_err(storage)?;
        require(
            seen != 0 || event.command.command_id == cpu::OPEN,
            "first CPU recovery event must open its exact window",
        )?;
        cpu_command_at(&event.command, &origin.head, version)?;
        seen += 1;
    }
    // The regular Store verifier independently replays every event, checks
    // every receipt/projection, and reopens the original import evidence.
    require(Some(seen) == count, "CPU recovery event count differs")
}

impl Store {
    /// Only the paused recovery query service uses this opener. It does not take
    /// over the source's external senders. Current physical custody, event
    /// replay and both capacity guards are enforced before serving a request.
    pub fn open_paused_disk_clone(
        enrollment: PausedDiskEnrollment,
    ) -> Result<PausedCutQueries, LabError> {
        let mount = EnrolledMount::acquire(&enrollment)?;
        PausedCutQueries::from_paused_store(Self::open_clone_on_mount(enrollment, mount, None)?)
    }

    /// Open one externally selected stopped checkpoint of the corrected OLMo
    /// CPU owner. The caller must expose only its scoped command/query service.
    /// The source fence, latest checkpoint and authority are administrative inputs.
    pub fn open_olmo_cpu_disk_clone(
        origin: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
    ) -> Result<Self, LabError> {
        require(
            origin.cut.sequence == 1400 && origin.cut.head == cpu::CLOSED,
            "incorrect OLMo setup recovery origin",
        )?;
        let mount = EnrolledMount::acquire(&origin)?;
        Self::open_clone_on_mount(origin, mount, Some(checkpoint))
    }

    fn open_clone_on_mount(
        enrollment: PausedDiskEnrollment,
        mount: EnrolledMount,
        forward: Option<ForwardDiskCheckpoint>,
    ) -> Result<Self, LabError> {
        Self::open_replacement_on_mount(enrollment, mount, forward, None)
    }

    fn open_replacement_on_mount(
        enrollment: PausedDiskEnrollment,
        mount: EnrolledMount,
        forward: Option<ForwardDiskCheckpoint>,
        gpu: Option<(
            GpuActivationEnrollment,
            GpuStorageCheckpoint,
        )>,
    ) -> Result<Self, LabError> {
        Self::open_gpu_on_mount(enrollment, mount, forward, gpu, None)
    }

    fn open_gpu_on_mount(
        enrollment: PausedDiskEnrollment,
        mount: EnrolledMount,
        forward: Option<ForwardDiskCheckpoint>,
        gpu: Option<(GpuActivationEnrollment, GpuStorageCheckpoint)>,
        campaign: Option<GpuCampaignGate>,
    ) -> Result<Self, LabError> {
        Self::open_profile_on_mount(enrollment, mount, forward, gpu, campaign, SetupHistory::Original)
    }
    fn open_profile_on_mount(
        enrollment: PausedDiskEnrollment,
        mount: EnrolledMount,
        forward: Option<ForwardDiskCheckpoint>,
        gpu: Option<(GpuActivationEnrollment, GpuStorageCheckpoint)>,
        campaign: Option<GpuCampaignGate>,
        setup_history: SetupHistory,
    ) -> Result<Self, LabError> {
        let path = enrollment.database.clone();
        let generation = enrollment.cut.generation.clone();
        for pin in [
            &enrollment.cut.head,
            &enrollment.database_sha256,
            &enrollment.capacity_control_sha256,
            &enrollment.journals.canonical_plan_sha256,
            &enrollment.journals.artifacts_journal_sha256,
            &enrollment.journals.provider_journal_sha256,
            &enrollment.journals.archive_journal_sha256,
        ] {
            lab_core::validate_digest(pin)?;
        }
        if let Some(checkpoint) = &forward {
            lab_core::validate_digest(&checkpoint.database_sha256)?;
            lab_core::validate_digest(&checkpoint.tip.head)?;
            require(
                checkpoint.tip.sequence != enrollment.cut.sequence
                    || (checkpoint.tip == enrollment.cut
                        && checkpoint.database_sha256 == enrollment.database_sha256),
                "initial CPU opening differs from the original exact database",
            )?;
        }
        let db = mount.check(&path)?;
        require(
            path.starts_with(&enrollment.mount)
                && db.is_file()
                && db.nlink() == 1
                && db.ino() == enrollment.source_database.inode
                && db.uid() == enrollment.owner_uid
                && db.gid() == enrollment.owner_gid
                && db.mode() & 0o7777 == 0o600,
            "recovery database identity or custody differs",
        )?;
        let anchor = gpu.as_ref().map(|_| mount.observe_store(&enrollment)).transpose()?;
        let fence_origin = gpu.as_ref().map(|_| enrollment.clone());
        let gate = gpu.as_ref().filter(|_| campaign.is_none()).map(|(scope, _)| scope.clone());
        // Retain the exact plan pair checked by PreparationNameRecovery::check_roots
        // during open_existing. Only the private GPU activation owner installs policy.
        let policy_storage_epoch = gpu.as_ref().filter(|_| campaign.is_none())
            .and_then(|(_, checkpoint)| checkpoint.name_recovery.as_ref())
            .map(|proof| (proof.bootstrap.previous_plan_sha256.clone(), proof.bootstrap.successor_plan_sha256.clone()));
        let mut store = Self::open_existing(
            &path,
            &generation,
            Some(RecoveredStoreFiles {
                enrollment,
                forward,
                gpu,
                campaign: campaign.clone(),
                setup_history,
                mount,
            }),
        )?;
        store.canonical_storage_status()?;
        store.gpu_activation_gate = gate;
        store.gpu_policy_storage_epoch = policy_storage_epoch;
        store.gpu_campaign_gate = campaign;
        store.gpu_fence_origin = fence_origin;
        if let Some(anchor) = anchor {
            store.check_open_publication_roots(&anchor)?;
            anchor.verify_archived_roots(&store.private_archives)?;
            store.gpu_store_anchor = Some(anchor);
        }
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn paused_clone_matches_only_the_enrolled_writable_subtree() {
        let row = r"455 32 259:10 /authority/state /run/lab\040state rw,nosuid,nodev - ext4 /dev/nvme2n1 rw";
        let dest = Path::new("/run/lab state");
        let root = Path::new("/authority/state");
        check_ext4_mount(row, root, dest).unwrap();
        assert!(check_ext4_mount(row, Path::new("/"), dest).is_err());
        assert!(check_ext4_mount(row, Path::new("/authority/../authority/state"), dest).is_err());
        assert!(check_ext4_mount(row, root, Path::new("/run/other")).is_err());
        assert!(check_ext4_mount(&row.replace("rw,nosuid", "ro,nosuid"), root, dest).is_err());
        assert!(check_ext4_mount(&row.replace(" - ext4", " - tmpfs"), root, dest).is_err());
    }

    fn duplicate_tree(original: &Path, target: &Path) {
        let metadata = fs::symlink_metadata(original).unwrap();
        if metadata.is_file() {
            fs::copy(original, target).unwrap();
        } else {
            assert!(metadata.is_dir());
            if !target.exists() {
                fs::create_dir(target).unwrap();
            }
            for entry in fs::read_dir(original).unwrap() {
                let entry = entry.unwrap();
                duplicate_tree(&entry.path(), &target.join(entry.file_name()));
            }
            fs::set_permissions(target, metadata.permissions()).unwrap();
        }
    }

    fn evidence(path: PathBuf) -> String {
        sagrada_lab::sha256(&fs::read(path).unwrap())
    }

    #[test]
    fn cpu_command_scope_is_closed() {
        let open = Envelope {
            schema_version: 2,
            command_id: cpu::OPEN.into(),
            command_type: "lab.pause".into(),
            preconditions: [("lab:control".into(), cpu::OPEN_CONTROL_VERSION - 1)].into(),
            expected_head: Some(cpu::CLOSED.into()),
            payload: json!({"paused":false}),
        };
        validate_olmo_cpu_command(&open).unwrap();
        let mut bad = open.clone();
        bad.expected_head = Some("1".repeat(64));
        assert!(validate_olmo_cpu_command(&bad).is_err());
        let mut close = open.clone();
        close.command_id = CPU_WINDOW_CLOSE.into();
        close.payload = json!({"paused":true});
        close
            .preconditions
            .insert("lab:control".into(), cpu::OPEN_CONTROL_VERSION);
        validate_olmo_cpu_command(&close).unwrap();
        let command = Envelope {
            schema_version: 2,
            command_id: "olmo-setup-root-prepare-01".into(),
            command_type: cpu::CONSUME.into(),
            preconditions: ["lab:control", "budget:legacy", lab_core::olmo_setup::KEY]
                .map(|k| (k.to_owned(), 1))
                .into(),
            expected_head: Some("1".repeat(64)),
            payload: json!({"step":"prepare","selection_sha256":"f".repeat(64)}),
        };
        validate_olmo_cpu_command(&command).unwrap();
        for bad in [
            Envelope {
                command_id: "another-execution".into(),
                ..command.clone()
            },
            Envelope {
                expected_head: None,
                ..command.clone()
            },
            Envelope {
                preconditions: open.preconditions.clone(),
                ..command.clone()
            },
            Envelope {
                preconditions: [
                    ("lab:control".into(), 0),
                    ("budget:legacy".into(), 1),
                    (lab_core::olmo_setup::KEY.into(), 1),
                ]
                .into(),
                ..command.clone()
            },
            Envelope {
                payload: json!({"step":"seed_assets","selection_sha256":"f".repeat(64)}),
                ..command.clone()
            },
            Envelope {
                command_id: "olmo-setup-root-prepare-uncertain-01".into(),
                command_type: cpu::NOTE.into(),
                payload: json!({"step":"prepare","consumption_command_id":"olmo-setup-root-prepare-01","reason":"worker_failure"}),
                ..command.clone()
            },
            Envelope {
                command_id: "olmo-setup-root-prepare-observed-01".into(),
                command_type: cpu::OBSERVE.into(),
                payload: json!({"step":"prepare","consumption_command_id":"olmo-setup-root-prepare-01",
                    "original":{"consumption_command_id":"olmo-setup-root-prepare-01","consumption_head":"f".repeat(64)}}),
                ..command.clone()
            },
            Envelope {
                command_id: "unselected-pause".into(),
                ..open
            },
        ] {
            assert!(validate_olmo_cpu_command(&bad).is_err());
        }
    }

    #[test]
    #[ignore = "requires two fresh independent Linux tmpfs mounts at /clone-src and /clone-dst"]
    fn paused_clone_restarts_with_unchanged_ledger_guards_and_readable_receipt() {
        generated_clone(false)
    }

    #[test]
    #[ignore = "requires its own fresh independent tmpfs mounts at /clone-src and /clone-dst"]
    fn gpu_activation_storage_opens_at_cpu_close_and_reopens_after_a_private_charge() {
        generated_clone(true)
    }

    fn generated_clone(gpu_case: bool) {
        let src = Path::new("/clone-src");
        let dst = Path::new("/clone-dst");
        let src_dir = tempfile::tempdir_in(src).unwrap();
        let dst_dir = tempfile::tempdir_in(dst).unwrap();
        let a = src_dir.path().join("lab.db");
        let b = dst_dir.path().join("lab.db");
        let mut store = Store::create(&a, "generated-disk-recovery").unwrap();
        drop(Store::create(&b, "generated-disk-recovery").unwrap());
        let original = fs::metadata(&a).unwrap();
        let copied = fs::metadata(&b).unwrap();
        assert_ne!(original.dev(), copied.dev());
        for path in [
            |p: &Path| p.to_owned(),
            artifact_path,
            provider_private_path,
            private_archive_path,
        ] {
            assert_eq!(
                fs::metadata(path(&a)).unwrap().ino(),
                fs::metadata(path(&b)).unwrap().ino()
            );
        }
        let command = Envelope {
            schema_version: 2,
            command_id: "paused".into(),
            command_type: "lab.pause".into(),
            preconditions: [("lab:control".to_string(), 0)].into(),
            expected_head: None,
            payload: json!({"paused":true}),
        };
        let receipt = store.execute(&command).unwrap();
        let cut = store.info().unwrap();
        let capacities = database_capacity::Profile {
            schema_version: 1,
            profile: database_capacity::PROFILE.into(),
            authority_generation: cut.generation.clone(),
            expected_head: cut.head.clone(),
            page_size: u64::try_from(
                store
                    .connection
                    .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
            )
            .unwrap(),
            ordinary_max_pages: 2048,
            hard_max_pages: 4096,
        };
        let cap = store.install_database_capacity(&capacities).unwrap();
        let plan = canonical_storage::tests::plan(&store);
        let guards = store
            .install_canonical_storage_guards_v1(&cut, &plan)
            .unwrap();
        let marker = ".sagrada-publication-allowance-v2";
        let published = store.artifacts.put(b"retained fixture evidence").unwrap();
        drop(store);
        duplicate_tree(src_dir.path(), dst_dir.path());
        let db_hash = evidence(a.clone());
        let make = || PausedDiskEnrollment {
            cut: cut.clone(),
            machine_id: "fixture".into(),
            ebs_serial: "fixture".into(),
            mount: dst.into(),
            filesystem_root: "/".into(),
            database: b.clone(),
            source_database: RootIdentity::from(&original),
            owner_uid: original.uid(),
            owner_gid: original.gid(),
            database_sha256: db_hash.clone(),
            capacity_control_sha256: cap.profile_sha256.clone(),
            journals: canonical_storage::SealedStoragePins {
                canonical_plan_sha256: guards.plan_sha256.clone(),
                artifacts_journal_sha256: evidence(artifact_path(&a).join(marker)),
                provider_journal_sha256: evidence(provider_private_path(&a).join(marker)),
                archive_journal_sha256: evidence(private_archive_path(&a).join(marker)),
            },
        };
        let open_at = |e, checkpoint| {
            let directory = open_path(dst).unwrap();
            let mount = EnrolledMount {
                id: mount_id(&directory).unwrap(),
                device: copied.dev(),
                directory,
            };
            Store::open_clone_on_mount(e, mount, checkpoint)
        };
        let open = |e| open_at(e, None);
        assert!(Store::open(&b, &cut.generation).is_err());
        let mut invalid = make();
        invalid.journals.artifacts_journal_sha256 = "a".repeat(64);
        assert!(open(invalid).is_err());
        for _ in 0..2 {
            let store = open(make()).unwrap();
            assert_eq!(store.info().unwrap(), cut);
            assert_eq!(store.receipt("paused").unwrap(), Some(receipt.clone()));
            assert_eq!(
                store
                    .database_capacity_status()
                    .unwrap()
                    .unwrap()
                    .profile_sha256,
                cap.profile_sha256
            );
            assert_eq!(
                store.canonical_storage_status().unwrap().plan_sha256,
                guards.plan_sha256
            );
            assert_eq!(
                store.artifacts.read(&published.sha256).unwrap(),
                b"retained fixture evidence"
            );
            assert!(open(make()).is_err());
            let mut queries = PausedCutQueries::from_paused_store(store).unwrap();
            assert_eq!(queries.olmo_setup_progress().unwrap()["head"], cut.head);
            assert!(queries
                .0
                .connection
                .execute("UPDATE store_meta SET sequence=0", [])
                .is_err());
            assert_eq!(queries.info().unwrap(), cut);
        }
        let wal = append_suffix_for_fixture(&b, "-wal");
        fs::write(&wal, b"unreconciled").unwrap();
        assert!(open(make()).is_err());
        assert_eq!(fs::read(&wal).unwrap(), b"unreconciled");
        assert_eq!(evidence(a.clone()), db_hash);
        assert_eq!(evidence(b.clone()), db_hash);
        fs::remove_file(wal).unwrap();

        // Use the same immutable enrollments and an independently prepared
        // current stopped-checkpoint pin for this generated working clone.
        let checkpoint = |tip| ForwardDiskCheckpoint {
            tip,
            database_sha256: evidence(b.clone()),
        };
        let initial = checkpoint(cut.clone());
        let mut writer = open_at(make(), Some(initial.clone())).unwrap();
        let opening = Envelope {
            schema_version: 2,
            command_id: cpu::OPEN.into(),
            command_type: "lab.pause".into(),
            preconditions: [("lab:control".into(), 1)].into(),
            expected_head: Some(cut.head.clone()),
            payload: json!({"paused":false}),
        };
        let opened = writer.execute(&opening).unwrap();
        let next = writer.info().unwrap();
        drop(writer);
        assert!(open_at(make(), Some(initial.clone())).is_err()); // stale DB seal
        assert!(open(make()).is_err()); // paused reader still requires exact original bytes
        let next_checkpoint = checkpoint(next.clone());
        let mut different_tip = next_checkpoint.clone();
        different_tip.tip.head = "9".repeat(64);
        assert!(open_at(make(), Some(different_tip)).is_err());
        let mut different_origin = make();
        different_origin.cut.head = "9".repeat(64);
        assert!(open_at(different_origin, Some(next_checkpoint.clone())).is_err());
        let mut different_journal = make();
        different_journal.journals.archive_journal_sha256 = "a".repeat(64);
        assert!(open_at(different_journal, Some(next_checkpoint.clone())).is_err());
        let mut writer = open_at(make(), Some(next_checkpoint)).unwrap();
        assert_eq!(
            writer.receipt(&opening.command_id).unwrap(),
            Some(opened.clone())
        );
        assert_eq!(writer.execute(&opening).unwrap(), opened);
        assert_eq!(writer.info().unwrap(), next); // retry produced no second event
        let close = Envelope {
            schema_version: 2,
            command_id: CPU_WINDOW_CLOSE.into(),
            command_type: "lab.pause".into(),
            preconditions: [("lab:control".into(), 2)].into(),
            expected_head: Some(next.head.clone()),
            payload: json!({"paused":true}),
        };
        writer.execute(&close).unwrap();
        let closed = writer.info().unwrap();
        drop(writer);
        if gpu_case {
            use canonical_storage::stopped_checkpoint::{RootCut, StorageCut};
            let e = make();
            let current = open_at(make(), Some(checkpoint(closed.clone()))).unwrap();
            let status = current.canonical_storage_status().unwrap();
            drop(current);
            let root = |pin: &str, s: &lab_artifacts::PartitionedPublicationStatusV2| RootCut {
                journal_sha256: pin.into(),
                publication_attempts: s.publication_attempts,
                preparation_remaining_charge_bytes: s.plan.preparation_growth.maximum_payload_bytes
                    - s.preparation_charged.maximum_payload_bytes,
                preparation_remaining_charge_names: s.plan.preparation_growth.maximum_files
                    - s.preparation_charged.maximum_files,
            };
            let cut = StorageCut {
                schema: "olmo-stopped-publication-storage/1".into(),
                snapshot_sha256: Some("d".repeat(64)),
                sequence: closed.sequence,
                head: closed.head.clone(),
                database_sha256: evidence(b.clone()),
                canonical_plan_sha256: status.plan_sha256,
                artifacts: root(&e.journals.artifacts_journal_sha256, &status.artifacts),
                provider_private: root(
                    &e.journals.provider_journal_sha256,
                    &status.provider_private,
                ),
                legacy_private: root(&e.journals.archive_journal_sha256, &status.legacy_private),
            };
            let gas = gpu_activation::tests::fixture(cut, &closed.generation);
            let open_gpu = |scope: GpuActivationEnrollment, journals: canonical_storage::SealedStoragePins| {
                let directory = open_path(dst).unwrap();
                let mount = EnrolledMount {
                    id: mount_id(&directory).unwrap(),
                    device: copied.dev(),
                    directory,
                };
                Store::open_replacement_on_mount(
                    make(),
                    mount,
                    Some(checkpoint(closed.clone())),
                    Some((scope, journals.into())),
                )
            };
            let mut gpu = open_gpu(gas.clone(), make().journals).unwrap();
            let observed = gpu.gpu_store_anchor.as_ref().unwrap().clone();
            assert_eq!(observed.state.inode, fs::metadata(dst).unwrap().ino());
            assert_eq!(observed.database.inode, copied.ino());
            assert_eq!(observed.source_database, RootIdentity::from(&original));
            assert_ne!(observed.database.device, observed.source_database.device);
            observed.verify_archived_roots(&gpu.private_archives).unwrap();
            let held = open_path(dst).unwrap();
            let physical = EnrolledMount { device: copied.dev(), id: mount_id(&held).unwrap(), directory: held };
            physical.check_anchor(&observed).unwrap();
            let mut other = observed.clone();
            other.state.inode += 1;
            assert!(physical.check_anchor(&other).is_err());
            let mut other = observed.clone();
            other.roots.swap(0, 1);
            assert!(other.verify_archived_roots(&gpu.private_archives).is_err());
            other = observed.clone();
            other.roots[0].inode += 1;
            assert!(physical.check_anchor(&other).is_err());
            assert!(other.verify_archived_roots(&gpu.private_archives).is_err());

            assert!(gpu
                .execute(&Envelope {
                    command_id: "unselected".into(),
                    expected_head: Some(closed.head.clone()),
                    ..opening
                })
                .is_err());
            assert_eq!(gpu.info().unwrap(), closed);
            assert!(gpu.retain_activation_reason(b"unselected reason").is_err());
            let reason = json!({"schema":"olmo-science-activation-reason/1","predecessor":gas.predecessor_activation_sha256,
                "successor":gas.policy_document["activation_sha256"],"setup_close_head":closed.head,"science_scope_sha256":lab_core::olmo_setup::SCOPE,
                "reason":"Activate the five supervised OLMo roles after successful CPU and volume setup."});
            gpu.retain_activation_reason(&canonical_record_bytes(&reason).unwrap())
                .unwrap();
            drop(gpu);
            assert!(open_gpu(gas.clone(), make().journals).is_err());
            let journal = || {
                let mut p = make().journals;
                p.provider_journal_sha256 = evidence(provider_private_path(&b).join(marker));
                p
            };
            let gpu = open_gpu(gas.clone(), journal()).unwrap();
            assert_eq!(gpu.info().unwrap(), closed);
            drop(gpu);
            let mut wrong = gas.clone();
            wrong
                .handoff
                .provider_private
                .preparation_remaining_charge_names += 2;
            assert!(open_gpu(wrong, journal()).is_err());
            let mut wrong = gas;
            wrong.handoff.head = "0".repeat(64);
            assert!(open_gpu(wrong, journal()).is_err());
        } else {
            let mut writer = open_at(make(), Some(checkpoint(closed.clone()))).unwrap();
            let foreign = Envelope {
                command_id: "foreign-unpause".into(),
                expected_head: Some(closed.head.clone()),
                preconditions: [("lab:control".into(), 3)].into(),
                ..opening
            };
            writer.execute(&foreign).unwrap(); // emulate a wrongly admitted, otherwise valid command
            let wrong = writer.info().unwrap();
            drop(writer);
            assert!(open_at(make(), Some(checkpoint(wrong))).is_err());
        }
        assert_eq!(evidence(a.clone()), db_hash); // immutable source file untouched
                                                  // Restore write permission on disposable directories for cleanup.
        for dir in [&a, &b] {
            fs::set_permissions(
                format!("{}.database-capacity-v1", dir.display()),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
    }

    fn append_suffix_for_fixture(path: &Path, suffix: &str) -> PathBuf {
        let mut value = path.as_os_str().to_owned();
        value.push(suffix);
        value.into()
    }
}
