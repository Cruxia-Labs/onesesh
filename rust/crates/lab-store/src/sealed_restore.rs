//! Inert verification of a materialized, offline SQLite backup.

use super::*;
use std::fmt::Write as _;
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt, fs::OpenOptionsExt};

pub(super) fn absent_sidecars(path: &Path) -> Result<(), LabError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        match fs::symlink_metadata(name) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(storage("sealed restore still has SQLite sidecars")),
            Err(error) => return Err(storage(error)),
        }
    }
    Ok(())
}

pub(super) fn immutable_uri(path: &Path) -> String {
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(&mut uri, "%{byte:02X}").expect("writing to String is infallible");
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    uri
}

fn stable_stamp(metadata: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

pub(super) fn verify_database_bytes(path: &Path, expected_sha256: &str) -> Result<fs::Metadata, LabError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(storage)?;
    let before = file.metadata().map_err(storage)?;
    if !before.is_file() || before.nlink() != 1 {
        return Err(storage(
            "sealed restore requires a single regular database file",
        ));
    }
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut reading = (&mut file).take(before.len());
    loop {
        let count = reading.read(&mut buffer).map_err(storage)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    if reading.limit() != 0
        || stable_stamp(&file.metadata().map_err(storage)?) != stable_stamp(&before)
        || format!("{:x}", digest.finalize()) != expected_sha256
    {
        return Err(storage("sealed restore database bytes differ"));
    }
    Ok(before)
}

fn refusal(stage: &'static str, sequence: Option<u64>) -> LabError {
    LabError::Invalid(match sequence {
        Some(sequence) => format!("sealed_restore_refused stage={stage} event={sequence}"),
        None => format!("sealed_restore_refused stage={stage}"),
    })
}

impl Store {
    /// Fully replay a sealed disposable backup and verify its artifact roots.
    /// The caller supplies a trusted snapshot digest and expected head. Use a
    /// quiescent copy in an administrator-owned directory, never a live database.
    /// This opens no writer, network service, or recovery admission.
    pub fn verify_sealed_restore(
        path: &Path,
        generation: &str,
        sequence: u64,
        head: &str,
        database_sha256: &str,
    ) -> Result<StoreInfo, LabError> {
        Self::verify_sealed_restore_with_storage(path, generation, sequence, head, database_sha256, None)
    }

    /// Replay historical guard evidence from a verified backup inventory while
    /// keeping the destination inert. Successful verification confers no authority.
    pub fn verify_sealed_restore_with_storage(
        path: &Path,
        generation: &str,
        sequence: u64,
        head: &str,
        database_sha256: &str,
        pins: Option<&canonical_storage::SealedStoragePins>,
    ) -> Result<StoreInfo, LabError> {
        verify_cut(path, generation, sequence, head, database_sha256, pins, None)
            .map(|(info, _)| info)
    }
}

/// Return the same verified storage that the immutable replay used. A selected
/// close must own the tip and leave the lab paused.
pub(super) fn verify_cut(
    path: &Path, generation: &str, sequence: u64, head: &str, database_sha256: &str,
    pins: Option<&canonical_storage::SealedStoragePins>, close: Option<&str>,
) -> Result<(StoreInfo, Option<canonical_storage::SealedStorage>), LabError> {
    verify_cut_with_roots(path, generation, sequence, head, database_sha256, pins, close, ordinary_roots)
}

pub(crate) type PhysicalRoots = (lab_artifacts::ArtifactStore, lab_artifacts::ArtifactStore, lab_artifacts::ArchiveStore);

pub(crate) fn ordinary_roots(path: &Path) -> Result<PhysicalRoots, LabError> {
    let artifacts = lab_artifacts::ArtifactStore::open(&artifact_path(path))
        .map_err(|_| refusal("artifact_root", None))?;
    let private = lab_artifacts::ArtifactStore::open(&provider_private_path(path))
        .map_err(|_| refusal("provider_private_root", None))?;
    let archives = lab_artifacts::ArchiveStore::open(&private_archive_path(path))
        .map_err(|_| refusal("legacy_private_root", None))?;
    Ok((artifacts, private, archives))
}

pub(crate) fn verify_cut_with_roots(
    path: &Path, generation: &str, sequence: u64, head: &str, database_sha256: &str,
    pins: Option<&canonical_storage::SealedStoragePins>, close: Option<&str>,
    open_roots: impl FnOnce(&Path) -> Result<PhysicalRoots, LabError>,
) -> Result<(StoreInfo, Option<canonical_storage::SealedStorage>), LabError> {
    lab_core::validate_id(generation)?;
    lab_core::validate_digest(head)?;
    lab_core::validate_digest(database_sha256)?;
    let path = resolved_parent(path).map_err(|_| refusal("path", None))?;
    absent_sidecars(&path).map_err(|_| refusal("sqlite_sidecars", None))?;
    let seal = verify_database_bytes(&path, database_sha256)
        .map_err(|_| refusal("database_seal", None))?;
    check_header(&path).map_err(|_| refusal("database_header", None))?;
    let connection = Connection::open_with_flags(
        immutable_uri(&path),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| refusal("sqlite_open", None))?;
    let info = read_info(&connection).map_err(|_| refusal("authority", None))?;
    if info.generation != generation || info.sequence != sequence || info.head != head {
        return Err(refusal("authority", None));
    }
    if let Some(id) = close {
        let receipt = read_receipt(&connection, id)?;
        if receipt.is_none_or(|r| r.head != info.head || r.sequence != info.sequence)
            || read_entity(&connection, "lab:control")?
                .is_none_or(|e| e.kind != "lab" || e.data != json!({"paused": true}))
        {
            return Err(refusal("paused_close", None));
        }
    }
    let (artifacts, private, archives) = open_roots(&path)?;
    let sealed = pins.map(|pins| {
        canonical_storage::SealedStorage::verify(pins, &artifacts, &private, &archives, generation)
    }).transpose().map_err(|_| refusal("publication_journal", None))?;
    let mut last = ("sqlite_integrity", None);
    verify_connection_with_progress(
        &connection,
        &artifacts,
        &private,
        &archives,
        sealed.as_ref(),
        |stage, event| {
            last = (stage, event);
        },
    )
    .map_err(|_| refusal(last.0, last.1))?;
    absent_sidecars(&path).map_err(|_| refusal("sqlite_sidecars", None))?;
    if stable_stamp(
        &fs::symlink_metadata(&path).map_err(|_| refusal("database_stability", None))?,
    ) != stable_stamp(&seal)
    {
        return Err(refusal("database_stability", None));
    }
    Ok((info, sealed))
}
