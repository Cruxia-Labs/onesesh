//! Finite SQLite growth guard, not a physical capacity reservation.
//!
//! All fresh Store commits must pass this guard; reads and retained commands do
//! not checkpoint or repair. Protected access is selected only by trusted Store
//! code holding the exact typed collection/reconciliation evidence. A page limit
//! alone does not bound WAL. The pinned no-spill, one-transaction-per-reset WAL
//! profile below supplies that separate bound, including FULL-sector padding.
use lab_core::LabError;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const PROFILE: &str = "bounded_sqlite_window_v1";
const SQLITE_VERSION: &str = "3.54.1";
const SQLITE_SOURCE: &str = "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76";
const MAX_CONTROL: usize = 8192;
const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;

fn fail(message: &str) -> LabError { LabError::Invalid(message.into()) }
fn io(error: impl std::fmt::Display) -> LabError { LabError::Storage(error.to_string()) }
fn need(value: bool, message: &str) -> Result<(), LabError> {
    if value { Ok(()) } else { Err(fail(message)) }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema_version: u32,
    pub profile: String,
    pub authority_generation: String,
    pub expected_head: String,
    pub page_size: u64,
    pub ordinary_max_pages: u64,
    pub hard_max_pages: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity { device: u64, inode: u64, uid: u32, gid: u32 }
impl Identity {
    fn of(m: &fs::Metadata) -> Self {
        Self { device: m.dev(), inode: m.ino(), uid: m.uid(), gid: m.gid() }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Installed { schema_version: u32, database: Identity, profile: Profile }

/// The trusted recovery caller binds this one database on the captured block clone.
/// The pin covers the complete original Installed record, including its embedded identity.
#[derive(Clone, Copy)]
pub(crate) struct DatabaseRelocation<'a> {
    pub original_control_sha256: &'a str,
    pub source: lab_artifacts::RootIdentity,
    pub destination: lab_artifacts::RootIdentity,
    pub uid: u32,
    pub gid: u32,
}

impl DatabaseRelocation<'_> {
    fn check(&self, source: &Identity, current: &Identity) -> Result<(), LabError> {
        need(
            source.device == self.source.device && source.inode == self.source.inode
                && current.device == self.destination.device && current.inode == self.destination.inode
                && current.inode == source.inode && current.uid == source.uid && current.gid == source.gid
                && current.uid == self.uid && current.gid == self.gid,
            "SQLite database differs from its enrolled block-clone identity",
        )
    }
}

/// Only trusted Store integration selects Protected. No HTTP field or serialized
/// command can manufacture a protected page entitlement through this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access { Ordinary, Protected }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub maximum_database_bytes: u64,
    pub maximum_wal_bytes: u64,
    pub maximum_shm_bytes: u64,
    pub maximum_sqlite_payload_bytes: u64,
}
impl Profile {
    pub fn limits(&self) -> Result<Limits, LabError> {
        lab_core::validate_id(&self.authority_generation)?;
        lab_core::validate_digest(&self.expected_head)?;
        need(self.schema_version == 1 && self.profile == PROFILE
            && (512..=65536).contains(&self.page_size) && self.page_size.is_power_of_two()
            && self.ordinary_max_pages > 0 && self.ordinary_max_pages < self.hard_max_pages,
            "invalid finite SQLite profile")?;
        let db = self.hard_max_pages.checked_mul(self.page_size)
            .ok_or_else(|| fail("SQLite capacity overflow"))?;
        need(db <= MAX_DATABASE_BYTES, "SQLite profile exceeds bounded-memory size")?;
        // Pinned pager writes a unique dirty-page list at commit; OFF prohibits
        // intermediate spilling. FULL may repeat the final frame until crossing
        // a sector boundary. sqlite3SectorSize clamps sectors to 65536 bytes.
        let frame = self.page_size + 24;
        let wal = 32 + self.hard_max_pages * frame + 65536 + frame;
        let frames = self.hard_max_pages + 65536_u64.div_ceil(frame) + 1;
        // The first WAL-index block has4062 slots, subsequent blocks4096. One
        // extra whole block over ceil(frames/4096) safely covers the first loss.
        let shm = 32768 * (1 + frames.div_ceil(4096));
        Ok(Limits { maximum_database_bytes: db, maximum_wal_bytes: wal,
            maximum_shm_bytes: shm, maximum_sqlite_payload_bytes: db + wal + shm })
    }
}

pub(crate) struct Guard {
    path: PathBuf,
    directory: PathBuf,
    directory_handle: File,
    control: File,
    control_identity: Identity,
    directory_identity: Identity,
    database: File,
    database_identity: Identity,
    raw: Vec<u8>,
    profile: Profile,
    limits: Limits,
}
pub(crate) struct Prepared { profile_sha256: String, access: Access, maximum_pages: u64 }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub profile_sha256: String,
    pub authority_generation: String,
    pub installed_head: String,
    pub page_size: u64,
    pub page_count: u64,
    pub ordinary_max_pages: u64,
    pub hard_max_pages: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
    pub limits: Limits,
    pub physical_capacity_reserved: bool,
}

fn control_directory(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string(); name.push(".database-capacity-v1");
    PathBuf::from(name)
}
fn suffix(path: &Path, name: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string(); value.push(name); PathBuf::from(value)
}
fn canonical_database(path: &Path, connection: &Connection) -> Result<PathBuf, LabError> {
    let parent = fs::canonicalize(path.parent().ok_or_else(|| fail("SQLite parent missing"))?).map_err(io)?;
    let path = parent.join(path.file_name().ok_or_else(|| fail("SQLite name missing"))?);
    let declared = connection.path().ok_or_else(|| fail("SQLite file connection required"))?;
    need(fs::canonicalize(declared).map_err(io)? == path, "SQLite connection path differs")?;
    let parent = fs::symlink_metadata(path.parent().unwrap()).map_err(io)?;
    need(parent.is_dir() && parent.mode() & 0o022 == 0
        && (parent.uid() == 0 || parent.uid() == unsafe { libc::geteuid() }),
        "SQLite parent is not protected")?;
    Ok(path)
}
fn opened(path: &Path, mode: u32) -> Result<File, LabError> {
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path).map_err(io)?;
    let m = file.metadata().map_err(io)?;
    let named = fs::symlink_metadata(path).map_err(io)?;
    need(m.is_file() && named.is_file() && m.nlink() == 1 && m.uid() == unsafe { libc::geteuid() }
        && m.mode() & 0o7777 == mode && Identity::of(&m) == Identity::of(&named),
        "SQLite file custody differs")?;
    Ok(file)
}
fn number(connection: &Connection, pragma: &str) -> Result<u64, LabError> {
    let n: i64 = connection.query_row(pragma, [], |r| r.get(0)).map_err(io)?;
    u64::try_from(n).map_err(io)
}
fn assert_engine(connection: &Connection, page_size: u64) -> Result<(), LabError> {
    let version: String = connection.query_row("SELECT sqlite_version()", [], |r| r.get(0)).map_err(io)?;
    let source: String = connection.query_row("SELECT sqlite_source_id()", [], |r| r.get(0)).map_err(io)?;
    let journal: String = connection.query_row("PRAGMA main.journal_mode", [], |r| r.get(0)).map_err(io)?;
    need(version == SQLITE_VERSION && source == SQLITE_SOURCE && journal == "wal"
        && number(connection, "PRAGMA main.page_size")? == page_size
        && number(connection, "PRAGMA synchronous")? == 2
        && number(connection, "PRAGMA foreign_keys")? == 1,
        "SQLite capacity engine or durable configuration differs")
}
fn set_limit(connection: &Connection, pages: u64) -> Result<(), LabError> {
    need(number(connection, "PRAGMA main.page_count")? <= pages,
        "SQLite class page capacity exhausted")?;
    let actual = number(connection, &format!("PRAGMA main.max_page_count={pages}"))?;
    need(actual == pages, "SQLite did not install exact page ceiling")
}
fn configure(connection: &Connection, profile: &Profile) -> Result<(), LabError> {
    need(connection.is_autocommit(), "SQLite guard requires no active transaction")?;
    assert_engine(connection, profile.page_size)?;
    connection.pragma_update(None, "cache_spill", false).map_err(io)?;
    connection.pragma_update(None, "temp_store", "MEMORY").map_err(io)?;
    connection.pragma_update(None, "wal_autocheckpoint", 0).map_err(io)?;
    connection.pragma_update(None, "journal_size_limit", 0).map_err(io)?;
    set_limit(connection, profile.hard_max_pages)?;
    check_settings(connection, profile)
}
fn check_settings(connection: &Connection, profile: &Profile) -> Result<(), LabError> {
    assert_engine(connection, profile.page_size)?;
    need(number(connection, "PRAGMA cache_spill")? == 0
        && number(connection, "PRAGMA temp_store")? == 2
        && number(connection, "PRAGMA wal_autocheckpoint")? == 0
        && number(connection, "PRAGMA journal_size_limit")? == 0
        && [profile.ordinary_max_pages, profile.hard_max_pages]
            .contains(&number(connection, "PRAGMA main.max_page_count")?),
        "SQLite bounded spill/checkpoint settings changed")
}

impl Guard {
    pub(crate) fn profile(&self) -> &Profile {
        &self.profile
    }

    /// Explicit paused/head-bound installation. No canonical event/head changes.
    /// Failure may leave an incomplete marker, which open refuses; no auto-reset.
    pub(crate) fn install(path: &Path, connection: &Connection, profile: &Profile,
        generation: &str, head: &str, paused: bool) -> Result<Self, LabError>
    {
        let limits = profile.limits()?;
        need(paused && profile.authority_generation == generation && profile.expected_head == head,
            "SQLite guard installation requires exact paused generation/head")?;
        let path = canonical_database(path, connection)?;
        let database = opened(&path, 0o600)?;
        need(number(connection, "PRAGMA main.page_count")? <= profile.ordinary_max_pages,
            "SQLite baseline exceeds ordinary ceiling")?;
        need(database.metadata().map_err(io)?.len() <= limits.maximum_database_bytes,
            "SQLite baseline file exceeds hard capacity")?;
        for (name, limit) in [("-wal", limits.maximum_wal_bytes), ("-shm", limits.maximum_shm_bytes), ("-journal", 0)] {
            match fs::symlink_metadata(suffix(&path, name)) {
                Ok(m) => need(m.is_file() && m.nlink() == 1 && m.uid() == unsafe { libc::geteuid() }
                    && m.mode() & 0o077 == 0 && m.len() <= limit, "SQLite baseline sidecar exceeds custody or capacity")?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(io(e)),
            }
        }
        let directory = control_directory(&path);
        need(!directory.try_exists().map_err(io)?, "SQLite guard already exists")?;
        configure(connection, profile)?;
        let original = Installed { schema_version: 1,
            database: Identity::of(&database.metadata().map_err(io)?), profile: profile.clone() };
        let raw = lab_core::canonical_record_bytes(&serde_json::to_value(original).map_err(io)?)?;
        need(raw.len() <= MAX_CONTROL, "SQLite control bound")?;
        fs::create_dir(&directory).map_err(io)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).map_err(io)?;
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(directory.join("profile.json")).map_err(io)?;
        file.write_all(&raw).map_err(io)?;
        file.sync_all().map_err(io)?;
        file.set_permissions(fs::Permissions::from_mode(0o400)).map_err(io)?;
        file.sync_all().map_err(io)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o500)).map_err(io)?;
        File::open(&directory).map_err(io)?.sync_all().map_err(io)?;
        File::open(path.parent().unwrap()).map_err(io)?.sync_all().map_err(io)?;
        Self::open(&path, connection, generation)?.ok_or_else(|| fail("SQLite installed guard missing"))
    }

    /// Reads an existing marker only. Connection-local settings are installed on
    /// explicit Store open; there is no checkpoint, file creation or repair.
    pub(crate) fn open(path: &Path, connection: &Connection, generation: &str) -> Result<Option<Self>, LabError> {
        Self::open_with_relocation(path, connection, generation, None)
    }

    pub(crate) fn open_relocated(
        path: &Path, connection: &Connection, generation: &str, relocation: &DatabaseRelocation<'_>,
    ) -> Result<Self, LabError> {
        lab_core::validate_digest(relocation.original_control_sha256)?;
        Self::open_with_relocation(path, connection, generation, Some(relocation))?
            .ok_or_else(|| fail("recovered SQLite database requires its original capacity control"))
    }

    fn open_with_relocation(
        path: &Path, connection: &Connection, generation: &str, relocation: Option<&DatabaseRelocation<'_>>,
    ) -> Result<Option<Self>, LabError> {
        // Preserve the legacy unguarded path. New custody/settings requirements
        // apply only when the fixed explicit-install marker actually exists.
        let parent = fs::canonicalize(path.parent().ok_or_else(|| fail("SQLite parent missing"))?).map_err(io)?;
        let path = parent.join(path.file_name().ok_or_else(|| fail("SQLite name missing"))?);
        let directory = control_directory(&path);
        let metadata = match fs::symlink_metadata(&directory) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let path = canonical_database(&path, connection)?;
        need(metadata.is_dir() && !metadata.file_type().is_symlink()
            && metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o7777 == 0o500,
            "SQLite control directory custody differs")?;
        let mut control = opened(&directory.join("profile.json"), 0o400)?;
        need(control.metadata().map_err(io)?.len() <= MAX_CONTROL as u64, "SQLite control too large")?;
        let mut raw = Vec::new(); Read::by_ref(&mut control).take(MAX_CONTROL as u64 + 1).read_to_end(&mut raw).map_err(io)?;
        if let Some(binding) = relocation {
            need(sagrada_lab::sha256(&raw) == binding.original_control_sha256,
                "recovered SQLite capacity control digest differs")?;
        }
        let value = lab_core::decode_record_json(&raw)?;
        need(lab_core::canonical_record_bytes(&value)? == raw, "SQLite control codec differs")?;
        let document: Installed = serde_json::from_value(value).map_err(io)?;
        need(document.schema_version == 1 && document.profile.authority_generation == generation,
            "SQLite control generation differs")?;
        let database = opened(&path, 0o600)?;
        let database_identity = Identity::of(&database.metadata().map_err(io)?);
        if let Some(binding) = relocation {
            binding.check(&document.database, &database_identity)?;
            // The connection and the independently held guard descriptor must refer to
            // the enrolled name. An open connection keeps its old inode after rename.
            let mut moved: libc::c_int = -1;
            // SAFETY: this connection stays alive throughout the synchronous call; the
            // pinned Unix VFS writes one int for HAS_MOVED on its open main database.
            let rc = unsafe {
                rusqlite::ffi::sqlite3_file_control(connection.handle(), c"main".as_ptr(),
                    rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED, (&mut moved as *mut libc::c_int).cast())
            };
            need(rc == rusqlite::ffi::SQLITE_OK && moved == 0,
                "recovered SQLite connection lost its database name")?;
        } else {
            need(database_identity == document.database, "SQLite control names a different database")?;
        }
        let directory_handle = OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY)
            .open(&directory).map_err(io)?;
        need(Identity::of(&directory_handle.metadata().map_err(io)?) == Identity::of(&metadata),
            "SQLite control directory changed during open")?;
        let guard = Self { path, directory, directory_handle, control_identity: Identity::of(&control.metadata().map_err(io)?),
            directory_identity: Identity::of(&metadata), control, database,
            database_identity, raw, limits: document.profile.limits()?, profile: document.profile };
        configure(connection, &guard.profile)?;
        guard.status(connection)?;
        Ok(Some(guard))
    }

    fn custody(&self) -> Result<(), LabError> {
        let dir = fs::symlink_metadata(&self.directory).map_err(io)?;
        let held_dir = self.directory_handle.metadata().map_err(io)?;
        need(dir.is_dir() && Identity::of(&dir) == self.directory_identity
            && Identity::of(&held_dir) == self.directory_identity
            && dir.mode() & 0o7777 == 0o500 && held_dir.mode() & 0o7777 == 0o500,
            "SQLite control directory changed")?;
        for (held, path, identity, mode) in [
            (&self.control, self.directory.join("profile.json"), &self.control_identity, 0o400),
            (&self.database, self.path.clone(), &self.database_identity, 0o600),
        ] {
            let named = fs::symlink_metadata(path).map_err(io)?;
            let actual = held.metadata().map_err(io)?;
            need(named.is_file() && named.nlink() == 1 && actual.nlink() == 1
                && Identity::of(&named) == *identity && Identity::of(&actual) == *identity
                && named.mode() & 0o7777 == mode && actual.mode() & 0o7777 == mode,
                "SQLite guarded file changed")?;
        }
        // The owner cannot normally modify0400 control; detect explicit changed
        // bytes as well under the bounded, exclusive-administrator threat model.
        need(self.control.metadata().map_err(io)?.len() == self.raw.len() as u64,
            "SQLite control size changed")?;
        let mut raw = vec![0; self.raw.len()];
        self.control.read_exact_at(&mut raw, 0).map_err(io)?;
        need(raw == self.raw, "SQLite control bytes changed")
    }
    fn sidecar(&self, name: &str, maximum: u64) -> Result<u64, LabError> {
        let path = suffix(&self.path, name);
        let m = match fs::symlink_metadata(path) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(io(e)),
        };
        need(m.is_file() && m.nlink() == 1 && m.uid() == self.database_identity.uid
            && m.mode() & 0o077 == 0 && m.len() <= maximum,
            "SQLite sidecar custody or bound differs")?;
        Ok(m.len())
    }
    pub(crate) fn status(&self, connection: &Connection) -> Result<Status, LabError> {
        self.custody()?;
        check_settings(connection, &self.profile)?;
        let pages = number(connection, "PRAGMA main.page_count")?;
        need(pages <= self.profile.hard_max_pages
            && self.database.metadata().map_err(io)?.len() <= self.limits.maximum_database_bytes,
            "SQLite database exceeds hard capacity")?;
        self.sidecar("-journal", 0)?;
        Ok(Status { profile_sha256: sagrada_lab::sha256(&self.raw),
            authority_generation: self.profile.authority_generation.clone(), installed_head: self.profile.expected_head.clone(),
            page_size: self.profile.page_size, page_count: pages, ordinary_max_pages: self.profile.ordinary_max_pages,
            hard_max_pages: self.profile.hard_max_pages,
            wal_bytes: self.sidecar("-wal", self.limits.maximum_wal_bytes)?,
            shm_bytes: self.sidecar("-shm", self.limits.maximum_shm_bytes)?,
            limits: self.limits.clone(), physical_capacity_reserved: false })
    }
    /// Invoke only for a fresh command, outside its transaction and under the
    /// sole Store writer. BUSY is a refusal, never permission to append anyway.
    pub(crate) fn prepare_write(&self, connection: &Connection, access: Access) -> Result<Prepared, LabError> {
        need(connection.is_autocommit(), "SQLite checkpoint requires no active transaction")?;
        self.status(connection)?;
        let maximum_pages = match access {
            Access::Ordinary => self.profile.ordinary_max_pages,
            Access::Protected => self.profile.hard_max_pages,
        };
        need(number(connection, "PRAGMA main.page_count")? <= maximum_pages,
            "SQLite ordinary capacity is reserved for collection")?;
        let (busy, log, checkpointed): (i64, i64, i64) = connection
            .query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(io)?;
        need(busy == 0 && log == 0 && checkpointed == 0,
            "SQLite checkpoint incomplete; fresh write refused")?;
        need(self.sidecar("-wal", self.limits.maximum_wal_bytes)? == 0,
            "SQLite WAL was not reset")?;
        set_limit(connection, maximum_pages)?;
        self.status(connection)?;
        Ok(Prepared { profile_sha256: sagrada_lab::sha256(&self.raw), access, maximum_pages })
    }
    /// Check after the final DML and freshness checks, before COMMIT. Failure
    /// drops the transaction. No-spill keeps this rejected write out of WAL.
    pub(crate) fn check_before_commit(&self, connection: &Connection, prepared: &Prepared) -> Result<(), LabError> {
        need(!connection.is_autocommit() && prepared.profile_sha256 == sagrada_lab::sha256(&self.raw),
            "SQLite prepared transaction binding differs")?;
        let expected = match prepared.access { Access::Ordinary => self.profile.ordinary_max_pages,
            Access::Protected => self.profile.hard_max_pages };
        let status = self.status(connection)?;
        need(prepared.maximum_pages == expected && status.page_count <= expected
            && number(connection, "PRAGMA main.max_page_count")? == expected && status.wal_bytes == 0,
            "SQLite transaction exceeded its exact class or spilled before commit")
    }
}

#[cfg(test)]
mod tests {
    include!("database_capacity_tests.rs");

    // Model a block clone without requiring mount privileges. The original device
    // number in this generated control differs from the test filesystem; the inode,
    // ownership, engine, SQLite file, marker bytes and descriptor checks are real.
    fn generated_clone_control(path: &Path) -> (String, lab_artifacts::RootIdentity, Identity) {
        let control = control_directory(path).join("profile.json");
        let mut original: Installed = serde_json::from_slice(&fs::read(&control).unwrap()).unwrap();
        let current = Identity::of(&fs::symlink_metadata(path).unwrap());
        original.database = current.clone();
        original.database.device ^= 1;
        let source = lab_artifacts::RootIdentity {
            device: original.database.device, inode: original.database.inode,
        };
        let bytes = lab_core::canonical_record_bytes(&serde_json::to_value(original).unwrap()).unwrap();
        fs::set_permissions(&control, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&control, &bytes).unwrap();
        fs::set_permissions(control, fs::Permissions::from_mode(0o400)).unwrap();
        (sagrada_lab::sha256(&bytes), source, current)
    }

    fn binding<'a>(hash: &'a str, source: lab_artifacts::RootIdentity, current: &Identity) -> DatabaseRelocation<'a> {
        DatabaseRelocation { original_control_sha256: hash, source,
            destination: lab_artifacts::RootIdentity {device: current.device, inode: current.inode},
            uid: current.uid, gid: current.gid }
    }

    #[test]
    fn relocated_guard_preserves_historical_profile_and_checks_current_custody() {
        let (_temp, path, mut conn, profile) = fixture();
        drop(install(&path, &conn, &profile));
        let (hash, source, current) = generated_clone_control(&path);
        let map = binding(&hash, source, &current);
        let marker = control_directory(&path).join("profile.json");
        let original = fs::read(&marker).unwrap();
        assert!(Guard::open(&path, &conn, &profile.authority_generation).is_err());
        let guard = Guard::open_relocated(&path, &conn, &profile.authority_generation, &map).unwrap();
        assert_eq!(guard.status(&conn).unwrap().profile_sha256, hash);
        commit_blob(&mut conn, &guard, Access::Ordinary, 240);
        assert_eq!(head(&conn), 1);
        assert_eq!(fs::read(&marker).unwrap(), original);
        let previous = path.with_extension("previous");
        fs::rename(&path, &previous).unwrap();
        fs::copy(&previous, &path).unwrap();
        assert!(guard.status(&conn).is_err());
        assert!(guard.prepare_write(&conn, Access::Ordinary).is_err());
        fs::rename(&previous, &path).unwrap();
        assert!(guard.status(&conn).is_ok());
    }

    #[test]
    fn relocated_guard_requires_original_control_exact_binding_and_mode() {
        let (_temp, path, conn, profile) = fixture();
        let generation = &profile.authority_generation;
        let metadata = fs::symlink_metadata(&path).unwrap();
        let current = Identity::of(&metadata);
        let source = lab_artifacts::RootIdentity {device: current.device ^ 1, inode: current.inode};
        let wrong_hash = "0".repeat(64);
        assert!(Guard::open(&path, &conn, generation).unwrap().is_none());
        assert!(Guard::open_relocated(&path, &conn, generation, &binding(&wrong_hash, source, &current)).is_err());
        drop(install(&path, &conn, &profile));
        let (hash, source, current) = generated_clone_control(&path);
        let map = binding(&hash, source, &current);
        assert!(Guard::open_relocated(&path, &conn, generation, &map).is_ok());
        let mut original = current.clone();
        original.device = source.device;
        assert!(map.check(&Identity { uid: current.uid ^ 1, ..original.clone() }, &current).is_err());
        assert!(map.check(&Identity { gid: current.gid ^ 1, ..original }, &current).is_err());
        let mut other_source = map.source;
        other_source.device ^= 1;
        let mut other_destination = map.destination;
        other_destination.device ^= 1;
        let mut other_inode = map.destination;
        other_inode.inode ^= 1;
        for invalid in [
            DatabaseRelocation { original_control_sha256: &wrong_hash, ..map },
            DatabaseRelocation { source: other_source, ..map },
            DatabaseRelocation { destination: other_destination, ..map },
            DatabaseRelocation { destination: other_inode, ..map },
            DatabaseRelocation { uid: map.uid ^ 1, ..map },
            DatabaseRelocation { gid: map.gid ^ 1, ..map },
        ] {
            assert!(Guard::open_relocated(&path, &conn, generation, &invalid).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(Guard::open_relocated(&path, &conn, generation, &map).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let marker = control_directory(&path).join("profile.json");
        fs::set_permissions(marker, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Guard::open_relocated(&path, &conn, generation, &map).is_err());
    }

    #[test]
    fn relocated_guard_refuses_a_connection_held_on_a_previously_named_database() {
        let (_temp, path, conn, profile) = fixture();
        drop(install(&path, &conn, &profile));
        let (original_hash, original_source, _) = generated_clone_control(&path);
        let prior = path.with_extension("held");
        fs::rename(&path, &prior).unwrap();
        fs::copy(&prior, &path).unwrap();
        let copied = Identity::of(&fs::symlink_metadata(&path).unwrap());
        assert_ne!(copied.inode, original_source.inode);
        let file_copy = binding(&original_hash, original_source, &copied);
        let err = Guard::open_relocated(&path, &conn, &profile.authority_generation, &file_copy).err().unwrap();
        assert!(err.to_string().contains("block-clone identity"), "{err}");

        // Even when the new name is enrolled, the old connection cannot follow it.
        let (hash, source, current) = generated_clone_control(&path);
        let map = binding(&hash, source, &current);
        let err = Guard::open_relocated(&path, &conn, &profile.authority_generation, &map).err().unwrap();
        assert!(err.to_string().contains("connection lost its database name"), "{err}");
        fs::rename(prior, path).unwrap();
    }
}
