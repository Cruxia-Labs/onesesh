//! Required custody identity for a qualified service, never an installer or
//! capacity grant. Legacy Store opens remain possible; an explicitly selected
//! production service cannot silently downgrade when its marker is absent.
use lab_core::LabError;
use lab_store::{provider_release, Store};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path},
};

pub const ARGUMENT: &str = "--required-database-profile-sha256";
pub const CANONICAL_ARGUMENT: &str = "--required-canonical-storage-plan-sha256";
fn invalid(message: &str) -> LabError { LabError::Invalid(message.into()) }
fn unavailable() -> LabError { LabError::Storage("provider startup selection unavailable".into()) }

/// Pure flag validation before any startup input or adapter is opened. The
/// fixed worker selection cannot omit this expectation; older administrative
/// profiles retain their closed argument sets and are not changed in place.
pub fn selected(mode: &str, fields: &BTreeMap<String, String>) -> Result<Option<String>, LabError> {
    let expected = fields.get(ARGUMENT);
    let canonical = fields.get(CANONICAL_ARGUMENT);
    for hash in [expected, canonical].into_iter().flatten() {
        if mode != "serve" { return Err(invalid("required storage profiles are serve-only options")); }
        lab_core::validate_digest(hash)?;
    }
    if expected.is_some() != canonical.is_some() {
        return Err(invalid("database and canonical storage profiles must be selected together"));
    }
    if fields.contains_key("--fixed-tiny-config") && expected.is_none() {
        return Err(invalid("fixed Tiny startup requires a pinned database profile"));
    }
    Ok(expected.cloned())
}

/// Only the already-defined exact provider config codec selects fixture/live.
/// This carries no credential bytes or permission, and never opens any source,
/// interpreter, work directory or credential named by the config.
pub struct ProviderSelection { config_sha256: String, live: bool }
impl ProviderSelection {
    pub fn check_loaded(&self, config_sha256: &str) -> Result<(), LabError> {
        if self.config_sha256 != config_sha256 {
            return Err(invalid("provider config changed after database guard selection"));
        }
        Ok(())
    }
}
fn provider_document(bytes: &[u8]) -> Result<ProviderSelection, LabError> {
    let config = provider_release::config_document(bytes)?;
    // Shared validation admits only v1 fixed fixture or v2 live transport.
    Ok(ProviderSelection { config_sha256: sagrada_lab::sha256(bytes), live: config.schema_version == 2 })
}

pub fn inspect_provider(path: &Path) -> Result<ProviderSelection, LabError> {
    if !path.is_absolute() || !path.components().all(|p| matches!(p, Component::RootDir | Component::Normal(_))) {
        return Err(invalid("provider startup config path must be absolute and resolved"));
    }
    let mut parent = std::path::PathBuf::new();
    for part in path.components() {
        parent.push(part.as_os_str());
        if fs::symlink_metadata(&parent).map_err(|_| unavailable())?.file_type().is_symlink() {
            return Err(invalid("provider startup config path contains symlink"));
        }
    }
    let mut file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path).map_err(|_| unavailable())?;
    let before = file.metadata().map_err(|_| unavailable())?;
    if !before.is_file() || before.nlink() != 1 || before.uid() != unsafe { libc::geteuid() }
        || before.mode() & 0o7777 != 0o600 || before.len() > provider_release::MAX_CONFIG as u64 {
        return Err(invalid("provider startup config custody or size differs"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(provider_release::MAX_CONFIG as u64 + 1)
        .read_to_end(&mut bytes).map_err(|_| unavailable())?;
    let after = file.metadata().map_err(|_| unavailable())?;
    let named = fs::symlink_metadata(path).map_err(|_| unavailable())?;
    let same = |m: &fs::Metadata| m.is_file() && !m.file_type().is_symlink()
        && m.dev() == before.dev() && m.ino() == before.ino() && m.nlink() == 1
        && m.mode() == before.mode() && m.uid() == before.uid() && m.gid() == before.gid()
        && m.len() == before.len() && m.mtime() == before.mtime() && m.mtime_nsec() == before.mtime_nsec()
        && m.ctime() == before.ctime() && m.ctime_nsec() == before.ctime_nsec();
    if bytes.len() > provider_release::MAX_CONFIG || bytes.len() as u64 != before.len()
        || !same(&after) || !same(&named) {
        return Err(invalid("provider startup config changed during bounded read"));
    }
    provider_document(&bytes)
}

/// Read-only. A missing/corrupt/changed marker is a refusal, not a request to
/// install, restore or widen it. The expected digest includes the installed DB
/// inode: replacement-host restoration still needs explicit qualification.
pub fn check(store: &Store, expected: Option<&str>, canonical: Option<&str>, provider: Option<&ProviderSelection>) -> Result<(), LabError> {
    if expected.is_some() != canonical.is_some() {
        return Err(invalid("database and canonical storage profiles must be selected together"));
    }
    if provider.is_some_and(|p| p.live) && expected.is_none() {
        return Err(invalid("live provider startup requires a pinned database profile"));
    }
    let Some(expected) = expected else { return Ok(()); };
    lab_core::validate_digest(expected)?;
    let status = store.database_capacity_status()?
        .ok_or_else(|| invalid("required database guard is absent"))?;
    if status.profile_sha256 != expected {
        return Err(invalid("required database guard identity differs"));
    }
    let canonical = canonical.ok_or_else(|| invalid("required canonical storage profile is absent"))?;
    lab_core::validate_digest(canonical)?;
    if store.canonical_storage_status()?.plan_sha256 != canonical {
        return Err(invalid("required canonical storage plan identity differs"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "database_capacity_startup_tests.rs"]
mod tests;
