//! Bounded file I/O only. Scientific parsing and meaning belong to sagrada-lab.
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::CliError;

/// Read a single explicitly named regular file. This never traverses a directory
/// or follows a final-component symlink. The opened descriptor is checked before
/// reading, and the read itself is bounded even if the file grows concurrently.
pub fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>, CliError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|_| CliError("input_unavailable"))?;
    let metadata = file.metadata().map_err(|_| CliError("input_unavailable"))?;
    if !metadata.is_file() || metadata.len() > maximum as u64 {
        return Err(CliError("input_not_regular_or_exceeds_limit"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| CliError("input_unavailable"))?;
    if bytes.len() > maximum {
        return Err(CliError("input_exceeds_limit"));
    }
    Ok(bytes)
}

pub fn output_parent(path: &Path) -> Result<PathBuf, CliError> {
    if path.file_name().is_none() {
        return Err(CliError("output_filename_required"));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|_| CliError("output_directory_unavailable"))?;
    if !parent.is_dir() {
        return Err(CliError("output_directory_unavailable"));
    }
    // Resolve the parent once; retain the supplied final filename unchanged.
    Ok(parent)
}

/// Publish a complete new output without replacing any existing entry. The
/// caller prints success only after both bytes and directory entry are synced.
/// A failed sync can leave an output with uncertain durability; it is never
/// silently removed or overwritten on a later invocation.
pub fn publish_new(path: &Path, bytes: &[u8], maximum: usize) -> Result<(), CliError> {
    if bytes.len() > maximum {
        return Err(CliError("output_exceeds_limit"));
    }
    let parent = output_parent(path)?;
    let destination = parent.join(
        path.file_name()
            .ok_or(CliError("output_filename_required"))?,
    );
    let mut temporary = tempfile::Builder::new()
        .prefix(".sagrada-scientific-")
        .tempfile_in(&parent)
        .map_err(|_| CliError("output_unavailable"))?;
    temporary
        .write_all(bytes)
        .map_err(|_| CliError("output_write_failed"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|_| CliError("output_sync_failed"))?;
    let published = temporary.persist_noclobber(&destination).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            CliError("output_already_exists")
        } else {
            CliError("output_publication_failed")
        }
    })?;
    published
        .sync_all()
        .map_err(|_| CliError("output_durability_uncertain"))?;
    File::open(&parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| CliError("output_durability_uncertain"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_preserves_existing_files_and_limits_input() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("result.json");
        publish_new(&path, b"original", 100).unwrap();
        assert_eq!(read_bounded(&path, 100).unwrap(), b"original");
        assert_eq!(
            publish_new(&path, b"replacement", 100).unwrap_err().0,
            "output_already_exists"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        assert!(read_bounded(&path, 7).is_err());
        let oversized = directory.path().join("oversized");
        assert!(publish_new(&oversized, b"too large", 2).is_err());
        assert!(!oversized.exists());
    }

    #[test]
    #[cfg(unix)]
    fn symlink_and_directory_inputs_are_rejected_and_outputs_are_private() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("original");
        publish_new(&path, b"{}", 100).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
            0
        );
        let alias = directory.path().join("alias");
        symlink(&path, &alias).unwrap();
        assert!(read_bounded(&alias, 100).is_err());
        assert_eq!(
            publish_new(&alias, b"bad", 100).unwrap_err().0,
            "output_already_exists"
        );
        assert!(read_bounded(directory.path(), 100).is_err());
    }
}
