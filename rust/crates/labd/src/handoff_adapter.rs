//! Explicit local archive audit, selected by the administrator at service start.
//! No credentials, provider transport or operational fencing are involved.
use lab_core::{handoff::HandoffDocument, LabError};
use lab_store::handoff::{ArchiveCheck, VerifierProfile};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_SOURCE: usize = 128 * 1024 * 1024;
const MAX_AUDIT: usize = 64 * 1024 * 1024;
const MODULES: [&str; 5] = [
    "__init__.py",
    "contracts.py",
    "legacy_authority_snapshot_v1.py",
    "legacy_snapshot_export_v1.py",
    "legacy_snapshot_bridge_v1.py",
];

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    schema_version: u32,
    python: PathBuf,
    python_sha256: String,
    source_root: PathBuf,
    source_hashes: BTreeMap<String, String>,
    work_root: PathBuf,
    document_path: PathBuf,
    document_sha256: String,
    original_path: PathBuf,
    original_sha256: String,
    target_release_sha256: String,
}

#[derive(Clone)]
pub struct HandoffAdapter {
    config: Config,
    profile: VerifierProfile,
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn require(condition: bool, message: &str) -> Result<(), LabError> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn sha(bytes: &[u8]) -> String {
    sagrada_lab::sha256(bytes)
}
fn metadata_id(m: &fs::Metadata) -> (u64, u64, u64, u32, u32, u32, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.nlink(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
#[derive(Clone, Copy)]
enum ReadPolicy {
    OwnerSource,
    OwnerPrivate,
    InstalledExecutable,
}

impl ReadPolicy {
    fn permits(self, owner: u32, effective_uid: u32, mode: u32) -> bool {
        if mode & 0o022 != 0 {
            return false;
        }
        match self {
            Self::OwnerSource => owner == effective_uid,
            Self::OwnerPrivate => owner == effective_uid && matches!(mode & 0o7777, 0o400 | 0o600),
            Self::InstalledExecutable => {
                (owner == effective_uid || owner == 0) && mode & 0o6000 == 0 && mode & 0o111 != 0
            }
        }
    }
}

fn read_file(path: &Path, maximum: usize, policy: ReadPolicy) -> Result<Vec<u8>, LabError> {
    require(path.is_absolute(), "archive path must be absolute")?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| invalid("archive input unavailable"))?;
    let before = file
        .metadata()
        .map_err(|_| invalid("archive metadata unavailable"))?;
    require(
        before.is_file() && before.nlink() == 1 && before.len() <= maximum as u64,
        "archive input type or size invalid",
    )?;
    let uid = unsafe { libc::geteuid() };
    require(
        policy.permits(before.uid(), uid, before.mode()),
        "archive input ownership or mode invalid",
    )?;
    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("archive input read failed"))?;
    let after = file
        .metadata()
        .map_err(|_| invalid("archive metadata unavailable"))?;
    let path_now = fs::symlink_metadata(path).map_err(|_| invalid("archive path changed"))?;
    require(
        bytes.len() <= maximum
            && bytes.len() as u64 == before.len()
            && metadata_id(&before) == metadata_id(&after)
            && metadata_id(&before) == metadata_id(&path_now),
        "archive input changed during read",
    )?;
    Ok(bytes)
}
fn private_directory(path: &Path) -> Result<(u64, u64), LabError> {
    require(path.is_absolute(), "archive work path must be absolute")?;
    let m =
        fs::symlink_metadata(path).map_err(|_| invalid("archive work directory unavailable"))?;
    require(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o7777 == 0o700,
        "archive work directory must be private",
    )?;
    Ok((m.dev(), m.ino()))
}
fn output_file(path: &Path) -> Result<File, LabError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| invalid("archive diagnostic file unavailable"))
}
fn directory_new(path: &Path) -> Result<(), LabError> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| invalid("archive private directory already exists or unavailable"))?;
    private_directory(path)?;
    Ok(())
}

impl HandoffAdapter {
    /// Configuration validates the fixed verifier release only. Enrolled archive
    /// and document files are read solely on an explicit new command, not startup.
    pub fn load(path: &Path) -> Result<Self, LabError> {
        let config: Config =
            serde_json::from_slice(&read_file(path, 64 * 1024, ReadPolicy::OwnerPrivate)?)
                .map_err(|_| invalid("invalid archive verifier configuration"))?;
        require(
            config.schema_version == 1
                && config
                    .source_hashes
                    .keys()
                    .map(String::as_str)
                    .collect::<BTreeSet<_>>()
                    == MODULES.into_iter().collect(),
            "archive verifier source profile differs",
        )?;
        for digest in config.source_hashes.values().chain([
            &config.python_sha256,
            &config.document_sha256,
            &config.original_sha256,
            &config.target_release_sha256,
        ]) {
            lab_core::validate_digest(digest)?;
        }
        for path in [
            &config.python,
            &config.source_root,
            &config.work_root,
            &config.document_path,
            &config.original_path,
        ] {
            require(
                path.is_absolute(),
                "archive configuration paths must be absolute",
            )?;
        }
        let verifier_sha256 = sha(&lab_core::canonical_record_bytes(
            &json!({"schema_version":1,
            "python_sha256":config.python_sha256,"source_hashes":config.source_hashes}),
        )?);
        let profile = VerifierProfile {
            verifier_sha256,
            target_release_sha256: config.target_release_sha256.clone(),
        };
        let adapter = Self { config, profile };
        adapter.verify_release()?;
        private_directory(&adapter.config.work_root)?;
        Ok(adapter)
    }
    pub fn profile(&self) -> &VerifierProfile {
        &self.profile
    }
    fn source_capsule(&self, run: &Path) -> Result<PathBuf, LabError> {
        let root = run.join("source");
        directory_new(&root)?;
        let package = root.join("research_lab");
        directory_new(&package)?;
        for (name, digest) in &self.config.source_hashes {
            let bytes = read_file(
                &self.config.source_root.join("research_lab").join(name),
                4 * 1024 * 1024,
                ReadPolicy::OwnerSource,
            )?;
            require(
                sha(&bytes) == *digest,
                "archive source changed during capsule creation",
            )?;
            let mut file = output_file(&package.join(name))?;
            file.write_all(&bytes)
                .map_err(|_| invalid("archive source capsule write failed"))?;
            file.sync_all()
                .map_err(|_| invalid("archive source capsule durability uncertain"))?;
            file.set_permissions(fs::Permissions::from_mode(0o400))
                .map_err(|_| invalid("archive source capsule mode failed"))?;
            file.sync_all()
                .map_err(|_| invalid("archive source capsule durability uncertain"))?;
        }
        File::open(&package)
            .and_then(|f| f.sync_all())
            .map_err(|_| invalid("archive source capsule durability uncertain"))?;
        File::open(&root)
            .and_then(|f| f.sync_all())
            .map_err(|_| invalid("archive source capsule durability uncertain"))?;
        self.verify_capsule(&root)?;
        Ok(root)
    }
    fn verify_capsule(&self, root: &Path) -> Result<(), LabError> {
        private_directory(root)?;
        let root_names = fs::read_dir(root)
            .map_err(|_| invalid("archive source root unavailable"))?
            .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|_| invalid("archive source root unavailable"))?;
        require(
            root_names == BTreeSet::from(["research_lab".to_string()]),
            "archive source root membership changed",
        )?;
        let package = root.join("research_lab");
        private_directory(&package)?;
        let names = fs::read_dir(&package)
            .map_err(|_| invalid("archive source capsule unavailable"))?
            .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|_| invalid("archive source capsule unavailable"))?;
        require(
            names == MODULES.iter().map(|s| s.to_string()).collect(),
            "archive source capsule membership changed",
        )?;
        for (name, digest) in &self.config.source_hashes {
            require(
                sha(&read_file(
                    &package.join(name),
                    4 * 1024 * 1024,
                    ReadPolicy::OwnerPrivate,
                )?) == *digest,
                "archive source capsule changed",
            )?;
        }
        Ok(())
    }
    fn verify_release(&self) -> Result<(), LabError> {
        require(
            sha(&read_file(
                &self.config.python,
                32 * 1024 * 1024,
                ReadPolicy::InstalledExecutable,
            )?) == self.config.python_sha256,
            "archive interpreter identity changed",
        )?;
        for (name, digest) in &self.config.source_hashes {
            let path = self.config.source_root.join("research_lab").join(name);
            require(
                sha(&read_file(&path, 4 * 1024 * 1024, ReadPolicy::OwnerSource)?) == *digest,
                "archive verifier source changed",
            )?;
        }
        let executable =
            std::env::current_exe().map_err(|_| invalid("daemon identity unavailable"))?;
        require(
            sha(&read_file(
                &executable,
                128 * 1024 * 1024,
                ReadPolicy::InstalledExecutable,
            )?) == self.config.target_release_sha256,
            "archive target release changed",
        )?;
        Ok(())
    }
    pub fn enrolled(&self, requested: &str) -> Result<(Vec<u8>, Vec<u8>), LabError> {
        require(
            requested == self.config.document_sha256,
            "archive document not enrolled",
        )?;
        self.verify_release()?;
        let document = read_file(
            &self.config.document_path,
            64 * 1024,
            ReadPolicy::OwnerPrivate,
        )?;
        let original = read_file(
            &self.config.original_path,
            MAX_SOURCE,
            ReadPolicy::OwnerPrivate,
        )?;
        require(
            sha(&document) == requested && sha(&original) == self.config.original_sha256,
            "enrolled archive identity changed",
        )?;
        Ok((document, original))
    }
    pub fn verify(
        &self,
        original: &[u8],
        document: &HandoffDocument,
        request_hash: &str,
    ) -> Result<ArchiveCheck, LabError> {
        lab_core::validate_digest(request_hash)?;
        self.verify_release()?;
        require(
            sha(original) == self.config.original_sha256
                && document.source_original_sha256 == self.config.original_sha256,
            "archive source ownership differs",
        )?;
        let parent_identity = private_directory(&self.config.work_root)?;
        let run = self.config.work_root.join(request_hash);
        directory_new(&run)?;
        let capsule = self.source_capsule(&run)?;
        let cache = run.join("pycache-empty");
        directory_new(&cache)?;
        let destination = run.join("export");
        let stdout = output_file(&run.join("stdout.json"))?;
        let stderr = output_file(&run.join("stderr.txt"))?;
        // The program and module are fixed. Only administrator-selected paths and
        // public identity strings appear in argv; private DB bytes use stdin.
        let script = "import sys; sys.path.insert(0,sys.argv.pop(1)); from research_lab.legacy_snapshot_bridge_v1 import main; raise SystemExit(main())";
        let mut child = Command::new(&self.config.python)
            .args(["-I", "-B", "-X"])
            .arg(format!("pycache_prefix={}", cache.display()))
            .args(["-c", script])
            .arg(&capsule)
            .args(["--destination"])
            .arg(&destination)
            .args([
                "--source-sha256",
                &document.source_original_sha256,
                "--schema-sha256",
                &document.source_schema_sha256,
                "--codec",
                &document.source_codec,
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&run)
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .map_err(|_| invalid("archive verifier launch failed"))?;
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(invalid("archive verifier input unavailable"));
        };
        let input = original.to_vec();
        let writer = match std::thread::Builder::new().spawn(move || stdin.write_all(&input)) {
            Ok(writer) => writer,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(invalid("archive input thread unavailable"));
            }
        };
        let began = Instant::now();
        let result = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if began.elapsed() < Duration::from_secs(120) => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(invalid("archive verifier timeout or wait failure"));
                }
            }
        };
        let sent = writer
            .join()
            .map_err(|_| invalid("archive input thread failed"))?;
        let status = result?;
        require(
            status.success() && sent.is_ok(),
            "archive verifier did not complete",
        )?;
        self.verify_release()?;
        self.verify_capsule(&capsule)?;
        require(
            fs::read_dir(&cache)
                .map_err(|_| invalid("archive private cache unavailable"))?
                .next()
                .is_none(),
            "archive private cache changed",
        )?;
        require(
            private_directory(&self.config.work_root)? == parent_identity,
            "archive work root changed",
        )?;
        let stdout = read_file(
            &run.join("stdout.json"),
            64 * 1024,
            ReadPolicy::OwnerPrivate,
        )?;
        let response: serde_json::Value = serde_json::from_slice(&stdout)
            .map_err(|_| invalid("archive verifier response invalid"))?;
        require(
            response["schema_version"] == 1 && response["profile"] == "legacy_snapshot_bridge_v1",
            "archive verifier response profile differs",
        )?;
        let manifest = read_file(
            &destination.join("manifest.json"),
            64 * 1024,
            ReadPolicy::OwnerPrivate,
        )?;
        require(
            response["manifest_sha256"].as_str() == Some(sha(&manifest).as_str()),
            "archive manifest receipt differs",
        )?;
        let returned: serde_json::Value =
            serde_json::from_slice(&manifest).map_err(|_| invalid("archive manifest invalid"))?;
        require(
            response["manifest"] == returned,
            "archive manifest body differs",
        )?;
        require(
            read_file(
                &destination.join("original.sqlite3"),
                MAX_SOURCE,
                ReadPolicy::OwnerPrivate,
            )? == original,
            "archive retained original differs",
        )?;
        Ok(ArchiveCheck {
            exported: read_file(
                &destination.join("logical.sqlite3"),
                MAX_SOURCE,
                ReadPolicy::OwnerPrivate,
            )?,
            audit: read_file(
                &destination.join("audit.json"),
                MAX_AUDIT,
                ReadPolicy::OwnerPrivate,
            )?,
            manifest,
        })
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::ReadPolicy;

    #[test]
    fn installed_executables_accept_only_protected_root_or_daemon_ownership() {
        for owner in [0, 53001] {
            for mode in [0o500, 0o555, 0o700, 0o755] {
                assert!(ReadPolicy::InstalledExecutable.permits(owner, 53001, mode));
            }
            for mode in [0o644, 0o775, 0o757, 0o777, 0o4755, 0o2755, 0o6755] {
                assert!(!ReadPolicy::InstalledExecutable.permits(owner, 53001, mode));
            }
        }
        assert!(!ReadPolicy::InstalledExecutable.permits(53002, 53001, 0o755));
    }

    #[test]
    fn installed_executable_exception_does_not_extend_to_sources_or_private_files() {
        for mode in [0o400, 0o600] {
            assert!(ReadPolicy::OwnerPrivate.permits(53001, 53001, mode));
            assert!(!ReadPolicy::OwnerPrivate.permits(0, 53001, mode));
        }
        assert!(!ReadPolicy::OwnerPrivate.permits(53001, 53001, 0o644));
        assert!(ReadPolicy::OwnerSource.permits(53001, 53001, 0o444));
        assert!(!ReadPolicy::OwnerSource.permits(0, 53001, 0o444));
        assert!(!ReadPolicy::OwnerSource.permits(53001, 53001, 0o664));
    }
}
