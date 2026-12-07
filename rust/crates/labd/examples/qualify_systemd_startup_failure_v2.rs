//! Real CLI negative-path fixture, never a systemd/SDK/cloud qualification.
//!
//! Root runs this only in an isolated Linux container with a writable generated
//! /tmp and /etc, no host /etc mount, no provider credentials and no network.
//! Explicit invocation: QUALIFY_SYSTEMD_STARTUP_FAILURE_V2=isolated-container
//!   <example> --labd <absolute-compiled-labd> --labd-sha256 <exact-sha256>
//! A fresh single-thread wrapper sets its own activation environment and execs
//! that held, hash-checked ELF. This is deliberately NOT manager-origin proof.
//! The Runtime is exactly b"{}": decoding must fail before manager/SDK access.
//! Normal/error return cleans only this fixture's generated objects. A forced
//! process/container loss requires outer reconciliation, never an exec retry.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("startup-failure fixture requires isolated Linux uid0");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(code) = linux::entry() {
        eprintln!("startup-failure-fixture: {code}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use lab_artifacts::{ArchiveStore, PartitionedPublicationPlanV2, PublicationLimits};
    use lab_core::startup_retention as custody;
    use lab_store::{systemd_inputs::InputRole, Store, StoreInfo};
    use serde_json::{json, Value};
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs::{File, Metadata, OpenOptions},
        io::{Read, Write},
        net::{Ipv4Addr, TcpListener},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::{fs::{MetadataExt, OpenOptionsExt, PermissionsExt}, process::CommandExt},
        },
        path::{Component, Path, PathBuf},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    type Result<T> = std::result::Result<T, &'static str>;
    const ENV: &str = "QUALIFY_SYSTEMD_STARTUP_FAILURE_V2";
    const ENV_VALUE: &str = "isolated-container";
    const PREFIX: &str = "research-lab-startup-failure-v2-";
    const GENERATION: &str = "generated-systemd-startup-failure-v2";
    const SELECTOR: &str = "/etc/research-lab/sandbox-bootstrap-v2.json";
    const SELECTOR_PARENT: &str = "/etc/research-lab";
    const OUTPUT_MAX: u64 = 64 * 1024;
    const BINARY_MAX: u64 = 256 * 1024 * 1024;
    const SEED: &[u8] = b"explicit generated startup failure fixture guard";
    const RUNTIME: &[u8] = b"{}";
    const ROLES: [InputRole; 8] = [
        InputRole::WorkerTls, InputRole::SandboxRuntime,
        InputRole::SandboxSidecarConfig, InputRole::SandboxEnrollment,
        InputRole::SandboxAllocation, InputRole::SandboxDefinition,
        InputRole::WorkerTlsConfig, InputRole::WorkerTlsKey,
    ];

    fn need(ok: bool, code: &'static str) -> Result<()> {
        if ok { Ok(()) } else { Err(code) }
    }
    fn record(value: &Value) -> Result<Vec<u8>> {
        lab_core::canonical_record_bytes(value).map_err(|_| "generated record encoding")
    }
    fn parse(raw: &[u8]) -> Result<Value> {
        lab_core::decode_record_json(raw).map_err(|_| "generated record decoding")
    }
    fn digest_name(name: &str) -> bool {
        name.len() == 64 && name.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    fn same_file(a: &Metadata, b: &Metadata) -> bool {
        a.dev() == b.dev() && a.ino() == b.ino() && a.uid() == b.uid()
            && a.gid() == b.gid() && a.mode() == b.mode() && a.nlink() == b.nlink()
            && a.len() == b.len() && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec() && a.ctime() == b.ctime()
            && a.ctime_nsec() == b.ctime_nsec()
    }
    fn isolated_root() -> Result<()> {
        need(unsafe { libc::getuid() == 0 && libc::geteuid() == 0 && libc::getgid() == 0 && libc::getegid() == 0 },
            "requires actual root identity")?;
        need(std::env::var(ENV).ok().as_deref() == Some(ENV_VALUE),
            "explicit isolated-container fixture selection required")?;
        // An additional finite refusal fence; this alone does not establish
        // isolation. The root operator must not mount a host /etc into it.
        need(std::fs::symlink_metadata("/.dockerenv").is_ok_and(|m| m.is_file()),
            "Docker container marker required")
    }
    pub fn entry() -> Result<()> {
        isolated_root()?;
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        match args.as_slice() {
            [a, path, b, sha] if a == "--labd" && b == "--labd-sha256" => {
                controller(Path::new(path), sha.to_str().ok_or("binary hash encoding")?)
            }
            [mode, path, sha, scope] if mode == "--exec-labd" => {
                exec_labd(Path::new(path), sha.to_str().ok_or("binary hash encoding")?, Path::new(scope))
            }
            _ => Err("expected closed labd binary and exact SHA selection"),
        }
    }

    fn pinned_binary(path: &Path, expected: &str) -> Result<File> {
        need(path.is_absolute() && digest_name(expected), "invalid compiled labd selection")?;
        let mut file = OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)
            .map_err(|_| "compiled labd unavailable")?;
        let before = file.metadata().map_err(|_| "compiled labd stat")?;
        need(before.is_file() && before.uid() == 0 && before.nlink() == 1
            && before.mode() & 0o022 == 0 && before.mode() & 0o100 != 0
            && before.len() > 0 && before.len() <= BINARY_MAX, "compiled labd custody")?;
        let mut raw = Vec::new();
        (&mut file).take(BINARY_MAX + 1).read_to_end(&mut raw)
            .map_err(|_| "compiled labd bounded read")?;
        let named = std::fs::symlink_metadata(path).map_err(|_| "compiled labd named stat")?;
        need(raw.len() as u64 == before.len() && raw.starts_with(b"\x7fELF")
            && sagrada_lab::sha256(&raw) == expected
            && same_file(&before, &file.metadata().map_err(|_| "compiled labd post stat")?)
            && same_file(&before, &named), "compiled labd changed or hash differs")?;
        Ok(file)
    }
    fn private_file(path: &Path, raw: &[u8]) -> Result<OwnedFd> {
        let mut writer = OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)
            .map_err(|_| "generated private file creation")?;
        writer.write_all(raw).map_err(|_| "generated private file write")?;
        writer.set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(|_| "generated private file mode")?;
        writer.sync_all().map_err(|_| "generated private file flush")?;
        drop(writer);
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path).map_err(|_| "generated private read-only input")?;
        let m = file.metadata().map_err(|_| "generated private file stat")?;
        need(m.is_file() && m.uid() == 0 && m.gid() == 0 && m.nlink() == 1
            && m.mode() & 0o7777 == 0o400 && m.len() == raw.len() as u64,
            "generated private input identity")?;
        Ok(file.into())
    }
    fn archive_path(db: &Path) -> PathBuf {
        let mut path = db.as_os_str().to_os_string(); path.push(".legacy-private"); path.into()
    }
    fn limits(bytes: u64, files: u64) -> PublicationLimits {
        PublicationLimits { maximum_payload_bytes: bytes, maximum_files: files }
    }
    fn plan() -> PartitionedPublicationPlanV2 {
        // Explicit disposable capacity, not a measured production allocation.
        PartitionedPublicationPlanV2 {
            allocation_identity_sha256: sagrada_lab::sha256(b"generated startup failure fixture allocation"),
            baseline_ceiling: limits(1024 * 1024, 16),
            preparation_growth: limits(256 * 1024 * 1024, 128),
            old_collection_growth: limits(1024 * 1024, 16),
            new_lifecycle_growth: limits(1024 * 1024, 16),
        }
    }

    /// Own only a newly installed fixed selector. Cleanup never adopts a
    /// replacement or removes a preexisting directory. Parent is root-protected.
    struct SelectorParent { created: Option<(u64, u64)> }
    impl SelectorParent {
        fn prepare() -> Result<Self> {
            let created = match std::fs::create_dir(SELECTOR_PARENT) {
                Ok(()) => {
                    let m = match std::fs::symlink_metadata(SELECTOR_PARENT) {
                        Ok(m) => m,
                        Err(_) => {
                            // Exclusive creation just succeeded, before any
                            // file is installed; remove only that empty name.
                            let _ = std::fs::remove_dir(SELECTOR_PARENT);
                            return Err("generated selector directory stat");
                        }
                    };
                    Some((m.dev(), m.ino()))
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(_) => return Err("selector directory unavailable"),
            };
            let owner = Self { created };
            if created.is_some() {
                std::fs::set_permissions(SELECTOR_PARENT, std::fs::Permissions::from_mode(0o755))
                    .map_err(|_| "generated selector directory mode")?;
            }
            let m = std::fs::symlink_metadata(SELECTOR_PARENT).map_err(|_| "selector directory stat")?;
            need(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
                "selector directory is not root protected")?;
            Ok(owner)
        }
        fn cleanup(&mut self) -> Result<()> {
            if let Some((dev, ino)) = self.created {
                let m = std::fs::symlink_metadata(SELECTOR_PARENT)
                    .map_err(|_| "generated selector parent cleanup stat")?;
                need(m.is_dir() && m.dev() == dev && m.ino() == ino && m.uid() == 0,
                    "generated selector parent replaced")?;
                std::fs::remove_dir(SELECTOR_PARENT).map_err(|_| "generated selector parent removal")?;
                self.created = None;
                File::open("/etc").and_then(|f| f.sync_all())
                    .map_err(|_| "generated selector parent removal flush")?;
            }
            Ok(())
        }
    }
    impl Drop for SelectorParent {
        fn drop(&mut self) { if self.created.is_some() { let _ = self.cleanup(); } }
    }
    struct SelectorGuard {
        file: File, raw: Vec<u8>, installed: bool, removed: bool, parent: SelectorParent,
    }
    impl SelectorGuard {
        fn install(raw: Vec<u8>) -> Result<Self> {
            need(matches!(std::fs::symlink_metadata(SELECTOR), Err(e)
                if e.kind() == std::io::ErrorKind::NotFound), "fixed selector must be absent")?;
            for parent in ["/", "/etc"] {
                let m = std::fs::symlink_metadata(parent).map_err(|_| "selector ancestry unavailable")?;
                need(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
                    "selector ancestry is not root protected")?;
            }
            let parent = SelectorParent::prepare()?;
            let file = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(SELECTOR)
                .map_err(|_| "exclusive generated selector creation")?;
            let mut guard = Self { file, raw, installed: false, removed: false, parent };
            guard.file.write_all(&guard.raw).map_err(|_| "generated selector write")?;
            guard.file.set_permissions(std::fs::Permissions::from_mode(0o444))
                .map_err(|_| "generated selector mode")?;
            guard.file.sync_all().map_err(|_| "generated selector flush")?;
            File::open(SELECTOR_PARENT).and_then(|f| f.sync_all())
                .map_err(|_| "generated selector directory flush")?;
            guard.installed = true;
            Ok(guard)
        }
        fn cleanup(&mut self) -> Result<()> {
            if !self.removed {
                let held = self.file.metadata().map_err(|_| "generated selector cleanup stat")?;
                let named = match std::fs::symlink_metadata(SELECTOR) {
                    Ok(named) => named,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err("generated selector disappeared before cleanup");
                    }
                    Err(_) => return Err("generated selector cleanup named stat"),
                };
                need(named.is_file() && named.uid() == 0 && named.nlink() == 1
                    && same_file(&held, &named), "generated selector replaced; cleanup refused")?;
                if self.installed {
                    let raw = read_bounded(Path::new(SELECTOR), 4096)?;
                    need(raw == self.raw && named.mode() & 0o7777 == 0o444,
                        "generated selector changed; cleanup refused")?;
                }
                std::fs::remove_file(SELECTOR).map_err(|_| "generated selector removal")?;
                // Invalidate the removed name before any fallible fsync/open.
                // Drop may finish owned-parent cleanup, never adopt a new file.
                self.removed = true;
            }
            File::open(SELECTOR_PARENT).and_then(|f| f.sync_all())
                .map_err(|_| "generated selector removal flush")?;
            self.parent.cleanup()
        }
    }
    impl Drop for SelectorGuard {
        fn drop(&mut self) { if !self.removed { let _ = self.cleanup(); } }
    }
    fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>> {
        let mut file = OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)
            .map_err(|_| "generated bounded file unavailable")?;
        let m = file.metadata().map_err(|_| "generated bounded file stat")?;
        need(m.is_file() && m.len() <= maximum, "generated file exceeds bound")?;
        let mut raw = Vec::new();
        (&mut file).take(maximum + 1).read_to_end(&mut raw).map_err(|_| "generated bounded file read")?;
        need(raw.len() as u64 == m.len() && same_file(&m,
            &file.metadata().map_err(|_| "generated bounded post stat")?), "generated file changed")?;
        Ok(raw)
    }
    fn high_duplicate(fd: i32, minimum: i32) -> Result<OwnedFd> {
        let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, minimum) };
        if raw < 0 { return Err("fixture high descriptor duplication"); }
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
    fn reserve_low_range(source: i32) -> Result<Vec<OwnedFd>> {
        let mut reserved = Vec::new();
        for target in 3..11 {
            if unsafe { libc::fcntl(target, libc::F_GETFD) } < 0 {
                let fd = high_duplicate(source, target)?;
                need(fd.as_raw_fd() == target, "fixture low range reservation")?;
                reserved.push(fd);
            }
        }
        Ok(reserved)
    }
    fn scope_ok(scope: &Path) -> Result<()> {
        need(scope.parent() == Some(Path::new("/tmp"))
            && scope.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(PREFIX))
            && scope.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
            "generated scope must be a direct fixture child of /tmp")?;
        let m = std::fs::symlink_metadata(scope).map_err(|_| "generated scope stat")?;
        need(m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == 0o700,
            "generated scope ownership/mode")
    }
    fn exec_labd(binary: &Path, sha: &str, scope: &Path) -> Result<()> {
        // This mode is a fresh process, before Tokio or any thread. It has one
        // closed destination and cannot execute arbitrary fixture commands.
        let tasks = std::fs::read_dir("/proc/self/task").map_err(|_| "wrapper task inventory")?
            .collect::<std::io::Result<Vec<_>>>().map_err(|_| "wrapper task inventory")?;
        need(tasks.len() == 1, "wrapper must be single-threaded")?;
        drop(tasks);
        scope_ok(scope)?;
        for fd in 3..11 {
            need(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0, "wrapper missing activation slot")?;
        }
        let file = pinned_binary(binary, sha)?;
        std::env::set_var("LISTEN_PID", std::process::id().to_string());
        std::env::set_var("LISTEN_FDS", "8");
        std::env::set_var("LISTEN_FDNAMES", ROLES.iter().map(|r| r.name()).collect::<Vec<_>>().join(":"));
        // Linux opens the selected held ELF before CLOEXEC closes its FD.
        // The descriptor, rather than a fresh mutable binary path, is executed.
        let selected = format!("/proc/self/fd/{}", file.as_raw_fd());
        let error = Command::new(selected).arg("serve")
            .arg("--db").arg(scope.join("lab.db"))
            .arg("--generation").arg(GENERATION)
            .arg("--token-file").arg(scope.join("owner-token"))
            .arg("--listen").arg("127.0.0.1:0")
            .arg("--sandbox-systemd-startup").arg("v2").exec();
        drop(error);
        Err("exec of exact compiled labd failed")
    }

    fn spawn_cli(scope: &Path, binary: &Path, sha: &str, sources: &[OwnedFd]) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut high = Vec::new();
        for source in sources { high.push(high_duplicate(source.as_raw_fd(), 64)?); }
        let reserved = reserve_low_range(high[0].as_raw_fd())?;
        let mapping: Vec<i32> = high.iter().map(AsRawFd::as_raw_fd).collect();
        let example = std::env::current_exe().map_err(|_| "fixture executable selection")?;
        let mut command = Command::new(example);
        command.arg("--exec-labd").arg(binary).arg(sha).arg(scope)
            .env_clear().env(ENV, ENV_VALUE).env("PATH", "/usr/bin:/bin").env("LANG", "C")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                // All allocation/environment/path work precedes fork. Only
                // async-signal-safe descriptor/resource syscalls occur here.
                let no_core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                if libc::setrlimit(libc::RLIMIT_CORE, &no_core) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                for (index, source) in mapping.iter().enumerate() {
                    if libc::dup2(*source, 3 + index as i32) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for source in &mapping { libc::close(*source); }
                Ok(())
            });
        }
        let spawned = command.spawn();
        drop(high); drop(reserved);
        let mut child = spawned.map_err(|_| "one-shot wrapper spawn")?;
        // Pipe backpressure bounds pending kernel bytes. Read each stream into
        // bounded memory while the child runs; do not cap all regular-file
        // writes with RLIMIT_FSIZE, which would also damage the SQLite path.
        let outcome = (|| {
            let mut stdout = child.stdout.take().ok_or("child stdout pipe missing")?;
            let mut stderr = child.stderr.take().ok_or("child stderr pipe missing")?;
            for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                need(flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0,
                    "child pipe nonblocking setup")?;
            }
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut stdout_eof = false;
            let mut stderr_eof = false;
            let mut status = None;
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if !stdout_eof { stdout_eof = drain_pipe(&mut stdout, &mut out)?; }
                if !stderr_eof { stderr_eof = drain_pipe(&mut stderr, &mut err)?; }
                if status.is_none() { status = child.try_wait().map_err(|_| "one-shot labd wait failure")?; }
                if let Some(status) = status {
                    if stdout_eof && stderr_eof {
                        need(status.code() == Some(1), "real labd must exit exactly one")?;
                        break Ok((out, err));
                    }
                }
                need(Instant::now() < deadline, "one-shot labd/output deadline")?;
                std::thread::sleep(Duration::from_millis(5));
            }
        })();
        if outcome.is_err() { let _ = child.kill(); let _ = child.wait(); }
        outcome
    }
    fn drain_pipe(reader: &mut impl Read, raw: &mut Vec<u8>) -> Result<bool> {
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => return Ok(true),
                Ok(n) => {
                    need(raw.len() + n <= OUTPUT_MAX as usize, "child diagnostic output cap")?;
                    raw.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("child diagnostic pipe read"),
            }
        }
    }
    fn verify_diagnostics(stdout: &[u8], stderr: &[u8], canaries: &[&[u8]]) -> Result<()> {
        need(stdout.is_empty(), "negative startup stdout must be empty")?;
        for canary in canaries {
            need(!stdout.windows(canary.len()).any(|w| w == *canary)
                && !stderr.windows(canary.len()).any(|w| w == *canary), "generated private canary in diagnostics")?;
        }
        let text = std::str::from_utf8(stderr).map_err(|_| "startup diagnostic encoding")?;
        let lines: Vec<_> = text.lines().collect();
        need(lines.len() == 2 && lines[1] == "labd: named startup refused (inspection)",
            "unexpected real CLI refusal")?;
        let report = parse(lines[0].strip_prefix("labd: ").ok_or("startup report prefix")?.as_bytes())?;
        need(report == json!({"profile":"named_startup_refused_v1","stage":"inspection",
            "private_retention_complete":true,"manager_cleanup":"nothing_pending",
            "service_stopped_by_cleanup":false,"automatic_retry":false}),
            "real CLI did not report complete private failure retention")
    }
    fn digest_files(path: &Path) -> Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for item in std::fs::read_dir(path).map_err(|_| "generated archive inventory")? {
            let item = item.map_err(|_| "generated archive entry")?;
            need(names.len() < 32, "generated archive inventory bound")?;
            let name = item.file_name().into_string().map_err(|_| "generated archive filename")?;
            if name == ".sagrada-publication-allowance-v2" { continue; }
            need(digest_name(&name) && item.file_type().map_err(|_| "generated archive type")?.is_file(),
                "unexpected generated archive entry")?;
            need(names.insert(name), "duplicate generated archive name")?;
        }
        Ok(names)
    }
    fn expected_parts(selector: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut original = vec![("selector-original", selector.to_vec()),
            ("control-sandbox-runtime", RUNTIME.to_vec())];
        let refs = |parts: &[(&str, Vec<u8>)]| -> Vec<Value> {
            parts.iter().map(|(name, raw)| json!({"name":name,
                "sha256":sagrada_lab::sha256(raw),"size_bytes":raw.len()})).collect()
        };
        let inspection = record(&json!({"schema_version":2,"profile":"unqualified_systemd_inspect_failure_v2",
            "diagnostic_code":"runtime_document","production_source_established":false,"parts":refs(&original)}))?;
        original.push(("inspection-failure", inspection));
        let startup = record(&json!({"schema_version":2,"profile":"systemd_sandbox_startup_failure_v2",
            "diagnostic_code":"inspection","startup_complete":false,"parts":refs(&original)}))?;
        original.push(("startup-failure", startup));
        Ok(original.into_iter().map(|(name, raw)| (name.into(), raw)).collect())
    }
    fn verify_store(scope: &Path, before: &StoreInfo,
        guard_before: &lab_artifacts::PartitionedPublicationStatusV2,
        selector: &[u8], canaries: &[&[u8]]) -> Result<String> {
        let db = scope.join("lab.db");
        // Reopen the SAME generated Store. Open already verifies replay; the
        // explicit second verification and reads below do not mutate custody.
        let store = Store::open(&db, GENERATION).map_err(|_| "same generated Store reopen/verify")?;
        store.verify().map_err(|_| "same generated Store explicit verification")?;
        let after = store.info().map_err(|_| "reopened Store info")?;
        need(before.sequence == 0 && after.generation == before.generation && after.sequence == 1
            && after.head != before.head, "only one custody sequence may be added")?;
        let archives = ArchiveStore::open(&archive_path(&db)).map_err(|_| "generated archive reopen")?;
        let names = digest_files(archives.root())?;
        let seed_sha = sagrada_lab::sha256(SEED);
        let expected = expected_parts(selector)?;
        let mut found = None;
        for sha in &names {
            if let Some(entity) = store.entity(&format!("startup_failure:{sha}"))
                .map_err(|_| "startup custody entity read")? {
                need(found.is_none() && entity.kind == "startup_failure" && entity.version == 1,
                    "startup custody entity identity")?;
                let data: custody::RetainedData = serde_json::from_value(entity.data)
                    .map_err(|_| "startup custody record decode")?;
                need(entity.key == format!("startup_failure:{sha}") && data.manifest.sha256 == *sha,
                    "startup custody manifest key")?;
                found = Some(data);
            }
        }
        let data = found.ok_or("canonical startup custody record missing")?;
        custody::validate_manifest(&data.document).map_err(|_| "custody manifest validation")?;
        need(data.document.generation == GENERATION && data.document.observed_head == before.head
            && data.document.observed_sequence == before.sequence && data.document.stage == "inspection"
            && data.document.archive_guard_sha256 == guard_before.stable_identity_sha256
            && data.document.parts.len() == expected.len(), "custody context differs")?;
        let manifest = record(&serde_json::to_value(&data.document).map_err(|_| "custody manifest encoding")?)?;
        need(archives.read(&data.manifest.sha256).map_err(|_| "private manifest read")? == manifest
            && manifest.len() as u64 == data.manifest.size_bytes, "exact private custody manifest")?;
        for part in &data.document.parts {
            let raw = archives.read(&part.sha256).map_err(|_| "private original read")?;
            need(expected.get(&part.name) == Some(&raw) && part.size_bytes == raw.len() as u64
                && part.sha256 == sagrada_lab::sha256(&raw), "private original differs from actual early failure")?;
            for canary in canaries {
                need(!raw.windows(canary.len()).any(|w| w == *canary), "private key/token leaked into retained originals")?;
            }
        }
        let references = custody::archive_references(&data).map_err(|_| "canonical archive references")?;
        let mut all_expected: BTreeSet<_> = references.keys().cloned().collect();
        all_expected.insert(seed_sha.clone());
        need(names == all_expected && archives.read(&seed_sha).map_err(|_| "fixture seed read")? == SEED,
            "unaccounted generated archive object")?;
        for (sha, size) in &references {
            let raw = archives.read(sha).map_err(|_| "classified private archive read")?;
            let entity = store.entity(&format!("private_archive:{sha}"))
                .map_err(|_| "private classification read")?.ok_or("private classification missing")?;
            need(raw.len() as u64 == *size && sagrada_lab::sha256(&raw) == *sha
                && entity.kind == "private_archive" && entity.version == 1
                && entity.key == format!("private_archive:{sha}")
                && entity.data == json!({"sha256":sha,"bytes":size,"classification":custody::PRIVATE_CLASS})
                && store.require_public_artifact(sha).is_err(), "exact private canonical classification")?;
        }
        let receipt = store.receipt(&format!("startup-failure-{}", data.manifest.sha256))
            .map_err(|_| "startup custody receipt read")?.ok_or("startup custody receipt missing")?;
        need(receipt.sequence == 1 && receipt.head == after.head && receipt.outcome == json!({
            "entity_key":format!("startup_failure:{}",data.manifest.sha256),"version":1,
            "manifest_sha256":data.manifest.sha256,"stage":"inspection",
            "retained_parts":expected.len(),"startup_complete":false}), "only closed custody receipt expected")?;
        // verify() replays the only sequence as the closed custody transition;
        // it cannot contain extra financial/execution writes. No budget is
        // initialized by this fixture, and no Runtime is ever constructed here.
        need(store.entity("budget:alpha").map_err(|_| "generated budget read")?.is_none(),
            "negative fixture must not establish budget authority")?;
        for suffix in [".artifacts", ".provider-private"] {
            let mut path = db.as_os_str().to_os_string(); path.push(suffix);
            need(std::fs::read_dir(PathBuf::from(path)).map_err(|_| "generated other archive inventory")?
                .next().is_none(), "negative fixture published outside private archive")?;
        }
        let guard_after = archives.partitioned_publication_status().map_err(|_| "post-failure guard status")?;
        let bytes: u64 = references.values().sum();
        need(guard_after.plan == guard_before.plan
            && guard_after.stable_identity_sha256 == guard_before.stable_identity_sha256
            && guard_after.baseline_payload_bytes == guard_before.baseline_payload_bytes
            && guard_after.baseline_files == guard_before.baseline_files
            && guard_after.old_collection_charged == guard_before.old_collection_charged
            && guard_after.new_lifecycle_charged == guard_before.new_lifecycle_charged
            && guard_after.preparation_charged.maximum_payload_bytes
                == guard_before.preparation_charged.maximum_payload_bytes + 2 * bytes
            && guard_after.preparation_charged.maximum_files
                == guard_before.preparation_charged.maximum_files + 2 * references.len() as u64
            && guard_after.publication_attempts == guard_before.publication_attempts + references.len() as u64,
            "only exact Preparation charges may advance")?;
        need(store.info().map_err(|_| "post-verification info")? == after,
            "recovery verification mutated the Store")?;
        Ok(data.manifest.sha256)
    }
    fn controller(binary: &Path, sha: &str) -> Result<()> {
        need(matches!(std::fs::symlink_metadata(SELECTOR), Err(e)
            if e.kind() == std::io::ErrorKind::NotFound), "fixed selector must be absent before fixture")?;
        let _binary = pinned_binary(binary, sha)?;
        // Pinned tempfile 3.27 forwards this to DirBuilder::mode at mkdir.
        // Exact root/0700 validation still precedes every generated data file.
        let scope = tempfile::Builder::new().prefix(PREFIX)
            .permissions(std::fs::Permissions::from_mode(0o700)).tempdir_in("/tmp")
            .map_err(|_| "fresh generated /tmp scope")?;
        scope_ok(scope.path())?;
        let db = scope.path().join("lab.db");
        let store = Store::create(&db, GENERATION).map_err(|_| "generated Store creation")?;
        let archives = ArchiveStore::open(&archive_path(&db)).map_err(|_| "generated archive open")?;
        archives.put_with_partitioned_allowance(SEED, &plan()).map_err(|_| "explicit fixture V2 guard installation")?;
        let before = store.info().map_err(|_| "generated initial info")?;
        let guard_before = archives.partitioned_publication_status().map_err(|_| "generated guard status")?;
        let preflight = store.prepare_startup_failure_retention().map_err(|_| "generated V2 Preparation preflight")?;
        need(store.info().map_err(|_| "generated post-preflight info")? == before,
            "preflight must not commit or reserve")?;
        drop(preflight); drop(archives); drop(store);
        let nonce = sagrada_lab::sha256(scope.path().as_os_str().as_encoded_bytes());
        let token = format!("generated-owner-token-{nonce}");
        let key = format!("generated-not-a-real-TLS-key-canary-{nonce}");
        let _token_fd = private_file(&scope.path().join("owner-token"), token.as_bytes())?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| "generated real worker TCP listener")?;
        let mut sources: Vec<OwnedFd> = vec![listener.into()];
        for role in ROLES.into_iter().skip(1) {
            let bytes: &[u8] = if role == InputRole::WorkerTlsKey { key.as_bytes() } else { RUNTIME };
            sources.push(private_file(&scope.path().join(role.name()), bytes)?);
        }
        let selector = record(&json!({"schema_version":2,"profile":"fixed_modal_sandbox_bootstrap_hashes_v2",
            "runtime_sha256":sagrada_lab::sha256(RUNTIME),"sidecar_config_sha256":sagrada_lab::sha256(RUNTIME),
            "enrollment_command_sha256":null}))?;
        let mut held_selector = SelectorGuard::install(selector.clone())?;
        let outcome = (|| {
            let (stdout, stderr) = spawn_cli(scope.path(), binary, sha, &sources)?;
            verify_diagnostics(&stdout, &stderr, &[key.as_bytes(), token.as_bytes()])?;
            verify_store(scope.path(), &before, &guard_before, &selector, &[key.as_bytes(), token.as_bytes()])
        })();
        drop(sources);
        let selector_cleanup = held_selector.cleanup();
        let selector_absent = matches!(std::fs::symlink_metadata(SELECTOR), Err(e)
            if e.kind() == std::io::ErrorKind::NotFound);
        let scope_cleanup = scope.close().map_err(|_| "generated /tmp cleanup");
        selector_cleanup?;
        need(selector_absent, "fixed selector remains after fixture")?;
        scope_cleanup?;
        let manifest = outcome?;
        println!("{}", json!({"schema_version":1,"profile":"real_labd_systemd_startup_failure_fixture_v2",
            "labd_sha256":sha,"named_fds":8,"actual_cli_exit_code":1,
            "private_retention_complete":true,"same_store_reopen_verified":true,"custody_sequence_increment":1,
            "manifest_sha256":manifest,"cleanup_complete":true,"systemd_origin_qualified":false,
            "sdk_called":false,"provider_called":false,"compute_started":false,"live_learning_cycle_qualified":false}));
        Ok(())
    }
}
