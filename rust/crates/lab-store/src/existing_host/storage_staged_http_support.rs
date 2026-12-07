//! Bounded guest-only HTTP and process helpers. No production capabilities.
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
pub(super) const TOKEN: &str = "generated-disposable-staged-http-owner-token-000000000000";
pub(super) const ADDRESS: &str = "127.0.0.1:18765";
pub(super) fn request(path: &str, body: Option<&Envelope>) -> serde_json::Value {
    let (status, body) = request_status(path, body);
    assert_eq!(status, 200, "HTTP request refused: {}", body);
    body
}
pub(super) fn request_status(path: &str, body: Option<&Envelope>) -> (u16, serde_json::Value) {
    let raw = body.map(|b| record(b).unwrap()).unwrap_or_default();
    assert!(raw.len() < 1024 * 1024);
    let mut s = TcpStream::connect(ADDRESS).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(s,"{} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",if body.is_some(){"POST"}else{"GET"},raw.len()).unwrap();
    s.write_all(&raw).unwrap();
    let mut response = Vec::new();
    s.take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut response)
        .unwrap();
    assert!(response.len() <= 2 * 1024 * 1024);
    let split = response.windows(4).position(|x| x == b"\r\n\r\n").unwrap();
    let header = std::str::from_utf8(&response[..split]).unwrap();
    let status: u16 = header.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(
        !header.to_ascii_lowercase().contains("transfer-encoding:"),
        "bounded JSON should have content length"
    );
    (
        status,
        serde_json::from_slice(&response[split + 4..]).unwrap(),
    )
}
// Only the just-spawned disposable daemon PID is inspected. Bounded kernel
// counters/state, no environment, descriptors, credentials or process memory.
fn startup_diagnostic(pid: u32, elapsed: Duration, status: Option<std::process::ExitStatus>, full: bool, provider: bool) {
    let read = |name: &str| -> String {
        match fs::File::open(format!("/proc/{pid}/{name}")) {
            Ok(file) => {
                let mut bytes = Vec::new();
                match file.take(4097).read_to_end(&mut bytes) {
                    Ok(_) if bytes.len() <= 4096 => String::from_utf8_lossy(&bytes).into_owned(),
                    Ok(_) => "bounded proc diagnostic exceeded4096".into(),
                    Err(error) => format!("read error: {error}"),
                }
            }
            Err(error) => format!("open error: {error}"),
        }
    };
    let raw_status = read("status");
    let selected_status: Vec<_> = raw_status.lines().filter(|line|
        ["State:", "VmRSS:", "VmPeak:", "Threads:", "voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:"].iter().any(|key| line.starts_with(key))).collect();
    eprintln!("DISPOSABLE_DAEMON_STARTUP_FAILURE {}", serde_json::json!({
        "pid":pid,"elapsed_ms":elapsed.as_millis(),"child_status":status.map(|s|s.to_string()),
        "full_storage_selected":full,"provider_selected":provider,
        "readiness_deadline_seconds":10,"status":selected_status,
        "stat":read("stat"),"io":read("io"),"wait_channel":read("wchan"),
        "stderr":"inherited unchanged; no captured stderr buffer", "startup_phase":"before TCP readiness; internal daemon phase not observed"
    }));
}
pub(super) struct Daemon {
    child: Child,
}
impl Daemon {
    pub(super) fn start(
        db: &Path,
        generation: &str,
        full: Option<(&str, &str, &str, &Path)>,
    ) -> Self {
        Self::start_with_provider(db, generation, full, None)
    }
    pub(super) fn start_with_provider(
        db: &Path,
        generation: &str,
        full: Option<(&str, &str, &str, &Path)>,
        provider: Option<(&Path, &str)>,
    ) -> Self {
        let path = PathBuf::from(std::env::var_os("ONESESH_HTTP_DAEMON_INSTALLED").unwrap());
        let token = db.parent().unwrap().join("http-owner-token");
        if !token.exists() {
            fs::write(&token, TOKEN).unwrap();
            fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut cmd = Command::new(&path);
        cmd.args(["serve", "--db"])
            .arg(db)
            .args(["--generation", generation, "--token-file"])
            .arg(&token)
            .args([
                "--listen",
                ADDRESS,
                "--activation-config",
                "/opt/onesesh-staged-fixture/control/verifier.json",
            ]);
        if let Some((config, dbprofile, canonical, workspace)) = full {
            cmd.args([
                "--fixed-tiny-config",
                crate::tiny_release::MIXED_SENDER_PATH,
                "--required-database-profile-sha256",
                dbprofile,
                "--required-canonical-storage-plan-sha256",
                canonical,
                "--existing-host-storage-v3",
                "/opt/onesesh-staged-storage/config.json",
                "--existing-host-storage-v3-sha256",
                config,
                "--existing-host-collector-client",
                "/opt/onesesh-staged-fixture/control/collector-client.json",
            ]);
            // The provider owns the mapped Capacity; the inspector shares it.
            // Legacy no-provider fixtures retain their explicit root selection.
            if provider.is_none() {
                cmd.arg("--existing-host-workspace-root").arg(workspace);
            }
        }
        if let Some((config, geometry_hash)) = provider {
            assert!(full.is_some());
            cmd.arg("--provider-config").arg(config).args([
                crate::provider_workspace::GEOMETRY_ARGUMENT,
                "/opt/onesesh-staged-storage/workspace-geometry.json",
                crate::provider_workspace::HASH_ARGUMENT,
                geometry_hash,
            ]);
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        eprintln!(
            "GENERATED_HTTP_DAEMON_PID={} image={}",
            child.id(),
            path.display()
        );
        let mut result = Self { child };
        let began = Instant::now();
        let end = began + Duration::from_secs(10);
        loop {
            let status = result.child.try_wait().unwrap();
            if status.is_some() {
                startup_diagnostic(result.child.id(), began.elapsed(), status, full.is_some(), provider.is_some());
                panic!("daemon exited before listen");
            }
            if TcpStream::connect(ADDRESS).is_ok() {
                eprintln!("DISPOSABLE_DAEMON_TCP_READY pid={} elapsed_ms={} full={} provider={}", result.child.id(), began.elapsed().as_millis(), full.is_some(), provider.is_some());
                break;
            }
            if Instant::now() >= end {
                startup_diagnostic(result.child.id(), began.elapsed(), result.child.try_wait().unwrap(), full.is_some(), provider.is_some());
                panic!("daemon did not listen within unchanged10s deadline");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        result
    }
    pub(super) fn fact(&self, boot: &str) -> crate::held_self_image::SelfImageFact {
        daemon_fact(self.child.id(), boot)
    }
    pub(super) fn stop(mut self) {
        assert_eq!(
            unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) },
            0
        );
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                assert!(s.success());
                break;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
pub(super) fn daemon_fact(pid: u32, boot: &str) -> crate::held_self_image::SelfImageFact {
    let path = PathBuf::from(std::env::var_os("ONESESH_HTTP_DAEMON_INSTALLED").unwrap());
    let raw = fs::read(&path).unwrap();
    let m = fs::metadata(&path).unwrap();
    if pid > 0 {
        let running = fs::metadata(format!("/proc/{pid}/exe")).unwrap();
        assert_eq!(
            (running.dev(), running.ino(), running.len()),
            (m.dev(), m.ino(), m.len())
        );
    }
    assert!(raw.len() <= 64 * 1024 * 1024);
    assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (0, 0, 0o555));
    crate::held_self_image::SelfImageFact {
        schema_version: 1,
        profile: "held_rust_caller_executable_file_v1".into(),
        provenance: "rust_caller_proc_self_exe".into(),
        installed_path: path.to_string_lossy().into(),
        sha256: sagrada_lab::sha256(&raw),
        bytes: m.len(),
        device: m.dev(),
        inode: m.ino(),
        pid,
        uid: 11001,
        gid: 11001,
        boot_id: boot.into(),
        mapped_memory_verified: false,
        collector_measured_running_image: false,
    }
}

/// Root-owned generated worker endpoint: retains a bound refusal, loses the
/// first acknowledgement, then serves that exact record on collection only.
/// No container, numerical child or checkpoint loader is started.
pub(super) struct RefusalWorker {
    listener: std::os::unix::net::UnixListener,
    retained: Option<(String, serde_json::Value, Vec<u8>)>,
}
impl RefusalWorker {
    pub(super) fn install() -> Self {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new("/run/onesesh-tiny-host-v2.sock");
        assert!(!path.exists());
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(c.as_ptr(), 0, 11001) }, 0);
        fs::set_permissions(path, fs::Permissions::from_mode(0o660)).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self {
            listener,
            retained: None,
        }
    }
    pub(super) fn serve(&mut self, collect: bool, supervisor: &str) {
        use std::os::fd::AsRawFd;
        let started = Instant::now();
        if collect { eprintln!("WORKER_COLLECTION_PHASE label=accept event=begin elapsed_ms=0"); }
        let end = started + Duration::from_secs(30);
        let mut stream = loop {
            match self.listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < end);
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        };
        if collect { eprintln!("WORKER_COLLECTION_PHASE label=accept event=end elapsed_ms={}", started.elapsed().as_millis()); }
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut peer as *mut libc::ucred).cast(),
                    &mut size,
                )
            },
            0
        );
        assert_eq!((peer.uid, peer.gid), (11001, 11001));
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = Vec::new();
        (&mut stream)
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 1024 * 1024);
        let at = bytes.iter().position(|b| *b == b'\n').unwrap();
        let header = std::str::from_utf8(&bytes[..at]).unwrap();
        let parts: Vec<_> = header.split(' ').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "1sesh-tiny-host-v1");
        assert_eq!(parts[2], supervisor);
        let packet: serde_json::Value = lab_core::decode_record_json(&bytes[at + 1..]).unwrap();
        if !collect {
            assert_eq!(parts[1], "start");
            assert!(parts[3].parse::<u64>().unwrap() > 0);
            assert!(self.retained.is_none());
            let result = serde_json::json!({"schema_version":1,"execution_binding":packet["execution_binding"],"request_sha256":packet["expected_request_sha256"],"release_sha256":packet["release"]["release_sha256"],"manifest_sha256":null,"outcome":"refused","diagnostic_code":"generated_guest_refusal_no_worker","child_started":false,"child_reaped":false,"checker_started":false,"checker_reaped":false,"structural_load_verified":false,"output_manifest_verified":false,"model_accepted":false,"scientific_validity_established":false,"elapsed_ns":0,"local_cost_nano_usd":0,"artifacts":[]});
            self.retained = Some((
                sagrada_lab::sha256(&bytes[at + 1..]),
                packet["execution_binding"].clone(),
                record(&result).unwrap(),
            ));
            // Intentional lost acknowledgement: accepted packet and terminal refusal
            // remain retained here. The daemon must leave its start unresolved.
        } else {
            assert_eq!(parts[1], "collect");
            assert_eq!(parts[3], "0");
            let (hash, binding, result) = self.retained.as_ref().unwrap();
            assert_eq!(&packet["execution_binding"], binding);
            assert_eq!(packet["input_packet_sha256"], serde_json::json!(hash));
            eprintln!("WORKER_COLLECTION_PHASE label=request_validated event=end elapsed_ms={}", started.elapsed().as_millis());
            eprintln!("WORKER_COLLECTION_PHASE label=response_send event=begin elapsed_ms={}", started.elapsed().as_millis());
            stream.write_all(result).unwrap();
            eprintln!("WORKER_COLLECTION_PHASE label=response_send event=end elapsed_ms={}", started.elapsed().as_millis());
        }
    }
    pub(super) fn cleanup(self) {
        drop(self.listener);
        fs::remove_file("/run/onesesh-tiny-host-v2.sock").unwrap();
    }
}
