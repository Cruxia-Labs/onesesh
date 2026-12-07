//! Actual compiled CLI with generated SQLite/artifact inputs only. This tests
//! maintenance custody, not provider, cloud, numerical or financial authority.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use lab_artifacts::{ArchiveStore, PartitionedPublicationPlanV2, PublicationLimits};
use lab_core::{Entity, Envelope};
use lab_store::{execution::ExecutionAdmission, scientific::ScientificAdmission, Receipt, Store, StoreInfo};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs::{self, OpenOptions}, io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::{OpenOptionsExt, PermissionsExt}}, path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio}, time::{Duration, Instant}};

const MARKER: &str = ".sagrada-publication-allowance-v2";
const GENERATION: &str = "generated-archive-cli-tests";
const OUTPUT_LIMIT: usize = 64 * 1024;

fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
    Envelope { schema_version: 2, command_id: id.into(), expected_head: None,
        preconditions: keys.iter().map(|key| ((*key).into(), store.entity(key).unwrap().map_or(0, |e| e.version))).collect(),
        command_type: kind.into(), payload }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let c = command(store, id, kind, payload, keys); store.execute(&c).unwrap();
}
fn verified(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let c = command(store, id, kind, payload, keys);
    match store.execution_admission(&c).unwrap() {
        ExecutionAdmission::Pending(snapshot) => { store.execute_execution(snapshot.verify().unwrap()).unwrap(); }
        ExecutionAdmission::Retained(_) => panic!("generated command must be fresh"),
    }
}
fn retain(store: &Store, value: Value) -> String {
    store.artifacts().put(&lab_core::canonical_record_bytes(&value).unwrap()).unwrap().sha256
}

struct Fixture {
    _temp: tempfile::TempDir, db: PathBuf, plan_file: PathBuf, plan_sha256: String,
    before: StoreInfo, entities: BTreeMap<String, Entity>, receipts: BTreeMap<String, Receipt>,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new().prefix("labd-archive-cli-")
            .permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        // Canonicalize generated ancestry on macOS (/var -> /private/var).
        // The production reader itself continues to refuse symlink traversal.
        let root = temp.path().canonicalize().unwrap();
        let db = root.join("lab.db");
        let mut store = Store::create(&db, GENERATION).unwrap();
        ordinary(&mut store, "session", "session.create", json!({"session_id":"s"}), &[]);
        ordinary(&mut store, "investigation", "investigation.create",
            json!({"session_id":"s","investigation_id":"i","question":"Generated inert maintenance hold"}), &[]);
        let plan_hash = "a".repeat(64);
        ordinary(&mut store, "plan", "plan.accept", json!({"investigation_id":"i","plan_sha256":plan_hash}), &["investigation:i"]);
        ordinary(&mut store, "mode", "investigation.mode", json!({"investigation_id":"i","mode":"execution"}), &["investigation:i"]);
        let specification = store.artifacts().put(b"generated inert specification").unwrap().sha256;
        let instrument = store.artifacts().put(b"generated inert instrument; never consumed").unwrap().sha256;
        let request = store.artifacts().put(b"generated inert request; no provider").unwrap().sha256;
        for (id, hash) in [("spec", &specification), ("instrument", &instrument), ("request", &request)] {
            let c = command(&store, &format!("grant-{id}"), "science.grant",
                json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":true}),
                &[&format!("scientific_grant:{id}")]);
            match store.scientific_admission(&c).unwrap() {
                ScientificAdmission::Pending(snapshot) => { store.execute_scientific(snapshot.verify().unwrap()).unwrap(); }
                _ => panic!("generated grant must be fresh"),
            }
        }
        // Ordinary disposable approval/submit APIs create a real retained hold.
        // No fixture proof constructors, start consumption or external effects.
        let approval = retain(&store, json!({"schema_version":1,"budget_id":"b",
            "ceiling_nano_usd":1000,"released_nano_usd":1000}));
        verified(&mut store, "budget", "authority.install", json!({"budget_id":"b","approval_sha256":approval}), &["budget:b"]);
        let scope = retain(&store, json!({"schema_version":1,"investigation_id":"i","plan_sha256":plan_hash,"budget_id":"b",
            "entries":[{"specification_sha256":specification,"instrument_sha256":instrument,"request_sha256":request,
                "resource_class":"cpu","maximum_reservation_nano_usd":100,"grant_ids":["spec","instrument","request"]}]}));
        verified(&mut store, "scope", "execution.scope_admit", json!({"scope_id":"scope","investigation_id":"i","scope_sha256":scope}),
            &["execution_scope:scope","investigation:i","budget:b","scientific_grant:spec","scientific_grant:instrument","scientific_grant:request"]);
        verified(&mut store, "submit", "execution.submit", json!({"execution_id":"e","attempt_id":"a","scope_id":"scope",
            "specification_sha256":specification,"instrument_sha256":instrument,"request_sha256":request,
            "resource_class":"cpu","reservation_nano_usd":100,"replication_of":null}),
            &["execution_scope:scope","budget:b","execution:e","attempt:a","scientific_grant:spec","scientific_grant:instrument","scientific_grant:request"]);
        ordinary(&mut store, "pause", "lab.pause", json!({"paused":true}), &["lab:control"]);
        assert_eq!(store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"], "100");
        assert_eq!(store.entity("budget:b").unwrap().unwrap().data["totals"]["spent_nano_usd"], "0");
        let entities = ["lab:control", "budget:b", "execution:e", "attempt:a", "execution_scope:scope"]
            .into_iter().map(|key| (key.to_owned(), store.entity(key).unwrap().unwrap())).collect();
        let receipts = ["budget", "submit", "pause"].into_iter()
            .map(|id| (id.to_owned(), store.receipt(id).unwrap().unwrap())).collect();
        let before = store.info().unwrap();
        drop(store); // The real CLI must acquire this SAME Store's writer lock.
        let limits = |bytes, files| PublicationLimits { maximum_payload_bytes: bytes, maximum_files: files };
        let selected = PartitionedPublicationPlanV2 { allocation_identity_sha256: "b".repeat(64),
            baseline_ceiling: limits(1024 * 1024, 64), preparation_growth: limits(256 * 1024 * 1024, 128),
            old_collection_growth: limits(1024 * 1024, 16), new_lifecycle_growth: limits(1024 * 1024, 16) };
        let raw = lab_core::canonical_record_bytes(&serde_json::to_value(selected).unwrap()).unwrap();
        let plan_file = root.join("plan.json");
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&plan_file).unwrap();
        file.write_all(&raw).unwrap(); file.set_permissions(fs::Permissions::from_mode(0o400)).unwrap(); file.sync_all().unwrap();
        Self { _temp: temp, db, plan_file, plan_sha256: sagrada_lab::sha256(&raw), before, entities, receipts }
    }
    fn archive(&self) -> ArchiveStore {
        let mut path = self.db.as_os_str().to_os_string(); path.push(".legacy-private");
        ArchiveStore::open(Path::new(&path)).unwrap()
    }
    fn assert_unchanged(&self) {
        // Store::open performs actual historical replay, not just a tip query.
        let store = Store::open(&self.db, GENERATION).unwrap();
        assert_eq!(store.info().unwrap(), self.before);
        for (key, value) in &self.entities { assert_eq!(store.entity(key).unwrap().as_ref(), Some(value)); }
        for (id, value) in &self.receipts { assert_eq!(store.receipt(id).unwrap().as_ref(), Some(value)); }
    }
    fn invoke(&self, expected_head: &str, activation: Option<(&str, &str)>) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_labd"));
        c.arg("install-archive-guard-v2").arg("--db").arg(&self.db)
            .arg("--generation").arg(GENERATION).arg("--plan-file").arg(&self.plan_file)
            .arg("--plan-sha256").arg(&self.plan_sha256).arg("--expected-head").arg(expected_head)
            .arg("--expected-sequence").arg(self.before.sequence.to_string())
            .env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some((key, value)) = activation { c.env(key, value); }
        bounded(c)
    }
}

struct Output { status: ExitStatus, stdout: Vec<u8>, stderr: Vec<u8> }
fn drain(pipe: &mut impl Read, bytes: &mut Vec<u8>) -> std::io::Result<bool> {
    let mut chunk = [0; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(n) if bytes.len() + n <= OUTPUT_LIMIT => bytes.extend_from_slice(&chunk[..n]),
            Ok(_) => return Err(std::io::Error::other("test child output exceeds cap")),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
fn bounded(mut command: Command) -> Output {
    let mut child = command.spawn().expect("generated CLI spawn");
    let result = (|| -> std::io::Result<Output> {
        let mut out = child.stdout.take().unwrap(); let mut err = child.stderr.take().unwrap();
        for fd in [out.as_raw_fd(), err.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        let mut stdout = Vec::new(); let mut stderr = Vec::new();
        let mut out_eof = false; let mut err_eof = false; let mut status = None;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if !out_eof { out_eof = drain(&mut out, &mut stdout)?; }
            if !err_eof { err_eof = drain(&mut err, &mut stderr)?; }
            if status.is_none() { status = child.try_wait()?; }
            if let Some(status) = status {
                if out_eof && err_eof { return Ok(Output { status, stdout, stderr }); }
            }
            if Instant::now() >= deadline { return Err(std::io::Error::other("test child deadline")); }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    if result.is_err() { let _ = child.kill(); let _ = child.wait(); }
    result.expect("bounded generated CLI completion")
}

#[test]
fn real_cli_installs_once_preserves_retained_holds_and_rejects_stale_or_inherited_activation() {
    let f = Fixture::new();
    assert!(fs::read_dir(f.archive().root()).unwrap().next().is_none());
    let stale = f.invoke(&"0".repeat(64), None);
    assert_eq!(stale.status.code(), Some(1)); assert!(stale.stdout.is_empty());
    assert_eq!(stale.stderr, b"labd: archive preparation Store tip differs\n");
    assert!(fs::read_dir(f.archive().root()).unwrap().next().is_none());
    f.assert_unchanged();
    // Exercise each forbidden inherited header, including an empty value.
    for pair in [("LISTEN_PID", "1"), ("LISTEN_FDS", "8"), ("LISTEN_FDNAMES", "")] {
        let refused = f.invoke(&f.before.head, Some(pair));
        assert_eq!(refused.status.code(), Some(1)); assert!(refused.stdout.is_empty());
        assert_eq!(refused.stderr, b"labd: archive maintenance selection refused\n");
        assert!(fs::read_dir(f.archive().root()).unwrap().next().is_none());
        f.assert_unchanged();
    }
    let first = f.invoke(&f.before.head, None);
    assert_eq!(first.status.code(), Some(0)); assert!(first.stderr.is_empty());
    let parsed = lab_core::decode_record_json(&first.stdout).unwrap();
    let archive = f.archive();
    let allowance = archive.partitioned_publication_status().unwrap();
    assert_eq!(allowance.baseline_payload_bytes, 0); assert_eq!(allowance.baseline_files, 0);
    for charged in [allowance.preparation_charged, allowance.old_collection_charged, allowance.new_lifecycle_charged] {
        assert_eq!(charged.maximum_payload_bytes, 0); assert_eq!(charged.maximum_files, 0);
    }
    assert_eq!(allowance.publication_attempts, 0);
    let names: Vec<_> = fs::read_dir(archive.root()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, vec![std::ffi::OsString::from(MARKER)]);
    let marker = fs::read(archive.root().join(MARKER)).unwrap(); assert_eq!(marker.len(), 288);
    assert_eq!(parsed, json!({"schema_version":1,"profile":"private_archive_maintenance_v2",
        "plan_sha256":f.plan_sha256,"status":{"store":f.before,"allowance":allowance},
        "canonical_transition":false,"service_started":false,"execution_authority":false,
        "financial_authority":false,"physical_quota_qualified":false,"automatic_retry":false}));
    f.assert_unchanged();
    let repeated = f.invoke(&f.before.head, None);
    assert_eq!(repeated.status.code(), Some(0)); assert!(repeated.stderr.is_empty());
    assert_eq!(lab_core::decode_record_json(&repeated.stdout).unwrap(), parsed);
    assert_eq!(archive.partitioned_publication_status().unwrap(), allowance);
    assert_eq!(fs::read(archive.root().join(MARKER)).unwrap(), marker);
    f.assert_unchanged();
}
