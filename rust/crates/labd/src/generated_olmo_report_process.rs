//! Disposable CPU report transport qualification. Available only in the
//! rehearsal build; deliberately separate from every production startup mode.
use crate::{
    worker_tls::{PreparedWorkerTls, WorkerOnlyRouter},
    AppState,
};
use lab_core::{olmo::Role, LabError};
use lab_store::{olmo_report_fixture::GENERATION, Store};
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
fn invalid() -> LabError {
    LabError::Invalid("Generated report process refused".into())
}
fn read(dir: &Path, name: &str, cap: u64) -> Result<Vec<u8>, LabError> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(name))
        .map_err(|_| invalid())?;
    let m = file.metadata().map_err(|_| invalid())?;
    if !m.is_file() || m.len() > cap || m.len() == 0 || m.nlink() != 1 {
        return Err(invalid());
    }
    let mut b = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut b)
        .map_err(|_| invalid())?;
    if b.len() as u64 != m.len() {
        return Err(invalid());
    }
    Ok(b)
}
fn publish(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), LabError> {
    let final_path = dir.join(name);
    if final_path.exists() {
        return Err(invalid());
    }
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| invalid())?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| invalid())?;
    drop(file);
    fs::rename(tmp, final_path).map_err(|_| invalid())
}
pub async fn run(dir: &Path, custody: &Path) -> Result<(), LabError> {
    let m = fs::symlink_metadata(dir).map_err(|_| invalid())?;
    if !dir.is_absolute() || m.file_type().is_symlink() || !m.is_dir() || m.mode() & 0o777 != 0o700
    {
        return Err(invalid());
    }
    let private = fs::symlink_metadata(custody).map_err(|_| invalid())?;
    if !custody.is_absolute()
        || !private.is_dir()
        || private.file_type().is_symlink()
        || private.mode() & 0o777 != 0o700
        || (private.dev(), private.ino()) == (m.dev(), m.ino())
        || dir.starts_with(custody)
        || custody.starts_with(dir)
    {
        return Err(invalid());
    }
    let db = custody.join("disposable-report.db");
    if db.exists() {
        return Err(invalid());
    }
    let store = Store::create(&db, GENERATION)?;
    let store = Arc::new(Mutex::new(store));
    let state = AppState {
        store: store.clone(),
        token: Arc::new(Vec::new()),
        science_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        tiny: None,
        provider: None,
        handoff: None,
        activation: None,
        existing_host_inspector: None,
        exposure: None,
        remote_worker: Arc::new(crate::remote_worker::RemoteWorkerIngress::unavailable()),
    };
    let worker = WorkerOnlyRouter(crate::olmo_publication::routes().with_state(state), None);
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|_| invalid())?;
    listener.set_nonblocking(true).map_err(|_| invalid())?;
    let port = listener.local_addr().map_err(|_| invalid())?.port();
    let tls = PreparedWorkerTls::generated_olmo_report_fixture(
        listener,
        vec![
            read(custody, "leaf.der", 65536)?,
            read(custody, "ca.der", 65536)?,
        ],
        read(custody, "key.der", 65536)?,
    )?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(tls.serve(worker, stopped));
    let pem = String::from_utf8(read(custody, "ca.pem", 65536)?).map_err(|_| invalid())?;
    publish(
        dir,
        "ready.json",
        &serde_json::to_vec(&json!({"host":"localhost","port":port,"ca_pem":pem}))
            .map_err(|_| invalid())?,
    )?;
    for role in [Role::Writer, Role::ReadUpdate2, Role::ReadUpdate3] {
        let label = role.label();
        let scope = format!("{label}.scope.json");
        let until = tokio::time::Instant::now() + Duration::from_secs(900);
        while !dir.join(&scope).is_file() {
            if tokio::time::Instant::now() >= until || server.is_finished() {
                return Err(invalid());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let bytes = read(dir, &scope, 768 * 1024)?;
        let durable = store
            .lock()
            .map_err(|_| invalid())?
            .register_generated_report_scope(role, &bytes)?;
        publish(
            dir,
            &format!("{label}.admitted.json"),
            &serde_json::to_vec(&durable).map_err(|_| invalid())?,
        )?;
        let original = loop {
            if let Some(v) = store
                .lock()
                .map_err(|_| invalid())?
                .read_generated_report_original(role)?
            {
                break v;
            }
            if tokio::time::Instant::now() >= until || server.is_finished() {
                return Err(invalid());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        publish(dir, &format!("{label}.report.json"), &original)?;
    }
    stop.send(true).map_err(|_| invalid())?;
    server.await.map_err(|_| invalid())??;
    drop(store);
    let checked = Store::open(&db, GENERATION)?;
    let mut originals = serde_json::Map::new();
    for role in [Role::Writer, Role::ReadUpdate2, Role::ReadUpdate3] {
        let bytes = checked
            .read_generated_report_original(role)?
            .ok_or_else(invalid)?;
        if read(dir, &format!("{}.report.json", role.label()), 1024 * 1024)? != bytes {
            return Err(invalid());
        }
        originals.insert(role.label().into(), json!(sagrada_lab::sha256(&bytes)));
    }
    let info = checked.info()?;
    if info.sequence != 6 {
        return Err(invalid());
    }
    publish(dir,"done.json",&serde_json::to_vec(&json!({"schema":"generated-olmo-rust-tls-replay/1","generation":GENERATION,"events":info.sequence,"head":info.head,
        "report_sha256":originals,"reopened":true,"hosted_gpu":false,"dispatch_authorized":false})).map_err(|_|invalid())?)
}
