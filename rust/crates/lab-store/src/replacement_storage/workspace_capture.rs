//! Fixed read-only projection of the independently enrolled, stopped workspace cut.
use super::*;
use crate::olmo_storage_readiness::Basis;
use fs2::FileExt;
use lab_core::olmo_setup::bound_workspace as work;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureConfig {
    pub schema: String,
    pub storage: PausedDiskEnrollment,
    pub checkpoint: ForwardDiskCheckpoint,
    pub journal: PathBuf,
    pub bound_workspace_release: work::Release,
    pub workspace_readiness_sha256: String,
}

fn entity(store: &Store, name: &str) -> Result<Value, LabError> {
    serde_json::to_value(
        store
            .entity(name)?
            .ok_or_else(|| storage("missing capture entity"))?,
    )
    .map_err(storage)
}

fn views(store: &mut Store, cfg: &CaptureConfig) -> Result<Value, LabError> {
    let tip = &cfg.checkpoint.tip;
    let release = &cfg.bound_workspace_release;
    let readiness = store.olmo_storage_readiness(
        tip,
        &Basis::BoundWorkspace {
            release: Box::new(release.clone()),
        },
    )?;
    let witness = &readiness.reference;
    require(
        lab_core::reserved_paid::digest(witness)? == cfg.workspace_readiness_sha256
            && witness.steps["verify"].observed_head == tip.head
            && witness.steps["verify"].observed_sequence == tip.sequence,
        "stopped replay differs from the independently signed-off live witness",
    )?;
    let setup = entity(store, "olmo_setup:original")?;
    let source = setup["data"]["activation_id"]
        .as_str()
        .ok_or_else(|| storage("missing setup activation"))?;
    lab_core::validate_digest(source)?;
    let key = format!("authority_activation:{source}");
    let activation = entity(store, &key)?;
    let handoff = activation["data"]["document"]["handoff_id"]
        .as_str()
        .ok_or_else(|| storage("missing handoff"))?;
    lab_core::validate_id(handoff)?;
    let pointer = format!("authority_activation_current:{handoff}");
    let image = &readiness.image_observation_id;
    let src = json!({"app":store.olmo_import_app()?, "image":store.olmo_image_receipt(image)?});
    require(
        src["app"]["app_id"] == readiness.app_id
            && src["image"]["image_id"] == readiness.image_id
            && src["app"]["observation_id"] == readiness.app_observation_id
            && src["image"]["observation_id"] == *image,
        "enrolled compute assets differ from the verified setup",
    )?;
    let mut rows = serde_json::Map::new();
    rows.insert(
        "/v2/info".into(),
        serde_json::to_value(tip).map_err(storage)?,
    );
    rows.insert("/v2/entities/olmo_setup:original".into(), setup);
    for key in ["lab:control", "budget:legacy", &pointer] {
        rows.insert(format!("/v2/entities/{key}"), entity(store, key)?);
    }
    rows.insert(format!("/v2/entities/{key}"), activation);
    rows.insert(format!("/v2/olmo/setup/prerequisite/{image}"), src);
    rows.insert(
        "/v2/operating-policy".into(),
        store.operating_policy_inspection()?,
    );
    rows.insert(
        "/v2/provisioning/olmo/setup-progress".into(),
        store.olmo_setup_progress()?,
    );
    rows.insert(
        "/v2/provisioning/olmo/bound-workspace".into(),
        store.olmo_bound_workspace_progress(release)?,
    );
    for role in witness.steps.values() {
        for id in [&role.consume_id, &role.observed_id] {
            rows.insert(
                format!("/v2/receipts/{id}"),
                serde_json::to_value(
                    store
                        .receipt(id)?
                        .ok_or_else(|| storage("receipt disappeared"))?,
                )
                .map_err(storage)?,
            );
        }
    }
    require(
        &store.info()? == tip,
        "checkpoint changed during sealed projection",
    )?;
    Ok(json!({"reference":witness,"views":rows}))
}

fn read_immutable(path: &Path) -> Result<Connection, LabError> {
    sealed_restore::absent_sidecars(path)?;
    let connection = Connection::open_with_flags(
        sealed_restore::immutable_uri(path),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(storage)?;
    connection
        .execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")
        .map_err(storage)?;
    Ok(connection)
}

/// No generic Store handle or database writer is exported. The only SQLite connection
/// constructed here uses immutable read-only mode; the shared lock also covers the physical cut.
pub fn capture(cfg: &CaptureConfig) -> Result<Value, LabError> {
    let e = &cfg.storage;
    let tip = &cfg.checkpoint.tip;
    require(
        cfg.schema == "olmo-offline-gpu-workspace-snapshot/2"
            && cfg.journal.is_absolute()
            && e.owner_uid > 0
            && e.owner_uid == unsafe { libc::geteuid() }
            && e.owner_gid > 0
            && e.owner_gid == unsafe { libc::getegid() },
        "incorrect sealed capture principal or schema",
    )?;
    cfg.bound_workspace_release.validate_production()?;
    lab_core::validate_digest(&cfg.workspace_readiness_sha256)?;
    let mount = EnrolledMount::acquire(e)?;
    let path = &e.database;
    let lock_name = lock_path(path);
    mount.check(&lock_name)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&lock_name)
        .map_err(storage)?;
    let meta = file.metadata().map_err(storage)?;
    require(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == e.owner_uid
            && meta.gid() == e.owner_gid
            && meta.mode() & 0o7777 == 0o600
            && meta.ino() == mount.check(&lock_name)?.ino(),
        "different stopped-store lock custody",
    )?;
    FileExt::try_lock_shared(&file).map_err(writer_lock_error)?;
    let cut =
        inspect_olmo_bound_workspace_storage_cut(e, &cfg.checkpoint, &cfg.bound_workspace_release)?;
    let before = mount.check(path)?;
    sealed_restore::absent_sidecars(path)?;
    let connection = read_immutable(path)?;
    require(
        read_info(&connection)? == *tip,
        "immutable reader saw a different checkpoint",
    )?;
    let (artifacts, private_artifacts, private_archives) = open_physical_roots(e, &mount)?;
    let mut store = Store {
        connection,
        _writer_lock: std::sync::Arc::new(file),
        artifacts,
        private_artifacts,
        private_archives,
        database_capacity: None,
        gpu_activation_gate: None,
        gpu_policy_storage_epoch: None,
        gpu_campaign_gate: None,
        post_campaign_episode: None,
        calibration_episode: None,
        calibration_ticket: None,
        gpu_fence_origin: None,
        gpu_store_anchor: None,
        olmo_listener: None,
        operating_mode: operating_mode::OperatingMode::normal(),
        administrative_runtime: None,
        #[cfg(feature = "writer-profile")]
        profiled_commit: None,
    };
    let mut result = views(&mut store, cfg)?;
    result["storage"] = serde_json::to_value(cut).map_err(storage)?;
    sealed_restore::absent_sidecars(path)?;
    let after = mount.check(path)?;
    require(
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && mount.check(&lock_name)?.ino() == meta.ino(),
        "sealed files changed during capture",
    )?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_workspace_capture_reads_exact_sqlite_bytes_and_rejects_sidecars() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("a #snapshot.sqlite");
        let source = Connection::open(&path).unwrap();
        source
            .execute_batch(
                "create table evidence(value text); insert into evidence values ('original');",
            )
            .unwrap();
        drop(source);
        let original = fs::read(&path).unwrap();
        let opened = read_immutable(&path).unwrap();
        let value: String = opened
            .query_row("select value from evidence", [], |r| r.get(0))
            .unwrap();
        assert_eq!(value, "original");
        assert!(opened
            .execute("update evidence set value='changed'", [])
            .is_err());
        drop(opened);
        assert_eq!(fs::read(&path).unwrap(), original);
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut side = path.as_os_str().to_owned();
            side.push(suffix);
            fs::write(&side, b"retained").unwrap();
            assert!(read_immutable(&path).is_err());
            assert_eq!(fs::read(&side).unwrap(), b"retained");
            fs::remove_file(side).unwrap();
        }
    }
}
