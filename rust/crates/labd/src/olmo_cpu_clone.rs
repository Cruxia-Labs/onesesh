//! Supervised prepare and independent verify on the enrolled CPU successor.
//! The only external dispatch capability is a fresh consume handoff to the owner.
//! No provider transport, artifact upload, or general lab router is installed.
pub const MOUNT_LAYOUT_OBSERVATION_MODE: &str = "serve-olmo-mount-layout-observation-disk-clone";
pub const PUBLIC_WORKSPACE_MODE:&str="serve-olmo-public-workspace-disk-clone";
pub const PAIRED_VOLUME_MODE:&str="serve-olmo-paired-volume-disk-clone";
pub const CORRECTED_STORAGE_MODE: &str = "serve-olmo-corrected-storage-disk-clone";
pub const MOUNT_LAYOUT_MODE: &str = "serve-olmo-mount-layout-disk-clone";
pub const MODE: &str = "serve-olmo-cpu-disk-clone";

#[cfg(target_os = "linux")]
pub use service::{
    public_workspace::prepare as prepare_public_workspace,
    paired_volume::prepare as prepare_paired_volume,
    corrected_storage::prepare as prepare_corrected_storage,
    mount_layout::{
        prepare as prepare_mount_layout, prepare_observation as prepare_mount_layout_observation,
    },
    prepare,
};

#[cfg(target_os = "linux")]
mod service {
    pub(super) mod public_workspace;
    pub(super) mod paired_volume;
    pub(super) mod corrected_storage;
    pub(super) mod mount_layout;
    use crate::*;
    use axum::extract::rejection::BytesRejection;
    use lab_core::{olmo_setup::root_recovery as root, olmo_setup_effect::Step};
    use lab_store::replacement_storage::{
        validate_olmo_cpu_command, ForwardDiskCheckpoint, PausedDiskEnrollment, CPU_WINDOW_CLOSE,
    };
    use serde_json::{json, Value};
    use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};

    const ORIGINAL: &str = "olmo-setup-after-seed-recovery-close-01";
    const ORIGINAL_REQUEST: &str =
        "6a805f130f995f0ee16ea6c831740d3c33e77654a311e498136c30f81188afd1";
    const SESSION: &str = "olmo-import-d80b92c49b58a878414da8fd-session";
    const INVESTIGATION: &str = "olmo-import-d80b92c49b58a878414da8fd-bookkeeping";
    const PREPARE_SELECTION: &str =
        "9748a04eeceb335f288da01f08752f287aee63e08976445e66bf5c781ca29f1d";
    const SETUP_KEY: &str = lab_core::olmo_setup::KEY;
    type Database = Arc<Mutex<Store>>;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReadScope {
        session: String,
        investigation: String,
        receipt: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        schema_version: u32,
        listen: SocketAddr,
        token_file: PathBuf,
        read_token_file: PathBuf,
        storage: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
        scope: ReadScope,
    }

    fn read_service_config(
        fields: &BTreeMap<String, String>,
    ) -> Result<(Config, String, String), LabError> {
        decode_service_config(read_config_json(fields, 16384)?)
    }

    fn read_config_json(fields: &BTreeMap<String, String>, limit: usize) -> Result<Value, LabError> {
        let bytes =
            worker_tls::manager_read(std::path::Path::new(&fields["--recovery-config"]), limit)?;
        if sagrada_lab::sha256(&bytes) != fields["--recovery-config-sha256"] {
            return Err(LabError::Invalid(
                "CPU recovery config digest differs".into(),
            ));
        }
        lab_core::decode_record_json(&bytes)
    }

    fn decode_service_config(record: Value) -> Result<(Config, String, String), LabError> {
        let c: Config = serde_json::from_value(record)
            .map_err(|_| LabError::Invalid("invalid CPU recovery config".into()))?;
        if c.schema_version != 1
            || !c.listen.ip().is_loopback()
            || c.listen.port() == 0
            || c.scope.session != SESSION
            || c.scope.investigation != INVESTIGATION
            || c.scope.receipt != ORIGINAL
            || c.token_file == c.read_token_file
        {
            return Err(LabError::Invalid(
                "unexpected CPU recovery listener, credentials or read scope".into(),
            ));
        }
        let owner = read_token(&c.token_file)?;
        let reader = read_token(&c.read_token_file)?;
        check_tokens(&owner, &reader)?;
        Ok((c, owner, reader))
    }

    pub fn prepare(fields: &BTreeMap<String, String>) -> Result<(SocketAddr, Router), LabError> {
        let (c, owner, reader) = read_service_config(fields)?;
        let store = Store::open_olmo_cpu_disk_clone(c.storage, c.checkpoint)?;
        check_original(&store)?;
        store.episode_return(SESSION, INVESTIGATION)?;
        // This read remains valid after prepare and verify finish. It can never issue a ticket.
        let selection = store.olmo_setup_root_recovery_selection(Step::Prepare)?;
        if selection["dispatch_authorized"] != false
            || selection["selection_sha256"] != PREPARE_SELECTION
        {
            return Err(LabError::Conflict(
                "CPU setup differs from the retained prepare selection".into(),
            ));
        }
        Ok((c.listen, routes(store, owner, reader)))
    }

    fn check_tokens(owner: &str, reader: &str) -> Result<(), LabError> {
        if !valid_private_service_token(owner)
            || !valid_private_service_token(reader)
            || owner == reader
        {
            return Err(LabError::Invalid(
                "CPU owner and reader require distinct private credentials".into(),
            ));
        }
        Ok(())
    }

    fn check_original(store: &Store) -> Result<(), LabError> {
        if !store.receipt(ORIGINAL)?.is_some_and(|r| {
            r.sequence == 1400
                && r.head == root::CLOSED
                && r.request_hash == ORIGINAL_REQUEST
                && r.outcome
                    == json!({"entity_key":"lab:control","version":root::OPEN_CONTROL_VERSION-1})
        }) {
            return Err(LabError::Conflict(
                "original CPU recovery window receipt differs".into(),
            ));
        }
        Ok(())
    }

    async fn with_db<T: Serialize + Send + 'static>(
        db: Database,
        op: impl FnOnce(&mut Store) -> Result<T, LabError> + Send + 'static,
    ) -> Result<Json<T>, ApiError> {
        let result = tokio::task::spawn_blocking(move || {
            let mut store = db
                .lock()
                .map_err(|_| LabError::Storage("CPU recovery lock poisoned".into()))?;
            op(&mut store)
        })
        .await
        .map_err(|_| LabError::Storage("CPU recovery store task unavailable".into()))?;
        Ok(Json(result?))
    }

    fn receipt_route(id: impl AsRef<str>) -> Router<Database> {
        let id = id.as_ref().to_owned();
        Router::new().route(
            &format!("/v2/receipts/{id}"),
            get(move |State(db)| {
                let id = id.clone();
                async move {
                    with_db(db, move |s| {
                        s.receipt(&id)?
                            .ok_or_else(|| LabError::NotFound("receipt unavailable".into()))
                    })
                    .await
                }
            }),
        )
    }

    fn shared_reads() -> Router<Database> {
        Router::new()
            .route("/v2/info", get(|State(db)| with_db(db, |s| s.info())))
            .route(
                "/v2/provisioning/olmo/setup-progress",
                get(|State(db)| with_db(db, Store::olmo_setup_progress)),
            )
            .route(
                &format!("/v2/sessions/{SESSION}/investigations/{INVESTIGATION}/return"),
                get(|State(db)| with_db(db, |s| s.episode_return(SESSION, INVESTIGATION))),
            )
            .merge(receipt_route(ORIGINAL))
    }

    fn routes(store: Store, owner: String, reader: String) -> Router {
        let mut commands = Router::new()
            .route("/v2/commands", post(window_command))
            .route("/v2/olmo/setup/command", post(setup_command));
        for id in [
            root::OPEN,
            CPU_WINDOW_CLOSE,
            "olmo-setup-root-prepare-01",
            "olmo-setup-root-prepare-observed-01",
            "olmo-setup-root-prepare-uncertain-01",
            "olmo-setup-root-verify-01",
            "olmo-setup-root-verify-observed-01",
            "olmo-setup-root-verify-uncertain-01",
        ] {
            commands = commands.merge(receipt_route(id));
        }
        for (label, step) in [("prepare", Step::Prepare), ("verify", Step::Verify)] {
            commands = commands.route(
                &format!("/v2/olmo/setup/root-recovery-selection/{label}"),
                get(move |State(db)| async move {
                    with_db(db, move |s| s.olmo_setup_root_recovery_selection(step)).await
                }),
            );
        }
        authenticated_router(
            store,
            owner,
            reader,
            shared_reads(),
            owner_entities(commands, false),
        )
    }

    fn owner_entities(
        mut commands: Router<Database>,
        setup_version_only: bool,
    ) -> Router<Database> {
        for key in ["lab:control", SETUP_KEY, "budget:legacy"] {
            commands = commands.route(
                &format!("/v2/entities/{key}"),
                get(move |State(db)| async move {
                    with_db(db, move |s| {
                        let e = s
                            .visible_entity(key)?
                            .ok_or_else(|| LabError::NotFound("entity unavailable".into()))?;
                        if key == "budget:legacy" {
                            let approval = e.data["approval_sha256"].as_str().ok_or_else(|| {
                                LabError::Storage("budget approval unavailable".into())
                            })?;
                            Ok(json!({"version":e.version,"data":{"approval_sha256":approval}}))
                        } else if setup_version_only && key == SETUP_KEY {
                            Ok(json!({"version":e.version}))
                        } else {
                            serde_json::to_value(e).map_err(|_| {
                                LabError::Storage("entity serialization unavailable".into())
                            })
                        }
                    })
                    .await
                }),
            );
        }
        commands
    }

    fn authenticated_router(
        store: Store,
        owner: String,
        reader: String,
        shared_reads: Router<Database>,
        commands: Router<Database>,
    ) -> Router {
        let state = Arc::new(Mutex::new(store));
        let bearer = Arc::new(owner.into_bytes());
        let read_bearer = Arc::new(reader.into_bytes());
        let read_owner = bearer.clone();
        let original_reads =
            shared_reads.layer(middleware::from_fn(move |request: Request, next: Next| {
                let owner = read_owner.clone();
                let reader = read_bearer.clone();
                async move {
                    if !single_bearer(request.headers(), &owner)
                        && !single_bearer(request.headers(), &reader)
                    {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    next.run(request).await
                }
            }));
        let commands = commands.layer(middleware::from_fn(move |request: Request, next: Next| {
            let owner = bearer.clone();
            async move {
                if !single_bearer(request.headers(), &owner) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                next.run(request).await
            }
        }));
        original_reads
            .merge(commands)
            .layer(DefaultBodyLimit::max(250_000))
            .layer(middleware::map_response(records::no_store))
            .with_state(state)
    }

    fn single_bearer(headers: &HeaderMap, token: &[u8]) -> bool {
        headers.get_all(AUTHORIZATION).iter().count() == 1
            && owner_bearer_authorized(headers, token)
    }

    async fn window_command(
        State(db): State<Database>,
        headers: HeaderMap,
        body: Result<Bytes, BytesRejection>,
    ) -> Result<Json<lab_store::Receipt>, ApiError> {
        let c: Envelope = science::parse(&headers, body)?;
        if c.command_type != "lab.pause" {
            return Err(LabError::Invalid("CPU window command required".into()).into());
        }
        validate_olmo_cpu_command(&c)?;
        with_db(db, move |s| {
            // Identical replay uses the original canonical receipt even after the window closes.
            if s.receipt(&c.command_id)?.is_none() {
                check_original(s)?;
                let opening = c.command_id == root::OPEN;
                if !opening && !s.receipt(root::OPEN)?.is_some_and(|r| r.sequence == 1401
                    && r.outcome == json!({"entity_key":"lab:control","version":root::OPEN_CONTROL_VERSION})) {
                    return Err(LabError::Conflict("CPU window has no admitted opening".into()));
                }
                if !s.entity("lab:control")?.is_some_and(|e| e.data == json!({"paused":opening})) {
                    return Err(LabError::Conflict("CPU window pause state differs".into()));
                }
            }
            s.execute(&c)
        }).await
    }

    async fn setup_command(
        State(db): State<Database>,
        headers: HeaderMap,
        body: Result<Bytes, BytesRejection>,
    ) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
        let c: Envelope = science::parse(&headers, body)?;
        if !root::is_command(&c.command_type) {
            return Err(LabError::Invalid("CPU root-recovery operation required".into()).into());
        }
        validate_olmo_cpu_command(&c)?;
        with_db(db, move |s| s.supervised_olmo_setup(&c)).await
    }

    #[cfg(test)]
    mod tests;
}
