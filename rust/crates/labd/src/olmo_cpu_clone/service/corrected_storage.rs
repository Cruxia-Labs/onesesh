//! One authenticated owner and a read-only operator on the existing recovery ledger.
use super::*;
use axum::Extension;
use lab_core::olmo_setup::{mount_layout, volume_markers};
use lab_store::replacement_storage::corrected_storage as stage;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn prepare(fields: &BTreeMap<String, String>) -> Result<(SocketAddr, Router), LabError> {
    let mut document = read_config_json(fields, 32768)?;
    let release = document
        .as_object_mut()
        .and_then(|object| object.remove("corrected_storage_release"))
        .ok_or_else(|| LabError::Invalid("corrected storage release missing".into()))?;
    let release: volume_markers::Release = serde_json::from_value(release)
        .map_err(|_| LabError::Invalid("invalid corrected storage release".into()))?;
    release.validate()?;
    let (config, owner, reader) = decode_service_config(document)?;
    let store =
        Store::open_olmo_corrected_storage_disk_clone(config.storage, config.checkpoint, &release)?;
    check_original(&store)?;
    store.episode_return(SESSION, INVESTIGATION)?;
    store.olmo_corrected_storage_progress()?;
    Ok((config.listen, routes(store, release, owner, reader)))
}

pub(super) fn routes(
    store: Store,
    release: volume_markers::Release,
    owner: String,
    reader: String,
) -> Router {
    let mut reads = shared_reads()
        .merge(receipt_route(mount_layout::RECOVERY_OBSERVE_ID))
        .merge(receipt_route(stage::OPEN))
        .merge(receipt_route(stage::CLOSE))
        .route(
            "/v2/provisioning/olmo/mount-layout",
            get(|State(db)| with_db(db, |s| s.olmo_mount_layout_progress())),
        )
        .route(
            "/v2/provisioning/olmo/corrected-storage",
            get(|State(db)| with_db(db, |s| s.olmo_corrected_storage_progress())),
        );
    for id in volume_markers::RECEIPT_IDS {
        reads = reads.merge(receipt_route(id));
    }
    let commands = Router::new()
        .route("/v2/commands", post(window))
        .route("/v2/olmo/setup/command", post(operation))
        .layer(Extension(Arc::new(release)));
    authenticated_router(store, owner, reader, reads, owner_entities(commands, true))
}

async fn window(
    State(db): State<Database>,
    Extension(release): Extension<Arc<volume_markers::Release>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    stage::validate_window(&command)
        .map_err(|_| LabError::Invalid("unselected storage window command".into()))?;
    with_db(db, move |store| {
        if store.receipt(&command.command_id)?.is_none() {
            let opening = command.command_id == stage::OPEN;
            if opening {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| LabError::Storage("invalid coordinator clock".into()))?
                    .as_secs();
                if now < release.valid_from_unix_seconds || now >= release.valid_until_unix_seconds
                {
                    return Err(LabError::Conflict(
                        "storage scope is outside its time window".into(),
                    ));
                }
            } else if store.receipt(stage::OPEN)?.is_none() {
                return Err(LabError::Conflict("storage window has no opening".into()));
            }
            if !store
                .entity("lab:control")?
                .is_some_and(|e| e.data == json!({"paused":opening}))
            {
                return Err(LabError::Conflict(
                    "different current lab pause state".into(),
                ));
            }
        }
        store.execute(&command)
    })
    .await
}

async fn operation(
    State(db): State<Database>,
    Extension(release): Extension<Arc<volume_markers::Release>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    volume_markers::validate_command(&command, &release)?;
    with_db(db, move |store| {
        store.supervised_olmo_corrected_setup(&command, Some(&release))
    })
    .await
}
