//! The owner can consume the single enrolled ticket. Both credentials can observe progress.
use super::*;
use axum::Extension;
use lab_core::olmo_setup::{paired_volume as paired, volume_markers};
use lab_store::replacement_storage::corrected_storage as previous;

pub fn prepare(fields: &BTreeMap<String, String>) -> Result<(SocketAddr, Router), LabError> {
    let mut document = read_config_json(fields, 32768)?;
    let obj = document
        .as_object_mut()
        .ok_or_else(|| LabError::Invalid("invalid recovery config".into()))?;
    let old: volume_markers::Release =
        serde_json::from_value(obj.remove("corrected_storage_release").unwrap_or_default())
            .map_err(|_| LabError::Invalid("missing previous release".into()))?;
    let release: paired::Release =
        serde_json::from_value(obj.remove("paired_volume_release").unwrap_or_default())
            .map_err(|_| LabError::Invalid("missing paired-volume release".into()))?;
    let (cfg, owner, reader) = decode_service_config(document)?;
    let store =
        Store::open_olmo_paired_volume_disk_clone(cfg.storage, cfg.checkpoint, &old, &release)?;
    check_original(&store)?;
    store.episode_return(SESSION, INVESTIGATION)?;
    store.olmo_paired_volume_progress(&release)?;
    Ok((cfg.listen, routes(store, release, owner, reader)))
}

pub(super) fn routes(
    store: Store,
    release: paired::Release,
    owner: String,
    reader: String,
) -> Router {
    let release = Arc::new(release);
    let mut reads = shared_reads()
        .merge(receipt_route(previous::CLOSE))
        .route(
            "/v2/provisioning/olmo/corrected-storage",
            get(|State(db)| with_db(db, |s| s.olmo_corrected_storage_progress())),
        )
        .route(
            "/v2/provisioning/olmo/paired-volume",
            get(
                |State(db), Extension(release): Extension<Arc<paired::Release>>| {
                    with_db(db, move |s| s.olmo_paired_volume_progress(&release))
                },
            ),
        );
    for id in paired::IDS {
        reads = reads.merge(receipt_route(id));
    }
    let commands = Router::new()
        .route("/v2/olmo/setup/command", post(operation))
        .layer(Extension(release.clone()));
    authenticated_router(
        store,
        owner,
        reader,
        reads.layer(Extension(release)),
        owner_entities(commands, true),
    )
}

async fn operation(
    State(db): State<Database>,
    Extension(release): Extension<Arc<paired::Release>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    paired::validate(&command)?;
    with_db(db, move |s| {
        s.supervised_olmo_paired_volume(&command, &release)
    })
    .await
}
