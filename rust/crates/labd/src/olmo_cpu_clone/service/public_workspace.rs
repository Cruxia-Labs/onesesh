//! Install one command scope from the pinned config. Both operator roles can read progress.
use super::*;
use axum::Extension;
use lab_core::olmo_setup::{bound_workspace, marker_observation, paired_volume as paired, public_workspace as workspace, volume_markers};
use lab_store::replacement_storage::corrected_storage as previous;

pub fn prepare(fields: &BTreeMap<String, String>) -> Result<(SocketAddr, Router), LabError> {
    let mut document = read_config_json(fields, 32768)?;
    let obj = document
        .as_object_mut()
        .ok_or_else(|| LabError::Invalid("invalid recovery config".into()))?;
    let old: volume_markers::Release =
        serde_json::from_value(obj.remove("corrected_storage_release").unwrap_or_default())
            .map_err(|_| LabError::Invalid("missing previous release".into()))?;
    let pair: paired::Release =
        serde_json::from_value(obj.remove("paired_volume_release").unwrap_or_default())
            .map_err(|_| LabError::Invalid("missing paired-volume release".into()))?;
    let release: workspace::Release =
        serde_json::from_value(obj.remove("public_workspace_release").unwrap_or_default())
            .map_err(|_| LabError::Invalid("missing public workspace release".into()))?;
    let diagnostic = obj.remove("marker_observation_release")
        .map(serde_json::from_value::<marker_observation::Release>)
        .transpose()
        .map_err(|_| LabError::Invalid("invalid marker observation release".into()))?;
    let successor = obj.remove("bound_workspace_release")
        .map(serde_json::from_value::<bound_workspace::Release>)
        .transpose()
        .map_err(|_| LabError::Invalid("invalid bound workspace release".into()))?;
    if successor.is_some() && diagnostic.is_none() {
        return Err(LabError::Invalid("workspace release requires its enrolled observation".into()));
    }
    if let Some(r) = &successor {
        r.validate_production()?;
    }
    let (cfg, owner, reader) = decode_service_config(document)?;
    let store = match &diagnostic {
        Some(selected) => Store::open_enrolled_workspace_profile(
            cfg.storage, cfg.checkpoint, &old, &pair, &release, selected, successor.as_ref(),
        )?,
        None => Store::open_olmo_public_workspace_disk_clone(
            cfg.storage, cfg.checkpoint, &old, &pair, &release,
        )?,
    };
    check_original(&store)?;
    store.episode_return(SESSION, INVESTIGATION)?;
    store.olmo_public_workspace_progress(&release)?;
    if let Some(selected) = &diagnostic {
        store.olmo_marker_observation_progress(selected)?;
    }
    let successor = if let Some(r) = successor {
        store.olmo_bound_workspace_progress(&r)?;
        let pin = r.sha256()?;
        Some((Arc::new(r), pin))
    } else {
        None
    };
    Ok((cfg.listen, routes(store, pair, release, diagnostic, successor, owner, reader)))
}

pub(super) fn routes(
    store: Store,
    pair: paired::Release,
    release: workspace::Release,
    diagnostic: Option<marker_observation::Release>,
    successor: Option<(Arc<bound_workspace::Release>, String)>,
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
    reads = reads.route(
        "/v2/provisioning/olmo/public-workspace",
        get(
            |State(db), Extension(r): Extension<Arc<workspace::Release>>| {
                with_db(db, move |s| s.olmo_public_workspace_progress(&r))
            },
        ),
    );
    for id in paired::IDS.into_iter().chain(workspace::IDS) {
        reads = reads.merge(receipt_route(id));
    }
    let commands = match diagnostic {
        Some(selected) => {
            let selected = Arc::new(selected);
            for id in marker_observation::IDS {
                reads = reads.merge(receipt_route(id));
            }
            reads = reads.merge(Router::new().route(
                "/v2/provisioning/olmo/marker-observation",
                get(|State(db), Extension(r): Extension<Arc<marker_observation::Release>>| {
                    with_db(db, move |s| s.olmo_marker_observation_progress(&r))
                })
            ).layer(Extension(selected.clone())));
            if let Some((current, pin)) = successor {
                for role in workspace::ROLES {
                    for action in ["consume", "uncertain", "observed"] {
                        reads = reads.merge(receipt_route(bound_workspace::id(&pin, role, action)));
                    }
                }
                reads = reads.merge(Router::new().route(
                    "/v2/provisioning/olmo/bound-workspace",
                    get(|State(db), Extension(r): Extension<Arc<bound_workspace::Release>>| {
                        with_db(db, move |s| s.olmo_bound_workspace_progress(&r))
                    })
                ).layer(Extension(current.clone())));
                Router::new().route("/v2/olmo/setup/command", post(bound_operation)).layer(Extension(current))
            } else {
                Router::new().route("/v2/olmo/setup/command", post(observe_markers)).layer(Extension(selected))
            }
        }
        None => Router::new()
            .route("/v2/olmo/setup/command", post(operation))
            .layer(Extension(release.clone())),
    };
    authenticated_router(
        store,
        owner,
        reader,
        reads
            .layer(Extension(release))
            .layer(Extension(Arc::new(pair))),
        owner_entities(commands, true),
    )
}

async fn bound_operation(
    State(db): State<Database>,
    Extension(release): Extension<Arc<bound_workspace::Release>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    if !matches!(command.command_type.as_str(), bound_workspace::CONSUME | bound_workspace::NOTE | bound_workspace::OBSERVE) {
        return Err(LabError::Invalid("only this workspace release is enrolled".into()).into());
    }
    bound_workspace::validate(&command)?;
    with_db(db, move |s| s.supervised_olmo_bound_workspace(&command, &release)).await
}

async fn observe_markers(
    State(db): State<Database>,
    Extension(release): Extension<Arc<marker_observation::Release>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    if !marker_observation::is_command(&command.command_type) {
        return Err(LabError::Invalid("only marker observation commands are enrolled".into()).into());
    }
    marker_observation::validate(&command)?;
    with_db(db, move |s| s.supervised_olmo_marker_observation(&command, &release)).await
}

async fn operation(
    State(db): State<Database>,
    Extension(release): Extension<Arc<workspace::Release>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    workspace::validate(&command)?;
    with_db(db, move |s| {
        s.supervised_olmo_public_workspace(&command, &release)
    })
    .await
}
