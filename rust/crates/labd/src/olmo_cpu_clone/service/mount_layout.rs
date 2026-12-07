//! Authenticated owner commands for the single inspection of the failed prepare's mounts.
use super::*;
use lab_core::olmo_setup::mount_layout as layout;
use lab_store::replacement_storage::validate_olmo_mount_layout_command;

const CLOSED_REQUEST: &str = "8b16c7bc75d53176dd75a32f717d2e7c6b7f0e90e438ed9a976f07de94935d70";
const PROGRESS: &str = "/v2/provisioning/olmo/mount-layout";

pub fn prepare(fields: &BTreeMap<String, String>) -> Result<(SocketAddr, Router), LabError> {
    let (address, store, owner, reader) = open_enrolled_store(fields)?;
    Ok((address, routes(store, owner, reader)))
}

pub fn prepare_observation(
    fields: &BTreeMap<String, String>,
) -> Result<(SocketAddr, Router), LabError> {
    let (address, store, owner, reader) = open_enrolled_store(fields)?;
    check_collection_cut(&store)?;
    Ok((address, observation_routes(store, owner, reader)))
}

fn open_enrolled_store(
    fields: &BTreeMap<String, String>,
) -> Result<(SocketAddr, Store, String, String), LabError> {
    let (config, owner, reader) = read_service_config(fields)?;
    let store = Store::open_olmo_mount_layout_disk_clone(config.storage, config.checkpoint)?;
    check_original(&store)?;
    check_failed_prepare_close(&store)?;
    store.episode_return(SESSION, INVESTIGATION)?;
    store.olmo_mount_layout_progress()?;
    Ok((config.listen, store, owner, reader))
}

fn check_failed_prepare_close(store: &Store) -> Result<(), LabError> {
    if store.receipt(CPU_WINDOW_CLOSE)?.is_some_and(|r| {
        r.sequence == 1404
            && r.head == layout::CLOSED
            && r.request_hash == CLOSED_REQUEST
            && r.outcome == json!({"entity_key":"lab:control","version":276})
    }) {
        Ok(())
    } else {
        Err(LabError::Conflict(
            "failed CPU prepare window close differs".into(),
        ))
    }
}

pub(super) fn routes(store: Store, owner: String, reader: String) -> Router {
    let reads = progress_reads();
    let mut commands = Router::new()
        .route("/v2/commands", post(window))
        .route("/v2/olmo/setup/command", post(diagnostic));
    for id in [
        layout::OPEN,
        layout::CLOSE,
        layout::CONSUME_ID,
        layout::OBSERVE_ID,
        layout::NOTE_ID,
    ] {
        commands = commands.merge(receipt_route(id));
    }
    authenticated_router(store, owner, reader, reads, owner_entities(commands, true))
}

fn progress_reads() -> Router<Database> {
    shared_reads().merge(receipt_route(CPU_WINDOW_CLOSE)).route(
        PROGRESS,
        get(|State(db)| with_db(db, |s| s.olmo_mount_layout_progress())),
    )
}

async fn window(
    State(db): State<Database>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::Receipt>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    if command.command_type != "lab.pause"
        || !matches!(command.command_id.as_str(), layout::OPEN | layout::CLOSE)
    {
        return Err(LabError::Invalid("mount diagnostic window command required".into()).into());
    }
    validate_olmo_mount_layout_command(&command)?;
    with_db(db, move |s| {
        if s.receipt(&command.command_id)?.is_none() {
            check_failed_prepare_close(s)?;
            let opening = command.command_id == layout::OPEN;
            if !opening
                && !s.receipt(layout::OPEN)?.is_some_and(|r| {
                    r.sequence == 1405
                        && r.outcome == json!({"entity_key":"lab:control","version":277})
                })
            {
                return Err(LabError::Conflict(
                    "mount diagnostic window has no opening".into(),
                ));
            }
            if !s
                .entity("lab:control")?
                .is_some_and(|e| e.data == json!({"paused":opening}))
            {
                return Err(LabError::Conflict(
                    "mount diagnostic pause state differs".into(),
                ));
            }
        }
        s.execute(&command)
    })
    .await
}

async fn diagnostic(
    State(db): State<Database>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    if !matches!(
        (command.command_type.as_str(), command.command_id.as_str()),
        (layout::CONSUME, layout::CONSUME_ID)
            | (layout::OBSERVE, layout::OBSERVE_ID)
            | (layout::NOTE, layout::NOTE_ID)
    ) {
        return Err(LabError::Invalid("mount diagnostic setup command required".into()).into());
    }
    validate_olmo_mount_layout_command(&command)?;
    with_db(db, move |s| s.supervised_olmo_setup(&command)).await
}

/// The successful provider operation is already terminal. This profile can
/// attach its existing observation while the lab stays administratively paused.
pub(super) fn observation_routes(store: Store, owner: String, reader: String) -> Router {
    let reads = progress_reads()
        .merge(receipt_route(layout::CONSUME_ID))
        .merge(receipt_route(layout::CLOSE))
        .merge(receipt_route(layout::RECOVERY_OBSERVE_ID));
    let commands = Router::new().route("/v2/olmo/setup/command", post(record_original));
    authenticated_router(store, owner, reader, reads, owner_entities(commands, true))
}

fn check_collection_cut(store: &Store) -> Result<(), LabError> {
    let view = store.olmo_mount_layout_progress()?;
    let recovered = store.receipt(layout::RECOVERY_OBSERVE_ID)?;
    let new_receipt = recovered.as_ref().map(|r| (r.sequence, r.head.as_str()));
    if !selected_tip(&view, new_receipt) {
        return Err(LabError::Conflict(
            "unselected stopped diagnostic observation checkpoint".into(),
        ));
    }
    for (id, seq, head, request) in [
        (
            layout::CONSUME_ID,
            1406,
            layout::RECOVERY_CONSUMPTION,
            "2743605495a5cea67d598f1d19de0c3e1cb493446826362ccfbe45712754e904",
        ),
        (
            layout::CLOSE,
            1407,
            layout::RECOVERY_CLOSED,
            "be01a004e392d46462e33e97185d39398d9a9546ed7202ee6fa4b60302c2f437",
        ),
    ] {
        if !store
            .receipt(id)?
            .is_some_and(|r| r.sequence == seq && r.head == head && r.request_hash == request)
        {
            return Err(LabError::Conflict(
                "diagnostic consumption or administrative close differs".into(),
            ));
        }
    }
    Ok(())
}

fn selected_tip(view: &Value, recovered: Option<(u64, &str)>) -> bool {
    if view["schema"] != "olmo-mount-layout-progress/1"
        || view["generation"] != layout::GENERATION
        || view["origin_head"] != layout::CLOSED
        || view["paused"] != true
        || view["held_nano_usd"] != lab_core::olmo_setup::CPU_EACH
        || view["settled_nano_usd"] != 0
    {
        return false;
    }
    match recovered {
        None => {
            view["sequence"] == 1407
                && view["head"] == layout::RECOVERY_CLOSED
                && view["status"] == "consumed"
                && view.get("original_sha256") == Some(&Value::Null)
                && view.get("success") == Some(&Value::Null)
        }
        Some((1408, head)) => {
            view["sequence"] == 1408
                && view["head"] == head
                && view["status"] == "terminal_recorded"
                && view["success"] == true
                && view["original_sha256"] == layout::RECOVERY_TERMINAL_SHA
        }
        _ => false,
    }
}

async fn record_original(
    State(db): State<Database>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<lab_store::olmo_setup::Response>, ApiError> {
    let command: Envelope = science::parse(&headers, body)?;
    if command.command_type != layout::OBSERVE || command.command_id != layout::RECOVERY_OBSERVE_ID
    {
        return Err(LabError::Invalid(
            "only the retained diagnostic observation can be recorded".into(),
        )
        .into());
    }
    validate_olmo_mount_layout_command(&command)?;
    with_db(db, move |s| {
        check_collection_cut(s)?;
        s.supervised_olmo_setup(&command)
    })
    .await
}

#[cfg(test)]
#[test]
fn observation_cut_retains_the_same_paused_execution_and_hold_through_collection() {
    let initial = json!({"schema":"olmo-mount-layout-progress/1","generation":layout::GENERATION,
        "sequence":1407,"head":layout::RECOVERY_CLOSED,"origin_head":layout::CLOSED,"paused":true,
        "held_nano_usd":5000000,"settled_nano_usd":0,"status":"consumed","success":null,"original_sha256":null});
    assert!(selected_tip(&initial, None));
    assert!(!selected_tip(&initial, Some((1408, "other"))));
    let mut observed = initial.clone();
    let head = "b".repeat(64);
    observed["sequence"] = json!(1408);
    observed["head"] = json!(head);
    observed["status"] = json!("terminal_recorded");
    observed["success"] = json!(true);
    observed["original_sha256"] = json!(layout::RECOVERY_TERMINAL_SHA);
    assert!(selected_tip(&observed, Some((1408, &head))));
    assert!(!selected_tip(&observed, None));
    assert!(!selected_tip(&observed, Some((1408, "another"))));
    for (key, value) in [
        ("paused", json!(false)),
        ("status", json!("consumed")),
        ("held_nano_usd", json!(0)),
        ("original_sha256", json!("other")),
        ("settled_nano_usd", json!(5000000)),
    ] {
        let mut changed = observed.clone();
        changed[key] = value;
        assert!(!selected_tip(&changed, Some((1408, &head))), "{key}");
    }
}
