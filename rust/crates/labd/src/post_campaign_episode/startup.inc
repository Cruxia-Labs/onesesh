// Included in the Linux supervised startup module to reuse its private input and
// replacement-disk enrollment readers. The selected release supplies open_episode_store.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClosedEpisodeInputs {
    schema: String,
    original_startup: Pin,
    stopped_checkpoint: Pin,
    episode: Pin,
}

fn episode_input<T: serde::de::DeserializeOwned>(pin: &Pin, limit: usize) -> Result<T, LabError> {
    let raw = pin.manager_read(limit)?;
    let value = lab_core::decode_record_json(&raw)?;
    if lab_core::canonical_record_bytes(&value)? != raw {
        return Err(invalid());
    }
    serde_json::from_value(value).map_err(|_| invalid())
}

pub fn prepare_episode(
    fields: &BTreeMap<String, String>,
) -> Result<(SocketAddr, axum::Router), LabError> {
    let input = Pin {
        path: fields.get("--recovery-config").ok_or_else(invalid)?.into(),
        sha256: fields.get("--recovery-config-sha256").ok_or_else(invalid)?.clone(),
    };
    let enrollment: ClosedEpisodeInputs = episode_input(&input, 16384)?;
    if enrollment.schema != "catechism-closed-disk-episode/1" {
        return Err(invalid());
    }
    let old_doc = episode_input(&enrollment.original_startup, 256 * 1024)?;
    let destination = check_destination_schema(&old_doc)?;
    let old: Selection = serde_json::from_value(old_doc).map_err(|_| invalid())?;
    let checkpoint: GpuDiskCheckpoint = episode_input(&enrollment.stopped_checkpoint, 1024 * 1024)?;
    let episode: lab_store::post_campaign_episode::PostCampaignEpisode =
        episode_input(&enrollment.episode, 16384)?;
    if !old.owner_listen.ip().is_loopback()
        || old.owner_listen.port() == 0
        || !old.owner_token_file.is_absolute()
        || !old.database.is_absolute()
        || old.generation != episode.closed.generation
        || old.generation != checkpoint.database.tip.generation
    {
        return Err(invalid());
    }
    let token = crate::read_token(&old.owner_token_file)?;
    if !crate::valid_private_service_token(&token) {
        return Err(invalid());
    }
    let store = open_episode_store(destination, &old, checkpoint, episode)?;
    let app = crate::post_campaign_episode::router(store, token).map_err(|e| e.into_parts().1)?;
    Ok((old.owner_listen, app))
}
