fn is_funded_episode_window(db: &Connection) -> Result<bool, LabError> {
    let window = gpu_window::current(&SqlReader(db))?
        .ok_or_else(|| storage("missing GPU window for selected episode"))?;
    Ok(window.schema == "olmo-corrected-gpu-window/2")
}

fn verify_retained_episode_export(
    db: &Connection,
    artifacts: &ArtifactStore,
    episode: &crate::post_campaign_episode::PostCampaignEpisode,
) -> Result<(), LabError> {
    if is_funded_episode_window(db)? {
        let raw = artifacts.read(&episode.export_sha256).map_err(storage)?;
        verify_checkpoint_export(db, episode, &raw)?;
    }
    Ok(())
}

impl Store {
    // Runs before BEGIN IMMEDIATE. The transaction still checks the exact grant,
    // its source hash and size, and the expected episode step.
    pub(crate) fn check_funded_episode_grant(&self, command: &Envelope) -> Result<(), LabError> {
        if command.command_type == "science.grant" && self.gpu_campaign_gate.is_some() {
            if let Some(episode) = &self.post_campaign_episode {
                episode.check_command(command)?;
                verify_retained_episode_export(&self.connection, &self.artifacts, episode)?;
            }
        }
        Ok(())
    }
}
