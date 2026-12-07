// Open a stopped multi-epoch ledger using the same historical bindings as the
// GPU coordinator. Only its closed-episode router will receive this Store.
fn open_episode_store(
    destination: Destination,
    old: &Selection,
    checkpoint: GpuDiskCheckpoint,
    episode: lab_store::post_campaign_episode::PostCampaignEpisode,
) -> Result<Store, LabError> {
    if destination != Destination::Remaining {
        return Err(invalid());
    }
    let store_pin = old.replacement_store.as_ref().ok_or_else(invalid)?;
    let (basis, _) = ReplacementStore::load(store_pin, old)?;
    let role = old.replacement_role_window.as_ref().ok_or_else(invalid)?;
    let selection = old.remaining_selection.as_ref().ok_or_else(invalid)?;
    let (first, authority) = remaining_selection(selection, role)?;
    let epoch = basis.successor_epoch.ok_or_else(invalid)?;
    let grant = load_epoch_grant(Some(&epoch), old.successor_authority.as_ref(), &first)?
        .ok_or_else(invalid)?;
    Store::open_post_campaign_episode_continuation(
        basis.storage,
        basis.enrollment,
        checkpoint,
        (epoch, &first.sha256, &grant),
        authority,
        episode,
    )
}
