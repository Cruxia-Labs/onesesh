// Qualify the source historically. No sender or result listener is created.
fn open_calibration_store(destination: Destination, old: &Selection, checkpoint: GpuDiskCheckpoint,
    scope: lab_store::calibration_episode::CalibrationScope) -> Result<Store, LabError> {
    if destination != Destination::Remaining { return Err(invalid()); }
    let store_pin = old.replacement_store.as_ref().ok_or_else(invalid)?;
    let (basis, _) = ReplacementStore::load(store_pin,old)?;
    let role = old.replacement_role_window.as_ref().ok_or_else(invalid)?;
    let selection = old.remaining_selection.as_ref().ok_or_else(invalid)?;
    let (first,authority) = remaining_selection(selection,role)?;
    let epoch = basis.successor_epoch.ok_or_else(invalid)?;
    let grant = load_epoch_grant(Some(&epoch),old.successor_authority.as_ref(),&first)?.ok_or_else(invalid)?;
    Store::open_calibration_episode_continuation(basis.storage,basis.enrollment,checkpoint,
        (epoch,&first.sha256,&grant),authority,scope)
}
