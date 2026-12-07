impl Store {
    pub fn open_calibration_episode_continuation(origin: PausedDiskEnrollment, enrollment: GpuActivationEnrollment,
        current: GpuDiskCheckpoint, selection: (CampaignWindowEpoch, &str, &str),
        remaining: RemainingAuthority, scope: crate::calibration_episode::CalibrationScope) -> Result<Self,LabError> {
        require(origin.cut.sequence == 1400 && origin.cut.head == cpu::CLOSED && enrollment.selected_capture(),
            "different original enrolled disk")?;
        let mut gate=GpuCampaignGate::new(&enrollment)?;
        let (epoch,role_window,grant)=selection;
        gate.epoch=Some(epoch.select(&gate,role_window,grant)?);
        gate.remaining=Some(remaining.0);
        gate.episode=Some(scope.original_episode().clone());
        gate.calibration=Some(scope.clone());
        let workspace=hash(gate.campaign.workspace_id.as_bytes());
        let mount=EnrolledMount::acquire(&origin)?;
        let mut store=Self::open_gpu_on_mount(origin,mount,Some(current.database),Some((enrollment,
            GpuStorageCheckpoint{pins:current.journals,name_recovery:current.preparation_name_recovery})),Some(gate))?;
        store.verify_gpu_setup_artifacts(&workspace)?;
        require(store.post_campaign_episode.is_none() && store.calibration_ticket.is_none(), "another active episode selected")?;
        store.calibration_episode=Some(scope);
        Ok(store)
    }
}
