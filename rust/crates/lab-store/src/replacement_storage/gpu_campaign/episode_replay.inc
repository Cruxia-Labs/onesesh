impl GpuCampaignGate {
    // The CPU check identifies the eligible model and storage. The later funding
    // and window receipts identify when the four GPU roles were allowed to start.
    fn episode_opening_basis(
        window: &gpu_window::Window,
        ready: &Receipt,
        mut lookup: impl FnMut(&str) -> Result<Option<Receipt>, LabError>,
    ) -> Result<Receipt, LabError> {
        window.shape()?;
        require(
            ready.command_id == format!("olmo-path-result-{}", window.plan_sha256)
                && record_hash(&serde_json::to_value(ready).map_err(storage)?)? == window.ready_receipt_sha256,
            "different CPU acceptance for the selected episode",
        )?;
        let mut previous = ready.clone();
        if window.schema == "olmo-corrected-gpu-window/2" {
            require(
                ready.head == lab_core::olmo_tranche::CPU_HEAD
                    && window.ready_receipt_sha256 == lab_core::olmo_tranche::CPU_RECEIPT,
                "funded episode is missing the enrolled CPU receipt",
            )?;
            for expected in closed_window_receipts()? {
                if expected.sequence > window.previous_sequence {
                    break;
                }
                require(
                    previous.sequence.checked_add(1) == Some(expected.sequence)
                        && lookup(&expected.command_id)?.as_ref() == Some(&expected),
                    "funded episode is missing an exact predecessor receipt",
                )?;
                previous = expected;
            }
        }
        require(
            previous.sequence == window.previous_sequence && previous.head == window.previous_head,
            "selected window did not start at the verified ledger head",
        )?;
        Ok(previous)
    }

    fn verified_episode_history(
        &self, enrollment: &GpuActivationEnrollment, db: &Connection, artifacts: &ArtifactStore,
        policy: StoreInfo, tip: &StoreInfo, episode: &crate::post_campaign_episode::PostCampaignEpisode,
    ) -> Result<(), LabError> {
        let reader = SqlReader(db);
        let window = gpu_window::current(&reader)?
            .ok_or_else(|| storage("missing recorded GPU window"))?;
        let selection_ok = self.corrected.is_none() && self.epoch.is_some()
            && self.remaining.as_ref().is_some_and(|r| r.prior_four_role_opening().is_some())
            && self.activation == window.source_activation && self.campaign_sha == window.original_campaign_sha256
            && episode.close_command_id == window.command(true)?
            && window.previous_sequence < episode.export_source_sequence
            && episode.export_source_sequence < episode.closed.sequence;
        require(selection_ok, "post-campaign episode requires the selected closed GPU window")?;
        window.plan(&reader)?;
        let evidence = lab_core::olmo_recovery::eligible(&reader, &window.campaign, Role::Parent)?;
        require(evidence.proof.observation_sha256 == window.cpu_observation_sha256, "different CPU observation")?;
        let ready = read_receipt(db, &format!("olmo-path-result-{}", window.plan_sha256))?
            .ok_or_else(|| storage("missing accepted CPU result"))?;
        if window.schema == "olmo-corrected-gpu-window/2" {
            crate::olmo_path_supervisor::verify_tranche_receipt(db, &lab_core::olmo_tranche::enrolled()?)?;
        }
        let basis = Self::episode_opening_basis(&window, &ready, |id| read_receipt(db, id))?;
        let prior = StoreInfo { sequence: basis.sequence, head: basis.head, ..policy.clone() };
        require(self.check_suffix(db, artifacts, policy, &prior)?, "historical GPU predecessor must be paused")?;
        let corrected = self.with_path_window(window)?;
        corrected.completed_at_export(db, prior.sequence, episode.export_source_sequence)?;
        require(corrected.check_suffix(db, artifacts, prior, &episode.closed)?, "selected GPU window did not close")?;
        if episode.verify_suffix(db, tip)? == 3 {
            verify_retained_episode_export(db, artifacts, episode)?;
        }
        enrollment.verify_scientific_lineage(db, tip, 3, true)
    }
}

impl GpuCampaignGate {
    fn completed_at_export(&self, db: &Connection, ready_at: u64, exported_at: u64) -> Result<(), LabError> {
        let mut after = ready_at;
        for role in [Role::Parent, Role::Writer, Role::ReadUpdate2, Role::ReadUpdate3] {
            let ids = &self.roles[&role];
            let source = read_entity(db, &format!("olmo_stage_readback:{}", olmo::stage_id(&self.campaign_sha,role)))?
                .ok_or_else(||storage("missing numerical readback from the selected window"))?;
            let result:olmo::Readback=serde_json::from_value(source.data).map_err(storage)?;
            let receipt = read_receipt(db, &format!("olmo-readback-{}",hash(ids.start.as_bytes())))?
                .ok_or_else(||storage("missing original numerical readback receipt"))?;
            require(source.version==1 && result.stage.role==role && result.stage.campaign_sha256==self.campaign_sha &&
                result.stage.activation_id==self.activation && result.stage.consumption_command_id==ids.start &&
                result.stage.execution_id==ids.execution && result.stage.worker_id==ids.worker && result.stage.attempt_id==ids.attempt &&
                result.consumption_sequence>after && receipt.sequence>result.consumption_sequence && receipt.sequence<=exported_at &&
                receipt.outcome==json!({"attempt_id":ids.attempt,"role":role,"result_sha256":result.result.sha256,
                    "physical_readback":true,"capacity_released":true,"holds_released":false,"settled":false,"dispatch_authorized":false}),
                "different role or incomplete numerical readback")?;
            after = receipt.sequence;
        }
        Ok(())
    }
}
