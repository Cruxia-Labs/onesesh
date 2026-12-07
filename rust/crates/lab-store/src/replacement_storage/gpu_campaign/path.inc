use lab_core::{olmo_path_window as gpu_window,olmo_path_command::Profile};

// Receipt and event hashes identify the previously closed interval even when
// the private startup profile has no currently selected public window.
fn closed_window_receipts() -> Result<[Receipt; 7], LabError> {
    serde_json::from_slice(include_bytes!("closed_window_receipts.json")).map_err(storage)
}

fn prior_window_transition(db: &Connection, event: &Event, head: &str, paused: bool)
    -> Result<Option<bool>, LabError>
{
    if !(1485..=1490).contains(&event.sequence) {
        return Ok(None);
    }
    let receipts = closed_window_receipts()?;
    let index = (event.sequence - 1484) as usize;
    let expected = &receipts[index];
    require(event.generation == lab_core::olmo_tranche::GENERATION &&
        event.previous_head == receipts[index-1].head && head == expected.head &&
        event.command.command_id == expected.command_id && event.outcome == expected.outcome &&
        event.request_hash == expected.request_hash &&
        lab_core::request_hash(&event.command)? == expected.request_hash &&
        read_receipt(db, &expected.command_id)?.as_ref() == Some(expected) &&
        paused == matches!(index, 1 | 4), "Previous window differs from its recorded events")?;
    Ok(Some(matches!(index, 3 | 6)))
}

impl Store {
    pub fn prepare_path_window(&mut self, profile:&Profile, window:gpu_window::Window, pin:&crate::activation::FilePin)
        ->Result<(),LabError>{
        require(window.permits_new_scientific_attachment(), "no fresh decision for this previously unopened scientific cut")?;
        window.check_selection(&SqlReader(&self.connection), profile)?;
        let now=crate::replacement_fence_wire::utc()?;
        let info=self.info()?;
        let ctl=self.entity("lab:control")?.ok_or_else(||storage("Missing lab control"))?;
        let ready=read_receipt(&self.connection,&profile.action_id(lab_core::olmo_path_command::Step::AcceptCpu)?)?
            .ok_or_else(||storage("Missing accepted CPU receipt"))?;
        let release=crate::olmo_path_supervisor::verify_tranche_receipt(&self.connection,&lab_core::olmo_tranche::enrolled()?)?;
        let existing = gpu_window::current(&SqlReader(&self.connection))?;
        if let Some(predecessor)=window.previous_window_id() {
            let receipts = closed_window_receipts()?;
            let end=(window.previous_sequence-1484) as usize;
            let final_receipt=receipts.get(end).ok_or_else(||storage("Unenrolled stopped cut"))?;
            require(existing.as_ref().map(|w|w.id()).transpose()?.as_deref() == Some(predecessor)
                && release == receipts[0] && info.head == final_receipt.head && info.sequence == final_receipt.sequence,
                "New window requires the original closed interval")?;
            for receipt in &receipts[1..=end] {
                require(read_receipt(&self.connection,&receipt.command_id)?.as_ref()==Some(receipt),
                    "Missing original window or grant receipt")?;
            }
            let budget = self.entity("budget:legacy")?.ok_or_else(||storage("Missing lab budget"))?;
            lab_core::olmo_tranche::enrolled()?.verify_budget(&budget, true)?;
        } else {
            require(existing.is_none() && release.sequence == info.sequence && release.head == info.head,
                "Original window must follow funding")?;
        }
        require(ready.sequence==1483 && ready.head==lab_core::olmo_tranche::CPU_HEAD &&
            window.ready_receipt_sha256==lab_core::olmo_tranche::CPU_RECEIPT &&
            info.head==window.previous_head && window.previous_sequence==info.sequence &&
            record_hash(&serde_json::to_value(&ready).map_err(storage)?)?==window.ready_receipt_sha256 &&
            ctl.data==json!({"paused":true}) && ctl.version==window.previous_control_version &&
            now>=window.start_unix_seconds && now<window.end_unix_seconds && window.role_window_sha256==pin.sha256,
            "Window must follow the actual CPU acceptance on the original paused authority")?;
        let (raw,_) = crate::root_observation::protected_config(&pin.path, 16384)?;
        let physical:super::cloud_fence::Window=crate::replacement_fence_wire::parsed(&raw,16384)?;
        physical.validate()?;
        require(hash(&raw)==pin.sha256 && physical.schema=="olmo-replacement-role-window/1" &&
            physical.generation==info.generation && physical.activation_sha256==window.source_activation &&
            physical.valid_from_unix_seconds==window.start_unix_seconds && physical.valid_until_unix_seconds==window.end_unix_seconds,
            "Role window differs from dated CPU successor")?;
        let gate=self.gpu_campaign_gate.as_mut().ok_or_else(||storage("Missing original campaign authority"))?;
        require(gate.corrected.is_none() && gate.activation==window.source_activation && gate.campaign_sha==window.original_campaign_sha256 &&
            gate.remaining.as_ref().is_some_and(|r|r.prior_four_role_opening().is_some()),"Wrong historical OLMo predecessor")?;
        let candidate=gate.with_path_window(window)?;
        *gate=candidate;
        Ok(())
    }
    pub(crate) fn path_window(&self)->Option<&gpu_window::Window>{
        self.gpu_campaign_gate.as_ref()?.corrected.as_ref()
    }
    pub fn path_owner_scope(&self)->Result<Option<(String,Vec<String>,String)>,LabError>{
        self.path_window().map(|w| {
            let mut ids=vec![w.command(false)?,w.command(true)?];
            if lab_core::olmo_recovery::parent_scope::selected(w) {
                w.shape()?;
                ids.push(lab_core::olmo_recovery::parent_scope::command_id(w)?);
                ids.push(lab_core::olmo_recovery::parent_scope::PREVIOUS_CLOSE_COMMAND.into());
            }
            if lab_core::olmo_recovery::parent_replication::selected(w) {
                use lab_core::olmo_recovery::parent_replication as rep;
                ids.extend([rep::command_id(w)?,rep::PREVIOUS_CLOSE.into(),rep::SCOPE_RECEIPT.into(),rep::STALE_SUBMIT.into()]);
            }
            Ok((record_hash(&serde_json::to_value(&w.campaign).map_err(storage)?)?,ids,w.plan_sha256.clone()))
        }).transpose()
    }
    pub fn private_path_ready(&self,management:&Profile)->Result<bool,LabError>{
        let Some(row)=self.entity(&format!("olmo_recovery_cpu_ready:{}",management.plan_id()?))? else{return Ok(false)};
        let ready=lab_core::olmo_recovery::eligible(&SqlReader(&self.connection),&management.campaign,Role::Parent)?;
        require(row.version==1 && row.data==serde_json::to_value(ready).map_err(storage)?,"CPU observation changed")?;
        Ok(true)
    }
}

impl GpuCampaignGate {
    fn with_path_window(&self,window:gpu_window::Window)->Result<Self,LabError>{
        let mut candidate=self.clone();
        candidate.campaign=window.campaign.clone();
        candidate.campaign_sha=record_hash(&serde_json::to_value(&candidate.campaign).map_err(storage)?)?;
        for (role,entry) in &mut candidate.roles{
            let pin=record_hash(&json!({"campaign_sha256":candidate.campaign_sha,"role":role}))?;
            let attempt=format!("attempt_{}",&pin[32..]);
            let label=if *role==Role::Inspector{"probe"}else{role.label()};
            entry.execution=format!("exec_{}",&pin[..32]);entry.worker=format!("olmo-worker-{}",&pin[..32]);
            entry.scope=format!("olmo-scope-{}",&pin[..32]);entry.start=format!("olmo-{label}-start-{attempt}");entry.attempt=attempt;
        }
        candidate.corrected=Some(window);
        Ok(candidate)
    }

    fn path_transition(&self,w:&gpu_window::Window,c:&Envelope, db:&Connection, prior:&StoreInfo, paused:bool)
        ->Result<bool,LabError>{
        if c.command_type==gpu_window::OPEN{
            require(paused && w.matches(c)? && prior.sequence==w.previous_sequence && prior.head==w.previous_head,
                "Opening at a different CPU boundary")?;
            return Ok(false);
        }
        if c.command_type==gpu_window::CLOSE{
            let opened=read_receipt(db,&w.command(false)?)?.ok_or_else(||storage("GPU window was never opened"))?;
            require(!paused && w.matches(c)? && opened.sequence==w.previous_sequence+1 && opened.sequence<=prior.sequence,
                "GPU closure differs from original opening")?;
            return Ok(true)
        }
        require(gpu_window::current(&SqlReader(db))?.as_ref()==Some(w) && c.command_type!="lab.pause" &&
            (!paused || self.collection_or_close(c)),"New work outside the corrected window")?;
        if c.command_type=="execution.scope_admit" && c.payload["scope_id"]==self.roles[&Role::Parent].scope &&
            lab_core::olmo_recovery::parent_scope::selected(w) {
            let opened=read_receipt(db,&w.command(false)?)?.ok_or_else(||storage("Missing funded role opening"))?;
            let old=&self.roles[&Role::Parent].scope;
            require(prior.sequence==w.previous_sequence+1 && opened.sequence==prior.sequence && opened.head==prior.head &&
                c.expected_head.as_deref()==Some(prior.head.as_str()) && read_receipt(db,old)?.is_none(),
                "Original parent scope committed, or the successor opening changed")?;
        }
        if lab_core::olmo_recovery::parent_replication::selected(w) && c.command_type=="execution.submit"
            && c.payload["execution_id"]==lab_core::olmo_recovery::parent_replication::EXECUTION {
            let opened=read_receipt(db,&w.command(false)?)?.ok_or_else(||storage("Missing parent replication opening"))?;
            require(prior.sequence==opened.sequence && opened.sequence==w.previous_sequence+1
                && c.expected_head.as_deref()==Some(prior.head.as_str()) && opened.head==prior.head
                && read_receipt(db,lab_core::olmo_recovery::parent_replication::STALE_SUBMIT)?.is_none(),
                "Parent replication requires the retained uncommitted submit and fresh opening")?;
        }
        if c.command_type!="science.grant"{
            require(self.roles.iter().any(|(role,ids)|*role!=Role::Inspector && self.role_command(*role,ids,c)),
                "Only four corrected numerical roles were enrolled")?;
        }
        Ok(paused)
    }
}
