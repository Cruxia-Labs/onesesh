use lab_core::olmo_funding::{Opening, ReceiptAnchor};

fn anchored(db: &Connection, anchor: &ReceiptAnchor) -> Result<crate::Receipt,LabError> {
    let r = read_receipt(db,&anchor.command_id)?.ok_or_else(|| storage("missing source receipt"))?;
    require(r.sequence == anchor.sequence && r.head == anchor.head && r.request_hash == anchor.request_hash,
            "different original source receipt")?;
    Ok(r)
}
impl GpuCampaignGate {
    fn remaining_at(&self, sequence: u64) -> Option<&Opening> {
        self.selected_remaining_openings().find(|o|o.remaining.as_ref().is_some_and(|p| sequence >= p.cut().sequence))
    }
    fn operating_receipt(&self, id: &str, closed: bool) -> Result<bool,LabError> {
        for o in self.selected_remaining_openings() {
            if id == format!("olmo-epoch-{}-{}",o.id()?,if closed {"close"} else {"open"}) { return Ok(true); }
        }
        Ok(false)
    }
    fn validate_remaining_source(&self, o: &Opening, db: &Connection, tip: &StoreInfo) -> Result<(),LabError> {
        let proof = o.validate_remaining()?;
        if proof.carried_parent.is_some() { return self.validate_carried_parent(o,db,tip); }
        let old = self.epoch.as_ref().ok_or_else(|| storage("missing original financial opening"))?;
        let cut = proof.cut();
        require(tip.sequence >= cut.sequence && (tip.sequence != cut.sequence || tip.head == cut.head) && old.id == proof.predecessor_epoch_sha256
            && self.activation == o.activation_sha256 && self.campaign_sha == o.campaign_sha256,
            "different original OLMo enrollment")?;
        old.source(self, db, tip)?;
        let opening = read_receipt(db,&old.command("open"))?.ok_or_else(||storage("missing predecessor opening"))?;
        let close = anchored(db,&proof.closed)?;
        let terminal = anchored(db,&proof.inspector)?;
        let stage_id = olmo::stage_id(&self.campaign_sha,Role::Inspector);
        let row = read_entity(db,&format!("olmo_stage_readback:{stage_id}"))?.ok_or_else(||storage("missing inspector physical readback"))?;
        let result: olmo::Readback = serde_json::from_value(row.data).map_err(storage)?;
        let original = &self.roles[&Role::Inspector];
        let start = read_receipt(db,&original.start)?.ok_or_else(||storage("missing inspector consumption"))?;
        let original_stage = read_entity(db,&format!("olmo_stage_use:{stage_id}"))?.ok_or_else(||storage("missing original stage"))?;
        require(original_stage.version == 1 && original_stage.data == serde_json::to_value(&result.stage).map_err(storage)?
            && opening.sequence == old.cut.0 + 1 && opening.sequence < start.sequence && close.outcome == json!({"entity_key":"lab:control","version":proof.closed_control_version})
            && close.sequence > old.cut.0 && close.sequence > start.sequence
            && terminal.outcome == json!({"attempt_id":original.attempt,"role":"inspector","result_sha256":proof.result_sha256,
                "physical_readback":true,"capacity_released":true,"holds_released":false,"settled":false,"dispatch_authorized":false})
            && row.version == 1 && result.stage.role == Role::Inspector && result.stage.activation_id == self.activation
            && result.stage.campaign_sha256 == self.campaign_sha && result.stage.execution_id == original.execution
            && result.stage.attempt_id == original.attempt && result.stage.consumption_command_id == original.start
            && result.stage.worker_id == original.worker && result.stage.request_sha256 == olmo::PROBE
            && result.result.sha256 == proof.result_sha256 && result.consumption_sequence == start.sequence
            && terminal.sequence > start.sequence && result.result.size_bytes > 0 && result.witness.size_bytes > 0,
            "inspector receipt, original stage or prior closure differs")?;
        for (role, ids) in &self.roles {
            if *role == Role::Inspector { continue; }
            require(read_receipt(db,&ids.scope)?.is_none_or(|r| r.sequence > cut.sequence),
                "a remaining role was already admitted by the source cut")?;
        }
        Ok(())
    }
    fn remaining_transition(&self,o:&Opening,c:&Envelope,db:&Connection,prior:&StoreInfo,paused:bool)->Result<bool,LabError>{
        let source = o.validate_remaining()?;
        let cut = source.cut();
        let open_id = format!("olmo-epoch-{}-open",o.id()?);
        if c.command_type == "lab.pause" {
            let closing = c.payload["paused"].as_bool().ok_or_else(||storage("invalid control"))?;
            require(paused != closing, "duplicate remaining window transition")?;
            if closing {
                let open = read_receipt(db,&open_id)?.ok_or_else(||storage("remaining window never opened"))?;
                require(c.command_id == format!("olmo-epoch-{}-close",o.id()?) && open.sequence == cut.sequence + 1
                    && open.sequence <= prior.sequence && c.preconditions.get("lab:control") == Some(&(source.closed_control_version+1)),
                    "different remaining-role closing")?;
            } else {
                require(c.command_id == open_id && prior.sequence == cut.sequence && prior.head == cut.head
                    && c.expected_head.as_ref() == Some(&prior.head) && c.preconditions.get("lab:control") == Some(&source.closed_control_version),
                    "remaining window needs the exact paused cut")?;
                self.validate_remaining_source(o,db,prior)?;
            }
            return Ok(closing)
        }
        // All five selected operation identities are still recognized in history.
        // New work must join one of the remaining four original role identities.
        let continuing = self.collection_or_close(c);
        require(!paused || continuing,"remaining window is paused")?;
        if source.carried_parent.is_some()
            && matches!(c.command_type.as_str(),"execution.scope_admit"|"execution.submit"|"attempt.claim")
            && self.role_command(Role::Parent,&self.roles[&Role::Parent],c) {
            return Err(storage("the original parent scope, reservation and claim must be reused"));
        }
        if !continuing && c.command_type != "science.grant" {
            require(self.roles.iter().any(|(role,ids)| *role != Role::Inspector && self.role_command(*role,ids,c)),
                "only the four unstarted OLMo roles may be admitted")?;
        }
        Ok(paused)
    }
    fn current_window(&self,sequence:u64)->Result<(),LabError>{
        if let Some(w)=&self.corrected{
            let now=crate::replacement_fence_wire::utc()?;
            return require(w.start_unix_seconds<=now && now<w.end_unix_seconds,"Outside corrected GPU window")
        }
        if let Some(open)=self.remaining_at(sequence) {
            let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(storage)?.as_secs();
            return require(open.start_unix_seconds <= now && now < open.end_unix_seconds, "outside the remaining-role window")
        }
        if let Some(old)=&self.epoch { old.current()?; }
        Ok(())
    }
}
impl Store {
    pub fn remaining_olmo_receipt_ids(&self)->Result<Vec<String>,LabError>{
        let Some(g) = &self.gpu_campaign_gate else {return Ok(vec![])};
        let mut ids=Vec::new();
        for open in g.selected_remaining_openings() {
            let id=open.id()?;
            ids.extend([format!("olmo-epoch-{id}-open"),format!("olmo-epoch-{id}-close")]);
        }
        Ok(ids)
    }
}

#[cfg(test)]
mod remaining_epoch_tests {
    use super::*;
    include!("remaining_tests.inc");
}
impl GpuCampaignGate {
    fn selected_remaining_openings(&self) -> impl Iterator<Item = &Opening> {
        self.remaining.iter().flat_map(|new| std::iter::once(new).chain(new.prior_four_role_opening()))
    }

    fn validate_carried_parent(&self, o:&Opening, db:&Connection, tip:&StoreInfo) -> Result<(),LabError> {
        let source=o.validate_remaining()?;
        let carry=source.carried_parent.as_ref().ok_or_else(||storage("parent carry missing"))?;
        self.validate_remaining_source(&carry.opening,db,tip)?;
        let prior=carry.opening.validate_remaining()?;
        let prev_open=read_receipt(db,&format!("olmo-epoch-{}-open",carry.opening.id()?))?
            .ok_or_else(||storage("missing preceding four-role opening"))?;
        let close=anchored(db,&source.closed)?;
        let claim=anchored(db,&carry.claim)?;
        let id=&self.roles[&Role::Parent];
        let scope=read_receipt(db,&id.scope)?.ok_or_else(||storage("missing original parent scope"))?;
        let submit=read_receipt(db,&format!("{}-submit",id.execution))?.ok_or_else(||storage("missing original parent reservation"))?;
        require(tip.sequence>=close.sequence && (tip.sequence!=close.sequence || tip.head==close.head)
            && prev_open.sequence==prior.cut().sequence+1
            && prev_open.outcome==json!({"entity_key":"lab:control","version":prior.closed_control_version+1})
            && close.outcome==json!({"entity_key":"lab:control","version":source.closed_control_version})
            && prev_open.sequence<scope.sequence && scope.sequence<submit.sequence && submit.sequence<claim.sequence
            && claim.outcome==json!({"attempt_id":id.attempt,"worker_id":id.worker,"status":"dispatching",
                                      "dispatch_authorized":false,"external_outcome":"unresolved"})
            && read_receipt(db,&id.start)?.is_none_or(|r|r.sequence>close.sequence),
            "original parent scope, reserved execution, claim or prior start differs")?;
        for role in [Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3] {
            let later=&self.roles[&role];
            for key in [&later.scope,&format!("{}-submit",later.execution),&format!("{}-claim",later.attempt),&later.start] {
                require(read_receipt(db,key)?.is_none_or(|r|r.sequence>close.sequence),
                        "a downstream role already advanced at the carried cut")?;
            }
        }
        // A historical replay reads immutable receipts at its original sequence.
        // Only the stopped cut itself also has the original mutable projections.
        let last:u64=db.query_row("SELECT max(sequence) FROM command_receipts",[],|r|crate::unsigned(r,0)).map_err(storage)?;
        if last==close.sequence {
            let data=|k:&str|read_entity(db,k)?.map(|v|v.data).ok_or_else(||storage("missing parent state"));
            let attempt=data(&format!("attempt:{}",id.attempt))?;
            let run=data(&format!("execution:{}",id.execution))?;
            let accounting=&run["ledger"];
            let attempts=accounting["attempts"].as_array().ok_or_else(||storage("missing original attempt finances"))?;
            require(attempt["attempt_id"]==id.attempt && attempt["execution_id"]==id.execution
                && attempt["worker_id"]==id.worker && attempt["status"]=="dispatching"
                && attempt.get("consumption_command_id")==Some(&Value::Null) && attempt.get("collection_id")==Some(&Value::Null)
                && run["current_attempt_id"]==id.attempt && run["first_attempt_id"]==id.attempt && run["scope_id"]==id.scope
                && run["hard_conflict"]==false && run["resource_class"]=="gpu" && run["reservation_nano_usd"]==2_592_000_000u64
                && accounting["id"]==id.execution && accounting["nominal_reservation_nano_usd"]==2_592_000_000u64
                && accounting["original_reservation_nano_usd"]==2_592_000_000u64 && accounting["settled_spend_nano_usd"]==0
                && accounting["needs_reconciliation"]==false && accounting["status"]=="dispatching"
                && attempts.len()==1 && attempts[0]["id"]==id.attempt && attempts[0]["settled"]==false
                && attempts[0]["reservation_nano_usd"]==2_592_000_000u64 && attempts[0]["status"]=="dispatching"
                && attempts[0].get("known_cost_nano_usd")==Some(&Value::Null)
                && data("resource_capacity:gpu")?["active_attempt_ids"]==json!([id.attempt])
                && data(&format!("worker:{}",id.worker))?["active_attempt_id"]==id.attempt,
                "carried parent is not the single unconsumed reserved GPU claim")?;
            let keys=[format!("olmo_stage_use:{}",olmo::stage_id(&self.campaign_sha,Role::Parent)),
                      format!("native_checkpoint_create_custody:{}",id.attempt),
                      format!("native_checkpoint_create_observation:{}",id.attempt),
                      format!("olmo_stage_readback:{}",olmo::stage_id(&self.campaign_sha,Role::Parent))];
            for key in keys { require(read_entity(db,&key)?.is_none(),"carried parent already has start evidence")?; }
        }
        Ok(())
    }
}
