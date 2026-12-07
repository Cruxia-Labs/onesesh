//! The fixed five-role OLMo campaign on a recovered coordinator disk. Reopening
//! verifies recorded effects; it never contacts a provider or consumes a start.
use super::*;
use lab_core::{
    olmo::{self, Campaign, Role},
    sandbox,
};
use serde_json::json;

include!("gpu_campaign/remaining.inc");
include!("gpu_campaign/path.inc");
include!("gpu_campaign/episode_replay.inc");
include!("gpu_campaign/calibration_epoch.inc");
include!("gpu_campaign/verified_export.inc");
include!("gpu_campaign/export_admission.inc");
include!("gpu_campaign/remaining_authority.inc");
mod materials;
mod epoch;
pub use epoch::CampaignWindowEpoch;

#[derive(Clone)]
pub(crate) struct GpuCampaignGate {
    episode:Option<crate::post_campaign_episode::PostCampaignEpisode>,
    calibration:Option<crate::calibration_episode::CalibrationScope>,
    corrected:Option<gpu_window::Window>,
    tranche_live_enabled:bool,
    remaining: Option<Opening>,
    epoch: Option<epoch::SelectedEpoch>,
    activation: String,
    campaign: Campaign,
    workspace_lineage: Option<BoundWorkspaceLineage>,
    storage_cut: StoreInfo,
    campaign_sha: String,
    investigation: String,
    policy_sequence: u64,
    roles: BTreeMap<Role, RoleIds>,
}

#[derive(Clone)]
struct RoleIds {
    execution: String,
    attempt: String,
    worker: String,
    scope: String,
    start: String,
}

fn hash(data: &[u8]) -> String {
    sagrada_lab::sha256(data)
}
fn record_hash(value: &Value) -> Result<String, LabError> {
    Ok(hash(&canonical_record_bytes(value)?))
}

impl GpuCampaignGate {
    fn new(e: &GpuActivationEnrollment) -> Result<Self, LabError> {
        let (doc, policy) = e.documents()?;
        let [lab_core::activation::Capability::Olmo { campaign, .. }] = doc.capabilities.as_slice()
        else {
            return Err(storage("missing OLMo campaign"));
        };
        let campaign_sha = record_hash(&e.activation_document["capabilities"][0]["campaign"])?;
        let mut roles = BTreeMap::new();
        for role in olmo::ROLES {
            let pin = record_hash(&json!({"campaign_sha256":campaign_sha,"role":role}))?;
            let attempt = format!("attempt_{}", &pin[32..]);
            let label = if role == Role::Inspector {
                "probe"
            } else {
                role.label()
            };
            roles.insert(
                role,
                RoleIds {
                    execution: format!("exec_{}", &pin[..32]),
                    worker: format!("olmo-worker-{}", &pin[..32]),
                    scope: format!("olmo-scope-{}", &pin[..32]),
                    start: format!("olmo-{label}-start-{attempt}"),
                    attempt,
                },
            );
        }
        Ok(Self {
            episode:None, calibration:None,
            corrected:None, tranche_live_enabled:false,
            remaining: None,
            epoch: None,
            activation: policy.activation_sha256,
            investigation: format!("olmo-three-updates-{}", &campaign_sha[..24]),
            campaign: campaign.clone(),
            workspace_lineage: e.workspace_lineage.clone(),
            storage_cut: StoreInfo { schema_version: SCHEMA_VERSION, generation: doc.target_generation.clone(),
                head: e.handoff.head.clone(), sequence: e.handoff.sequence },
            campaign_sha,
            roles,
            policy_sequence: e
                .handoff
                .sequence
                .checked_add(3)
                .ok_or_else(|| storage("invalid policy cut"))?,
        })
    }

    fn window_command(&self, closed: bool) -> String {
        format!(
            "olmo-campaign-{}-{}",
            &self.activation[..24],
            if closed { "close" } else { "open" }
        )
    }

    pub(crate) fn validate_command(&self, c: &Envelope) -> Result<(), LabError> {
        lab_core::validate_envelope(c)?;
        let p = &c.payload;
        let id = c.command_id.as_str();
        let name = &self.investigation;
        let kind = c.command_type.as_str();
        if kind=="authority.release"{
            return require(*c==lab_core::olmo_tranche::enrolled()?.command()?,"Unenrolled OLMo tranche command");
        }
        if kind==lab_core::olmo_path_command::TYPE {return lab_core::olmo_path_command::validate(c).map(|_|());}
        if matches!(kind,gpu_window::OPEN|gpu_window::CLOSE){
            return require(self.corrected.as_ref().is_some_and(|w|w.matches(c).unwrap_or(false)),"Wrong manager-selected GPU window");
        }
        let ok = match kind {
            "lab.pause" => p["paused"].as_bool().is_some_and(|closed| {
                p == &json!({"paused":closed}) && (id == self.window_command(closed) || self.epoch.as_ref().is_some_and(|e| id == e.command(if closed { "close" } else { "open" })) || self.operating_receipt(id,closed).unwrap_or(false))
                    && c.preconditions.len() == 1 && c.preconditions.contains_key("lab:control")
                    && c.expected_head.is_some() != closed
            }),
            "session.create" => id == format!("{name}-session") && p == &json!({"session_id":name}),
            "investigation.create" => id == format!("{name}-investigation") && p == &json!({"session_id":name,
                "investigation_id":name,"question":"Can fresh GPU readers restore the pinned OLMo model at updates 2 and 3?"}),
            "plan.accept" => id == format!("{name}-plan") && p == &json!({"investigation_id":name,"plan_sha256":olmo::PLAN}),
            "investigation.mode" => id == format!("{name}-mode") && p == &json!({"investigation_id":name,"mode":"execution"}),
            "science.grant" => p["artifact_sha256"].as_str().is_some_and(|pin| {
                lab_core::validate_digest(pin).is_ok() && id == format!("{name}-g-{pin}")
                    && p == &json!({"grant_id":id,"artifact_sha256":pin,"investigation_id":name,"active":true})
            }),
            _ => self.roles.iter().any(|(&role, r)| self.role_command(role, r, c)),
        };
        require(
            c.schema_version == 2 && ok,
            "operation outside the selected five-role campaign",
        )
    }

    fn role_command(&self, role: Role, r: &RoleIds, c: &Envelope) -> bool {
        let id = &c.command_id;
        let p = &c.payload;
        let k = c.command_type.as_str();
        let pair = json!({"attempt_id":r.attempt,"worker_id":r.worker});
        let start_pin = || hash(r.start.as_bytes());
        let attempt_pin = || hash(r.attempt.as_bytes());
        match k {
            "execution.scope_admit" if self.corrected.as_ref().is_some_and(|w|
                lab_core::olmo_recovery::parent_scope::selected(w)) && role==Role::Parent =>
                self.corrected.as_ref().is_some_and(|w| matches!(lab_core::olmo_recovery::parent_scope::matches(w,role,c),Ok(Some(true)))),
            "execution.scope_admit" => p["scope_sha256"].as_str().is_some_and(|h| {
                lab_core::validate_digest(h).is_ok() && (id == &r.scope || (role == Role::Inspector && self.epoch.as_ref().is_some_and(|e|
                    id == &e.command("inspector-scope") && h == e.scope))) &&
                    p == &json!({"scope_id":r.scope, "investigation_id":self.investigation,"scope_sha256":h})
            }),
            "execution.submit" if role == Role::Parent && self.corrected.as_ref().is_some_and(lab_core::olmo_recovery::parent_replication::selected) => {
                self.corrected.as_ref().is_some_and(|w| matches!(lab_core::olmo_recovery::parent_replication::matches(w, role, c), Ok(Some(true))))
            }
            "execution.submit" => {
                let pins = ["specification_sha256","request_sha256","instrument_sha256"];
                id == &format!("{}-submit",r.execution) && p.as_object().is_some_and(|m| m.len() == 9)
                    && pins.iter().all(|k|p[*k].as_str().is_some_and(|s|lab_core::validate_digest(s).is_ok()))
                    && p["scope_id"] == r.scope && p["execution_id"] == r.execution && p["attempt_id"] == r.attempt
                    && p["resource_class"] == "gpu" && p.get("replication_of") == Some(&Value::Null)
                    && p["reservation_nano_usd"] == self.campaign.stages[&role].reservation_nano_usd.get()
            }
            "attempt.claim" => id == &format!("{}-claim",r.attempt) && p == &pair,
            "attempt.consume_start" => id == &r.start && p == &pair,
            _ if p["attempt_id"].as_str() == Some(&r.attempt) => {
                let good = match k {
                    sandbox::NATIVE_CREATE_CUSTODY => *id == format!("native-create-custody-{}",start_pin())
                        && p["claim_command_id"] == format!("{}-claim",r.attempt),
                    sandbox::NATIVE_CREATE_OBSERVE => *id == format!("native-create-observe-{}",start_pin()),
                    sandbox::OLMO_READBACK => *id == format!("olmo-readback-{}",start_pin()),
                    sandbox::OLMO_TASK if role.numerical() => *id == format!("olmo-task-{}",start_pin()),
                    sandbox::OLMO_SCOPE if role.numerical() => *id == format!("olmo-scope-{}",attempt_pin()),
                    "remote_sandbox.bootstrap_consume" if role.numerical() => *id == format!("olmo-stdin-{}",r.attempt),
                    sandbox::OLMO_STDIN_OBSERVE if role.numerical() => *id == format!("olmo-stdin-observe-{}",attempt_pin()),
                    sandbox::OLMO_REPORT if role.numerical() => p["report_sha256"].as_str().is_some_and(|h|
                        *id == format!("olmo-report-{}",hash(format!("{}:{h}",r.attempt).as_bytes()))),
                    _ => false,
                };
                good && lab_core::sandbox::validate(c).is_ok()
            }
            _ => false,
        }
    }

    pub(super) fn check_history(
        &self,
        e: &GpuActivationEnrollment,
        db: &Connection,
        artifacts: &ArtifactStore,
        private: &ArtifactStore,
        archives: &lab_artifacts::ArchiveStore,
        origin: &StoreInfo,
        tip: &StoreInfo,
    ) -> Result<(), LabError> {
        if let Some(scope)=&self.calibration {
            let cut=scope.completed_prefix();
            let mut historical=self.clone();
            historical.calibration=None;
            if tip == &cut {
                historical.check_history(e,db,artifacts,private,archives,origin,&cut)?;
            } else {
                require(tip.sequence>cut.sequence && tip.generation==cut.generation,
                    "different calibration prefix")?;
                let frozen=crate::calibration_episode::history::prefix(db,&cut)?;
                historical.check_history(e,&frozen,artifacts,private,archives,origin,&cut)?;
            }
            return scope.check_suffix(db,artifacts,private,archives,tip);
        }
        let id = format!("olmo-activation-{}-policy", &self.activation[..24]);
        let receipt = read_receipt(db, &id)?
            .ok_or_else(|| storage("missing completed GPU activation policy"))?;
        require(
            receipt.sequence == self.policy_sequence && tip.sequence >= receipt.sequence,
            "invalid campaign policy boundary",
        )?;
        let prior = StoreInfo {
            sequence: receipt.sequence,
            head: receipt.head,
            ..origin.clone()
        };
        e.check_history(db, origin, &prior)?;
        if let Some(epoch) = &self.epoch { epoch.source(self, db, tip)?; }
        if let Some(o) = &self.remaining { self.validate_remaining_source(o,db,tip)?; }
        if let Some(episode) = &self.episode {
            return self.verified_episode_history(e,db,artifacts,prior,tip,episode);
        }
        let paused = self.check_suffix(db, artifacts, prior, tip)?;
        e.verify_scientific_lineage(db, tip, 3, paused)
    }

    fn check_suffix(
        &self,
        db: &Connection,
        artifacts: &ArtifactStore,
        mut prior: StoreInfo,
        tip: &StoreInfo,
    ) -> Result<bool, LabError> {
        let mut stmt = db
            .prepare("SELECT event_json,head FROM events WHERE sequence>?1 AND sequence<=?2 ORDER BY sequence")
            .map_err(storage)?;
        let mut rows = stmt.query([integer(prior.sequence)?,integer(tip.sequence)?]).map_err(storage)?;
        let mut paused = true;
        while let Some(row) = rows.next().map_err(storage)? {
            let raw: String = row.get(0).map_err(storage)?;
            let head: String = row.get(1).map_err(storage)?;
            let ev: Event = serde_json::from_str(&raw).map_err(storage)?;
            let previous = prior_window_transition(db, &ev, &head, paused)?;
            if previous.is_none() {
                self.validate_command(&ev.command)?;
            }
            if ev.command.command_type=="authority.release" {
                crate::olmo_path_supervisor::check_tranche_event(&ev)?;
            }
            require(ev.olmo_gpu_funding_opening == self.finance_opening(&ev.command), "OLMo enrollment event differs from selected manager")?;
            require(
                ev.generation == prior.generation
                    && ev.sequence == prior.sequence + 1
                    && ev.previous_head == prior.head
                    && event_hash(raw.as_bytes()) == head,
                "wrong GPU campaign event ancestry",
            )?;
            paused = match previous {
                Some(state) => state,
                None => self.check_transition(&ev.command, db, &prior, paused)?,
            };
            if previous.is_some() && ev.sequence == 1489 {
                // This scope's exact receipt has already been authenticated. Recheck it
                // against the campaign that admitted it, even on a private historical reopen.
                let physical: gpu_window::Window = serde_json::from_slice(include_bytes!("gpu_campaign/window-1488.json")).map_err(storage)?;
                require(physical.id()?==lab_core::olmo_recovery::parent_replication::PRIOR_WINDOW,"Original parent-scope window differs")?;
                let historical=self.with_path_window(physical)?;
                historical.validate_command(&ev.command)?;
                historical.check_ordered_admission(db,&ev.command,prior.sequence)?;
                historical.check_materials(&ev.command,db,artifacts)?;
            } else {
                self.check_ordered_admission(db, &ev.command, prior.sequence)?;
                if previous.is_some() && ev.command.command_type == "science.grant" {
                    let h = ev.command.payload["artifact_sha256"].as_str().ok_or_else(||storage("Missing historical grant"))?;
                    require(hash(&artifacts.read(h).map_err(storage)?) == h, "Historical granted bytes differ")?;
                } else {
                    self.check_materials(&ev.command, db, artifacts)?;
                }
            }
            prior.head = head;
            prior.sequence = ev.sequence;
        }
        require(
            &prior == tip,
            "campaign tip differs from selected stopped checkpoint",
        )?;
        Ok(paused)
    }

    fn check_ordered_admission(
        &self,
        db: &Connection,
        c: &Envelope,
        available_at: u64,
    ) -> Result<(), LabError> {
        if !matches!(
            c.command_type.as_str(),
            "execution.scope_admit"
                | "execution.submit"
                | "attempt.claim"
                | "attempt.consume_start"
        ) {
            return Ok(());
        }
        let role = self
            .roles
            .iter()
            .find(|(_, r)| c.payload["scope_id"] == r.scope || c.payload["attempt_id"] == r.attempt)
            .map(|(&role, _)| role)
            .ok_or_else(|| storage("missing selected GPU role"))?;
        if let Some(id)=self.campaign.recovery_enrollment_sha256.as_ref() {
            for kind in ["olmo_recovery_campaign","olmo_recovery_cpu_ready"] {
                let at:Option<i64>=db.query_row("SELECT updated_sequence FROM entities WHERE key=?1",
                    [format!("{kind}:{id}")],|row|row.get(0)).optional().map_err(storage)?;
                require(at.is_some_and(|n|n>0 && (n as u64)<=available_at),"Recovery scientific enrollment or CPU proof missing at original GPU admission")?;
            }
        }
        let recovered_inspector = lab_core::olmo_recovery::predecessor(&SqlReader(db), &self.campaign, role)?;
        let predecessors: &[Role] = match role {
            Role::Parent if recovered_inspector.is_some() => &[],
            Role::Inspector => &[],
            Role::Parent => &[Role::Inspector],
            Role::Writer => &[Role::Parent],
            Role::ReadUpdate2 => &[Role::Parent, Role::Writer],
            Role::ReadUpdate3 => &[Role::Parent, Role::Writer, Role::ReadUpdate2],
        };
        for previous in predecessors {
            let key = format!(
                "olmo_stage_readback:{}-{}",
                self.campaign_sha,
                previous.label()
            );
            let row = read_entity(db, &key)?
                .ok_or_else(|| storage("earlier GPU role has no native readback"))?;
            let rb: olmo::Readback = serde_json::from_value(row.data).map_err(storage)?;
            let r = &self.roles[previous];
            let receipt = read_receipt(db, &format!("olmo-readback-{}", hash(r.start.as_bytes())))?
                .ok_or_else(|| storage("earlier GPU role has no native readback receipt"))?;
            require(
                receipt.sequence <= available_at
                    && rb.stage.role == *previous
                    && rb.stage.activation_id == self.activation
                    && rb.stage.campaign_sha256 == self.campaign_sha
                    && rb.stage.execution_id == r.execution
                    && rb.stage.attempt_id == r.attempt
                    && rb.stage.worker_id == r.worker
                    && rb.stage.consumption_command_id == r.start,
                "earlier GPU evidence belongs to another role or activation",
            )?;
        }
        Ok(())
    }

    fn collection_or_close(&self, c: &Envelope) -> bool {
        c.command_id == self.window_command(true)
            || matches!(
                c.command_type.as_str(),
                sandbox::NATIVE_CREATE_CUSTODY
                    | sandbox::NATIVE_CREATE_OBSERVE
                    | sandbox::OLMO_READBACK
                    | sandbox::OLMO_TASK
                    | sandbox::OLMO_STDIN_OBSERVE
                    | sandbox::OLMO_REPORT
            )
    }

    pub(crate) fn check_next(
        &self,
        c: &Envelope,
        db: &Connection,
        tip: &StoreInfo,
    ) -> Result<(), LabError> {
        let control =
            read_entity(db, "lab:control")?.ok_or_else(|| storage("missing GPU lab control"))?;
        let paused = control.data["paused"]
            .as_bool()
            .ok_or_else(|| storage("invalid GPU pause"))?;
        if c.command_type=="authority.release" {
            let p=lab_core::olmo_tranche::enrolled()?;
            require(self.tranche_live_enabled && self.corrected.is_none() && control.version==288 && control.data==json!({"paused":true}),
                    "Tranche cannot change a selected/open GPU window")?;
            p.verify_budget(&read_entity(db,"budget:legacy")?.ok_or_else(||storage("Missing original budget"))?,false)?;
        }
        let next_paused = self.check_transition(c, db, tip, paused)?;
        if let Some(epoch) = &self.epoch {
            if tip.sequence >= epoch.cut.0 && !next_paused && !self.collection_or_close(c) { self.current_window(tip.sequence)?; }
        }
        self.check_ordered_admission(db, c, tip.sequence)
    }

    pub(crate) fn check_materials(
        &self,
        c: &Envelope,
        db: &Connection,
        objects: &ArtifactStore,
    ) -> Result<(), LabError> {
        match c.command_type.as_str() {
            "science.grant" | "execution.scope_admit" => {
                self.check_admission_object(db, objects, c)
            }
            _ => Ok(()),
        }
    }
}

impl Store {
    pub fn open_olmo_gpu_campaign_disk_clone(
        origin: PausedDiskEnrollment,
        enrollment: GpuActivationEnrollment,
        current: GpuDiskCheckpoint,
    ) -> Result<Self, LabError> {
        Self::open_olmo_gpu_campaign_epoch(origin, enrollment, current, None)
    }
    pub fn open_olmo_gpu_campaign_epoch(origin: PausedDiskEnrollment, enrollment: GpuActivationEnrollment,
        current: GpuDiskCheckpoint, selection: Option<(CampaignWindowEpoch, &str, &str)>) -> Result<Self, LabError> {
        Self::open_olmo_gpu_campaign_continuation(origin,enrollment,current,selection,None)
    }
    pub fn open_olmo_gpu_campaign_continuation(origin: PausedDiskEnrollment, enrollment: GpuActivationEnrollment,
        current: GpuDiskCheckpoint, selection: Option<(CampaignWindowEpoch, &str, &str)>,
        remaining: Option<RemainingAuthority>) -> Result<Self, LabError> {
        Self::open_campaign_or_episode(origin,enrollment,current,selection,remaining,None)
    }

    pub fn open_post_campaign_episode_continuation(origin:PausedDiskEnrollment,enrollment:GpuActivationEnrollment,
        current:GpuDiskCheckpoint,selection:(CampaignWindowEpoch,&str,&str),remaining:RemainingAuthority,
        episode:crate::post_campaign_episode::PostCampaignEpisode)->Result<Self,LabError>{
        Self::open_campaign_or_episode(origin,enrollment,current,Some(selection),Some(remaining),Some(episode))
    }

    fn open_campaign_or_episode(origin:PausedDiskEnrollment,enrollment:GpuActivationEnrollment,
        current:GpuDiskCheckpoint,selection:Option<(CampaignWindowEpoch,&str,&str)>,remaining:Option<RemainingAuthority>,
        episode:Option<crate::post_campaign_episode::PostCampaignEpisode>)->Result<Self,LabError>{
        require(
            origin.cut.sequence == 1400
                && origin.cut.head == cpu::CLOSED
                && enrollment.selected_capture(),
            "incorrect original campaign handoff",
        )?;
        let mut gate = GpuCampaignGate::new(&enrollment)?;
        if let Some((epoch, role_window, grant)) = selection {
            gate.epoch = Some(epoch.select(&gate, role_window, grant)?);
        }
        gate.remaining = remaining.map(|authority| authority.0);
        gate.episode = episode.clone();
        let workspace = hash(gate.campaign.workspace_id.as_bytes());
        let mount = EnrolledMount::acquire(&origin)?;
        let mut store = Self::open_gpu_on_mount(
            origin,
            mount,
            Some(current.database),
            Some((enrollment, GpuStorageCheckpoint { pins: current.journals, name_recovery: current.preparation_name_recovery })),
            Some(gate),
        )?;
        store.verify_gpu_setup_artifacts(&workspace)?;
        store.post_campaign_episode = episode;
        Ok(store)
    }

    pub(crate) fn olmo_forward_storage_basis(&self, activation: &str) -> Result<Option<(&BoundWorkspaceLineage, &StoreInfo)>, LabError> {
        let Some(gate) = &self.gpu_campaign_gate else { return Ok(None) };
        require(activation == gate.activation, "selected GPU activation differs")?;
        Ok(gate.workspace_lineage.as_ref().map(|l| (l, &gate.storage_cut)))
    }

    pub fn is_olmo_campaign_disk_clone(&self) -> bool {
        self.gpu_campaign_gate.is_some()
    }

    /// Apply this byte check before a public artifact is published by a replacement campaign route.
    pub fn require_olmo_campaign_upload(&self, sha: &str, raw: &[u8]) -> Result<(), LabError> {
        if let Some(scope)=self.calibration_scope() {
            scope.check_upload(sha,raw.len() as u64)?;
            return require(hash(raw)==sha,"different selected proposal bytes");
        }
        if let Some(episode) = &self.post_campaign_episode {
            episode.check_upload(&self.connection,sha,raw.len() as u64)?;
            require(hash(raw)==episode.export_sha256,"different selected checkpoint export")?;
            if self.gpu_campaign_gate.is_some() && is_funded_episode_window(&self.connection)? {
                verify_checkpoint_export(&self.connection, episode, raw)?;
            }
            return Ok(());
        }
        if let Some(gate) = &self.gpu_campaign_gate {
            gate.current_window(self.info()?.sequence)?;
            require(
                read_entity(&self.connection, "lab:control")?
                    .is_some_and(|row| row.data["paused"] == false),
                "new GPU publication requires an open campaign window",
            )?;
            gate.check_upload(&self.connection, &self.artifacts, sha, raw)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

impl Store {
    pub fn enable_olmo_tranche(&mut self,m:&crate::olmo_path_supervisor::Management)->Result<(),LabError>{
        require(m.has_tranche() && m.id()?==lab_core::olmo_path_operation::FOURTH_PROFILE,
                "No funding enrollment in live manager")?;
        let g=self.gpu_campaign_gate.as_mut().ok_or_else(||storage("Missing enrolled OLMo campaign"))?;
        require(g.corrected.is_none() && g.activation==lab_core::olmo_funding::ACT,"Different OLMo writer")?;
        g.tranche_live_enabled=true;
        Ok(())
    }
}
