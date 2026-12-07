//! One manager-selected administrative window after the verified 1441 close.
//! The scientific enrollment, execution IDs and unspent reservations stay in the original gate.
use super::*;

const ACTIVATION: &str = "b9b45db223c8c8ed869a7f76aa77ce0a893634fe3f751f9c28b40566bf5d73e1";
const CAMPAIGN: &str = "a3bf5ba54513426b849b86958480695da6b32a0540845f1b231e7a2565fccac6";
const CUT: &str = "363c45332424caac0d1360be0af8834af27060318395e443456f60c3eef8938e";
const FORENSICS: &str = "95b495a7122cb41675543ac96a837a46ff817402bad5c927cd2500ff279a999e";
const SCOPE: &str = "f4a7836c5a3c8b284fd32f0d8b9397bc86252b23257c92243c2cc54ac391ff00";
const RETAIN_UNTIL: u64 = 1_796_251_320;

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignWindowEpoch {
    schema: String,
    activation_sha256: String,
    campaign_sha256: String,
    closed_head: String,
    forensic_receipt_sha256: String,
    owner_grant_sha256: String,
    role_window_sha256: String,
    start_unix_seconds: u64,
    end_unix_seconds: u64,
}

// Only the daemon's immutable manager-selected startup package supplies these inputs.
// An owner API request cannot create an epoch or select a grant.
#[derive(Clone)]
pub(super) struct SelectedEpoch {
    pub(super) id: String,
    finance: Option<lab_core::olmo_funding::Opening>,
    pub(super) cut: (u64, String),
    first: (u64, String, String),
    close_request: String,
    pub(super) scope: String,
    scope_intent: String,
    old_scope_head: String,
    old_control: u64,
    start: u64,
    end: u64,
}
impl CampaignWindowEpoch {
    pub const OWNER_GRANT: &'static str = "a6c11a3690f62766913d6c12f9e4b5f65c22558b65622fd98cfafedb3eb01201";
    pub fn bind_manager_window(&self, window: &super::super::cloud_fence::Window, role_sha: &str, grant: &str) -> Result<(), LabError> {
        window.validate()?;
        require(window.schema == "olmo-replacement-role-window/1"
            && window.generation == "rust-paused-authority-2881"
            && window.activation_sha256 == self.activation_sha256
            && self.start_unix_seconds == window.valid_from_unix_seconds
            && self.end_unix_seconds == window.valid_until_unix_seconds
            && self.role_window_sha256 == role_sha && self.owner_grant_sha256 == grant && grant == Self::OWNER_GRANT,
            "manager grant or role lease differs from the selected campaign epoch")
    }
    pub(super) fn select(self, gate: &GpuCampaignGate, role_window: &str, grant: &str) -> Result<SelectedEpoch, LabError> {
        lab_core::validate_digest(grant)?;
        lab_core::validate_digest(role_window)?;
        require(self.schema == "olmo-closed-1441-successor/1"
            && self.activation_sha256 == ACTIVATION && gate.activation == ACTIVATION
            && self.campaign_sha256 == CAMPAIGN && gate.campaign_sha == CAMPAIGN
            && self.closed_head == CUT && self.forensic_receipt_sha256 == FORENSICS
            && grant == Self::OWNER_GRANT && self.owner_grant_sha256 == grant && self.role_window_sha256 == role_window
            && self.end_unix_seconds <= RETAIN_UNTIL
            && self.end_unix_seconds.checked_sub(self.start_unix_seconds).is_some_and(|n| (1..=7200).contains(&n)),
            "unselected campaign successor or lease")?;
        let id = record_hash(&serde_json::to_value(&self).map_err(storage)?)?;
        let finance = serde_json::from_value(serde_json::to_value(&self).map_err(storage)?).map_err(storage)?;
        Ok(SelectedEpoch {
            finance: Some(finance),
            id, cut: (1441, CUT.into()),
            first: (1430, "a1fbc457d72758296750a1d9956f954d8ba422388ef463f165f7b046ba17ca6f".into(),
                "c7296a70d0078ecc6a629052aff2231955c9d548e5ac3c7d6b368ebd93dc9ee6".into()),
            close_request: "a5cfafd22a59a39ee758469a8685426fa0c02cfad09c5e19d35fad12b1c06dae".into(),
            scope: SCOPE.into(),
            scope_intent: "b8a60d4f40904a29a8451f41efebd67022e94066e05cdf4ee9958751dd5a04b8".into(),
            old_scope_head: "a158f88c947fec26923ff2d36990c58bef21342111efb4437c50f34ec1e6ff5c".into(),
            old_control: 281, start: self.start_unix_seconds, end: self.end_unix_seconds,
        })
    }
}
impl SelectedEpoch {
    pub(super) fn command(&self, part: &str) -> String { format!("olmo-epoch-{}-{part}", self.id) }
    pub(super) fn current(&self) -> Result<(), LabError> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(storage)?.as_secs();
        require(self.start <= now && now < self.end, "campaign successor outside approved interval")
    }
    pub(super) fn source(&self, g: &GpuCampaignGate, db: &Connection, tip: &StoreInfo) -> Result<(), LabError> {
        let receipt = |id: &str| read_receipt(db, id)?.ok_or_else(|| storage("missing ancestor campaign receipt"));
        let a = receipt(&g.window_command(false))?;
        let b = receipt(&g.window_command(true))?;
        require(tip.sequence >= self.cut.0
            && (a.sequence, a.head, a.request_hash) == self.first
            && (b.sequence, b.head) == self.cut && b.request_hash == self.close_request
            && read_receipt(db, &g.roles[&Role::Inspector].scope)?.is_none(),
            "incorrect predecessor or previous scope was admitted")
    }

    fn check_scope_rebase(&self, command: &Envelope, role_scope: &str, prior: &StoreInfo) -> Result<(), LabError> {
        require(command.expected_head.as_deref() == Some(&prior.head)
            && command.preconditions.get("lab:control").copied() == self.old_control.checked_add(2),
            "successor scope requires current head and reopened control version")?;
        let mut original = command.clone();
        original.command_id = role_scope.into();
        original.expected_head = Some(self.old_scope_head.clone());
        original.preconditions.insert("lab:control".into(), self.old_control);
        require(lab_core::request_hash(&original)? == self.scope_intent,
            "successor changed its original inspector scope or unrelated preconditions")
    }
    #[cfg(test)]
    pub(super) fn fixture(first: &crate::Receipt, close: &crate::Receipt, original: &Envelope) -> Self {
        Self { finance: None, id: "a".repeat(64), cut: (close.sequence, close.head.clone()),
            first: (first.sequence, first.head.clone(), first.request_hash.clone()),
            close_request: close.request_hash.clone(), scope: original.payload["scope_sha256"].as_str().unwrap().into(),
            scope_intent: lab_core::request_hash(original).unwrap(), old_scope_head: original.expected_head.clone().unwrap(),
            old_control: original.preconditions["lab:control"], start: 0, end: u64::MAX }
    }
}
impl GpuCampaignGate {
    pub(crate) fn finance_opening(&self,c:&Envelope) -> Option<lab_core::olmo_funding::Opening> {
        if c.command_type=="lab.pause" {
            for open in self.selected_remaining_openings() {
                if c.command_id == format!("olmo-epoch-{}-open",open.id().ok()?) { return Some(open.clone()); }
            }
        }
        self.epoch.as_ref().filter(|e|c.command_type=="lab.pause" && c.command_id==e.command("open"))
            .and_then(|e|e.finance.clone())
    }
    // Used identically by live transactional admission and replay of the stored events.
    pub(super) fn check_transition(&self, c: &Envelope, db: &Connection, prior: &StoreInfo, paused: bool) -> Result<bool, LabError> {
        if c.command_type=="authority.release" {
            let p=lab_core::olmo_tranche::enrolled()?;
            p.check_cut(&prior.generation,prior.sequence,&prior.head,paused)?;
            require(self.corrected.is_none() || self.corrected.as_ref().is_some_and(|w|w.previous_sequence==1484 || w.previous_window_id().is_some()),
                    "Tranche cannot advance an open window")?;
            return Ok(true)
        }
        if c.command_type==lab_core::olmo_path_command::TYPE{
            let a=lab_core::olmo_path_command::validate(c)?;
            require(paused && prior.sequence>=1462 && prior.generation=="rust-paused-authority-2881" &&
                c.expected_head.as_ref()==Some(&prior.head), "Invalid paused CPU transition")?;
            if a.step==lab_core::olmo_path_command::Step::AttributeFailure{
                let (sequence,head)=match a.management_sha256.as_str(){
                    lab_core::olmo_path_operation::FOURTH_PROFILE=>(1477,lab_core::olmo_path_operation::THIRD_BOUND_HEAD),
                    lab_core::olmo_path_operation::THIRD_PROFILE=>(1472,lab_core::olmo_path_operation::SECOND_BOUND_HEAD),
                    lab_core::olmo_path_operation::SUCCESSOR_PROFILE=>(1467,lab_core::olmo_path_operation::SUCCESSOR_CUT),
                    "3c738ad14a0fd50877d71e01412ca9313f5c61c7e7662f011cdfe9670164c27b"=>(1462,lab_core::olmo_path_command::CUT),
                    _=>return Err(storage("Unregistered failure attribution")),
                };
                require(prior.sequence==sequence && prior.head==head,"Changed failure cutoff")?;
            }
            return Ok(true);
        }
        if let Some(w)=&self.corrected{
            return self.path_transition(w,c,db,prior,paused);
        }
        if let Some(o) = self.remaining_at(prior.sequence) {
            return self.remaining_transition(o,c,db,prior,paused);
        }
        let id = c.command_id.as_str();
        let epoch = self.epoch.as_ref();
        if c.command_type != "lab.pause" {
            if c.command_type == "execution.scope_admit" && c.payload["scope_id"] == self.roles[&Role::Inspector].scope {
                if let Some(e) = epoch {
                    require(if prior.sequence >= e.cut.0 { id == e.command("inspector-scope") } else { id == self.roles[&Role::Inspector].scope },
                        "inspector scope intent belongs to another window")?;
                    if prior.sequence >= e.cut.0 {
                        e.check_scope_rebase(c, &self.roles[&Role::Inspector].scope, prior)?;
                    }
                }
            }
            require(prior.sequence > self.policy_sequence && (!paused || self.collection_or_close(c)),
                "new admission outside an open GPU window")?;
            return Ok(paused);
        }
        let close = c.payload["paused"].as_bool().ok_or_else(|| storage("missing pause value"))?;
        require(close != paused, "duplicate GPU window transition")?;
        if !close && id == self.window_command(false) {
            require(prior.sequence == self.policy_sequence && c.expected_head.as_deref() == Some(&prior.head), "different initial policy cut")?;
        } else if close && id == self.window_command(true) {
            require(prior.sequence > self.policy_sequence && epoch.is_none_or(|e| prior.sequence < e.cut.0), "original window already closed")?;
        } else {
            let e = epoch.ok_or_else(|| storage("no selected successor epoch"))?;
            if close {
                let open = read_receipt(db, &e.command("open"))?.ok_or_else(|| storage("successor was never opened"))?;
                require(id == e.command("close") && e.cut.0.checked_add(1) == Some(open.sequence)
                    && open.sequence <= prior.sequence, "close outside the selected successor")?;
            } else {
                require(id == e.command("open") && prior.sequence == e.cut.0 && prior.head == e.cut.1
                    && c.expected_head.as_deref() == Some(&prior.head), "successor requires the exact closed cut")?;
                e.source(self, db, prior)?;
            }
        }
        Ok(close)
    }
}
#[cfg(test)]
impl SelectedEpoch {
    pub(super) fn expire_for_test(&mut self) { self.end = 0; }
}

impl Store {
    pub fn olmo_epoch_receipt_ids(&self) -> Option<[String;3]> {
        let e = self.gpu_campaign_gate.as_ref()?.epoch.as_ref()?;
        Some(["open","close","inspector-scope"].map(|part|e.command(part)))
    }
}
