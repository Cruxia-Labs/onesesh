//! Dated GPU authority selected after the verified CPU observation.
use crate::{olmo::{Campaign,Role},olmo_path_command::Profile, olmo_recovery::{Plan,Ready},*};

// Verified single successor authorization after closing at 1490.
pub const REPLICATION_OWNER: &str = "47e75be30bb57cd1cd969ffa7d3d2976db849ce3d9bd843ad2639754e54d87c9";
pub const OPEN:&str="olmo_path.gpu_open";
pub const CLOSE:&str="olmo_path.gpu_close";
pub const KIND:&str="olmo_path_gpu_window";
pub const CLOSED_WINDOW_ID: &str = "9df6f981e4bcee0ea37cd98460ad40776ff799caf3fb7e6691375080defbaf1e";
pub const CLOSED_HEAD: &str = "340f13e79ce35b696da594ccb6ed9d7980ed52aa8a9196ec6d47b3f6c1792d76";
pub const NEXT_WINDOW_OWNER: &str = "f14442d000acc2df2ba672f74c856b7ab54e8b97fc0309d18a0561912f1a6506";

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub schema:String, pub source_activation:String, pub original_campaign_sha256:String,
    pub campaign:Campaign, pub plan_sha256:String, pub management_sha256:String,
    pub previous_head:String, pub previous_sequence:u64, pub previous_control_version:u64,
    pub cpu_observation_sha256:String, pub ready_receipt_sha256:String,
    pub role_window_sha256:String, pub owner_sha256:String,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub authorized_window_sha256:Option<String>,
    pub start_unix_seconds:u64,pub end_unix_seconds:u64,
}
fn need(ok:bool, msg:&'static str)->Result<(),LabError>{if ok{Ok(())}else{Err(conflict(msg))}}
pub fn current(r:&impl StateReader)->Result<Option<Window>,LabError>{
    let Some(row)=read(r,&key(KIND,olmo_funding::ACT))? else{return Ok(None)};
    let window: Window = parse_stored(&row.data)?;
    let version = if crate::olmo_recovery::parent_replication::selected(&window) { 3 } else if window.follows_closed_window() { 2 } else { 1 };
    need(row.version == version && row.kind == KIND, "Invalid GPU window record")?;
    if version >= 2 {
        window.shape()?;
        let archive = required(r, &key(KIND, CLOSED_WINDOW_ID))?;
        let old: Window = parse_stored(&archive.data)?;
        need(archive.version == 1 && old.id()? == CLOSED_WINDOW_ID, "Prior GPU window differs")?;
    }
    if version == 3 {
        use crate::olmo_recovery::parent_replication as rep;
        let previous=required(r,&key(KIND,rep::PRIOR_WINDOW))?;
        let old:Window=parse_stored(&previous.data)?;
        need(previous.version==1 && old.follows_closed_window() && old.id()?==rep::PRIOR_WINDOW,"Prior parent scope window differs")?;
    }
    Ok(Some(window))
}
mod unattached;
#[cfg(test)] mod unattached_tests;
impl Window {
    /// A fresh private attachment at 1490 requires this release's selected decision.
    /// Historical shape and receipt replay remain available independently.
    pub fn permits_new_scientific_attachment(&self) -> bool {
        unattached::admits(self)
    }
    pub fn check_fresh_open(&self, c: &Envelope, now: u64) -> Result<(),LabError> {
        need(self.permits_new_scientific_attachment() && self.shape().is_ok() &&
             c.command_type == OPEN && self.matches(c)? && self.start_unix_seconds <= now && now < self.end_unix_seconds,
             "new GPU opening is outside its selected authority")
    }

    pub fn previous_window_id(&self)->Option<&'static str>{
        if self.follows_closed_window() {Some(CLOSED_WINDOW_ID)}
        else if crate::olmo_recovery::parent_replication::selected(self) {Some(crate::olmo_recovery::parent_replication::PRIOR_WINDOW)}
        else {None}
    }
    pub fn follows_closed_window(&self) -> bool {
        self.schema == "olmo-corrected-gpu-window/2"
            && self.authorized_window_sha256.as_deref() == Some(NEXT_WINDOW_OWNER)
            && self.previous_sequence == 1487 && self.previous_head == CLOSED_HEAD
            && self.previous_control_version == 290
    }
    pub fn id(&self)->Result<String,LabError>{reserved_paid::digest(self)}
    pub fn shape(&self)->Result<(),LabError>{
        self.campaign.validate()?;
        for h in [&self.plan_sha256,&self.management_sha256,&self.previous_head,&self.cpu_observation_sha256,
            &self.ready_receipt_sha256,&self.role_window_sha256]{validate_digest(h)?;}
        let eligible_date = match self.schema.as_str() {
            "olmo-corrected-gpu-window/1" => self.authorized_window_sha256.is_none()
                && self.end_unix_seconds<=olmo_path_operation::HOST_END && self.start_unix_seconds>=1_796_169_855,
            "olmo-corrected-gpu-window/2" => (self.follows_closed_window() ||
                (crate::olmo_recovery::parent_replication::selected(self) 
                 && (self.authorized_window_sha256.as_deref()==Some(REPLICATION_OWNER) || unattached::admits(self))) ||
                (self.authorized_window_sha256.as_deref()==Some("8ae15e7750a0c6670a357d087b8847624d13ace6f19ae075ee03abe0f20eb7de")
                && self.previous_sequence==1484))
                && self.plan_sha256==olmo_path_operation::FOURTH_PLAN
                && self.management_sha256==olmo_path_operation::FOURTH_PROFILE
                && self.ready_receipt_sha256==crate::olmo_tranche::CPU_RECEIPT
                && ((self.start_unix_seconds>=1796277600 && self.end_unix_seconds<=1796337720) || unattached::admits(self)),
            _ => false,
        };
        need(eligible_date && self.source_activation==olmo_funding::ACT &&
            self.original_campaign_sha256==olmo_funding::CAMPAIGN && self.owner_sha256==olmo_path_operation::owner_for(&self.plan_sha256) && (self.plan_sha256!=olmo_path_operation::FOURTH_PLAN || self.management_sha256==olmo_path_operation::FOURTH_PROFILE) && (self.plan_sha256!=olmo_path_operation::THIRD_PLAN || self.management_sha256==olmo_path_operation::THIRD_PROFILE) && (self.plan_sha256!=olmo_path_operation::SUCCESSOR_PLAN || self.management_sha256==olmo_path_operation::SUCCESSOR_PROFILE) &&
            self.campaign.recovery_enrollment_sha256.as_ref()==Some(&self.plan_sha256) &&
            self.previous_sequence>(if self.plan_sha256==olmo_path_operation::FOURTH_PLAN {1477}else if self.plan_sha256==olmo_path_operation::THIRD_PLAN {1472}else if self.plan_sha256==olmo_path_operation::SUCCESSOR_PLAN {1467}else{1462}) && (self.previous_control_version==288 || self.previous_window_id().is_some()) &&
            self.end_unix_seconds.checked_sub(self.start_unix_seconds).is_some_and(|s|(1..=7200).contains(&s)),
            "Different selected OLMo window")
    }
    pub fn command(&self,closed:bool)->Result<String,LabError>{Ok(format!("olmo-epoch-{}-{}",self.id()?,if closed{"close"}else{"open"}))}
    pub fn matches(&self,c:&Envelope)->Result<bool,LabError>{let close=c.command_type==CLOSE;
        Ok(matches!(c.command_type.as_str(),OPEN|CLOSE) && c.command_id==self.command(close)? &&
            c.payload==if close{json!({"window_sha256":self.id()?})}else{to_value(self)?} &&
            c.expected_head.as_deref()==if close{None}else{Some(self.previous_head.as_str())} &&
            c.preconditions==BTreeMap::from([("lab:control".into(),self.previous_control_version+u64::from(close))]))
    }
    pub fn plan(&self,r:&impl StateReader)->Result<Plan,LabError>{
        let tag=required(r,&key("olmo_path_management",&self.plan_sha256))?;
        need(tag.version==1 && tag.data==json!({"profile_sha256":self.management_sha256}),"Different selected management")?;
        let row=required(r,&key("olmo_recovery_enrollment",&self.plan_sha256))?;
        let p:Plan=parse_stored(&row.data)?;
        need(row.version==1 && reserved_paid::digest(&p)?==self.plan_sha256,"Different CPU enrollment")?;
        Ok(p)
    }
    pub fn check_selection(&self,r:&impl StateReader,p:&Profile)->Result<(),LabError>{
        self.shape()?;
        need(self.management_sha256==p.id()? && self.plan_sha256==p.plan_id()? &&
            self.campaign==p.campaign && self.owner_sha256==p.owner_sha256 && self.plan(r)?==p.plan,
            "GPU window differs from the private management selection")?;
        let ready=olmo_recovery::eligible(r,&self.campaign,Role::Parent)?;
        need(ready.proof.observation_sha256==self.cpu_observation_sha256,"Different verified CPU observation")?;
        olmo_path_operation::available(r,&p.plan,&self.campaign)
    }
}

pub fn decide(c:&Envelope,r:&impl StateReader)->Result<Transition,LabError>{
    let closed=c.command_type==CLOSE;
    let existing=current(r)?;
    let w:Window=if closed { existing.as_ref().ok_or_else(||conflict("GPU window never opened"))?.clone() }
        else {payload(&c.payload)?};
    w.shape()?;
    if !closed {
        match (&existing, w.previous_window_id()) {
            (None, None) => (),
            (Some(old), Some(prior)) => need(old.id()? == prior, "Different previous GPU window")?,
            _ => return Err(conflict("GPU window was already used or lacks its predecessor")),
        }
    }
    need(w.matches(c)?,"Different GPU control command")?;
    let ctl=required(r,"lab:control")?;
    need(ctl.version==w.previous_control_version+u64::from(closed) &&
        ctl.data==json!({"paused":!closed}),"Lab control changed before GPU transition")?;
    let mut out=one(changed(ctl,json!({"paused":closed}))?);
    if !closed{
        let p=w.plan(r)?;
        let ready:Ready=olmo_recovery::eligible(r,&w.campaign,Role::Parent)?;
        need(ready.proof.observation_sha256==w.cpu_observation_sha256,"Wrong CPU result")?;
        olmo_path_operation::available(r,&p,&w.campaign)?;
        if let Some(prior)=w.previous_window_id() {
            let previous = required(r, &key(KIND, olmo_funding::ACT))?;
            absent(r, &key(KIND, prior))?;
            out.writes.push(created(KIND, prior, previous.data.clone()));
            out.writes.push(changed(previous, to_value(&w)?)?);
        } else {
            out.writes.push(created(KIND,olmo_funding::ACT,to_value(&w)?));
        }
    }
    Ok(out)
}

#[cfg(test)]
include!("olmo_december_window_tests.rs");
