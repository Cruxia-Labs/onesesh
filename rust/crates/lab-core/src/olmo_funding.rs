//! Financial authority for the five fixed, separately reserved Ohio OLMo operations.
//! This record occurs only on the already-authorized successor opening event.
use crate::{activation, execution, olmo, Envelope, LabError, StateReader};
use lab_accounting::{self as accounting, IndexedBudget};
use serde::{Deserialize, Serialize};
use serde_json::json;
use olmo::Role;

pub const ACT: &str = "b9b45db223c8c8ed869a7f76aa77ce0a893634fe3f751f9c28b40566bf5d73e1";
pub const CAMPAIGN: &str = "a3bf5ba54513426b849b86958480695da6b32a0540845f1b231e7a2565fccac6";
const CLOSED: &str = "363c45332424caac0d1360be0af8834af27060318395e443456f60c3eef8938e";
const FORENSICS: &str = "95b495a7122cb41675543ac96a837a46ff817402bad5c927cd2500ff279a999e";
const OWNER: &str = "a6c11a3690f62766913d6c12f9e4b5f65c22558b65622fd98cfafedb3eb01201";
const MAPPING: &str = "403a7ffba6c9e7dc750b0ee7cd8178b1a20837813964c7235eb7dbbcea340553";
const INVESTIGATION: &str = "olmo-three-updates-a3bf5ba54513426b849b8695";
const STAGE: i128 = 30_000_000_000;
const ANCILLARY: i128 = 11_290_000_000;
const GPU: i128 = 17_280_000_000;
// The observed shared budget already retains the historical $268 import. This
// separate host cost is conservatively protected even when outside the GPU pool.
const HOST: i128 = 25_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub remaining: Option<RemainingSource>,
    pub schema: String,
    pub activation_sha256: String,
    pub campaign_sha256: String,
    pub closed_head: String,
    pub forensic_receipt_sha256: String,
    pub owner_grant_sha256: String,
    pub role_window_sha256: String,
    pub start_unix_seconds: u64,
    pub end_unix_seconds: u64,
}
fn require(ok: bool, message: &str) -> Result<(),LabError> {
    if ok { Ok(()) } else { Err(crate::conflict(message)) }
}
include!("remaining_olmo_funding.inc");
include!("corrected_path_funding.inc");
include!("corrected_funding_marker_tests.inc");
impl Opening {
    pub fn id(&self) -> Result<String,LabError> { crate::reserved_paid::digest(self) }
    fn eligible(&self) -> Result<(),LabError> {
        if self.remaining.is_some() { self.validate_remaining()?; return Ok(()); }
        crate::validate_digest(&self.role_window_sha256)?;
        require(self.schema=="olmo-closed-1441-successor/1" && self.activation_sha256==ACT
            && self.campaign_sha256==CAMPAIGN && self.closed_head==CLOSED
            && self.forensic_receipt_sha256==FORENSICS && self.owner_grant_sha256==OWNER
            && self.end_unix_seconds<=1_796_251_320
            && self.end_unix_seconds.checked_sub(self.start_unix_seconds).is_some_and(|len| (1..=7200).contains(&len)),
            "different OLMo funding opening")
    }
    pub fn check_open(&self, command:&Envelope, sequence:u64, previous:&str) -> Result<(),LabError> {
        self.eligible()?;
        let (next,head,version)=match &self.remaining {
            Some(src)=>(src.cut().sequence+1,src.cut().head.as_str(),src.closed_control_version),
            None=>(1442,CLOSED,282)
        };
        require(sequence==next && previous==head && command.schema_version==2
            && command.command_type=="lab.pause" && command.command_id==format!("olmo-epoch-{}-open",self.id()?)
            && command.expected_head.as_deref()==Some(head) && command.payload==json!({"paused":false})
            && command.preconditions.len()==1 && command.preconditions.get("lab:control")==Some(&version),
            "OLMo finance marker outside its genuine successor opening")
    }
}

struct Ids { scope:String, execution:String, attempt:String, worker:String, start:String }
impl Ids {
    fn new(role:Role)->Result<Self,LabError>{ Self::for_campaign(role,CAMPAIGN) }
    fn for_campaign(role:Role,campaign:&str)->Result<Self,LabError>{
        let pin=crate::reserved_paid::digest(&json!({"campaign_sha256":campaign,"role":role}))?;
        let attempt=format!("attempt_{}",&pin[32..]);
        let label=if role==Role::Inspector {"probe"} else {role.label()};
        Ok(Self {scope:format!("olmo-scope-{}",&pin[..32]),execution:format!("exec_{}",&pin[..32]),
            worker:format!("olmo-worker-{}",&pin[..32]),start:format!("olmo-{label}-start-{attempt}"),attempt})
    }
    fn matches(&self, c:&Envelope, role:Role, epoch:&str, cap:i64) -> bool {
        let p=&c.payload;
        let pair=json!({"attempt_id":self.attempt,"worker_id":self.worker});
        let hash=|k:&str| p[k].as_str().is_some_and(|v| crate::validate_digest(v).is_ok());
        match c.command_type.as_str() {
            "execution.scope_admit"=>c.command_id==if role==Role::Inspector {format!("olmo-epoch-{epoch}-inspector-scope")} else {self.scope.clone()}
                && hash("scope_sha256") && (role!=Role::Inspector || p["scope_sha256"]=="f4a7836c5a3c8b284fd32f0d8b9397bc86252b23257c92243c2cc54ac391ff00")
                && p==&json!({"scope_id":self.scope,"investigation_id":INVESTIGATION,"scope_sha256":p["scope_sha256"]}),
            "execution.submit"=>c.command_id==format!("{}-submit",self.execution) && p.as_object().is_some_and(|m| m.len()==9)
                && p["scope_id"]==self.scope && p["execution_id"]==self.execution && p["attempt_id"]==self.attempt
                && p["resource_class"]=="gpu" && p.get("replication_of")==Some(&serde_json::Value::Null)
                && p["reservation_nano_usd"]==cap && ["specification_sha256","request_sha256","instrument_sha256"].iter().all(|k| hash(k)),
            "attempt.claim"=>c.command_id==format!("{}-claim",self.attempt) && p==&pair,
            "attempt.consume_start"=>c.command_id==self.start && p==&pair,
            "remote_sandbox.bootstrap_consume"=>role.numerical() && c.command_id==format!("olmo-stdin-{}",self.attempt)
                && p["attempt_id"]==self.attempt && p.as_object().is_some_and(|m|m.len()==3)
                && hash("prepared_sha256") && hash("payload_sha256"),
            _=>false,
        }
    }
}
fn cap(role:Role)->i64 { match role { Role::Inspector=>1_728_000_000, Role::Parent=>2_592_000_000,
    Role::Writer=>6_048_000_000, Role::ReadUpdate2|Role::ReadUpdate3=>3_456_000_000 } }
fn check_target(c:&Envelope,r:&impl StateReader,role:Role,ids:&Ids,campaign:&olmo::Campaign)->Result<(),LabError>{
    // Scope is the first admission; its independently verified private evidence
    // in the Store reducer establishes this operational binding atomically.
    if c.command_type=="execution.scope_admit" {return Ok(());}
    let effect=if c.command_type=="execution.submit"{
        let spec=c.payload["specification_sha256"].as_str().ok_or_else(||crate::invalid("missing OLMo specification"))?;
        let bound=activation::selected(r,&ids.scope,spec)?.ok_or_else(||crate::conflict("missing admitted OLMo scope"))?;
        require(bound.effect.request_sha256==c.payload["request_sha256"] && bound.effect.instrument_sha256==c.payload["instrument_sha256"],
            "OLMo submitted request differs from its admitted effect")?;
        bound
    } else {
        let (_,run)=execution::execution(r,&ids.execution)?;
        require(run.current_attempt_id==ids.attempt,"different OLMo claim target")?;
        activation::execution_binding(r,&run)?.ok_or_else(||crate::conflict("missing OLMo execution binding"))?
    };
    let activation::Effect::Olmo {role:actual,request_bytes}=effect.effect.effect else {return Err(crate::conflict("unexpected OLMo effect"));};
    require(effect.activation.activation_id==ACT && actual==role && campaign.accepts(actual,&effect.effect,request_bytes)?,
        "different OLMo financial effect")
}
fn due(aggregate:&IndexedBudget)->Result<i128,LabError>{
    aggregate.reserved_nano_usd.get().checked_add(aggregate.spent_nano_usd.get()).ok_or_else(||crate::corrupt("OLMo aggregate overflows"))
}
fn balance(ancillary:i128, incurred_gpu:i128, pending_gpu:i128, available:i128)->Result<(),LabError>{
    require(ancillary>=ANCILLARY && incurred_gpu>=0 && pending_gpu>=0 && pending_gpu<=GPU
        && ancillary.checked_add(incurred_gpu).and_then(|n|n.checked_add(pending_gpu)).is_some_and(|n|n<=STAGE)
        && available.checked_sub(HOST).is_some_and(|free|free>=pending_gpu), "OLMo stage or released headroom insufficient")
}
pub fn selected(c:&Envelope,r:&impl StateReader)->Result<Option<(u64,u64)>,LabError>{
    if !matches!(c.command_type.as_str(),"execution.scope_admit"|"execution.submit"|"attempt.claim"|"attempt.consume_start"|"remote_sandbox.bootstrap_consume")
        {return Ok(None);}
    if let Some(head)=corrected_markers(r)? {
        let window=crate::olmo_path_window::current(r)?.ok_or_else(||crate::corrupt("Missing registered GPU window"))?;
        return corrected_interval(c,r,&window,&head);
    }
    let Some(open)=r.olmo_funding_opening()? else {return Ok(None)};
    open.eligible()?;
    let epoch=open.id()?;
    let mut roles=Vec::with_capacity(5);
    for role in olmo::ROLES { roles.push((role,Ids::new(role)?)); }
    let Some((role,ids))=roles.iter().find(|(role,ids)|ids.matches(c,*role,&epoch,cap(*role))) else {
        let touches_role=roles.iter().any(|(_,ids)|c.payload["scope_id"]==ids.scope || c.payload["execution_id"]==ids.execution
            || c.payload["attempt_id"]==ids.attempt || c.payload["worker_id"]==ids.worker);
        require(!touches_role,"changed use of a funded OLMo identity")?;
        return Ok(None);
    };
    require(open.prior_four_role_opening().is_none() || *role != Role::Parent ||
            !matches!(c.command_type.as_str(), "execution.scope_admit" | "execution.submit" | "attempt.claim"),
            "the original parent scope, reservation and claim must be reused")?;
    let ctl=crate::required(r,"lab:control")?;
    require(open.remaining.is_none() || *role!=Role::Inspector,"inspector cannot be admitted in a continuation")?;
    require(ctl.version==open.control_version() && ctl.data==json!({"paused":false}),"OLMo control is not at the verified open cut")?;
    let (_,active)=activation::require_active(r)?.ok_or_else(||crate::conflict("OLMo activation unavailable"))?;
    let [activation::Capability::Olmo{campaign,..}]=active.document.capabilities.as_slice() else {return Err(crate::conflict("different OLMo capability"));};
    require(active.activation_id==ACT && crate::reserved_paid::digest(campaign)?==CAMPAIGN
        && active.document.budget_id=="legacy" && active.document.profile==activation::OLMO_PROFILE
        && active.document.handoff_id=="f8ba5ad2b4f828627da2987245237311a4c9f6e03935e2555e4134d79c6fcef2","different OLMo activation or campaign")?;
    check_target(c,r,*role,ids,campaign)?;
    let policy=crate::operating_policy::current(r)?.ok_or_else(||crate::conflict("OLMo policy missing"))?;
    require(policy.activation_sha256==ACT && policy.budget_id=="legacy" && policy.maximum_gpu_jobs==1,"different OLMo policy")?;
    let (pointer,mapping,exposure)=crate::exposure::current(r)?.ok_or_else(||crate::conflict("missing historical exposure"))?;
    require(pointer.version==1 && mapping.version==1 && exposure.mapping_sha256==MAPPING,"historical exposure changed")?;
    let setup=crate::olmo_setup::current(r)?.ok_or_else(||crate::conflict("OLMo allocation missing"))?;
    let image=crate::olmo_image_cpu::current(r)?.ok_or_else(||crate::conflict("missing OLMo CPU check"))?;
    let (_,budget)=execution::budget(r,"legacy")?;
    require(setup.allocation.scope_sha256==crate::olmo_setup::SCOPE && setup.allocation.generation==active.document.target_generation
        && setup.allocation.budget_approval_sha256==budget.approval_sha256
        && setup.allocation.valid_from_unix_seconds<=open.start_unix_seconds
        && open.end_unix_seconds<=setup.allocation.valid_until_unix_seconds,"OLMo allocation is not current for this opening")?;
    let ancillary=due(&image.add_contributions(setup.add_contributions(IndexedBudget::empty())?)?)?;
    let mut incurred=0i128;
    let mut pending=0i128;
    for (role,ids) in roles {
        let limit=cap(role);
        require(campaign.stages.get(&role).is_some_and(|s|s.reservation_nano_usd.get()==limit),"OLMo role ceiling changed")?;
        if crate::read(r,&crate::key("execution",&ids.execution))?.is_none(){
            pending+=i128::from(limit);
            continue;
        }
        let (_,run)=execution::execution(r,&ids.execution)?;
        require(run.scientific_owner()?==INVESTIGATION && run.scope_id==ids.scope && run.plan_sha256==olmo::PLAN
            && run.resource_class==execution::ResourceClass::Gpu && run.first_attempt_id==ids.attempt && run.current_attempt_id==ids.attempt
            && run.replication_of.is_none() && run.reservation_nano_usd.get()==limit && run.ledger.id()==ids.execution
            && run.ledger.original_reservation().get()==limit && run.ledger.attempts().len()==1 && run.ledger.attempts()[0].id()==ids.attempt,
            "OLMo role ledger belongs to a different attempt")?;
        let contribution=accounting::execution_contribution(&run.ledger).map_err(|_|crate::corrupt("invalid OLMo ledger"))?;
        let role_due=due(&contribution)?;
        require(role_due<=i128::from(limit),"OLMo role actual liability exceeds limit")?;
        incurred+=role_due;
    }
    let current=accounting::indexed_budget_totals(&budget.authority,&budget.totals).map_err(|_|crate::corrupt("invalid OLMo funding total"))?;
    require(current.reserved_nano_usd.get()>=268_000_000_000 && current.spent_nano_usd.get()>=408_505_780,"historical OLMo opening obligation missing")?;
    balance(ancillary,incurred,pending,current.available_nano_usd.get())?;
    Ok(Some((open.start_unix_seconds,open.end_unix_seconds)))
}

#[cfg(test)]
#[path="olmo_funding_tests.rs"]
mod tests;
