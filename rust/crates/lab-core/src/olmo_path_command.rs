//! Closed administrative commands for the corrected OLMo path. The authenticated Store owns live admission.
use crate::{olmo::{Campaign}, olmo_recovery::{self as recovery, Plan, VerifiedCpu}, olmo_path_operation as cpu, *};

pub const TYPE:&str="olmo_path.step";
pub const CUT:&str="2b163b7de0cb847e301d8bbf981a602c51647f655d4ae08864dc8b93e3f9b83d";
const FAILURE:&str=include_str!("olmo_path_parent_failure.json");
const FAILURE_PIN:&str="3cb59ff08282cb16469fb0b892be6aeb59b3da9f66b55c26d264a9d1ad564d1e";
const OBSERVER_SOURCE:&str="72ab2393e4c255c277dd3e2aaa354c14608b23b3ada8fe2f27696afb87be41d2";

#[derive(Clone,Debug,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema:String, pub generation:String, pub predecessor_sha256:String, pub owner_sha256:String,
    pub plan:Plan, pub campaign:Campaign, pub cpu_deployment:Value, pub client_reference_sha256:String,
    pub collector_sha256:String, pub cpu_not_before:u64, pub host_deadline:u64,
}

#[derive(Clone,Copy,Debug,Deserialize,Serialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub enum Step { AttributeFailure, Enroll, BindCampaign, ConsumeCpu, BindCpu, AcceptCpu }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {pub management_sha256:String, pub step:Step, pub evidence_sha256:Option<String>}

pub fn check(ok:bool, error:&'static str)->Result<(),LabError>{if ok {Ok(())} else {Err(conflict(error))}}

pub fn validate(c:&Envelope)->Result<Action,LabError>{
    let a:Action=payload(&c.payload)?;
    validate_digest(&a.management_sha256)?;
    validate_digest(c.expected_head.as_deref().ok_or_else(||invalid("OLMo path step needs its original head"))?)?;
    check(c.command_type==TYPE && (a.step==Step::AcceptCpu || (a.step==Step::AttributeFailure && matches!(a.management_sha256.as_str(),cpu::SUCCESSOR_PROFILE|cpu::THIRD_PROFILE|cpu::FOURTH_PROFILE)))==a.evidence_sha256.is_some(),"Incomplete CPU evidence selection")?;
    if let Some(h)=&a.evidence_sha256 {validate_digest(h)?;}
    Ok(a)
}

impl Profile {
    pub fn id(&self)->Result<String,LabError>{crate::reserved_paid::digest(self)}
    pub fn plan_id(&self)->Result<String,LabError>{crate::reserved_paid::digest(&self.plan)}
    pub fn action_id(&self,step:Step)->Result<String,LabError>{
        let id=self.plan_id()?;
        let tag=match step {
            Step::AttributeFailure=>"attribute",Step::Enroll=>"enroll",Step::BindCampaign=>"campaign",
            Step::ConsumeCpu=>return Ok(self.plan.cpu.start.clone()),Step::BindCpu=>"bind",Step::AcceptCpu=>"result",
        };
        Ok(format!("olmo-path-{tag}-{id}"))
    }

    pub fn verify(&self)->Result<(),LabError>{
        let spec=&self.plan.cpu;
        let d=&self.cpu_deployment;
        let source=&self.plan;
        for key in [&self.client_reference_sha256,&self.collector_sha256,&source.transport_sha256,&spec.request_sha256] {validate_digest(key)?;}
        check(self.schema=="olmo-path-management/1" && (if self.plan_id()?==cpu::FOURTH_PLAN {
                self.id()?==cpu::FOURTH_PROFILE && self.owner_sha256==cpu::FOURTH_OWNER && self.predecessor_sha256==cpu::THIRD_BOUND_HEAD
            }else if self.plan_id()?==cpu::THIRD_PLAN {
                self.id()?==cpu::THIRD_PROFILE && self.owner_sha256==cpu::THIRD_OWNER && self.predecessor_sha256==cpu::SECOND_BOUND_HEAD
            }else if self.plan_id()?==cpu::SUCCESSOR_PLAN {
                self.id()?==cpu::SUCCESSOR_PROFILE && self.owner_sha256==cpu::SUCCESSOR_OWNER && self.predecessor_sha256==cpu::SUCCESSOR_CUT
            }else{self.owner_sha256==cpu::OWNER && self.predecessor_sha256==CUT}) &&
            self.generation=="rust-paused-authority-2881" && self.host_deadline==cpu::HOST_END &&
            self.cpu_not_before<self.host_deadline && self.cpu_not_before>=1796169855 &&
            source.source_activation==crate::olmo_funding::ACT && source.source_campaign_sha256==crate::olmo_funding::CAMPAIGN &&
            source.failed_attempt=="attempt_4950a85be885a54746bb40cd580786cc" &&
            source.inspector_result_sha256=="9f0b51ea1557f769920b0ed20104587ecb9ca893e7d9d5ca35fe3a314d22775a" &&
            self.campaign.recovery_enrollment_sha256.as_ref()==Some(&self.plan_id()?) &&
            spec.deployment_sha256==crate::reserved_paid::digest(d)? && d["staged_transport_sha256"]==source.transport_sha256 &&
            d["schema"]=="olmo-path-preflight-deployment/1" && d["workspace_id"]==spec.workspace &&
            d["image_manifest_sha256"]==spec.image_sha256 && d["volumes"]==json!({"assets":spec.asset_volume,
                "scratch":spec.scratch_volume,"publication":spec.publication_volume}) && d["cpu_milli"]==spec.cpu_milli &&
            d["memory_mib"]==spec.memory_mib && d["timeout_seconds"]==spec.timeout_seconds &&
            d["maximum_billable_seconds"]==spec.billable_seconds && d["reservation_nano_usd"]==spec.reservation_nano_usd &&
            d["gpu"].is_null(),"Management profile changes approved CPU purpose or bounds")?;
        self.campaign.validate()
    }

    pub fn effect(&self,head:&str)->Result<Value,LabError>{
        validate_digest(head)?;
        let c=&self.plan.cpu;
        Ok(json!({"authority_generation":self.generation,"execution_id":c.execution,"attempt_id":c.attempt,
                  "worker_id":"olmo-fixed-path-cpu","claim_command_id":c.start,"claim_head":head,
                  "consumption_command_id":c.start}))
    }

    pub fn transition(&self,c:&Envelope,r:&impl StateReader, proof:Option<(&VerifiedCpu,&[u8])>)->Result<Transition,LabError>{
        self.verify()?;
        let a=validate(c)?;
        let id=self.plan_id()?;
        check(self.id()?==a.management_sha256 && c.command_id==self.action_id(a.step)? &&
              required(r,"lab:control")?.data==json!({"paused":true}), "Unexpected management step, profile or lab mode")?;
        let prior=|r:&dyn StateReader|->Result<(),LabError>{
            let row=r.entity(&key("olmo_path_management",&id))?.ok_or_else(||conflict("No authorized CPU management profile"))?;
            check(row.version==1 && row.data==json!({"profile_sha256":a.management_sha256}),"Active management profile differs")
        };
        if a.step!=Step::AttributeFailure {prior(r)?;}
        match a.step{
            Step::AttributeFailure=>{
                check(!cpu::renewed(&id) && c.expected_head.as_deref()==Some(CUT) && read(r,&key("olmo_path_management",&id))?.is_none(),
                    "Management enrollment requires the exact original paused cut")?;
                let original=crate::parent_failure::Enrollment{statement_sha256:FAILURE_PIN.into(),observer_source_sha256:OBSERVER_SOURCE.into(),
                    closed_head:CUT.into(),reservation_nano_usd:2_592_000_000};
                let mut out=crate::parent_failure::observe(r,&original,FAILURE.as_bytes())?;
                out.writes.push(created("olmo_path_management",&id,json!({"profile_sha256":a.management_sha256})));
                Ok(out)
            }
            Step::Enroll=>recovery::enroll(r,&self.plan),
            Step::BindCampaign=>recovery::install_campaign(r,&self.campaign),
            Step::ConsumeCpu=>cpu::reserve(c,r,&self.plan,&self.campaign),
            Step::BindCpu=>recovery::bind_cpu(r,&id),
            Step::AcceptCpu=>{
                let (v,stdout)=proof.ok_or_else(||invalid("No original verified CPU proof"))?;
                check(a.evidence_sha256.as_ref()==Some(&v.observation_sha256),"Wrong original CPU observation")?;
                cpu::finish(r,&id,v,stdout)
            }
        }
    }
}


impl Profile {
    /// Valid only for the selected replacement at the stopped head. The Store reconstructs
    /// the typed terminal from the first sender's original evidence on admission and replay.
    pub fn transition_after_failed_cpu(&self,c:&Envelope,r:&impl StateReader,proof:&cpu::FailedCpu)
        -> Result<Transition,LabError> {
        self.verify()?;
        let a=validate(c)?;
        if self.id()?==cpu::FOURTH_PROFILE {
            check(self.plan_id()?==cpu::FOURTH_PLAN && a.management_sha256==cpu::FOURTH_PROFILE &&
                a.step==Step::AttributeFailure && c.command_id==self.action_id(a.step)? && c.expected_head.as_deref()==Some(cpu::THIRD_BOUND_HEAD) &&
                a.evidence_sha256.as_ref()==Some(&proof.capture_sha256) && read(r,&key("olmo_path_management",cpu::FOURTH_PLAN))?.is_none() &&
                crate::olmo_path_window::current(r)?.is_none(),"Fourth CPU enrollment requires the third bound terminal")?;
            cpu::fourth_failure_link(r,&self.plan,proof)?;
            let mut t=cpu::record_observed_third_failure(r,&cpu::third_plan(r)?,proof)?;
            check(!t.writes.is_empty(),"Third terminal already attributed")?;
            t.writes.push(created("olmo_path_management",cpu::FOURTH_PLAN,json!({"profile_sha256":a.management_sha256})));
            return Ok(t);
        }
        if self.id()?==cpu::THIRD_PROFILE {
            check(self.plan_id()?==cpu::THIRD_PLAN && a.management_sha256==cpu::THIRD_PROFILE && a.step==Step::AttributeFailure &&
                c.command_id==self.action_id(a.step)? && c.expected_head.as_deref()==Some(cpu::SECOND_BOUND_HEAD) &&
                a.evidence_sha256.as_ref()==Some(&proof.capture_sha256) &&
                read(r,&key("olmo_path_management",cpu::THIRD_PLAN))?.is_none() && crate::olmo_path_window::current(r)?.is_none(),
                "Third CPU requires the original bound second failure")?;
            cpu::third_failure_link(r,&self.plan,proof)?;
            let mut t=cpu::record_observed_second_failure(r,&cpu::second_plan(r)?,proof)?;
            check(!t.writes.is_empty(),"Second paid failure already attributed")?;
            t.writes.push(created("olmo_path_management",cpu::THIRD_PLAN,json!({"profile_sha256":a.management_sha256})));
            return Ok(t);
        }
        check(self.id()?==cpu::SUCCESSOR_PROFILE && self.plan_id()?==cpu::SUCCESSOR_PLAN &&
            a.management_sha256==self.id()? && a.step==Step::AttributeFailure &&
            c.command_id==self.action_id(a.step)? && c.expected_head.as_deref()==Some(cpu::SUCCESSOR_CUT) &&
            a.evidence_sha256.as_ref()==Some(&proof.capture_sha256) &&
            required(r,"lab:control")?.data==json!({"paused":true}) &&
            read(r,&key("olmo_path_management",cpu::SUCCESSOR_PLAN))?.is_none() &&
            crate::olmo_path_window::current(r)?.is_none(),
            "Original failed CPU attribution requires the selected paused cut and observation")?;
        cpu::failure_link(r,&self.plan,proof)?;
        let mut t=cpu::record_failure(r,&cpu::prior_plan(r)?,proof)?;
        check(!t.writes.is_empty(),"Original failure has already been attributed")?;
        t.writes.push(created("olmo_path_management",cpu::SUCCESSOR_PLAN,json!({"profile_sha256":a.management_sha256})));
        Ok(t)
    }
}
