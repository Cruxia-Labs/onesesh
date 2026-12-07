//! Root-selected setup commands for one supervised calibration.
use super::{require, CalibrationScope, PLAN, SCOPE};
use crate::{storage, Receipt, Store};
use lab_core::{
    activation,
    calibration_admission::{Stage, Ticket},
    operating_policy, Envelope, LabError,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preparation {
    pub schema: String,
    pub prior_activation_id: String,
    pub activation: activation::ActivationDocument,
    pub policy: operating_policy::Document,
    pub ticket: Ticket,
    pub commands: Vec<Envelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<Replacement>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Replacement {
    pub selection: lab_core::calibration_replacement::Selection,
    pub original_ticket: Ticket,
}

#[derive(Serialize)]
pub struct PreparationStep<'a> {
    pub command_id: &'a str,
    pub command_type: &'a str,
}

impl Preparation {
    pub(crate) fn verify_inputs(&self,s:&[u8],i:&[u8],r:&[u8])->Result<(),LabError>{
        match &self.replacement {
            Some(v)=>v.selection.verify_inputs(&v.original_ticket,&self.ticket,s,i,r),
            None=>lab_core::catechism_calibration::verify_ticket_inputs(&self.ticket,s,i,r),
        }
    }
    pub(crate) fn check_sender_selection(&self, raw:&[u8])->Result<(),LabError>{
        let doc=lab_core::decode_record_json(raw)?;
        require(match &self.replacement {
            Some(v)=>doc.get("replacement")==Some(&serde_json::to_value(v).map_err(storage)?),
            None=>doc.get("replacement").is_none(),
        })
    }
}
impl CalibrationScope {
    pub fn with_preparation(mut self, p: Preparation) -> Result<Self, LabError> {
        let t = &p.ticket;
        let original_id = if let Some(v) = &p.replacement {
            require(p.schema == "catechism-calibration-preparation/2")?;
            v.selection.check_tickets(&v.original_ticket, t)?;
            if let Some(previous)=&v.selection.predecessor {
                self.add_replacement_read_keys(&v.original_ticket,&previous.ticket)?;
            }
            self.add_replacement_read_keys(&v.original_ticket, t)?;
            &v.original_ticket.attempt_id
        } else {
            require(p.schema == "catechism-calibration-preparation/1")?;
            &t.attempt_id
        };
        require(
            original_id == self.plan["attempt_id"].as_str().ok_or_else(||storage("missing original attempt"))?
                && (1..=12).contains(&p.commands.len())
                && t.generation == self.original.closed.generation
                && t.investigation_id == self.investigation_id()
                && t.scope_id == self.scope_id()
                && t.plan_sha256 == PLAN
                && t.budget_id == self.budget_id()
                && t.execution_id == self.execution_id()
                && t.specification_sha256 == self.grants[0].sha256
                && t.instrument_sha256 == self.grants[1].sha256
                && t.request_sha256 == self.grants[2].sha256
                && t.reservation_nano_usd == lab_core::catechism_calibration::RESERVATION,
        )?;
        lab_core::validate_digest(&p.prior_activation_id)?;
        activation::validate_document(&p.activation)?;
        let activation_id = activation::document_id(&p.activation)?;
        let [activation::Capability::CatechismCalibration {
            capability_id,
            scope_id,
            execution_id,
            attempt_id,
            worker_id,
            specification_sha256,
            instrument_sha256,
            request_sha256,
            ..
        }] = p.activation.capabilities.as_slice()
        else {
            return Err(storage("requires exactly the calibrated CPU target"));
        };
        require(
            p.activation.profile == activation::CALIBRATION_PROFILE
                && p.activation.budget_id == t.budget_id
                && p.activation.target_generation == t.generation
                && p.prior_activation_id != activation_id
                && capability_id == activation::CALIBRATION_CAPABILITY
                && scope_id == &t.scope_id
                && execution_id == &t.execution_id
                && attempt_id == &t.attempt_id
                && worker_id == &t.worker_id
                && specification_sha256 == &t.specification_sha256
                && instrument_sha256 == &t.instrument_sha256
                && request_sha256 == &t.request_sha256,
        )?;
        p.policy.validate_activation(&p.activation)?;
        require(
            p.policy.activation_sha256 == activation_id
                && p.policy.generation == t.generation
                && p.policy.release_sha256 == p.activation.target_release_sha256
                && p.policy.policy_id == t.policy_id
                && p.policy.budget_id == t.budget_id
                && p.policy.capabilities.as_slice() == [capability_id.as_str()]
                && p.policy.maximum_cpu_jobs == 2
                && p.policy.maximum_gpu_jobs == 0
                && p.policy.maximum_investigators <= 2,
        )?;
        let mut ids = BTreeSet::new();
        let mut types = BTreeSet::new();
        for c in &p.commands {
            lab_core::validate_envelope(c)?;
            require(c.schema_version == 2 && ids.insert(&c.command_id))?;
            if activation::is_command(&c.command_type){require(c.expected_head.is_none())?;}
            let allowed = match c.command_type.as_str() {
                "authority.handoff_revoke" => {
                    activation::validate(c)?;
                    c.payload["activation_id"] == p.prior_activation_id
                }
                "authority.handoff_activate" => {
                    c.payload == json!({"activation_sha256":activation_id})
                }
                operating_policy::INSTALL => {
                    c.payload == serde_json::to_value(&p.policy).map_err(storage)?
                }
                "plan.accept" => {
                    c.payload
                        == json!({"investigation_id":t.investigation_id,"plan_sha256":t.plan_sha256})
                }
                "investigation.mode" => ["planning", "execution"].iter().any(|mode| {
                    c.payload == json!({"investigation_id":t.investigation_id,"mode":mode})
                }),
                "lab.pause" => {
                    c.payload == json!({"paused":true}) || c.payload == json!({"paused":false})
                }
                "execution.scope_admit" => {
                    c.payload
                        == json!({"investigation_id":t.investigation_id,"scope_id":t.scope_id,"scope_sha256":SCOPE})
                }
                _ => false,
            };
            require(
                allowed
                    && types.insert((
                        c.command_type.clone(),
                        lab_core::canonical_bytes(&c.payload)?,
                    )),
            )?;
        }
        self.preparation = Some(p);
        Ok(self)
    }
    pub(crate) fn preparation(&self)->Option<&Preparation>{self.preparation.as_ref()}
    pub fn preparation_commands(&self) -> &[Envelope] {
        self.preparation
            .as_ref()
            .map_or(&[], |v| v.commands.as_slice())
    }
    pub fn preparation_steps(&self) -> Vec<PreparationStep<'_>> {
        self.preparation_commands()
            .iter()
            .filter(|c| !(self.preparation.as_ref().is_some_and(|p|p.replacement.is_some()) && c.command_type=="execution.scope_admit"))
            .map(|e| PreparationStep {
                command_id: &e.command_id,
                command_type: &e.command_type,
            })
            .collect()
    }
    pub fn check_preparation_command(&self, c: &Envelope) -> Result<(), LabError> {
        require(!(self.preparation.as_ref().is_some_and(|p|p.replacement.is_some()) && c.command_type=="execution.scope_admit"))?;
        let mut template=c.clone();
        if lab_core::activation::is_command(&c.command_type) {
            if let Some(head)=template.expected_head.take(){lab_core::validate_digest(&head)?;}
        }
        require(self.preparation_commands().iter().any(|e|e==&template))
    }
    pub(crate) fn check_authoritative_command(&self, c: &Envelope) -> Result<(), LabError> {
        if let Some(s)=self.selected_cpu(){
            if lab_core::qwen_mounted_cpu::channel::is_command(&c.command_type){return require(lab_core::qwen_mounted_cpu::channel::request(c)?.scope_sha256==s.pin()?);}
            if c.command_type=="lab.pause" && crate::qwen_mounted::control_matches(s,c)? {return Ok(());}
        }
        if let Some(s)=self.selected_volume(){
            let core=lab_core::qwen_volume::is_command(&c.command_type);
            if core {return require(lab_core::qwen_volume::request(c)?.scope_sha256==s.pin()?);}
            if lab_core::qwen_volume::is_funding(c){
                let v=c.preconditions.get("budget:legacy").ok_or_else(||storage("no budget version"))?;
                return require(*c==lab_core::qwen_volume::funding_command(&s.closed_head,*v)?);
            }
        }
        if self.check_command(c).is_ok() || self.check_preparation_command(c).is_ok() {
            return Ok(());
        }
        let p = self
            .preparation
            .as_ref()
            .ok_or_else(|| storage("private calibration preparation unavailable"))?;
        let t = &p.ticket;
        if c.command_type == lab_core::calibration_replacement::COMMAND {
            let p=self.preparation.as_ref().ok_or_else(||storage("missing replacement selection"))?;
            let v=p.replacement.as_ref().ok_or_else(||storage("missing distinct replacement"))?;
            return require(c==&v.selection.prepare(&v.original_ticket,&p.ticket,c.expected_head.as_deref().ok_or_else(||storage("missing replacement head"))?)?);
        }
        if lab_core::calibration_disposition::is_command(&c.command_type) {
            let request=lab_core::calibration_disposition::request(c)?;
            return require(request.attempt_id==t.attempt_id && lab_core::calibration_disposition::is_precreate(&c.command_type)==p.replacement.is_some());
        }
        if let Ok(stage) = Stage::from_command(c) {
            return require(!(p.replacement.is_some() && stage==Stage::Submit) && t.prepare(stage, c.preconditions.clone())? == *c);
        }
        let attempt = &t.attempt_id;
        let suffix = sagrada_lab::sha256(attempt.as_bytes());
        if c.command_type == crate::sandbox::calibration_phases::COMMAND {
            return require(["task", "status"].iter().any(|stage| {
                c.payload == json!({"attempt_id":attempt,"stage":stage})
                    && c.command_id == format!("calibration-{stage}-{suffix}")
            }));
        }
        if c.command_type == lab_core::calibration_collection::COMMAND {
            return require(
                c.payload["attempt_id"] == *attempt
                    && c.payload["collection_id"] == c.command_id
                    && c.command_id == lab_core::calibration_collection::collection_id(attempt)?,
            );
        }
        Err(storage("outside private calibration authority"))
    }
}

impl Store {
    /// Accept only a startup-enrolled preparation ID and use the normal reducer.
    #[cfg(target_os="linux")]
    pub fn request_calibration_preparation_observation(&self,id:&str)->Result<serde_json::Value,LabError>{
        let scope=self.calibration_scope().ok_or_else(||storage("missing selected calibration"))?;
        let c=scope.preparation_commands().iter().find(|e|e.command_id==id && activation::is_command(&e.command_type)).ok_or_else(||storage("unselected activation"))?;
        if self.retained_calibration_preparation(c)?.is_some(){return Ok(json!({"command_id":id,"state":"already_committed"}));}
        let mut c=c.clone();c.expected_head=Some(self.info()?.head);
        let authority=scope.authority.as_ref().ok_or_else(||storage("missing private activation enrollment"))?;
        authority.request(self,&c)
    }
    fn retained_calibration_preparation(&self,c:&Envelope)->Result<Option<Receipt>,LabError>{
        let Some(r)=self.receipt(&c.command_id)? else{return Ok(None)};
        let (original,verified)=crate::sandbox::calibration_collection::committed(&self.connection,&c.command_id,
            &self.info()?.generation,self.info()?.sequence)?;
        let scope=self.calibration_scope().ok_or_else(||storage("missing selected calibration"))?;
        scope.check_preparation_command(&original)?;
        require(r==verified)?;
        Ok(Some(r))
    }
    pub fn apply_calibration_preparation(&mut self, id: &str) -> Result<Receipt, LabError> {
        let scope = self
            .calibration_scope()
            .ok_or_else(|| storage("calibration receiver unavailable"))?;
        let c = scope
            .preparation_commands()
            .iter()
            .find(|e| e.command_id == id)
            .cloned()
            .ok_or_else(|| storage("unselected calibration preparation step"))?;
        if let Some(r)=self.retained_calibration_preparation(&c)?{return Ok(r);}
        match c.command_type.as_str() {
            #[cfg(target_os="linux")]
            "authority.handoff_activate"|"authority.handoff_revoke"=>{
                let authority=scope.authority.as_ref().ok_or_else(||storage("missing private activation enrollment"))?.clone();
                let mut c=c;c.expected_head=Some(self.info()?.head);
                let verified=authority.verify(self,&c)?;
                self.execute_activation(verified)
            }
            "execution.scope_admit" => {
                let raw = lab_core::canonical_bytes(&scope.scope_document)?;
                require(sagrada_lab::sha256(&raw) == SCOPE)?;
                require(self.artifacts.put(&raw).map_err(storage)?.sha256 == SCOPE)?;
                match self.execution_admission(&c)? {
                    crate::execution::ExecutionAdmission::Retained(r) => Ok(r),
                    crate::execution::ExecutionAdmission::Pending(s) => {
                        self.execute_execution(s.verify()?)
                    }
                }
            }
            operating_policy::INSTALL | "plan.accept" | "investigation.mode" | "lab.pause" => {
                self.execute(&c)
            }
            _ => Err(LabError::Conflict(
                "activation requires its selected host and source proof".into(),
            )),
        }
    }
}

impl std::fmt::Debug for Preparation {
    fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.debug_struct("SelectedCalibrationPreparation").field("step_count",&self.commands.len()).finish_non_exhaustive()
    }
}

#[cfg(target_os="linux")]
impl CalibrationScope {
    pub fn with_activation_authority(mut self,e:crate::calibration_controller::Enrollment)->Result<Self,LabError>{
        let p=self.preparation().ok_or_else(||storage("missing calibration preparation"))?;
        self.authority=Some(crate::activation::calibration_operating::Authority::new(e,p)?);
        Ok(self)
    }
}
