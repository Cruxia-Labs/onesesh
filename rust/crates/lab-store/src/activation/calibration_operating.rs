//! A selected successor of the verified Ohio OLMo activation. An independent
//! AWS observation rechecks the retired machine before either transition.
use super::*;
use crate::{calibration_episode::Preparation,replacement_fence_wire::{self as wire,Purpose},};
use lab_core::StateReader;
mod replacement;
pub(crate) use replacement::{check_interval, historical_preparation, prior_window};
pub(super) const PROFILE:&str="lightsail_calibration_activation_v1";

fn member(origin:&Origin,archives:&ArchiveStore,key:&str)->Result<Vec<u8>,LabError> {
    let r=origin.references.get(key).ok_or_else(||invalid("original calibration member missing"))?;
    let raw=archives.read(&r.sha256).map_err(storage)?;
    need(raw.len() as u64==r.size_bytes && hash(&raw)==r.sha256,"calibration original differs")?;
    Ok(raw)
}

pub(super) fn compatible(old:&core::ActivationData,p:&Preparation,target:&TargetEnrollment,source_hash:&str)->Result<(),LabError> {
    let next=&p.activation;
    core::validate_document(next)?;
    let [core::Capability::CatechismCalibration{capability_id,scope_id,execution_id,attempt_id,worker_id,
        specification_sha256,instrument_sha256,request_sha256,target_enrollment_sha256}]=next.capabilities.as_slice()
        else{return Err(invalid("requires the single calibrated CPU capability"));};
    let t=&p.ticket;
    need(old.activation_id==p.prior_activation_id && core::document_id(&old.document)?==old.activation_id
        && matches!(old.document.profile.as_str(), core::OLMO_PROFILE | core::CALIBRATION_PROFILE) && old.document.provenance_profile==LINUX
        && next.profile==core::CALIBRATION_PROFILE && p.policy.activation_sha256==core::document_id(next)?
        && next.provenance_profile==LINUX && next.budget_id==old.document.budget_id
        && next.target_generation==old.document.target_generation && next.target_store_identity_sha256==old.document.target_store_identity_sha256
        && next.target_release_sha256==old.document.target_release_sha256 && next.handoff_id==old.document.handoff_id
        && next.source_authority_sha256==old.document.source_authority_sha256
        && next.retirement_plan_sha256==old.document.retirement_plan_sha256 && next.retirement_receipt_sha256==old.document.retirement_receipt_sha256
        && next.retirement_completion_sha256==old.document.retirement_completion_sha256
        && next.capture_manifest_sha256==old.document.capture_manifest_sha256 && next.custody_index_sha256==old.document.custody_index_sha256
        && next.obligation_mapping_sha256==old.document.obligation_mapping_sha256 && next.obligation_mapping_sha256==source_hash,
        "calibration changed existing custody, obligations, retirement or target generation")?;
    need(capability_id==core::CALIBRATION_CAPABILITY && target.capability_id==*capability_id && target_sha256(target)?==*target_enrollment_sha256
        && scope_id==&t.scope_id && attempt_id==&t.attempt_id && execution_id==&t.execution_id && worker_id==&t.worker_id
        && request_sha256==&t.request_sha256 && instrument_sha256==&t.instrument_sha256 && specification_sha256==&t.specification_sha256,
        "different selected operational target")?;
    let enrollment=Enrollment{schema_version:1,profile:PROFILE.into(),handoff_id:next.handoff_id.clone(),
        source_records_sha256:source_hash.into(),targets:vec![target.clone()]};
    let enrollment_hash=hash(&record(&enrollment)?);
    let verifier=hash(&record(&json!({"schema":"catechism-calibration-activation-verifier/1","target_release_sha256":next.target_release_sha256}))?);
    need(next.enrollment_sha256==enrollment_hash && p.policy.host_enrollment_sha256==enrollment_hash
        && next.verifier_sha256==verifier, "different calibrated enrollment or verifier")
}

fn predecessor(reader:&impl StateReader,prior:&str,handoff:&str,command:&Envelope)->Result<core::ActivationData,LabError>{
    let ptr=reader.entity(&format!("authority_activation_current:{handoff}"))?.ok_or_else(||invalid("missing current activation pointer"))?;
    let old=reader.entity(&format!("authority_activation:{prior}"))?.ok_or_else(||invalid("missing original activation"))?;
    need(old.kind=="authority_activation" && old.version==1 && ptr.data["activation_id"]==prior && ptr.data["handoff_id"]==handoff
        && ptr.data["active"]==(command.command_type=="authority.handoff_revoke"), "different calibration predecessor")?;
    serde_json::from_value(old.data).map_err(storage)
}

fn check_window(w:&wire::Window,prior:&wire::Window,old:&core::ActivationData,p:&Preparation)->Result<(),LabError>{
    w.validate_for(Purpose::Calibration)?;check_interval(prior,w)?;
    need(prior.activation_sha256==old.activation_id
        && w.activation_sha256==core::document_id(&p.activation)? && w.generation==prior.generation
        && w.original_fence==old.fence && w.original_fence==prior.original_fence && w.machine_id==prior.machine_id
        && w.ebs_serial==prior.ebs_serial && w.region==prior.region && w.resource_set_sha256==prior.resource_set_sha256
        && w.capture_enrollment_sha256==prior.capture_enrollment_sha256 && w.setup_snapshot_sha256==prior.setup_snapshot_sha256
        && w.retirement_receipt_sha256==old.document.retirement_receipt_sha256 && w.retirement_receipt_sha256==prior.retirement_receipt_sha256,
        "calibration window changed the retired machine, data disk or historical source fence")
}

pub(super) fn replay(origin:&Origin,reader:&impl StateReader,private:&ArtifactStore,
        archives:&ArchiveStore)->Result<(),LabError> {
    let read=|k|member(origin,archives,k);
    let p:Preparation=parse(&read("preparation")?)?;
    let raw_ticket=read("calibration_ticket")?;
    need(hash(&raw_ticket)==p.ticket.digest()? && raw_ticket==lab_core::canonical_bytes(
        &json!({"schema":"supervised-cpu-calibration-ticket/1","ticket":p.ticket}))?,
        "missing original standalone ticket")?;
    let target:TargetEnrollment=parse(&read("target_enrollment")?)?;
    let old=predecessor(reader,&p.prior_activation_id,&origin.opening_sha256,&origin.command)?;
    replacement::check_unused(reader,&old,&p,&target,private,archives)?;
    compatible(&old,&p,&target,&origin.source_records_sha256)?;
    let mut template=origin.command.clone();
    template.expected_head=None;
    need(origin.command.expected_head.is_some() && p.commands.iter().any(|e|e==&template),
        "different prepared calibration authority command")?;
    let prior=prior_window(private,archives,&old)?;
    let window=read("window")?;
    let w:wire::Window=wire::parsed(&window,wire::MAX_WINDOW)?;
    check_window(&w,&prior,&old,&p)?;
    let challenge=read("challenge")?;
    let c:wire::Challenge=wire::parsed(&challenge,4096)?;
    c.check_for(&w,&hash(&window),Purpose::Calibration)?;
    need(c.action_sha256()==request_hash(&origin.command)? && origin.command.expected_head.as_ref()==Some(&c.head)
        && c.generation==origin.generation,"different calibration activation request or previous head")?;
    wire::check_cloud_for(&w,&c,&wire::parsed(&read("observation")?,wire::MAX_OBSERVATION)?,Purpose::Calibration)?;
    let spec=read("specification")?;
    let ins=read("instrument")?;
    let req=read("request")?;
    let original=parse(&read("episode")?)?;
    crate::calibration_episode::CalibrationScope::from_inputs(original,&read("plan")?,&read("scope")?,&read("grants")?,&spec,&ins,&req)?
        .with_preparation(p.clone())?;
    p.verify_inputs(&spec,&ins,&req)?;
    p.check_sender_selection(&read("sender_selection")?)?;
    p.policy.validate()?;
    let intent=lab_core::catechism_calibration::policy_intent_sha256(&p.policy)?;
    let selected=calibration_target::verify_retained_target(&target,&read("service")?,&p.ticket,&intent,&read("wire")?)?;
    need(hash(&read("sender_selection")?)==selected, "different retained sender selection")?;
    let normalized=lab_core::canonical_bytes(&serde_json::to_value(&target).map_err(storage)?)?;
    need(normalized==read("target_enrollment")?, "retained target encoding differs")?;
    match (&origin.evidence,core::request(&origin.command)?) {
        (core::Evidence::Activate{document,fence,..},core::Command::Activate(v))=>{
            need(document==&p.activation && fence==&old.fence && core::document_id(document)?==v.activation_sha256,
                "different calibrated activation or retirement")
        }
        (core::Evidence::Revoke{reason_sha256,size_bytes,..},core::Command::Revoke(v))=>{
            let reason=read("reason")?;
            need(v.activation_id==old.activation_id && v.reason_sha256==*reason_sha256
                && reason==reason_bytes(&p)? && hash(&reason)==*reason_sha256 && reason.len() as u64==*size_bytes,
                "different preceding activation or private reason")
        }
        _=>Err(invalid("different calibration control transition")),
    }
}

pub(crate) mod funding;

#[cfg(target_os="linux")]
mod live;

#[cfg(target_os="linux")]
pub(crate) use live::Authority;

pub(crate) fn reason_bytes(p:&Preparation)->Result<Vec<u8>,LabError>{
    record(&json!({"schema":"catechism-calibration-predecessor-retirement/1","prior_activation_id":p.prior_activation_id,
        "successor_activation_id":core::document_id(&p.activation)?,"ticket_sha256":p.ticket.digest()?}))
}
