//! Scientific enrollment for one corrected parent and its dependent OLMo roles.
//! External effects, release authority and billing remain coordinator concerns.
use crate::{execution as ex, olmo::{self, Campaign, Role, StageUse}, *};
use crate::reserved_paid::digest;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuSpec {
    pub execution:String, pub attempt:String, pub start:String, pub request_sha256:String,
    pub deployment_sha256:String, pub workspace:String, pub asset_volume:String, pub scratch_volume:String,
    pub publication_volume:String, pub image_sha256:String, pub cpu_milli:u32, pub memory_mib:u32,
    pub timeout_seconds:u32, pub billable_seconds:u32, pub reservation_nano_usd:i64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema:String, pub source_campaign_sha256:String, pub source_activation:String,
    pub inspector_result_sha256:String, pub failed_attempt:String, pub disposition_sha256:String,
    pub transport_sha256:String, pub campaign_template_sha256:String, pub cpu:CpuSpec,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Paths {
    pub asset_root:String, pub scratch_writer_root:String, pub publication_root:String,
    pub scratch_reader_root:String, pub reader_publication_root:String,
}
/// Constructed by the manager's authenticated CPU transport verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCpu {
    pub attempt:String, pub execution:String, pub consumed_start:String, pub sandbox_id:String, pub task_id:String,
    pub request_sha256:String,pub deployment_sha256:String,pub transport_sha256:String,pub stdout_sha256:String,
    pub observation_sha256:String,pub workspace:String,pub asset_volume:String,pub scratch_volume:String,pub publication_volume:String,
    pub image_sha256:String,pub create_sha256:String,pub challenge_sha256:String,pub stderr_sha256:String,
    pub status:u8,pub exitcode:i32,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {pub enrollment_sha256:String,pub proof:VerifiedCpu,pub paths:Paths}

const ENROLL:&str="olmo_recovery_enrollment";
const CPU:&str="olmo_recovery_cpu_start";
const READY:&str="olmo_recovery_cpu_ready";
fn must(ok:bool, why:&str)->Result<(),LabError>{if ok {Ok(())} else {Err(conflict(why))}}
fn object(id:&str,prefix:&str)->bool{
    id.strip_prefix(prefix).is_some_and(|v|!v.is_empty()&&v.len()<=96&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'))
}
fn once(r:&impl StateReader,kind:&str,id:&str,body:Value)->Result<Transition,LabError>{
    let writes=match read(r,&key(kind,id))?{
        Some(row)=>{must(row.version==1 && row.data==body,"Conflicting original scientific enrollment")?;vec![]}
        None=>vec![created(kind,id,body)]
    };
    Ok(Transition{writes,outcome:json!({"kind":kind,"enrollment_sha256":id,"dispatch_authorized":false,"holds_released":false})})
}
fn current_plan(r:&impl StateReader,id:&str)->Result<Plan,LabError>{
    validate_digest(id)?;
    let row=required(r,&key(ENROLL,id))?;
    let plan:Plan=parse_stored(&row.data)?;
    must(row.version==1 && digest(&plan)?==id,"Changed recovery enrollment")?;
    Ok(plan)
}

fn original(r:&impl StateReader,p:&Plan)->Result<olmo::Readback,LabError>{
    let id=olmo::stage_id(&p.source_campaign_sha256,Role::Inspector);
    let row=required(r,&key("olmo_stage_readback",&id))?;
    let inspected:olmo::Readback=parse_stored(&row.data)?;
    let (_,e)=ex::execution(r,&inspected.stage.execution_id)?;
    let (_,a)=ex::attempt(r,&inspected.stage.attempt_id)?;
    must(row.version==1 && inspected.stage.activation_id==p.source_activation
        && inspected.stage.role==Role::Inspector && inspected.stage.campaign_sha256==p.source_campaign_sha256
        && a.status==ex::AttemptStatus::Completed && a.collection_id.as_ref()==Some(&id)
        && olmo::collected_stage(r,&id,&e)?.as_ref()==Some(&inspected.stage)
        && inspected.result.sha256==p.inspector_result_sha256,"Original inspector readback differs")?;
    let (_,a)=ex::attempt(r,&p.failed_attempt)?;
    let (_,e)=ex::execution(r,&a.execution_id)?;
    let key_name=key("olmo_stage_failure",&p.failed_attempt);
    let stage=crate::parent_failure::failed_stage(r,&p.failed_attempt,&e)?
        .ok_or_else(||conflict("Original parent has no attributed failure"))?;
    must(a.status==ex::AttemptStatus::Failed && a.collection_id.as_ref()==Some(&p.failed_attempt)
        && stage.role==Role::Parent && stage.activation_id==p.source_activation && stage.campaign_sha256==p.source_campaign_sha256
        && digest(&required(r,&key_name)?.data)?==p.disposition_sha256,"Different original parent failure")?;
    Ok(inspected)
}

pub fn enroll(r:&impl StateReader,p:&Plan)->Result<Transition,LabError>{
    let c=&p.cpu;
    must(p.schema=="olmo-corrected-parent-scientific-enrollment/1","Wrong recovery profile")?;
    for pin in [&p.source_campaign_sha256,&p.source_activation,&p.inspector_result_sha256,&p.disposition_sha256,
        &p.transport_sha256,&p.campaign_template_sha256,&c.deployment_sha256,&c.request_sha256,&c.image_sha256]{validate_digest(pin)?;}
    for id in [&c.execution,&c.attempt,&c.start,&p.failed_attempt]{validate_id(id)?;}
    must(c.image_sha256==olmo::WORKER_IMAGE && object(&c.workspace,"ac-") &&
        [&c.asset_volume,&c.scratch_volume,&c.publication_volume].into_iter().all(|v|object(v,"vo-"))
        && c.asset_volume!=c.scratch_volume && c.asset_volume!=c.publication_volume && c.scratch_volume!=c.publication_volume
        && c.attempt!=p.failed_attempt && c.cpu_milli==1000 && c.memory_mib==2048 && c.timeout_seconds==600 &&
        c.billable_seconds==900 && c.reservation_nano_usd==crate::olmo_path_operation::reserve_limit(&digest(p)?),"Invalid CPU recovery enrollment")?;
    let original=original(r,p)?;
    must(c.attempt!=original.stage.attempt_id && c.execution!=original.stage.execution_id,"CPU borrowed inspector identity")?;
    // A second numerical release cannot reuse the failed parent's one administrative recovery.
    let id=digest(p)?;
    let mut result=once(r,ENROLL,&id,to_value(p)?)?;
    let slot=if crate::olmo_path_operation::renewed(&id) {
        let (attempt,link)=crate::olmo_path_operation::recovery_link(r,p)?;
        once(r,"olmo_parent_recovery",&attempt,link)?
    }else{once(r,"olmo_parent_recovery",&p.failed_attempt,json!({"enrollment_sha256":id}))?};
    result.writes.extend(slot.writes);
    Ok(result)
}

/// A successful return records the original consumed CPU claim; replay never authorizes a resend.
/// Provider dispatch still requires the manager's ordinary durable handoff and independent financial authority.
pub fn bind_cpu(r:&impl StateReader,id:&str)->Result<Transition,LabError>{
    let p=current_plan(r,id)?;
    let c=&p.cpu;
    let start=once(r,CPU,id,json!({"start":c.start,"attempt":c.attempt,"execution":c.execution}))?;
    if !start.writes.is_empty(){
        must(crate::olmo_path_operation::consumed(r,id,c)?,
            "CPU use requires its own consumed reserved administrative attempt")?;
    }
    Ok(start)
}

fn checked_paths(p:&Paths)->Result<(),LabError>{
    fn canonical(s:&str)->bool{
        s.len()<=256 && s.starts_with('/') && s.split('/').skip(1).all(|c|!c.is_empty()&&c!="."&&c!=".."&&
            c.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)))
    }
    let paths=[&p.asset_root,&p.scratch_writer_root,&p.publication_root,&p.scratch_reader_root,&p.reader_publication_root];
    must(p.asset_root=="/assets/olmo" && p.scratch_reader_root=="/scratch/olmo" && p.reader_publication_root=="/olmo-checkpoint-read-v1"
        && p.scratch_writer_root.ends_with("/onesesh-olmo-work-v1") && p.publication_root.ends_with("/onesesh-olmo-work-v1")
        && paths.iter().all(|s|canonical(s)) && [&p.asset_root,&p.scratch_writer_root,&p.publication_root].iter().enumerate().all(|(i,left)|[&p.asset_root,&p.scratch_writer_root,&p.publication_root][i+1..].iter().all(|right|{
            let a=std::path::Path::new(left);let b=std::path::Path::new(right);!a.starts_with(b) && !b.starts_with(a)
        })),"Overlapping or invalid verified CPU paths")
}

fn verify_cpu_identity(p:&Plan,v:&VerifiedCpu)->Result<(),LabError>{
    let c=&p.cpu;
    for pin in [&v.stdout_sha256,&v.observation_sha256,&v.create_sha256,&v.challenge_sha256,&v.stderr_sha256]{validate_digest(pin)?;}
    must(v.attempt==c.attempt && v.execution==c.execution && v.consumed_start==c.start && v.transport_sha256==p.transport_sha256 &&
        v.request_sha256==c.request_sha256 && v.deployment_sha256==c.deployment_sha256 && v.workspace==c.workspace
        && v.asset_volume==c.asset_volume && v.scratch_volume==c.scratch_volume && v.publication_volume==c.publication_volume
        && v.image_sha256==c.image_sha256 && v.status==1 && v.exitcode==0 && object(&v.sandbox_id,"sb-") && object(&v.task_id,"ta-"),
        "CPU receipt differs from enrolled original")
}

pub fn complete_cpu(r:&impl StateReader,id:&str,v:&VerifiedCpu,stdout:&[u8])->Result<Transition,LabError>{
    let p=current_plan(r,id)?;let c=&p.cpu;
    let binding=bind_cpu(r,id)?;
    verify_cpu_identity(&p,v)?;
    must(!stdout.is_empty() && stdout.len()<=65536 && format!("{:x}",Sha256::digest(stdout))==v.stdout_sha256,
        "CPU output bytes differ from authenticated receipt")?;
    let out=decode_record_json(stdout)?;
    if id==crate::olmo_path_operation::FOURTH_PLAN {
        must(p.transport_sha256==crate::olmo_path_operation::FOURTH_TRANSPORT && identity::scientific_identity_matches(&out["worker_identity"])
            && mount_evidence::matches(&out),"Fourth preflight lacks the selected identity, mount, per-file digest or write-denial evidence")?;
    }
    if p.transport_sha256 == "159051f504a88f1b2c2e3c2d3b41a599f1891bffc9b6472e25b14831164fea31" {
        must(identity::scientific_identity_matches(&out["worker_identity"]),
             "The scientific worker did not attest the required Linux identity")?;
    }
    must(out["schema"]=="olmo-fixed-storage-preflight/1" && out["challenge"]==v.challenge_sha256
        && out["model"]["files"]==7 && out["model"]["bytes"]==5_946_844_695u64
        && out["model"]["manifest_sha256"]=="1559c3c0498f45bf416c77b2cfdbff2f6a543ad5865a5e421355aff0d9fa06cf"
        && out["model"]["reopened_digest_verified"]==true && out["model"]["worker_write_open_denials"]==7
        && out["checkpoint"]["generated_only"]==true && out["checkpoint"]["verified_objects"]==2
        && out["checkpoint"]["worker_write_open_denials"]==2 && out["checkpoint"]["bytes"].as_u64().is_some_and(|n|n>0)
        && out["local_free_before_bytes"].as_u64().is_some_and(|n|n>=5_946_844_695)
        && out["local_free_after_bytes"].as_u64().is_some_and(|n|n>0)
        && out["reader_ephemeral_ceiling_bytes"]==42_949_672_960u64 && out["worker_uid"]==10001
        && out["new_visible_volume_entries"]==0 && out["model_loaded"]==false && out["training_started"]==false,
        "Incorrect CPU verification result")?;
    let paths:Paths=parse_stored(&out["paths"])?;
    checked_paths(&paths)?;
    let ws=&out["workspaces"];
    let probes=&out["anonymous_open"];
    must(ws["scratch"]["vfs_readonly"]==false && ws["publication"]["vfs_readonly"].is_boolean()
        && matches!(probes["scratch"]["outcome"].as_str(),Some("opened_unnamed"|"unmeasured"))
        && matches!(probes["publication"]["outcome"].as_str(),Some("readonly"|"unmeasured"))
        && ws["scratch"]["volume_id"]==c.scratch_volume && ws["publication"]["volume_id"]==c.publication_volume
        && ws["scratch"]["path"]==paths.scratch_writer_root && ws["publication"]["path"]==paths.publication_root
        && ws["scratch"]["marker_sha256"]=="315b5f52647a21b5115f985a47ca13d37f3fc359e138766771e4be598a5bf52f"
        && ws["publication"]["marker_sha256"]=="2d65c65f2df46df23eeaaf9ab046d7edc605bd718be05d5e1a3dd2afa1b20efc",
        "CPU paths lack their enrolled volume markers")?;
    let result=Ready{enrollment_sha256:id.into(),proof:v.clone(),paths};
    let mut ready=once(r,READY,id,to_value(result)?)?;
    must(!ready.writes.is_empty() || binding.writes.is_empty(),"Verified result has no original CPU start")?;
    ready.writes.extend(binding.writes);
    Ok(ready)
}

pub fn eligible(r:&impl StateReader,c:&Campaign,role:Role)->Result<Ready,LabError>{
    let id=c.recovery_enrollment_sha256.as_deref().ok_or_else(||invalid("No recovery enrollment"))?;
    c.validate()?;
    let p=current_plan(r,id)?;
    let original=original(r,&p)?;
    let cpu=&p.cpu;
    let row=required(r,&key(READY,id))?;
    let ready:Ready=parse_stored(&row.data)?;
    verify_cpu_identity(&p,&ready.proof)?;
    must(bind_cpu(r,id)?.writes.is_empty(),"Missing original CPU start")?;
    must(install_campaign(r,c)?.writes.is_empty() && row.version==1 && ready.enrollment_sha256==id && role!=Role::Inspector &&
        c.workspace_id==cpu.workspace && c.asset_volume_id==cpu.asset_volume && c.scratch_volume_id==cpu.scratch_volume
        && c.publication_volume_id==cpu.publication_volume && c.worker_image_manifest_sha256==cpu.image_sha256
        && digest(c)?!=p.source_campaign_sha256 && ready.proof.task_id!=original.task_id && ready.proof.sandbox_id!=original.sandbox_id
        && (if crate::olmo_path_operation::renewed(id) {
            let (attempt,link)=crate::olmo_path_operation::recovery_link(r,&p)?;
            let row=required(r,&key("olmo_parent_recovery",&attempt))?;
            row.version==1 && row.data==link
        }else{required(r,&key("olmo_parent_recovery",&p.failed_attempt))?.data==json!({"enrollment_sha256":id})}),
        "Recovery campaign or scientific predecessor differs")?;
    checked_paths(&ready.paths)?;
    Ok(ready)
}

pub fn identity(c:&Campaign,role:Role)->Result<(String,String),LabError>{
    let pin=digest(&json!({"campaign_sha256":digest(c)?,"role":role}))?;
    Ok((format!("exec_{}",&pin[..32]),format!("attempt_{}",&pin[32..])))
}

pub fn install_campaign(r:&impl StateReader,c:&Campaign)->Result<Transition,LabError>{
    c.validate()?;
    let id=c.recovery_enrollment_sha256.as_deref().ok_or_else(||invalid("Missing recovery enrollment"))?;
    let p=current_plan(r,id)?;
    let mut template=to_value(c)?;
    template.as_object_mut().unwrap().remove("recovery_enrollment_sha256");
    must(digest(&template)?==p.campaign_template_sha256,"Unenrolled successor campaign template")?;
    let prior:activation::ActivationData=parse_stored(&required(r,&key("authority_activation",&p.source_activation))?.data)?;
    let [activation::Capability::Olmo{campaign:old,..}]=prior.document.capabilities.as_slice()
        else{return Err(conflict("Previous activation has no original OLMo campaign"));};
    must(prior.activation_id==p.source_activation && digest(old)?==p.source_campaign_sha256
        && c.plan_sha256==old.plan_sha256 && c.worker_image_manifest_sha256==old.worker_image_manifest_sha256
        && c.worker_release_sha256==old.worker_release_sha256 && c.workspace_id==old.workspace_id
        && c.asset_volume_id==old.asset_volume_id && c.scratch_volume_id==old.scratch_volume_id
        && c.publication_volume_id==old.publication_volume_id && c.stages[&Role::Inspector]==old.stages[&Role::Inspector]
        && c.workspace_readiness_sha256==old.workspace_readiness_sha256
        && c.rate_evidence_sha256==old.rate_evidence_sha256 && olmo::ROLES.iter().all(|role|{
            let new=&c.stages[role];let prev=&old.stages[role];new.timeout_seconds==prev.timeout_seconds
            && new.maximum_billable_seconds==prev.maximum_billable_seconds && new.reservation_nano_usd==prev.reservation_nano_usd
        }),"New campaign changes scientific basis, prior workspace qualification or resource bounds")?;
    let mut roles=BTreeMap::new();
    for role in [Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3]{
        let (exec,attempt)=identity(c,role)?;
        must(attempt!=p.failed_attempt && attempt!=p.cpu.attempt && exec!=p.cpu.execution,"Reused recovery effect")?;
        roles.insert(role,json!({"execution_id":exec,"attempt_id":attempt}));
    }
    once(r,"olmo_recovery_campaign",id,json!({"schema":"olmo-recovery-lineage/1","campaign_sha256":digest(c)?,
        "source_campaign_sha256":p.source_campaign_sha256,"recovers_failed_parent_attempt":p.failed_attempt,
        "verified_original_inspector_result_sha256":p.inspector_result_sha256,"roles":roles}))
}

/// The sole cross-campaign dependency is the new parent's immutable original inspector result.
/// Every writer and reader still uses its new campaign's fresh positive predecessor.
pub fn predecessor(r:&impl StateReader,c:&Campaign,role:Role)->Result<Option<olmo::Readback>,LabError>{
    if c.recovery_enrollment_sha256.is_none(){return Ok(None);}
    eligible(r,c,role)?;
    if role!=Role::Parent{return Ok(None);}
    let p=current_plan(r,c.recovery_enrollment_sha256.as_ref().unwrap())?;
    Ok(Some(original(r,&p)?))
}

#[cfg(test)]
mod tests;


/// Select the exact attempt's campaign without rewriting its original activation document.
/// The immutable window record remains usable for collection after admissions close.
pub fn selected_campaign<'a>(
    reader:&impl StateReader, activation:&str, original:&'a Campaign, role:Role, attempt:&str,
)->Result<std::borrow::Cow<'a,Campaign>,LabError>{
    if identity(original,role)?.1==attempt || olmo::stage_use(reader,&digest(original)?,role)?.is_some_and(|stage|
        stage.attempt_id==attempt && stage.activation_id==activation){
        return Ok(std::borrow::Cow::Borrowed(original));
    }
    let Some(candidate)=window_campaign(reader,activation,original)? else{return Ok(std::borrow::Cow::Borrowed(original));};
    must(role!=Role::Inspector && identity(&candidate,role)?.1==attempt,"Unenrolled successor attempt or role")?;
    eligible(reader,&candidate,role)?;
    Ok(std::borrow::Cow::Owned(candidate))
}

// Scope admission precedes an attempt identity. This matches only the enrolled
// replacement deployment. The ordinary gate subsequently checks the exact role,
// scope, command, window, execution and attempt before any dispatch authority.
pub(crate) fn accepts_effect(reader:&impl StateReader, activation:&str, original:&Campaign,role:Role,
                             effect:&activation::EffectBinding,size:u64)->Result<bool,LabError>{
    if original.accepts(role,effect,size)?{return Ok(true);}
    let Some(candidate)=window_campaign(reader,activation,original)? else{return Ok(false);};
    if role==Role::Inspector || candidate.stages[&role].deployment_sha256!=effect.instrument_sha256{return Ok(false);}
    eligible(reader,&candidate,role)?;
    candidate.accepts(role,effect,size)
}

/// The old reducer also replayed partial v1 records. Preserve that wire contract.
/// Later versions use the same typed decoder and authority constraints as opening.
/// Identification remains possible after closure. Fresh admission independently checks
/// the current control state, opening receipt, capacity, funding and wall-clock limits.
fn role_window_value(reader:&impl StateReader, activation:&str, row:&Entity)->Result<Campaign,LabError>{
    if row.data["schema"]=="olmo-corrected-gpu-window/1" {
        must(row.version==1 && row.kind==crate::olmo_path_window::KIND,"Invalid original OLMo role window")?;
        return parse_stored(&row.data["campaign"]);
    }
    must(activation==crate::olmo_funding::ACT,"Different OLMo role activation")?;
    let window=crate::olmo_path_window::current(reader)?.ok_or_else(||conflict("Registered OLMo role window missing"))?;
    window.shape()?;
    Ok(window.campaign)
}

fn window_campaign(reader:&impl StateReader,activation:&str,original:&Campaign)->Result<Option<Campaign>,LabError>{
    let Some(row)=read(reader,&key("olmo_path_gpu_window",activation))? else{return Ok(None);};
    let campaign=role_window_value(reader,activation,&row)?;
    let plan=campaign.recovery_enrollment_sha256.as_ref().ok_or_else(||invalid("Unenrolled derived campaign"))?;
    must(row.data["source_activation"]==activation && row.data["original_campaign_sha256"]==digest(original)?
        && row.data["plan_sha256"]==*plan
        && current_plan(reader,plan)?.source_activation==activation
        && install_campaign(reader,&campaign)?.writes.is_empty(),"OLMo campaign window points to another lineage")?;
    let ready:Ready=parse_stored(&required(reader,&key(READY,plan))?.data)?;
    must(ready.enrollment_sha256==*plan && row.data["cpu_observation_sha256"]==ready.proof.observation_sha256,
        "GPU window authorizes another CPU observation")?;
    Ok(Some(campaign))
}

pub mod parent_scope;
mod identity;

mod mount_evidence;

pub mod parent_replication;
