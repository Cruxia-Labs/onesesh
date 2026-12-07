//! Prospective paired-target custody, not activation/dispatch authority.
//! Only a producer retaining OwnedWindowSelection may supply its authenticated
//! response here. This helper never upgrades JSON or refreshes source deadlines.
use super::*;
use crate::{tiny_host_observer::{ObservedResponse,FindingStatus},tiny_release};
use base64::{engine::general_purpose::STANDARD,Engine};

/// Private construction; no serde, clone, fixture bypass or proof conversion.
/// The aggregate must check owned observation freshness AFTER these file reads.
pub(crate) struct PairedTargetCustody {
    committed:Arc<VerifiedCommittedPairedActivation>,
    controls:BTreeMap<String,Vec<u8>>,
    target:TargetEnrollment,
    sender:Vec<u8>,
    response_sha256:String,
    request_sha256:String,
    generation:String,
    activation_sha256:String,
    supervisor_sha256:String,
}
fn original_bytes(response:&ObservedResponse,role:&str)->Result<Vec<u8>,LabError>{
    let p=response.originals.get(role).ok_or_else(||invalid("paired target original missing"))?;
    need(p.bytes>0&&p.bytes<=32768&&p.body_base64.len()<=43692,"paired target original bound differs")?;
    let raw=STANDARD.decode(&p.body_base64).map_err(storage)?;
    need(raw.len()as u64==p.bytes&&hash(&raw)==p.sha256&&STANDARD.encode(&raw)==p.body_base64,
        "paired target original bytes differ")?;
    Ok(raw)
}
fn original(response:&ObservedResponse,role:&str)->Result<Value,LabError>{
    let raw=original_bytes(response,role)?;
    let value=lab_core::decode_record_json(&raw)?;
    need(record(&value)?==raw,"paired target original encoding differs")?;Ok(value)
}
fn join(response:&ObservedResponse,request:&str,generation:&str,activation:&str,target:&str,
    supervisor:&str, policy_worker:bool)->Result<(),LabError>{
    need(matches!(response.schema_version,5|6)&&response.command_request_sha256==request
        &&response.generation==generation&&response.activation_sha256==activation&&response.target_sha256==target,
        "paired target observation attribution differs")?;
    for (finding,code,roles) in [
        (&response.findings.coordinator_peer,"enrolled_main_process_observed",&["coordinator_peer"][..]),
        (&response.findings.service_package,"protected_package_observed",&["worker_manifest","worker_files"][..]),
        (&response.findings.image,"image_configuration_matched",&["image_original","image_inspection"][..]),
        (response.findings.worker_service.as_ref().ok_or_else(||invalid("paired worker service observation missing"))?,
            "worker_service_configuration_matched",&["worker_service_original","worker_service_inspection"][..])]{
        need(finding.status==FindingStatus::Matched&&finding.code==code
            &&finding.original_roles.iter().map(String::as_str).eq(roles.iter().copied()),
            "paired target runtime evidence is incomplete or mismatched")?;
        for role in roles { original_bytes(response,role)?; }
    }
    // Full package, image and worker-service semantic validation already belongs
    // to FreshObservation's fixed producer. These are additional sender joins.
    let manifest=original(response,"worker_manifest")?;
    let files=original(response,"worker_files")?;
    let (config, profile, image) = if policy_worker {
        ("/etc/onesesh-tiny-host-policy-v1.json", "fixed_policy_worker_service_release_v1", tiny_release::POLICY_IMAGE)
    } else {
        ("/etc/onesesh-tiny-host-v2.json", "fixed_worker_service_release_v2", tiny_release::MIXED_IMAGE)
    };
    need(manifest["schema_version"]==2&&manifest["profile"]==profile
        &&manifest["access"]=="start-and-collect"&&manifest["image_id"]==image
        &&manifest["files"][config]["sha256"]==supervisor&&files["files"][config]["sha256"]==supervisor,
        "paired sender differs from installed worker package")?;
    Ok(())
}
fn resource_request_hash(command:&Envelope)->Result<String,LabError>{
    need(matches!(command.command_type.as_str(),"authority.existing_host_enroll" | lab_core::existing_host::staged::ENROLL_COMMAND | "attempt.consume_start"),
        "paired target requires a selected resource operation")?;
    request_hash(command)
}
impl PairedTargetCustody {
    /// Called by the eventual single production aggregate on its owned response.
    /// A caller possessing only this guard still cannot activate or start work.
    pub(crate) fn acquire(committed:Arc<VerifiedCommittedPairedActivation>,verifier:&FixedOperationalVerifier,
        resource_command:&Envelope,response:&ObservedResponse)->Result<Self,LabError>{
        committed.check_controls(verifier)?;
        let guard=Self {controls:committed.controls().clone(),target:committed.target().clone(),sender:committed.sender().to_vec(),
            response_sha256:hash(&record(response)?),request_sha256:resource_request_hash(resource_command)?,generation:committed.generation().into(),
            activation_sha256:committed.activation_id().into(),supervisor_sha256:committed.supervisor_sha256().into(),committed};
        guard.check_current(verifier,response)?;Ok(guard)
    }
    pub(crate) fn check_reader(&self,r:&impl StateReader,generation:&str)->Result<(),LabError>{self.committed.check_reader(r,generation)}
    /// Exact protected sender selected by this custody object. This is distinct
    /// from the supervisor configuration inside the installed worker package.
    /// Reading the identity neither renews freshness nor creates authority.
    pub(crate) fn sender_configuration_sha256(&self)->&str {
        &self.target.adapter_config.sha256
    }
    pub(crate) fn check_current(&self,verifier:&FixedOperationalVerifier,response:&ObservedResponse)->Result<(),LabError>{
        need(verifier.config.profile==LINUX_CHECKER&&verifier.controls()?==self.controls,
            "paired target operational controls changed")?;
        let (raw,config)=tiny_release::MixedSenderConfig::load(&self.target.adapter_config.path)?;
        need(raw==self.sender&&hash(&raw)==self.target.adapter_config.sha256
            &&directory(&self.target.work_root.path)?==self.target.work_root
            &&hash(&record(response)?)==self.response_sha256,"paired target custody changed")?;
        join(response,&self.request_sha256,&self.generation,&self.activation_sha256,
            &target_sha256(&self.target)?,&self.supervisor_sha256,
            config.profile == tiny_release::POLICY_SENDER_PROFILE)
    }
}
#[cfg(test)]
#[path="activation_paired_target_tests.rs"]
mod tests;
