//! Staged policy selection from actual retained command/current Store state.
//! No caller-provided policy document substitutes for this opaque snapshot.
use super::*;
use lab_core::existing_host::staged::{PolicyEnvelopeV5,runtime as staged};

pub(crate) enum StagedPolicyAdmission {
    Retained(crate::Receipt),
    Pending(SelectedStagedPolicy),
}
pub(crate) struct SelectedStagedPolicy {
    pub(in crate::existing_host) command:Envelope,
    pub(in crate::existing_host) generation:String,
    pub(in crate::existing_host) policy_sha256:String,
    pub(in crate::existing_host) policy:PolicyEnvelopeV5,
    pub(in crate::existing_host) bindings:core::EnrollmentBindings,
    pub(in crate::existing_host) source:lab_accounting::legacy_exposure::SourceInventory,
    artifact_root:PathBuf,
    archive_root:PathBuf,
}
// The native response hash names the collector configuration. The policy names
// the complete physical wrapper, which also binds the protected channel/client.
// Only the independently validated owned preparation supplies that wrapper hash.
fn selected_wrapper_matches(selected:&str,validated_wrapper:&str)->Result<(),LabError>{
 need(selected==validated_wrapper,"staged selected physical wrapper differs from acquisition")
}
impl SelectedStagedPolicy {
 pub(crate) fn policy(&self)->&PolicyEnvelopeV5{&self.policy}
 pub(crate) fn policy_hash(&self)->&str{&self.policy_sha256}

    pub(super) fn check_acquisition(&self,owned:&OwnedWindowSelection)->Result<(),LabError> {
        let c=owned.acquired_command()?;let r=owned.acquired_response();
        need(request_hash(&c)?==request_hash(&self.command)?&&r.generation==self.generation,
            "staged selected command differs from acquired command")?;
        let d=&self.policy.window_policy;
        let selected=d.storage_v2.as_ref().ok_or_else(||invalid("staged physical wrapper selection missing"))?;
        selected_wrapper_matches(&selected.collector_configuration_sha256,
            &owned.preparation_report().collector_configuration_sha256)?;
        // Native client/response identity remains checked by the owned physical
        // preparation producer; no response-supplied wrapper hash is accepted.
        need(d.operating_window.as_ref()==Some(owned.selected_binding())
            &&d.collector_release_sha256==r.collector_release_sha256,
            "staged selected window/collector differs from acquisition")
    }
    pub(crate) fn recheck(&self,store:&Store)->Result<(),LabError> {
        need(store.info()?.generation==self.generation&&store.artifacts.root()==self.artifact_root
            &&store.private_archives.root()==self.archive_root,"staged snapshot belongs to another Store")?;
        let bindings=if self.command.command_type=="attempt.consume_start" {staged::capture_start(&self.command,&SqlReader(&store.connection))?}else{staged::capture(&self.command,&SqlReader(&store.connection))?};
        need(record(&bindings)?==record(&self.bindings)?,"staged current authority selection changed")?;
        crate::exposure::verify_source(&bindings.source,&store.private_archives)?;
        let bytes=store.private_archives.read(&self.policy_sha256).map_err(storage)?;
        need(bytes==record(&self.policy)?,"staged selected policy changed")
    }
}
impl Store {
    /// Admission selection only. Rust commit still requires complete owned
    /// resource evidence, publication and final fresh transactional checks.
    pub(crate) fn select_staged_existing_host_policy(&self,c:&Envelope)->Result<StagedPolicyAdmission,LabError> {
        lab_core::validate_envelope(c)?;
        need(c.command_type==core::staged::ENROLL_COMMAND,"not staged enrollment")?;
        let request=staged::request(c)?;
        if let Some(receipt)=self.receipt(&c.command_id)? {
            need(receipt.request_hash==request_hash(c)?,"staged command identity changed")?;
            return Ok(StagedPolicyAdmission::Retained(receipt));
        }
        let info=self.info()?;
        need(c.expected_head.as_ref().is_none_or(|head|head==&info.head),"staged expected head changed")?;
        let bindings=staged::capture(c,&SqlReader(&self.connection))?;
        crate::exposure::verify_source(&bindings.source,&self.private_archives)?;
        let raw=self.private_archives.read(&request.policy_sha256).map_err(storage)?;
        let policy:PolicyEnvelopeV5=parse(&raw)?;policy.validate_shape()?;
        need(record(&policy)?==raw&&sagrada_lab::sha256(&raw)==request.policy_sha256,"staged policy identity differs")?;
        let source=lab_core::exposure::source_inventory(&bindings.source)?;
        need(policy.window_policy.source_inventory_sha256==lab_core::exposure::digest(&source)?,"staged policy source selection differs")?;
        Ok(StagedPolicyAdmission::Pending(SelectedStagedPolicy {command:c.clone(),generation:info.generation,policy_sha256:request.policy_sha256,
            policy,bindings,source,artifact_root:self.artifacts.root().into(),archive_root:self.private_archives.root().into()}))
    }
}

impl Store {
 pub(crate) fn select_staged_existing_host_start(&self,c:&Envelope)->Result<Option<SelectedStagedPolicy>,LabError>{
  if c.command_type!="attempt.consume_start" {return Err(invalid("not staged start"));}
  let reader=SqlReader(&self.connection);let Some((_,data))=staged::selected(c,&reader)? else{return Ok(None)};
  let bindings=staged::capture_start(c,&reader)?;crate::exposure::verify_source(&bindings.source,&self.private_archives)?;
  let selected=SelectedStagedPolicy{command:c.clone(),generation:self.info()?.generation,policy_sha256:data.policy_sha256,policy:data.document,bindings,source:data.source,artifact_root:self.artifacts.root().into(),archive_root:self.private_archives.root().into()};selected.recheck(self)?;Ok(Some(selected))
 }
}

#[cfg(test)]
mod configuration_tests {
 use super::*;
 #[test]
 fn selected_physical_wrapper_is_not_native_collector_identity(){
  let wrapper="a".repeat(64);let native="b".repeat(64);let changed="c".repeat(64);
  assert_ne!(wrapper,native);
  selected_wrapper_matches(&wrapper,&wrapper).unwrap();
  assert!(selected_wrapper_matches(&wrapper,&native).is_err());
  assert!(selected_wrapper_matches(&wrapper,&changed).is_err());
  assert!(selected_wrapper_matches(&changed,&wrapper).is_err());
 }
}
