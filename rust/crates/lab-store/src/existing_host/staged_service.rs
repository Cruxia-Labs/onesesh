//! Opaque service phases keep remote collection and target acquisition outside
//! the Store lock. Every phase consumes its predecessor; no JSON proof input.
use super::*;
use std::sync::Arc;
use crate::activation::{CommittedPairedActivation,VerifiedCommittedPairedActivation,FixedOperationalVerifier};
use crate::execution::VerifiedExecutionCommand;
use resource_closure::{SelectedStagedPolicy,StagedPolicyAdmission,ResourceClosureAssembly};

enum Operation { Enrollment, Start(VerifiedExecutionCommand) }
struct Context {
 selected:SelectedStagedPolicy, operation:Operation,
 inspector:Arc<ExistingHostStorageInspectorV3>, verifier:Arc<FixedOperationalVerifier>,
}
pub enum StagedServiceAdmission { Retained(crate::Receipt), Pending(StagedServicePreparation) }
pub struct StagedServicePreparation { context:Context, capture:StorageInspectionSnapshotV3, activation:CommittedPairedActivation }
pub struct StagedServiceAcquisition { context:Context, prepared:PreparedStorageAcquisitionV3, activation:Arc<VerifiedCommittedPairedActivation> }
pub struct StagedServicePhysical { context:Context, prepared:PreparedStorageAcquisitionV3, activation:Arc<VerifiedCommittedPairedActivation> }
pub struct StagedServiceAssembly { context:Context, assembly:ResourceClosureAssembly }
pub enum StagedServiceVerified { Enrollment(VerifiedPolicyCommand), Start(VerifiedExecutionCommand) }
impl Store {
 pub fn prepare_staged_service_enrollment(&self,command:&Envelope,inspector:Option<Arc<ExistingHostStorageInspectorV3>>,verifier:Option<Arc<FixedOperationalVerifier>>)->Result<StagedServiceAdmission,LabError>{
  let selected=match self.select_staged_existing_host_policy(command)? {
   StagedPolicyAdmission::Retained(receipt)=>return Ok(StagedServiceAdmission::Retained(receipt)),
   StagedPolicyAdmission::Pending(selected)=>selected,
  };
  let inspector=inspector.ok_or_else(||invalid("staged service inspector unavailable"))?;
  let verifier=verifier.ok_or_else(||invalid("staged service verifier unavailable"))?;
  need(command.command_type==core::staged::ENROLL_COMMAND,"service acquisition requires staged enrollment")?;
  let capture=self.prepare_existing_host_storage_inspection_v3(command)?;
  let activation=self.select_committed_paired_activation()?;
  Ok(StagedServiceAdmission::Pending(StagedServicePreparation{context:Context{selected,operation:Operation::Enrollment,inspector,verifier},capture,activation}))
 }
 pub fn prepare_staged_service_start(&self,verified:VerifiedExecutionCommand,inspector:Arc<ExistingHostStorageInspectorV3>,verifier:Arc<FixedOperationalVerifier>)->Result<StagedServicePreparation,LabError>{
  let (command,_,_,_)=verified.staged_physical_start_selection()?;
  let selected=self.select_staged_existing_host_start(command)?.ok_or_else(||invalid("staged service start selection missing"))?;
  let capture=self.prepare_staged_existing_host_start_physical_v3(&verified)?;
  let activation=self.select_committed_paired_activation()?;
  Ok(StagedServicePreparation{context:Context{selected,operation:Operation::Start(verified),inspector,verifier},capture,activation})
 }
 pub fn finalize_staged_service_physical(&self,acquired:StagedServiceAcquisition)->Result<StagedServicePhysical,LabError>{
  acquired.context.selected.recheck(self)?;acquired.activation.recheck(self)?;
  let prepared=self.finalize_storage_physical_inspection(acquired.prepared)?;
  Ok(StagedServicePhysical{context:acquired.context,prepared,activation:acquired.activation})
 }
 pub fn finish_staged_service(&self,acquired:StagedServiceAssembly)->Result<StagedServiceVerified,LabError>{
  let Context{selected,operation,verifier,..}=acquired.context;
  selected.recheck(self)?;
  acquired.assembly.check_reader(&SqlReader(&self.connection),&self.info()?.generation)?;
  match operation {
   Operation::Enrollment=>Ok(StagedServiceVerified::Enrollment(self.verify_owned_staged_enrollment(selected,acquired.assembly,verifier)?)),
   Operation::Start(verified)=>Ok(StagedServiceVerified::Start(verified.qualify_owned_staged_start(self.verify_owned_staged_use(selected,acquired.assembly,verifier)?)?)),
  }
 }
}
impl StagedServicePreparation {
 /// Call without holding the Store mutex. Neither this nor assemble commits.
 pub fn acquire(self)->Result<StagedServiceAcquisition,LabError>{
  let activation=Arc::new(self.activation.verify(&self.context.verifier)?);
  let prepared=self.capture.prepare_storage_v3_inspection(&self.context.inspector)?;
  Ok(StagedServiceAcquisition{context:self.context,prepared,activation})
 }
}
impl StagedServicePhysical {
 /// Call without holding the Store mutex. Reuses the exact owned observation.
 pub fn assemble(self)->Result<StagedServiceAssembly,LabError>{
  let installed=self.context.inspector.installed();
  let owned=self.prepared.select_staged_owned_window(&self.context.selected,installed)?;
  let assembly=ResourceClosureAssembly::from_owned(owned)?
   .attach_paired_target(self.activation,&self.context.verifier)?
   .attach_installed_worker_contract(&self.context.verifier)?
   .attach_supervised_engine_contract(&self.context.verifier)?
   .attach_selected_scope(&self.context.selected,&self.context.verifier)?;
  Ok(StagedServiceAssembly{context:self.context,assembly})
 }
}
