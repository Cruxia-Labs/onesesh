//! Explicit native provisioning composition. No HTTP route, main startup hook,
//! owner credential, arbitrary callback or automatic polling is registered.
use lab_core::{Envelope,LabError};
use lab_store::{Store,Receipt,activation::FixedOperationalVerifier,execution::{ExecutionAdmission,ExecutionSnapshot,VerifiedExecutionCommand,ProvisioningStartAdmission,ProvisioningPermit},
    provisioning::{ProvisioningSender,ProvisioningInputs,ProvisioningPreparationSnapshot,ImageReadPreparationSnapshot,PreparedProvisioning,PreparedImageRead,ProvisioningReport,ImageReadAdmission,ImageReadPermit}};
use std::sync::Arc;

pub struct ProvisioningAdapter {sender:Arc<ProvisioningSender>,operational:Arc<FixedOperationalVerifier>}
impl ProvisioningAdapter {
    pub fn new(sender:Arc<ProvisioningSender>,operational:Arc<FixedOperationalVerifier>)->Self{Self{sender,operational}}
    /// Read-only/inert acquisition, outside the Store writer. No SDK client is
    /// opened by the identity/preparation phases.
    pub fn capture_preparation(&self,store:&Store,attempt_id:&str)->Result<ProvisioningPreparationSnapshot,LabError>{store.capture_provisioning_preparation(attempt_id)}
    pub fn prepare(&self,snapshot:ProvisioningPreparationSnapshot,inputs:ProvisioningInputs)->Result<PreparedProvisioning,LabError>{self.sender.prepare(snapshot,inputs)}
    /// The caller may release its Store mutex immediately after this returns.
    /// Only the later PendingMutation::send performs the SDK wait.
    pub fn capture_consume(&self,store:&Store,command:&Envelope,prepared:PreparedProvisioning)->Result<MutationCapture,LabError>{
        match store.execution_admission(command)? {
            ExecutionAdmission::Retained(receipt)=>Ok(MutationCapture::Retained(receipt)),
            ExecutionAdmission::Pending(snapshot)=>Ok(MutationCapture::Pending(MutationSnapshot{snapshot,prepared,operational:self.operational.clone(),sender_config_sha256:self.sender.config_sha256().into()})),
        }
    }
    pub fn consume(&self,store:&mut Store,verified:VerifiedMutation)->Result<MutationAdmission,LabError>{
        match store.consume_provisioning_start(verified.execution)? {
            ProvisioningStartAdmission::Retained(r)=>Ok(MutationAdmission::Retained(r)),
            ProvisioningStartAdmission::Fresh{receipt,permit}=>Ok(MutationAdmission::Fresh{receipt,pending:PendingMutation{permit,prepared:verified.prepared}}),
        }
    }
    pub fn capture_image_read(&self,store:&Store,original_observation_id:&str,read_id:&str,last_entry_id:&str)->Result<ImageReadPreparationSnapshot,LabError>{store.capture_image_read_preparation(original_observation_id,read_id,last_entry_id)}
    pub fn prepare_image_read(&self,snapshot:ImageReadPreparationSnapshot)->Result<PreparedImageRead,LabError>{self.sender.prepare_image_read(snapshot)}
    pub fn consume_image_read(&self,store:&mut Store,command:&Envelope,prepared:PreparedImageRead)->Result<ReadAdmission,LabError>{
        match store.consume_image_read(command,prepared)? {ImageReadAdmission::Retained(r)=>Ok(ReadAdmission::Retained(r)),ImageReadAdmission::Fresh{receipt,permit}=>Ok(ReadAdmission::Fresh{receipt,pending:PendingImageRead{permit}})}
    }
    pub fn collect(&self,store:&mut Store,command:&Envelope,report:&ProvisioningReport)->Result<Receipt,LabError>{store.record_provisioning_report(command,report)}
}
pub enum MutationCapture {Retained(Receipt),Pending(MutationSnapshot)}
pub struct MutationSnapshot {snapshot:ExecutionSnapshot,prepared:PreparedProvisioning,operational:Arc<FixedOperationalVerifier>,sender_config_sha256:String}
pub struct VerifiedMutation {execution:VerifiedExecutionCommand,prepared:PreparedProvisioning}
impl MutationSnapshot {
    /// Owned capture: artifact verification and the external current-access
    /// checker run with no Store borrow or AppState Store mutex requirement.
    pub fn verify(self)->Result<VerifiedMutation,LabError>{Ok(VerifiedMutation{execution:self.snapshot.verify()?.qualify_operational_start(&self.operational,&self.sender_config_sha256)?,prepared:self.prepared})}
}
pub enum MutationAdmission {Retained(Receipt),Fresh{receipt:Receipt,pending:PendingMutation}}
pub struct PendingMutation {permit:ProvisioningPermit,prepared:PreparedProvisioning}
impl PendingMutation {pub fn send(self)->Result<ProvisioningReport,LabError>{self.permit.send(self.prepared)}}
pub enum ReadAdmission {Retained(Receipt),Fresh{receipt:Receipt,pending:PendingImageRead}}
pub struct PendingImageRead {permit:ImageReadPermit}
impl PendingImageRead {pub fn send(self)->Result<ProvisioningReport,LabError>{self.permit.send()}}
