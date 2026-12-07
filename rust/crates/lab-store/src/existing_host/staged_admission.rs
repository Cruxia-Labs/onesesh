//! Staged commits accept only the concrete owned resource assembly. Retained
//! records support replay; deserializing them cannot create a live capability.
use super::*;
use lab_core::existing_host::staged::{self, runtime as staged_core};
use resource_closure::{ResourceClosureAssembly,SelectedStagedPolicy};
use std::sync::Arc;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginV1 {
 schema_version:u32, profile:String,command:Envelope,generation:String,
 proof:staged::ResourceProofV1,policy:staged::PolicyEnvelopeV5,
 bindings:core::EnrollmentBindings,
 observation:lab_core::handoff::PrivateArchiveIdentity,
 collector_client_json:String,
 preparation_json:String,
 package:lab_core::handoff::PrivateArchiveIdentity,
}
fn read_exact(a:&ArchiveStore,id:&lab_core::handoff::PrivateArchiveIdentity)->Result<Vec<u8>,LabError>{
 need(id.bytes<=MAX_EVIDENCE as u64,"staged original byte bound")?;
 let bytes=a.read(&id.sha256).map_err(storage)?;need(bytes.len()as u64==id.bytes&&sagrada_lab::sha256(&bytes)==id.sha256,"staged original differs")?;Ok(bytes)
}
fn configuration_identity_join(policy_wrapper:&str,prepared_wrapper:&str,client_native:&str,response_native:&str)->Result<(),LabError>{
 need(policy_wrapper==prepared_wrapper&&client_native==response_native,"staged wrapper/native collector selections differ")
}
fn retained(a:&ArchiveStore,id:&lab_core::handoff::PrivateArchiveIdentity,c:&Envelope,g:&str)->Result<(OriginV1,crate::tiny_host_observer::ObservedResponse),LabError>{
 let bytes=read_exact(a,id)?;let o:OriginV1=parse(&bytes)?;need(record(&o)?==bytes&&o.schema_version==1&&o.profile=="owned_staged_resource_origin_v1"&&o.command==*c&&o.generation==g,"staged origin attribution differs")?;
 o.proof.validate_shape()?;need(o.proof.schema_version==2,"staged production memory qualification missing")?;
 let raw=read_exact(a,&o.observation)?;let client:crate::tiny_host_observer::ClientEnrollment=parse(o.collector_client_json.as_bytes())?;
 crate::tiny_host_observer::verify_retained_v6(&raw,&client)?;let response:crate::tiny_host_observer::ObservedResponse=parse(&raw)?;
 let preparation=validate_storage_preparation_original(o.preparation_json.as_bytes())?;
 let prep_value=lab_core::decode_record_json(o.preparation_json.as_bytes())?;
 let base=&prep_value["storage_preparation_v4"]["storage_preparation_v3"];
 need(prep_value["schema_version"]==5&&base["collector_response_json"].as_str()==std::str::from_utf8(&raw).ok()&&base["collector_client_json"]==o.collector_client_json&&base["command"]==serde_json::to_value(c).map_err(storage)?&&preparation.policy_sha256==sagrada_lab::sha256(&record(&o.policy)?),"retained physical preparation attribution differs")?;
 resource_closure::verify_retained_measured_components(&response,&client,&o.proof,&o.policy.window_policy.sender_config_sha256)?;
 resource_closure::verify_retained_physical_components(&response,&client,&o.proof,o.preparation_json.as_bytes(),&o.policy)?;

 // The policy pins the full physical wrapper configuration; the response pins
 // its native collector configuration. The validated preparation binds both
 // via its exact retained client. These identities must not be conflated.
 let selected_wrapper=&o.policy.window_policy.storage_v2.as_ref().ok_or_else(||invalid("staged physical binding missing"))?.collector_configuration_sha256;
 configuration_identity_join(selected_wrapper,&preparation.collector_configuration_sha256,&client.collector_configuration_sha256,&response.collector_configuration_sha256)?;
 need(response.command_request_sha256==request_hash(c)?&&response.generation==g&&response.collector_release_sha256==o.policy.window_policy.collector_release_sha256,"staged retained collector selection differs")?;
 read_exact(a,&o.package)?;need(o.package.sha256==o.proof.original_evidence_sha256&&o.package.sha256==o.policy.window_policy.resource_evidence_sha256,"staged package identity differs")?;
 staged_core::validate_policy(&o.policy,&o.proof)?;crate::exposure::verify_source(&o.bindings.source,a)?;Ok((o,response))
}
fn enrollment_data(o:&OriginV1,response:&crate::tiny_host_observer::ObservedResponse,origin:lab_core::handoff::PrivateArchiveIdentity)->Result<staged_core::PolicyDataV5,LabError>{
 let hash=sagrada_lab::sha256(&record(&o.policy)?);
 Ok(staged_core::PolicyDataV5{policy_sha256:hash.clone(),document:o.policy.clone(),source:lab_core::exposure::source_inventory(&o.bindings.source)?,resource_proof:o.proof.clone(),evidence_original:o.package.clone(),origin,enrollment_observation_v2:core::EnrollmentObservationV2{schema_version:2,nonce_sha256:sagrada_lab::sha256(response.nonce.as_bytes()),command_request_sha256:request_hash(&o.command)?,generation:o.generation.clone(),policy_sha256:hash,package_sha256:o.package.sha256.clone(),resource_proof_sha256:sagrada_lab::sha256(&record(&o.proof)?),observed_at_unix_seconds:o.proof.observed_at_unix_seconds,original:o.observation.clone()}})
}
pub(crate) fn enrollment_replay(c:&Envelope,writes:&[lab_core::Entity],r:&impl StateReader,a:&ArchiveStore,g:&str)->Result<lab_core::Transition,LabError>{
 if c.command_type==staged_core::REVOKE{return ex::decide(c,r,&ex::Evidence::StateOnly);}
 let p=staged_core::request(c)?;let e=writes.iter().find(|e|e.key==format!("{}:{}",staged_core::POLICY,p.policy_sha256)).ok_or_else(||invalid("staged policy write missing"))?;
 let data:staged_core::PolicyDataV5=serde_json::from_value(e.data.clone()).map_err(storage)?;let(o,response)=retained(a,&data.origin,c,g)?;
 need(enrollment_data(&o,&response,data.origin.clone())?==data,"staged enrollment origin/data differ")?;
 ex::decide(c,r,&ex::Evidence::ExistingHostStagedPolicy{evidence:staged_core::EnrollmentEvidence{bindings:o.bindings,data}})
}
impl Store {
 pub(crate) fn verify_owned_staged_enrollment(&self,selected:SelectedStagedPolicy,assembly:ResourceClosureAssembly,verifier:Arc<crate::activation::FixedOperationalVerifier>)->Result<VerifiedPolicyCommand,LabError>{
  need(selected.command.command_type==staged::ENROLL_COMMAND,"owned enrollment command differs")?;
  let(proof,assembly)=assembly.finalize_staged(&selected,self,&verifier)?;
  let(response_raw,client_raw,deadline)=assembly.retained_observation()?;
  let preparation_json=String::from_utf8(assembly.retained_preparation_bytes()?).map_err(storage)?;
  need(Instant::now()<deadline,"owned staged observation expired")?;
  let response:crate::tiny_host_observer::ObservedResponse=parse(&response_raw)?;
  let package_raw=self.private_archives.read(&proof.original_evidence_sha256).map_err(storage)?;
  let o=OriginV1{schema_version:1,profile:"owned_staged_resource_origin_v1".into(),command:selected.command.clone(),generation:selected.generation.clone(),proof,policy:selected.policy.clone(),bindings:selected.bindings.clone(),observation:put(&self.private_archives,&response_raw)?,collector_client_json:String::from_utf8(client_raw).map_err(storage)?,preparation_json,package:put(&self.private_archives,&package_raw)?};
  let origin=put(&self.private_archives,&record(&o)?)?;let data=enrollment_data(&o,&response,origin.clone())?;
  selected.recheck(self)?;assembly.check_current(&verifier)?;
  Ok(VerifiedPolicyCommand{command:selected.command,generation:selected.generation,artifact_root:self.artifacts.root().into(),archive_root:self.private_archives.root().into(),evidence:ex::Evidence::ExistingHostStagedPolicy{evidence:staged_core::EnrollmentEvidence{bindings:selected.bindings,data}},origin:Some(origin),deadline,guard:Some(Arc::new(ResourceSendGuard{custody:ResourceCustody::Staged{assembly,verifier}}))})
 }
}

pub(crate) struct FreshStagedUse {
 pub(crate) data:staged_core::UseDataV1,
 pub(crate) guard:Arc<ResourceSendGuard>,
 pub(crate) expires:Instant,
}
impl FreshStagedUse {
 pub(crate) fn matches(&self,c:&Envelope,g:&str)->Result<(),LabError>{self.guard.check_current()?;need(self.data.command_request_sha256==request_hash(c)?&&self.data.generation==g&&Instant::now()<self.expires,"staged use expired or misattributed")}
}
pub(crate) fn verify_use(c:&Envelope,data:&staged_core::UseDataV1,r:&impl StateReader,a:&ArchiveStore,g:&str)->Result<(),LabError>{
 let(o,_)=retained(a,&data.origin,c,g)?;need(staged_core::capture_start(c,r)?==o.bindings,"staged start authority selection changed")?;let (bound,current)=staged_core::selected(c,r)?.ok_or_else(||invalid("staged current use missing"))?;
 need(data.policy==bound&&data.generation==g&&data.command_request_sha256==request_hash(c)?&&data.resource_proof==o.proof&&data.sender_config_sha256==o.policy.window_policy.sender_config_sha256&&data.evidence_original==o.observation&&current.document==o.policy,"staged retained use differs")?;staged_core::check_use(c,r,data)
}
impl Store {
 pub(crate) fn verify_owned_staged_use(&self,selected:SelectedStagedPolicy,assembly:ResourceClosureAssembly,verifier:Arc<crate::activation::FixedOperationalVerifier>)->Result<FreshStagedUse,LabError>{
  need(selected.command.command_type=="attempt.consume_start","owned start command differs")?;let(proof,assembly)=assembly.finalize_staged(&selected,self,&verifier)?;let(raw,client,expires)=assembly.retained_observation()?;
  let preparation_json=String::from_utf8(assembly.retained_preparation_bytes()?).map_err(storage)?;
  let package=self.private_archives.read(&proof.original_evidence_sha256).map_err(storage)?;
  let o=OriginV1{schema_version:1,profile:"owned_staged_resource_origin_v1".into(),command:selected.command.clone(),generation:selected.generation.clone(),proof,policy:selected.policy.clone(),bindings:selected.bindings.clone(),observation:put(&self.private_archives,&raw)?,collector_client_json:String::from_utf8(client).map_err(storage)?,preparation_json,package:put(&self.private_archives,&package)?};
  let origin=put(&self.private_archives,&record(&o)?)?;let (policy,_)=staged_core::selected(&selected.command,&SqlReader(&self.connection))?.ok_or_else(||invalid("staged use missing"))?;
  let data=staged_core::UseDataV1{command_request_sha256:request_hash(&selected.command)?,generation:selected.generation.clone(),policy,sender_config_sha256:selected.policy.window_policy.sender_config_sha256.clone(),resource_proof:o.proof,evidence_original:o.observation,origin};
  verify_use(&selected.command,&data,&SqlReader(&self.connection),&self.private_archives,&selected.generation)?;selected.recheck(self)?;assembly.check_current(&verifier)?;
  Ok(FreshStagedUse{data,guard:Arc::new(ResourceSendGuard{custody:ResourceCustody::Staged{assembly,verifier}}),expires})
 }
}

impl Store {
 /// Connected producer. Every input carrying authority is held typed custody;
 /// no parsed resource proof, selected hash or inspection JSON is accepted.
 pub(crate) fn prepare_owned_staged_enrollment(&self,command:&Envelope,prepared:PreparedStorageAcquisitionV3,installed:&InstalledCollectorConfigurationV3,activation:Arc<crate::activation::VerifiedCommittedPairedActivation>,verifier:Arc<crate::activation::FixedOperationalVerifier>)->Result<VerifiedPolicyCommand,LabError>{
  let selected=match self.select_staged_existing_host_policy(command)? {
   resource_closure::StagedPolicyAdmission::Pending(s)=>s,
   resource_closure::StagedPolicyAdmission::Retained(_)=>return Err(invalid("staged enrollment already retained; do not reacquire")),
  };
  activation.recheck(self)?;
  let owned=prepared.select_staged_owned_window(&selected,installed)?;
  let assembly=ResourceClosureAssembly::from_owned(owned)?.attach_paired_target(activation,&verifier)?.attach_installed_worker_contract(&verifier)?.attach_supervised_engine_contract(&verifier)?.attach_selected_scope(&selected,&verifier)?;
  self.verify_owned_staged_enrollment(selected,assembly,verifier)
 }
 pub(crate) fn prepare_owned_staged_start(&self,verified:crate::execution::VerifiedExecutionCommand,prepared:PreparedStorageAcquisitionV3,installed:&InstalledCollectorConfigurationV3,activation:Arc<crate::activation::VerifiedCommittedPairedActivation>,verifier:Arc<crate::activation::FixedOperationalVerifier>)->Result<crate::execution::VerifiedExecutionCommand,LabError>{
  let(command,generation,root,_)=verified.staged_physical_start_selection()?;
  need(generation==self.info()?.generation&&root==self.artifacts.root(),"staged start belongs to another Store")?;
  let selected=self.select_staged_existing_host_start(command)?.ok_or_else(||invalid("selected staged start missing"))?;
  activation.recheck(self)?;
  let owned=prepared.select_staged_owned_window(&selected,installed)?;
  let assembly=ResourceClosureAssembly::from_owned(owned)?.attach_paired_target(activation,&verifier)?.attach_installed_worker_contract(&verifier)?.attach_supervised_engine_contract(&verifier)?.attach_selected_scope(&selected,&verifier)?;
  verified.qualify_owned_staged_start(self.verify_owned_staged_use(selected,assembly,verifier)?)
 }
}

#[cfg(test)]
mod tests {
 use super::*;
 #[test]
 fn wrapper_and_native_configuration_identities_remain_distinct_and_each_bound(){
  let wrapper="a".repeat(64);let native="b".repeat(64);let changed="c".repeat(64);
  configuration_identity_join(&wrapper,&wrapper,&native,&native).unwrap();
  assert!(configuration_identity_join(&wrapper,&changed,&native,&native).is_err());
  assert!(configuration_identity_join(&wrapper,&wrapper,&native,&changed).is_err());
  assert!(configuration_identity_join(&wrapper,&native,&native,&native).is_err());
 }
 #[test]
 fn staged_origin_rejects_changed_private_size_and_missing_bytes(){
  let dir=tempfile::tempdir().unwrap();let store=Store::create(&dir.path().join("lab.sqlite3"),"generated").unwrap();
  let identity=put(&store.private_archives,b"generated original").unwrap();assert_eq!(read_exact(&store.private_archives,&identity).unwrap(),b"generated original");
  let mut changed=identity.clone();changed.bytes+=1;assert!(read_exact(&store.private_archives,&changed).is_err());changed.sha256="a".repeat(64);assert!(read_exact(&store.private_archives,&changed).is_err());
 }
}
