//! Restartable selection of committed authority, never a new activation command.
use super::*;
use crate::tiny_release;

/// Selected metadata only; does not establish current protected target custody.
pub struct CommittedPairedActivation {
 generation:String,
 opening:lab_core::handoff::HandoffData,
 rows:Vec<Entity>,
 data:core::ActivationData,
 private:ArtifactStore,
 archives:ArchiveStore,
}
/// Created only by verifying the selected committed origin and protected target.
/// No serialization or public constructor; acquisition does not refresh a lease.
pub struct VerifiedCommittedPairedActivation {
 selected:CommittedPairedActivation,
 controls:BTreeMap<String,Vec<u8>>,
 target:TargetEnrollment,
 sender:Vec<u8>,
 supervisor_sha256:String,
}
impl Store {
 pub fn select_committed_paired_activation(&self)->Result<CommittedPairedActivation,LabError>{
  let reader=SqlReader(&self.connection);
  let (opening_entity,opening)=lab_core::handoff::current(&reader)?.ok_or_else(||invalid("committed opening missing"))?;
  let(pointer,data)=core::require_active(&reader)?.ok_or_else(||invalid("committed activation missing"))?;
  need(production::uses_staged_mixed_target(&data.document)&&data.document.provenance_profile==LINUX,"committed staged activation required")?;
  let activation=self.entity(&format!("authority_activation:{}",data.activation_id))?.ok_or_else(||invalid("committed activation entity missing"))?;
  let mut rows=vec![opening_entity,pointer,activation];
  let source=self.activation_source_records()?;
  need(source_records_sha256(&source)?==data.document.obligation_mapping_sha256,"committed source inventory differs")?;
  rows.extend(source);
  Ok(CommittedPairedActivation{generation:self.info()?.generation,opening,rows,data,private:self.private_artifacts.clone(),archives:self.private_archives.clone()})
 }
}
impl CommittedPairedActivation {
 /// Performs archive/control reads outside the coordinator writer lock.
 pub fn verify(self,verifier:&FixedOperationalVerifier)->Result<VerifiedCommittedPairedActivation,LabError>{
  need(verifier.config.profile==LINUX_CHECKER,"committed custody requires Linux verifier")?;
  let raw=self.private.read(&self.data.origin_sha256).map_err(storage)?;
  need(hash(&raw)==self.data.origin_sha256,"committed origin hash differs")?;
  let origin:Origin=parse(&raw)?;
  need(origin.schema_version==1&&origin.profile==LINUX_CHECKER&&origin.generation==self.generation&&origin.opening_sha256==self.opening.handoff_id&&origin.source_records_sha256==self.data.document.obligation_mapping_sha256,"committed origin attribution differs")?;
  let core::Evidence::Activate{document,fence,..}=&origin.evidence else{return Err(invalid("committed activation evidence missing"))};
  need(document==&self.data.document&&fence==&self.data.fence,"committed origin document or fence differs")?;
  let core::Command::Activate(request)=core::request(&origin.command)? else{return Err(invalid("committed origin is not activation"))};
  need(request.activation_sha256==self.data.activation_id,"committed activation request differs")?;
  production::replay(&origin,&self.opening,&self.archives)?;
  let controls=verifier.controls()?;
  for (name,body) in &controls {
   let reference=origin.references.get(name).ok_or_else(||invalid("committed control reference missing"))?;
   need(reference.sha256==hash(body)&&reference.size_bytes==body.len()as u64,"protected control differs from committed origin")?;
  }
  need(hash(&controls["document"])==self.data.activation_id,"protected committed document differs")?;
  let enrollment:Enrollment=parse(&controls["enrollment"])?;
  let cap=self.data.document.capabilities.iter().find(|c|matches!(c,core::Capability::Tiny{..})).ok_or_else(||invalid("committed paired capability missing"))?;
  let mut targets=enrollment.targets.iter().filter(|t|t.capability_id==cap.id());
  let target=targets.next().ok_or_else(||invalid("committed paired target missing"))?;
  need(targets.next().is_none(),"duplicate committed paired target")?;
  verifier.target(&self.data.document,&enrollment,&target.capability_id)?;
  let(sender,config)=tiny_release::MixedSenderConfig::load(&target.adapter_config.path)?;
  let selection=self.archives.read(&config.target_evidence_sha256).map_err(storage)?;
  mixed_preflight::declared_mixed_target(&self.opening,&self.generation,&origin.source_records_sha256,&self.data.activation_id,&controls["document"],&controls["enrollment"],&sender,&selection)?;
  verify_archived_mixed_tiny_sources(&self.archives,&sender,&selection,unsafe{libc::geteuid()})?;
  need(verifier.controls()?==controls,"committed controls changed during acquisition")?;
  Ok(VerifiedCommittedPairedActivation{selected:self,controls,target:target.clone(),sender,supervisor_sha256:config.supervisor_sha256})
 }
}
impl VerifiedCommittedPairedActivation {
 pub(crate) fn check_reader(&self,r:&impl StateReader,generation:&str)->Result<(),LabError>{
  check_selection(r,generation,&self.selected.generation,&self.selected.rows)?;
  core::require_active(r)?.ok_or_else(||invalid("committed activation no longer active"))?;
  Ok(())
 }
 pub fn recheck(&self,store:&Store)->Result<(),LabError>{self.check_reader(&SqlReader(&store.connection),&store.info()?.generation)}
 pub(super) fn check_controls(&self,verifier:&FixedOperationalVerifier)->Result<(),LabError>{
  need(verifier.config.profile==LINUX_CHECKER&&verifier.controls()?==self.controls,"committed protected controls changed")?;
  need(directory(&self.target.work_root.path)?==self.target.work_root,"committed work directory changed")?;
  let(raw,_)=tiny_release::MixedSenderConfig::load(&self.target.adapter_config.path)?;
  need(raw==self.sender,"committed sender changed")
 }
 pub(super) fn generation(&self)->&str{&self.selected.generation}
 pub(super) fn activation_id(&self)->&str{&self.selected.data.activation_id}
 pub(super) fn target(&self)->&TargetEnrollment{&self.target}
 pub(super) fn controls(&self)->&BTreeMap<String,Vec<u8>>{&self.controls}
 pub(super) fn sender(&self)->&[u8]{&self.sender}
 pub(super) fn supervisor_sha256(&self)->&str{&self.supervisor_sha256}
}

fn check_selection(r:&impl StateReader,generation:&str,expected:&str,rows:&[Entity])->Result<(),LabError>{
 need(generation==expected,"committed activation generation changed")?;
 for row in rows {need(r.entity(&row.key)?.as_ref()==Some(row),"committed activation selection changed")?;} Ok(())
}
#[cfg(test)]
mod tests {
 use super::*;
 struct Reader(Vec<Entity>);
 impl StateReader for Reader {fn entity(&self,key:&str)->Result<Option<Entity>,LabError>{Ok(self.0.iter().find(|e|e.key==key).cloned())}}
 #[test]
 fn committed_selection_tracks_exact_rows_without_global_head(){
  let row=Entity{key:"authority_activation_current:h".into(),kind:"authority_activation_current".into(),version:1,data:json!({"active":true})};
  let mut reader=Reader(vec![row.clone()]);
  check_selection(&reader,"generation","generation",&[row.clone()]).unwrap();
  reader.0.push(Entity{key:"session:unrelated".into(),kind:"session".into(),version:2,data:json!({})});
  check_selection(&reader,"generation","generation",&[row.clone()]).unwrap();
  assert!(check_selection(&reader,"other","generation",&[row.clone()]).is_err());
  reader.0[0].version+=1;
  assert!(check_selection(&reader,"generation","generation",&[row.clone()]).is_err());
  reader.0[0]=row.clone();reader.0[0].data=json!({"active":false});
  assert!(check_selection(&reader,"generation","generation",&[row.clone()]).is_err());
  reader.0.remove(0);assert!(check_selection(&reader,"generation","generation",&[row]).is_err());
 }
 #[test]
 fn empty_store_cannot_select_committed_custody(){
  let dir=tempfile::tempdir().unwrap();let store=Store::create(&dir.path().join("lab.sqlite3"),"generated").unwrap();
  assert!(store.select_committed_paired_activation().is_err());
 }
}
