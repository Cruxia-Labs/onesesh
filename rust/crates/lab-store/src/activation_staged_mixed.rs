//! Schema3 paired target custody. These helpers grant no dispatch authority.
//! The production admission branch remains separately gated during qualification.
use super::*;

const SELECTION_NAME:&str="staged_mixed_selection";
const OBJECT_PREFIX:&str="staged_mixed_object:";
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {schema_version:u32,profile:String,objects:BTreeMap<String,core::PrivateRef>}

pub(in crate::activation) fn selected_document(doc:&core::ActivationDocument)->bool {
 matches!((doc.schema_version,doc.profile.as_str()),(3,core::STAGED_TINY_PROFILE)|(4,core::COMPOSITE_PROFILE)|(5,core::POLICY_COMPOSITE_PROFILE)|(6,core::KIMI_SESSION_COMPOSITE_PROFILE))
}
pub(in crate::activation) fn uses_policy_sender(doc: &core::ActivationDocument) -> bool {
    (doc.schema_version == 5 && doc.profile == core::POLICY_COMPOSITE_PROFILE) || core::is_kimi_session_composite(doc)
}
pub(super) fn bind(doc:&core::ActivationDocument,target:&TargetEnrollment,sender:&tiny_release::MixedSenderConfig)->Result<(),LabError>{
 core::validate_document(doc)?;
 need(selected_document(doc)&&doc.provenance_profile==LINUX,
  "mixed production target requires explicit staged Linux activation")?;
 let Some(core::Capability::Tiny{capability_id,adapter_release_sha256,evaluation_release_sha256:Some(draw),target_enrollment_sha256,..})=doc.capabilities.iter().find(|c|matches!(c,core::Capability::Tiny{..})) else{return Err(invalid("staged activation requires one paired capability"))};
 let successor = uses_policy_sender(doc);
 let (path, profile) = if successor {
     (tiny_release::POLICY_SENDER_PATH, tiny_release::POLICY_SENDER_PROFILE)
 } else {
     (tiny_release::MIXED_SENDER_PATH, tiny_release::MIXED_SENDER_PROFILE)
 };
 need(target.capability_id==*capability_id&&target_sha256(target)?==*target_enrollment_sha256
  &&target.adapter_config.path==Path::new(path) && sender.profile==profile
  &&sender.work_root==target.work_root.path
  &&sender.training_release.release_sha256==*adapter_release_sha256
  &&sender.draw_release.release_sha256==*draw,
  "staged mixed sender/target/releases differ")
}
/// Protected installed loader, not a parser accepting arbitrary sender bytes.
pub(super) fn load(v:&FixedOperationalVerifier,doc:&core::ActivationDocument,enrollment:&Enrollment,id:&str)->Result<(TargetEnrollment,Vec<u8>),LabError>{
 need(v.config.schema_version==2&&v.config.profile==LINUX_CHECKER,
  "staged mixed target requires fixed Linux verifier")?;
 need(enrollment.schema_version==1&&enrollment.profile=="linux_operational_enrollment_v1"
  &&enrollment.handoff_id==doc.handoff_id&&enrollment.source_records_sha256==doc.obligation_mapping_sha256
  &&hash(&record(enrollment)?)==doc.enrollment_sha256,"staged mixed enrollment differs")?;
 need(enrollment.targets.len()==doc.capabilities.len(),"staged mixed target count differs")?;
 let mut targets=enrollment.targets.iter().filter(|t|t.capability_id==id);
 let target=targets.next().ok_or_else(||invalid("selected mixed target missing"))?;
 need(targets.next().is_none(),"duplicate mixed target")?;
 need(id==target.capability_id&&directory(&target.work_root.path)?==target.work_root,
  "staged mixed target work directory differs")?;
 let (raw,sender)=tiny_release::MixedSenderConfig::load(&target.adapter_config.path)?;
 need(hash(&raw)==target.adapter_config.sha256,"staged mixed sender pin differs")?;
 bind(doc,target,&sender)?;Ok((target.clone(),raw))
}
/// Fixed supervisor/config paths participate in target mount/exclusion checks.
pub(super) fn protected_paths(doc: &core::ActivationDocument)->Vec<PathBuf>{
 if uses_policy_sender(doc) {
     return [tiny_release::POLICY_SENDER_PATH, "/etc/onesesh-tiny-host-policy-v1.json",
         "/run/onesesh-tiny-host-policy-v1.sock", "/var/lib/onesesh-tiny-host-v1",
         "/usr/bin/docker", "/run/docker.sock"].into_iter().map(PathBuf::from).collect();
 }

 ["/etc/onesesh-tiny-sender-v2.json","/etc/onesesh-tiny-host-v2.json","/run/onesesh-tiny-host-v2.sock","/var/lib/onesesh-tiny-host-v1","/usr/bin/docker","/run/docker.sock"].into_iter().map(PathBuf::from).collect()
}
fn selection(a:&ArchiveStore,sender:&[u8],uid:u32)->Result<(Vec<u8>,Selection),LabError>{
 let s=tiny_release::MixedSenderConfig::parse(sender)?;
 let raw=a.read(&s.target_evidence_sha256).map_err(storage)?;
 fixed_mixed_archive::verify_archived_mixed_tiny_sources(a,sender,&raw,uid)?;
 let selected:Selection=parse(&raw)?;
 need(record(&selected)?==raw,"staged mixed selection encoding differs")?;
 Ok((raw,selected))
}
/// Keep every checked original as an explicit activation reference; do not
/// assume a garbage collector follows arbitrary nested JSON references.
pub(super) fn retain(a:&ArchiveStore,sender:&[u8],uid:u32,refs:&mut BTreeMap<String,core::PrivateRef>)->Result<(),LabError>{
 let(raw,s)=selection(a,sender,uid)?;put(a,refs,SELECTION_NAME,&raw)?;
 for(name,reference)in s.objects {let bytes=a.read(&reference.sha256).map_err(storage)?;
  need(bytes.len()as u64==reference.size_bytes,"staged mixed source size differs")?;
  put(a,refs,&format!("{OBJECT_PREFIX}{name}"),&bytes)?;
 }Ok(())
}
pub(super) fn replay(doc:&core::ActivationDocument,target:&TargetEnrollment,sender_bytes:&[u8],uid:u32,a:&ArchiveStore,refs:&BTreeMap<String,core::PrivateRef>)->Result<Vec<PathBuf>,LabError>{
 let sender=tiny_release::MixedSenderConfig::parse(sender_bytes)?;bind(doc,target,&sender)?;
 need(hash(sender_bytes)==target.adapter_config.sha256,"retained staged sender differs")?;
 let(raw,s)=selection(a,sender_bytes,uid)?;
 need(retained(a,refs,SELECTION_NAME)?==raw,"retained staged source selection differs")?;
 let expected:BTreeSet<String>=s.objects.keys().map(|k|format!("{OBJECT_PREFIX}{k}")).collect();
 let actual:BTreeSet<String>=refs.keys().filter(|k|k.starts_with(OBJECT_PREFIX)).cloned().collect();
 need(actual==expected,"retained staged source inventory differs")?;
 for(name,reference)in s.objects {
  need(refs.get(&format!("{OBJECT_PREFIX}{name}"))==Some(&reference),"retained staged source reference differs")?;
  let b=retained(a,refs,&format!("{OBJECT_PREFIX}{name}"))?;
  need(hash(&b)==reference.sha256,"retained staged source bytes differ")?;
 }Ok(protected_paths(doc))
}

#[cfg(test)] mod tests {
 use super::*;
 #[test]
 fn production_shape_accepts_only_explicit_staged_paired_profile(){
  let(_,mut d,_,_,_)=provenance::generated_fixture();
  d.capabilities=vec![core::Capability::Tiny{capability_id:"staged".into(),adapter_release_sha256:tiny_release::MIXED_TRAIN.into(),evaluation_release_sha256:Some(tiny_release::MIXED_DRAW.into()),target_enrollment_sha256:"a".repeat(64),maximum_timeout_seconds:60,maximum_input_bytes:1024,maximum_output_bytes:1024,maximum_reservation_nano_usd:lab_accounting::Money::ZERO}];
  d.schema_version=2;d.profile=core::PAIRED_TINY_PROFILE.into();assert!(production_shape(&d).is_err());
  d.schema_version=3;d.profile=core::STAGED_TINY_PROFILE.into();production_shape(&d).unwrap();
  d.provenance_profile="test_fixture_only_v1".into();assert!(production_shape(&d).is_err());
 }
 #[test]
 #[ignore="requires selected original mixed image and numerical sources"]
 fn staged_mixed_retains_exact_source_closure_and_rejects_changed_reference(){
  let episode=PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_EPISODE").unwrap());
  let source=PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_SOURCES").unwrap());
  let tmp=tempfile::tempdir().unwrap();let a=ArchiveStore::create(&tmp.path().join("archive")).unwrap();
  let(sender,selection)=fixed_mixed_archive::retained_fixture_corpus(&a,&episode,&source,&tmp.path().join("worker")).unwrap();
  assert_eq!(a.put(&selection).unwrap().sha256,hash(&selection));
  let cfg=tiny_release::MixedSenderConfig::parse(&sender).unwrap();
  let(_,mut doc,_,_,_)=provenance::generated_fixture();doc.schema_version=3;doc.profile=core::STAGED_TINY_PROFILE.into();
  let target=TargetEnrollment{capability_id:"staged".into(),adapter_config:FilePin{path:tiny_release::MIXED_SENDER_PATH.into(),sha256:hash(&sender)},work_root:DirectoryIdentity{path:cfg.work_root.clone(),device:1,inode:2}};
  doc.capabilities=vec![core::Capability::Tiny{capability_id:target.capability_id.clone(),adapter_release_sha256:tiny_release::MIXED_TRAIN.into(),evaluation_release_sha256:Some(tiny_release::MIXED_DRAW.into()),target_enrollment_sha256:target_sha256(&target).unwrap(),maximum_timeout_seconds:60,maximum_input_bytes:1024,maximum_output_bytes:1024,maximum_reservation_nano_usd:lab_accounting::Money::ZERO}];
  let mut refs=BTreeMap::new();retain(&a,&sender,11001,&mut refs).unwrap();
  assert_eq!(retained(&a,&refs,SELECTION_NAME).unwrap(),selection);
  replay(&doc,&target,&sender,11001,&a,&refs).unwrap();
  let key=refs.keys().find(|k|k.starts_with(OBJECT_PREFIX)).unwrap().clone();let mut changed=refs.clone();changed.get_mut(&key).unwrap().size_bytes+=1;
  assert!(replay(&doc,&target,&sender,11001,&a,&changed).is_err());
  let mut missing=refs.clone();missing.remove(&key);assert!(replay(&doc,&target,&sender,11001,&a,&missing).is_err());
  let mut legacy=doc;legacy.schema_version=2;legacy.profile=core::PAIRED_TINY_PROFILE.into();assert!(replay(&legacy,&target,&sender,11001,&a,&refs).is_err());
 }
}
