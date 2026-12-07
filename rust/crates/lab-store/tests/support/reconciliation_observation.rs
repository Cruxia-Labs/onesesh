//! Actual Store/private artifact/replay path over the parent's inert legacy
//! audit fixture. This does not qualify a deployed instrument or old outcomes.
use super::*;
use lab_artifacts::{ArchiveStore,ArtifactStore,PublicationLimits,PartitionedPublicationPlanV2};
use lab_store::{canonical_storage as cs,reconciliation_observation::Selection};
use lab_core::reconciliation_observation as ro;

fn l(bytes:u64,files:u64)->PublicationLimits { PublicationLimits {maximum_payload_bytes:bytes,maximum_files:files} }
fn zero()->PublicationLimits {l(0,0)}
fn guards(f:&Fixture,s:&mut Store,old_bytes:u64,old_files:u64){
    let private=ArtifactStore::open(&PathBuf::from(format!("{}.provider-private",f.path.display()))).unwrap();
    let archives=ArchiveStore::open(&PathBuf::from(format!("{}.legacy-private",f.path.display()))).unwrap();
    let root=|identity|cs::RootAllocation {identity,baseline_ceiling:l(1024*1024,128),
        preparation_growth:l(65536,64),old_collection_growth:l(65536,32),new_lifecycle_growth:l(65536,32)};
    let p=cs::CanonicalStoragePlanV1 {schema_version:1,profile:cs::PROFILE.into(),generation:"generation".into(),
        existing_host_policy_sha256:hash(b"inert policy identity"),artifacts:root(s.artifacts().root_identity().unwrap()),
        provider_private:root(private.root_identity().unwrap()),legacy_private:cs::LegacyRootAllocation {
            identity:archives.root_identity().unwrap(),plan:PartitionedPublicationPlanV2 {allocation_identity_sha256:hash(b"inert original allocation"),
                baseline_ceiling:l(1024*1024,128),preparation_growth:l(256*1024,128),
                old_collection_growth:l(old_bytes,old_files),new_lifecycle_growth:l(1024*1024,64)}},
        maximum_tiny_allocations:1,tiny_per_execution:cs::RootPublicationLimits {artifacts:l(4096,2),provider_private:zero(),legacy_private:zero()}};
    s.install_canonical_storage_guards_v1(&s.info().unwrap(),&p).unwrap();
}
fn setup()->(Fixture,Store,Selection){
    let f=Fixture::new();let mut s=f.store();let proof=f.prepare(&s);s.execute_handoff(proof).unwrap();
    guards(&f,&mut s,1024*1024,64);
    let selection=selection(&s,"observation-one");(f,s,selection)
}
fn selection(s:&Store,id:&str)->Selection{
    let current=s.entity(core::CURRENT_KEY).unwrap().unwrap();
    let opening=s.entity(&format!("authority_handoff:{}",current.data["handoff_id"].as_str().unwrap())).unwrap().unwrap();
    let imported=opening.data["imported_execution_ids"][0].as_str().unwrap();
    let row=s.entity(&format!("imported_obligation:{imported}")).unwrap().unwrap();
    Selection {observation_id:id.into(),imported_execution_id:row.data["imported_id"].as_str().unwrap().into(),
        source_attempt_id:"legacy-attempt".into(),reconciliation_owner:"retained-owner".into()}
}
fn retained(s:&Store)->Vec<lab_core::Entity>{
    let selection=selection(s,"unused-selection");
    let row=s.entity(&format!("imported_obligation:{}",selection.imported_execution_id)).unwrap().unwrap();
    let handoff=row.data["handoff_id"].as_str().unwrap();
    let keys=[row.key.clone(),"imported_capacity:cpu".into(),"imported_capacity:gpu".into(),
        "imported_capacity:investigator".into(),"budget:alpha".into(),"lab:control".into(),format!("handoff_restrictions:{handoff}")];
    keys.iter().filter_map(|k|s.entity(k).unwrap()).collect()
}
fn archive(f:&Fixture)->ArchiveStore {ArchiveStore::open(&PathBuf::from(format!("{}.legacy-private",f.path.display()))).unwrap()}
fn allocation(s:&Store,id:&str)->Value{s.entity(&format!("reconciliation_observation_allocation:{id}")).unwrap().unwrap().data}
fn manifest(s:&Store,id:&str)->Value {allocation(s,id)["document"]["manifest"].clone()}

#[test]
fn observed_exact_original_and_private_complete_outputs_survive_cold_resume(){
    let (f,mut s,selection)=setup();let old=retained(&s);let before=s.canonical_storage_status().unwrap();
    let reserve=s.reserve_reconciliation_observation("reserve-one",&selection).unwrap();
    assert_eq!(reserve.outcome["storage_only"],true);assert_eq!(reserve.outcome["funds_changed"],false);
    assert_eq!(retained(&s),old);assert_eq!(manifest(&s,&selection.observation_id)["disposition"]["status"],"observed");
    let a=allocation(&s,&selection.observation_id);let plan_sha=a["document_sha256"].as_str().unwrap().to_string();
    assert!(s.require_public_artifact(&plan_sha).is_err());
    for field in ["producer_release_sha256","instrument_release_sha256"] {
        let sha=a["document"]["plan"][field].as_str().unwrap();
        assert!(!archive(&f).read(sha).unwrap().is_empty());assert!(s.require_public_artifact(sha).is_err());
    }
    let reserved=s.canonical_storage_status().unwrap();
    assert_eq!(reserved.legacy_private.old_collection_charged,before.legacy_private.old_collection_charged);
    drop(s);let mut s=Store::open(&f.path,"generation").unwrap();
    let record=s.record_reconciliation_observation("record-one",&selection.observation_id).unwrap();
    assert_eq!(record.outcome["external_outcome_checked"],false);assert_eq!(record.outcome["original_changed"],false);
    let m=manifest(&s,&selection.observation_id);
    let mut refs=m["objects"].as_array().unwrap().iter().map(|o|o["sha256"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    refs.push(record.outcome["manifest_sha256"].as_str().unwrap().into());
    for sha in &refs {assert!(!archive(&f).read(sha).unwrap().is_empty());assert!(s.require_public_artifact(sha).is_err());}
    let after=s.canonical_storage_status().unwrap();assert!(after.legacy_private.old_collection_charged.maximum_payload_bytes>0);
    assert_eq!(after.artifacts,reserved.artifacts);assert_eq!(after.provider_private,reserved.provider_private);
    assert_eq!(after.legacy_private.new_lifecycle_charged,reserved.legacy_private.new_lifecycle_charged);
    assert_eq!(retained(&s),old);s.verify().unwrap();drop(s);
    let mut s=Store::open(&f.path,"generation").unwrap();let head=s.info().unwrap();
    assert_eq!(s.reserve_reconciliation_observation("reserve-one",&selection).unwrap(),reserve);
    assert_eq!(s.record_reconciliation_observation("record-one",&selection.observation_id).unwrap(),record);
    assert_eq!(s.info().unwrap(),head);assert_eq!(s.canonical_storage_status().unwrap(),after);assert_eq!(retained(&s),old);
}
#[test]
fn selection_and_command_identity_cannot_be_reused_for_different_originals(){
    let (_f,mut s,selection)=setup();let before=s.info().unwrap();let usage=s.canonical_storage_status().unwrap();
    for bad in [Selection {reconciliation_owner:"another-owner".into(),..selection.clone()},
        Selection {source_attempt_id:"another-attempt".into(),..selection.clone()},
        Selection {imported_execution_id:hash(b"different"),..selection.clone()}] {
        assert!(s.reserve_reconciliation_observation("invalid-selection",&bad).is_err());
    }
    assert_eq!(s.info().unwrap(),before);assert_eq!(s.canonical_storage_status().unwrap(),usage);
    s.reserve_reconciliation_observation("reserve-one",&selection).unwrap();let after=s.info().unwrap();
    let changed=Selection {source_attempt_id:"another-attempt".into(),..selection.clone()};
    assert!(s.reserve_reconciliation_observation("reserve-one",&changed).is_err());
    assert!(s.reserve_reconciliation_observation("reserve-two",&selection).is_err());
    assert!(s.record_reconciliation_observation("reserve-one",&selection.observation_id).is_err());
    assert_eq!(s.info().unwrap(),after);
}
#[test]
fn ordinary_json_and_unguarded_store_cannot_mint_protected_observations(){
    let f=Fixture::new();let mut s=f.store();let proof=f.prepare(&s);s.execute_handoff(proof).unwrap();
    let selection=selection(&s,"guardless");let before=s.info().unwrap();
    assert!(s.reserve_reconciliation_observation("reserve",&selection).is_err());
    for kind in [ro::RESERVE_COMMAND,ro::RECORD_COMMAND] {
        let c=Envelope {schema_version:2,command_id:"forged".into(),expected_head:None,preconditions:BTreeMap::new(),
            command_type:kind.into(),payload:json!({"observation_id":"fake","document_sha256":hash(b"fake")})};
        assert!(s.execute(&c).is_err());
    }
    assert_eq!(s.info().unwrap(),before);
}
#[test]
fn missing_original_is_frozen_unavailable_not_reinterpreted_after_restoration(){
    let (f,mut s,selection)=setup();let old=retained(&s);fs::remove_file(f.archive(&f.document.source_audit_sha256)).unwrap();
    s.reserve_reconciliation_observation("reserve-unavailable",&selection).unwrap();
    let m=manifest(&s,&selection.observation_id);assert_eq!(m["disposition"]["status"],"unavailable");assert_eq!(m["objects"].as_array().unwrap().len(),1);
    archive(&f).put(&f.audit).unwrap();
    let result=s.record_reconciliation_observation("record-unavailable",&selection.observation_id).unwrap();
    assert_eq!(result.outcome["disposition"]["status"],"unavailable");assert_eq!(retained(&s),old);
    s.verify().unwrap();drop(s);Store::open(&f.path,"generation").unwrap().verify().unwrap();
}
#[test]
fn corrupt_original_produces_uncertain_without_accepting_corrupt_bytes(){
    let (f,mut s,selection)=setup();let old=retained(&s);fs::write(f.archive(&f.document.source_audit_sha256),b"corrupt").unwrap();
    s.reserve_reconciliation_observation("reserve-uncertain",&selection).unwrap();
    assert_eq!(manifest(&s,&selection.observation_id)["disposition"]["status"],"uncertain");
    fs::write(f.archive(&f.document.source_audit_sha256),&f.audit).unwrap();
    s.record_reconciliation_observation("record-uncertain",&selection.observation_id).unwrap();
    assert_eq!(retained(&s),old);s.verify().unwrap();
}
#[test]
fn oversized_selected_row_is_not_published_as_partial_source(){
    let mut f=Fixture::new();let mut audit:Value=serde_json::from_slice(&f.audit).unwrap();
    audit["accounting"]["executions"][0]["fixture_padding"]=json!("x".repeat(65536));
    f.audit=encoded(&audit);f.document.source_audit_sha256=hash(&f.audit);
    f.document_bytes=encoded(&serde_json::to_value(&f.document).unwrap());
    let mut m:Value=serde_json::from_slice(&f.manifest).unwrap();m["audit"]["sha256"]=json!(hash(&f.audit));
    m["audit"]["size_bytes"]=json!(f.audit.len());f.manifest=encoded(&m);
    let mut s=f.store();let proof=f.prepare(&s);s.execute_handoff(proof).unwrap();guards(&f,&mut s,1024*1024,64);
    let selection=selection(&s,"oversized");let old=retained(&s);s.reserve_reconciliation_observation("reserve-over",&selection).unwrap();
    let m=manifest(&s,"oversized");assert_eq!(m["disposition"]["status"],"oversized");assert_eq!(m["objects"].as_array().unwrap().len(),1);
    s.record_reconciliation_observation("record-over","oversized").unwrap();assert_eq!(retained(&s),old);s.verify().unwrap();
}
#[test]
fn cumulative_exact_pool_reservation_has_no_equal_attempt_split_and_exhausts_before_publication(){
    let f=Fixture::new();let mut s=f.store();let proof=f.prepare(&s);s.execute_handoff(proof).unwrap();
    // Exactly one finite observation, including its one lost-largest allowance.
    guards(&f,&mut s,286720,8);let selection=selection(&s,"one");
    s.reserve_reconciliation_observation("reserve-one",&selection).unwrap();let before=s.info().unwrap();let usage=s.canonical_storage_status().unwrap();
    assert!(s.reserve_reconciliation_observation("reserve-two",&Selection {observation_id:"two".into(),..selection}).is_err());
    assert_eq!(s.info().unwrap(),before);assert_eq!(s.canonical_storage_status().unwrap(),usage);
    s.record_reconciliation_observation("record-one","one").unwrap();s.verify().unwrap();
}
#[test]
fn existing_old_collection_charge_is_reserved_once_and_own_publication_not_double_counted(){
    let (f,mut s,selection)=setup();let archives=archive(&f);let bytes=b"preexisting bounded original";
    let binding=archives.bind_protected_publication_v2(lab_artifacts::ProtectedPublicationPoolV2::OldCollection,
        &hash(b"explicit inert predecessor binding"),l(2*bytes.len() as u64,2)).unwrap();
    archives.put_bound_v2(bytes,&binding).unwrap();let baseline=archives.partitioned_publication_status().unwrap().old_collection_charged;
    s.reserve_reconciliation_observation("reserve-one",&selection).unwrap();
    assert_eq!(allocation(&s,&selection.observation_id)["document"]["baseline_charged"],serde_json::to_value(baseline).unwrap());
    s.record_reconciliation_observation("record-one",&selection.observation_id).unwrap();
    let second=Selection {observation_id:"second".into(),..selection};s.reserve_reconciliation_observation("reserve-second",&second).unwrap();
    assert_eq!(allocation(&s,"second")["document"]["baseline_charged"],serde_json::to_value(baseline).unwrap());
    let guard=s.canonical_storage_status().unwrap().legacy_private.stable_identity_sha256;
    let usage=s.entity(&format!("reconciliation_observation_usage:{guard}")).unwrap().unwrap();
    assert_eq!(usage.data["reserved"],serde_json::to_value(l(2*286720,16)).unwrap());
    assert_eq!(usage.data["baseline_charged"],serde_json::to_value(baseline).unwrap());s.verify().unwrap();
}
#[test]
fn partial_known_publication_recovers_same_objects_and_corruption_cannot_be_promoted(){
    let (f,mut s,selection)=setup();s.reserve_reconciliation_observation("reserve",&selection).unwrap();
    let a=allocation(&s,&selection.observation_id);let d=a["document"].clone();
    let raw=encoded(&json!(["finite_observation_publication_v1",d]));
    let max:PublicationLimits=serde_json::from_value(a["document"]["maximum"].clone()).unwrap();
    let archives=archive(&f);let bound=archives.bind_protected_publication_v2(lab_artifacts::ProtectedPublicationPoolV2::OldCollection,&hash(&raw),max).unwrap();
    let report=encoded(&a["document"]["report"]);archives.put_bound_v2(&report,&bound).unwrap();
    let partial=archives.partitioned_publication_status().unwrap();drop(s);
    let mut s=Store::open(&f.path,"generation").unwrap();s.record_reconciliation_observation("record",&selection.observation_id).unwrap();
    let completed=archives.partitioned_publication_status().unwrap();assert_eq!(completed.old_collection_charged.maximum_files,6);
    assert_eq!(partial.old_collection_charged.maximum_files,2);
    let before=s.info().unwrap();fs::write(f.archive(&hash(&report)),b"corrupt-result").unwrap();
    assert!(s.record_reconciliation_observation("record",&selection.observation_id).is_err());assert_eq!(s.info().unwrap(),before);
    assert!(s.verify().is_err());
}
#[test]
fn changed_or_missing_guard_refuses_fresh_record_without_erasing_prior_allocation(){
    let (f,mut s,selection)=setup();s.reserve_reconciliation_observation("reserve",&selection).unwrap();
    let before=s.info().unwrap();let old=retained(&s);let root=PathBuf::from(format!("{}.artifacts",f.path.display()));
    // A missing public guard cannot silently degrade to a legacy publisher.
    fs::remove_file(root.join(".sagrada-publication-allowance-v2")).unwrap();
    assert!(s.record_reconciliation_observation("record",&selection.observation_id).is_err());
    assert_eq!(s.info().unwrap(),before);assert_eq!(retained(&s),old);
}

// Explicit two-binary qualification only. These ignored tests never run as part
// of the normal suite, accept no source bytes or production capability, and
// leave only generated fixture data beneath a caller-selected disposable root.
const REPLAY_PROBE_ROOT: &str = "SAGRADA_OBSERVATION_REPLAY_PROBE_ROOT";
const REPLAY_PROBE_PROFILE: &str = "generated_two_binary_observation_replay_v1";
const REPLAY_PROBE_OBSERVATION: &str = "two-binary-observation";
const REPLAY_PROBE_RESERVE: &str = "two-binary-reserve";
const REPLAY_PROBE_RECORD: &str = "two-binary-record";

fn replay_probe_root()->PathBuf {
    let path=PathBuf::from(std::env::var_os(REPLAY_PROBE_ROOT)
        .expect("ignored probe requires an explicit disposable output root"));
    assert!(path.is_absolute(),"probe root must be absolute");
    assert_eq!(fs::canonicalize(&path).unwrap(),path,"probe root must already exist and be resolved");
    assert!(fs::symlink_metadata(&path).unwrap().is_dir());
    path
}
fn replay_probe_write(root:&std::path::Path,name:&str,value:&Value){
    use std::{io::Write,os::unix::fs::OpenOptionsExt};
    let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(root.join(name)).unwrap();
    file.write_all(&encoded(value)).unwrap();file.sync_all().unwrap();
    fs::File::open(root).unwrap().sync_all().unwrap();
}
fn replay_probe_current_sources()->Value {
    json!({"producer_sha256":hash(include_bytes!("../../src/reconciliation_observation.rs")),
        "instrument_sha256":hash(include_bytes!("../../src/handoff.rs"))})
}
fn replay_probe_sources(archives:&ArchiveStore,a:&Value,changed:bool){
    let d=&a["document"];
    for (field,size,current) in [
        ("producer_release_sha256","producer_source_bytes",include_bytes!("../../src/reconciliation_observation.rs").as_slice()),
        ("instrument_release_sha256","instrument_source_bytes",include_bytes!("../../src/handoff.rs").as_slice()),
    ] {
        let sha=d["plan"][field].as_str().unwrap();
        let original=archives.read(sha).unwrap();
        assert_eq!(hash(&original),sha);
        assert_eq!(original.len() as u64,d[size].as_u64().unwrap());
        if changed {
            assert_ne!(hash(current),sha,"second binary must contain changed {field}");
            assert_ne!(original.as_slice(),current,"retained source must differ from current compiled bytes");
        } else {
            assert_eq!(original.as_slice(),current);
        }
    }
}
fn replay_probe_state(s:&Store)->Value {
    json!({"info":s.info().unwrap(),"allocation":allocation(s,REPLAY_PROBE_OBSERVATION),
        "record":s.entity(&format!("reconciliation_observation_record:{REPLAY_PROBE_OBSERVATION}")).unwrap().unwrap(),
        "original_holds_and_capacity":retained(s),"publication_status":s.canonical_storage_status().unwrap()})
}

#[test]
#[ignore = "explicit offline two-binary fixture probe; requires an empty disposable SAGRADA_OBSERVATION_REPLAY_PROBE_ROOT"]
fn two_binary_replay_probe_create(){
    let root=replay_probe_root();
    assert!(fs::read_dir(&root).unwrap().next().is_none(),"creation refuses every nonempty root");
    let mut f=Fixture::new();
    // Reuse the real inert handoff fixture; create all retained Store objects
    // at their final path so their pinned filesystem identities never move.
    f.path=root.join("target.sqlite3");
    let mut s=f.store();let opening=f.prepare(&s);s.execute_handoff(opening).unwrap();
    guards(&f,&mut s,1024*1024,64);
    let selected=selection(&s,REPLAY_PROBE_OBSERVATION);
    let originals=retained(&s);
    let reserve=s.reserve_reconciliation_observation(REPLAY_PROBE_RESERVE,&selected).unwrap();
    let record=s.record_reconciliation_observation(REPLAY_PROBE_RECORD,REPLAY_PROBE_OBSERVATION).unwrap();
    s.verify().unwrap();assert_eq!(retained(&s),originals);
    let a=allocation(&s,REPLAY_PROBE_OBSERVATION);
    replay_probe_sources(&archive(&f),&a,false);
    for field in ["producer_release_sha256","instrument_release_sha256"] {
        assert!(s.require_public_artifact(a["document"]["plan"][field].as_str().unwrap()).is_err());
    }
    let evidence=json!({"profile":REPLAY_PROBE_PROFILE,"phase":"create","generated_fixture_only":true,
        "database_file":"target.sqlite3","generation":"generation","selection":selected,
        "reserve_command_id":REPLAY_PROBE_RESERVE,"record_command_id":REPLAY_PROBE_RECORD,
        "reserve_receipt":reserve,"record_receipt":record,"state":replay_probe_state(&s),
        "compiled_sources":replay_probe_current_sources()});
    drop(s);
    replay_probe_write(&root,"create-evidence.json",&evidence);
}

#[test]
#[ignore = "explicit offline second-binary probe; producer and parser comment-only changes required"]
fn two_binary_replay_probe_verify(){
    use std::io::Read;
    let root=replay_probe_root();
    let mut raw=Vec::new();fs::File::open(root.join("create-evidence.json")).unwrap()
        .take(1024*1024+1).read_to_end(&mut raw).unwrap();
    assert!(raw.len()<=1024*1024);
    let evidence=lab_core::decode_record_json(&raw).unwrap();
    assert_eq!(evidence["profile"],REPLAY_PROBE_PROFILE);assert_eq!(evidence["phase"],"create");
    assert_eq!(evidence["generated_fixture_only"],true);assert_eq!(evidence["database_file"],"target.sqlite3");
    assert_eq!(evidence["generation"],"generation");
    assert_eq!(evidence["reserve_command_id"],REPLAY_PROBE_RESERVE);
    assert_eq!(evidence["record_command_id"],REPLAY_PROBE_RECORD);
    let selected:Selection=serde_json::from_value(evidence["selection"].clone()).unwrap();
    assert_eq!(selected.observation_id,REPLAY_PROBE_OBSERVATION);
    let current=replay_probe_current_sources();
    for key in ["producer_sha256","instrument_sha256"] {
        assert_ne!(current[key],evidence["compiled_sources"][key],"both sources must differ across binaries");
    }
    // Opening and explicit verification both traverse the actual historical
    // event replay/observation validator; a receipt lookup alone is insufficient.
    let mut s=Store::open(&root.join("target.sqlite3"),"generation").unwrap();
    s.verify().unwrap();assert_eq!(replay_probe_state(&s),evidence["state"]);
    let archives=ArchiveStore::open(&root.join("target.sqlite3.legacy-private")).unwrap();
    let a=allocation(&s,REPLAY_PROBE_OBSERVATION);replay_probe_sources(&archives,&a,true);
    assert_eq!(a,evidence["state"]["allocation"]);
    let reserve=s.reserve_reconciliation_observation(REPLAY_PROBE_RESERVE,&selected).unwrap();
    let record=s.record_reconciliation_observation(REPLAY_PROBE_RECORD,REPLAY_PROBE_OBSERVATION).unwrap();
    assert_eq!(serde_json::to_value(&reserve).unwrap(),evidence["reserve_receipt"]);
    assert_eq!(serde_json::to_value(&record).unwrap(),evidence["record_receipt"]);
    s.verify().unwrap();assert_eq!(replay_probe_state(&s),evidence["state"]);
    let result=json!({"profile":REPLAY_PROBE_PROFILE,"phase":"verify","generated_fixture_only":true,
        "original_compiled_sources":evidence["compiled_sources"],"current_compiled_sources":current,
        "retained_complete_sources_verified":true,"historical_store_replay_verified":true,
        "reserve_receipt":reserve,"record_receipt":record,"state":replay_probe_state(&s)});
    drop(s);
    replay_probe_write(&root,"replay-evidence.json",&result);
}
