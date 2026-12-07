//! Safe historical projection of the successor collector's installed window.
//! File custody and computed ages do not verify retained source semantics or
//! grant permission. Private originals have hashes and lengths, never bodies.
use lab_core::LabError;
use serde::{Deserialize,Serialize};
use std::collections::{BTreeMap,BTreeSet};

const BACKUPS:[&str;4]=["automatic_instance_snapshots","automatic_volume_snapshots","guest_backup_upload","external_manual_backup_upload"];
const REMAINING:[&str;3]=["authenticated_current_writer_backup_acquisition","complete_resource_and_worker_service_join","Rust_consumption_and_authority_checks"];
fn need(ok:bool)->Result<(),LabError>{if ok {Ok(())}else{Err(LabError::Invalid("operating window inspection projection differs".into()))}}
fn uuid(s:&str)->bool{s.len()==36&&s.bytes().enumerate().all(|(i,b)|if [8,13,18,23].contains(&i){b==b'-'}else{b.is_ascii_digit()||(b'a'..=b'f').contains(&b)})}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {pub generation:String,pub boot_id:String,pub geometry_sha256:String,
    pub installed_daemon_sha256:String,pub worker_release_sha256:String,pub worker_image_id:String}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {sha256:String,bytes:u64}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Starts {valid_from_unix_seconds:u64,valid_until_unix_seconds:u64,maximum_new_worker_starts:u32}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Administration {source:Reference,exclusive_administrator:bool,no_unlisted_dispatch:bool,
    no_configuration_changes:bool,preserve_historical_objects:bool,declared_scope_complete:bool}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Writer {writer_id:String,disposition:String,maximum_growth_bytes:u64,maximum_growth_inodes:u64,sources:Vec<Reference>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {category:String,disposition:String,sources:Vec<Reference>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Retained {observation_id:String,source_kind:String,observed_at_unix_seconds:u64,maximum_age_seconds:u64,
    declared_coverage:Vec<String>,source:Reference,computed_age_seconds:i64,time_status:String,
    source_semantics_verified:bool,current_acquisition:bool}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Collection {owner_id:String,retain_after_start_expiry:bool,preserve_obligation_identities:bool,
    automatic_cleanup:bool,source:Reference}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateOriginal {sha256:String,bytes:u64,custody:String,source_semantics_verified:bool}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inspection {
    schema_version:u32,profile:String,window_id:String,pub binding:Binding,
    pub window_status:String,pub observed_at_unix_seconds:u64,actual_boot_id:String,starts:Starts,
    administrator_commitments:Administration,writer_dispositions:Vec<Writer>,backup_dispositions:Vec<Backup>,
    retained_observation_references:Vec<Retained>,collection_handoff:Collection,pub unknown_scope:Vec<String>,
    dispatch_authority:bool,financial_authority:bool,collection_authority:bool,physical_capacity_reserved:bool,
    operationally_qualified:bool,new_start_count_enforced_here:bool,old_obligations_changed:bool,
    remaining_qualification:Vec<String>,pub manifest_sha256:String,manifest_bytes:u64,
    private_originals:Vec<PrivateOriginal>,private_original_bodies_disclosed:bool,
}
impl Inspection {
    /// Read-only scalar projection. Neither this binding nor this accessor
    /// authenticates current permission, source semantics or freshness.
    pub(super) fn selected_start_binding(&self) -> lab_core::existing_host::operating_window::Binding {
        lab_core::existing_host::operating_window::Binding {
            schema_version:1,profile:lab_core::existing_host::operating_window::PROFILE.into(),
            generation:self.binding.generation.clone(),window_id:self.window_id.clone(),
            manifest_sha256:self.manifest_sha256.clone(),
            maximum_new_worker_starts:self.starts.maximum_new_worker_starts,
            valid_from_unix_seconds:self.starts.valid_from_unix_seconds,
            valid_until_unix_seconds:self.starts.valid_until_unix_seconds,
        }
    }
}
fn reference(r:&Reference,refs:&mut BTreeMap<String,u64>)->Result<(),LabError>{
    lab_core::validate_digest(&r.sha256)?;need((1..=32768).contains(&r.bytes))?;
    need(refs.insert(r.sha256.clone(),r.bytes).is_none_or(|size|size==r.bytes))?;
    need(refs.len()<=16&&refs.values().sum::<u64>()<=131072)
}
fn references(values:&[Reference],refs:&mut BTreeMap<String,u64>)->Result<BTreeSet<String>,LabError>{
    need(values.len()<=16)?;let mut seen=BTreeSet::new();
    for r in values {reference(r,refs)?;need(seen.insert(r.sha256.clone()))?;}Ok(seen)
}
/// Pure strict decode. This returns no FreshObservation, live guard, or proof.
pub(super) fn inspect(raw:&[u8],generation:&str,actual_boot:&str)->Result<Inspection,LabError>{
    need(!raw.is_empty()&&raw.len()<=32768)?;
    let value=lab_core::decode_record_json(raw)?;
    let s:Inspection=serde_json::from_value(value).map_err(crate::storage)?;
    need(lab_core::canonical_record_bytes(&serde_json::to_value(&s).map_err(crate::storage)?)?==raw
        &&s.schema_version==1&&s.profile=="installed_operating_window_inspection_v1"
        &&s.binding.generation==generation&&s.actual_boot_id==actual_boot&&uuid(actual_boot)&&uuid(&s.binding.boot_id)
        &&s.observed_at_unix_seconds>0&&s.observed_at_unix_seconds<=i64::MAX as u64
        &&!s.dispatch_authority&&!s.financial_authority&&!s.collection_authority&&!s.physical_capacity_reserved
        &&!s.operationally_qualified&&!s.new_start_count_enforced_here&&!s.old_obligations_changed
        &&!s.private_original_bodies_disclosed&&s.remaining_qualification==REMAINING
        &&(1..=16384).contains(&s.manifest_bytes))?;
    lab_core::validate_id(&s.window_id)?;lab_core::validate_id(generation)?;
    for d in [&s.manifest_sha256,&s.binding.geometry_sha256,&s.binding.installed_daemon_sha256,&s.binding.worker_release_sha256] {
        lab_core::validate_digest(d)?;
    }
    lab_core::validate_digest(s.binding.worker_image_id.strip_prefix("sha256:").ok_or_else(||LabError::Invalid("window worker image differs".into()))?)?;
    let starts=&s.starts;
    need(starts.valid_from_unix_seconds>0&&starts.valid_until_unix_seconds<=i64::MAX as u64
        &&starts.valid_until_unix_seconds.checked_sub(starts.valid_from_unix_seconds).is_some_and(|n|(1..=86400).contains(&n))
        &&(1..=16).contains(&starts.maximum_new_worker_starts))?;
    let status=if actual_boot!=s.binding.boot_id {"boot_mismatch"}else if s.observed_at_unix_seconds<starts.valid_from_unix_seconds {"not_started"}
        else if s.observed_at_unix_seconds>=starts.valid_until_unix_seconds {"expired"}else{"current"};
    need(s.window_status==status)?;
    let admin=&s.administrator_commitments;
    need(admin.exclusive_administrator&&admin.no_unlisted_dispatch&&admin.no_configuration_changes&&admin.preserve_historical_objects)?;
    let mut refs=BTreeMap::new();reference(&admin.source,&mut refs)?;
    let mut unknown=Vec::new();let mut ids=BTreeSet::new();
    need(!s.writer_dispositions.is_empty()&&s.writer_dispositions.len()<=32)?;
    for w in &s.writer_dispositions {
        lab_core::validate_id(&w.writer_id)?;need(ids.insert(&w.writer_id))?;
        let selected=references(&w.sources,&mut refs)?;
        need(w.maximum_growth_bytes<=i64::MAX as u64&&w.maximum_growth_inodes<=i64::MAX as u64)?;
        match w.disposition.as_str() {
            "bounded_by_selected_source"=>need(!selected.is_empty()&&w.maximum_growth_bytes>0&&w.maximum_growth_inodes>0)?,
            "excluded_by_commitment"=>need(w.maximum_growth_bytes==0&&w.maximum_growth_inodes==0&&selected.contains(&admin.source.sha256))?,
            "unknown"=>{need(w.maximum_growth_bytes==0&&w.maximum_growth_inodes==0)?;unknown.push(format!("writer:{}",w.writer_id));},
            _=>need(false)?,
        }
    }
    need(s.backup_dispositions.len()==4)?;
    for (b,category) in s.backup_dispositions.iter().zip(BACKUPS) {
        need(b.category==category)?;let selected=references(&b.sources,&mut refs)?;
        match b.disposition.as_str() {"excluded_by_commitment"=>need(selected.contains(&admin.source.sha256))?,
            "unknown"=>unknown.push(format!("backup:{}",b.category)),_=>need(false)?,}
    }
    if !admin.declared_scope_complete {unknown.push("administrator_declared_scope_incomplete".into());}
    need(unknown==s.unknown_scope&&s.retained_observation_references.len()<=16)?;
    let mut ids=BTreeSet::new();
    for o in &s.retained_observation_references {
        lab_core::validate_id(&o.observation_id)?;need(ids.insert(&o.observation_id))?;
        need(["lightsail_instance_metadata","lightsail_disk_metadata","systemd_inventory","cron_inventory","backup_configuration",
            "upload_configuration","writer_inventory","retention_configuration"].contains(&o.source_kind.as_str())
            &&o.observed_at_unix_seconds>0&&o.observed_at_unix_seconds<=i64::MAX as u64
            &&(1..=86400).contains(&o.maximum_age_seconds)&&!o.source_semantics_verified&&!o.current_acquisition
            &&!o.declared_coverage.is_empty()&&o.declared_coverage.len()<=7)?;
        let mut coverage=BTreeSet::new();for c in &o.declared_coverage {
            need((BACKUPS.contains(&c.as_str())||["competing_writers","worker_service","retention_handoff"].contains(&c.as_str()))&&coverage.insert(c))?;
        }
        let age=s.observed_at_unix_seconds as i64-o.observed_at_unix_seconds as i64;
        let status=if age<0 {"future"}else if age as u64>o.maximum_age_seconds {"stale"}else{"within_selected_age"};
        need(o.computed_age_seconds==age&&o.time_status==status)?;reference(&o.source,&mut refs)?;
    }
    let c=&s.collection_handoff;lab_core::validate_id(&c.owner_id)?;
    need(c.retain_after_start_expiry&&c.preserve_obligation_identities&&!c.automatic_cleanup)?;reference(&c.source,&mut refs)?;
    need(s.private_originals.len()==refs.len())?;
    for (o,(sha,bytes)) in s.private_originals.iter().zip(refs) {
        need(o.sha256==sha&&o.bytes==bytes&&o.custody=="root_owned_readonly_single_link"&&!o.source_semantics_verified)?;
    }
    Ok(s)
}
pub(crate) fn validate(raw:&[u8],generation:&str,boot:&str)->Result<(),LabError>{inspect(raw,generation,boot).map(|_|())}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{json,Value};
    pub(crate) fn fixture(generation:&str,boot:&str,geometry:&str,image:&str,now:u64)->Value {
        let source=json!({"sha256":"1".repeat(64),"bytes":12});
        let backups:Vec<_>=BACKUPS.iter().map(|c|json!({"category":c,"disposition":"unknown","sources":[]})).collect();
        let mut unknown=vec!["writer:other".to_owned()];unknown.extend(BACKUPS.map(|c|format!("backup:{c}")));
        unknown.push("administrator_declared_scope_incomplete".into());
        let age=now as i64-120;
        json!({"schema_version":1,"profile":"installed_operating_window_inspection_v1","window_id":"generated-window",
            "binding":{"generation":generation,"boot_id":boot,"geometry_sha256":geometry,"installed_daemon_sha256":image,
                "worker_release_sha256":"3".repeat(64),"worker_image_id":format!("sha256:{}","4".repeat(64))},
            "window_status":if now<100 {"not_started"}else if now>=200 {"expired"}else{"current"},
            "observed_at_unix_seconds":now,"actual_boot_id":boot,
            "starts":{"valid_from_unix_seconds":100,"valid_until_unix_seconds":200,"maximum_new_worker_starts":1},
            "administrator_commitments":{"source":source,"exclusive_administrator":true,"no_unlisted_dispatch":true,
                "no_configuration_changes":true,"preserve_historical_objects":true,"declared_scope_complete":false},
            "writer_dispositions":[{"writer_id":"other","disposition":"unknown","maximum_growth_bytes":0,"maximum_growth_inodes":0,"sources":[]}],
            "backup_dispositions":backups,"retained_observation_references":[{"observation_id":"retained","source_kind":"lightsail_disk_metadata",
                "observed_at_unix_seconds":120,"maximum_age_seconds":20,"declared_coverage":["automatic_volume_snapshots"],"source":source,
                "computed_age_seconds":age,"time_status":if age<0 {"future"}else if age>20 {"stale"}else{"within_selected_age"},
                "source_semantics_verified":false,"current_acquisition":false}],
            "collection_handoff":{"owner_id":"generated-owner","retain_after_start_expiry":true,"preserve_obligation_identities":true,
                "automatic_cleanup":false,"source":source},"unknown_scope":unknown,"dispatch_authority":false,"financial_authority":false,
            "collection_authority":false,"physical_capacity_reserved":false,"operationally_qualified":false,"new_start_count_enforced_here":false,
            "old_obligations_changed":false,"remaining_qualification":REMAINING,"manifest_sha256":"5".repeat(64),"manifest_bytes":1024,
            "private_originals":[{"sha256":"1".repeat(64),"bytes":12,"custody":"root_owned_readonly_single_link","source_semantics_verified":false}],
            "private_original_bodies_disclosed":false})
    }
    fn raw(v:&Value)->Vec<u8>{lab_core::canonical_record_bytes(v).unwrap()}
    const BOOT:&str="10000000-0000-4000-8000-000000000001";
    #[test]
    fn expiry_unknown_scope_and_old_observation_age_stay_truthful() {
        for now in [99,100,119,120,141,199,200] {
            let value=fixture("generated",BOOT,&"2".repeat(64),&"3".repeat(64),now);
            let parsed=inspect(&raw(&value),"generated",BOOT).unwrap();
            assert!(!parsed.operationally_qualified&&!parsed.collection_authority);
            assert!(!parsed.unknown_scope.is_empty());
            assert!(!parsed.retained_observation_references[0].current_acquisition);
        }
    }
    #[test]
    fn private_bodies_authority_claims_false_ages_and_missing_scope_refuse() {
        let value=fixture("generated",BOOT,&"2".repeat(64),&"3".repeat(64),150);
        for pointer in ["/dispatch_authority","/financial_authority","/collection_authority","/physical_capacity_reserved",
            "/operationally_qualified","/new_start_count_enforced_here","/old_obligations_changed","/private_original_bodies_disclosed",
            "/retained_observation_references/0/source_semantics_verified","/retained_observation_references/0/current_acquisition"] {
            let mut bad=value.clone();*bad.pointer_mut(pointer).unwrap()=json!(true);
            assert!(validate(&raw(&bad),"generated",BOOT).is_err(),"{pointer}");
        }
        for pointer in ["/private_originals/0/body_base64","/administrator_commitments/source/body_base64"] {
            let mut bad=value.clone();let (parent,field)=pointer.rsplit_once('/').unwrap();
            bad.pointer_mut(parent).unwrap()[field]=json!("PRIVATE");assert!(validate(&raw(&bad),"generated",BOOT).is_err());
        }
        let mut bad=value.clone();bad["retained_observation_references"][0]["computed_age_seconds"]=json!(0);
        assert!(validate(&raw(&bad),"generated",BOOT).is_err());
        let mut bad=value.clone();bad["unknown_scope"]=json!([]);assert!(validate(&raw(&bad),"generated",BOOT).is_err());
        let mut bad=value;bad["collection_handoff"]["automatic_cleanup"]=json!(true);assert!(validate(&raw(&bad),"generated",BOOT).is_err());
    }
}
