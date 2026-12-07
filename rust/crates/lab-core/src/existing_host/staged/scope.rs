//! Independent finite-scope declaration replay. No IO or approval discovery.
use crate::{canonical_record_bytes, decode_record_json, validate_digest, validate_id, LabError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
const BACKUPS: [&str; 4] = [
    "automatic_instance_snapshots",
    "automatic_volume_snapshots",
    "guest_backup_upload",
    "external_manual_backup_upload",
];
const COMMITMENTS: [&str; 8] = [
    "no_unrelated_imports",
    "no_unrelated_builds",
    "no_unrelated_pulls",
    "no_unrelated_launches",
    "no_maintenance",
    "preserve_history",
    "no_blind_resend",
    "no_backup_changes",
];
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceReference {
    pub sha256: String,
    pub bytes: u64,
}
impl SourceReference {
    pub fn validate(&self) -> Result<(), LabError> {
        validate_digest(&self.sha256)?;
        need((1..=32768).contains(&self.bytes))
    }
}
/// Declaration consistency only; cannot be converted to a dispatch permit.
pub struct VerifiedDeclarations {
    report: Value,
}
impl VerifiedDeclarations {
    pub fn report(&self) -> &Value {
        &self.report
    }
}
fn bad() -> LabError {
    LabError::Invalid("finite supervised declaration differs".into())
}
fn need(v: bool) -> Result<(), LabError> {
    if v {
        Ok(())
    } else {
        Err(bad())
    }
}
fn keys(v: &Value, expected: &[&str]) -> Result<(), LabError> {
    let m = v.as_object().ok_or_else(bad)?;
    need(m.len() == expected.len() && expected.iter().all(|k| m.contains_key(*k)))
}
fn text(v: &Value) -> Result<&str, LabError> {
    v.as_str().ok_or_else(bad)
}
fn number(v: &Value) -> Result<u64, LabError> {
    let n = v.as_u64().ok_or_else(bad)?;
    need(n <= i64::MAX as u64)?;
    Ok(n)
}
fn id(v: &Value) -> Result<(), LabError> {
    validate_id(text(v)?)
}
fn source(v: &Value) -> Result<SourceReference, LabError> {
    let p: SourceReference = serde_json::from_value(v.clone()).map_err(|_| bad())?;
    p.validate()?;
    Ok(p)
}
fn decode(raw: &[u8]) -> Result<Value, LabError> {
    need(!raw.is_empty() && raw.len() <= 32768)?;
    let v = decode_record_json(raw)?;
    need(canonical_record_bytes(&v)? == raw)?;
    Ok(v)
}
fn header(v: &Value, m: &Value) -> Result<(), LabError> {
    id(&v["host_id"])?;
    id(&v["window_id"])?;
    let b = &v["binding"];
    keys(
        b,
        &[
            "generation",
            "boot_id",
            "geometry_sha256",
            "installed_daemon_sha256",
            "worker_release_sha256",
            "worker_image_id",
        ],
    )?;
    id(&b["generation"])?;
    let boot = text(&b["boot_id"])?;
    need(
        boot.len() == 36
            && boot.bytes().enumerate().all(|(i, c)| {
                if [8, 13, 18, 23].contains(&i) {
                    c == b'-'
                } else {
                    c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
                }
            }),
    )?;
    for k in [
        "geometry_sha256",
        "installed_daemon_sha256",
        "worker_release_sha256",
    ] {
        validate_digest(text(&b[k])?)?;
    }
    validate_digest(
        text(&b["worker_image_id"])?
            .strip_prefix("sha256:")
            .ok_or_else(bad)?,
    )?;
    let s = &v["starts"];
    keys(
        s,
        &[
            "valid_from_unix_seconds",
            "valid_until_unix_seconds",
            "maximum_new_worker_starts",
        ],
    )?;
    let a = number(&s["valid_from_unix_seconds"])?;
    let z = number(&s["valid_until_unix_seconds"])?;
    need(
        a > 0
            && z.checked_sub(a).is_some_and(|d| d > 0 && d <= 86400)
            && (1..=16).contains(&number(&s["maximum_new_worker_starts"])?),
    )?;
    need(
        v["window_id"] == m["window_id"]
            && v["binding"] == m["binding"]
            && v["starts"] == m["starts"],
    )
}
fn evidence(v: &Value, held: &BTreeMap<String, u64>) -> Result<SourceReference, LabError> {
    let p = source(v)?;
    need(held.get(&p.sha256) == Some(&p.bytes))?;
    Ok(p)
}
fn disposition(
    row: &Value,
    kind: &str,
    authority: &SourceReference,
    held: &BTreeMap<String, u64>,
) -> Result<Value, LabError> {
    keys(
        row,
        &[
            "id",
            "disposition",
            "maximum_growth_bytes",
            "maximum_growth_inodes",
            "sources",
        ],
    )?;
    id(&row["id"])?;
    let bytes = number(&row["maximum_growth_bytes"])?;
    let inodes = number(&row["maximum_growth_inodes"])?;
    let refs = row["sources"].as_array().ok_or_else(bad)?;
    need((1..=16).contains(&refs.len()))?;
    let mut seen = BTreeSet::new();
    for r in refs {
        need(seen.insert(evidence(r, held)?.sha256))?;
    }
    let d = text(&row["disposition"])?;
    need(
        [
            "bounded_enabled",
            "excluded_director_actions",
            "excluded_selected_setting",
            "unknown",
        ]
        .contains(&d),
    )?;
    if d == "bounded_enabled" {
        need(bytes > 0 && inodes > 0)?;
    } else {
        need(bytes == 0 && inodes == 0)?;
    }
    if d == "excluded_director_actions" {
        need(
            row["id"]
                == if kind == "writer" {
                    "director_unrelated_actions"
                } else {
                    "external_manual_backup_upload"
                }
                && seen.contains(&authority.sha256),
        )?;
    }
    Ok(
        json!({"id":row["id"],"disposition":d,"maximum_growth_bytes":bytes,"maximum_growth_inodes":inodes,"source_references":refs,"measurement_verified_here":false}),
    )
}
pub fn verify_declarations(
    scope_body: &[u8],
    authority_body: &[u8],
    manifest: &Value,
    selected_authority: &SourceReference,
    held_references: &BTreeMap<String, u64>,
    observed_at: u64,
) -> Result<VerifiedDeclarations, LabError> {
    let s = decode(scope_body)?;
    let a = decode(authority_body)?;
    keys(
        &s,
        &[
            "schema_version",
            "profile",
            "host_id",
            "window_id",
            "binding",
            "starts",
            "director_id",
            "commitments",
            "owner_authority",
            "writers",
            "backups",
            "retention",
        ],
    )?;
    need(s["schema_version"] == 1 && s["profile"] == "finite_supervised_scope_commitment_v1")?;
    header(&s, manifest)?;
    id(&s["director_id"])?;
    keys(&s["commitments"], &COMMITMENTS)?;
    need(
        s["commitments"]
            .as_object()
            .unwrap()
            .values()
            .all(|v| v == true),
    )?;
    selected_authority.validate()?;
    need(
        authority_body.len() as u64 == selected_authority.bytes
            && format!("{:x}", Sha256::digest(authority_body)) == selected_authority.sha256
            && source(&s["owner_authority"])? == *selected_authority,
    )?;
    keys(
        &a,
        &[
            "schema_version",
            "profile",
            "host_id",
            "window_id",
            "binding",
            "starts",
            "owner_id",
            "decision_id",
            "decision_reference",
            "permitted_scope",
            "exclusive_administrator_assumption",
        ],
    )?;
    need(a["schema_version"] == 1 && a["profile"] == "owner_execution_window_authority_v1")?;
    header(&a, manifest)?;
    need(a["host_id"] == s["host_id"])?;
    id(&a["owner_id"])?;
    id(&a["decision_id"])?;
    need(
        a["permitted_scope"] == "supervised_execution_window"
            && a["exclusive_administrator_assumption"] == true,
    )?;
    evidence(&a["decision_reference"], held_references)?;
    evidence(
        &serde_json::to_value(selected_authority).map_err(|_| bad())?,
        held_references,
    )?;
    need(
        observed_at > 0
            && observed_at <= i64::MAX as u64
            && number(&s["starts"]["valid_from_unix_seconds"])? <= observed_at
            && observed_at < number(&s["starts"]["valid_until_unix_seconds"])?,
    )?;
    let wr = s["writers"].as_array().ok_or_else(bad)?;
    let br = s["backups"].as_array().ok_or_else(bad)?;
    need((1..=32).contains(&wr.len()) && br.len() == 4)?;
    let writers: Vec<_> = wr
        .iter()
        .map(|r| disposition(r, "writer", selected_authority, held_references))
        .collect::<Result<_, _>>()?;
    let backups: Vec<_> = br
        .iter()
        .map(|r| disposition(r, "backup", selected_authority, held_references))
        .collect::<Result<_, _>>()?;
    let writer_ids: BTreeSet<_> = writers
        .iter()
        .map(|r| text(&r["id"]))
        .collect::<Result<_, _>>()?;
    need(writer_ids.len() == writers.len())?;
    let selected_ids: BTreeSet<_> = manifest["writers"]
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|r| text(&r["writer_id"]))
        .collect::<Result<_, _>>()?;
    need(writer_ids == selected_ids)?;
    need(backups.iter().zip(BACKUPS).all(|(r, k)| r["id"] == k))?;
    let retention = &s["retention"];
    keys(
        retention,
        &[
            "owner_id",
            "source",
            "retain_after_expiry",
            "preserve_obligations",
            "automatic_cleanup",
            "collection_remains_available",
        ],
    )?;
    id(&retention["owner_id"])?;
    evidence(&retention["source"], held_references)?;
    need(
        retention["owner_id"] == manifest["collection"]["owner_id"]
            && retention["retain_after_expiry"] == true
            && retention["preserve_obligations"] == true
            && retention["automatic_cleanup"] == false
            && retention["collection_remains_available"] == true,
    )?;
    let unknown: Vec<_> = writers
        .iter()
        .chain(&backups)
        .filter(|r| r["disposition"] == "unknown")
        .map(|r| r["id"].clone())
        .collect();
    Ok(VerifiedDeclarations {
        report: json!({"schema_version":1,"profile":"finite_supervised_scope_source_check_v1","scope_sha256":format!("{:x}",Sha256::digest(scope_body)),"scope_bytes":scope_body.len(),"authority_reference":selected_authority,"decision_reference":a["decision_reference"],"window_id":s["window_id"],"binding":s["binding"],"host_id":s["host_id"],"starts":s["starts"],"director_commitments_verified":true,"selected_authority_declaration_matches":true,"writer_dispositions":writers,"backup_dispositions":backups,"retention_owner_id":retention["owner_id"],"retention_reference":retention["source"],"unknown_dispositions":unknown,"declared_scope_complete":unknown.is_empty(),"source_semantics_verified":true,"observed_facts_verified_here":false,"physical_capacity_reserved":false,"dispatch_authority":false,"private_bodies_disclosed":false}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn staged_scope_generated_python_report_matches() {
        let v = decode_record_json(include_bytes!("scope_fixture.json")).unwrap();
        let p = serde_json::from_value(v["selected_authority"].clone()).unwrap();
        let held = serde_json::from_value(v["held"].clone()).unwrap();
        let result = verify_declarations(
            &canonical_record_bytes(&v["scope"]).unwrap(),
            &canonical_record_bytes(&v["authority"]).unwrap(),
            &v["manifest"],
            &p,
            &held,
            130,
        )
        .unwrap();
        assert_eq!(result.report(), &v["report"]);
    }
    #[test]
    fn staged_scope_rejects_changed_authority_unknown_fields_and_expiry() {
        let v = decode_record_json(include_bytes!("scope_fixture.json")).unwrap();
        let p = serde_json::from_value(v["selected_authority"].clone()).unwrap();
        let held = serde_json::from_value(v["held"].clone()).unwrap();
        for (key, value) in [("host_id", json!("other")), ("unexpected", json!(true))] {
            let mut s = v["scope"].clone();
            s[key] = value;
            assert!(verify_declarations(
                &canonical_record_bytes(&s).unwrap(),
                &canonical_record_bytes(&v["authority"]).unwrap(),
                &v["manifest"],
                &p,
                &held,
                130
            )
            .is_err());
        }
        assert!(verify_declarations(
            &canonical_record_bytes(&v["scope"]).unwrap(),
            &canonical_record_bytes(&v["authority"]).unwrap(),
            &v["manifest"],
            &p,
            &held,
            100000
        )
        .is_err());
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeSelectionV1 {
    pub schema_version: u32,
    pub profile: String,
    pub mode: String,
    pub scope_reference: SourceReference,
    pub authority_reference: SourceReference,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="nonnull_reference")]
    pub engine_allowance_reference:Option<SourceReference>,
}
fn nonnull_reference<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<SourceReference>,D::Error>{SourceReference::deserialize(d).map(Some)}
impl ScopeSelectionV1 {
 pub fn validate(&self)->Result<(),LabError>{
  need(self.mode=="selected")?;
  match (self.schema_version,self.profile.as_str(),self.engine_allowance_reference.as_ref()) {
   (1,"fixed_supervised_scope_selection_v1",None)=>(),
   (2,"fixed_supervised_scope_selection_v2",Some(reference))=>reference.validate()?,
   _=>return Err(bad()),
  }
  self.scope_reference.validate()?;self.authority_reference.validate()
 }
}
/// Safe declaration projection, never an owned observation or authority token.
pub struct VerifiedSafeProjection {
    report: Value,
    inspection: Value,
    engine_allowance:Option<Value>,
}
impl VerifiedSafeProjection {
    pub fn engine_allowance(&self)->Option<&Value>{self.engine_allowance.as_ref()}
    pub fn report(&self) -> &Value {
        &self.report
    }
    pub fn inspection(&self) -> &Value {
        &self.inspection
    }
}
pub fn verify_safe_projection(
    wrapper: &Value,
    selection: &ScopeSelectionV1,
) -> Result<VerifiedSafeProjection, LabError> {
    selection.validate()?;
    if wrapper["schema_version"]==4 {return verify_engine_wrapper(wrapper,selection);}
    need(selection.schema_version==1)?;
    keys(
        wrapper,
        &[
            "schema_version",
            "profile",
            "inspection_v1",
            "finite_scope_source_check",
            "complete_declared_scope_verified",
            "operationally_qualified",
            "dispatch_authority",
            "private_original_bodies_disclosed",
        ],
    )?;
    need(
        wrapper["schema_version"] == 3
            && wrapper["profile"] == "installed_operating_window_private_semantics_v3",
    )?;
    for k in [
        "complete_declared_scope_verified",
        "operationally_qualified",
        "dispatch_authority",
        "private_original_bodies_disclosed",
    ] {
        need(wrapper[k] == false)?;
    }
    let c = &wrapper["finite_scope_source_check"];
    let i = &wrapper["inspection_v1"];
    keys(
        c,
        &[
            "schema_version",
            "profile",
            "scope_sha256",
            "scope_bytes",
            "authority_reference",
            "decision_reference",
            "window_id",
            "binding",
            "host_id",
            "starts",
            "director_commitments_verified",
            "selected_authority_declaration_matches",
            "writer_dispositions",
            "backup_dispositions",
            "retention_owner_id",
            "retention_reference",
            "unknown_dispositions",
            "declared_scope_complete",
            "source_semantics_verified",
            "observed_facts_verified_here",
            "physical_capacity_reserved",
            "dispatch_authority",
            "private_bodies_disclosed",
        ],
    )?;
    need(
        c["schema_version"] == 1
            && c["profile"] == "finite_supervised_scope_source_check_v1"
            && c["scope_sha256"] == selection.scope_reference.sha256
            && c["scope_bytes"] == selection.scope_reference.bytes
            && source(&c["authority_reference"])? == selection.authority_reference,
    )?;
    header(c, i)?;
    for k in [
        "director_commitments_verified",
        "selected_authority_declaration_matches",
        "source_semantics_verified",
    ] {
        need(c[k] == true)?;
    }
    for k in [
        "observed_facts_verified_here",
        "physical_capacity_reserved",
        "dispatch_authority",
        "private_bodies_disclosed",
    ] {
        need(c[k] == false)?;
    }
    let originals = i["private_originals"].as_array().ok_or_else(bad)?;
    need(originals.len() <= 16)?;
    let mut held = BTreeMap::new();
    for o in originals {
        let p = SourceReference {
            sha256: text(&o["sha256"])?.into(),
            bytes: number(&o["bytes"])?,
        };
        p.validate()?;
        need(held.insert(p.sha256, p.bytes).is_none())?;
    }
    for p in [&selection.scope_reference, &selection.authority_reference] {
        need(held.get(&p.sha256) == Some(&p.bytes))?;
    }
    evidence(&c["decision_reference"], &held)?;
    evidence(&c["retention_reference"], &held)?;
    id(&c["retention_owner_id"])?;
    need(c["retention_owner_id"] == i["collection_handoff"]["owner_id"])?;
    let mut unknown = Vec::new();
    for (name, kind) in [
        ("writer_dispositions", "writer"),
        ("backup_dispositions", "backup"),
    ] {
        let rows = c[name].as_array().ok_or_else(bad)?;
        need((1..=32).contains(&rows.len()))?;
        let mut ids = Vec::new();
        for row in rows {
            keys(
                row,
                &[
                    "id",
                    "disposition",
                    "maximum_growth_bytes",
                    "maximum_growth_inodes",
                    "source_references",
                    "measurement_verified_here",
                ],
            )?;
            need(row["measurement_verified_here"] == false)?;
            let input = json!({"id":row["id"],"disposition":row["disposition"],"maximum_growth_bytes":row["maximum_growth_bytes"],"maximum_growth_inodes":row["maximum_growth_inodes"],"sources":row["source_references"]});
            need(disposition(&input, kind, &selection.authority_reference, &held)? == *row)?;
            let id = text(&row["id"])?;
            need(!ids.contains(&id))?;
            ids.push(id);
            if row["disposition"] == "unknown" {
                unknown.push(json!(id));
            }
        }
        if kind == "backup" {
            need(ids == BACKUPS)?;
        } else {
            let expected: BTreeSet<_> = i["writer_dispositions"]
                .as_array()
                .ok_or_else(bad)?
                .iter()
                .map(|r| text(&r["writer_id"]))
                .collect::<Result<_, _>>()?;
            need(ids.into_iter().collect::<BTreeSet<_>>() == expected)?;
        }
    }
    need(
        c["unknown_dispositions"] == json!(unknown)
            && c["declared_scope_complete"] == unknown.is_empty(),
    )?;
    Ok(VerifiedSafeProjection {
        report: c.clone(),
        inspection: i.clone(),
        engine_allowance:None,
    })
}
#[cfg(test)]
mod safe_tests {
    use super::*;
    #[test]
    fn staged_scope_safe_projection_requires_protected_selection_and_false_authority() {
        let v = decode_record_json(include_bytes!("scope_fixture.json")).unwrap();
        let c = &v["report"];
        let selection = ScopeSelectionV1 {
            schema_version: 1,
            profile: "fixed_supervised_scope_selection_v1".into(),
            mode: "selected".into(),
            scope_reference: SourceReference {
                sha256: text(&c["scope_sha256"]).unwrap().into(),
                bytes: number(&c["scope_bytes"]).unwrap(),
            },
            authority_reference: serde_json::from_value(v["selected_authority"].clone()).unwrap(),
            engine_allowance_reference:None,
        };
        let mut refs: Vec<Value> = v["held"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(h, n)| json!({"sha256":h,"bytes":n}))
            .collect();
        refs.push(serde_json::to_value(&selection.scope_reference).unwrap());
        let i = json!({"window_id":v["manifest"]["window_id"],"binding":v["manifest"]["binding"],"starts":v["manifest"]["starts"],"private_originals":refs,"writer_dispositions":v["manifest"]["writers"],"collection_handoff":v["manifest"]["collection"]});
        let wrapper = json!({"schema_version":3,"profile":"installed_operating_window_private_semantics_v3","inspection_v1":i,"finite_scope_source_check":c,"complete_declared_scope_verified":false,"operationally_qualified":false,"dispatch_authority":false,"private_original_bodies_disclosed":false});
        verify_safe_projection(&wrapper, &selection).unwrap();
        let mut wrong = selection.clone();
        wrong.scope_reference.sha256 = "b".repeat(64);
        assert!(verify_safe_projection(&wrapper, &wrong).is_err());
        let mut wrong = wrapper.clone();
        wrong["dispatch_authority"] = json!(true);
        assert!(verify_safe_projection(&wrong, &selection).is_err());
        let mut wrong = wrapper;
        wrong["finite_scope_source_check"]["observed_facts_verified_here"] = json!(true);
        assert!(verify_safe_projection(&wrong, &selection).is_err());
    }
}
#[cfg(test)]
mod selection_version_tests {
 use super::*;
 #[test]
 fn staged_scope_selection_versions_are_explicit_and_old_bytes_omit_new_field(){
  let pin=json!({"sha256":"a".repeat(64),"bytes":1});
  let old=json!({"schema_version":1,"profile":"fixed_supervised_scope_selection_v1","mode":"selected","scope_reference":pin,"authority_reference":pin});
  let parsed:ScopeSelectionV1=serde_json::from_value(old.clone()).unwrap();parsed.validate().unwrap();assert_eq!(serde_json::to_value(parsed).unwrap(),old);
  let mut new=old.clone();new["schema_version"]=json!(2);new["profile"]=json!("fixed_supervised_scope_selection_v2");assert!(serde_json::from_value::<ScopeSelectionV1>(new.clone()).unwrap().validate().is_err());new["engine_allowance_reference"]=pin;serde_json::from_value::<ScopeSelectionV1>(new.clone()).unwrap().validate().unwrap();
  new["schema_version"]=json!(1);new["profile"]=json!("fixed_supervised_scope_selection_v1");assert!(serde_json::from_value::<ScopeSelectionV1>(new.clone()).unwrap().validate().is_err());new["engine_allowance_reference"]=Value::Null;assert!(serde_json::from_value::<ScopeSelectionV1>(new).is_err());
 }
}

fn verify_engine_wrapper(wrapper:&Value,selection:&ScopeSelectionV1)->Result<VerifiedSafeProjection,LabError>{
 need(selection.schema_version==2)?;
 keys(wrapper,&["schema_version","profile","inspection_v1","finite_scope_source_check","engine_allowance_check","complete_declared_scope_verified","operationally_qualified","dispatch_authority","private_original_bodies_disclosed"])?;
 need(wrapper["schema_version"]==4&&wrapper["profile"]=="installed_operating_window_private_semantics_v4")?;
 let mut base=wrapper.clone();base.as_object_mut().unwrap().remove("engine_allowance_check");base["schema_version"]=json!(3);base["profile"]=json!("installed_operating_window_private_semantics_v3");
 let mut selected=selection.clone();selected.schema_version=1;selected.profile="fixed_supervised_scope_selection_v1".into();selected.engine_allowance_reference=None;
 let mut checked=verify_safe_projection(&base,&selected)?;
 let e=&wrapper["engine_allowance_check"];let c=checked.report();let i=checked.inspection();
 keys(e,&["schema_version","profile","source_reference","window_id","binding","host_id","maximum_new_worker_starts","engineering_allowance","hard_quota","maximum_growth_bytes","maximum_growth_inodes","minimum_headroom_bytes","minimum_headroom_inodes","expected_volume","fixed_path_observations","runtime_journal","observed_at_unix_seconds","source_semantics_verified","physical_capacity_reserved","dispatch_authority","private_bodies_disclosed"])?;
 let memory_version=e["schema_version"]==2&&e["profile"]=="finite_engine_allowance_check_v2";
 need(((e["schema_version"]==1&&e["profile"]=="finite_engine_allowance_check_v1")||memory_version)&&e["window_id"]==c["window_id"]&&e["binding"]==c["binding"]&&e["host_id"]==c["host_id"]&&e["maximum_new_worker_starts"]==c["starts"]["maximum_new_worker_starts"])?;
 let expected=selection.engine_allowance_reference.as_ref().ok_or_else(bad)?;need(source(&e["source_reference"])?==*expected)?;
 let held=i["private_originals"].as_array().ok_or_else(bad)?.iter().any(|r|r["sha256"]==expected.sha256&&r["bytes"]==expected.bytes);need(held)?;
 for k in ["engineering_allowance","source_semantics_verified"]{need(e[k]==true)?;}
 for k in ["hard_quota","physical_capacity_reserved","dispatch_authority","private_bodies_disclosed"]{need(e[k]==false)?;}
 let now=number(&e["observed_at_unix_seconds"])?;let original_time=number(&i["observed_at_unix_seconds"])?;
 need(now>0&&now.abs_diff(original_time)<=5&&number(&c["starts"]["valid_from_unix_seconds"])?<=now&&now<number(&c["starts"]["valid_until_unix_seconds"])?)?;
 let growth=number(&e["maximum_growth_bytes"])?;let inodes=number(&e["maximum_growth_inodes"])?;let reserve=number(&e["minimum_headroom_bytes"])?;let spare=number(&e["minimum_headroom_inodes"])?;
 need([growth,inodes,reserve,spare].iter().all(|v|*v>0))?;let required=growth.checked_add(reserve).ok_or_else(bad)?;let required_inodes=inodes.checked_add(spare).ok_or_else(bad)?;
 let volume=&e["expected_volume"];keys(volume,&["mount_id","device_major","device_minor","filesystem"])?;need(number(&volume["mount_id"])? >0)?;number(&volume["device_major"])?;number(&volume["device_minor"])?;need(text(&volume["filesystem"])?=="ext4")?;
 let rows=e["fixed_path_observations"].as_array().ok_or_else(bad)?;need(rows.len()==4)?;
 for (row,path) in rows.iter().zip(["/","/var/lib/docker","/var/log","/var/log/journal"]){
  keys(row,&["path","mount_id","device_major","device_minor","filesystem","free_bytes","free_inodes"])?;need(row["path"]==path)?;
  for k in ["mount_id","device_major","device_minor","filesystem"]{need(row[k]==volume[k])?;}
  need(number(&row["free_bytes"])? >=required&&number(&row["free_inodes"])? >=required_inodes)?;
 }
 if memory_version {
 let starts=number(&e["maximum_new_worker_starts"])?;
 need(starts.checked_mul(67108864).and_then(|n|n.checked_add(1073741824))==Some(growth)&&reserve>=4294967296)?;
 let r=&e["runtime_journal"];keys(r,&["path","mount_id","device_major","device_minor","filesystem","capacity_bytes","capacity_inodes","worker_memory_bytes","supervisor_memory_bytes","engineering_reserve_bytes","scratch_allowance_bytes","swap_credit_bytes","engineering_reserve_is_hard_cap"])?;
 need(r["path"]=="/run"&&r["filesystem"]=="tmpfs"&&number(&r["mount_id"])? >0&&number(&r["capacity_bytes"])? >0&&number(&r["capacity_inodes"])? >0)?;number(&r["device_major"])?;number(&r["device_minor"])?;
 need(r["worker_memory_bytes"]==2147483648u64&&r["supervisor_memory_bytes"]==536870912u64&&r["engineering_reserve_bytes"]==2147483648u64&&r["scratch_allowance_bytes"]==83886080u64&&r["swap_credit_bytes"]==0&&r["engineering_reserve_is_hard_cap"]==false)?;
 // Available RAM is joined by the owned Store from this response's resource originals.
 } else {need(e["runtime_journal"]==json!({"path":"/run/log/journal","disposition":"excluded_from_persistent_volume_allowance","limitation":"tmpfs_growth_not_bounded_here"}))?;}
 checked.engine_allowance=Some(e.clone());Ok(checked)
}

#[cfg(test)]
mod engine_safe_tests {
 use super::*;
 #[test]
 fn staged_engine_scope_projection_requires_selected_source_and_capacity() {
  let f:Value=serde_json::from_slice(include_bytes!("engine_scope_fixture.json")).unwrap();
  let s:ScopeSelectionV1=serde_json::from_value(f["selection"].clone()).unwrap();let w=&f["wrapper"];
  assert!(verify_safe_projection(w,&s).unwrap().engine_allowance().is_some());
  for (p,v) in [
   ("/engine_allowance_check/source_reference/sha256",json!("b".repeat(64))),
   ("/engine_allowance_check/hard_quota",json!(true)),
   ("/engine_allowance_check/physical_capacity_reserved",json!(true)),
   ("/engine_allowance_check/fixed_path_observations/1/device_minor",json!(999)),
   ("/engine_allowance_check/fixed_path_observations/0/path",json!("/wrong")),
   ("/engine_allowance_check/fixed_path_observations/2/free_bytes",json!(0)),
   ("/engine_allowance_check/fixed_path_observations/3/free_inodes",json!(0)),
   ("/engine_allowance_check/maximum_growth_bytes",json!(u64::MAX)),
   ("/engine_allowance_check/observed_at_unix_seconds",json!(1)),
   ("/engine_allowance_check/runtime_journal/limitation",json!("bounded")),
  ] {let mut x=w.clone();*x.pointer_mut(p).unwrap()=v;assert!(verify_safe_projection(&x,&s).is_err(),"{p}");}
  let mut old=s.clone();old.schema_version=1;old.profile="fixed_supervised_scope_selection_v1".into();old.engine_allowance_reference=None;assert!(verify_safe_projection(w,&old).is_err());
 }
}

#[cfg(test)]
mod memory_projection_tests {
 use super::*;
 #[test]
 fn staged_engine_memory_projection_preserves_v1_and_checks_fixed_rule(){
 let f:Value=serde_json::from_slice(include_bytes!("engine_scope_fixture.json")).unwrap();let s:ScopeSelectionV1=serde_json::from_value(f["selection"].clone()).unwrap();let mut w=f["wrapper"].clone();verify_safe_projection(&w,&s).unwrap();
 let e=&mut w["engine_allowance_check"];e["schema_version"]=json!(2);e["profile"]=json!("finite_engine_allowance_check_v2");e["maximum_growth_bytes"]=json!(67108864*e["maximum_new_worker_starts"].as_u64().unwrap()+1073741824);e["minimum_headroom_bytes"]=json!(4294967296u64);for r in e["fixed_path_observations"].as_array_mut().unwrap(){r["free_bytes"]=json!(16u64<<30);}
 e["runtime_journal"]=json!({"path":"/run","mount_id":42,"device_major":0,"device_minor":24,"filesystem":"tmpfs","capacity_bytes":1073741824,"capacity_inodes":10000,"worker_memory_bytes":2147483648u64,"supervisor_memory_bytes":536870912,"engineering_reserve_bytes":2147483648u64,"scratch_allowance_bytes":83886080,"swap_credit_bytes":0,"engineering_reserve_is_hard_cap":false});verify_safe_projection(&w,&s).unwrap();
 for (p,v) in [("/engine_allowance_check/runtime_journal/swap_credit_bytes",json!(1)),("/engine_allowance_check/runtime_journal/engineering_reserve_is_hard_cap",json!(true)),("/engine_allowance_check/maximum_growth_bytes",json!(1)),("/engine_allowance_check/minimum_headroom_bytes",json!(1))]{let mut x=w.clone();*x.pointer_mut(p).unwrap()=v;assert!(verify_safe_projection(&x,&s).is_err());}
 }
}
