//! Generated pure contract joins only; cannot construct authenticated custody.
use super::*;
use serde_json::{json,Value};
fn put(r:&mut ObservedResponse,role:&str,v:&Value){let b=record(v).unwrap();r.originals.insert(role.into(),crate::tiny_host_observer::Original {
    sha256:sagrada_lab::sha256(&b),bytes:b.len()as u64,body_base64:STANDARD.encode(b)});}
pub(super) fn fixture()->ObservedResponse {
    let mut r=crate::existing_host::storage_v3_test_support::fixture_version(5).response;
    let mut selected=serde_json::Map::new();let mut observed=serde_json::Map::new();
    for (path,size,sha) in FILES {selected.insert(path.into(),json!({"sha256":sha,"bytes":size,"mode":"0444","uid":0,"gid":0}));
        observed.insert(path.into(),json!({"sha256":sha,"bytes":size,"mode":0o444,"uid":0,"gid":0,"device":17,"inode":29}));}
    put(&mut r,"worker_manifest",&json!({"schema_version":2,"profile":"fixed_worker_service_release_v2","supervisor_executable":EXE,
        "coordinator_unit":"research-lab-episode.service","access":"start-and-collect","image_id":crate::tiny_release::MIXED_IMAGE,
        "daemon_uid":11001,"daemon_gid":11001,"files":selected}));
    put(&mut r,"worker_files",&json!({"profile":"protected_worker_package_files_v1","files":observed}));
    // Placeholders cannot pass real response validation. This pure fixture tests
    // only additional pinned-package joins; attachment requires owned validation.
    for role in ["image_original","image_inspection","worker_service_original","worker_service_inspection"] {put(&mut r,role,&json!({"generated":true}));}
    let finding=|code:&str,roles:Vec<&str>|crate::tiny_host_observer::Finding {status:FindingStatus::Matched,code:code.into(),original_roles:roles.into_iter().map(String::from).collect()};
    r.findings.service_package=finding("protected_package_observed",vec!["worker_manifest","worker_files"]);
    r.findings.image=finding("image_configuration_matched",vec!["image_original","image_inspection"]);
    r.findings.worker_service=Some(finding("worker_service_configuration_matched",vec!["worker_service_original","worker_service_inspection"]));r
}
#[test]
fn exact_contract_checks_created_before_start_and_retains_existing_bounds(){
    let c=derive(&fixture()).unwrap();assert_eq!(c.sequence[3],"check_created_container");assert_eq!(c.sequence[5],"start_user_code");
    assert!(!c.created_inspection_retained);assert_eq!(c.tmpfs_bytes,64*1024*1024);assert_eq!(c.shared_memory_bytes,16*1024*1024);
    assert_eq!(c.maximum_journal_jobs,16);assert_eq!(c.maximum_protocol_bytes,24*1024*1024);assert!(!c.host_mounts_allowed);
    assert_eq!(c.manifest_sha256,MANIFEST);
}
#[test]
fn alternative_manifest_or_rebound_protected_package_refuses(){
    for field in ["manifest","supervisor","config","permissions","missing","unmatched"] {
        let mut r=fixture();match field {
            "manifest"=>{let mut m=lab_core::decode_record_json(&bytes(&r,"worker_manifest").unwrap()).unwrap();m["daemon_uid"]=json!(11002);put(&mut r,"worker_manifest",&m);},
            "missing"=>{r.originals.remove("worker_service_original");},
            "unmatched"=>r.findings.image.status=FindingStatus::Unavailable,
            _=>{let mut f=lab_core::decode_record_json(&bytes(&r,"worker_files").unwrap()).unwrap();
                match field {"supervisor"=>f["files"][EXE]["sha256"]=json!("f".repeat(64)),
                    "config"=>f["files"]["/etc/onesesh-tiny-host-v2.json"]["sha256"]=json!("f".repeat(64)),
                    _=>f["files"][EXE]["mode"]=json!(0o644)};put(&mut r,"worker_files",&f);},
        }
        assert!(derive(&r).is_err(),"{field}");
    }
}
#[test]
fn exact_role_bounds_and_old_response_versions_refuse(){
    let mut r=fixture();r.schema_version=4;assert!(derive(&r).is_err());
    let mut r=fixture();r.originals.get_mut("worker_files").unwrap().bytes=32769;assert!(derive(&r).is_err());
    let mut r=fixture();r.findings.service_package.original_roles.push("unselected".into());assert!(derive(&r).is_err());
}

#[test]
fn staged_sender_identity_is_distinct_from_supervisor_configuration(){
 let c=derive(&fixture()).unwrap();
 let sender="a".repeat(64);
 assert_ne!(sender,c.configuration_sha256);
 let a=c.staged_contract(&sender).unwrap();
 assert_eq!(a.sender_configuration_sha256,sender);
 assert_eq!(a.maximum_scratch_bytes,80*1024*1024);
 let b=c.staged_contract(&"b".repeat(64)).unwrap();
 assert_ne!(a.sender_configuration_sha256,b.sender_configuration_sha256);
 assert_eq!(a.create_inspect_start_contract_sha256,b.create_inspect_start_contract_sha256);
 let mut changed=c;changed.configuration_sha256="c".repeat(64);
 assert_ne!(a.create_inspect_start_contract_sha256,changed.stable_contract_digest().unwrap());
 assert!(changed.staged_contract("invalid").is_err());
}

#[test]
fn policy_worker_contract_requires_selected_manifest_and_exact_protected_files() {
    let mut response = fixture();
    response.schema_version = 6;
    let mut manifest = lab_core::decode_record_json(&bytes(&response, "worker_manifest").unwrap()).unwrap();
    let mut files = lab_core::decode_record_json(&bytes(&response, "worker_files").unwrap()).unwrap();
    let old = "onesesh-tiny-host-v2";
    let new = "onesesh-tiny-host-policy-v1";
    manifest["profile"] = json!("fixed_policy_worker_service_release_v1");
    manifest["image_id"] = json!(crate::tiny_release::POLICY_IMAGE);
    manifest["supervisor_executable"] = json!(EXE.replace(old, new));
    for document in [&mut manifest, &mut files] {
        let rows = document["files"].as_object_mut().unwrap();
        *rows = std::mem::take(rows).into_iter()
            .map(|(path, pin)| (path.replace(old, new), pin)).collect();
    }
    put(&mut response, "worker_manifest", &manifest);
    put(&mut response, "worker_files", &files);
    let selected = response.originals["worker_manifest"].sha256.clone();
    assert_eq!(derive_policy_worker(&response, &selected).unwrap().image_id(), crate::tiny_release::POLICY_IMAGE);
    assert!(derive_policy_worker(&response, MANIFEST).is_err());
    assert!(derive(&response).is_err());
    files["files"]["/etc/onesesh-tiny-host-policy-v1.json"]["mode"] = json!(0o644);
    put(&mut response, "worker_files", &files);
    assert!(derive_policy_worker(&response, &selected).is_err());
}

#[test]
fn selected_24_entry_package_binds_the_observed_files_and_manifest() {
    let mut r = fixture();
    r.schema_version = 6;
    let mut manifest: Value = serde_json::from_str(include_str!("worker_policy_24_fixture.json")).unwrap();
    let mut files = manifest["files"].clone();
    for pin in files.as_object_mut().unwrap().values_mut() {
        pin["mode"] = json!(0o444);
        pin["device"] = json!(17);
        pin["inode"] = json!(29);
    }
    put(&mut r, "worker_manifest", &manifest);
    put(&mut r, "worker_files", &json!({"profile":"protected_worker_package_files_v1","files":files}));
    let selected = r.originals["worker_manifest"].sha256.clone();
    assert_eq!(derive_policy_worker(&r, &selected).unwrap().maximum_journal_jobs, 24);
    manifest["coordinator_unit"] = json!("other.service");
    put(&mut r, "worker_manifest", &manifest);
    assert!(derive_policy_worker(&r, &r.originals["worker_manifest"].sha256).is_err());
}
