//! Generated historical fault records. No JSON fixture can create live custody.
use super::*;
use serde_json::{json,Value};

fn fixture()->(geometry::Profile,crate::canonical_storage::CanonicalStoragePlanV1,ObservedResponse,SelfImageFact,Inputs) {
    let (p,plan,r)=canonical::tests::fixture();
    let image=SelfImageFact {schema_version:1,profile:"held_rust_caller_executable_file_v1".into(),
        provenance:"rust_caller_proc_self_exe".into(),installed_path:format!("/opt/research-lab-rust/sha256-{}/labd",p.installed_daemon_sha256),
        sha256:p.installed_daemon_sha256.clone(),bytes:4096,device:17,inode:99,pid:123,uid:11001,gid:11001,
        boot_id:p.boot_id.clone(),mapped_memory_verified:false,collector_measured_running_image:false};
    let status=database_capacity::Status {profile_sha256:"b".repeat(64),authority_generation:p.generation.clone(),
        installed_head:p.database.profile.expected_head.clone(),page_size:4096,page_count:8,ordinary_max_pages:16,
        hard_max_pages:64,wal_bytes:0,shm_bytes:0,limits:p.database.profile.limits().unwrap(),physical_capacity_reserved:false};
    let before=DatabaseRecord {generation:p.generation.clone(),head:"e".repeat(64),
        canonical_plan_sha256:sagrada_lab::sha256(&record(&plan).unwrap()),observed_at_unix_seconds:150,
        pid:123,uid:11001,gid:11001,status};
    let mut after=before.clone();after.observed_at_unix_seconds+=1;
    let inputs=Inputs {schema_version:1,profile:"rust_store_physical_acquisition_inputs_v1".into(),before,after,workspace:None};
    (p,plan,r,image,inputs)
}
fn check(p:&geometry::Profile,plan:&crate::canonical_storage::CanonicalStoragePlanV1,r:&ObservedResponse,
    image:&SelfImageFact,i:&Inputs)->Result<Report,LabError> {historical(p,plan,r,&record(r)?,&crate::existing_host::storage_v3_test_support::fixture_version(r.schema_version).client,image,i)}
fn replace_native(r:&mut ObservedResponse,v:&Value) {
    let raw=record(v).unwrap();
    r.originals.insert("physical_journal".into(),serde_json::from_value(json!({"sha256":sagrada_lab::sha256(&raw),
        "bytes":raw.len(),"body_base64":STANDARD.encode(raw)})).unwrap());
}
fn native_value(r:&ObservedResponse)->Value {
    serde_json::from_slice(&STANDARD.decode(&r.originals["physical_journal"].body_base64).unwrap()).unwrap()
}

#[test]
fn captured_deadline_cannot_be_restarted_by_historical_data() {
    let (_,_,_,_,i)=fixture();
    let old=DatabaseCapture {data:i.before,deadline:Instant::now()-Duration::from_millis(1)};
    assert!(old.current().is_err());
    let raw=record(&old.data).unwrap();
    let _:DatabaseRecord=serde_json::from_slice(&raw).unwrap();
    assert!(old.current().is_err());
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn unavailable_native_fact_is_missing_never_replaced_by_geometry() {
    let (p,plan,r,image,i)=fixture();let report=check(&p,&plan,&r,&image,&i).unwrap();
    assert!(report.journal.is_none()&&report.volumes.is_none()&&report.measurement.is_none());
    assert!(report.missing_measurements.contains(&"worker_journal_acquisition"));
    assert!(report.missing_measurements.contains(&"held_provider_workspace_capacity"));
    assert!(!report.full_physical_measurement&&!report.physical_capacity_reserved&&!report.operationally_qualified);
    assert_eq!(report.collector_response_sha256,sagrada_lab::sha256(&record(&r).unwrap()));
    assert_eq!(report.native_original_sha256,r.originals["physical_journal"].sha256);
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn database_caller_head_limits_and_unchanged_guard_are_required() {
    let (p,plan,r,image,i)=fixture();
    for pointer in ["/after/head","/after/generation","/after/canonical_plan_sha256","/after/status/profile_sha256",
        "/after/status/installed_head"] {
        let mut bad=serde_json::to_value(&i).unwrap();*bad.pointer_mut(pointer).unwrap()=json!("f".repeat(64));
        let bad:Inputs=serde_json::from_value(bad).unwrap();assert!(check(&p,&plan,&r,&image,&bad).is_err(),"{pointer}");
    }
    for pointer in ["/after/pid","/after/uid","/after/gid","/after/status/page_size","/after/status/page_count",
        "/after/status/ordinary_max_pages","/after/status/hard_max_pages","/after/status/wal_bytes","/after/status/shm_bytes",
        "/after/observed_at_unix_seconds"] {
        let mut bad=serde_json::to_value(&i).unwrap();*bad.pointer_mut(pointer).unwrap()=json!(999999);
        let bad:Inputs=serde_json::from_value(bad).unwrap();assert!(check(&p,&plan,&r,&image,&bad).is_err(),"{pointer}");
    }
    let mut bad=i.clone();bad.before.status.page_count=65;bad.after.status=bad.before.status.clone();
    assert!(check(&p,&plan,&r,&image,&bad).is_err());
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
fn matched(r:&mut ObservedResponse,p:&geometry::Profile)->Value {
    use super::super::ext4_backing::{Allocation,Measurement,JournalIdentity,JournalMeasurement,VolumeObservation,VolumePairObservation};
    let j=JournalMeasurement {backing:Measurement {allocation:Allocation {device:17,inode:8,mount_id:41,
        bytes:512*1024*1024,block_size:4096,extents:2,extent_map_sha256:"c".repeat(64)},
        available_filesystem_bytes:9*1024*1024*1024,available_filesystem_inodes:90000},
        journal:JournalIdentity {mount_id:42,device:18,root_inode:2,loop_number:7,loop_flags:4,
            loop_bytes:512*1024*1024,loop_size_limit:0},journal_filesystem_bytes:500*1024*1024,
        available_journal_bytes:400*1024*1024,available_journal_inodes:12000};
    let volumes=VolumePairObservation {primary:VolumeObservation {volume:p.primary.clone(),filesystem_bytes:16*1024*1024*1024,
        available:geometry::Space {bytes:8*1024*1024*1024,inodes:80000}},journal:VolumeObservation {
        volume:p.worker_journal.volume.clone(),filesystem_bytes:500*1024*1024,
        available:geometry::Space {bytes:300*1024*1024,inodes:10000}}};
    r.schema_version=3;r.profile="fixed_tiny_preactivation_response_v3".into();
    let mut native=native_value(r);native["schema_version"]=json!(3);native["profile"]=json!("fixed_tiny_storage_observation_v3");
    native["status"]=json!("matched");native["code"]=json!("held_journal_observed");
    native["first"]=serde_json::to_value(&j).unwrap();native["last"]=serde_json::to_value(&j).unwrap();
    native["physical_volumes"]=json!({"status":"matched","code":"held_ext4_volumes_observed","first":volumes,"last":volumes});
    r.findings.physical_journal.status=FindingStatus::Matched;r.findings.physical_journal.code="held_journal_observed".into();
    replace_native(r,&native);native
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn actual_native_volume_pair_is_joined_and_substitution_refuses_after_rehashing() {
    let (p,plan,mut r,image,i)=fixture();let native=matched(&mut r,&p);
    let report=check(&p,&plan,&r,&image,&i).unwrap();
    assert_eq!(report.volumes.unwrap().primary,p.primary);
    assert_eq!(report.journal.unwrap().backing,p.worker_journal.backing);
    assert!(report.measurement.is_none()); // workspace has not been acquired
    for pointer in ["/first/backing/allocation/inode","/last/backing/allocation/bytes","/last/journal/device",
        "/last/journal/loop_flags","/physical_volumes/first/primary/volume/root/inode",
        "/physical_volumes/last/primary/volume/allocation_unit_bytes","/physical_volumes/last/journal/volume/root/mount_id",
        "/physical_volumes/last/journal/filesystem_bytes"] {
        let mut wrong=native.clone();*wrong.pointer_mut(pointer).unwrap()=json!(9999);replace_native(&mut r,&wrong);
        assert!(check(&p,&plan,&r,&image,&i).is_err(),"{pointer}");
    }
    let mut wrong=native.clone();wrong["physical_volumes"]["first"]["primary"]["volume"]["filesystem_uuid"]=json!("00000000-0000-4000-8000-000000000099");
    replace_native(&mut r,&wrong);assert!(check(&p,&plan,&r,&image,&i).is_err());
    let mut wrong=native.clone();wrong["physical_volumes"]["invented"]=json!(true);
    replace_native(&mut r,&wrong);assert!(check(&p,&plan,&r,&image,&i).is_err());
    let mut wrong=native;wrong["schema_version"]=json!(2);wrong["profile"]=json!("fixed_tiny_storage_observation_v2");
    replace_native(&mut r,&wrong);assert!(check(&p,&plan,&r,&image,&i).is_err());
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn complete_historical_projection_stays_unqualified_and_keeps_finite_slot_selection() {
    let (p,plan,mut r,image,mut i)=fixture();matched(&mut r,&p);
    let s=crate::provider_workspace::ObservedSelection {namespace:None,status:crate::provider_workspace::CapacityStatus {
        schema_version:1,profile:"provider_workspace_capacity_status_v1".into(),geometry_sha256:sagrada_lab::sha256(&record(&p).unwrap()),
        generation:p.generation.clone(),root:p.provider_workspaces.root,slot_journal:p.provider_workspaces.slot_journal,
        maximum_attempts:2,retained_slots:1,execution_authority:false,physical_capacity_reserved:false},
        adapter_release_sha256:p.provider_workspaces.adapter_release_sha256.clone(),installed_daemon_sha256:p.installed_daemon_sha256.clone()};
    i.workspace=Some(WorkspaceRecords {before:s.clone(),after:s});
    let result=check(&p,&plan,&r,&image,&i).unwrap();
    assert!(result.full_physical_measurement);
    assert_eq!(result.assessment.comparison,geometry::Comparison::ArithmeticFitsUnqualified);
    assert!(!result.operationally_qualified&&!result.physical_capacity_reserved);
    assert_eq!(result.measurement.unwrap().available_primary.bytes,8*1024*1024*1024);
    let mut wrong=i.clone();wrong.workspace.as_mut().unwrap().after.status.retained_slots=2;
    assert!(check(&p,&plan,&r,&image,&wrong).is_err());
    let mut wrong=i;wrong.workspace.as_mut().unwrap().before.status.maximum_attempts=3;
    wrong.workspace.as_mut().unwrap().after.status.maximum_attempts=3;
    assert!(check(&p,&plan,&r,&image,&wrong).is_err());
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn inspected_window_keeps_unknown_sources_and_does_not_grant_permission() {
    let (p,plan,mut r,image,i)=fixture();matched(&mut r,&p);
    let mut w=super::super::operating_window_inspection::tests::fixture(&p.generation,&p.boot_id,
        &sagrada_lab::sha256(&record(&p).unwrap()),&p.installed_daemon_sha256,151);
    let update=|r:&mut ObservedResponse,w:&Value| {
        let raw=record(w).unwrap();r.originals.insert("operating_window_inspection".into(),serde_json::from_value(json!({
            "sha256":sagrada_lab::sha256(&raw),"bytes":raw.len(),"body_base64":STANDARD.encode(raw)})).unwrap());
    };
    r.findings.operating_window=crate::tiny_host_observer::Finding {status:FindingStatus::Matched,
        code:"installed_window_inspected".into(),original_roles:vec!["operating_window_inspection".into()]};
    update(&mut r,&w);let result=check(&p,&plan,&r,&image,&i).unwrap();
    let window=result.operating_window_inspection.unwrap();assert_eq!(window.window_status,"current");
    assert!(!window.operating_permission_granted&&!window.source_semantics_verified&&!window.unknown_scope.is_empty());
    assert!(result.missing_measurements.contains(&"authorized_operating_window"));
    r.schema_version=4;r.profile="fixed_tiny_preactivation_response_v4".into();
    r.findings.worker_service=Some(crate::tiny_host_observer::Finding {status:FindingStatus::Unavailable,
        code:"worker_service_observation_unavailable".into(),original_roles:vec![]});
    let version4=check(&p,&plan,&r,&image,&i).unwrap();
    assert_eq!(version4.operating_window_inspection.unwrap().window_status,"current");
    assert!(version4.missing_measurements.contains(&"authorized_operating_window"));
    w["binding"]["geometry_sha256"]=json!("7".repeat(64));update(&mut r,&w);
    assert!(check(&p,&plan,&r,&image,&i).is_err());
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn scoped_window_uses_retained_client_and_preserves_original_identity(){
    let f:Value=serde_json::from_str(include_str!("../../tests/fixtures/collector6/owned_components.json")).unwrap();
    let mut r:ObservedResponse=serde_json::from_value(f["response"].clone()).unwrap();
    let client:ClientEnrollment=serde_json::from_value(f["client"].clone()).unwrap();
    let mut p=fixture().0;
    let o=r.originals.get_mut("operating_window_inspection").unwrap();
    let mut wrapper:Value=serde_json::from_slice(&STANDARD.decode(&o.body_base64).unwrap()).unwrap();
    p.generation=r.generation.clone();p.boot_id=r.boot_id.clone();
    p.installed_daemon_sha256=wrapper["inspection_v1"]["binding"]["installed_daemon_sha256"].as_str().unwrap().into();
    let geometry=sagrada_lab::sha256(&record(&p).unwrap());
    for key in ["inspection_v1","finite_scope_source_check","engine_allowance_check"]{
        wrapper[key]["binding"]["geometry_sha256"]=json!(geometry);
    }
    let at=wrapper["inspection_v1"]["observed_at_unix_seconds"].as_u64().unwrap();
    let raw=record(&wrapper).unwrap();o.sha256=sagrada_lab::sha256(&raw);o.bytes=raw.len()as u64;o.body_base64=STANDARD.encode(raw);
    let original=o.sha256.clone();
    let result=window(&p,&r,&client,at,at).unwrap().unwrap();assert_eq!(result.original_sha256,original);
    let mut bad=client.clone();bad.supervised_scope_selection=None;assert!(window(&p,&r,&bad,at,at).is_err());
    let mut bad=client.clone();bad.supervised_scope_selection.as_mut().unwrap().scope_reference.sha256="f".repeat(64);assert!(window(&p,&r,&bad,at,at).is_err());
    let mut bad=client.clone();bad.collector_configuration_sha256="f".repeat(64);assert!(window(&p,&r,&bad,at,at).is_err());
    let mut bad=client.clone();bad.schema_version=5;assert!(window(&p,&r,&bad,at,at).is_err());
    // Prior wire versions retain the exact unwrapped inspection interpretation.
    for version in [3,4,5]{
        let mut old:ObservedResponse=serde_json::from_slice(&record(&r).unwrap()).unwrap();old.schema_version=version;
        let raw=record(&wrapper["inspection_v1"]).unwrap();let o=old.originals.get_mut("operating_window_inspection").unwrap();
        o.sha256=sagrada_lab::sha256(&raw);o.bytes=raw.len()as u64;o.body_base64=STANDARD.encode(raw);
        let mut old_client=client.clone();old_client.schema_version=version;old_client.supervised_scope_selection=None;
        assert!(window(&p,&old,&old_client,at,at).unwrap().is_some());
        old_client.supervised_scope_selection=client.supervised_scope_selection.clone();
        assert!(window(&p,&old,&old_client,at,at).is_err());
    }
}
