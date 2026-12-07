//! Pure generated component tests, not owned acquisition constructors.
use super::*;
use serde_json::json;
fn fixture()->(StoragePreparationReportV3,ObservedResponse,physical_capacity::Profile) {
    // Version2 fixture supports pure metadata tests on non-Linux too.
    // This cannot enter from_owned, which requires actual response5 custody.
    let f=super::super::storage_v3_test_support::fixture_version(2);
    let original=json!({"schema_version":3,"profile":"existing_host_storage_preparation_original_v3",
        "command":f.command,"generation":f.config.geometry.generation,"policy_sha256":f.status.plan.existing_host_policy_sha256,
        "policy":f.policy,"configuration":f.config,"canonical_plan":f.status.plan,
        "captured_roots":{"artifacts":f.status.artifacts.stable_identity_sha256,"provider_private":f.status.provider_private.stable_identity_sha256,"legacy_private":f.status.legacy_private.stable_identity_sha256},
        "collector_client_json":String::from_utf8(record(&f.client).unwrap()).unwrap(),
        "collector_response_json":String::from_utf8(record(&f.response).unwrap()).unwrap()});
    (validate_storage_preparation_original_v3(&record(&original).unwrap()).unwrap(),f.response,f.config.geometry)
}
fn measurement(p:&physical_capacity::Profile)->physical_capacity::Measurement {
    let b=p.bounds().unwrap();
    let location=|r:&physical_capacity::RootGeometry|physical_capacity::Location {device:r.allocation.identity.device,inode:r.allocation.identity.inode,mount_id:r.mount_id};
    physical_capacity::Measurement {generation:p.generation.clone(),boot_id:p.boot_id.clone(),observed_at_unix_seconds:150,
        installed_daemon_sha256:p.installed_daemon_sha256.clone(),primary:p.primary.clone(),database:p.database.location,
        database_profile:p.database.profile.clone(),artifact_roots:[location(&p.artifacts),location(&p.provider_private),location(&p.legacy_private)],
        artifact_allocations:[p.artifacts.allocation.clone(),p.provider_private.allocation.clone(),p.legacy_private.allocation.clone()],
        provider_workspace_root:p.provider_workspaces.root,provider_slot_journal:p.provider_workspaces.slot_journal,
        provider_adapter_release_sha256:p.provider_workspaces.adapter_release_sha256.clone(),worker_backing:p.worker_journal.backing,
        worker_backing_bytes:p.worker_journal.backing_bytes,initialized_extent_map_sha256:p.worker_journal.initialized_extent_map_sha256.clone(),
        journal:p.worker_journal.volume.clone(),loop_number:p.worker_journal.loop_number,loop_flags:p.worker_journal.loop_flags,
        available_primary:b.conservative_primary_headroom,available_journal:b.conservative_journal_headroom}
}
fn add_physical(report:&mut StoragePreparationReportV3,p:&physical_capacity::Profile,low:bool) {
    let mut m=measurement(p);if low {m.available_journal.inodes=0;}
    report.physical_acquisition=Some(physical_acquisition::Report {schema_version:1,profile:"generated_test_only",
        collector_response_sha256:report.attribution.collector_response_sha256.clone(),native_original_sha256:report.attribution.native_original_sha256.clone(),
        database_profile_sha256:report.attribution.database_profile_sha256.clone(),database_before_sha256:"a".repeat(64),database_after_sha256:"b".repeat(64),
        database_provenance:"generated_test_only",journal:None,provider_workspace:None,
        volumes:Some(physical_acquisition::VolumeJoin {primary:m.primary.clone(),journal:m.journal.clone(),available_primary:m.available_primary,available_journal:m.available_journal}),
        assessment:physical_capacity::compare(p,Some(&m)).unwrap(),measurement:Some(m),operating_window_inspection:None,
        primary_headroom:physical_acquisition::Headroom::Unavailable,journal_headroom:physical_acquisition::Headroom::Unavailable,
        missing_measurements:vec![],full_physical_measurement:false,physical_capacity_reserved:false,operationally_qualified:false});
}
#[test]
fn absent_physical_evidence_is_not_zero_or_manufactured_proof() {
    let (report,r,_)=fixture();let fields=derive_fields(&report,&r,"c".repeat(64)).unwrap();
    assert_eq!(fields.publication_guard_identity_sha256,"c".repeat(64));
    assert!(fields.allocated_volume_sha256.is_none()&&fields.observed_at_unix_seconds.is_none());
    assert_eq!(fields.acquired_sources.len(),r.originals.len());
}
#[test]
fn typed_volume_component_retains_two_volumes_and_inode_bounds() {
    let (mut report,r,p)=fixture();add_physical(&mut report,&p,false);
    let fields=derive_fields(&report,&r,"c".repeat(64)).unwrap();let component=fields.volume_evidence.as_ref().unwrap();
    assert_eq!(fields.allocated_volume_sha256.as_deref(),Some(sagrada_lab::sha256(&record(component).unwrap()).as_str()));
    assert_eq!(component.journal,p.worker_journal.volume);assert!(component.required_journal.inodes>0);
    assert_eq!(fields.observed_at_unix_seconds,Some(150));
    assert_eq!(fields.measured_free_bytes,Some(component.available_primary.bytes));
    add_physical(&mut report,&p,true);
    assert!(derive_fields(&report,&r,"c".repeat(64)).unwrap().volume_evidence.is_none());
}
#[test]
fn mismatched_response_and_physical_joins_refuse() {
    let (mut report,mut r,p)=fixture();r.boot_id="20000000-0000-4000-8000-000000000001".into();
    assert!(derive_fields(&report,&r,"c".repeat(64)).is_err());
    let (_,r,_)=fixture();add_physical(&mut report,&p,false);
    report.physical_acquisition.as_mut().unwrap().volumes.as_mut().unwrap().available_primary.bytes+=1;
    assert!(derive_fields(&report,&r,"c".repeat(64)).is_err());
}
#[test]
fn paired_custody_closes_only_its_own_obligation() {
    let (report,r,_)=fixture();let fields=derive_fields(&report,&r,"c".repeat(64)).unwrap();
    let window=core::operating_window::Binding {schema_version:1,profile:core::operating_window::PROFILE.into(),generation:r.generation.clone(),
        window_id:"generated-window".into(),manifest_sha256:"5".repeat(64),maximum_new_worker_starts:1,valid_from_unix_seconds:100,valid_until_unix_seconds:200};
    let without=missing_fields(&fields,&window,&r,false);let with=missing_fields(&fields,&window,&r,true);
    assert_eq!(without.len(),with.len()+1);
    assert!(with.iter().any(|m|matches!(m.required_input,RequiredInput::CurrentEngineAndInstalledRuntime)));
    assert!(with.iter().all(|m|m.exact_selection.contains(&window.manifest_sha256)));
}
