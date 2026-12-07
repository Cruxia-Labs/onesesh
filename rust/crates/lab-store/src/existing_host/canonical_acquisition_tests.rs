//! Generated fault fixtures only. Opaque live transport is exercised separately
//! by the collector's private unit-test seam, never constructed by this module.
use super::*;
use crate::canonical_storage::{LegacyRootAllocation, RootPublicationLimits};
use lab_artifacts::{PartitionedPublicationPlanV2, PublicationLimits};
use serde_json::{json, Value};

fn limits(bytes:u64,files:u64)->PublicationLimits {
    PublicationLimits {maximum_payload_bytes:bytes,maximum_files:files}
}
fn root(inode:u64)->geometry::RootGeometry {
    geometry::RootGeometry {mount_id:41,allocation:RootAllocation {
        identity:lab_artifacts::RootIdentity {device:17,inode},baseline_ceiling:limits(8192,2),
        preparation_growth:limits(16384,4),old_collection_growth:limits(32768,8),new_lifecycle_growth:limits(65536,16)}}
}
fn location(inode:u64)->geometry::Location { geometry::Location {device:17,mount_id:41,inode} }
fn volume(device:u64,mount_id:u64)->geometry::Volume { geometry::Volume {
    root:geometry::Location {device,mount_id,inode:2},
    filesystem_uuid:format!("00000000-0000-4000-8000-{device:012x}"),allocation_unit_bytes:4096} }
fn space(bytes:u64,inodes:u64)->geometry::Space {geometry::Space {bytes,inodes}}
fn profile()->geometry::Profile {
    geometry::Profile {schema_version:1,profile:geometry::PROFILE.into(),generation:"generated-acquisition-test".into(),
        installed_daemon_sha256:"f".repeat(64),boot_id:"10000000-0000-4000-8000-000000000001".into(),
        valid_from_unix_seconds:100,valid_until_unix_seconds:200,primary:volume(17,41),
        database:geometry::DatabaseGeometry {location:location(3),profile:database_capacity::Profile {
            schema_version:1,profile:database_capacity::PROFILE.into(),authority_generation:"generated-acquisition-test".into(),
            expected_head:"a".repeat(64),page_size:4096,ordinary_max_pages:16,hard_max_pages:64}},
        artifacts:root(4),provider_private:root(5),legacy_private:root(6),
        provider_workspaces:geometry::ProviderWorkspaces {root:location(7),slot_journal:location(9),
            source_bound_profile:geometry::PROVIDER_WORKSPACE_PROFILE.into(),adapter_release_sha256:"b".repeat(64),maximum_attempts:2,retired_archive:None},
        worker_journal:geometry::WorkerJournal {backing:location(8),backing_bytes:512*1024*1024,
            initialized_extent_map_sha256:"c".repeat(64),volume:volume(18,42),loop_number:7,loop_flags:4,
            workload:geometry::FileEnvelope {payload_bytes:16*1024*1024,regular_files:10,directories:3},
            filesystem_metadata:space(1048576,0),safety_slack:space(1048576,16)},
        other_baseline:space(4096,1),primary_metadata:space(1048576,10),primary_safety_slack:space(1048576,16),
        competing_writers:vec![geometry::CompetingWriter {writer_id:"bounded-logs".into(),maximum_growth:space(1048576,8)}]}
}
fn pool_plan(a:&RootAllocation,hash:&str)->PartitionedPublicationPlanV2 {
    PartitionedPublicationPlanV2 {allocation_identity_sha256:hash.into(),baseline_ceiling:a.baseline_ceiling,
        preparation_growth:a.preparation_growth,old_collection_growth:a.old_collection_growth,new_lifecycle_growth:a.new_lifecycle_growth}
}
fn filesystem()->Filesystem {Filesystem {allocation_unit_bytes:4096,available_bytes:10*1024*1024*1024,available_inodes:100000}}
fn observed_root(role:&str,root:&geometry::RootGeometry,hash:&str)->RootObservation {
    let p=pool_plan(&root.allocation,hash);
    RootObservation {role:role.into(),location:Location {device:17,mount_id:41,inode:root.allocation.identity.inode},
        filesystem:filesystem(),status:PartitionedPublicationStatusV2 {plan:p,baseline_payload_bytes:0,baseline_files:0,
            preparation_charged:limits(0,0),old_collection_charged:limits(0,0),new_lifecycle_charged:limits(0,0),
            publication_attempts:0,maximum_journal_bytes:288+256*14,stable_identity_sha256:"e".repeat(64)}}
}
fn peer(p:&geometry::Profile)->Value {
    json!({"profile":"current_coordinator_peer_v1","pid":123,"uid":11001,"gid":11001,
        "manager":{"Id":"generated.service","MainPID":"123","ActiveState":"active","SubState":"running"},
        "unit":{"path":"/etc/systemd/system/generated.service","sha256":"1".repeat(64),"bytes":4,"body_base64":"dGVzdA=="},
        "installed_executable":{"path":format!("/opt/research-lab-rust/sha256-{}/labd",p.installed_daemon_sha256),
            "sha256":p.installed_daemon_sha256,"bytes":4096,"device":17,"inode":99},
        "running_executable":{"status":"unavailable","code":"live_executable_measurement_unavailable"}})
}
fn retained(value:&Value)->Value {let raw=record(value).unwrap();json!({
    "sha256":sagrada_lab::sha256(&raw),"bytes":raw.len(),"body_base64":STANDARD.encode(raw)})}
fn response(p:&geometry::Profile,o:&Observation,peer:Value)->ObservedResponse {
    let canonical=json!({"status":"matched","code":"held_canonical_storage_observed","observation":o});
    let native=json!({"schema_version":2,"profile":"fixed_tiny_storage_observation_v2",
        "collector_configuration_sha256":"a".repeat(64),"status":"unavailable","code":"physical_observer_unavailable",
        "first":null,"last":null,"canonical_storage":canonical});
    serde_json::from_value(json!({"schema_version":2,"profile":"fixed_tiny_preactivation_response_v2",
        "nonce":"e".repeat(64),"command_request_sha256":"f".repeat(64),"generation":p.generation,
        "activation_sha256":"c".repeat(64),"target_sha256":"d".repeat(64),"collector_configuration_sha256":"a".repeat(64),
        "collector_release_sha256":"b".repeat(64),"boot_id":p.boot_id,"started_monotonic_ns":101,"completed_monotonic_ns":109,
        "findings":{
            "coordinator_peer":{"status":"matched","code":"enrolled_main_process_observed","original_roles":["coordinator_peer"]},
            "physical_journal":{"status":"unavailable","code":"physical_observer_unavailable","original_roles":["physical_journal"]},
            "service_package":{"status":"mismatch","code":"package_identity_differs","original_roles":[]},
            "image":{"status":"unavailable","code":"image_observation_unavailable","original_roles":[]},
            "canonical_storage":{"status":"matched","code":"held_canonical_storage_observed","original_roles":["canonical_storage"]},
            "operating_window":{"status":"unavailable","code":"operating_window_unqualified","original_roles":[]}},
        "originals":{"coordinator_peer":retained(&peer),"physical_journal":retained(&native),"canonical_storage":retained(&canonical)}})).unwrap()
}
pub(crate) fn fixture()->(geometry::Profile,CanonicalStoragePlanV1,ObservedResponse) {
    let p=profile();
    let plan=CanonicalStoragePlanV1 {schema_version:1,profile:crate::canonical_storage::PROFILE.into(),generation:p.generation.clone(),
        existing_host_policy_sha256:"a".repeat(64),artifacts:p.artifacts.allocation.clone(),provider_private:p.provider_private.allocation.clone(),
        legacy_private:LegacyRootAllocation {identity:p.legacy_private.allocation.identity,plan:pool_plan(&p.legacy_private.allocation,&"d".repeat(64))},
        maximum_tiny_allocations:1,tiny_per_execution:RootPublicationLimits {artifacts:limits(8192,8),provider_private:limits(0,0),legacy_private:limits(0,0)}};
    let hash=sagrada_lab::sha256(&record(&plan).unwrap());
    let o=Observation {schema_version:1,profile:OBSERVATION_PROFILE.into(),canonical_plan_sha256:hash.clone(),canonical_plan:plan.clone(),
        roots:[observed_root("artifacts",&p.artifacts,&hash),observed_root("provider_private",&p.provider_private,&hash),
            observed_root("legacy_private",&p.legacy_private,&"d".repeat(64))],
        database:DatabaseObservation {profile_sha256:"b".repeat(64),profile:p.database.profile.clone(),limits:p.database.profile.limits().unwrap(),
            database:FileObservation {location:Location{device:17,inode:3,mount_id:41},logical_file_bytes:4096,allocated_bytes:4096},
            wal:None,shm:None,filesystem:filesystem(),header_page_size:4096,header_database_pages:1,
            current_logical_page_count:None,connection_settings_verified:false},
        physical_capacity_reserved:false,operationally_qualified:false,unqualified:UNQUALIFIED.into_iter().map(String::from).collect()};
    let r=response(&p,&o,peer(&p));(p,plan,r)
}
fn decoded(r:&ObservedResponse)->Observation {
    serde_json::from_value(original(r,"canonical_storage").unwrap().1["observation"].clone()).unwrap()
}
fn check(p:&geometry::Profile,s:&CanonicalStoragePlanV1,r:&ObservedResponse)->Result<(Observation,Attribution),LabError> {
    inspect(p,s,r,&record(r).unwrap())
}

#[test]
fn matching_subset_preserves_originals_and_never_completes_physical_qualification() {
    let(p,s,r)=fixture();let(o,a)=check(&p,&s,&r).unwrap();
    assert_eq!(o,decoded(&r));assert_eq!(a.native_original_sha256,r.originals["physical_journal"].sha256);
    assert_eq!(a.canonical_original_sha256,r.originals["canonical_storage"].sha256);
    assert_eq!(a.collector_response_sha256,sagrada_lab::sha256(&record(&r).unwrap()));
    assert!(!a.physical_capacity_reserved && !a.operationally_qualified);
    assert!(a.remaining_qualification.contains(&"finite_provider_workspace"));
    assert!(a.remaining_qualification.contains(&"authorized_operating_window"));
    assert!(a.remaining_qualification.contains(&"sqlite_connection_settings"));
    // A stale header may differ from the current logical DB under WAL. It is
    // retained, not promoted to a connection-verified page count.
    let mut o=o;o.database.header_database_pages=99999;
    assert!(check(&p,&s,&response(&p,&o,peer(&p))).is_ok());
}
#[test]
fn observed_archive_journal_must_fit_the_selected_geometry() {
    let (mut p, s, original) = fixture();
    let mut observation = decoded(&original);
    observation.roots[2].status.maximum_journal_bytes += lab_artifacts::PREPARATION_EPOCH_FRAME_BYTES as u64;
    let with_epoch = response(&p, &observation, peer(&p));
    assert!(check(&p, &s, &with_epoch).is_err());
    p.schema_version = 2;
    p.profile = geometry::ARCHIVE_EPOCH_PROFILE.into();
    assert!(check(&p, &s, &with_epoch).is_ok());
    observation.roots[2].status.maximum_journal_bytes = p.bounds().unwrap().roots[2].journal_payload_bytes + 1;
    assert!(check(&p, &s, &response(&p, &observation, peer(&p))).is_err());
}

#[test]
fn wrong_root_mount_pool_or_plan_refuses_even_after_originals_are_rehashed() {
    let(p,s,r)=fixture();
    for index in 0..3 { for fault in ["inode","device","mount","role","unit","baseline","preparation","old","new","plan"] {
        let mut o=decoded(&r);let x=&mut o.roots[index];
        match fault {
            "inode"=>x.location.inode+=1,"device"=>x.location.device+=1,"mount"=>x.location.mount_id+=1,
            "role"=>x.role="substituted".into(),"unit"=>x.filesystem.allocation_unit_bytes*=2,
            "baseline"=>x.status.plan.baseline_ceiling.maximum_payload_bytes+=1,
            "preparation"=>x.status.plan.preparation_growth.maximum_files+=2,
            "old"=>x.status.plan.old_collection_growth.maximum_payload_bytes+=1,
            "new"=>x.status.plan.new_lifecycle_growth.maximum_payload_bytes+=1,
            "plan"=>x.status.plan.allocation_identity_sha256="9".repeat(64),_=>unreachable!()}
        assert!(check(&p,&s,&response(&p,&o,peer(&p))).is_err(),"{index}/{fault}");
    }}
    let mut o=decoded(&r);o.canonical_plan.existing_host_policy_sha256="8".repeat(64);
    o.canonical_plan_sha256=sagrada_lab::sha256(&record(&o.canonical_plan).unwrap());
    assert!(check(&p,&s,&response(&p,&o,peer(&p))).is_err());
    let mut wrong=p.clone();wrong.legacy_private.allocation.old_collection_growth.maximum_payload_bytes+=4096;
    assert!(check(&wrong,&s,&r).is_err());
}
#[test]
fn database_identity_profile_limits_and_measurement_scope_are_exact() {
    let(p,s,r)=fixture();
    for fault in ["inode","mount","profile","limits","page","length","logical","connection","unit","profile-sha"] {
        let mut o=decoded(&r);let d=&mut o.database;
        match fault {"inode"=>d.database.location.inode+=1,"mount"=>d.database.location.mount_id+=1,
            "profile"=>d.profile.hard_max_pages+=1,"limits"=>d.limits.maximum_wal_bytes+=1,
            "page"=>d.header_page_size=8192,"length"=>d.database.logical_file_bytes+=1,
            "logical"=>d.current_logical_page_count=Some(1),"connection"=>d.connection_settings_verified=true,
            "unit"=>d.filesystem.allocation_unit_bytes=8192,"profile-sha"=>d.profile_sha256="wrong".into(),_=>unreachable!()}
        assert!(check(&p,&s,&response(&p,&o,peer(&p))).is_err(),"{fault}");
    }
    let mut o=decoded(&r);o.database.wal=Some(FileObservation{location:Location{device:17,inode:88,mount_id:41},
        logical_file_bytes:o.database.limits.maximum_wal_bytes+1,allocated_bytes:4096});
    assert!(check(&p,&s,&response(&p,&o,peer(&p))).is_err());
}
#[test]
fn generation_boot_runtime_and_exact_raw_attribution_cannot_be_substituted() {
    let(p,s,r)=fixture();
    for fault in ["generation","boot","daemon","path","running"] {
        let mut q=p.clone();let mut peer=peer(&p);
        match fault {"generation"=>q.generation="other".into(),"boot"=>q.boot_id="20000000-0000-4000-8000-000000000001".into(),
            "daemon"=>peer["installed_executable"]["sha256"]=json!("1".repeat(64)),
            "path"=>peer["installed_executable"]["path"]=json!("/tmp/labd"),
            "running"=>peer["running_executable"]["status"]=json!("verified"),_=>unreachable!()}
        assert!(check(&q,&s,&response(&p,&decoded(&r),peer)).is_err(),"{fault}");
    }
    for role in ["physical_journal","canonical_storage","coordinator_peer"] {
        let mut changed=response(&p,&decoded(&r),peer(&p));changed.originals.remove(role);
        assert!(check(&p,&s,&changed).is_err(),"missing {role}");
        let mut changed=response(&p,&decoded(&r),peer(&p));changed.originals.get_mut(role).unwrap().sha256="0".repeat(64);
        assert!(check(&p,&s,&changed).is_err(),"changed {role}");
    }
    let mut changed=response(&p,&decoded(&r),peer(&p));
    let (_,mut native)=original(&changed,"physical_journal").unwrap();native["canonical_storage"]["code"]=json!("other");
    changed.originals.insert("physical_journal".into(),serde_json::from_value(retained(&native)).unwrap());
    assert!(check(&p,&s,&changed).is_err());
}
#[test]
fn versioned_wire_stays_closed_and_has_no_policy_geometry_hash_cycle() {
    let(p,s,r)=fixture();let o=decoded(&r);let raw=record(&o).unwrap();
    assert_eq!(serde_json::from_slice::<Observation>(&raw).unwrap(),o);
    for pointer in ["","/database","/database/limits","/roots/0","/roots/0/location"] {
        let mut value=serde_json::to_value(&o).unwrap();value.pointer_mut(pointer).unwrap()["authority"]=json!(true);
        assert!(serde_json::from_value::<Observation>(value).is_err(),"{pointer}");
    }
    let before=sagrada_lab::sha256(&record(&p).unwrap());
    let mut different=s.clone();different.existing_host_policy_sha256="9".repeat(64);different.validate().unwrap();
    assert_eq!(sagrada_lab::sha256(&record(&p).unwrap()),before);
    assert!(!String::from_utf8(record(&p).unwrap()).unwrap().contains("canonical_plan_sha256"));
    assert_ne!(record(&s).unwrap(),record(&different).unwrap());
}
