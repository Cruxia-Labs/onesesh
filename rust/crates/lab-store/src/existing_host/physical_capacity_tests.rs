//! Pure generated geometry. None of these device/mount/UUID values represents
//! a host observation, ownership record or authority to install/execute.
use super::*;

fn location(inode:u64)->Location { Location {device:17,mount_id:41,inode} }
fn volume(device:u64,mount:u64)->Volume { Volume {root:Location {device,mount_id:mount,inode:2},
    filesystem_uuid:format!("00000000-0000-4000-8000-{device:012x}"),allocation_unit_bytes:4096} }
fn space(bytes:u64,inodes:u64)->Space { Space {bytes,inodes} }
fn root(inode:u64)->RootGeometry {
    let l=|bytes,files|PublicationLimits {maximum_payload_bytes:bytes,maximum_files:files};
    RootGeometry {mount_id:41,allocation:RootAllocation {identity:lab_artifacts::RootIdentity {device:17,inode},
        baseline_ceiling:l(8192,2),preparation_growth:l(16384,4),old_collection_growth:l(32768,8),new_lifecycle_growth:l(65536,16)}}
}
fn profile()->Profile {
    Profile {schema_version:1,profile:PROFILE.into(),generation:"generated-physical-test".into(),
        installed_daemon_sha256:"f".repeat(64),
        boot_id:"10000000-0000-4000-8000-000000000001".into(),valid_from_unix_seconds:100,valid_until_unix_seconds:200,
        primary:volume(17,41),database:DatabaseGeometry {location:location(3),profile:database_capacity::Profile {
            schema_version:1,profile:database_capacity::PROFILE.into(),authority_generation:"generated-physical-test".into(),
            expected_head:"a".repeat(64),page_size:4096,ordinary_max_pages:16,hard_max_pages:64}},
        artifacts:root(4),provider_private:root(5),legacy_private:root(6),
        provider_workspaces:ProviderWorkspaces {root:location(7),slot_journal:location(9),source_bound_profile:PROVIDER_WORKSPACE_PROFILE.into(),
            adapter_release_sha256:"b".repeat(64),maximum_attempts:2,retired_archive:None},
        worker_journal:WorkerJournal {backing:location(8),backing_bytes:512*1024*1024,
            initialized_extent_map_sha256:"c".repeat(64),volume:volume(18,42),loop_number:7,loop_flags:4,
            workload:FileEnvelope {payload_bytes:16*1024*1024,regular_files:10,directories:3},
            filesystem_metadata:space(1024*1024,0),safety_slack:space(1024*1024,16)},
        other_baseline:space(4096,1),primary_metadata:space(1024*1024,10),primary_safety_slack:space(1024*1024,16),
        competing_writers:vec![CompetingWriter {writer_id:"bounded-logs".into(),maximum_growth:space(1024*1024,8)}]}
}
#[test]
fn sealed_workspace_preview_preserves_full_envelope_for_unsealed_slots() {
    let original = profile();
    let retained = vec!["retained-first".into(), "retained-second".into()];
    let sealed = SealedWorkspaceEstimate {
        attempt_id: "retained-first".into(),
        custody_receipt_sha256: "d".repeat(64),
        allocated: space(8192, 2),
    };
    let original_floor = original.bounds().unwrap().conservative_primary_headroom;
    let amended_floor = original.preview_sealed_workspace_headroom(3, &retained, &[sealed]).unwrap();
    assert_eq!(amended_floor, original_floor.plus(space(8192, 2)).unwrap());
    assert!(original.preview_sealed_workspace_headroom(1, &retained, &[]).is_err());
    assert!(original.preview_sealed_workspace_headroom(3, &["duplicate".into(), "duplicate".into()], &[]).is_err());
}

fn measurement(p:&Profile)->Measurement {
    let b=p.bounds().unwrap();
    Measurement {generation:p.generation.clone(),boot_id:p.boot_id.clone(),observed_at_unix_seconds:150,
        installed_daemon_sha256:p.installed_daemon_sha256.clone(),
        primary:p.primary.clone(),database:p.database.location,database_profile:p.database.profile.clone(),
        artifact_roots:[p.artifacts.location(),p.provider_private.location(),p.legacy_private.location()],
        artifact_allocations:[p.artifacts.allocation.clone(),p.provider_private.allocation.clone(),p.legacy_private.allocation.clone()],
        provider_workspace_root:p.provider_workspaces.root,provider_slot_journal:p.provider_workspaces.slot_journal,
        provider_adapter_release_sha256:p.provider_workspaces.adapter_release_sha256.clone(),
        worker_backing:p.worker_journal.backing,
        worker_backing_bytes:p.worker_journal.backing_bytes,initialized_extent_map_sha256:p.worker_journal.initialized_extent_map_sha256.clone(),
        journal:p.worker_journal.volume.clone(),loop_number:p.worker_journal.loop_number,loop_flags:p.worker_journal.loop_flags,
        available_primary:b.conservative_primary_headroom,available_journal:b.conservative_journal_headroom}
}

#[test]
fn charged_four_pools_are_not_doubled_and_control_rounding_is_separate() {
    let p=profile();let b=p.bounds().unwrap();let r=&b.roots[0];
    assert_eq!(r.baseline,space(8192+2*4096,2));
    assert_eq!(r.ordinary,space(16384+4*4096,4));
    assert_eq!(r.old_observation,space(32768+8*4096,8));
    assert_eq!(r.new_lifecycle,space(65536+16*4096,16));
    assert_eq!(r.journal_payload_bytes,288+14*256);
    assert_eq!(r.journal_and_root,space(4096+2*4096,2));
    assert_eq!(r.total,r.baseline.plus(r.ordinary).unwrap().plus(r.old_observation).unwrap()
        .plus(r.new_lifecycle).unwrap().plus(r.journal_and_root).unwrap());
}

#[test]
fn archive_epoch_geometry_reserves_journal_frames_on_the_primary_volume() {
    let mut p = profile();
    let old = p.bounds().unwrap();
    p.schema_version = 2;
    assert!(p.bounds().is_err());
    p.profile = ARCHIVE_EPOCH_PROFILE.into();
    let new = p.bounds().unwrap();
    assert_eq!(old.roots[..2], new.roots[..2]);
    assert_eq!(new.roots[2].journal_payload_bytes,
        old.roots[2].journal_payload_bytes + lab_artifacts::MAX_PREPARATION_EPOCH_OVERHEAD_BYTES as u64);
    assert!(new.conservative_primary_headroom.bytes > old.conservative_primary_headroom.bytes);
    assert_eq!(old.conservative_journal_headroom, new.conservative_journal_headroom);
}

#[test]
fn db_wal_shm_and_fixed_finite_provider_workspace_are_simultaneous() {
    let p=profile();let b=p.bounds().unwrap();let d=p.database.profile.limits().unwrap();
    assert!(b.database.bytes>=d.maximum_database_bytes);
    assert!(b.wal.bytes>=d.maximum_wal_bytes);
    assert!(b.shm.bytes>=d.maximum_shm_bytes);
    assert_eq!(b.database.inodes+b.wal.inodes+b.shm.inodes,3);
    assert_eq!(PROVIDER_ATTEMPT_BYTES,16*1024*1024 + 32*1024*1024 + 1024*1024
        + 48*1024*1024 + 320*1024 + 66*32*1024*1024 + 33*16*1024*1024);
    let expected=FileEnvelope {payload_bytes:PROVIDER_ATTEMPT_BYTES,regular_files:114,directories:6}
        .allocated(4096).unwrap().times(2).unwrap().plus(space(20480,2)).unwrap();
    assert_eq!(b.provider_workspaces,expected);
    assert_eq!(b.provider_workspaces.inodes,242);
    assert!(b.conservative_primary_headroom.bytes>b.provider_workspaces.bytes+b.worker_backing.bytes);
}

#[test]
fn six_source_workspace_charges_two_more_inodes_per_unarchived_slot() {
    let mut p = profile();
    p.provider_workspaces.retired_archive = Some(RetiredWorkspaceArchive {
        manifest_sha256:"a".repeat(64), slots:vec!["b".repeat(64)], allocated:space(16384,4),
    });
    let old = p.bounds().unwrap();
    p.provider_workspaces.source_bound_profile = KIMI_SESSION_WORKSPACE_PROFILE.into();
    let new = p.bounds().unwrap();
    let envelope = provider_attempt_envelope(KIMI_SESSION_WORKSPACE_PROFILE).unwrap();
    assert_eq!(envelope,FileEnvelope { payload_bytes:PROVIDER_ATTEMPT_BYTES, regular_files:116, directories:6 });
    assert_eq!(new.provider_workspaces,old.provider_workspaces.plus(space(8192,2)).unwrap());
    assert_eq!(new.conservative_primary_headroom,old.conservative_primary_headroom.plus(space(8192,2)).unwrap());
    let unsealed = p.preview_sealed_workspace_headroom(2, &[], &[]).unwrap();
    p.provider_workspaces.retired_archive = None;
    assert_eq!(unsealed,p.bounds().unwrap().conservative_primary_headroom);
}
#[test]
fn generated_free_space_never_authenticates_or_reserves_anything() {
    let p=profile();let m=measurement(&p);
    let unknown=compare(&p,None).unwrap();assert_eq!(unknown.comparison,Comparison::Unknown);
    let fits=compare(&p,Some(&m)).unwrap();assert_eq!(fits.comparison,Comparison::ArithmeticFitsUnqualified);
    assert!(!fits.physical_capacity_reserved);assert!(!fits.operationally_qualified);
    assert_eq!(fits.missing_qualification.len(),4);
    let mut low=m.clone();low.available_primary.bytes-=1;
    assert_eq!(compare(&p,Some(&low)).unwrap().comparison,Comparison::InsufficientHeadroom);
    let mut low=m.clone();low.available_primary.inodes-=1;
    assert_eq!(compare(&p,Some(&low)).unwrap().comparison,Comparison::InsufficientHeadroom);
    let mut low=m.clone();low.available_journal.inodes-=1;
    assert_eq!(compare(&p,Some(&low)).unwrap().comparison,Comparison::InsufficientHeadroom);
}

#[test]
fn exact_identity_and_measurement_window_are_required_even_for_arithmetic_fit() {
    let p=profile();let original=measurement(&p);
    for fault in ["boot","generation","daemon","mount","root","db","db-limit","pool","release","backing","extent","loop","unit"] {
        let mut m=original.clone();
        match fault {
            "boot"=>m.boot_id="different".into(),"generation"=>m.generation="other".into(),
            "daemon"=>m.installed_daemon_sha256="0".repeat(64),
            "mount"=>m.primary.root.mount_id+=1,"root"=>m.artifact_roots[2].inode+=1,
            "db"=>m.database.inode+=1,"backing"=>m.worker_backing_bytes+=4096,
            "db-limit"=>m.database_profile.hard_max_pages+=1,
            "pool"=>m.artifact_allocations[0].new_lifecycle_growth.maximum_payload_bytes+=1,
            "release"=>m.provider_adapter_release_sha256="e".repeat(64),
            "extent"=>m.initialized_extent_map_sha256="d".repeat(64),"loop"=>m.loop_number+=1,
            "unit"=>m.journal.allocation_unit_bytes=8192,_=>unreachable!(),
        }
        assert_eq!(compare(&p,Some(&m)).unwrap().comparison,Comparison::IdentityMismatch,"{fault}");
    }
    for when in [0,99,200,u64::MAX] {
        let mut m=original.clone();m.observed_at_unix_seconds=when;
        assert_eq!(compare(&p,Some(&m)).unwrap().comparison,Comparison::OutsideWindow);
    }
}

#[test]
fn alias_wrong_mount_impossible_worker_and_unbounded_provisions_refuse() {
    for fault in ["alias","mount","loop","worker","zero-attempts","many-attempts","profile","metadata","window","generation","daemon","uuid","alignment"] {
        let mut p=profile();
        match fault {
            "alias"=>p.provider_workspaces.root=p.database.location,
            "mount"=>p.legacy_private.mount_id+=1,"loop"=>p.worker_journal.loop_flags=0,
            "worker"=>p.worker_journal.workload.payload_bytes=p.worker_journal.backing_bytes,
            "zero-attempts"=>p.provider_workspaces.maximum_attempts=0,"many-attempts"=>p.provider_workspaces.maximum_attempts=65,
            "profile"=>p.provider_workspaces.source_bound_profile="unbounded".into(),"metadata"=>p.primary_metadata.bytes=0,
            "window"=>p.valid_until_unix_seconds=p.valid_from_unix_seconds,
            "generation"=>p.database.profile.authority_generation="other".into(),"uuid"=>p.primary.filesystem_uuid="unknown".into(),
            "daemon"=>p.installed_daemon_sha256="unknown".into(),
            "alignment"=>p.competing_writers[0].maximum_growth.bytes+=1,_=>unreachable!(),
        }
        assert!(p.bounds().is_err(),"{fault}");
    }
}

#[test]
fn checked_overflow_duplicate_writers_and_canonical_pool_bounds_refuse() {
    assert!(Space {bytes:u64::MAX,inodes:1}.plus(space(1,0)).is_err());
    assert!(space(1,u64::MAX).times(2).is_err());
    assert!(FileEnvelope {payload_bytes:u64::MAX,regular_files:1,directories:0}.allocated(4096).is_err());
    let mut p=profile();p.competing_writers.push(p.competing_writers[0].clone());assert!(p.bounds().is_err());
    let mut p=profile();p.primary_metadata.bytes=u64::MAX-4095;assert!(p.bounds().is_err());
    let mut p=profile();p.artifacts.allocation.preparation_growth.maximum_files=1;assert!(p.bounds().is_err());
    let mut p=profile();p.artifacts.allocation.old_collection_growth.maximum_payload_bytes=0;assert!(p.bounds().is_err());
    let mut p=profile();p.artifacts.allocation.new_lifecycle_growth.maximum_files=65_536;assert!(p.bounds().is_err());
}

#[test]
fn wire_has_no_path_policy_backref_or_self_qualification_field() {
    let p=profile();let original=serde_json::to_value(&p).unwrap();
    let encoded=lab_core::canonical_record_bytes(&original).unwrap();
    assert!(encoded.len()<MAX_PROFILE_BYTES);
    let decoded:Profile=serde_json::from_slice(&encoded).unwrap();decoded.bounds().unwrap();
    let mut missing_daemon=original.clone();
    missing_daemon.as_object_mut().unwrap().remove("installed_daemon_sha256");
    assert!(serde_json::from_value::<Profile>(missing_daemon).is_err());
    for field in ["path","policy_sha256","canonical_plan_sha256","physical_capacity_reserved","qualified"] {
        let mut value=original.clone();value[field]=serde_json::json!(true);
        assert!(serde_json::from_value::<Profile>(value).is_err());
    }
    let m=measurement(&p);let mut v=serde_json::to_value(m).unwrap();
    let mut missing_daemon=v.clone();
    missing_daemon.as_object_mut().unwrap().remove("installed_daemon_sha256");
    assert!(serde_json::from_value::<Measurement>(missing_daemon).is_err());
    v["authenticated"]=serde_json::json!(true);
    assert!(serde_json::from_value::<Measurement>(v).is_err());
}
