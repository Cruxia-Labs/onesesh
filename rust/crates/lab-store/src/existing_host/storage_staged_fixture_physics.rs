//! Generated complete collector physics for the disposable installed-child
//! fixture. This does not measure a host or manufacture acquisition custody.
use super::*;
use crate::tiny_host_observer::{Finding, FindingStatus, Original};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
pub(super) fn complete_native(
    response: &mut ObservedResponse,
    p: &physical_capacity::Profile,
    canonical: serde_json::Value,
) -> Result<(), LabError> {
    use super::super::ext4_backing::{
        Allocation, JournalIdentity, JournalMeasurement, Measurement, VolumeObservation,
        VolumePairObservation,
    };
    let bounds = p.bounds()?;
    let backing = &p.worker_journal;
    let free_primary = bounds
        .conservative_primary_headroom
        .bytes
        .checked_add(1024 * 1024 * 1024)
        .ok_or_else(|| invalid("generated primary overflow"))?;
    let free_journal = bounds
        .conservative_journal_headroom
        .bytes
        .checked_add(1024 * 1024)
        .ok_or_else(|| invalid("generated journal overflow"))?;
    need(
        free_journal < backing.backing_bytes,
        "generated journal fixture geometry has no margin",
    )?;
    let primary_inodes = bounds.conservative_primary_headroom.inodes + 10000;
    let journal_inodes = bounds.conservative_journal_headroom.inodes + 10000;
    let journal = JournalMeasurement {
        backing: Measurement {
            allocation: Allocation {
                device: backing.backing.device,
                inode: backing.backing.inode,
                mount_id: backing.backing.mount_id,
                bytes: backing.backing_bytes,
                block_size: p.primary.allocation_unit_bytes,
                extents: 2,
                extent_map_sha256: backing.initialized_extent_map_sha256.clone(),
            },
            available_filesystem_bytes: free_primary,
            available_filesystem_inodes: primary_inodes,
        },
        journal: JournalIdentity {
            mount_id: backing.volume.root.mount_id,
            device: backing.volume.root.device,
            root_inode: backing.volume.root.inode,
            loop_number: backing.loop_number,
            loop_flags: backing.loop_flags,
            loop_bytes: backing.backing_bytes,
            loop_size_limit: 0,
        },
        journal_filesystem_bytes: backing.backing_bytes,
        available_journal_bytes: free_journal,
        available_journal_inodes: journal_inodes,
    };
    let pair = VolumePairObservation {
        primary: VolumeObservation {
            volume: p.primary.clone(),
            filesystem_bytes: free_primary + 1024 * 1024,
            available: physical_capacity::Space {
                bytes: free_primary,
                inodes: primary_inodes,
            },
        },
        journal: VolumeObservation {
            volume: backing.volume.clone(),
            filesystem_bytes: backing.backing_bytes,
            available: physical_capacity::Space {
                bytes: free_journal,
                inodes: journal_inodes,
            },
        },
    };
    let native = json!({"schema_version":3,"profile":"fixed_tiny_storage_observation_v3","collector_configuration_sha256":response.collector_configuration_sha256,
   "status":"matched","code":"held_journal_observed","first":journal,"last":journal,
   "canonical_storage":canonical,"physical_volumes":{"status":"matched","code":"held_ext4_volumes_observed","first":pair,"last":pair}});
    let encode = |v: &serde_json::Value| -> Result<Original, LabError> {
        let b = record(v)?;
        Ok(Original {
            sha256: sagrada_lab::sha256(&b),
            bytes: b.len() as u64,
            body_base64: STANDARD.encode(b),
        })
    };
    response
        .originals
        .insert("physical_journal".into(), encode(&native)?);
    response
        .originals
        .insert("canonical_storage".into(), encode(&canonical)?);
    response.findings.physical_journal = Finding {
        status: FindingStatus::Matched,
        code: "held_journal_observed".into(),
        original_roles: vec!["physical_journal".into()],
    };
    response.findings.canonical_storage = Finding {
        status: FindingStatus::Matched,
        code: "held_canonical_storage_observed".into(),
        original_roles: vec!["canonical_storage".into()],
    };
    Ok(())
}

/// Real Store publication state and file identities, with explicitly generated
/// filesystem capacity. This feeds the same canonical decoder as the collector.
pub(super) fn canonical_from_store(
    store: &Store,
    db: &Path,
    p: &physical_capacity::Profile,
) -> Result<serde_json::Value, LabError> {
    use std::{
        fs,
        io::Read,
        os::{fd::AsRawFd, unix::fs::MetadataExt},
    };
    let status = store.canonical_storage_status()?;
    let location = |path: &Path| -> Result<canonical_acquisition::Location, LabError> {
        let f = fs::File::open(path).map_err(storage)?;
        let m = f.metadata().map_err(storage)?;
        let info = fs::read_to_string(format!("/proc/thread-self/fdinfo/{}", f.as_raw_fd()))
            .map_err(storage)?;
        let mount = info
            .lines()
            .find_map(|s| s.strip_prefix("mnt_id:\t"))
            .ok_or_else(|| invalid("fixture mount identity"))?
            .parse()
            .map_err(storage)?;
        Ok(canonical_acquisition::Location {
            device: m.dev(),
            inode: m.ino(),
            mount_id: mount,
        })
    };
    let file = |path: &Path| -> Result<canonical_acquisition::FileObservation, LabError> {
        let m = fs::metadata(path).map_err(storage)?;
        Ok(canonical_acquisition::FileObservation {
            location: location(path)?,
            logical_file_bytes: m.len(),
            allocated_bytes: m
                .blocks()
                .checked_mul(512)
                .ok_or_else(|| invalid("fixture allocation overflow"))?,
        })
    };
    let bounds = p.bounds()?;
    let fs = canonical_acquisition::Filesystem {
        allocation_unit_bytes: p.primary.allocation_unit_bytes,
        available_bytes: bounds.conservative_primary_headroom.bytes + 1024 * 1024 * 1024,
        available_inodes: bounds.conservative_primary_headroom.inodes + 10000,
    };
    let roots = [
        (
            store.artifacts.root(),
            "artifacts",
            status.artifacts.clone(),
        ),
        (
            store.private_artifacts.root(),
            "provider_private",
            status.provider_private.clone(),
        ),
        (
            store.private_archives.root(),
            "legacy_private",
            status.legacy_private.clone(),
        ),
    ];
    let mut observed = Vec::new();
    for (path, role, state) in roots {
        observed.push(canonical_acquisition::RootObservation {
            role: role.into(),
            location: location(path)?,
            filesystem: fs.clone(),
            status: state,
        });
    }
    let mut header = [0u8; 100];
    fs::File::open(db)
        .map_err(storage)?
        .read_exact(&mut header)
        .map_err(storage)?;
    let pages = u32::from_be_bytes(header[28..32].try_into().unwrap()) as u64;
    let page_size = u16::from_be_bytes(header[16..18].try_into().unwrap()) as u64;
    let page_size = if page_size == 1 { 65536 } else { page_size };
    let side = |suffix: &str| -> Result<Option<canonical_acquisition::FileObservation>, LabError> {
        let q = PathBuf::from(format!("{}{suffix}", db.display()));
        if q.try_exists().map_err(storage)? {
            file(&q).map(Some)
        } else {
            Ok(None)
        }
    };
    let profile = p.database.profile.clone();
    let profile_sha256 = installed_database_control_sha256(store)?;
    let observation = canonical_acquisition::Observation {
        schema_version: 1,
        profile: canonical_acquisition::OBSERVATION_PROFILE.into(),
        canonical_plan_sha256: status.plan_sha256,
        canonical_plan: status.plan,
        roots: observed.try_into().map_err(|_| invalid("fixture roots"))?,
        database: canonical_acquisition::DatabaseObservation {
            profile_sha256,
            limits: profile.limits()?,
            profile,
            database: file(db)?,
            wal: side("-wal")?,
            shm: side("-shm")?,
            filesystem: fs,
            header_page_size: page_size,
            header_database_pages: pages,
            current_logical_page_count: None,
            connection_settings_verified: false,
        },
        physical_capacity_reserved: false,
        operationally_qualified: false,
        unqualified: canonical_acquisition::UNQUALIFIED
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };
    Ok(
        json!({"status":"matched","code":"held_canonical_storage_observed","observation":observation}),
    )
}

/// Rebind a generated report to the actual child/Store selections. Capacity and
/// manager statements remain generated; only the identity inputs are actual.
pub(super) fn rebind_template(
    response: &mut ObservedResponse,
    client: &mut crate::tiny_host_observer::ClientEnrollment,
    p: &physical_capacity::Profile,
    window: &core::operating_window::Binding,
    fact: &crate::held_self_image::SelfImageFact,
    now: u64,
) -> Result<(), LabError> {
    let read = |r: &ObservedResponse, n: &str| -> Result<serde_json::Value, LabError> {
        let b = STANDARD
            .decode(
                &r.originals
                    .get(n)
                    .ok_or_else(|| invalid("fixture role missing"))?
                    .body_base64,
            )
            .map_err(storage)?;
        lab_core::decode_record_json(&b)
    };
    let put = |r: &mut ObservedResponse, n: &str, v: &serde_json::Value| -> Result<(), LabError> {
        let b = record(v)?;
        need(b.len() <= 32768, "fixture role bound")?;
        r.originals.insert(
            n.into(),
            Original {
                sha256: sagrada_lab::sha256(&b),
                bytes: b.len() as u64,
                body_base64: STANDARD.encode(b),
            },
        );
        Ok(())
    };
    response.generation = p.generation.clone();
    response.boot_id = p.boot_id.clone();
    client.generation = p.generation.clone();
    client.boot_id = p.boot_id.clone();
    let mut raw = read(response, "host_resources_original")?;
    for k in ["host_first", "host_last"] {
        raw[k]["boot_id_base64"] = STANDARD.encode(format!("{}\n", p.boot_id)).into();
    }
    put(response, "host_resources_original", &raw)?;
    let original = &response.originals["host_resources_original"];
    let mut report = read(response, "host_resources_inspection")?;
    for k in ["host_first", "host_last"] {
        report[k]["boot_id"] = p.boot_id.clone().into();
    }
    report["source_body_sha256"] = original.sha256.clone().into();
    report["source_body_bytes"] = original.bytes.into();
    put(response, "host_resources_inspection", &report)?;
    let mut endpoint = read(response, "docker_endpoint_original")?;
    endpoint["boot_id"] = p.boot_id.clone().into();
    endpoint["resources_original_sha256"] = response.originals["host_resources_original"]
        .sha256
        .clone()
        .into();
    put(response, "docker_endpoint_original", &endpoint)?;
    let original = &response.originals["docker_endpoint_original"];
    let mut report = read(response, "docker_endpoint_inspection")?;
    report["boot_id"] = p.boot_id.clone().into();
    report["source_body_sha256"] = original.sha256.clone().into();
    report["source_body_bytes"] = original.bytes.into();
    put(response, "docker_endpoint_inspection", &report)?;
    let mut peer = read(response, "coordinator_peer")?;
    peer["profile"] = "current_coordinator_peer_v1".into();
    peer["running_executable"] =
        json!({"status":"unavailable","code":"live_executable_measurement_unavailable"});
    peer["pid"] = fact.pid.into();
    peer["uid"] = fact.uid.into();
    peer["gid"] = fact.gid.into();
    // Generated fixture manager state, not an actual systemd observation. The
    // pure historical join requires all three selected manager facts.
    peer["manager"] =
        json!({"MainPID":fact.pid.to_string(),"ActiveState":"active","SubState":"running"});
    peer["installed_executable"] = json!({"path":fact.installed_path,"sha256":fact.sha256,"bytes":fact.bytes,"device":fact.device,"inode":fact.inode});
    put(response, "coordinator_peer", &peer)?;
    let mut w = read(response, "operating_window_inspection")?;
    let geometry = sagrada_lab::sha256(&record(p)?);
    for key in [
        "inspection_v1",
        "finite_scope_source_check",
        "engine_allowance_check",
    ] {
        w[key]["binding"]["generation"] = p.generation.clone().into();
        w[key]["binding"]["boot_id"] = p.boot_id.clone().into();
        w[key]["binding"]["geometry_sha256"] = geometry.clone().into();
        w[key]["binding"]["installed_daemon_sha256"] = p.installed_daemon_sha256.clone().into();
        w[key]["window_id"] = window.window_id.clone().into();
    }
    let starts = json!({"maximum_new_worker_starts":window.maximum_new_worker_starts,"valid_from_unix_seconds":window.valid_from_unix_seconds,"valid_until_unix_seconds":window.valid_until_unix_seconds});
    for key in ["inspection_v1", "finite_scope_source_check"] {
        w[key]["starts"] = starts.clone();
    }
    w["inspection_v1"]["actual_boot_id"] = p.boot_id.clone().into();
    w["inspection_v1"]["manifest_sha256"] = window.manifest_sha256.clone().into();
    w["inspection_v1"]["observed_at_unix_seconds"] = now.into();
    for retained in w["inspection_v1"]["retained_observation_references"]
        .as_array_mut()
        .ok_or_else(|| invalid("fixture retained references"))?
    {
        retained["observed_at_unix_seconds"] = now.into();
        retained["computed_age_seconds"] = 0.into();
    }
    w["inspection_v1"]["window_status"] = "current".into();
    w["engine_allowance_check"]["observed_at_unix_seconds"] = now.into();
    w["engine_allowance_check"]["maximum_new_worker_starts"] =
        window.maximum_new_worker_starts.into();
    w["engine_allowance_check"]["maximum_growth_bytes"] =
        (67108864u64 * u64::from(window.maximum_new_worker_starts) + 1073741824).into();
    put(response, "operating_window_inspection", &w)?;
    Ok(())
}

#[test]
fn generated_peer_rebinding_preserves_exact_held_image_join_fields() {
    // SelfImageFact here is historical metadata only; this test constructs no
    // HeldSelfImage, FreshObservation, operational proof or live capability.
    let mut fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/collector6/owned_components.json"
    ))
    .unwrap();
    let mut response: ObservedResponse =
        serde_json::from_value(fixture["response"].take()).unwrap();
    let mut client: crate::tiny_host_observer::ClientEnrollment =
        serde_json::from_value(fixture["client"].take()).unwrap();
    let p = super::tests::fixture_version(5).config.geometry;
    let fact = crate::held_self_image::SelfImageFact {
        schema_version: 1,
        profile: "held_rust_caller_executable_file_v1".into(),
        provenance: "rust_caller_proc_self_exe".into(),
        installed_path: format!(
            "/opt/research-lab-rust/sha256-{}/labd",
            p.installed_daemon_sha256
        ),
        sha256: p.installed_daemon_sha256.clone(),
        bytes: 4096,
        device: 1,
        inode: 2,
        pid: 1234,
        uid: 11001,
        gid: 11001,
        boot_id: p.boot_id.clone(),
        mapped_memory_verified: false,
        collector_measured_running_image: false,
    };
    let window = core::operating_window::Binding {
        schema_version: 1,
        profile: core::operating_window::PROFILE.into(),
        generation: p.generation.clone(),
        window_id: "generated-join".into(),
        manifest_sha256: "a".repeat(64),
        maximum_new_worker_starts: 1,
        valid_from_unix_seconds: 1793931767,
        valid_until_unix_seconds: 1793932777,
    };
    rebind_template(&mut response, &mut client, &p, &window, &fact, 1793931777).unwrap();
    crate::held_self_image::join_peer(&fact, &p.installed_daemon_sha256, &p.boot_id, &response)
        .unwrap();
    let original = record(&response).unwrap();
    for field in ["ActiveState", "SubState", "MainPID"] {
        let mut changed: ObservedResponse = serde_json::from_slice(&original).unwrap();
        let role = changed.originals.get_mut("coordinator_peer").unwrap();
        let raw = STANDARD.decode(&role.body_base64).unwrap();
        let mut peer = lab_core::decode_record_json(&raw).unwrap();
        peer["manager"].as_object_mut().unwrap().remove(field);
        let raw = record(&peer).unwrap();
        role.bytes = raw.len() as u64;
        role.sha256 = sagrada_lab::sha256(&raw);
        role.body_base64 = STANDARD.encode(raw);
        assert!(
            crate::held_self_image::join_peer(
                &fact,
                &p.installed_daemon_sha256,
                &p.boot_id,
                &changed
            )
            .is_err(),
            "missing {field} must refuse"
        );
    }
}

// Status names the installed control envelope, including the actual database
// identity. The inner numerical profile remains a separate observation field.
fn installed_database_control_sha256(store:&Store)->Result<String,LabError>{
    Ok(store.database_capacity_status()?.ok_or_else(||invalid("fixture installed database guard missing"))?.profile_sha256)
}

#[test]
fn canonical_fixture_uses_installed_database_control_identity(){
    use std::os::unix::fs::PermissionsExt;
    let temp=tempfile::tempdir().unwrap();
    let path=temp.path().join("lab.sqlite3");
    let mut store=Store::create(&path,"generated-control-identity").unwrap();
    assert!(installed_database_control_sha256(&store).is_err());
    let pause=lab_core::Envelope{schema_version:2,command_id:"pause-control-identity-test".into(),expected_head:None,
        preconditions:std::collections::BTreeMap::from([("lab:control".into(),0)]),
        command_type:"lab.pause".into(),payload:json!({"paused":true})};
    store.execute(&pause).unwrap();
    let profile=crate::database_capacity::Profile{schema_version:1,profile:crate::database_capacity::PROFILE.into(),
        authority_generation:store.info().unwrap().generation,expected_head:store.info().unwrap().head,
        page_size:4096,ordinary_max_pages:4096,hard_max_pages:8192};
    store.install_database_capacity(&profile).unwrap();
    let observed=installed_database_control_sha256(&store).unwrap();
    assert_eq!(observed,store.database_capacity_status().unwrap().unwrap().profile_sha256);
    assert_ne!(observed,sagrada_lab::sha256(&record(&profile).unwrap()));
    drop(store);
    // Only disposable test teardown unseals its own control directory.
    for entry in std::fs::read_dir(temp.path()).unwrap(){let entry=entry.unwrap();
        if entry.file_name().to_string_lossy().ends_with(".database-capacity-v1"){
            std::fs::set_permissions(entry.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}
