//! Generated inspection data only; no effect proof or operating grant.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use crate::tiny_host_observer::ClientEnrollment;

pub(crate) struct Fixture {
    pub command: Envelope,
    pub config: CollectorConfigurationV3,
    pub policy: core::PolicyDocument,
    pub status: CanonicalStorageStatusV1,
    pub client: ClientEnrollment,
    pub response: ObservedResponse,
}
fn original(value: &Value) -> crate::tiny_host_observer::Original {
    let raw=record(value).unwrap();
    serde_json::from_value(json!({"sha256":sagrada_lab::sha256(&raw),"bytes":raw.len(),
        "body_base64":STANDARD.encode(raw)})).unwrap()
}
pub(crate) fn fixture() -> Fixture {
    fixture_version(2)
}
pub(crate) fn fixture_version(version:u32) -> Fixture {
    assert!(matches!(version,2|3|4|5));
    let (geometry,mut plan,mut response)=canonical_acquisition::tests::fixture();
    response.schema_version=version;response.profile=format!("fixed_tiny_preactivation_response_v{version}");
    if matches!(version,4|5) {response.findings.worker_service=Some(crate::tiny_host_observer::Finding {status:crate::tiny_host_observer::FindingStatus::Unavailable,code:"worker_service_observation_unavailable".into(),original_roles:vec![]});}
    if version==5 {response.findings.host_resources=Some(crate::tiny_host_observer::Finding {status:crate::tiny_host_observer::FindingStatus::Unavailable,code:"host_resources_observation_unavailable".into(),original_roles:vec![]});}
    let client=ClientEnrollment {schema_version:version,profile:format!("fixed_tiny_collector_client_v{version}"),
        socket_path:"/run/onesesh-tiny-collector-v1/check.sock".into(),
        socket_identity:crate::retired_source_checker::FileIdentity{device:17,inode:20},
        socket_directory_identity:crate::retired_source_checker::FileIdentity{device:17,inode:21},
        client_uid:11001,client_gid:11001,timeout_seconds:30,
        collector_configuration_sha256:response.collector_configuration_sha256.clone(),
        collector_release_sha256:response.collector_release_sha256.clone(),boot_id:response.boot_id.clone(),
        generation:response.generation.clone(),activation_sha256:response.activation_sha256.clone(),
        target_sha256:response.target_sha256.clone(),supervised_scope_selection:None};
    let config=CollectorConfigurationV3 {schema_version:3,profile:CONFIGURATION_PROFILE.into(),geometry,
        legacy:CollectorConfigurationV2 {schema_version:2,profile:"fixed_existing_host_collector_configuration_v2".into(),
            collector_release_sha256:response.collector_release_sha256.clone(),
            channel_enrollment_sha256:sagrada_lab::sha256(&record(&client).unwrap()),
            standing_authority_sha256:"1".repeat(64),handoff_id:"2".repeat(64),
            activation_id:response.activation_sha256.clone(),target_enrollment_sha256:response.target_sha256.clone(),
            physical_closure_evidence_sha256:"3".repeat(64),storage:plan.legacy_private.plan.clone(),
            reserved_baseline_preparation_collection_bytes:57344,new_lifecycle_capacity_bytes:65536}};
    let policy=core::PolicyDocument {schema_version:3,profile:core::PROFILE_V3.into(),handoff_id:config.legacy.handoff_id.clone(),
        source_inventory_sha256:"4".repeat(64),budget_id:"alpha".into(),activation_id:config.legacy.activation_id.clone(),
        activation_current_version:1,capability_id:"paired".into(),target_enrollment_sha256:config.legacy.target_enrollment_sha256.clone(),
        adapter_release_sha256:lab_core::activation::MIXED_TRAIN.into(),evaluation_release_sha256:Some(lab_core::activation::MIXED_DRAW.into()),
        sender_config_sha256:"5".repeat(64),standing_authority_sha256:config.legacy.standing_authority_sha256.clone(),
        collector_release_sha256:config.legacy.collector_release_sha256.clone(),resource_evidence_sha256:"6".repeat(64),
        maximum_timeout_seconds:10,maximum_input_bytes:1024,maximum_output_bytes:1024,maximum_scope_entries:1,
        scratch_limit_bytes:4096,retention_allocation_bytes:122880,proof_publication_partition_bytes:57344,
        retained_bytes_per_execution:65536,command_metadata_bytes:1024,valid_from_unix_seconds:100,
        valid_until_unix_seconds:200,authorized_host_until_unix_seconds:210,operating_window:None,storage_v2:Some(config.storage_binding().unwrap())};
    let policy_sha=sagrada_lab::sha256(&record(&policy).unwrap());plan.existing_host_policy_sha256=policy_sha.clone();
    let command=Envelope {schema_version:2,command_id:"generated-storage-preparation".into(),expected_head:None,
        preconditions:Default::default(),command_type:"authority.existing_host_enroll".into(),payload:json!({"policy_sha256":policy_sha})};
    response.command_request_sha256=request_hash(&command).unwrap();
    let raw=STANDARD.decode(&response.originals["canonical_storage"].body_base64).unwrap();
    let mut canonical:Value=serde_json::from_slice(&raw).unwrap();
    let plan_hash=sagrada_lab::sha256(&record(&plan).unwrap());
    canonical["observation"]["canonical_plan"]=serde_json::to_value(&plan).unwrap();
    canonical["observation"]["canonical_plan_sha256"]=json!(plan_hash);
    for i in 0..2 {canonical["observation"]["roots"][i]["status"]["plan"]["allocation_identity_sha256"]=json!(plan_hash);}
    let observed:canonical_acquisition::Observation=serde_json::from_value(canonical["observation"].clone()).unwrap();
    response.originals.insert("canonical_storage".into(),original(&canonical));
    let native_raw=STANDARD.decode(&response.originals["physical_journal"].body_base64).unwrap();
    let mut native:Value=serde_json::from_slice(&native_raw).unwrap();native["canonical_storage"]=canonical;
    if version>=3 {
        native["schema_version"]=json!(3);native["profile"]=json!("fixed_tiny_storage_observation_v3");
        native["physical_volumes"]=json!({"status":"unavailable","code":"physical_volume_observation_unavailable","first":null,"last":null});
    }
    response.originals.insert("physical_journal".into(),original(&native));
    let status=CanonicalStorageStatusV1 {plan_sha256:plan_hash,tiny_reserved:plan.validate().unwrap(),plan,
        artifacts:observed.roots[0].status.clone(),provider_private:observed.roots[1].status.clone(),
        legacy_private:observed.roots[2].status.clone()};
    Fixture {command,config,policy,status,client,response}
}
fn prepared_original(f: &Fixture) -> PreparationOriginal {
    PreparationOriginal {staged_policy:None,schema_version:3,profile:ORIGINAL_PROFILE.into(),command:f.command.clone(),
        generation:f.config.geometry.generation.clone(),policy_sha256:f.status.plan.existing_host_policy_sha256.clone(),
        policy:f.policy.clone(),configuration:f.config.clone(),canonical_plan:f.status.plan.clone(),
        captured_roots:CapturedRoots::from_status(&f.status),
        collector_client_json:String::from_utf8(record(&f.client).unwrap()).unwrap(),
        collector_response_json:String::from_utf8(record(&f.response).unwrap()).unwrap()}
}
#[test]
fn stable_v3_selection_keeps_legacy_semantics_and_has_no_final_plan_cycle() {
    let f=fixture();let old=f.config.legacy.storage_binding().unwrap();let new=f.config.storage_binding().unwrap();
    assert_eq!(old.plan_sha256,new.plan_sha256);
    assert_eq!(old.new_lifecycle_capacity_bytes,new.new_lifecycle_capacity_bytes);
    assert_ne!(old.collector_configuration_sha256,new.collector_configuration_sha256);
    let before=record(&f.config).unwrap();let legacy=record(&f.config.legacy).unwrap();
    let mut changed=f.status.plan.clone();changed.existing_host_policy_sha256="9".repeat(64);
    assert_ne!(record(&changed).unwrap(),record(&f.status.plan).unwrap());
    assert_eq!(record(&f.config).unwrap(),before);
    assert!(!String::from_utf8(before).unwrap().contains("canonical_plan_sha256"));
    let roundtrip:CollectorConfigurationV2=serde_json::from_slice(&legacy).unwrap();
    assert_eq!(record(&roundtrip).unwrap(),legacy);
    assert_eq!(roundtrip.storage_binding().unwrap(),old);
    let mut wrong=f.config.clone();wrong.geometry.legacy_private.allocation.old_collection_growth.maximum_files+=2;
    assert!(wrong.storage_binding().is_err());
    let mut value=serde_json::to_value(&f.config).unwrap();value["canonical_plan_sha256"]=json!("9".repeat(64));
    assert!(serde_json::from_value::<CollectorConfigurationV3>(value).is_err());
}
#[test]
fn historical_preparation_is_complete_inspection_without_fresh_or_event_authority() {
    let f=fixture();let raw=record(&prepared_original(&f)).unwrap();
    let result=validate_storage_preparation_original_v3(&raw).unwrap();
    assert!(!result.operationally_qualified && !result.physical_capacity_reserved && !result.canonical_transition);
    assert_eq!(result.attribution.collector_response_sha256,sagrada_lab::sha256(&record(&f.response).unwrap()));
    for pointer in ["/generation","/policy_sha256","/captured_roots/artifacts","/captured_roots/provider_private",
        "/captured_roots/legacy_private","/configuration/legacy/channel_enrollment_sha256",
        "/configuration/legacy/activation_id","/configuration/legacy/target_enrollment_sha256"] {
        let mut bad=serde_json::to_value(prepared_original(&f)).unwrap();*bad.pointer_mut(pointer).unwrap()=json!("7".repeat(64));
        assert!(validate_storage_preparation_original_v3(&record(&bad).unwrap()).is_err(),"{pointer}");
    }
    let mut bad=prepared_original(&f);let mut client=serde_json::to_value(&f.client).unwrap();
    client["collector_configuration_sha256"]=json!("7".repeat(64));
    bad.collector_client_json=String::from_utf8(record(&client).unwrap()).unwrap();
    assert!(validate_storage_preparation_original_v3(&record(&bad).unwrap()).is_err());
    let mut bad=prepared_original(&f);bad.collector_response_json.push(' ');
    assert!(validate_storage_preparation_original_v3(&record(&bad).unwrap()).is_err());
}
#[test]
fn version_four_preserves_v3_bytes_and_separately_joins_historical_caller_fact() {
    let f=fixture();let old=prepared_original(&f);let before=record(&old).unwrap();
    let fact=crate::held_self_image::SelfImageFact {schema_version:1,
        profile:"held_rust_caller_executable_file_v1".into(),provenance:"rust_caller_proc_self_exe".into(),
        installed_path:format!("/opt/research-lab-rust/sha256-{}/labd",f.config.geometry.installed_daemon_sha256),
        sha256:f.config.geometry.installed_daemon_sha256.clone(),bytes:4096,device:17,inode:99,
        pid:123,uid:11001,gid:11001,boot_id:f.config.geometry.boot_id.clone(),mapped_memory_verified:false,
        collector_measured_running_image:false};
    let current=PreparationOriginalV4 {schema_version:4,profile:"existing_host_storage_preparation_original_v4".into(),
        storage_preparation_v3:old,rust_caller_executable:fact};
    let raw=record(&current).unwrap();let report=validate_storage_preparation_original(&raw).unwrap();
    assert_eq!(report.schema_version,4);assert!(report.rust_caller_executable.is_some());
    assert!(!report.operationally_qualified&&!report.canonical_transition);
    assert_eq!(record(&current.storage_preparation_v3).unwrap(),before);
    assert_eq!(validate_storage_preparation_original(&before).unwrap().schema_version,3);
    assert!(validate_storage_preparation_original_v3(&raw).is_err());
    for field in ["pid","uid","gid","inode","device"] {
        let mut changed=serde_json::to_value(&current).unwrap();changed["rust_caller_executable"][field]=json!(9001);
        assert!(validate_storage_preparation_original(&record(&changed).unwrap()).is_err(),"{field}");
    }
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn version_five_embeds_exact_older_records_and_cannot_recreate_live_custody() {
    for version in [3,5] {

    let f=fixture_version(version);let old=prepared_original(&f);let old_bytes=record(&old).unwrap();
    let image=crate::held_self_image::SelfImageFact {schema_version:1,profile:"held_rust_caller_executable_file_v1".into(),
        provenance:"rust_caller_proc_self_exe".into(),installed_path:format!("/opt/research-lab-rust/sha256-{}/labd",f.config.geometry.installed_daemon_sha256),
        sha256:f.config.geometry.installed_daemon_sha256.clone(),bytes:4096,device:17,inode:99,pid:123,uid:11001,gid:11001,
        boot_id:f.config.geometry.boot_id.clone(),mapped_memory_verified:false,collector_measured_running_image:false};
    let v4=PreparationOriginalV4 {schema_version:4,profile:"existing_host_storage_preparation_original_v4".into(),
        storage_preparation_v3:old,rust_caller_executable:image};
    let v4_bytes=record(&v4).unwrap();
    let status=crate::database_capacity::Status {profile_sha256:"b".repeat(64),authority_generation:f.config.geometry.generation.clone(),
        installed_head:f.config.geometry.database.profile.expected_head.clone(),page_size:4096,page_count:8,ordinary_max_pages:16,
        hard_max_pages:64,wal_bytes:0,shm_bytes:0,limits:f.config.geometry.database.profile.limits().unwrap(),physical_capacity_reserved:false};
    let before=json!({"generation":f.config.geometry.generation,"head":"e".repeat(64),
        "canonical_plan_sha256":f.status.plan_sha256,"observed_at_unix_seconds":150,"pid":123,"uid":11001,"gid":11001,"status":status});
    let mut after=before.clone();after["observed_at_unix_seconds"]=json!(151);
    let inputs=serde_json::from_value(json!({"schema_version":1,"profile":"rust_store_physical_acquisition_inputs_v1",
        "before":before,"after":after})).unwrap();
    let v5=PreparationOriginalV5 {schema_version:5,profile:"existing_host_storage_preparation_original_v5".into(),
        storage_preparation_v4:v4,physical_acquisition:inputs};
    let raw=record(&v5).unwrap();let report=validate_storage_preparation_original(&raw).unwrap();
    assert_eq!(report.schema_version,5);assert!(!report.operationally_qualified&&!report.canonical_transition);
    assert!(!report.physical_acquisition.unwrap().full_physical_measurement);
    assert_eq!(record(&v5.storage_preparation_v4).unwrap(),v4_bytes);
    assert_eq!(record(&v5.storage_preparation_v4.storage_preparation_v3).unwrap(),old_bytes);
    assert_eq!(validate_storage_preparation_original(&v4_bytes).unwrap().schema_version,4);
    assert!(validate_storage_preparation_original_v3(&raw).is_err());
    let mut bad=serde_json::to_value(&v5).unwrap();bad["physical_acquisition"]["after"]["head"]=json!("f".repeat(64));
    assert!(validate_storage_preparation_original(&record(&bad).unwrap()).is_err());

    }
}
#[test]
fn unguarded_capture_is_explicit_and_partial_or_corrupt_guards_never_fall_back() {
    let t=tempfile::tempdir().unwrap();let store=Store::create(&t.path().join("lab.db"),"generated").unwrap();
    assert!(capture(&store).unwrap().is_none());
    let f=fixture();store.artifacts.install_partitioned_publication_allowance_v2(&f.status.artifacts.plan).unwrap();
    assert!(capture(&store).is_err());
    let t=tempfile::tempdir().unwrap();let store=Store::create(&t.path().join("lab.db"),"generated").unwrap();
    std::fs::write(store.private_artifacts.root().join(".sagrada-publication-allowance-v2"),b"damaged").unwrap();
    assert!(capture(&store).is_err());
}
#[test]
fn prospective_snapshot_needs_exact_store_selection_but_no_fabricated_active_authority() {
    let f=fixture();let t=tempfile::tempdir().unwrap();
    let mut store=Store::create(&t.path().join("lab.db"),&f.config.geometry.generation).unwrap();
    let pause=Envelope {schema_version:2,command_id:"generated-pause".into(),expected_head:None,
        preconditions:std::collections::BTreeMap::from([("lab:control".into(),0)]),
        command_type:"lab.pause".into(),payload:json!({"paused":true})};
    store.execute(&pause).unwrap();
    let info=store.info().unwrap();
    let pages=u64::try_from(store.connection.query_row("PRAGMA page_count",[],|r|r.get::<_,i64>(0)).unwrap()).unwrap();
    let page_size=u64::try_from(store.connection.query_row("PRAGMA page_size",[],|r|r.get::<_,i64>(0)).unwrap()).unwrap();
    store.install_database_capacity(&crate::database_capacity::Profile {schema_version:1,
        profile:crate::database_capacity::PROFILE.into(),authority_generation:info.generation,
        expected_head:info.head,page_size,ordinary_max_pages:pages+16,hard_max_pages:pages+256}).unwrap();
    let policy_raw=record(&f.policy).unwrap();store.private_archives.put(&policy_raw).unwrap();
    let mut plan=f.status.plan.clone();plan.artifacts.identity=store.artifacts.root_identity().unwrap();
    plan.provider_private.identity=store.private_artifacts.root_identity().unwrap();
    plan.legacy_private.identity=store.private_archives.root_identity().unwrap();
    store.install_canonical_storage_guards_v1(&store.info().unwrap(),&plan).unwrap();
    let before=store.info().unwrap();let guard=store.canonical_storage_status().unwrap();
    let db_before=store.database_capacity_status().unwrap().unwrap();
    let mut command=f.command.clone();command.expected_head=Some(before.head.clone());
    let snapshot=store.prepare_existing_host_storage_inspection_v3(&command).unwrap();
    assert_eq!(snapshot.policy_sha256,plan.existing_host_policy_sha256);
    assert!(store.existing_host_admission(&command).is_err());
    let mut wrong=command.clone();wrong.expected_head=Some("0".repeat(64));
    assert!(store.prepare_existing_host_storage_inspection_v3(&wrong).is_err());
    let mut wrong=command.clone();wrong.payload=json!({"policy_sha256":"0".repeat(64)});
    assert!(store.prepare_existing_host_storage_inspection_v3(&wrong).is_err());
    let mut wrong=command.clone();wrong.command_type="authority.existing_host_revoke".into();
    assert!(store.prepare_existing_host_storage_inspection_v3(&wrong).is_err());
    let mut wrong=command;wrong.preconditions.insert("lab:control".into(),999);
    assert!(store.prepare_existing_host_storage_inspection_v3(&wrong).is_err());
    assert_eq!(store.info().unwrap(),before);assert_eq!(store.canonical_storage_status().unwrap(),guard);
    assert_eq!(store.database_capacity_status().unwrap().unwrap(),db_before);
    snapshot.physical_before.current().unwrap();
    assert_eq!(store.private_archives.read(&plan.existing_host_policy_sha256).unwrap(),policy_raw);
}
pub(crate) fn prepare_fixture(source:FreshObservation) -> Result<PreparedStorageAcquisitionV3,LabError> {
    let f=fixture_version(source.response().schema_version);prepare(&f.command,&f.config.geometry.generation,&f.status.plan.existing_host_policy_sha256,
        &f.policy,&f.status,&f.config,source,record(&f.client).unwrap(),None)
}

#[test]
fn collector5_compatibility_does_not_select_policy4_or_open_resource_admission() {
    let f=fixture_version(5);
    f.config.policy(&f.policy).unwrap();
    assert_eq!(f.policy.schema_version,3);
    let mut next=f.policy.clone();next.schema_version=4;next.profile=core::PROFILE_V4.into();
    next.operating_window=Some(core::operating_window::Binding {schema_version:1,
        profile:core::operating_window::PROFILE.into(),generation:f.config.geometry.generation.clone(),
        window_id:"future-window".into(),manifest_sha256:"8".repeat(64),maximum_new_worker_starts:1,
        valid_from_unix_seconds:100,valid_until_unix_seconds:200});
    assert!(next.valid_release_roles());
    assert!(f.config.policy(&next).is_err());
    assert!(FixedExistingHostVerifier::unavailable().configuration_v2().is_err());
}

pub(crate) fn assert_unfinalized_window_selection_refuses(prepared:PreparedStorageAcquisitionV3) {
    super::storage_window_selection::tests::assert_unfinalized_refuses(prepared);
}

#[test]
fn staged_physical_selection_binds_actual_wrapper_and_command_without_legacy_alias() {
    let f=fixture_version(5);
    let mut policy=f.policy.clone();policy.schema_version=4;policy.profile=core::PROFILE_V4.into();
    policy.operating_window=Some(core::operating_window::Binding {schema_version:1,profile:core::operating_window::PROFILE.into(),
        generation:f.config.geometry.generation.clone(),window_id:"generated-staged".into(),manifest_sha256:"8".repeat(64),
        maximum_new_worker_starts:1,valid_from_unix_seconds:100,valid_until_unix_seconds:200});
    let envelope=core::staged::PolicyEnvelopeV5 {schema_version:5,profile:core::staged::POLICY_PROFILE.into(),
        window_policy:policy.clone(),resource_profile:core::staged::PROOF_PROFILE.into()};
    let hash=sagrada_lab::sha256(&record(&envelope).unwrap());
    let mut command=f.command.clone();command.command_type=core::staged::ENROLL_COMMAND.into();command.payload["policy_sha256"]=json!(hash);
    let mut plan=f.status.plan.clone();plan.existing_host_policy_sha256=hash.clone();
    selected_policy(&f.config,&command,&f.config.geometry.generation,&hash,&policy,&plan,Some(&envelope)).unwrap();
    assert!(selected(&f.config,&command,&f.config.geometry.generation,&hash,&policy,&plan).is_err());
    let wrong=sagrada_lab::sha256(&record(&policy).unwrap());
    assert!(selected_policy(&f.config,&command,&f.config.geometry.generation,&wrong,&policy,&plan,Some(&envelope)).is_err());
    let mut legacy=serde_json::to_value(prepared_original(&f)).unwrap();legacy["staged_policy"]=serde_json::Value::Null;
    assert!(serde_json::from_value::<PreparationOriginal>(legacy).is_err());
}
