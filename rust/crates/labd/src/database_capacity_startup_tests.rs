use super::*;
use lab_store::database_capacity::{Profile, PROFILE};
use std::{io::{Read, Seek, SeekFrom}, os::unix::fs::PermissionsExt, path::PathBuf};

const GENERATION: &str = "required-database-startup-test";
struct PrivateTemp(tempfile::TempDir);
impl Drop for PrivateTemp {
    fn drop(&mut self) {
        // Only disposable test teardown. Production has no marker removal path.
        if let Ok(entries) = fs::read_dir(self.0.path()) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().ends_with(".database-capacity-v1") {
                    let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700));
                }
            }
        }
    }
}
fn fixture() -> (PrivateTemp, PathBuf, Store) {
    let temp = PrivateTemp(tempfile::tempdir().unwrap());
    fs::set_permissions(temp.0.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = fs::canonicalize(temp.0.path()).unwrap().join("lab.db");
    let store = Store::create(&path, GENERATION).unwrap();
    (temp, path, store)
}
fn install(store: &mut Store, path: &Path) -> (String, String) {
    store.execute(&lab_core::Envelope { schema_version: 2, command_id: "pause".into(),
        expected_head: None, preconditions: BTreeMap::from([("lab:control".into(),
            store.entity("lab:control").unwrap().map_or(0, |entity| entity.version))]), command_type: "lab.pause".into(),
        payload: serde_json::json!({"paused":true}) }).unwrap();
    let mut file = fs::File::open(path).unwrap();
    file.seek(SeekFrom::Start(16)).unwrap();
    let mut bytes = [0; 2]; file.read_exact(&mut bytes).unwrap();
    let encoded = u16::from_be_bytes(bytes);
    let page_size = if encoded == 1 { 65536 } else { u64::from(encoded) };
    assert!(page_size >= 512);
    let info = store.info().unwrap();
    let database = store.install_database_capacity(&Profile { schema_version: 1, profile: PROFILE.into(),
        authority_generation: info.generation, expected_head: info.head, page_size,
        ordinary_max_pages: (16 * 1024 * 1024) / page_size,
        hard_max_pages: (32 * 1024 * 1024) / page_size }).unwrap().profile_sha256;
    use lab_artifacts::{ArtifactStore, ArchiveStore, PartitionedPublicationPlanV2, PublicationLimits};
    use lab_store::canonical_storage::{CanonicalStoragePlanV1, LegacyRootAllocation, RootAllocation, RootPublicationLimits};
    let private = ArtifactStore::open(&PathBuf::from(format!("{}.provider-private", path.display()))).unwrap();
    let legacy = ArchiveStore::open(&PathBuf::from(format!("{}.legacy-private", path.display()))).unwrap();
    let limits = |bytes, files| PublicationLimits { maximum_payload_bytes: bytes, maximum_files: files };
    let geometry = |identity| RootAllocation { identity, baseline_ceiling: limits(1024 * 1024, 64),
        preparation_growth: limits(65536, 32), old_collection_growth: limits(65536, 32),
        new_lifecycle_growth: limits(65536, 32) };
    let plan = CanonicalStoragePlanV1 { schema_version: 1, profile: lab_store::canonical_storage::PROFILE.into(),
        generation: GENERATION.into(), existing_host_policy_sha256: "a".repeat(64),
        artifacts: geometry(store.artifacts().root_identity().unwrap()),
        provider_private: geometry(private.root_identity().unwrap()),
        legacy_private: LegacyRootAllocation { identity: legacy.root_identity().unwrap(), plan: PartitionedPublicationPlanV2 {
            allocation_identity_sha256: "b".repeat(64), baseline_ceiling: limits(1024 * 1024, 64),
            preparation_growth: limits(65536, 32), old_collection_growth: limits(65536, 32), new_lifecycle_growth: limits(65536, 32) } },
        maximum_tiny_allocations: 2, tiny_per_execution: RootPublicationLimits {
            artifacts: limits(8192, 8), provider_private: limits(0, 0), legacy_private: limits(0, 0) } };
    let canonical = store.install_canonical_storage_guards_v1(&store.info().unwrap(), &plan).unwrap().plan_sha256;
    (database, canonical)
}
fn provider_bytes(live: bool) -> Vec<u8> {
    let mut release = serde_json::json!({
        "schema_version":if live {2} else {1}, "adapter":"rust_provider_bridge_v1",
        "executable":"/must-not-open/python", "python":"pinned",
        "interpreter_sha256":"1".repeat(64),
        "source_sha256":provider_release::SOURCE_FILES.into_iter()
            .map(|name|(name,"2".repeat(64))).collect::<BTreeMap<_,_>>(),
        "transport_profile":if live {lab_core::provider::LIVE_TRANSPORT_PROFILE}
            else {lab_core::provider::FIXED_TRANSPORT_PROFILE}
    });
    if live { release["account_references"] = serde_json::json!({"anthropic_direct":"generated-account"}); }
    else { release["fixture_sha256"] = serde_json::json!("3".repeat(64)); }
    release["release_sha256"] = serde_json::json!(sagrada_lab::sha256(&lab_core::canonical_record_bytes(&release).unwrap()));
    let mut config = serde_json::json!({"schema_version":if live {2} else {1},
        "source_root":"/must-not-open/source", "work_root":"/must-not-open/work", "release":release});
    if live { config["credentials"] = serde_json::json!({"anthropic_direct":{
        "account_reference":"generated-account", "credential_file":"/must-not-open/credential"}}); }
    else { config["fixture_file"] = serde_json::json!("/must-not-open/fixture"); }
    lab_core::canonical_record_bytes(&config).unwrap()
}

#[test]
fn required_guard_flag_is_closed_and_fixed_tiny_cannot_omit_it() {
    let mut fields = BTreeMap::new();
    assert_eq!(selected("serve", &fields).unwrap(), None);
    fields.insert("--tiny-config".into(), "/legacy/development-fixture".into());
    assert!(selected("serve", &fields).unwrap().is_none());
    fields.clear(); fields.insert("--fixed-tiny-config".into(), "/fixed/worker".into());
    assert!(selected("serve", &fields).is_err());
    fields.insert(ARGUMENT.into(), "a".repeat(64));
    assert!(selected("serve", &fields).is_err());
    fields.insert(CANONICAL_ARGUMENT.into(), "b".repeat(64));
    assert_eq!(selected("serve", &fields).unwrap(), Some("a".repeat(64)));
    for mode in ["init", labd::admin_registry_startup::MODE, labd::archive_maintenance::MODE] {
        assert!(selected(mode, &fields).is_err());
    }
    for bad in ["", "null", "AAA", &"A".repeat(64), &"a".repeat(63)] {
        fields.insert(ARGUMENT.into(), bad.into()); assert!(selected("serve", &fields).is_err());
    }
    let args = ["serve", "--fixed-tiny-config", "/fixed/worker", "--activation-config", "/fixed/activation"];
    assert!(crate::parse_args(args.into_iter().map(str::to_owned)).is_err());
    let mut valid = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
    valid.extend([ARGUMENT.into(), "a".repeat(64), CANONICAL_ARGUMENT.into(), "b".repeat(64)]);
    assert!(crate::parse_args(valid.clone().into_iter()).is_ok());
    valid.extend([ARGUMENT.into(), "b".repeat(64)]);
    assert!(crate::parse_args(valid.into_iter()).is_err());
}

#[test]
fn real_provider_codec_distinguishes_live_from_inert_fixture_without_opening_references() {
    let (_temp, _path, store) = fixture();
    let before = store.info().unwrap();
    let inert = provider_document(&provider_bytes(false)).unwrap();
    let live = provider_document(&provider_bytes(true)).unwrap();
    assert!(!inert.live); assert!(live.live);
    assert!(check(&store, None, None, Some(&inert)).is_ok());
    assert!(check(&store, None, None, Some(&live)).is_err());
    assert!(check(&store, Some(&"a".repeat(64)), Some(&"b".repeat(64)), Some(&live)).is_err());
    assert!(inert.check_loaded(&sagrada_lab::sha256(&provider_bytes(false))).is_ok());
    assert!(inert.check_loaded(&sagrada_lab::sha256(&provider_bytes(true))).is_err());
    let mut invalid: serde_json::Value = serde_json::from_slice(&provider_bytes(false)).unwrap();
    invalid["schema_version"] = serde_json::json!(2);
    assert!(provider_document(&serde_json::to_vec(&invalid).unwrap()).is_err());
    assert_eq!(store.info().unwrap(), before);
}

#[test]
fn provider_selector_is_bounded_private_and_never_opens_credential_paths() {
    let (temp, _, _) = fixture();
    let path = fs::canonicalize(temp.0.path()).unwrap().join("provider.json");
    let bytes = provider_bytes(true);
    fs::write(&path, &bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let selected = inspect_provider(&path).unwrap(); assert!(selected.live);
    selected.check_loaded(&sagrada_lab::sha256(&bytes)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(inspect_provider(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let linked = path.with_extension("linked"); fs::hard_link(&path, &linked).unwrap();
    assert!(inspect_provider(&path).is_err()); fs::remove_file(linked).unwrap();
    let link = path.with_extension("symlink"); std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(inspect_provider(&link).is_err());
    fs::write(&path, vec![b' '; provider_release::MAX_CONFIG + 1]).unwrap();
    assert!(inspect_provider(&path).is_err());
}

#[test]
fn exact_guard_check_preserves_head_wal_and_control_bytes_across_reopen() {
    let (_temp, path, mut store) = fixture();
    let (hash, canonical) = install(&mut store, &path);
    let before = store.info().unwrap();
    let control = PathBuf::from(format!("{}.database-capacity-v1/profile.json", path.display()));
    let raw = fs::read(&control).unwrap();
    let metadata = fs::metadata(&control).unwrap();
    let wal_path = PathBuf::from(format!("{}-wal", path.display()));
    let wal = fs::read(&wal_path).unwrap();
    let live = provider_document(&provider_bytes(true)).unwrap();
    let root_before = store.canonical_storage_status().unwrap();
    check(&store, Some(&hash), Some(&canonical), Some(&live)).unwrap();
    assert!(check(&store, Some(&"f".repeat(64)), Some(&canonical), Some(&live)).is_err());
    assert!(check(&store, Some(&hash), Some(&"f".repeat(64)), Some(&live)).is_err());
    assert_eq!(store.canonical_storage_status().unwrap(), root_before);
    assert_eq!(store.info().unwrap(), before);
    assert_eq!(fs::read(&control).unwrap(), raw);
    assert_eq!(fs::metadata(&control).unwrap().modified().unwrap(), metadata.modified().unwrap());
    assert_eq!(fs::read(&wal_path).unwrap(), wal);
    drop(store);
    let reopened = Store::open(&path, GENERATION).unwrap();
    check(&reopened, Some(&hash), Some(&canonical), Some(&live)).unwrap();
    assert_eq!(reopened.info().unwrap(), before);
}

#[test]
fn omitted_marker_on_cold_restore_cannot_satisfy_required_service_profile() {
    let (_temp, path, mut store) = fixture();
    let (hash, canonical) = install(&mut store, &path);
    let before = store.info().unwrap(); drop(store);
    let directory = PathBuf::from(format!("{}.database-capacity-v1", path.display()));
    let retained = PathBuf::from(format!("{}.omitted.database-capacity-v1", path.display()));
    fs::rename(&directory, &retained).unwrap(); // Simulated incomplete restore only.
    let legacy = Store::open(&path, GENERATION).unwrap();
    assert!(legacy.database_capacity_status().unwrap().is_none());
    assert!(check(&legacy, Some(&hash), Some(&canonical), None).is_err());
    assert!(!directory.exists()); assert_eq!(legacy.info().unwrap(), before);
}

#[test]
fn paired_storage_options_cannot_qualify_one_half_of_the_boundary() {
    let (_temp, _path, store) = fixture();
    for (database, canonical) in [(Some("a".repeat(64)), None), (None, Some("b".repeat(64)))] {
        let mut fields = BTreeMap::new();
        if let Some(hash) = &database { fields.insert(ARGUMENT.into(), hash.clone()); }
        if let Some(hash) = &canonical { fields.insert(CANONICAL_ARGUMENT.into(), hash.clone()); }
        assert!(selected("serve", &fields).is_err());
        assert!(check(&store, database.as_deref(), canonical.as_deref(), None).is_err());
    }
    let mut fields = BTreeMap::from([(ARGUMENT.into(), "a".repeat(64)), (CANONICAL_ARGUMENT.into(), "invalid".into())]);
    assert!(selected("serve", &fields).is_err());
    fields.insert(CANONICAL_ARGUMENT.into(), "b".repeat(64));
    assert!(selected("serve", &fields).is_ok());
    assert!(selected("init", &fields).is_err());
}

#[test]
fn cold_missing_partial_or_corrupt_canonical_controls_refuse_without_reinstallation() {
    for fault in ["both", "public", "provider", "legacy", "corrupt", "plan"] {
        let (_temp, path, mut store) = fixture();
        let (database, canonical) = install(&mut store, &path);
        let before = store.info().unwrap();
        let roots = [store.artifacts().root().to_path_buf(),
            PathBuf::from(format!("{}.provider-private", path.display())),
            PathBuf::from(format!("{}.legacy-private", path.display()))];
        drop(store);
        let marker = ".sagrada-publication-allowance-v2";
        let indexes: &[usize] = match fault { "both" => &[0, 1], "public" => &[0],
            "provider" => &[1], "legacy" => &[2], _ => &[] };
        for &index in indexes {
            fs::rename(roots[index].join(marker), roots[index].join("retained-omitted-guard")).unwrap();
        }
        if fault == "corrupt" { fs::write(roots[0].join(marker), b"generated corrupt control").unwrap(); }
        if fault == "plan" { fs::rename(roots[2].join(&canonical), roots[2].join("retained-omitted-plan")).unwrap(); }
        let reopened = Store::open(&path, GENERATION).unwrap();
        assert_eq!(reopened.database_capacity_status().unwrap().unwrap().profile_sha256, database);
        assert!(check(&reopened, Some(&database), Some(&canonical), None).is_err(), "{fault}");
        assert_eq!(reopened.info().unwrap(), before);
        for &index in indexes { assert!(!roots[index].join(marker).exists()); }
        if fault == "corrupt" { assert_eq!(fs::read(roots[0].join(marker)).unwrap(), b"generated corrupt control"); }
        if fault == "plan" { assert!(!roots[2].join(&canonical).exists()); }
    }
}

#[tokio::test]
async fn missing_guard_refuses_normal_start_before_token_or_fixed_adapter_access() {
    let (_temp, path, store) = fixture();
    let before = store.info().unwrap(); drop(store);
    let fields = BTreeMap::from([
        ("--db".into(), path.to_str().unwrap().into()), ("--generation".into(), GENERATION.into()),
        ("--token-file".into(), "/must-not-open/token".into()),
        ("--fixed-tiny-config".into(), "/must-not-open/worker".into()),
        ("--activation-config".into(), "/must-not-open/activation".into()),
        (ARGUMENT.into(), "a".repeat(64)),
        (CANONICAL_ARGUMENT.into(), "b".repeat(64)),
    ]);
    let result = crate::run("serve".into(), fields, None, None, None, None).await;
    assert!(matches!(result, Err(LabError::Invalid(message)) if message == "required database guard is absent"));
    let reopened = Store::open(&path, GENERATION).unwrap();
    assert_eq!(reopened.info().unwrap(), before);
    assert!(reopened.database_capacity_status().unwrap().is_none());
}

#[tokio::test]
async fn provider_only_live_start_requires_guard_before_adapter_or_credential_access() {
    let (temp, path, store) = fixture();
    let before = store.info().unwrap(); drop(store);
    let config = fs::canonicalize(temp.0.path()).unwrap().join("provider.json");
    fs::write(&config, provider_bytes(true)).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let fields = BTreeMap::from([
        ("--db".into(), path.to_str().unwrap().into()), ("--generation".into(), GENERATION.into()),
        ("--token-file".into(), "/must-not-open/token".into()),
        ("--provider-config".into(), config.to_str().unwrap().into()),
    ]);
    let result = crate::run("serve".into(), fields, None, None, None, None).await;
    assert!(matches!(result, Err(LabError::Invalid(message)) if message == "live provider startup requires a pinned database profile"));
    let reopened = Store::open(&path, GENERATION).unwrap();
    assert_eq!(reopened.info().unwrap(), before);
    assert!(reopened.database_capacity_status().unwrap().is_none());
}
