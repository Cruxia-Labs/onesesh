use super::*;
use serde_json::json;

fn encoded(value: &impl Serialize) -> Vec<u8> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).unwrap()).unwrap()
}
fn write(path: &Path, raw: &[u8], mode: u32) {
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(path, raw).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
pub(crate) fn fixture() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    // Canonicalization only for the generated test root (/var -> /private/var
    // on macOS); the production loader refuses caller-supplied symlinks.
    let root = temp.path().canonicalize().unwrap();
    let source = root.join("source");
    fs::create_dir(&source).unwrap();
    let package = source.join("research_lab");
    fs::create_dir(&package).unwrap();
    let work = root.join("private-work");
    fs::create_dir(&work).unwrap();
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();
    let interpreter = root.join("inert-python");
    write(&interpreter, b"never executed", 0o400);
    let mut hashes = BTreeMap::new();
    for name in SOURCE_FILES {
        let body = format!("# inert generated {name}\n");
        write(&package.join(name), body.as_bytes(), 0o400);
        hashes.insert(name.to_owned(), sha(body.as_bytes()));
    }
    let mut release = Release {
        schema_version: 2,
        adapter: "rust_provider_bridge_v1".into(),
        executable: interpreter.to_str().unwrap().into(),
        python: "fixture never executed".into(),
        interpreter_sha256: sha(b"never executed"),
        source_sha256: hashes,
        transport_profile: LIVE_TRANSPORT_PROFILE.into(),
        fixture_sha256: None,
        account_references: BTreeMap::from([(
            "anthropic_direct".into(),
            "generated-account".into(),
        )]),
        release_sha256: "0".repeat(64),
    };
    rehash(&mut release);
    let config = json!({"schema_version":2,"source_root":source,"work_root":work,
        "credentials":{"anthropic_direct":{"account_reference":"generated-account",
            "credential_file":root.join("absent-secret-never-opened")}},"release":release});
    let path = root.join("sender.json");
    write(&path, &encoded(&config), 0o600);
    (temp, path)
}
fn rehash(release: &mut Release) {
    let mut value = serde_json::to_value(&*release).unwrap();
    value.as_object_mut().unwrap().remove("release_sha256");
    release.release_sha256 = sha(&encoded(&value));
}

#[test]
fn actual_loader_retains_originals_and_never_needs_the_credential() {
    let (_temp, path) = fixture();
    let loaded = LoadedRelease::load(&path).unwrap();
    assert_eq!(loaded.config_bytes(), fs::read(&path).unwrap());
    assert_eq!(loaded.interpreter(), b"never executed");
    assert_eq!(loaded.sources().len(), 4);
    assert!(!Path::new(&loaded.config().credentials["anthropic_direct"].credential_file).exists());
    let config = config_document(loaded.config_bytes()).unwrap();
    assert_eq!(config.release, loaded.config().release);
    assert_eq!(sha(loaded.config_bytes()), loaded.config_sha256());
}

#[test]
fn capped_session_loads_the_exact_six_files_and_rejects_profile_substitution() {
    let (_temp, path) = fixture();
    let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut release: Release = serde_json::from_value(config["release"].take()).unwrap();
    release.schema_version = 3;
    release.adapter = "rust_kimi_session_bridge_v1".into();
    release.account_references = BTreeMap::from([(KIMI_ROUTE.into(), "generated-account".into())]);
    let package = Path::new(config["source_root"].as_str().unwrap()).join("research_lab");
    for name in &KIMI_SOURCES[SOURCE_FILES.len()..] {
        write(&package.join(name), name.as_bytes(), 0o400);
        release.source_sha256.insert(name.to_string(), sha(name.as_bytes()));
    }
    rehash(&mut release);
    let credential = config["credentials"]["anthropic_direct"].take();
    config["credentials"] = json!({(KIMI_ROUTE):credential});
    config["schema_version"] = json!(3);
    config["release"] = json!(release);
    write(&path, &encoded(&config), 0o600);
    let loaded = LoadedRelease::load(&path).unwrap();
    assert_eq!(loaded.sources().len(), KIMI_SOURCES.len());
    let mut instrument = lab_core::provider::ProviderInstrument {
        schema_version: 4, profile: lab_core::provider::CAPPED_KIMI_SESSION.into(),
        route: KIMI_ROUTE.into(), model: "moonshotai/kimi-k3".into(),
        continuation_format: "openai_chat_v1".into(), adapter_release_sha256: release.release_sha256.clone(),
        transport_profile: LIVE_TRANSPORT_PROFILE.into(), timeout_seconds: 60, account_reference: Some("generated-account".into()),
    };
    assert!(release.accepts_instrument(&instrument));
    let wire = br#"{"model":"moonshotai/kimi-k3","stream":false,"max_tokens":16,"provider":{"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny","max_price":{"prompt":0.5,"completion":22}},"messages":[{"role":"user","content":"Question"}]}"#;
    validate_live_instrument_request(&instrument, wire).unwrap();
    let uncapped = std::str::from_utf8(wire).unwrap().replace(r#","max_price":{"prompt":0.5,"completion":22}"#, "");
    assert!(validate_live_instrument_request(&instrument, uncapped.as_bytes()).is_err());
    let (mut geometry, base) = selection_fixture(&loaded);
    let mut enrollment = json!(base);
    enrollment["aggregate_reservation_nano_usd"] = json!(20);
    enrollment["selection"] = json!({"kind":"kimi_session_provider_v1","capability_id":"provider",
        "target_enrollment_sha256":"d".repeat(64),"adapter_release_sha256":release.release_sha256,
        "maximum_output_tokens":512,"issuer_sha256":"c".repeat(64),"issuer_aggregate_reservation_nano_usd":20,
        "investigator_id":"owner","context_id":"context","initial_request_sha256":sha(wire),"maximum_turns":2});
    let kimi = serde_json::from_value(enrollment.clone()).unwrap();
    assert!(validate_live_selection(loaded.config_bytes(), &geometry, &instrument, &kimi).is_err());
    geometry.provider_workspaces.source_bound_profile = release.workspace_profile().into();
    validate_live_selection(loaded.config_bytes(), &geometry, &instrument, &kimi).unwrap();
    enrollment["selection"]["kind"] = json!("session_provider");
    let substituted = serde_json::from_value(enrollment).unwrap();
    assert!(validate_live_selection(loaded.config_bytes(), &geometry, &instrument, &substituted).is_err());
    instrument.profile = lab_core::provider::CAPPED_KIMI_FIRST_TURN.into();
    instrument.schema_version = 3;
    assert!(!release.accepts_instrument(&instrument));
    assert!(validate_live_instrument_request(&instrument, uncapped.as_bytes()).is_err());
    let mut wrong_route = release.clone();
    wrong_route.account_references.insert("anthropic_direct".into(), "other-account".into());
    rehash(&mut wrong_route);
    assert!(validate_release(&wrong_route).is_err());
    write(&package.join("kimi_capped_request_v1.py"), b"changed", 0o400);
    assert!(LoadedRelease::load(&path).is_err());
    let large = vec![b'x'; MAX_SOURCE];
    for name in KIMI_SOURCES {
        write(&package.join(name), &large, 0o400);
        release.source_sha256.insert(name.into(), sha(&large));
    }
    rehash(&mut release);
    config["release"] = json!(release);
    write(&path, &encoded(&config), 0o600);
    assert!(matches!(LoadedRelease::load(&path), Err(LabError::Invalid(s)) if s.contains("workspace payload")));
}

#[test]
fn changed_source_interpreter_config_route_or_account_fail_closed() {
    for fault in [
        "source",
        "interpreter",
        "config-extra",
        "route",
        "account",
        "release",
        "private-work",
    ] {
        let (_temp, path) = fixture();
        let loaded = LoadedRelease::load(&path).unwrap();
        let mut value: Value = serde_json::from_slice(loaded.config_bytes()).unwrap();
        match fault {
            "source" => write(
                &Path::new(&loaded.config().source_root).join("research_lab/providers.py"),
                b"changed",
                0o400,
            ),
            "interpreter" => write(
                Path::new(&loaded.config().release.executable),
                b"changed",
                0o400,
            ),
            "private-work" => fs::set_permissions(
                &loaded.config().work_root,
                fs::Permissions::from_mode(0o755),
            )
            .unwrap(),
            "config-extra" => {
                value["fixture_file"] = json!("/tmp/fixture");
                write(&path, &encoded(&value), 0o600)
            }
            "route" => {
                value["credentials"]["other"] = value["credentials"]["anthropic_direct"].clone();
                write(&path, &encoded(&value), 0o600)
            }
            "account" => {
                value["credentials"]["anthropic_direct"]["account_reference"] = json!("other");
                write(&path, &encoded(&value), 0o600)
            }
            "release" => {
                value["release"]["release_sha256"] = json!("f".repeat(64));
                write(&path, &encoded(&value), 0o600)
            }
            _ => unreachable!(),
        }
        assert!(LoadedRelease::load(&path).is_err(), "{fault}");
    }
}

#[test]
fn symlink_hardlink_and_public_config_cannot_replace_originals() {
    for fault in ["symlink", "hardlink", "mode"] {
        let (_temp, path) = fixture();
        let alias = path.with_extension("alias");
        match fault {
            "symlink" => {
                std::os::unix::fs::symlink(&path, &alias).unwrap();
                assert!(LoadedRelease::load(&alias).is_err());
            }
            "hardlink" => {
                fs::hard_link(&path, &alias).unwrap();
                assert!(LoadedRelease::load(&path).is_err());
            }
            "mode" => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
                assert!(LoadedRelease::load(&path).is_err());
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn shared_request_parser_retains_general_multiturn_behavior_and_closed_outer_fields() {
    let mut value = json!({"model":"claude-fable-5-1","stream":false,"max_tokens":512,
        "messages":[{"role":"user","content":"fixture"},{"role":"assistant","content":"fixture"}]});
    validate_live_request("anthropic_direct", &encoded(&value)).unwrap();
    value["service_tier"] = json!("priority");
    assert!(validate_live_request("anthropic_direct", &encoded(&value)).is_err());
    assert!(validate_live_request("anthropic_direct", b"{\"model\":1,\"model\":2}").is_err());
    assert!(validate_live_request("anthropic_direct", &vec![b' '; 4 * 1024 * 1024 + 1]).is_err());
}

fn selection_fixture(loaded: &LoadedRelease) -> (crate::existing_host::physical_capacity::Profile, lab_core::reserved_paid::EnrollmentDocument) {
    use lab_core::reserved_paid::{EnrollmentDocument, PROFILE};
    use crate::existing_host::physical_capacity::Profile;
    let release = &loaded.config().release.release_sha256;
    let mut geometry: Profile = serde_json::from_str(include_str!(
        "provider_workspace_revision_fixtures/old_profile.json"
    )).unwrap();
    geometry.provider_workspaces.adapter_release_sha256.clone_from(release);
    let enrollment: EnrollmentDocument = serde_json::from_value(json!({
        "schema_version":1,"profile":PROFILE,"generation":geometry.generation,
        "handoff_id":"handoff","activation_id":"activation","activation_current_version":1,
        "budget_id":"test","released_authority_nano_usd":1000,"retained_spent_floor_nano_usd":"0",
        "retained_hold_floor_nano_usd":"0","exposure_mapping_sha256":"a".repeat(64),
        "source_inventory_sha256":"b".repeat(64),"account_reference":"generated-account",
        "workspace_id":null,"sender_config_sha256":loaded.config_sha256(),"cost_policy_sha256":"c".repeat(64),
        "maximum_reservation_nano_usd":10,"aggregate_reservation_nano_usd":10,
        "maximum_timeout_seconds":60,"maximum_request_bytes":4096,"maximum_response_bytes":null,
        "valid_from_unix_seconds":1,"valid_until_unix_seconds":300,
        "selection":{"kind":"provider","capability_id":"provider","target_enrollment_sha256":"d".repeat(64),
        "adapter_release_sha256":release,"maximum_output_tokens":512}
    })).unwrap();

    (geometry, enrollment)
}

#[test]
fn successor_selection_refuses_mixed_release_records() {
    let (_temp, path) = fixture();
    let loaded = LoadedRelease::load(&path).unwrap();
    let (mut geometry, mut enrollment) = selection_fixture(&loaded);
    let mut instrument: lab_core::provider::ProviderInstrument = serde_json::from_value(json!({
        "schema_version":2,"profile":"investigator_provider_bridge_v1","route":"anthropic_direct",
        "model":"claude-fable-5-1","continuation_format":"anthropic_messages_v1",
        "adapter_release_sha256":loaded.config().release.release_sha256,"transport_profile":LIVE_TRANSPORT_PROFILE,
        "account_reference":"generated-account","timeout_seconds":60
    })).unwrap();
    validate_live_selection(loaded.config_bytes(), &geometry, &instrument, &enrollment).unwrap();
    instrument.timeout_seconds += 1;
    assert!(validate_live_selection(loaded.config_bytes(), &geometry, &instrument, &enrollment).is_err());
    instrument.timeout_seconds -= 1;
    enrollment.sender_config_sha256 = "e".repeat(64);
    assert!(validate_live_selection(loaded.config_bytes(), &geometry, &instrument, &enrollment).is_err());
    enrollment.sender_config_sha256 = loaded.config_sha256();
    geometry.provider_workspaces.adapter_release_sha256 = "f".repeat(64);
    assert!(validate_live_selection(loaded.config_bytes(), &geometry, &instrument, &enrollment).is_err());
}
