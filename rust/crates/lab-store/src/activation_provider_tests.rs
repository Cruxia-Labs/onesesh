use super::*;
use lab_accounting::Money;

#[test]
fn actual_fable_loader_joins_release_account_and_bounds_without_a_cost_permit() {
    let (_temp, path) = provider_release::tests::fixture();
    let loaded = provider_release::LoadedRelease::load(&path).unwrap();
    let capability = core::Capability::Provider {
        capability_id: "generated-fable".into(),
        target_enrollment_sha256: "a".repeat(64),
        route: "anthropic_direct".into(),
        model: "claude-fable-5-1".into(),
        continuation_format: "anthropic_messages_v1".into(),
        adapter_release_sha256: loaded.config().release.release_sha256.clone(),
        account_reference: "generated-account".into(),
        cost_bound_policy_sha256: "b".repeat(64),
        maximum_timeout_seconds: 60,
        maximum_request_bytes: 4096,
        maximum_output_tokens: 512,
        minimum_reservation_nano_usd: Money::try_from(10_025_600_000_i64).unwrap(),
        maximum_reservation_nano_usd: Money::try_from(10_025_600_000_i64).unwrap(),
    };
    check(&capability, &loaded).unwrap();
    for field in [
        "route",
        "model",
        "continuation_format",
        "adapter_release_sha256",
        "account_reference",
        "maximum_request_bytes",
        "maximum_output_tokens",
    ] {
        let mut value = serde_json::to_value(&capability).unwrap();
        value[field] = if field == "maximum_request_bytes" {
            json!(4 * 1024 * 1024 + 1)
        } else if field == "maximum_output_tokens" {
            json!(65537)
        } else {
            json!("changed")
        };
        let changed: core::Capability = serde_json::from_value(value).unwrap();
        assert!(check(&changed, &loaded).is_err(), "{field}");
    }
    // This source/account-reference match deliberately issues no QualifiedCostPolicy.
    assert!(crate::fable_policy::InstalledPolicy::load(&capability, &loaded).is_err());
}

fn kimi_fixture() -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    let (temp, path) = provider_release::tests::fixture();
    let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let route = "openrouter_inferencenet";
    let credential = cfg["credentials"]["anthropic_direct"].clone();
    cfg["credentials"] = json!({(route):credential});
    cfg["schema_version"] = json!(3);
    let package = Path::new(cfg["source_root"].as_str().unwrap()).join("research_lab");
    let release = &mut cfg["release"];
    release["schema_version"] = json!(3);
    release["adapter"] = json!("rust_kimi_session_bridge_v1");
    release["account_references"] = json!({(route):"generated-account"});
    for name in [
        "kimi_capped_request_v1.py",
        "rust_kimi_session_bridge_v1.py",
    ] {
        fs::write(package.join(name), name.as_bytes()).unwrap();
        fs::set_permissions(package.join(name), fs::Permissions::from_mode(0o400)).unwrap();
        release["source_sha256"][name] = json!(hash(name.as_bytes()));
    }
    release.as_object_mut().unwrap().remove("release_sha256");
    let release_hash = lab_core::reserved_paid::digest(release).unwrap();
    release["release_sha256"] = json!(release_hash);
    fs::write(&path, lab_core::canonical_record_bytes(&cfg).unwrap()).unwrap();
    (temp, path)
}
#[test]
fn kimi_target_acquisition_binds_named_paid_selection_without_a_cost_permit() {
    let (_temp, path) = kimi_fixture();
    let route = "openrouter_inferencenet";
    let account = "generated-account";
    let release_hash = provider_release::LoadedRelease::load(&path)
        .unwrap()
        .config()
        .release
        .release_sha256
        .clone();
    let loaded = provider_release::LoadedRelease::load(&path).unwrap();
    assert!(!Path::new(&loaded.config().credentials[route].credential_file).exists());
    let wire = br#"{"model":"moonshotai/kimi-k3","stream":false,"max_tokens":16,"provider":{"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny","max_price":{"prompt":0.5,"completion":22}},"messages":[{"role":"user","content":"Question"}]}"#;
    let cost = 1_000_000i64;
    let capability = serde_json::from_value(json!({"kind":"provider","capability_id":"provider",
        "target_enrollment_sha256":"a".repeat(64),"route":route,"model":"moonshotai/kimi-k3",
        "continuation_format":"openai_chat_v1","adapter_release_sha256":release_hash,"account_reference":account,
        "cost_bound_policy_sha256":"b".repeat(64),"maximum_timeout_seconds":60,"maximum_request_bytes":4096,
        "maximum_output_tokens":512,"minimum_reservation_nano_usd":cost,"maximum_reservation_nano_usd":cost})).unwrap();
    let instrument = serde_json::from_value(json!({"schema_version":4,"profile":lab_core::provider::CAPPED_KIMI_SESSION,
        "route":route,"model":"moonshotai/kimi-k3","continuation_format":"openai_chat_v1",
        "transport_profile":lab_core::provider::LIVE_TRANSPORT_PROFILE,"adapter_release_sha256":release_hash,
        "account_reference":account,"timeout_seconds":60})).unwrap();
    let base = json!({"schema_version":1,"profile":lab_core::reserved_paid::PROFILE,"generation":"g",
        "handoff_id":"handoff","activation_id":"activation","activation_current_version":1,"budget_id":"budget",
        "released_authority_nano_usd":cost*2,"retained_spent_floor_nano_usd":"0","retained_hold_floor_nano_usd":"0",
        "exposure_mapping_sha256":"d".repeat(64),"source_inventory_sha256":"e".repeat(64),"account_reference":account,
        "sender_config_sha256":loaded.config_sha256(),"cost_policy_sha256":"f".repeat(64),"maximum_reservation_nano_usd":cost,
        "aggregate_reservation_nano_usd":cost*2,"maximum_timeout_seconds":60,"maximum_request_bytes":4096,
        "valid_from_unix_seconds":1,"valid_until_unix_seconds":60,
        "selection":{"kind":"kimi_session_provider_v1","capability_id":"provider","target_enrollment_sha256":"a".repeat(64),
            "adapter_release_sha256":release_hash,"maximum_output_tokens":512,"issuer_sha256":"b".repeat(64),
            "issuer_aggregate_reservation_nano_usd":cost*2,"investigator_id":"owner","context_id":"context",
            "initial_request_sha256":hash(wire),"maximum_turns":2}});
    let check_paid = |value: Value| {
        kimi_binding(
            &capability,
            &loaded,
            &instrument,
            &serde_json::from_value(value).unwrap(),
            wire,
        )
    };
    check_paid(base.clone()).unwrap();
    for (pointer, changed) in [
        ("/sender_config_sha256", json!("9".repeat(64))),
        ("/account_reference", json!("different-account")),
        ("/maximum_timeout_seconds", json!(61)),
        ("/selection/issuer_sha256", json!("0".repeat(64))),
        ("/selection/initial_request_sha256", json!("1".repeat(64))),
        ("/selection/target_enrollment_sha256", json!("2".repeat(64))),
        ("/selection/kind", json!("session_provider")),
    ] {
        let mut wrong = base.clone();
        *wrong.pointer_mut(pointer).unwrap() = changed;
        assert!(check_paid(wrong).is_err(), "{pointer}");
    }
}

#[test]
fn kimi_replay_joins_six_selected_sources_to_its_own_target_and_refuses_cross_family_inputs() {
    let (temp, path) = kimi_fixture();
    let loaded = provider_release::LoadedRelease::load(&path).unwrap();
    let cfg = loaded.config();
    let (_, mut doc, _, _, _) = provenance::generated_fixture();
    doc.schema_version = 6;
    doc.profile = core::KIMI_SESSION_COMPOSITE_PROFILE.into();
    let target = TargetEnrollment {
        capability_id: "capped-kimi".into(),
        work_root: DirectoryIdentity {
            device: 1,
            inode: 2,
            path: cfg.work_root.clone().into(),
        },
        adapter_config: FilePin {
            path,
            sha256: loaded.config_sha256().into(),
        },
    };
    let capability=serde_json::from_value(json!({"kind":"provider","capability_id":target.capability_id,
        "target_enrollment_sha256":target_sha256(&target).unwrap(),"route":"openrouter_inferencenet",
        "model":"moonshotai/kimi-k3","continuation_format":"openai_chat_v1",
        "adapter_release_sha256":cfg.release.release_sha256,"account_reference":"generated-account",
        "cost_bound_policy_sha256":"a".repeat(64),"maximum_timeout_seconds":60,"maximum_request_bytes":4096,
        "maximum_output_tokens":512,"minimum_reservation_nano_usd":1,"maximum_reservation_nano_usd":10})).unwrap();
    doc.capabilities = vec![
        core::Capability::Tiny {
            capability_id: "tiny".into(),
            adapter_release_sha256: core::POLICY_TRAIN.into(),
            evaluation_release_sha256: Some(core::POLICY_DRAW.into()),
            target_enrollment_sha256: "f".repeat(64),
            maximum_timeout_seconds: 60,
            maximum_input_bytes: 1024,
            maximum_output_bytes: 1024,
            maximum_reservation_nano_usd: Money::ZERO,
        },
        capability,
    ];
    production_shape(&doc).unwrap();
    crate::activation::mixed_preflight::validate_declared_mixed_profile(&doc).unwrap();
    assert!(staged_mixed::uses_policy_sender(&doc));
    assert!(!core::is_composite(&doc)); // Historical Fable issuer is inapplicable.
    assert_ne!(
        target_role(&doc, "target_mounts", "tiny"),
        target_role(&doc, "target_mounts", "capped-kimi")
    );
    let archives = ArchiveStore::create(&temp.path().join("archives")).unwrap();
    let mut refs = BTreeMap::new();
    put(
        &archives,
        &mut refs,
        "kimi_interpreter",
        loaded.interpreter(),
    )
    .unwrap();
    for (name, raw) in loaded.sources() {
        put(&archives, &mut refs, &format!("kimi_source:{name}"), raw).unwrap();
    }
    let protected = replay(&doc, &target, loaded.config_bytes(), &archives, &refs).unwrap();
    assert_eq!(loaded.sources().len(), 6);
    assert!(protected.contains(&PathBuf::from(
        &cfg.credentials["openrouter_inferencenet"].credential_file
    )));
    assert!(protected.contains(&PathBuf::from(crate::kimi_issuer::ISSUER)));
    assert!(!protected.contains(&PathBuf::from(crate::fable_policy::ISSUER_PATH)));
    let key = "kimi_source:rust_kimi_session_bridge_v1.py";
    let ref_ = refs.remove(key).unwrap();
    refs.insert("fable_source:rust_kimi_session_bridge_v1.py".into(), ref_);
    assert!(replay(&doc, &target, loaded.config_bytes(), &archives, &refs).is_err());
    doc.schema_version = 5;
    doc.profile = core::POLICY_COMPOSITE_PROFILE.into();
    assert!(production_shape(&doc).is_err());
    assert!(replay(&doc, &target, loaded.config_bytes(), &archives, &refs).is_err());
}
