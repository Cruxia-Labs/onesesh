//! Generated consistency/fault fixtures only. The opt-in isolated Linux drill
//! installs generated root files and a dummy token; no real account proof,
//! provider call, active authority or QualifiedCostPolicy is manufactured.
use super::*;
use lab_accounting::Total;

fn money(n: i64) -> Money {
    Money::try_from(n).unwrap()
}
pub(super) fn fixture(
    tokens: u32,
) -> (Policy, BTreeMap<String, Vec<u8>>, paid::EnrollmentDocument) {
    let request=record(&json!({"model":"claude-fable-5-1","stream":false,"max_tokens":tokens,
        "system":"Generated fixture.","messages":[{"role":"user","content":"Generated forecast."}],
        "tools":[{"name":"evidence_lookup","description":"Fixture","input_schema":{"type":"object"}},
            {"name":"record_prediction","description":"Fixture","input_schema":{"type":"object"}}]})).unwrap();
    let mut objects: BTreeMap<String, Vec<u8>> = [
        ("request", request),
        ("collector", b"generated inert collector".to_vec()),
        ("credential_reader", b"generated inert reader".to_vec()),
        (
            "tariff",
            b"generated tariff fixture; not real applicability".to_vec(),
        ),
        (
            "service_tier",
            b"generated model tier documentation fixture".to_vec(),
        ),
        ("review", b"generated review fixture".to_vec()),
        (
            "model",
            record(
                &json!({"id":"claude-fable-5-1","max_input_tokens":1000000,"max_tokens":128000}),
            )
            .unwrap(),
        ),
    ]
    .into_iter()
    .map(|(n, b)| (n.into(), b))
    .collect();
    let account = Account {
        schema_version: 2,
        profile: "direct_anthropic_model_account_origin_v2".into(),
        acquisition_id: "a".repeat(32),
        started_utc: "2026-11-04T23:00:00+00:00".into(),
        completed_utc: "2026-11-04T23:00:01+00:00".into(),
        host: "api.anthropic.com".into(),
        path: "/v1/models/claude-fable-5-1".into(),
        method: "GET".into(),
        version: "2026-10-21".into(),
        model: "claude-fable-5-1".into(),
        collector_sha256: sha(&objects["collector"]),
        credential_reader_sha256: sha(&objects["credential_reader"]),
        maximum_response_bytes: 65536,
        io_timeout_seconds: 20,
        retries: 0,
        redirects: 0,
        inference_calls: 0,
        http_status: 200,
        selected_response_headers: vec![
            ("request-id".into(), "req_fixture".into()),
            ("anthropic-organization-id".into(), "org-fixture".into()),
            ("anthropic-workspace-id".into(), "wrkspc_fixture".into()),
        ],
        response: Response {
            filename: "response.body".into(),
            sha256: sha(&objects["model"]),
            bytes: objects["model"].len() as u64,
        },
        credential_use: CredentialUse {
            scheme: "sha256_utf8_token_v1".into(),
            sha256: sha(b"generated-token-not-a-real-key"),
        },
        transport: Transport {
            tls_default_verification: true,
            host: "api.anthropic.com".into(),
            redirects: 0,
            http_requests: 1,
        },
    };
    objects.insert("terminal".into(),record(&json!({"profile":"direct_anthropic_model_account_read_v2","outcome":"original_retained",
        "acquisition_id":account.acquisition_id,"collector_sha256":account.collector_sha256,"response_sha256":account.response.sha256,
        "schema_version":2,"response_bytes":account.response.bytes,"provider_request_id":"req_fixture",
        "model_id":"claude-fable-5-1","max_input_tokens":1000000,"max_tokens":128000,"inference_calls":0,"retries":0,
        "started_utc":account.started_utc,"http_status":200,"organization_id":"org-fixture","workspace_id":"wrkspc_fixture"})).unwrap());
    objects.insert("account".into(), record(&account).unwrap());
    let applicable = Applicability {
        schema_version: 1,
        profile: "reviewed_direct_fable_account_terms_v1".into(),
        reviewer_principal: "fixture-reviewer".into(),
        review_record_sha256: sha(&objects["review"]),
        organization_id: "org-fixture".into(),
        workspace_id: "wrkspc_fixture".into(),
        account_original_sha256: sha(&objects["account"]),
        tariff_original_sha256: sha(&objects["tariff"]),
        model: "claude-fable-5-1".into(),
        service_tier: "standard".into(),
        request_service_tier: "omitted".into(),
        service_tier_basis: "model_excluded_from_priority_by_provider_documentation".into(),
        service_tier_original_sha256: sha(&objects["service_tier"]),
        metadata_api_version: "2026-10-21".into(),
        message_api_version: "2023-06-01".into(),
        inference_geography: "global_or_us_ceiling".into(),
        geography_basis: "documented_supported_geography_ceiling".into(),
        input_nano_usd_per_token: 11000,
        output_nano_usd_per_token: 55000,
        input_token_window: 1000000,
        output_token_limit: 128000,
        valid_from_unix_seconds: 1,
        valid_until_unix_seconds: 60,
    };
    objects.insert("applicability".into(), record(&applicable).unwrap());
    let amount = money(11_000_000_000 + 55_000 * i64::from(tokens));
    let mut doc = paid::EnrollmentDocument {
        schema_version: 1,
        profile: paid::PROFILE.into(),
        generation: "fixture-generation".into(),
        handoff_id: "fixture-handoff".into(),
        activation_id: "fixture-activation".into(),
        activation_current_version: 1,
        budget_id: "fixture-budget".into(),
        released_authority_nano_usd: money(100_000_000_000),
        retained_spent_floor_nano_usd: Total::try_from("0".to_owned()).unwrap(),
        retained_hold_floor_nano_usd: Total::try_from("0".to_owned()).unwrap(),
        exposure_mapping_sha256: "1".repeat(64),
        source_inventory_sha256: "2".repeat(64),
        account_reference: "fixture-account".into(),
        workspace_id: None,
        sender_config_sha256: "3".repeat(64),
        cost_policy_sha256: "0".repeat(64),
        selection: paid::Selection::Provider {
            capability_id: "fixture-cap".into(),
            target_enrollment_sha256: "4".repeat(64),
            adapter_release_sha256: "5".repeat(64),
            maximum_output_tokens: tokens,
            request_sha256: Some(sha(&objects["request"])),
        },
        maximum_reservation_nano_usd: amount,
        aggregate_reservation_nano_usd: amount,
        maximum_timeout_seconds: 30,
        maximum_request_bytes: objects["request"].len() as u64,
        maximum_response_bytes: None,
        fable_window: None, kimi_window: None,
        image_read_allowance: None,
        valid_from_unix_seconds: 1,
        valid_until_unix_seconds: 60,
    };
    let mut template = serde_json::to_value(&doc).unwrap();
    template
        .as_object_mut()
        .unwrap()
        .remove("cost_policy_sha256");
    template.as_object_mut().unwrap().remove("activation_id");
    let policy = Policy {
        owned_session: None,
        schema_version: 1,
        profile: PROFILE.into(),
        generation: doc.generation.clone(),
        handoff_id: doc.handoff_id.clone(),
        budget_id: doc.budget_id.clone(),
        capability_id: "fixture-cap".into(),
        target_enrollment_sha256: "4".repeat(64),
        sender_config_sha256: doc.sender_config_sha256.clone(),
        adapter_release_sha256: "5".repeat(64),
        account_reference: doc.account_reference.clone(),
        organization_id: "org-fixture".into(),
        workspace_id: "wrkspc_fixture".into(),
        request_sha256: sha(&objects["request"]),
        maximum_output_tokens: tokens,
        maximum_request_bytes: doc.maximum_request_bytes,
        maximum_timeout_seconds: 30,
        reservation_nano_usd: amount,
        valid_from_unix_seconds: 1,
        valid_until_unix_seconds: 60,
        enrollment_template: template,
        originals: objects.iter().map(|(n, b)| (n.clone(), sha(b))).collect(),
    };
    doc.cost_policy_sha256 = sha(&record(&policy).unwrap());
    (policy, objects, doc)
}

#[test]
fn exact_request_unit_rates_and_single_enrollment_are_bound_without_issuing() {
    for tokens in [1, 512, 2048, 4096, 65536] {
        let (p, objects, d) = fixture(tokens);
        terms(&p, &objects).unwrap();
        enrollment(&p, &record(&p).unwrap(), &d).unwrap();
        assert_eq!(
            forecast(&objects["request"], &p.request_sha256, tokens).unwrap(),
            money(11_000_000_000 + 55_000 * i64::from(tokens))
        );
    }
}
#[test]
fn private_account_originals_cannot_be_replaced_or_omitted() {
    for role in ROLES {
        let (p, mut objects, _) = fixture(512);
        objects.get_mut(role).unwrap().push(b' ');
        assert!(terms(&p, &objects).is_err(), "{role}");
        objects.remove(role);
        assert!(terms(&p, &objects).is_err());
    }
}
#[test]
fn reselected_billing_defaults_rates_and_account_joins_still_refuse() {
    for (field, value) in [
        ("service_tier", json!("priority")),
        ("request_service_tier", json!("standard_only")),
        ("service_tier_basis", json!("prior_request_was_standard")),
        ("inference_geography", json!("us")),
        ("input_nano_usd_per_token", json!(9999)),
        ("output_nano_usd_per_token", json!(49999)),
        ("message_api_version", json!("2026-10-21")),
        ("metadata_api_version", json!("2023-06-01")),
        ("workspace_id", json!("other")),
        ("account_original_sha256", json!("0".repeat(64))),
        ("valid_until_unix_seconds", json!(59)),
    ] {
        let (mut p, mut objects, _) = fixture(512);
        let mut review: Value = parse(&objects["applicability"]).unwrap();
        review[field] = value;
        objects.insert("applicability".into(), record(&review).unwrap());
        p.originals
            .insert("applicability".into(), sha(&objects["applicability"]));
        assert!(terms(&p, &objects).is_err(), "{field}");
    }
}
#[test]
fn changed_enrollment_cannot_downgrade_request_pin_expand_budget_or_time() {
    for fault in [
        "request",
        "aggregate",
        "account",
        "generation",
        "reservation",
        "time",
        "template",
    ] {
        let (p, _, mut d) = fixture(512);
        match fault {
            "request" => {
                if let paid::Selection::Provider { request_sha256, .. } = &mut d.selection {
                    *request_sha256 = None
                }
            }
            "aggregate" => d.aggregate_reservation_nano_usd = money(20_051_200_000),
            "account" => d.account_reference = "other".into(),
            "generation" => d.generation = "other".into(),
            "reservation" => d.maximum_reservation_nano_usd = money(1),
            "time" => d.valid_until_unix_seconds = 61,
            "template" => d.released_authority_nano_usd = money(100_000_000_001),
            _ => unreachable!(),
        }
        assert!(enrollment(&p, &record(&p).unwrap(), &d).is_err(), "{fault}");
    }
}
#[test]
fn changed_frozen_forecast_and_nested_cache_or_server_actions_refuse() {
    for fault in [
        "whitespace",
        "output",
        "tier",
        "cache",
        "server",
        "continuation",
    ] {
        let (p, objects, _) = fixture(512);
        let mut value: Value = parse(&objects["request"]).unwrap();
        match fault {
            "output" => value["max_tokens"] = json!(513),
            "tier" => value["service_tier"] = json!("auto"),
            "cache" => value["tools"][0]["cache_control"] = json!({"type":"ephemeral"}),
            "server" => value["tools"][0]["type"] = json!("web_search"),
            "continuation" => value["messages"]
                .as_array_mut()
                .unwrap()
                .push(json!({"role":"assistant","content":"prior"})),
            _ => {}
        }
        let mut raw = record(&value).unwrap();
        if fault == "whitespace" {
            raw.push(b' ');
        }
        assert!(forecast(&raw, &p.request_sha256, 512).is_err(), "{fault}");
        if fault != "whitespace" {
            assert!(forecast(&raw, &sha(&raw), 512).is_err(), "{fault}");
        }
    }
}

#[test]
fn evidence_only_forecast_requires_the_native_catalog_and_preserves_the_tariff() {
    use lab_core::investigator_tools::{self, ToolPolicy};
    let (_, objects, _) = fixture(4096);
    let mut request: Value = parse(&objects["request"]).unwrap();
    let policy = ToolPolicy {
        schema_version: 1, profile: investigator_tools::PROFILE.into(),
        evidence_grant_ids: vec!["source-b".into(), "source-a".into()],
        executions: vec![], experiment_permit_ids: vec![], record_ids: vec![],
        max_result_bytes: investigator_tools::MAX_RESULT_BYTES,
    };
    request["tools"] = lab_context::continuation::catalog(&policy, "anthropic_direct").unwrap();
    let raw = record(&request).unwrap();
    assert_eq!(forecast(&raw, &sha(&raw), 4096).unwrap(), money(11_225_280_000));
    let old = &objects["request"];
    assert_eq!(forecast(old, &sha(old), 4096).unwrap(), money(11_225_280_000));
    assert!(forecast(&raw, &sha(old), 4096).is_err());
    for fault in ["name", "empty", "duplicate", "unsorted", "wide", "additional", "result",
                  "server", "cache", "tier", "model", "stream", "tokens"] {
        let mut altered = request.clone();
        let tool = &mut altered["tools"][0];
        match fault {
            "name" => tool["name"] = json!("record_prediction"),
            "empty" => tool["input_schema"]["properties"]["grant_id"]["enum"] = json!([]),
            "duplicate" => tool["input_schema"]["properties"]["grant_id"]["enum"] = json!(["a","a"]),
            "unsorted" => tool["input_schema"]["properties"]["grant_id"]["enum"] = json!(["b","a"]),
            "wide" => { tool["input_schema"]["properties"]["grant_id"].as_object_mut().unwrap().remove("enum"); }
            "additional" => tool["input_schema"]["additionalProperties"] = json!(true),
            "result" => tool["name"] = json!("experiment_result"),
            "server" => tool["type"] = json!("web_search"),
            "cache" => tool["cache_control"] = json!({"type":"ephemeral"}),
            "tier" => altered["service_tier"] = json!("auto"),
            "model" => altered["model"] = json!("another-model"),
            "stream" => altered["stream"] = json!(true),
            "tokens" => altered["max_tokens"] = json!(4097),
            _ => unreachable!()
        }
        let bytes = record(&altered).unwrap();
        assert!(forecast(&bytes, &sha(&bytes), 4096).is_err(), "{fault}");
    }
}

#[test]
#[ignore = "supply the two reconstructed public registered forecast inputs"]
fn registered_study_forecast_wires_match_approved_identities_and_tariff() {
    let root = std::env::var_os("LAB_FABLE_REGISTERED_INPUTS").expect("registered input directory");
    for (name, size, id) in [
        ("u1.json", 673_938, "de7154098ff8187dc9896b7cea36f5be67228d86c8c0381c1ed7f6942ab036ac"),
        ("u2.json", 12_767, "7cf2b22c81d84b71b6af683f75bff024019d99b23b3661a26012fbd833466205"),
    ] {
        let raw = fs::read(Path::new(&root).join(name)).unwrap();
        assert_eq!(raw.len(), size);
        assert_eq!(forecast(&raw, id, 4096).unwrap(), money(11_225_280_000));
    }
}

/// Explicitly opt-in disposable-Linux custody drill. Ordinary tests never skip
/// silently into a success path and this does not create an active authority.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires isolated uid0 Linux with empty /etc/research-lab tmpfs and SETUID/SETGID/CHOWN; generated evidence only"]
fn installed_root_custody_replay_and_consumed_token_guard() {
    use std::os::unix::{fs::PermissionsExt, process::CommandExt};
    const CHILD: &str = "RESEARCH_LAB_FABLE_ROOT_FIXTURE";
    const TOKEN: &[u8] = b"generated-token-not-a-real-key";
    if let Ok(input) = std::env::var(CHILD) {
        assert_eq!(unsafe { libc::geteuid() }, 10001);
        assert_eq!(unsafe { libc::getegid() }, 10001);
        let input: Value = serde_json::from_slice(&fs::read(input).unwrap()).unwrap();
        let cap: a::Capability = serde_json::from_value(input["capability"].clone()).unwrap();
        let d: paid::EnrollmentDocument =
            serde_json::from_value(input["enrollment"].clone()).unwrap();
        let loaded =
            provider_release::LoadedRelease::load(Path::new(input["config"].as_str().unwrap()))
                .unwrap();
        let mode = input["case"].as_str().unwrap();
        let result = InstalledPolicy::load(&cap, &loaded);
        if mode != "positive" && mode != "short-horizon" {
            assert!(result.is_err(), "{mode}");
            return;
        }
        let installed = result.unwrap();
        let original = installed.original().unwrap();
        verify_original(&original, &d).unwrap();
        live_deadline(&original, &d).unwrap();
        let effect = a::EffectBinding {
            specification_sha256: "a".repeat(64),
            instrument_sha256: "b".repeat(64),
            request_sha256: installed.policy.request_sha256.clone(),
            resource_class: lab_core::execution::ResourceClass::Investigator,
            reservation_nano_usd: installed.policy.reservation_nano_usd,
            // start() checks the owned request/reservation; higher layers bind
            // this complete effect. No actual execution is admitted here.
            effect: a::Effect::Provider {
                instrument: lab_core::provider::ProviderInstrument {
                    schema_version: 2,
                    profile: lab_core::provider::BRIDGE_PROFILE.into(),
                    transport_profile: lab_core::provider::LIVE_TRANSPORT_PROFILE.into(),
                    account_reference: Some(installed.policy.account_reference.clone()),
                    route: "anthropic_direct".into(),
                    model: "claude-fable-5-1".into(),
                    continuation_format: "anthropic_messages_v1".into(),
                    timeout_seconds: 30,
                    adapter_release_sha256: installed.policy.adapter_release_sha256.clone(),
                },
                request_bytes: installed.policy.maximum_request_bytes,
                maximum_output_tokens: 512,
            },
        };
        let request = installed.objects["request"].raw.clone();
        if mode == "short-horizon" {
            assert!(installed.start(&request, &effect, None).is_err());
            return;
        }
        let mut guard = installed.start(&request, &effect, None).unwrap();
        guard.check_token(TOKEN).unwrap();
        assert!(guard.check_token(b"different-generated-token").is_err());
        let StartCustody::Policy(installed) = &guard.custody else {
            panic!("legacy fixture policy required")
        };
        fs::write(&installed.credential, b"different-generated-token\n").unwrap();
        assert!(installed.check().is_err());
        // Historical replay uses retained originals, not the now changed key.
        verify_original(&original, &d).unwrap();
        let mut changed: Value = lab_core::decode_record_json(&original).unwrap();
        changed["objects"]["tariff"]["base64"] = json!(STANDARD.encode(b"different"));
        assert!(verify_original(&record(&changed).unwrap(), &d).is_err());
        Arc::get_mut(&mut guard).unwrap().expires = Instant::now() - Duration::from_millis(1);
        assert!(guard.check_token(TOKEN).is_err());
        // A real Store with uploaded-looking fixture bytes has no activation
        // and cannot capture the opaque context required by the public issuer.
        let no_authority = tempfile::tempdir().unwrap();
        let store =
            Store::create(&no_authority.path().join("lab.db"), "fixture-no-authority").unwrap();
        assert!(store.capture_fable_cost_qualification().is_err());
        return;
    }
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "explicit root fixture required"
    );
    assert!(
        Path::new("/etc/research-lab").is_dir(),
        "mount a disposable empty directory"
    );
    assert!(
        !Path::new(POLICY_PATH).exists() && !Path::new(ROOT).exists(),
        "never replace existing installation"
    );
    assert_eq!(
        fs::read_dir("/etc/research-lab").unwrap().count(),
        0,
        "disposable empty directory required"
    );
    fn owner(path: &Path, uid: u32, gid: u32) {
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(path.as_ptr(), uid, gid) }, 0);
    }
    fn tree_owner(path: &Path) {
        if path.is_dir() {
            for e in fs::read_dir(path).unwrap() {
                tree_owner(&e.unwrap().path());
            }
        }
        owner(path, 10001, 10001);
    }
    fn restore_root(path: &Path) {
        owner(path, 0, 0);
        if path.is_dir() {
            for e in fs::read_dir(path).unwrap() {
                restore_root(&e.unwrap().path());
            }
        }
    }
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(POLICY_PATH);
            let _ = fs::remove_dir_all(ROOT);
        }
    }
    let _cleanup = Cleanup;
    for case in [
        "positive",
        "writable",
        "wrong-owner",
        "changed-original",
        "hardlink",
        "expired",
        "short-horizon",
    ] {
        let (temp, config) = provider_release::tests::fixture();
        let loaded = provider_release::LoadedRelease::load(&config).unwrap();
        let (p0, mut objects, mut d) = fixture(512);
        let mut p = p0;
        let token = Path::new(&loaded.config().credentials["anthropic_direct"].credential_file);
        fs::write(token, TOKEN).unwrap();
        fs::set_permissions(token, fs::Permissions::from_mode(0o600)).unwrap();
        p.sender_config_sha256 = loaded.config_sha256().into();
        p.adapter_release_sha256 = loaded.config().release.release_sha256.clone();
        p.account_reference = "generated-account".into();
        let wall = now().unwrap();
        p.valid_from_unix_seconds = wall - 60;
        p.valid_until_unix_seconds = wall + if case == "short-horizon" { 20 } else { 120 };
        if case == "expired" {
            p.valid_until_unix_seconds = wall - 1;
        }
        let mut applicability: Applicability = parse(&objects["applicability"]).unwrap();
        applicability.valid_from_unix_seconds = wall - 120;
        applicability.valid_until_unix_seconds = wall + 180;
        objects.insert("applicability".into(), record(&applicability).unwrap());
        p.originals
            .insert("applicability".into(), sha(&objects["applicability"]));
        d.sender_config_sha256 = p.sender_config_sha256.clone();
        d.account_reference = p.account_reference.clone();
        d.valid_from_unix_seconds = p.valid_from_unix_seconds;
        d.valid_until_unix_seconds = p.valid_until_unix_seconds;
        if let paid::Selection::Provider {
            adapter_release_sha256,
            ..
        } = &mut d.selection
        {
            *adapter_release_sha256 = p.adapter_release_sha256.clone();
        }
        p.enrollment_template = serde_json::to_value(&d).unwrap();
        p.enrollment_template
            .as_object_mut()
            .unwrap()
            .remove("activation_id");
        p.enrollment_template
            .as_object_mut()
            .unwrap()
            .remove("cost_policy_sha256");
        let policy_raw = record(&p).unwrap();
        d.cost_policy_sha256 = sha(&policy_raw);
        let cap = a::Capability::Provider {
            capability_id: p.capability_id.clone(),
            target_enrollment_sha256: p.target_enrollment_sha256.clone(),
            route: "anthropic_direct".into(),
            model: "claude-fable-5-1".into(),
            continuation_format: "anthropic_messages_v1".into(),
            adapter_release_sha256: p.adapter_release_sha256.clone(),
            account_reference: p.account_reference.clone(),
            cost_bound_policy_sha256: sha(&policy_raw),
            maximum_output_tokens: 512,
            maximum_request_bytes: p.maximum_request_bytes,
            maximum_timeout_seconds: 30,
            minimum_reservation_nano_usd: p.reservation_nano_usd,
            maximum_reservation_nano_usd: p.reservation_nano_usd,
        };
        fs::create_dir(ROOT).unwrap();
        owner(Path::new(ROOT), 0, 10001);
        fs::set_permissions(ROOT, fs::Permissions::from_mode(0o750)).unwrap();
        for (role, raw) in &objects {
            let path = Path::new(ROOT).join(role);
            fs::write(&path, raw).unwrap();
            owner(&path, 0, 10001);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o440)).unwrap();
        }
        fs::write(POLICY_PATH, policy_raw).unwrap();
        owner(Path::new(POLICY_PATH), 0, 10001);
        fs::set_permissions(POLICY_PATH, fs::Permissions::from_mode(0o440)).unwrap();
        match case {
            "writable" => {
                fs::set_permissions(POLICY_PATH, fs::Permissions::from_mode(0o640)).unwrap()
            }
            "wrong-owner" => owner(Path::new(POLICY_PATH), 10001, 10001),
            "changed-original" => {
                let path = Path::new(ROOT).join("tariff");
                fs::remove_file(&path).unwrap();
                fs::write(&path, b"changed").unwrap();
                owner(&path, 0, 10001);
                fs::set_permissions(&path, fs::Permissions::from_mode(0o440)).unwrap();
            }
            "hardlink" => fs::hard_link(POLICY_PATH, Path::new(ROOT).join("extra-link")).unwrap(),
            _ => {}
        }
        let input = temp.path().join("root-fixture-input.json");
        fs::write(
            &input,
            record(&json!({"config":config,"capability":cap,"enrollment":d,"case":case})).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();
        tree_owner(temp.path());
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "fable_policy::tests::installed_root_custody_replay_and_consumed_token_guard",
                "--ignored",
                "--nocapture",
            ])
            .env_clear()
            .env(CHILD, &input);
        unsafe {
            command.pre_exec(|| {
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(10001) != 0
                    || libc::setuid(10001) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let status = command.status().unwrap();
        restore_root(temp.path());
        assert!(status.success(), "generated custody case {case}");
        fs::remove_file(POLICY_PATH).unwrap();
        fs::remove_dir_all(ROOT).unwrap();
        println!(
            "generated installed-root case {case}: passed; no provider call or authority issued"
        );
    }
}

pub(super) fn session_fixture() -> (Policy, BTreeMap<String, Vec<u8>>, paid::EnrollmentDocument) {
    let (mut p, objects, mut d) = fixture(512);
    p.schema_version = 2;
    p.profile = SESSION_PROFILE.into();
    p.owned_session = Some(OwnedSessionSelection {
        investigator_id: "investigator".into(),
        context_id: "context".into(),
        maximum_turns: 3,
    });
    p.maximum_request_bytes = 4 * 1024 * 1024;
    d.maximum_request_bytes = p.maximum_request_bytes;
    d.aggregate_reservation_nano_usd = p.aggregate().unwrap();
    d.selection = paid::Selection::OwnedProvider {
        capability_id: p.capability_id.clone(),
        target_enrollment_sha256: p.target_enrollment_sha256.clone(),
        adapter_release_sha256: p.adapter_release_sha256.clone(),
        maximum_output_tokens: p.maximum_output_tokens,
        investigator_id: "investigator".into(),
        context_id: "context".into(),
        initial_request_sha256: p.request_sha256.clone(),
        maximum_turns: 3,
    };
    let mut template = serde_json::to_value(&d).unwrap();
    template.as_object_mut().unwrap().remove("activation_id");
    template
        .as_object_mut()
        .unwrap()
        .remove("cost_policy_sha256");
    p.enrollment_template = template;
    d.cost_policy_sha256 = sha(&record(&p).unwrap());
    (p, objects, d)
}

#[test]
fn owned_session_is_explicit_bounded_aggregate_not_first_turn_substitution() {
    let (mut p, objects, mut d) = session_fixture();
    assert!(terms(&p, &objects).is_ok());
    assert!(enrollment(&p, &record(&p).unwrap(), &d).is_ok());
    assert_eq!(
        d.aggregate_reservation_nano_usd.get(),
        3 * p.reservation_nano_usd.get()
    );
    d.aggregate_reservation_nano_usd = p.reservation_nano_usd;
    assert!(enrollment(&p, &record(&p).unwrap(), &d).is_err());
    p.schema_version = 1;
    p.profile = PROFILE.into();
    assert!(terms(&p, &objects).is_err());
    p.schema_version = 2;
    p.profile = SESSION_PROFILE.into();
    for n in [0, 1, 25, u32::MAX] {
        p.owned_session.as_mut().unwrap().maximum_turns = n;
        assert!(terms(&p, &objects).is_err());
    }
    let (legacy, _, _) = fixture(512);
    assert!(serde_json::to_value(legacy)
        .unwrap()
        .get("owned_session")
        .is_none());
}

#[test]
fn legacy_policy_does_not_accept_explicit_null_successor_selection() {
    let (p, _, _) = fixture(512);
    let mut v = serde_json::to_value(p).unwrap();
    v["owned_session"] = Value::Null;
    assert!(parse::<Policy>(&record(&v).unwrap()).is_err());
}
