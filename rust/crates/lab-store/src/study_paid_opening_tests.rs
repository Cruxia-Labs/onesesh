#[test]
#[ignore = "requires the exact four public M4c inputs in LAB_M4C_REGISTERED_INPUTS"]
fn m4c_registered_paid_openings_and_followups_keep_original_owners_and_catalogs() {
    let dir = std::path::PathBuf::from(std::env::var_os("LAB_M4C_REGISTERED_INPUTS").unwrap());
    for (cell, size, initial, direct) in [
        ("u1", 676_215, "0b056d8fb4efb2fcd0eef86e617836ab72e5ba74b73c53ba015b1a2009d2c5a1", true),
        ("u2", 15_040, "2bb05a9681749c8ac75ffc144e8350ae3a24a0b7d027c65cee6928b31be99e51", true),
        ("u3", 676_519, "87be4d2d0c80eb75b4096259c73e0d3e53365608dfb61da11f246b1bb24f6de4", false),
        ("u4", 15_344, "c6f81f355fba1e8d5ff2926a89891aa0de006dff2951ec3e284253750a65012f", false),
    ] {
        let first = std::fs::read(dir.join(format!("{cell}-request.json"))).unwrap();
        assert_eq!((first.len(), sha(&first)), (size, initial.to_string()));
        let public: Value = serde_json::from_slice(&first).unwrap();
        let rule = if direct { &public["tools"][0]["input_schema"] } else { &public["tools"][0]["function"]["parameters"] };
        let aliases = serde_json::from_value(rule["properties"]["grant_id"]["enum"].clone()).unwrap();
        let policy = investigator_tools::ToolPolicy {
            schema_version: 5, profile: investigator_tools::study::PROFILE.into(), evidence_grant_ids: aliases,
            executions: vec![], experiment_permit_ids: vec![], record_ids: vec![], max_result_bytes: 1_048_576,
        };
        let (_, mut owned, _, mut effect) = sample(0);
        let selected = OwnedSessionSelection { investigator_id: format!("m4c-{cell}-investigator"),
            context_id: format!("m4c-{cell}-context"), maximum_turns: 6 };
        owned.owner.investigator_id = selected.investigator_id.clone();
        owned.owner.context_id = selected.context_id.clone();
        owned.initial_request_sha256 = initial.into();
        owned.allowance = 6;
        owned.tool_policy = Some(policy.clone());
        let mut later = public.clone();
        let messages = later["messages"].as_array_mut().unwrap();
        if direct {
            assert_eq!(forecast(&first, initial, 16384).unwrap().get(), 11_901_120_000);
            for key in ["forecast", "notebook", "grant", "order"] {
                let mut v = public.clone();
                match key {
                    "forecast" => v["tools"][1]["input_schema"]["additionalProperties"] = json!(true),
                    "notebook" => v["tools"][2]["name"] = json!("record_prediction"),
                    "grant" => v["tools"][0]["input_schema"]["properties"]["grant_id"]["enum"] = json!(["foreign"]),
                    _ => v["tools"].as_array_mut().unwrap().swap(1,2),
                }
                let bytes = serde_json::to_vec(&v).unwrap();
                assert!(forecast(&bytes, &sha(&bytes), 16384).is_err(), "{key}");
            }
            messages.push(json!({"role":"assistant","content":[{"type":"tool_use","id":"lookup","name":"evidence_lookup","input":{"grant_id":policy.evidence_grant_ids[0]}},
                {"type":"tool_use","id":"note","name":"record_notebook","input":{"observations":"Reported.","assumptions":"Hypothetical.","interpretations":"Provisional.","source_grant_ids":[policy.evidence_grant_ids[0]]}}]}));
            messages.push(json!({"role":"user","content":[{"type":"tool_result","tool_use_id":"lookup","content":"Complete generated evidence."},
                {"type":"tool_result","tool_use_id":"note","content":"Private notebook receipt."}]}));
        } else {
            assert_eq!(crate::provider::kimi_session_opening_terms(&first, Money::new(50_000_000_000).unwrap()).unwrap(), 16384);
            owned.owner.route = "openrouter_inferencenet".into();
            owned.owner.model = "moonshotai/kimi-k3".into();
            owned.owner.continuation_format = "openai_chat_v1".into();
            owned.request_profile = Some(lab_core::context::FreshRequestProfile::KimiSessionMaxPriceWebOffV2);
            owned.paid_session = Some(serde_json::from_value(json!({
                "schema_version":1,"profile":paid::PROFILE,"generation":"g","handoff_id":"h","activation_id":"a".repeat(64),
                "activation_current_version":1,"budget_id":"budget","released_authority_nano_usd":600_000_000_000i64,
                "retained_spent_floor_nano_usd":"0","retained_hold_floor_nano_usd":"0","exposure_mapping_sha256":"b".repeat(64),
                "source_inventory_sha256":"e".repeat(64),"account_reference":"generated-account","sender_config_sha256":"d".repeat(64),
                "cost_policy_sha256":"e".repeat(64),"maximum_reservation_nano_usd":50_000_000_000i64,"aggregate_reservation_nano_usd":300_000_000_000i64,
                "maximum_timeout_seconds":600,"maximum_request_bytes":4194304,"valid_from_unix_seconds":1,"valid_until_unix_seconds":1800,
                "selection":{"kind":"kimi_session_provider_v1","capability_id":"test-kimi","target_enrollment_sha256":"b".repeat(64),
                "adapter_release_sha256":"5".repeat(64),"maximum_output_tokens":16384,"issuer_sha256":"d".repeat(64),
                "issuer_aggregate_reservation_nano_usd":600_000_000_000i64,"investigator_id":selected.investigator_id,
                "context_id":selected.context_id,"initial_request_sha256":initial,"maximum_turns":6}
            })).unwrap());
            messages.push(json!({"role":"assistant","content":null,"tool_calls":[
                {"id":"lookup","type":"function","function":{"name":"evidence_lookup","arguments":json!({"grant_id":policy.evidence_grant_ids[0]}).to_string()}},
                {"id":"note","type":"function","function":{"name":"record_notebook","arguments":json!({"observations":"Reported.","assumptions":"Hypothetical.","interpretations":"Provisional.","source_grant_ids":[policy.evidence_grant_ids[0]]}).to_string()}}]}));
            messages.push(json!({"role":"tool","tool_call_id":"lookup","content":"Complete generated evidence."}));
            messages.push(json!({"role":"tool","tool_call_id":"note","content":"Private notebook receipt."}));
        }
        for (turn, raw) in [first, serde_json::to_vec(&later).unwrap()].into_iter().enumerate() {
            owned.owner.turn_index = turn as u32;
            owned.owner.prepared_turn_id = (turn > 0).then(|| "owned-preparation".into());
            owned.owner.request_sha256 = sha(&raw);
            owned.owner.request_bytes = raw.len() as u64;
            effect.request_sha256 = sha(&raw);
            let a::Effect::Provider { ref mut instrument, ref mut request_bytes, ref mut maximum_output_tokens } = effect.effect else {panic!()};
            instrument.route=owned.owner.route.clone();
            instrument.model=owned.owner.model.clone();
            instrument.continuation_format=owned.owner.continuation_format.clone();
            instrument.schema_version=4;
            *request_bytes=owned.owner.request_bytes;
            *maximum_output_tokens=16384;
            if !direct {
                instrument.profile=lab_core::provider::CAPPED_KIMI_SESSION.into();
                effect.reservation_nano_usd=Money::new(50_000_000_000).unwrap();
            }
            let verify=|r:&OwnedRequest| if direct {r.verify_selection(&selected, initial, 4<<20, 16384, &raw)}
                else {r.kimi_session(&raw,&effect).map(|_|())};
            verify(&owned).unwrap();
            owned.owner.context_id="foreign".into();
            assert!(verify(&owned).is_err());
            owned.owner.context_id=selected.context_id.clone();
            owned.tool_policy.as_mut().unwrap().evidence_grant_ids[0]="foreign-source".into();
            assert!(verify(&owned).is_err());
            owned.tool_policy=Some(policy.clone());
        }
    }
}
