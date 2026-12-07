//! Trusted generated observations test persistence semantics only. These are
//! not real HTTP calls, not provider qualification and not billing evidence.
use super::*;

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires disposable Linux container with dedicated root-owned proof storage"]
fn direct_caller_correction_preserves_transport_and_replays() {
    tool_correction_with_replay("anthropic_direct");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires disposable Linux container with dedicated root-owned proof storage"]
fn kimi_indexed_correction_replays_and_returns_owned_evidence() {
    tool_correction_with_replay("openrouter_inferencenet");
}

#[cfg(target_os = "linux")]
fn tool_correction_with_replay(route: &str) {
    use std::os::unix::fs::PermissionsExt;
    let proof_root = Path::new("/etc/research-lab/provider-correction");
    assert!(!proof_root.exists());
    std::fs::create_dir(proof_root).unwrap();
    let root = tempfile::tempdir().unwrap();
    let kimi = route == "openrouter_inferencenet";
    let mut f = Fixture::new(root.path(), route, if kimi {"live_followup"} else {"live_contract"}, "investigator");
    let model = lab_core::investigator::route_identity(route).unwrap().0;
    let content = json!([{"type":"text","text":"I will read the evidence."},
        {"type":"tool_use","caller":{"type":"direct"},"id":"tool-one","name":"evidence_lookup","input":{"grant_id":"source"}}]);
    let usage = json!({"input_tokens":3,"output_tokens":2});
    let message = if kimi {
        json!({"role":"assistant","content":"I will read the evidence.","refusal":null,"reasoning":"private fixture",
            "reasoning_details":[{"type":"reasoning.text","text":"private fixture"}],
            "tool_calls":[{"index":0,"id":"tool-one","type":"function","function":{"name":"evidence_lookup","arguments":"{\"grant_id\":\"source\"}"}}]})
    } else { json!({"role":"assistant","content":content}) };
    let raw = if kimi {
        json!({"id":"gen-demo","provider":"InferenceNet","model":model,"usage":usage,
            "choices":[{"index":0,"finish_reason":"tool_calls","message":message}]})
    } else { json!({"model":model,"role":"assistant","stop_reason":"tool_use","content":content,"usage":usage}) };
    let body = serde_json::to_vec(&raw).unwrap();
    let continuation = serde_json::to_vec(&message).unwrap();
    let mut completed = Vec::new();
    let completion = start(&mut f).invoke_provider(|invocation| {
        let original = json!({"schema_version":1,"request_sha256":sagrada_lab::sha256(&invocation.request_bytes),
            "response_sha256":sagrada_lab::sha256(&body),"response_status":200,"route":route,
            "requested_model":model,"returned_model":null,"provider_request_id":if kimi {"generated-kimi-request"} else {"generated-fable-request"},
            "finish_reason":null,"outcome":"uncertain","text":"","tool_calls":[],"usage":{},
            "error_code":"unsupported_or_malformed_message","continuation_sha256":null});
        let mut corrected = original.clone();
        for (key,value) in [("returned_model",json!(model)),("finish_reason",json!(if kimi {"tool_calls"} else {"tool_use"})),
            ("outcome",json!("completed")),("text",json!("I will read the evidence.")),
            ("tool_calls",json!([{"id":"tool-one","name":"evidence_lookup","arguments":{"grant_id":"source"}}])),
            ("usage",usage),("error_code",Value::Null),("continuation_sha256",json!(sagrada_lab::sha256(&continuation)))] {
            corrected[key]=value;
        }
        completed = serde_json::to_vec(&corrected).unwrap();
        let mut report = fixture_report(&invocation, route, "completed");
        report.private_continuation = None;
        report.account_reference = Some("generated-alpha-account".into());
        report.transport.body = body;
        report.normalized_report = serde_json::to_vec(&original).unwrap();
        Ok(report)
    }).unwrap();
    collect(&mut f, completion);
    ordinary(&mut f.store, "pause-correction", "lab.pause", json!({"paused":true}), &["lab:control"]);
    let prior = f.store.entity("provider_collection:collection").unwrap().unwrap();
    let mut binding = prior.data["binding"].clone();
    let old_receipt = binding["receipt_sha256"].clone();
    binding["outcome"] = json!("completed");
    binding["observed_tool_call_count"] = json!(1);
    binding.as_object_mut().unwrap().remove("receipt_sha256");
    binding.as_object_mut().unwrap().remove("receipt_bytes");
    let artifacts = binding["artifacts"].as_array_mut().unwrap();
    artifacts.retain(|row| row["slot"] != "normalized_report");
    for (slot,bytes) in [("normalized_report",&completed),("continuation",&continuation)] {
        artifacts.push(json!({"slot":slot,"artifact_sha256":sagrada_lab::sha256(bytes),"size_bytes":bytes.len()}));
    }
    artifacts.sort_by(|a,b| a["slot"].as_str().cmp(&b["slot"].as_str()));
    let corrected_receipt = lab_core::canonical_record_bytes(&json!({"schema_version":1,"binding":binding})).unwrap();
    let material = lab_core::canonical_record_bytes(&json!({
        "schema_version":1,"profile":if kimi {"openrouter_inferencenet_indexed_call_correction_v1"} else {"anthropic_direct_caller_correction_v1"},"prior_collection_id":"collection",
        "prior_receipt_sha256":old_receipt,"corrected_receipt_sha256":sagrada_lab::sha256(&corrected_receipt),
    })).unwrap();
    let hash = sagrada_lab::sha256(&material);
    let path = proof_root.join(&hash);
    std::fs::create_dir(&path).unwrap();
    for (name,bytes) in [("normalized.json",&completed),("continuation.json",&continuation)] {
        let file = path.join(name);
        std::fs::write(&file,bytes).unwrap();
        std::fs::set_permissions(&file,std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    let mut cmd = command(&f.store, "correct", lab_core::provider::CORRECT_COLLECTION,
        json!({"attempt_id":"a","collection_id":"corrected","prior_collection_id":"collection","correction_sha256":hash}),
        &["lab:control","attempt:a","investigator_request:e","investigator_session:agent","provider_collection:collection",
          "provider_collection:corrected","provider_collection_correction:corrected"]);
    cmd.expected_head=Some(f.store.info().unwrap().head);
    assert!(f.store.execute(&cmd).is_err());
    let receipt = f.store.correct_provider_collection(&cmd, &path).unwrap();
    assert_eq!(receipt.outcome["corrected_collection_id"], "collection");
    assert_eq!(f.store.correct_provider_collection(&cmd, &path).unwrap(), receipt);
    assert_eq!(f.store.entity("provider_collection:collection").unwrap().unwrap(), prior);
    assert_eq!(f.store.entity("investigator_session:agent").unwrap().unwrap().data["consumed_responses"], 1);
    assert_held(&f);
    if kimi {
        let batch = lab_core::investigator_tools::batch_id("corrected");
        let result = lab_core::investigator_tools::result_id(&batch, 0);
        for (id,kind,payload,target) in [
            ("open-corrected","investigator.tools_open",json!({"investigator_id":"agent","source_collection_id":"corrected"}),
                format!("investigator_tool_batch:{batch}")),
            ("resolve-corrected","investigator.tool_resolve",json!({"batch_id":batch,"call_index":0}),
                format!("investigator_tool_result:{result}")),
            ("prepare-corrected","investigator.prepare_next",json!({"investigator_id":"agent","batch_id":batch,"prepared_turn_id":"owned"}),
                "investigator_prepared_turn:owned".into()),
        ] {
            let cmd = command(&f.store,id,kind,payload,&["investigator_session:agent",&target]);
            let proof = tool_proof(&f.store,&cmd).unwrap();
            f.store.execute_investigator_tools(proof).unwrap();
        }
        let result = f.store.entity(&format!("investigator_tool_result:{result}")).unwrap().unwrap();
        assert_eq!(result.data["status"], "completed");
        let prepared = f.store.entity("investigator_prepared_turn:owned").unwrap().unwrap();
        assert_eq!(prepared.data["source_collection_id"], "corrected");
        assert_eq!(prepared.data["turn_index"], 1);
        assert!(f.store.require_public_artifact(prepared.data["request_sha256"].as_str().unwrap()).is_err());
        assert_held(&f);
    }
    f.store.verify().unwrap();
    drop(f.store);
    std::fs::remove_dir_all(proof_root).unwrap();
    let reopened = Store::open(&root.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(reopened.receipt("correct").unwrap().unwrap(), receipt);
}

#[test]
fn owner_followup_is_private_preparation_and_replays() {
    owner_followup("anthropic_direct", false, false);
}

#[test]
fn owner_followup_both_routes_deliver_full_granted_evidence_once_and_reopen() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        owner_followup(route, true, false);
    }
}

#[test]
fn owner_followup_refuses_evidence_revoked_after_preparation() {
    owner_followup("openrouter_inferencenet", true, true);
}

fn owner_followup(route: &str, evidence: bool, revoke_before_commit: bool) {
    let root = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(root.path(), route, "live_followup", "investigator");
    let kimi = route == "openrouter_inferencenet";
    let calls = std::cell::Cell::new(0);
    let permit = start(&mut f);
    let completion = permit.invoke_provider(|invocation| {
        calls.set(calls.get() + 1);
        let mut fixture = fixture_report(&invocation, route, "completed");
        let message = if kimi {
            json!({"role":"assistant","content":"Forecast retained.","reasoning_details":[{"type":"reasoning.text","text":"fixture-private"}]})
        } else { json!({"role":"assistant","content":[{"type":"text","text":"Forecast retained."}]}) };
        let continuation = serde_json::to_vec(&message).unwrap();
        let usage = json!({"input_tokens":10,"output_tokens":3});
        let body = serde_json::to_vec(&if kimi {
            json!({"id":"gen-demo","provider":"InferenceNet","model":"moonshotai/kimi-k3","usage":usage,
                "choices":[{"index":0,"finish_reason":"stop","message":message}]})
        } else { json!({"model":"claude-fable-5-1","role":"assistant",
            "content":message["content"],"stop_reason":"end_turn","usage":usage}) }).unwrap();
        let mut report: Value = serde_json::from_slice(&fixture.normalized_report).unwrap();
        report["finish_reason"] = json!(if kimi { "stop" } else { "end_turn" });
        report["tool_calls"] = json!([]);
        report["text"] = json!("Forecast retained.");
        report["usage"] = json!({"input_tokens":10,"output_tokens":3});
        report["response_sha256"] = json!(sagrada_lab::sha256(&body));
        report["continuation_sha256"] = json!(sagrada_lab::sha256(&continuation));
        fixture.transport.body = body;
        fixture.normalized_report = serde_json::to_vec(&report).unwrap();
        fixture.private_continuation = Some(continuation);
        fixture.account_reference = Some("generated-alpha-account".into());
        Ok(fixture)
    }).unwrap();
    collect(&mut f, completion);
    ordinary(&mut f.store, "append-next", "message.append",
        json!({"session_id":"s","message_id":"followup","content":"Examine the admitted development evidence."}), &[]);
    let bundle = serde_json::to_vec(&json!({"ordered_outcomes":(0..4).map(|i| json!({
        "source":i,"checker":"generated-checker","lineage":"generated-parent","limitations":["fixture"],
        "complete_output":"123456789".repeat(2500)})).collect::<Vec<_>>() })).unwrap();
    let source = f.store.artifacts().put(&bundle).unwrap().sha256;
    if evidence { grant(&mut f.store, "shared-outcomes", &source, true); }
    let mut prepare = command(&f.store, "prepare-owner-followup", "investigator.prepare_owner_followup",
        json!({"investigator_id":"agent","source_collection_id":"collection","prepared_turn_id":"owner-next",
            "message_id":"followup","tool_policy":{"schema_version":4,
            "profile":lab_core::investigator_tools::prediction::PROFILE,
            "evidence_grant_ids":["source"],"executions":[],"max_result_bytes":1048576}}),
        &["investigator_session:agent","provider_collection:collection","execution:e","attempt:a",
          "research_context:c","message:followup","investigator_followup_cursor:agent",
          "investigator_prepared_turn:owner-next","investigation:i","scientific_grant:source"]);
    if evidence {
        prepare.preconditions.insert("scientific_grant:shared-outcomes".into(), 1);
        prepare.payload["evidence_grant"] = json!({"grant_id":"shared-outcomes","artifact_sha256":source,"version":1});
        let mut unbound = prepare.clone();
        unbound.preconditions.remove("scientific_grant:shared-outcomes");
        assert!(tool_proof(&f.store, &unbound).is_err());
        ordinary(&mut f.store, "other-investigation", "investigation.create",
            json!({"session_id":"s","investigation_id":"other","question":"Independent generated question."}), &[]);
        science(&mut f.store, "other-grant", "science.grant",
            json!({"grant_id":"other-grant","investigation_id":"other","artifact_sha256":source,"active":true}),
            &["scientific_grant:other-grant"]);
        let mut foreign = prepare.clone();
        foreign.payload["evidence_grant"]["grant_id"] = json!("other-grant");
        foreign.preconditions.insert("scientific_grant:other-grant".into(), 1);
        assert!(tool_proof(&f.store, &foreign).is_err());
        let mut stale = prepare.clone();
        stale.payload["evidence_grant"]["artifact_sha256"] = json!("e".repeat(64));
        assert!(tool_proof(&f.store, &stale).is_err());
        let mut other = prepare.clone();
        other.payload["source_collection_id"] = json!("unowned-collection");
        assert!(tool_proof(&f.store, &other).is_err());
    }
    let before = f.store.info().unwrap();
    let mut wrong = prepare.clone();
    wrong.payload["tool_policy"]["experiment_permit_ids"] = json!(["missing-permit"]);
    assert!(tool_proof(&f.store, &wrong).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    let proof = tool_proof(&f.store, &prepare).unwrap();
    assert_eq!(f.store.info().unwrap(), before);
    if revoke_before_commit {
        grant(&mut f.store, "shared-outcomes", &source, false);
        assert!(f.store.execute_investigator_tools(proof).is_err());
        assert!(f.store.entity("investigator_prepared_turn:owner-next").unwrap().is_none());
        assert_eq!(calls.get(), 1);
        return;
    }
    let receipt = f.store.execute_investigator_tools(proof).unwrap();
    assert_eq!(receipt.outcome["dispatch_authorized"], false);
    assert_eq!(f.store.entity("investigator_followup_cursor:agent").unwrap().unwrap().data["message_id"], "followup");
    let request = receipt.outcome["request_sha256"].as_str().unwrap();
    assert!(f.store.require_public_artifact(request).is_err());
    if evidence {
        let turn = f.store.entity("investigator_prepared_turn:owner-next").unwrap().unwrap();
        assert!(turn.data["grants"].as_array().unwrap().contains(&prepare.payload["evidence_grant"]));
        let manifest: Value = serde_json::from_slice(&f.store.artifacts().read(
            turn.data["manifest_sha256"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(manifest["evidence"]["grant"], prepare.payload["evidence_grant"]);
        let wire: Value = serde_json::from_slice(&std::fs::read(root.path().join("lab.db.provider-private").join(request)).unwrap()).unwrap();
        let loc = &manifest["evidence"];
        let text = wire["messages"][loc["request_message_index"].as_u64().unwrap() as usize]["content"].as_str().unwrap();
        assert_eq!(&text.as_bytes()[loc["utf8_start"].as_u64().unwrap() as usize..loc["utf8_end"].as_u64().unwrap() as usize], bundle);
    }
    assert!(matches!(f.store.investigator_tools_admission(&prepare).unwrap(),
        lab_store::investigator_tools::ToolAdmission::Retained(r) if r == receipt));
    assert_eq!(calls.get(), 1);
    let mut duplicate = prepare.clone();
    duplicate.command_id = "new-id-same-message".into();
    assert!(tool_proof(&f.store, &duplicate).is_err());
    assert_held(&f);
    drop(f.store);
    let reopened = Store::open(&root.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(reopened.receipt("prepare-owner-followup").unwrap().unwrap(), receipt);
    reopened.verify().unwrap();
}

#[test]
fn live_publication_permit_retains_the_writer_fence_after_store_drop() {
    let root = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(root.path(), "anthropic_direct", "live_contract", "investigator");
    let permit = start(&mut fixture);
    let before = fixture.store.info().unwrap();
    drop(fixture.store);
    let db = root.path().join("lab.db");
    assert!(Store::open(&db, GENERATION).is_err());
    drop(permit);
    let reopened = Store::open(&db, GENERATION).unwrap();
    assert_eq!(reopened.info().unwrap(), before);
    reopened.verify().unwrap();
}

#[test]
fn live_contract_account_is_retained_while_qualification_and_money_stay_open() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let root = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(root.path(), route, "live_contract", "investigator");
        let permit = start(&mut f);
        let completion = permit
            .invoke_provider(|invocation| {
                let mut report = fixture_report(&invocation, route, "completed");
                report.account_reference = Some("generated-alpha-account".into());
                Ok(report)
            })
            .unwrap();
        let receipt = collect(&mut f, completion);
        let collection = f
            .store
            .entity("provider_collection:collection")
            .unwrap()
            .unwrap();
        assert_eq!(
            collection.data["binding"]["transport_profile"],
            "live_http_once_v1"
        );
        assert_eq!(
            collection.data["binding"]["account_reference"],
            "generated-alpha-account"
        );
        assert_eq!(collection.data["live_qualified"], false);
        assert_eq!(collection.data["tools_authorized"], false);
        assert_eq!(receipt.outcome["settled"], false);
        assert_eq!(
            f.store
                .entity("investigator_session:agent")
                .unwrap()
                .unwrap()
                .data["provider_receipt"],
            "live_response_received"
        );
        assert!(f.store.preview_provider_storage_close("release-storage", "e").is_err());
        ordinary(&mut f.store, "pause-for-storage", "lab.pause", json!({"paused":true}), &["lab:control"]);
        let command = f.store.preview_provider_storage_close("release-storage", "e").unwrap();
        assert!(command.payload["charged"]["maximum_files"].as_u64().unwrap() > 0);
        let mut incorrect = command.clone();
        incorrect.payload["charged"]["maximum_files"] = json!(0);
        assert!(f.store.commit_provider_storage_close(&incorrect).is_err());
        assert!(f.store.execute(&command).is_err());
        let closed = f.store.commit_provider_storage_close(&command).unwrap();
        assert_eq!(closed.outcome["storage_closed"], true);
        assert!(closed.outcome["released"]["maximum_files"].as_u64().unwrap() > 0);
        assert_eq!(f.store.commit_provider_storage_close(&command).unwrap(), closed);
        assert_eq!(f.store.entity("provider_collection:collection").unwrap().unwrap(), collection);
        assert_held(&f);
        f.store.verify().unwrap();
        let before = f.store.info().unwrap();
        let selected = f.store.canonical_storage_status().unwrap();
        let next_limit = selected.provider_private.plan.new_lifecycle_growth.maximum_files + 12;
        let expansion = f.store.retain_provider_file_expansion_plan(&before, next_limit).unwrap();
        let marker = ".sagrada-publication-allowance-v2";
        std::fs::write(root.path().join("lab.db.artifacts").join(marker), &expansion.artifacts.journal_bytes).unwrap();
        std::fs::write(root.path().join("lab.db.provider-private").join(marker), &expansion.provider_private.journal_bytes).unwrap();
        drop(f.store);
        f.store = Store::open(&root.path().join("lab.db"), GENERATION).unwrap();
        assert_eq!(f.store.info().unwrap(), before);
        assert_eq!(f.store.canonical_storage_status().unwrap().plan_sha256, expansion.new_plan_sha256);
        assert_eq!(f.store.commit_provider_storage_close(&command).unwrap(), closed);
        assert_eq!(
            f.store
                .entity("provider_collection:collection")
                .unwrap()
                .unwrap(),
            collection
        );
        assert_held(&f);
        verify_relocated_provider_history(root.path(), &before, expansion.new_plan_sha256);
    }
}

fn verify_relocated_provider_history(
    source: &Path,
    before: &lab_store::StoreInfo,
    canonical_plan_sha256: String,
) {
    use lab_store::canonical_storage::SealedStoragePins;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let restored = tempfile::tempdir().unwrap();
    let db = restored.path().join("lab.db");
    let conn = rusqlite::Connection::open(source.join("lab.db")).unwrap();
    conn.execute("VACUUM INTO ?1", [db.to_str().unwrap()]).unwrap();
    drop(conn);
    let snapshot = fs::read(&db).unwrap();
    let db_sha = sagrada_lab::sha256(&snapshot);
    fs::set_permissions(&db, fs::Permissions::from_mode(0o400)).unwrap();

    let marker = ".sagrada-publication-allowance-v2";
    let copy_root = |suffix: &str| {
        let name = format!("lab.db.{suffix}");
        let from = source.join(&name);
        let to = restored.path().join(name);
        fs::DirBuilder::new().mode(0o700).create(&to).unwrap();
        let original_marker = fs::read(from.join(marker)).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
        sagrada_lab::sha256(&original_marker)
    };
    let mut pins = SealedStoragePins {
        canonical_plan_sha256,
        artifacts_journal_sha256: copy_root("artifacts"),
        provider_journal_sha256: copy_root("provider-private"),
        archive_journal_sha256: copy_root("legacy-private"),
    };
    let verify = |pins: Option<&SealedStoragePins>| Store::verify_sealed_restore_with_storage(
        &db, &before.generation, before.sequence, &before.head, &db_sha, pins,
    );
    assert!(verify(None).is_err());
    assert_eq!(verify(Some(&pins)).unwrap(), *before);
    std::mem::swap(&mut pins.provider_journal_sha256, &mut pins.artifacts_journal_sha256);
    let error = verify(Some(&pins)).unwrap_err();
    assert!(error.to_string().contains("stage=publication_journal"));
    assert_eq!(fs::read(&db).unwrap(), snapshot);
    assert!(!restored.path().join("lab.db.writer.lock").exists());
    assert!(!restored.path().join("lab.db-wal").exists());
}

#[test]
fn trusted_report_cannot_change_the_consumed_transport_account_or_release() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        for defect in [
            "missing_account",
            "wrong_account",
            "fixture_profile",
            "wrong_release",
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut f = Fixture::new(root.path(), route, "live_contract", "investigator");
            let permit = start(&mut f);
            let before = f.store.info().unwrap();
            let result = permit.invoke_provider(|invocation| {
                let mut report = fixture_report(&invocation, route, "completed");
                report.account_reference = Some("generated-alpha-account".into());
                match defect {
                    "missing_account" => report.account_reference = None,
                    "wrong_account" => report.account_reference = Some("different-account".into()),
                    "fixture_profile" => report.transport_profile = "fixed_fixture_v1".into(),
                    "wrong_release" => report.adapter_release_sha256 = "f".repeat(64),
                    _ => unreachable!(),
                }
                Ok(report)
            });
            assert!(result.is_err(), "{defect}");
            assert_eq!(f.store.info().unwrap(), before);
            assert!(f
                .store
                .entity("provider_collection:collection")
                .unwrap()
                .is_none());
            assert_eq!(
                f.store.entity("attempt:a").unwrap().unwrap().data["status"],
                "start_consumed"
            );
            assert_held(&f);
        }
    }
}
