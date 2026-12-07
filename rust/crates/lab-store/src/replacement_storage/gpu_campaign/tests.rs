use super::super::gpu_activation::tests::{fixture, generated_handoff};
use super::*;

fn gate() -> GpuCampaignGate {
    GpuCampaignGate::new(&fixture(generated_handoff(), "generated")).unwrap()
}

#[test]
fn bound_campaign_keeps_the_scientific_cut_behind_the_activation_and_uses_new_role_ids() {
    let enrollment = super::super::gpu_activation::tests::forward_fixture();
    let forward = GpuCampaignGate::new(&enrollment).unwrap();
    let old = gate();
    assert_eq!(forward.storage_cut.sequence, 1426);
    assert_eq!(forward.storage_cut.head, enrollment.handoff.head);
    assert_eq!(forward.policy_sequence, 1429);
    assert_eq!(forward.workspace_lineage.as_ref().unwrap().readiness_sha256,
        forward.campaign.workspace_readiness_sha256.clone().unwrap());
    for role in olmo::ROLES {
        assert_ne!(forward.roles[&role].start, old.roles[&role].start);
        assert_ne!(forward.roles[&role].attempt, old.roles[&role].attempt);
    }
}

fn command(
    id: &str,
    kind: &str,
    payload: Value,
    head: Option<&str>,
    preconditions: &[(&str, u64)],
) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        command_type: kind.into(),
        payload,
        expected_head: head.map(str::to_owned),
        preconditions: preconditions
            .iter()
            .map(|(s, v)| (s.to_string(), *v))
            .collect(),
    }
}

#[test]
fn scope_enforces_the_five_exact_claims_and_receipt_identities() {
    let g = gate();
    for (&role, r) in &g.roles {
        let pair = json!({"attempt_id":r.attempt,"worker_id":r.worker});
        for (id, kind) in [
            (r.start.to_string(), "attempt.consume_start"),
            (format!("{}-claim", r.attempt), "attempt.claim"),
        ] {
            let ok = command(
                &id,
                kind,
                pair.clone(),
                Some(&"0".repeat(64)),
                &[("lab:control", 1)],
            );
            g.validate_command(&ok).unwrap();
            let mut changed = ok.clone();
            changed.payload["worker_id"] = json!("other-worker");
            assert!(g.validate_command(&changed).is_err());
            changed = ok;
            changed.command_id.push_str("-again");
            assert!(g.validate_command(&changed).is_err());
        }
        let c = command(
            &format!("olmo-task-{}", hash(r.start.as_bytes())),
            sandbox::OLMO_TASK,
            json!({"attempt_id":r.attempt,"journal_sha256":"d".repeat(64)}),
            None,
            &[("lab:control", 1)],
        );
        assert_eq!(g.validate_command(&c).is_ok(), role.numerical());
    }
}

#[test]
fn real_store_window_and_reopen_preserve_the_session_and_reject_unrelated_work() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("generated.db");
    let mut s = Store::create(&path, "generated").unwrap();
    let close = command(
        "original-pause",
        "lab.pause",
        json!({"paused":true}),
        None,
        &[("lab:control", 0)],
    );
    s.execute(&close).unwrap();
    let policy = s.info().unwrap();
    let mut g = gate();
    // This fixture starts directly at the window boundary; the separate
    // recovered-disk tests exercise the CPU and activation history.
    g.policy_sequence = policy.sequence;
    s.gpu_campaign_gate = Some(g.clone());
    let opening = command(
        &g.window_command(false),
        "lab.pause",
        json!({"paused":false}),
        Some(&policy.head),
        &[("lab:control", 1)],
    );
    let start = s.execute(&opening).unwrap();
    let sid = &g.investigation;
    let sk = format!("session:{sid}");
    let ik = format!("investigation:{sid}");
    let session = command(
        &format!("{sid}-session"),
        "session.create",
        json!({"session_id":sid}),
        Some(&start.head),
        &[(&sk, 0)],
    );
    let first = s.execute(&session).unwrap();
    assert_eq!(s.execute(&opening).unwrap(), start);
    let invalid = command(
        "different-session",
        "session.create",
        json!({"session_id":"different"}),
        None,
        &[("session:different", 0)],
    );
    assert!(s.execute(&invalid).is_err());
    assert_eq!(s.info().unwrap().head, first.head);
    drop(s);
    let mut s = Store::open(&path, "generated").unwrap();
    let tip = s.info().unwrap();
    assert!(!g
        .check_suffix(&s.connection, &s.artifacts, policy.clone(), &tip)
        .unwrap());
    s.gpu_campaign_gate = Some(g.clone());
    assert_eq!(s.execute(&session).unwrap(), first);
    let closing = command(
        &g.window_command(true),
        "lab.pause",
        json!({"paused":true}),
        None,
        &[("lab:control", 2)],
    );
    s.execute(&closing).unwrap();
    let attempted = command(
        &format!("{sid}-investigation"),
        "investigation.create",
        json!({"session_id":sid,
        "investigation_id":sid,"question":"Can fresh GPU readers restore the pinned OLMo model at updates 2 and 3?"}),
        None,
        &[(&sk, 1), (&ik, 0)],
    );
    assert!(s.execute(&attempted).is_err());
    assert!(g
        .check_suffix(
            &s.connection,
            &s.artifacts,
            policy.clone(),
            &s.info().unwrap()
        )
        .unwrap());
    // A valid, unrelated commit made by a generic writer must disqualify a
    // candidate capture, even when the caller presents its correct hash.
    s.gpu_campaign_gate = None;
    s.execute(&invalid).unwrap();
    assert!(g
        .check_suffix(&s.connection, &s.artifacts, policy, &s.info().unwrap())
        .is_err());
}

#[test]
fn generated_scope_publication_accepts_only_its_own_evidence_and_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::create(&tmp.path().join("lab.db"), "generated").unwrap();
    let g = gate();
    let objects = db.artifacts();
    let d = crate::olmo_workload_roles::CACHE;
    let dep = &g.campaign.stages[&Role::Inspector].deployment_sha256;
    let pins = BTreeSet::from([
        d,
        olmo::PLAN,
        olmo::WRITER,
        lab_core::olmo_setup_effect::MANIFEST_SHA,
        olmo::PROBE,
        dep.as_str(),
    ]);
    let grants: Vec<_> = pins
        .iter()
        .map(|s| format!("{}-g-{s}", g.investigation))
        .collect();
    let mut scope = json!({"schema_version":1,"investigation_id":g.investigation,"plan_sha256":olmo::PLAN,"budget_id":"legacy",
        "entries":[{"specification_sha256":olmo::PROBE,"request_sha256":olmo::PROBE,"instrument_sha256":dep,"resource_class":"gpu",
            "maximum_reservation_nano_usd":1728000000u64,"grant_ids":grants}]});
    let run = |v: &Value| {
        let bytes = canonical_record_bytes(v).unwrap();
        g.check_upload(&db.connection, &objects, &hash(&bytes), &bytes)
    };
    run(&scope).unwrap();
    scope["entries"][0]["maximum_reservation_nano_usd"] = json!(1728000001u64);
    assert!(run(&scope).is_err());
    scope["entries"][0]["maximum_reservation_nano_usd"] = json!(1728000000u64);
    scope["entries"][0]["grant_ids"][0] = json!("unrelated-grant");
    assert!(run(&scope).is_err());
    assert!(run(&json!({"private":"foreign note"})).is_err());
    let mut writer = json!({"schema":"language-writer-enrollment/1","route":"pinned_pretrained","arm":"native",
        "construction_sha256":"b3047c67ff68af438af5c19a4d125957b362070fb5159764142dc97f5513bed8",
        "asset_manifest_sha256":lab_core::olmo_setup_effect::MANIFEST_SHA,"workload_sha256":"525eb30f5fce0f0497e4e982d734588a50dc0785c5391a0c25b1e494cb2e1d3f",
        "asset_root":"/assets/olmo","scratch_root":"/scratch/olmo","publication_root":"/published/olmo",
        "volume":g.campaign.publication_volume_id,"max_checkpoint_bytes":40u64<<30});
    run(&writer).unwrap();
    writer["volume"] = json!("vo-alternate");
    assert!(run(&writer).is_err());
}

#[test]
fn both_original_reader_inputs_bind_to_the_qualified_writer_and_distinct_roles() {
    // These inputs were emitted by role_inputs.prepare from its generated,
    // provider-free role fixture, using this enrollment's campaign-derived IDs.
    let case: Value = serde_json::from_slice(include_bytes!("generated_readers.json")).unwrap();
    let g = gate();
    assert_eq!(case["campaign"], g.campaign_sha);
    let tmp = tempfile::tempdir().unwrap();
    let mut s = Store::create(&tmp.path().join("lab.db"), "generated").unwrap();
    let event = s
        .execute(&command(
            "generated-session",
            "session.create",
            json!({"session_id":"generated"}),
            None,
            &[("session:generated", 0)],
        ))
        .unwrap();
    let bytes = case["writer"].as_str().unwrap().as_bytes();
    let writer = s.artifacts.put(bytes).unwrap();
    let pins = json!({"sha256":"1".repeat(64),"size_bytes":256u64});
    let ids = &g.roles[&Role::Writer];
    let mut row = json!({"stage":{"activation_id":g.activation,"campaign_sha256":g.campaign_sha,
        "role":"writer","execution_id":ids.execution,"attempt_id":ids.attempt,"worker_id":ids.worker,
        "consumption_command_id":ids.start,"request_sha256":olmo::WRITER},"consumption_sequence":20u64,
        "sandbox_id":"sb-generated","task_id":"ta-generated","result":{"sha256":writer.sha256,"size_bytes":bytes.len()},
        "witness":pins,"journal":pins,"query":pins,"response_frame":pins});
    let key = format!("olmo_stage_readback:{}-writer", g.campaign_sha);
    let put = |v: &Value| {
        s.connection.execute("INSERT OR REPLACE INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,'olmo_stage_readback',1,?2,?3)",
            rusqlite::params![key,serde_json::to_string(v).unwrap(),integer(event.sequence).unwrap()]).unwrap();
    };
    let check = |v: &[u8]| g.check_upload(&s.connection, &s.artifacts, &hash(v), v);
    assert!(check(bytes).is_err());
    put(&row);
    check(bytes).unwrap();
    for role in [Role::ReadUpdate2, Role::ReadUpdate3] {
        let sample = &case["cases"][role.label()];
        let request = sample["request"].as_str().unwrap().as_bytes();
        let release = sample["instrument"].as_str().unwrap().as_bytes();
        check(request).unwrap();
        check(release).unwrap();
        let req = s.artifacts.put(request).unwrap();
        let ins = s.artifacts.put(release).unwrap();
        let pins = BTreeSet::from([&req.sha256, &ins.sha256, &writer.sha256]);
        let grants = pins
            .iter()
            .map(|p| format!("{}-g-{p}", g.investigation))
            .collect::<Vec<_>>();
        let scope = json!({"schema_version":1,"investigation_id":g.investigation,"plan_sha256":olmo::PLAN,"budget_id":"legacy",
            "entries":[{"specification_sha256":req.sha256,"request_sha256":req.sha256,"instrument_sha256":ins.sha256,
            "resource_class":"gpu","maximum_reservation_nano_usd":3456000000u64,"grant_ids":grants}]});
        let scope = canonical_record_bytes(&scope).unwrap();
        g.check_scope(
            &s.connection,
            &s.artifacts,
            &scope,
            Some(&g.roles[&role].scope),
        )
        .unwrap();
        assert!(g
            .check_scope(
                &s.connection,
                &s.artifacts,
                &scope,
                Some(&g.roles[&Role::Writer].scope)
            )
            .is_err());
        let mut wrong: Value = serde_json::from_slice(request).unwrap();
        wrong["materialized_root"] = json!("/scratch/olmo/unrelated/materialized");
        assert!(check(&lab_core::canonical_artifact_record_bytes_v1(&wrong).unwrap()).is_err());
    }
    row["stage"]["activation_id"] = json!("a".repeat(64));
    put(&row);
    assert!(check(bytes).is_err());
}

#[path="epoch_tests.rs"]
mod epoch_tests;

include!("episode_replay_tests.inc");
include!("verified_export_tests.inc");
include!("export_admission_tests.inc");

#[test]
fn unopened_successor_service_refuses_old_decision_on_a_new_request_without_committing() {
    let mut w:gpu_window::Window=serde_json::from_slice(include_bytes!("window-1488.json")).unwrap();
    w.previous_sequence=1490;w.previous_control_version=292;
    w.previous_head=lab_core::olmo_recovery::parent_replication::CLOSED_HEAD.into();
    w.authorized_window_sha256=Some(gpu_window::REPLICATION_OWNER.into());
    w.shape().unwrap();
    let c=command(&w.command(false).unwrap(),gpu_window::OPEN,serde_json::to_value(&w).unwrap(),
        Some(&w.previous_head),&[("lab:control",292)]);
    let dir=tempfile::tempdir().unwrap();
    let mut s=Store::create(&dir.path().join("fresh.sqlite"),"generated-scientific-window").unwrap();
    s.gpu_campaign_gate=Some(gate().with_path_window(w).unwrap());
    let before=s.info().unwrap();
    let error=s.execute(&c).unwrap_err();
    assert!(error.to_string().contains("new GPU opening is outside its selected authority"),"{error}");
    assert_eq!(s.info().unwrap(),before);
    assert!(s.receipt(&c.command_id).unwrap().is_none());
}

#[test]
fn unopened_successor_native_fence_accepts_generated_december_four_and_five() {
    use crate::replacement_fence_wire::{verify_retained,wire};
    // Only the clock and the hashes consuming its fields change. The frozen
    // fixture's resource set, roles, receipts and action/head bindings persist.
    let original: serde_json::Value = serde_json::from_slice(include_bytes!("../cloud_fence_generated.json")).unwrap();
    for day_start in [1_796_385_600u64, 1_796_472_000u64] {
        let mut value = original.clone();
        let valid_from = value["window"]["valid_from_unix_seconds"].as_u64().unwrap();
        let update = |node: &mut serde_json::Value, field: &str| {
            let old = node[field].as_u64().unwrap();
            node[field] = json!(day_start + old - valid_from);
        };
        for field in ["valid_from_unix_seconds","valid_until_unix_seconds"] { update(&mut value["window"],field); }
        for field in ["issued_unix_seconds","expires_unix_seconds"] { update(&mut value["challenge"],field); }
        update(&mut value["observation"],"observed_unix_seconds");
        for row in value["observation"]["resources"].as_object_mut().unwrap().values_mut() {
            update(row,"server_date_unix_seconds");
        }
        let w = wire(&value["window"]).unwrap();
        value["challenge"]["window_sha256"] = json!(sagrada_lab::sha256(&w));
        let c = wire(&value["challenge"]).unwrap();
        value["observation"]["challenge_sha256"] = json!(sagrada_lab::sha256(&c));
        let action = value["challenge"]["action_sha256"].as_str().unwrap().to_owned();
        let head = value["challenge"]["head"].as_str().unwrap().to_owned();
        verify_retained(&w,&c,&wire(&value["observation"]).unwrap(),&action,&head).unwrap();
        value["observation"]["observed_unix_seconds"] = value["challenge"]["expires_unix_seconds"].clone();
        assert!(verify_retained(&w,&c,&wire(&value["observation"]).unwrap(),&action,&head).is_err());
    }
}

include!("unattached_receiver_tests.inc");
