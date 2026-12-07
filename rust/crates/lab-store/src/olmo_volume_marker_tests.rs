//! Generated Modal protobuf projections and real SQLite commits. No provider connection.
use super::super::tests::{allocate, cmd, funded, reserve};
use super::*;

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../tests/fixtures/olmo_volume_markers_generated_v1.json"
    ))
    .unwrap()
}

fn frames() -> Value {
    serde_json::from_str(include_str!(
        "../tests/fixtures/olmo_corrected_setup_sdk_generated_v1.json"
    ))
    .unwrap()
}
fn cpu_release(f: &Value) -> marker::CpuRelease {
    let ws = frames();
    let requests = |role: &str| marker::CpuRequest {
        request_sha256: ws[role]["request_sha256"].as_str().unwrap().into(),
        guest_sha256: ws[role]["guest_sha256"].as_str().unwrap().into(),
        request_bytes: ws[role]["create_proof"]["request_hex"]
            .as_str()
            .unwrap()
            .len()
            / 2,
    };
    let target = |r: &str| {
        format!(
            "/__modal/volumes/{}",
            f["selection"]["markers"][r]["volume_id"].as_str().unwrap()
        )
    };
    let input = json!({"placement_policy":"modal-sdk-1.4.2-exact-volume-paths/1","storage_parent":"/__modal/volumes",
            "expected_targets":{"scratch":target("scratch"),"publication":target("publication")},"grants":f["selection"]["markers"]});
    marker::CpuRelease {
        sender_sha256: "d".repeat(64),
        input_sha256: lab_core::reserved_paid::digest(&input).unwrap(),
        prepare: requests("prepare"),
        verify: requests("verify"),
    }
}

fn start(db: &Store, release: &marker::Release, role: &str, f: &Value) -> Envelope {
    cmd(
        db,
        &marker::consume_id(role),
        if let Ok(_) = release.cpu_request(role) {
            marker::CPU_CONSUME
        } else {
            marker::CONSUME
        },
        json!({"role":role,"release":release,"request_sha256":release.cpu_request(role).map(|x|json!(x.request_sha256)).unwrap_or_else(|_|f["requests"][role].clone())}),
        &[core::KEY, "budget:legacy", "lab:control"],
    )
}

fn observed(db: &Store, role: &str, receipt: &Receipt, report: &Value, outcome: &str) -> Envelope {
    cmd(
        db,
        &format!("olmo-volume-marker-{role}-{outcome}-01"),
        marker::OBSERVE,
        json!({"role":role,"consumption_request_sha256":receipt.request_hash,"consumption_command_id":receipt.command_id,
               "original":report}),
        &[core::KEY],
    )
}

fn setup(path: &std::path::Path, cap: i64) -> (Store, marker::Release, Value) {
    let fixture = fixture();
    let generation = core::mount_layout::GENERATION;
    let mut db = Store::create(path, generation).unwrap();
    let sha = funded(&mut db, cap);
    let mut allocation = allocate(&db, &sha);
    allocation.payload["generation"] = json!(generation);
    db.commit_olmo_setup(&allocation).unwrap();
    let originals: Vec<Value> = serde_json::from_str(include_str!(
        "../tests/fixtures/olmo_setup_generated_effects_v1.json"
    ))
    .unwrap();
    for (i, role) in ["assets", "scratch", "publication"].iter().enumerate() {
        let step = core::STAGES[i];
        let selection_sha = db.olmo_setup_selection(step).unwrap()["selection_sha256"].clone();
        let get = cmd(
            &db,
            &format!("generate-{role}"),
            core::CONSUME,
            json!({"step":step,"selection_sha256":selection_sha}),
            &[core::KEY, "lab:control"],
        );
        db.commit_olmo_setup(&get).unwrap();
        let mut o = originals[i]["result"].clone();
        if *role != "assets" {
            let volume = &fixture["selection"]["markers"][role]["volume_id"];
            for key in ["create", "lookup"] {
                o["evidence"][key]["volume_id"] = volume.clone();
            }
            o["evidence"]["volume_id"] = volume.clone();
        }
        o["selection_sha256"] = selection_sha;
        let obs = cmd(
            &db,
            &format!("generated-{role}"),
            core::OBSERVE,
            json!({"step":step,"consumption_command_id":get.command_id,"original":o}),
            &[core::KEY],
        );
        db.supervised_olmo_setup(&obs).unwrap();
    }
    let release = marker::Release {
        schema: "olmo-corrected-setup-release/1".into(),
        generation: generation.into(),
        sender_sha256: "d".repeat(64),
        budget_approval_sha256: sha,
        selection_sha256: fixture["selection_sha256"].as_str().unwrap().into(),
        selection: serde_json::from_value(fixture["selection"].clone()).unwrap(),
        valid_from_unix_seconds: allocation.payload["valid_from_unix_seconds"]
            .as_u64()
            .unwrap(),
        valid_until_unix_seconds: allocation.payload["valid_until_unix_seconds"]
            .as_u64()
            .unwrap(),
        reservation_per_role_nano_usd: 10,
        cpu: cpu_release(&fixture),
    };
    release.validate().unwrap();
    (db, release, fixture)
}

#[test]
fn volume_marker_ports_reject_unenrolled_changed_paused_or_over_budget_claims() {
    let dir = tempfile::tempdir().unwrap();
    let (mut db, r, f) = setup(&dir.path().join("marker.db"), 11_010_000_011);
    let before = db.info().unwrap();
    let first = start(&db, &r, "scratch", &f);
    assert!(db
        .supervised_olmo_corrected_setup(&first, Some(&r))
        .is_err());
    assert!(db.execute(&first).is_err());
    assert!(db.supervised_olmo_setup(&first).is_err());
    assert!(db.commit_corrected_setup(&first, None).is_err());
    let mut wrong = r.clone();
    wrong.sender_sha256 = "e".repeat(64);
    assert!(db.commit_corrected_setup(&first, Some(&wrong)).is_err());
    let mut changed = first.clone();
    changed.payload["request_sha256"] = f["requests"]["publication"].clone();
    assert!(db.commit_corrected_setup(&changed, Some(&r)).is_err());
    let mut swapped = r.clone();
    swapped
        .selection
        .markers
        .get_mut("scratch")
        .unwrap()
        .volume_id = r.selection.markers["publication"].volume_id.clone();
    swapped.selection_sha256 = lab_core::reserved_paid::digest(&swapped.selection).unwrap();
    assert!(swapped.validate().is_err());
    assert_eq!(db.info().unwrap(), before);
    db.execute(&cmd(
        &db,
        "pause-claims",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    ))
    .unwrap();
    let paused = start(&db, &r, "scratch", &f);
    assert!(db.commit_corrected_setup(&paused, Some(&r)).is_err());
    db.execute(&cmd(
        &db,
        "resume-claims",
        "lab.pause",
        json!({"paused":false}),
        &["lab:control"],
    ))
    .unwrap();
    let c = start(&db, &r, "scratch", &f);
    db.commit_corrected_setup(&c, Some(&r)).unwrap();
    let sibling = start(&db, &r, "publication", &f);
    assert!(db.commit_corrected_setup(&sibling, Some(&r)).is_err());
    assert_eq!(reserve(&db), 11_010_000_010);
}

#[test]
fn volume_marker_two_distinct_reservations_once_then_paused_readback_preserves_original_holds() {
    let dir = tempfile::tempdir().unwrap();
    let (mut db, r, f) = setup(&dir.path().join("marker.db"), 30_000_000_000);
    let before = core::current(&SqlReader(&db.connection)).unwrap().unwrap();
    let before_funds = reserve(&db);
    let c = start(&db, &r, "scratch", &f);
    let first = db.commit_corrected_setup(&c, Some(&r)).unwrap();
    let tip = db.info().unwrap();
    assert_eq!(
        first.fresh_handoff.unwrap(),
        json!({"schema":"olmo-volume-marker-handoff/1","role":"scratch",
        "selection_sha256":f["selection_sha256"],"request_sha256":f["requests"]["scratch"],"volume_id":r.selection.markers["scratch"].volume_id,
        "consumption_command_id":c.command_id,"consumption_sequence":first.receipt.sequence,"consumption_head":first.receipt.head,
        "maximum_file_creations":1,"valid_until_unix_seconds":r.valid_until_unix_seconds})
    );
    assert!(db
        .commit_corrected_setup(&c, None)
        .unwrap()
        .fresh_handoff
        .is_none());
    assert_eq!(db.info().unwrap(), tip);
    let mut conflict = c.clone();
    conflict.payload["role"] = json!("publication");
    assert!(db.commit_corrected_setup(&conflict, Some(&r)).is_err());
    let premature = start(&db, &r, "publication", &f);
    assert!(db.commit_corrected_setup(&premature, Some(&r)).is_err());
    let receipt = observed(&db, "scratch", &first.receipt, &f["partial"], "observed");
    let mut crossed = receipt.clone();
    crossed.payload["original"]["roles"]["scratch"]["foreign"] =
        f["both"]["roles"]["publication"]["own"].clone();
    assert!(db.commit_corrected_setup(&crossed, None).is_err());
    let mut wrong = receipt.clone();
    wrong.payload["consumption_request_sha256"] = json!("d".repeat(64));
    assert!(db.commit_corrected_setup(&wrong, None).is_err());
    db.commit_corrected_setup(&receipt, None).unwrap();
    let publication = start(&db, &r, "publication", &f);
    let second = db.commit_corrected_setup(&publication, Some(&r)).unwrap();
    assert_eq!(
        second.fresh_handoff.unwrap()["request_sha256"],
        f["requests"]["publication"]
    );
    db.execute(&cmd(
        &db,
        "pause-marker-completion",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    ))
    .unwrap();
    db.commit_corrected_setup(
        &observed(&db, "publication", &second.receipt, &f["both"], "observed"),
        None,
    )
    .unwrap();
    let after = core::current(&SqlReader(&db.connection)).unwrap().unwrap();
    assert_eq!(
        json!([
            after.storage,
            after.prepare,
            after.verify,
            after.actions,
            after.root_recovery,
            after.mount_layout
        ]),
        json!([
            before.storage,
            before.prepare,
            before.verify,
            before.actions,
            before.root_recovery,
            before.mount_layout
        ])
    );
    assert_eq!(reserve(&db), before_funds + 20);
    for a in after.volume_markers.unwrap().actions.values() {
        assert!(a.verified_observation_sha256.is_some());
        assert_eq!(a.ledger.status(), lab_accounting::Status::Completed);
        assert!(!a.ledger.attempts()[0].settled());
    }
    verify_connection(
        &db.connection,
        &db.artifacts,
        &db.private_artifacts,
        &db.private_archives,
    )
    .unwrap();
}

fn marked(db: &mut Store, r: &marker::Release, f: &Value) {
    for (role, report) in [("scratch", "partial"), ("publication", "both")] {
        let c = start(db, r, role, f);
        let a = db.commit_corrected_setup(&c, Some(r)).unwrap().receipt;
        db.commit_corrected_setup(&observed(db, role, &a, &f[report], "observed"), None)
            .unwrap();
    }
}
fn cpu_result(db: &Store, role: &str, rc: &Receipt, mut original: Value) -> Envelope {
    original["consumption_head"] = json!(rc.head);
    cmd(
        db,
        &format!("olmo-verified-workspace-{role}-observed-01"),
        marker::CPU_OBSERVE,
        json!({"role":role,"consumption_command_id":rc.command_id,"consumption_request_sha256":rc.request_hash,"original":original}),
        &[core::KEY],
    )
}

#[test]
fn volume_marker_joint_sdk_pair_and_two_independent_cpu_jobs_count_only_verified_results() {
    let dir = tempfile::tempdir().unwrap();
    let (mut db, r, f) = setup(&dir.path().join("joint.db"), 30_000_000_000);
    let existing = reserve(&db);
    let budget = |n: i64| existing + 20 + i128::from(n * core::CPU_EACH);
    let premature = start(&db, &r, "prepare", &f);
    assert!(db.commit_corrected_setup(&premature, Some(&r)).is_err());
    marked(&mut db, &r, &f);
    let cpu = frames();
    for (i, role) in ["prepare", "verify"].into_iter().enumerate() {
        assert_eq!(cpu[role]["input_sha256"], r.cpu.input_sha256);
        let c = start(&db, &r, role, &f);
        marker::validate_command(&c, &r).unwrap();
        assert!(db.supervised_olmo_setup(&c).is_err());
        let response = db.commit_corrected_setup(&c, Some(&r)).unwrap();
        let rc = response.receipt;
        assert_eq!(
            response.fresh_handoff.unwrap(),
            json!({"schema":"olmo-verified-workspace-handoff/1",
            "role":role,"generation":r.generation,"consumption_command_id":rc.command_id,"consumption_sequence":rc.sequence,
            "consumption_head":rc.head,"request_sha256":r.cpu_request(role).unwrap().request_sha256,
            "guest_sha256":r.cpu_request(role).unwrap().guest_sha256,"input_sha256":r.cpu.input_sha256,"reservation_nano_usd":core::CPU_EACH,
            "maximum_provider_starts":1,"valid_until_unix_seconds":r.valid_until_unix_seconds})
        );
        assert!(db
            .commit_corrected_setup(&c, None)
            .unwrap()
            .fresh_handoff
            .is_none());
        assert_eq!(reserve(&db), budget(i as i64 + 1));
        if role == "prepare" {
            let early = start(&db, &r, "verify", &f);
            assert!(db.commit_corrected_setup(&early, Some(&r)).is_err());
        }
        let paused = cmd(
            &db,
            &format!("{role}-pause"),
            "lab.pause",
            json!({"paused":true}),
            &["lab:control"],
        );
        db.execute(&paused).unwrap();
        let o = cpu_result(&db, role, &rc, cpu[role].clone());
        marker::validate_command(&o, &r).unwrap();
        for key in [
            "consumption_head",
            "guest_sha256",
            "input_sha256",
            "stdout_sha256",
            "sandbox_id",
            "task_id",
            "request_sha256",
        ] {
            let mut bad = o.clone();
            bad.payload["original"][key] = json!("c".repeat(64));
            assert!(db.commit_corrected_setup(&bad, None).is_err(), "{key}");
        }
        let mut bad = o.clone();
        bad.payload["original"]["report"]["asset"]["remaining_assets_verified"] = json!(true);
        assert!(db.commit_corrected_setup(&bad, None).is_err());
        let observed = db.commit_corrected_setup(&o, None).unwrap();
        assert_eq!(observed.receipt.outcome["state"], "observed");
        assert_eq!(reserve(&db), budget(i as i64 + 1));
        let tip = db.info().unwrap();
        let status = db.olmo_corrected_storage_progress().unwrap();
        assert_eq!(status["actions"][i + 2]["state"], "observed");
        let raw = status.to_string();
        assert!(
            !raw.contains(&r.selection.markers["scratch"].challenge)
                && !raw.contains("request_hex")
                && !raw.contains("response_hex")
        );
        assert_eq!(db.info().unwrap(), tip);
        let setup = db.olmo_setup_progress().unwrap();
        assert_eq!(
            setup["setup"]["steps"][i + 4]["verified_via"],
            "corrected_workspace"
        );
        assert_eq!(setup["setup"]["steps"][i + 4]["original"], "not_started");
        db.execute(&cmd(
            &db,
            &format!("{role}-close"),
            "lab.pause",
            json!({"paused":false}),
            &["lab:control"],
        ))
        .unwrap();
    }
    verify_connection(
        &db.connection,
        &db.artifacts,
        &db.private_artifacts,
        &db.private_archives,
    )
    .unwrap();
}

#[test]
fn volume_marker_uncertain_or_incomplete_stops_new_admissions_while_existing_observations_can_arrive(
) {
    let dir = tempfile::tempdir().unwrap();
    let (mut db, r, f) = setup(&dir.path().join("uncertain.db"), 30_000_000_000);
    let c = start(&db, &r, "scratch", &f);
    let a = db.commit_corrected_setup(&c, Some(&r)).unwrap().receipt;
    db.execute(&cmd(
        &db,
        "pause-before-note",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    ))
    .unwrap();
    let note = cmd(
        &db,
        "olmo-volume-marker-scratch-uncertain-01",
        marker::NOTE,
        json!({"role":"scratch","consumption_command_id":c.command_id,"consumption_request_sha256":a.request_hash,
              "reason":"incomplete_observation"}),
        &[core::KEY],
    );
    marker::validate_command(&note, &r).unwrap();
    db.commit_corrected_setup(&note, None).unwrap();
    db.commit_corrected_setup(
        &observed(&db, "scratch", &a, &f["partial"], "observed"),
        None,
    )
    .unwrap();
    db.execute(&cmd(
        &db,
        "resume-after-note",
        "lab.pause",
        json!({"paused":false}),
        &["lab:control"],
    ))
    .unwrap();
    assert!(db
        .commit_corrected_setup(&start(&db, &r, "publication", &f), Some(&r))
        .is_err());
    assert!(db
        .commit_corrected_setup(&c, None)
        .unwrap()
        .fresh_handoff
        .is_none());
    assert_eq!(
        db.olmo_corrected_storage_progress().unwrap()["actions"][0]["uncertainty_recorded"],
        true
    );
}

#[test]
fn volume_marker_failed_prepare_keeps_both_original_and_new_holds_and_never_enables_verify() {
    let dir = tempfile::tempdir().unwrap();
    let (mut db, r, f) = setup(&dir.path().join("failed.db"), 30_000_000_000);
    marked(&mut db, &r, &f);
    let before = core::current(&SqlReader(&db.connection)).unwrap().unwrap();
    let c = start(&db, &r, "prepare", &f);
    let receipt = db.commit_corrected_setup(&c, Some(&r)).unwrap().receipt;
    let reserved = reserve(&db);
    db.execute(&cmd(
        &db,
        "pause-failed",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    ))
    .unwrap();
    let note = cmd(
        &db,
        "olmo-verified-workspace-prepare-uncertain-01",
        marker::NOTE,
        json!({"role":"prepare","consumption_command_id":receipt.command_id,"consumption_request_sha256":receipt.request_hash,"reason":"incomplete_observation"}),
        &[core::KEY],
    );
    db.commit_corrected_setup(&note, None).unwrap();
    let o = cpu_result(
        &db,
        "prepare",
        &receipt,
        frames()["prepare_failure"].clone(),
    );
    let result = db.commit_corrected_setup(&o, None).unwrap();
    assert_eq!(result.receipt.outcome["state"], "failed");
    assert_eq!(result.receipt.outcome["holds_released"], false);
    let progress = db.olmo_setup_progress().unwrap();
    assert!(progress["setup"]["steps"][4]["verified_via"].is_null());
    let after = core::current(&SqlReader(&db.connection)).unwrap().unwrap();
    assert_eq!(
        json!([
            before.prepare,
            before.verify,
            before.mount_layout,
            before.root_recovery
        ]),
        json!([
            after.prepare,
            after.verify,
            after.mount_layout,
            after.root_recovery
        ])
    );
    assert_eq!(reserve(&db), reserved);
    let status = db.olmo_corrected_storage_progress().unwrap();
    assert_eq!(status["actions"][2]["state"], "failed");
    assert_eq!(
        status["actions"][2]["failure_diagnostic"],
        json!({"condition":"alias_target","errno":null,"phase":"asset_preflight","role":"prepare","schema":"olmo-verified-workspace-failure/2","steps":["asset_check"],"storage_role":"assets"})
    );
    assert_eq!(status["actions"][3]["state"], "not_started");
    assert!(db
        .commit_corrected_setup(&c, None)
        .unwrap()
        .fresh_handoff
        .is_none());
    db.execute(&cmd(
        &db,
        "open-post-failure",
        "lab.pause",
        json!({"paused":false}),
        &["lab:control"],
    ))
    .unwrap();
    assert!(db
        .commit_corrected_setup(&start(&db, &r, "verify", &f), Some(&r))
        .is_err());
    verify_connection(
        &db.connection,
        &db.artifacts,
        &db.private_artifacts,
        &db.private_archives,
    )
    .unwrap();
}
