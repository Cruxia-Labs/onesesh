use super::{collect, fixture, issue};
use crate::olmo_setup::tests::{allocate, cmd, funded, reserve};
use crate::olmo_storage_readiness::{self as readiness, Basis};
use crate::{json, params, Store, Value};
use lab_core::olmo_setup as setup;

fn legacy_basis() -> Basis {
    Basis::Original {
        prepare_observation_id: "observe-prepare".into(),
        verify_observation_id: "observe-verify".into(),
    }
}

#[test]
fn original_jobs_reopen_at_the_current_head_with_their_distinct_receipts() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../tests/fixtures/olmo_setup_generated_effects_v1.json"
    ))
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::create(&dir.path().join("six.db"), "setup-test").unwrap();
    let budget = funded(&mut db, 30_000_000_000);
    let mut alloc = allocate(&db, &budget);
    for field in ["app_id", "image_id"] {
        alloc.payload[field] = cases[0]["context"][field].clone();
    }
    db.commit_olmo_setup(&alloc).unwrap();
    for (frame, step) in cases.iter().zip(setup::STAGES) {
        let id = format!("consume-{}", step.label());
        let selection = db.olmo_setup_selection(step).unwrap();
        let c = cmd(
            &db,
            &id,
            setup::CONSUME,
            json!({"step":step,"selection_sha256":selection["selection_sha256"]}),
            &[setup::KEY, "lab:control"],
        );
        db.commit_olmo_setup(&c).unwrap();
        assert!(db
            .olmo_storage_readiness(&db.info().unwrap(), &legacy_basis())
            .is_err());
        let c = cmd(
            &db,
            &format!("observe-{}", step.label()),
            setup::OBSERVE,
            json!({"step":step,"consumption_command_id":id,"original":frame["result"]}),
            &[setup::KEY],
        );
        db.supervised_olmo_setup(&c).unwrap();
    }
    let old = db.info().unwrap();
    let c = cmd(
        &db,
        "pause-after-verified",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    db.execute(&c).unwrap();
    let tip = db.info().unwrap();
    let held = reserve(&db);
    let changes = db.connection.total_changes();
    assert!(db.olmo_storage_readiness(&old, &legacy_basis()).is_err());
    let ready = db.olmo_storage_readiness(&tip, &legacy_basis()).unwrap();
    assert_eq!(ready.reference.source, "original");
    assert_eq!(ready.reference.head, tip.head);
    assert_eq!(ready.reference.steps["verify"].observed_head, old.head);
    assert_ne!(
        ready.reference.steps["prepare"].task_id,
        ready.reference.steps["verify"].task_id
    );
    assert_ne!(
        ready.reference.steps["prepare"].sandbox_id,
        ready.reference.steps["verify"].sandbox_id
    );
    assert_eq!(
        ready.reference.steps["prepare"].original_sha256,
        lab_core::reserved_paid::digest(&cases[4]["result"]).unwrap()
    );
    assert_eq!(
        ready.volume_ids,
        cases[5]["context"]["volume_ids"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect()
    );
    let reversed = Basis::Original {
        prepare_observation_id: "observe-verify".into(),
        verify_observation_id: "observe-prepare".into(),
    };
    assert!(db.olmo_storage_readiness(&tip, &reversed).is_err());
    assert_eq!(db.connection.total_changes(), changes);
    assert_eq!(reserve(&db), held);
}

#[test]
fn forward_readiness_binds_a_complete_independent_pair_and_preserves_prior_failure() {
    let (_dir, mut db, r, frames) = fixture(30_000_000_000);
    // The generic accounting fixture uses a placeholder application. The SDK
    // frames independently encode this exact public deployment. Set up the test's
    // pre-cut materialization before adding any of the four new events.
    let set = |db: &Store, query: &str| db.connection.execute(query, [setup::KEY]).unwrap();
    set(&db,"UPDATE entities SET data_json=json_set(data_json,'$.allocation.app_id','ap-pcH2icmrbpDyehSFPv7l41','$.allocation.image_id','im-zeAJkAAdoEOMkx3M56Pc0j') WHERE key=?1");
    let basis = Basis::BoundWorkspace {
        release: Box::new(r.clone()),
    };
    let old = setup::current(&crate::SqlReader(&db.connection))
        .unwrap()
        .unwrap();
    let earlier = Basis::PublicWorkspace {
        release: Box::new(old.public_workspace.unwrap().release),
    };
    for role in ["prepare", "verify"] {
        let c = issue(&db, &r, role);
        let issued = db.supervised_olmo_bound_workspace(&c, &r).unwrap().receipt;
        assert!(readiness::resolve_generated(&db.connection, &db.info().unwrap(), &basis).is_err());
        let obs = collect(&db, &r, role, &issued, frames[role].clone());
        db.supervised_olmo_bound_workspace(&obs, &r).unwrap();
    }
    let tip = db.info().unwrap();
    let held = reserve(&db);
    let changes = db.connection.total_changes();
    let ready = readiness::resolve_generated(&db.connection, &tip, &basis).unwrap();
    assert_eq!(ready.reference.source, "bound_workspace");
    assert_eq!(
        ready.reference.release_sha256.as_ref(),
        Some(&r.sha256().unwrap())
    );
    assert_eq!(ready.reference.steps["verify"].observed_head, tip.head);
    assert_eq!(ready.reference.steps["prepare"].consume_sequence, 1423);
    assert_eq!(ready.reference.steps["verify"].observed_sequence, 1426);
    assert_ne!(
        ready.reference.steps["prepare"].task_id,
        ready.reference.steps["verify"].task_id
    );
    assert!(
        db.olmo_storage_readiness(&tip, &basis).is_err(),
        "generated profile must never work as production"
    );
    assert!(
        db.olmo_storage_readiness(&tip, &earlier).is_err(),
        "original failed preparation stays failed"
    );
    let mut other = r.clone();
    other.cpu.sender_sha256 = "9".repeat(64);
    assert!(readiness::resolve_generated(
        &db.connection,
        &tip,
        &Basis::BoundWorkspace {
            release: Box::new(other)
        }
    )
    .is_err());
    assert_eq!(reserve(&db), held);
    assert_eq!(db.connection.total_changes(), changes);

    let role = &ready.reference.steps["verify"];
    db.connection
        .execute_batch("DROP TRIGGER receipts_no_update")
        .unwrap();
    db.connection
        .execute(
            "UPDATE command_receipts SET outcome_json='{}' WHERE command_id=?1",
            params![role.observed_id],
        )
        .unwrap();
    assert!(
        readiness::resolve_generated(&db.connection, &tip, &basis).is_err(),
        "unaltered progress cannot replace an original receipt"
    );
}

#[test]
fn earlier_public_workspace_uses_its_own_release_and_receipts() {
    use crate::olmo_setup::public_workspace::tests as public_fixture;
    let (_dir, mut db, release, frames) = public_fixture::fixture(30_000_000_000);
    // As with the bound fixture, the earlier snapshot is synthetic. The actual
    // successor commands will persist these generated prerequisite facts.
    let mut state = setup::current(&crate::SqlReader(&db.connection))
        .unwrap()
        .unwrap();
    state.allocation.app_id = "ap-pcH2icmrbpDyehSFPv7l41".into();
    state.allocation.image_id = "im-zeAJkAAdoEOMkx3M56Pc0j".into();
    for step in setup::STAGES[..4].iter().copied() {
        let id = format!("generated-{}", step.label());
        state.actions.push(setup::Action {
            step,
            consumption_command_id: id.clone(),
            selection_sha256: sagrada_lab::sha256(format!("{id}-selection").as_bytes()),
            operator_result_sha256: Some(sagrada_lab::sha256(format!("{id}-observed").as_bytes())),
            unresolved_note: None,
            sandbox_id: None,
            task_id: None,
        });
    }
    db.connection
        .execute(
            "UPDATE entities SET data_json=?1 WHERE key=?2",
            params![serde_json::to_string(&state).unwrap(), setup::KEY],
        )
        .unwrap();
    let basis = Basis::PublicWorkspace {
        release: Box::new(release.clone()),
    };
    for role in ["prepare", "verify"] {
        let c = public_fixture::claim(&db, &release, role);
        let issued = db
            .supervised_olmo_public_workspace(&c, &release)
            .unwrap()
            .receipt;
        let observed = public_fixture::observe(&db, role, &issued, frames[role].clone());
        db.supervised_olmo_public_workspace(&observed, &release)
            .unwrap();
    }
    let tip = db.info().unwrap();
    let held = reserve(&db);
    let ready = db.olmo_storage_readiness(&tip, &basis).unwrap();
    assert_eq!(ready.reference.source, "public_workspace");
    assert_eq!(
        ready.reference.release_sha256.as_ref(),
        Some(&lab_core::reserved_paid::digest(&release).unwrap())
    );
    assert_eq!(
        ready.reference.steps["prepare"].consume_id,
        setup::public_workspace::id("prepare", "consume")
    );
    assert_eq!(
        ready.reference.steps["verify"].observed_id,
        setup::public_workspace::id("verify", "observed")
    );
    assert_eq!(reserve(&db), held);
    assert_eq!(db.info().unwrap(), tip);
    db.connection.execute("UPDATE entities SET data_json=json_set(data_json,'$.allocation.app_observation_id','another') WHERE key=?1",[setup::KEY]).unwrap();
    assert!(
        db.olmo_storage_readiness(&tip, &basis).is_err(),
        "entity must match its last canonical write"
    );
}

#[test]
fn fresh_gpu_roles_bind_the_same_cold_cut_after_ledger_advance_and_keep_all_holds() {
    use crate::olmo_setup::fresh_storage::require_deployment;
    use lab_core::olmo::{Campaign, Role};
    use lab_core::reserved_paid::digest;
    let (_dir, mut db, release, frames) = fixture(30_000_000_000);
    db.connection.execute("UPDATE entities SET data_json=json_set(data_json,'$.allocation.app_id','ap-pcH2icmrbpDyehSFPv7l41','$.allocation.image_id','im-zeAJkAAdoEOMkx3M56Pc0j') WHERE key=?1",[setup::KEY]).unwrap();
    for role in ["prepare", "verify"] {
        let c = issue(&db, &release, role);
        let issued = db
            .supervised_olmo_bound_workspace(&c, &release)
            .unwrap()
            .receipt;
        let o = collect(&db, &release, role, &issued, frames[role].clone());
        db.supervised_olmo_bound_workspace(&o, &release).unwrap();
    }
    let cut = db.info().unwrap();
    let at_cut =
        readiness::resolve_generated_bound_at(&db.connection, &cut, &release, &cut).unwrap();
    let pin = digest(&at_cut.reference).unwrap();
    for (id, paused) in [
        ("generated-next-administration", false),
        ("generated-pause", true),
    ] {
        let c = cmd(
            &db,
            id,
            "lab.pause",
            json!({"paused":paused}),
            &["lab:control"],
        );
        db.execute(&c).unwrap();
    }
    let later = db.info().unwrap();
    assert!(later.sequence > cut.sequence);
    let held = reserve(&db);
    let changes = db.connection.total_changes();
    let ready =
        readiness::resolve_generated_bound_at(&db.connection, &later, &release, &cut).unwrap();
    assert_eq!(ready, at_cut);
    assert!(
        readiness::resolve_bound_at(&db.connection, &later, &release, &cut).is_err(),
        "production refuses offline fixture"
    );
    assert!(
        readiness::resolve_generated_bound_at(&db.connection, &later, &release, &later).is_err(),
        "subsequent event cannot be used in place of cold verifier"
    );
    let mut wrong = cut.clone();
    wrong.head = later.head.clone();
    assert!(
        readiness::resolve_generated_bound_at(&db.connection, &later, &release, &wrong).is_err()
    );
    let mut wrong = cut.clone();
    wrong.generation = "different-generation".into();
    assert!(
        readiness::resolve_generated_bound_at(&db.connection, &later, &release, &wrong).is_err()
    );
    let data = setup::current(&crate::SqlReader(&db.connection))
        .unwrap()
        .unwrap();
    let workspace = "ac-Ms0oo79NYsKh81mO5cANks";
    let now = data.allocation.valid_from_unix_seconds + 1;
    let mut stages = serde_json::Map::new();
    let mut senders = std::collections::BTreeMap::new();
    for role in lab_core::olmo::ROLES {
        let dep = json!({"role":role,"workspace_id":workspace,"app_id":ready.app_id,"image_id":ready.image_id,
            "volumes":ready.volume_ids,"image_manifest_sha256":lab_core::olmo::WORKER_IMAGE});
        let raw = lab_core::canonical_record_bytes(&json!({"deployment":dep})).unwrap();
        stages.insert(role.label().into(),json!({"sender_release_sha256":sagrada_lab::sha256(&raw),
            "deployment_sha256":digest(&dep).unwrap(),"timeout_seconds":60,"maximum_billable_seconds":120,
            "reservation_nano_usd":10000}));
        senders.insert(role, raw);
    }
    let mut wire = json!({"schema":"olmo-three-update-campaign/2","workspace_readiness_sha256":pin,
        "plan_sha256":lab_core::olmo::PLAN,"workspace_id":workspace,"asset_volume_id":ready.volume_ids["assets"],
        "scratch_volume_id":ready.volume_ids["scratch"],"publication_volume_id":ready.volume_ids["publication"],
        "worker_release_sha256":lab_core::olmo::WORKER,"worker_image_manifest_sha256":lab_core::olmo::WORKER_IMAGE,
        "rate_evidence_sha256":"0".repeat(64),"stages":stages});
    let campaign: Campaign = serde_json::from_value(wire.clone()).unwrap();
    campaign.validate().unwrap();
    for role in lab_core::olmo::ROLES {
        let check = |raw: &[u8], held_at: u64, candidate: Option<(&str, readiness::Readiness)>| {
            require_deployment(
                &data,
                &later.generation,
                &campaign,
                role,
                raw,
                held_at,
                candidate,
            )
        };
        let raw = &senders[&role];
        check(raw, now, Some((&pin, ready.clone()))).unwrap();
        assert!(check(raw, now, None).is_err());
        assert!(check(raw, now, Some((&"b".repeat(64), ready.clone()))).is_err());
        let wrong = if role == Role::Parent {
            Role::Inspector
        } else {
            Role::Parent
        };
        assert!(
            check(&senders[&wrong], now, Some((&pin, ready.clone()))).is_err(),
            "another stage's archived sender"
        );
        let expires = data.allocation.valid_from_unix_seconds + setup::RETENTION_SECONDS;
        assert!(check(raw, expires, Some((&pin, ready.clone()))).is_err());
    }
    let mut wrong = campaign.clone();
    wrong.publication_volume_id = wrong.scratch_volume_id.clone();
    assert!(require_deployment(
        &data,
        &cut.generation,
        &wrong,
        Role::Writer,
        &senders[&Role::Writer],
        now,
        Some((&pin, ready.clone()))
    )
    .is_err());
    let mut wrong = campaign.clone();
    wrong.workspace_readiness_sha256 = Some("a".repeat(64));
    assert!(require_deployment(
        &data,
        &cut.generation,
        &wrong,
        Role::Writer,
        &senders[&Role::Writer],
        now,
        Some((&pin, ready.clone()))
    )
    .is_err());
    wire["schema"] = json!("olmo-three-update-campaign/1");
    wire.as_object_mut()
        .unwrap()
        .remove("workspace_readiness_sha256");
    let legacy: Campaign = serde_json::from_value(wire).unwrap();
    assert!(
        require_deployment(
            &data,
            &cut.generation,
            &legacy,
            Role::Writer,
            &senders[&Role::Writer],
            now,
            None
        )
        .is_err(),
        "failed legacy prepare remains ineligible under v1"
    );
    assert!(
        require_deployment(
            &data,
            &cut.generation,
            &legacy,
            Role::Writer,
            &senders[&Role::Writer],
            now,
            Some((&pin, ready))
        )
        .is_err(),
        "v1 cannot borrow v2 storage proof"
    );
    assert_eq!(db.connection.total_changes(), changes);
    assert_eq!(reserve(&db), held);
    assert_eq!(db.info().unwrap(), later);
}
