//! Uses a disposable SQL checkpoint. It retains eight scoped control rows
//! and three predecessor receipt anchors, not the original 1,400-event history.
use super::*;
use lab_core::olmo_setup::root_recovery as root;

fn checkpoint(path: &std::path::Path, rows: &[u8]) -> Store {
    let mut s = Store::create(path, "rust-paused-authority-2881").unwrap();
    let tx = s.connection.transaction().unwrap();
    for (seq, id, head) in [
        (
            1398,
            root::OLD_PREPARE,
            "5338ab831e2f743814c1df3daef0e80b779d9d7312ffa61223d5d9f360cfd69b",
        ),
        (
            1399,
            "olmo-setup-prepare-uncertain",
            "e7134f1831d5cfbfd64724a4f80bee0ae0283a14f31bc3eae46636dd08f3046d",
        ),
        (
            1400,
            "olmo-setup-after-seed-recovery-close-01",
            root::CLOSED,
        ),
    ] {
        tx.execute("INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head) VALUES(?1,?2,'fixture','prior','{}',?3)",params![seq,id,head]).unwrap();
        tx.execute("INSERT INTO command_receipts(command_id,request_hash,sequence,head,outcome_json) VALUES(?1,'fixture',?2,?3,'{}')",params![id,seq,head]).unwrap();
    }
    let entities: std::collections::BTreeMap<String, Entity> =
        serde_json::from_slice(rows).unwrap();
    assert_eq!(entities.len(), 8);
    for (key, e) in entities {
        assert_eq!(key, e.key);
        tx.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,?3,?4,1400)",params![key,e.kind, i64::try_from(e.version).unwrap(),e.data.to_string()]).unwrap();
        crate::project(&tx, &e, 1400).unwrap();
    }
    tx.execute(
        "UPDATE store_meta SET sequence=1400,head=?1 WHERE singleton=1",
        [root::CLOSED],
    )
    .unwrap();
    tx.commit().unwrap();
    s
}

fn command(s: &Store, kind: &str, id: &str, body: Value) -> Envelope {
    let keys = if kind == "lab.pause" {
        vec!["lab:control"]
    } else {
        vec![core::KEY, "lab:control", "budget:legacy"]
    };
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        command_type: kind.into(),
        expected_head: Some(s.info().unwrap().head),
        preconditions: keys
            .iter()
            .map(|k| ((*k).into(), s.entity(k).unwrap().unwrap().version))
            .collect(),
        payload: body,
    }
}

fn reconnect(s: &mut Store, path: &std::path::Path) {
    // The scoped fixture has deliberately omitted pre-1400 events and private
    // image archives. Reopen the on-disk SQLite connection under its one held
    // writer lock; full production Store::open performs additional history verification.
    s.connection = Connection::open_with_flags(path, flags()).unwrap();
    configure(&s.connection).unwrap();
    crate::episode_progress::install_index(&s.connection).unwrap();
    s.root_prepare_opening().unwrap();
}

fn verify_suffix(store: &Store, rows: &[u8]) {
    let mut prior = MemoryState::default();
    prior.entities = serde_json::from_slice(rows).unwrap();
    let mut head = root::CLOSED.to_owned();
    let mut stmt = store
        .connection
        .prepare("SELECT event_json,head FROM events WHERE sequence>1400 ORDER BY sequence")
        .unwrap();
    for row in stmt
        .query_map([], |q| Ok((q.get::<_, String>(0)?, q.get::<_, String>(1)?)))
        .unwrap()
    {
        let (raw, next) = row.unwrap();
        let event: Event = serde_json::from_str(&raw).unwrap();
        assert_eq!(event.previous_head, head);
        assert_eq!(event_hash(raw.as_bytes()), next);
        let decision = if core::is_command(&event.command.command_type) {
            core::decide(&event.command, &prior)
        } else {
            lab_core::decide(&event.command, &prior)
        }
        .unwrap();
        assert_eq!(decision.writes, event.writes);
        assert_eq!(decision.outcome, event.outcome);
        for entity in decision.writes {
            prior.track_source(&entity, &event.command.command_type, &next);
            prior.entities.insert(entity.key.clone(), entity);
        }
        head = next;
    }
    assert_eq!(store.info().unwrap().head, head);
    for k in ["lab:control", core::KEY, "budget:legacy"] {
        assert_eq!(prior.entities.get(k), store.entity(k).unwrap().as_ref());
    }
}

#[test]
fn history_replay_retains_only_applicable_latest_source() {
    let mut m = MemoryState::default();
    let control = Entity {
        kind: "lab".into(),
        key: "lab:control".into(),
        version: 275,
        data: json!({"paused":false}),
    };
    let mut setup = control.clone();
    setup.kind = core::KIND.into();
    setup.key = core::KEY.into();
    m.track_source(&control, "lab.pause", "opening");
    m.track_source(&setup, root::CONSUME, "prepare");
    assert_eq!(
        m.entity_source_head("lab:control", "lab.pause")
            .unwrap()
            .as_deref(),
        Some("opening")
    );
    assert_eq!(
        m.entity_source_head(core::KEY, root::CONSUME)
            .unwrap()
            .as_deref(),
        Some("prepare")
    );
    m.track_source(&setup, root::OBSERVE, "verified");
    assert!(m
        .entity_source_head(core::KEY, root::CONSUME)
        .unwrap()
        .is_none());
    m.track_source(&setup, root::CONSUME, "verifier");
    assert_eq!(
        m.entity_source_head(core::KEY, root::CONSUME)
            .unwrap()
            .as_deref(),
        Some("verifier")
    );
    m.track_source(&control, "lab.pause", "closing");
    assert_eq!(
        m.entity_source_head("lab:control", "lab.pause")
            .unwrap()
            .as_deref(),
        Some("closing")
    );
}

#[test]
#[ignore = "requires the eight original scoped control rows in OLMO_ROOT_RECOVERY_TEST_ROWS"]
fn original_1400_to_independent_verify_and_interrupted_pause() {
    let bytes = std::fs::read(std::env::var_os("OLMO_ROOT_RECOVERY_TEST_ROWS").unwrap()).unwrap();
    assert_eq!(
        sagrada_lab::sha256(&bytes),
        "11c0c0c1b0ced363f419cc4d4f121a7f28d0195c7129a30e064480ca46aa544b"
    );
    for pause_after_prepare in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().canonicalize().unwrap().join("test.sqlite3");
        let mut s = checkpoint(&path, &bytes);
        let origin = s.entity(core::KEY).unwrap().unwrap().data;
        let before = s.entity("budget:legacy").unwrap().unwrap().data["totals"]
            ["reserved_nano_usd"]
            .as_str()
            .unwrap()
            .parse::<i128>()
            .unwrap();
        let prepare = s.olmo_setup_root_recovery_selection(Step::Prepare).unwrap();
        assert!(s.olmo_setup_root_recovery_selection(Step::Verify).is_err());
        let p = command(
            &s,
            root::CONSUME,
            "olmo-setup-root-prepare-01",
            json!({"step":"prepare","selection_sha256":prepare["selection_sha256"]}),
        );
        assert!(s.supervised_olmo_setup(&p).is_err());
        let open = command(&s, "lab.pause", root::OPEN, json!({"paused":false}));
        s.execute(&open).unwrap();
        for (step, id, fixture) in [
            (
                Step::Prepare,
                "prepare",
                include_str!(
                    "../../lab-core/tests/fixtures/olmo_root_recovery_prepare_sdk_v1.json"
                ),
            ),
            (
                Step::Verify,
                "verify",
                include_str!("../../lab-core/tests/fixtures/olmo_root_recovery_verify_sdk_v1.json"),
            ),
        ] {
            let sel = s.olmo_setup_root_recovery_selection(step).unwrap();
            let consume = command(
                &s,
                root::CONSUME,
                &format!("olmo-setup-root-{id}-01"),
                json!({"step":step,"selection_sha256":sel["selection_sha256"]}),
            );
            if step == Step::Verify && pause_after_prepare {
                assert_eq!(consume.preconditions["lab:control"], 276);
                assert!(s.supervised_olmo_setup(&consume).is_err());
                let reopened = command(
                    &s,
                    "lab.pause",
                    "fixture-later-open",
                    json!({"paused":false}),
                );
                s.execute(&reopened).unwrap();
                let after = command(
                    &s,
                    root::CONSUME,
                    &consume.command_id,
                    consume.payload.clone(),
                );
                assert!(s.supervised_olmo_setup(&after).is_err());
                break;
            }
            let admitted = s.supervised_olmo_setup(&consume).unwrap();
            let head = admitted.receipt.head.clone();
            assert_eq!(
                admitted.fresh_handoff.unwrap()["selection"],
                sel["selection"]
            );
            reconnect(&mut s, &path);
            let replay = s.supervised_olmo_setup(&consume).unwrap();
            assert_eq!(replay.receipt, admitted.receipt);
            assert!(replay.fresh_handoff.is_none());
            let mut other = consume.clone();
            other.payload["selection_sha256"] = json!("a".repeat(64));
            assert!(s.supervised_olmo_setup(&other).is_err());
            if step == Step::Prepare && pause_after_prepare {
                let close = command(
                    &s,
                    "lab.pause",
                    "olmo-setup-root-window-close-01",
                    json!({"paused":true}),
                );
                s.execute(&close).unwrap();
            }
            let mut original: Value = serde_json::from_str(fixture).unwrap();
            assert_eq!(original["selection_sha256"], sel["selection_sha256"]);
            original["consumption_head"] = json!(head);
            let obs = command(
                &s,
                root::OBSERVE,
                &format!("olmo-setup-root-{id}-observed-01"),
                json!({"step":step,"consumption_command_id":consume.command_id,"original":original}),
            );
            let mut wrong = obs.clone();
            wrong.payload["original"]["consumption_head"] = json!("f".repeat(64));
            assert!(s.supervised_olmo_setup(&wrong).is_err());
            let accepted = s.supervised_olmo_setup(&obs).unwrap();
            assert!(accepted.fresh_handoff.is_none());
            assert!(s
                .supervised_olmo_setup(&obs)
                .unwrap()
                .fresh_handoff
                .is_none());
        }
        verify_suffix(&s, &bytes);
        let d = core::current(&SqlReader(&s.connection)).unwrap().unwrap();
        assert_eq!(serde_json::to_value(&d.prepare).unwrap(), origin["prepare"]);
        assert_eq!(
            serde_json::to_value(&d.actions[4]).unwrap(),
            origin["actions"][4]
        );
        assert!(d.observed(&d.actions[4]));
        assert_eq!(d.actions.len(), if pause_after_prepare { 5 } else { 6 });
        if !pause_after_prepare {
            assert!(d.observed(&d.actions[5]));
            assert_ne!(
                d.root_recovery.as_ref().unwrap().prepare.task_id,
                d.actions[5].task_id
            );
        }
        let after = s.entity("budget:legacy").unwrap().unwrap().data["totals"]["reserved_nano_usd"]
            .as_str()
            .unwrap()
            .parse::<i128>()
            .unwrap();
        assert_eq!(after - before, i128::from(core::CPU_EACH));
    }
}
