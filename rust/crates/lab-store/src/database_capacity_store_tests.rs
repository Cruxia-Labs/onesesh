use super::*;

fn command(id: &str, kind: &str, payload: Value) -> Envelope {
    let preconditions = match kind {
        "lab.pause" => BTreeMap::from([("lab:control".into(), 0)]),
        "session.create" => BTreeMap::from([(format!("session:{}", payload["session_id"].as_str().unwrap()), 0)]),
        _ => BTreeMap::new(),
    };
    Envelope { schema_version: 2, command_id: id.into(), expected_head: None,
        preconditions, command_type: kind.into(), payload }
}

fn guarded() -> (tempfile::TempDir, PathBuf, Store) {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("lab.db");
    let mut store = Store::create(&path, "capacity-store-test").unwrap();
    store.execute(&command("pause", "lab.pause", json!({"paused":true}))).unwrap();
    let before = store.info().unwrap();
    let pages = u64::try_from(store.connection.query_row("PRAGMA page_count", [],
        |r| r.get::<_, i64>(0)).unwrap()).unwrap();
    let page_size = u64::try_from(store.connection.query_row("PRAGMA page_size", [],
        |r| r.get::<_, i64>(0)).unwrap()).unwrap();
    let profile = database_capacity::Profile {
        schema_version: 1, profile: database_capacity::PROFILE.into(),
        authority_generation: before.generation.clone(), expected_head: before.head.clone(),
        page_size, ordinary_max_pages: pages + 16, hard_max_pages: pages + 256,
    };
    store.install_database_capacity(&profile).unwrap();
    assert_eq!(store.info().unwrap(), before);
    (temporary, path, store)
}

#[test]
fn guarded_commands_reopen_and_retained_duplicates_do_not_checkpoint() {
    let (_temporary, path, mut store) = guarded();
    let c = command("session", "session.create", json!({"session_id":"s"}));
    let receipt = store.execute(&c).unwrap();
    let before = store.database_capacity_status().unwrap().unwrap();
    assert!(before.wal_bytes > 0);
    let wal = fs::read(format!("{}-wal", path.display())).unwrap();
    assert_eq!(store.execute(&c).unwrap(), receipt);
    assert_eq!(store.database_capacity_status().unwrap().unwrap().wal_bytes, before.wal_bytes);
    assert_eq!(fs::read(format!("{}-wal", path.display())).unwrap(), wal);
    let mut changed = c.clone();
    changed.payload = json!({"session_id":"other"});
    assert!(store.execute(&changed).is_err());
    assert_eq!(fs::read(format!("{}-wal", path.display())).unwrap(), wal);
    drop(store);
    let mut reopened = Store::open(&path, "capacity-store-test").unwrap();
    assert_eq!(reopened.execute(&c).unwrap(), receipt);
    assert!(reopened.database_capacity_status().unwrap().is_some());
    reopened.verify().unwrap();
}

#[test]
fn untyped_command_cannot_select_protected_database_pages() {
    for kind in ["attempt.collect_local", "attempt.collect_provider", "observation.cost",
        "execution.settle_local", "provider.billing_accept", "execution.settle_provider"] {
        let c = command("forged", kind, json!({}));
        assert_eq!(database_capacity_access(&c, None, None, None), database_capacity::Access::Ordinary);
    }
    let c = command("wrong", "attempt.consume_start", json!({}));
    assert_eq!(database_capacity_access(&c, Some(&lab_core::execution::Evidence::StateOnly), None, None),
        database_capacity::Access::Ordinary);
}

#[test]
fn ordinary_capacity_refusal_preserves_authoritative_head_and_receipt() {
    let (_temporary, path, mut store) = guarded();
    // Grow through real normal commands, not a test-only SQL mutation. Once the
    // ordinary ceiling is reached the next command must leave no accepted row.
    let mut refused = false;
    for n in 0..500 {
        let c = command(&format!("session-{n}"), "session.create",
            json!({"session_id":format!("s-{n}")}));
        let before = store.info().unwrap();
        match store.execute(&c) {
            Ok(_) => (),
            Err(_) => {
                assert_eq!(store.info().unwrap(), before);
                assert!(store.receipt(&c.command_id).unwrap().is_none());
                assert!(store.entity(&format!("session:s-{n}")).unwrap().is_none());
                let status = store.database_capacity_status().unwrap().unwrap();
                assert!(status.page_count <= status.ordinary_max_pages);
                assert_eq!(status.wal_bytes, 0);
                refused = true;
                break;
            }
        }
    }
    assert!(refused, "fixture must actually reach the page ceiling");
    store.verify().unwrap();
    drop(store);
    Store::open(&path, "capacity-store-test").unwrap().verify().unwrap();
}

fn pause_command(store: &Store, id: &str, paused: bool) -> Envelope {
    let mut c = command(id, "lab.pause", json!({"paused":paused}));
    c.preconditions.insert("lab:control".into(), store.entity("lab:control").unwrap().map_or(0, |e| e.version));
    c
}

// Disposable pressure injection, not an operational authorization example.
// Temporarily retain the actual Guard outside Store so genuine session commands
// use the same production reducer/commit/projection/receipt implementation under
// its hard pager limit. Restore it before testing any owner-control admission.
fn inject_replayable_pressure_beyond_ordinary(store: &mut Store) {
    let guard = store.database_capacity.take().unwrap();
    let mut exceeded = false;
    for n in 0..500 {
        guard.prepare_write(&store.connection, database_capacity::Access::Protected).unwrap();
        store.execute(&command(&format!("protected-pressure-{n}"), "session.create",
            json!({"session_id":format!("pressure-{n}")}))).unwrap();
        let status = guard.status(&store.connection).unwrap();
        assert!(status.page_count <= status.hard_max_pages);
        if status.page_count > status.ordinary_max_pages { exceeded = true; break; }
    }
    store.database_capacity = Some(guard);
    assert!(exceeded, "pressure fixture must exceed the ordinary ceiling");
}

#[test]
fn restrictive_pause_has_one_protected_transition_after_ordinary_exhaustion() {
    let (_temporary, path, mut store) = guarded();
    let resume = pause_command(&store, "initial-resume", false);
    store.execute(&resume).unwrap();
    inject_replayable_pressure_beyond_ordinary(&mut store);
    let pressure = store.database_capacity_status().unwrap().unwrap();
    assert!(pressure.page_count > pressure.ordinary_max_pages);
    let before = store.info().unwrap();
    let held_session = store.entity("session:pressure-0").unwrap();
    let before_wal = fs::read(format!("{}-wal", path.display())).unwrap();
    let mut stale = pause_command(&store, "stale-pause", true);
    *stale.preconditions.get_mut("lab:control").unwrap() -= 1;
    assert!(!restrictive_pause_database_capacity(&stale, &SqlReader(&store.connection)).unwrap());
    assert!(store.execute(&stale).is_err());
    let mut enlarged = pause_command(&store, "extra-cas-pause", true);
    enlarged.preconditions.insert("session:pressure-0".into(), 1);
    assert!(!restrictive_pause_database_capacity(&enlarged, &SqlReader(&store.connection)).unwrap());
    assert!(store.execute(&enlarged).is_err());
    let resume = pause_command(&store, "exhausted-resume", false);
    assert!(!restrictive_pause_database_capacity(&resume, &SqlReader(&store.connection)).unwrap());
    assert!(store.execute(&resume).is_err());
    assert_eq!(store.info().unwrap(), before);
    assert_eq!(fs::read(format!("{}-wal", path.display())).unwrap(), before_wal);
    for id in ["stale-pause", "extra-cas-pause", "exhausted-resume"] {
        assert!(store.receipt(id).unwrap().is_none());
    }

    let mut pause = pause_command(&store, "restrictive-pause", true);
    pause.expected_head = Some(before.head);
    assert!(restrictive_pause_database_capacity(&pause, &SqlReader(&store.connection)).unwrap());
    let receipt = store.execute(&pause).unwrap();
    assert_eq!(store.entity("lab:control").unwrap().unwrap().data, json!({"paused":true}));
    assert_eq!(store.entity("session:pressure-0").unwrap(), held_session);
    let after = store.info().unwrap();
    let wal = fs::read(format!("{}-wal", path.display())).unwrap();
    assert!(!wal.is_empty());
    assert_eq!(store.execute(&pause).unwrap(), receipt);
    assert_eq!(store.info().unwrap(), after);
    assert_eq!(fs::read(format!("{}-wal", path.display())).unwrap(), wal);
    for (id, paused) in [("second-pause", true), ("new-resume", false)] {
        let c = pause_command(&store, id, paused);
        assert!(!restrictive_pause_database_capacity(&c, &SqlReader(&store.connection)).unwrap());
        assert!(store.execute(&c).is_err());
        assert!(store.receipt(id).unwrap().is_none());
        assert_eq!(store.info().unwrap(), after);
        assert_eq!(fs::read(format!("{}-wal", path.display())).unwrap(), wal);
    }
    store.verify().unwrap();
    drop(store);
    let mut reopened = Store::open(&path, "capacity-store-test").unwrap();
    assert_eq!(reopened.execute(&pause).unwrap(), receipt);
    reopened.verify().unwrap();
}

#[test]
fn protected_pause_selector_requires_existing_false_and_exact_shape() {
    let (_temporary, _path, mut store) = guarded();
    let already = pause_command(&store, "already-paused", true);
    assert!(!restrictive_pause_database_capacity(&already, &SqlReader(&store.connection)).unwrap());
    let resume = pause_command(&store, "resume-for-shape", false);
    store.execute(&resume).unwrap();
    let valid = pause_command(&store, "valid-shape", true);
    assert!(restrictive_pause_database_capacity(&valid, &SqlReader(&store.connection)).unwrap());
    for variant in ["extra-field", "missing-cas", "mode", "plan"] {
        let mut c = valid.clone();
        match variant {
            "extra-field" => c.payload["protected"] = json!(true),
            "missing-cas" => c.preconditions.clear(),
            "mode" => c.command_type = "investigation.mode".into(),
            "plan" => c.command_type = "investigation.accept_plan".into(),
            _ => unreachable!(),
        }
        assert!(!restrictive_pause_database_capacity(&c, &SqlReader(&store.connection)).unwrap());
    }
    let empty = tempfile::tempdir().unwrap();
    let absent = Store::create(&empty.path().join("empty.db"), "no-control").unwrap();
    assert!(!restrictive_pause_database_capacity(&command("initial-pause", "lab.pause", json!({"paused":true})),
        &SqlReader(&absent.connection)).unwrap());
}
