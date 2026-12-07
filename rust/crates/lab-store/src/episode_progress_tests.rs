use super::*;
use lab_core::Envelope;
use std::collections::BTreeMap;

fn command(id: &str, kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}
fn fixture(path: &std::path::Path) -> Store {
    let mut store = Store::create(path, "episode-index-tests").unwrap();
    store
        .execute(&command(
            "session",
            "session.create",
            json!({"session_id":"s"}),
        ))
        .unwrap();
    for id in ["own", "foreign"] {
        store.execute(&command(id,"investigation.create",json!({"session_id":"s","investigation_id":id,"question":"Generated index fixture"}))).unwrap();
    }
    store
}
fn enqueue(store: &mut Store, id: &str, inv: &str) -> Envelope {
    let cmd = command(
        id,
        "queue.enqueue",
        json!({"item_id":id,"investigation_id":inv,"operation":"fixture","arguments":{},"after":[]}),
    );
    store.execute(&cmd).unwrap();
    cmd
}
fn bytes(path: &std::path::Path) -> Vec<Option<Vec<u8>>> {
    [
        path.to_path_buf(),
        std::path::PathBuf::from(format!("{}-wal", path.display())),
    ]
    .iter()
    .map(|p| std::fs::read(p).ok())
    .collect()
}

#[test]
fn episode_progress_reads_are_pure_and_restart_rebuilds_without_canonical_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lab.db");
    let mut store = fixture(&path);
    let cmd = enqueue(&mut store, "q", "own");
    let receipt = store.receipt("q").unwrap();
    let info = store.info().unwrap();
    let original = store.episode_return("s", "own").unwrap();
    let disk = bytes(&path);
    let changes: u64 = store
        .connection
        .query_row("SELECT total_changes()", [], |r| unsigned(r, 0))
        .unwrap();
    for _ in 0..3 {
        assert_eq!(store.episode_return("s", "own").unwrap(), original);
    }
    assert_eq!(bytes(&path), disk);
    assert_eq!(store.info().unwrap(), info);
    assert_eq!(store.receipt("q").unwrap(), receipt);
    assert_eq!(
        store
            .connection
            .query_row("SELECT total_changes()", [], |r| unsigned(r, 0))
            .unwrap(),
        changes
    );
    assert_eq!(store.execute(&cmd).unwrap(), receipt.unwrap());
    assert_eq!(store.episode_return("s", "own").unwrap(), original);
    store.verify().unwrap();
    drop(store);
    let main_before_open = std::fs::read(&path).unwrap();
    let store = Store::open(&path, "episode-index-tests").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), main_before_open);
    assert_eq!(store.info().unwrap(), info);
    assert_eq!(store.episode_return("s", "own").unwrap(), original);
    assert_eq!(
        store
            .connection
            .query_row("PRAGMA temp_store", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    // Capacity configuration uses the same pragma; it must not erase this index.
    store
        .connection
        .pragma_update(None, "temp_store", "MEMORY")
        .unwrap();
    assert_eq!(store.episode_return("s", "own").unwrap(), original);
    assert!(store.episode_progress("other", "own", None).is_err());
}

#[test]
fn episode_progress_index_changes_rollback_with_the_writer_and_corruption_never_repairs() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = fixture(&dir.path().join("lab.db"));
    enqueue(&mut store, "q", "own");
    let expected = store.episode_progress("s", "own", None).unwrap();
    {
        let transaction = store.connection.transaction().unwrap();
        let mut entity = read_entity(&transaction, "queue:q").unwrap().unwrap();
        entity.data["status"] = json!("returned");
        entity.version += 1;
        project_index(&transaction, &entity, 100).unwrap();
        advance_index(&transaction, &"f".repeat(64)).unwrap();
        // Dropped transaction must roll back TEMP changes along with main state.
    }
    assert_eq!(store.episode_progress("s", "own", None).unwrap(), expected);
    store.verify().unwrap();
    let disk = bytes(&dir.path().join("lab.db"));
    store
        .connection
        .execute(
            "UPDATE temp.episode_work_current SET version=99 WHERE key='queue:q'",
            [],
        )
        .unwrap();
    assert!(store.episode_progress("s", "own", None).is_err());
    assert!(verify_index(&store.connection).is_err());
    assert_eq!(bytes(&dir.path().join("lab.db")), disk);
    assert_eq!(
        store
            .connection
            .query_row(
                "SELECT version FROM temp.episode_work_current WHERE key='queue:q'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        99
    );
}

#[test]
fn episode_progress_scoped_index_does_not_visit_unrelated_history_and_has_explicit_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = fixture(&dir.path().join("lab.db"));
    for i in 0..150 {
        enqueue(&mut store, &format!("foreign-{i}"), "foreign");
    }
    enqueue(&mut store, "ours", "own");
    let sql = format!("EXPLAIN QUERY PLAN {PAGE_SQL}");
    let mut stmt = store.connection.prepare(&sql).unwrap();
    let plan = stmt
        .query_map(params!["queue", "own", -1, 0, "", 65], |r| {
            r.get::<_, String>(3)
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n");
    assert!(
        plan.contains("episode_work_scope") && plan.contains("kind=? AND investigation=?"),
        "{plan}"
    );
    assert!(
        !plan.contains("SCAN") && !plan.contains("TEMP B-TREE"),
        "{plan}"
    );
    drop(stmt);
    // The same scoped search is used for executions. Old settled foreign rows
    // remain outside its range, even when their bodies are unreadable. These
    // deliberately poisoned rows are test-only, not canonical history.
    for i in 0..150 {
        let key = format!("execution:foreign-{i}");
        store.connection.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,'execution',1,'not json',1)", [&key]).unwrap();
        store
            .connection
            .execute(
                "INSERT INTO temp.episode_work_current VALUES('execution',?1,'foreign',1,-1,1)",
                [&key],
            )
            .unwrap();
    }
    // Test-only poison in unrelated current data proves the scoped read never
    // deserializes that body. It is deliberately not a valid canonical store.
    store
        .connection
        .execute(
            "UPDATE entities SET data_json='not json' WHERE key='queue:foreign-0'",
            [],
        )
        .unwrap();
    let view = store.episode_progress("s", "own", None).unwrap();
    assert_eq!(
        view["queue"]["items"],
        json!([{"item_id":"ours","status":"queued"}])
    );
    assert!(!view.to_string().contains("foreign"));
    for i in 0..QUEUE_LIMIT {
        enqueue(&mut store, &format!("ours-{i}"), "own");
    }
    let view = store.episode_progress("s", "own", None).unwrap();
    assert_eq!(view["queue"]["coverage"], "partial");
    assert_eq!(
        view["queue"]["items"].as_array().unwrap().len(),
        QUEUE_LIMIT
    );
}

#[test]
fn episode_progress_cursor_cannot_cross_scope_or_head_and_missing_index_rows_fail_verification() {
    let dir = tempfile::tempdir().unwrap();
    let store = fixture(&dir.path().join("lab.db"));
    let info = store.info().unwrap();
    for (generation, head) in [
        (info.generation.clone(), "b".repeat(64)),
        ("other".into(), info.head.clone()),
    ] {
        assert!(matches!(
            store.episode_progress(
                "s",
                "own",
                Some(&Cursor {
                    generation,
                    head,
                    after_execution_id: "missing".into()
                })
            ),
            Err(LabError::Conflict(_))
        ));
    }
    assert!(matches!(
        store.episode_progress(
            "s",
            "own",
            Some(&Cursor {
                generation: info.generation,
                head: info.head,
                after_execution_id: "missing".into()
            })
        ),
        Err(LabError::Conflict(_))
    ));
    store
        .connection
        .execute(
            "INSERT INTO temp.episode_work_current VALUES('queue','queue:absent','own',0,-1,1)",
            [],
        )
        .unwrap();
    assert!(store.episode_progress("s", "own", None).is_err());
    assert!(verify_index(&store.connection).is_err());
}

#[test]
fn episode_progress_exact_execution_uses_primary_keys_and_matches_paged_projection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lab.db");
    let store = fixture(&path);
    let hash = "a".repeat(64);
    // A disposable projection fixture spanning two real pages. No worker/sender is installed.
    for index in 0..EXECUTION_LIMIT + 2 {
        let id = format!("run-{index:03}");
        let attempt = format!("attempt-{index:03}");
        let ledger = lab_accounting::new_first_execution(id.clone(), attempt.clone(), lab_accounting::Money::ZERO).unwrap();
        for (kind, key, data) in [
            ("execution", format!("execution:{id}"), json!({
                "execution_id":id, "investigation_id":"own", "scope_id":"scope", "scope_sha256":hash,
                "plan_sha256":hash, "budget_id":"budget", "specification_sha256":hash,
                "instrument_sha256":hash, "request_sha256":hash, "resource_class":"cpu",
                "reservation_nano_usd":0, "first_attempt_id":attempt, "current_attempt_id":attempt,
                "first_collection_id":null, "hard_conflict":false, "replication_of":null, "grant_bindings":[], "ledger":ledger
            })),
            ("attempt", format!("attempt:{attempt}"), json!({
                "attempt_id":attempt, "execution_id":id, "status":"queued", "worker_id":null,
                "consumption_command_id":null,"collection_id":null, "recovery_reason":null
            })),
        ] {
            store.connection.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,1,?3,1)",
                                     params![key, kind, data.to_string()]).unwrap();
            project_index(&store.connection, &Entity { key, kind:kind.into(), version:1, data }, 1).unwrap();
        }
    }
    let first = store.episode_progress("s","own",None).unwrap();
    let cursor: Cursor = serde_json::from_value(first["executions"]["next_cursor"].clone()).unwrap();
    let second = store.episode_progress("s","own",Some(&cursor)).unwrap();
    let expected = &second["executions"]["items"][1];
    let id = expected["execution_id"].as_str().unwrap();
    let key = format!("execution:{id}");
    // The target is on page two; innocent reads must still work with unreadable data on page one.
    store.connection.execute("UPDATE entities SET data_json='not JSON' WHERE key='execution:run-000'", []).unwrap();
    let plan = store.connection.prepare(&format!("EXPLAIN QUERY PLAN {EXACT_SQL}")).unwrap()
        .query_map(params![&key,"own"], |row| row.get::<_,String>(3)).unwrap()
        .collect::<Result<Vec<_>,_>>().unwrap().join("\n");
    assert!(plan.contains("SEARCH w") && plan.contains("SEARCH e") && plan.matches("(key=?)").count() == 2
            && !plan.contains("SCAN"), "{plan}");
    let tip = store.info().unwrap();
    let disk = bytes(&path);
    let actual = store.episode_execution_progress("s","own",id).unwrap();
    assert_eq!(actual["execution"], *expected);
    assert_eq!(actual["schema"], "episode-execution-progress/1");
    assert_eq!(actual["read_only"], true);
    assert_eq!(actual["generation"], tip.generation);
    assert_eq!(actual["head"], tip.head);
    for (session, inv, execution) in [("other","own",id), ("s","foreign",id), ("s","missing",id), ("s","own","unknown")] {
        assert!(matches!(store.episode_execution_progress(session,inv,execution),Err(LabError::NotFound(_))));
    }
    assert_eq!(store.info().unwrap(), tip);
    assert_eq!(bytes(&path), disk);
    // A real entity without its visible work index row cannot be surfaced via exact lookup.
    store.connection.execute("DELETE FROM temp.episode_work_current WHERE key=?1", [&key]).unwrap();
    assert!(matches!(store.episode_execution_progress("s","own",id),Err(LabError::NotFound(_))));
    assert_eq!(bytes(&path), disk);
}
