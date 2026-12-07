use lab_core::{Envelope, LabError};
use lab_store::Store;
use serde_json::{json, Value};
use std::sync::{Arc, Barrier, Mutex};

fn command(id: &str, kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        command_type: kind.into(),
        payload,
        expected_head: None,
        preconditions: Default::default(),
    }
}

fn set(id: &str, target: Option<&str>, version: u64) -> Envelope {
    let mut cmd = command(
        id,
        "session.set_focus",
        json!({"session_id":"s","investigation_id":target}),
    );
    cmd.preconditions.insert("session_focus:s".into(), version);
    cmd
}

fn message(id: &str, version: Option<u64>) -> Envelope {
    let mut data = json!({"session_id":"s","message_id":id,"content":"generated message"});
    if let Some(v) = version {
        data["routing_focus_version"] = json!(v);
    }
    command(id, "message.append", data)
}

fn setup() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::create(&dir.path().join("lab.db"), "generated-focus").unwrap();
    for id in ["s", "other"] {
        store
            .execute(&command(id, "session.create", json!({"session_id":id})))
            .unwrap();
    }
    for (id, sid) in [("a", "s"), ("b", "s"), ("x", "other")] {
        store
            .execute(&command(
                id,
                "investigation.create",
                json!({"investigation_id":id,"session_id":sid,"question":"Generated question"}),
            ))
            .unwrap();
    }
    (dir, store)
}

#[test]
fn focus_origin_routing_and_legacy_messages_reopen_exactly() {
    let (dir, mut store) = setup();
    let before = store.info().unwrap();
    assert_eq!(
        store.session_focus("s").unwrap(),
        json!({"schema":"session-focus/1","session_id":"s",
        "version":0,"investigation_id":null,"origin":null})
    );
    assert!(store.entity("session_focus:s").unwrap().is_none());
    assert_eq!(store.info().unwrap(), before);

    let empty = store.execute(&message("unset", Some(0))).unwrap();
    assert_eq!(empty.outcome["routing_focus_version"], 0);
    assert_eq!(
        empty.outcome.get("routing_investigation_id"),
        Some(&Value::Null)
    );
    let session_before = store.entity("session:s").unwrap();
    let focus = set("focus-a", Some("a"), 0);
    let first = store.execute(&focus).unwrap();
    assert_eq!(store.entity("session:s").unwrap(), session_before);
    assert_eq!(store.entity("investigation:a").unwrap().unwrap().version, 1);
    let origin = store.session_focus("s").unwrap()["origin"].clone();
    assert_eq!(
        origin,
        json!({"command_id":"focus-a","request_hash":first.request_hash,
                             "sequence":first.sequence,"head":first.head})
    );
    let out = store.execute(&message("routed", Some(1))).unwrap();
    assert_eq!(out.outcome["routing_investigation_id"], "a");
    let legacy = store.execute(&message("legacy", None)).unwrap();
    assert_eq!(
        legacy.outcome,
        json!({"entity_key":"message:legacy","version":1,"session_version":4})
    );
    assert_eq!(
        store.entity("message:legacy").unwrap().unwrap().data,
        json!({"session_id":"s","message_id":"legacy","content":"generated message","insertion_session_version":4})
    );
    let moved = store.execute(&set("switch", Some("b"), 1)).unwrap();
    assert_eq!(moved.outcome["previous_investigation_id"], "a");
    let cleared = store.execute(&set("clear", None, 2)).unwrap();
    assert_eq!(cleared.outcome["previous_investigation_id"], "b");
    assert_eq!(store.session_focus("s").unwrap()["version"], 3);
    assert_eq!(
        store.execute(&message("cleared", Some(3))).unwrap().outcome["routing_investigation_id"],
        Value::Null
    );
    let last = store.execute(&set("return-to-a", Some("a"), 3)).unwrap();
    let head = store.info().unwrap();
    drop(store);

    let mut store = Store::open(&dir.path().join("lab.db"), "generated-focus").unwrap();
    assert_eq!(
        store.session_focus("s").unwrap()["origin"]["head"],
        last.head
    );
    let captured = store.messages_page("s", 0, 10).unwrap().items;
    assert_eq!(captured[1].data["routing_focus_version"], 1);
    assert_eq!(captured[1].data["routing_investigation_id"], "a");
    assert_eq!(store.execute(&focus).unwrap(), first);
    assert_eq!(store.execute(&message("routed", Some(1))).unwrap(), out);
    assert_eq!(store.info().unwrap(), head);
    store.verify().unwrap();
}

#[test]
fn stale_foreign_and_malformed_routes_do_not_write() {
    let (_dir, mut store) = setup();
    store.execute(&set("start", Some("a"), 0)).unwrap();
    let tip = store.info().unwrap();
    let mut missing = set("missing", None, 1);
    missing
        .payload
        .as_object_mut()
        .unwrap()
        .remove("investigation_id");
    let mut no_cas = set("no-cas", Some("b"), 1);
    no_cas.preconditions.clear();
    let mut null = message("null-version", Some(1));
    null.payload["routing_focus_version"] = Value::Null;
    let mut forge = message("fake-target", Some(1));
    forge.payload["routing_investigation_id"] = json!("b");
    let mut stale_head = set("old-head", None, 1);
    stale_head.expected_head = Some("0".repeat(64));
    for cmd in [
        set("foreign", Some("x"), 1),
        set("absent", Some("unknown"), 1),
        missing,
        no_cas,
        message("stale", Some(0)),
        null,
        forge,
        stale_head,
    ] {
        assert!(store.execute(&cmd).is_err(), "accepted {}", cmd.command_id);
        assert!(store.receipt(&cmd.command_id).unwrap().is_none());
        assert_eq!(store.info().unwrap(), tip);
    }
}

#[test]
fn concurrent_focus_move_and_append_bind_at_commit() {
    let (_dir, mut store) = setup();
    store.execute(&set("first", Some("a"), 0)).unwrap();
    let shared = Arc::new(Mutex::new(store));
    let barrier = Arc::new(Barrier::new(2));
    let run = |cmd: Envelope| {
        let shared = shared.clone();
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            shared.lock().unwrap().execute(&cmd)
        })
    };
    let append = run(message("crossing", Some(1)));
    let change = run(set("move", Some("b"), 1));
    let receipt = change.join().unwrap().unwrap();
    let append = append.join().unwrap();
    let store = shared.lock().unwrap();
    match append {
        Ok(msg) => {
            assert!(msg.sequence < receipt.sequence);
            assert_eq!(
                store.entity("message:crossing").unwrap().unwrap().data["routing_investigation_id"],
                "a"
            );
        }
        Err(LabError::Conflict(_)) => assert!(store.entity("message:crossing").unwrap().is_none()),
        Err(e) => panic!("unexpected append error: {e:?}"),
    }
    assert_eq!(store.session_focus("s").unwrap()["investigation_id"], "b");
}

#[test]
fn filtered_history_preserves_snapshot_membership_order_and_unrouted_messages() {
    let (dir, mut store) = setup();
    store.execute(&message("legacy", None)).unwrap();
    store.execute(&message("general-before", Some(0))).unwrap();
    store.execute(&set("a1", Some("a"), 0)).unwrap();
    let first = store.execute(&message("first-a", Some(1))).unwrap();
    store.execute(&set("to-b", Some("b"), 1)).unwrap();
    let sibling = store.execute(&message("only-b", Some(2))).unwrap();
    store.execute(&set("a2", Some("a"), 2)).unwrap();
    let second = store.execute(&message("second-a", Some(3))).unwrap();
    store.execute(&set("clear", None, 3)).unwrap();
    store.execute(&message("general-after", Some(4))).unwrap();
    let tip = store.info().unwrap();
    let read = |s: &Store, view, filter| s.message_history("s", view, filter, 0, None, 1).unwrap();
    let initial = read(&store, "investigation", Some("a"));
    assert_eq!(initial["items"][0]["key"], "message:first-a");
    assert_eq!(initial["has_more"], true);
    assert_eq!(initial["next_cursor"], first.sequence);
    assert_eq!(initial["snapshot"], tip.head);
    assert_eq!(initial["generation"], tip.generation);
    assert_eq!(
        read(&store, "investigation", Some("b"))["items"][0]["key"],
        "message:only-b"
    );
    assert_eq!(
        read(&store, "legacy", None)["items"][0]["key"],
        "message:legacy"
    );
    let general = store
        .message_history("s", "general", None, 0, None, 100)
        .unwrap();
    assert_eq!(general["items"][0]["data"]["routing_focus_version"], 0);
    assert_eq!(general["items"][1]["data"]["routing_focus_version"], 4);
    assert_eq!(general["items"].as_array().unwrap().len(), 2);
    assert_eq!(store.info().unwrap(), tip);
    store.execute(&set("again", Some("a"), 4)).unwrap();
    let new = store.execute(&message("new-a", Some(5))).unwrap();
    drop(store);

    let store = Store::open(&dir.path().join("lab.db"), "generated-focus").unwrap();
    let head = &tip.head;
    let rest = store
        .message_history(
            "s",
            "investigation",
            Some("a"),
            first.sequence,
            Some(head),
            1,
        )
        .unwrap();
    assert_eq!(rest["items"][0]["key"], "message:second-a");
    assert_eq!(rest["next_cursor"], second.sequence);
    assert_eq!(rest["has_more"], false);
    assert_eq!(rest["snapshot"], *head);
    let empty = store
        .message_history(
            "s",
            "investigation",
            Some("a"),
            second.sequence,
            Some(head),
            1,
        )
        .unwrap();
    assert_eq!(empty["items"], json!([]));
    assert_eq!(empty["next_cursor"], second.sequence);
    assert_eq!(
        store
            .message_history("s", "investigation", Some("a"), 0, None, 100)
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(store.messages_page("s", 0, 100).unwrap().items.len(), 7);
    for bad_cursor in [sibling.sequence, new.sequence] {
        assert!(matches!(
            store.message_history("s", "investigation", Some("a"), bad_cursor, Some(head), 1),
            Err(LabError::Conflict(_))
        ));
    }
    assert!(matches!(
        store.message_history("s", "investigation", Some("x"), 0, None, 1),
        Err(LabError::NotFound(_))
    ));
    assert!(store
        .message_history("s", "general", Some("a"), 0, None, 1)
        .is_err());
    assert!(store
        .message_history("s", "general", None, 1, None, 1)
        .is_err());
    assert!(store
        .message_history("s", "general", None, 0, Some(&"f".repeat(64)), 1)
        .is_err());
    assert_eq!(store.info().unwrap().head, new.head);
    store.verify().unwrap();
}

#[test]
fn recent_history_walks_older_originals_with_fixed_membership_after_restart() {
    let (dir, mut store) = setup();
    let empty = store
        .recent_message_history("s", "general", None, None, None, 2)
        .unwrap();
    assert_eq!(empty["items"], json!([]));
    assert_eq!(empty["previous_cursor"], 0);
    assert_eq!(empty["has_more"], false);

    let legacy = store.execute(&message("unrouted", None)).unwrap();
    let general = store.execute(&message("general", Some(0))).unwrap();
    store.execute(&set("focus-a", Some("a"), 0)).unwrap();
    let mut first_command = message("a-1", Some(1));
    first_command.payload["content"] = json!("Earlier text\nquotes \" Β");
    let first = store.execute(&first_command).unwrap();
    store.execute(&set("focus-b", Some("b"), 1)).unwrap();
    let sibling = store.execute(&message("b-1", Some(2))).unwrap();
    store.execute(&set("again-a", Some("a"), 2)).unwrap();
    let second = store.execute(&message("a-2", Some(3))).unwrap();
    let third = store.execute(&message("a-3", Some(3))).unwrap();
    let page = store
        .recent_message_history("s", "investigation", Some("a"), None, None, 2)
        .unwrap();
    let head = &third.head;
    assert_eq!(page["schema"], "session-recent-message-history/1");
    assert_eq!(page["snapshot"], *head);
    assert_eq!(page["previous_cursor"], second.sequence);
    assert_eq!(page["has_more"], true);
    assert_eq!(
        page["items"],
        json!([
            store.entity("message:a-2").unwrap().unwrap(),
            store.entity("message:a-3").unwrap().unwrap()
        ])
    );

    let late = store.execute(&message("a-late", Some(3))).unwrap();
    drop(store);
    let store = Store::open(&dir.path().join("lab.db"), "generated-focus").unwrap();
    let earlier =
        |cursor, cut| store.recent_message_history("s", "investigation", Some("a"), cursor, cut, 2);
    assert_eq!(earlier(None, Some(head)).unwrap(), page);
    let older = earlier(Some(second.sequence), Some(head)).unwrap();
    assert_eq!(older["previous_cursor"], first.sequence);
    assert_eq!(
        older["items"],
        json!([store.entity("message:a-1").unwrap().unwrap()])
    );
    assert_eq!(older["has_more"], false);
    let before_first = earlier(Some(first.sequence), Some(head)).unwrap();
    assert_eq!(before_first["previous_cursor"], first.sequence);
    assert_eq!(before_first["items"], json!([]));
    assert_eq!(before_first["has_more"], false);

    let forward = store
        .message_history("s", "investigation", Some("a"), 0, Some(head), 3)
        .unwrap();
    let original = forward["items"].as_array().unwrap();
    assert_eq!(&original[..1], older["items"].as_array().unwrap());
    assert_eq!(&original[1..], page["items"].as_array().unwrap());
    assert_eq!(
        earlier(None, None).unwrap()["items"][1]["key"],
        "message:a-late"
    );
    for (view, receipt) in [("general", general), ("legacy", legacy)] {
        let page = store
            .recent_message_history("s", view, None, None, Some(head), 1)
            .unwrap();
        assert_eq!(page["previous_cursor"], receipt.sequence);
        assert_eq!(
            page["items"],
            store
                .message_history("s", view, None, 0, Some(head), 1)
                .unwrap()["items"]
        );
        assert_eq!(page["has_more"], false);
    }
    for cursor in [sibling.sequence, late.sequence] {
        assert!(matches!(
            earlier(Some(cursor), Some(head)),
            Err(LabError::Conflict(_))
        ));
    }
    for cursor in [0, 1 << 53, u64::MAX] {
        assert!(matches!(
            earlier(Some(cursor), Some(head)),
            Err(LabError::Invalid(_))
        ));
    }
    assert!(matches!(
        earlier(Some(second.sequence), None),
        Err(LabError::Invalid(_))
    ));
    assert!(matches!(
        earlier(None, Some(&"f".repeat(64))),
        Err(LabError::Conflict(_))
    ));
    assert!(matches!(
        store.recent_message_history("s", "investigation", Some("x"), None, None, 2),
        Err(LabError::NotFound(_))
    ));
    assert_eq!(store.info().unwrap().head, late.head);
    store.verify().unwrap();
}
