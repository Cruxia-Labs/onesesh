use lab_core::{
    canonical_bytes, decide, request_hash, validate_envelope, Entity, Envelope, LabError,
    StateReader, Transition,
};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(Default)]
struct Memory {
    values: BTreeMap<String, Entity>,
    reads: RefCell<Vec<String>>,
}
impl StateReader for Memory {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        self.reads.borrow_mut().push(key.into());
        Ok(self.values.get(key).cloned())
    }
}
impl Memory {
    fn apply(&mut self, command: &Envelope) -> Transition {
        let transition = decide(command, self).unwrap();
        for entity in &transition.writes {
            self.values.insert(entity.key.clone(), entity.clone());
        }
        transition
    }
    fn version(&self, key: &str) -> u64 {
        self.values.get(key).map(|e| e.version).unwrap_or(0)
    }
    fn checked(&mut self, kind: &str, payload: Value, entity_key: &str) -> Transition {
        let mut command = envelope(kind, payload);
        command
            .preconditions
            .insert(entity_key.into(), self.version(entity_key));
        self.apply(&command)
    }
}
fn envelope(kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: "command".into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}
fn session(memory: &mut Memory) {
    memory.apply(&envelope("session.create", json!({"session_id":"s"})));
}
fn investigation(memory: &mut Memory, id: &str) {
    memory.apply(&envelope(
        "investigation.create",
        json!({"investigation_id":id,"session_id":"s","question":"What changes?"}),
    ));
}
fn active() -> Memory {
    let mut memory = Memory::default();
    session(&mut memory);
    investigation(&mut memory, "i");
    memory.checked(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":"a".repeat(64)}),
        "investigation:i",
    );
    memory.checked(
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        "investigation:i",
    );
    memory
}
fn enqueue(memory: &mut Memory, id: &str, after: &[&str]) {
    memory.apply(&envelope("queue.enqueue",json!({"item_id":id,"investigation_id":"i","operation":"local_fixture","arguments":{},"after":after})));
}
fn prepare(memory: &mut Memory, id: &str) {
    memory.checked(
        "queue.prepare",
        json!({"item_id":id}),
        &format!("queue:{id}"),
    );
}
fn consume(memory: &mut Memory, id: &str) -> Transition {
    memory.checked(
        "queue.consume",
        json!({"item_id":id}),
        &format!("queue:{id}"),
    )
}

#[test]
fn envelope_normalizes_optional_fields_and_rejects_unknown_fields() {
    let command: Envelope = serde_json::from_value(json!({"schema_version":2,"command_id":"c","type":"session.create","payload":{"session_id":"s"}})).unwrap();
    assert_eq!(command.expected_head, None);
    assert!(command.preconditions.is_empty());
    let serialized = serde_json::to_value(command).unwrap();
    assert_eq!(serialized.as_object().unwrap().len(), 6);
    assert_eq!(serialized["expected_head"], Value::Null);
    assert_eq!(serialized["preconditions"], json!({}));
    assert!(serde_json::from_value::<Envelope>(json!({"schema_version":2,"command_id":"c","type":"session.create","payload":{"session_id":"s"},"authority":true})).is_err());
}

#[test]
fn canonical_codec_sorts_nested_keys_preserves_unicode_and_is_exact() {
    let input = json!({"z":[true,null,-42],"a":{"é":"snow ☃","a":"\n\u{0001}"}});
    let expected = "{\"a\":{\"a\":\"\\n\\u0001\",\"é\":\"snow ☃\"},\"z\":[true,null,-42]}";
    assert_eq!(
        String::from_utf8(canonical_bytes(&input).unwrap()).unwrap(),
        expected
    );
    assert_eq!(
        canonical_bytes(&json!(i64::MIN)).unwrap(),
        i64::MIN.to_string().as_bytes()
    );
    assert_eq!(
        canonical_bytes(&json!(i64::MAX)).unwrap(),
        i64::MAX.to_string().as_bytes()
    );
}

#[test]
fn canonical_codec_rejects_float_and_unsigned_overflow_even_when_nested() {
    for value in [
        json!(1.0),
        json!(-0.0),
        json!(u64::MAX),
        json!({"v":[1,0.1]}),
    ] {
        assert!(matches!(canonical_bytes(&value), Err(LabError::Invalid(_))));
    }
}

#[test]
fn request_hash_binds_preconditions_head_and_payload() {
    let mut command = envelope("session.create", json!({"session_id":"s"}));
    let initial = request_hash(&command).unwrap();
    assert_eq!(initial.len(), 64);
    command.preconditions.insert("session:s".into(), 0);
    assert_ne!(initial, request_hash(&command).unwrap());
    command.preconditions.clear();
    command.expected_head = Some("a".repeat(64));
    assert_ne!(initial, request_hash(&command).unwrap());
    command.expected_head = None;
    command.payload["session_id"] = json!("different");
    assert_ne!(initial, request_hash(&command).unwrap());
}

#[test]
fn invalid_requests_are_rejected_before_any_state_read() {
    let memory = Memory::default();
    let bad = [
        envelope("session.create", json!({"session_id":"s","extra":true})),
        envelope("session.create", json!({"session_id":"../s"})),
        envelope("session.create", json!({"session_id":"é"})),
        envelope(
            "message.append",
            json!({"session_id":"s","message_id":"m","content":""}),
        ),
        envelope(
            "queue.enqueue",
            json!({"item_id":"q","investigation_id":"i","operation":"op","arguments":[],"after":[]}),
        ),
        envelope("provider.dispatch", json!({})),
        envelope("lab.pause", json!({"paused":1})),
    ];
    for command in bad {
        assert!(matches!(
            decide(&command, &memory),
            Err(LabError::Invalid(_))
        ));
    }
    assert!(memory.reads.borrow().is_empty());
}

#[test]
fn schema_digest_and_precondition_key_validation_fail_closed() {
    let mut command = envelope("session.create", json!({"session_id":"s"}));
    command.schema_version = 1;
    assert!(validate_envelope(&command).is_err());
    command.schema_version = 2;
    command.expected_head = Some("A".repeat(64));
    assert!(validate_envelope(&command).is_err());
    command.expected_head = None;
    command.preconditions.insert("lab:other".into(), 0);
    assert!(validate_envelope(&command).is_err());
    command.preconditions.clear();
    command.preconditions.insert("session:s".into(), u64::MAX);
    assert!(validate_envelope(&command).is_err());
}

#[test]
fn absence_preconditions_and_create_conflicts_preserve_state() {
    let mut memory = Memory::default();
    let mut command = envelope("session.create", json!({"session_id":"s"}));
    command.preconditions.insert("session:s".into(), 0);
    memory.apply(&command);
    let snapshot = memory.values.clone();
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(snapshot, memory.values);
    // Pure reducer intentionally does not cache command IDs; replay belongs to store.
    command.preconditions.clear();
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
}

#[test]
fn messages_append_without_requiring_a_session_version_and_increment_once() {
    let mut memory = Memory::default();
    session(&mut memory);
    for (id, text) in [("m1", "first"), ("m2", "second")] {
        let command = envelope(
            "message.append",
            json!({"session_id":"s","message_id":id,"content":text}),
        );
        let decision = memory.apply(&command);
        assert_eq!(decision.writes.len(), 2);
    }
    assert_eq!(memory.version("session:s"), 3);
    assert_eq!(memory.values["message:m1"].data["content"], "first");
    assert_eq!(memory.values["message:m2"].data["session_id"], "s");
    let snapshot = memory.values.clone();
    assert!(decide(
        &envelope(
            "message.append",
            json!({"session_id":"s","message_id":"m1","content":"changed"})
        ),
        &memory
    )
    .is_err());
    assert_eq!(memory.values, snapshot);
}

#[test]
fn missing_session_does_not_produce_orphan_message_or_investigation() {
    let memory = Memory::default();
    for command in [
        envelope(
            "message.append",
            json!({"session_id":"s","message_id":"m","content":"hello"}),
        ),
        envelope(
            "investigation.create",
            json!({"investigation_id":"i","session_id":"s","question":"why?"}),
        ),
    ] {
        assert!(matches!(
            decide(&command, &memory),
            Err(LabError::NotFound(_))
        ));
    }
    assert!(memory.values.is_empty());
}

#[test]
fn accepting_plan_does_not_enable_execution() {
    let mut memory = Memory::default();
    session(&mut memory);
    investigation(&mut memory, "i");
    memory.checked(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":"b".repeat(64)}),
        "investigation:i",
    );
    assert_eq!(memory.values["investigation:i"].data["mode"], "exploration");
    assert_eq!(memory.version("investigation:i"), 2);
}

#[test]
fn entering_execution_requires_plan_and_version_precondition() {
    let mut memory = Memory::default();
    session(&mut memory);
    investigation(&mut memory, "i");
    let mut command = envelope(
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
    );
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Invalid(_))
    ));
    command.preconditions.insert("investigation:i".into(), 1);
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(memory.version("investigation:i"), 1);
}

#[test]
fn stale_mode_and_plan_versions_are_not_silently_refreshed() {
    let memory = active();
    for command_type in ["plan.accept", "investigation.mode"] {
        let payload = if command_type == "plan.accept" {
            json!({"investigation_id":"i","plan_sha256":"c".repeat(64)})
        } else {
            json!({"investigation_id":"i","mode":"planning"})
        };
        let mut command = envelope(command_type, payload);
        command.preconditions.insert("investigation:i".into(), 1);
        assert!(matches!(
            decide(&command, &memory),
            Err(LabError::Conflict(_))
        ));
    }
}

#[test]
fn queue_registration_is_metadata_but_prepare_requires_execution() {
    let mut memory = Memory::default();
    session(&mut memory);
    investigation(&mut memory, "i");
    enqueue(&mut memory, "q", &[]);
    let mut command = envelope("queue.prepare", json!({"item_id":"q"}));
    command.preconditions.insert("queue:q".into(), 1);
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(memory.values["queue:q"].data["status"], "queued");
}

#[test]
fn prepare_and_consume_require_current_queue_versions() {
    let mut memory = active();
    enqueue(&mut memory, "q", &[]);
    assert!(matches!(
        decide(&envelope("queue.prepare", json!({"item_id":"q"})), &memory),
        Err(LabError::Invalid(_))
    ));
    prepare(&mut memory, "q");
    let mut command = envelope("queue.consume", json!({"item_id":"q"}));
    command.preconditions.insert("queue:q".into(), 1);
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
}

#[test]
fn pause_after_preparation_blocks_consumption_and_does_not_cancel() {
    let mut memory = active();
    enqueue(&mut memory, "q", &[]);
    prepare(&mut memory, "q");
    memory.checked("lab.pause", json!({"paused":true}), "lab:control");
    let snapshot = memory.values.clone();
    let mut command = envelope("queue.consume", json!({"item_id":"q"}));
    command.preconditions.insert("queue:q".into(), 2);
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(memory.values, snapshot);
    memory.checked("lab.pause", json!({"paused":false}), "lab:control");
    let result = consume(&mut memory, "q");
    assert_eq!(result.outcome["external_dispatch_authorized"], false);
    assert_eq!(memory.values["queue:q"].data["status"], "consumed");
}

#[test]
fn mode_change_after_preparation_blocks_consumption() {
    let mut memory = active();
    enqueue(&mut memory, "q", &[]);
    prepare(&mut memory, "q");
    memory.checked(
        "investigation.mode",
        json!({"investigation_id":"i","mode":"exploration"}),
        "investigation:i",
    );
    let mut command = envelope("queue.consume", json!({"item_id":"q"}));
    command.preconditions.insert("queue:q".into(), 2);
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(memory.values["queue:q"].data["status"], "prepared");
}

#[test]
fn return_is_allowed_while_paused_and_outside_execution() {
    let mut memory = active();
    enqueue(&mut memory, "q", &[]);
    prepare(&mut memory, "q");
    consume(&mut memory, "q");
    memory.checked("lab.pause", json!({"paused":true}), "lab:control");
    memory.checked(
        "investigation.mode",
        json!({"investigation_id":"i","mode":"planning"}),
        "investigation:i",
    );
    memory.checked(
        "queue.return",
        json!({"item_id":"q","status":"returned","result":{"artifact":"reference"}}),
        "queue:q",
    );
    assert_eq!(memory.values["queue:q"].data["status"], "returned");
    assert_eq!(
        memory.values["queue:q"].data["result"]["artifact"],
        "reference"
    );
}

#[test]
fn held_and_rejected_invocations_cannot_be_rearmed_or_reclassified() {
    for terminal in ["held", "rejected", "returned"] {
        let mut memory = active();
        enqueue(&mut memory, "q", &[]);
        prepare(&mut memory, "q");
        consume(&mut memory, "q");
        memory.checked(
            "queue.return",
            json!({"item_id":"q","status":terminal,"result":null}),
            "queue:q",
        );
        for kind in ["queue.prepare", "queue.consume", "queue.return"] {
            let data = if kind == "queue.return" {
                json!({"item_id":"q","status":"returned","result":null})
            } else {
                json!({"item_id":"q"})
            };
            let mut command = envelope(kind, data);
            command.preconditions.insert("queue:q".into(), 4);
            assert!(matches!(
                decide(&command, &memory),
                Err(LabError::Conflict(_))
            ));
        }
        assert_eq!(memory.values["queue:q"].data["status"], terminal);
    }
}

#[test]
fn duplicate_consume_and_return_before_consume_are_rejected() {
    let mut memory = active();
    enqueue(&mut memory, "q", &[]);
    let mut early = envelope(
        "queue.return",
        json!({"item_id":"q","status":"returned","result":null}),
    );
    early.preconditions.insert("queue:q".into(), 1);
    assert!(matches!(
        decide(&early, &memory),
        Err(LabError::Conflict(_))
    ));
    prepare(&mut memory, "q");
    consume(&mut memory, "q");
    let mut again = envelope("queue.consume", json!({"item_id":"q"}));
    again.preconditions.insert("queue:q".into(), 3);
    assert!(matches!(
        decide(&again, &memory),
        Err(LabError::Conflict(_))
    ));
}

#[test]
fn dependencies_must_exist_be_unique_not_self_and_same_investigation() {
    let mut memory = active();
    investigation(&mut memory, "other");
    enqueue(&mut memory, "parent", &[]);
    let cases = [
        ("i", vec!["missing"]),
        ("i", vec!["child"]),
        ("i", vec!["parent", "parent"]),
        ("other", vec!["parent"]),
    ];
    for (investigation_id, after) in cases {
        let command = envelope(
            "queue.enqueue",
            json!({"item_id":"child","investigation_id":investigation_id,"operation":"fixture","arguments":{},"after":after}),
        );
        assert!(decide(&command, &memory).is_err());
    }
    assert!(!memory.values.contains_key("queue:child"));
}

#[test]
fn unreturned_dependency_blocks_preparation_then_return_unlocks_it() {
    let mut memory = active();
    enqueue(&mut memory, "parent", &[]);
    enqueue(&mut memory, "child", &["parent"]);
    let mut command = envelope("queue.prepare", json!({"item_id":"child"}));
    command.preconditions.insert("queue:child".into(), 1);
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
    prepare(&mut memory, "parent");
    consume(&mut memory, "parent");
    memory.checked(
        "queue.return",
        json!({"item_id":"parent","status":"returned","result":{}}),
        "queue:parent",
    );
    memory.apply(&command);
    assert_eq!(memory.values["queue:child"].data["status"], "prepared");
}

#[test]
fn held_dependency_never_looks_successful() {
    let mut memory = active();
    enqueue(&mut memory, "parent", &[]);
    enqueue(&mut memory, "child", &["parent"]);
    prepare(&mut memory, "parent");
    consume(&mut memory, "parent");
    memory.checked(
        "queue.return",
        json!({"item_id":"parent","status":"held","result":{"reason":"unknown"}}),
        "queue:parent",
    );
    let mut command = envelope("queue.prepare", json!({"item_id":"child"}));
    command.preconditions.insert("queue:child".into(), 1);
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Conflict(_))
    ));
}

#[test]
fn malformed_relevant_state_is_not_treated_as_permission() {
    let mut memory = active();
    enqueue(&mut memory, "q", &[]);
    memory.values.get_mut("investigation:i").unwrap().data["accepted_plan_sha256"] =
        json!("not-a-digest");
    let mut command = envelope("queue.prepare", json!({"item_id":"q"}));
    command.preconditions.insert("queue:q".into(), 1);
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Storage(_))
    ));
}

#[test]
fn content_limits_are_utf8_bytes_not_character_counts() {
    let mut memory = Memory::default();
    session(&mut memory);
    let good = envelope(
        "message.append",
        json!({"session_id":"s","message_id":"m","content":"é".repeat(32_768)}),
    );
    assert!(decide(&good, &memory).is_ok());
    let bad = envelope(
        "message.append",
        json!({"session_id":"s","message_id":"m","content":"é".repeat(32_769)}),
    );
    assert!(matches!(decide(&bad, &memory), Err(LabError::Invalid(_))));
}

#[test]
fn routine_command_reads_only_named_current_entities() {
    let mut memory = active();
    enqueue(&mut memory, "q", &[]);
    for i in 0..1000 {
        memory.values.insert(format!("message:old{i}"),Entity { key:format!("message:old{i}"),version:1,
            kind:"message".into(),data:json!({"session_id":"s","message_id":format!("old{i}"),"content":"settled history"}) });
    }
    memory.reads.borrow_mut().clear();
    prepare(&mut memory, "q");
    let reads = memory.reads.borrow();
    assert!(reads
        .iter()
        .all(|k| matches!(k.as_str(), "queue:q" | "investigation:i" | "lab:control" | "authority_handoff_current:active")));
    // The immutable handoff pointer adds one indexed guard read, regardless of
    // unrelated settled history; it must not turn preparation into a scan.
    assert!(reads.iter().filter(|k| k.as_str() == "authority_handoff_current:active").count() == 1);
    assert!(reads.len() <= 6);
}

#[test]
fn version_exhaustion_is_rejected_without_wrapping() {
    let mut memory = Memory::default();
    session(&mut memory);
    memory.values.get_mut("session:s").unwrap().version = i64::MAX as u64;
    let command = envelope(
        "message.append",
        json!({"session_id":"s","message_id":"m","content":"hi"}),
    );
    assert!(matches!(
        decide(&command, &memory),
        Err(LabError::Storage(_))
    ));
    assert!(!memory.values.contains_key("message:m"));
}
