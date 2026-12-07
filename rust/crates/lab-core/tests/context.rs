use lab_core::{
    context::{self, Bindings, VerifiedContextEvidence},
    decide,
    science::{self, ChangeBinding, Evidence, GenesisBinding, ObjectBinding, RequestBinding},
    Entity, Envelope, LabError, StateReader, Transition,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, Default)]
struct Memory(BTreeMap<String, Entity>);
impl StateReader for Memory {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        Ok(self.0.get(key).cloned())
    }
}
impl Memory {
    fn apply(&mut self, transition: Transition) {
        for entity in transition.writes {
            self.0.insert(entity.key.clone(), entity);
        }
    }
    fn ordinary(&mut self, command: &Envelope) {
        self.apply(decide(command, self).unwrap());
    }
    fn science(&mut self, command: &Envelope, evidence: &Evidence) {
        self.apply(science::decide(command, self, evidence).unwrap());
    }
    fn version(&self, key: &str) -> u64 {
        self.0.get(key).map(|e| e.version).unwrap_or(0)
    }
    fn bound(&self, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
        let mut command = envelope(kind, payload);
        for key in keys {
            command
                .preconditions
                .insert((*key).into(), self.version(key));
        }
        command
    }
}
fn hash(c: char) -> String {
    c.to_string().repeat(64)
}
fn envelope(kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: "fixture".into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}
fn append(memory: &mut Memory, session: &str, id: &str, content: &str) {
    memory.ordinary(&envelope(
        "message.append",
        json!({"session_id":session,"message_id":id,"content":content}),
    ));
}
fn grant(memory: &mut Memory, investigation: &str, id: &str, artifact: char, size: u64) {
    let command = memory.bound("science.grant", json!({"investigation_id":investigation,"grant_id":id,"artifact_sha256":hash(artifact),"active":true}), &[&format!("scientific_grant:{id}")]);
    memory.science(
        &command,
        &Evidence::Object(ObjectBinding {
            artifact_sha256: hash(artifact),
            size_bytes: size,
        }),
    );
}
fn revoke(memory: &mut Memory, id: &str, artifact: char) {
    let command = memory.bound("science.grant", json!({"investigation_id":"i","grant_id":id,"artifact_sha256":hash(artifact),"active":false}), &[&format!("scientific_grant:{id}")]);
    memory.science(&command, &Evidence::None);
}
fn setup() -> Memory {
    let mut memory = Memory::default();
    memory.ordinary(&envelope("session.create", json!({"session_id":"owner"})));
    memory.ordinary(&envelope("investigation.create", json!({"session_id":"owner","investigation_id":"i","question":"What does the evidence support?"})));
    append(&mut memory, "owner", "first", "Inspect ✓");
    append(&mut memory, "owner", "second", "Keep alternatives open.");
    let command = memory.bound(
        "science.initialize",
        json!({"investigation_id":"i","history_sha256":hash('0')}),
        &["scientific_head:i"],
    );
    memory.science(
        &command,
        &Evidence::Genesis(GenesisBinding {
            history_sha256: hash('0'),
            history_bytes: 33,
            state_hash: hash('1'),
            full_state_sha256: hash('2'),
            semantics_version: science::SEMANTICS_VERSION.into(),
            profile: science::PROFILE.into(),
        }),
    );
    grant(&mut memory, "i", "source", '3', 24);
    memory
}
fn command(memory: &Memory, id: &str) -> Envelope {
    memory.bound("context.retain", json!({"context_id":id,"investigation_id":"i","message_ids":["first","second"],"inventory_grant_ids":["source"],"include_scientific_head":true,"route":"anthropic_direct","max_output_tokens":1024,"max_source_bytes":1048576,"ordered_ids":["scientific_head","grant:source"],"pinned_ids":["scientific_head"],"excluded_ids":[]}), &[&format!("research_context:{id}"), "message:first","message:second","scientific_head:i","scientific_grant:source"])
}
fn evidence(bindings: Bindings) -> VerifiedContextEvidence {
    VerifiedContextEvidence {
        bindings,
        request_sha256: hash('4'),
        request_bytes: 300,
        manifest_sha256: hash('5'),
        manifest_bytes: 200,
        compiler_version: "context-compiler.v1".into(),
    }
}
fn advance_science(memory: &mut Memory) {
    let plan = memory.bound(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":hash('a')}),
        &["investigation:i"],
    );
    memory.ordinary(&plan);
    let mode = memory.bound(
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        &["investigation:i"],
    );
    memory.ordinary(&mode);
    grant(memory, "i", "request", '9', 100);
    let admission = memory.bound("science.admit", json!({"preparation_id":"p","investigation_id":"i","request_sha256":hash('9'),"grant_ids":["request"]}), &["scientific_preparation:p","scientific_head:i","scientific_grant:request"]);
    memory.science(
        &admission,
        &Evidence::Request(RequestBinding {
            history_sha256: hash('0'),
            request_sha256: hash('9'),
            semantics_version: science::SEMANTICS_VERSION.into(),
            profile: science::PROFILE.into(),
        }),
    );
    let activation = memory.bound(
        "science.activate",
        json!({"preparation_id":"p","candidate_sha256":hash('b')}),
        &["scientific_preparation:p"],
    );
    memory.science(
        &activation,
        &Evidence::Change(ChangeBinding {
            input_history_sha256: hash('0'),
            input_request_sha256: hash('9'),
            candidate_sha256: hash('b'),
            verification_report_sha256: hash('c'),
            result_history_sha256: hash('d'),
            result_history_bytes: 1500,
            state_hash: hash('e'),
            full_state_sha256: hash('f'),
            semantics_version: science::SEMANTICS_VERSION.into(),
            profile: science::PROFILE.into(),
        }),
    );
}

#[test]
fn exact_capture_measures_utf8_and_records_bounded_inventory_without_writes() {
    let memory = setup();
    let before = memory.0.clone();
    let bindings = context::capture(&command(&memory, "c"), &memory).unwrap();
    assert_eq!(bindings.human_session_id, "owner");
    assert_eq!(bindings.input_cutoff_session_version, 3);
    assert_eq!(bindings.messages[0].source_bytes, "Inspect ✓".len() as u64);
    assert_eq!(bindings.messages[0].insertion_session_version, 2);
    assert_eq!(bindings.messages[1].insertion_session_version, 3);
    assert_eq!(
        bindings
            .scientific_head
            .as_ref()
            .unwrap()
            .head
            .history_bytes,
        33
    );
    assert_eq!(
        bindings
            .inventory
            .iter()
            .map(|i| (i.id.as_str(), i.group.as_str(), i.source_bytes))
            .collect::<Vec<_>>(),
        vec![
            ("grant:source", "evidence", 24),
            ("scientific_head", "prior_work", 33)
        ]
    );
    assert_eq!(memory.0, before);
}

#[test]
fn ordinary_reducer_cannot_retain_context_or_accept_caller_proof() {
    struct NoRead;
    impl StateReader for NoRead {
        fn entity(&self, _: &str) -> Result<Option<Entity>, LabError> {
            panic!("must not read")
        }
    }
    let memory = setup();
    let mut command = command(&memory, "c");
    assert!(matches!(
        decide(&command, &NoRead),
        Err(LabError::Invalid(_))
    ));
    command.payload["verified"] = json!(true);
    assert!(lab_core::validate_envelope(&command).is_err());
}

#[test]
fn every_selected_message_grant_head_and_absence_requires_its_version() {
    let memory = setup();
    let original = command(&memory, "c");
    for key in [
        "research_context:c",
        "message:first",
        "message:second",
        "scientific_head:i",
        "scientific_grant:source",
    ] {
        let mut modified = original.clone();
        modified.preconditions.remove(key);
        assert!(context::capture(&modified, &memory).is_err(), "{key}");
    }
    let mut stale = original;
    stale.preconditions.insert("message:first".into(), 0);
    assert!(context::capture(&stale, &memory).is_err());
}

#[test]
fn routing_focus_preserves_explicit_same_session_selection_and_cross_session_denial() {
    let mut memory = setup();
    memory.ordinary(&envelope("investigation.create",
        json!({"investigation_id":"sibling","session_id":"owner","question":"Sibling"})));
    for (id, target, version) in [("routed","sibling",1), ("later","i",2)] {
        let focus = memory.bound("session.set_focus",
            json!({"session_id":"owner","investigation_id":target}), &["session_focus:owner"]);
        memory.ordinary(&focus);
        memory.ordinary(&envelope("message.append",json!({"session_id":"owner",
            "message_id":id,"content":"Selected explicitly","routing_focus_version":version})));
    }
    let mut cmd = command(&memory,"mixed");
    cmd.payload["message_ids"] = json!(["first","routed","later"]);
    cmd.preconditions.remove("message:second");
    for id in ["routed","later"] { cmd.preconditions.insert(format!("message:{id}"),1); }
    let selected = context::capture(&cmd, &memory).unwrap();
    assert_eq!(selected.messages.iter().map(|m| m.message_id.as_str()).collect::<Vec<_>>(),
        ["first","routed","later"]);
    assert!(context::decide(&cmd,&memory,&evidence(selected)).is_ok());

    memory.ordinary(&envelope("session.create",json!({"session_id":"foreign"})));
    memory.ordinary(&envelope("message.append",json!({"session_id":"foreign","message_id":"foreign_zero",
        "content":"Different session","routing_focus_version":0})));
    cmd.payload["message_ids"] = json!(["foreign_zero"]);
    cmd.preconditions.insert("message:foreign_zero".into(),1);
    assert!(context::capture(&cmd,&memory).is_err());
}

#[test]
fn foreign_messages_and_grants_do_not_expand_context() {
    let mut memory = setup();
    memory.ordinary(&envelope("session.create", json!({"session_id":"foreign"})));
    memory.ordinary(&envelope(
        "investigation.create",
        json!({"investigation_id":"other","session_id":"foreign","question":"Other"}),
    ));
    append(
        &mut memory,
        "foreign",
        "foreign_message",
        "Private elsewhere",
    );
    grant(&mut memory, "other", "foreign_grant", '6', 20);
    let mut cmd = command(&memory, "c");
    cmd.payload["message_ids"] = json!(["foreign_message"]);
    cmd.preconditions
        .insert("message:foreign_message".into(), 1);
    assert!(context::capture(&cmd, &memory).is_err());
    let mut cmd = command(&memory, "c");
    cmd.payload["inventory_grant_ids"] = json!(["foreign_grant"]);
    cmd.payload["ordered_ids"] = json!(["scientific_head", "grant:foreign_grant"]);
    cmd.preconditions
        .insert("scientific_grant:foreign_grant".into(), 1);
    assert!(context::capture(&cmd, &memory).is_err());
}

#[test]
fn late_human_input_does_not_rewrite_the_prepared_cutoff_or_acknowledge_messages() {
    let mut memory = setup();
    let cmd = command(&memory, "c");
    let proof = evidence(context::capture(&cmd, &memory).unwrap());
    append(&mut memory, "owner", "late", "A new direction");
    let before = memory.0.clone();
    let transition = context::decide(&cmd, &memory, &proof).unwrap();
    assert_eq!(transition.writes.len(), 3);
    assert!(transition.writes[1..]
        .iter()
        .all(|entity| entity.kind == "derived_artifact_requirements"));
    assert_eq!(transition.writes[0].kind, "research_context");
    assert_eq!(
        transition.writes[0].data["bindings"]["input_cutoff_session_version"],
        json!(3)
    );
    assert_eq!(transition.outcome["delivery"], json!("not_attempted"));
    assert_eq!(transition.outcome["dispatch_authorized"], json!(false));
    memory.apply(transition);
    for (key, value) in before {
        assert_eq!(memory.0[&key], value);
    }
    assert_eq!(memory.version("session:owner"), 4);
}

#[test]
fn messages_cannot_be_backdated_into_an_earlier_cutoff() {
    let memory = setup();
    let cmd = command(&memory, "c");
    let proof = evidence(context::capture(&cmd, &memory).unwrap());
    for cutoff in [0, 1, 2, 4, u64::MAX] {
        let mut forged = proof.clone();
        forged.bindings.input_cutoff_session_version = cutoff;
        assert!(context::decide(&cmd, &memory, &forged).is_err());
    }
    let mut forged = proof;
    forged.bindings.messages[1].insertion_session_version = 2;
    assert!(context::decide(&cmd, &memory, &forged).is_err());
}

#[test]
fn modified_source_content_size_hash_or_policy_binding_is_rejected() {
    let memory = setup();
    let cmd = command(&memory, "c");
    let proof = evidence(context::capture(&cmd, &memory).unwrap());
    for field in ["sha256", "source_bytes", "version"] {
        let mut json = serde_json::to_value(&proof).unwrap();
        json["bindings"]["messages"][0][field] = if field == "sha256" {
            json!(hash('f'))
        } else {
            json!(99)
        };
        let forged = serde_json::from_value(json).unwrap();
        assert!(context::decide(&cmd, &memory, &forged).is_err());
    }
    let mut changed_memory = memory.clone();
    changed_memory.0.get_mut("message:first").unwrap().data["content"] =
        json!("Changed under same identity");
    assert!(context::decide(&cmd, &changed_memory, &proof).is_err());
    let mut changed_command = cmd;
    changed_command.payload["message_ids"] = json!(["second", "first"]);
    assert!(context::decide(&changed_command, &memory, &proof).is_err());
}

#[test]
fn revoked_and_regranted_artifacts_never_revive_old_bindings() {
    let mut memory = setup();
    let cmd = command(&memory, "c");
    let proof = evidence(context::capture(&cmd, &memory).unwrap());
    revoke(&mut memory, "source", '3');
    assert!(context::decide(&cmd, &memory, &proof).is_err());
    assert!(context::validate_context_access(&memory, &proof.bindings).is_err());
    grant(&mut memory, "i", "source", '3', 24);
    assert!(context::validate_context_access(&memory, &proof.bindings).is_err());
}

#[test]
fn new_science_rejects_stale_preparation_but_preserves_historical_request_access() {
    let mut memory = setup();
    let first = command(&memory, "first_context");
    let proof = evidence(context::capture(&first, &memory).unwrap());
    memory.apply(context::decide(&first, &memory, &proof).unwrap());
    let old_context = memory.0["research_context:first_context"].clone();
    let stale = command(&memory, "stale_context");
    let stale_proof = evidence(context::capture(&stale, &memory).unwrap());
    advance_science(&mut memory);
    assert!(context::decide(&stale, &memory, &stale_proof).is_err());
    assert!(context::validate_context_bindings_current(&memory, &proof.bindings).is_err());
    context::validate_context_access(&memory, &proof.bindings).unwrap();
    let mut next = command(&memory, "next_context");
    next.preconditions
        .insert("scientific_grant:request".into(), 1);
    let next_proof = evidence(context::capture(&next, &memory).unwrap());
    assert_eq!(
        next_proof
            .bindings
            .scientific_head
            .as_ref()
            .unwrap()
            .head
            .history_sha256,
        hash('d')
    );
    memory.apply(context::decide(&next, &memory, &next_proof).unwrap());
    assert_eq!(memory.0["research_context:first_context"], old_context);
}

#[test]
fn head_dependencies_cannot_be_removed_by_omitting_its_body_from_selection() {
    let mut memory = setup();
    advance_science(&mut memory);
    let mut cmd = command(&memory, "c");
    cmd.payload["ordered_ids"] = json!(["grant:source"]);
    cmd.payload["pinned_ids"] = json!([]);
    cmd.payload["excluded_ids"] = json!(["scientific_head"]);
    assert!(context::capture(&cmd, &memory).is_err());
    cmd.preconditions
        .insert("scientific_grant:request".into(), 1);
    let bindings = context::capture(&cmd, &memory).unwrap();
    assert_eq!(
        bindings
            .grant_bindings
            .iter()
            .map(|g| g.grant_id.as_str())
            .collect::<Vec<_>>(),
        vec!["request", "source"]
    );
    revoke(&mut memory, "request", '9');
    assert!(context::validate_context_access(&memory, &bindings).is_err());
}

#[test]
fn omitting_scientific_head_entirely_makes_its_future_revision_irrelevant() {
    let mut memory = setup();
    let mut cmd = command(&memory, "c");
    cmd.payload["include_scientific_head"] = json!(false);
    cmd.payload["ordered_ids"] = json!(["grant:source"]);
    cmd.payload["pinned_ids"] = json!([]);
    cmd.preconditions.remove("scientific_head:i");
    let proof = evidence(context::capture(&cmd, &memory).unwrap());
    advance_science(&mut memory);
    context::decide(&cmd, &memory, &proof).unwrap();
}

#[test]
fn omitted_large_artifacts_remain_measured_without_consuming_selected_budget() {
    let mut memory = setup();
    grant(&mut memory, "i", "large", '6', 16 * 1024 * 1024);
    let mut cmd = command(&memory, "c");
    cmd.payload["inventory_grant_ids"] = json!(["source", "large"]);
    cmd.payload["excluded_ids"] = json!(["grant:large"]);
    cmd.preconditions.insert("scientific_grant:large".into(), 1);
    let bindings = context::capture(&cmd, &memory).unwrap();
    assert_eq!(
        bindings
            .inventory
            .iter()
            .find(|i| i.id == "grant:large")
            .unwrap()
            .source_bytes,
        16 * 1024 * 1024
    );
    cmd.payload["excluded_ids"] = json!([]);
    cmd.payload["ordered_ids"] = json!(["scientific_head", "grant:large"]);
    assert!(context::capture(&cmd, &memory).is_err());
    cmd.payload["ordered_ids"] = json!([]);
    cmd.payload["pinned_ids"] = json!([]);
    cmd.payload["max_source_bytes"] = json!(1);
    assert!(context::capture(&cmd, &memory).is_err());
}

#[test]
fn selection_policy_is_closed_explicit_and_bounded_for_both_routes() {
    let memory = setup();
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let mut cmd = command(&memory, "c");
        cmd.payload["route"] = json!(route);
        context::capture(&cmd, &memory).unwrap();
    }
    for (field, value) in [
        ("route", json!("fallback")),
        ("max_source_bytes", json!(1048577)),
        ("max_output_tokens", json!(0)),
        ("max_output_tokens", json!(65537)),
        ("message_ids", json!([])),
        ("message_ids", json!(["first", "first"])),
        ("inventory_grant_ids", json!(["source", "source"])),
        ("ordered_ids", json!(["grant:missing"])),
        ("ordered_ids", json!(["scientific_head", "scientific_head"])),
        ("pinned_ids", json!(["grant:source", "grant:source"])),
        ("excluded_ids", json!(["scientific_head"])),
    ] {
        let mut cmd = command(&memory, "c");
        cmd.payload[field] = value;
        assert!(lab_core::validate_envelope(&cmd).is_err(), "{field}");
    }
    let mut cmd = command(&memory, "c");
    cmd.payload["ordered_ids"] = json!(["grant:source"]);
    assert!(lab_core::validate_envelope(&cmd).is_err());
}

#[test]
fn context_retention_is_available_while_exploring_or_paused_and_preserves_work() {
    let mut memory = setup();
    memory.ordinary(&envelope("queue.enqueue",json!({"item_id":"q","investigation_id":"i","operation":"fixture","arguments":{},"after":[]})));
    let pause = memory.bound("lab.pause", json!({"paused":true}), &["lab:control"]);
    memory.ordinary(&pause);
    let before = memory.0.clone();
    let cmd = command(&memory, "c");
    let proof = evidence(context::capture(&cmd, &memory).unwrap());
    let transition = context::decide(&cmd, &memory, &proof).unwrap();
    assert_eq!(
        transition.writes[0].data["status"],
        json!("retained_unsent")
    );
    memory.apply(transition);
    for (key, value) in before {
        assert_eq!(memory.0[&key], value);
    }
    assert!(context::decide(&cmd, &memory, &proof).is_err());
}

#[test]
fn compiled_reference_sizes_and_identity_are_validated_without_claiming_delivery() {
    let memory = setup();
    let cmd = command(&memory, "c");
    let proof = evidence(context::capture(&cmd, &memory).unwrap());
    for (field, value) in [
        ("request_bytes", json!(0)),
        ("request_bytes", json!(4194305)),
        ("manifest_bytes", json!(16777217)),
        ("manifest_sha256", json!("bad")),
        ("compiler_version", json!("")),
    ] {
        let mut encoded = serde_json::to_value(&proof).unwrap();
        encoded[field] = value;
        let forged = serde_json::from_value(encoded).unwrap();
        assert!(context::decide(&cmd, &memory, &forged).is_err(), "{field}");
    }
}
