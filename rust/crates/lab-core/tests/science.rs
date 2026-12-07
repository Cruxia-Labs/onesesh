use lab_core::{
    decide, science::*, validate_envelope, Entity, Envelope, LabError, StateReader, Transition,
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
    fn ordinary(&mut self, envelope: &Envelope) {
        self.apply(decide(envelope, self).unwrap());
    }
    fn scientific(&mut self, envelope: &Envelope, evidence: &Evidence) -> Transition {
        let transition = lab_core::science::decide(envelope, self, evidence).unwrap();
        self.apply(transition.clone());
        transition
    }
    fn version(&self, key: &str) -> u64 {
        self.0.get(key).map(|v| v.version).unwrap_or(0)
    }
    fn bound(&self, command_type: &str, payload: Value, keys: &[&str]) -> Envelope {
        let mut envelope = command(command_type, payload);
        for key in keys {
            envelope
                .preconditions
                .insert((*key).into(), self.version(key));
        }
        envelope
    }
}
fn hash(c: char) -> String {
    c.to_string().repeat(64)
}
fn command(kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: "fixed_command".into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}
fn genesis() -> Evidence {
    Evidence::Genesis(GenesisBinding {
        history_sha256: hash('0'),
        history_bytes: 33,
        state_hash: hash('1'),
        full_state_sha256: hash('2'),
        semantics_version: SEMANTICS_VERSION.into(),
        profile: PROFILE.into(),
    })
}
fn request(history: char, request: char) -> Evidence {
    Evidence::Request(RequestBinding {
        history_sha256: hash(history),
        request_sha256: hash(request),
        semantics_version: SEMANTICS_VERSION.into(),
        profile: PROFILE.into(),
    })
}
fn change() -> Evidence {
    Evidence::Change(ChangeBinding {
        input_history_sha256: hash('0'),
        input_request_sha256: hash('3'),
        candidate_sha256: hash('4'),
        verification_report_sha256: hash('5'),
        result_history_sha256: hash('6'),
        result_history_bytes: 1000,
        state_hash: hash('7'),
        full_state_sha256: hash('8'),
        semantics_version: SEMANTICS_VERSION.into(),
        profile: PROFILE.into(),
    })
}
fn active() -> Memory {
    let mut memory = Memory::default();
    memory.ordinary(&command("session.create", json!({"session_id":"s"})));
    memory.ordinary(&command("investigation.create", json!({"session_id":"s","investigation_id":"i","question":"Does the intervention improve retention?"})));
    let accept = memory.bound(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":hash('a')}),
        &["investigation:i"],
    );
    memory.ordinary(&accept);
    let mode = memory.bound(
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        &["investigation:i"],
    );
    memory.ordinary(&mode);
    let initialize = memory.bound(
        "science.initialize",
        json!({"investigation_id":"i","history_sha256":hash('0')}),
        &["scientific_head:i"],
    );
    memory.scientific(&initialize, &genesis());
    grant(&mut memory, "request", '3');
    memory
}
fn grant(memory: &mut Memory, id: &str, artifact: char) {
    let envelope = memory.bound("science.grant", json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash(artifact),"active":true}), &[&format!("scientific_grant:{id}")]);
    memory.scientific(
        &envelope,
        &Evidence::Object(ObjectBinding {
            artifact_sha256: hash(artifact),
            size_bytes: 100,
        }),
    );
}
fn admission(memory: &Memory, id: &str) -> Envelope {
    memory.bound("science.admit", json!({"preparation_id":id,"investigation_id":"i","request_sha256":hash('3'),"grant_ids":["request"]}), &[&format!("scientific_preparation:{id}"), "scientific_head:i", "scientific_grant:request"])
}
fn admitted() -> Memory {
    let mut memory = active();
    let admission = admission(&memory, "p");
    memory.scientific(&admission, &request('0', '3'));
    memory
}
fn activation(memory: &Memory, id: &str) -> Envelope {
    memory.bound(
        "science.activate",
        json!({"preparation_id":id,"candidate_sha256":hash('4')}),
        &[&format!("scientific_preparation:{id}")],
    )
}
fn revoke(memory: &mut Memory, id: &str, artifact: char) {
    let envelope = memory.bound("science.grant", json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash(artifact),"active":false}), &[&format!("scientific_grant:{id}")]);
    memory.scientific(&envelope, &Evidence::None);
}

#[test]
fn generic_reducer_rejects_every_scientific_command_before_state_access() {
    struct NoReads;
    impl StateReader for NoReads {
        fn entity(&self, _: &str) -> Result<Option<Entity>, LabError> {
            panic!("ordinary path must not inspect scientific state")
        }
    }
    for envelope in [
        command(
            "science.initialize",
            json!({"investigation_id":"i","history_sha256":hash('0')}),
        ),
        command(
            "science.grant",
            json!({"grant_id":"g","investigation_id":"i","artifact_sha256":hash('0'),"active":true}),
        ),
        command(
            "science.admit",
            json!({"preparation_id":"p","investigation_id":"i","request_sha256":hash('0'),"grant_ids":["g"]}),
        ),
        command(
            "science.activate",
            json!({"preparation_id":"p","candidate_sha256":hash('0')}),
        ),
    ] {
        validate_envelope(&envelope).unwrap();
        assert!(matches!(
            decide(&envelope, &NoReads),
            Err(LabError::Invalid(_))
        ));
    }
}

#[test]
fn caller_proof_and_unknown_fields_are_not_accepted() {
    let mut envelope = command(
        "science.activate",
        json!({"preparation_id":"p","candidate_sha256":hash('4')}),
    );
    for key in ["verified", "evidence", "verification_report_sha256"] {
        envelope.payload[key] = json!(true);
        assert!(validate_envelope(&envelope).is_err());
        envelope.payload.as_object_mut().unwrap().remove(key);
    }
    let memory = admitted();
    assert!(
        lab_core::science::decide(&activation(&memory, "p"), &memory, &Evidence::None).is_err()
    );
}

#[test]
fn initialize_requires_absence_explicit_version_and_matching_verified_genesis() {
    let mut memory = active();
    memory.0.remove("scientific_head:i");
    let mut envelope = command(
        "science.initialize",
        json!({"investigation_id":"i","history_sha256":hash('0')}),
    );
    assert!(lab_core::science::decide(&envelope, &memory, &genesis()).is_err());
    envelope.preconditions.insert("scientific_head:i".into(), 0);
    envelope.payload["history_sha256"] = json!(hash('f'));
    assert!(lab_core::science::decide(&envelope, &memory, &genesis()).is_err());
    envelope.payload["history_sha256"] = json!(hash('0'));
    memory.scientific(&envelope, &genesis());
    envelope.preconditions.insert("scientific_head:i".into(), 1);
    assert!(lab_core::science::decide(&envelope, &memory, &genesis()).is_err());
}

#[test]
fn granting_requires_owned_object_and_immutable_artifact_identity() {
    let memory = active();
    let mut envelope = memory.bound("science.grant", json!({"grant_id":"request","investigation_id":"i","artifact_sha256":hash('3'),"active":true}), &["scientific_grant:request"]);
    for evidence in [
        Evidence::None,
        Evidence::Object(ObjectBinding {
            artifact_sha256: hash('f'),
            size_bytes: 100,
        }),
        Evidence::Object(ObjectBinding {
            artifact_sha256: hash('3'),
            size_bytes: 101,
        }),
    ] {
        assert!(lab_core::science::decide(&envelope, &memory, &evidence).is_err());
    }
    envelope.payload["artifact_sha256"] = json!(hash('b'));
    assert!(lab_core::science::decide(
        &envelope,
        &memory,
        &Evidence::Object(ObjectBinding {
            artifact_sha256: hash('b'),
            size_bytes: 100
        })
    )
    .is_err());
}

#[test]
fn revocation_needs_no_object_read_or_verification_and_preserves_record() {
    let mut memory = active();
    let old = scientific_grant(&memory, "request").unwrap();
    revoke(&mut memory, "request", '3');
    let (entity, data) = scientific_grant(&memory, "request").unwrap();
    assert_eq!(entity.version, old.0.version + 1);
    assert_eq!(data.artifact_sha256, old.1.artifact_sha256);
    assert_eq!(data.size_bytes, old.1.size_bytes);
    assert!(!data.active);
}

#[test]
fn admission_requires_current_head_and_every_grant_precondition() {
    let memory = active();
    let original = admission(&memory, "p");
    for key in [
        "scientific_head:i",
        "scientific_grant:request",
        "scientific_preparation:p",
    ] {
        let mut envelope = original.clone();
        envelope.preconditions.remove(key);
        assert!(lab_core::science::decide(&envelope, &memory, &request('0', '3')).is_err());
    }
    let mut stale = original;
    stale.preconditions.insert("scientific_head:i".into(), 0);
    assert!(matches!(
        lab_core::science::decide(&stale, &memory, &request('0', '3')),
        Err(LabError::Conflict(_))
    ));
}

#[test]
fn admission_cannot_omit_request_grant_or_use_another_investigations_grant() {
    let mut memory = active();
    grant(&mut memory, "other", 'b');
    let mut envelope = admission(&memory, "p");
    envelope.payload["grant_ids"] = json!(["other"]);
    envelope
        .preconditions
        .insert("scientific_grant:other".into(), 1);
    assert!(lab_core::science::decide(&envelope, &memory, &request('0', '3')).is_err());
    // Represents a separately created valid grant belonging to another scope.
    memory.0.get_mut("scientific_grant:request").unwrap().data["investigation_id"] =
        json!("other_investigation");
    assert!(
        lab_core::science::decide(&admission(&memory, "p"), &memory, &request('0', '3')).is_err()
    );
}

#[test]
fn admitted_input_history_and_semantic_profile_are_exact() {
    let memory = active();
    let envelope = admission(&memory, "p");
    for evidence in [
        request('f', '3'),
        request('0', 'f'),
        Evidence::Request(RequestBinding {
            history_sha256: hash('0'),
            request_sha256: hash('3'),
            semantics_version: "future_semantics".into(),
            profile: PROFILE.into(),
        }),
    ] {
        assert!(lab_core::science::decide(&envelope, &memory, &evidence).is_err());
    }
}

#[test]
fn pause_and_mode_changes_stop_admission_but_allow_previously_admitted_activation() {
    for mode in ["planning", "exploration"] {
        let mut memory = admitted();
        let pause = memory.bound("lab.pause", json!({"paused":true}), &["lab:control"]);
        memory.ordinary(&pause);
        let change_mode = memory.bound(
            "investigation.mode",
            json!({"investigation_id":"i","mode":mode}),
            &["investigation:i"],
        );
        memory.ordinary(&change_mode);
        assert!(lab_core::science::decide(
            &admission(&memory, "later"),
            &memory,
            &request('0', '3')
        )
        .is_err());
        let activate = activation(&memory, "p");
        let result = memory.scientific(&activate, &change());
        assert_eq!(result.outcome["activated"], json!(true));
        assert_eq!(memory.0["lab:control"].data["paused"], json!(true));
    }
}

#[test]
fn accepted_plan_changes_block_activation_even_if_mode_still_executes() {
    let mut memory = admitted();
    let accept = memory.bound(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":hash('b')}),
        &["investigation:i"],
    );
    memory.ordinary(&accept);
    assert!(lab_core::science::decide(&activation(&memory, "p"), &memory, &change()).is_err());
}

#[test]
fn revoked_or_regranted_sources_block_admitted_activation() {
    let mut memory = admitted();
    revoke(&mut memory, "request", '3');
    let activate = activation(&memory, "p");
    assert!(lab_core::science::decide(&activate, &memory, &change()).is_err());
    grant(&mut memory, "request", '3');
    assert!(lab_core::science::decide(&activate, &memory, &change()).is_err());
}

#[test]
fn every_change_binding_must_match_the_admitted_request_and_candidate() {
    let memory = admitted();
    for field in [
        "input_history_sha256",
        "input_request_sha256",
        "candidate_sha256",
        "semantics_version",
        "profile",
    ] {
        let mut encoded = serde_json::to_value(change()).unwrap();
        encoded["binding"][field] = json!(hash('f'));
        let evidence = serde_json::from_value(encoded).unwrap();
        assert!(
            lab_core::science::decide(&activation(&memory, "p"), &memory, &evidence).is_err(),
            "{field}"
        );
    }
}

#[test]
fn sibling_preparations_cannot_both_activate_and_loser_stays_admitted() {
    let mut memory = admitted();
    let sibling = admission(&memory, "sibling");
    memory.scientific(&sibling, &request('0', '3'));
    let first = activation(&memory, "p");
    memory.scientific(&first, &change());
    assert!(matches!(
        lab_core::science::decide(&activation(&memory, "sibling"), &memory, &change()),
        Err(LabError::Conflict(_))
    ));
    assert_eq!(
        scientific_preparation(&memory, "sibling").unwrap().1.status,
        PreparationStatus::Admitted
    );
    assert_eq!(current_scientific_head(&memory, "i").unwrap().0.version, 2);
}

#[test]
fn activation_is_deterministic_for_replay_and_never_touches_other_operational_state() {
    let mut memory = admitted();
    memory.ordinary(&command("queue.enqueue", json!({"item_id":"work","investigation_id":"i","operation":"fixture","arguments":{},"after":[]})));
    let original = memory.clone();
    let envelope = activation(&memory, "p");
    let first = lab_core::science::decide(&envelope, &memory, &change()).unwrap();
    let replay = lab_core::science::decide(&envelope, &original, &change()).unwrap();
    assert_eq!(first, replay);
    assert_eq!(first.writes.len(), 2);
    assert!(first
        .writes
        .iter()
        .all(|e| e.kind == "scientific_head" || e.kind == "scientific_preparation"));
    memory.apply(first);
    for (key, entity) in &original.0 {
        if key != "scientific_head:i" && key != "scientific_preparation:p" {
            assert_eq!(memory.0[key], *entity);
        }
    }
    // Receipt-level idempotence belongs to Store. Reducer re-execution is barred.
    assert!(lab_core::science::decide(&envelope, &memory, &change()).is_err());
    assert!(lab_core::science::decide(&activation(&memory, "p"), &memory, &change()).is_err());
}

#[test]
fn next_admission_inherits_prior_grants_even_when_caller_omits_them() {
    let mut memory = admitted();
    let envelope = activation(&memory, "p");
    memory.scientific(&envelope, &change());
    grant(&mut memory, "next", '9');
    let mut next = memory.bound("science.admit", json!({"preparation_id":"next","investigation_id":"i","request_sha256":hash('9'),"grant_ids":["next"]}), &["scientific_preparation:next","scientific_head:i","scientific_grant:next"]);
    assert!(lab_core::science::decide(&next, &memory, &request('6', '9')).is_err());
    next.preconditions
        .insert("scientific_grant:request".into(), 1);
    memory.scientific(&next, &request('6', '9'));
    let (_, preparation) = scientific_preparation(&memory, "next").unwrap();
    assert_eq!(
        preparation
            .grant_bindings
            .iter()
            .map(|b| b.grant_id.as_str())
            .collect::<Vec<_>>(),
        vec!["next", "request"]
    );
    revoke(&mut memory, "request", '3');
    assert!(current_scientific_head(&memory, "i").is_err());
    assert!(lab_core::science::decide(&next, &memory, &request('6', '9')).is_err());
}

#[test]
fn union_of_inherited_and_requested_grants_is_bounded() {
    let mut memory = active();
    let mut ids = vec!["request".to_owned()];
    for index in 0..63 {
        let id = format!("g{index:02}");
        grant(&mut memory, &id, 'b');
        ids.push(id);
    }
    let mut envelope = admission(&memory, "p");
    envelope.payload["grant_ids"] = json!(ids);
    for id in &ids {
        envelope
            .preconditions
            .insert(format!("scientific_grant:{id}"), 1);
    }
    memory.scientific(&envelope, &request('0', '3'));
    let activate = activation(&memory, "p");
    memory.scientific(&activate, &change());
    grant(&mut memory, "next", '9');
    let mut next = memory.bound("science.admit", json!({"preparation_id":"next","investigation_id":"i","request_sha256":hash('9'),"grant_ids":["next"]}), &["scientific_preparation:next","scientific_head:i","scientific_grant:next"]);
    for id in &ids {
        next.preconditions
            .insert(format!("scientific_grant:{id}"), 1);
    }
    assert!(lab_core::science::decide(&next, &memory, &request('6', '9')).is_err());
}

#[test]
fn corrupted_stored_bindings_are_rejected_by_typed_read_helpers() {
    let mut memory = admitted();
    let envelope = activation(&memory, "p");
    memory.scientific(&envelope, &change());
    memory.0.get_mut("scientific_head:i").unwrap().data["grant_bindings"][0]["version"] = json!(0);
    assert!(matches!(
        current_scientific_head(&memory, "i"),
        Err(LabError::Storage(_))
    ));
    memory.0.get_mut("scientific_preparation:p").unwrap().data["status"] = json!("admitted");
    assert!(matches!(
        scientific_preparation(&memory, "p"),
        Err(LabError::Storage(_))
    ));
}

#[test]
fn malformed_and_duplicate_grant_ids_fail_before_reading_state() {
    let memory = active();
    let original = admission(&memory, "p");
    for value in [
        json!([]),
        json!(["request", "request"]),
        json!(["bad/id"]),
        json!((0..65).map(|i| format!("g{i}")).collect::<Vec<_>>()),
    ] {
        let mut envelope = original.clone();
        envelope.payload["grant_ids"] = value;
        assert!(validate_envelope(&envelope).is_err());
    }
}

#[test]
fn scientific_history_byte_measurements_are_bounded_and_carried_forward() {
    let mut memory = active();
    memory.0.remove("scientific_head:i");
    let initialize = memory.bound(
        "science.initialize",
        json!({"investigation_id":"i","history_sha256":hash('0')}),
        &["scientific_head:i"],
    );
    for size in [0, MAX_ARTIFACT_BYTES + 1] {
        let mut bytes = serde_json::to_value(genesis()).unwrap();
        bytes["binding"]["history_bytes"] = json!(size);
        let proof = serde_json::from_value(bytes).unwrap();
        assert!(lab_core::science::decide(&initialize, &memory, &proof).is_err());
    }
    let mut memory = admitted();
    let activate = activation(&memory, "p");
    for size in [0, MAX_ARTIFACT_BYTES + 1] {
        let mut bytes = serde_json::to_value(change()).unwrap();
        bytes["binding"]["result_history_bytes"] = json!(size);
        let proof = serde_json::from_value(bytes).unwrap();
        assert!(lab_core::science::decide(&activate, &memory, &proof).is_err());
    }
    memory.scientific(&activate, &change());
    assert_eq!(
        current_scientific_head(&memory, "i")
            .unwrap()
            .1
            .history_bytes,
        1000
    );
}
