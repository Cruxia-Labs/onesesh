//! Pure gate tests use generated metadata and the existing typed classification
//! helper. No arbitrary callback, operational store or scientific computation.
use lab_core::{records, science, tiny, Entity, Envelope, LabError, StateReader};
use serde_json::{json, Value};
use std::collections::BTreeMap;
#[derive(Default)]
struct Memory(BTreeMap<String, Entity>);
impl StateReader for Memory {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        Ok(self.0.get(key).cloned())
    }
}
impl Memory {
    fn apply(&mut self, writes: Vec<Entity>) {
        for e in writes {
            self.0.insert(e.key.clone(), e);
        }
    }
    fn cmd(&self, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: "fixture-command".into(),
            expected_head: None,
            preconditions: keys
                .iter()
                .map(|k| ((*k).into(), self.0.get(*k).map_or(0, |e| e.version)))
                .collect(),
            command_type: kind.into(),
            payload,
        }
    }
}
fn fixture() -> (Memory, Envelope, records::RecordDocument) {
    let mut m = Memory::default();
    for (kind, payload) in [
        ("session.create", json!({"session_id":"s"})),
        (
            "investigation.create",
            json!({"session_id":"s","investigation_id":"i","question":"Classification race"}),
        ),
    ] {
        let c = m.cmd(kind, payload, &[]);
        let t = lab_core::decide(&c, &m).unwrap();
        m.apply(t.writes);
    }
    let c=m.cmd("science.grant",json!({"grant_id":"doc","investigation_id":"i","artifact_sha256":"a".repeat(64),"active":true}),&["scientific_grant:doc"]);
    let t = science::decide(
        &c,
        &m,
        &science::Evidence::Object(science::ObjectBinding {
            artifact_sha256: "a".repeat(64),
            size_bytes: 100,
        }),
    )
    .unwrap();
    m.apply(t.writes);
    let c=m.cmd("record.publish",json!({"record_id":"record","investigation_id":"i","document_sha256":"a".repeat(64),"grant_ids":["doc"]}),&["scientific_registry:i","scientific_record:record","scientific_grant:doc"]);
    let d = records::RecordDocument {
        schema_version: 1,
        kind: records::RecordKind::Observation,
        statement: "Opaque generated test input, not numerical evidence".into(),
        sources: vec![],
        dependencies: vec![],
        revises: None,
    };
    (m, c, d)
}
fn classify(m: &mut Memory) {
    let input = tiny::TinyInstrument {
        schema_version: 1,
        profile: tiny::PROFILE.into(),
        adapter_release_sha256: "b".repeat(64),
        timeout_seconds: 30,
        inputs: vec![tiny::TinyInput {
            role: "checkpoint".into(),
            artifact_sha256: "a".repeat(64),
            size_bytes: 100,
            grant_id: "doc".into(),
        }],
        outputs: vec![tiny::TinyOutput {
            slot: "adapter_result".into(),
            maximum_bytes: 100,
            required_on_success: true,
        }],
    };
    let grants = vec![science::GrantBinding {
        grant_id: "doc".into(),
        artifact_sha256: "a".repeat(64),
        version: 1,
    }];
    let writes = lab_core::disclosure::tiny_input_restrictions(m, &input, &grants).unwrap();
    m.apply(writes);
}
#[test]
fn preexisting_restriction_is_captured_without_caller_marker_precondition() {
    let (mut m, c, d) = fixture();
    classify(&mut m);
    let snapshot = records::snapshot(&c, &m).unwrap();
    assert!(snapshot
        .entity(&format!("provider_restricted_artifact:{}", "a".repeat(64)))
        .unwrap()
        .is_some());
    assert!(records::plan(&c, &snapshot, Some(&d), None, 100).is_err());
}
#[test]
fn classification_after_snapshot_invalidates_commit_without_artifact_or_state_changes() {
    let (mut m, c, d) = fixture();
    let snapshot = records::snapshot(&c, &m).unwrap();
    let plan = records::plan(&c, &snapshot, Some(&d), None, 100).unwrap();
    let evidence = records::Evidence {
        snapshot,
        plan,
        document: Some(d),
        decision: None,
        assessment: None,
    };
    classify(&mut m);
    let before = m.0.clone();
    assert!(records::decide(&c, &m, &evidence).is_err());
    assert_eq!(m.0, before);
    assert!(!m.0.contains_key("scientific_record:record"));
}

fn exact_grant(m: &mut Memory, id: &str, hash: &str, active: bool) {
    let c = m.cmd(
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[&format!("scientific_grant:{id}")],
    );
    let proof = if active {
        science::Evidence::Object(science::ObjectBinding {
            artifact_sha256: hash.into(),
            size_bytes: 100,
        })
    } else {
        science::Evidence::None
    };
    let t = science::decide(&c, m, &proof).unwrap();
    m.apply(t.writes);
}
fn publish_core(m: &mut Memory, c: &Envelope, d: records::RecordDocument) {
    let snapshot = records::snapshot(c, m).unwrap();
    let plan = records::plan(c, &snapshot, Some(&d), None, 100).unwrap();
    assert!(plan.assessment_id.is_none());
    let t = records::decide(
        c,
        m,
        &records::Evidence {
            snapshot,
            plan,
            document: Some(d),
            decision: None,
            assessment: None,
        },
    )
    .unwrap();
    m.apply(t.writes);
}
#[test]
fn native_history_restriction_reaches_record_and_arbitrary_derived_artifact_reference() {
    let (mut m, mut c, mut d) = fixture();
    // Generated core metadata only. Store verifies genuine native histories;
    // this pure fixture tests the disclosure transition after that verification.
    let history = "c".repeat(64);
    exact_grant(&mut m, "native-request", &"e".repeat(64), true);
    let prep = science::PreparationData {
        preparation_id: "native".into(),
        investigation_id: "i".into(),
        head_version: 1,
        history_sha256: "d".repeat(64),
        request_sha256: "e".repeat(64),
        semantics_version: science::SEMANTICS_VERSION.into(),
        profile: science::PROFILE.into(),
        grant_bindings: vec![science::GrantBinding {
            grant_id: "native-request".into(),
            artifact_sha256: "e".repeat(64),
            version: 1,
        }],
        accepted_plan_sha256: "f".repeat(64),
        status: science::PreparationStatus::Activated,
        candidate_sha256: Some("1".repeat(64)),
        verification_report_sha256: Some("2".repeat(64)),
        result_history_sha256: Some(history.clone()),
    };
    m.apply(vec![Entity {
        key: "scientific_preparation:native".into(),
        kind: "scientific_preparation".into(),
        version: 2,
        data: serde_json::to_value(prep).unwrap(),
    }]);
    c.preconditions
        .insert("scientific_preparation:native".into(), 2);
    c.preconditions
        .insert("scientific_grant:native-request".into(), 1);
    d.sources.push(records::Source::NativeConcept {
        preparation_id: "native".into(),
        preparation_version: 2,
        concept_id: "00000000-0000-0000-0000-000000000001".into(),
    });
    publish_core(&mut m, &c, d.clone());
    let second = "b".repeat(64);
    exact_grant(&mut m, "second-doc", &second, true);
    let c2 = m.cmd("record.publish",json!({"record_id":"second","investigation_id":"i","document_sha256":second,"grant_ids":["doc","second-doc"]}),&["scientific_registry:i","scientific_record:second","scientific_grant:doc","scientific_grant:second-doc"]);
    d.sources = vec![records::Source::Artifact {
        grant_id: "doc".into(),
    }];
    publish_core(&mut m, &c2, d);
    assert!(records::current_record_access(&m, "record").is_ok());
    assert!(records::current_record_access(&m, "second").is_ok());
    exact_grant(&mut m, "history-role", &history, true);
    let instrument = tiny::TinyInstrument {
        schema_version: 1,
        profile: tiny::PROFILE.into(),
        adapter_release_sha256: "b".repeat(64),
        timeout_seconds: 30,
        inputs: vec![tiny::TinyInput {
            role: "checkpoint".into(),
            artifact_sha256: history.clone(),
            size_bytes: 100,
            grant_id: "history-role".into(),
        }],
        outputs: vec![tiny::TinyOutput {
            slot: "adapter_result".into(),
            maximum_bytes: 100,
            required_on_success: true,
        }],
    };
    let writes = lab_core::disclosure::tiny_input_restrictions(
        &m,
        &instrument,
        &[science::GrantBinding {
            grant_id: "history-role".into(),
            artifact_sha256: history,
            version: 1,
        }],
    )
    .unwrap();
    m.apply(writes);
    let before = m.0.clone();
    assert!(records::current_record_access(&m, "record").is_err());
    assert!(records::current_record_access(&m, "second").is_err());
    assert!(lab_core::disclosure::require_disclosable(&m, &second).is_err());
    assert_eq!(m.0, before);
}
#[test]
fn newly_discovered_derived_requirement_invalidates_prior_record_snapshot() {
    let (mut m, c, d) = fixture();
    let snapshot = records::snapshot(&c, &m).unwrap();
    let plan = records::plan(&c, &snapshot, Some(&d), None, 100).unwrap();
    let evidence = records::Evidence {
        snapshot,
        plan,
        document: Some(d),
        decision: None,
        assessment: None,
    };
    // Another qualified producer learns provenance of these exact bytes. No
    // caller CAS named this formerly absent index; the proof must still stale.
    let source = "b".repeat(64);
    exact_grant(&mut m, "new-source", &source, true);
    let writes = lab_core::disclosure::derived_requirements(
        &m,
        &"a".repeat(64),
        100,
        &[science::GrantBinding {
            grant_id: "new-source".into(),
            artifact_sha256: source,
            version: 1,
        }],
        &[],
    )
    .unwrap();
    m.apply(writes);
    let before = m.0.clone();
    assert!(records::decide(&c, &m, &evidence).is_err());
    assert_eq!(m.0, before);
    assert!(!m.0.contains_key("scientific_record:record"));
}
#[test]
fn self_and_cyclic_derived_edges_check_every_original_grant_without_refreshing_aliases() {
    let (mut m, _, _) = fixture();
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    exact_grant(&mut m, "other", &b, true);
    let writes = lab_core::disclosure::derived_requirements(
        &m,
        &a,
        100,
        &[science::GrantBinding {
            grant_id: "doc".into(),
            artifact_sha256: a.clone(),
            version: 1,
        }],
        std::slice::from_ref(&b),
    )
    .unwrap();
    m.apply(writes);
    let writes = lab_core::disclosure::derived_requirements(
        &m,
        &b,
        100,
        &[science::GrantBinding {
            grant_id: "other".into(),
            artifact_sha256: b.clone(),
            version: 1,
        }],
        std::slice::from_ref(&a),
    )
    .unwrap();
    m.apply(writes);
    assert!(lab_core::disclosure::require_disclosable(&m, &a).is_ok());
    let original =
        m.0.get(&format!("derived_artifact_requirements:{a}"))
            .unwrap()
            .clone();
    assert!(
        lab_core::disclosure::derived_requirements(&m, &a, 100, &[], &[])
            .unwrap()
            .is_empty()
    );
    assert_eq!(m.0.get(&original.key), Some(&original));
    exact_grant(&mut m, "other", &b, false);
    assert!(lab_core::disclosure::require_disclosable(&m, &a).is_err());
    assert!(lab_core::disclosure::require_disclosable(&m, &b).is_err());
    exact_grant(&mut m, "other", &b, true);
    // Reactivation is a new version, not permission to rewrite original exposure.
    assert!(lab_core::disclosure::require_disclosable(&m, &a).is_err());
    assert!(lab_core::disclosure::derived_requirements(&m, &b, 100, &[], &[]).is_err());
}
