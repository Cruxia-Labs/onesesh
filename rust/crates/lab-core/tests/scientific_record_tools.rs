//! Generated pure-state fixtures exercise permission and retrieval boundaries;
//! actual body custody and provider delivery are qualified by Store/service tests.
use lab_core::{
    investigator_tools as tools, records, science, Entity, Envelope, LabError, StateReader,
};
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
    fn command(&self, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: "generated-fixture".into(),
            expected_head: None,
            preconditions: keys
                .iter()
                .map(|k| ((*k).into(), self.0.get(*k).map_or(0, |e| e.version)))
                .collect(),
            command_type: kind.into(),
            payload,
        }
    }
    fn apply(&mut self, writes: Vec<Entity>) {
        for e in writes {
            self.0.insert(e.key.clone(), e);
        }
    }
    fn ordinary(&mut self, kind: &str, payload: Value, keys: &[&str]) {
        self.apply(
            lab_core::decide(&self.command(kind, payload, keys), self)
                .unwrap()
                .writes,
        );
    }
    fn grant(&mut self, id: &str, hash: &str, active: bool) {
        let c = self.command(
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
        self.apply(science::decide(&c, self, &proof).unwrap().writes);
    }
    fn concern(&mut self, assessment: &str) -> String {
        let id = records::review_id(assessment, "r");
        let review = records::ReviewData {
            review_id: id.clone(),
            investigation_id: "i".into(),
            record_id: "r".into(),
            assessment_id: assessment.into(),
            report_sha256: "e".repeat(64),
            reasons: vec![records::Reason {
                changed_record_id: "support".into(),
                via_record_id: "support".into(),
                dependency_kind: records::DependencyKind::Declared,
            }],
            status: records::ReviewStatus::Open,
            decision: None,
            disposition: None,
            superseding_record_id: None,
            decision_grants: vec![],
        };
        self.0.insert(
            format!("scientific_review:{id}"),
            Entity {
                key: format!("scientific_review:{id}"),
                kind: "scientific_review".into(),
                version: 1,
                data: serde_json::to_value(review).unwrap(),
            },
        );
        let state = self.0.get_mut("scientific_review_state:r").unwrap();
        state.version += 1;
        state.data["open_review_ids"]
            .as_array_mut()
            .unwrap()
            .push(json!(id));
        id
    }
}
fn fixture() -> Memory {
    let mut m = Memory::default();
    m.ordinary("session.create", json!({"session_id":"s"}), &[]);
    for id in ["i", "other"] {
        m.ordinary(
            "investigation.create",
            json!({"session_id":"s","investigation_id":id,"question":"Scoped record reading"}),
            &[],
        );
    }
    m.ordinary(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":"f".repeat(64)}),
        &["investigation:i"],
    );
    m.grant("doc", &"a".repeat(64), true);
    m.grant("source", &"b".repeat(64), true);
    let c=m.command("record.publish",json!({"record_id":"r","investigation_id":"i","document_sha256":"a".repeat(64),"grant_ids":["doc","source"]}),&["scientific_registry:i","scientific_record:r","scientific_grant:doc","scientific_grant:source"]);
    let document = records::RecordDocument {
        schema_version: 1,
        kind: records::RecordKind::Interpretation,
        statement: "An interpretation, not proof of capability".into(),
        sources: vec![records::Source::Artifact {
            grant_id: "source".into(),
        }],
        dependencies: vec![],
        revises: None,
    };
    let snapshot = records::snapshot(&c, &m).unwrap();
    let plan = records::plan(&c, &snapshot, Some(&document), None, 100).unwrap();
    let proof = records::Evidence {
        snapshot,
        plan,
        document: Some(document),
        decision: None,
        assessment: None,
    };
    m.apply(records::decide(&c, &m, &proof).unwrap().writes);
    m
}
fn policy() -> tools::ToolPolicy {
    tools::ToolPolicy {
        schema_version: 3,
        profile: tools::SCIENTIFIC_PROFILE.into(),
        evidence_grant_ids: vec![],
        executions: vec![],
        max_result_bytes: 65536,
        experiment_permit_ids: vec![],
        record_ids: vec!["r".into()],
    }
}
#[test]
fn record_capability_is_existing_same_investigation_and_does_not_freeze_reviews() {
    let mut m = fixture();
    let before = m.0.clone();
    let (future, _) = tools::capture_future_policy(&m, "i", &policy()).unwrap();
    assert_eq!(m.0, before);
    assert_eq!(future.record_scopes[0].record_id, "r");
    assert!(future.grants.is_empty()); // Capability metadata is not exposure.
    assert!(tools::capture_record_scope(&m, "other", &["r".into()]).is_err());
    assert!(tools::capture_record_scope(&m, "i", &["absent".into()]).is_err());
    m.concern("later");
    assert!(tools::validate_future_policy_current(&m, "i", &future).is_ok());
    m.grant("source", &"b".repeat(64), false);
    assert!(tools::validate_future_policy_current(&m, "i", &future).is_err());
}
#[test]
fn retrieval_binds_all_open_reviews_but_carried_snapshots_remain_historical() {
    let mut m = fixture();
    let first = m.concern("first");
    let old = tools::capture_record_read(&m, "i", "r").unwrap();
    assert_eq!(old.open_reviews.len(), 1);
    assert_eq!(old.exposure.open_reviews[0].review_id, first);
    m.concern("second");
    let next = tools::capture_record_read(&m, "i", "r").unwrap();
    assert_ne!(old, next); // A proof prepared before the new concern is stale.
    assert_eq!(next.open_reviews.len(), 2);
    let carried = vec![old.exposure.clone(), next.exposure.clone()];
    tools::check_record_exposures(&m, "i", &carried).unwrap();
    let review = m.0.get_mut(&format!("scientific_review:{first}")).unwrap();
    review.version = 2;
    review.data["status"] = json!("closed");
    let state = m.0.get_mut("scientific_review_state:r").unwrap();
    state.version += 1;
    state.data["open_review_ids"]
        .as_array_mut()
        .unwrap()
        .retain(|v| v != &json!(first));
    tools::check_record_exposures(&m, "i", &carried).unwrap();
    assert_eq!(old.exposure.open_reviews[0].version, 1);
    assert!(tools::validate_record_exposures(&[old.exposure.clone(), old.exposure]).is_err());
}
#[test]
fn late_transitive_provenance_or_revocation_changes_retrieval_and_blocks_carried_content() {
    let mut m = fixture();
    let old = tools::capture_record_read(&m, "i", "r").unwrap();
    m.grant("additional", &"c".repeat(64), true);
    let writes = lab_core::disclosure::derived_requirements(
        &m,
        &"b".repeat(64),
        100,
        &[science::GrantBinding {
            grant_id: "additional".into(),
            artifact_sha256: "c".repeat(64),
            version: 1,
        }],
        &[],
    )
    .unwrap();
    m.apply(writes);
    assert_ne!(old, tools::capture_record_read(&m, "i", "r").unwrap());
    tools::check_record_exposures(&m, "i", &[old.exposure.clone()]).unwrap();
    m.grant("additional", &"c".repeat(64), false);
    assert!(tools::capture_record_read(&m, "i", "r").is_err());
    assert!(tools::check_record_exposures(&m, "i", &[old.exposure]).is_err());
}
#[test]
fn policy_profiles_cannot_silently_enable_record_reads() {
    let mut p = policy();
    p.schema_version = 2;
    p.profile = "lab_owned_experiments_v1".into();
    assert!(p.validate().is_err());
    p.record_ids.clear();
    p.validate().unwrap();
    let old = serde_json::to_value(&p).unwrap();
    assert!(old.get("record_ids").is_none());
    let mut p = policy();
    p.record_ids.push("r".into());
    assert!(p.validate().is_err());
    let mut p = policy();
    p.record_ids = (0..17).map(|i| format!("record-{i}")).collect();
    assert!(p.validate().is_err());
}
