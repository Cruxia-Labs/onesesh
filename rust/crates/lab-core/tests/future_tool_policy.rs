//! Pure capability metadata fixtures, not proof of artifact custody or dispatch.
use lab_core::{investigator_tools as tools, science, Entity, Envelope, LabError, StateReader};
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
    fn command(&self, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: "fixture".into(),
            expected_head: None,
            command_type: kind.into(),
            payload,
            preconditions: keys
                .iter()
                .map(|k| ((*k).into(), self.0.get(*k).map_or(0, |e| e.version)))
                .collect(),
        }
    }
    fn apply(&mut self, kind: &str, payload: Value, keys: &[&str]) {
        let command = self.command(kind, payload, keys);
        for e in lab_core::decide(&command, self).unwrap().writes {
            self.0.insert(e.key.clone(), e);
        }
    }
    fn grant(&mut self, id: &str, owner: &str, digest: &str, active: bool) {
        let key = format!("scientific_grant:{id}");
        let command=self.command("science.grant",json!({"grant_id":id,"investigation_id":owner,"artifact_sha256":digest,"active":active}),&[&key]);
        let evidence = if active {
            science::Evidence::Object(science::ObjectBinding {
                artifact_sha256: digest.into(),
                size_bytes: 10,
            })
        } else {
            science::Evidence::None
        };
        for e in science::decide(&command, self, &evidence).unwrap().writes {
            self.0.insert(e.key.clone(), e);
        }
    }
}
fn fixture() -> Memory {
    let mut m = Memory::default();
    m.apply("session.create", json!({"session_id":"s"}), &[]);
    for id in ["i", "other"] {
        m.apply(
            "investigation.create",
            json!({"session_id":"s","investigation_id":id,"question":"Evaluate the next model."}),
            &[],
        );
    }
    m.apply(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":"a".repeat(64)}),
        &["investigation:i"],
    );
    m.grant("source", "i", &"b".repeat(64), true);
    m
}
fn policy() -> tools::ToolPolicy {
    tools::ToolPolicy {
        schema_version: 1,
        profile: "lab_read_tools_v1".into(),
        evidence_grant_ids: vec!["source".into()],
        executions: vec![],
        max_result_bytes: 1024,
        experiment_permit_ids: vec![],
        record_ids: vec![],
    }
}

#[test]
fn capability_snapshot_is_read_only_current_and_cannot_revive_old_grants() {
    let mut m = fixture();
    let before = m.0.clone();
    let (frozen, facts) = tools::capture_future_policy(&m, "i", &policy()).unwrap();
    assert_eq!(m.0, before);
    assert_eq!(frozen.grants[0].version, 1);
    assert_eq!(
        facts.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(),
        vec!["investigation:i", "scientific_grant:source"]
    );
    assert!(tools::validate_future_policy_current(&m, "i", &frozen).is_ok());
    m.grant("source", "i", &"b".repeat(64), false);
    assert!(tools::validate_future_policy_current(&m, "i", &frozen).is_err());
    m.grant("source", "i", &"b".repeat(64), true);
    assert!(tools::validate_future_policy_current(&m, "i", &frozen).is_err());
    assert_eq!(
        tools::capture_future_policy(&m, "i", &policy())
            .unwrap()
            .0
            .grants[0]
            .version,
        3
    );
}

#[test]
fn plan_changes_and_checkpoint_classification_invalidate_frozen_capabilities() {
    let mut m = fixture();
    let (frozen, _) = tools::capture_future_policy(&m, "i", &policy()).unwrap();
    m.apply(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":"c".repeat(64)}),
        &["investigation:i"],
    );
    assert!(tools::validate_future_policy_current(&m, "i", &frozen).is_err());
    let (fresh, _) = tools::capture_future_policy(&m, "i", &policy()).unwrap();
    // A typed restriction may be published after this snapshot was prepared.
    let digest = "b".repeat(64);
    let key = format!("provider_restricted_artifact:{digest}");
    m.0.insert(key.clone(),Entity{key,kind:"provider_restricted_artifact".into(),version:1,
        data:json!({"artifact_sha256":digest,"size_bytes":10,"classification":"restricted_tiny_checkpoint_input_v1"})});
    assert!(tools::validate_future_policy_current(&m, "i", &fresh).is_err());
}

#[test]
fn unavailable_foreign_and_forged_policy_bindings_are_rejected() {
    let mut m = fixture();
    m.grant("foreign", "other", &"d".repeat(64), true);
    let mut foreign = policy();
    foreign.evidence_grant_ids = vec!["foreign".into()];
    assert!(tools::capture_future_policy(&m, "i", &foreign).is_err());
    let (mut frozen, _) = tools::capture_future_policy(&m, "i", &policy()).unwrap();
    frozen.grants.clear();
    assert!(tools::validate_future_policy_current(&m, "i", &frozen).is_err());
    let mut missing = policy();
    missing.schema_version = 2;
    missing.profile = "lab_owned_experiments_v1".into();
    missing.experiment_permit_ids = vec!["not-admitted".into()];
    assert!(tools::capture_future_policy(&m, "i", &missing).is_err());
}

#[test]
fn new_policy_command_is_closed_and_cannot_use_generic_transition_authority() {
    let m = fixture();
    let payload = json!({"investigator_id":"one","batch_id":"batch","prepared_turn_id":"next","tool_policy":policy()});
    let command = m.command("investigator.prepare_next_policy", payload, &[]);
    assert!(tools::validate(&command).is_ok());
    assert!(matches!(
        tools::request(&command).unwrap(),
        tools::Command::Prepare(tools::Prepare {
            tool_policy: Some(_),
            ..
        })
    ));
    assert!(lab_core::decide(&command, &m).is_err());
    let mut offer = command.clone();
    offer.command_type = tools::PREPARE_PERMIT_OFFER.into();
    assert!(tools::is_command(&offer.command_type) && tools::validate(&offer).is_ok());
    assert!(lab_core::decide(&offer, &m).is_err());
    let mut wrong = command.clone();
    wrong.payload["verified"] = json!(true);
    assert!(tools::validate(&wrong).is_err());
    let mut missing = command.clone();
    missing
        .payload
        .as_object_mut()
        .unwrap()
        .remove("tool_policy");
    assert!(tools::validate(&missing).is_err());
    let mut old = command;
    old.command_type = "investigator.prepare_next".into();
    assert!(tools::validate(&old).is_err());
}
