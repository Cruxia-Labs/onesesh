use super::*;
use crate::scientific::ScientificAdmission;
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

const QUESTION: &str = "Can I inspect the two restores?";
const BYTES: &[u8] = b"generated checkpoint evidence";

fn command(kind: &str, id: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_type: kind.into(),
        command_id: id.into(),
        payload,
        preconditions: BTreeMap::new(),
        expected_head: None,
    }
}

fn close(s: &mut Store) -> PostCampaignEpisode {
    if s.info().unwrap().sequence == 0 {
        s.execute(&command(
            "session.create",
            "source-fixture",
            json!({"session_id":"source-fixture"}),
        ))
        .unwrap();
    }
    let source = s.info().unwrap();
    let mut c = command("lab.pause", "fixture-window-close", json!({"paused":true}));
    c.preconditions.insert("lab:control".into(), 0);
    s.execute(&c).unwrap();
    PostCampaignEpisode {
        closed: s.info().unwrap(),
        close_command_id: c.command_id,
        export_source_head: source.head,
        export_source_sequence: source.sequence,
        session_id: format!("cx-session-{}", "1".repeat(64)),
        investigation_id: format!("cx-investigation-{}", "2".repeat(64)),
        question_sha256: sagrada_lab::sha256(QUESTION.as_bytes()),
        export_sha256: sagrada_lab::sha256(BYTES),
        export_bytes: BYTES.len() as u64,
    }
}
fn actions(e: &PostCampaignEpisode) -> [Envelope; 3] {
    let id = e.grant_id();
    let mut grant = command(
        "science.grant",
        &id,
        json!({"investigation_id":e.investigation_id,"grant_id":id,"active":true,
        "artifact_sha256":e.export_sha256,"provider_disclosure":false}),
    );
    grant
        .preconditions
        .insert(format!("scientific_grant:{id}"), 0);
    [
        command(
            "session.create",
            &e.session_id,
            json!({"session_id":e.session_id}),
        ),
        command(
            "investigation.create",
            &e.investigation_id,
            json!({"session_id":e.session_id,"investigation_id":e.investigation_id,"question":QUESTION}),
        ),
        grant,
    ]
}
fn grant(s: &mut Store, c: &Envelope) -> Result<crate::Receipt, LabError> {
    match s.scientific_admission(c)? {
        ScientificAdmission::Retained(r) => Ok(r),
        ScientificAdmission::Pending(p) => s.execute_scientific(p.verify()?),
    }
}
fn reopen(path: &Path, e: &PostCampaignEpisode) -> Store {
    let mut s = Store::open(path, &e.closed.generation).unwrap();
    s.bind_generated_post_campaign_episode(e.clone()).unwrap();
    s
}

#[test]
fn real_store_reopens_each_prefix_and_returns_original_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("episode.sqlite");
    let mut s = Store::create(&path, "generated").unwrap();
    let e = close(&mut s);
    let [session, investigation, g] = actions(&e);
    let control = s.entity("lab:control").unwrap();
    s.bind_generated_post_campaign_episode(e.clone()).unwrap();
    assert!(s.execute(&investigation).is_err());
    assert!(s
        .require_artifact_upload(&e.export_sha256, e.export_bytes)
        .is_err());
    let a = s.execute(&session).unwrap();
    drop(s);
    let mut s = reopen(&path, &e);
    assert_eq!(s.execute(&session).unwrap(), a);
    let b = s.execute(&investigation).unwrap();
    drop(s);
    let mut s = reopen(&path, &e);
    assert_eq!(s.execute(&investigation).unwrap(), b);
    assert!(s
        .require_artifact_upload(&e.export_sha256, e.export_bytes + 1)
        .is_err());
    assert!(s
        .require_artifact_upload(&"0".repeat(64), e.export_bytes)
        .is_err());
    s.require_artifact_upload(&e.export_sha256, e.export_bytes)
        .unwrap();
    s.artifacts().put(BYTES).unwrap();
    let mut disclose = g.clone();
    disclose.payload["provider_disclosure"] = json!(true);
    assert!(s.scientific_admission(&disclose).is_err());
    assert!(grant(&mut s, &disclose).is_err());
    let receipt = grant(&mut s, &g).unwrap();
    drop(s);
    let mut s = reopen(&path, &e);
    assert_eq!(grant(&mut s, &g).unwrap(), receipt);
    assert_eq!(s.info().unwrap().sequence, e.closed.sequence + 3);
    let source = s
        .entity(&format!("scientific_grant:{}", e.grant_id()))
        .unwrap()
        .unwrap();
    assert_eq!(source.data["provider_disclosure"], false);
    assert_eq!(s.entity("lab:control").unwrap(), control);
    assert!(s
        .execute(&command("lab.pause", "new-work", json!({"paused":false})))
        .is_err());
    assert!(s
        .require_artifact_upload(&e.export_sha256, e.export_bytes)
        .is_err());
}

#[test]
fn rejects_wrong_fence_scope_and_foreign_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fenced.sqlite");
    let mut s = Store::create(&path, "generated").unwrap();
    let e = close(&mut s);
    let [session, mut inv, mut grant] = actions(&e);
    let mut other = e.clone();
    other.closed.head = "0".repeat(64);
    assert!(s.bind_generated_post_campaign_episode(other).is_err());
    let mut fork = e.clone();
    fork.export_source_head = fork.closed.head.clone();
    assert!(s.bind_generated_post_campaign_episode(fork).is_err());
    inv.payload["question"] = json!("different question");
    assert!(e.check_command(&inv).is_err());
    grant.payload["artifact_sha256"] = json!("0".repeat(64));
    assert!(e.check_command(&grant).is_err());
    let mut changed = session;
    changed.expected_head = Some(e.closed.head.clone());
    assert!(e.check_command(&changed).is_err());
    let other = command("session.create", "old-other", json!({"session_id":"other"}));
    s.execute(&other).unwrap();
    assert!(s.bind_generated_post_campaign_episode(e).is_err());
}

#[test]
fn rejects_preexisting_out_of_order_id_and_checks_existing_object_size() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(&dir.path().join("other.sqlite"), "generated").unwrap();
    let fixed_id = format!("cx-investigation-{}", "2".repeat(64));
    s.execute(&command(
        "session.create",
        &fixed_id,
        json!({"session_id":"other"}),
    ))
    .unwrap();
    let e = close(&mut s);
    assert!(s.bind_generated_post_campaign_episode(e.clone()).is_err());
    let evidence = lab_core::science::Evidence::Object(lab_core::science::ObjectBinding {
        artifact_sha256: e.export_sha256.clone(),
        size_bytes: e.export_bytes + 1,
    });
    assert!(e.check_grant_evidence(Some(&evidence)).is_err());
}

#[test]
fn completed_prefix_is_historical_and_does_not_reinstate_a_revoked_grant() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("completed.sqlite");
    let mut s = Store::create(&path, "generated").unwrap();
    let episode = close(&mut s);
    let [session, inv, original_grant] = actions(&episode);
    s.bind_generated_post_campaign_episode(episode.clone())
        .unwrap();
    s.execute(&session).unwrap();
    s.execute(&inv).unwrap();
    let incomplete = s.info().unwrap();
    assert!(episode
        .verify_completed_prefix(&s.connection, &s.artifacts, &incomplete)
        .is_err());
    s.artifacts().put(BYTES).unwrap();
    grant(&mut s, &original_grant).unwrap();
    let finished = s.info().unwrap();
    episode
        .verify_completed_prefix(&s.connection, &s.artifacts, &finished)
        .unwrap();
    drop(s);
    // Only a disposable unrestricted test Store supplies a simulated successor.
    let mut s = Store::open(&path, &finished.generation).unwrap();
    let mut revoke = original_grant.clone();
    revoke.command_id = "generated-revocation".into();
    revoke.payload["active"] = json!(false);
    revoke
        .payload
        .as_object_mut()
        .unwrap()
        .remove("provider_disclosure");
    *revoke.preconditions.values_mut().next().unwrap() = 1;
    grant(&mut s, &revoke).unwrap();
    let mut resume = command("lab.pause", "generated-resume", json!({"paused":false}));
    resume.preconditions.insert(
        "lab:control".into(),
        s.entity("lab:control").unwrap().unwrap().version,
    );
    s.execute(&resume).unwrap();
    let tip = s.info().unwrap();
    let current = s
        .entity(&format!("scientific_grant:{}", episode.grant_id()))
        .unwrap()
        .unwrap();
    assert_eq!(current.data["active"], false);
    assert!(s
        .episode_evidence(
            &finished.generation,
            &episode.session_id,
            &episode.investigation_id,
            &episode.grant_id(),
            1
        )
        .is_err());
    assert!(episode.verify_suffix(&s.connection, &tip).is_err());
    assert!(episode
        .verify_completed_prefix(&s.connection, &s.artifacts, &tip)
        .is_err());
    let mut wrong = finished.clone();
    wrong.head = "a".repeat(64);
    assert!(episode
        .verify_completed_prefix(&s.connection, &s.artifacts, &wrong)
        .is_err());
    let empty = lab_artifacts::ArtifactStore::create(&dir.path().join("empty")).unwrap();
    assert!(episode
        .verify_completed_prefix(&s.connection, &empty, &finished)
        .is_err());
    episode
        .verify_completed_prefix(&s.connection, &s.artifacts, &finished)
        .unwrap();
    assert_eq!(s.info().unwrap(), tip);
    assert_eq!(s.entity(&current.key).unwrap().unwrap(), current);
    assert!(s.post_campaign_episode().is_none());
    s.verify().unwrap();
}
