#[test]
fn post_campaign_episode_funded_rejects_an_already_present_wrong_export_through_the_grant_api() {
    use crate::{post_campaign_episode::PostCampaignEpisode, scientific::ScientificAdmission};

    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(&dir.path().join("generated.sqlite"), "generated-attachment").unwrap();
    let window: gpu_window::Window = serde_json::from_slice(include_bytes!(
        "../../../../lab-core/src/olmo_recovery/window-1485.json"
    )).unwrap();
    let close = window.command(true).unwrap();
    let source = s.execute(&command("generated-source", "session.create",
        json!({"session_id":"generated-source"}), None, &[])).unwrap();
    s.execute(&command(&close, "lab.pause", json!({"paused":true}), None, &[("lab:control",0)])).unwrap();
    let raw = b"generated unrelated checkpoint";
    let question = "Examine the independently read checkpoints.";
    let episode = PostCampaignEpisode {
        closed:s.info().unwrap(), close_command_id:close, export_source_head:source.head,
        export_source_sequence:source.sequence, session_id:format!("cx-session-{}", "1".repeat(64)),
        investigation_id:format!("cx-investigation-{}", "2".repeat(64)), question_sha256:hash(question.as_bytes()),
        export_sha256:hash(raw), export_bytes:raw.len() as u64,
    };
    s.bind_generated_post_campaign_episode(episode.clone()).unwrap();
    s.execute(&command(&episode.session_id, "session.create",
        json!({"session_id":episode.session_id}), None, &[])).unwrap();
    s.execute(&command(&episode.investigation_id, "investigation.create",
        json!({"session_id":episode.session_id,"investigation_id":episode.investigation_id,"question":question}),
        None, &[])).unwrap();
    // The generated fixture's ordinary artifact API permits these selected bytes.
    // Simulate a preexisting object before installing the funded campaign gate.
    assert!(s.require_olmo_campaign_upload(&episode.export_sha256, raw).is_ok());
    s.artifacts().put(raw).unwrap();
    let window_row = format!("{}:{}", gpu_window::KIND, lab_core::olmo_funding::ACT);
    s.connection.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,1,?3,1)",
        rusqlite::params![window_row, gpu_window::KIND,serde_json::to_string(&window).unwrap()]).unwrap();
    s.gpu_campaign_gate=Some(gate());
    let before=s.info().unwrap();
    let upload=s.require_olmo_campaign_upload(&episode.export_sha256, raw).unwrap_err();
    assert!(upload.to_string().contains("invalid checkpoint export format"), "{upload}");

    let id=episode.grant_id();
    let grant=command(&id,"science.grant",json!({"grant_id":id,"investigation_id":episode.investigation_id,
        "artifact_sha256":episode.export_sha256,"active":true,"provider_disclosure":false}),
        None,&[(&format!("scientific_grant:{id}"),0)]);
    let ScientificAdmission::Pending(pending)=s.scientific_admission(&grant).unwrap() else { panic!("uncommitted grant") };
    let error=s.execute_scientific(pending.verify().unwrap()).unwrap_err();
    assert!(error.to_string().contains("invalid checkpoint export format"), "{error}");
    assert_eq!(s.info().unwrap(), before);
    assert!(s.receipt(&id).unwrap().is_none());
}
