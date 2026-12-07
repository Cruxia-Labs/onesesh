#[test]
fn olmo_closed_window_binds_both_the_previous_interval_and_new_permission() {
    let old: Window = serde_json::from_str(include_str!("olmo_recovery/window-1485.json")).unwrap();
    assert_eq!(old.id().unwrap(), CLOSED_WINDOW_ID);
    let mut fresh = old.clone();
    fresh.previous_head = CLOSED_HEAD.into();
    fresh.previous_sequence = 1487;
    fresh.previous_control_version = 290;
    fresh.authorized_window_sha256 = Some(NEXT_WINDOW_OWNER.into());
    fresh.shape().unwrap();
    assert_ne!(old.command(false).unwrap(), fresh.command(false).unwrap());
    for (field, value) in [
        ("previous_head", json!(old.previous_head)),
        ("previous_sequence", json!(1484)),
        ("previous_control_version", json!(288)),
        ("authorized_window_sha256", json!(old.authorized_window_sha256)),
    ] {
        let mut other = serde_json::to_value(&fresh).unwrap();
        other[field] = value;
        assert!(serde_json::from_value::<Window>(other).unwrap().shape().is_err(), "{field}");
    }
}

#[test]
fn olmo_tranche_gpu_window_requires_the_real_december_decision_and_paused_funding_boundary() {
    let p: Profile = serde_json::from_str(include_str!("olmo_path_operation/fourth.json")).unwrap();
    let mut w = Window {
        schema: "olmo-corrected-gpu-window/2".into(),
        authorized_window_sha256: Some("8ae15e7750a0c6670a357d087b8847624d13ace6f19ae075ee03abe0f20eb7de".into()),
        source_activation: p.plan.source_activation.clone(), original_campaign_sha256: p.plan.source_campaign_sha256.clone(),
        campaign: p.campaign.clone(), plan_sha256: p.plan_id().unwrap(), management_sha256:p.id().unwrap(),
        previous_head: "a".repeat(64), previous_sequence:1484, previous_control_version:288,
        cpu_observation_sha256: "b".repeat(64), ready_receipt_sha256: crate::olmo_tranche::CPU_RECEIPT.into(),
        role_window_sha256:"c".repeat(64), owner_sha256:p.owner_sha256.clone(),
        start_unix_seconds:1796330520, end_unix_seconds:1796337720,
    };
    w.shape().unwrap();
    let data = serde_json::to_value(&w).unwrap();
    for (field, changed) in [
        ("authorized_window_sha256", json!(null)), ("authorized_window_sha256", json!("d".repeat(64))),
        ("ready_receipt_sha256", json!("b".repeat(64))), ("previous_sequence", json!(1483)),
        ("schema", json!("olmo-corrected-gpu-window/1")), ("end_unix_seconds", json!(1796337721_u64)),
        ("start_unix_seconds", json!(1796330519_u64)),
    ] {
        let mut bad = data.clone(); bad[field]=changed;
        assert!(serde_json::from_value::<Window>(bad).unwrap().shape().is_err(), "{field}");
    }
    w.start_unix_seconds=1796277599; w.end_unix_seconds=1796277600;
    assert!(w.shape().is_err());
    w.schema="olmo-corrected-gpu-window/1".into();
    w.authorized_window_sha256=None;
    w.start_unix_seconds=p.cpu_not_before; w.end_unix_seconds=w.start_unix_seconds+60;
    w.shape().unwrap();
    let historical=serde_json::to_value(&w).unwrap();
    assert!(historical.get("authorized_window_sha256").is_none());
    assert_eq!(w.id().unwrap(), reserved_paid::digest(&historical).unwrap());
    w.authorized_window_sha256=Some("8ae15e7750a0c6670a357d087b8847624d13ace6f19ae075ee03abe0f20eb7de".into());
    assert!(w.shape().is_err());
}
