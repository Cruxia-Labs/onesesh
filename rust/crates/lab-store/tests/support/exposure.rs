use super::*;
use lab_core::{exposure as x, Entity, LabError, StateReader};
use lab_store::exposure::{ExposureAdmission, FixedExposureVerifier};
use std::os::unix::fs::PermissionsExt;
struct Lookup<'a>(&'a Store);
impl StateReader for Lookup<'_> {
    fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> {
        self.0.entity(k)
    }
}
fn private(path: &std::path::Path, b: &[u8]) {
    fs::write(path, b).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn snapshot(store: &Store, tag: &str) -> (Envelope, x::Bindings) {
    let (_, h) = core::current(&Lookup(store)).unwrap().unwrap();
    let mut c = ordinary(
        "authority.exposure_record",
        json!({"mapping_sha256":digest(99)}),
    );
    c.command_id = tag.into();
    let mut keys = vec![
        core::CURRENT_KEY.into(),
        format!("authority_handoff:{}", h.handoff_id),
        format!("budget:{}", h.document.budget_id),
        format!("inherited_exposure_current:{}", h.handoff_id),
        format!("inherited_exposure:{}", digest(99)),
    ];
    for id in h.imported_execution_ids {
        keys.push(format!("imported_obligation:{id}"));
    }
    if let Some(p) = store
        .entity(&format!("inherited_exposure_current:{}", h.handoff_id))
        .unwrap()
    {
        keys.push(format!(
            "inherited_exposure:{}",
            p.data["mapping_sha256"].as_str().unwrap()
        ));
    }
    for k in keys {
        c.preconditions.insert(
            k.clone(),
            store.entity(&k).unwrap().map_or(0, |e| e.version),
        );
    }
    let b = x::capture(&c, &Lookup(store)).unwrap();
    (c, b)
}
fn prepared(
    f: &Fixture,
    store: &Store,
    tag: &str,
    bound: Option<i128>,
) -> (Envelope, FixedExposureVerifier, PathBuf) {
    let root = f._temp.path().canonicalize().unwrap();
    let (mut c, b) = snapshot(store, tag);
    let source = x::source_inventory(&b).unwrap();
    let source_sha = x::digest(&source).unwrap();
    let h: core::HandoffData = serde_json::from_value(b.opening.data.clone()).unwrap();
    let members: Vec<_> = source
        .executions
        .iter()
        .flat_map(|e| {
            e.attempts
                .iter()
                .map(|a| json!({"execution_id":e.execution_id,"attempt_id":a.attempt_id}))
        })
        .collect();
    let execution_ids: Vec<_> = source
        .executions
        .iter()
        .map(|e| e.execution_id.clone())
        .collect();
    let fact=bound.map(|amount|encoded(&json!({"schema_version":1,"profile":"generated_exposure_fact_v1","handoff_id":h.handoff_id,"source_inventory_sha256":source_sha,"group_id":"portfolio","execution_ids":execution_ids,"members":members,"disposition":{"kind":"bound","basis":"total_liability","upper_nano_usd":amount.to_string(),"valid_from_unix_seconds":1,"valid_until_unix_seconds":4102444800u64}})));
    let mut facts = Vec::new();
    if let Some(bytes) = &fact {
        let path = root.join(format!("{tag}-fact.json"));
        private(&path, bytes);
        facts.push(json!({"path":path,"sha256":hash(bytes)}));
    }
    let doc = encoded(
        &json!({"schema_version":1,"profile":"inherited_exposure_mapping_v1","handoff_id":h.handoff_id,"source_inventory_sha256":source_sha,"groups":[{"group_id":"portfolio","execution_ids":execution_ids,"members":members,"fact_sha256":fact.as_ref().map(|b|hash(b))}]}),
    );
    let sha = hash(&doc);
    c.preconditions
        .remove(&format!("inherited_exposure:{}", digest(99)));
    c.preconditions
        .insert(format!("inherited_exposure:{sha}"), 0);
    c.payload = json!({"mapping_sha256":sha});
    let docpath = root.join(format!("{tag}-mapping.json"));
    private(&docpath, &doc);
    let configpath = root.join(format!("{tag}-config.json"));
    private(
        &configpath,
        &encoded(
            &json!({"schema_version":1,"profile":if bound.is_some(){x::FIXTURE_PROFILE}else{x::PRODUCTION_PROFILE},"document":{"path":docpath,"sha256":sha},"facts":facts}),
        ),
    );
    let v = FixedExposureVerifier::load(&configpath).unwrap();
    (c, v, configpath)
}
fn verify(
    store: &Store,
    c: &Envelope,
    v: &FixedExposureVerifier,
) -> lab_store::exposure::VerifiedExposureCommand {
    let ExposureAdmission::Pending(s) = store.exposure_admission(c).unwrap() else {
        panic!("pending")
    };
    s.verify(v).unwrap()
}
#[test]
fn production_unknown_records_exact_source_and_replays_without_external_config() {
    let f = Fixture::new();
    let mut store = f.store();
    store.execute_handoff(f.prepare(&store)).unwrap();
    let before = store.entity("budget:alpha").unwrap();
    let capacity = store.entity("imported_capacity:cpu").unwrap();
    let (c, v, path) = prepared(&f, &store, "record", None);
    assert!(store.execute(&c).is_err());
    let receipt = store.execute_exposure(verify(&store, &c, &v)).unwrap();
    assert_eq!(receipt.outcome["margin_increase_nano_usd"], "0");
    assert_eq!(store.entity("budget:alpha").unwrap(), before);
    assert_eq!(store.entity("imported_capacity:cpu").unwrap(), capacity);
    let data = store
        .entity(&format!(
            "inherited_exposure:{}",
            c.payload["mapping_sha256"].as_str().unwrap()
        ))
        .unwrap()
        .unwrap();
    assert_eq!(data.data["groups"][0]["disposition"]["kind"], "unsupported");
    fs::remove_file(path).unwrap();
    drop(store);
    let store = Store::open(&f.path, "generation").unwrap();
    let ExposureAdmission::Retained(found) = store.exposure_admission(&c).unwrap() else {
        panic!("retained")
    };
    assert_eq!(found, receipt);
    let mut again = c.clone();
    again.command_id = "same-map-new-command".into();
    for (k, v) in &mut again.preconditions {
        *v = store.entity(k).unwrap().map_or(0, |e| e.version);
    }
    assert!(store.exposure_admission(&again).is_err());
    let mut changed = c;
    changed.payload["mapping_sha256"] = json!(digest(88));
    assert!(store.exposure_admission(&changed).is_err());
}
#[test]
fn changed_private_enrollment_and_source_corruption_never_commit() {
    let f = Fixture::new();
    let mut s = f.store();
    s.execute_handoff(f.prepare(&s)).unwrap();
    let (c, v, path) = prepared(&f, &s, "changed", None);
    let ExposureAdmission::Pending(p) = s.exposure_admission(&c).unwrap() else {
        panic!()
    };
    private(&path, b"{}");
    assert!(p.verify(&v).is_err());
    assert_eq!(s.info().unwrap().sequence, 1);
    let (c, v, _) = prepared(&f, &s, "source", None);
    let ExposureAdmission::Pending(p) = s.exposure_admission(&c).unwrap() else {
        panic!()
    };
    private(&f.archive(&f.document.source_audit_sha256), b"corrupt");
    assert!(p.verify(&v).is_err());
    assert_eq!(s.info().unwrap().sequence, 1);
}
#[test]
fn missing_or_unsupported_mapping_blocks_new_work_but_not_retained_observation_kind() {
    let f = Fixture::new();
    let mut s = f.store();
    s.execute_handoff(f.prepare(&s)).unwrap();
    let mut command = ordinary("execution.scope_admit", json!({}));
    assert!(x::new_work_window(&Lookup(&s), &command).is_err());
    let (c, v, _) = prepared(&f, &s, "unknown", None);
    s.execute_exposure(verify(&s, &c, &v)).unwrap();
    command.preconditions = c.preconditions;
    for (k, v) in &mut command.preconditions {
        *v = s.entity(k).unwrap().map_or(0, |e| e.version);
    }
    assert!(x::new_work_window(&Lookup(&s), &command).is_err());
    command.command_type = "imported.observe".into();
    assert!(x::new_work_window(&Lookup(&s), &command).unwrap().is_none());
}
#[test]
fn retained_exposure_document_corruption_rejects_restart() {
    let f = Fixture::new();
    let mut s = f.store();
    s.execute_handoff(f.prepare(&s)).unwrap();
    let (c, v, _) = prepared(&f, &s, "corrupt", None);
    s.execute_exposure(verify(&s, &c, &v)).unwrap();
    let sha = c.payload["mapping_sha256"].as_str().unwrap();
    private(&f.archive(sha), b"{}");
    drop(s);
    assert!(Store::open(&f.path, "generation").is_err());
}
#[cfg(not(feature = "activation-test-fixtures"))]
#[test]
fn default_build_rejects_positive_fixture_profile_before_evidence() {
    let f = Fixture::new();
    let p = f
        ._temp
        .path()
        .canonicalize()
        .unwrap()
        .join("fixture-config.json");
    private(
        &p,
        &encoded(
            &json!({"schema_version":1,"profile":x::FIXTURE_PROFILE,"document":{"path":"/nonexistent","sha256":digest(1)},"facts":[]}),
        ),
    );
    let error = match FixedExposureVerifier::load(&p) {
        Ok(_) => panic!("fixture producer must be absent from the default build"),
        Err(error) => error,
    };
    assert!(error
        .to_string()
        .contains("exposure producer is unsupported by this build"));
}
#[cfg(feature = "activation-test-fixtures")]
#[test]
fn margin_is_exact_once_replayable_and_unsupported_keeps_overrun() {
    let f = Fixture::new();
    let mut s = f.store();
    s.execute_handoff(f.prepare(&s)).unwrap();
    let (c, v, _) = prepared(&f, &s, "higher", Some(200));
    let r = s.execute_exposure(verify(&s, &c, &v)).unwrap();
    assert_eq!(r.outcome["margin_increase_nano_usd"], "193");
    assert_eq!(
        s.entity("budget:alpha").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "200"
    );
    let (c, v, _) = prepared(&f, &s, "lower", Some(100));
    let r = s.execute_exposure(verify(&s, &c, &v)).unwrap();
    assert_eq!(r.outcome["margin_increase_nano_usd"], "0");
    let (c, v, _) = prepared(&f, &s, "unknown", None);
    s.execute_exposure(verify(&s, &c, &v)).unwrap();
    drop(s);
    let s = Store::open(&f.path, "generation").unwrap();
    assert_eq!(
        s.entity("budget:alpha").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "200"
    );
}
#[cfg(feature = "activation-test-fixtures")]
#[test]
fn two_zero_margin_proofs_race_on_pointer_even_without_budget_change() {
    let f = Fixture::new();
    let mut s = f.store();
    s.execute_handoff(f.prepare(&s)).unwrap();
    let before = s.entity("budget:alpha").unwrap();
    let (a, av, _) = prepared(&f, &s, "a", Some(7));
    let (b, bv, _) = prepared(&f, &s, "b", Some(6));
    let aa = verify(&s, &a, &av);
    let bb = verify(&s, &b, &bv);
    s.execute_exposure(bb).unwrap();
    assert_eq!(s.entity("budget:alpha").unwrap(), before);
    assert!(s.execute_exposure(aa).is_err());
    assert_eq!(s.info().unwrap().sequence, 2);
}
