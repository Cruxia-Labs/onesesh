//! Reuse the real disposable allocation/start/collection sequence from the parent
//! fixture. Its host/source/sender proofs and numerical outputs remain inert.
use super::*;
use lab_store::{canonical_storage as cs, local::{LocalCollectionAdmission, LocalReport, OwnedOutput}};
use lab_artifacts::{ArtifactStore, ArchiveStore, PublicationLimits};
use lab_core::execution as ex;

fn l(bytes: u64, files: u64) -> PublicationLimits {
    PublicationLimits { maximum_payload_bytes: bytes, maximum_files: files }
}
fn control(lab: &mut Lab, id: &str, paused: bool) {
    let c = command(&lab.store, id, "lab.pause", json!({"paused":paused}), vec!["lab:control".into()]);
    lab.store.execute(&c).unwrap();
}
fn storage_plan(lab: &Lab) -> cs::CanonicalStoragePlanV1 {
    let private = ArtifactStore::open(&PathBuf::from(format!("{}.provider-private", lab.original.path.display()))).unwrap();
    let archive = ArchiveStore::open(&PathBuf::from(format!("{}.legacy-private", lab.original.path.display()))).unwrap();
    let root = |identity| cs::RootAllocation { identity, baseline_ceiling: l(1024 * 1024, 128),
        preparation_growth: l(16384, 32), old_collection_growth: l(65536, 64), new_lifecycle_growth: l(2 * 1024 * 1024, 128) };
    cs::CanonicalStoragePlanV1 {
        schema_version: 1, profile: cs::PROFILE.into(), generation: "generation".into(),
        existing_host_policy_sha256: lab.policy_sha.clone(),
        artifacts: root(lab.store.artifacts().root_identity().unwrap()),
        provider_private: root(private.root_identity().unwrap()),
        legacy_private: cs::LegacyRootAllocation { identity: archive.root_identity().unwrap(),
            plan: archive.partitioned_publication_status().unwrap().plan },
        maximum_tiny_allocations: 2,
        tiny_per_execution: cs::RootPublicationLimits { artifacts: l(1024 * 1024, 32),
            provider_private: l(65536, 4), legacy_private: l(65536, 4) },
    }
}

// The test fixture exclusively owns the disposable host. Install the same two
// prepared marker images the supervised operator would select while fenced.
fn expand_public_names(lab: &Lab) -> cs::CanonicalStorageStatusV1 {
    let prior = lab.store.canonical_storage_status().unwrap();
    let prior_head = lab.store.info().unwrap();
    let files = prior.plan.artifacts.new_lifecycle_growth.maximum_files + 16;
    let candidate = lab.store.retain_public_file_expansion_plan(&prior_head, files).unwrap();
    let marker = ".sagrada-publication-allowance-v2";
    for (root, epoch) in [
        (lab.store.artifacts().root().to_path_buf(), candidate.artifacts),
        (PathBuf::from(format!("{}.provider-private", lab.original.path.display())), candidate.provider_private),
    ] {
        let path = root.join(marker);
        assert_eq!(sagrada_lab::sha256(&std::fs::read(&path).unwrap()), epoch.predecessor_sha256);
        std::fs::write(path, epoch.journal_bytes).unwrap();
    }
    let now = lab.store.canonical_storage_status().unwrap();
    assert_eq!(now.plan_sha256, candidate.new_plan_sha256);
    assert_eq!(now.artifacts.new_lifecycle_charged, prior.artifacts.new_lifecycle_charged);
    assert_eq!(lab.store.info().unwrap(), prior_head);
    now
}

#[test]
fn real_local_completion_uses_reserved_public_pool_after_exhaustion_pause_and_revocation() {
    let mut lab = Lab::new_v2(); lab.enroll(); lab.scoped(); lab.claimed();
    control(&mut lab, "storage-pause", true);
    let p = storage_plan(&lab); let tip = lab.store.info().unwrap();
    lab.store.install_canonical_storage_guards_v1(&tip, &p).unwrap();
    control(&mut lab, "storage-resume", false);
    let c = lab.attempt("consume", "attempt.consume_start");
    let qualified = lab.fresh_start(&c).unwrap();
    let StartAdmission::Fresh { permit, .. } = lab.store.consume_start(qualified).unwrap() else { panic!("start") };
    let completion = permit.invoke_tiny_bound(&lab.sender, |_| Ok(LocalReport {
        outcome: ex::LocalOutcome::Completed,
        outputs: vec![OwnedOutput { slot: "adapter_result".into(), bytes: b"complete inert numerical report".to_vec() },
            OwnedOutput { slot: "manifest".into(), bytes: b"complete inert manifest".to_vec() }],
        diagnostic_code: Some("inert_contract_fixture".into()),
    })).unwrap();
    let before = lab.store.canonical_storage_status().unwrap();
    let left = before.artifacts.plan.preparation_growth.maximum_payload_bytes
        - before.artifacts.preparation_charged.maximum_payload_bytes;
    lab.store.artifacts().put(&vec![191; (left / 2) as usize]).unwrap();
    assert!(lab.store.artifacts().put(b"unprotected preparation denied").is_err());
    lab.revoke(); control(&mut lab, "collection-pause", true);
    let before_collection = lab.store.canonical_storage_status().unwrap();
    let old = lab.inherited(); let budget = lab.store.entity("budget:alpha").unwrap();
    let mut collect = lab.command("collect", "attempt.collect_local", json!({"attempt_id":"a","collection_id":"c"}));
    collect.preconditions.insert("local_collection:c".into(), 0);
    let LocalCollectionAdmission::Pending(snapshot) = lab.store.local_collection_admission(&collect, completion).unwrap()
        else { panic!("collection") };
    let verified = snapshot.publish().unwrap();
    let receipt = lab.store.execute_execution(verified).unwrap();
    assert_eq!(receipt.outcome["outcome"], "completed");
    let after = lab.store.canonical_storage_status().unwrap();
    assert_eq!(after.artifacts.preparation_charged.maximum_payload_bytes, left + before.artifacts.preparation_charged.maximum_payload_bytes);
    assert!(after.artifacts.new_lifecycle_charged.maximum_payload_bytes > 0);
    assert_eq!(after.artifacts.new_lifecycle_charged.maximum_files, 6);
    assert_eq!(after.artifacts.old_collection_charged, before.artifacts.old_collection_charged);
    assert_eq!(after.provider_private, before_collection.provider_private);
    assert_eq!(after.legacy_private, before_collection.legacy_private);
    assert_eq!(lab.inherited(), old);
    assert_eq!(lab.store.entity("budget:alpha").unwrap().map(|e| e.data), budget.map(|e| e.data));
    lab.store.verify().unwrap();
    let selected = expand_public_names(&lab);
    let path = lab.original.path.clone(); drop(lab.store);
    let reopened = Store::open(&path, "generation").unwrap();
    assert_eq!(reopened.canonical_storage_status().unwrap(), selected);
    reopened.verify().unwrap();
    assert!(matches!(reopened.execution_admission(&collect).unwrap(), ExecutionAdmission::Retained(prior) if prior == receipt));
}

#[test]
fn prospective_allocation_shortfall_refuses_start_before_canonical_consumption() {
    let mut lab = Lab::new_v2(); lab.enroll(); lab.scoped(); lab.claimed();
    let before_attempt = lab.store.entity("attempt:a").unwrap().unwrap();
    assert_eq!(before_attempt.data["status"], "dispatching");
    control(&mut lab, "storage-pause", true);
    let mut p = storage_plan(&lab); p.maximum_tiny_allocations = 1;
    let tip = lab.store.info().unwrap();
    // A mechanically installed plan is not operational qualification.
    lab.store.install_canonical_storage_guards_v1(&tip, &p).unwrap();
    control(&mut lab, "storage-resume", false);
    let c = lab.attempt("consume", "attempt.consume_start");
    let qualified = lab.fresh_start(&c).unwrap();
    let before = lab.store.info().unwrap(); let old = lab.inherited();
    assert!(lab.store.consume_start(qualified).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    assert!(lab.store.receipt("consume").unwrap().is_none());
    assert_eq!(lab.inherited(), old);
    assert_eq!(lab.store.entity("attempt:a").unwrap().unwrap(), before_attempt);
}

#[test]
fn policy_result_storage_requires_retained_allowance_even_with_installed_plan() {
    use lab_core::operating_policy as op;
    let mut lab = Lab::new_v2();
    control(&mut lab, "policy-storage-pause", true);
    let plan = storage_plan(&lab);
    let status = lab.store.install_canonical_storage_guards_v1(&lab.store.info().unwrap(), &plan).unwrap();
    let active: activation_core::ActivationData = serde_json::from_value(
        lab.store.entity(&format!("authority_activation:{}", lab.activation_id)).unwrap().unwrap().data,
    ).unwrap();
    let doc = op::Document {
        schema_version: 1, profile: op::PROFILE.into(), policy_id: "storage-bound".into(),
        generation: active.document.target_generation.clone(), activation_sha256: lab.activation_id.clone(),
        release_sha256: active.document.target_release_sha256.clone(),
        host_enrollment_sha256: active.document.enrollment_sha256.clone(),
        budget_id: active.document.budget_id.clone(),
        authority_reference_sha256: active.document.source_authority_sha256.clone(),
        capabilities: vec!["tiny".into()], maximum_investigators: 2,
        maximum_cpu_jobs: 1, maximum_gpu_jobs: 0,
        host_resource_allowance_sha256: Some(plan.existing_host_policy_sha256.clone()),
        local_tiny_predecessor_policy_id: None,
        result_storage: Some(op::ResultStorage { expanded_public_file_ceiling: None, variable_pool: None,
            plan_sha256: status.plan_sha256.clone(), maximum_executions: plan.maximum_tiny_allocations,
        }),
    };
    let install = command(&lab.store, "storage-policy-install", op::INSTALL, value(&doc), vec![
        format!("authority_activation_current:{}", active.document.handoff_id),
        "lab:control".into(), "budget:alpha".into(), "operating_policy:storage-bound".into(),
        "operating_policy_current:active".into(),
    ]);
    let mut excessive = install.clone();
    excessive.command_id = "storage-policy-excessive".into();
    excessive.payload["result_storage"]["maximum_executions"] = json!(plan.maximum_tiny_allocations + 1);
    assert!(lab.store.execute(&excessive).unwrap_err().to_string().contains("installed canonical plan"));
    let before = lab.store.info().unwrap();
    assert!(lab.store.execute(&install).is_err());
    assert!(lab.store.receipt(&install.command_id).unwrap().is_none());
    assert_eq!(lab.store.info().unwrap(), before);
    let path = lab.original.path.clone();
    drop(lab.store);
    let mut reopened = Store::open(&path, "generation").unwrap();
    assert_eq!(reopened.operating_policy().unwrap(), None);
    assert!(reopened.execute(&install).is_err());
    assert_eq!(reopened.info().unwrap(), before);
    assert_eq!(reopened.canonical_storage_status().unwrap(), status);
}

/// Seed a policy-era terminal snapshot from an inert completed predecessor fixture.
/// Its original consumption receipt and every output remain intact. The qualified
/// instrument, corresponding receipt, policy and allocation are synthetic inputs
/// to the real preview and commit. This does not qualify a numerical execution.
#[test]
fn terminal_tiny_preview_commits_once_on_real_store() {
    use lab_core::operating_policy as op;
    use op::result_storage::{closure, VariablePool, MIGRATION_KEY};
    use lab_core::provider_storage::{Limits, ZERO};

    fn seed(path: &Path, key: &str, data: Value) {
        let db = rusqlite::Connection::open(path).unwrap();
        let kind = key.split_once(':').unwrap().0;
        db.execute(
            "INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,1,?3,(SELECT sequence FROM store_meta WHERE singleton=1))",
            rusqlite::params![key, kind, String::from_utf8(encoded(&data)).unwrap()],
        ).unwrap();
    }
    fn limit(value: PublicationLimits) -> Limits {
        Limits { maximum_payload_bytes: value.maximum_payload_bytes, maximum_files: value.maximum_files }
    }

    let mut lab = Lab::new_v2();
    lab.enroll();
    lab.scoped();
    lab.claimed();
    let start = lab.fresh_start(&lab.attempt("consume", "attempt.consume_start")).unwrap();
    let StartAdmission::Fresh { permit, .. } = lab.store.consume_start(start).unwrap() else { panic!("start") };
    let completion = permit.invoke_tiny_bound(&lab.sender, |_| Ok(LocalReport {
        outcome: ex::LocalOutcome::Completed,
        outputs: vec![OwnedOutput { slot:"adapter_result".into(), bytes:b"inert adapter fixture".to_vec() },
            OwnedOutput { slot:"manifest".into(), bytes:b"inert manifest fixture".to_vec() }],
        diagnostic_code: None,
    })).unwrap();
    let mut collect = lab.command("collect", "attempt.collect_local", json!({"attempt_id":"a","collection_id":"c"}));
    collect.preconditions.insert("local_collection:c".into(),0);
    let LocalCollectionAdmission::Pending(snapshot) = lab.store.local_collection_admission(&collect, completion).unwrap()
        else { panic!("collection") };
    lab.store.execute_execution(snapshot.publish().unwrap()).unwrap();
    let settle = lab.command("settle", "execution.settle_local", json!({"execution_id":"e"}));
    execute(&mut lab.store, &settle).unwrap();
    control(&mut lab, "closure-pause", true);

    control(&mut lab, "prepare-guard", true);
    let mut plan = storage_plan(&lab);
    plan.tiny_per_execution.provider_private = l(0, 0);
    plan.tiny_per_execution.legacy_private = l(0, 0);
    let status = lab.store.install_canonical_storage_guards_v1(&lab.store.info().unwrap(), &plan).unwrap();
    let active: activation_core::ActivationData = serde_json::from_value(
        lab.store.entity(&format!("authority_activation:{}", lab.activation_id)).unwrap().unwrap().data
    ).unwrap();
    let prior = op::Document {
        schema_version: 1, profile: op::PROFILE.into(), policy_id: "old-fixture".into(),
        generation: active.document.target_generation.clone(), activation_sha256: lab.activation_id.clone(),
        release_sha256: active.document.target_release_sha256.clone(),
        host_enrollment_sha256: active.document.enrollment_sha256.clone(),
        budget_id: active.document.budget_id.clone(), authority_reference_sha256: active.document.source_authority_sha256.clone(),
        capabilities: vec!["tiny".into()], maximum_investigators: 1, maximum_cpu_jobs: 2, maximum_gpu_jobs: 0,
        host_resource_allowance_sha256: Some(plan.existing_host_policy_sha256.clone()), local_tiny_predecessor_policy_id: None,
        result_storage: Some(op::ResultStorage { expanded_public_file_ceiling: None, plan_sha256: status.plan_sha256.clone(), maximum_executions: 2, variable_pool: None }),
    };

    // Change only the release field to model the generated historical instrument.
    // The Store independently decodes this receipt, joins its start and verifies
    // every original artifact against its declared contract.
    fn replace_data(path: &Path, key: &str, data: &Value) {
        let db = rusqlite::Connection::open(path).unwrap();
        assert_eq!(db.execute("UPDATE entities SET data_json=?2 WHERE key=?1",
            rusqlite::params![key,String::from_utf8(encoded(data)).unwrap()]).unwrap(),1);
    }
    let mut instrument: Value = serde_json::from_slice(&lab.store.artifacts().read(&lab.instrument).unwrap()).unwrap();
    instrument["adapter_release_sha256"] = json!(activation_core::POLICY_TRAIN);
    let instrument_sha = retain(&lab.store, &instrument);
    let mut ex = lab.store.entity("execution:e").unwrap().unwrap().data;
    let mut col = lab.store.entity("local_collection:c").unwrap().unwrap().data;
    let original_receipt = col["binding"]["receipt_sha256"].as_str().unwrap();
    let mut original: Value = serde_json::from_slice(&lab.store.artifacts().read(original_receipt).unwrap()).unwrap();
    original["instrument_sha256"] = json!(instrument_sha);
    ex["instrument_sha256"] = json!(instrument_sha);
    col["binding"]["instrument_sha256"] = json!(instrument_sha);
    let allocation = json!({"execution_id":"e", "policy_id":"old-fixture","ordinal":1,"instrument_sha256":instrument_sha,"plan_sha256":status.plan_sha256});
    let allocation_key = "policy_tiny_result_allocation:e";
    let binding = json!(["policy_tiny_publication_v1","generation",
        {"key":allocation_key,"kind":"policy_tiny_result_allocation","version":1,"data":allocation},
        status.plan_sha256,status.artifacts.stable_identity_sha256]);
    let meter = lab.store.artifacts().bind_protected_publication_v2(lab_artifacts::ProtectedPublicationPoolV2::NewLifecycle,
        &sagrada_lab::sha256(&encoded(&binding)), plan.tiny_per_execution.artifacts).unwrap();
    // Digest verification still covers all old output bytes. Only the newly
    // published receipt is charged to this per-execution account.
    let saved = lab.store.artifacts().put_bound_v2(&encoded(&original),&meter).unwrap();
    col["binding"]["receipt_sha256"] = json!(saved.sha256);
    replace_data(&lab.original.path,"execution:e",&ex);
    replace_data(&lab.original.path,"local_collection:c",&col);
    seed(&lab.original.path, allocation_key, allocation);
    seed(&lab.original.path, "operating_policy:old-fixture", value(&prior));
    let terms = VariablePool { schema_version:2, legacy_allocations:1, legacy_share:limit(plan.tiny_per_execution.artifacts),
        pool:limit(plan.artifacts.new_lifecycle_growth), unattributed_charged:ZERO,
        publication_plan_sha256:status.plan_sha256.clone(), publication_guard_sha256:status.artifacts.stable_identity_sha256 };
    let mut selected = prior.clone();
    selected.policy_id = "migrated-fixture".into();
    selected.result_storage.as_mut().unwrap().variable_pool = Some(terms.clone());
    seed(&lab.original.path,"operating_policy:migrated-fixture",value(&selected));
    seed(&lab.original.path,"operating_policy_current:active",json!({"policy_id":"migrated-fixture"}));
    seed(&lab.original.path,MIGRATION_KEY,json!({"plan_sha256":status.plan_sha256,"accounting":terms}));
    let usage = format!("{}:{}",op::RESULT_USAGE,status.plan_sha256);
    seed(&lab.original.path,&usage,json!({"schema_version":2,"used":1,"reserved":terms.legacy_share}));

    let before = lab.store.info().unwrap();
    let envelope = lab.store.preview_tiny_storage_close("test-close", "e").unwrap();
    assert_eq!(lab.store.info().unwrap(),before);
    assert_eq!(envelope.preconditions.get(&closure::closure_key("e")),Some(&0));
    assert_eq!(envelope.payload["charged"]["maximum_files"],2);
    let charged = envelope.payload["charged"]["maximum_payload_bytes"].as_u64().unwrap();
    assert!(charged>0 && charged<terms.legacy_share.maximum_payload_bytes);
    let mut altered = envelope.clone();
    altered.payload["charged"]["maximum_files"] = json!(0);
    assert!(lab.store.commit_tiny_storage_close(&altered).is_err());
    assert_eq!(lab.store.info().unwrap(),before);
    expand_public_names(&lab);
    let sealed = lab.store.preview_tiny_storage_close("test-close", "e").unwrap();
    assert_eq!(lab_core::request_hash(&sealed).unwrap(), lab_core::request_hash(&envelope).unwrap());
    let receipt = lab.store.commit_tiny_storage_close(&envelope).unwrap();
    assert_eq!(receipt.sequence,before.sequence+1);
    assert_eq!(lab.store.commit_tiny_storage_close(&envelope).unwrap(),receipt);
    let released = lab.store.entity(&usage).unwrap().unwrap().data["released"].clone();
    assert_eq!(released,json!({"maximum_files":terms.legacy_share.maximum_files-2,
        "maximum_payload_bytes":terms.legacy_share.maximum_payload_bytes-charged}));
    assert_eq!(lab.store.entity(&closure::closure_key("e")).unwrap().unwrap().data["custody"],envelope.payload);
}
