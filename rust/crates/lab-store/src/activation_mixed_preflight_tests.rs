use super::*;
use crate::activation::{ActivationAdmission, ActivationSnapshot, MixedTargetCheck};
use lab_core::handoff;

fn command(id: &str, kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        command_type: kind.into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        payload,
    }
}

fn snapshot(store: &Store, doc: &core::ActivationDocument) -> ActivationSnapshot {
    let c = command(
        "mixed-preflight",
        "authority.handoff_activate",
        json!({"activation_sha256":core::document_id(doc).unwrap()}),
    );
    match store.activation_admission(&c).unwrap() {
        ActivationAdmission::Pending(s) => s,
        ActivationAdmission::Retained(_) => panic!("preflight unexpectedly committed"),
    }
}

// Generated opening projection only. The test uses the real Store admission reader and
// does not represent these fixture facts as a qualified legacy import.
fn projected_store(root: &Path) -> (Store, core::ActivationDocument) {
    let (_, mut doc, _, opening, hid) = crate::activation_provenance::generated_fixture();
    let mut store = Store::create(&root.join("lab.db"), &opening.target_generation).unwrap();
    store
        .execute(&command(
            "anchor",
            "session.create",
            json!({"session_id":"anchor"}),
        ))
        .unwrap();
    let ptr = json!({"handoff_id":hid,"source_authority_sha256":opening.source_authority_sha256,
        "budget_id":opening.budget_id,"target_generation":opening.target_generation});
    let data = json!({"handoff_id":hid,"document":opening,
        "authority":{"ceiling_nano_usd":100,"released_nano_usd":100},
        "opening_totals":{"nominal_reservation_nano_usd":"0","reserved_nano_usd":"0","spent_nano_usd":"0"},
        "imported_execution_ids":[],"restrictions_id":hid,"private_objects":[]});
    for (key, kind, value) in [
        (
            handoff::CURRENT_KEY.into(),
            "authority_handoff_current",
            &ptr,
        ),
        (
            format!("authority_source:{}", opening.source_authority_sha256),
            "authority_source",
            &ptr,
        ),
        (
            format!("authority_handoff:{hid}"),
            "authority_handoff",
            &data,
        ),
    ] {
        store.connection.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,1,?3,1)",
                                 rusqlite::params![key,kind,serde_json::to_string(value).unwrap()]).unwrap();
    }
    doc.schema_version = 2;
    doc.profile = core::PAIRED_TINY_PROFILE.into();
    doc.obligation_mapping_sha256 = source_records_sha256(&[]).unwrap();
    (store, doc)
}

fn bind(doc: &mut core::ActivationDocument, enrollment: &Enrollment) {
    doc.enrollment_sha256 = hash(&record(enrollment).unwrap());
    let target = &enrollment.targets[0];
    doc.capabilities = vec![core::Capability::Tiny {
        capability_id: target.capability_id.clone(),
        adapter_release_sha256: tiny_release::MIXED_TRAIN.into(),
        evaluation_release_sha256: Some(tiny_release::MIXED_DRAW.into()),
        target_enrollment_sha256: target_sha256(target).unwrap(),
        maximum_timeout_seconds: 60,
        maximum_input_bytes: 1024,
        maximum_output_bytes: 1024,
        maximum_reservation_nano_usd: lab_accounting::Money::ZERO,
    }];
}

#[test]
#[ignore = "requires selected original mixed image and numerical sources"]
fn store_preflight_reports_source_and_target_separately_without_committing() {
    let inputs = PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_EPISODE").unwrap());
    let src = PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_SOURCES").unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let (store, mut doc) = projected_store(tmp.path());
    let (mut sender, sel) = build(&store.private_archives, &inputs, &src);
    let selection = record(&sel).unwrap();
    sender["target_evidence_sha256"] = json!(hash(&selection));
    let sender = record(&sender).unwrap();
    let target = TargetEnrollment {
        capability_id: "paired-target".into(),
        adapter_config: FilePin {
            path: tiny_release::MIXED_SENDER_PATH.into(),
            sha256: hash(&sender),
        },
        work_root: DirectoryIdentity {
            path: "/var/lib/fixture".into(),
            device: 66305,
            inode: 20,
        },
    };
    let base = Enrollment {
        schema_version: 1,
        profile: "linux_operational_enrollment_v1".into(),
        handoff_id: doc.handoff_id.clone(),
        source_records_sha256: doc.obligation_mapping_sha256.clone(),
        targets: vec![target],
    };
    bind(&mut doc, &base);
    let initial = store.info().unwrap();
    let snap = snapshot(&store, &doc);
    let inspect = |s: &ActivationSnapshot, d: &core::ActivationDocument, e: &Enrollment| {
        s.preflight_archived_mixed_tiny(
            &record(d).unwrap(),
            &record(e).unwrap(),
            &sender,
            &selection,
            11001,
        )
        .unwrap()
    };
    let verified = inspect(&snap, &doc, &base);
    assert_eq!(verified.requested_target, MixedTargetCheck::Matched);
    assert_eq!(verified.archives, MixedTargetCheck::Matched);

    let mut crossed = base.clone();
    crossed.targets[0].work_root.inode += 1;
    let mut replacement = doc.clone();
    bind(&mut replacement, &crossed);
    // Fully rehashed enrollment and target cannot cross the original prepared request.
    let v = inspect(&snap, &replacement, &crossed);
    assert_eq!(v.archives, MixedTargetCheck::Matched);
    assert_eq!(v.requested_target, MixedTargetCheck::Mismatch);
    // Even a fresh request cannot move the rooted sender to the old socket's config.
    crossed.targets[0].adapter_config.path = tiny_release::FIXED_SENDER_PATH.into();
    bind(&mut replacement, &crossed);
    assert_eq!(
        inspect(&snapshot(&store, &replacement), &replacement, &crossed).requested_target,
        MixedTargetCheck::Mismatch
    );
    let mut other = doc.clone();
    other.obligation_mapping_sha256 = "d".repeat(64);
    let mut other_enrollment = base.clone();
    other_enrollment.source_records_sha256 = other.obligation_mapping_sha256.clone();
    bind(&mut other, &other_enrollment);
    assert_eq!(
        inspect(&snapshot(&store, &other), &other, &other_enrollment).requested_target,
        MixedTargetCheck::Mismatch
    );

    let missing = &sel.objects["source_layer"].sha256;
    fs::remove_file(store.private_archives.root().join(missing)).unwrap();
    let missing = inspect(&snap, &doc, &base);
    assert_eq!(missing.requested_target, MixedTargetCheck::Matched);
    assert_eq!(missing.archives, MixedTargetCheck::EvidenceUnavailable);
    let after = store.info().unwrap();
    assert_eq!(
        (after.sequence, after.head),
        (initial.sequence, initial.head)
    );
    assert!(store.receipt("mixed-preflight").unwrap().is_none());
}

#[test]
fn declared_mixed_profile_accepts_exact_old_and_staged_versions_only(){
    let (_,mut d,_,_,_)=crate::activation_provenance::generated_fixture();
    let enrollment=Enrollment{schema_version:1,profile:"linux_operational_enrollment_v1".into(),handoff_id:d.handoff_id.clone(),source_records_sha256:d.obligation_mapping_sha256.clone(),targets:vec![TargetEnrollment{capability_id:"generated-target".into(),adapter_config:FilePin{path:tiny_release::MIXED_SENDER_PATH.into(),sha256:"a".repeat(64)},work_root:DirectoryIdentity{path:"/generated/worker".into(),device:1,inode:2}}]};
    bind(&mut d,&enrollment);
    for(version,profile)in[(2,core::PAIRED_TINY_PROFILE),(3,core::STAGED_TINY_PROFILE)]{
        d.schema_version=version;d.profile=profile.into();
        let original=record(&d).unwrap();
        crate::activation::mixed_preflight::validate_declared_mixed_profile(&d).unwrap();
        assert_eq!(record(&d).unwrap(),original);
        let mut bad=d.clone();bad.provenance_profile=FIXTURE.into();assert!(crate::activation::mixed_preflight::validate_declared_mixed_profile(&bad).is_err());
        let mut bad=d.clone();if let core::Capability::Tiny{evaluation_release_sha256,..}=&mut bad.capabilities[0]{*evaluation_release_sha256=None;}assert!(crate::activation::mixed_preflight::validate_declared_mixed_profile(&bad).is_err());
    }
    for(version,profile)in[(1,core::PROFILE),(2,core::STAGED_TINY_PROFILE),(3,core::PAIRED_TINY_PROFILE),(4,core::STAGED_TINY_PROFILE)]{
        let mut bad=d.clone();bad.schema_version=version;bad.profile=profile.into();assert!(crate::activation::mixed_preflight::validate_declared_mixed_profile(&bad).is_err());
    }
}
