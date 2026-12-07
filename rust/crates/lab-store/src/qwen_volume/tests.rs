use super::*;

fn generated(op: Op) -> (Value, Value) {
    let (raw, t) = match op {
        Op::Create => (
            include_bytes!("tests/volume.create.json").as_slice(),
            include_bytes!("tests/volume.create.ticket.json").as_slice(),
        ),
        Op::Seed => (
            include_bytes!("tests/volume.seed.json").as_slice(),
            include_bytes!("tests/volume.seed.ticket.json").as_slice(),
        ),
        Op::Retire => (
            include_bytes!("tests/volume.retire.json").as_slice(),
            include_bytes!("tests/volume.retire.ticket.json").as_slice(),
        ),
    };
    (parse(raw).unwrap(), parse(t).unwrap())
}
#[test]
fn original_is_bound_to_exact_ticket_account_and_each_file() {
    for op in [Op::Create, Op::Seed, Op::Retire] {
        let (v, t) = generated(op);
        let b = lab_core::canonical_record_bytes(&v).unwrap();
        let x = original::verify(op, &b, &t).unwrap();
        assert_eq!(x.volume_id, v["volume_id"]);
        let mut other = t.clone();
        other["attempt_id"] = json!("different");
        assert!(original::verify(op, &b, &other).is_err());
        let mut other = v;
        other["account"]["workspace_id"] = json!("wrong");
        assert!(
            original::verify(op, &lab_core::canonical_record_bytes(&other).unwrap(), &t).is_err()
        );
    }
    let (mut v, t) = generated(Op::Seed);
    v["observation"]["files"].as_array_mut().unwrap().swap(0, 1);
    assert!(
        original::verify(Op::Seed, &lab_core::canonical_record_bytes(&v).unwrap(), &t).is_err()
    );
    let (mut v, t) = generated(Op::Seed);
    v["observation"]["listing"]["files"]["extra.json"] = json!(2);
    assert!(
        original::verify(Op::Seed, &lab_core::canonical_record_bytes(&v).unwrap(), &t).is_err()
    );
    let (mut v, t) = generated(Op::Retire);
    v["observation"]["lookup"]["grpc_status"] = json!(0);
    assert!(original::verify(
        Op::Retire,
        &lab_core::canonical_record_bytes(&v).unwrap(),
        &t
    )
    .is_err());
}
#[test]
fn provider_volume_identity_is_independently_decoded_and_tied_to_name() {
    let (mut v, t) = generated(Op::Create);
    v["volume_id"] = json!("vo-YYYYYYYYYYYYYYYYYYYYYY");
    assert!(original::verify(
        Op::Create,
        &lab_core::canonical_record_bytes(&v).unwrap(),
        &t
    )
    .is_err());
    let (mut v, t) = generated(Op::Create);
    v["observation"]["creation"]["stream_complete"] = json!(false);
    assert!(original::verify(
        Op::Create,
        &lab_core::canonical_record_bytes(&v).unwrap(),
        &t
    )
    .is_err());
    v["observation"]["disposition"] = json!("matching_original_provider_id_after_lost_ack");
    assert!(original::verify(
        Op::Create,
        &lab_core::canonical_record_bytes(&v).unwrap(),
        &t
    )
    .is_ok());
}
#[test]
fn one_scope_has_separate_reusable_scientific_and_operational_evidence() {
    for op in [Op::Create, Op::Seed, Op::Retire] {
        let q = op.selection().unwrap();
        assert_eq!(core::digest(&q).unwrap(), op.pin());
        assert_eq!(q["files"].as_array().unwrap().len(), 9);
        assert_eq!(q["automatic_retries"], 0);
    }
    assert_eq!(core::digest(&core::funding_document()).unwrap(), FUNDS);
    let scope = Scope {
        schema: "qwen-asset-volume-scope/1".into(),
        closed_head: CLOSED.into(),
        decision_sha256: DECISION.into(),
        valid_from_unix_seconds: 100,
        create_until_unix_seconds: 200,
        seed_until_unix_seconds: 300,
        retire_at_unix_seconds: 604900,
        retire_until_unix_seconds: 605000,
    };
    scope.validate().unwrap();
    assert!(scope.open(Op::Create, 200).is_err());
    assert!(scope.open(Op::Retire, 604899).is_err());
    let mut bad = scope;
    bad.retire_at_unix_seconds += 1;
    assert!(bad.validate().is_err());
}

#[test]
fn asset_lifecycle_rows_project_rebuild_and_reject_unregistered_kinds() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    let mut state = MemoryState::default();
    for (index, kind) in [core::KIND, core::CONSUMER].into_iter().enumerate() {
        let id = if kind == core::KIND {
            "main"
        } else {
            "vo-XXXXXXXXXXXXXXXXXXXXXX"
        };
        let e = lab_core::Entity {
            key: format!("{kind}:{id}"),
            kind: kind.into(),
            version: 1,
            data: json!({"fixture":true}),
        };
        lab_core::validate_entity_key(&e.key).unwrap();
        let seq = index as u64 + 1;
        project(&db, &e, seq).unwrap();
        state.created.insert(e.key.clone(), seq);
        state.updated.insert(e.key.clone(), seq);
        state.entities.insert(e.key.clone(), e);
    }
    verify_projections(&db, &state).unwrap();
    let unknown = lab_core::Entity {
        key: "qwen_unowned:main".into(),
        kind: "qwen_unowned".into(),
        version: 1,
        data: Value::Null,
    };
    assert!(
        matches!(project(&db,&unknown,3),Err(LabError::Storage(v)) if v=="unsupported entity projection")
    );
}
