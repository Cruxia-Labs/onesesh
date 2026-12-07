#[test]
fn variable_storage_migrates_full_legacy_shares_and_reserves_real_contracts_once() {
    use crate::provider_storage::Limits;
    use result_storage::{publication_bound, VariablePool, MIGRATION_KEY};
    struct Rows(BTreeMap<String, Entity>);
    impl StateReader for Rows {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }
    impl Rows {
        fn apply(&mut self, rows: Vec<Entity>) {
            for entity in rows {
                self.0.insert(entity.key.clone(), entity);
            }
        }
    }
    let size = |maximum_payload_bytes, maximum_files| Limits {
        maximum_payload_bytes,
        maximum_files,
    };
    let mut prior = document();
    let plan = "b".repeat(64);
    prior.host_resource_allowance_sha256 = Some("c".repeat(64));
    prior.result_storage = Some(ResultStorage { expanded_public_file_ceiling: None,
        plan_sha256: plan.clone(),
        maximum_executions: 6,
        variable_pool: None,
    });
    let usage = key(RESULT_USAGE, &plan);
    let mut state = Rows(BTreeMap::new());
    state.apply(vec![
        created(
            "operating_policy_current",
            "active",
            json!({"policy_id":prior.policy_id}),
        ),
        created(
            "operating_policy",
            &prior.policy_id,
            to_value(&prior).unwrap(),
        ),
        Entity {
            key: usage.clone(),
            kind: RESULT_USAGE.into(),
            version: 5,
            data: json!({"used":5}),
        },
    ]);
    let terms = VariablePool {
        schema_version: 2,
        legacy_allocations: 5,
        legacy_share: size(24 << 20, 32),
        pool: size(160 << 20, 256),
        unattributed_charged: size(89906, 16),
        publication_plan_sha256: "d".repeat(64),
        publication_guard_sha256: "e".repeat(64),
    };
    let mut next = prior.clone();
    next.policy_id = "variable-tiny".into();
    next.result_storage.as_mut().unwrap().variable_pool = Some(terms.clone());
    next.result_storage.as_mut().unwrap().maximum_executions = 8;
    next.validate().unwrap();
    let command = |id: &str, used| Envelope {
        schema_version: 2,
        command_id: id.into(),
        command_type: "execution.submit".into(),
        expected_head: None,
        payload: json!({}),
        preconditions: [
            (CURRENT_KEY.into(), 1),
            (usage.clone(), used),
            (MIGRATION_KEY.into(), 0),
            (key(RESULT_ALLOCATION, id), 0),
        ]
        .into(),
    };
    let opening = result_storage::installation(&command("install", 5), &state, &next).unwrap();
    let mut wrong = next.clone();
    wrong
        .result_storage
        .as_mut()
        .unwrap()
        .variable_pool
        .as_mut()
        .unwrap()
        .legacy_allocations -= 1;
    assert!(result_storage::installation(&command("wrong", 5), &state, &wrong).is_err());
    state.apply(opening);
    assert_eq!(
        state.0[&usage].data["reserved"],
        to_value(size((120 << 20) + 89906, 176)).unwrap()
    );
    assert!(result_storage::installation(&command("rollback", 6), &state, &prior).is_err());
    wrong.result_storage.as_mut().unwrap().plan_sha256 = "9".repeat(64);
    assert!(result_storage::installation(&command("alias", 6), &state, &wrong).is_err());
    let mut ordinal = 5;
    for (id, n) in [("train", 9), ("child-eval", 5), ("parent-eval", 5)] {
        let exact = publication_bound(std::iter::repeat(1 << 20).take(n)).unwrap();
        let c = command(id, state.0[&usage].version);
        let rows =
            reserve_selected_result(&c, &state, &next, id, &"f".repeat(64), Some(exact)).unwrap();
        state.apply(rows);
        ordinal += 1;
        let a = &state.0[&key(RESULT_ALLOCATION, id)];
        assert_eq!(a.data["ordinal"], ordinal);
        assert_eq!(a.data["publication_limits"], to_value(exact).unwrap());
        assert!(
            reserve_selected_result(&c, &state, &next, id, &"f".repeat(64), Some(exact)).is_err()
        );
    }
    assert_eq!(
        state.0[&usage].data["reserved"],
        to_value(size(166158130, 220)).unwrap()
    );
    next.result_storage.as_mut().unwrap().maximum_executions = 12;
    for over in [size(1614031, 2), size(1, 37), size(24 << 20, 2)] {
        assert!(reserve_selected_result(
            &command("over", 9),
            &state,
            &next,
            "over",
            &"f".repeat(64),
            Some(over)
        )
        .is_err());
    }
    assert!(publication_bound([u64::MAX]).is_err());

    // A public filename expansion neither creates another usage namespace
    // nor resets allocations that already consumed their original ceilings.
    let mut expanded = next.clone();
    expanded.result_storage.as_mut().unwrap().expanded_public_file_ceiling = Some(384);
    let install = command("expand", state.0[&usage].version);
    let before = state.0[&usage].clone();
    let original_marker = state.0[MIGRATION_KEY].clone();
    let writes = result_storage::installation(&install, &state, &expanded).unwrap();
    assert_eq!(writes.len(), 1);
    let after = &writes[0];
    assert_eq!(&after.key, &usage);
    assert_eq!(after.data["reserved"], before.data["reserved"]);
    assert_eq!(after.data["used"], before.data["used"]);
    assert_eq!(after.data["schema_version"], 4);
    assert_eq!(after.data["expanded_public_file_ceiling"], 384);
    let mut grown = Rows(state.0.clone());
    grown.apply(writes);
    assert_eq!(grown.0[MIGRATION_KEY], original_marker);
    assert!(result_storage::installation(&install, &grown, &expanded).unwrap().is_empty());
    assert!(result_storage::installation(&install, &grown, &next).is_err());
    let bounded = expanded.result_storage.as_ref().unwrap();
    // The old 256-name limit would reject these two additional 20-name jobs.
    let mut current = grown.0[&usage].clone();
    for ordinal in [9, 10] {
        let (updated, actual, _) = result_storage::next(bounded, Some(&current), Some(size(20, 20))).unwrap();
        assert_eq!(actual, ordinal);
        current.data = updated;
    }
    assert_eq!(current.data["reserved"]["maximum_files"], 260);
    assert!(result_storage::next(bounded, Some(&current), Some(size(2 << 20, 2))).is_err());
    assert!(result_storage::next(bounded, Some(&before), Some(size(20, 20))).is_err());
    let mut missing_cas = install.clone();
    missing_cas.preconditions.remove(&usage);
    assert!(result_storage::installation(&missing_cas, &state, &expanded).is_err());

    // Two verified terminal evaluation closures retain the gross allocation.
    // An unchanged lifetime limit still refuses admission even after release.
    let mut retained = state.0[&usage].clone();
    retained.data["schema_version"] = json!(3);
    retained.data["released"] = to_value(size(50083228, 40)).unwrap();
    let mut storage = next.result_storage.unwrap();
    storage.maximum_executions = 8;
    let train = publication_bound([1 << 20; 9]).unwrap();
    let eval = publication_bound([1 << 20; 5]).unwrap();
    assert!(result_storage::next(&storage, Some(&retained), Some(train)).is_err());
    storage.maximum_executions = 11;
    for (i, amount) in [train, eval, eval].into_iter().enumerate() {
        let (data, ordinal, limit) =
            result_storage::next(&storage, Some(&retained), Some(amount)).unwrap();
        assert_eq!(ordinal, 9 + i as u64);
        assert_eq!(limit, Some(amount));
        retained.data = data;
    }
    assert_eq!(
        retained.data,
        json!({"schema_version":3,"used":11,"reserved":size(206397234,264),
        "released":size(50083228,40)})
    );
    assert!(result_storage::next(&storage, Some(&retained), Some(eval)).is_err());
    storage.maximum_executions = 12;
    for (version, released) in [
        (2, size(50083228, 40)),
        (3, size(u64::MAX, 0)),
        (3, size(206397234, 264)),
    ] {
        let mut damaged = retained.clone();
        damaged.data["schema_version"] = json!(version);
        damaged.data["released"] = to_value(released).unwrap();
        assert!(result_storage::next(&storage, Some(&damaged), Some(eval)).is_err());
    }
}

#[test]
fn refused_attempt_keeps_its_share_when_a_recovery_share_is_reserved() {
    use crate::provider_storage::Limits;
    struct Rows(BTreeMap<String, Entity>);
    impl StateReader for Rows {
        fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> { Ok(self.0.get(k).cloned()) }
    }
    let limits = |maximum_payload_bytes, maximum_files| Limits { maximum_payload_bytes, maximum_files };
    let plan = "b".repeat(64);
    let mut policy = document();
    policy.result_storage = Some(ResultStorage {
        plan_sha256: plan.clone(), maximum_executions: 24, expanded_public_file_ceiling: Some(384),
        variable_pool: Some(result_storage::VariablePool {
            schema_version: 2, legacy_allocations: 5, legacy_share: limits(24 << 20, 32),
            pool: limits(160 << 20, 256), unattributed_charged: limits(89906, 16),
            publication_plan_sha256: "d".repeat(64), publication_guard_sha256: "e".repeat(64),
        }),
    });
    let usage = created(RESULT_USAGE, &plan, json!({"schema_version":4,"used":17,
        "reserved":limits(295264050,360),"released":limits(151553946,76),"expanded_public_file_ceiling":384}));
    let prior = created(RESULT_ALLOCATION, "evaluation", json!({"ordinal":17}));
    let pointer = created("operating_policy_current", "active", json!({"policy_id":policy.policy_id}));
    let mut rows = Rows([usage.clone(), prior.clone(), pointer].into_iter().map(|r| (r.key.clone(),r)).collect());
    let exact = result_storage::publication_bound([1 << 20; 5]).unwrap();
    let attempt = "evaluation-attempt-2";
    let command = Envelope { schema_version:2, command_type:"execution.recover".into(), command_id:"recover".into(),
        expected_head:None, payload:json!({"execution_id":"evaluation","attempt_id":attempt,"reason":"worker refused",
        "additional_reservation_nano_usd":0,"local_tiny_policy_sha256":"f".repeat(64)}), preconditions:[(usage.key.clone(),1),(CURRENT_KEY.into(),1),
        (key(RECOVERY_RESULT_ALLOCATION,attempt),0)].into() };
    crate::validate_envelope(&command).unwrap();
    let reserve = |state: &Rows| reserve_publication(&command,state,&policy,"evaluation",&"f".repeat(64),
        Some(exact),(RECOVERY_RESULT_ALLOCATION,attempt));
    for row in reserve(&rows).unwrap() { rows.0.insert(row.key.clone(),row); }
    let allocation = &rows.0[&key(RECOVERY_RESULT_ALLOCATION,attempt)];
    assert_eq!(allocation.data["execution_id"], "evaluation");
    assert_eq!(allocation.data["publication_limits"], to_value(exact).unwrap());
    assert_eq!(allocation.data["ordinal"], 18);
    assert_eq!(rows.0[&prior.key], prior);
    assert_eq!(rows.0[&usage.key].data["reserved"], to_value(limits(305880882,372)).unwrap());
    assert!(reserve(&rows).is_err());
}
