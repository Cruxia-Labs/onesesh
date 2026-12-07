use lab_accounting::{Money, Status};
use lab_core::{execution as ex, science, Entity, Envelope, LabError, StateReader, Transition};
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
    fn apply(&mut self, transition: Transition) {
        for entity in transition.writes {
            self.0.insert(entity.key.clone(), entity);
        }
    }
    fn ordinary(&mut self, command: &Envelope) {
        self.apply(lab_core::decide(command, self).unwrap());
    }
    fn execute(&mut self, command: &Envelope, evidence: &ex::Evidence) -> Transition {
        let transition = ex::decide(command, self, evidence).unwrap();
        self.apply(transition.clone());
        transition
    }
    fn version(&self, key: &str) -> u64 {
        self.0.get(key).map_or(0, |value| value.version)
    }
    fn bound(&self, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
        let mut command = command(kind, payload);
        for key in keys {
            command
                .preconditions
                .insert((*key).into(), self.version(key));
        }
        command
    }
    fn snapshot(&self) -> Value {
        serde_json::to_value(&self.0).unwrap()
    }
}
fn hash(c: char) -> String {
    c.to_string().repeat(64)
}
fn money(value: i64) -> Money {
    Money::new(value).unwrap()
}
fn command(kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: "test_command".into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}
fn spec(resource: ex::ResourceClass) -> char {
    match resource {
        ex::ResourceClass::Cpu => '1',
        ex::ResourceClass::Gpu => '2',
        ex::ResourceClass::Investigator => '3',
    }
}
fn spec_grant(resource: ex::ResourceClass) -> &'static str {
    match resource {
        ex::ResourceClass::Cpu => "cpu_spec",
        ex::ResourceClass::Gpu => "gpu_spec",
        ex::ResourceClass::Investigator => "investigator_spec",
    }
}
fn objects(resource: ex::ResourceClass) -> ex::Evidence {
    ex::Evidence::Objects {
        objects: [spec(resource), 'd', 'e']
            .into_iter()
            .map(|c| ex::ObjectBinding {
                artifact_sha256: hash(c),
                size_bytes: 100,
            })
            .collect(),
    }
}
fn approval(released: i64, ceiling: i64) -> ex::Evidence {
    ex::Evidence::Approval {
        approval_sha256: hash('a'),
        document: ex::ApprovalDocument {
            schema_version: 1,
            budget_id: "b".into(),
            ceiling_nano_usd: money(ceiling),
            released_nano_usd: money(released),
        },
    }
}
fn grant(memory: &mut Memory, id: &str, c: char, active: bool) {
    let command = memory.bound(
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash(c),"active":active}),
        &[&format!("scientific_grant:{id}")],
    );
    let evidence = if active {
        science::Evidence::Object(science::ObjectBinding {
            artifact_sha256: hash(c),
            size_bytes: 100,
        })
    } else {
        science::Evidence::None
    };
    memory.apply(science::decide(&command, memory, &evidence).unwrap());
}
fn scope_doc(reservation: i64) -> ex::ScopeDocument {
    ex::ScopeDocument {
        schema_version: 1,
        investigation_id: "i".into(),
        plan_sha256: hash('f'),
        budget_id: "b".into(),
        entries: [
            ex::ResourceClass::Cpu,
            ex::ResourceClass::Gpu,
            ex::ResourceClass::Investigator,
        ]
        .into_iter()
        .map(|resource| ex::ScopeEntry {
            source_model_id: None,
            remote_tiny_transport: None,
            specification_sha256: hash(spec(resource)),
            instrument_sha256: hash('d'),
            request_sha256: hash('e'),
            resource_class: resource,
            maximum_reservation_nano_usd: money(reservation),
            grant_ids: vec![
                spec_grant(resource).into(),
                "instrument".into(),
                "request".into(),
            ],
        })
        .collect(),
    }
}
fn scope_command(memory: &Memory, id: &str) -> Envelope {
    memory.bound(
        "execution.scope_admit",
        json!({"scope_id":id,"investigation_id":"i","scope_sha256":hash('b')}),
        &[
            &format!("execution_scope:{id}"),
            "investigation:i",
            "budget:b",
            "scientific_grant:cpu_spec",
            "scientific_grant:gpu_spec",
            "scientific_grant:investigator_spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
        ],
    )
}
fn scope_evidence(reservation: i64) -> ex::Evidence {
    ex::Evidence::Scope {
        scope_sha256: hash('b'),
        document: scope_doc(reservation),
    }
}
fn fixture(reservation: i64, released: i64) -> Memory {
    let mut memory = Memory::default();
    memory.ordinary(&command("session.create", json!({"session_id":"s"})));
    memory.ordinary(&command("investigation.create", json!({"session_id":"s","investigation_id":"i","question":"Does this intervention improve retention?"})));
    let accept = memory.bound(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":hash('f')}),
        &["investigation:i"],
    );
    memory.ordinary(&accept);
    set_mode(&mut memory, "execution");
    for (id, c) in [
        ("cpu_spec", '1'),
        ("gpu_spec", '2'),
        ("investigator_spec", '3'),
        ("instrument", 'd'),
        ("request", 'e'),
    ] {
        grant(&mut memory, id, c, true);
    }
    let install = memory.bound(
        "authority.install",
        json!({"budget_id":"b","approval_sha256":hash('a')}),
        &["budget:b"],
    );
    memory.execute(&install, &approval(released, released));
    let scope = scope_command(&memory, "scope");
    memory.execute(&scope, &scope_evidence(reservation));
    memory
}
fn set_mode(memory: &mut Memory, mode: &str) {
    let command = memory.bound(
        "investigation.mode",
        json!({"investigation_id":"i","mode":mode}),
        &["investigation:i"],
    );
    memory.ordinary(&command);
}
fn submit(
    memory: &Memory,
    id: &str,
    resource: ex::ResourceClass,
    reservation: i64,
    replicate: Option<&str>,
) -> Envelope {
    memory.bound("execution.submit",json!({"execution_id":format!("e{id}"),"attempt_id":format!("a{id}"),"scope_id":"scope","specification_sha256":hash(spec(resource)),"instrument_sha256":hash('d'),"request_sha256":hash('e'),"resource_class":resource,"reservation_nano_usd":reservation,"replication_of":replicate}),
        &["execution_scope:scope","budget:b",&format!("execution:e{id}"),&format!("attempt:a{id}"),&format!("scientific_grant:{}",spec_grant(resource)),"scientific_grant:instrument","scientific_grant:request"])
}
fn claim(memory: &Memory, id: &str, worker: &str) -> Envelope {
    memory.bound(
        "attempt.claim",
        json!({"attempt_id":format!("a{id}"),"worker_id":worker}),
        &[&format!("attempt:a{id}")],
    )
}
fn consume(memory: &Memory, id: &str, worker: &str) -> Envelope {
    memory.bound(
        "attempt.consume_start",
        json!({"attempt_id":format!("a{id}"),"worker_id":worker}),
        &[&format!("attempt:a{id}")],
    )
}
fn admit(
    memory: &mut Memory,
    id: &str,
    resource: ex::ResourceClass,
    reservation: i64,
    replicate: Option<&str>,
) {
    let command = submit(memory, id, resource, reservation, replicate);
    memory.execute(&command, &objects(resource));
}

#[test]
fn generic_reducer_and_caller_proof_fields_cannot_authorize_execution() {
    struct NoReads;
    impl StateReader for NoReads {
        fn entity(&self, _: &str) -> Result<Option<Entity>, LabError> {
            panic!("generic path read execution state")
        }
    }
    let memory = fixture(100, 1000);
    for command in [
        command(
            "authority.install",
            json!({"budget_id":"b","approval_sha256":hash('a')}),
        ),
        command(
            "authority.release",
            json!({"budget_id":"b","approval_sha256":hash('a')}),
        ),
        scope_command(&memory, "other"),
        submit(&memory, "1", ex::ResourceClass::Cpu, 100, None),
        claim(&memory, "1", "w"),
        consume(&memory, "1", "w"),
    ] {
        lab_core::validate_envelope(&command).unwrap();
        assert!(lab_core::decide(&command, &NoReads).is_err());
        for field in ["verified", "evidence", "dispatch_authorized"] {
            let mut forged = command.clone();
            forged.payload[field] = json!(true);
            assert!(lab_core::validate_envelope(&forged).is_err());
        }
    }
}

#[test]
fn authority_requires_matching_verified_document_and_releases_preserve_holds() {
    let mut memory = fixture(100, 1000);
    let mut missing = memory.clone();
    missing.0.remove("budget:b");
    assert!(ex::decide(
        &scope_command(&missing, "other"),
        &missing,
        &scope_evidence(100)
    )
    .is_err());
    let install = missing.bound(
        "authority.install",
        json!({"budget_id":"b","approval_sha256":hash('c')}),
        &["budget:b"],
    );
    assert!(ex::decide(&install, &missing, &approval(1000, 1000)).is_err());
    let install = missing.bound(
        "authority.install",
        json!({"budget_id":"b","approval_sha256":hash('a')}),
        &["budget:b"],
    );
    missing.execute(&install, &approval(500, 1000));
    assert!(ex::decide(&install, &missing, &approval(500, 1000)).is_err());
    admit(&mut missing, "1", ex::ResourceClass::Cpu, 100, None);
    let before = ex::budget(&missing, "b").unwrap().1.totals;
    let release = missing.bound(
        "authority.release",
        json!({"budget_id":"b","approval_sha256":hash('a')}),
        &["budget:b"],
    );
    for bad in [approval(400, 1000), approval(1000, 2000)] {
        assert!(ex::decide(&release, &missing, &bad).is_err());
    }
    missing.execute(&release, &approval(1000, 1000));
    assert_eq!(ex::budget(&missing, "b").unwrap().1.totals, before);
    // An installed ceiling is not a release; funds below the next maximum fail.
    admit(&mut memory, "1", ex::ResourceClass::Cpu, 100, None);
    assert_eq!(
        ex::budget(&memory, "b")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get(),
        100
    );
}

#[test]
fn scopes_bind_current_plan_and_all_three_granted_objects_per_entry() {
    let memory = fixture(100, 1000);
    let command = scope_command(&memory, "new_scope");
    for missing in ["cpu_spec", "instrument", "request"] {
        let mut document = scope_doc(100);
        document.entries[0].grant_ids.retain(|id| id != missing);
        let evidence = ex::Evidence::Scope {
            scope_sha256: hash('b'),
            document,
        };
        assert!(ex::decide(&command, &memory, &evidence).is_err());
    }
    let mut wrong = scope_doc(100);
    wrong.plan_sha256 = hash('c');
    assert!(ex::decide(
        &command,
        &memory,
        &ex::Evidence::Scope {
            scope_sha256: hash('b'),
            document: wrong
        }
    )
    .is_err());
    let mut foreign = memory.clone();
    foreign.0.get_mut("scientific_grant:request").unwrap().data["investigation_id"] =
        json!("foreign");
    assert!(ex::decide(&command, &foreign, &scope_evidence(100)).is_err());
    let mut revoked = memory.clone();
    grant(&mut revoked, "request", 'e', false);
    assert!(ex::decide(
        &scope_command(&revoked, "new_scope"),
        &revoked,
        &scope_evidence(100)
    )
    .is_err());
    let mut exploration = memory.clone();
    set_mode(&mut exploration, "exploration");
    exploration.execute(
        &scope_command(&exploration, "planned_scope"),
        &scope_evidence(100),
    );
    assert!(ex::capture(
        &submit(&exploration, "1", ex::ResourceClass::Cpu, 100, None),
        &exploration
    )
    .is_err());
}

#[test]
fn semantic_resubmission_reuses_original_but_explicit_replication_reserves_again() {
    let mut memory = fixture(100, 1000);
    admit(&mut memory, "1", ex::ResourceClass::Cpu, 100, None);
    let before = memory.snapshot();
    let mut duplicate = submit(&memory, "new_identity", ex::ResourceClass::Cpu, 100, None);
    duplicate.command_id = "different_command".into();
    let result = memory.execute(&duplicate, &objects(ex::ResourceClass::Cpu));
    assert!(result.writes.is_empty());
    assert_eq!(
        result.outcome,
        json!({"execution_id":"e1","attempt_id":"a1","reused":true,"dispatch_authorized":false})
    );
    assert_eq!(memory.snapshot(), before);
    let mut changed = duplicate.clone();
    changed.payload["request_sha256"] = json!(hash('c'));
    assert!(ex::capture(&changed, &memory).is_err());
    admit(&mut memory, "2", ex::ResourceClass::Cpu, 100, Some("e1"));
    assert_eq!(
        ex::budget(&memory, "b")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get(),
        200
    );
    assert_eq!(
        ex::execution(&memory, "e2").unwrap().1.replication_of,
        Some("e1".into())
    );
    assert_eq!(ex::execution(&memory, "e1").unwrap().1.replication_of, None);
    // Caller-supplied stale CAS is still honored, including duplicates.
    duplicate.preconditions.insert("budget:b".into(), 1);
    assert!(ex::decide(&duplicate, &memory, &objects(ex::ResourceClass::Cpu)).is_err());
}

#[test]
fn ordinary_semantic_duplicate_cannot_open_inputs_after_revocation() {
    let mut memory = fixture(100, 1000);
    admit(&mut memory, "1", ex::ResourceClass::Cpu, 100, None);
    grant(&mut memory, "request", 'e', false);
    let duplicate = submit(&memory, "2", ex::ResourceClass::Cpu, 100, None);
    assert!(ex::capture(&duplicate, &memory).is_err());
    assert!(ex::decide(&duplicate, &memory, &objects(ex::ResourceClass::Cpu)).is_err());
}

#[test]
fn competing_budget_snapshot_cannot_double_reserve() {
    let mut memory = fixture(100, 100);
    let cpu = submit(&memory, "cpu", ex::ResourceClass::Cpu, 100, None);
    let gpu = submit(&memory, "gpu", ex::ResourceClass::Gpu, 100, None);
    memory.execute(&cpu, &objects(ex::ResourceClass::Cpu));
    let before = memory.snapshot();
    assert!(ex::decide(&gpu, &memory, &objects(ex::ResourceClass::Gpu)).is_err());
    let fresh_gpu = submit(&memory, "gpu", ex::ResourceClass::Gpu, 100, None);
    assert!(ex::decide(&fresh_gpu, &memory, &objects(ex::ResourceClass::Gpu)).is_err());
    assert_eq!(memory.snapshot(), before);
    assert_eq!(
        ex::budget(&memory, "b")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get(),
        100
    );
}

#[test]
fn scope_rejects_changed_request_instrument_resource_reservation_and_forged_objects() {
    let memory = fixture(100, 1000);
    let good = submit(&memory, "1", ex::ResourceClass::Cpu, 100, None);
    for (field, value) in [
        ("specification_sha256", json!(hash('9'))),
        ("instrument_sha256", json!(hash('9'))),
        ("request_sha256", json!(hash('9'))),
        ("resource_class", json!("gpu")),
        ("reservation_nano_usd", json!(99)),
        ("reservation_nano_usd", json!(101)),
    ] {
        let mut changed = good.clone();
        changed.payload[field] = value;
        assert!(ex::capture(&changed, &memory).is_err());
    }
    for object_set in [
        vec![],
        vec![ex::ObjectBinding {
            artifact_sha256: hash('9'),
            size_bytes: 100,
        }],
    ] {
        assert!(ex::decide(
            &good,
            &memory,
            &ex::Evidence::Objects {
                objects: object_set
            }
        )
        .is_err());
    }
    let mut invalid = objects(ex::ResourceClass::Cpu);
    if let ex::Evidence::Objects { objects } = &mut invalid {
        objects[0].size_bytes = 0;
    }
    assert!(ex::decide(&good, &memory, &invalid).is_err());
    let mut invalid = objects(ex::ResourceClass::Cpu);
    if let ex::Evidence::Objects { objects } = &mut invalid {
        objects.push(objects[0].clone());
    }
    assert!(ex::decide(&good, &memory, &invalid).is_err());
}

#[test]
fn fixed_resource_limits_and_worker_exclusivity_include_consumed_unknown_work() {
    for resource in [ex::ResourceClass::Cpu, ex::ResourceClass::Gpu] {
        let mut memory = fixture(100, 1000);
        for index in 0..=resource.capacity() {
            let id = index.to_string();
            admit(
                &mut memory,
                &id,
                resource,
                100,
                if index == 0 { None } else { Some("e0") },
            );
            let claim = claim(&memory, &id, &format!("w{index}"));
            if index < resource.capacity() {
                memory.execute(&claim, &objects(resource));
                let consume = consume(&memory, &id, &format!("w{index}"));
                memory.execute(&consume, &objects(resource));
            } else {
                assert!(ex::capture(&claim, &memory).is_err());
                assert!(ex::decide(&claim, &memory, &objects(resource)).is_err());
            }
        }
        let extra = if resource == ex::ResourceClass::Gpu {
            ex::ResourceClass::Cpu
        } else {
            ex::ResourceClass::Gpu
        };
        admit(&mut memory, "other", extra, 100, None);
        assert!(ex::capture(&claim(&memory, "other", "w0"), &memory).is_err());
        let (_, budget) = ex::budget(&memory, "b").unwrap();
        assert_eq!(
            budget.totals.reserved_nano_usd.get(),
            ((resource.capacity() + 2) * 100) as i128
        );
    }
}

#[test]
fn investigator_resource_cannot_claim_without_its_real_owner_binding() {
    let mut memory = fixture(100, 1000);
    admit(
        &mut memory,
        "unowned",
        ex::ResourceClass::Investigator,
        100,
        None,
    );
    let before = ex::budget(&memory, "b").unwrap().1;
    let command = claim(&memory, "unowned", "worker");
    assert!(ex::capture(&command, &memory).is_err());
    assert!(ex::decide(&command, &memory, &objects(ex::ResourceClass::Investigator)).is_err());
    assert_eq!(ex::budget(&memory, "b").unwrap().1, before);
}

#[test]
fn mode_pause_plan_and_grants_are_rechecked_at_both_claim_and_consume() {
    for after_claim in [false, true] {
        for gate in ["mode", "pause", "plan", "grant"] {
            let mut memory = fixture(100, 1000);
            admit(&mut memory, "1", ex::ResourceClass::Cpu, 100, None);
            if after_claim {
                let c = claim(&memory, "1", "w");
                memory.execute(&c, &objects(ex::ResourceClass::Cpu));
            }
            match gate {
                "mode" => set_mode(&mut memory, "planning"),
                "pause" => {
                    let c = memory.bound("lab.pause", json!({"paused":true}), &["lab:control"]);
                    memory.ordinary(&c);
                }
                "plan" => {
                    let c = memory.bound(
                        "plan.accept",
                        json!({"investigation_id":"i","plan_sha256":hash('c')}),
                        &["investigation:i"],
                    );
                    memory.ordinary(&c);
                }
                "grant" => grant(&mut memory, "request", 'e', false),
                _ => unreachable!(),
            }
            let c = if after_claim {
                consume(&memory, "1", "w")
            } else {
                claim(&memory, "1", "w")
            };
            let before = memory.snapshot();
            assert!(
                ex::capture(&c, &memory).is_err(),
                "preflight {gate} after claim {after_claim}"
            );
            assert!(ex::decide(&c, &memory, &objects(ex::ResourceClass::Cpu)).is_err());
            assert_eq!(memory.snapshot(), before);
            assert_eq!(
                ex::budget(&memory, "b")
                    .unwrap()
                    .1
                    .totals
                    .reserved_nano_usd
                    .get(),
                100
            );
        }
    }
}

#[test]
fn start_is_one_transition_with_no_reusable_authority_in_receipt_or_recovery() {
    let mut memory = fixture(100, 1000);
    admit(&mut memory, "1", ex::ResourceClass::Cpu, 100, None);
    let c = claim(&memory, "1", "w");
    memory.execute(&c, &objects(ex::ResourceClass::Cpu));
    assert!(ex::capture(&consume(&memory, "1", "other_worker"), &memory).is_err());
    let consumed = consume(&memory, "1", "w");
    let result = memory.execute(&consumed, &objects(ex::ResourceClass::Cpu));
    assert_eq!(result.outcome["dispatch_authorized"], false);
    assert_eq!(result.outcome["external_outcome"], "unresolved");
    assert!(result.outcome.get("permit").is_none());
    let (_, attempt) = ex::attempt(&memory, "a1").unwrap();
    assert_eq!(attempt.status, ex::AttemptStatus::StartConsumed);
    let (_, execution) = ex::execution(&memory, "e1").unwrap();
    assert_eq!(execution.ledger.status(), Status::Uncertain);
    assert!(execution.ledger.needs_reconciliation());
    let current = consume(&memory, "1", "w");
    assert!(ex::decide(&current, &memory, &objects(ex::ResourceClass::Cpu)).is_err());
    assert!(ex::decide(
        &claim(&memory, "1", "new_worker"),
        &memory,
        &objects(ex::ResourceClass::Cpu)
    )
    .is_err());
    assert!(lab_core::validate_envelope(&command(
        "execution.recover",
        json!({"execution_id":"e1"})
    ))
    .is_err());
    assert_eq!(
        ex::budget(&memory, "b")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get(),
        100
    );
}

#[test]
fn zero_cost_local_work_retains_identity_and_capacity_without_inventing_spend() {
    let mut memory = fixture(0, 0);
    let unrelated = memory.snapshot();
    admit(&mut memory, "1", ex::ResourceClass::Cpu, 0, None);
    let c = claim(&memory, "1", "w");
    memory.execute(&c, &objects(ex::ResourceClass::Cpu));
    let c = consume(&memory, "1", "w");
    memory.execute(&c, &objects(ex::ResourceClass::Cpu));
    let (_, budget) = ex::budget(&memory, "b").unwrap();
    assert_eq!(budget.totals.reserved_nano_usd.get(), 0);
    assert_eq!(budget.totals.spent_nano_usd.get(), 0);
    for (key, value) in unrelated.as_object().unwrap() {
        if key != "budget:b" {
            assert_eq!(&memory.snapshot()[key], value, "unrelated {key} changed");
        }
    }
    assert!(memory.0.get("worker:w").is_some());
    assert_eq!(
        memory.0["resource_capacity:cpu"].data["active_attempt_ids"],
        json!(["a1"])
    );
}

#[test]
fn old_grant_versions_never_revive_and_negative_availability_blocks_existing_claim() {
    let mut memory = fixture(100, 1000);
    admit(&mut memory, "1", ex::ResourceClass::Cpu, 100, None);
    grant(&mut memory, "request", 'e', false);
    grant(&mut memory, "request", 'e', true);
    assert!(ex::capture(&claim(&memory, "1", "w"), &memory).is_err());
    let mut memory = fixture(100, 1000);
    admit(&mut memory, "1", ex::ResourceClass::Cpu, 100, None);
    // Simulate a separately retained overrun; this slice cannot hide it or claim.
    memory.0.get_mut("budget:b").unwrap().data["totals"]["reserved_nano_usd"] = json!("1100");
    assert!(ex::capture(&claim(&memory, "1", "w"), &memory).is_err());
    assert_eq!(
        ex::budget(&memory, "b")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get(),
        1100
    );
}

fn started(reservation: i64, released: i64) -> Memory {
    let mut memory = fixture(reservation, released);
    admit(&mut memory, "1", ex::ResourceClass::Cpu, reservation, None);
    let command = claim(&memory, "1", "worker");
    memory.execute(&command, &objects(ex::ResourceClass::Cpu));
    let command = consume(&memory, "1", "worker");
    memory.execute(&command, &objects(ex::ResourceClass::Cpu));
    memory
}
fn collect_command(memory: &Memory, attempt_id: &str, collection_id: &str) -> Envelope {
    memory.bound(
        "attempt.collect_local",
        json!({"attempt_id":attempt_id,"collection_id":collection_id}),
        &[
            &format!("attempt:{attempt_id}"),
            &format!("local_collection:{collection_id}"),
        ],
    )
}
fn completion(memory: &Memory, attempt_id: &str, outcome: ex::LocalOutcome) -> ex::Evidence {
    // A reducer fixture supplies trusted evidence directly. Store tests must
    // establish this proof through an actual consumed local callback.
    let binding = ex::start_binding(memory, attempt_id).unwrap();
    let (_, attempt) = ex::attempt(memory, attempt_id).unwrap();
    ex::Evidence::LocalCollection {
        binding: ex::LocalCollectionBinding {
            execution_id: binding.execution_id,
            attempt_id: binding.attempt_id,
            worker_id: binding.worker_id,
            specification_sha256: binding.specification_sha256,
            instrument_sha256: binding.instrument_sha256,
            request_sha256: binding.request_sha256,
            consumption_command_id: attempt.consumption_command_id.unwrap(),
            consumption_sequence: 7,
            receipt_sha256: hash('c'),
            outcome,
            outputs: vec![ex::OutputBinding {
                slot: "result".into(),
                artifact_sha256: hash('6'),
                size_bytes: 32,
            }],
            checker_sha256: hash('9'),
            cost_profile: ex::LOCAL_COST_PROFILE.into(),
        },
    }
}
fn collect(memory: &mut Memory, attempt_id: &str, collection_id: &str, outcome: ex::LocalOutcome) {
    let command = collect_command(memory, attempt_id, collection_id);
    let evidence = completion(memory, attempt_id, outcome);
    memory.execute(&command, &evidence);
}
fn settle_command(memory: &Memory, execution_id: &str) -> Envelope {
    memory.bound(
        "execution.settle_local",
        json!({"execution_id":execution_id}),
        &[&format!("execution:{execution_id}")],
    )
}
fn settle(memory: &mut Memory, execution_id: &str) {
    let command = settle_command(memory, execution_id);
    memory.execute(&command, &ex::Evidence::StateOnly);
}
fn recover_command(memory: &Memory, attempt_id: &str, additional: i64) -> Envelope {
    memory.bound("execution.recover",json!({"execution_id":"e1","attempt_id":attempt_id,"reason":"Explicit recovery after a retained local failure","additional_reservation_nano_usd":additional}), &["execution:e1","budget:b",&format!("attempt:{attempt_id}"),"scientific_grant:cpu_spec","scientific_grant:instrument","scientific_grant:request"])
}
fn observe(memory: &mut Memory, attempt_id: &str, id: &str, cost: i64) {
    let command=memory.bound("observation.cost",json!({"execution_id":"e1","attempt_id":attempt_id,"observation_id":id,"artifact_sha256":hash('7')}), &["execution:e1",&format!("cost_observation:{id}")]);
    let evidence = ex::Evidence::Cost {
        artifact_sha256: hash('7'),
        document: ex::CostDocument {
            schema_version: 1,
            execution_id: "e1".into(),
            attempt_id: attempt_id.into(),
            cumulative_nano_usd: money(cost),
            source_reference: "retained operator observation".into(),
        },
    };
    memory.execute(&command, &evidence);
}
fn conflict_command(memory: &Memory, id: &str) -> Envelope {
    memory.bound(
        "execution.conflict",
        json!({"execution_id":"e1","conflict_id":id,"artifact_sha256":hash('8')}),
        &["execution:e1", &format!("execution_conflict:{id}")],
    )
}

#[test]
fn completed_local_collection_releases_exact_capacity_but_never_accepts_a_model() {
    let mut memory = started(100, 1000);
    // A concurrent second operation must retain its own capacity and hold.
    admit(
        &mut memory,
        "other",
        ex::ResourceClass::Cpu,
        100,
        Some("e1"),
    );
    let command = claim(&memory, "other", "other_worker");
    memory.execute(&command, &objects(ex::ResourceClass::Cpu));
    let before = memory.snapshot();
    let command = collect_command(&memory, "a1", "c1");
    let evidence = completion(&memory, "a1", ex::LocalOutcome::Completed);
    let result = memory.execute(&command, &evidence);
    assert_eq!(result.outcome["model_acceptance"], false);
    assert_eq!(result.outcome["scientific_claim"], false);
    assert_eq!(
        memory.0["resource_capacity:cpu"].data["active_attempt_ids"],
        json!(["aother"])
    );
    assert_eq!(
        memory.0["worker:worker"].data["active_attempt_id"],
        Value::Null
    );
    assert_eq!(
        memory.0["worker:other_worker"].data,
        before["worker:other_worker"]["data"]
    );
    let (_, execution) = ex::execution(&memory, "e1").unwrap();
    assert_eq!(execution.first_collection_id, Some("c1".into()));
    assert!(execution.ledger.accepted_result_id().is_none());
    assert!(!execution.ledger.needs_reconciliation());
    assert_eq!(execution.ledger.status(), Status::Completed);
    assert_eq!(
        ex::budget(&memory, "b")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get(),
        200
    );
    assert!(ex::decide(&command, &memory, &evidence).is_err());
    settle(&mut memory, "e1");
    assert_eq!(
        ex::budget(&memory, "b")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get(),
        100
    );
    let duplicate = settle_command(&memory, "e1");
    assert!(memory
        .execute(&duplicate, &ex::Evidence::StateOnly)
        .writes
        .is_empty());
    for key in [
        "investigation:i",
        "scientific_grant:request",
        "execution_scope:scope",
    ] {
        assert_eq!(memory.snapshot()[key], before[key]);
    }
    assert!(
        !ex::local_collection(&memory, "c1")
            .unwrap()
            .1
            .model_acceptance
    );
}

#[test]
fn failed_or_refused_attempt_must_collect_and_settle_before_explicit_recovery() {
    for outcome in [ex::LocalOutcome::Failed, ex::LocalOutcome::Refused] {
        let mut memory = started(100, 1000);
        assert!(ex::capture(&recover_command(&memory, "a2", 150), &memory).is_err());
        collect(&mut memory, "a1", "c1", outcome);
        assert!(ex::capture(&recover_command(&memory, "a2", 150), &memory).is_err());
        settle(&mut memory, "e1");
        let recover = recover_command(&memory, "a2", 150);
        memory.execute(&recover, &objects(ex::ResourceClass::Cpu));
        let (_, execution) = ex::execution(&memory, "e1").unwrap();
        assert_eq!(execution.first_attempt_id, "a1");
        assert_eq!(execution.current_attempt_id, "a2");
        assert_eq!(execution.first_collection_id, Some("c1".into()));
        assert_eq!(execution.ledger.attempts().len(), 2);
        assert!(execution.ledger.attempts()[0].settled());
        assert_eq!(execution.ledger.attempts()[1].reservation(), money(150));
        assert_eq!(
            ex::budget(&memory, "b")
                .unwrap()
                .1
                .totals
                .reserved_nano_usd
                .get(),
            150
        );
        let claim = claim(&memory, "2", "worker");
        memory.execute(&claim, &objects(ex::ResourceClass::Cpu));
        let consume = consume(&memory, "2", "worker");
        memory.execute(&consume, &objects(ex::ResourceClass::Cpu));
        assert_eq!(
            ex::start_binding(&memory, "a2")
                .unwrap()
                .reservation_nano_usd,
            money(150)
        );
        collect(&mut memory, "a2", "c2", ex::LocalOutcome::Completed);
        settle(&mut memory, "e1");
        assert_eq!(
            ex::budget(&memory, "b")
                .unwrap()
                .1
                .totals
                .reserved_nano_usd
                .get(),
            0
        );
        assert_eq!(
            ex::execution(&memory, "e1").unwrap().1.first_collection_id,
            Some("c1".into())
        );
        assert!(ex::capture(&recover_command(&memory, "a3", 0), &memory).is_err());
    }
}

#[test]
fn collection_and_settlement_survive_pause_revocation_and_changed_plan() {
    let mut memory = started(100, 1000);
    let evidence = completion(&memory, "a1", ex::LocalOutcome::Failed);
    let pause = memory.bound("lab.pause", json!({"paused":true}), &["lab:control"]);
    memory.ordinary(&pause);
    set_mode(&mut memory, "exploration");
    grant(&mut memory, "request", 'e', false);
    let plan = memory.bound(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":hash('c')}),
        &["investigation:i"],
    );
    memory.ordinary(&plan);
    let command = collect_command(&memory, "a1", "c1");
    assert!(ex::capture(&command, &memory).is_ok());
    memory.execute(&command, &evidence);
    settle(&mut memory, "e1");
    assert_eq!(
        ex::budget(&memory, "b")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get(),
        0
    );
    assert!(ex::capture(&recover_command(&memory, "a2", 0), &memory).is_err());
    assert_eq!(memory.0["lab:control"].data["paused"], true);
    assert!(!memory.0["scientific_grant:request"].data["active"]
        .as_bool()
        .unwrap());
}

#[test]
fn local_completion_cannot_be_forged_by_state_only_evidence_or_mismatched_bindings() {
    let memory = started(100, 1000);
    let command = collect_command(&memory, "a1", "c1");
    assert!(ex::decide(&command, &memory, &ex::Evidence::StateOnly).is_err());
    for field in [
        "execution_id",
        "attempt_id",
        "worker_id",
        "specification_sha256",
        "instrument_sha256",
        "request_sha256",
        "consumption_command_id",
        "cost_profile",
    ] {
        let evidence = completion(&memory, "a1", ex::LocalOutcome::Completed);
        let mut value = serde_json::to_value(evidence).unwrap();
        value["binding"][field] = json!(if field.ends_with("sha256") {
            hash('0')
        } else {
            "wrong".into()
        });
        let wrong: ex::Evidence = serde_json::from_value(value).unwrap();
        assert!(
            ex::decide(&command, &memory, &wrong).is_err(),
            "mismatch {field}"
        );
    }
    for field in ["verified", "outputs", "receipt_sha256", "model_acceptance"] {
        let mut forged = command.clone();
        forged.payload[field] = json!(true);
        assert!(lab_core::validate_envelope(&forged).is_err());
    }
    let mut forged = memory.clone();
    forged.0.get_mut("worker:worker").unwrap().data["active_attempt_id"] = json!("other");
    assert!(ex::decide(
        &command,
        &forged,
        &completion(&memory, "a1", ex::LocalOutcome::Completed)
    )
    .is_err());
    let mut evidence = completion(&memory, "a1", ex::LocalOutcome::Completed);
    if let ex::Evidence::LocalCollection { binding } = &mut evidence {
        binding.consumption_sequence = 0;
    }
    assert!(ex::decide(&command, &memory, &evidence).is_err());
}

#[test]
fn late_cost_highwater_restores_unpaid_hold_and_never_claims_verified_billing() {
    let mut memory = started(100, 1000);
    collect(&mut memory, "a1", "c1", ex::LocalOutcome::Failed);
    settle(&mut memory, "e1");
    let recover = recover_command(&memory, "a2", 0);
    memory.execute(&recover, &objects(ex::ResourceClass::Cpu));
    observe(&mut memory, "a1", "cost1", 1200);
    let totals = ex::budget(&memory, "b").unwrap().1.totals;
    assert_eq!(totals.reserved_nano_usd.get(), 1300);
    assert_eq!(totals.spent_nano_usd.get(), 0);
    assert!(ex::capture(&claim(&memory, "2", "worker"), &memory).is_err());
    observe(&mut memory, "a1", "cost2", 20);
    assert_eq!(ex::budget(&memory, "b").unwrap().1.totals, totals);
    assert_eq!(
        ex::cost_observation(&memory, "cost2")
            .unwrap()
            .1
            .document
            .cumulative_nano_usd,
        money(20)
    );
    assert!(
        !ex::cost_observation(&memory, "cost1")
            .unwrap()
            .1
            .billing_verified
    );
    assert_eq!(
        ex::execution(&memory, "e1").unwrap().1.ledger.attempts()[0].known_cost(),
        Some(money(1200))
    );
    assert!(ex::capture(&settle_command(&memory, "e1"), &memory).is_err());
}

#[test]
fn contradiction_is_sticky_before_and_after_collection_and_preserves_first_result() {
    for before_collection in [false, true] {
        let mut memory = started(100, 1000);
        if !before_collection {
            collect(&mut memory, "a1", "c1", ex::LocalOutcome::Completed);
            settle(&mut memory, "e1");
        }
        let command = conflict_command(&memory, "conflict1");
        memory.execute(
            &command,
            &ex::Evidence::Conflict {
                artifact_sha256: hash('8'),
                size_bytes: 100,
            },
        );
        if before_collection {
            collect(&mut memory, "a1", "c1", ex::LocalOutcome::Completed);
        }
        let (_, execution) = ex::execution(&memory, "e1").unwrap();
        assert!(execution.hard_conflict);
        assert!(execution.ledger.needs_reconciliation());
        assert_eq!(execution.first_collection_id, Some("c1".into()));
        assert!(execution.ledger.accepted_result_id().is_none());
        assert_eq!(
            ex::budget(&memory, "b")
                .unwrap()
                .1
                .totals
                .reserved_nano_usd
                .get(),
            100
        );
        assert!(ex::capture(&settle_command(&memory, "e1"), &memory).is_err());
        assert!(ex::capture(&recover_command(&memory, "a2", 0), &memory).is_err());
        assert_eq!(
            ex::execution_conflict(&memory, "conflict1")
                .unwrap()
                .1
                .execution_id,
            "e1"
        );
        assert_eq!(
            memory.0["worker:worker"].data["active_attempt_id"],
            Value::Null
        );
    }
}

#[test]
fn zero_cost_lifecycle_and_recovery_remain_real_without_fabricated_spend() {
    let mut memory = started(0, 0);
    collect(&mut memory, "a1", "c1", ex::LocalOutcome::Refused);
    settle(&mut memory, "e1");
    let recover = recover_command(&memory, "a2", 0);
    memory.execute(&recover, &objects(ex::ResourceClass::Cpu));
    let claim = claim(&memory, "2", "worker");
    memory.execute(&claim, &objects(ex::ResourceClass::Cpu));
    let consume = consume(&memory, "2", "worker");
    memory.execute(&consume, &objects(ex::ResourceClass::Cpu));
    collect(&mut memory, "a2", "c2", ex::LocalOutcome::Completed);
    settle(&mut memory, "e1");
    assert_eq!(
        ex::budget(&memory, "b").unwrap().1.totals,
        lab_accounting::IndexedBudget::empty()
    );
    assert_eq!(
        ex::execution(&memory, "e1")
            .unwrap()
            .1
            .ledger
            .attempts()
            .len(),
        2
    );
}

#[test]
fn cost_observations_cannot_bind_another_attempt_and_local_collection_never_erases_cost() {
    let mut memory = started(100, 1000);
    let c=memory.bound("observation.cost",json!({"execution_id":"e1","attempt_id":"a1","observation_id":"cost","artifact_sha256":hash('7')}), &["execution:e1","cost_observation:cost"]);
    let wrong = ex::Evidence::Cost {
        artifact_sha256: hash('7'),
        document: ex::CostDocument {
            schema_version: 1,
            execution_id: "other".into(),
            attempt_id: "a1".into(),
            cumulative_nano_usd: money(1),
            source_reference: "observation".into(),
        },
    };
    assert!(ex::decide(&c, &memory, &wrong).is_err());
    observe(&mut memory, "a1", "cost", 1);
    collect(&mut memory, "a1", "c1", ex::LocalOutcome::Completed);
    assert_eq!(
        ex::execution(&memory, "e1").unwrap().1.ledger.attempts()[0].known_cost(),
        Some(money(1))
    );
    assert!(ex::capture(&settle_command(&memory, "e1"), &memory).is_err());
    let mut forged = memory.clone();
    forged.0.get_mut("local_collection:c1").unwrap().data["model_acceptance"] = json!(true);
    assert!(ex::local_collection(&forged, "c1").is_err());
    assert!(ex::execution(&forged, "e1").is_err());
}

#[test]
fn object_capture_retains_exact_nested_input_grants_through_claim_and_consumption() {
    let mut memory = fixture(100, 1000);
    grant(&mut memory, "nested_input", '4', true);
    let mut document = scope_doc(100);
    document.entries[0].grant_ids.push("nested_input".into());
    let mut scope = scope_command(&memory, "extended");
    scope.preconditions.insert(
        "scientific_grant:nested_input".into(),
        memory.version("scientific_grant:nested_input"),
    );
    memory.execute(
        &scope,
        &ex::Evidence::Scope {
            scope_sha256: hash('b'),
            document,
        },
    );
    let mut submit = submit(&memory, "1", ex::ResourceClass::Cpu, 100, None);
    submit.payload["scope_id"] = json!("extended");
    submit.preconditions.remove("execution_scope:scope");
    submit.preconditions.insert(
        "execution_scope:extended".into(),
        memory.version("execution_scope:extended"),
    );
    submit.preconditions.insert(
        "scientific_grant:nested_input".into(),
        memory.version("scientific_grant:nested_input"),
    );
    let ex::Inputs::Objects {
        grant_bindings: captured,
        ..
    } = ex::capture(&submit, &memory).unwrap()
    else {
        panic!("object capture expected")
    };
    assert_eq!(
        captured
            .iter()
            .map(|b| b.grant_id.as_str())
            .collect::<Vec<_>>(),
        vec!["cpu_spec", "instrument", "nested_input", "request"]
    );
    assert_eq!(
        captured
            .iter()
            .find(|b| b.grant_id == "nested_input")
            .unwrap()
            .artifact_sha256,
        hash('4')
    );
    memory.execute(&submit, &objects(ex::ResourceClass::Cpu));
    let claim = claim(&memory, "1", "w");
    let ex::Inputs::Objects { grant_bindings, .. } = ex::capture(&claim, &memory).unwrap() else {
        panic!("object capture expected")
    };
    assert_eq!(grant_bindings, captured);
    memory.execute(&claim, &objects(ex::ResourceClass::Cpu));
    let consume = consume(&memory, "1", "w");
    let ex::Inputs::Objects { grant_bindings, .. } = ex::capture(&consume, &memory).unwrap() else {
        panic!("object capture expected")
    };
    assert_eq!(grant_bindings, captured);
    grant(&mut memory, "nested_input", '4', false);
    assert!(ex::capture(&consume, &memory).is_err());
}

#[test]
fn n3_prestart_cost_observation_is_refused_and_preserves_claim_and_start() {
    let mut memory = fixture(100, 1000);
    admit(&mut memory, "1", ex::ResourceClass::Cpu, 100, None);
    let cost_evidence = ex::Evidence::Cost {
        artifact_sha256: hash('7'),
        document: ex::CostDocument {
            schema_version: 1,
            execution_id: "e1".into(),
            attempt_id: "a1".into(),
            cumulative_nano_usd: money(10),
            source_reference: "premature observation".into(),
        },
    };
    let queued_obs = memory.bound(
        "observation.cost",
        json!({"execution_id":"e1","attempt_id":"a1","observation_id":"obs1","artifact_sha256":hash('7')}),
        &["execution:e1", "cost_observation:obs1"],
    );
    assert!(
        ex::decide(&queued_obs, &memory, &cost_evidence).is_err(),
        "N3: observation.cost on Queued attempt must be refused"
    );

    let cl = claim(&memory, "1", "w");
    memory.execute(&cl, &objects(ex::ResourceClass::Cpu));
    let dispatching_obs = memory.bound(
        "observation.cost",
        json!({"execution_id":"e1","attempt_id":"a1","observation_id":"obs1","artifact_sha256":hash('7')}),
        &["execution:e1", "cost_observation:obs1"],
    );
    assert!(
        ex::decide(&dispatching_obs, &memory, &cost_evidence).is_err(),
        "N3: observation.cost on Dispatching attempt before consume_start must be refused"
    );

    let mut cs = consume(&memory, "1", "w");
    cs.preconditions
        .extend([
            ("execution:e1".into(), memory.version("execution:e1")),
            ("budget:b".into(), memory.version("budget:b")),
            ("worker:w".into(), memory.version("worker:w")),
            ("resource_capacity:cpu".into(), memory.version("resource_capacity:cpu")),
            ("execution_scope:scope".into(), memory.version("execution_scope:scope")),
            ("scientific_grant:cpu_spec".into(), memory.version("scientific_grant:cpu_spec")),
            ("scientific_grant:instrument".into(), memory.version("scientific_grant:instrument")),
            ("scientific_grant:request".into(), memory.version("scientific_grant:request")),
        ]);
    memory.execute(&cs, &objects(ex::ResourceClass::Cpu));
    observe(&mut memory, "a1", "obs1", 10);
    assert_eq!(
        ex::execution(&memory, "e1").unwrap().1.ledger.attempts()[0].known_cost(),
        Some(money(10))
    );
}
