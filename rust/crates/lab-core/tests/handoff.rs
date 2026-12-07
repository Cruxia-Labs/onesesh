//! Generated bookkeeping evidence tests. No source/host authentication, effects
//! or Store capability is manufactured by this pure reducer fixture.
use lab_accounting::{Authority, IndexedBudget, Money};
use lab_core::{
    execution as ex, handoff as h, Entity, Envelope, LabError, StateReader, Transition,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
    fn version(&self, key: &str) -> u64 {
        self.0.get(key).map_or(0, |entity| entity.version)
    }
    fn ordinary(&mut self, kind: &str, payload: Value, keys: &[&str]) {
        let mut command = command(kind, payload);
        for key in keys {
            command
                .preconditions
                .insert((*key).into(), self.version(key));
        }
        self.apply(lab_core::decide(&command, self).unwrap());
    }
}
fn hash(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}
fn money(value: i64) -> Money {
    Money::new(value).unwrap()
}
fn command(kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: "generated-command".into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}
fn attempt(
    id: &str,
    ordinal: u32,
    status: &str,
    reservation: i64,
    settled: bool,
    cost: Option<i64>,
) -> h::ImportedAttemptInput {
    h::ImportedAttemptInput {
        source_attempt_id: id.into(),
        ordinal,
        source_status: status.into(),
        reservation_nano_usd: money(reservation),
        settled,
        known_cost_nano_usd: cost.map(money),
        receipt_inventory_sha256: hash(30),
    }
}
fn execution(
    id: &str,
    resource: &str,
    status: &str,
    reservation: i64,
    spend: Option<i64>,
    attempts: Vec<h::ImportedAttemptInput>,
) -> h::ImportedExecutionInput {
    h::ImportedExecutionInput {
        source_execution_id: id.into(),
        source_rows_sha256: hash(31),
        source_resource: resource.into(),
        source_status: status.into(),
        original_reservation_nano_usd: money(100),
        reservation_nano_usd: money(reservation),
        settled_spend_nano_usd: spend.map(money),
        needs_reconciliation: false,
        accepted_result_id: None,
        replication_of: None,
        artifact_references_sha256: hash(32),
        attempts,
    }
}
fn refresh(evidence: &mut h::Evidence) {
    let bytes =
        lab_core::canonical_record_bytes(&serde_json::to_value(&evidence.document).unwrap())
            .unwrap();
    evidence.handoff_sha256 = format!("{:x}", Sha256::digest(&bytes));
    let mut objects = BTreeMap::from([
        (evidence.document.source_original_sha256.clone(), 65_536),
        (evidence.document.source_export_sha256.clone(), 65_536),
        (evidence.document.source_audit_sha256.clone(), 4096),
    ]);
    objects.insert(evidence.handoff_sha256.clone(), bytes.len() as u64);
    evidence.private_objects = objects
        .into_iter()
        .map(|(sha256, bytes)| h::PrivateArchiveIdentity { sha256, bytes })
        .collect();
}
fn evidence() -> h::Evidence {
    let mut evidence = h::Evidence {
        handoff_sha256: String::new(),
        document: h::HandoffDocument {
            schema_version: 1,
            profile: h::PROFILE.into(),
            source_authority_sha256: hash(1),
            source_original_sha256: hash(2),
            source_export_sha256: hash(3),
            source_audit_sha256: hash(4),
            source_logical_sha256: hash(5),
            source_schema_sha256: hash(6),
            source_codec: "original-python-json-v1".into(),
            source_head: hash(7),
            source_sequence: 50,
            verifier_sha256: hash(8),
            target_generation: "new-generation".into(),
            target_store_identity_sha256: hash(9),
            target_release_sha256: hash(10),
            budget_id: "alpha".into(),
            reconciliation_owner: "retained-owner".into(),
            authority_receipt_sha256: None,
            fence_receipt_sha256: None,
        },
        opening: h::OpeningInput {
            authority: Authority::new(money(2000), money(500)).unwrap(),
            executions: vec![
                execution(
                    "legacy-a",
                    "cpu",
                    "completed",
                    0,
                    Some(30),
                    vec![attempt("a1", 1, "completed", 100, true, Some(150))],
                ),
                execution(
                    "legacy-b",
                    "cpu",
                    "completed",
                    200,
                    None,
                    vec![
                        attempt("b1", 1, "failed", 100, false, Some(70)),
                        attempt("b2", 2, "completed", 100, false, Some(55)),
                    ],
                ),
                execution(
                    "legacy-c",
                    "cpu",
                    "uncertain",
                    0,
                    None,
                    vec![attempt("c1", 1, "uncertain", 0, false, None)],
                ),
                execution(
                    "legacy-d",
                    "deployment_control",
                    "dispatching",
                    0,
                    None,
                    vec![attempt("d1", 1, "dispatching", 0, false, Some(0))],
                ),
            ],
            restrictions: h::RestrictionsInput {
                target_inventory_sha256: hash(11),
                mapping_evidence_sha256: None,
                blocked_resource_classes: vec![],
                all_new_effects_blocked: true,
                unresolved_external_liabilities: true,
            },
        },
        private_objects: vec![],
    };
    refresh(&mut evidence);
    evidence
}
fn installation(evidence: &h::Evidence) -> Envelope {
    let mut command = command(
        "authority.handoff_install",
        json!({"handoff_sha256":evidence.handoff_sha256}),
    );
    command.expected_head = Some(h::target_genesis(&evidence.document.target_generation).unwrap());
    for key in h::required_precondition_keys(evidence) {
        command.preconditions.insert(key, 0);
    }
    command
}
fn installed(evidence: &h::Evidence) -> Memory {
    let mut memory = Memory::default();
    let transition = h::decide(&installation(evidence), &memory, evidence).unwrap();
    memory.apply(transition);
    memory
}

#[test]
fn immutable_opening_retains_exact_liability_capacity_and_private_custody() {
    let evidence = evidence();
    let mut memory = Memory::default();
    let transition = h::decide(&installation(&evidence), &memory, &evidence).unwrap();
    assert_eq!(transition.outcome["qualification"], "bookkeeping_only");
    assert_eq!(transition.outcome["dispatch_authorized"], false);
    assert_eq!(transition.outcome["fence_verified"], false);
    assert_eq!(transition.outcome["settlement_performed"], false);
    assert!(!transition.writes.iter().any(|entity| matches!(
        entity.kind.as_str(),
        "execution" | "attempt" | "scientific_grant"
    )));
    memory.apply(transition);
    let (_, budget) = ex::budget(&memory, "alpha").unwrap();
    assert!(budget.opening.is_some());
    assert_eq!(budget.totals.nominal_reservation_nano_usd.get(), 200);
    assert_eq!(budget.totals.reserved_nano_usd.get(), 320);
    assert_eq!(budget.totals.spent_nano_usd.get(), 30);
    assert_eq!(h::audit_opening(&memory).unwrap(), Some(budget.totals));
    assert_eq!(
        h::imported_capacity_count(&memory, ex::ResourceClass::Cpu).unwrap(),
        1
    );
    assert_eq!(
        h::imported_capacity_count(&memory, ex::ResourceClass::Gpu).unwrap(),
        0
    );
    assert_eq!(memory.0["lab:control"].data["paused"], true);
    for object in &evidence.private_objects {
        let marker = &memory.0[&format!("private_archive:{}", object.sha256)];
        assert_eq!(marker.data["bytes"], object.bytes);
        assert_eq!(marker.data["classification"], "legacy_private_archive_v1");
    }
    let id = h::imported_id(&evidence.document.source_authority_sha256, "legacy-d");
    assert_eq!(
        memory.0[&format!("imported_obligation:{id}")].data["source"]["source_resource"],
        "deployment_control"
    );
    let before = memory.0.clone();
    h::audit_opening(&memory).unwrap();
    assert_eq!(memory.0, before);
}

#[test]
fn exact_original_unknown_cost_and_zero_remain_distinct() {
    let evidence = evidence();
    let memory = installed(&evidence);
    for (id, expected) in [("legacy-c", Value::Null), ("legacy-d", json!(0))] {
        let digest = h::imported_id(&evidence.document.source_authority_sha256, id);
        assert_eq!(
            memory.0[&format!("imported_obligation:{digest}")].data["source"]["attempts"][0]
                ["known_cost_nano_usd"],
            expected
        );
    }
}

#[test]
fn opening_wide_late_liability_preserves_negative_available_authority() {
    let mut evidence = evidence();
    evidence.opening.authority = Authority::new(
        money(9_000_000_000_000_000_000),
        money(9_000_000_000_000_000_000),
    )
    .unwrap();
    evidence.opening.executions = vec![
        execution(
            "wide-a",
            "cpu",
            "failed",
            0,
            Some(1),
            vec![attempt(
                "wide-a1",
                1,
                "failed",
                1,
                true,
                Some(9_000_000_000_000_000_000),
            )],
        ),
        execution(
            "wide-b",
            "gpu",
            "failed",
            0,
            Some(1),
            vec![attempt(
                "wide-b1",
                1,
                "failed",
                1,
                true,
                Some(9_000_000_000_000_000_000),
            )],
        ),
    ];
    let derived = h::validate_evidence(&evidence).unwrap();
    assert_eq!(
        derived.totals.reserved_nano_usd.get(),
        17_999_999_999_999_999_998
    );
    let totals =
        lab_accounting::indexed_budget_totals(&evidence.opening.authority, &derived.totals)
            .unwrap();
    assert_eq!(totals.available_nano_usd.get(), -9_000_000_000_000_000_000);
    let memory = installed(&evidence);
    assert_eq!(h::audit_opening(&memory).unwrap(), Some(derived.totals));
}

#[test]
fn installs_require_exact_generation_genesis_absences_and_original_source_index() {
    let evidence = evidence();
    let command = installation(&evidence);
    let memory = installed(&evidence);
    assert!(h::decide(&command, &memory, &evidence).is_err());
    let mut changed = evidence.clone();
    changed.document.source_original_sha256 = hash(90);
    refresh(&mut changed);
    assert_eq!(
        changed.document.source_authority_sha256,
        evidence.document.source_authority_sha256
    );
    assert!(h::decide(&installation(&changed), &memory, &changed).is_err());
    for head in [
        None,
        Some("0".repeat(64)),
        Some(h::target_genesis("another-generation").unwrap()),
    ] {
        let mut invalid = command.clone();
        invalid.expected_head = head;
        assert!(h::decide(&invalid, &Memory::default(), &evidence).is_err());
    }
    for key in h::required_precondition_keys(&evidence) {
        let mut missing = command.clone();
        missing.preconditions.remove(&key);
        assert!(h::decide(&missing, &Memory::default(), &evidence).is_err());
        let mut stale = command.clone();
        stale.preconditions.insert(key, 1);
        assert!(h::decide(&stale, &Memory::default(), &evidence).is_err());
    }
    let mut occupied = Memory::default();
    occupied.ordinary("lab.pause", json!({"paused":true}), &["lab:control"]);
    assert!(h::decide(&command, &occupied, &evidence).is_err());
    assert!(lab_core::decide(&command, &Memory::default()).is_err());
}

#[test]
fn resume_does_not_remove_the_independent_effect_block_or_allow_queue_consumption() {
    let evidence = evidence();
    let mut memory = installed(&evidence);
    memory.ordinary("lab.pause", json!({"paused":false}), &["lab:control"]);
    memory.ordinary("session.create", json!({"session_id":"s"}), &[]);
    memory.ordinary(
        "investigation.create",
        json!({"session_id":"s","investigation_id":"i","question":"A new question"}),
        &[],
    );
    memory.ordinary(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":hash(60)}),
        &["investigation:i"],
    );
    memory.ordinary(
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        &["investigation:i"],
    );
    memory.ordinary("queue.enqueue", json!({"item_id":"q","investigation_id":"i","operation":"bounded_test","arguments":{},"after":[]}), &[]);
    let mut prepare = command("queue.prepare", json!({"item_id":"q"}));
    prepare.preconditions.insert("queue:q".into(), 1);
    assert!(lab_core::decide(&prepare, &memory).is_err());
    for resource in [
        ex::ResourceClass::Cpu,
        ex::ResourceClass::Gpu,
        ex::ResourceClass::Investigator,
    ] {
        assert!(h::check_new_effect(&memory, resource).is_err());
    }
    assert_eq!(memory.0["lab:control"].data["paused"], false);
    assert_eq!(
        h::audit_opening(&memory)
            .unwrap()
            .unwrap()
            .reserved_nano_usd
            .get(),
        320
    );
}

#[test]
fn alternate_budget_install_or_release_cannot_duplicate_imported_funds() {
    let evidence = evidence();
    let memory = installed(&evidence);
    let before = memory.0.clone();
    for kind in ["authority.install", "authority.release"] {
        for budget in ["alpha", "alternative"] {
            let mut request = command(kind, json!({"budget_id":budget,"approval_sha256":hash(80)}));
            request.preconditions.insert(
                format!("budget:{budget}"),
                memory.version(&format!("budget:{budget}")),
            );
            let proof = ex::Evidence::Approval {
                approval_sha256: hash(80),
                document: ex::ApprovalDocument {
                    schema_version: 1,
                    budget_id: budget.into(),
                    ceiling_nano_usd: money(2000),
                    released_nano_usd: money(600),
                },
            };
            if kind == "authority.release" && budget == "alpha" {
                let transition = ex::decide(&request, &memory, &proof).unwrap();
                let mut released = memory.clone();
                released.apply(transition);
                let (_, old) = ex::budget(&memory, "alpha").unwrap();
                let (_, new) = ex::budget(&released, "alpha").unwrap();
                assert_eq!(old.opening, new.opening);
                assert_eq!(old.totals, new.totals);
                assert!(h::check_new_effect(&released, ex::ResourceClass::Cpu).is_err());
            } else {
                assert!(ex::decide(&request, &memory, &proof).is_err());
            }
        }
    }
    assert_eq!(memory.0, before);
}

#[test]
fn invalid_or_omitted_rows_cannot_silently_reduce_the_opening() {
    let evidence = evidence();
    let mut duplicate = evidence.clone();
    duplicate.opening.executions[1].attempts[0].source_attempt_id = "a1".into();
    assert!(h::validate_evidence(&duplicate).is_err());
    let mut gap = evidence.clone();
    gap.opening.executions[1].attempts[1].ordinal = 3;
    assert!(h::validate_evidence(&gap).is_err());
    let mut active_settled = evidence.clone();
    active_settled.opening.executions[2].attempts[0].settled = true;
    assert!(h::validate_evidence(&active_settled).is_err());
    let mut unmapped = evidence.clone();
    unmapped.opening.restrictions.all_new_effects_blocked = false;
    assert!(h::validate_evidence(&unmapped).is_err());
    let mut invented_fence = evidence.clone();
    invented_fence.document.fence_receipt_sha256 = Some(hash(90));
    refresh(&mut invented_fence);
    assert!(h::validate_evidence(&invented_fence).is_err());
    let mut memory = installed(&evidence);
    let removed = h::imported_id(&evidence.document.source_authority_sha256, "legacy-a");
    memory.0.remove(&format!("imported_obligation:{removed}"));
    assert!(h::audit_opening(&memory).is_err());
}

#[test]
fn capacity_is_separate_from_money_and_detects_omitted_or_corrupt_index_rows() {
    let mut evidence = evidence();
    evidence.opening.executions = (0..3)
        .map(|n| {
            execution(
                &format!("cpu-{n}"),
                "cpu",
                "uncertain",
                0,
                None,
                vec![attempt(
                    &format!("cpu-attempt-{n}"),
                    1,
                    "uncertain",
                    0,
                    false,
                    None,
                )],
            )
        })
        .collect();
    let mut memory = installed(&evidence);
    assert_eq!(
        h::imported_capacity_count(&memory, ex::ResourceClass::Cpu).unwrap(),
        3
    );
    assert_eq!(
        h::audit_opening(&memory).unwrap(),
        Some(IndexedBudget::empty())
    );
    let capacity = memory.0.get_mut("imported_capacity:cpu").unwrap();
    capacity.data["active_obligation_ids"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(h::audit_opening(&memory).is_err());
    memory.0.remove("imported_capacity:gpu");
    assert!(h::imported_capacity_count(&memory, ex::ResourceClass::Gpu).is_err());
}

#[test]
fn private_snapshot_custody_is_exact_and_cannot_be_forged_or_dropped() {
    let evidence = evidence();
    for fault in [0, 1, 2] {
        let mut changed = evidence.clone();
        match fault {
            0 => {
                changed.private_objects.pop();
            }
            1 => {
                changed.private_objects[0].bytes = 128 * 1024 * 1024 + 1;
            }
            _ => {
                changed.private_objects.reverse();
            }
        }
        assert!(h::validate_evidence(&changed).is_err());
    }
    let mut identical_export = evidence.clone();
    identical_export.document.source_export_sha256 =
        identical_export.document.source_original_sha256.clone();
    refresh(&mut identical_export);
    assert_eq!(identical_export.private_objects.len(), 3);
    h::validate_evidence(&identical_export).unwrap();
    let mut memory = installed(&evidence);
    memory.0.remove(&format!(
        "private_archive:{}",
        evidence.document.source_original_sha256
    ));
    assert!(h::audit_opening(&memory).is_err());
}

#[test]
fn imported_identity_never_becomes_an_executable_attempt_or_settleable_execution() {
    let evidence = evidence();
    let memory = installed(&evidence);
    let imported = h::imported_id(&evidence.document.source_authority_sha256, "legacy-a");
    for id in ["legacy-a", imported.as_str()] {
        assert!(ex::execution(&memory, id).is_err());
        assert!(ex::attempt(&memory, id).is_err());
        let mut settlement = command("execution.settle_local", json!({"execution_id":id}));
        settlement
            .preconditions
            .insert(format!("execution:{id}"), 0);
        assert!(ex::decide(&settlement, &memory, &ex::Evidence::StateOnly).is_err());
    }
}

#[test]
fn old_unbound_budget_shape_and_empty_store_behavior_are_preserved() {
    let original = json!({"budget_id":"standalone","approval_sha256":hash(1),
        "authority":{"ceiling_nano_usd":10,"released_nano_usd":5},
        "totals":{"nominal_reservation_nano_usd":"0","reserved_nano_usd":"0","spent_nano_usd":"0"}});
    let budget: ex::BudgetData = serde_json::from_value(original.clone()).unwrap();
    assert!(budget.opening.is_none());
    assert_eq!(serde_json::to_value(budget).unwrap(), original);
    let memory = Memory::default();
    assert!(h::current(&memory).unwrap().is_none());
    assert!(h::audit_opening(&memory).unwrap().is_none());
    h::check_new_effect(&memory, ex::ResourceClass::Cpu).unwrap();
    assert_eq!(
        h::imported_capacity_count(&memory, ex::ResourceClass::Cpu).unwrap(),
        0
    );
}

#[path = "support/exposure.rs"]
mod exposure;
