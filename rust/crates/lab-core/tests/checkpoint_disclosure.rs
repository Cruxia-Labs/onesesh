//! Pure transition regressions. These typed fixtures do not claim checkpoint
//! loading; Store tests qualify the owned-byte proof that supplies this reducer.
#![recursion_limit = "256"]
use lab_accounting::Money;
use lab_core::{
    context, disclosure, execution as ex, models, science, tiny, Entity, Envelope, LabError,
    StateReader, Transition,
};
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
        self.insert(transition.writes);
    }
    fn insert(&mut self, entities: Vec<Entity>) {
        for entity in entities {
            self.0.insert(entity.key.clone(), entity);
        }
    }
    fn command(&self, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: "fixture".into(),
            expected_head: None,
            command_type: kind.into(),
            payload,
            preconditions: keys
                .iter()
                .map(|key| ((*key).into(), self.0.get(*key).map_or(0, |e| e.version)))
                .collect(),
        }
    }
    fn ordinary(&mut self, kind: &str, payload: Value, keys: &[&str]) {
        let command = self.command(kind, payload, keys);
        self.apply(lab_core::decide(&command, self).unwrap());
    }
    fn execution(&mut self, command: &Envelope, evidence: &ex::Evidence) -> Transition {
        let transition = ex::decide(command, self, evidence).unwrap();
        self.apply(transition.clone());
        transition
    }
}
fn hash(c: char) -> String {
    c.to_string().repeat(64)
}
const GRANTS: [(&str, char); 6] = [
    ("spec", '1'),
    ("instrument", 'd'),
    ("request", 'e'),
    ("checkpoint", 'c'),
    ("training", '9'),
    ("parent_manifest", '8'),
];
fn grant(memory: &mut Memory, id: &str, digest: char, active: bool) {
    let command = memory.command(
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash(digest),"active":active}),
        &[&format!("scientific_grant:{id}")],
    );
    let evidence = if active {
        science::Evidence::Object(science::ObjectBinding {
            artifact_sha256: hash(digest),
            size_bytes: 100,
        })
    } else {
        science::Evidence::None
    };
    memory.apply(science::decide(&command, memory, &evidence).unwrap());
}
fn fixture() -> Memory {
    let mut memory = Memory::default();
    memory.ordinary("session.create", json!({"session_id":"s"}), &[]);
    memory.ordinary(
        "investigation.create",
        json!({"session_id":"s","investigation_id":"i","question":"What changes after training?"}),
        &[],
    );
    memory.ordinary(
        "message.append",
        json!({"session_id":"s","message_id":"first","content":"Inspect the source."}),
        &[],
    );
    memory.ordinary(
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":hash('f')}),
        &["investigation:i"],
    );
    memory.ordinary(
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        &["investigation:i"],
    );
    for (id, digest) in GRANTS {
        grant(&mut memory, id, digest, true);
    }
    grant(&mut memory, "harmless_alias", 'c', true);
    let authority = memory.command(
        "authority.install",
        json!({"budget_id":"b","approval_sha256":hash('a')}),
        &["budget:b"],
    );
    memory.execution(
        &authority,
        &ex::Evidence::Approval {
            approval_sha256: hash('a'),
            document: ex::ApprovalDocument {
                schema_version: 1,
                budget_id: "b".into(),
                ceiling_nano_usd: Money::ZERO,
                released_nano_usd: Money::ZERO,
            },
        },
    );
    let scope = memory.command(
        "execution.scope_admit",
        json!({"scope_id":"scope","investigation_id":"i","scope_sha256":hash('b')}),
        &[
            "execution_scope:scope",
            "investigation:i",
            "budget:b",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
            "scientific_grant:checkpoint",
            "scientific_grant:training",
            "scientific_grant:parent_manifest",
        ],
    );
    memory.execution(
        &scope,
        &ex::Evidence::Scope {
            scope_sha256: hash('b'),
            document: ex::ScopeDocument {
                schema_version: 1,
                investigation_id: "i".into(),
                plan_sha256: hash('f'),
                budget_id: "b".into(),
                entries: vec![ex::ScopeEntry {
                    source_model_id: None,
                    remote_tiny_transport: None,
                    specification_sha256: hash('1'),
                    instrument_sha256: hash('d'),
                    request_sha256: hash('e'),
                    resource_class: ex::ResourceClass::Cpu,
                    maximum_reservation_nano_usd: Money::ZERO,
                    grant_ids: GRANTS.iter().map(|(id, _)| id.to_string()).collect(),
                }],
            },
        },
    );
    memory
}
fn instrument(role: &str) -> tiny::TinyInstrument {
    let mut inputs = vec![
        tiny::TinyInput {
            role: role.into(),
            artifact_sha256: hash('c'),
            size_bytes: 100,
            grant_id: "checkpoint".into(),
        },
        tiny::TinyInput {
            role: "training_data".into(),
            artifact_sha256: hash('9'),
            size_bytes: 100,
            grant_id: "training".into(),
        },
    ];
    if role == "parent_checkpoint" {
        inputs.push(tiny::TinyInput {
            role: "parent_manifest".into(),
            artifact_sha256: hash('8'),
            size_bytes: 100,
            grant_id: "parent_manifest".into(),
        });
    }
    tiny::TinyInstrument {
        schema_version: 1,
        profile: tiny::PROFILE.into(),
        adapter_release_sha256: hash('7'),
        timeout_seconds: 60,
        inputs,
        outputs: vec![tiny::TinyOutput {
            slot: "adapter_result".into(),
            maximum_bytes: 4096,
            required_on_success: true,
        }],
    }
}
fn proof(role: &str) -> ex::Evidence {
    ex::Evidence::TinyObjects {
        objects: ['1', 'd', 'e']
            .into_iter()
            .map(|c| ex::ObjectBinding {
                artifact_sha256: hash(c),
                size_bytes: 100,
            })
            .collect(),
        instrument: instrument(role),
    }
}
fn submit(memory: &Memory) -> Envelope {
    memory.command("execution.submit", json!({"execution_id":"execution","attempt_id":"attempt","scope_id":"scope","specification_sha256":hash('1'),"instrument_sha256":hash('d'),"request_sha256":hash('e'),"resource_class":"cpu","reservation_nano_usd":0,"replication_of":null}), &["execution_scope:scope","budget:b","execution:execution","attempt:attempt","scientific_grant:spec","scientific_grant:instrument","scientific_grant:request","scientific_grant:checkpoint","scientific_grant:training","scientific_grant:parent_manifest"])
}
fn captured_grants(memory: &Memory) -> Vec<science::GrantBinding> {
    GRANTS
        .iter()
        .map(|(id, _)| {
            let (entity, data) = science::scientific_grant(memory, id).unwrap();
            science::GrantBinding {
                grant_id: id.to_string(),
                artifact_sha256: data.artifact_sha256,
                version: entity.version,
            }
        })
        .collect()
}
fn context_command(memory: &Memory, id: &str) -> Envelope {
    memory.command("context.retain", json!({"context_id":id,"investigation_id":"i","message_ids":["first"],"inventory_grant_ids":["harmless_alias"],"include_scientific_head":false,"route":"anthropic_direct","max_output_tokens":1024,"max_source_bytes":1048576,"ordered_ids":["grant:harmless_alias"],"pinned_ids":[],"excluded_ids":[]}), &[&format!("research_context:{id}"),"message:first","scientific_grant:harmless_alias"])
}

#[test]
fn both_checkpoint_roles_classify_at_atomic_submit_and_do_not_disable_numerical_start() {
    for role in ["checkpoint", "parent_checkpoint"] {
        let mut memory = fixture();
        let before = memory.0.clone();
        let command = submit(&memory);
        let transition = ex::decide(&command, &memory, &proof(role)).unwrap();
        assert_eq!(memory.0, before, "decision itself remains pure");
        assert!(transition
            .writes
            .iter()
            .any(|e| e.key == format!("provider_restricted_artifact:{}", hash('c'))));
        assert!(transition
            .writes
            .iter()
            .any(|e| e.key == "execution:execution"));
        memory.apply(transition);
        assert!(disclosure::require_disclosable(&memory, &hash('c')).is_err());
        assert!(disclosure::require_disclosable(&memory, &hash('9')).is_ok());
        let (_, grant) = science::scientific_grant(&memory, "checkpoint").unwrap();
        assert!(grant.active);
        let claim = memory.command(
            "attempt.claim",
            json!({"attempt_id":"attempt","worker_id":"worker"}),
            &["attempt:attempt"],
        );
        memory.execution(&claim, &proof(role));
        let consume = memory.command(
            "attempt.consume_start",
            json!({"attempt_id":"attempt","worker_id":"worker"}),
            &["attempt:attempt"],
        );
        memory.execution(&consume, &proof(role));
        assert_eq!(
            ex::attempt(&memory, "attempt").unwrap().1.status,
            ex::AttemptStatus::StartConsumed
        );
    }
}

#[test]
fn later_classification_invalidates_prepared_provider_context_without_changing_alias_grant() {
    let mut memory = fixture();
    let command = context_command(&memory, "prepared");
    let evidence = context::VerifiedContextEvidence {
        bindings: context::capture(&command, &memory).unwrap(),
        request_sha256: hash('4'),
        request_bytes: 300,
        manifest_sha256: hash('5'),
        manifest_bytes: 200,
        compiler_version: "context-compiler.v1".into(),
    };
    let alias_before = memory.entity("scientific_grant:harmless_alias").unwrap();
    let submit = submit(&memory);
    memory.execution(&submit, &proof("checkpoint"));
    assert_eq!(
        memory.entity("scientific_grant:harmless_alias").unwrap(),
        alias_before
    );
    let before = memory.0.clone();
    assert!(context::decide(&command, &memory, &evidence).is_err());
    assert_eq!(memory.0, before);
    assert!(context::capture(&context_command(&memory, "new_context"), &memory).is_err());
    // A fresh alias does not acquire disclosure permission for the same bytes.
    grant(&mut memory, "second_alias", 'c', true);
    assert!(disclosure::require_disclosable(
        &memory,
        &science::scientific_grant(&memory, "second_alias")
            .unwrap()
            .1
            .artifact_sha256
    )
    .is_err());
}

#[test]
fn stale_or_wrong_sized_checkpoint_proof_cannot_partially_admit_work() {
    let mut memory = fixture();
    let mut wrong = instrument("checkpoint");
    wrong.inputs[0].size_bytes = 101;
    let mut evidence = proof("checkpoint");
    if let ex::Evidence::TinyObjects { instrument, .. } = &mut evidence {
        *instrument = wrong;
    }
    let before = memory.0.clone();
    assert!(ex::decide(&submit(&memory), &memory, &evidence).is_err());
    assert_eq!(memory.0, before);
    let bindings = captured_grants(&memory);
    grant(&mut memory, "checkpoint", 'c', false);
    assert!(
        disclosure::tiny_input_restrictions(&memory, &instrument("checkpoint"), &bindings).is_err()
    );
    grant(&mut memory, "checkpoint", 'c', true);
    assert!(
        disclosure::tiny_input_restrictions(&memory, &instrument("checkpoint"), &bindings).is_err(),
        "regrant cannot revive an old captured version"
    );
    assert!(memory.entity("execution:execution").unwrap().is_none());
}

fn model() -> models::AcceptedModelData {
    let object = json!({"sha256":hash('a'),"size_bytes":100});
    serde_json::from_value(json!({
        "schema_version":1,"model_id":"model","acceptance_profile":models::PROFILE,"backend":tiny::BACKEND,
        "investigation_id":"i","collection_id":"collection","execution_id":"execution","attempt_id":"attempt",
        "checkpoint_slot":"checkpoint_2","checkpoint":{"sha256":hash('c'),"size_bytes":100},
        "binding":object,"load_receipt":object,"manifest":object,"local_checker":object,"adapter_result":object,
        "collection_receipt_sha256":hash('a'),"specification_sha256":hash('1'),"instrument_sha256":hash('d'),"request_sha256":hash('e'),
        "adapter_release_sha256":hash('7'),"structural_checker_profile":"tiny_local_structure_v1","operational_plan_sha256":hash('f'),
        "numerical_plan_digest":hash('a'),"intervention_id":"intervention","parent_model_label":"untrusted_label",
        "source":{"relationship":"continuation_source","checkpoint_sha256":hash('a'),"manifest_sha256":null,"registry_edge_established":false},
        "ancestor_checkpoint_sha256":hash('a'),"ancestor_manifest_sha256":null,"parent_tensor_digest":hash('a'),"arm":"residual",
        "tensor_digest":hash('a'),"layout_digest":hash('a'),"frozen_representation_digest":hash('a'),"runtime_digest":hash('a'),
        "training_data":object,"training_data_digest":hash('a'),"completed_updates":2,"sampler_cursor":128,"sampler_start_cursor":0,
        "batch_size":64,"optimizer_policy":"continue","optimizer_algorithm":"Adam",
        "used_rngs":["torch_cpu_head_initialization","torch_cpu_dedicated_sampler"],"grant_bindings":[],
        "scientific_claim":false,"restart_equivalence_established":false,"limitations":models::LIMITATIONS
    })).unwrap()
}
fn local_binding() -> ex::LocalCollectionBinding {
    ex::LocalCollectionBinding {
        execution_id: "execution".into(),
        attempt_id: "attempt".into(),
        worker_id: "worker".into(),
        specification_sha256: hash('1'),
        instrument_sha256: hash('d'),
        request_sha256: hash('e'),
        consumption_command_id: "consume".into(),
        consumption_sequence: 1,
        receipt_sha256: hash('a'),
        outcome: ex::LocalOutcome::Completed,
        outputs: vec![ex::OutputBinding {
            slot: "checkpoint_2".into(),
            artifact_sha256: hash('c'),
            size_bytes: 100,
        }],
        checker_sha256: hash('b'),
        cost_profile: "local_zero_external_v1".into(),
    }
}

#[test]
fn input_output_and_accepted_checkpoint_roles_preserve_first_immutable_marker() {
    for first in ["input", "output", "model"] {
        let mut memory = fixture();
        let input = instrument("checkpoint");
        let bindings = captured_grants(&memory);
        let initial = match first {
            "input" => disclosure::tiny_input_restrictions(&memory, &input, &bindings).unwrap(),
            "output" => disclosure::local_restrictions(&memory, &local_binding()).unwrap(),
            _ => disclosure::accepted_model_restrictions(&memory, &model()).unwrap(),
        };
        assert_eq!(initial.len(), 1);
        memory.insert(initial);
        let before = memory.0.clone();
        assert!(
            disclosure::tiny_input_restrictions(&memory, &input, &bindings)
                .unwrap()
                .is_empty()
        );
        assert!(disclosure::local_restrictions(&memory, &local_binding())
            .unwrap()
            .is_empty());
        assert!(disclosure::accepted_model_restrictions(&memory, &model())
            .unwrap()
            .is_empty());
        assert_eq!(memory.0, before);
        assert!(!model().scientific_claim);
        assert!(!model().source.registry_edge_established);
    }
}

#[test]
fn a_checkpoint_can_tighten_but_never_inherit_an_owner_readable_classification() {
    let mut memory = fixture();
    let grant = memory.command("science.grant", json!({"grant_id":"selected","investigation_id":"i",
        "artifact_sha256":hash('c'),"active":true,"provider_disclosure":false}), &["scientific_grant:selected"]);
    let proof = science::Evidence::Object(science::ObjectBinding { artifact_sha256:hash('c'), size_bytes:100 });
    memory.apply(science::decide(&grant, &memory, &proof).unwrap());
    let key = format!("provider_restricted_artifact:{}", hash('c'));
    assert_eq!(memory.0[&key].version, 1);
    assert!(lab_core::episode::evidence(&memory, "s", "i", "selected", 1).is_ok());
    assert!(disclosure::require_unscoped_owner_read(&memory, &hash('c')).is_err());
    assert!(disclosure::require_disclosable(&memory, &hash('c')).is_err());

    let strong = disclosure::accepted_model_restrictions(&memory, &model()).unwrap();
    memory.insert(strong);
    assert_eq!(memory.0[&key].version, 2);
    assert!(lab_core::episode::evidence(&memory, "s", "i", "selected", 1).is_err());
    assert!(disclosure::require_unscoped_owner_read(&memory, &hash('c')).is_err());
    assert!(disclosure::accepted_model_restrictions(&memory, &model()).unwrap().is_empty());
    let alias = memory.command("science.grant", json!({"grant_id":"new-alias","investigation_id":"i",
        "artifact_sha256":hash('c'),"active":true,"provider_disclosure":false}), &["scientific_grant:new-alias"]);
    assert!(science::decide(&alias, &memory, &proof).is_err());
}

#[test]
fn conflicting_marker_size_or_unknown_classification_cannot_be_coalesced() {
    for field in ["size_bytes", "classification"] {
        let mut memory = fixture();
        let markers = disclosure::accepted_model_restrictions(&memory, &model()).unwrap();
        memory.insert(markers);
        let marker = memory
            .0
            .get_mut(&format!("provider_restricted_artifact:{}", hash('c')))
            .unwrap();
        marker.data[field] = if field == "size_bytes" {
            json!(99)
        } else {
            json!("invented_owner_flag")
        };
        assert!(disclosure::local_restrictions(&memory, &local_binding()).is_err());
        assert!(disclosure::accepted_model_restrictions(&memory, &model()).is_err());
        assert!(disclosure::require_disclosable(&memory, &hash('c')).is_err());
    }
}

#[test]
fn admitted_scope_checks_all_entries_then_cpu_start_checks_only_its_selected_entry() {
    use lab_core::{investigator, investigator_tools as tools};
    let mut memory = fixture();
    let command = context_command(&memory, "private_origin");
    let context_evidence = context::VerifiedContextEvidence {
        bindings: context::capture(&command, &memory).unwrap(),
        request_sha256: hash('4'),
        request_bytes: 300,
        manifest_sha256: hash('5'),
        manifest_bytes: 200,
        compiler_version: "context-compiler.v1".into(),
    };
    memory.apply(context::decide(&command, &memory, &context_evidence).unwrap());
    let opening = memory.command(
        "investigator.open",
        json!({"investigator_id":"owner","context_id":"private_origin","allowance":3}),
        &[
            "investigator_session:owner",
            "research_context:private_origin",
            "scientific_grant:harmless_alias",
        ],
    );
    let evidence = investigator::Evidence {
        bindings: investigator::capture(&opening, &memory).unwrap(),
        request_sha256: hash('4'),
        request_bytes: 300,
        manifest_sha256: hash('5'),
        manifest_bytes: 200,
        specification_sha256: None,
    };
    memory.apply(investigator::decide(&opening, &memory, &evidence).unwrap());

    let (_, original_scope) = ex::scope(&memory, "scope").unwrap();
    let mut document = original_scope.document;
    document.entries.push(ex::ScopeEntry {
        source_model_id: None,
        remote_tiny_transport: None,
        specification_sha256: hash('8'),
        instrument_sha256: hash('d'),
        request_sha256: hash('0'),
        resource_class: ex::ResourceClass::Investigator,
        maximum_reservation_nano_usd: Money::ZERO,
        grant_ids: vec![
            "parent_manifest".into(),
            "instrument".into(),
            "harmless_alias".into(),
        ],
    });
    let admission = memory.command(
        "execution.scope_admit",
        json!({"scope_id":"mixed","investigation_id":"i","scope_sha256":hash('6')}),
        &[
            "execution_scope:mixed",
            "investigation:i",
            "budget:b",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
            "scientific_grant:checkpoint",
            "scientific_grant:training",
            "scientific_grant:parent_manifest",
            "scientific_grant:harmless_alias",
        ],
    );
    let evidence = ex::Evidence::Scope {
        scope_sha256: hash('6'),
        document,
    };
    assert!(
        ex::decide(&admission, &memory, &evidence).is_err(),
        "admission still requires every private entry to have valid retained ownership"
    );

    // Pure state fixture for an already composed turn. Production creation is
    // separately guarded by complete tool ownership, composition and custody.
    let turn = tools::PreparedTurnData {
        schema_version: 1,
        prepared_turn_id: "next".into(),
        investigator_id: "owner".into(),
        investigation_id: "i".into(),
        batch_id: "batch".into(),
        source_collection_id: "collection".into(),
        turn_index: 1,
        request_sha256: hash('0'),
        request_bytes: 400,
        manifest_sha256: hash('5'),
        manifest_bytes: 200,
        grants: vec![science::GrantBinding {
            grant_id: "harmless_alias".into(),
            artifact_sha256: hash('c'),
            version: 1,
        }],
        live_qualified: false,
        experiment_exposures: vec![],
        future_policy: None,
        record_exposures: vec![],
        prospective_collection_ids: vec![],
    };
    let mapping = tools::PrivateRequestData {
        prepared_turn_id: "next".into(),
        investigator_id: "owner".into(),
        investigation_id: "i".into(),
        request_sha256: hash('0'),
    };
    for (kind, id, data) in [
        (
            "investigator_prepared_turn",
            "next".to_owned(),
            serde_json::to_value(turn).unwrap(),
        ),
        (
            "investigator_private_request",
            hash('0'),
            serde_json::to_value(mapping).unwrap(),
        ),
    ] {
        memory.insert(vec![Entity {
            key: format!("{kind}:{id}"),
            kind: kind.into(),
            version: 1,
            data,
        }]);
    }
    memory.execution(&admission, &evidence);
    assert!(tools::private_request_source(&memory, "i", &hash('0')).is_ok());
    let mut missing_source = memory.clone();
    let stored = missing_source
        .0
        .get_mut("investigator_prepared_turn:next")
        .unwrap();
    assert!(stored.data.get("prospective_collection_ids").is_none());
    stored.data["prospective_collection_ids"] = json!(["missing-draw-collection"]);
    assert!(tools::private_request_source(&missing_source, "i", &hash('0')).is_err());

    let mut submission = submit(&memory);
    submission.payload["scope_id"] = json!("mixed");
    submission.preconditions.remove("execution_scope:scope");
    submission
        .preconditions
        .insert("execution_scope:mixed".into(), 1);
    memory.execution(&submission, &proof("checkpoint"));
    assert!(
        tools::private_request_source(&memory, "i", &hash('0')).is_err(),
        "the unrelated provider entry now carries a restricted checkpoint alias"
    );
    let claim = memory.command(
        "attempt.claim",
        json!({"attempt_id":"attempt","worker_id":"worker"}),
        &["attempt:attempt"],
    );
    memory.execution(&claim, &proof("checkpoint"));
    let consume = memory.command(
        "attempt.consume_start",
        json!({"attempt_id":"attempt","worker_id":"worker"}),
        &["attempt:attempt"],
    );
    memory.execution(&consume, &proof("checkpoint"));
    assert_eq!(
        ex::attempt(&memory, "attempt").unwrap().1.status,
        ex::AttemptStatus::StartConsumed
    );

    let blocked = memory.command("execution.submit", json!({"execution_id":"provider","attempt_id":"provider","scope_id":"mixed","specification_sha256":hash('8'),"instrument_sha256":hash('d'),"request_sha256":hash('0'),"resource_class":"investigator","reservation_nano_usd":0,"replication_of":null}), &["execution:provider","attempt:provider","execution_scope:mixed","budget:b","scientific_grant:parent_manifest","scientific_grant:instrument","scientific_grant:harmless_alias"]);
    let objects = ex::Evidence::Objects {
        objects: ['8', 'd', '0']
            .into_iter()
            .map(|c| ex::ObjectBinding {
                artifact_sha256: hash(c),
                size_bytes: 100,
            })
            .collect(),
    };
    let before = memory.0.clone();
    assert!(
        ex::decide(&blocked, &memory, &objects).is_err(),
        "selecting the stale provider entry still fails"
    );
    assert_eq!(memory.0, before);
}
