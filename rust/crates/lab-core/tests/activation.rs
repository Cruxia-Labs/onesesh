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

use lab_core::activation as a;

#[test]
fn calibration_requires_new_profile_exact_effect_and_selected_operating_policy() {
    use lab_core::operating_policy as policy;
    let handoff = evidence();
    let mut memory = installed(&handoff);
    let (mut activate, mut proof) = activation(&memory, &handoff);
    let a::Evidence::Activate { document, .. } = &mut proof else { unreachable!() };
    let capability = a::Capability::CatechismCalibration {
        capability_id: a::CALIBRATION_CAPABILITY.into(), target_enrollment_sha256: hash(70),
        scope_id: "calibration".into(), execution_id: "one-execution".into(),
        attempt_id: "one-attempt".into(), worker_id: "one-worker".into(),
        specification_sha256: hash(71), instrument_sha256: hash(72), request_sha256: hash(73),
    };
    document.capabilities = vec![capability.clone()];
    assert!(a::validate_document(document).is_err());
    document.schema_version = 8;
    document.profile = a::CALIBRATION_PROFILE.into();
    assert!(a::validate_document(document).is_err());
    document.provenance_profile = "fixed_linux_retirement_v1".into();
    a::validate_document(document).unwrap();
    let mut doubled = document.clone();
    doubled.capabilities.push(capability);
    assert!(a::validate_document(&doubled).is_err());
    let activation_id = a::document_id(document).unwrap();
    activate.payload = json!({"activation_sha256":activation_id});
    activate.preconditions.retain(|k, _| !k.starts_with("authority_activation:"));
    activate.preconditions.insert(format!("authority_activation:{activation_id}"), 0);
    let selected = policy::Document {
        schema_version: 1, profile: policy::PROFILE.into(), policy_id: "cpu-calibration".into(),
        generation: document.target_generation.clone(), activation_sha256: activation_id,
        release_sha256: document.target_release_sha256.clone(), host_enrollment_sha256: document.enrollment_sha256.clone(),
        budget_id: document.budget_id.clone(), authority_reference_sha256: document.source_authority_sha256.clone(),
        capabilities: vec![a::CALIBRATION_CAPABILITY.into()], maximum_investigators: 1,
        maximum_cpu_jobs: 2, maximum_gpu_jobs: 0, host_resource_allowance_sha256: None,
        result_storage: None, local_tiny_predecessor_policy_id: None,
    };
    memory.apply(a::decide(&activate, &memory, &proof).unwrap());
    let effect = a::EffectBinding {
        specification_sha256: hash(71), instrument_sha256: hash(72), request_sha256: hash(73),
        resource_class: ex::ResourceClass::Cpu,
        reservation_nano_usd: money(a::CALIBRATION_RESERVATION_NANO_USD),
        effect: a::Effect::CatechismCalibration { request_bytes: 512 },
    };
    assert!(a::check_effect(&memory, &effect).is_err());
    let mut install = command("operating_policy.install", serde_json::to_value(&selected).unwrap());
    for key in [format!("authority_activation_current:{}", handoff.handoff_sha256),
        "lab:control".into(), "budget:alpha".into(), "operating_policy:cpu-calibration".into(),
        "operating_policy_current:active".into()] {
        install.preconditions.insert(key.clone(), memory.version(&key));
    }
    memory.apply(policy::decide(&install, &memory).unwrap());
    assert_eq!(a::check_effect(&memory, &effect).unwrap().capability_id, a::CALIBRATION_CAPABILITY);
    for changed in [
        a::EffectBinding { resource_class: ex::ResourceClass::Gpu, ..effect.clone() },
        a::EffectBinding { reservation_nano_usd: money(1), ..effect.clone() },
        a::EffectBinding { specification_sha256: hash(80), ..effect.clone() },
        a::EffectBinding { instrument_sha256: hash(81), ..effect.clone() },
        a::EffectBinding { request_sha256: hash(82), ..effect.clone() },
        a::EffectBinding { effect: a::Effect::CatechismCalibration { request_bytes: 0 }, ..effect },
    ] {
        assert!(a::check_effect(&memory, &changed).is_err());
    }
}

#[path = "support/reserved_paid.rs"]
mod reserved_paid;

fn operational_document(h: &h::Evidence) -> a::ActivationDocument {
    a::ActivationDocument {
        schema_version: 1,
        profile: a::PROFILE.into(),
        provenance_profile: "test_fixture_only_v1".into(),
        handoff_id: h.handoff_sha256.clone(),
        source_authority_sha256: h.document.source_authority_sha256.clone(),
        target_generation: h.document.target_generation.clone(),
        target_store_identity_sha256: h.document.target_store_identity_sha256.clone(),
        target_release_sha256: h.document.target_release_sha256.clone(),
        budget_id: h.document.budget_id.clone(),
        retirement_plan_sha256: hash(40),
        retirement_receipt_sha256: hash(41),
        retirement_completion_sha256: hash(42),
        capture_manifest_sha256: hash(43),
        custody_index_sha256: hash(44),
        obligation_mapping_sha256: hash(45),
        enrollment_sha256: hash(46),
        verifier_sha256: hash(47),
        capabilities: vec![a::Capability::Tiny {
            evaluation_release_sha256: None,
            capability_id: "tiny".into(),
            adapter_release_sha256: hash(48),
            target_enrollment_sha256: hash(49),
            maximum_timeout_seconds: 3600,
            maximum_input_bytes: 16 * 1024 * 1024,
            maximum_output_bytes: 16 * 1024 * 1024,
            maximum_reservation_nano_usd: money(0),
        }],
    }
}
fn activation(memory: &Memory, h: &h::Evidence) -> (Envelope, a::Evidence) {
    let d = operational_document(h);
    let id = a::document_id(&d).unwrap();
    let mut c = command(
        "authority.handoff_activate",
        json!({"activation_sha256":id}),
    );
    for key in [
        format!("authority_handoff:{}", h.handoff_sha256),
        format!("authority_activation_current:{}", h.handoff_sha256),
        format!("authority_activation:{id}"),
        "budget:alpha".into(),
        "lab:control".into(),
    ] {
        c.preconditions.insert(key.clone(), memory.version(&key));
    }
    let fence = a::FenceBinding {
        retirement_plan_sha256: d.retirement_plan_sha256.clone(),
        source_fence_fingerprint_sha256: hash(50),
        boot_id: "generated-boot".into(),
        target_generation: d.target_generation.clone(),
        target_release_sha256: d.target_release_sha256.clone(),
    };
    (
        c,
        a::Evidence::Activate {
            document: d,
            fence,
            origin_sha256: hash(51),
            private_objects: vec![a::PrivateRef {
                sha256: hash(52),
                size_bytes: 0,
            }],
        },
    )
}
#[test]
fn activation_and_revocation_preserve_original_finance_capacity_and_uncertainty() {
    let h = evidence();
    let mut m = installed(&h);
    let before = m.clone();
    let (c, e) = activation(&m, &h);
    assert!(lab_core::decide(&c, &m).is_err());
    let t = a::decide(&c, &m, &e).unwrap();
    assert_eq!(t.outcome["dispatch_authorized"], false);
    m.apply(t);
    for (key, entity) in &before.0 {
        assert_eq!(m.0.get(key), Some(entity), "original entity changed: {key}");
    }
    let (_, active) = a::require_active(&m).unwrap().unwrap();
    let mut revoke = command(
        "authority.handoff_revoke",
        json!({"activation_id":active.activation_id,"reason_sha256":hash(53)}),
    );
    let pointer = format!("authority_activation_current:{}", h.handoff_sha256);
    revoke
        .preconditions
        .insert(pointer.clone(), m.version(&pointer));
    m.apply(
        a::decide(
            &revoke,
            &m,
            &a::Evidence::Revoke {
                reason_sha256: hash(53),
                size_bytes: 8,
                origin_sha256: hash(54),
                private_objects: vec![
                    a::PrivateRef {
                        sha256: hash(53),
                        size_bytes: 8,
                    },
                    a::PrivateRef {
                        sha256: hash(54),
                        size_bytes: 64,
                    },
                ],
            },
        )
        .unwrap(),
    );
    assert!(a::require_active(&m).is_err());
    assert!(m.0.contains_key(&format!("private_archive:{}", hash(54))));
    for (key, entity) in &before.0 {
        assert_eq!(m.0.get(key), Some(entity));
    }
}
#[test]
fn observation_precedes_activation_and_cannot_change_imported_obligations() {
    let h = evidence();
    let mut m = installed(&h);
    let before = m.clone();
    let original = m
        .0
        .values()
        .find(|e| {
            e.kind == "imported_obligation" && e.data["source"]["source_execution_id"] == "legacy-c"
        })
        .unwrap()
        .clone();
    let id = original.data["imported_id"].as_str().unwrap();
    let mut c = command(
        "imported.observe",
        json!({"imported_id":id,"source_attempt_id":"c1","observation_id":"obs"}),
    );
    c.preconditions
        .insert(original.key.clone(), original.version);
    c.preconditions.insert("imported_observation:obs".into(), 0);
    let t = a::decide(
        &c,
        &m,
        &a::Evidence::Observe {
            imported: original,
            original_attempt_id: "c1".into(),
            origin_sha256: hash(55),
            private_objects: vec![],
        },
    )
    .unwrap();
    assert_eq!(t.outcome["fresh_remote_outcome"], "unknown");
    m.apply(t);
    for (key, entity) in before.0 {
        assert_eq!(m.0.get(&key), Some(&entity));
    }
    assert!(a::require_active(&m).is_err());
}
#[test]
fn stale_activation_and_false_source_evidence_are_rejected() {
    let h = evidence();
    let mut m = installed(&h);
    let (c, e) = activation(&m, &h);
    let mut wrong = e.clone();
    if let a::Evidence::Activate { fence, .. } = &mut wrong {
        fence.target_generation = "wrong".into();
    }
    assert!(a::decide(&c, &m, &wrong).is_err());
    m.apply(a::decide(&c, &m, &e).unwrap());
    assert!(a::decide(&c, &m, &e).is_err());
}
#[test]
fn paid_profiles_need_nonzero_reservation_floor_and_exact_bounds() {
    let h = evidence();
    let mut m = installed(&h);
    let (mut c, mut proof) = activation(&m, &h);
    let a::Evidence::Activate { document, .. } = &mut proof else {
        unreachable!()
    };
    document.capabilities.push(a::Capability::Provider {
        capability_id: "provider".into(),
        route: "anthropic_direct".into(),
        model: "claude-opus-4-6".into(),
        continuation_format: "anthropic_messages_v1".into(),
        adapter_release_sha256: hash(60),
        account_reference: "fixture".into(),
        target_enrollment_sha256: hash(61),
        cost_bound_policy_sha256: hash(62),
        maximum_timeout_seconds: 30,
        maximum_request_bytes: 4096,
        maximum_output_tokens: 64,
        minimum_reservation_nano_usd: money(10),
        maximum_reservation_nano_usd: money(100),
    });
    // Bind the established model identity rather than a guessed route alias.
    let (model, format) = lab_core::investigator::route_identity("anthropic_direct").unwrap();
    if let a::Capability::Provider {
        model: m,
        continuation_format: f,
        ..
    } = document.capabilities.last_mut().unwrap()
    {
        *m = model.into();
        *f = format.into();
    }
    let id = a::document_id(document).unwrap();
    c.payload = json!({"activation_sha256":id});
    c.preconditions
        .retain(|k, _| !k.starts_with("authority_activation:"));
    c.preconditions
        .insert(format!("authority_activation:{id}"), 0);
    m.apply(a::decide(&c, &m, &proof).unwrap());
    let effect = a::EffectBinding {
        specification_sha256: hash(63),
        instrument_sha256: hash(64),
        request_sha256: hash(65),
        resource_class: ex::ResourceClass::Investigator,
        reservation_nano_usd: money(0),
        effect: a::Effect::Provider {
            instrument: lab_core::provider::ProviderInstrument {
                schema_version: 1,
                profile: lab_core::provider::BRIDGE_PROFILE.into(),
                route: "anthropic_direct".into(),
                model: model.into(),
                continuation_format: format.into(),
                adapter_release_sha256: hash(60),
                transport_profile: lab_core::provider::FIXED_TRANSPORT_PROFILE.into(),
                timeout_seconds: 30,
                account_reference: None,
            },
            request_bytes: 1024,
            maximum_output_tokens: 64,
        },
    };
    assert!(a::check_effect(&m, &effect).is_err());
    let mut funded = effect.clone();
    funded.reservation_nano_usd = money(10);
    assert!(a::check_effect(&m, &funded).is_ok());
    if let a::Effect::Provider { instrument, .. } = &mut funded.effect {
        instrument.transport_profile = lab_core::provider::LIVE_TRANSPORT_PROFILE.into();
        instrument.schema_version = 2;
        instrument.account_reference = Some("fixture".into());
    }
    assert!(a::check_effect(&m, &funded).is_err());
}

#[test]
fn paired_tiny_activation_selects_one_release_per_operation_under_one_capability() {
    let handoff = evidence();
    let mut memory = installed(&handoff);
    let (mut cmd, mut proof) = activation(&memory, &handoff);
    let a::Evidence::Activate { document, .. } = &mut proof else { unreachable!() };
    let legacy = serde_json::to_value(&*document).unwrap();
    assert!(legacy["capabilities"][0].get("evaluation_release_sha256").is_none());
    let mut explicit_null = legacy.clone();
    explicit_null["capabilities"][0]["evaluation_release_sha256"] = Value::Null;
    assert!(serde_json::from_value::<a::ActivationDocument>(explicit_null).is_err());

    let a::Capability::Tiny { adapter_release_sha256, evaluation_release_sha256, .. } =
        &mut document.capabilities[0] else { unreachable!() };
    *adapter_release_sha256 = a::MIXED_TRAIN.into();
    *evaluation_release_sha256 = Some(a::MIXED_DRAW.into());
    assert!(a::validate_document(document).is_err());
    document.schema_version = 2;
    document.profile = a::PAIRED_TINY_PROFILE.into();
    a::validate_document(document).unwrap();
    let mut substituted = document.clone();
    let a::Capability::Tiny { evaluation_release_sha256, .. } =
        &mut substituted.capabilities[0] else { unreachable!() };
    *evaluation_release_sha256 = Some(a::MIXED_TRAIN.into());
    assert!(a::validate_document(&substituted).is_err());

    let id = a::document_id(document).unwrap();
    cmd.payload = json!({"activation_sha256": id});
    cmd.preconditions.retain(|k,_| !k.starts_with("authority_activation:"));
    cmd.preconditions.insert(format!("authority_activation:{id}"), 0);
    memory.apply(a::decide(&cmd, &memory, &proof).unwrap());

    for (op, release, valid) in [
        ("train", a::MIXED_TRAIN, true), ("initialize", a::MIXED_TRAIN, true),
        ("fork", a::MIXED_TRAIN, true), ("evaluate", a::MIXED_DRAW, true),
        ("train", a::MIXED_DRAW, false), ("evaluate", a::MIXED_TRAIN, false),
        ("other", a::MIXED_TRAIN, false),
    ] {
        let effect = a::EffectBinding {
            specification_sha256: hash(60), instrument_sha256: hash(61), request_sha256: hash(62),
            resource_class: ex::ResourceClass::Cpu, reservation_nano_usd: money(0),
            effect: a::Effect::Tiny {
                instrument: lab_core::tiny::TinyInstrument {
                    schema_version: 1, profile: lab_core::tiny::PROFILE.into(),
                    adapter_release_sha256: release.into(), timeout_seconds: 30, inputs: vec![], outputs: vec![],
                },
                operation: op.into(), request_bytes: 512,
            },
        };
        let binding = a::check_effect(&memory, &effect);
        assert_eq!(binding.is_ok(), valid, "{op} {release}");
        if let Ok(binding) = binding {
            assert_eq!((binding.activation_id.as_str(), binding.capability_id.as_str()), (id.as_str(), "tiny"));
        }
    }
}

#[test]
fn staged_v3_profile_is_distinct_and_requires_linux_paired_target() {
    let mut d=operational_document(&evidence());
    let legacy=lab_core::canonical_record_bytes(&serde_json::to_value(&d).unwrap()).unwrap();
    d.schema_version=3;d.profile=a::STAGED_TINY_PROFILE.into();
    assert!(a::validate_document(&d).is_err());
    let a::Capability::Tiny{adapter_release_sha256,evaluation_release_sha256,..}=&mut d.capabilities[0] else{unreachable!()};
    *adapter_release_sha256=a::MIXED_TRAIN.into();*evaluation_release_sha256=Some(a::MIXED_DRAW.into());
    assert!(a::validate_document(&d).is_err());
    d.provenance_profile="fixed_linux_retirement_v1".into();a::validate_document(&d).unwrap();
    let mut wrong=d.clone();wrong.schema_version=2;assert!(a::validate_document(&wrong).is_err());
    wrong=d.clone();wrong.capabilities.push(d.capabilities[0].clone());assert!(a::validate_document(&wrong).is_err());
    assert_eq!(legacy,lab_core::canonical_record_bytes(&serde_json::to_value(operational_document(&evidence())).unwrap()).unwrap());
}

#[test]
fn staged_activation_alone_cannot_admit_execution_scope() {
    let h=evidence();let mut m=installed(&h);let (mut c,mut proof)=activation(&m,&h);
    let a::Evidence::Activate{document:d,..}=&mut proof else{unreachable!()};
    d.schema_version=3;d.profile=a::STAGED_TINY_PROFILE.into();d.provenance_profile="fixed_linux_retirement_v1".into();
    let a::Capability::Tiny{adapter_release_sha256,evaluation_release_sha256,..}=&mut d.capabilities[0] else{unreachable!()};
    *adapter_release_sha256=a::MIXED_TRAIN.into();*evaluation_release_sha256=Some(a::MIXED_DRAW.into());
    let id=a::document_id(d).unwrap();c.payload=json!({"activation_sha256":id});c.preconditions.retain(|k,_|!k.starts_with("authority_activation:"));c.preconditions.insert(format!("authority_activation:{id}"),0);
    m.apply(a::decide(&c,&m,&proof).unwrap());
    let before=m.0.clone();
    let request=command("execution.scope_admit",json!({}));
    let err=ex::decide(&request,&m,&ex::Evidence::StateOnly).unwrap_err();
    assert!(err.to_string().contains("staged Tiny activation requires"),"{err}");
    assert_eq!(m.0,before);
}

fn composite_document(d:&mut a::ActivationDocument){
 d.schema_version=4;d.profile=a::COMPOSITE_PROFILE.into();d.provenance_profile="fixed_linux_retirement_v1".into();
 let a::Capability::Tiny{adapter_release_sha256,evaluation_release_sha256,..}=&mut d.capabilities[0] else{unreachable!()};
 *adapter_release_sha256=a::MIXED_TRAIN.into();*evaluation_release_sha256=Some(a::MIXED_DRAW.into());
 d.capabilities.push(a::Capability::Provider{capability_id:"fable".into(),route:"anthropic_direct".into(),model:"claude-fable-5-1".into(),continuation_format:"anthropic_messages_v1".into(),adapter_release_sha256:hash(60),account_reference:"generated".into(),target_enrollment_sha256:hash(61),cost_bound_policy_sha256:hash(62),maximum_timeout_seconds:60,maximum_request_bytes:4096,maximum_output_tokens:512,minimum_reservation_nano_usd:money(1),maximum_reservation_nano_usd:money(100)});
}
#[test]
fn composite_codec_requires_exact_explicit_version_and_two_distinct_capabilities(){
 let mut d=operational_document(&evidence());composite_document(&mut d);a::validate_document(&d).unwrap();
 let mut wrong=d.clone();wrong.schema_version=3;wrong.profile=a::STAGED_TINY_PROFILE.into();assert!(a::validate_document(&wrong).is_err());
 wrong=d.clone();wrong.capabilities.remove(0);assert!(a::validate_document(&wrong).is_err());
 wrong=d.clone();wrong.capabilities[1]=wrong.capabilities[0].clone();assert!(a::validate_document(&wrong).is_err());
 wrong=d.clone();if let a::Capability::Provider{capability_id,..}=&mut wrong.capabilities[1]{*capability_id=d.capabilities[0].id().into();}assert!(a::validate_document(&wrong).is_err());
}
#[test]
fn composite_activation_alone_cannot_admit_cpu_work(){
 let h=evidence();let mut m=installed(&h);let(mut c,mut proof)=activation(&m,&h);
 let a::Evidence::Activate{document:d,..}=&mut proof else{unreachable!()};composite_document(d);
 let id=a::document_id(d).unwrap();c.payload=json!({"activation_sha256":id});c.preconditions.retain(|k,_|!k.starts_with("authority_activation:"));c.preconditions.insert(format!("authority_activation:{id}"),0);
 m.apply(a::decide(&c,&m,&proof).unwrap());let before=m.0.clone();
 let c=command("execution.scope_admit",json!({"scope_id":"s","investigation_id":"i","scope_sha256":hash(1)}));
 let err=ex::decide(&c,&m,&ex::Evidence::StateOnly).unwrap_err();assert!(err.to_string().contains("staged Tiny activation requires"),"{err}");assert_eq!(m.0,before);
}

#[test]
fn local_tiny_policy_selection_leaves_inherited_budget_unchanged() {
    use lab_core::{exposure, operating_policy as policy};

    let handoff = evidence();
    let mut memory = installed(&handoff);
    let (mut activate, mut proof) = activation(&memory, &handoff);
    let a::Evidence::Activate { document, .. } = &mut proof else { unreachable!() };
    composite_document(document);
    let activation_id = a::document_id(document).unwrap();
    activate.payload = json!({"activation_sha256": activation_id});
    activate.preconditions.retain(|key, _| !key.starts_with("authority_activation:"));
    activate.preconditions.insert(format!("authority_activation:{activation_id}"), 0);
    let selected = policy::Document {
        schema_version: 1,
        profile: policy::PROFILE.into(),
        policy_id: "supervised".into(),
        generation: document.target_generation.clone(),
        activation_sha256: activation_id,
        release_sha256: document.target_release_sha256.clone(),
        host_enrollment_sha256: document.enrollment_sha256.clone(),
        budget_id: document.budget_id.clone(),
        authority_reference_sha256: document.source_authority_sha256.clone(),
        capabilities: vec![document.capabilities[0].id().into()],
        maximum_investigators: 1,
        maximum_cpu_jobs: 1,
        maximum_gpu_jobs: 0,
        host_resource_allowance_sha256: Some(hash(91)),
        local_tiny_predecessor_policy_id: None,
        result_storage: Some(policy::ResultStorage { expanded_public_file_ceiling: None, variable_pool: None,
            plan_sha256: hash(92),
            maximum_executions: 4,
        }),
    };
    memory.apply(a::decide(&activate, &memory, &proof).unwrap());
    let value = serde_json::to_value(&selected).unwrap();
    let digest = format!("{:x}", Sha256::digest(lab_core::canonical_record_bytes(&value).unwrap()));
    let document_key = format!("operating_policy:{}", selected.policy_id);
    memory.0.insert(document_key.clone(), Entity {
        key: document_key,
        kind: "operating_policy".into(),
        version: 1,
        data: value,
    });
    let pointer = "operating_policy_current:active";
    memory.0.insert(pointer.into(), Entity {
        key: pointer.into(),
        kind: "operating_policy_current".into(),
        version: 1,
        data: json!({"policy_id": selected.policy_id}),
    });
    let budget = format!("budget:{}", selected.budget_id);
    let mut scope = command("execution.scope_admit", json!({
        "scope_id": "s", "investigation_id": "i", "scope_sha256": hash(1),
        "local_tiny_policy_sha256": digest
    }));
    scope.preconditions.insert(budget.clone(), memory.0[&budget].version);
    scope.preconditions.insert(pointer.into(), 1);
    let original = memory.0.clone();
    assert!(exposure::new_work_window(&memory, &scope).unwrap().is_none());
    assert!(ex::decide(&scope, &memory, &ex::Evidence::StateOnly).is_err());
    assert_eq!(original, memory.0);
    scope.preconditions.insert(pointer.into(), 2);
    assert!(exposure::new_work_window(&memory, &scope).is_err());
    scope.payload.as_object_mut().unwrap().remove("local_tiny_policy_sha256");
    assert!(exposure::new_work_window(&memory, &scope).is_err());
}

#[test]
fn retained_tiny_effect_survives_provider_only_renewal() {
    use lab_core::operating_policy as policy;
    let handoff = evidence();
    let mut memory = installed(&handoff);
    let (mut activate, mut proof) = activation(&memory, &handoff);
    let a::Evidence::Activate { document, .. } = &mut proof else { unreachable!() };
    composite_document(document);
    document.schema_version = 5;
    document.profile = a::POLICY_COMPOSITE_PROFILE.into();
    let a::Capability::Tiny { adapter_release_sha256, evaluation_release_sha256, .. } =
        &mut document.capabilities[0] else { unreachable!() };
    *adapter_release_sha256 = a::POLICY_TRAIN.into();
    *evaluation_release_sha256 = Some(a::POLICY_DRAW.into());
    let old = a::document_id(document).unwrap();
    let mut next = document.clone();
    let a::Capability::Provider { cost_bound_policy_sha256, .. } = &mut next.capabilities[1] else { unreachable!() };
    *cost_bound_policy_sha256 = hash(77);
    let new = a::document_id(&next).unwrap();
    let make_policy = |id: &str, digest: &str, predecessor: Option<&str>| policy::Document {
        schema_version: 1, profile: policy::PROFILE.into(), policy_id: id.into(),
        generation: next.target_generation.clone(), activation_sha256: digest.into(),
        release_sha256: next.target_release_sha256.clone(),
        host_enrollment_sha256: next.enrollment_sha256.clone(),
        budget_id: next.budget_id.clone(), authority_reference_sha256: next.source_authority_sha256.clone(),
        capabilities: vec!["tiny".into(), "fable".into()],
        maximum_investigators: 1, maximum_cpu_jobs: 1, maximum_gpu_jobs: 0,
        host_resource_allowance_sha256: Some(hash(91)),
        result_storage: Some(policy::ResultStorage { expanded_public_file_ceiling: None, variable_pool: None, plan_sha256: hash(92), maximum_executions: 4 }),
        local_tiny_predecessor_policy_id: predecessor.map(str::to_owned),
    };
    activate.payload = json!({"activation_sha256":old});
    activate.preconditions.retain(|key, _| !key.starts_with("authority_activation:"));
    activate.preconditions.insert(format!("authority_activation:{old}"), 0);
    memory.apply(a::decide(&activate, &memory, &proof).unwrap());
    let effect = a::EffectBinding {
        specification_sha256: hash(60), instrument_sha256: hash(61), request_sha256: hash(62),
        resource_class: ex::ResourceClass::Cpu, reservation_nano_usd: money(0),
        effect: a::Effect::Tiny {
            instrument: lab_core::tiny::TinyInstrument {
                schema_version: 1, profile: lab_core::tiny::PROFILE.into(),
                adapter_release_sha256: a::POLICY_TRAIN.into(),
                timeout_seconds: 30, inputs: vec![], outputs: vec![],
            },
            operation: "train".into(), request_bytes: 512,
        },
    };
    let original = a::AdmittedEffect { activation: a::check_effect(&memory, &effect).unwrap(), effect, policy_selection: None };
    let (pointer, previous_activation) = a::current(&memory).unwrap().unwrap();
    let new_key = format!("authority_activation:{new}");
    let renewed = a::ActivationData { activation_id: new.clone(), document: next.clone(), ..previous_activation };
    memory.0.insert(new_key.clone(), Entity { key: new_key, kind: "authority_activation".into(),
        version: 1, data: serde_json::to_value(renewed).unwrap() });
    memory.0.insert(pointer.key.clone(), Entity {
        version: pointer.version + 2,
        data: json!({"handoff_id":next.handoff_id,"activation_id":new,"active":true}),
        ..pointer
    });
    assert!(a::check_admitted(&memory, &original).is_err());
    for document in [make_policy("before", &old, None), make_policy("after", &new, Some("before"))] {
        let key = format!("operating_policy:{}", document.policy_id);
        memory.0.insert(key.clone(), Entity { key, kind: "operating_policy".into(),
            version: 1, data: serde_json::to_value(document).unwrap() });
    }
    let pointer = "operating_policy_current:active";
    memory.0.insert(pointer.into(), Entity { key: pointer.into(), kind: "operating_policy_current".into(),
        version: 2, data: json!({"policy_id":"after"}) });
    a::check_admitted(&memory, &original).unwrap();
    // A historical draw retains its release even when replayed across a later installation.
    // The hosted draw instead pins the current selection and activation entities.
    use lab_core::development_draw as draw;
    let mut allocation = command(draw::COMMAND, json!({"session_id":"s","investigation_id":"i"}));
    assert_eq!(draw::allocation_release(&allocation, &memory, None).unwrap(), draw::RELEASE);
    assert!(draw::allocation_release(&allocation, &memory, Some("after")).is_err());
    for name in ["operating_policy:after".to_owned(), pointer.to_owned(),
                 format!("authority_activation_current:{}", handoff.handoff_sha256), format!("authority_activation:{new}")] {
        allocation.preconditions.insert(name.clone(), memory.version(&name));
    }
    assert_eq!(draw::allocation_release(&allocation, &memory, Some("after")).unwrap(), a::POLICY_DRAW);
    assert!(draw::allocation_release(&allocation, &memory, Some("before")).is_err());
    allocation.preconditions.insert(pointer.into(), 1);
    assert!(draw::allocation_release(&allocation, &memory, Some("after")).is_err());
    let renewed_policy = memory.0.get_mut("operating_policy:after").unwrap();
    renewed_policy.data["maximum_cpu_jobs"] = json!(2);
    assert!(a::check_admitted(&memory, &original).is_err());
}
