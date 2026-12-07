//! Generated pure reducer fixtures only. No cost policy, sender or real-world
//! bound is qualified; production Store issuance remains deliberately disabled.
use super::*;
use lab_core::{exposure as x, reserved_paid as p};
use lab_accounting::legacy_exposure as calc;

fn bound(m: &Memory, kind: &str, value: Value, extra: &[String]) -> Envelope {
    let mut c = command(kind, value);
    for (key, entity) in &m.0 { c.preconditions.insert(key.clone(), entity.version); }
    for key in extra { c.preconditions.insert(key.clone(), m.version(key)); }
    c
}
fn setup() -> (Memory, p::EnrollmentData) {
    setup_kind(false)
}
fn setup_kind(provider: bool) -> (Memory, p::EnrollmentData) {
    setup_route(provider.then_some("anthropic_direct"))
}
fn setup_route(route: Option<&str>) -> (Memory, p::EnrollmentData) {
    let provider = route.is_some();
    let h = evidence(); let mut m = installed(&h);
    let (mut c, mut e) = activation(&m, &h);
    if let Some(route) = route {
        let a::Evidence::Activate { document, .. } = &mut e else { panic!() };
        let old = a::document_id(document).unwrap();
        let (model, format) = lab_core::investigator::route_identity(route).unwrap();
        if route == "openrouter_inferencenet" {
            document.schema_version = 6;
            document.profile = a::KIMI_SESSION_COMPOSITE_PROFILE.into();
            document.provenance_profile = "fixed_linux_retirement_v1".into();
            let a::Capability::Tiny { adapter_release_sha256, evaluation_release_sha256, .. } = &mut document.capabilities[0] else { panic!("tiny") };
            *adapter_release_sha256 = a::POLICY_TRAIN.into();
            *evaluation_release_sha256 = Some(a::POLICY_DRAW.into());
        }
        document.capabilities.push(a::Capability::Provider { capability_id: "priced-provider".into(), route: route.into(),
            model: model.into(), continuation_format: format.into(), adapter_release_sha256: hash(77),
            account_reference: "selected-account".into(), target_enrollment_sha256: hash(76), cost_bound_policy_sha256: hash(95),
            maximum_timeout_seconds: 30, maximum_request_bytes: 4096, maximum_output_tokens: 512,
            minimum_reservation_nano_usd: money(10), maximum_reservation_nano_usd: money(10) });
        let id = a::document_id(document).unwrap(); c.preconditions.remove(&format!("authority_activation:{old}"));
        c.preconditions.insert(format!("authority_activation:{id}"), 0); c.payload = json!({"activation_sha256":id});
    }
    m.apply(a::decide(&c, &m, &e).unwrap());
    let (_, opening) = h::current(&m).unwrap().unwrap();
    let mut c = bound(&m, "authority.exposure_record", json!({"mapping_sha256":hash(90)}),
        &[format!("inherited_exposure_current:{}", opening.handoff_id), format!("inherited_exposure:{}", hash(90))]);
    let bindings = x::capture(&c, &m).unwrap();
    let source = x::source_inventory(&bindings).unwrap();
    let execution_ids: Vec<_> = source.executions.iter().map(|v| v.execution_id.clone()).collect();
    let members: Vec<_> = source.executions.iter().flat_map(|e| e.attempts.iter().map(|a| calc::AttemptRef {
        execution_id: e.execution_id.clone(), attempt_id: a.attempt_id.clone(),
    })).collect();
    let selection = x::GroupSelection { group_id: "all".into(), execution_ids: execution_ids.clone(), members: members.clone(), fact_sha256: None };
    let document = x::MappingDocument { schema_version: 1, profile: "inherited_exposure_mapping_v1".into(),
        handoff_id: opening.handoff_id.clone(), source_inventory_sha256: x::digest(&source).unwrap(), groups: vec![selection] };
    let mapping = x::digest(&document).unwrap();
    c.preconditions.remove(&format!("inherited_exposure:{}", hash(90)));
    c.preconditions.insert(format!("inherited_exposure:{mapping}"), 0); c.payload = json!({"mapping_sha256":mapping});
    let evidence = x::Evidence { bindings: x::capture(&c, &m).unwrap(), document,
        producer_profile: x::PRODUCTION_PROFILE.into(), private_objects: vec![],
        groups: vec![calc::ExposureGroup { group_id: "all".into(), execution_ids, members,
            disposition: calc::Disposition::Unsupported { evidence: calc::EvidenceBinding {
                profile: x::PRODUCTION_PROFILE.into(), classifier_release_sha256: hash(91), evidence_sha256: hash(92), fact_sha256: hash(93),
            }, reason: calc::UnsupportedReason::MissingBoundEvidence } }] };
    m.apply(x::decide(&c, &m, &evidence).unwrap());
    let (pointer, active) = a::require_active(&m).unwrap().unwrap();
    let (_, budget) = ex::budget(&m, "alpha").unwrap();
    let declaration = p::Declaration::AppCreate { app_name: "selected-app".into(), environment_name: "main".into() };
    let doc = p::EnrollmentDocument { schema_version: 1, profile: p::PROFILE.into(), generation: opening.document.target_generation,
        handoff_id: opening.handoff_id, activation_id: active.activation_id, activation_current_version: pointer.version,
        budget_id: "alpha".into(), released_authority_nano_usd: budget.authority.released(),
        retained_spent_floor_nano_usd: budget.totals.spent_nano_usd,
        retained_hold_floor_nano_usd: budget.totals.reserved_nano_usd, exposure_mapping_sha256: mapping,
        source_inventory_sha256: x::digest(&source).unwrap(), account_reference: "selected-account".into(),
        workspace_id: if provider { None } else { Some("selected-workspace".into()) },
        sender_config_sha256: hash(94), cost_policy_sha256: hash(95),
        selection: if provider { p::Selection::Provider { capability_id: "priced-provider".into(), target_enrollment_sha256: hash(76), adapter_release_sha256: hash(77), maximum_output_tokens:512, request_sha256:None } }
            else { p::Selection::Provisioning { operation: p::Operation::AppCreate, declaration_sha256: p::digest(&declaration).unwrap() } },
        maximum_reservation_nano_usd: money(10), aggregate_reservation_nano_usd: money(20), maximum_timeout_seconds: 30,
        maximum_request_bytes: 4096, maximum_response_bytes: if provider { None } else { Some(4096) }, fable_window:None, kimi_window: None,image_read_allowance:None, valid_from_unix_seconds: 10, valid_until_unix_seconds: 100 };
    let data = p::EnrollmentData { enrollment_id: p::digest(&doc).unwrap(), document: doc,
        producer_profile: p::FIXTURE_SOURCE.into(), origin: lab_core::remote::ObjectRef { sha256: hash(96), size_bytes: 64 }, legacy_finality_established: false };
    (m, data)
}
fn enroll(m: &mut Memory, d: &p::EnrollmentData) {
    let c = bound(m, "reserved_paid.enroll", json!({"enrollment_sha256":d.enrollment_id}),
        &[format!("reserved_paid_enrollment:{}", d.enrollment_id), format!("reserved_paid_revocation:{}", d.enrollment_id)]);
    m.apply(p::decide(&c, m, Some(&p::Evidence::Enroll { data: d.clone() })).unwrap());
}
fn instrument(d: &p::EnrollmentData) -> p::Instrument {
    let p::Selection::Provisioning { operation, declaration_sha256 } = &d.document.selection else { panic!() };
    p::Instrument { schema_version: 1, profile: p::INSTRUMENT.into(), purpose: p::ProvisioningBinding {
        enrollment_id: d.enrollment_id.clone(), operation: *operation, declaration_sha256: declaration_sha256.clone(),
        account_reference: d.document.account_reference.clone(), sender_config_sha256: d.document.sender_config_sha256.clone(),
        workspace_id: d.document.workspace_id.clone().unwrap(),
        cost_policy_sha256: d.document.cost_policy_sha256.clone(), }, timeout_seconds: 30, maximum_request_bytes: 4096,
        maximum_response_bytes: 4096, credential_expiry_unix_seconds: None }
}
fn scope_command(m: &Memory, d: &p::EnrollmentData) -> Envelope {
    bound(m, "execution.scope_admit", json!({"scope_id":"paid-scope","investigation_id":"investigation","scope_sha256":hash(97)}),
        &[format!("reserved_paid_enrollment:{}", d.enrollment_id), format!("reserved_paid_revocation:{}", d.enrollment_id), "reserved_paid_scope:paid-scope".into()])
}

#[test]
fn enrolled_window_leaves_complete_unsupported_obligations_and_budget_unchanged() {
    let (mut m, d) = setup(); let before = m.0.clone();
    let mut ordinary = scope_command(&m, &d); ordinary.preconditions.remove(&format!("reserved_paid_enrollment:{}", d.enrollment_id));
    assert!(x::new_work_window(&m, &ordinary).is_err());
    enroll(&mut m, &d);
    for (key, entity) in before { assert_eq!(m.0.get(&key), Some(&entity), "original changed: {key}"); }
    let c = scope_command(&m, &d); let window = x::new_work_window(&m, &c).unwrap().unwrap();
    assert!(matches!(&window, x::AdmissionWindow::ReservedPaidOperation { .. }));
    assert!(x::check_time(&window, 9).is_err()); assert!(x::check_time(&window, 10).is_ok());
    assert!(x::check_time(&window, 99).is_ok()); assert!(x::check_time(&window, 100).is_err());
    assert!(matches!(x::current(&m).unwrap().unwrap().2.groups[0].disposition, calc::Disposition::Unsupported { .. }));
}

#[test]
fn paid_selection_refuses_stale_cas_mapping_activation_and_mixed_enrollment() {
    let (mut m, d) = setup(); enroll(&mut m, &d); let c = scope_command(&m, &d);
    let mut stale = c.clone(); stale.preconditions.insert("budget:alpha".into(), 99);
    assert!(p::selected(&stale, &m).is_err());
    let mut mixed = c.clone(); mixed.preconditions.insert(format!("reserved_paid_enrollment:{}", hash(98)), 1);
    assert!(p::selected(&mixed, &m).is_err());
    for target in [format!("authority_activation_current:{}", d.document.handoff_id),
        format!("inherited_exposure_current:{}", d.document.handoff_id)] {
        let mut changed = m.clone(); changed.0.get_mut(&target).unwrap().version += 1;
        assert!(p::selected(&c, &changed).is_err());
    }
}

#[test]
fn provisioning_effect_cannot_borrow_another_budget_or_selection() {
    let (mut m, d) = setup(); enroll(&mut m, &d); let i = instrument(&d);
    let effect = a::EffectBinding { specification_sha256: p::specification_sha256(&i.purpose).unwrap(), instrument_sha256: hash(88),
        request_sha256: hash(89), resource_class: ex::ResourceClass::Cpu, reservation_nano_usd: money(10),
        effect: a::Effect::Provisioning { instrument: i.clone(), request_bytes: 128 } };
    let doc = ex::ScopeDocument { schema_version: 1, investigation_id: "investigation".into(), plan_sha256: hash(87), budget_id: "alpha".into(),
        entries: vec![ex::ScopeEntry { specification_sha256: effect.specification_sha256.clone(), instrument_sha256: effect.instrument_sha256.clone(),
            request_sha256: effect.request_sha256.clone(), resource_class: ex::ResourceClass::Cpu, maximum_reservation_nano_usd: money(10),
            grant_ids: vec![], source_model_id: None, remote_tiny_transport: None }] };
    let effects = BTreeMap::from([(effect.specification_sha256.clone(), effect)]); let c = scope_command(&m, &d);
    assert_eq!(p::check_scope(&c, &m, &doc, Some(&effects)).unwrap().len(), 1);
    let mut wrong = doc.clone(); wrong.budget_id = "other".into(); assert!(p::check_scope(&c, &m, &wrong, Some(&effects)).is_err());
    let mut unselected = c.clone(); unselected.preconditions.remove(&format!("reserved_paid_enrollment:{}", d.enrollment_id));
    assert!(p::check_scope(&unselected, &m, &doc, Some(&effects)).is_err());
    let mut wrong = effects.clone(); if let a::Effect::Provisioning { instrument, .. } = &mut wrong.values_mut().next().unwrap().effect {
        instrument.purpose.cost_policy_sha256 = hash(86);
    }
    assert!(p::check_scope(&c, &m, &doc, Some(&wrong)).is_err());
}

#[test]
fn declaration_codec_rejects_shell_environment_creation_and_secret_smuggling() {
    let (_, d) = setup(); let mut i = instrument(&d);
    let raw = lab_core::canonical_record_bytes(&json!({"schema_version":1,"declaration":{"operation":"app_create","app_name":"selected-app","environment_name":"main"}})).unwrap();
    assert!(p::validate_request(&i, &raw).is_ok());
    for declaration in [json!({"operation":"shell","command":"id"}),
        json!({"operation":"app_create","app_name":"selected-app","environment_name":"new-environment"}),
        json!({"operation":"app_create","app_name":"selected-app","environment_name":"main","secret":"keybytes"})] {
        let raw = lab_core::canonical_record_bytes(&json!({"schema_version":1,"declaration":declaration})).unwrap();
        assert!(p::validate_request(&i, &raw).is_err());
    }
    i.purpose.operation = p::Operation::RegistrySecretEnroll;
    assert!(p::validate_instrument(&i).is_err());
    i.credential_expiry_unix_seconds = Some(99); assert!(p::validate_instrument(&i).is_ok());
    assert!(p::decode_instrument(b"historical opaque instrument").unwrap().is_none());
}

#[test]
fn semantic_duplicate_charges_no_allocation_and_reservation_policy_never_refunds_expiry() {
    let (m, mut d) = setup(); let c = command("execution.submit", json!({}));
    assert!(p::charge(&c, &m, &[]).unwrap().is_empty());
    d.document.maximum_reservation_nano_usd = money(0); assert!(p::validate_document(&d.document).is_err());
    d.document.maximum_reservation_nano_usd = money(21); assert!(p::validate_document(&d.document).is_err());
    let mut ledger = lab_accounting::new_first_execution("new".into(), "attempt".into(), money(10)).unwrap();
    ledger = lab_accounting::project_current_claim(&ledger, "attempt").unwrap();
    ledger = lab_accounting::project_current_start_consumed(&ledger, "attempt").unwrap();
    let consumed = lab_accounting::execution_totals(&ledger).unwrap();
    let completed = lab_accounting::project_provider_collection(&ledger, "attempt", lab_accounting::Status::Completed, false).unwrap();
    assert_eq!(lab_accounting::execution_totals(&completed).unwrap().effective_hold_nano_usd, consumed.effective_hold_nano_usd);
    assert_eq!(completed.attempts()[0].known_cost(), None); assert!(!completed.attempts()[0].settled());
    assert!(lab_accounting::project_current_start_consumed(&completed, "attempt").is_err());
}

#[test]
fn exact_provisioning_semantic_identity_cannot_be_renewed_by_new_enrollment_or_sender() {
    let (_, d) = setup(); let i = instrument(&d); let identity = p::specification_sha256(&i.purpose).unwrap();
    let mut changed = i.purpose.clone(); changed.enrollment_id = hash(81); changed.sender_config_sha256 = hash(82);
    assert_eq!(p::specification_sha256(&changed).unwrap(), identity);
    changed.declaration_sha256 = hash(83); assert_ne!(p::specification_sha256(&changed).unwrap(), identity);
}

fn put<T: serde::Serialize>(m: &mut Memory, kind: &str, id: &str, value: T) {
    let key = format!("{kind}:{id}"); m.0.insert(key.clone(), Entity { key, kind: kind.into(), version: 1, data: serde_json::to_value(value).unwrap() });
}
fn generated_execution(m: &mut Memory, d: &p::EnrollmentData, id: &str, provisioning: bool, consumed: bool) -> ex::ExecutionData {
    let attempt_id = format!("{id}-attempt");
    let mut ledger = lab_accounting::new_first_execution(id.into(), attempt_id.clone(), money(10)).unwrap();
    if consumed { ledger = lab_accounting::project_current_claim(&ledger, &attempt_id).unwrap();
        ledger = lab_accounting::project_current_start_consumed(&ledger, &attempt_id).unwrap(); }
    let i = instrument(d);
    let e = ex::ExecutionData { execution_id: id.into(), investigation_id: Some("investigation".into()), scope_id: "paid-scope".into(),
        scope_sha256: hash(97), plan_sha256: hash(87), budget_id: "alpha".into(), specification_sha256: p::specification_sha256(&i.purpose).unwrap(),
        instrument_sha256: hash(88), request_sha256: hash(89), resource_class: ex::ResourceClass::Cpu, reservation_nano_usd: money(10),
        first_attempt_id: attempt_id.clone(), current_attempt_id: attempt_id.clone(), first_collection_id: None, hard_conflict: false,
        replication_of: None, grant_bindings: vec![], ledger, source_model: None, provisioning: provisioning.then(|| i.purpose), admin_registry: None };
    put(m, "execution", id, &e);
    put(m, "attempt", &attempt_id, ex::AttemptData { attempt_id: attempt_id.clone(), execution_id: id.into(),
        status: if consumed { ex::AttemptStatus::StartConsumed } else { ex::AttemptStatus::Queued },
        worker_id: consumed.then(|| "worker".into()), consumption_command_id: consumed.then(|| "consume".into()), collection_id: None, recovery_reason: None });
    e
}

#[test]
fn provisioning_is_one_subset_of_original_cpu_capacity_and_none_bytes_roundtrip() {
    let (mut m, d) = setup();
    let old = generated_execution(&mut m, &d, "old", false, true);
    assert!(p::check_provisioning_capacity(&m, &[old.current_attempt_id.clone()]).is_ok());
    let raw = lab_core::canonical_record_bytes(&serde_json::to_value(&old).unwrap()).unwrap();
    assert!(!String::from_utf8(raw.clone()).unwrap().contains("provisioning"));
    let parsed: ex::ExecutionData = serde_json::from_slice(&raw).unwrap();
    assert_eq!(lab_core::canonical_record_bytes(&serde_json::to_value(parsed).unwrap()).unwrap(), raw);
    let held = generated_execution(&mut m, &d, "provisioning", true, true);
    assert!(p::check_provisioning_capacity(&m, &[old.current_attempt_id, held.current_attempt_id]).is_err());
    assert_eq!(ex::ResourceClass::Cpu.capacity(), 2);
}

#[test]
fn aggregate_reservation_is_atomic_high_water_and_duplicates_charge_nothing() {
    let (mut m, d) = setup(); enroll(&mut m, &d);
    let e = generated_execution(&mut m, &d, "queued", true, false);
    let entries = vec![ex::ScopeEntry { specification_sha256: e.specification_sha256.clone(), instrument_sha256: e.instrument_sha256.clone(),
        request_sha256: e.request_sha256.clone(), resource_class: ex::ResourceClass::Cpu, maximum_reservation_nano_usd: money(10),
        grant_ids: vec!["a".into(), "b".into(), "c".into()], source_model_id: None, remote_tiny_transport: None }];
    let grants = [(&e.specification_sha256, "a"), (&e.instrument_sha256, "b"), (&e.request_sha256, "c")].into_iter()
        .map(|(sha, id)| lab_core::science::GrantBinding { grant_id: id.into(), artifact_sha256: sha.clone(), version: 1 }).collect();
    put(&mut m, "execution_scope", "paid-scope", ex::ScopeData { scope_id: "paid-scope".into(), scope_sha256: hash(97),
        document: ex::ScopeDocument { schema_version: 1, investigation_id: "investigation".into(), plan_sha256: hash(87), budget_id: "alpha".into(), entries },
        grant_bindings: grants, source_models: BTreeMap::new(), existing_host_policy: None, local_tiny_policy_sha256: None });
    put(&mut m, "reserved_paid_scope", "paid-scope", p::ScopeBinding { scope_id: "paid-scope".into(), enrollment_id: d.enrollment_id.clone() });
    let proposed = vec![m.0["execution:queued"].clone()];
    for expected in [10, 20] {
        let c = bound(&m, "execution.submit", json!({"scope_id":"paid-scope"}),
            &[format!("reserved_paid_usage:{}", d.enrollment_id), format!("reserved_paid_revocation:{}", d.enrollment_id)]);
        let writes = p::charge(&c, &m, &proposed).unwrap();
        let usage: p::Usage = serde_json::from_value(writes[0].data.clone()).unwrap(); assert_eq!(usage.allocated_nano_usd.get(), expected);
        m.apply(Transition { writes, outcome: json!({}) });
        assert!(p::charge(&c, &m, &[]).unwrap().is_empty());
    }
    let c = bound(&m, "execution.submit", json!({"scope_id":"paid-scope"}), &[format!("reserved_paid_revocation:{}", d.enrollment_id)]);
    let before = m.0.clone(); assert!(p::charge(&c, &m, &proposed).is_err()); assert_eq!(m.0, before);
}

#[test]
fn paused_revoked_expired_collection_retains_unknown_cost_and_full_original_hold() {
    terminal_collection(p::Outcome::Completed, ex::AttemptStatus::Completed);
}

#[test]
fn actual_terminal_failure_is_collected_without_refusal_or_zero_cost_inference() {
    terminal_collection(p::Outcome::Failed, ex::AttemptStatus::Failed);
}

fn terminal_collection(outcome: p::Outcome, expected: ex::AttemptStatus) {
    let (mut m, d) = setup(); enroll(&mut m, &d);
    let e = generated_execution(&mut m, &d, "operation", true, true);
    put(&mut m, "worker", "worker", ex::WorkerData { worker_id: "worker".into(), active_attempt_id: Some(e.current_attempt_id.clone()) });
    put(&mut m, "resource_capacity", "cpu", ex::CapacityData { resource_class: ex::ResourceClass::Cpu, active_attempt_ids: vec![e.current_attempt_id.clone()] });
    let (_, mut budget) = ex::budget(&m, "alpha").unwrap();
    budget.totals = lab_accounting::replace_contribution(&budget.totals, None, Some(&lab_accounting::execution_contribution(&e.ledger).unwrap())).unwrap();
    m.0.get_mut("budget:alpha").unwrap().data = serde_json::to_value(&budget).unwrap();
    let c = bound(&m, "reserved_paid.revoke", json!({"enrollment_sha256":d.enrollment_id}), &[format!("reserved_paid_revocation:{}", d.enrollment_id)]);
    m.apply(p::decide(&c, &m, None).unwrap());
    let before = ex::budget(&m, "alpha").unwrap().1.totals;
    assert!(x::check_time(&x::AdmissionWindow::ReservedPaidOperation { enrollment_id: d.enrollment_id.clone(), valid_from_unix_seconds:10, valid_until_unix_seconds:100 }, 100).is_err());
    let observation = p::Observation { observation_id: "collected".into(), execution_id: e.execution_id.clone(), attempt_id: e.current_attempt_id.clone(),
        worker_id: "worker".into(), consumption_command_id: "consume".into(), request_sha256: e.request_sha256.clone(), enrollment_id: d.enrollment_id,
        receipt: lab_core::remote::ObjectRef { sha256: hash(80), size_bytes: 128 }, outcome, read_id:None };
    let c = bound(&m, "reserved_paid.observe", json!({"attempt_id":e.current_attempt_id,"observation_id":"collected"}), &["reserved_paid_observation:collected".into()]);
    m.apply(p::decide(&c, &m, Some(&p::Evidence::Observe { observation })).unwrap());
    let (_, completed) = ex::execution(&m, "operation").unwrap();
    assert_eq!(completed.ledger.attempts()[0].known_cost(), None); assert_eq!(ex::budget(&m, "alpha").unwrap().1.totals, before);
    assert_eq!(ex::attempt(&m, &completed.current_attempt_id).unwrap().1.status, expected);
    if outcome == p::Outcome::Failed { assert_eq!(completed.ledger.attempts()[0].status(), lab_accounting::Status::Failed); }
    let settle = bound(&m, "execution.settle_local", json!({"execution_id":"operation"}), &[]);
    assert!(ex::decide(&settle, &m, &ex::Evidence::StateOnly).is_err());
}

#[test]
fn existing_typed_provider_can_select_paid_window_without_widening_its_capability() {
    let (mut m, d) = setup_kind(true); enroll(&mut m, &d);
    let (model, format) = lab_core::investigator::route_identity("anthropic_direct").unwrap();
    let effect = a::EffectBinding { specification_sha256: hash(71), instrument_sha256: hash(72), request_sha256: hash(73),
        resource_class: ex::ResourceClass::Investigator, reservation_nano_usd: money(10),
        effect: a::Effect::Provider { instrument: lab_core::provider::ProviderInstrument { schema_version:1,
            profile:lab_core::provider::BRIDGE_PROFILE.into(), route:"anthropic_direct".into(), model:model.into(), continuation_format:format.into(),
            adapter_release_sha256:hash(77), transport_profile:lab_core::provider::FIXED_TRANSPORT_PROFILE.into(), timeout_seconds:30, account_reference:None },
            request_bytes:128, maximum_output_tokens:64 } };
    let doc = ex::ScopeDocument { schema_version:1, investigation_id:"investigation".into(), plan_sha256:hash(74), budget_id:"alpha".into(),
        entries:vec![ex::ScopeEntry { specification_sha256:effect.specification_sha256.clone(), instrument_sha256:effect.instrument_sha256.clone(), request_sha256:effect.request_sha256.clone(),
            resource_class:ex::ResourceClass::Investigator, maximum_reservation_nano_usd:money(10), grant_ids:vec![], source_model_id:None, remote_tiny_transport:None }] };
    let mut effects = BTreeMap::from([(effect.specification_sha256.clone(), effect)]); let c = scope_command(&m, &d);
    assert!(p::check_scope(&c, &m, &doc, Some(&effects)).is_ok());
    if let a::Effect::Provider { maximum_output_tokens, .. } = &mut effects.values_mut().next().unwrap().effect { *maximum_output_tokens=513; }
    assert!(p::check_scope(&c, &m, &doc, Some(&effects)).is_err());
}

#[test]
fn private_registry_secret_is_an_explicit_separate_phase_with_reference_only_fields() {
    let (_, d) = setup(); let mut i = instrument(&d);
    i.purpose.operation = p::Operation::ImageBuildImport;
    let declaration = p::Declaration::ImageBuildImport { app_id:"ap-selected".into(),
        source:p::ImageSource::Registry { repository_digest:format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker@sha256:{}", hash(70)) },
        registry_secret_enrollment_sha256:None };
    i.purpose.declaration_sha256=p::digest(&declaration).unwrap();
    let raw=lab_core::canonical_record_bytes(&serde_json::to_value(p::Request { schema_version:1, declaration:declaration.clone() }).unwrap()).unwrap();
    assert!(p::validate_request(&i,&raw).is_err());
    let p::Declaration::ImageBuildImport { app_id, source, .. }=declaration else { panic!() };
    let declaration=p::Declaration::ImageBuildImport { app_id, source, registry_secret_enrollment_sha256:Some(hash(69)) };
    i.purpose.declaration_sha256=p::digest(&declaration).unwrap();
    let raw=lab_core::canonical_record_bytes(&serde_json::to_value(p::Request { schema_version:1, declaration }).unwrap()).unwrap();
    assert!(p::validate_request(&i,&raw).is_ok());
    let declaration=p::Declaration::RegistrySecretEnroll { app_id:"ap-selected".into(), registry_domain:"005535963664.dkr.ecr.us-east-2.amazonaws.com".into(),
        principal_sha256:hash(68), credential_enrollment_sha256:hash(67), expires_unix_seconds:100 };
    i.purpose.operation=p::Operation::RegistrySecretEnroll; i.credential_expiry_unix_seconds=Some(100);
    i.purpose.declaration_sha256=p::digest(&declaration).unwrap();
    let raw=lab_core::canonical_record_bytes(&serde_json::to_value(p::Request { schema_version:1, declaration }).unwrap()).unwrap();
    assert!(p::validate_request(&i,&raw).is_ok()); i.credential_expiry_unix_seconds=Some(101); assert!(p::validate_request(&i,&raw).is_err());
    i.credential_expiry_unix_seconds=Some(100);
    for declaration in [
        p::Declaration::RegistrySecretEnroll { app_id:"ap-".into(), registry_domain:"005535963664.dkr.ecr.us-east-2.amazonaws.com".into(), principal_sha256:hash(68), credential_enrollment_sha256:hash(67), expires_unix_seconds:100 },
        p::Declaration::ImageBuildImport { app_id:"ap-".into(), source:p::ImageSource::Registry { repository_digest:format!("public.example/repo@sha256:{}",hash(70)) }, registry_secret_enrollment_sha256:None },
    ] {
        i.purpose.operation=match &declaration { p::Declaration::RegistrySecretEnroll { .. }=>p::Operation::RegistrySecretEnroll, _=>p::Operation::ImageBuildImport };
        i.purpose.declaration_sha256=p::digest(&declaration).unwrap();
        let raw=lab_core::canonical_record_bytes(&serde_json::to_value(p::Request { schema_version:1,declaration }).unwrap()).unwrap();
        assert!(p::validate_request(&i,&raw).is_err());
    }
}

#[test]
fn image_reads_debit_finite_original_tail_before_effect_and_survive_expiry_revocation() {
    let (mut m,mut d)=setup();d.document.selection=p::Selection::Provisioning {operation:p::Operation::ImageBuildImport,declaration_sha256:hash(70)};
    d.document.image_read_allowance=Some(p::ImageReadAllowance {maximum_reads:2,aggregate_response_bytes:32768,maximum_response_bytes:16384,maximum_timeout_seconds:30});d.enrollment_id=p::digest(&d.document).unwrap();enroll(&mut m,&d);
    let e=generated_execution(&mut m,&d,"image",true,true);
    put(&mut m,"worker","worker",ex::WorkerData {worker_id:"worker".into(),active_attempt_id:Some(e.current_attempt_id.clone())});
    put(&mut m,"resource_capacity","cpu",ex::CapacityData {resource_class:ex::ResourceClass::Cpu,active_attempt_ids:vec![e.current_attempt_id.clone()]});
    let (_,mut budget)=ex::budget(&m,"alpha").unwrap();budget.totals=lab_accounting::replace_contribution(&budget.totals,None,Some(&lab_accounting::execution_contribution(&e.ledger).unwrap())).unwrap();m.0.get_mut("budget:alpha").unwrap().data=serde_json::to_value(&budget).unwrap();
    let original=p::Observation {observation_id:"ack".into(),execution_id:"image".into(),attempt_id:e.current_attempt_id.clone(),worker_id:"worker".into(),consumption_command_id:"consume".into(),request_sha256:e.request_sha256.clone(),enrollment_id:d.enrollment_id.clone(),receipt:lab_core::remote::ObjectRef {sha256:hash(80),size_bytes:128},outcome:p::Outcome::Uncertain,read_id:None};
    let c=bound(&m,"reserved_paid.observe",json!({"attempt_id":e.current_attempt_id,"observation_id":"ack"}),&["reserved_paid_observation:ack".into()]);m.apply(p::decide(&c,&m,Some(&p::Evidence::Observe {observation:original.clone()})).unwrap());
    let revoke=bound(&m,"reserved_paid.revoke",json!({"enrollment_sha256":d.enrollment_id}),&[format!("reserved_paid_revocation:{}",d.enrollment_id)]);m.apply(p::decide(&revoke,&m,None).unwrap());
    let held=ex::budget(&m,"alpha").unwrap().1.totals;let old_ledger=ex::execution(&m,"image").unwrap().1.ledger;
    let make=|id:&str|p::ImageReadData {read_id:id.into(),execution_id:"image".into(),attempt_id:e.current_attempt_id.clone(),worker_id:"worker".into(),consumption_command_id:"consume".into(),request_sha256:e.request_sha256.clone(),enrollment_id:d.enrollment_id.clone(),original_observation_id:"ack".into(),original_receipt:original.receipt.clone(),maximum_response_bytes:16384,timeout_seconds:30,observation_id:None};
    let read=|m:&Memory,id:&str|bound(m,"reserved_paid.image_read_admit",json!({"attempt_id":e.current_attempt_id,"read_id":id,"original_observation_id":"ack"}),&["reserved_paid_read_usage:image".into(),format!("reserved_paid_image_read:{id}")]);
    let first=read(&m,"read1");assert!(x::new_work_window(&m,&first).unwrap().is_none());let first_data=make("read1");m.apply(p::decide(&first,&m,Some(&p::Evidence::ImageRead {data:first_data.clone()})).unwrap());
    assert_eq!(ex::budget(&m,"alpha").unwrap().1.totals,held);assert_eq!(ex::execution(&m,"image").unwrap().1.ledger,old_ledger);
    assert!(p::decide(&first,&m,Some(&p::Evidence::ImageRead {data:first_data})).is_err());
    let second=read(&m,"read2");m.apply(p::decide(&second,&m,Some(&p::Evidence::ImageRead {data:make("read2")})).unwrap());
    let before=m.0.clone();let third=read(&m,"read3");assert!(p::decide(&third,&m,Some(&p::Evidence::ImageRead {data:make("read3")})).is_err());assert_eq!(m.0,before);
    let usage: p::ImageReadUsage=serde_json::from_value(m.0["reserved_paid_read_usage:image"].data.clone()).unwrap();assert_eq!(usage.reads,2);assert_eq!(usage.response_bytes,32768);
    let mut collected=original;collected.observation_id="read-unknown".into();collected.read_id=Some("read1".into());collected.receipt=lab_core::remote::ObjectRef {sha256:hash(81),size_bytes:128};
    let c=bound(&m,"reserved_paid.observe",json!({"attempt_id":e.current_attempt_id,"observation_id":"read-unknown"}),&["reserved_paid_observation:read-unknown".into()]);m.apply(p::decide(&c,&m,Some(&p::Evidence::Observe {observation:collected})).unwrap());
    assert_eq!(m.0["reserved_paid_image_read:read1"].data["observation_id"],"read-unknown");assert_eq!(ex::budget(&m,"alpha").unwrap().1.totals,held);
}

#[test]
fn absent_image_read_fields_keep_prior_paid_and_observation_bytes() {
    let (_,d)=setup();let raw=lab_core::canonical_record_bytes(&serde_json::to_value(&d.document).unwrap()).unwrap();assert!(!String::from_utf8(raw.clone()).unwrap().contains("image_read_allowance"));let parsed:p::EnrollmentDocument=serde_json::from_slice(&raw).unwrap();assert_eq!(lab_core::canonical_record_bytes(&serde_json::to_value(parsed).unwrap()).unwrap(),raw);
    let mut invalid=d.document;invalid.image_read_allowance=Some(p::ImageReadAllowance {maximum_reads:1,aggregate_response_bytes:16,maximum_response_bytes:16,maximum_timeout_seconds:1});assert!(p::validate_document(&invalid).is_err());
}

#[test]
fn owned_provider_missing_owner_refuses_before_allocation_without_changing_native_holds() {
    let (mut m, mut d) = setup_kind(true);
    d.document.selection = p::Selection::OwnedProvider { capability_id:"priced-provider".into(), target_enrollment_sha256:hash(76),
        adapter_release_sha256:hash(77),maximum_output_tokens:512,investigator_id:"missing-owner".into(),context_id:"missing-context".into(),
        initial_request_sha256:hash(73),maximum_turns:2 };
    d.enrollment_id = p::digest(&d.document).unwrap();
    enroll(&mut m, &d);
    let (_, template) = setup();
    let mut e = generated_execution(&mut m, &template, "queued-owned", false, false);
    e.resource_class = ex::ResourceClass::Investigator;
    e.request_sha256 = hash(73);
    put(&mut m,"execution","queued-owned",&e);
    put(&mut m,"reserved_paid_scope","paid-scope",p::ScopeBinding {scope_id:"paid-scope".into(),enrollment_id:d.enrollment_id.clone()});
    let c = bound(&m,"execution.submit",json!({"scope_id":"paid-scope"}),
        &[format!("reserved_paid_usage:{}",d.enrollment_id),format!("reserved_paid_revocation:{}",d.enrollment_id)]);
    let before = m.0.clone();
    assert!(p::charge(&c,&m,&[m.0[&format!("execution:{}",e.execution_id)].clone()]).is_err());
    assert_eq!(m.0,before);
    assert!(!m.0.contains_key(&format!("reserved_paid_usage:{}",d.enrollment_id)));
}

#[test]
fn kimi_owned_enrollment_checks_issuer_before_binding_and_allocates_a_request_once() {
    use lab_core::{context, investigator};
    let (mut m, mut d) = setup_route(Some("openrouter_inferencenet"));
    d.document.selection = p::Selection::KimiSessionProviderV1 {
        capability_id: "priced-provider".into(), target_enrollment_sha256: hash(76),
        adapter_release_sha256: hash(77), maximum_output_tokens: 512, investigator_id: "owner".into(),
        context_id: "context".into(), initial_request_sha256: hash(73), maximum_turns: 2,
        issuer_sha256: hash(95), issuer_aggregate_reservation_nano_usd: money(20),
    };
    d.document.cost_policy_sha256 = hash(89);
    // This pure reducer fixture supplies the typed proof a production store must derive.
    d.producer_profile = p::SOURCE.into();
    for field in ["issuer_sha256", "adapter_release_sha256", "target_enrollment_sha256"] {
        let mut invalid = serde_json::to_value(&d).unwrap();
        invalid["document"]["selection"][field] = json!(hash(81));
        let mut wrong: p::EnrollmentData = serde_json::from_value(invalid).unwrap();
        wrong.enrollment_id = p::digest(&wrong.document).unwrap();
        let c = bound(&m, "reserved_paid.enroll", json!({"enrollment_sha256":wrong.enrollment_id}), &[
            format!("reserved_paid_enrollment:{}", wrong.enrollment_id), format!("reserved_paid_revocation:{}", wrong.enrollment_id)]);
        assert!(p::decide(&c, &m, Some(&p::Evidence::Enroll { data: wrong })).is_err(), "{field}");
    }
    d.enrollment_id = p::digest(&d.document).unwrap();
    enroll(&mut m, &d);
    m.ordinary("session.create", json!({"session_id":"human"}), &[]);
    m.ordinary("investigation.create", json!({"session_id":"human","investigation_id":"investigation","question":"Generated question"}), &[]);
    m.ordinary("message.append", json!({"session_id":"human","message_id":"m","content":"Generated question"}), &[]);
    let command = bound(&m, "context.retain", json!({"context_id":"context","investigation_id":"investigation",
        "message_ids":["m"],"inventory_grant_ids":[],"include_scientific_head":false,"route":"openrouter_inferencenet",
        "request_profile":"kimi_session_max_price_v1","max_output_tokens":512,"max_source_bytes":1024,"ordered_ids":[],"pinned_ids":[],"excluded_ids":[]}),
        &["research_context:context".into()]);
    let compiled = context::VerifiedContextEvidence { bindings: context::capture(&command, &m).unwrap(),
        request_sha256: hash(73), request_bytes: 128, manifest_sha256: hash(72), manifest_bytes: 100, compiler_version:"generated".into() };
    m.apply(context::decide(&command, &m, &compiled).unwrap());
    let open = bound(&m, "investigator.open", json!({"investigator_id":"owner","context_id":"context","allowance":2}), &["investigator_session:owner".into()]);
    m.apply(investigator::decide(&open, &m, &investigator::Evidence { bindings:investigator::capture(&open, &m).unwrap(),
        request_sha256:hash(73), request_bytes:128, manifest_sha256:hash(72), manifest_bytes:100, specification_sha256:None }).unwrap());
    let instrument = lab_core::provider::ProviderInstrument { schema_version:4, profile:lab_core::provider::CAPPED_KIMI_SESSION.into(),
        route:"openrouter_inferencenet".into(),model:"moonshotai/kimi-k3".into(),continuation_format:"openai_chat_v1".into(),
        adapter_release_sha256:hash(77),transport_profile:lab_core::provider::LIVE_TRANSPORT_PROFILE.into(),
        timeout_seconds:30,account_reference:Some(d.document.account_reference.clone()) };
    let effect = a::EffectBinding { specification_sha256:hash(79),instrument_sha256:hash(78),request_sha256:hash(73),
        resource_class:ex::ResourceClass::Investigator,reservation_nano_usd:money(10),
        effect:a::Effect::Provider { instrument,request_bytes:128,maximum_output_tokens:64 }};
    let scope = ex::ScopeDocument { schema_version:1,investigation_id:"investigation".into(),plan_sha256:hash(74),budget_id:"alpha".into(),
        entries: vec![ex::ScopeEntry { specification_sha256:hash(79),instrument_sha256:hash(78),request_sha256:hash(73),
        resource_class:ex::ResourceClass::Investigator,maximum_reservation_nano_usd:money(10),grant_ids:vec![],source_model_id:None,remote_tiny_transport:None }]};
    let effects = BTreeMap::from([(hash(79),effect)]);
    assert!(p::check_scope(&scope_command(&m,&d), &m, &scope, Some(&effects)).is_err());
    let (_,active) = a::require_active(&m).unwrap().unwrap();
    let policy = bound(&m, "operating_policy.install", json!({
        "schema_version":1,"profile":lab_core::operating_policy::PROFILE,"policy_id":"kimi-cycle","generation":active.document.target_generation,
        "activation_sha256":active.activation_id,"release_sha256":active.document.target_release_sha256,
        "host_enrollment_sha256":active.document.enrollment_sha256,"budget_id":"alpha","authority_reference_sha256":active.document.source_authority_sha256,
        "capabilities":["priced-provider","tiny"],"maximum_investigators":2,"maximum_cpu_jobs":1,"maximum_gpu_jobs":0}),
        &["operating_policy_current:active".into(),"operating_policy:kimi-cycle".into()]);
    m.apply(lab_core::operating_policy::decide(&policy,&m).unwrap());
    let writes = p::check_scope(&scope_command(&m,&d), &m, &scope, Some(&effects)).unwrap();
    for e in writes { m.0.insert(e.key.clone(),e); }
    assert!(p::check_owned_provider_current(&d.document.selection,&m,"wrong",&hash(73),true).is_err());
    assert!(p::check_owned_provider_current(&d.document.selection,&m,"investigation",&hash(72),true).is_err());
    let (_, template) = setup();
    let mut e = generated_execution(&mut m,&template,"queued-owned",false,false);
    e.resource_class=ex::ResourceClass::Investigator; e.request_sha256=hash(73);
    put(&mut m,"execution","queued-owned",&e);
    let allocated = p::owned_request_allocation_key(&d.document,&e.request_sha256).unwrap().unwrap();
    let issuer = p::issuer_usage_key(&d.document).unwrap().unwrap();
    let keys = [format!("reserved_paid_usage:{}",d.enrollment_id), format!("reserved_paid_revocation:{}",d.enrollment_id),allocated.clone(),issuer.clone()];
    let submit = bound(&m,"execution.submit",json!({"scope_id":"paid-scope"}),&keys);
    let proposed = [m.0["execution:queued-owned"].clone()];
    let writes = p::charge(&submit,&m,&proposed).unwrap();
    for e in writes { m.0.insert(e.key.clone(),e); }
    assert_eq!(m.0[&allocated].data["execution_id"],"queued-owned");
    assert_eq!(m.0[&issuer].data["allocated_nano_usd"],"10");
    let mut rotated = d.document.clone();
    rotated.activation_id = hash(100);
    rotated.cost_policy_sha256 = hash(101);
    assert_eq!(p::owned_request_allocation_key(&rotated,&e.request_sha256).unwrap().as_ref(),Some(&allocated));
    assert_eq!(p::issuer_usage_key(&rotated).unwrap().as_ref(),Some(&issuer));
    assert_eq!(m.0[&issuer].data["schema_version"],2);
    assert!(m.0[&issuer].data.get("activation_id").is_none());
    let fresh_cas = bound(&m,"execution.submit",json!({"scope_id":"paid-scope"}),&keys);
    assert!(p::charge(&fresh_cas,&m,&proposed).is_err());
}
