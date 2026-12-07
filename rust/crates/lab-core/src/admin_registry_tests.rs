//! Generated pure-state fixtures only. No root sender, tariff, permission,
//! credential, physical runtime capability or live publication is qualified.
use super::*;
use lab_accounting::{Authority, IndexedBudget, Total};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Memory {
    rows: BTreeMap<String, Entity>,
    allowed: BTreeSet<String>,
    reads: RefCell<Vec<String>>,
}
impl StateReader for Memory {
    fn entity(&self, name: &str) -> Result<Option<Entity>, LabError> {
        if !self.allowed.contains(name) {
            return Err(LabError::Storage(format!("unexpected generated fixture lookup: {name}")));
        }
        self.reads.borrow_mut().push(name.into());
        Ok(self.rows.get(name).cloned())
    }
}
impl Memory {
    fn allow(&mut self, name: String) { self.allowed.insert(name); }
    fn put(&mut self, kind: &str, id: &str, value: impl Serialize) {
        let name = key(kind, id); self.allowed.insert(name.clone());
        self.rows.insert(name.clone(), Entity { key: name, version: 1, kind: kind.into(), data: to_value(value).unwrap() });
    }
    fn apply(&mut self, writes: Vec<Entity>) {
        for value in writes { self.allowed.insert(value.key.clone()); self.rows.insert(value.key.clone(), value); }
    }
    fn command(&self, kind: &str, value: Value, extra: &[String]) -> Envelope {
        let mut preconditions: BTreeMap<_, _> = self.rows.iter().map(|(name, row)| (name.clone(), row.version)).collect();
        for name in extra { preconditions.insert(name.clone(), self.rows.get(name).map_or(0, |row| row.version)); }
        Envelope { schema_version: 2, command_id: "generated-command".into(), expected_head: None,
            preconditions, command_type: kind.into(), payload: value }
    }
}
fn h(byte: u8) -> String { format!("{byte:02x}").repeat(32) }
fn money(n: i64) -> Money { Money::new(n).unwrap() }
fn total(n: i128) -> Total { Total::try_from(n.to_string()).unwrap() }
fn reference(byte: u8, size: u64) -> remote::ObjectRef { remote::ObjectRef { sha256: h(byte), size_bytes: size } }
fn manifest() -> Vec<u8> {
    canonical_record_bytes(&json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
        "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":format!("sha256:{}",h(2)),"size":1},
        "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":format!("sha256:{}",h(3)),"size":1}]})).unwrap()
}
fn binding() -> Binding {
    let image = format!("sha256:{:x}", Sha256::digest(manifest()));
    Binding { enrollment_id: h(4), sender_config_sha256: h(5), cost_policy_sha256: h(6), declaration: Declaration {
        schema_version: 1, profile: PROFILE.into(), owner_id: "release-owner".into(),
        implementation_directive: reference(7, 128), target: Target {
            account_id: ACCOUNT.into(), region: REGION.into(), repository: REPOSITORY.into(), platform: "linux/amd64".into(),
            local_image_id: image.clone(), manifest_digest: image, config_digest: format!("sha256:{}",h(2)),
            destination_tag: "generated-account-image".into() },
        image_qualification_sha256: h(8), sender_source_sha256: h(9), permission_sha256: h(10),
        token_enrollment_sha256: h(11), token_principal_sha256: h(12), token_expiry_unix_seconds: 100 } }
}
#[test]
fn oci_archive_declaration_preserves_the_index_platform_and_config_identities() {
    let v1 = binding();
    let mut archived = v1.clone();
    archived.declaration.schema_version = 2;
    archived.declaration.profile = OCI_PROFILE.into();
    archived.declaration.target.local_image_id = format!("sha256:{}", h(8));
    archived.declaration.target.destination_tag = format!("sha256-{}", &archived.declaration.target.manifest_digest[7..]);
    validate_binding(&archived).unwrap();
    assert!(validate_target(&archived.declaration.target).is_err());
    assert_ne!(specification_sha256(&v1).unwrap(), specification_sha256(&archived).unwrap());
    verify_declared_manifest(&manifest(), &archived.declaration).unwrap();
    let mut changed = archived.clone();
    changed.declaration.target.local_image_id = changed.declaration.target.config_digest.clone();
    assert!(validate_binding(&changed).is_err());
    changed = archived.clone();
    changed.declaration.target.destination_tag = "latest".into();
    assert!(validate_binding(&changed).is_err());

    let mut selected = instrument(archived.clone());
    assert!(validate_instrument(&selected).is_err());
    selected.schema_version = 2;
    selected.profile = OCI_PROFILE.into();
    let encode = |version| canonical_record_bytes(&json!(Request {
        schema_version: version, declaration: archived.declaration.clone()
    })).unwrap();
    validate_request(&selected, &encode(2)).unwrap();
    assert!(validate_request(&selected, &encode(1)).is_err());
    let bytes = canonical_record_bytes(&json!(selected)).unwrap();
    assert_eq!(decode_instrument(&bytes).unwrap().unwrap(), selected);
}

fn instrument(b: Binding) -> Instrument {
    Instrument { schema_version: 1, profile: PROFILE.into(), purpose: b,
        timeout_seconds: 30, maximum_request_bytes: 4096, maximum_response_bytes: 4096 }
}

fn original_oci_binding() -> Binding {
    let mut bound = binding();
    let declaration = &mut bound.declaration;
    declaration.schema_version = 2;
    declaration.profile = OCI_PROFILE.into();
    declaration.owner_id = "olmo-publication-8839d8a32975".into();
    declaration.implementation_directive = remote::ObjectRef {
        sha256:"d80b92c49b58a878414da8fd4ac9e81cb11f969c3b7f197e36e6f195c9b35958".into(), size_bytes:733
    };
    declaration.sender_source_sha256 = crate::admin_registry_policy::LEGACY_SENDER.into();
    declaration.image_qualification_sha256 = "82412723694d96fc159b0a7baa43b4bb5d674625c7c8daff925d2f82d0b2c3e8".into();
    declaration.target.local_image_id = "sha256:ff4877d382d3ddeffdca862ae5770ad52285aae753ec2ab00e4bae5e7120e3d5".into();
    declaration.target.config_digest = "sha256:4e11787a4789f0af56c4689fc9773b8780b5dbec1207af561621155d796ee1f7".into();
    declaration.target.manifest_digest = format!("sha256:{}",crate::olmo::WORKER_IMAGE);
    declaration.target.destination_tag = format!("sha256-{}",crate::olmo::WORKER_IMAGE);
    bound
}

#[test]
fn explicit_publication_policy_selection_binds_policy_target_enrollment_and_limits() {
    use crate::admin_registry_policy as policy;
    let mut enrollment = collected_fixture().enrollment;
    let mut bound = original_oci_binding();
    let declaration = &bound.declaration;
    enrollment.producer_profile = SOURCE.into();
    let doc = &mut enrollment.document;
    doc.budget_id = "legacy".into();
    doc.maximum_reservation_nano_usd = money(2_000_000_000);
    doc.aggregate_reservation_nano_usd = doc.maximum_reservation_nano_usd;
    doc.image_read_allowance = None;
    doc.selection = paid::Selection::AdminRegistry { declaration_sha256:paid::digest(declaration).unwrap() };
    let op: crate::operating_policy::Document = serde_json::from_value(json!({
        "profile":"generated","schema_version":1,"policy_id":"generated","generation":doc.generation,
        "activation_sha256":doc.activation_id,"release_sha256":h(7),"host_enrollment_sha256":h(8),
        "budget_id":doc.budget_id,"authority_reference_sha256":h(9),"capabilities":["generated-tiny"],
        "maximum_investigators":1,"maximum_cpu_jobs":1,"maximum_gpu_jobs":0
    })).unwrap();
    enrollment.enrollment_id = paid::digest(doc).unwrap();
    let select = policy::Selection { schema_version:1, profile:policy::PROFILE.into(),
        policy_id:op.policy_id.clone(),policy_sha256:paid::digest(&op).unwrap(),policy_current_version:8,
        activation_id:doc.activation_id.clone(),activation_current_version:doc.activation_current_version,
        enrollment_id:enrollment.enrollment_id.clone(),directive_sha256:declaration.implementation_directive.sha256.clone() };
    bound.enrollment_id = enrollment.enrollment_id.clone();
    let i = Instrument { schema_version:2,profile:OCI_PROFILE.into(),purpose:bound,
        timeout_seconds:30,maximum_request_bytes:4096,maximum_response_bytes:4096 };
    select.check_documents(&op,8,&enrollment,&i).unwrap();
    let semantic = semantic_sha256(&specification_sha256(&i.purpose).unwrap()).unwrap();
    let base = format!("oci-{semantic}");
    let execution = format!("{base}-execution"); let attempt = format!("{base}-attempt"); let sender = format!("{base}-sender");
    policy::Selection::check_actors(&semantic,&execution,&attempt,Some(&sender)).unwrap();
    assert!(policy::Selection::check_actors(&semantic,"other",&attempt,None).is_err());
    assert!(policy::Selection::check_actors(&semantic,&execution,"other",None).is_err());
    assert!(policy::Selection::check_actors(&semantic,&execution,&attempt,Some("other")).is_err());
    assert!(select.check_documents(&op,9,&enrollment,&i).is_err());
    for field in ["policy_sha256","activation_id","enrollment_id","directive_sha256","profile"] {
        let mut raw = to_value(&select).unwrap(); raw[field] = json!(h(1));
        let other: policy::Selection = serde_json::from_value(raw).unwrap();
        assert!(other.check_documents(&op,8,&enrollment,&i).is_err(),"{field}");
    }
    for (path,value) in [("/document/aggregate_reservation_nano_usd", json!(2_000_000_001u64)),
                          ("/document/maximum_request_bytes",json!(262_145)),
                          ("/document/maximum_timeout_seconds",json!(3601)),("/producer_profile",json!(FIXTURE_SOURCE))] {
        let mut raw = to_value(&enrollment).unwrap(); *raw.pointer_mut(path).unwrap() = value;
        let other = serde_json::from_value(raw).unwrap();
        assert!(select.check_documents(&op,8,&other,&i).is_err(),"{path}");
    }
    for path in ["/purpose/declaration/owner_id", "/purpose/declaration/target/repository", "/purpose/declaration/target/config_digest",
                 "/purpose/declaration/target/manifest_digest","/purpose/declaration/image_qualification_sha256",
                 "/purpose/declaration/implementation_directive/sha256","/purpose/declaration/profile"] {
        let mut raw = to_value(&i).unwrap(); *raw.pointer_mut(path).unwrap() = json!(h(1));
        let other = serde_json::from_value(raw).unwrap();
        assert!(select.check_documents(&op,8,&enrollment,&other).is_err(),"{path}");
    }
}

#[test]
fn historical_admitted_effect_bytes_exclude_selection_and_explicit_null_is_invalid() {
    let fixture = collected_fixture();
    let original = &fixture.memory.rows["operational_execution:publication"].data["admitted"];
    assert!(original.get("policy_selection").is_none());
    let admitted: a::AdmittedEffect = serde_json::from_value(original.clone()).unwrap();
    assert_eq!(canonical_record_bytes(original).unwrap(), canonical_record_bytes(&to_value(&admitted).unwrap()).unwrap());
    let mut malformed = original.clone();
    malformed["policy_selection"] = Value::Null;
    assert!(serde_json::from_value::<a::AdmittedEffect>(malformed).is_err());
    let mut command = fixture.memory.command("admin_registry.scope_admit",json!({
        "scope_id":"generated","scope_sha256":h(1)
    }),&[]);
    validate(&command).unwrap();
    command.payload["policy_selection"] = Value::Null;
    assert!(validate(&command).is_err());
}
fn execution(b: Binding, consumed: bool) -> ex::ExecutionData {
    let mut ledger = accounting::new_first_execution("publication".into(), "attempt".into(), money(10)).unwrap();
    if consumed {
        ledger = accounting::project_current_claim(&ledger, "attempt").unwrap();
        ledger = accounting::project_current_start_consumed(&ledger, "attempt").unwrap();
    }
    ex::ExecutionData { execution_id: "publication".into(), investigation_id: None, scope_id: "admin-scope".into(),
        scope_sha256: h(13), plan_sha256: b.declaration.implementation_directive.sha256.clone(), budget_id: "alpha".into(),
        specification_sha256: specification_sha256(&b).unwrap(), instrument_sha256: paid::digest(&instrument(b.clone())).unwrap(),
        request_sha256: paid::digest(&Request { schema_version: 1, declaration: b.declaration.clone() }).unwrap(),
        resource_class: ex::ResourceClass::Cpu, reservation_nano_usd: money(10), first_attempt_id: "attempt".into(),
        current_attempt_id: "attempt".into(), first_collection_id: None, hard_conflict: false, replication_of: None,
        grant_bindings: vec![], ledger, source_model: None, provisioning: None, admin_registry: Some(b) }
}

#[test]
fn closed_publication_scope_refuses_other_accounts_regions_repositories_platforms_and_digest_shapes() {
    let b = binding(); validate_binding(&b).unwrap();
    let mut targets = vec![];
    let mut t = b.declaration.target.clone(); t.account_id = "999999999999".into(); targets.push(t);
    let mut t = b.declaration.target.clone(); t.region = "us-east-1".into(); targets.push(t);
    let mut t = b.declaration.target.clone(); t.repository = "other-repository".into(); targets.push(t);
    let mut t = b.declaration.target.clone(); t.platform = "linux/arm64".into(); targets.push(t);
    let mut t = b.declaration.target.clone(); t.local_image_id = t.config_digest.clone(); targets.push(t);
    let mut t = b.declaration.target.clone(); t.config_digest = t.manifest_digest.clone(); targets.push(t);
    let mut t = b.declaration.target.clone(); t.manifest_digest = "sha256:bad".into(); t.local_image_id = t.manifest_digest.clone(); targets.push(t);
    for tag in ["", "-escape", ".escape", "repo:tag", "user@host", "two tags", "../../escape"] {
        let mut t = b.declaration.target.clone(); t.destination_tag = tag.into(); targets.push(t);
    }
    for target in targets { assert!(validate_target(&target).is_err()); }
}

#[test]
fn legacy_target_rejects_the_selected_qwen_source_index_and_child_manifest() {
    // The versioned successor needs to carry both observed identities. This
    // assertion protects the historical V1 meaning while that path is built.
    let mut target = binding().declaration.target;
    target.local_image_id = "sha256:d2c8cf99d1be27b37bc5855d06ea15529517144f92984fac52e7c95d96bdd5e5".into();
    target.manifest_digest = "sha256:eba0539fbfee8f65608a516964d9851f1b8808f8ced6f2a42f19f7dd3b4f4d93".into();
    target.config_digest = "sha256:cae2933526865118a3632815000b4283a0213470b6e87fd67e83942588cb6681".into();
    assert!(validate_target(&target).is_err());
    target.local_image_id = target.manifest_digest.clone();
    assert!(validate_target(&target).is_ok());
}

#[test]
fn directive_source_permission_token_and_cost_references_are_required_without_secret_fields() {
    let b = binding(); let mut alternatives = vec![];
    let mut q = b.clone(); q.declaration.implementation_directive.size_bytes = 0; alternatives.push(q);
    let mut q = b.clone(); q.declaration.implementation_directive.sha256 = "bad".into(); alternatives.push(q);
    let mut q = b.clone(); q.declaration.sender_source_sha256 = "bad".into(); alternatives.push(q);
    let mut q = b.clone(); q.declaration.permission_sha256.clear(); alternatives.push(q);
    let mut q = b.clone(); q.declaration.token_enrollment_sha256 = "A".repeat(64); alternatives.push(q);
    let mut q = b.clone(); q.declaration.token_principal_sha256 = "bad".into(); alternatives.push(q);
    let mut q = b.clone(); q.declaration.token_expiry_unix_seconds = 0; alternatives.push(q);
    let mut q = b.clone(); q.sender_config_sha256 = "bad".into(); alternatives.push(q);
    let mut q = b.clone(); q.cost_policy_sha256 = "bad".into(); alternatives.push(q);
    for q in alternatives { assert!(validate_binding(&q).is_err()); }
    let i = instrument(b.clone());
    let request = Request { schema_version: 1, declaration: b.declaration };
    let raw = canonical_record_bytes(&to_value(&request).unwrap()).unwrap(); validate_request(&i, &raw).unwrap();
    for (where_, field) in [("request", "qualified"), ("request", "shell"), ("declaration", "token_secret"), ("target", "callback")] {
        let mut v = to_value(&request).unwrap();
        let map = match where_ { "request" => v.as_object_mut().unwrap(),
            "declaration" => v["declaration"].as_object_mut().unwrap(), _ => v["declaration"]["target"].as_object_mut().unwrap() };
        map.insert(field.into(), json!("generated private canary"));
        assert!(validate_request(&i, &canonical_record_bytes(&v).unwrap()).is_err());
    }
    let mut changed = request; changed.declaration.permission_sha256 = h(20);
    assert!(validate_request(&i, &canonical_record_bytes(&to_value(changed).unwrap()).unwrap()).is_err());
    let mut spaced = raw.clone(); spaced.push(b' '); assert!(validate_request(&i, &spaced).is_err());
}

#[test]
fn credential_source_enrollment_owner_and_directive_rotation_cannot_renew_stable_effect_identity() {
    let first = binding(); let spec = specification_sha256(&first).unwrap(); let semantic = semantic_sha256(&spec).unwrap();
    let mut renewed = first.clone();
    renewed.enrollment_id = h(21); renewed.sender_config_sha256 = h(22); renewed.cost_policy_sha256 = h(23);
    renewed.declaration.owner_id = "new-owner".into(); renewed.declaration.implementation_directive = reference(24, 256);
    renewed.declaration.image_qualification_sha256 = h(25); renewed.declaration.sender_source_sha256 = h(26);
    renewed.declaration.permission_sha256 = h(27); renewed.declaration.token_enrollment_sha256 = h(28);
    renewed.declaration.token_principal_sha256 = h(29); renewed.declaration.token_expiry_unix_seconds = 200;
    assert_eq!(specification_sha256(&renewed).unwrap(), spec);
    assert_eq!(semantic_sha256(&specification_sha256(&renewed).unwrap()).unwrap(), semantic);
    assert_ne!(paid::digest(&renewed).unwrap(), paid::digest(&first).unwrap());
    let mut changed = first.clone(); changed.declaration.target.destination_tag = "different-target".into();
    assert_ne!(specification_sha256(&changed).unwrap(), spec);
    let mut changed = first; changed.declaration.target.manifest_digest = format!("sha256:{}",h(30));
    changed.declaration.target.local_image_id = changed.declaration.target.manifest_digest.clone();
    assert_ne!(specification_sha256(&changed).unwrap(), spec);
    assert_ne!(ex::semantic_sha256("research", &spec).unwrap(), semantic);
}

#[test]
fn generic_execution_route_does_not_select_an_administrative_context_from_payload_or_evidence() {
    let m = Memory::default();
    for kind in ["admin_registry.scope_admit", "admin_registry.observe", "admin_registry.read_admit"] {
        let c = Envelope { schema_version: 2, command_id: "attempted-generic-route".into(), expected_head: None,
            preconditions: BTreeMap::new(), command_type: kind.into(), payload: json!({"qualified":true,"mode":"administrative_bootstrap"}) };
        assert!(matches!(ex::decide(&c, &m, &ex::Evidence::StateOnly), Err(LabError::Invalid(_))));
    }
    assert!(m.reads.borrow().is_empty());
}

#[test]
fn production_context_validates_generation_and_producer_domain_without_physical_authority() {
    for generation in ["", "bad generation", "../generation"] {
        assert!(AdministrativeCoreContext::production(generation.into()).is_err());
    }
    let context=AdministrativeCoreContext::production("generation".into()).unwrap();
    assert_eq!(context.generation,"generation");assert!(!context.fixture);
    check_context(&context,"generation",SOURCE).unwrap();
    assert!(check_context(&context,"different-generation",SOURCE).is_err());
    assert!(check_context(&context,"generation",FIXTURE_SOURCE).is_err());
    // This object is only reducer input. It contains no Store/source/send
    // proof and does not make another command family administrative.
    let m=Memory::default();
    let c=m.command("execution.scope_admit",json!({"qualified":true}),&[]);
    assert_eq!(classify(&c,&m,None).unwrap(),None);
    assert!(matches!(ex::decide_administrative(&c,&m,&ex::Evidence::StateOnly,&context),Err(LabError::Invalid(v)) if v.contains("outside")));
    assert!(m.reads.borrow().is_empty());
}

#[test]
fn typed_entry_refuses_scientific_provider_and_modal_work_even_with_context() {
    let m=Memory::default();let context=AdministrativeCoreContext::test_fixture("generation".into()).unwrap();
    for kind in ["execution.scope_admit","provider.collect","remote_sandbox.bootstrap_consume","authority.release","execution.cost_observe"] {
        let c=m.command(kind,json!({}),&[]);
        assert_eq!(classify(&c,&m,Some(&ex::Evidence::StateOnly)).unwrap(),None);
        assert!(matches!(ex::capture_administrative(&c,&m,&context),Err(LabError::Invalid(v)) if v.contains("outside")));
        assert!(matches!(ex::decide_administrative(&c,&m,&ex::Evidence::StateOnly,&context),Err(LabError::Invalid(v)) if v.contains("outside")));
    }
    let mut modal=collected_fixture().enrollment;
    modal.document.selection=paid::Selection::Provisioning{operation:paid::Operation::AppCreate,declaration_sha256:h(71)};
    modal.document.workspace_id=Some("selected-workspace".into());modal.document.account_reference="selected-modal-account".into();
    modal.document.image_read_allowance=None;modal.producer_profile=paid::FIXTURE_SOURCE.into();
    paid::validate_document(&modal.document).unwrap();modal.enrollment_id=paid::digest(&modal.document).unwrap();
    let c=m.command("reserved_paid.enroll",json!({"enrollment_sha256":modal.enrollment_id}),&[]);
    let proof=paid::Evidence::Enroll{data:modal};let evidence=ex::Evidence::ReservedPaid{evidence:proof.clone()};
    assert_eq!(classify(&c,&m,Some(&evidence)).unwrap(),None);
    assert!(matches!(ex::decide_administrative(&c,&m,&evidence,&context),Err(LabError::Invalid(v)) if v.contains("outside")));
    assert!(matches!(paid::decide_administrative(&c,&m,Some(&proof),&context),Err(LabError::Invalid(v)) if v.contains("outside")));
    assert!(m.reads.borrow().is_empty());
}

#[test]
fn administrative_classifier_uses_point_read_scope_ownership_not_caller_flags() {
    let mut f=collected_fixture();let missing=key("admin_registry_scope","not-administrative");f.memory.allow(missing.clone());
    let false_claim=f.memory.command("execution.submit",json!({"scope_id":"not-administrative","administrative":true,"qualified":true}),&[]);
    f.memory.reads.borrow_mut().clear();
    assert_eq!(classify(&false_claim,&f.memory,None).unwrap(),None);
    assert_eq!(*f.memory.reads.borrow(),vec![missing]);
    let actual=f.memory.command("execution.submit",json!({"scope_id":"admin-scope","administrative":false}),&[]);
    f.memory.reads.borrow_mut().clear();
    assert_eq!(classify(&actual,&f.memory,None).unwrap(),Some(AdministrativeFamily::Submit));
    assert_eq!(*f.memory.reads.borrow(),vec![key("admin_registry_scope","admin-scope")]);
    let new_enrollment=f.memory.command("reserved_paid.enroll",json!({"enrollment_sha256":f.enrollment.enrollment_id}),&[]);
    assert_eq!(classify(&new_enrollment,&f.memory,None).unwrap(),None);
    let evidence=ex::Evidence::ReservedPaid{evidence:paid::Evidence::Enroll{data:f.enrollment}};
    assert_eq!(classify(&new_enrollment,&f.memory,Some(&evidence)).unwrap(),Some(AdministrativeFamily::Enroll));
}

#[test]
fn indexed_repository_slot_has_one_owner_and_never_scans_unrelated_history() {
    let e = execution(binding(), false); let sk = slot_key().unwrap();
    let mut m = Memory::default(); m.allow(sk.clone()); m.allow(key("resource_capacity", "cpu"));
    let c = m.command("attempt.claim", json!({"attempt_id":"attempt","worker_id":"worker"}), &[sk.clone()]);
    m.apply(claim_slot(&c, &m, &e, "attempt").unwrap());
    let c = m.command("attempt.consume_start", json!({"attempt_id":"attempt","worker_id":"worker"}), &[sk.clone()]);
    check_slot(&c, &m, &e).unwrap();
    let mut other = execution(binding(), false); other.execution_id = "other".into(); other.current_attempt_id = "other-attempt".into();
    assert!(claim_slot(&c, &m, &other, "other-attempt").is_err());
    assert!(check_slot(&c, &m, &other).is_err());
    assert!(m.reads.borrow().iter().all(|name| name == &sk || name == "resource_capacity:cpu"));
    assert_eq!(slot(&m).unwrap().1.active.unwrap().execution_id, "publication");
}

// Existing generated fixture metadata only. Reuse its existing accounting
// summaries; do not manufacture a budget, scientific scope/model or new
// attempt to satisfy the prospective submit's capture path.
fn capture_handoff(m:&mut Memory){
    use crate::handoff as ho;
    let budget:ex::BudgetData=parse_stored(&m.rows["budget:alpha"].data).unwrap();
    let document=ho::HandoffDocument{schema_version:1,profile:ho::PROFILE.into(),source_authority_sha256:h(80),
        source_original_sha256:h(81),source_export_sha256:h(82),source_audit_sha256:h(83),source_logical_sha256:h(84),
        source_schema_sha256:h(85),source_codec:"generated_admin_capture_only_v1".into(),source_head:h(86),source_sequence:1,
        verifier_sha256:h(87),target_generation:"generation".into(),target_store_identity_sha256:h(88),target_release_sha256:h(89),
        budget_id:"alpha".into(),reconciliation_owner:"owner".into(),authority_receipt_sha256:None,fence_receipt_sha256:None};
    let id=paid::digest(&document).unwrap();
    let pointer=ho::CurrentData{handoff_id:id.clone(),source_authority_sha256:document.source_authority_sha256.clone(),
        budget_id:"alpha".into(),target_generation:"generation".into()};
    m.put("authority_handoff_current","active",&pointer);
    m.put("authority_source",&document.source_authority_sha256,&pointer);
    m.put("authority_handoff",&id,ho::HandoffData{handoff_id:id.clone(),document,authority:budget.authority,
        opening_totals:budget.totals,imported_execution_ids:vec![],restrictions_id:id.clone(),private_objects:vec![]});
}
#[test]
fn first_admin_submission_captures_from_existing_scope_without_new_attempt_lookup(){
    let mut f=collected_fixture();capture_handoff(&mut f.memory);
    let (_,s)=scope(&f.memory,"admin-scope").unwrap().unwrap();let entry=s.document.entry;
    let new_attempt=key("attempt","new-attempt");let new_execution=key("execution","new-publication");
    f.memory.allow(new_attempt.clone());f.memory.allow(new_execution.clone());
    assert!(!f.memory.rows.contains_key(&new_attempt));
    let c=f.memory.command("execution.submit",json!({"execution_id":"new-publication","attempt_id":"new-attempt",
        "scope_id":"admin-scope","specification_sha256":entry.specification_sha256,
        "instrument_sha256":entry.instrument_sha256,"request_sha256":entry.request_sha256,
        "resource_class":"cpu","reservation_nano_usd":10,"replication_of":null}),&[]);
    f.memory.reads.borrow_mut().clear();
    let captured=ex::capture_administrative(&c,&f.memory,&f.cap).unwrap();
    assert!(matches!(captured,ex::Inputs::Objects{grant_bindings,source_model:None,resource_class:ex::ResourceClass::Cpu,..}
        if grant_bindings.is_empty()));
    assert!(!f.memory.reads.borrow().contains(&new_attempt));
    assert!(!f.memory.reads.borrow().contains(&new_execution));
    assert!(!f.memory.rows.contains_key(&new_attempt));
    assert!(!f.memory.rows.contains_key("execution_scope:admin-scope"));
}
#[test]
fn missing_attempt_claim_and_wrong_existing_owner_still_refuse_capture(){
    let mut m=Memory::default();m.allow(key("attempt","missing"));
    let c=m.command("attempt.claim",json!({"attempt_id":"missing","worker_id":"worker"}),&[]);
    let cap=AdministrativeCoreContext::test_fixture("generation".into()).unwrap();
    assert!(matches!(ex::capture_administrative(&c,&m,&cap),Err(LabError::NotFound(_))));
    let mut f=collected_fixture();capture_handoff(&mut f.memory);
    f.memory.rows.get_mut("admin_registry_owner:release-owner").unwrap().data["generation"]=json!("another-generation");
    let c=f.memory.command("attempt.consume_start",json!({"attempt_id":"attempt","worker_id":"worker"}),&[]);
    assert!(matches!(ex::capture_administrative(&c,&f.memory,&f.cap),Err(LabError::Conflict(message))
        if message=="administrative generation/producer context differs"));
}
#[test]
fn admin_submit_is_not_sandbox_allocation_and_selectors_require_no_scientific_scope(){
    let f=collected_fixture();let (_,e)=ex::execution(&f.memory,"publication").unwrap();
    let c=f.memory.command("execution.submit",json!({"scope_id":"admin-scope"}),&[]);
    let proposed=Entity{key:key("execution",&e.execution_id),kind:"execution".into(),version:1,data:to_value(&e).unwrap()};
    f.memory.reads.borrow_mut().clear();
    assert!(crate::sandbox::charge_new_execution(&c,&f.memory,&[proposed]).unwrap().is_empty());
    assert!(f.memory.reads.borrow().is_empty());
    let c=f.memory.command("attempt.claim",json!({"attempt_id":"attempt","worker_id":"worker"}),&[]);
    assert!(crate::sandbox::selected(&c,&f.memory).unwrap().is_none());
    assert!(crate::existing_host::selected(&c,&f.memory).unwrap().is_none());
    assert!(!f.memory.reads.borrow().iter().any(|k|k.starts_with("execution_scope:")));
    let mut mixed=c;mixed.preconditions.insert("existing_host_policy_current:mixed".into(),0);
    assert!(matches!(crate::existing_host::selected(&mixed,&f.memory),Err(LabError::Conflict(message))
        if message=="administrative registry cannot select existing-host policy"));
}

#[test]
fn legacy_scientific_execution_bytes_roundtrip_and_admin_ownership_cannot_enter_science() {
    let mut e = execution(binding(), false);
    assert!(e.scientific_owner().is_err());
    e.investigation_id = Some("research".into()); assert!(e.scientific_owner().is_err());
    assert!(validate_execution(&e).is_err());
    e.admin_registry = None; assert_eq!(e.scientific_owner().unwrap(), "research");
    let value = to_value(&e).unwrap(); assert_eq!(value["investigation_id"], json!("research"));
    assert!(value.get("admin_registry").is_none() && value.get("provisioning").is_none());
    // The old-shaped record lists only original mandatory fields. In particular
    // optional Some ownership must remain a JSON string, with no new null/key.
    let old: BTreeMap<&str, Value> = BTreeMap::from([
        ("execution_id", json!("publication")), ("investigation_id", json!("research")),
        ("scope_id", json!("admin-scope")), ("scope_sha256", json!(h(13))),
        ("plan_sha256", json!(h(7))), ("budget_id", json!("alpha")),
        ("specification_sha256", json!(e.specification_sha256)), ("instrument_sha256", json!(e.instrument_sha256)),
        ("request_sha256", json!(e.request_sha256)), ("resource_class", json!("cpu")),
        ("reservation_nano_usd", json!(money(10))), ("first_attempt_id", json!("attempt")),
        ("current_attempt_id", json!("attempt")), ("first_collection_id", Value::Null),
        ("hard_conflict", json!(false)), ("replication_of", Value::Null),
        ("grant_bindings", json!([])), ("ledger", to_value(&e.ledger).unwrap()),
    ]);
    let raw = canonical_record_bytes(&to_value(old).unwrap()).unwrap();
    assert_eq!(canonical_record_bytes(&value).unwrap(), raw);
    let parsed: ex::ExecutionData = serde_json::from_value(decode_record_json(&raw).unwrap()).unwrap();
    assert_eq!(canonical_record_bytes(&to_value(parsed).unwrap()).unwrap(), raw);
    e.investigation_id = None; assert!(e.scientific_owner().is_err());
    let e = execution(binding(), false); let value = to_value(&e).unwrap();
    assert!(value.get("investigation_id").is_none() && value.get("admin_registry").is_some());
    assert_eq!(ex::ResourceClass::Cpu.capacity(), 2);
}

#[test]
fn consumed_remote_outcomes_keep_unknown_cost_and_full_original_monetary_hold() {
    let e = execution(binding(), true);
    let before = accounting::execution_contribution(&e.ledger).unwrap();
    for status in [accounting::Status::Uncertain, accounting::Status::Completed, accounting::Status::Failed, accounting::Status::Refused] {
        let ledger = accounting::project_remote_collection(&e.ledger, "attempt", status, false).unwrap();
        let after = accounting::execution_contribution(&ledger).unwrap();
        assert_eq!(after.reserved_nano_usd, before.reserved_nano_usd);
        assert_eq!(after.spent_nano_usd.get(), 0);
        assert_eq!(ledger.attempts()[0].known_cost(), None); assert!(!ledger.attempts()[0].settled());
        assert!(accounting::project_current_start_consumed(&ledger, "attempt").is_err());
    }
}

#[test]
fn legacy_scientific_start_and_semantic_some_ownership_keep_exact_canonical_bytes() {
    let start_old = json!({"execution_id":"publication","attempt_id":"attempt","worker_id":"worker",
        "investigation_id":"research","budget_id":"alpha","scope_id":"scope",
        "specification_sha256":h(1),"instrument_sha256":h(2),"request_sha256":h(3),
        "resource_class":"cpu","reservation_nano_usd":money(10)});
    let start_raw = canonical_record_bytes(&start_old).unwrap();
    let mut start: ex::StartBinding = serde_json::from_value(decode_record_json(&start_raw).unwrap()).unwrap();
    assert_eq!(start.investigation_id.as_deref(), Some("research"));
    assert_eq!(canonical_record_bytes(&to_value(&start).unwrap()).unwrap(), start_raw);
    start.investigation_id = None;
    assert!(to_value(&start).unwrap().get("investigation_id").is_none());

    let semantic_old = json!({"semantic_sha256":h(4),"investigation_id":"research",
        "specification_sha256":h(5),"execution_id":"publication"});
    let semantic_raw = canonical_record_bytes(&semantic_old).unwrap();
    let mut semantic: ex::SemanticData = serde_json::from_value(decode_record_json(&semantic_raw).unwrap()).unwrap();
    assert_eq!(semantic.investigation_id.as_deref(), Some("research"));
    assert_eq!(canonical_record_bytes(&to_value(&semantic).unwrap()).unwrap(), semantic_raw);
    semantic.investigation_id = None;
    assert!(to_value(&semantic).unwrap().get("investigation_id").is_none());
}

struct CollectedFixture { memory: Memory, enrollment: paid::EnrollmentData,
    cap: AdministrativeCoreContext, observation: Observation, manifest: Vec<u8> }
fn collected_fixture() -> CollectedFixture {
    collected_fixture_with_bounds(4096, 4096)
}
fn collected_fixture_with_bounds(response_bound: u64, read_bound: u64) -> CollectedFixture {
    collected_fixture_selected(response_bound, read_bound, false)
}

fn collected_fixture_selected(response_bound: u64, read_bound: u64, original_oci: bool) -> CollectedFixture {
    collected_fixture_variant(response_bound, read_bound, original_oci, false)
}
fn collected_fixture_variant(response_bound: u64, read_bound: u64, original_oci: bool, corrected: bool) -> CollectedFixture {
    use crate::admin_registry_policy as policy;
    let corrected_run=policy::corrected_id(policy::ORIGINAL_TARGET_SEMANTIC).unwrap();
    let corrected_attempt=format!("oci-{corrected_run}-attempt");
    let corrected_worker=format!("oci-{corrected_run}-sender");
    let worker=if corrected {corrected_worker.as_str()} else {"worker"};
    let mut b = if original_oci { original_oci_binding() } else { binding() };
    if corrected {
        b.declaration.sender_source_sha256=policy::CORRECTED_SENDER.into();
        b.declaration.owner_id=policy::CORRECTED_OWNER.into();
        b.declaration.implementation_directive=remote::ObjectRef{sha256:policy::CORRECTED_DIRECTIVE.into(),size_bytes:1083};
    }
    let (budget, amount, released, execution_id, attempt, observation_id) = if corrected {
        ("legacy", 2_000_000_000, 10_000_000_000, format!("oci-{corrected_run}-execution"),
            corrected_attempt.as_str(), CORRECTED_UNKNOWN)
    } else if original_oci {
        ("legacy", 2_000_000_000, 10_000_000_000, format!("oci-{}-execution",policy::ORIGINAL_TARGET_SEMANTIC),
            policy::ORIGINAL_ATTEMPT, policy::ORIGINAL_OBSERVATION)
    } else {
        ("alpha", 10, 500, "publication".into(), "attempt", "unknown")
    };
    let holds = total(i128::from(amount)+if corrected {2_000_000_000} else {20});
    let document = paid::EnrollmentDocument { schema_version: 1, profile: paid::PROFILE.into(), generation: "generation".into(),
        handoff_id: h(40), activation_id: h(41), activation_current_version: 1, budget_id: budget.into(),
        released_authority_nano_usd: money(released), retained_spent_floor_nano_usd: total(5), retained_hold_floor_nano_usd: holds,
        exposure_mapping_sha256: h(42), source_inventory_sha256: h(43), account_reference: ACCOUNT.into(), workspace_id: None,
        sender_config_sha256: b.sender_config_sha256.clone(), cost_policy_sha256: b.cost_policy_sha256.clone(),
        selection: paid::Selection::AdminRegistry { declaration_sha256: paid::digest(&b.declaration).unwrap() },
        maximum_reservation_nano_usd: money(amount), aggregate_reservation_nano_usd: money(if original_oci { amount } else { 20 }), maximum_timeout_seconds: 30,
        maximum_request_bytes: 4096, maximum_response_bytes: Some(response_bound), fable_window:None, kimi_window: None,image_read_allowance: Some(paid::ImageReadAllowance {
            maximum_reads: 1, aggregate_response_bytes: read_bound, maximum_response_bytes: read_bound, maximum_timeout_seconds: 30 }),
        valid_from_unix_seconds: 1, valid_until_unix_seconds: 2 };
    let enrollment = paid::EnrollmentData { enrollment_id: paid::digest(&document).unwrap(), document,
        producer_profile: FIXTURE_SOURCE.into(), origin: reference(44, 64), legacy_finality_established: false };
    b.enrollment_id = enrollment.enrollment_id.clone();
    let mut e = execution(b.clone(), true); let mut i = instrument(b.clone());
    if original_oci {
        i.schema_version=2; i.profile=OCI_PROFILE.into();
        e.execution_id=execution_id.clone(); e.first_attempt_id=attempt.into(); e.current_attempt_id=attempt.into();
        e.budget_id=budget.into(); e.reservation_nano_usd=money(amount);
        let ledger=accounting::new_first_execution(execution_id.clone(),attempt.into(),money(amount)).unwrap();
        e.ledger=accounting::project_current_start_consumed(&accounting::project_current_claim(&ledger,attempt).unwrap(),attempt).unwrap();
    }
    i.maximum_response_bytes = response_bound;
    e.instrument_sha256 = paid::digest(&i).unwrap();
    let request = Request { schema_version: i.schema_version, declaration: b.declaration.clone() };
    e.request_sha256 = paid::digest(&request).unwrap();
    let request_bytes = canonical_record_bytes(&to_value(request).unwrap()).unwrap().len() as u64;
    let effect = a::EffectBinding { specification_sha256: e.specification_sha256.clone(), instrument_sha256: e.instrument_sha256.clone(),
        request_sha256: e.request_sha256.clone(), resource_class: ex::ResourceClass::Cpu, reservation_nano_usd: money(amount),
        effect: a::Effect::AdminRegistry { instrument: i, request_bytes } };
    let scope = AdministrativeScopeDocument { schema_version: b.declaration.schema_version, profile: b.declaration.profile.clone(), owner_id: b.declaration.owner_id.clone(),
        implementation_directive: b.declaration.implementation_directive.clone(), budget_id: budget.into(), enrollment_id: b.enrollment_id.clone(),
        entry: ex::ScopeEntry { specification_sha256: e.specification_sha256.clone(), instrument_sha256: e.instrument_sha256.clone(),
            request_sha256: e.request_sha256.clone(), resource_class: ex::ResourceClass::Cpu, maximum_reservation_nano_usd: money(amount),
            grant_ids: vec![], source_model_id: None, remote_tiny_transport: None } };
    e.scope_sha256 = paid::digest(&scope).unwrap();
    let mut memory = Memory::default();
    memory.put("execution", &execution_id, &e);
    memory.put("attempt", attempt, ex::AttemptData { attempt_id: attempt.into(), execution_id: execution_id.clone(),
        status: ex::AttemptStatus::StartConsumed, worker_id: Some(worker.into()), consumption_command_id: Some("consume".into()),
        collection_id: None, recovery_reason: None });
    memory.put("budget", budget, ex::BudgetData { budget_id: budget.into(), approval_sha256: h(45),
        authority: Authority::new(money(released*2), money(released)).unwrap(),
        // The remaining20 hold and5 debit stand for unrelated inherited
        // obligations. A collection must replace only our original10 portion.
        totals: IndexedBudget { nominal_reservation_nano_usd: holds, reserved_nano_usd: holds, spent_nano_usd: total(5) }, opening: None });
    memory.put("resource_capacity", "cpu", ex::CapacityData { resource_class: ex::ResourceClass::Cpu, active_attempt_ids: vec![attempt.into()] });
    memory.put("worker", worker, ex::WorkerData { worker_id: worker.into(), active_attempt_id: Some(attempt.into()) });
    memory.put("reserved_paid_enrollment", &enrollment.enrollment_id, &enrollment);
    memory.put("admin_registry_owner", &b.declaration.owner_id, OwnerData { owner_id: b.declaration.owner_id.clone(), generation: "generation".into(),
        implementation_directive: b.declaration.implementation_directive.clone(), producer_profile: FIXTURE_SOURCE.into(), origin: reference(46, 64) });
    memory.put("admin_registry_scope", "admin-scope", ScopeData { scope_id: "admin-scope".into(), scope_sha256: e.scope_sha256.clone(), document: scope });
    memory.put("operational_execution", &execution_id, a::OperationalExecution { execution_id: execution_id.clone(), admitted: a::AdmittedEffect {
        policy_selection: None,
        effect, activation: a::ActiveBinding { handoff_id: h(40), activation_id: h(41), current_version: 1, capability_id: "generated-admin-capability".into(),
            target_enrollment_sha256: enrollment.enrollment_id.clone(), source_fence_fingerprint_sha256: h(47) } } });
    memory.put("admin_registry_active", &slot_id().unwrap(), SlotData { slot_id: slot_id().unwrap(), active: Some(SlotOwner {
        execution_id: e.execution_id.clone(), attempt_id: e.current_attempt_id.clone(), specification_sha256: e.specification_sha256.clone() }) });
    memory.put("lab", "control", json!({"paused":true}));
    memory.allow(handoff::CURRENT_KEY.into());
    memory.allow(original_observation_key(attempt).unwrap());
    for id in [observation_id, "published", "failed", "refused", "bad"] { memory.allow(key("admin_registry_observation", id)); }
    memory.allow(key("admin_registry_read_usage", "publication"));
    for id in ["read", "second-read"] { memory.allow(key("admin_registry_read", id)); }
    for byte in [48, 49] { memory.allow(key("private_archive", &h(byte))); }
    let observation = Observation { observation_id: observation_id.into(), execution_id: e.execution_id, attempt_id: attempt.into(),
        worker_id: worker.into(), consumption_command_id: "consume".into(), request_sha256: e.request_sha256,
        enrollment_id: enrollment.enrollment_id.clone(), receipt: reference(48, 512), outcome: Outcome::Unknown, read_id: None };
    CollectedFixture { memory, enrollment, cap: AdministrativeCoreContext::test_fixture("generation".into()).unwrap(), observation, manifest: manifest() }
}
fn collect_command(f: &CollectedFixture, o: &Observation) -> Envelope {
    f.memory.command("admin_registry.observe", json!({"attempt_id":o.attempt_id,"observation_id":o.observation_id}),
        &[key("admin_registry_observation", &o.observation_id), slot_key().unwrap(), original_observation_key(&o.attempt_id).unwrap()])
}
fn fixture_read(f: &CollectedFixture, original: &Observation) -> ReadData {
    let allowance = f.enrollment.document.image_read_allowance.as_ref().unwrap();
    ReadData { read_id: "read".into(), execution_id: "publication".into(), attempt_id: "attempt".into(), worker_id: "worker".into(),
        consumption_command_id: "consume".into(), request_sha256: original.request_sha256.clone(), enrollment_id: f.enrollment.enrollment_id.clone(),
        original_observation_id: original.observation_id.clone(), original_receipt: original.receipt.clone(),
        maximum_response_bytes: allowance.maximum_response_bytes, timeout_seconds: allowance.maximum_timeout_seconds, observation_id: None }
}
fn read_command(f: &CollectedFixture, x: &ReadData) -> Envelope {
    f.memory.command("admin_registry.read_admit", json!({"attempt_id":x.attempt_id,"read_id":x.read_id,"original_observation_id":x.original_observation_id}),
        &[key("admin_registry_read", &x.read_id), key("admin_registry_read_usage", &x.execution_id),
          slot_key().unwrap(), original_observation_key(&x.attempt_id).unwrap()])
}
fn admit_fixture_read(f: &mut CollectedFixture) -> ReadData {
    let c = collect_command(f, &f.observation);
    let original = decide(&c, &f.memory, Some(&Evidence::Observe { observation: f.observation.clone(), readback_manifest: None }), &f.cap).unwrap();
    f.memory.apply(original.writes);
    let x = fixture_read(f, &f.observation);
    let c = read_command(f, &x);
    let admitted = decide(&c, &f.memory, Some(&Evidence::Read { data: x.clone() }), &f.cap).unwrap();
    f.memory.apply(admitted.writes);
    x
}

#[test]
fn initial_original_receipt_and_real_manifest_obey_exact_enrollment_response_bound() {
    let f = collected_fixture_with_bounds(512, 512);
    let mut o = f.observation.clone(); o.receipt.size_bytes = 513;
    let c = collect_command(&f, &o); let before = f.memory.rows.clone();
    assert!(matches!(decide(&c, &f.memory, Some(&Evidence::Observe { observation: o.clone(), readback_manifest: None }), &f.cap), Err(LabError::Conflict(_))));
    assert_eq!(f.memory.rows, before);
    o.receipt.size_bytes = 512;
    decide(&collect_command(&f, &o), &f.memory, Some(&Evidence::Observe { observation: o, readback_manifest: None }), &f.cap).unwrap();

    let size = manifest().len() as u64;
    assert!(size > 1 && size < 4096);
    for (bound, accepted) in [(size - 1, false), (size, true)] {
        let f = collected_fixture_with_bounds(bound, bound);
        let mut o = f.observation.clone(); o.observation_id = "published".into(); o.outcome = Outcome::Published; o.receipt.size_bytes = 1;
        let before = f.memory.rows.clone();
        let result = decide(&collect_command(&f, &o), &f.memory,
            Some(&Evidence::Observe { observation: o, readback_manifest: Some(f.manifest.clone()) }), &f.cap);
        if accepted { assert_eq!(result.unwrap().outcome["publication_readback_verified"], json!(true)); }
        else { assert!(matches!(result, Err(LabError::Conflict(_)))); }
        assert_eq!(f.memory.rows, before); // Reducer proposals alone never mutate the reader.
    }
}

#[test]
fn followup_receipt_and_manifest_obey_selected_read_bound_below_larger_enrollment() {
    let raw_size = manifest().len() as u64; let bound = raw_size - 1;
    for raw_manifest in [false, true] {
        let mut f = collected_fixture_with_bounds(4096, bound); let x = admit_fixture_read(&mut f);
        assert_eq!(x.maximum_response_bytes, bound);
        let mut o = f.observation.clone(); o.observation_id = "published".into(); o.read_id = Some(x.read_id.clone());
        // This is a new read receipt, not the original512-byte private object.
        o.receipt.sha256 = h(49);
        let raw = if raw_manifest { o.outcome = Outcome::Published; o.receipt.size_bytes = 1; Some(f.manifest.clone()) }
            else { o.receipt.size_bytes = bound + 1; None };
        assert!(o.receipt.size_bytes < 4096 && raw.as_ref().is_none_or(|v| v.len() < 4096));
        let before = f.memory.rows.clone();
        assert!(matches!(decide(&collect_command(&f, &o), &f.memory,
            Some(&Evidence::Observe { observation: o, readback_manifest: raw }), &f.cap),
            Err(LabError::Conflict(message)) if message == "administrative read correlation or selected response bound differs"));
        assert_eq!(f.memory.rows, before);
        let usage: ReadUsage = parse_stored(&f.memory.rows["admin_registry_read_usage:publication"].data).unwrap();
        assert_eq!(usage.reads, 1); assert_eq!(usage.response_bytes, bound);
        assert!(slot(&f.memory).unwrap().1.active.is_some());
        assert_eq!(ex::budget(&f.memory, "alpha").unwrap().1.totals.reserved_nano_usd.get(), 30);
    }
    // Exact boundaries also pass; the receipt and raw manifest are independently bounded.
    for published in [false, true] {
        let mut f = collected_fixture_with_bounds(4096, raw_size); let x = admit_fixture_read(&mut f);
        let mut o = f.observation.clone(); o.observation_id = "published".into(); o.read_id = Some(x.read_id);
        o.receipt = reference(49, raw_size);
        let raw = if published { o.outcome = Outcome::Published; Some(f.manifest.clone()) } else { None };
        let t = decide(&collect_command(&f, &o), &f.memory, Some(&Evidence::Observe { observation: o, readback_manifest: raw }), &f.cap).unwrap();
        assert_eq!(t.outcome["publication_readback_verified"], json!(published));
    }
}

#[test]
fn one_indexed_bare_original_per_attempt_and_only_that_original_can_admit_a_read() {
    let mut f = collected_fixture(); let index = original_observation_key("attempt").unwrap();
    let mut missing_cas = collect_command(&f, &f.observation); missing_cas.preconditions.remove(&index);
    assert!(matches!(decide(&missing_cas, &f.memory, Some(&Evidence::Observe { observation: f.observation.clone(), readback_manifest: None }), &f.cap), Err(LabError::Invalid(_))));
    assert!(!f.memory.rows.contains_key(&index));
    let c = collect_command(&f, &f.observation);
    f.memory.apply(decide(&c, &f.memory, Some(&Evidence::Observe { observation: f.observation.clone(), readback_manifest: None }), &f.cap).unwrap().writes);
    let indexed: Observation = parse_stored(&f.memory.rows[&index].data).unwrap();
    assert_eq!(indexed, f.observation); assert_eq!(f.memory.rows[&index].version, 1);
    let mut second = f.observation.clone(); second.observation_id = "bad".into(); second.receipt = reference(49, 512);
    let retained = f.memory.rows.clone();
    assert!(matches!(decide(&collect_command(&f, &second), &f.memory,
        Some(&Evidence::Observe { observation: second.clone(), readback_manifest: None }), &f.cap), Err(LabError::Conflict(_))));
    assert_eq!(f.memory.rows, retained);

    // A separately stored ordinary observation is not the indexed consumed original.
    f.memory.put("admin_registry_observation", "bad", &second);
    let forged = fixture_read(&f, &second); let command = read_command(&f, &forged);
    let retained = f.memory.rows.clone();
    assert!(matches!(decide(&command, &f.memory, Some(&Evidence::Read { data: forged }), &f.cap), Err(LabError::Conflict(_))));
    assert_eq!(f.memory.rows, retained);
    assert!(!f.memory.rows.contains_key("admin_registry_read:read"));
    assert!(!f.memory.rows.contains_key("admin_registry_read_usage:publication"));

    let x = fixture_read(&f, &f.observation); let mut command = read_command(&f, &x); command.preconditions.remove(&index);
    assert!(matches!(decide(&command, &f.memory, Some(&Evidence::Read { data: x.clone() }), &f.cap), Err(LabError::Invalid(_))));
    // Even a changed full Observation under the same attempt key cannot replace the original.
    let mut changed = f.observation.clone(); changed.receipt = reference(49, 512);
    f.memory.put("admin_registry_original_observation", "attempt", changed);
    assert!(matches!(decide(&read_command(&f, &x), &f.memory, Some(&Evidence::Read { data: x }), &f.cap), Err(LabError::Conflict(_))));
    assert!(!f.memory.rows.contains_key("admin_registry_read:read"));
    assert!(!f.memory.rows.contains_key("admin_registry_read_usage:publication"));
}

#[test]
fn actual_unknown_collection_retains_repository_slot_original_hold_and_consumed_attempt_while_paused_expired() {
    let mut f = collected_fixture();
    let window = exposure::AdmissionWindow::ReservedPaidOperation { enrollment_id: f.enrollment.enrollment_id.clone(),
        valid_from_unix_seconds: 1, valid_until_unix_seconds: 2 };
    assert!(exposure::check_time(&window, 3).is_err());
    assert!(open(&f.memory).is_err()); // The same paused state refuses new work.
    let before = ex::budget(&f.memory, "alpha").unwrap().1;
    let c = collect_command(&f, &f.observation);
    let transition = decide(&c, &f.memory, Some(&Evidence::Observe { observation: f.observation.clone(), readback_manifest: None }), &f.cap).unwrap();
    assert_eq!(transition.outcome["holds_released"], json!(false));
    f.memory.apply(transition.writes);
    assert_eq!(ex::budget(&f.memory, "alpha").unwrap().1, before);
    assert_eq!(slot(&f.memory).unwrap().1.active.unwrap().execution_id, "publication");
    let (_, e) = ex::execution(&f.memory, "publication").unwrap();
    assert_eq!(e.ledger.attempts()[0].known_cost(), None);
    assert_eq!(ex::attempt(&f.memory, "attempt").unwrap().1.status, ex::AttemptStatus::StartConsumed);
    let retained = f.memory.rows.clone();
    assert!(decide(&c, &f.memory, Some(&Evidence::Observe { observation: f.observation.clone(), readback_manifest: None }), &f.cap).is_err());
    assert_eq!(f.memory.rows, retained); // Replay belongs to Store receipt lookup, never a fresh effect.
}

#[test]
fn terminal_followup_preserves_first_observation_and_charge_obligation() {
    let mut f = collected_fixture();
    let read = admit_fixture_read(&mut f);
    let original_key = original_observation_key("attempt").unwrap();
    let first_observation = f.memory.rows[&original_key].clone();
    let original_budget = ex::budget(&f.memory, "alpha").unwrap().1;

    // The store must independently qualify the followup before handing it to this reducer.
    let mut stopped = f.observation.clone();
    stopped.observation_id = "failed".into();
    stopped.outcome = Outcome::Failed;
    stopped.receipt = reference(49, 512);
    stopped.read_id = Some(read.read_id.clone());
    let command = collect_command(&f, &stopped);
    let evidence = Evidence::Observe { observation: stopped.clone(), readback_manifest: None };
    let transition = decide(&command, &f.memory, Some(&evidence), &f.cap).unwrap();
    for field in ["publication_readback_verified", "cost_known", "holds_released", "settled", "retry_authorized"] {
        assert_eq!(transition.outcome[field], false);
    }
    f.memory.apply(transition.writes);
    assert_eq!(f.memory.rows[&original_key], first_observation);
    let read_record = &f.memory.rows[&key("admin_registry_read", &read.read_id)];
    assert_eq!(read_record.data["observation_id"], stopped.observation_id);
    assert!(slot(&f.memory).unwrap().1.active.is_none());
    let attempt = ex::attempt(&f.memory, "attempt").unwrap().1;
    assert_eq!(attempt.status, ex::AttemptStatus::Failed);
    assert_eq!(attempt.collection_id.as_deref(), Some("failed"));
    assert_eq!(ex::budget(&f.memory, "alpha").unwrap().1, original_budget);
    assert!(decide(&command, &f.memory, Some(&evidence), &f.cap).is_err());
}

#[test]
fn single_corrected_publication_binds_stopped_original_and_preserves_its_charge() {
    use crate::admin_registry_policy as policy;
    let mut f=collected_fixture_selected(4096,4096,true);
    let old=f.observation.clone();
    let old_key=original_observation_key(&old.attempt_id).unwrap();
    let terminal=key("admin_registry_observation",policy::RETIRED_OBSERVATION);
    let retirement=retirement_key(policy::ORIGINAL_ATTEMPT).unwrap();
    f.memory.allow(terminal.clone());
    f.memory.allow(retirement.clone());
    let c=collect_command(&f,&old);
    let committed=decide(&c,&f.memory,Some(&Evidence::Observe{observation:old.clone(),readback_manifest:None}),&f.cap).unwrap();
    f.memory.apply(committed.writes);
    let original_row=f.memory.rows[&old_key].clone();
    let (_,before)=ex::budget(&f.memory,"legacy").unwrap();
    let (_,prior)=ex::execution(&f.memory,&old.execution_id).unwrap();
    let target=semantic_sha256(&prior.specification_sha256).unwrap();
    assert_eq!(target,policy::ORIGINAL_TARGET_SEMANTIC);
    f.memory.put("execution_spec",&target,ex::SemanticData{semantic_sha256:target.clone(),investigation_id:None,
        specification_sha256:prior.specification_sha256.clone(),execution_id:prior.execution_id.clone()});
    let mut fresh=prior.admin_registry.clone().unwrap();
    fresh.declaration.sender_source_sha256="e09fcd557d7c73d54240187f911c671a162d575bae46e49b6568647719c9bdff".into();
    fresh.declaration.owner_id=policy::CORRECTED_OWNER.into();
    fresh.declaration.implementation_directive=remote::ObjectRef{sha256:policy::CORRECTED_DIRECTIVE.into(),size_bytes:1083};
    let mut en=f.enrollment.clone();
    en.document.selection=paid::Selection::AdminRegistry{declaration_sha256:paid::digest(&fresh.declaration).unwrap()};
    en.enrollment_id=paid::digest(&en.document).unwrap();fresh.enrollment_id=en.enrollment_id.clone();
    f.memory.put("reserved_paid_enrollment",&en.enrollment_id,&en);
    let selected=Instrument{schema_version:2,profile:OCI_PROFILE.into(),purpose:fresh,timeout_seconds:30,
        maximum_request_bytes:4096,maximum_response_bytes:4096};
    assert!(check_retired_original(&f.memory,&selected).is_err());
    let args=json!({"attempt_id":old.attempt_id,"original_observation_id":old.observation_id});
    let cmd=f.memory.command("admin_registry.retire_partial",args,&[retirement.clone(),terminal.clone()]);
    let evidence=Evidence::RetirePartial{original_observation_id:old.observation_id.clone(),receipt:reference(49,512)};
    assert!(decide(&cmd,&f.memory,None,&f.cap).is_err());
    let mut wrong=cmd.clone();wrong.payload["attempt_id"]=json!("other");
    assert!(decide(&wrong,&f.memory,Some(&evidence),&f.cap).is_err());
    let mut missing_cas=cmd.clone();missing_cas.preconditions.remove(&retirement);
    assert!(decide(&missing_cas,&f.memory,Some(&evidence),&f.cap).is_err());
    let stopped=decide(&cmd,&f.memory,Some(&evidence),&f.cap).unwrap();
    assert_eq!(stopped.outcome["sender_retired"],true);
    for field in ["cost_known","holds_released","settled","retry_authorized"] {assert_eq!(stopped.outcome[field],false);}
    f.memory.apply(stopped.writes);
    assert_eq!(f.memory.rows[&old_key],original_row);
    assert_eq!(ex::budget(&f.memory,"legacy").unwrap().1,before);
    let (_,after)=ex::execution(&f.memory,&old.execution_id).unwrap();
    assert_eq!(after.admin_registry,prior.admin_registry);
    assert_eq!(after.ledger.status(),accounting::Status::Failed);
    assert_eq!(after.ledger.attempts()[0].known_cost(),None);
    assert!(!after.ledger.attempts()[0].settled());
    assert!(slot(&f.memory).unwrap().1.active.is_none());
    assert!(decide(&cmd,&f.memory,Some(&evidence),&f.cap).is_err());
    check_retired_original(&f.memory,&selected).unwrap();
    assert!(check_retired_original(&f.memory,&Instrument{purpose:prior.admin_registry.unwrap(),..selected.clone()}).is_err());
    let run=policy::corrected_id(&target).unwrap();
    assert_ne!(target,run);
    assert!(policy::corrected_id(&run).is_err());
    assert!(policy::Selection::check_actors(&run,&old.execution_id,&old.attempt_id,None).is_err());
    let mut wrong_target=selected.clone();wrong_target.purpose.declaration.target.repository="other".into();
    assert!(check_retired_original(&f.memory,&wrong_target).is_err());
}

#[test]
fn published_requires_exact_real_manifest_and_cannot_erase_unknown_cost_or_inherited_floors() {
    let mut f = collected_fixture(); let before = ex::budget(&f.memory, "alpha").unwrap().1;
    let mut o = f.observation.clone(); o.observation_id = "published".into(); o.outcome = Outcome::Published;
    let c = collect_command(&f, &o);
    let unchanged = f.memory.rows.clone();
    assert!(decide(&c, &f.memory, Some(&Evidence::Observe { observation: o.clone(), readback_manifest: None }), &f.cap).is_err());
    assert!(decide(&c, &f.memory, Some(&Evidence::Observe { observation: o.clone(), readback_manifest: Some(b"wrong manifest".to_vec()) }), &f.cap).is_err());
    assert_eq!(f.memory.rows, unchanged);
    let transition = decide(&c, &f.memory, Some(&Evidence::Observe { observation: o, readback_manifest: Some(f.manifest.clone()) }), &f.cap).unwrap();
    assert_eq!(transition.outcome["publication_readback_verified"], json!(true));
    for field in ["cost_known", "holds_released", "settled", "dispatch_authorized", "scientific_authority", "retry_authorized"] {
        assert_eq!(transition.outcome[field], json!(false));
    }
    f.memory.apply(transition.writes);
    assert!(slot(&f.memory).unwrap().1.active.is_none());
    assert_eq!(ex::budget(&f.memory, "alpha").unwrap().1, before);
    let (_, e) = ex::execution(&f.memory, "publication").unwrap();
    assert_eq!(e.ledger.attempts()[0].known_cost(), None); assert!(!e.ledger.attempts()[0].settled());
    assert_eq!(ex::attempt(&f.memory, "attempt").unwrap().1.status, ex::AttemptStatus::Completed);
}

#[test]
fn exact_original_read_tail_is_debited_once_before_read_and_unknown_does_not_refund_it() {
    let mut f = collected_fixture(); let c = collect_command(&f, &f.observation);
    f.memory.apply(decide(&c, &f.memory, Some(&Evidence::Observe { observation: f.observation.clone(), readback_manifest: None }), &f.cap).unwrap().writes);
    let x = ReadData { read_id: "read".into(), execution_id: "publication".into(), attempt_id: "attempt".into(), worker_id: "worker".into(),
        consumption_command_id: "consume".into(), request_sha256: f.observation.request_sha256.clone(), enrollment_id: f.enrollment.enrollment_id.clone(),
        original_observation_id: "unknown".into(), original_receipt: f.observation.receipt.clone(), maximum_response_bytes: 4096, timeout_seconds: 30, observation_id: None };
    let command = f.memory.command("admin_registry.read_admit", json!({"attempt_id":"attempt","read_id":"read","original_observation_id":"unknown"}),
        &[key("admin_registry_read", "read"), key("admin_registry_read_usage", "publication"), slot_key().unwrap()]);
    let mut wrong = x.clone(); wrong.original_receipt.sha256 = h(60);
    assert!(decide(&command, &f.memory, Some(&Evidence::Read { data: wrong }), &f.cap).is_err());
    let transition = decide(&command, &f.memory, Some(&Evidence::Read { data: x.clone() }), &f.cap).unwrap();
    assert_eq!(transition.outcome["push_permit_minted"], json!(false)); f.memory.apply(transition.writes);
    let usage: ReadUsage = parse_stored(&f.memory.rows["admin_registry_read_usage:publication"].data).unwrap();
    assert_eq!(usage.reads, 1); assert_eq!(usage.response_bytes, 4096);
    let retry = f.memory.command("admin_registry.read_admit", command.payload.clone(), &[]);
    assert!(decide(&retry, &f.memory, Some(&Evidence::Read { data: x.clone() }), &f.cap).is_err());
    let mut second = x; second.read_id = "second-read".into();
    let c = f.memory.command("admin_registry.read_admit", json!({"attempt_id":"attempt","read_id":"second-read","original_observation_id":"unknown"}),
        &[key("admin_registry_read", "second-read"), key("admin_registry_read_usage", "publication"), slot_key().unwrap()]);
    assert!(decide(&c, &f.memory, Some(&Evidence::Read { data: second }), &f.cap).is_err());
    assert_eq!(ex::budget(&f.memory, "alpha").unwrap().1.totals.reserved_nano_usd.get(), 30);
    assert!(slot(&f.memory).unwrap().1.active.is_some());
}

#[test]
fn readback_manifest_single_config_and_layer_shape_are_checked_beyond_the_hash_join() {
    let b = binding(); verify_readback_manifest(&manifest(), &b.declaration.target).unwrap();
    let mut wrong = b.declaration.target.clone(); wrong.config_digest = format!("sha256:{}", h(61));
    assert!(verify_readback_manifest(&manifest(), &wrong).is_err());
    for (field, value) in [("mediaType", json!("application/vnd.oci.image.index.v1+json")), ("layers", json!([])),
        ("config", json!({"digest":format!("sha256:{}",h(2)),"size":0}))] {
        let mut v = decode_record_json(&manifest()).unwrap(); v[field] = value;
        let raw = canonical_record_bytes(&v).unwrap(); let mut target = b.declaration.target.clone();
        target.manifest_digest = format!("sha256:{:x}", Sha256::digest(&raw)); target.local_image_id = target.manifest_digest.clone();
        assert!(verify_readback_manifest(&raw, &target).is_err());
    }
}

#[test]
fn staged_gate_exemption_cannot_be_selected_by_missing_context_or_forged_owner(){
 let mut f=collected_fixture();capture_handoff(&mut f.memory);
 let c=f.memory.command("attempt.consume_start",json!({"attempt_id":"attempt","worker_id":"worker"}),&[]);
 assert_eq!(classify(&c,&f.memory,None).unwrap(),Some(AdministrativeFamily::ConsumeStart));
 assert!(matches!(ex::decide(&c,&f.memory,&ex::Evidence::StateOnly),Err(LabError::Invalid(v)) if v.contains("administrative core context")));
 f.memory.rows.get_mut("admin_registry_owner:release-owner").unwrap().data["generation"]=json!("forged-generation");
 assert!(matches!(ex::decide_administrative(&c,&f.memory,&ex::Evidence::StateOnly,&f.cap),Err(LabError::Conflict(v)) if v.contains("generation/producer")));
}


#[test]
fn corrected_unknown_reconciles_one_original_read_preserving_hold_and_import_lineage() {
    let mut f = collected_fixture_variant(4 << 20, 4 << 20, true, true);
    let first=f.observation.clone();
    let (read_id,published_id)=reconciliation_ids(&first.attempt_id).unwrap();
    let usage=key("admin_registry_read_usage",&first.execution_id);
    let link=key("admin_registry_read",&read_id);
    let published=key("admin_registry_observation",&published_id);
    for k in [&usage,&link,&published] { f.memory.allow(k.clone()); }
    let c=collect_command(&f,&first);
    let unknown=decide(&c,&f.memory,Some(&Evidence::Observe{observation:first.clone(),readback_manifest:None}),&f.cap).unwrap();
    f.memory.apply(unknown.writes);
    let original_row=f.memory.rows[&original_observation_key(&first.attempt_id).unwrap()].clone();
    let budget=ex::budget(&f.memory,"legacy").unwrap().1;
    assert_eq!(budget.totals.reserved_nano_usd.get(),4_000_000_000);
    let c=f.memory.command("admin_registry.reconcile_publication",json!({"attempt_id":first.attempt_id,"original_observation_id":first.observation_id}),&[usage.clone(),link.clone(),published.clone()]);
    let manifest=br#"{"config":{"digest":"sha256:4e11787a4789f0af56c4689fc9773b8780b5dbec1207af561621155d796ee1f7","mediaType":"application/vnd.oci.image.config.v1+json","size":9816},"layers":[{"digest":"sha256:7fd1ebe418b5079d4aa36f416af9b143d127bc75b0155d71cb5fd559b5e04d39","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":28249323},{"digest":"sha256:6e0ba8ba048777f5354b5a7cb497ae5261116fac8246160c06fc045c8300c582","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":3342298},{"digest":"sha256:86a9e13e035d8e44ae37bfebc52c7fc68898fde19b4b26dd0585f2231fcfaf2c","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":15966608},{"digest":"sha256:f9d2fb07d6f062d06ddc7aa58191cc5359c728f54af6cebe69a37d2c89e72a0d","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":249},{"digest":"sha256:468066e9778efb0fc4742c2ac219e743592b5349f1bd4725ee2aa960bf1cbd4f","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":4198975973},{"digest":"sha256:89c63682e47de0a72ca5b52a0cda05fece984e6a58dbd772ecaf81a1aff62602","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":1174},{"digest":"sha256:947c9ff83c3f6dff413d26aeb8715eed0aa3f9442ee2e29bcc12991cf0200069","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":552177},{"digest":"sha256:088ef4e5769ef0ae6c416c32bab4a6ac2b066bed75b7057e9b1aafb36904b4cc","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":7473},{"digest":"sha256:093aeef665140bd54633d5827f34ddb0fe3d582561ee914bbebd88038bb93a4e","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":2414}],"mediaType":"application/vnd.oci.image.manifest.v1+json","schemaVersion":2}"#.to_vec();
    let good=Evidence::ReconcilePublication{original_observation_id:CORRECTED_UNKNOWN.into(),receipt:reference(49,512),readback_manifest:manifest.clone()};
    assert!(decide(&c,&f.memory,None,&f.cap).is_err());
    for prior in ["not-the-original", crate::admin_registry_policy::ORIGINAL_OBSERVATION] {
        let mut wrong=c.clone();wrong.payload["original_observation_id"]=prior.into();
        assert!(decide(&wrong,&f.memory,Some(&good),&f.cap).is_err());
    }
    let bad=Evidence::ReconcilePublication{original_observation_id:CORRECTED_UNKNOWN.into(),receipt:reference(49,512),readback_manifest:b"unverified manifest".to_vec()};
    assert!(decide(&c,&f.memory,Some(&bad),&f.cap).is_err());
    let mut missing=c.clone();missing.preconditions.remove(&usage);
    assert!(decide(&missing,&f.memory,Some(&good),&f.cap).is_err());
    let commit=decide(&c,&f.memory,Some(&good),&f.cap).unwrap();
    assert_eq!(commit.outcome["publication_readback_verified"],true);
    assert_eq!(commit.outcome["original_observation_id"],first.observation_id);
    for k in ["dispatch_authorized","retry_authorized","cost_known","holds_released","settled","scientific_authority"] {assert_eq!(commit.outcome[k],false);}
    f.memory.apply(commit.writes);
    let result=observation(&f.memory,&published_id).unwrap();
    assert_eq!(result.read_id.as_deref(),Some(read_id.as_str()));
    assert_eq!(f.memory.rows[&usage].data["reads"],1);
    assert_eq!(f.memory.rows[&usage].data["response_bytes"],4 << 20);
    assert_eq!(f.memory.rows[&original_observation_key(&first.attempt_id).unwrap()],original_row);
    assert_eq!(observation(&f.memory,CORRECTED_UNKNOWN).unwrap(),first);
    assert_eq!(ex::budget(&f.memory,"legacy").unwrap().1,budget);
    assert!(slot(&f.memory).unwrap().1.active.is_none());
    check_publication_lineage(&f.memory,&first.attempt_id,&result).unwrap();
    assert!(decide(&c,&f.memory,Some(&good),&f.cap).is_err());
    f.memory.rows.get_mut(&link).unwrap().data["original_receipt"]["sha256"]="0".repeat(64).into();
    assert!(check_publication_lineage(&f.memory,&first.attempt_id,&result).is_err());
}
