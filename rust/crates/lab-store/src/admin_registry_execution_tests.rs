//! Generated physical fixtures over real disposable canonical Store commits.
//! Opening/activation/exposure functions are copied from the previously
//! qualified reserved_paid_store_tests fixture, unchanged mechanically. No real
//! source, eligibility producer, sender, account or external effect is qualified.
use super::*;
use crate::{activation, execution, exposure, handoff, scientific, SqlReader};
use lab_core::{activation as a, exposure as x, handoff as h};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::{MetadataExt, PermissionsExt}, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};

fn hash(raw: &[u8]) -> String { format!("{:x}", Sha256::digest(raw)) }
fn hex(n: u8) -> String { format!("{n:02x}").repeat(32) }
fn bytes(v: &impl Serialize) -> Vec<u8> { record(v).unwrap() }
fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() }
fn directory(p: &Path) { fs::create_dir_all(p).unwrap(); fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap(); }
fn private(p: &Path, raw: &[u8]) -> activation::FilePin {
    fs::write(p, raw).unwrap(); fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    activation::FilePin { path:p.into(), sha256:hash(raw) }
}
fn artifact(store: &Store, v: &impl Serialize) -> String { store.artifacts().put(&bytes(v)).unwrap().sha256 }
fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[String]) -> Envelope {
    Envelope { schema_version:2, command_id:id.into(), expected_head:None,
        preconditions:keys.iter().map(|k|(k.clone(),store.entity(k).unwrap().map_or(0,|e|e.version))).collect(),
        command_type:kind.into(), payload }
}
fn run(store: &mut Store, c: &Envelope) -> crate::Receipt {
    match store.execution_admission(c).unwrap() {
        execution::ExecutionAdmission::Pending(s)=>store.execute_execution(s.verify().unwrap()).unwrap(),
        execution::ExecutionAdmission::Retained(r)=>r,
    }
}
fn prepared(store: &Store, c: &Envelope) -> execution::VerifiedExecutionCommand {
    match store.execution_admission(c).unwrap() { execution::ExecutionAdmission::Pending(s)=>s.verify().unwrap(), _=>panic!("fresh execution snapshot") }
}

// Same synthetic SQLite/audit/manifest contract as tests/handoff.rs, retaining
// original custody through the real callback-fixture handoff verifier.
fn opening(store: &mut Store, root: &Path) -> h::HandoffData {
    let source=root.join("synthetic-source.sqlite3");
    let db=rusqlite::Connection::open(&source).unwrap();
    db.execute_batch("CREATE TABLE fixture(label TEXT); INSERT INTO fixture VALUES('INERT paid fixture');").unwrap(); drop(db);
    let original=fs::read(&source).unwrap(); let sha=hash(&original); let logical=hex(4); let schema=hex(3); let head=hex(5);
    let legacy_attempt=json!({"attempt_id":"legacy-attempt","ordinal":1,"status":"uncertain","worker_id":"old-worker","lease_expires_at":null,"reservation_nano_usd":7,"settled":false,"known_cost_nano_usd":null,"outcome_ids":[]});
    let legacy_execution=json!({"execution_id":"legacy-execution","specification_id":"fixture-spec","resource":"cpu","status":"uncertain","original_reservation_nano_usd":7,"reservation_nano_usd":7,"settled_spend_nano_usd":null,"known_cost_nano_usd":0,"settled_known_nano_usd":0,"unsettled_nano_usd":7,"effective_hold_nano_usd":7,"needs_reconciliation":false,"accepted_result_id":null,"replication_of":null,"investigator_id":null,"attempts":[legacy_attempt]});
    let accounting=json!({"ceiling_nano_usd":100,"released_nano_usd":100,"nominal_hold_nano_usd":7,"effective_hold_nano_usd":7,"settled_debit_nano_usd":0,"available_nano_usd":93,"unreserved_liability_nano_usd":0,"spendable_authority_installed":false,"executions":[legacy_execution]});
    let audit=bytes(&json!({"schema_version":1,"profile":"legacy_authority_snapshot_audit_v1","private":true,
        "database_sha256":sha,"database_bytes":original.len(),"logical_database_sha256":logical,
        "source":{"schema_version":1,"storage_schema_sha256":schema,"codec":"explicit_inert_test_codec_v1","event_head":head,"event_count":1,"command_event_joins":0,"paused":true,"authority_present_in_snapshot":true},"tables":{},
        "accounting":accounting,
        "occupancy":{"cpu":{"active_count":1},"gpu":{"active_count":0},"investigator":{"active_count":0},"deployment_control":{"active_count":0},"unknown_resources":{}},
        "artifacts":{"count":0,"inventory_sha256":hash(b"[]"),"inventory":[],"file_presence_verified":false,"content_bytes_verified":false},
        "meta":{"count":0,"inventory_sha256":hash(b"[]"),"identities":[],"unresolved_keys":[]},"unresolved":[],
        "trust":{"database_hash_matched":true,"sqlite_integrity_verified":true,"fixed_schema_verified":true,"original_event_chain_verified":true,"source_authenticated":false,"relational_state_replayed":false,"artifact_contents_verified":false,"external_liabilities_complete":false,"fence_verified":false,"authority_activated":false,"dispatch_authorized":false},
        "limitations":["INERT Store verifier fixture"]}));
    let manifest=bytes(&json!({"schema_version":1,"profile":"legacy_snapshot_export_v1","private":true,
        "source":{"filename":"original.sqlite3","sha256":sha,"size_bytes":original.len(),"journal_header":"0101"},
        "derivative":{"filename":"logical.sqlite3","sha256":sha,"size_bytes":original.len(),"journal_mode":"delete"},
        "audit":{"filename":"audit.json","sha256":hash(&audit),"size_bytes":audit.len()},"intent":{"filename":"export.intent.json","sha256":hex(6),"size_bytes":1},
        "source_storage_schema_sha256":schema,"source_codec":"explicit_inert_test_codec_v1","logical_database_sha256":logical,"source_event_head":head,"source_event_count":1,"source_initial_event_id":"inert-initial-event","source_initial_event_hash":hex(7),"sqlite_version":"inert-test",
        "checks":{"original_bytes_retained":true,"source_opened_readonly_immutable":true,"logical_identity_equal":true,"event_head_equal":true,"no_sidecars_observed_in_export_tree":true},
        "trust":{"source_authenticated":false,"source_latest_state_verified":false,"external_wal_absence_verified":false,"relational_state_replayed":false,"registered_artifact_contents_verified":false,"fence_verified":false,"authority_activated":false,"dispatch_authorized":false},"limitations":["INERT Store verifier fixture"]}));
    let profile=handoff::VerifierProfile { verifier_sha256:hex(8), target_release_sha256:hex(9) };
    let document=h::HandoffDocument { schema_version:1,profile:h::PROFILE.into(),
        source_authority_sha256:handoff::source_identity("inert-initial-event",&hex(7),&schema).unwrap(), source_original_sha256:sha.clone(),source_export_sha256:sha,source_audit_sha256:hash(&audit),source_logical_sha256:logical,source_schema_sha256:schema,
        source_codec:"explicit_inert_test_codec_v1".into(),source_head:head,source_sequence:1,verifier_sha256:profile.verifier_sha256.clone(),target_generation:"generation".into(),target_store_identity_sha256:handoff::target_identity("generation").unwrap(),target_release_sha256:profile.target_release_sha256.clone(),budget_id:"alpha".into(),reconciliation_owner:"retained-owner".into(),authority_receipt_sha256:None,fence_receipt_sha256:None };
    let raw=bytes(&document); let id=hash(&raw); store.stage_handoff(&raw,&original).unwrap();
    let mut c=command(store,"opening","authority.handoff_install",json!({"handoff_sha256":id}),&[
        h::CURRENT_KEY.into(),format!("authority_handoff:{id}"),format!("authority_source:{}",document.source_authority_sha256),"budget:alpha".into(),"lab:control".into()]);
    c.expected_head=Some(h::target_genesis("generation").unwrap());
    let handoff::HandoffAdmission::Pending(s)=store.handoff_admission(&c).unwrap() else {panic!("opening")};
    let verified=s.verify(&profile,|actual,selected| { assert_eq!(actual,original);assert_eq!(selected,&document);
        Ok(handoff::ArchiveCheck { exported:original.clone(),audit:audit.clone(),manifest:manifest.clone() }) }).unwrap();
    store.execute_handoff(verified).unwrap(); h::current(&SqlReader(&store.connection)).unwrap().unwrap().1
}

fn operational(store: &mut Store, root: &Path, handoff: &h::HandoffData) -> (activation::FixedOperationalVerifier, String) {
    let root=root.join("operational");directory(&root);let capture=root.join("capture");directory(&capture);directory(&capture.join("artifacts"));let work=root.join("work");directory(&work);
    let sender=private(&root.join("sender.json"),&bytes(&json!({"schema_version":1,"work_root":work,"release":{"release_sha256":hex(10)}})));
    let meta=fs::metadata(&work).unwrap();let target=activation::TargetEnrollment { capability_id:"fixture-tiny".into(),adapter_config:sender.clone(),work_root:activation::DirectoryIdentity {path:work.clone(),device:meta.dev(),inode:meta.ino()} };
    let mut records=handoff.imported_execution_ids.iter().map(|id|store.entity(&format!("imported_obligation:{id}")).unwrap().unwrap()).collect::<Vec<_>>();records.sort_by(|l,r|l.key.cmp(&r.key));
    let source=activation::source_records_sha256(&records).unwrap();let target_sha=activation::target_sha256(&target).unwrap();
    let enrollment=activation::Enrollment {schema_version:1,profile:"test_fixture_operational_enrollment_v1".into(),handoff_id:handoff.handoff_id.clone(),source_records_sha256:source.clone(),targets:vec![target]};
    let enrollment=private(&root.join("enrollment.json"),&bytes(&enrollment));
    let plan=private(&root.join("plan.json"),&bytes(&json!({"schema_version":1,"profile":"test_fixture_retirement_plan_v1","source_authority_sha256":handoff.document.source_authority_sha256,"target_generation":"generation","target_release_sha256":handoff.document.target_release_sha256})));
    let manifest=private(&capture.join("capture.manifest.json"),&bytes(&json!({"profile":"test_fixture_capture_v1","source_database_sha256":handoff.document.source_original_sha256,"inventory_sha256":hash(b"[]")})));
    let fence=a::FenceBinding {retirement_plan_sha256:plan.sha256.clone(),source_fence_fingerprint_sha256:hex(11),boot_id:"INERT-NOT-A-HOST-BOOT".into(),target_generation:"generation".into(),target_release_sha256:handoff.document.target_release_sha256.clone()};
    let receipt=private(&root.join("receipt.json"),&bytes(&json!({"schema_version":1,"profile":"test_fixture_retirement_v1","plan_sha256":plan.sha256,"capture_manifest_sha256":manifest.sha256,"source_database_sha256":handoff.document.source_original_sha256,"source_logical_sha256":handoff.document.source_logical_sha256,"source_event_head":handoff.document.source_head,"source_event_count":handoff.document.source_sequence,"fence":fence})));
    let terminal=private(&root.join("terminal.json"),&bytes(&json!({"schema_version":1,"profile":"test_fixture_retirement_completion_v1","retirement_receipt_sha256":receipt.sha256,"terminal":"completed","exit_code":0})));
    let access=private(&root.join("access.json"),&bytes(&fence));
    let document=a::ActivationDocument {schema_version:1,profile:a::PROFILE.into(),provenance_profile:"test_fixture_only_v1".into(),handoff_id:handoff.handoff_id.clone(),source_authority_sha256:handoff.document.source_authority_sha256.clone(),target_generation:"generation".into(),target_store_identity_sha256:handoff.document.target_store_identity_sha256.clone(),target_release_sha256:handoff.document.target_release_sha256.clone(),budget_id:"alpha".into(),retirement_plan_sha256:plan.sha256.clone(),retirement_receipt_sha256:receipt.sha256.clone(),retirement_completion_sha256:terminal.sha256.clone(),capture_manifest_sha256:manifest.sha256,custody_index_sha256:hash(b"[]"),obligation_mapping_sha256:source,enrollment_sha256:enrollment.sha256.clone(),
        verifier_sha256:hash(&bytes(&json!({"schema_version":1,"profile":"test_fixture_only_v1","target_release_sha256":handoff.document.target_release_sha256,"python":null}))),
        capabilities:vec![a::Capability::Tiny {evaluation_release_sha256: None,capability_id:"fixture-tiny".into(),adapter_release_sha256:hex(10),target_enrollment_sha256:target_sha,maximum_timeout_seconds:60,maximum_input_bytes:1048576,maximum_output_bytes:1048576,maximum_reservation_nano_usd:lab_accounting::Money::new(10).unwrap()}]};
    let id=a::document_id(&document).unwrap();let document=private(&root.join("document.json"),&bytes(&document));
    let config=private(&root.join("config.json"),&bytes(&json!({"schema_version":1,"profile":"test_fixture_only_v1","document":document,"enrollment":enrollment,"retirement_plan":plan,"retirement_receipt":receipt,"retirement_completion":terminal,"capture_root":capture,"work_root":work,"fixture_access":access})));
    let verifier=activation::FixedOperationalVerifier::load(&config.path).unwrap();
    let c=command(store,"activate","authority.handoff_activate",json!({"activation_sha256":id}),&[
        format!("authority_handoff:{}",handoff.handoff_id),format!("authority_activation_current:{}",handoff.handoff_id),format!("authority_activation:{id}"),"budget:alpha".into(),"lab:control".into()]);
    let activation::ActivationAdmission::Pending(s)=store.activation_admission(&c).unwrap() else {panic!("activation")};store.execute_activation(s.verify(&verifier).unwrap()).unwrap();
    (verifier,sender.sha256)
}

fn unsupported_exposure(store: &mut Store, root: &Path, handoff: &h::HandoffData) {
    let dummy=hex(99);let mut keys=vec![h::CURRENT_KEY.into(),format!("authority_handoff:{}",handoff.handoff_id),"budget:alpha".into(),format!("inherited_exposure_current:{}",handoff.handoff_id),format!("inherited_exposure:{dummy}")];
    keys.extend(handoff.imported_execution_ids.iter().map(|id|format!("imported_obligation:{id}")));
    let mut c=command(store,"exposure","authority.exposure_record",json!({"mapping_sha256":dummy}),&keys);
    let source=x::source_inventory(&x::capture(&c,&SqlReader(&store.connection)).unwrap()).unwrap();
    let ids=source.executions.iter().map(|e|e.execution_id.clone()).collect::<Vec<_>>();
    let members=source.executions.iter().flat_map(|e|e.attempts.iter().map(|a|json!({"execution_id":e.execution_id,"attempt_id":a.attempt_id}))).collect::<Vec<_>>();
    let raw=bytes(&json!({"schema_version":1,"profile":"inherited_exposure_mapping_v1","handoff_id":handoff.handoff_id,"source_inventory_sha256":x::digest(&source).unwrap(),"groups":[{"group_id":"portfolio","execution_ids":ids,"members":members,"fact_sha256":null}]}));let sha=hash(&raw);
    c.preconditions.remove(&format!("inherited_exposure:{dummy}"));c.preconditions.insert(format!("inherited_exposure:{sha}"),0);c.payload=json!({"mapping_sha256":sha});
    let document=private(&root.join("mapping.json"),&raw);let config=private(&root.join("exposure.json"),&bytes(&json!({"schema_version":1,"profile":x::PRODUCTION_PROFILE,"document":document,"facts":[]})));
    let verifier=exposure::FixedExposureVerifier::load(&config.path).unwrap();
    let exposure::ExposureAdmission::Pending(s)=store.exposure_admission(&c).unwrap() else {panic!("exposure")};store.execute_exposure(s.verify(&verifier).unwrap()).unwrap();
}

#[test]
fn normal_store_cannot_admit_registry_json_or_capture_an_eligibility_context(){
    let temp=tempfile::tempdir().unwrap();let store=Store::create(&temp.path().join("lab.db"),"generation").unwrap();
    let before=store.info().unwrap();
    for kind in ["reserved_paid.enroll","admin_registry.scope_admit","execution.submit","attempt.claim","attempt.consume_start"]{
        let c=Envelope{schema_version:2,command_id:"forged".into(),expected_head:None,preconditions:Default::default(),
            command_type:kind.into(),payload:json!({"qualified":true,"runtime":true})};
        assert!(store.administrative_registry_admission(&c).is_err());assert_eq!(store.info().unwrap(),before);
    }
    assert!(store.capture_registry_policy().is_err());assert!(store.capture_registry_reconciliation("missing").is_err());
    store.verify().unwrap();
}
#[test]
#[cfg(target_os = "linux")]
fn sessions_are_random_and_not_generation_head_pid_or_time_derived(){
    let a=fresh_session_nonce().unwrap();let b=fresh_session_nonce().unwrap();
    assert_eq!(a.len(),64);lab_core::validate_digest(&a).unwrap();assert_ne!(a,b);
}

#[cfg(feature="activation-test-fixtures")]
struct RegistryLab{
    temp:tempfile::TempDir,path:PathBuf,store:Option<Store>,policy:QualifiedRegistryPolicy,
    source:Reference,session:String,scope:String,instrument:String,request:String,spec:String,
}
#[cfg(feature="activation-test-fixtures")]
impl RegistryLab{
    fn new()->Self{
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();let path=root.join("lab.db");
        let mut store=Store::create(&path,"generation").unwrap();let hd=opening(&mut store,&root);
        let _=operational(&mut store,&root,&hd);unsupported_exposure(&mut store,&root,&hd);
        store.operating_mode=crate::operating_mode::OperatingMode::administrative_fixture();
        let resume=command(&store,"fixture-resume","lab.pause",json!({"paused":false}),&["lab:control".into()]);store.execute(&resume).unwrap();
        let (pointer,active)=a::require_active(&SqlReader(&store.connection)).unwrap().unwrap();
        let (_,_,exposure)=x::current(&SqlReader(&store.connection)).unwrap().unwrap();
        let (_,budget)=ex::budget(&SqlReader(&store.connection),"alpha").unwrap();
        let directive=store.artifacts.put(b"GENERATED accepted implementation directive; fixture only").unwrap();
        let manifest=format!("sha256:{}",hex(70));
        let declaration=ar::Declaration{schema_version:1,profile:ar::PROFILE.into(),owner_id:"release-owner".into(),
            implementation_directive:Reference{sha256:directive.sha256,size_bytes:directive.bytes},
            target:ar::Target{account_id:ar::ACCOUNT.into(),region:ar::REGION.into(),repository:ar::REPOSITORY.into(),
                platform:"linux/amd64".into(),local_image_id:manifest.clone(),manifest_digest:manifest,config_digest:format!("sha256:{}",hex(71)),destination_tag:format!("transfer-{}",hex(70))},
            image_qualification_sha256:hex(72),sender_source_sha256:hex(73),permission_sha256:hex(74),token_enrollment_sha256:hex(75),
            token_principal_sha256:hex(76),token_expiry_unix_seconds:now()+3600};
        let d=paid::EnrollmentDocument{schema_version:1,profile:paid::PROFILE.into(),generation:"generation".into(),handoff_id:hd.handoff_id,
            activation_id:active.activation_id,activation_current_version:pointer.version,budget_id:"alpha".into(),
            released_authority_nano_usd:budget.authority.released(),retained_spent_floor_nano_usd:budget.totals.spent_nano_usd,
            retained_hold_floor_nano_usd:budget.totals.reserved_nano_usd,exposure_mapping_sha256:exposure.mapping_sha256,
            source_inventory_sha256:x::digest(&exposure.source).unwrap(),account_reference:ar::ACCOUNT.into(),workspace_id:None,
            sender_config_sha256:hex(77),cost_policy_sha256:hex(78),selection:paid::Selection::AdminRegistry{declaration_sha256:paid::digest(&declaration).unwrap()},
            maximum_reservation_nano_usd:lab_accounting::Money::new(10).unwrap(),aggregate_reservation_nano_usd:lab_accounting::Money::new(20).unwrap(),
            maximum_timeout_seconds:30,maximum_request_bytes:4096,maximum_response_bytes:Some(4096),
            fable_window: None, kimi_window: None,
            image_read_allowance:Some(paid::ImageReadAllowance{maximum_reads:2,aggregate_response_bytes:8192,maximum_response_bytes:4096,maximum_timeout_seconds:30}),
            valid_from_unix_seconds:now()-1,valid_until_unix_seconds:now()+600};
        let source_raw=b"GENERATED Store source/session fixture, not actual host qualification";
        let source=retain(&store.private_archives,source_raw).unwrap();
        let policy=registry_policy::fixture_policy(&store.private_archives,d,declaration.clone(),source_raw,active.fence.source_fence_fingerprint_sha256);
        let id=artifact(&store,&policy.document);
        let binding=ar::Binding{enrollment_id:id,sender_config_sha256:policy.document.sender_config_sha256.clone(),
            cost_policy_sha256:policy.document.cost_policy_sha256.clone(),declaration};
        let instrument=artifact(&store,&ar::Instrument{schema_version:1,profile:ar::PROFILE.into(),purpose:binding.clone(),timeout_seconds:30,maximum_request_bytes:4096,maximum_response_bytes:4096});
        let request=artifact(&store,&ar::Request{schema_version:1,declaration:binding.declaration.clone()});
        let spec=artifact(&store,&json!({"schema_version":1,"profile":"admin_registry_stable_target_v1","target":binding.declaration.target}));
        assert_eq!(spec,ar::specification_sha256(&binding).unwrap());
        let scope=artifact(&store,&ar::AdministrativeScopeDocument{schema_version:1,profile:ar::PROFILE.into(),owner_id:binding.declaration.owner_id,
            implementation_directive:binding.declaration.implementation_directive,budget_id:"alpha".into(),enrollment_id:binding.enrollment_id,
            entry:ex::ScopeEntry{specification_sha256:spec.clone(),instrument_sha256:instrument.clone(),request_sha256:request.clone(),resource_class:ex::ResourceClass::Cpu,
                maximum_reservation_nano_usd:policy.document.maximum_reservation_nano_usd,grant_ids:vec![],source_model_id:None,remote_tiny_transport:None}});
        Self{temp,path,store:Some(store),policy,source,session:fresh_session_nonce().unwrap(),scope,instrument,request,spec}
    }
    fn store(&self)->&Store{self.store.as_ref().unwrap()}
    fn command(&self,id:&str,kind:&str,value:Value)->Envelope{
        let mut statement=self.store().connection.prepare("SELECT key,version FROM entities").unwrap();
        let mut preconditions=statement.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)? as u64))).unwrap().collect::<Result<BTreeMap<_,_>,_>>().unwrap();
        let enrollment=paid::digest(&self.policy.document).unwrap();
        for k in [format!("reserved_paid_enrollment:{enrollment}"),format!("reserved_paid_revocation:{enrollment}"),format!("reserved_paid_usage:{enrollment}"),
            "admin_registry_scope:admin-scope".into(),"admin_registry_owner:release-owner".into(),"execution_scope:admin-scope".into(),
            "reserved_paid_scope:admin-scope".into(),"operational_scope:admin-scope".into(),"execution:pub-e".into(),"attempt:pub-a".into(),
            "operational_execution:pub-e".into(),format!("execution_spec:{}",ar::semantic_sha256(&self.spec).unwrap()),ar::slot_key().unwrap(),
            "resource_capacity:cpu".into(),"worker:pub-w".into(),"admin_registry_original_observation:pub-a".into()]{preconditions.entry(k).or_insert(0);}
        Envelope{schema_version:2,command_id:id.into(),expected_head:None,preconditions,command_type:kind.into(),payload:value}
    }
    fn snapshot(&self,c:&Envelope)->RegistrySnapshot{
        let store=self.store();let context=ar::AdministrativeCoreContext::production("generation".into()).unwrap();
        let active=if needs_upload(c){let(pointer,data)=a::require_active(&SqlReader(&store.connection)).unwrap().unwrap();Some(Active{pointer,data})}else{None};
        RegistrySnapshot{command:c.clone(),generation:"generation".into(),source:Source::Fixture{original:self.source.clone(),session_sha256:self.session.clone()},
            artifacts:store.artifacts.clone(),archives:store.private_archives.clone(),inputs:ex::capture_administrative(c,&SqlReader(&store.connection),&context).unwrap(),
            active,pause_intent_epoch:store.operating_mode.pause_intent_epoch(),archive_root:store.private_archives.root().into(),report:None}
    }
    fn run(&mut self,c:Envelope)->crate::Receipt{
        let v=if c.command_type=="reserved_paid.revoke"{self.snapshot(&c).verify_revocation().unwrap()}else{self.snapshot(&c).verify(&self.policy).unwrap()};
        self.store.as_mut().unwrap().execute_administrative_registry(v).unwrap()
    }
    fn enroll_scope_submit_claim(&mut self){
        self.run(self.command("enroll","reserved_paid.enroll",json!({"enrollment_sha256":paid::digest(&self.policy.document).unwrap()})));
        self.run(self.command("scope","admin_registry.scope_admit",json!({"scope_id":"admin-scope","scope_sha256":self.scope})));
        self.run(self.command("submit","execution.submit",json!({"execution_id":"pub-e","attempt_id":"pub-a","scope_id":"admin-scope",
            "specification_sha256":self.spec,"instrument_sha256":self.instrument,"request_sha256":self.request,
            "resource_class":"cpu","reservation_nano_usd":10,"replication_of":null})));
        self.run(self.command("claim","attempt.claim",json!({"attempt_id":"pub-a","worker_id":"pub-w"})));
    }
    fn reopen(&mut self){drop(self.store.take());let mut s=Store::open(&self.path,"generation").unwrap();
        s.operating_mode=crate::operating_mode::OperatingMode::administrative_fixture();self.store=Some(s);self.session=fresh_session_nonce().unwrap();}
}
#[cfg(feature="activation-test-fixtures")]
#[test]
fn same_ledger_enrollment_scope_submit_claim_replay_and_reopen_preserve_hold_and_slot(){
    let mut lab=RegistryLab::new();lab.enroll_scope_submit_claim();lab.store().verify().unwrap();
    let (_,b)=ex::budget(&SqlReader(&lab.store().connection),"alpha").unwrap();assert_eq!(b.totals.reserved_nano_usd.get(),17);
    let before=lab.store().info().unwrap();let execution=lab.store().entity("execution:pub-e").unwrap().unwrap();
    assert!(execution.data.get("investigation_id").is_none());assert!(execution.data.get("admin_registry").is_some());
    let slot=lab.store().entity(&ar::slot_key().unwrap()).unwrap().unwrap();lab.reopen();assert_eq!(lab.store().info().unwrap(),before);
    assert_eq!(lab.store().entity(&ar::slot_key().unwrap()).unwrap(),Some(slot));lab.store().verify().unwrap();
}
#[cfg(feature="activation-test-fixtures")]
#[test]
fn paused_epoch_expired_and_wrong_store_proofs_cannot_commit_an_enrollment(){
    let mut lab=RegistryLab::new();let c=lab.command("enroll","reserved_paid.enroll",json!({"enrollment_sha256":paid::digest(&lab.policy.document).unwrap()}));
    let v=lab.snapshot(&c).verify(&lab.policy).unwrap();
    let p=lab.command("pause","lab.pause",json!({"paused":true}));lab.store.as_mut().unwrap().execute(&p).unwrap();
    let before=lab.store().info().unwrap();assert!(lab.store.as_mut().unwrap().execute_administrative_registry(v).is_err());assert_eq!(lab.store().info().unwrap(),before);
    let mut lab=RegistryLab::new();let c=lab.command("enroll","reserved_paid.enroll",json!({"enrollment_sha256":paid::digest(&lab.policy.document).unwrap()}));
    let mut v=lab.snapshot(&c).verify(&lab.policy).unwrap();v.deadline=Instant::now()-Duration::from_secs(1);
    assert!(lab.store.as_mut().unwrap().execute_administrative_registry(v).is_err());
    let v=lab.snapshot(&c).verify(&lab.policy).unwrap();let mut other=RegistryLab::new();
    assert!(other.store.as_mut().unwrap().execute_administrative_registry(v).is_err());
}
#[cfg(feature="activation-test-fixtures")]
#[test]
fn actual_command_duplicate_returns_receipt_and_changed_request_conflicts(){
    let mut lab=RegistryLab::new();let c=lab.command("enroll","reserved_paid.enroll",json!({"enrollment_sha256":paid::digest(&lab.policy.document).unwrap()}));
    let receipt=lab.run(c.clone());let v=lab.snapshot(&c).verify(&lab.policy).unwrap();let count=lab.store().info().unwrap().sequence;
    assert_eq!(lab.store.as_mut().unwrap().execute_administrative_registry(v).unwrap(),receipt);
    let mut changed=c;changed.payload=json!({"enrollment_sha256":hex(99)});
    assert!(lab.snapshot(&changed).verify(&lab.policy).is_err());assert_eq!(lab.store().info().unwrap().sequence,count);
}
#[cfg(feature="activation-test-fixtures")]
fn consume_fixture(lab:&mut RegistryLab){
    let c=lab.command("consume","attempt.consume_start",json!({"attempt_id":"pub-a","worker_id":"pub-w"}));
    let snapshot=lab.snapshot(&c);let(evidence,_)=owned_objects(&snapshot.inputs,&snapshot.artifacts,&lab.policy).unwrap();
    let mut verified=snapshot.finish(evidence,lab.source.clone(),Some(lab.policy.origin.clone()),None,None,Instant::now()+Duration::from_secs(30)).unwrap();
    verified.policy_lease=Some(lab.policy.capture_live_lease().unwrap());
    // Explicit test-only physical preparation. There is no production start
    // constructor/send permit or external channel in this Store slice.
    let prep=retain(&lab.store().private_archives,&bytes(&json!({"profile":"generated_registry_preparation_fixture_v1"}))).unwrap();
    let mut body:Origin=object(&original(&lab.store().private_archives,&verified.origin).unwrap()).unwrap();
    body.start=Some(StartOriginBinding{operation_id:hex(80),selection_sha256:hex(81),preparation:prep.clone(),preparation_sha256:prep.sha256,
        execution_id:"pub-e".into(),attempt_id:"pub-a".into(),worker_id:"pub-w".into(),request_sha256:lab.request.clone(),
        enrollment_id:paid::digest(&lab.policy.document).unwrap(),owner_session_sha256:lab.session.clone()});
    verified.origin=retain(&lab.store().private_archives,&record(&body).unwrap()).unwrap();
    lab.store.as_mut().unwrap().execute_administrative_registry(verified).unwrap();
}
#[cfg(feature="activation-test-fixtures")]
fn loss_report(lab:&RegistryLab)->RegistryReport{
    let source=Source::Fixture{original:lab.source.clone(),session_sha256:lab.session.clone()};
    let RegistryReconciliation::ConsumedWithoutOriginal(snapshot)=lab.store().capture_registry_reconciliation_bound("pub-a",source).unwrap()else{panic!("unobserved consumed original")};
    snapshot.verify_owner_result_unavailable().unwrap()
}
#[cfg(feature="activation-test-fixtures")]
fn observation_command(lab:&RegistryLab,id:&str,report:&RegistryReport)->Envelope{
    let mut c=lab.command(id,"admin_registry.observe",json!({"attempt_id":"pub-a","observation_id":report.observation_id()}));
    c.preconditions.insert(format!("admin_registry_observation:{}",report.observation_id()),0);c
}
#[cfg(feature="activation-test-fixtures")]
#[test]
fn current_session_missing_result_is_not_loss_and_reopen_unknown_is_stable_and_preserves_holds(){
    let mut lab=RegistryLab::new();lab.enroll_scope_submit_claim();consume_fixture(&mut lab);
    let same=Source::Fixture{original:lab.source.clone(),session_sha256:lab.session.clone()};
    assert!(lab.store().capture_registry_reconciliation_bound("pub-a",same).is_err());
    let (_,before)=ex::budget(&SqlReader(&lab.store().connection),"alpha").unwrap();lab.reopen();
    let report=loss_report(&lab);let again=loss_report(&lab);assert_eq!(report.observation,again.observation);
    let raw=lab.store().private_archives.read(&report.observation.receipt.sha256).unwrap();
    let manifest:LossManifest=serde_json::from_value(lab_core::decode_artifact_record_json_v1(&raw).unwrap()).unwrap();
    assert_eq!(manifest.external_acceptance,"unobserved");assert_eq!(manifest.effect_absence,"unproved");
    let c=observation_command(&lab,"loss",&report);let v=lab.snapshot(&c).with_report(&report).unwrap().verify_report().unwrap();
    let RegistryObservationCommit::Receipt(receipt)=lab.store.as_mut().unwrap().execute_registry_observation(v).unwrap()else{panic!("first loss")};
    let (_,after)=ex::budget(&SqlReader(&lab.store().connection),"alpha").unwrap();assert_eq!(before,after);
    assert!(lab.store().entity(&ar::slot_key().unwrap()).unwrap().unwrap().data["active"].is_object());
    let head=lab.store().info().unwrap();lab.reopen();assert_eq!(lab.store().info().unwrap(),head);lab.store().verify().unwrap();
    let source=Source::Fixture{original:lab.source.clone(),session_sha256:lab.session.clone()};
    let RegistryReconciliation::AlreadyObserved(found)=lab.store().capture_registry_reconciliation_bound("pub-a",source).unwrap()else{panic!("existing original")};
    assert_eq!(found,report.observation);assert_eq!(lab.store().receipt("loss").unwrap(),Some(receipt));
}
#[cfg(feature="activation-test-fixtures")]
#[test]
fn late_index_winner_is_reused_without_second_bare_loss_or_changed_receipt(){
    let mut lab=RegistryLab::new();lab.enroll_scope_submit_claim();consume_fixture(&mut lab);lab.reopen();
    let report=loss_report(&lab);let first=observation_command(&lab,"first-loss",&report);let second=observation_command(&lab,"second-loss",&report);
    let a=lab.snapshot(&first).with_report(&report).unwrap().verify_report().unwrap();
    let b=lab.snapshot(&second).with_report(&report).unwrap().verify_report().unwrap();
    let RegistryObservationCommit::Receipt(receipt)=lab.store.as_mut().unwrap().execute_registry_observation(a).unwrap()else{panic!()};
    let seq=lab.store().info().unwrap().sequence;
    let RegistryObservationCommit::AlreadyObserved{observation,receipt:existing}=lab.store.as_mut().unwrap().execute_registry_observation(b).unwrap()else{panic!("first result wins")};
    assert_eq!(existing,receipt);assert_eq!(observation,report.observation);assert_eq!(lab.store().info().unwrap().sequence,seq);
    assert!(lab.store().receipt("second-loss").unwrap().is_none());lab.store().verify().unwrap();
}
#[cfg(feature="activation-test-fixtures")]
#[test]
fn missing_authenticated_consumed_origin_cannot_manufacture_a_loss_observation(){
    let mut lab=RegistryLab::new();lab.enroll_scope_submit_claim();consume_fixture(&mut lab);lab.reopen();
    let before=lab.store().info().unwrap();
    let consumed=lab.store().receipt("consume").unwrap().unwrap();
    let (_,budget_before)=ex::budget(&SqlReader(&lab.store().connection),"alpha").unwrap();
    let event_before:String=lab.store().connection.query_row(
        "SELECT event_json FROM events WHERE command_id=?1",["consume"],|row|row.get(0)).unwrap();
    let event=lab_core::decode_record_json(event_before.as_bytes()).unwrap();
    let origin_sha=event["administrative_registry_origin_sha256"].as_str().unwrap();
    lab_core::validate_digest(origin_sha).unwrap();
    // Fault only the exact generated consumed original selected by this real
    // event. ArchiveStore uses a validated bare digest as its flat leaf name;
    // its normal reader first verifies the object's custody and full hash.
    let original=lab.store().private_archives.read(origin_sha).unwrap();
    assert_eq!(hash(&original),origin_sha);
    let origin_path=lab.store().private_archives.root().join(origin_sha);
    let meta=fs::symlink_metadata(&origin_path).unwrap();
    assert!(meta.file_type().is_file());assert_eq!(meta.nlink(),1);
    fs::remove_file(&origin_path).unwrap();
    assert!(lab.store().private_archives.read(origin_sha).is_err());
    let source=Source::Fixture{original:lab.source.clone(),session_sha256:lab.session.clone()};
    assert!(lab.store().capture_registry_reconciliation_bound("pub-a",source).is_err());
    assert_eq!(lab.store().info().unwrap(),before);
    let event_after:String=lab.store().connection.query_row(
        "SELECT event_json FROM events WHERE command_id=?1",["consume"],|row|row.get(0)).unwrap();
    assert_eq!(event_after,event_before);
    assert_eq!(lab.store().receipt("consume").unwrap(),Some(consumed));
    let (_,budget_after)=ex::budget(&SqlReader(&lab.store().connection),"alpha").unwrap();
    assert_eq!(budget_after,budget_before);
    assert!(lab.store().entity("admin_registry_original_observation:pub-a").unwrap().is_none());
    assert!(lab.store().entity(&ar::slot_key().unwrap()).unwrap().unwrap().data["active"].is_object());
}

#[cfg(feature="activation-test-fixtures")]
#[test]
fn new_work_requires_a_lease_and_collection_does_not_reconstruct_one(){
    let mut lab=RegistryLab::new();
    let c=lab.command("lease-missing","reserved_paid.enroll",json!({"enrollment_sha256":paid::digest(&lab.policy.document).unwrap()}));
    let mut verified=lab.snapshot(&c).verify(&lab.policy).unwrap();
    verified.policy_lease=None;
    let before=lab.store().info().unwrap();
    assert!(lab.store.as_mut().unwrap().execute_administrative_registry(verified).is_err());
    assert_eq!(lab.store().info().unwrap(),before);
    // Existing loss/revocation cases exercise the None lease on non-upload
    // families, including replay. No current policy path is opened there.
}

#[cfg(all(feature="activation-test-fixtures",target_os="linux"))]
#[test]
#[ignore="requires isolated Linux root for actual root-owned policy lease"]
fn root_policy_lease_survives_q_drop_rechecks_new_work_and_preserves_retained_receipts(){
    use crate::systemd_identity::{FilePin,RootFile};
    assert_eq!(unsafe{libc::geteuid()},0);
    let lab=RegistryLab::new();
    let original=lab.store().private_archives.read(&lab.policy.origin.sha256).unwrap();
    let value=lab_core::decode_record_json(&original).unwrap();
    let raw=base64::Engine::decode(&base64::engine::general_purpose::STANDARD,value["policy"]["base64"].as_str().unwrap()).unwrap();
    let policy_root=tempfile::tempdir().unwrap();let path=policy_root.path().join("policy.json");
    fs::write(&path,&raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
    let held=RootFile::inspect(FilePin::new(&path,&hash(&raw)).unwrap(),256*1024,false).unwrap();
    let mut lab=lab;lab.policy.fixture_bind_held_policy(held).unwrap();
    let c=lab.command("lease-enroll","reserved_paid.enroll",json!({"enrollment_sha256":paid::digest(&lab.policy.document).unwrap()}));
    let first=lab.snapshot(&c).verify(&lab.policy).unwrap();
    let duplicate=lab.snapshot(&c).verify(&lab.policy).unwrap();
    let mut other=c.clone();other.command_id="lease-new-command".into();
    let fresh=lab.snapshot(&other).verify(&lab.policy).unwrap();
    let RegistryLab{temp:_store_root,mut store,policy,..}=lab;
    drop(policy); // Verified commands alone retain the actual read-only FD.
    let mut store=store.take().unwrap();
    let receipt=store.execute_administrative_registry(first).unwrap();
    let next=policy_root.path().join("replacement.json");fs::write(&next,&raw).unwrap();
    fs::set_permissions(&next,fs::Permissions::from_mode(0o444)).unwrap();fs::rename(&next,&path).unwrap();
    // Fresh work checks the moved lease before CAS/reduction. The exact
    // retained request returns its real receipt without a new live-path check.
    assert_eq!(fresh.check_transaction(&other,"generation",&SqlReader(&store.connection),&store.connection,
        store.operating_mode.pause_intent_epoch()).unwrap_err().to_string(),
        "invalid command: selected file identity changed");
    let before=store.info().unwrap();
    assert!(store.execute_administrative_registry(fresh).is_err());
    assert_eq!(store.info().unwrap(),before);
    assert_eq!(store.execute_administrative_registry(duplicate).unwrap(),receipt);
    store.verify().unwrap();
}
