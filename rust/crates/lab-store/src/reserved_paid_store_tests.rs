//! Genuine disposable Store commits and replay. The opening/audit, operational
//! controls and exposure helpers follow the existing handoff/existing_host test
//! fixtures. They are deliberately INERT; no actual bill, host fence or sender
//! is qualified. Only this private cfg(test) module constructs the opaque paid
//! policy/observation capabilities, and no external effect is invoked.
use super::*;
use crate::{activation, execution, exposure, handoff, scientific, SqlReader};
use lab_core::{activation as a, exposure as x, handoff as h};
use serde_json::{json, Value};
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

// Test-only ownership slot: reopening must release the real single-writer lock
// before acquiring another Store. Deref keeps ordinary API calls unchanged.
struct StoreSlot(Option<Store>);
impl std::ops::Deref for StoreSlot {type Target=Store;fn deref(&self)->&Store {self.0.as_ref().unwrap()}}
impl std::ops::DerefMut for StoreSlot {fn deref_mut(&mut self)->&mut Store {self.0.as_mut().unwrap()}}
struct Lab {
    _temp:tempfile::TempDir,path:PathBuf,store:StoreSlot,operational:activation::FixedOperationalVerifier,
    handoff:h::HandoffData,enrollment:core::EnrollmentDocument,enrollment_id:String,instrument:String,request:String,spec:String,
}
impl Lab {
    fn new() -> Self {
        Self::configured(false)
    }
    fn new_image()->Self {Self::configured(true)}
    fn configured(image:bool)->Self {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();let path=root.join("lab.db");let mut store=Store::create(&path,"generation").unwrap();
        let handoff=opening(&mut store,&root);let (operational,sender)=operational(&mut store,&root,&handoff);unsupported_exposure(&mut store,&root,&handoff);
        let (pointer,active)=a::require_active(&SqlReader(&store.connection)).unwrap().unwrap();let (_,_,exposure)=x::current(&SqlReader(&store.connection)).unwrap().unwrap();let (_,budget)=ex::budget(&SqlReader(&store.connection),"alpha").unwrap();
        let declaration=if image {core::Declaration::ImageBuildImport {app_id:"ap-inert".into(),source:core::ImageSource::Context {context_sha256:hex(44),base_repository_digest:format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/base@sha256:{}",hex(45))},registry_secret_enrollment_sha256:Some(hex(46))}} else {core::Declaration::AppCreate {app_name:"inert-paid-app".into(),environment_name:"main".into()}};let t=now();
        let enrollment=core::EnrollmentDocument {schema_version:1,profile:core::PROFILE.into(),generation:"generation".into(),handoff_id:handoff.handoff_id.clone(),activation_id:active.activation_id,activation_current_version:pointer.version,budget_id:"alpha".into(),released_authority_nano_usd:budget.authority.released(),retained_spent_floor_nano_usd:budget.totals.spent_nano_usd,retained_hold_floor_nano_usd:budget.totals.reserved_nano_usd,exposure_mapping_sha256:exposure.mapping_sha256,source_inventory_sha256:x::digest(&exposure.source).unwrap(),account_reference:"inert-account".into(),workspace_id:Some("inert-workspace".into()),sender_config_sha256:sender,cost_policy_sha256:hex(20),selection:core::Selection::Provisioning {operation:core::Operation::AppCreate,declaration_sha256:core::digest(&declaration).unwrap()},maximum_reservation_nano_usd:lab_accounting::Money::new(10).unwrap(),aggregate_reservation_nano_usd:lab_accounting::Money::new(20).unwrap(),maximum_timeout_seconds:30,maximum_request_bytes:4096,maximum_response_bytes:Some(4096),fable_window:None, kimi_window: None,image_read_allowance:None,valid_from_unix_seconds:t.saturating_sub(5),valid_until_unix_seconds:t+3600};
        let mut enrollment=enrollment;if image {enrollment.selection=core::Selection::Provisioning {operation:core::Operation::ImageBuildImport,declaration_sha256:core::digest(&declaration).unwrap()};enrollment.image_read_allowance=Some(core::ImageReadAllowance {maximum_reads:2,aggregate_response_bytes:32*1024*1024,maximum_response_bytes:16*1024*1024,maximum_timeout_seconds:30});}
        let enrollment_id=artifact(&store,&enrollment);assert_eq!(enrollment_id,core::digest(&enrollment).unwrap());
        let binding=core::ProvisioningBinding {enrollment_id:enrollment_id.clone(),operation:core::Operation::AppCreate,declaration_sha256:core::digest(&declaration).unwrap(),account_reference:enrollment.account_reference.clone(),workspace_id:enrollment.workspace_id.clone().unwrap(),sender_config_sha256:enrollment.sender_config_sha256.clone(),cost_policy_sha256:enrollment.cost_policy_sha256.clone()};
        let mut binding=binding;if image {binding.operation=core::Operation::ImageBuildImport;}
        let instrument=artifact(&store,&core::Instrument {schema_version:1,profile:core::INSTRUMENT.into(),purpose:binding.clone(),timeout_seconds:30,maximum_request_bytes:4096,maximum_response_bytes:4096,credential_expiry_unix_seconds:None});
        let request=artifact(&store,&core::Request {schema_version:1,declaration});
        let spec=artifact(&store,&json!({"schema_version":1,"profile":"image_provisioning_specification_v1","account_reference":binding.account_reference,"workspace_id":binding.workspace_id,"operation":binding.operation,"declaration_sha256":binding.declaration_sha256}));assert_eq!(spec,core::specification_sha256(&binding).unwrap());
        let mut lab=Self {_temp:temp,path,store:StoreSlot(Some(store)),operational,handoff,enrollment,enrollment_id,instrument,request,spec};lab.enroll();lab.science();lab
    }
    fn keys(&self) -> Vec<String> {
        let mut keys=vec![h::CURRENT_KEY.into(),format!("authority_handoff:{}",self.handoff.handoff_id),"budget:alpha".into(),"lab:control".into(),format!("authority_activation_current:{}",self.handoff.handoff_id),format!("authority_activation:{}",self.enrollment.activation_id),format!("inherited_exposure_current:{}",self.handoff.handoff_id),format!("inherited_exposure:{}",self.enrollment.exposure_mapping_sha256),format!("reserved_paid_enrollment:{}",self.enrollment_id),format!("reserved_paid_revocation:{}",self.enrollment_id),format!("reserved_paid_usage:{}",self.enrollment_id),"reserved_paid_scope:scope".into(),"investigation:i".into(),"execution_scope:scope".into(),"operational_scope:scope".into(),"execution:e".into(),"attempt:a".into(),"operational_execution:e".into(),"resource_capacity:cpu".into(),"worker:w".into()];
        keys.extend(self.handoff.imported_execution_ids.iter().map(|id|format!("imported_obligation:{id}")));keys.extend(["spec","instrument","request"].map(|id|format!("scientific_grant:{id}")));keys
    }
    fn command(&self,id:&str,kind:&str,payload:Value)->Envelope {command(&self.store,id,kind,payload,&self.keys())}
    fn enroll(&mut self) {
        let original=reference(&self.store.private_archives,b"INERT test-only applicable policy; not production cost evidence").unwrap();
        let policy=QualifiedCostPolicy {qualification:Qualification {producer_profile:core::FIXTURE_SOURCE.into(),document_sha256:self.enrollment_id.clone(),cost_policy_sha256:self.enrollment.cost_policy_sha256.clone(),sender_config_sha256:self.enrollment.sender_config_sha256.clone(),account_reference:self.enrollment.account_reference.clone(),qualification_original:original}};
        let c=self.command("enroll","reserved_paid.enroll",json!({"enrollment_sha256":self.enrollment_id}));
        let Admission::Pending(s)=self.store.reserved_paid_admission(&c).unwrap() else {panic!("paid enrollment")};self.store.execute_reserved_paid(s.verify_enrollment(&policy).unwrap()).unwrap();
    }
    fn science(&mut self) {
        for (id,kind,payload) in [("session","session.create",json!({"session_id":"s"})),("investigation","investigation.create",json!({"session_id":"s","investigation_id":"i","question":"INERT provisioning bookkeeping fixture"})),("plan","plan.accept",json!({"investigation_id":"i","plan_sha256":hex(30)})),("mode","investigation.mode",json!({"investigation_id":"i","mode":"execution"})),("unpause","lab.pause",json!({"paused":false}))] {
            let c=self.command(id,kind,payload);self.store.execute(&c).unwrap();
        }
        for (id,sha) in [("spec",self.spec.clone()),("instrument",self.instrument.clone()),("request",self.request.clone())] {
            let c=self.command(&format!("grant-{id}"),"science.grant",json!({"grant_id":id,"investigation_id":"i","artifact_sha256":sha,"active":true}));
            let scientific::ScientificAdmission::Pending(s)=self.store.scientific_admission(&c).unwrap() else {panic!("grant")};self.store.execute_scientific(s.verify().unwrap()).unwrap();
        }
    }
    fn scope(&self)->Envelope {
        let sha=artifact(&self.store,&json!({"schema_version":1,"investigation_id":"i","plan_sha256":hex(30),"budget_id":"alpha","entries":[{"specification_sha256":self.spec,"instrument_sha256":self.instrument,"request_sha256":self.request,"resource_class":"cpu","maximum_reservation_nano_usd":10,"grant_ids":["spec","instrument","request"]}]}));
        self.command("scope","execution.scope_admit",json!({"scope_id":"scope","investigation_id":"i","scope_sha256":sha}))
    }
    fn submit(&self,id:&str,execution_id:&str,attempt_id:&str)->Envelope {self.command(id,"execution.submit",json!({"execution_id":execution_id,"attempt_id":attempt_id,"scope_id":"scope","specification_sha256":self.spec,"instrument_sha256":self.instrument,"request_sha256":self.request,"resource_class":"cpu","reservation_nano_usd":10,"replication_of":null}))}
    fn attempt(&self,id:&str,kind:&str)->Envelope {self.command(id,kind,json!({"attempt_id":"a","worker_id":"w"}))}
    fn totals(&self)->lab_accounting::IndexedBudget {ex::budget(&SqlReader(&self.store.connection),"alpha").unwrap().1.totals}
    fn reopen(&mut self) {self.store.verify().unwrap();drop(self.store.0.take());self.store.0=Some(Store::open(&self.path,"generation").unwrap());}
    fn observe(&mut self,id:&str,outcome:core::Outcome)->crate::Receipt {
        self.observe_read(id,outcome,None)
    }
    fn observe_read(&mut self,id:&str,outcome:core::Outcome,read_id:Option<String>)->crate::Receipt {
        let receipt=reference(&self.store.private_archives,format!("INERT owned observation {id}").as_bytes()).unwrap();
        let observation=core::Observation {observation_id:id.into(),execution_id:"e".into(),attempt_id:"a".into(),worker_id:"w".into(),consumption_command_id:"consume".into(),request_sha256:self.request.clone(),enrollment_id:self.enrollment_id.clone(),receipt,outcome,read_id:read_id.clone()};
        let mut c=self.command(id,"reserved_paid.observe",json!({"attempt_id":"a","observation_id":id}));c.preconditions.insert(format!("reserved_paid_observation:{id}"),0);
        if let Some(id)=read_id {let key=format!("reserved_paid_image_read:{id}");c.preconditions.insert(key.clone(),self.store.entity(&key).unwrap().unwrap().version);}
        let Admission::Pending(s)=self.store.reserved_paid_admission(&c).unwrap() else {panic!("observation")};self.store.execute_reserved_paid(s.verify_observation(OwnedObservation {observation}).unwrap()).unwrap()
    }
}

#[test]
fn paid_store_read_tail_is_durable_nonrefundable_and_collects_after_pause_revoke_grant_loss(){
    let mut lab=Lab::new_image();let scope=lab.scope();run(&mut lab.store,&scope);let submit=lab.submit("submit","e","a");run(&mut lab.store,&submit);let claim=lab.attempt("claim","attempt.claim");run(&mut lab.store,&claim);
    let consume=lab.attempt("consume","attempt.consume_start");let verified=prepared(&lab.store,&consume).qualify_operational_start(&lab.operational,&lab.enrollment.sender_config_sha256).unwrap();let execution::ProvisioningStartAdmission::Fresh{permit,..}=lab.store.consume_provisioning_start(verified).unwrap() else{panic!("consumed fixture")};drop(permit);
    // Explicitly INERT test-owned ACK evidence, not a claim that this test has
    // authenticated a real SDK. Native receipt/FD faults are tested separately.
    lab.observe("ack",core::Outcome::Uncertain);let original=core::observation(&SqlReader(&lab.store.connection),"ack").unwrap();let held=lab.totals();lab.reopen();
    let pause=lab.command("pause","lab.pause",json!({"paused":true}));lab.store.execute(&pause).unwrap();let revoke=lab.command("revoke","reserved_paid.revoke",json!({"enrollment_sha256":lab.enrollment_id}));let Admission::Pending(s)=lab.store.reserved_paid_admission(&revoke).unwrap() else{panic!()};lab.store.execute_reserved_paid(s.verify_revocation().unwrap()).unwrap();
    let revoke_grant=lab.command("revoke-grant","science.grant",json!({"grant_id":"request","investigation_id":"i","artifact_sha256":lab.request,"active":false}));let scientific::ScientificAdmission::Pending(s)=lab.store.scientific_admission(&revoke_grant).unwrap() else{panic!()};lab.store.execute_scientific(s.verify().unwrap()).unwrap();
    let data=|id:&str|core::ImageReadData {read_id:id.into(),execution_id:"e".into(),attempt_id:"a".into(),worker_id:"w".into(),consumption_command_id:"consume".into(),request_sha256:original.request_sha256.clone(),enrollment_id:original.enrollment_id.clone(),original_observation_id:"ack".into(),original_receipt:original.receipt.clone(),maximum_response_bytes:16*1024*1024,timeout_seconds:30,observation_id:None};
    let make=|lab:&Lab,id:&str|{let mut c=lab.command(id,"reserved_paid.image_read_admit",json!({"attempt_id":"a","read_id":id,"original_observation_id":"ack"}));for key in lab.store.image_read_precondition_keys("a",id).unwrap(){c.preconditions.insert(key.clone(),lab.store.entity(&key).unwrap().map_or(0,|e|e.version));}c};
    let first=make(&lab,"read1");let Admission::Pending(s)=lab.store.reserved_paid_admission(&first).unwrap() else{panic!()};let proof=s.verified(ex::Evidence::ReservedPaid{evidence:core::Evidence::ImageRead{data:data("read1")}});let receipt=lab.store.execute_reserved_paid(proof).unwrap();assert_eq!(lab.totals(),held);lab.reopen();
    let Admission::Retained(found)=lab.store.reserved_paid_admission(&first).unwrap() else{panic!("duplicate read has only retained receipt")};assert_eq!(found,receipt);
    let second=make(&lab,"read2");let Admission::Pending(s)=lab.store.reserved_paid_admission(&second).unwrap() else{panic!()};lab.store.execute_reserved_paid(s.verified(ex::Evidence::ReservedPaid{evidence:core::Evidence::ImageRead{data:data("read2")}})).unwrap();lab.reopen();
    let sequence=lab.store.info().unwrap().sequence;let third=make(&lab,"read3");let Admission::Pending(s)=lab.store.reserved_paid_admission(&third).unwrap() else{panic!()};assert!(lab.store.execute_reserved_paid(s.verified(ex::Evidence::ReservedPaid{evidence:core::Evidence::ImageRead{data:data("read3")}})).is_err());assert_eq!(lab.store.info().unwrap().sequence,sequence);assert_eq!(lab.totals(),held);
    lab.observe_read("read-unknown",core::Outcome::Uncertain,Some("read1".into()));lab.reopen();let usage:core::ImageReadUsage=serde_json::from_value(lab.store.entity("reserved_paid_read_usage:e").unwrap().unwrap().data).unwrap();assert_eq!(usage.reads,2);assert_eq!(usage.response_bytes,32*1024*1024);assert_eq!(lab.totals(),held);assert_eq!(lab.store.entity("reserved_paid_image_read:read1").unwrap().unwrap().data["observation_id"],"read-unknown");assert!(lab.store.entity("reserved_paid_image_read:read2").unwrap().unwrap().data["observation_id"].is_null());lab.store.verify().unwrap();
}

#[test]
fn paid_store_lifecycle_retains_old_hold_charges_once_and_replays_failure() {
    let mut lab=Lab::new();let inherited=lab.store.entity(&format!("imported_obligation:{}",lab.handoff.imported_execution_ids[0])).unwrap();
    let before=lab.totals();assert_eq!(before.reserved_nano_usd.get(),7);
    let scope=lab.scope();run(&mut lab.store,&scope);let submit=lab.submit("submit","e","a");let receipt=run(&mut lab.store,&submit);
    assert_eq!(lab.totals().reserved_nano_usd.get(),17);let usage=lab.store.entity(&format!("reserved_paid_usage:{}",lab.enrollment_id)).unwrap().unwrap();assert_eq!(usage.data["allocated_nano_usd"],"10");
    assert_eq!(run(&mut lab.store,&submit),receipt);
    let mut duplicate=lab.submit("semantic-duplicate","other-execution","other-attempt");duplicate.preconditions.insert("execution:other-execution".into(),0);duplicate.preconditions.insert("attempt:other-attempt".into(),0);
    run(&mut lab.store,&duplicate);assert!(lab.store.entity("execution:other-execution").unwrap().is_none());assert_eq!(lab.store.entity(&usage.key).unwrap().unwrap(),usage);assert_eq!(lab.totals().reserved_nano_usd.get(),17);
    let claim=lab.attempt("claim","attempt.claim");run(&mut lab.store,&claim);let consume=lab.attempt("consume","attempt.consume_start");
    let no_fence=prepared(&lab.store,&consume);let head=lab.store.info().unwrap();assert!(lab.store.consume_provisioning_start(no_fence).is_err());assert_eq!(lab.store.info().unwrap(),head);
    let first=prepared(&lab.store,&consume).qualify_operational_start(&lab.operational,&lab.enrollment.sender_config_sha256).unwrap();
    let stale_duplicate=prepared(&lab.store,&consume).qualify_operational_start(&lab.operational,&lab.enrollment.sender_config_sha256).unwrap();
    let execution::ProvisioningStartAdmission::Fresh {receipt:consumed,permit}=lab.store.consume_provisioning_start(first).unwrap() else {panic!("one fresh permit")};
    assert_eq!(permit.ticket().consumption_command_id,"consume");drop(permit); // Never invoke an effect.
    let execution::ProvisioningStartAdmission::Retained(found)=lab.store.consume_provisioning_start(stale_duplicate).unwrap() else {panic!("duplicate must not mint permit")};assert_eq!(found,consumed);
    assert_eq!(ex::attempt(&SqlReader(&lab.store.connection),"a").unwrap().1.status,ex::AttemptStatus::StartConsumed);let charged=lab.totals();lab.reopen();
    lab.observe("unknown",core::Outcome::Uncertain);assert_eq!(lab.totals(),charged);lab.reopen();assert_eq!(ex::attempt(&SqlReader(&lab.store.connection),"a").unwrap().1.status,ex::AttemptStatus::StartConsumed);
    let capacity:ex::CapacityData=serde_json::from_value(lab.store.entity("resource_capacity:cpu").unwrap().unwrap().data).unwrap();assert_eq!(capacity.active_attempt_ids,vec!["a"]);
    let execution::ExecutionAdmission::Retained(found)=lab.store.execution_admission(&consume).unwrap() else {panic!("reopen has only retained receipt")};assert_eq!(found,consumed);
    let pause=lab.command("pause","lab.pause",json!({"paused":true}));lab.store.execute(&pause).unwrap();
    let revoke=lab.command("revoke","reserved_paid.revoke",json!({"enrollment_sha256":lab.enrollment_id}));let Admission::Pending(s)=lab.store.reserved_paid_admission(&revoke).unwrap() else {panic!("revoke")};lab.store.execute_reserved_paid(s.verify_revocation().unwrap()).unwrap();
    let failed=lab.observe("failed",core::Outcome::Failed);assert_eq!(failed.outcome["holds_released"],false);assert_eq!(lab.totals(),charged);lab.reopen();
    let (_,e)=ex::execution(&SqlReader(&lab.store.connection),"e").unwrap();assert_eq!(e.ledger.attempts()[0].known_cost(),None);assert_eq!(e.ledger.attempts()[0].status(),lab_accounting::Status::Failed);assert_eq!(e.first_collection_id.as_deref(),Some("failed"));
    let (_,a)=ex::attempt(&SqlReader(&lab.store.connection),"a").unwrap();assert_eq!(a.status,ex::AttemptStatus::Failed);assert_eq!(a.collection_id.as_deref(),Some("failed"));
    let capacity:ex::CapacityData=serde_json::from_value(lab.store.entity("resource_capacity:cpu").unwrap().unwrap().data).unwrap();assert!(capacity.active_attempt_ids.is_empty());
    assert_eq!(lab.store.entity(&format!("imported_obligation:{}",lab.handoff.imported_execution_ids[0])).unwrap(),inherited);assert_eq!(lab.totals().reserved_nano_usd.get(),17);
    let retained=lab.store.receipt("failed").unwrap().unwrap();assert_eq!(retained,failed);lab.store.verify().unwrap();
}

#[test]
fn paid_store_stale_preparation_rolls_back_allocation_and_held_budget() {
    let mut lab=Lab::new();let scope=lab.scope();run(&mut lab.store,&scope);let c=lab.submit("submit","e","a");let stale=prepared(&lab.store,&c);
    let pause=lab.command("pause","lab.pause",json!({"paused":true}));lab.store.execute(&pause).unwrap();let totals=lab.totals();let sequence=lab.store.info().unwrap().sequence;
    assert!(lab.store.execute_execution(stale).is_err());assert_eq!(lab.store.info().unwrap().sequence,sequence);assert_eq!(lab.totals(),totals);assert!(lab.store.entity("execution:e").unwrap().is_none());assert!(lab.store.entity(&format!("reserved_paid_usage:{}",lab.enrollment_id)).unwrap().is_none());lab.reopen();
    let mut forged=c;for (k,v) in &mut forged.preconditions {*v=lab.store.entity(k).unwrap().map_or(0,|e|e.version);}forged.command_id="fresh-while-paused".into();assert!(lab.store.execution_admission(&forged).and_then(|a|match a {execution::ExecutionAdmission::Pending(s)=>s.verify().map(|_|()),_=>panic!("new command")}).is_err());
}

#[test]
fn paid_store_opaque_report_survives_stale_collection_then_commit_only_retry(){
    let mut lab=Lab::new();let scope=lab.scope();run(&mut lab.store,&scope);let submit=lab.submit("submit","e","a");run(&mut lab.store,&submit);let claim=lab.attempt("claim","attempt.claim");run(&mut lab.store,&claim);
    let consume=lab.attempt("consume","attempt.consume_start");let verified=prepared(&lab.store,&consume).qualify_operational_start(&lab.operational,&lab.enrollment.sender_config_sha256).unwrap();let execution::ProvisioningStartAdmission::Fresh{permit,..}=lab.store.consume_provisioning_start(verified).unwrap() else{panic!("fresh fixture")};drop(permit);
    let receipt=reference(&lab.store.private_archives,b"INERT original for opaque borrow-report retry; no SDK origin claim").unwrap();
    let report=crate::provisioning::inert_store_fixture_report(core::Observation {observation_id:"retry-result".into(),execution_id:"e".into(),attempt_id:"a".into(),worker_id:"w".into(),consumption_command_id:"consume".into(),request_sha256:lab.request.clone(),enrollment_id:lab.enrollment_id.clone(),receipt:receipt.clone(),outcome:core::Outcome::Completed,read_id:None});
    let mut c=lab.command("collect","reserved_paid.observe",json!({"attempt_id":"a","observation_id":"retry-result"}));c.preconditions.insert("reserved_paid_observation:retry-result".into(),0);
    let pause=lab.command("pause","lab.pause",json!({"paused":true}));lab.store.execute(&pause).unwrap();let before=lab.store.info().unwrap();let held=lab.totals();
    assert!(lab.store.record_provisioning_report(&c,&report).is_err());assert_eq!(lab.store.info().unwrap(),before);assert!(lab.store.entity("reserved_paid_observation:retry-result").unwrap().is_none());assert_eq!(report.observation_id(),"retry-result");assert_eq!(lab.totals(),held);
    for (key,version) in &mut c.preconditions {*version=lab.store.entity(key).unwrap().map_or(0,|e|e.version);}
    let committed=lab.store.record_provisioning_report(&c,&report).unwrap();assert_eq!(lab.store.record_provisioning_report(&c,&report).unwrap(),committed);assert_eq!(lab.totals(),held);assert_eq!(retained(&lab.store.private_archives,&receipt).unwrap(),b"INERT original for opaque borrow-report retry; no SDK origin claim");lab.reopen();
    assert_eq!(lab.store.record_provisioning_report(&c,&report).unwrap(),committed);assert_eq!(lab.totals().reserved_nano_usd.get(),17);let (_,e)=ex::execution(&SqlReader(&lab.store.connection),"e").unwrap();assert_eq!(e.ledger.attempts()[0].known_cost(),None);
}

#[test]
fn paid_store_report_metadata_binds_actual_receipt_once_and_remains_locally_readable(){
    let mut lab=Lab::new();let scope=lab.scope();run(&mut lab.store,&scope);let submit=lab.submit("submit","e","a");run(&mut lab.store,&submit);let claim=lab.attempt("claim","attempt.claim");run(&mut lab.store,&claim);
    let consume=lab.attempt("consume","attempt.consume_start");let verified=prepared(&lab.store,&consume).qualify_operational_start(&lab.operational,&lab.enrollment.sender_config_sha256).unwrap();let execution::ProvisioningStartAdmission::Fresh{receipt:source,permit}=lab.store.consume_provisioning_start(verified).unwrap() else{panic!()};drop(permit);
    let original=reference(&lab.store.private_archives,b"INERT receipt-binding source, not SDK provenance").unwrap();
    let observation=core::Observation{observation_id:"private-nonce-name".into(),execution_id:"e".into(),attempt_id:"a".into(),worker_id:"w".into(),consumption_command_id:"consume".into(),request_sha256:lab.request.clone(),enrollment_id:lab.enrollment_id.clone(),receipt:original.clone(),outcome:core::Outcome::Completed,read_id:None};
    let make=||crate::provisioning::inert_store_fixture_report(observation.clone());assert!(lab.store.bind_provisioning_report("plan",make()).is_err());
    let report=lab.store.bind_provisioning_report("consume",make()).unwrap();let expected=Store::provisioning_observation_id(&source).unwrap();assert_eq!(report.observation_id(),expected);let report=lab.store.bind_provisioning_report("consume",report).unwrap();assert_eq!(report.observation_id(),expected);
    let mut wrong=observation.clone();wrong.request_sha256=hex(99);assert!(lab.store.bind_provisioning_report("consume",crate::provisioning::inert_store_fixture_report(wrong)).is_err());
    let c=lab.store.provisioning_collection_command("consume",&report).unwrap();let receipt=lab.store.record_provisioning_report(&c,&report).unwrap();assert_eq!(lab.store.record_provisioning_report(&c,&report).unwrap(),receipt);let before=lab.store.info().unwrap();
    assert_eq!(lab.store.verify_provisioning_collection_receipt(&c,"consume",&report).unwrap(),receipt);
    let mut changed=c.clone();changed.preconditions.insert("attempt:a".into(),999);assert!(lab.store.verify_provisioning_collection_receipt(&changed,"consume",&report).is_err());
    assert!(lab.store.verify_provisioning_collection_receipt(&c,"plan",&report).is_err());
    let row=lab.store.entity(&format!("reserved_paid_observation:{expected}")).unwrap().unwrap();assert_eq!(row.data["observation_id"],expected);assert_eq!(row.data["receipt"]["sha256"],original.sha256);assert_eq!(lab.store.info().unwrap(),before);lab.reopen();assert_eq!(lab.store.entity(&row.key).unwrap(),Some(row));assert_eq!(lab.totals().reserved_nano_usd.get(),17);
}

#[test]
fn paid_store_read_report_cannot_bind_to_consumption_or_a_different_read_receipt(){
    let mut lab=Lab::new_image();let scope=lab.scope();run(&mut lab.store,&scope);let submit=lab.submit("submit","e","a");run(&mut lab.store,&submit);let claim=lab.attempt("claim","attempt.claim");run(&mut lab.store,&claim);let consume=lab.attempt("consume","attempt.consume_start");let verified=prepared(&lab.store,&consume).qualify_operational_start(&lab.operational,&lab.enrollment.sender_config_sha256).unwrap();let execution::ProvisioningStartAdmission::Fresh{permit,..}=lab.store.consume_provisioning_start(verified).unwrap() else{panic!()};drop(permit);lab.observe("ack",core::Outcome::Uncertain);
    let original=core::observation(&SqlReader(&lab.store.connection),"ack").unwrap();let mut source=None;
    for id in ["read1","read2"]{let mut c=lab.command(id,"reserved_paid.image_read_admit",json!({"attempt_id":"a","read_id":id,"original_observation_id":"ack"}));for key in lab.store.image_read_precondition_keys("a",id).unwrap(){c.preconditions.insert(key.clone(),lab.store.entity(&key).unwrap().map_or(0,|e|e.version));}let data=core::ImageReadData{read_id:id.into(),execution_id:"e".into(),attempt_id:"a".into(),worker_id:"w".into(),consumption_command_id:"consume".into(),request_sha256:lab.request.clone(),enrollment_id:lab.enrollment_id.clone(),original_observation_id:"ack".into(),original_receipt:original.receipt.clone(),maximum_response_bytes:16*1024*1024,timeout_seconds:30,observation_id:None};let Admission::Pending(s)=lab.store.reserved_paid_admission(&c).unwrap() else{panic!()};let receipt=lab.store.execute_reserved_paid(s.verified(ex::Evidence::ReservedPaid{evidence:core::Evidence::ImageRead{data}})).unwrap();if id=="read1"{source=Some(receipt);}}
    let receipt=reference(&lab.store.private_archives,b"INERT bounded-read result").unwrap();let make=||crate::provisioning::inert_store_fixture_report(core::Observation{observation_id:"read-nonce".into(),execution_id:"e".into(),attempt_id:"a".into(),worker_id:"w".into(),consumption_command_id:"consume".into(),request_sha256:lab.request.clone(),enrollment_id:lab.enrollment_id.clone(),receipt:receipt.clone(),outcome:core::Outcome::Uncertain,read_id:Some("read1".into())});
    assert!(lab.store.bind_provisioning_report("consume",make()).is_err());assert!(lab.store.bind_provisioning_report("read2",make()).is_err());let report=lab.store.bind_provisioning_report("read1",make()).unwrap();assert_eq!(report.observation_id(),Store::provisioning_observation_id(&source.unwrap()).unwrap());let report=lab.store.bind_provisioning_report("read1",report).unwrap();let c=lab.store.provisioning_collection_command("read1",&report).unwrap();lab.store.record_provisioning_report(&c,&report).unwrap();lab.reopen();assert_eq!(lab.totals().reserved_nano_usd.get(),17);
}

/// Real Store claim/CAS transaction; the existing Lab's policy/fence remain
/// explicitly inert fixtures. No installed issuer, provider or external effect.
#[test]
fn paid_store_claim_requires_explicit_zero_capacity_version_before_creation() {
    let mut lab = Lab::new();
    let scope = lab.scope();
    run(&mut lab.store, &scope);
    let submit = lab.submit("capacity-submit", "e", "a");
    run(&mut lab.store, &submit);
    let capacity_key = "resource_capacity:cpu";
    assert!(lab.store.entity(capacity_key).unwrap().is_none());
    let claim = lab.attempt("capacity-claim", "attempt.claim");
    assert_eq!(claim.preconditions.get(capacity_key), Some(&0));
    let before = lab.store.info().unwrap();
    let totals = lab.totals();
    let attempt = lab.store.entity("attempt:a").unwrap();
    let inherited = lab.store.entity(&format!("imported_obligation:{}", lab.handoff.imported_execution_ids[0])).unwrap();
    let mut omitted = claim.clone();
    omitted.command_id = "capacity-claim-omitted".into();
    omitted.preconditions.remove(capacity_key);
    let refused = match lab.store.execution_admission(&omitted) {
        Err(error) => error,
        Ok(execution::ExecutionAdmission::Pending(snapshot)) => match snapshot.verify() {
            Err(error) => error,
            Ok(verified) => lab.store.execute_execution(verified).expect_err("missing capacity CAS must refuse"),
        },
        Ok(execution::ExecutionAdmission::Retained(_)) => panic!("new omitted-key command cannot be retained"),
    };
    assert!(matches!(refused, LabError::Invalid(ref message) if message == "current entity-version precondition is required"));
    assert_eq!(lab.store.info().unwrap(), before);
    assert_eq!(lab.totals(), totals);
    assert_eq!(lab.store.entity("attempt:a").unwrap(), attempt);
    assert!(lab.store.entity(capacity_key).unwrap().is_none());
    let receipt = run(&mut lab.store, &claim);
    let capacity = lab.store.entity(capacity_key).unwrap().unwrap();
    assert_eq!(capacity.version, 1);
    assert_eq!(capacity.data["active_attempt_ids"], json!(["a"]));
    assert_eq!(ex::attempt(&SqlReader(&lab.store.connection), "a").unwrap().1.status, ex::AttemptStatus::Dispatching);
    assert_eq!(lab.totals(), totals);
    assert_eq!(lab.store.entity(&format!("imported_obligation:{}", lab.handoff.imported_execution_ids[0])).unwrap(), inherited);
    assert_eq!(run(&mut lab.store, &claim), receipt);
    lab.reopen();
    assert_eq!(lab.store.entity(capacity_key).unwrap().unwrap(), capacity);
    assert_eq!(lab.totals(), totals);
}

/// Fast real-Store end-to-end paid transaction coverage. Lab supplies the
/// existing explicitly inert policy/fence; no root-held Fable issuer is claimed.
#[test]
fn paid_store_absent_revocation_cas_is_required_through_scope_submit_claim_and_consume() {
    let mut lab = Lab::new();
    let revocation = format!("reserved_paid_revocation:{}", lab.enrollment_id);
    let inherited_key = format!("imported_obligation:{}", lab.handoff.imported_execution_ids[0]);
    let inherited = lab.store.entity(&inherited_key).unwrap();
    assert!(lab.store.entity(&revocation).unwrap().is_none());
    fn refuse_omitted(lab: &mut Lab, command: &Envelope, key: &str) {
        assert_eq!(command.preconditions.get(key), Some(&0));
        let before = lab.store.info().unwrap();
        let totals = lab.totals();
        let mut omitted = command.clone();
        omitted.command_id = format!("{}-missing-revocation", command.command_id);
        omitted.preconditions.remove(key);
        let error = match lab.store.execution_admission(&omitted) {
            Err(error) => error,
            Ok(execution::ExecutionAdmission::Pending(snapshot)) => match snapshot.verify() {
                Err(error) => error,
                Ok(verified) => lab.store.execute_execution(verified).expect_err("omitted revocation CAS"),
            },
            Ok(execution::ExecutionAdmission::Retained(_)) => panic!("new command cannot be retained"),
        };
        assert!(matches!(error, LabError::Invalid(ref message) if message == "current entity-version precondition is required"));
        assert_eq!(lab.store.info().unwrap(), before);
        assert_eq!(lab.totals(), totals);
        assert!(lab.store.entity(key).unwrap().is_none());
    }
    let scope = lab.scope();
    refuse_omitted(&mut lab, &scope, &revocation);
    run(&mut lab.store, &scope);
    let before_reservation = lab.totals();
    let submit = lab.submit("revocation-submit", "e", "a");
    refuse_omitted(&mut lab, &submit, &revocation);
    let receipt = run(&mut lab.store, &submit);
    assert_eq!(lab.totals().reserved_nano_usd.get(), before_reservation.reserved_nano_usd.get() + 10);
    assert_eq!(run(&mut lab.store, &submit), receipt);
    let reserved = lab.totals();
    let claim = lab.attempt("revocation-claim", "attempt.claim");
    refuse_omitted(&mut lab, &claim, &revocation);
    assert!(lab.store.entity("resource_capacity:cpu").unwrap().is_none());
    assert_eq!(claim.preconditions.get("resource_capacity:cpu"), Some(&0));
    run(&mut lab.store, &claim);
    let consume = lab.attempt("revocation-consume", "attempt.consume_start");
    refuse_omitted(&mut lab, &consume, &revocation);
    let verified = prepared(&lab.store, &consume)
        .qualify_operational_start(&lab.operational, &lab.enrollment.sender_config_sha256).unwrap();
    let execution::ProvisioningStartAdmission::Fresh { permit, .. } =
        lab.store.consume_provisioning_start(verified).unwrap() else { panic!("fresh paid start") };
    drop(permit); // Deliberately never invoke an external effect.
    assert_eq!(ex::attempt(&SqlReader(&lab.store.connection), "a").unwrap().1.status, ex::AttemptStatus::StartConsumed);
    assert_eq!(lab.totals(), reserved);
    assert_eq!(lab.store.entity(&inherited_key).unwrap(), inherited);
    assert!(lab.store.entity(&revocation).unwrap().is_none());
    lab.reopen();
    assert_eq!(lab.totals(), reserved);
    assert_eq!(lab.store.entity(&inherited_key).unwrap(), inherited);
}
