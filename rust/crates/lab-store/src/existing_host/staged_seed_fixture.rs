//! Generated disposable Store seed extracted from the existing feature-only
//! handoff fixture. This is an inert source verifier, not owner authorization.
//! No staged proof or guard can be constructed by this helper.
use crate as lab_store;
use lab_core::{handoff as core, Envelope};
use lab_store::{
    handoff::{self, ArchiveCheck, HandoffAdmission, VerifierProfile},
    Store,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::PathBuf};

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn digest(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}
fn encoded(value: &Value) -> Vec<u8> {
    lab_core::canonical_record_bytes(value).unwrap()
}
pub(crate) struct SourceFixtureBytes {pub(crate) original:Vec<u8>,pub(crate) exported:Vec<u8>,pub(crate) audit:Vec<u8>,pub(crate) manifest:Vec<u8>}
struct Fixture {
    _temp: tempfile::TempDir,
    path: PathBuf,
    document: core::HandoffDocument,
    document_bytes: Vec<u8>,
    original: Vec<u8>,
    exported: Vec<u8>,
    audit: Vec<u8>,
    manifest: Vec<u8>,
    profile: VerifierProfile,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("target.sqlite3");
        // Actual SQLite container, deliberately not claimed to be a genuine
        // legacy-runtime store by this inert callback fixture.
        let source = temp.path().join("synthetic-source.sqlite3");
        let connection = rusqlite::Connection::open(&source).unwrap();
        connection.execute_batch("CREATE TABLE fixture(label TEXT); INSERT INTO fixture VALUES('inert verifier fixture');").unwrap();
        drop(connection);
        let original = fs::read(source).unwrap();
        let exported = original.clone();
        let source_sha = hash(&original);
        let source_schema = digest(3);
        let logical = digest(4);
        let source_head = digest(5);
        let codec = "explicit_inert_test_codec_v1";
        let accounting=json!({"ceiling_nano_usd":100,"released_nano_usd":100,"nominal_hold_nano_usd":7,
                "effective_hold_nano_usd":7,"settled_debit_nano_usd":0,"available_nano_usd":93,"unreserved_liability_nano_usd":0,
                "spendable_authority_installed":false,"executions":[{
                    "execution_id":"legacy-execution","specification_id":"fixture-spec","resource":"cpu","status":"uncertain",
                    "original_reservation_nano_usd":7,"reservation_nano_usd":7,"settled_spend_nano_usd":null,
                    "known_cost_nano_usd":0,"settled_known_nano_usd":0,"unsettled_nano_usd":7,"effective_hold_nano_usd":7,
                    "needs_reconciliation":false,"accepted_result_id":null,"replication_of":null,"investigator_id":null,
                    "attempts":[{"attempt_id":"legacy-attempt","ordinal":1,"status":"uncertain","worker_id":"old-worker",
                        "lease_expires_at":null,"reservation_nano_usd":7,"settled":false,"known_cost_nano_usd":null,"outcome_ids":[]}]
                }]});
        let audit = encoded(&json!({
            "schema_version":1,"profile":"legacy_authority_snapshot_audit_v1","private":true,
            "database_sha256":source_sha,"database_bytes":exported.len(),"logical_database_sha256":logical,
            "source":{"schema_version":1,"storage_schema_sha256":source_schema,"codec":codec,
                "event_head":source_head,"event_count":1,"command_event_joins":0,"paused":true,"authority_present_in_snapshot":true},
            "tables":{},
            "accounting":accounting,
            "occupancy":{"cpu":{"active_count":1},"gpu":{"active_count":0},"investigator":{"active_count":0},
                "deployment_control":{"active_count":0},"unknown_resources":{}},
            "artifacts":{"count":0,"inventory_sha256":hash(b"[]"),"inventory":[],"file_presence_verified":false,"content_bytes_verified":false},
            "meta":{"count":0,"inventory_sha256":hash(b"[]"),"identities":[],"unresolved_keys":[]},"unresolved":[],
            "trust":{"database_hash_matched":true,"sqlite_integrity_verified":true,"fixed_schema_verified":true,"original_event_chain_verified":true,
                "source_authenticated":false,"relational_state_replayed":false,"artifact_contents_verified":false,
                "external_liabilities_complete":false,"fence_verified":false,"authority_activated":false,"dispatch_authorized":false},
            "limitations":["INERT STORE VERIFIER FIXTURE; does not qualify a legacy database audit"]
        }));
        let manifest = encoded(&json!({
            "schema_version":1,"profile":"legacy_snapshot_export_v1","private":true,
            "source":{"filename":"original.sqlite3","sha256":source_sha,"size_bytes":original.len(),"journal_header":"0101"},
            "derivative":{"filename":"logical.sqlite3","sha256":source_sha,"size_bytes":exported.len(),"journal_mode":"delete"},
            "audit":{"filename":"audit.json","sha256":hash(&audit),"size_bytes":audit.len()},
            "intent":{"filename":"export.intent.json","sha256":digest(6),"size_bytes":1},
            "source_storage_schema_sha256":source_schema,"source_codec":codec,"logical_database_sha256":logical,
            "source_event_head":source_head,"source_event_count":1,"source_initial_event_id":"inert-initial-event",
            "source_initial_event_hash":digest(7),"sqlite_version":"inert-test",
            "checks":{"original_bytes_retained":true,"source_opened_readonly_immutable":true,"logical_identity_equal":true,
                "event_head_equal":true,"no_sidecars_observed_in_export_tree":true},
            "trust":{"source_authenticated":false,"source_latest_state_verified":false,"external_wal_absence_verified":false,
                "relational_state_replayed":false,"registered_artifact_contents_verified":false,"fence_verified":false,
                "authority_activated":false,"dispatch_authorized":false},"limitations":["INERT STORE VERIFIER FIXTURE"]
        }));
        let profile = VerifierProfile {
            verifier_sha256: digest(8),
            target_release_sha256: digest(9),
        };
        let document = core::HandoffDocument {
            schema_version: 1,
            profile: core::PROFILE.into(),
            source_authority_sha256: handoff::source_identity(
                "inert-initial-event",
                &digest(7),
                &source_schema,
            )
            .unwrap(),
            source_original_sha256: source_sha.clone(),
            source_export_sha256: source_sha,
            source_audit_sha256: hash(&audit),
            source_logical_sha256: logical,
            source_schema_sha256: source_schema,
            source_codec: codec.into(),
            source_head,
            source_sequence: 1,
            verifier_sha256: profile.verifier_sha256.clone(),
            target_generation: "generation".into(),
            target_store_identity_sha256: handoff::target_identity("generation").unwrap(),
            target_release_sha256: profile.target_release_sha256.clone(),
            budget_id: "alpha".into(),
            reconciliation_owner: "retained-owner".into(),
            authority_receipt_sha256: None,
            fence_receipt_sha256: None,
        };
        let document_bytes = encoded(&serde_json::to_value(&document).unwrap());
        Self {
            _temp: temp,
            path,
            document,
            document_bytes,
            original,
            exported,
            audit,
            manifest,
            profile,
        }
    }
    fn supported_schema()->Self {
      Self::from_supported_bytes(SourceFixtureBytes{
       original:include_bytes!("../../tests/fixtures/staged_seed/original.sqlite3").to_vec(),
       exported:include_bytes!("../../tests/fixtures/staged_seed/logical.sqlite3").to_vec(),
       audit:include_bytes!("../../tests/fixtures/staged_seed/audit.json").to_vec(),
       manifest:include_bytes!("../../tests/fixtures/staged_seed/manifest.json").to_vec()})
    }
    fn from_supported_bytes(input:SourceFixtureBytes)->Self {
      let mut f=Self::new();f.original=input.original;f.exported=input.exported;f.audit=input.audit;f.manifest=input.manifest;
      let m:Value=serde_json::from_slice(&f.manifest).unwrap();let a:Value=serde_json::from_slice(&f.audit).unwrap();
      f.document.source_original_sha256=hash(&f.original);f.document.source_export_sha256=hash(&f.exported);f.document.source_audit_sha256=hash(&f.audit);
      f.document.source_schema_sha256=m["source_storage_schema_sha256"].as_str().unwrap().into();f.document.source_codec=m["source_codec"].as_str().unwrap().into();f.document.source_head=m["source_event_head"].as_str().unwrap().into();f.document.source_sequence=m["source_event_count"].as_u64().unwrap();f.document.source_logical_sha256=a["logical_database_sha256"].as_str().unwrap().into();
      f.document.source_authority_sha256=handoff::source_identity(m["source_initial_event_id"].as_str().unwrap(),m["source_initial_event_hash"].as_str().unwrap(),&f.document.source_schema_sha256).unwrap();f.document_bytes=encoded(&serde_json::to_value(&f.document).unwrap());f
    }
    fn store(&self) -> Store {
        Store::create(&self.path, "generation").unwrap()
    }
    fn command(&self) -> Envelope {
        let sha = hash(&self.document_bytes);
        Envelope {
            schema_version: 2,
            command_id: "install-opening".into(),
            expected_head: Some(core::target_genesis("generation").unwrap()),
            preconditions: BTreeMap::from([
                (core::CURRENT_KEY.into(), 0),
                (format!("authority_handoff:{sha}"), 0),
                (
                    format!("authority_source:{}", self.document.source_authority_sha256),
                    0,
                ),
                ("budget:alpha".into(), 0),
                ("lab:control".into(), 0),
            ]),
            command_type: "authority.handoff_install".into(),
            payload: json!({"handoff_sha256":sha}),
        }
    }
    fn prepare(&self, store: &Store) -> lab_store::handoff::VerifiedHandoffCommand {
        store
            .stage_handoff(&self.document_bytes, &self.original)
            .unwrap();
        let HandoffAdmission::Pending(s) = store.handoff_admission(&self.command()).unwrap() else {
            panic!("opening")
        };
        s.verify(&self.profile, |source, document| {
            assert_eq!(source, self.original);
            assert_eq!(document, &self.document);
            Ok(ArchiveCheck {
                exported: self.exported.clone(),
                audit: self.audit.clone(),
                manifest: self.manifest.clone(),
            })
        })
        .unwrap()
    }
}

pub(crate) struct Seed {
 _source:Fixture,
 pub(crate) store:Store,
 pub(crate) handoff:core::HandoffData,
}
impl Seed {
 pub(crate) fn new()->Self {
  let source=Fixture::new();let mut store=source.store();store.execute_handoff(source.prepare(&store)).unwrap();
  let entity=store.entity(core::CURRENT_KEY).unwrap().unwrap();
  let current:core::CurrentData=serde_json::from_value(entity.data).unwrap();
  let data=store.entity(&format!("authority_handoff:{}",current.handoff_id)).unwrap().unwrap();
  let handoff=serde_json::from_value(data.data).unwrap();
  Self{_source:source,store,handoff}
 }
}
#[test]
fn generated_staged_seed_retains_real_source_artifacts_without_policy(){
 let seed=Seed::new();assert!(seed.store.entity(&format!("existing_host_staged_policy_current:{}",seed.handoff.handoff_id)).unwrap().is_none());
 seed.store.verify().unwrap();
}

pub(crate) struct ProvenanceSeed {
 pub(crate) seed:Seed,
 pub(crate) controls:BTreeMap<String,Vec<u8>>,
 pub(crate) activation:lab_core::activation::ActivationDocument,
 pub(crate) fence:lab_core::activation::FenceBinding,
}
impl ProvenanceSeed {
 pub(crate) fn new(boot_id:&str)->Self { Self::at(boot_id,None) }
 pub(crate) fn at(boot_id:&str,target:Option<&std::path::Path>)->Self {Self::at_from(boot_id,target,None)}
 pub(crate) fn at_from(boot_id:&str,target:Option<&std::path::Path>,original:Option<SourceFixtureBytes>)->Self {
  let mut source=match original{Some(input)=>Fixture::from_supported_bytes(input),None=>Fixture::supported_schema()};
  if let Some(path)=target { assert!(!path.exists(),"generated Store destination must be new");source.path=path.into(); }
  let metadata:Value=serde_json::from_slice(&source.manifest).unwrap();
  let (controls,activation,fence,opening,id)=crate::activation_provenance::generated_fixture_for_source(crate::activation_provenance::GeneratedSource{
   opening:&source.document,audit:&source.audit,manifest:&source.manifest,database_bytes:source.original.len()as u64,initial_event_id:metadata["source_initial_event_id"].as_str().unwrap(),initial_event_hash:metadata["source_initial_event_hash"].as_str().unwrap(),boot_id,
  });
  source.document=opening;source.document_bytes=encoded(&serde_json::to_value(&source.document).unwrap());source.audit=controls["source_audit"].clone();source.manifest=controls["export_manifest"].clone();
  let mut store=source.store();store.execute_handoff(source.prepare(&store)).unwrap();
  let handoff=serde_json::from_value(store.entity(&format!("authority_handoff:{id}")).unwrap().unwrap().data).unwrap();
  Self{seed:Seed{_source:source,store,handoff},controls,activation,fence}
 }
}
#[test]
fn generated_provenance_seed_joins_actual_source_before_serialization(){
 let p=ProvenanceSeed::new("01234567-89ab-cdef-0123-456789abcdef");p.seed.store.verify().unwrap();
 assert_eq!(p.activation.source_authority_sha256,p.seed.handoff.document.source_authority_sha256);
 assert_eq!(p.activation.budget_id,"alpha");
 assert!(p.seed.store.entity(&format!("authority_activation_current:{}",p.seed.handoff.handoff_id)).unwrap().is_none());
}

/// Test-only bytes for protected installation by the Linux parent harness.
/// This produces no activation capability; the real verifier/channel still run.
pub(crate) struct MixedBootstrap {
 pub(crate) sender:Vec<u8>,
 pub(crate) selection:Vec<u8>,
 pub(crate) enrollment:crate::activation::Enrollment,
}
impl ProvenanceSeed {
 pub(crate) fn bind_mixed_target(&mut self,episode:&std::path::Path,sources:&std::path::Path,work_root:&std::path::Path)->MixedBootstrap {
  use std::os::unix::fs::MetadataExt;
  let (sender,selection)=crate::activation::retained_mixed_fixture_corpus(&self.seed.store.private_archives,episode,sources,work_root).unwrap();
  assert_eq!(self.seed.store.private_archives.put(&selection).unwrap().sha256,hash(&selection));
  let metadata=fs::metadata(work_root).unwrap();assert!(metadata.is_dir());
  let target=crate::activation::TargetEnrollment {capability_id:"staged-owned-tiny".into(),
   adapter_config:crate::activation::FilePin{path:crate::tiny_release::MIXED_SENDER_PATH.into(),sha256:hash(&sender)},
   work_root:crate::activation::DirectoryIdentity{path:work_root.into(),device:metadata.dev(),inode:metadata.ino()}};
  let records=self.seed.store.activation_source_records().unwrap();
  let enrollment=crate::activation::Enrollment {schema_version:1,profile:"linux_operational_enrollment_v1".into(),handoff_id:self.seed.handoff.handoff_id.clone(),source_records_sha256:crate::activation::source_records_sha256(&records).unwrap(),targets:vec![target.clone()]};
  self.activation.schema_version=3;self.activation.profile=lab_core::activation::STAGED_TINY_PROFILE.into();
  self.activation.obligation_mapping_sha256=enrollment.source_records_sha256.clone();
  self.activation.enrollment_sha256=hash(&encoded(&serde_json::to_value(&enrollment).unwrap()));
  self.activation.capabilities=vec![lab_core::activation::Capability::Tiny {capability_id:target.capability_id.clone(),adapter_release_sha256:crate::tiny_release::MIXED_TRAIN.into(),evaluation_release_sha256:Some(crate::tiny_release::MIXED_DRAW.into()),target_enrollment_sha256:crate::activation::target_sha256(&target).unwrap(),maximum_timeout_seconds:300,maximum_input_bytes:16*1024*1024,maximum_output_bytes:16*1024*1024,maximum_reservation_nano_usd:lab_accounting::Money::ZERO}];
  lab_core::activation::validate_document(&self.activation).unwrap();
  self.controls.insert("document".into(),encoded(&serde_json::to_value(&self.activation).unwrap()));
  self.controls.insert("enrollment".into(),encoded(&serde_json::to_value(&enrollment).unwrap()));
  MixedBootstrap{sender,selection,enrollment}
 }
 /// Install files at these returned exact paths with root custody in the parent.
 /// Layout and client bytes must originate from that harness's actual identities.
 pub(crate) fn protected_bundle(&self,checker_client:Vec<u8>,collector_client:Vec<u8>,layout:Vec<u8>)->BTreeMap<PathBuf,Vec<u8>> {
  let root=std::path::Path::new("/opt/onesesh-staged-fixture/control");
  let mut files=BTreeMap::new();
  let pin=|name:&str,bytes:&[u8]|json!({"path":root.join(format!("{name}.json")),"sha256":hash(bytes)});
  for (name,bytes) in &self.controls {files.insert(root.join(format!("{name}.json")),bytes.clone());}
  let mut provenance=serde_json::Map::new();
  for spec in crate::activation_provenance::REQUIRED_EVIDENCE {
   let bytes=&self.controls[spec.name];
   if let Some(relative)=spec.capture_path {files.insert(std::path::Path::new("/root-drill/staged-capture").join(relative),bytes.clone());}
   else if !["retirement_plan","retirement_receipt","retirement_completion"].contains(&spec.name) {provenance.insert(spec.name.into(),pin(spec.name,bytes));}
  }
  let config=json!({"schema_version":2,"profile":"fixed_linux_retirement_checker_v1",
   "document":pin("document",&self.controls["document"]),"enrollment":pin("enrollment",&self.controls["enrollment"]),
   "retirement_plan":pin("retirement_plan",&self.controls["retirement_plan"]),"retirement_receipt":pin("retirement_receipt",&self.controls["retirement_receipt"]),"retirement_completion":pin("retirement_completion",&self.controls["retirement_completion"]),
   "capture_root":"/root-drill/staged-capture","work_root":"/root-drill/staged-work","python":null,"fixture_access":null,
   "checker_client":pin("checker-client",&checker_client),"host_collector_client":pin("collector-client",&collector_client),"target_layout":pin("target-layout",&layout),"production_provenance":provenance});
  files.insert(root.join("checker-client.json"),checker_client);files.insert(root.join("collector-client.json"),collector_client);files.insert(root.join("target-layout.json"),layout);files.insert(root.join("verifier.json"),encoded(&config));files
 }
}

impl ProvenanceSeed {
 /// Disposable test planner only: reads actual current versions; does not
 /// manufacture evidence or write Store entities. Missing future keys are CAS0.
 pub(crate) fn command(&self,id:&str,kind:&str,payload:Value,absent:impl IntoIterator<Item=String>)->Envelope {
  let mut query=self.seed.store.connection.prepare("SELECT key,version FROM entities ORDER BY key").unwrap();
  let rows=query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))).unwrap();
  let mut preconditions:BTreeMap<String,u64>=rows.map(|row|{let(k,v)=row.unwrap();(k,u64::try_from(v).unwrap())}).collect();
  for k in absent {preconditions.entry(k).or_insert(0);}
  Envelope{schema_version:2,command_id:id.into(),command_type:kind.into(),expected_head:Some(self.seed.store.info().unwrap().head),preconditions,payload}
 }
 pub(crate) fn activation_command(&self)->Envelope {
  let id=lab_core::activation::document_id(&self.activation).unwrap();
  self.command("activate-staged-fixture","authority.handoff_activate",json!({"activation_sha256":id}),[
   format!("authority_activation_current:{}",self.seed.handoff.handoff_id),format!("authority_activation:{id}")])
 }
 pub(crate) fn activation_snapshot(&self)->crate::activation::ActivationSnapshot {
  match self.seed.store.activation_admission(&self.activation_command()).unwrap(){crate::activation::ActivationAdmission::Pending(s)=>s,_=>panic!("fixture activation already committed")}
 }
 pub(crate) fn staged_enrollment_command(&self,policy:&lab_core::existing_host::staged::PolicyEnvelopeV5)->Envelope {
  policy.validate_shape().unwrap();let raw=encoded(&serde_json::to_value(policy).unwrap());
  let published=self.seed.store.private_archives.put(&raw).unwrap();assert_eq!(published.sha256,hash(&raw));
  self.staged_enrollment_declaration_command(policy)
 }
 pub(crate) fn staged_enrollment_declaration_command(&self,policy:&lab_core::existing_host::staged::PolicyEnvelopeV5)->Envelope {
  policy.validate_shape().unwrap();let id=hash(&encoded(&serde_json::to_value(policy).unwrap()));
  let h=&self.seed.handoff.handoff_id;
  let window=policy.window_policy.operating_window.as_ref().unwrap();
  self.command("enroll-staged-fixture",lab_core::existing_host::staged::ENROLL_COMMAND,json!({"policy_sha256":id}),[
   format!("existing_host_staged_policy_current:{h}"),format!("existing_host_policy_current:{h}"),format!("inherited_exposure_current:{h}"),
   format!("existing_host_staged_policy:{id}"),format!("existing_host_storage:{id}"),window.entity_key()])
 }
}

pub(crate) struct StagedPolicyInputs {
 pub(crate) installed_worker:lab_core::existing_host::staged::InstalledWorkerContractV1,
 pub(crate) storage:lab_core::existing_host::StorageBindingV2,
 pub(crate) window:lab_core::existing_host::operating_window::Binding,
 pub(crate) standing_authority_sha256:String,
 pub(crate) collector_release_sha256:String,
 pub(crate) resource_package_sha256:String,
 pub(crate) sender_sha256:String,
 pub(crate) retained_bytes_per_execution:u64,
 pub(crate) authorized_host_until_unix_seconds:u64,
}
impl ProvenanceSeed {
 /// Declared bounded test policy; identities derive from actual committed
 /// activation/source. Owned physical/resource producer must still qualify it.
 pub(crate) fn staged_policy_template(&self,input:StagedPolicyInputs)->lab_core::existing_host::staged::PolicyEnvelopeV5 {
  use lab_core::existing_host::{self as host,staged};
  let h=&self.seed.handoff.handoff_id;
  let selection=self.command("read-source-for-fixture-policy",staged::ENROLL_COMMAND,json!({"policy_sha256":"0".repeat(64)}),[
   format!("existing_host_staged_policy_current:{h}"),format!("existing_host_policy_current:{h}"),format!("inherited_exposure_current:{h}")]);
  let bindings=staged::runtime::capture(&selection,&crate::SqlReader(&self.seed.store.connection)).unwrap();
  let source=lab_core::exposure::source_inventory(&bindings.source).unwrap();
  let active:lab_core::activation::ActivationData=serde_json::from_value(bindings.activation.data).unwrap();
  assert_eq!(active.document,self.activation);assert!(matches!(active.document.schema_version,3|4));
  let Some(lab_core::activation::Capability::Tiny{capability_id,adapter_release_sha256,evaluation_release_sha256,target_enrollment_sha256,maximum_timeout_seconds,maximum_input_bytes,maximum_output_bytes,..})=active.document.capabilities.iter().find(|c|matches!(c,lab_core::activation::Capability::Tiny{..})) else{panic!("one actual paired Tiny capability")};
  assert_eq!(input.storage.reserved_baseline_preparation_collection_bytes,host::PROOF_PUBLICATION_PARTITION_BYTES);
  let scratch_limit_bytes=planned_scratch_limit(&input.installed_worker,&input.sender_sha256);
  let policy=staged::PolicyEnvelopeV5{schema_version:5,profile:staged::POLICY_PROFILE.into(),resource_profile:staged::MEMORY_PROOF_PROFILE.into(),window_policy:host::PolicyDocument{
   schema_version:4,profile:host::PROFILE_V4.into(),handoff_id:h.clone(),source_inventory_sha256:lab_core::exposure::digest(&source).unwrap(),budget_id:active.document.budget_id.clone(),activation_id:active.activation_id,activation_current_version:bindings.activation_current.version,
   capability_id:capability_id.clone(),target_enrollment_sha256:target_enrollment_sha256.clone(),adapter_release_sha256:adapter_release_sha256.clone(),evaluation_release_sha256:evaluation_release_sha256.clone(),sender_config_sha256:input.sender_sha256,
   standing_authority_sha256:input.standing_authority_sha256,collector_release_sha256:input.collector_release_sha256,resource_evidence_sha256:input.resource_package_sha256,
   maximum_timeout_seconds:*maximum_timeout_seconds,maximum_input_bytes:*maximum_input_bytes,maximum_output_bytes:*maximum_output_bytes,maximum_scope_entries:2,
   scratch_limit_bytes,retention_allocation_bytes:input.storage.reserved_baseline_preparation_collection_bytes.checked_add(input.storage.new_lifecycle_capacity_bytes).unwrap(),proof_publication_partition_bytes:host::PROOF_PUBLICATION_PARTITION_BYTES,retained_bytes_per_execution:input.retained_bytes_per_execution,command_metadata_bytes:64*1024,
   valid_from_unix_seconds:input.window.valid_from_unix_seconds,valid_until_unix_seconds:input.window.valid_until_unix_seconds,authorized_host_until_unix_seconds:input.authorized_host_until_unix_seconds,storage_v2:Some(input.storage),operating_window:Some(input.window)}};
  policy.validate_shape().unwrap();policy
 }
}

pub(crate) struct ResearchFixture {pub(crate) specification:String,pub(crate) instrument:String,pub(crate) request:String}
impl ProvenanceSeed {
 fn science_command(&self,id:&str,kind:&str,payload:Value)->Envelope {
  let extra=["session:staged-session","investigation:staged-investigation","execution_scope:staged-scope","operational_scope:staged-scope","execution:staged-execution","attempt:staged-attempt","operational_execution:staged-execution","existing_host_allocation:staged-execution"].into_iter().map(str::to_owned)
   .chain(["spec","instrument","request","input-training","input-checkpoint"].into_iter().map(|s|format!("scientific_grant:staged-{s}")))
   .chain([format!("existing_host_staged_use:{id}"),format!("inherited_exposure_current:{}",self.seed.handoff.handoff_id)]);
  let mut command=self.command(id,kind,payload,extra);
  command.preconditions.retain(|k,_|!k.starts_with("reserved_paid_"));
  command
 }
 pub(crate) fn execute_prepared(&mut self,c:&Envelope)->Result<crate::Receipt,lab_core::LabError>{
  match self.seed.store.execution_admission(c)?{crate::execution::ExecutionAdmission::Pending(s)=>{let verified=s.verify()?;self.seed.store.execute_execution(verified)},crate::execution::ExecutionAdmission::Retained(r)=>Ok(r)}
 }
 /// Opaque generated inputs exercise admission and failure/collection, never
 /// claim successful numerical execution. The child must not send them to a worker.
 pub(crate) fn prepare_scientific_scope(&mut self)->ResearchFixture {
  let plan=hash(b"generated owned-admission fixture plan; no worker execution");
  for(id,kind,payload)in[
   ("fixture-session","session.create",json!({"session_id":"staged-session"})),
   ("fixture-investigation","investigation.create",json!({"session_id":"staged-session","investigation_id":"staged-investigation","question":"Qualify owned admission and retained failure without executing worker"})),
   ("fixture-plan","plan.accept",json!({"investigation_id":"staged-investigation","plan_sha256":plan})),
   ("fixture-mode","investigation.mode",json!({"investigation_id":"staged-investigation","mode":"execution"})),
   ("fixture-unpause","lab.pause",json!({"paused":false}))] {
    let c=self.science_command(id,kind,payload);self.seed.store.execute(&c).unwrap();
   }
  let training=self.seed.store.artifacts().put(b"generated opaque training; not numerical data").unwrap();
  let checkpoint=self.seed.store.artifacts().put(b"generated opaque checkpoint; not a trained model").unwrap();
  let instrument=self.seed.store.artifacts().put(&encoded(&json!({"schema_version":1,"profile":"tiny_revision_cpu_v1","adapter_release_sha256":crate::tiny_release::MIXED_TRAIN,"timeout_seconds":30,
   "inputs":[{"role":"training_data","artifact_sha256":training.sha256,"size_bytes":training.bytes,"grant_id":"staged-input-training"},{"role":"checkpoint","artifact_sha256":checkpoint.sha256,"size_bytes":checkpoint.bytes,"grant_id":"staged-input-checkpoint"}],
   "outputs":tiny_output_contract()["outputs"].clone()}))).unwrap().sha256;
  let request=self.seed.store.artifacts().put(&encoded(&json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train","files":[{"name":"training_data","path":"training_data.artifact","sha":training.sha256},{"name":"checkpoint","path":"checkpoint.artifact","sha":checkpoint.sha256}],"parameters":{"updates":1}}))).unwrap().sha256;
  let specification=self.seed.store.artifacts().put(b"Generated admission boundary; no numerical claim").unwrap().sha256;
  for(id,sha)in[("spec",specification.clone()),("instrument",instrument.clone()),("request",request.clone()),("input-training",training.sha256),("input-checkpoint",checkpoint.sha256)] {
   let c=self.science_command(&format!("fixture-grant-{id}"),"science.grant",json!({"grant_id":format!("staged-{id}"),"investigation_id":"staged-investigation","artifact_sha256":sha,"active":true}));
   match self.seed.store.scientific_admission(&c).unwrap(){crate::scientific::ScientificAdmission::Pending(s)=>{let v=s.verify().unwrap();self.seed.store.execute_scientific(v).unwrap();},_=>panic!("fresh generated grant")}
  }
  let scope=self.seed.store.artifacts().put(&encoded(&json!({"schema_version":1,"investigation_id":"staged-investigation","plan_sha256":plan,"budget_id":self.seed.handoff.document.budget_id,"entries":[{"specification_sha256":specification,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","maximum_reservation_nano_usd":0,"grant_ids":["staged-spec","staged-instrument","staged-request","staged-input-training","staged-input-checkpoint"]}]}))).unwrap().sha256;
  let c=self.science_command("fixture-scope","execution.scope_admit",json!({"scope_id":"staged-scope","investigation_id":"staged-investigation","scope_sha256":scope}));self.assert_staged_local_exposure_window(&c);self.execute_prepared(&c).unwrap();
  ResearchFixture{specification,instrument,request}
 }
 pub(crate) fn claim_research(&mut self,f:&ResearchFixture)->Envelope {
  let c=self.science_command("fixture-submit","execution.submit",json!({"execution_id":"staged-execution","attempt_id":"staged-attempt","scope_id":"staged-scope","specification_sha256":f.specification,"instrument_sha256":f.instrument,"request_sha256":f.request,"resource_class":"cpu","reservation_nano_usd":0,"replication_of":null}));self.execute_prepared(&c).unwrap();
  let c=self.science_command("fixture-claim","attempt.claim",json!({"attempt_id":"staged-attempt","worker_id":"staged-worker"}));self.execute_prepared(&c).unwrap();
  self.science_command("fixture-consume","attempt.consume_start",json!({"attempt_id":"staged-attempt","worker_id":"staged-worker"}))
 }
 pub(crate) fn collect_research(&mut self,completion:crate::local::LocalCompletion)->crate::Receipt {
  let c=self.command("fixture-collect","attempt.collect_local",json!({"attempt_id":"staged-attempt","collection_id":"staged-collection"}),["local_collection:staged-collection".into()]);
  let receipt=match self.seed.store.local_collection_admission(&c,completion).unwrap(){crate::local::LocalCollectionAdmission::Pending(s)=>{let v=s.publish().unwrap();self.seed.store.execute_execution(v).unwrap()},crate::local::LocalCollectionAdmission::Retained(r)=>r};
  // Replay the exact frozen command, not a new envelope with refreshed CAS.
  // The retained receipt path needs no fabricated second LocalCompletion.
  let head=self.seed.store.info().unwrap().head;
  match self.seed.store.execution_admission(&c).unwrap(){crate::execution::ExecutionAdmission::Retained(r)=>assert_eq!(serde_json::to_value(r).unwrap(),serde_json::to_value(&receipt).unwrap()),_=>panic!("duplicate collection must retain receipt")}
  assert_eq!(self.seed.store.info().unwrap().head,head);receipt
 }
 pub(crate) fn settle_research(&mut self)->crate::Receipt {
  let c=self.command("fixture-settle","execution.settle_local",json!({"execution_id":"staged-execution"}),std::iter::empty());self.execute_prepared(&c).unwrap()
 }
}

#[test]
#[ignore="requires explicit generated nonzero source fixture; no historical source"]
fn generated_nonzero_seed_retains_uncertain_imported_obligation(){
 let path=PathBuf::from(std::env::var_os("ONESESH_GENERATED_OBLIGATION_SEED").unwrap());
 let read=|name:&str|fs::read(path.join(name)).unwrap();
 let p=ProvenanceSeed::at_from("01234567-89ab-cdef-0123-456789abcdef",None,Some(SourceFixtureBytes{original:read("original.sqlite3"),exported:read("logical.sqlite3"),audit:read("audit.json"),manifest:read("manifest.json")}));
 assert_eq!(p.seed.handoff.imported_execution_ids.len(),1);
 for id in &p.seed.handoff.imported_execution_ids {assert!(p.seed.store.entity(&format!("imported_obligation:{id}")).unwrap().is_some());}
 let budget=lab_core::execution::budget(&crate::SqlReader(&p.seed.store.connection),&p.seed.handoff.document.budget_id).unwrap().1;
 assert_eq!(budget.totals.reserved_nano_usd.get(),250);
 assert_eq!(lab_core::handoff::imported_capacity_count(&crate::SqlReader(&p.seed.store.connection),lab_core::execution::ResourceClass::Cpu).unwrap(),1);
 p.seed.store.verify().unwrap();
}

impl ProvenanceSeed {
 /// Compare before/after the zero-cost qualification lifecycle. New positive
 /// cost or reservation would require comparing inherited attribution instead.
 pub(crate) fn imported_preservation_snapshot(&self)->Value {
  let mut rows=BTreeMap::new();
  for id in &self.seed.handoff.imported_execution_ids {
   let k=format!("imported_obligation:{id}");rows.insert(k.clone(),self.seed.store.entity(&k).unwrap().unwrap());
  }
  for class in ["cpu","gpu","investigator"] {
   let k=format!("imported_capacity:{class}");if let Some(row)=self.seed.store.entity(&k).unwrap(){rows.insert(k,row);}
  }
  let budget=lab_core::execution::budget(&crate::SqlReader(&self.seed.store.connection),&self.seed.handoff.document.budget_id).unwrap().1;
  json!({"inherited_rows":rows,"budget_totals":budget.totals})
 }
}

impl ProvenanceSeed {
 /// Uses ordinary commands after a real start. This revokes new work without
 /// erasing the original allocation or inherited uncertain obligations.
 pub(crate) fn revoke_and_pause_research(&mut self) {
  use lab_core::existing_host::staged::runtime as staged;
  let (_,_,policy)=staged::current(&crate::SqlReader(&self.seed.store.connection)).unwrap().unwrap();
  let preserved=self.imported_preservation_snapshot();
  let immutable_key=format!("{}:{}",staged::POLICY,policy.policy_sha256);
  let original=self.seed.store.entity(&immutable_key).unwrap();
  let allocation=self.seed.store.entity("existing_host_allocation:staged-execution").unwrap();
  assert!(allocation.is_some(),"real start must retain its allocation");
  // capture_selection requires a version even when inherited exposure is
  // honestly absent; command() otherwise inventories only existing entities.
  let exposure_key=format!("inherited_exposure_current:{}",self.seed.handoff.handoff_id);
  let exposure_before=self.seed.store.entity(&exposure_key).unwrap();
  let c=self.command("fixture-revoke",staged::REVOKE,json!({"policy_sha256":policy.policy_sha256}),[exposure_key.clone()]);
  assert_eq!(c.preconditions.get(&exposure_key),Some(&exposure_before.as_ref().map_or(0,|e|e.version)));
  self.execute_prepared(&c).unwrap();
  let c=self.command("fixture-pause","lab.pause",json!({"paused":true}),std::iter::empty());self.seed.store.execute(&c).unwrap();
  assert_eq!(self.seed.store.entity(&immutable_key).unwrap(),original);
  assert_eq!(self.seed.store.entity("existing_host_allocation:staged-execution").unwrap(),allocation);
  assert_eq!(self.imported_preservation_snapshot(),preserved);
  assert_eq!(self.seed.store.entity(&exposure_key).unwrap(),exposure_before);
  // Revocation is not expiry: the runtime driver must separately wait for and
  // assert the actual fixed deadline before describing a post-expiry collect.
 }
}

impl ProvenanceSeed {
 /// Generated observation metadata only. The Linux parent installs the real
 /// socket and fills its identities; the unchanged client acquires freshness.
 pub(crate) fn generated_checker_fixture(&self,image:&crate::held_self_image::SelfImageFact)->(crate::retired_source_checker::ClientEnrollment,crate::retired_source_checker::ObservedResponse) {
  use crate::retired_source_checker::{ClientEnrollment,ExpectedBindings,FileIdentity,ObservedResponse};
  assert_eq!(self.fence.boot_id,image.boot_id);
  let d=&self.activation;
  let e=ExpectedBindings{activation_sha256:lab_core::activation::document_id(d).unwrap(),enrollment_sha256:d.enrollment_sha256.clone(),target_generation:d.target_generation.clone(),target_release_sha256:d.target_release_sha256.clone(),checker_config_sha256:hash(b"generated root checker fixture configuration; not actual source retirement"),checker_release_sha256:d.verifier_sha256.clone(),daemon_executable_sha256:image.sha256.clone(),boot_id:image.boot_id.clone(),retirement_plan_sha256:d.retirement_plan_sha256.clone(),retirement_receipt_sha256:d.retirement_receipt_sha256.clone(),retirement_completion_sha256:d.retirement_completion_sha256.clone(),source_fence_fingerprint_sha256:self.fence.source_fence_fingerprint_sha256.clone()};
  let client=ClientEnrollment{schema_version:1,profile:"retired_source_checker_client_v1".into(),socket_path:"/run/onesesh-staged-fixture-checker/check.sock".into(),socket_identity:FileIdentity{device:0,inode:0},socket_directory_identity:FileIdentity{device:0,inode:0},client_uid:image.uid,client_gid:image.gid,timeout_seconds:5,expected:e.clone()};
  let response=ObservedResponse{schema_version:1,profile:"retired_source_check_response_v1".into(),status:"observed".into(),nonce:"0".repeat(64),command_request_sha256:"0".repeat(64),activation_sha256:e.activation_sha256,enrollment_sha256:e.enrollment_sha256,checker_config_sha256:e.checker_config_sha256,checker_release_sha256:e.checker_release_sha256,target_generation:e.target_generation,target_release_sha256:e.target_release_sha256,daemon_executable_sha256:e.daemon_executable_sha256,boot_id:e.boot_id,retirement_plan_sha256:e.retirement_plan_sha256,retirement_receipt_sha256:e.retirement_receipt_sha256,retirement_completion_sha256:e.retirement_completion_sha256,source_fence_fingerprint_sha256:e.source_fence_fingerprint_sha256,access_observation_sha256:hash(b"explicit generated source-access observation"),started_monotonic_ns:0,completed_monotonic_ns:0,current_selected_access_closed:true,full_archive_rehashed:false,outer_terminal_authenticated_by_enrollment:true,authority_activated:false,dispatch_authorized:false};
  (client,response)
 }
}

impl ProvenanceSeed {
 /// Consuming restart: old writer is dropped before opening its exact database.
 /// Keep the generated source holder alive until replay validation completes.
 pub(crate) fn reopen_and_verify(self) {let _=self.reopened_and_verified();}
 pub(crate) fn reopened_and_verified(self)->Self {
  let inherited=self.imported_preservation_snapshot();
  let before=self.seed.store.info().unwrap();
  let path=PathBuf::from(self.seed.store.connection.path().unwrap());
  let Seed{store,handoff,_source}=self.seed;
  drop(store);
  let reopened=Store::open(&path,&before.generation).unwrap();
  assert_eq!(reopened.info().unwrap().head,before.head);
  reopened.verify().unwrap();
  let p=Self{seed:Seed{store:reopened,handoff,_source},controls:self.controls,activation:self.activation,fence:self.fence};
  assert_eq!(p.imported_preservation_snapshot(),inherited);
  p
 }
}

/// Shared declaration for canonical capacity planning and the actual instrument.
/// The unchanged publication_bound adds receipt and atomic-publication overhead.
pub(crate) fn tiny_output_contract()->Value {
 json!({"schema_version":1,"profile":crate::local::PROFILE,"outputs":[
  {"slot":"adapter_result","maximum_bytes":8192,"required_on_success":true},
  {"slot":"manifest","maximum_bytes":8192,"required_on_success":true}]})
}
fn planned_scratch_limit(worker:&lab_core::existing_host::staged::InstalledWorkerContractV1,sender:&str)->u64 {
 assert_eq!(worker.schema_version,1);assert_eq!(worker.profile,"installed_tiny_create_inspect_start_v1");
 assert_eq!(worker.sender_configuration_sha256,sender);assert!(worker.maximum_scratch_bytes>0);
 worker.maximum_scratch_bytes
}
#[test]
fn generated_plan_uses_installed_scratch_and_complete_output_contract(){
 let h="a".repeat(64);
 let mut worker:lab_core::existing_host::staged::InstalledWorkerContractV1=serde_json::from_value(json!({"schema_version":1,"profile":"installed_tiny_create_inspect_start_v1","worker_release_sha256":h,"sender_configuration_sha256":h,"image_id":format!("sha256:{h}"),"create_inspect_start_contract_sha256":h,"maximum_memory_bytes":2147483648u64,"maximum_scratch_bytes":80*1024*1024u64,"maximum_pids":64})).unwrap();
 assert_eq!(planned_scratch_limit(&worker,&h),80*1024*1024);
 worker.maximum_scratch_bytes+=4096;assert_eq!(planned_scratch_limit(&worker,&h),80*1024*1024+4096);
 assert!(std::panic::catch_unwind(||planned_scratch_limit(&worker,&"b".repeat(64))).is_err());
 let limits=crate::local::publication_bound(&encoded(&tiny_output_contract())).unwrap();
 assert_eq!(limits.maximum_payload_bytes,163840);assert_eq!(limits.maximum_files,6);
}

impl ProvenanceSeed {
 /// Runs only after genuine owned enrollment in the integrated Linux child.
 /// Negative readers are read-only views: the authoritative Store is unchanged.
 fn assert_staged_local_exposure_window(&self,c:&Envelope){
  use lab_core::{StateReader,exposure::{self as exposure,AdmissionWindow},existing_host::staged::runtime as staged};
  let reader=crate::SqlReader(&self.seed.store.connection);
  let before=self.imported_preservation_snapshot();let head=self.seed.store.info().unwrap().head;
  let exposure_key=format!("inherited_exposure_current:{}",self.seed.handoff.handoff_id);
  let honest_exposure=self.seed.store.entity(&exposure_key).unwrap();
  let (pointer,_,data)=staged::current(&reader).unwrap().unwrap();
  let d=&data.document.window_policy;
  let window=exposure::new_work_window(&reader,c).unwrap().unwrap();
  assert_eq!(window,AdmissionWindow::ExistingHostLocal{policy_sha256:data.policy_sha256,valid_from_unix_seconds:d.valid_from_unix_seconds,valid_until_unix_seconds:d.valid_until_unix_seconds});
  exposure::check_time(&window,d.valid_from_unix_seconds).unwrap();
  assert!(exposure::check_time(&window,d.valid_until_unix_seconds).is_err());
  assert!(exposure::check_time(&window,d.valid_from_unix_seconds-1).is_err());
  struct View<'a,R>{base:&'a R,key:String,replacement:Option<lab_core::Entity>}
  impl<R:StateReader> StateReader for View<'_,R>{fn entity(&self,key:&str)->Result<Option<lab_core::Entity>,lab_core::LabError>{if key==self.key{Ok(self.replacement.clone())}else{self.base.entity(key)}}}
  let missing=View{base:&reader,key:pointer.key.clone(),replacement:None};
  assert!(exposure::new_work_window(&missing,c).is_err());
  let mut no_selection=c.clone();no_selection.preconditions.remove(&pointer.key);
  assert!(exposure::new_work_window(&missing,&no_selection).is_err());
  let mut revoked=pointer.clone();revoked.data["active"]=json!(false);
  assert!(exposure::new_work_window(&View{base:&reader,key:pointer.key.clone(),replacement:Some(revoked)},c).is_err());
  let mut stale=c.clone();*stale.preconditions.get_mut(&pointer.key).unwrap()+=1;
  assert!(exposure::new_work_window(&reader,&stale).is_err());
  let mut unrelated=c.clone();unrelated.command_type="admin_registry.scope_admit".into();
  assert!(staged::selected(&unrelated,&reader).unwrap().is_none());
  assert!(exposure::new_work_window(&reader,&unrelated).is_err());
  assert_eq!(self.seed.store.entity(&exposure_key).unwrap(),honest_exposure);
  assert_eq!(self.imported_preservation_snapshot(),before);assert_eq!(self.seed.store.info().unwrap().head,head);
 }
}


/// Test-only transfer of writer custody. The source holder survives a real
/// daemon interval; there is no Store handle until the daemon has terminated.
pub(crate) struct SuspendedSeed {
 source:Fixture,handoff:core::HandoffData,controls:BTreeMap<String,Vec<u8>>,
 activation:lab_core::activation::ActivationDocument,fence:lab_core::activation::FenceBinding,
 path:PathBuf,before:crate::StoreInfo,inherited:Value,
}
impl ProvenanceSeed {
 pub(crate) fn suspend(self)->SuspendedSeed {
  let before=self.seed.store.info().unwrap();let inherited=self.imported_preservation_snapshot();
  let path=PathBuf::from(self.seed.store.connection.path().unwrap());
  let Seed{store,handoff,_source}=self.seed;drop(store);
  SuspendedSeed{source:_source,handoff,controls:self.controls,activation:self.activation,fence:self.fence,path,before,inherited}
 }
}
impl SuspendedSeed {
 /// Caller first terminates and waits for the real daemon. Store::open enforces
 /// the sole-writer lock; it cannot overlap the daemon or rewind its commits.
 pub(crate) fn resume(self)->ProvenanceSeed {
  let store=Store::open(&self.path,&self.before.generation).unwrap();
  let now=store.info().unwrap();assert!(now.sequence>=self.before.sequence);
  if now.sequence==self.before.sequence {assert_eq!(now.head,self.before.head);} else if self.before.sequence>0 {
   let previous:String=store.connection.query_row("SELECT head FROM events WHERE sequence=?1",[i64::try_from(self.before.sequence).unwrap()],|r|r.get(0)).unwrap();
   assert_eq!(previous,self.before.head,"daemon must extend the suspended event history");
  }
  store.verify().unwrap();
  let seed=ProvenanceSeed{seed:Seed{store,handoff:self.handoff,_source:self.source},controls:self.controls,activation:self.activation,fence:self.fence};
  assert_eq!(seed.imported_preservation_snapshot(),self.inherited);
  seed
 }
}

#[test]
fn suspended_seed_allows_verified_extension_and_preserves_imported_facts(){
 let p=ProvenanceSeed::new("01234567-89ab-cdef-0123-456789abcdef");
 let command=p.command("suspended-fixture-pause","lab.pause",json!({"paused":true}),["lab:control".into()]);
 let suspended=p.suspend();
 let mut other=Store::open(&suspended.path,&suspended.before.generation).unwrap();
 other.execute(&command).unwrap();drop(other);
 let p=suspended.resume();assert!(p.seed.store.entity("lab:control").unwrap().is_some());
}

impl ProvenanceSeed {
 /// Pure generated declaration from actual committed/current records. No writes,
 /// source qualification, credential reads or paid capability construction.
 pub(crate) fn paid_session_declaration(&self,capability_id:&str,investigator_id:&str,context_id:&str,
 initial_request_sha256:&str,sender_bytes:&[u8],issuer_bytes:&[u8],from:u64,until:u64,turns:u32)
 ->(lab_core::reserved_paid::EnrollmentDocument,Vec<u8>){
  use lab_core::{activation as a,reserved_paid as p,execution as ex,exposure};
  let reader=crate::SqlReader(&self.seed.store.connection);
  let (pointer,active)=a::require_active(&reader).unwrap().unwrap();
  assert_eq!(active.document.schema_version,4);assert_eq!(active.document.profile,a::COMPOSITE_PROFILE);
  let (_,_,exposure)=exposure::current(&reader).expect("read actual paid exposure")
   .expect("ordinary complete exposure admission is required before paid session declaration");
  let (_,budget)=ex::budget(&reader,&active.document.budget_id).unwrap();
  let cap=active.document.capabilities.iter().find(|c|c.id()==capability_id).unwrap();
  let a::Capability::Provider{adapter_release_sha256,account_reference,target_enrollment_sha256,cost_bound_policy_sha256,
   maximum_timeout_seconds,maximum_request_bytes,maximum_output_tokens,minimum_reservation_nano_usd,maximum_reservation_nano_usd,..}=cap else{panic!("selected Provider capability")};
  assert_eq!(hash(issuer_bytes),*cost_bound_policy_sha256);assert_eq!(minimum_reservation_nano_usd,maximum_reservation_nano_usd);
  let issuer:Value=serde_json::from_slice(issuer_bytes).unwrap();
  assert_eq!(issuer["sender_config_sha256"],hash(sender_bytes));
  assert!(from>=issuer["valid_from_unix_seconds"].as_u64().unwrap()&&until<=issuer["valid_until_unix_seconds"].as_u64().unwrap());
  assert!(u64::from(turns)<=issuer["maximum_turns"].as_u64().unwrap());
  let owner=lab_core::investigator::session(&reader,investigator_id).unwrap().1;
  let (_,context)=lab_core::investigator::retained_context(&reader,context_id).unwrap();
  assert_eq!(owner.context_id,context_id);assert_eq!(context.request_sha256,initial_request_sha256);
  let mut d:p::EnrollmentDocument=serde_json::from_value(json!({"schema_version":1,"profile":p::PROFILE,
   "generation":active.document.target_generation,"handoff_id":active.document.handoff_id,"activation_id":active.activation_id,
   "activation_current_version":pointer.version,"budget_id":active.document.budget_id,
   "released_authority_nano_usd":budget.authority.released(),"retained_spent_floor_nano_usd":budget.totals.spent_nano_usd,
   "retained_hold_floor_nano_usd":budget.totals.reserved_nano_usd,"exposure_mapping_sha256":exposure.mapping_sha256,
   "source_inventory_sha256":exposure::digest(&exposure.source).unwrap(),"account_reference":account_reference,
   "workspace_id":null,"sender_config_sha256":hash(sender_bytes),"cost_policy_sha256":"0".repeat(64),
   "selection":{"kind":"session_provider","capability_id":capability_id,"target_enrollment_sha256":target_enrollment_sha256,
    "adapter_release_sha256":adapter_release_sha256,"maximum_output_tokens":maximum_output_tokens,
    "issuer_sha256":cost_bound_policy_sha256,"issuer_aggregate_reservation_nano_usd":issuer["aggregate_reservation_nano_usd"],
    "investigator_id":investigator_id,"context_id":context_id,"initial_request_sha256":initial_request_sha256,"maximum_turns":turns},
   "maximum_reservation_nano_usd":maximum_reservation_nano_usd,
   "aggregate_reservation_nano_usd":maximum_reservation_nano_usd.get().checked_mul(i64::from(turns)).unwrap(),
   "maximum_timeout_seconds":maximum_timeout_seconds,"maximum_request_bytes":maximum_request_bytes,"maximum_response_bytes":null,
   "valid_from_unix_seconds":from,"valid_until_unix_seconds":until})).unwrap();
  let mut template=serde_json::to_value(&d).unwrap();template.as_object_mut().unwrap().remove("cost_policy_sha256");
  let bytes=encoded(&json!({"schema_version":1,"profile":"fixed_direct_fable_session_policy_v1","issuer_sha256":cost_bound_policy_sha256,"enrollment_template":template}));
  d.cost_policy_sha256=hash(&bytes);p::validate_document(&d).unwrap();(d,bytes)
 }
}
