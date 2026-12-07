//! Genuine disposable Store transitions with explicitly INERT, feature-gated
//! source/activation/resource fixtures. No actual host, external effect, billing,
//! numerical Tiny execution or Modal acceptance is qualified by these tests.
#![cfg(feature = "activation-test-fixtures")]
#![recursion_limit = "256"]
#[path = "support/canonical_storage_lifecycle.rs"]
mod canonical_storage_lifecycle;
#[path = "support/window_transactional.rs"]
mod window_transactional;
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
        let audit = encoded(&json!({
            "schema_version":1,"profile":"legacy_authority_snapshot_audit_v1","private":true,
            "database_sha256":source_sha,"database_bytes":exported.len(),"logical_database_sha256":logical,
            "source":{"schema_version":1,"storage_schema_sha256":source_schema,"codec":codec,
                "event_head":source_head,"event_count":1,"command_event_joins":0,"paused":true,"authority_present_in_snapshot":true},
            "tables":{},
            "accounting":{"ceiling_nano_usd":100,"released_nano_usd":100,"nominal_hold_nano_usd":7,
                "effective_hold_nano_usd":7,"settled_debit_nano_usd":0,"available_nano_usd":93,"unreserved_liability_nano_usd":0,
                "spendable_authority_installed":false,"executions":[{
                    "execution_id":"legacy-execution","specification_id":"fixture-spec","resource":"cpu","status":"uncertain",
                    "original_reservation_nano_usd":7,"reservation_nano_usd":7,"settled_spend_nano_usd":null,
                    "known_cost_nano_usd":0,"settled_known_nano_usd":0,"unsettled_nano_usd":7,"effective_hold_nano_usd":7,
                    "needs_reconciliation":false,"accepted_result_id":null,"replication_of":null,"investigator_id":null,
                    "attempts":[{"attempt_id":"legacy-attempt","ordinal":1,"status":"uncertain","worker_id":"old-worker",
                        "lease_expires_at":null,"reservation_nano_usd":7,"settled":false,"known_cost_nano_usd":null,"outcome_ids":[]}]
                }]},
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

use lab_core::{activation as activation_core, existing_host as policy, LabError};
use lab_store::{
    activation::{self, ActivationAdmission, FixedOperationalVerifier},
    execution::{ExecutionAdmission, StartAdmission, VerifiedExecutionCommand},
    existing_host::{FixedExistingHostVerifier, PolicyAdmission},
    scientific::ScientificAdmission,
};
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PLAN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RELEASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap()
}
fn bytes<T: serde::Serialize>(v: &T) -> Vec<u8> {
    encoded(&value(v))
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn private_dir(p: &Path) {
    fs::create_dir_all(p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
}
fn private_file(p: &Path, b: &[u8]) -> activation::FilePin {
    fs::write(p, b).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    activation::FilePin {
        path: p.into(),
        sha256: hash(b),
    }
}
fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: Vec<String>) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .into_iter()
            .map(|k| {
                let v = store.entity(&k).unwrap().map_or(0, |e| e.version);
                (k, v)
            })
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn execution_proof(store: &Store, c: &Envelope) -> Result<VerifiedExecutionCommand, LabError> {
    match store.execution_admission(c)? {
        ExecutionAdmission::Pending(s) => s.verify(),
        ExecutionAdmission::Retained(_) => panic!("fresh proof expected"),
    }
}
fn execute(store: &mut Store, c: &Envelope) -> Result<lab_store::Receipt, LabError> {
    match store.execution_admission(c)? {
        ExecutionAdmission::Pending(s) => store.execute_execution(s.verify()?),
        ExecutionAdmission::Retained(r) => Ok(r),
    }
}
fn retain(store: &Store, v: &Value) -> String {
    store.artifacts().put(&encoded(v)).unwrap().sha256
}
struct Lookup<'a>(&'a Store);
impl lab_core::StateReader for Lookup<'_> {
    fn entity(&self, key: &str) -> Result<Option<lab_core::Entity>, LabError> {
        self.0.entity(key)
    }
}

struct Lab {
    original: Fixture,
    store: Store,
    handoff: core::HandoffData,
    operational: FixedOperationalVerifier,
    sender: String,
    activation_id: String,
    target_sha: String,
    document: policy::PolicyDocument,
    resources: policy::ResourceProof,
    evidence: Vec<u8>,
    policy_sha: String,
    spec: String,
    instrument: String,
    request: String,
    configuration_v2: Option<lab_store::existing_host::CollectorConfigurationV2>,
}
impl Lab {
    fn new() -> Self {
        Self::configured(false)
    }
    fn new_v2() -> Self {
        Self::configured(true)
    }
    fn configured(v2: bool) -> Self { Self::configured_window(v2, None) }
    fn configured_window(v2: bool, maximum: Option<u32>) -> Self {
        Self::configured_window_empty(v2, maximum, false)
    }
    fn configured_window_empty(v2: bool, maximum: Option<u32>, empty: bool) -> Self {
        let release = if maximum.is_some() { activation_core::MIXED_TRAIN } else { RELEASE };
        let original = if empty { window_transactional::empty_fixture() } else { Fixture::new() };
        let mut store = original.store();
        store.execute_handoff(original.prepare(&store)).unwrap();
        let (_, handoff) = core::current(&Lookup(&store)).unwrap().unwrap();
        // All activation controls are generated inert private fixtures. They
        // cannot be loaded without activation-test-fixtures and carry no paid
        // credentials, actual retirement claim or production target proof.
        let root = original
            ._temp
            .path()
            .canonicalize()
            .unwrap()
            .join("operational");
        private_dir(&root);
        let capture = root.join("capture");
        private_dir(&capture);
        private_dir(&capture.join("artifacts"));
        let work = root.join("work");
        private_dir(&work);
        let sender_pin = private_file(
            &root.join("sender.json"),
            &bytes(&if maximum.is_some() { json!({
                "schema_version":1,"profile":"test_fixture_paired_tiny_target_v1","work_root":work,
                "release":{"release_sha256":release,"evaluation_release_sha256":activation_core::MIXED_DRAW}
            }) } else { json!({
                "schema_version":1,"work_root":work,"release":{"release_sha256":release}
            }) }),
        );
        let m = fs::metadata(&work).unwrap();
        let target = activation::TargetEnrollment {
            capability_id: "tiny".into(),
            adapter_config: sender_pin.clone(),
            work_root: activation::DirectoryIdentity {
                path: work.clone(),
                device: m.dev(),
                inode: m.ino(),
            },
        };
        let target_sha = activation::target_sha256(&target).unwrap();
        let mut records = handoff
            .imported_execution_ids
            .iter()
            .map(|id| {
                store
                    .entity(&format!("imported_obligation:{id}"))
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        records.sort_by(|l, r| l.key.cmp(&r.key));
        let source_sha = activation::source_records_sha256(&records).unwrap();
        let enrollment = activation::Enrollment {
            schema_version: 1,
            profile: "test_fixture_operational_enrollment_v1".into(),
            handoff_id: handoff.handoff_id.clone(),
            source_records_sha256: source_sha.clone(),
            targets: vec![target],
        };
        let enrollment_pin = private_file(&root.join("enrollment.json"), &bytes(&enrollment));
        let plan = json!({"schema_version":1,"profile":"test_fixture_retirement_plan_v1",
            "source_authority_sha256":handoff.document.source_authority_sha256,
            "target_generation":"generation","target_release_sha256":handoff.document.target_release_sha256});
        let plan_pin = private_file(&root.join("plan.json"), &bytes(&plan));
        let manifest = json!({"profile":"test_fixture_capture_v1","source_database_sha256":handoff.document.source_original_sha256,
            "inventory_sha256":hash(b"[]")});
        let manifest_pin = private_file(&capture.join("capture.manifest.json"), &bytes(&manifest));
        let fence = activation_core::FenceBinding {
            retirement_plan_sha256: plan_pin.sha256.clone(),
            source_fence_fingerprint_sha256: digest(11),
            boot_id: "INERT-NOT-A-HOST-BOOT".into(),
            target_generation: "generation".into(),
            target_release_sha256: handoff.document.target_release_sha256.clone(),
        };
        let receipt = json!({"schema_version":1,"profile":"test_fixture_retirement_v1","plan_sha256":plan_pin.sha256,
            "capture_manifest_sha256":manifest_pin.sha256,"source_database_sha256":handoff.document.source_original_sha256,
            "source_logical_sha256":handoff.document.source_logical_sha256,"source_event_head":handoff.document.source_head,
            "source_event_count":handoff.document.source_sequence,"fence":fence});
        let receipt_pin = private_file(&root.join("receipt.json"), &bytes(&receipt));
        let terminal_pin = private_file(
            &root.join("terminal.json"),
            &bytes(&json!({
                "schema_version":1,"profile":"test_fixture_retirement_completion_v1",
                "retirement_receipt_sha256":receipt_pin.sha256,"terminal":"completed","exit_code":0
            })),
        );
        let access_pin = private_file(&root.join("access.json"), &bytes(&fence));
        let activation = activation_core::ActivationDocument {
            schema_version: if maximum.is_some() { 2 } else { 1 },
            profile: if maximum.is_some() { activation_core::PAIRED_TINY_PROFILE } else { activation_core::PROFILE }.into(),
            provenance_profile: "test_fixture_only_v1".into(),
            handoff_id: handoff.handoff_id.clone(),
            source_authority_sha256: handoff.document.source_authority_sha256.clone(),
            target_generation: "generation".into(),
            target_store_identity_sha256: handoff.document.target_store_identity_sha256.clone(),
            target_release_sha256: handoff.document.target_release_sha256.clone(),
            budget_id: "alpha".into(),
            retirement_plan_sha256: plan_pin.sha256.clone(),
            retirement_receipt_sha256: receipt_pin.sha256.clone(),
            retirement_completion_sha256: terminal_pin.sha256.clone(),
            capture_manifest_sha256: manifest_pin.sha256,
            custody_index_sha256: hash(b"[]"),
            obligation_mapping_sha256: source_sha,
            enrollment_sha256: enrollment_pin.sha256.clone(),
            verifier_sha256: hash(&bytes(
                &json!({"schema_version":1,"profile":"test_fixture_only_v1",
                "target_release_sha256":handoff.document.target_release_sha256,"python":null}),
            )),
            capabilities: vec![activation_core::Capability::Tiny {
                evaluation_release_sha256: maximum.map(|_| activation_core::MIXED_DRAW.into()),
                capability_id: "tiny".into(),
                adapter_release_sha256: release.into(),
                target_enrollment_sha256: target_sha.clone(),
                maximum_timeout_seconds: 60,
                maximum_input_bytes: 1024 * 1024,
                maximum_output_bytes: 1024 * 1024,
                maximum_reservation_nano_usd: lab_accounting::Money::new(10).unwrap(),
            }],
        };
        let activation_id = activation_core::document_id(&activation).unwrap();
        let document_pin = private_file(&root.join("document.json"), &bytes(&activation));
        let config_pin = private_file(
            &root.join("config.json"),
            &bytes(&json!({
                "schema_version":1,"profile":"test_fixture_only_v1","document":document_pin,"enrollment":enrollment_pin,
                "retirement_plan":plan_pin,"retirement_receipt":receipt_pin,"retirement_completion":terminal_pin,
                "capture_root":capture,"work_root":work,"fixture_access":access_pin
            })),
        );
        let operational = FixedOperationalVerifier::load(&config_pin.path).unwrap();
        let c = command(
            &store,
            "activate",
            "authority.handoff_activate",
            json!({"activation_sha256":activation_id}),
            vec![
                format!("authority_handoff:{}", handoff.handoff_id),
                format!("authority_activation_current:{}", handoff.handoff_id),
                format!("authority_activation:{activation_id}"),
                "budget:alpha".into(),
                "lab:control".into(),
            ],
        );
        let ActivationAdmission::Pending(s) = store.activation_admission(&c).unwrap() else {
            panic!("fresh activation")
        };
        store
            .execute_activation(s.verify(&operational).unwrap())
            .unwrap();
        let evidence =
            b"INERT generated aggregate scratch/headroom/backup closure; no actual host claim"
                .to_vec();
        let resources = policy::ResourceProof {
            profile: policy::FIXTURE_PROOF.into(),
            host_identity_sha256: digest(21),
            process_namespace_sha256: digest(22),
            immutable_runtime_sha256: digest(23),
            protected_path_network_sha256: digest(24),
            tmpfs_quota_sha256: digest(25),
            allocated_volume_sha256: digest(26),
            retention_backup_closure_sha256: digest(27),
            publication_guard_identity_sha256: digest(28),
            original_evidence_sha256: hash(&evidence),
            enforced_scratch_bytes: 64 * 1024 * 1024,
            measured_free_bytes: 1024 * 1024 * 1024,
            minimum_headroom_bytes: 128 * 1024 * 1024,
            observed_at_unix_seconds: now(),
        };
        let mut lab = Self {
            original,
            store,
            handoff,
            operational,
            sender: sender_pin.sha256,
            activation_id,
            target_sha,
            document: policy::PolicyDocument {
                schema_version: 1,
                profile: policy::PROFILE.into(),
                handoff_id: String::new(),
                source_inventory_sha256: digest(28),
                budget_id: "alpha".into(),
                activation_id: String::new(),
                activation_current_version: 1,
                capability_id: "tiny".into(),
                target_enrollment_sha256: String::new(),
                adapter_release_sha256: release.into(),
                sender_config_sha256: String::new(),
                standing_authority_sha256: digest(29),
                collector_release_sha256: digest(30),
                resource_evidence_sha256: hash(&evidence),
                maximum_timeout_seconds: 30,
                maximum_input_bytes: 1024 * 1024,
                maximum_output_bytes: 1024 * 1024,
                maximum_scope_entries: 2,
                scratch_limit_bytes: 64 * 1024 * 1024,
                retention_allocation_bytes: 512 * 1024 * 1024,
                proof_publication_partition_bytes: policy::PROOF_PUBLICATION_PARTITION_BYTES,
                retained_bytes_per_execution: 4 * 1024 * 1024,
                command_metadata_bytes: 64 * 1024,
                valid_from_unix_seconds: now().saturating_sub(1),
                valid_until_unix_seconds: now() + 3600,
                authorized_host_until_unix_seconds: now() + 3660,
                storage_v2: None,
                operating_window: None,
                evaluation_release_sha256: maximum.map(|_| activation_core::MIXED_DRAW.into()),
            },
            resources,
            evidence,
            policy_sha: digest(0),
            spec: String::new(),
            instrument: String::new(),
            request: String::new(),
            configuration_v2: None,
        };
        lab.document.handoff_id = lab.handoff.handoff_id.clone();
        lab.document.activation_id = lab.activation_id.clone();
        lab.document.target_enrollment_sha256 = lab.target_sha.clone();
        lab.document.sender_config_sha256 = lab.sender.clone();
        let c = lab.policy_command("inventory", "authority.existing_host_enroll");
        let PolicyAdmission::Pending(s) = lab.store.existing_host_admission(&c).unwrap() else {
            panic!("inventory snapshot")
        };
        lab.document.source_inventory_sha256 = hash(&bytes(&s.source_inventory().unwrap()));
        if v2 {
            let config = lab_store::existing_host::CollectorConfigurationV2 {
                schema_version: 2,
                profile: "test_fixture_existing_host_collector_configuration_v2".into(),
                collector_release_sha256: lab.document.collector_release_sha256.clone(),
                channel_enrollment_sha256: digest(40),
                standing_authority_sha256: lab.document.standing_authority_sha256.clone(),
                handoff_id: lab.handoff.handoff_id.clone(),
                activation_id: lab.activation_id.clone(),
                target_enrollment_sha256: lab.target_sha.clone(),
                physical_closure_evidence_sha256: digest(41),
                storage: lab_artifacts::PartitionedPublicationPlanV2 {
                    allocation_identity_sha256: digest(42),
                    baseline_ceiling: lab_artifacts::PublicationLimits {
                        maximum_payload_bytes: 256 * 1024 * 1024,
                        maximum_files: 4096,
                    },
                    preparation_growth: lab_artifacts::PublicationLimits {
                        maximum_payload_bytes: 256 * 1024,
                        maximum_files: 256,
                    },
                    old_collection_growth: lab_artifacts::PublicationLimits {
                        maximum_payload_bytes: 64 * 1024,
                        maximum_files: 64,
                    },
                    new_lifecycle_growth: lab_artifacts::PublicationLimits {
                        maximum_payload_bytes: if maximum.is_some() { 32 * 1024 * 1024 } else { 8 * 1024 * 1024 },
                        maximum_files: 256,
                    },
                },
                reserved_baseline_preparation_collection_bytes: 512 * 1024 * 1024,
                new_lifecycle_capacity_bytes: if maximum.is_some() { 32 * 1024 * 1024 } else { 8 * 1024 * 1024 },
            };
            lab.document.schema_version = 2;
            lab.document.profile = policy::PROFILE_V2.into();
            lab.document.storage_v2 = Some(config.storage_binding().unwrap());
            lab.document.proof_publication_partition_bytes =
                config.reserved_baseline_preparation_collection_bytes;
            lab.document.retention_allocation_bytes = config
                .reserved_baseline_preparation_collection_bytes
                + config.new_lifecycle_capacity_bytes;
            lab.resources.retention_backup_closure_sha256 =
                config.physical_closure_evidence_sha256.clone();
            lab.resources.allocated_volume_sha256 =
                config.storage.allocation_identity_sha256.clone();
            lab.configuration_v2 = Some(config);
        }
        if let Some(maximum) = maximum {
            lab.document.schema_version = 4;
            lab.document.profile = policy::PROFILE_V4.into();
            lab.document.operating_window = Some(policy::operating_window::Binding {
                schema_version: 1, profile: policy::operating_window::PROFILE.into(),
                generation: "generation".into(), window_id: "fixture-window".into(),
                manifest_sha256: digest(55), maximum_new_worker_starts: maximum,
                valid_from_unix_seconds: lab.document.valid_from_unix_seconds,
                valid_until_unix_seconds: lab.document.valid_until_unix_seconds,
            });
        }
        lab.stage_policy();
        lab
    }
    fn keys(&self, id: &str) -> Vec<String> {
        let mut keys = vec![
            core::CURRENT_KEY.into(),
            format!("authority_handoff:{}", self.handoff.handoff_id),
            "lab:control".into(),
            "budget:alpha".into(),
            format!("inherited_exposure_current:{}", self.handoff.handoff_id),
            format!("authority_activation_current:{}", self.handoff.handoff_id),
            format!("authority_activation:{}", self.activation_id),
            format!("existing_host_policy_current:{}", self.handoff.handoff_id),
            format!("existing_host_policy:{}", self.policy_sha),
            format!("existing_host_storage:{}", self.policy_sha),
            format!("existing_host_use:{id}"),
            "investigation:i".into(),
            "execution_scope:scope".into(),
            "operational_scope:scope".into(),
            "execution:e".into(),
            "attempt:a".into(),
            "operational_execution:e".into(),
            "operating_policy_current:active".into(),
            "operating_policy_use:a".into(),
            "existing_host_allocation:e".into(),
        ];
        keys.extend(
            self.handoff
                .imported_execution_ids
                .iter()
                .map(|id| format!("imported_obligation:{id}")),
        );
        keys.extend(
            [
                "spec",
                "instrument",
                "request",
                "input-training",
                "input-checkpoint",
            ]
            .iter()
            .map(|id| format!("scientific_grant:{id}")),
        );
        if let Some(window) = &self.document.operating_window { keys.push(window.entity_key()); }
        keys
    }
    fn command(&self, id: &str, kind: &str, payload: Value) -> Envelope {
        command(&self.store, id, kind, payload, self.keys(id))
    }
    fn policy_command(&self, id: &str, kind: &str) -> Envelope {
        self.command(id, kind, json!({"policy_sha256":self.policy_sha}))
    }
    fn stage_policy(&mut self) {
        self.policy_sha = if self.document.operating_window.is_some() {
            self.store.test_fixture_stage_window_policy(&bytes(&self.document), &self.resource_verifier()).unwrap()
        } else if self.configuration_v2.is_some() {
            self.store
                .stage_existing_host_policy_v2(&bytes(&self.document), &self.resource_verifier())
                .unwrap()
        } else {
            self.store
                .stage_existing_host_policy(&bytes(&self.document))
                .unwrap()
        };
        let archive = lab_artifacts::ArchiveStore::open(&PathBuf::from(format!(
            "{}.legacy-private",
            self.original.path.display()
        )))
        .unwrap();
        self.resources.publication_guard_identity_sha256 = if self.configuration_v2.is_some() {
            archive
                .partitioned_publication_status()
                .unwrap()
                .stable_identity_sha256
        } else {
            archive
                .publication_allowance_status()
                .unwrap()
                .stable_identity_sha256
        };
    }
    fn resource_verifier(&self) -> FixedExistingHostVerifier {
        if let Some(c) = &self.configuration_v2 {
            return FixedExistingHostVerifier::test_fixture_v2(
                self.resources.clone(),
                self.evidence.clone(),
                Duration::from_secs(30),
                c.clone(),
            )
            .unwrap();
        }
        FixedExistingHostVerifier::test_fixture(
            self.resources.clone(),
            self.evidence.clone(),
            Duration::from_secs(30),
        )
        .unwrap()
    }
    fn enroll(&mut self) -> lab_store::Receipt {
        let c = self.policy_command("enroll", "authority.existing_host_enroll");
        let PolicyAdmission::Pending(s) = self.store.existing_host_admission(&c).unwrap() else {
            panic!("fresh policy")
        };
        self.store
            .execute_existing_host_policy(s.verify(&self.resource_verifier()).unwrap())
            .unwrap()
    }
    fn revoke(&mut self) {
        let c = self.policy_command("revoke", "authority.existing_host_revoke");
        let PolicyAdmission::Pending(s) = self.store.existing_host_admission(&c).unwrap() else {
            panic!("fresh revoke")
        };
        self.store
            .execute_existing_host_policy(
                s.verify(&FixedExistingHostVerifier::unavailable()).unwrap(),
            )
            .unwrap();
    }
    fn initialize_science(&mut self) {
        for (id, kind, payload) in [
            ("session", "session.create", json!({"session_id":"s"})),
            (
                "investigation",
                "investigation.create",
                json!({"session_id":"s","investigation_id":"i","question":"Inert effects gate fixture"}),
            ),
            (
                "plan",
                "plan.accept",
                json!({"investigation_id":"i","plan_sha256":PLAN}),
            ),
            (
                "mode",
                "investigation.mode",
                json!({"investigation_id":"i","mode":"execution"}),
            ),
            ("unpause", "lab.pause", json!({"paused":false})),
        ] {
            let c = self.command(id, kind, payload);
            self.store.execute(&c).unwrap();
        }
        let training = self
            .store
            .artifacts()
            .put(b"generated opaque training")
            .unwrap();
        let checkpoint = self
            .store
            .artifacts()
            .put(b"generated opaque checkpoint")
            .unwrap();
        self.instrument = retain(
            &self.store,
            &json!({"schema_version":1,"profile":"tiny_revision_cpu_v1",
            "adapter_release_sha256":self.document.adapter_release_sha256,"timeout_seconds":30,
            "inputs":[{"role":"training_data","artifact_sha256":training.sha256,"size_bytes":training.bytes,"grant_id":"input-training"},
                {"role":"checkpoint","artifact_sha256":checkpoint.sha256,"size_bytes":checkpoint.bytes,"grant_id":"input-checkpoint"}],
            "outputs":[{"slot":"adapter_result","maximum_bytes":8192,"required_on_success":true},
                {"slot":"manifest","maximum_bytes":8192,"required_on_success":true}]}),
        );
        self.request = retain(
            &self.store,
            &json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train",
            "files":[{"name":"training_data","path":"training_data.artifact","sha":training.sha256},
                {"name":"checkpoint","path":"checkpoint.artifact","sha":checkpoint.sha256}],"parameters":{"updates":1}}),
        );
        self.spec = self
            .store
            .artifacts()
            .put(b"Generated local effects scope; no numerical claim")
            .unwrap()
            .sha256;
        for (id, sha) in [
            ("spec", self.spec.clone()),
            ("instrument", self.instrument.clone()),
            ("request", self.request.clone()),
            ("input-training", training.sha256),
            ("input-checkpoint", checkpoint.sha256),
        ] {
            let c = self.command(
                &format!("grant-{id}"),
                "science.grant",
                json!({"grant_id":id,"investigation_id":"i","artifact_sha256":sha,"active":true}),
            );
            let ScientificAdmission::Pending(s) = self.store.scientific_admission(&c).unwrap()
            else {
                panic!("grant")
            };
            self.store.execute_scientific(s.verify().unwrap()).unwrap();
        }
    }
    fn scope_command(&self, extra: Option<Value>, selected: bool) -> Envelope {
        let mut entries = vec![
            json!({"specification_sha256":self.spec,"instrument_sha256":self.instrument,"request_sha256":self.request,
            "resource_class":"cpu","maximum_reservation_nano_usd":0,
            "grant_ids":["spec","instrument","request","input-training","input-checkpoint"]}),
        ];
        if let Some(extra) = extra {
            entries.push(extra);
        }
        let sha = retain(
            &self.store,
            &json!({"schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"alpha","entries":entries}),
        );
        let mut c = self.command(
            "scope",
            "execution.scope_admit",
            json!({"scope_id":"scope","investigation_id":"i","scope_sha256":sha}),
        );
        if !selected {
            c.preconditions
                .retain(|k, _| !k.starts_with("existing_host_"));
        }
        c
    }
    fn scoped(&mut self) {
        self.initialize_science();
        let c = self.scope_command(None, true);
        execute(&mut self.store, &c).unwrap();
    }
    fn submit(&self) -> Envelope {
        self.command("submit","execution.submit",json!({"execution_id":"e","attempt_id":"a","scope_id":"scope",
        "specification_sha256":self.spec,"instrument_sha256":self.instrument,"request_sha256":self.request,
        "resource_class":"cpu","reservation_nano_usd":0,"replication_of":null}))
    }
    fn attempt(&self, id: &str, kind: &str) -> Envelope {
        self.command(id, kind, json!({"attempt_id":"a","worker_id":"w"}))
    }
    fn claimed(&mut self) {
        let c = self.submit();
        execute(&mut self.store, &c).unwrap();
        let c = self.attempt("claim", "attempt.claim");
        execute(&mut self.store, &c).unwrap();
    }
    fn fresh_start(&self, c: &Envelope) -> Result<VerifiedExecutionCommand, LabError> {
        execution_proof(&self.store, c)?
            .qualify_operational_start(&self.operational, &self.sender)?
            .qualify_existing_host_start(&self.resource_verifier())
    }
    fn reserved(&self) -> u64 {
        serde_json::from_value::<policy::StorageData>(
            self.store
                .entity(&format!("existing_host_storage:{}", self.policy_sha))
                .unwrap()
                .unwrap()
                .data,
        )
        .unwrap()
        .reserved_retention_bytes
    }
    fn inherited(&self) -> Vec<lab_core::Entity> {
        let mut v = self
            .handoff
            .imported_execution_ids
            .iter()
            .map(|id| {
                self.store
                    .entity(&format!("imported_obligation:{id}"))
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for resource in ["cpu", "gpu", "investigator"] {
            if let Some(e) = self
                .store
                .entity(&format!("imported_capacity:{resource}"))
                .unwrap()
            {
                v.push(e);
            }
        }
        v
    }
}

#[test]
fn inert_policy_changes_real_store_gate_without_bounding_or_resetting_inherited_liability() {
    let mut lab = Lab::new();
    let before = lab.inherited();
    let budget = lab.store.entity("budget:alpha").unwrap().unwrap();
    let receipt = lab.enroll();
    assert_eq!(receipt.outcome["financial_bound"], false);
    assert_eq!(receipt.outcome["modal_qualified"], false);
    let duplicate = lab.store.artifacts().put(&lab.evidence).unwrap();
    assert!(lab
        .store
        .require_public_artifact(&duplicate.sha256)
        .is_err());
    assert_eq!(lab.store.entity("budget:alpha").unwrap().unwrap(), budget);
    lab.scoped();
    lab.claimed();
    let c = lab.attempt("consume", "attempt.consume_start");
    let verified = lab.fresh_start(&c).unwrap();
    let StartAdmission::Fresh { permit, receipt } = lab.store.consume_start(verified).unwrap()
    else {
        panic!("one fresh permit")
    };
    assert_eq!(receipt.outcome["financial_bound"], false);
    assert_eq!(receipt.outcome["modal_qualified"], false);
    drop(permit); // No runtime invocation; consumption remains uncertain.
    assert_eq!(lab.inherited(), before);
    assert!(lab
        .store
        .entity(&format!(
            "inherited_exposure_current:{}",
            lab.handoff.handoff_id
        ))
        .unwrap()
        .is_none());
    let current = lab.store.entity("budget:alpha").unwrap().unwrap();
    assert_eq!(current.data, budget.data);
    assert_eq!(
        lab.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "start_consumed"
    );
    lab.store.verify().unwrap();
    let reserved = lab.reserved();
    let path = lab.original.path.clone();
    drop(lab.store);
    let reopened = Store::open(&path, "generation").unwrap();
    reopened.verify().unwrap();
    assert!(matches!(
        reopened.execution_admission(&c).unwrap(),
        ExecutionAdmission::Retained(_)
    ));
    assert_eq!(
        reopened
            .entity(&format!("existing_host_storage:{}", lab.policy_sha))
            .unwrap()
            .unwrap()
            .data["reserved_retention_bytes"],
        reserved
    );
}

#[test]
fn lifecycle_bytes_reserved_once_and_duplicate_submit_never_recharges() {
    let mut lab = Lab::new();
    lab.enroll();
    lab.scoped();
    let meta = lab.document.command_metadata_bytes;
    assert_eq!(lab.reserved(), meta);
    let c = lab.submit();
    let receipt = execute(&mut lab.store, &c).unwrap();
    let allocation = lab.reserved();
    assert_eq!(
        allocation,
        2 * meta + lab.document.retained_bytes_per_execution
    );
    assert_eq!(execute(&mut lab.store, &c).unwrap(), receipt);
    assert_eq!(lab.reserved(), allocation);
    let c = lab.attempt("claim", "attempt.claim");
    execute(&mut lab.store, &c).unwrap();
    assert_eq!(lab.reserved(), allocation + meta);
    let c = lab.attempt("consume", "attempt.consume_start");
    let v = lab.fresh_start(&c).unwrap();
    drop(lab.store.consume_start(v).unwrap());
    assert_eq!(lab.reserved(), allocation + 2 * meta);
    assert_eq!(
        lab.store
            .entity("existing_host_allocation:e")
            .unwrap()
            .unwrap()
            .version,
        1
    );
}

#[test]
fn no_proof_or_wrong_resource_or_sender_has_no_consumption_or_quota_change() {
    let mut lab = Lab::new();
    lab.enroll();
    lab.scoped();
    lab.claimed();
    let c = lab.attempt("consume", "attempt.consume_start");
    let before = lab.store.info().unwrap();
    let reserved = lab.reserved();
    let budget = lab.store.entity("budget:alpha").unwrap();
    assert!(lab
        .store
        .consume_start(execution_proof(&lab.store, &c).unwrap())
        .is_err());
    let op = execution_proof(&lab.store, &c)
        .unwrap()
        .qualify_operational_start(&lab.operational, &lab.sender)
        .unwrap();
    assert!(op
        .qualify_existing_host_start(&FixedExistingHostVerifier::unavailable())
        .is_err());
    assert!(execution_proof(&lab.store, &c)
        .unwrap()
        .qualify_operational_start(&lab.operational, &digest(31))
        .is_err());
    let mut proof = lab.resources.clone();
    proof.tmpfs_quota_sha256 = digest(32);
    let wrong = FixedExistingHostVerifier::test_fixture(
        proof,
        lab.evidence.clone(),
        Duration::from_secs(30),
    )
    .unwrap();
    let v = execution_proof(&lab.store, &c)
        .unwrap()
        .qualify_operational_start(&lab.operational, &lab.sender)
        .unwrap()
        .qualify_existing_host_start(&wrong)
        .unwrap();
    assert!(lab.store.consume_start(v).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    assert_eq!(lab.reserved(), reserved);
    assert_eq!(lab.store.entity("budget:alpha").unwrap(), budget);
    assert!(lab.store.receipt("consume").unwrap().is_none());
}

#[test]
fn ordinary_json_unavailable_verifier_and_incomplete_resource_closure_cannot_enroll() {
    let mut lab = Lab::new();
    let c = lab.policy_command("enroll", "authority.existing_host_enroll");
    let before = lab.store.info().unwrap();
    assert!(lab.store.execute(&c).is_err());
    let PolicyAdmission::Pending(s) = lab.store.existing_host_admission(&c).unwrap() else {
        panic!("pending")
    };
    assert!(s.verify(&FixedExistingHostVerifier::unavailable()).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    lab.resources.measured_free_bytes = lab.resources.minimum_headroom_bytes;
    let PolicyAdmission::Pending(s) = lab.store.existing_host_admission(&c).unwrap() else {
        panic!("pending")
    };
    assert!(s.verify(&lab.resource_verifier()).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    assert!(lab
        .store
        .entity(&format!(
            "existing_host_policy_current:{}",
            lab.handoff.handoff_id
        ))
        .unwrap()
        .is_none());
}

#[test]
fn unsupported_policy_replacement_never_resets_prior_retention_and_revocation_keeps_it() {
    let mut lab = Lab::new();
    lab.enroll();
    lab.scoped();
    lab.claimed();
    let retained = lab.reserved();
    let inherited = lab.inherited();
    lab.revoke();
    assert_eq!(lab.reserved(), retained);
    assert_eq!(lab.inherited(), inherited);
    let c = lab.attempt("consume", "attempt.consume_start");
    assert!(execution_proof(&lab.store, &c).is_err());
    lab.document.valid_until_unix_seconds += 10;
    lab.document.authorized_host_until_unix_seconds += 10;
    lab.stage_policy();
    let c = lab.policy_command("replacement", "authority.existing_host_enroll");
    let PolicyAdmission::Pending(s) = lab.store.existing_host_admission(&c).unwrap() else {
        panic!("pending")
    };
    let v = s.verify(&lab.resource_verifier()).unwrap();
    let before = lab.store.info().unwrap();
    assert!(lab.store.execute_existing_host_policy(v).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    lab.store.verify().unwrap();
}

#[test]
fn unselected_generic_and_mixed_scope_cannot_borrow_tiny_effect_assurance() {
    let mut lab = Lab::new();
    lab.enroll();
    lab.initialize_science();
    let before = lab.store.info().unwrap();
    let c = lab.scope_command(None, false);
    assert!(execute(&mut lab.store, &c).is_err());
    // Distinct, correctly granted opaque generic CPU instrument/request. The
    // policy checks every scope entry, rather than only the selected Tiny row.
    let generic = lab
        .store
        .artifacts()
        .put(b"generic CPU instrument")
        .unwrap()
        .sha256;
    let generic_request = lab
        .store
        .artifacts()
        .put(b"generic CPU request")
        .unwrap()
        .sha256;
    let generic_spec = lab
        .store
        .artifacts()
        .put(b"generic CPU spec")
        .unwrap()
        .sha256;
    let mut grant_ids = Vec::new();
    for (id, sha) in [
        ("generic-spec", generic_spec.clone()),
        ("generic-instrument", generic.clone()),
        ("generic-request", generic_request.clone()),
    ] {
        let mut c = lab.command(
            &format!("grant-{id}"),
            "science.grant",
            json!({"grant_id":id,"investigation_id":"i","artifact_sha256":sha,"active":true}),
        );
        c.preconditions.insert(format!("scientific_grant:{id}"), 0);
        let ScientificAdmission::Pending(s) = lab.store.scientific_admission(&c).unwrap() else {
            panic!("grant")
        };
        lab.store.execute_scientific(s.verify().unwrap()).unwrap();
        grant_ids.push(id);
    }
    let mut c=lab.scope_command(Some(json!({"specification_sha256":generic_spec,"instrument_sha256":generic,"request_sha256":generic_request,
        "resource_class":"cpu","maximum_reservation_nano_usd":0,"grant_ids":grant_ids})),true);
    for id in grant_ids {
        let k = format!("scientific_grant:{id}");
        c.preconditions
            .insert(k.clone(), lab.store.entity(&k).unwrap().unwrap().version);
    }
    let after_grants = lab.store.info().unwrap();
    assert!(execute(&mut lab.store, &c).is_err());
    assert_eq!(lab.store.info().unwrap(), after_grants);
    assert!(after_grants.sequence > before.sequence);
    assert!(lab.store.entity("execution_scope:scope").unwrap().is_none());
}

#[test]
fn policy_cas_grant_revocation_and_quota_exhaustion_fail_before_new_work() {
    let mut lab = Lab::new();
    lab.document.retention_allocation_bytes =
        policy::PROOF_PUBLICATION_PARTITION_BYTES + lab.document.retained_bytes_per_execution;
    lab.stage_policy();
    lab.enroll();
    lab.scoped();
    let mut c = lab.submit();
    let key = format!("existing_host_policy_current:{}", lab.handoff.handoff_id);
    c.preconditions.insert(key, 0);
    let before = lab.store.info().unwrap();
    assert!(execute(&mut lab.store, &c).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    let c = lab.submit();
    assert!(execute(&mut lab.store, &c).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    assert!(lab.store.entity("execution:e").unwrap().is_none());
    let c=lab.command("revoke-grant","science.grant",json!({"grant_id":"input-checkpoint","investigation_id":"i","artifact_sha256":
        lab.store.entity("scientific_grant:input-checkpoint").unwrap().unwrap().data["artifact_sha256"],"active":false}));
    let ScientificAdmission::Pending(s) = lab.store.scientific_admission(&c).unwrap() else {
        panic!("grant")
    };
    lab.store.execute_scientific(s.verify().unwrap()).unwrap();
    let c = lab.submit();
    assert!(execute(&mut lab.store, &c).is_err());
    assert!(lab.store.entity("attempt:a").unwrap().is_none());
}

#[test]
fn expired_enrollment_and_runtime_past_host_authorization_are_refused() {
    let mut lab = Lab::new();
    lab.document.valid_from_unix_seconds = 1;
    lab.document.valid_until_unix_seconds = 2;
    lab.stage_policy();
    let c = lab.policy_command("expired", "authority.existing_host_enroll");
    let before = lab.store.info().unwrap();
    let PolicyAdmission::Pending(s) = lab.store.existing_host_admission(&c).unwrap() else {
        panic!("pending")
    };
    assert!(s.verify(&lab.resource_verifier()).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    lab.document.valid_from_unix_seconds = now().saturating_sub(1);
    lab.document.valid_until_unix_seconds = now() + 60;
    lab.document.authorized_host_until_unix_seconds = lab.document.valid_until_unix_seconds;
    lab.stage_policy();
    let c = lab.policy_command("tail", "authority.existing_host_enroll");
    let PolicyAdmission::Pending(s) = lab.store.existing_host_admission(&c).unwrap() else {
        panic!("pending")
    };
    assert!(s.verify(&lab.resource_verifier()).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
}

#[test]
fn abandoned_preparations_keep_durable_publication_debits_without_canonical_quota_or_hold_changes()
{
    let mut lab = Lab::new();
    lab.enroll();
    lab.scoped();
    lab.claimed();
    let archive = lab_artifacts::ArchiveStore::open(&PathBuf::from(format!(
        "{}.legacy-private",
        lab.original.path.display()
    )))
    .unwrap();
    let before = archive.publication_allowance_status().unwrap();
    let info = lab.store.info().unwrap();
    let reserved = lab.reserved();
    let budget = lab.store.entity("budget:alpha").unwrap();
    for id in [
        "abandoned-proof-1",
        "abandoned-proof-2",
        "abandoned-proof-3",
    ] {
        let c = lab.attempt(id, "attempt.consume_start");
        let prepared = lab.fresh_start(&c).unwrap();
        drop(prepared);
        assert!(lab.store.receipt(id).unwrap().is_none());
    }
    let after = archive.publication_allowance_status().unwrap();
    assert!(after.publication_attempts >= before.publication_attempts + 3);
    assert!(after.charged_payload_bytes > before.charged_payload_bytes);
    assert_eq!(lab.store.info().unwrap(), info);
    assert_eq!(lab.reserved(), reserved);
    assert_eq!(lab.store.entity("budget:alpha").unwrap(), budget);
    assert_eq!(
        lab.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "dispatching"
    );
    lab.store.verify().unwrap();
    assert_eq!(
        lab_artifacts::ArchiveStore::open(archive.root())
            .unwrap()
            .publication_allowance_status()
            .unwrap(),
        after
    );
}

#[test]
fn v2_fresh_enrollment_original_is_separate_private_and_replayed_with_exact_policy() {
    let mut lab = Lab::new_v2();
    let before = lab.inherited();
    lab.enroll();
    let data: policy::PolicyData = serde_json::from_value(
        lab.store
            .entity(&format!("existing_host_policy:{}", lab.policy_sha))
            .unwrap()
            .unwrap()
            .data,
    )
    .unwrap();
    let fresh = data.enrollment_observation_v2.as_ref().unwrap();
    assert_ne!(fresh.original.sha256, data.evidence_original.sha256);
    assert_eq!(fresh.policy_sha256, lab.policy_sha);
    assert_eq!(fresh.package_sha256, lab.document.resource_evidence_sha256);
    assert_eq!(fresh.generation, "generation");
    assert_eq!(
        fresh.resource_proof_sha256,
        hash(&bytes(&data.resource_proof))
    );
    let archive = lab_artifacts::ArchiveStore::open(&PathBuf::from(format!(
        "{}.legacy-private",
        lab.original.path.display()
    )))
    .unwrap();
    let raw = archive.read(&fresh.original.sha256).unwrap();
    let duplicate = lab.store.artifacts().put(&raw).unwrap();
    assert!(lab
        .store
        .require_public_artifact(&duplicate.sha256)
        .is_err());
    lab.scoped();
    lab.claimed();
    let c = lab.attempt("consume", "attempt.consume_start");
    let prepared = lab.fresh_start(&c).unwrap();
    drop(lab.store.consume_start(prepared).unwrap());
    assert_eq!(lab.inherited(), before);
    lab.store.verify().unwrap();
    let path = lab.original.path.clone();
    drop(lab.store);
    let reopened = Store::open(&path, "generation").unwrap();
    reopened.verify().unwrap();
    assert!(matches!(
        reopened.execution_admission(&c).unwrap(),
        ExecutionAdmission::Retained(_)
    ));
}

#[test]
fn v2_preparation_exhaustion_and_revocation_preserve_original_and_lifecycle_collection_pools() {
    let mut lab = Lab::new_v2();
    lab.enroll();
    lab.scoped();
    lab.claimed();
    lab.revoke();
    let info = lab.store.info().unwrap();
    let budget = lab.store.entity("budget:alpha").unwrap();
    let old = lab.inherited();
    let archive = lab_artifacts::ArchiveStore::open(&PathBuf::from(format!(
        "{}.legacy-private",
        lab.original.path.display()
    )))
    .unwrap();
    let status = archive.partitioned_publication_status().unwrap();
    let left = status.plan.preparation_growth.maximum_payload_bytes
        - status.preparation_charged.maximum_payload_bytes;
    archive.put(&vec![0xf0; (left / 2) as usize]).unwrap();
    assert!(archive.put(b"unprotected new preparation").is_err());
    let imported = lab.handoff.imported_execution_ids[0].clone();
    lab.store
        .test_fixture_publish_old_collection_v2(
            &imported,
            "legacy-attempt",
            b"INERT retained original collection; no actual provider outcome",
        )
        .unwrap();
    lab.store
        .test_fixture_publish_lifecycle_v2(
            "e",
            b"INERT existing native lifecycle original; no completion claim",
        )
        .unwrap();
    assert!(lab
        .store
        .test_fixture_publish_old_collection_v2(&imported, "wrong-attempt", b"bad")
        .is_err());
    assert!(lab
        .store
        .test_fixture_publish_lifecycle_v2("missing-execution", b"bad")
        .is_err());
    let after = archive.partitioned_publication_status().unwrap();
    assert!(after.old_collection_charged.maximum_payload_bytes > 0);
    assert!(after.new_lifecycle_charged.maximum_payload_bytes > 0);
    assert_eq!(lab.store.info().unwrap(), info);
    assert_eq!(lab.store.entity("budget:alpha").unwrap(), budget);
    assert_eq!(lab.inherited(), old);
    lab.store.verify().unwrap();
}

#[test]
fn v2_unavailable_configuration_or_json_purpose_cannot_stage_or_authorize_protected_custody() {
    let mut lab = Lab::new_v2();
    let before = lab.store.info().unwrap();
    assert!(lab
        .store
        .stage_existing_host_policy(&bytes(&lab.document))
        .is_err());
    assert!(lab
        .store
        .stage_existing_host_policy_v2(
            &bytes(&lab.document),
            &FixedExistingHostVerifier::unavailable()
        )
        .is_err());
    let mut c = lab.policy_command("fake-purpose", "authority.existing_host_enroll");
    c.payload["purpose"] = json!("old_collection");
    assert!(lab.store.existing_host_admission(&c).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
    lab.enroll();
}

#[test]
fn v2_missing_or_corrupt_fresh_enrollment_original_refuses_historical_verification() {
    for damage in ["missing", "corrupt"] {
        let mut lab = Lab::new_v2();
        lab.enroll();
        let data: policy::PolicyData = serde_json::from_value(
            lab.store
                .entity(&format!("existing_host_policy:{}", lab.policy_sha))
                .unwrap()
                .unwrap()
                .data,
        )
        .unwrap();
        let fresh = data.enrollment_observation_v2.unwrap();
        let path = PathBuf::from(format!("{}.legacy-private", lab.original.path.display()))
            .join(fresh.original.sha256);
        if damage == "missing" {
            fs::remove_file(path).unwrap();
        } else {
            fs::write(
                path,
                b"INERT malformed wrong nonce/generation/policy substitute",
            )
            .unwrap();
        }
        assert!(lab.store.verify().is_err());
        assert_eq!(
            lab.store.entity("budget:alpha").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
            "7"
        );
    }
}

#[test]
fn v1_optional_v2_fields_stay_absent_and_remote_tiny_transport_never_reuses_local_assurance() {
    let mut lab = Lab::new();
    assert!(value(&lab.document).get("storage_v2").is_none());
    lab.enroll();
    assert!(lab
        .store
        .entity(&format!("existing_host_policy:{}", lab.policy_sha))
        .unwrap()
        .unwrap()
        .data
        .get("enrollment_observation_v2")
        .is_none());
    lab.scoped();
    let mut data: lab_core::execution::ScopeData = serde_json::from_value(
        lab.store
            .entity("execution_scope:scope")
            .unwrap()
            .unwrap()
            .data,
    )
    .unwrap();
    let entry = &mut data.document.entries[0];
    entry.remote_tiny_transport = Some(lab_core::remote::Instrument {
        schema_version: 1,
        profile: lab_core::remote::PROFILE.into(),
        transport_profile: lab_core::remote::TRANSPORT_PROFILE.into(),
        target: lab_core::remote::Target {
            sender_config_sha256: "1".repeat(64),
            deployment_sha256: "2".repeat(64),
            function_id: "fu-inert".into(),
            sandbox: None,
            worker_release_sha256: "3".repeat(64),
            image_manifest_sha256: "4".repeat(64),
            resource_profile_sha256: "5".repeat(64),
            output_checker_sha256: "6".repeat(64),
            resource_class: lab_core::execution::ResourceClass::Cpu,
            outputs: vec![lab_core::remote::OutputSlot {
                slot: "full_result".into(),
                maximum_bytes: 1024,
                required_on_success: true,
            }],
        },
        specification_sha256: entry.specification_sha256.clone(),
        request_sha256: entry.request_sha256.clone(),
        reservation_nano_usd: entry.maximum_reservation_nano_usd,
        invocation: lab_core::remote::ObjectRef {
            sha256: "7".repeat(64),
            size_bytes: 1,
        },
        prepared_request: lab_core::remote::ObjectRef {
            sha256: "8".repeat(64),
            size_bytes: 1,
        },
    });
    let c = lab.command(
        "remote-local-denial",
        "execution.scope_admit",
        json!({"scope_id":"scope","investigation_id":"i","scope_sha256":data.scope_sha256}),
    );
    let before = lab.store.info().unwrap();
    assert!(policy::check_scope(&c, &Lookup(&lab.store), "scope", &data.document, None).is_err());
    assert_eq!(lab.store.info().unwrap(), before);
}

/// Opt-in data setup for the compiled labd HTTP test. All verifier inputs are
/// inert, and the caller owns the temporary directory containing the new Store.
#[test]
#[ignore = "only the disposable policy HTTP test requests this generated Store"]
fn export_policy_http_fixture() {
    let destination = PathBuf::from(std::env::var_os("LABD_POLICY_FIXTURE_OUTPUT").unwrap());
    assert!(destination.is_absolute() && !destination.exists());
    let mut lab = Lab::new_v2();
    let enroll = lab.policy_command("enroll", "authority.existing_host_enroll");
    let receipt = lab.enroll();
    let revoke = lab.policy_command("http-revoke", "authority.existing_host_revoke");
    let pending = lab.policy_command("http-enroll", "authority.existing_host_enroll");
    lab.store.verify().unwrap();
    let data = json!({
        "db": lab.original.path, "generation": lab.store.info().unwrap().generation,
        "current": format!("existing_host_policy_current:{}",lab.handoff.handoff_id),
        "enroll": enroll, "receipt": receipt, "pending": pending, "revoke": revoke,
    });
    drop(lab.store);
    std::fs::write(&destination, encoded(&data)).unwrap();
    // Python created TMPDIR under pytest's disposable directory and needs the
    // on-disk originals at their original paths for independently checked replay.
    let _path = lab.original._temp.keep();
}

#[test]
fn paired_policy_requires_its_own_activation_and_keeps_one_partition() {
    let mut lab = Lab::new_v2();
    let before = lab.inherited();
    let legacy = lab.document.clone();
    let initial_budget = lab.store.entity("budget:alpha").unwrap();
    lab.document.adapter_release_sha256 = activation_core::MIXED_TRAIN.into();
    lab.document.evaluation_release_sha256 = Some(activation_core::MIXED_DRAW.into());
    assert!(policy::validate_policy(&lab.document, &lab.resources).is_err());
    lab.document.schema_version = 3;
    lab.document.profile = policy::PROFILE_V3.into();
    policy::validate_policy(&lab.document, &lab.resources).unwrap();
    assert_eq!(legacy.storage_v2, lab.document.storage_v2);
    assert_eq!(legacy.retention_allocation_bytes, lab.document.retention_allocation_bytes);
    let mut switched = lab.document.clone();
    switched.evaluation_release_sha256 = Some(activation_core::MIXED_TRAIN.into());
    assert!(policy::validate_policy(&switched, &lab.resources).is_err());
    let mut missing_storage = lab.document.clone();
    missing_storage.storage_v2 = None;
    assert!(policy::validate_policy(&missing_storage, &lab.resources).is_err());

    // A new protected policy publication cannot silently upgrade an existing
    // single-release activation or reset accounting for inherited work.
    lab.stage_policy();
    let cmd = lab.policy_command("attempt-pair", "authority.existing_host_enroll");
    let error = match lab.store.existing_host_admission(&cmd) {
        Ok(PolicyAdmission::Pending(p)) => match p.verify(&lab.resource_verifier()) {
            Ok(v) => lab.store.execute_existing_host_policy(v).unwrap_err(),
            Err(e) => e,
        },
        Ok(PolicyAdmission::Retained(_)) => panic!("unexpected retained policy"),
        Err(e) => e,
    };
    assert!(error.to_string().contains("exact activated Tiny capability"), "{error}");
    assert_eq!(lab.inherited(), before);
    assert_eq!(lab.store.entity("budget:alpha").unwrap(), initial_budget);
}

#[test]
fn supervised_operating_policy_install_replay_and_replacement_survive_restart() {
    use lab_core::operating_policy as operating;
    let mut lab = Lab::new();
    let active: activation_core::ActivationData = serde_json::from_value(
        lab.store.entity(&format!("authority_activation:{}", lab.activation_id))
            .unwrap().unwrap().data,
    ).unwrap();
    let mut document = operating::Document {
        schema_version: 1, profile: operating::PROFILE.into(),
        policy_id: "supervised-one".into(),
        generation: active.document.target_generation.clone(),
        activation_sha256: lab.activation_id.clone(),
        release_sha256: active.document.target_release_sha256.clone(),
        host_enrollment_sha256: active.document.enrollment_sha256.clone(),
        budget_id: active.document.budget_id.clone(),
        authority_reference_sha256: active.document.source_authority_sha256.clone(),
        capabilities: vec!["tiny".into()],
        maximum_investigators: 2, maximum_cpu_jobs: 1, maximum_gpu_jobs: 0,
        host_resource_allowance_sha256: None,
        result_storage: None,
        local_tiny_predecessor_policy_id: None,
    };
    let keys = |id: &str| vec![
        format!("authority_activation_current:{}", active.document.handoff_id),
        "lab:control".into(), "budget:alpha".into(),
        format!("operating_policy:{id}"), "operating_policy_current:active".into(),
    ];
    let before = lab.inherited();
    let budget = lab.store.entity("budget:alpha").unwrap();
    let first = command(&lab.store, "install-operating-one", operating::INSTALL,
                        value(&document), keys(&document.policy_id));
    let before_invalid = lab.store.info().unwrap();
    let mut unprovisioned = first.clone();
    unprovisioned.command_id = "install-without-canonical-storage".into();
    unprovisioned.payload["host_resource_allowance_sha256"] = json!("a".repeat(64));
    unprovisioned.payload["result_storage"] = json!({
        "plan_sha256": "b".repeat(64), "maximum_executions": 1
    });
    assert!(lab.store.execute(&unprovisioned).is_err());
    assert!(lab.store.receipt(&unprovisioned.command_id).unwrap().is_none());
    assert_eq!(lab.store.info().unwrap(), before_invalid);
    for field in ["authority_reference_sha256", "release_sha256", "host_enrollment_sha256"] {
        let mut changed = first.clone();
        changed.command_id = format!("invalid-{field}");
        changed.payload[field] = json!(digest(99));
        assert!(lab.store.execute(&changed).is_err(), "{field}");
        assert_eq!(lab.store.info().unwrap(), before_invalid);
    }
    let mut expanded = first.clone();
    expanded.command_id = "unactivated-capability".into();
    expanded.payload["capabilities"] = json!(["tiny", "unactivated"]);
    assert!(lab.store.execute(&expanded).is_err());
    assert_eq!(lab.store.info().unwrap(), before_invalid);
    let receipt = lab.store.execute(&first).unwrap();
    assert_eq!(operating::capacity(&Lookup(&lab.store), lab_core::execution::ResourceClass::Cpu).unwrap(), 1);
    assert_eq!(operating::capacity(&Lookup(&lab.store), lab_core::execution::ResourceClass::Gpu).unwrap(), 0);
    assert_eq!(operating::current(&Lookup(&lab.store)).unwrap().unwrap(), document);
    let before_read = lab.store.info().unwrap();
    assert_eq!(lab.store.operating_policy().unwrap().unwrap(), document);
    assert_eq!(lab.store.info().unwrap(), before_read);
    assert_eq!(receipt.outcome["dispatch_authorized"], false);
    assert_eq!(lab.store.execute(&first).unwrap(), receipt);
    document.policy_id = "supervised-two".into();
    let mut stale = command(&lab.store, "stale-operating", operating::INSTALL,
                            value(&document), keys(&document.policy_id));
    stale.preconditions.insert("operating_policy_current:active".into(), 0);
    assert!(lab.store.execute(&stale).is_err());
    let second = command(&lab.store, "install-operating-two", operating::INSTALL,
                         value(&document), keys(&document.policy_id));
    lab.store.execute(&second).unwrap();
    assert!(lab.store.entity("operating_policy:supervised-one").unwrap().is_some());
    assert_eq!(lab.store.entity("budget:alpha").unwrap(), budget);
    assert_eq!(lab.inherited(), before);
    lab.enroll();
    lab.scoped();
    let submission = lab.submit();
    execute(&mut lab.store, &submission).unwrap();
    let claim = lab.attempt("policy-blocked-claim", "attempt.claim");
    let before_claim = lab.store.info().unwrap();
    let error = execute(&mut lab.store, &claim).unwrap_err();
    assert!(error.to_string().contains("capacity"), "{error}");
    assert_eq!(lab.store.info().unwrap(), before_claim);
    assert_eq!(lab.inherited(), before);
    let path = lab.original.path.clone();
    drop(lab.store);
    let reopened = Store::open(&path, "generation").unwrap();
    assert_eq!(reopened.entity("operating_policy_current:active").unwrap().unwrap()
        .data["policy_id"], "supervised-two");
    assert_eq!(reopened.receipt(&first.command_id).unwrap().unwrap(), receipt);
}

/// Select a restriction on existing fixture authority; never grant new authority.
fn install_supervised_restriction(lab: &mut Lab, id: &str, cpu: u32) {
    use lab_core::operating_policy as operating;
    let active: activation_core::ActivationData = serde_json::from_value(
        lab.store.entity(&format!("authority_activation:{}", lab.activation_id))
            .unwrap().unwrap().data,
    ).unwrap();
    let pause = lab.command(&format!("pause-{id}"), "lab.pause", json!({"paused":true}));
    lab.store.execute(&pause).unwrap();
    let document = operating::Document {
        schema_version: 1, profile: operating::PROFILE.into(), policy_id: id.into(),
        generation: active.document.target_generation.clone(),
        activation_sha256: lab.activation_id.clone(),
        release_sha256: active.document.target_release_sha256.clone(),
        host_enrollment_sha256: active.document.enrollment_sha256.clone(),
        budget_id: active.document.budget_id.clone(),
        authority_reference_sha256: active.document.source_authority_sha256.clone(), capabilities: vec!["tiny".into()],
        maximum_investigators: 2, maximum_cpu_jobs: cpu, maximum_gpu_jobs: 0,
        host_resource_allowance_sha256: None,
        result_storage: None,
        local_tiny_predecessor_policy_id: None,
    };
    let install = command(&lab.store, &format!("install-{id}"), operating::INSTALL,
        value(&document), vec![
            format!("authority_activation_current:{}", active.document.handoff_id),
            "lab:control".into(), "budget:alpha".into(),
            format!("operating_policy:{id}"), "operating_policy_current:active".into(),
        ]);
    lab.store.execute(&install).unwrap();
}

#[test]
fn policy_replacement_blocks_prepared_start_without_losing_claim_or_obligation() {
    let mut lab = Lab::new();
    install_supervised_restriction(&mut lab, "initial", 2);
    lab.enroll();
    lab.scoped();
    lab.claimed();
    let consume = lab.attempt("consume-before-replacement", "attempt.consume_start");
    let prepared = lab.fresh_start(&consume).unwrap();
    let held = lab.store.entity("execution:e").unwrap();
    let attempt = lab.store.entity("attempt:a").unwrap();
    let budget = lab.store.entity("budget:alpha").unwrap();
    let inherited = lab.inherited();
    install_supervised_restriction(&mut lab, "restricted", 1);
    let resume = lab.command("resume-restricted", "lab.pause", json!({"paused":false}));
    lab.store.execute(&resume).unwrap();
    let head = lab.store.info().unwrap();
    assert!(lab.store.consume_start(prepared).is_err());
    // Re-preparation must honor capacity, independently of stale-version checks.
    let fresh = lab.attempt("consume-after-replacement", "attempt.consume_start");
    let error = match lab.fresh_start(&fresh) {
        Err(error) => error,
        Ok(proof) => match lab.store.consume_start(proof) {
            Err(error) => error,
            Ok(_) => panic!("restricted capacity authorized a start"),
        },
    };
    assert!(error.to_string().contains("capacity"), "{error}");
    assert_eq!(lab.store.info().unwrap(), head);
    assert_eq!(lab.store.entity("execution:e").unwrap(), held);
    assert_eq!(lab.store.entity("attempt:a").unwrap(), attempt);
    assert!(lab.store.entity("operating_policy_use:a").unwrap().is_none());
    assert_eq!(lab.store.entity("budget:alpha").unwrap(), budget);
    assert_eq!(lab.inherited(), inherited);
    let progress = lab.store.episode_return("s", "i").unwrap();
    let row = &progress["progress"]["executions"]["items"][0];
    assert_eq!(row["execution_id"], "e");
    assert_eq!(row["has_open_obligation"], true);
    assert_eq!(row["attempts"][0]["status"], "dispatching");
    assert_eq!(row["attempts"][0]["settled"], false);
    assert_eq!(lab.store.info().unwrap(), head);
    lab.store.verify().unwrap();
}

#[test]
fn policy_replacement_preserves_uncertain_start_and_cold_operator_visibility() {
    let mut lab = Lab::new();
    install_supervised_restriction(&mut lab, "initial", 2);
    lab.enroll();
    lab.scoped();
    lab.claimed();
    let consume = lab.attempt("consumed-start", "attempt.consume_start");
    let mut missing_policy_binding = consume.clone();
    missing_policy_binding.preconditions.remove("operating_policy_use:a");
    let before_invalid = lab.store.info().unwrap();
    assert!(lab.fresh_start(&missing_policy_binding).is_err());
    assert_eq!(lab.store.info().unwrap(), before_invalid);
    let proof = lab.fresh_start(&consume).unwrap();
    let StartAdmission::Fresh { permit, receipt } = lab.store.consume_start(proof).unwrap()
        else { panic!("fresh start required"); };
    let consumption = permit.ticket().operating_policy.clone().unwrap();
    assert_eq!(consumption.policy_id, "initial");
    assert_eq!(consumption.attempt_id, "a");
    assert_eq!(consumption.consumption_command_id, consume.command_id);
    assert_eq!(receipt.outcome["operating_policy_use"], value(&consumption));
    drop(permit); // Loss at the external-effect boundary does not prove no execution.
    let held = lab.store.entity("execution:e").unwrap();
    let inherited = lab.inherited();
    install_supervised_restriction(&mut lab, "restricted", 1);
    let before = lab.store.info().unwrap();
    let view = lab.store.episode_return("s", "i").unwrap();
    let row = &view["progress"]["executions"]["items"][0];
    assert_eq!(view["progress"]["lab_paused"], true);
    assert_eq!(row["execution_id"], "e");
    assert_eq!(row["has_open_obligation"], true);
    assert_eq!(row["attempts"][0]["status"], "start_consumed");
    assert_eq!(row["attempts"][0]["settled"], false);
    assert_eq!(row["attempts"][0]["operating_policy"], value(&consumption));
    assert!(row["attempts"][0]["collection"].is_null());
    assert_eq!(lab.store.entity("execution:e").unwrap(), held);
    assert_eq!(lab.inherited(), inherited);
    assert_eq!(lab.store.info().unwrap(), before);
    let path = lab.original.path.clone();
    drop(lab.store);
    let reopened = Store::open(&path, "generation").unwrap();
    assert_eq!(reopened.episode_return("s", "i").unwrap(), view);
    assert_eq!(reopened.receipt(&consume.command_id).unwrap().unwrap(), receipt);
    assert_eq!(lab_core::operating_policy::consumed(&Lookup(&reopened), "a").unwrap(), Some(consumption));
    assert!(matches!(reopened.execution_admission(&consume).unwrap(), ExecutionAdmission::Retained(_)));
    assert_eq!(reopened.info().unwrap(), before);
    reopened.verify().unwrap();
}

#[test]
fn revoked_authority_keeps_policy_inspectable_without_making_it_eligible() {
    let mut lab = Lab::new();
    install_supervised_restriction(&mut lab, "retained-policy", 1);
    let before = lab.store.operating_policy_inspection().unwrap();
    assert_eq!(before["activation_binding"], "matched");
    assert_eq!(before["unmet_prerequisites"], json!(["lab_paused"]));
    let reason = lab.store.retain_activation_reason(b"Generated test revocation").unwrap();
    let revoke = lab.command("revoke-operation", "authority.handoff_revoke", json!({
        "activation_id":lab.activation_id,"reason_sha256":reason
    }));
    let ActivationAdmission::Pending(pending) = lab.store.activation_admission(&revoke).unwrap()
        else { panic!("fresh revocation required"); };
    lab.store.execute_activation(pending.verify(&lab.operational).unwrap()).unwrap();
    let head = lab.store.info().unwrap();
    assert!(lab.store.operating_policy().is_err());
    let after = lab.store.operating_policy_inspection().unwrap();
    assert_eq!(after["policy"], before["policy"]);
    assert_eq!(after["activation_binding"], "unavailable");
    assert_eq!(after["unmet_prerequisites"], json!(["lab_paused", "operational_activation_unavailable"]));
    assert_eq!(after["job_eligibility"], "not_evaluated");
    assert_eq!(after["dispatch_authorized"], false);
    assert_eq!(lab.store.info().unwrap(), head);
    lab.store.verify().unwrap();
}

#[test]
fn selected_policy_rejects_all_separately_enrolled_effect_families_before_resolution() {
    let mut lab = Lab::new();
    install_supervised_restriction(&mut lab, "only-fixed-tiny", 2);
    lab.enroll();
    lab.scoped();
    let object = json!({"sha256":digest(22),"size_bytes":1});
    let administrative = json!({"kind":"admin_registry", "request_bytes":1, "instrument":{
        "schema_version":1,"profile":"generated","timeout_seconds":1,
        "maximum_request_bytes":1,"maximum_response_bytes":1,"purpose":{
            "enrollment_id":digest(23),"sender_config_sha256":digest(24),"cost_policy_sha256":digest(25),
            "declaration":{"schema_version":1,"profile":"generated","owner_id":"owner",
                "implementation_directive":object,"target":{"account_id":"generated","region":"generated",
                    "repository":"generated","platform":"generated","local_image_id":"generated",
                    "manifest_digest":digest(26),"config_digest":digest(27),"destination_tag":"generated"},
                "image_qualification_sha256":digest(28),"sender_source_sha256":digest(29),
                "permission_sha256":digest(30),"token_enrollment_sha256":digest(31),
                "token_principal_sha256":digest(32),"token_expiry_unix_seconds":1}}}});
    let provisioning = json!({"kind":"provisioning", "request_bytes":1, "instrument":{
        "schema_version":1,"profile":"generated","timeout_seconds":1,"maximum_request_bytes":1,
        "maximum_response_bytes":1,"purpose":{"enrollment_id":digest(23),"operation":"app_create",
            "declaration_sha256":digest(24),"account_reference":"generated","workspace_id":"generated",
            "sender_config_sha256":digest(25),"cost_policy_sha256":digest(26)}}});
    let tiny: Value = serde_json::from_slice(&lab.store.artifacts().read(&lab.instrument).unwrap()).unwrap();
    let sandbox = json!({"kind":"sandbox_tiny","instrument":tiny,"operation":"train","request_bytes":1,
        "transport":{"schema_version":2,"profile":"generated","transport_profile":"generated",
            "specification_sha256":digest(22),"request_sha256":digest(23),"reservation_nano_usd":0,
            "invocation":object,"prepared_request":object,"target":{
                "sender_config_sha256":digest(24),"deployment_sha256":digest(25),"function_id":"generated",
                "worker_release_sha256":digest(26),"image_manifest_sha256":digest(27),
                "resource_profile_sha256":digest(28),"output_checker_sha256":digest(29),
                "resource_class":"cpu","outputs":[]}}});
    let head = lab.store.info().unwrap();
    for effect in [administrative, provisioning, sandbox] {
        let binding: activation_core::EffectBinding = serde_json::from_value(json!({
            "specification_sha256":digest(20),"instrument_sha256":digest(21),"request_sha256":digest(22),
            "resource_class":"cpu","reservation_nano_usd":0,"effect":effect
        })).unwrap();
        let error = activation_core::check_effect(&Lookup(&lab.store), &binding).unwrap_err();
        // No enrollment/provisioning resolver may run before this family gate.
        assert_eq!(error, LabError::Conflict("effect family is not supported by installed operating policy".into()));
    }
    assert_eq!(lab.store.info().unwrap(), head);
}
