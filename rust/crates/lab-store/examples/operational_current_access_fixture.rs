//! Explicit generated opening for current-access integration qualification.
//! Off by default; no historical source or production activation is supported.
#![recursion_limit = "256"]
#[cfg(not(feature = "activation-test-fixtures"))]
fn main() {
    eprintln!("Generated opening fixtures are absent from this build");
    std::process::exit(2);
}
#[cfg(feature = "activation-test-fixtures")]
fn main() {
    fixture::run();
}
#[cfg(feature = "activation-test-fixtures")]
mod fixture {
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
        fn new(root: PathBuf, target_release: String) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            assert!(root.is_absolute() && !root.exists());
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let path = root.join("target.sqlite3");
            // Actual SQLite container, deliberately not claimed to be a genuine
            // legacy-runtime store by this inert callback fixture.
            let source = root.join("synthetic-source.sqlite3");
            let connection = rusqlite::Connection::open(&source).unwrap();
            connection.execute_batch("CREATE TABLE fixture(label TEXT); INSERT INTO fixture VALUES('inert verifier fixture');
                CREATE TABLE attempts(id TEXT PRIMARY KEY,execution_id TEXT NOT NULL);
                INSERT INTO attempts VALUES('legacy-attempt','legacy-execution');
                CREATE TABLE outcomes(id TEXT PRIMARY KEY,attempt_id TEXT NOT NULL,status TEXT,receipt TEXT,artifacts TEXT,
                    fingerprint TEXT,accepted INTEGER,anomaly INTEGER,actual_cost_nano_usd INTEGER);").unwrap();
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
                target_release_sha256: target_release,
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
        fn check(&self) -> ArchiveCheck {
            ArchiveCheck {
                exported: self.exported.clone(),
                audit: self.audit.clone(),
                manifest: self.manifest.clone(),
            }
        }
        fn prepare(&self, store: &Store) -> lab_store::handoff::VerifiedHandoffCommand {
            store
                .stage_handoff(&self.document_bytes, &self.original)
                .unwrap();
            let HandoffAdmission::Pending(snapshot) =
                store.handoff_admission(&self.command()).unwrap()
            else {
                panic!("fresh pending")
            };
            snapshot
                .verify(&self.profile, |source, document| {
                    assert_eq!(source, self.original);
                    assert_eq!(document, &self.document);
                    Ok(self.check())
                })
                .unwrap()
        }
    }

    fn write_private(path: &std::path::Path, bytes: &[u8]) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    pub fn run() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "--root");
        assert_eq!(args[2], "--target-release-sha256");
        lab_core::validate_digest(&args[3]).unwrap();
        let root = PathBuf::from(&args[1]);
        let f = Fixture::new(root.clone(), args[3].clone());
        let mut store = f.store();
        let verified = f.prepare(&store);
        let receipt = store.execute_handoff(verified).unwrap();
        assert_eq!(receipt.outcome["qualification"], "bookkeeping_only");
        let sources = store.activation_source_records().unwrap();
        let source = &sources[0];
        let imported_id = source.key.strip_prefix("imported_obligation:").unwrap();
        let observation = Envelope {
            schema_version: 2,
            command_id: "retained-original-observation".into(),
            expected_head: None,
            preconditions: BTreeMap::from([
                (source.key.clone(), source.version),
                ("imported_observation:retained-original".into(), 0),
            ]),
            command_type: "imported.observe".into(),
            payload: json!({"imported_id":imported_id,"source_attempt_id":"legacy-attempt","observation_id":"retained-original"}),
        };
        let budget = store.entity("budget:alpha").unwrap();
        let capacity = store.entity("imported_capacity:cpu").unwrap();
        let lab_store::activation::ActivationAdmission::Pending(snapshot) =
            store.activation_admission(&observation).unwrap()
        else {
            panic!("fresh generated observation");
        };
        let observed = store
            .execute_activation(snapshot.verify_control().unwrap())
            .unwrap();
        assert_eq!(observed.outcome["fresh_remote_outcome"], "unknown");
        assert_eq!(store.entity("budget:alpha").unwrap(), budget);
        assert_eq!(store.entity("imported_capacity:cpu").unwrap(), capacity);
        let opening = store
            .entity(&format!("authority_handoff:{}", hash(&f.document_bytes)))
            .unwrap()
            .unwrap();
        let report = json!({"schema_version":1,"profile":"generated_inert_operational_opening_v1",
        "generation":"generation","store_path":f.path,"handoff_id":hash(&f.document_bytes),
        "opening_document":f.document,"opening_entity":opening,"source_records":sources,
        "source_records_sha256":lab_store::activation::source_records_sha256(&sources).unwrap(),
        "info":store.info().unwrap(),"inert_archive_check":true,"actual_legacy_capture":false,
        "source_retired":false,"authority_activated":false,"dispatch_authorized":false});
        write_private(&root.join("opening.json"), &encoded(&report));
        write_private(
            &root.join("install-command.json"),
            &encoded(&serde_json::to_value(f.command()).unwrap()),
        );
        write_private(
            &root.join("retained-command.json"),
            &encoded(&serde_json::to_value(observation).unwrap()),
        );
        drop(store);
        println!(
            "{}",
            json!({"schema_version":1,"profile":"generated_inert_opening_builder_v1",
        "opening_sha256":hash(&encoded(&report)),"authority_activated":false,"dispatch_authorized":false})
        );
    }
}
