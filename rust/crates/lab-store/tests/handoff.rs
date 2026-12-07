//! Store capability/custody tests with an explicitly inert verifier callback.
//! The generated SQLite/report pair does not qualify the original auditor or
//! assert a host fence. Actual fixed-Python audit coverage belongs to service
//! integration; these fixtures test no-dispatch bookkeeping and recovery only.
#![recursion_limit = "256"]
use lab_core::{handoff as core, Envelope};
use lab_store::{
    handoff::{self, ArchiveCheck, HandoffAdmission, VerifierProfile},
    Store,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::PathBuf};

#[path = "support/reconciliation_observation.rs"]
mod reconciliation_observation;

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
        let HandoffAdmission::Pending(snapshot) = store.handoff_admission(&self.command()).unwrap()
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
    fn archive(&self, digest: &str) -> PathBuf {
        PathBuf::from(format!("{}.legacy-private", self.path.display())).join(digest)
    }
}
fn ordinary(kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: "ordinary".into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}

#[test]
fn stage_has_no_event_and_install_replay_restart_retain_the_opening() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let before = store.info().unwrap();
    let verified = fixture.prepare(&store);
    assert_eq!(store.info().unwrap(), before);
    let receipt = store.execute_handoff(verified).unwrap();
    assert_eq!(receipt.sequence, 1);
    assert_eq!(receipt.outcome["qualification"], "bookkeeping_only");
    assert_eq!(receipt.outcome["dispatch_authorized"], false);
    assert_eq!(
        store.entity("budget:alpha").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "7"
    );
    assert!(store
        .entity("execution:legacy-execution")
        .unwrap()
        .is_none());
    assert!(store
        .require_public_artifact(&fixture.document.source_original_sha256)
        .is_err());
    let HandoffAdmission::Retained(duplicate) =
        store.handoff_admission(&fixture.command()).unwrap()
    else {
        panic!("retained")
    };
    assert_eq!(
        serde_json::to_vec(&receipt).unwrap(),
        serde_json::to_vec(&duplicate).unwrap()
    );
    store.verify().unwrap();
    drop(store);
    let reopened = Store::open(&fixture.path, "generation").unwrap();
    assert_eq!(
        reopened.handoff_retained(&fixture.command()).unwrap(),
        Some(receipt)
    );
    assert_eq!(
        reopened
            .entity("imported_capacity:cpu")
            .unwrap()
            .unwrap()
            .data["active_obligation_ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn changed_target_after_verification_cannot_install_any_partial_opening() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let verified = fixture.prepare(&store);
    store
        .execute(&ordinary("session.create", json!({"session_id":"s"})))
        .unwrap();
    let before = store.info().unwrap();
    assert!(store.execute_handoff(verified).is_err());
    assert_eq!(store.info().unwrap(), before);
    assert!(store.entity("budget:alpha").unwrap().is_none());
    assert!(store.entity(core::CURRENT_KEY).unwrap().is_none());
}

#[test]
fn capability_is_bound_to_original_store_custody_and_generic_execute_denies_it() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    assert!(store.execute(&fixture.command()).is_err());
    let verified = fixture.prepare(&store);
    let second_path = fixture._temp.path().join("second.sqlite3");
    let mut second = Store::create(&second_path, "generation").unwrap();
    assert!(second.execute_handoff(verified).is_err());
    assert_eq!(second.info().unwrap().sequence, 0);
    assert_eq!(store.info().unwrap().sequence, 0);
}

#[test]
fn pinned_profile_and_output_identity_fail_without_authority_commit() {
    let fixture = Fixture::new();
    let store = fixture.store();
    store
        .stage_handoff(&fixture.document_bytes, &fixture.original)
        .unwrap();
    let HandoffAdmission::Pending(snapshot) = store.handoff_admission(&fixture.command()).unwrap()
    else {
        panic!()
    };
    let wrong = VerifierProfile {
        verifier_sha256: digest(99),
        ..fixture.profile.clone()
    };
    assert!(snapshot
        .verify(&wrong, |_, _| panic!(
            "wrong profile must not invoke callback"
        ))
        .is_err());
    let HandoffAdmission::Pending(snapshot) = store.handoff_admission(&fixture.command()).unwrap()
    else {
        panic!()
    };
    assert!(snapshot
        .verify(&fixture.profile, |_, _| {
            let mut check = fixture.check();
            check.audit.push(b' ');
            Ok(check)
        })
        .is_err());
    assert_eq!(store.info().unwrap().sequence, 0);
    assert!(store.entity("budget:alpha").unwrap().is_none());
}

#[test]
fn corrupted_custody_blocks_commit_and_later_reopen_without_repairs() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let verified = fixture.prepare(&store);
    let path = fixture.archive(&fixture.document.source_audit_sha256);
    fs::write(&path, b"corrupt exact private audit").unwrap();
    assert!(store.execute_handoff(verified).is_err());
    assert_eq!(store.info().unwrap().sequence, 0);
    assert_eq!(fs::read(&path).unwrap(), b"corrupt exact private audit");
    drop(store);

    let fixture = Fixture::new();
    let mut store = fixture.store();
    let verified = fixture.prepare(&store);
    store.execute_handoff(verified).unwrap();
    drop(store);
    let path = fixture.archive(&fixture.document.source_original_sha256);
    fs::write(&path, b"corrupt original").unwrap();
    assert!(Store::open(&fixture.path, "generation").is_err());
    assert_eq!(fs::read(path).unwrap(), b"corrupt original");
}

#[test]
fn exact_command_reuse_needs_no_external_verifier_but_changed_request_conflicts() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let verified = fixture.prepare(&store);
    let receipt = store.execute_handoff(verified).unwrap();
    fs::remove_file(fixture._temp.path().join("synthetic-source.sqlite3")).unwrap();
    assert_eq!(
        store.handoff_retained(&fixture.command()).unwrap(),
        Some(receipt)
    );
    let mut changed = fixture.command();
    changed.payload["handoff_sha256"] = json!(digest(99));
    assert!(store.handoff_retained(&changed).is_err());
    let mut competing = fixture.command();
    competing.command_id = "competing-install".into();
    assert!(store.handoff_admission(&competing).is_err());
    assert_eq!(store.info().unwrap().sequence, 1);
}

#[path = "support/exposure.rs"]
mod exposure;
