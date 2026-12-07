//! Generated Store-level runtime compatibility regression.
//!
//! Fixture setup is reused from tests/handoff.rs, whose Fixture is private to
//! its integration binary. Existing tests and production code remain unchanged.
//! Real SQLite plus an inert ArchiveCheck does not qualify the Python archive
//! verifier, a legacy source, or a production binary upgrade.
//! No HandoffAdapter or labd dependency exists in this test binary. The opening
//! release is a synthetic historical identity, never a relabeling of the running
//! executable. Root must separately qualify the actual old/new binaries, service
//! configuration, checker enrollment and retained live opening.
#![recursion_limit = "256"]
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

// Compare stored UTF-8 bytes as well as deserialized API results. These SQL reads
// address only the disposable, quiescent fixture after its Store has been dropped.
#[derive(Debug, PartialEq, Eq)]
struct DurableRows {
    metadata: (i64, String, i64, String),
    event_json: String,
    receipt: (String, String, i64, String, String),
    entities: Vec<(String, String, i64, String, i64)>,
}

fn durable_rows(path: &std::path::Path) -> DurableRows {
    let connection = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .unwrap();
    let metadata = connection
        .query_row(
            "SELECT schema_version,generation,sequence,head FROM store_meta WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        connection
            .query_row("SELECT count(*) FROM events", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        connection
            .query_row("SELECT count(*) FROM command_receipts", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    let event_json = connection
        .query_row(
            "SELECT event_json FROM events WHERE sequence=1 AND command_id='install-opening'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let receipt = connection
        .query_row(
            "SELECT command_id,request_hash,sequence,head,outcome_json FROM command_receipts WHERE sequence=1 AND command_id='install-opening'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .unwrap();
    let mut statement = connection
        .prepare("SELECT key,kind,version,data_json,updated_sequence FROM entities ORDER BY key")
        .unwrap();
    let entities = statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(entities.len() <= 32, "generated fixture projection bound changed");
    DurableRows {
        metadata,
        event_json,
        receipt,
        entities,
    }
}

// A finite read of the actual test executable establishes that Store replay does
// not equate its process executable to the synthetic opening release. This is
// not evidence for two independently qualified daemon releases.
fn running_test_executable_sha256() -> String {
    use std::io::Read;
    let mut file = fs::File::open(std::env::current_exe().unwrap()).unwrap();
    let maximum = 512 * 1024 * 1024u64;
    assert!(file.metadata().unwrap().len() <= maximum);
    let mut read = 0u64;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = file.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        read += count as u64;
        assert!(read <= maximum);
        hash.update(&buffer[..count]);
    }
    format!("{:x}", hash.finalize())
}

fn installed(fixture: &Fixture) -> (lab_store::StoreInfo, Vec<u8>) {
    let mut store = fixture.store();
    let prepared = fixture.prepare(&store);
    let receipt = store.execute_handoff(prepared).unwrap();
    let info = store.info().unwrap();
    assert_eq!(info.schema_version, 22);
    assert_eq!(info.sequence, 1);
    assert_eq!(receipt.sequence, 1);
    assert_eq!(receipt.head, info.head);
    assert_eq!(receipt.outcome["qualification"], "bookkeeping_only");
    assert_eq!(receipt.outcome["dispatch_authorized"], false);
    assert_eq!(
        store.entity("budget:alpha").unwrap().unwrap().data["totals"],
        json!({"nominal_reservation_nano_usd":"7","reserved_nano_usd":"7","spent_nano_usd":"0"})
    );
    (info, serde_json::to_vec(&receipt).unwrap())
}

#[test]
fn retained_opening_reopens_without_adapter_or_original_input_and_keeps_identity() {
    let fixture = Fixture::new();
    let (before, receipt_bytes) = installed(&fixture);
    let rows = durable_rows(&fixture.path);
    let historical_release = fixture.document.target_release_sha256.clone();
    assert_ne!(historical_release, running_test_executable_sha256());
    let original = fs::read(fixture.archive(&fixture.document.source_original_sha256)).unwrap();
    assert_eq!(hash(&original), fixture.document.source_original_sha256);
    // The separate opening input is gone; replay must use retained archives.
    fs::remove_file(fixture._temp.path().join("synthetic-source.sqlite3")).unwrap();

    for _ in 0..2 {
        let reopened = Store::open(&fixture.path, "generation").unwrap();
        assert_eq!(reopened.info().unwrap(), before);
        assert_eq!(
            serde_json::to_vec(&reopened.receipt("install-opening").unwrap().unwrap()).unwrap(),
            receipt_bytes
        );
        let HandoffAdmission::Retained(duplicate) =
            reopened.handoff_admission(&fixture.command()).unwrap()
        else {
            panic!("a retained command must not request a verifier");
        };
        assert_eq!(serde_json::to_vec(&duplicate).unwrap(), receipt_bytes);
        let opening = reopened
            .entity(&format!("authority_handoff:{}", hash(&fixture.document_bytes)))
            .unwrap()
            .unwrap();
        let opening: core::HandoffData = serde_json::from_value(opening.data).unwrap();
        assert_eq!(opening.document, fixture.document);
        assert_eq!(opening.document.target_release_sha256, historical_release);
        assert_eq!(
            reopened.entity("budget:alpha").unwrap().unwrap().data["totals"],
            json!({"nominal_reservation_nano_usd":"7","reserved_nano_usd":"7","spent_nano_usd":"0"})
        );
        assert!(reopened.next_ready(1).unwrap().is_empty());
        let mut changed_request = fixture.command();
        changed_request.payload["handoff_sha256"] = json!(digest(99));
        assert!(reopened.handoff_retained(&changed_request).is_err());
        assert_eq!(reopened.info().unwrap(), before);
        drop(reopened);
        assert_eq!(durable_rows(&fixture.path), rows);
        assert_eq!(
            fs::read(fixture.archive(&fixture.document.source_original_sha256)).unwrap(),
            original
        );
    }
}

#[test]
fn wrong_generation_refuses_without_changing_retained_history() {
    let fixture = Fixture::new();
    let (before, receipt_bytes) = installed(&fixture);
    let rows = durable_rows(&fixture.path);
    assert!(matches!(
        Store::open(&fixture.path, "other-generation"),
        Err(lab_core::LabError::Conflict(message)) if message == "authority generation mismatch"
    ));
    assert_eq!(durable_rows(&fixture.path), rows);
    let reopened = Store::open(&fixture.path, "generation").unwrap();
    assert_eq!(reopened.info().unwrap(), before);
    assert_eq!(
        serde_json::to_vec(&reopened.receipt("install-opening").unwrap().unwrap()).unwrap(),
        receipt_bytes
    );
    drop(reopened);
    assert_eq!(durable_rows(&fixture.path), rows);
}

#[test]
fn changed_retained_original_refuses_reopen_and_does_not_repair_source_or_history() {
    let fixture = Fixture::new();
    installed(&fixture);
    let rows = durable_rows(&fixture.path);
    let archive = fixture.archive(&fixture.document.source_original_sha256);
    let mut changed = fs::read(&archive).unwrap();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_ne!(hash(&changed), fixture.document.source_original_sha256);
    fs::write(&archive, &changed).unwrap();

    // Repeated refusal checks that failed open neither repairs retained bytes
    // nor appends/relabels facts; this is not a production retry mechanism.
    for _ in 0..2 {
        assert!(Store::open(&fixture.path, "generation").is_err());
        assert_eq!(fs::read(&archive).unwrap(), changed);
        assert_eq!(durable_rows(&fixture.path), rows);
    }
}

