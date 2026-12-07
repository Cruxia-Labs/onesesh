//! Opt-in actual-original metadata regression. Private inputs stay outside source.
//!
//! These tests READ the exact 2887 collection and older selected local records.
//! Only producer selection, terminal, ActivationDocument and FenceBinding are
//! derived in memory for the pure function call. They are TEST-ONLY controls,
//! never installed, authenticated by a checker, or usable as a capability.
//! No Store, database, checker, service, transport, artifact body or subprocess
//! is opened. This does not qualify live custody, replay, funding or activation.
//!
//! Opt in with LAB_ACTUAL_PROVENANCE_2887 set to the absolute private collection
//! directory named private-development-rust-metadata-2887. Its parent contains
//! the original 2885 and 2873 record directories. The ignored tests print hashes
//! and receipt-extraction attribution only; run with --nocapture to retain it.
use super::*;
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const COLLECTION_SHA: &str = "91ee7b9c29d815980423f5759a48b1c75a3ac21aae1146945e782004acadc4ca";
const PLAN_SHA: &str = "9bcc7f27a81179ad0816a6a0055e8ee22c2b04d615c9033fe3ed80b1789c5090";
const CAPTURE_COMPLETION_SHA: &str =
    "1f08dc02ab5af4532773eba6e3f6948a0335b53963e862c9d54f934232e4721b";
const RECEIPT_SHA: &str = "23a8ffc651e9e159f6bc300ee9da5863abcbca6a377f268390dd305e14e0a732";
const CAPSULE_SHA: &str = "7a9968655414e387f23026e9489d29094b70905ba001e1ea33e5e37fed77827b";
const STDOUT_SHA: &str = "2063f1cd13c5406d3868c5d1433d9cd1bb300fdffe438bc07e6270189648121e";
const OPENING_SHA: &str = "f8ba5ad2b4f828627da2987245237311a4c9f6e03935e2555e4134d79c6fcef2";
const SOURCE_AUTHORITY: &str = "14721417579c6a584efc05f3e88256fb59010fca858136f75f4299a769d87fdf";
const PERMISSION_REFERENCE: &str =
    "90dc3a1baf614f4c348d528a51fb9d3d0c9d5c51a2b64b64308c3be368d00200";

struct Original {
    name: &'static str,
    size: usize,
    sha256: &'static str,
    host_path: &'static str,
}
const ORIGINALS: &[Original] = &[
    Original {
        name: "capture_manifest",
        size: 199888,
        sha256: "687d80dc532220eaaae6d8bd3c77f875e3ea357face07d8e17d00301cc424a67",
        host_path:
            "/srv/research-lab-private/rust-source-capture-adjusted-2873/capture.manifest.json",
    },
    Original {
        name: "capture_ack",
        size: 348,
        sha256: "224e80b942e9af4b6ab02c979b1a56866721433e1e33f2c972426af890b619d5",
        host_path: "/srv/research-lab-private/rust-source-capture-adjusted-2873/CAPTURED.json",
    },
    Original {
        name: "capture_intent",
        size: 1077,
        sha256: "d7df0ac533eb8da3d0d7fec8ae5550fc9a0f993c03e07b6620ad4da46ca9adb9",
        host_path:
            "/srv/research-lab-private/rust-source-capture-adjusted-2873/capture.intent.json",
    },
    Original {
        name: "export_manifest",
        size: 2204,
        sha256: "bdc5613a5db50f63086a814f34403bde852bdc312d113daac0d636acb566d864",
        host_path:
            "/srv/research-lab-private/rust-source-capture-adjusted-2873/export/manifest.json",
    },
    Original {
        name: "export_intent",
        size: 374,
        sha256: "9f361b74bd4eda2a5f6aacb535eab49b28f2258a85b8304185766ae81675ce51",
        host_path:
            "/srv/research-lab-private/rust-source-capture-adjusted-2873/export/export.intent.json",
    },
    Original {
        name: "source_audit",
        size: 400662,
        sha256: "bdddc797684addddd1f8c309ec4ea405884108d081057f242a47a4c8517726e5",
        host_path: "/srv/research-lab-private/rust-source-capture-adjusted-2873/export/audit.json",
    },
    Original {
        name: "retirement_manifest",
        size: 8748,
        sha256: "f94e1c89b43b30bfc3c78f004bf66663236948328cf4b01005ab40e4247f94b8",
        host_path: "/srv/research-lab-private/legacy-retirement-2885/retirement.manifest.json",
    },
    Original {
        name: "retirement_ack",
        size: 405,
        sha256: "f27789f9be7ae91446a095ce032be5b900cf1c6a722ef0dba7a4bcc8cfc1db33",
        host_path: "/srv/research-lab-private/legacy-retirement-2885/RETIRED.json",
    },
];

fn read_exact_original(path: &Path, size: usize, sha256: &str) -> Vec<u8> {
    assert!(
        size <= META,
        "test input exceeds the selected metadata bound"
    );
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .unwrap_or_else(|_| panic!("selected original unavailable"));
    let before = f
        .metadata()
        .unwrap_or_else(|_| panic!("selected original metadata unavailable"));
    assert!(
        before.is_file() && before.nlink() == 1 && before.len() == size as u64,
        "selected original type/length differs"
    );
    let mut raw = Vec::with_capacity(size);
    Read::by_ref(&mut f)
        .take(size as u64 + 1)
        .read_to_end(&mut raw)
        .unwrap_or_else(|_| panic!("selected original read failed"));
    let after = f
        .metadata()
        .unwrap_or_else(|_| panic!("selected original metadata unavailable"));
    let named =
        fs::symlink_metadata(path).unwrap_or_else(|_| panic!("selected original name unavailable"));
    let state = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.mode(),
            m.uid(),
            m.gid(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    assert!(
        state(&before) == state(&after) && state(&after) == state(&named),
        "selected original changed during read"
    );
    assert!(
        raw.len() == size && hash(&raw) == sha256,
        "selected original byte identity differs"
    );
    raw
}
fn parsed(raw: &[u8], max: usize, canonical: bool) -> Value {
    decode(raw, max, false, canonical).unwrap_or_else(|_| panic!("selected metadata JSON differs"))
}

struct OriginalFixture {
    controls: BTreeMap<String, Vec<u8>>,
    document: ActivationDocument,
    fence: FenceBinding,
    opening: HandoffData,
    extraction_attribution: Value,
}
impl OriginalFixture {
    fn verify(&self) -> Result<VerifiedProvenance, LabError> {
        production_joins(&self.controls, &self.document, &self.fence, &self.opening)
    }
}

fn actual_original_fixture() -> OriginalFixture {
    let directory = PathBuf::from(
        std::env::var_os("LAB_ACTUAL_PROVENANCE_2887")
            .expect("set LAB_ACTUAL_PROVENANCE_2887 for this ignored test"),
    );
    assert!(
        directory.is_absolute()
            && directory
                .file_name()
                .is_some_and(|n| n == "private-development-rust-metadata-2887"),
        "select the exact private metadata collection directory"
    );
    let w = directory.parent().expect("collection parent required");
    let r = w.join("rust-persistent-opening-2885");
    let collection_raw =
        read_exact_original(&directory.join("collection.json"), 3851, COLLECTION_SHA);
    let collection = parsed(&collection_raw, SMALL, false);
    assert!(
        collection["schema_version"] == json!(1)
            && collection["read_only"] == json!(true)
            && collection["remote_writes"] == json!(false)
            && collection["provenance_accepted"] == json!(false),
        "collection scope differs"
    );
    assert!(
        collection["files"]
            .as_object()
            .is_some_and(|m| m.len() == ORIGINALS.len()),
        "collection file set differs"
    );
    let mut controls = BTreeMap::new();
    for item in ORIGINALS {
        let raw = read_exact_original(
            &directory.join(format!("{}.json", item.name)),
            item.size,
            item.sha256,
        );
        let row = &collection["files"][item.name];
        assert!(
            row["sha256"] == json!(item.sha256)
                && row["size_bytes"] == json!(item.size)
                && row["path"] == json!(item.host_path)
                && row["uid"] == json!(0)
                && row["gid"] == json!(0)
                && row["mode"] == json!(0o400)
                && row["links"] == json!(1),
            "collection attribution differs"
        );
        controls.insert(item.name.into(), raw);
    }
    let plan_raw = read_exact_original(&r.join("RETIREMENT_PLAN_V2.json"), 2823, PLAN_SHA);
    let plan = parsed(&plan_raw, SMALL, true);
    controls.insert("retirement_plan".into(), plan_raw);
    controls.insert(
        "capture_completion".into(),
        read_exact_original(
            &w.join("rust-operational-handoff-2873/CAPTURE_ADJUSTED_RECONCILIATION.json"),
            2193,
            CAPTURE_COMPLETION_SHA,
        ),
    );

    // Extract a raw JSON token from the pinned original capsule. Never serialize
    // this receipt as a substitute for its retained canonical bytes.
    let capsule = read_exact_original(&r.join("enrollment-capsule-v1.json"), 416319, CAPSULE_SHA);
    let _capsule_shape = parsed(&capsule, 512 * 1024, true); // catches duplicate keys before RawValue lookup
    let token = raw_field(&capsule, &["retirement_receipt"])
        .unwrap_or_else(|_| panic!("original receipt token unavailable"));
    assert!(
        token.len() == 2157 && hash(token) == RECEIPT_SHA,
        "original receipt token identity differs"
    );
    let receipt = parsed(token, SMALL, true);
    let actual_stdout = read_exact_original(
        &w.join("private-development-rust-retirement-2885/stdout.json"),
        2341,
        STDOUT_SHA,
    );
    let stdout = parsed(&actual_stdout, SMALL, false);
    assert!(
        stdout["retirement_receipt"] == receipt,
        "original capsule receipt differs from actual return"
    );
    controls.insert("retirement_receipt".into(), token.to_vec());
    let extraction_attribution = json!({"profile":"test_only_original_receipt_extraction_2887_v1",
        "capsule_relative_path":"rust-persistent-opening-2885/enrollment-capsule-v1.json",
        "capsule_sha256":CAPSULE_SHA,"capsule_bytes":416319,"json_member":"/retirement_receipt",
        "receipt_token_sha256":RECEIPT_SHA,"receipt_token_bytes":2157,"receipt_token_reserialized":false,
        "original_stdout_relative_path":"private-development-rust-retirement-2885/stdout.json",
        "original_stdout_sha256":STDOUT_SHA,"original_return_semantically_equal":true,
        "trusted_enrollment_created":false,"files_written":false});

    let opening_raw = read_exact_original(&r.join("opening-document.json"), 1202, OPENING_SHA);
    let opening_document: HandoffDocument =
        serde_json::from_value(parsed(&opening_raw, SMALL, true))
            .unwrap_or_else(|_| panic!("original opening document fields differ"));
    assert!(
        opening_document.source_authority_sha256 == SOURCE_AUTHORITY
            && plan["authority_sha256"] == json!(PERMISSION_REFERENCE),
        "original source/permission identity differs"
    );

    // These two objects are DERIVED TEST DATA. Their success words exercise the
    // expected closed schema; no checker or transport authenticates them here.
    let selection = json!({"schema_version":1,"profile":"legacy_source_retirement_selection_v1",
        "operation_id":"TEST-ONLY-actual-originals-2887","producer_sha256":RETIREMENT_PRODUCER_SHA256,
        "retirement_plan_sha256":PLAN_SHA,"source_authority_sha256":opening_document.source_authority_sha256,
        "target_generation":opening_document.target_generation,"target_release_sha256":opening_document.target_release_sha256});
    let selection_raw = bytes(&selection).unwrap();
    let terminal = json!({"schema_version":1,"profile":"legacy_source_retirement_outer_terminal_v1",
        "operation_id":"TEST-ONLY-actual-originals-2887","selection_sha256":hash(&selection_raw),
        "producer_sha256":RETIREMENT_PRODUCER_SHA256,"retirement_plan_sha256":PLAN_SHA,"retirement_receipt_sha256":RECEIPT_SHA,
        "terminal":"completed","exit_code":0,"stdin_fully_written":true,"output_drained":true,"successful_receipt_returned":true});
    let terminal_raw = bytes(&terminal).unwrap();
    let document = ActivationDocument {
        schema_version: 1,
        profile: "legacy_operational_activation_v1".into(),
        provenance_profile: "fixed_linux_retirement_v1".into(),
        handoff_id: OPENING_SHA.into(),
        source_authority_sha256: opening_document.source_authority_sha256.clone(),
        target_generation: opening_document.target_generation.clone(),
        target_store_identity_sha256: opening_document.target_store_identity_sha256.clone(),
        target_release_sha256: opening_document.target_release_sha256.clone(),
        budget_id: opening_document.budget_id.clone(),
        retirement_plan_sha256: PLAN_SHA.into(),
        retirement_receipt_sha256: RECEIPT_SHA.into(),
        retirement_completion_sha256: hash(&terminal_raw),
        capture_manifest_sha256: receipt["capture_manifest_sha256"].as_str().unwrap().into(),
        custody_index_sha256: receipt["artifact_inventory_sha256"]
            .as_str()
            .unwrap()
            .into(),
        obligation_mapping_sha256: hash(b"TEST ONLY: no obligation mapping qualified"),
        enrollment_sha256: hash(b"TEST ONLY: no enrollment qualified"),
        verifier_sha256: hash(b"TEST ONLY: no checker qualified"),
        capabilities: vec![],
    };
    controls.insert("producer_selection".into(), selection_raw);
    controls.insert("retirement_completion".into(), terminal_raw);
    let fence = FenceBinding {
        retirement_plan_sha256: PLAN_SHA.into(),
        source_fence_fingerprint_sha256: receipt["fence_fingerprint"].as_str().unwrap().into(),
        boot_id: receipt["boot_id"].as_str().unwrap().into(),
        target_generation: opening_document.target_generation.clone(),
        target_release_sha256: opening_document.target_release_sha256.clone(),
    };
    // production_joins reads only opening.document and opening.handoff_id. The
    // following unused fields are deliberately inert placeholders, not claims
    // about the actual opening's imported obligations, funds or private archives.
    let opening = HandoffData {
        handoff_id: OPENING_SHA.into(),
        document: opening_document,
        authority: lab_accounting::Authority::new(
            lab_accounting::Money::ZERO,
            lab_accounting::Money::ZERO,
        )
        .unwrap(),
        opening_totals: lab_accounting::IndexedBudget::empty(),
        imported_execution_ids: vec![],
        restrictions_id: "TEST-ONLY-unused".into(),
        private_objects: vec![],
    };
    OriginalFixture {
        controls,
        document,
        fence,
        opening,
        extraction_attribution,
    }
}

#[test]
#[ignore = "requires exact private 2887 collection; pure metadata joins only"]
fn actual_original_metadata_joins_without_authority_or_custody_claim() {
    let fixture = actual_original_fixture();
    let joined = fixture
        .verify()
        .unwrap_or_else(|_| panic!("actual originals rejected by production_joins"));
    assert!(
        joined.source_authority_sha256 == SOURCE_AUTHORITY
            && joined.source_event_count == 1547
            && joined.registered_artifact_count == 1065
            && joined.registered_artifact_bytes == 205093828,
        "actual original summary differs"
    );
    assert!(
        joined.evidence_sha256.len() == 13 && fixture.document.capabilities.is_empty(),
        "test scope differs"
    );
    let record = json!({"profile":"actual_original_provenance_regression_2887_v1",
        "collection_sha256":COLLECTION_SHA,"receipt_extraction":fixture.extraction_attribution,
        "original_metadata_files":8,"evidence_sha256":joined.evidence_sha256,
        "derived_test_only_controls":["producer_selection","retirement_completion","activation_document","fence_binding"],
        "unused_handoff_fields":"inert placeholders; not actual ledger claims",
        "private_bodies_printed":false,"trusted_enrollment_created":false,"checker_authenticated":false,
        "artifact_body_custody_verified":false,"activation_eligibility_verified":false,"host_effects":false});
    println!(
        "ACTUAL_PROVENANCE_JOIN={}",
        serde_json::to_string(&record).unwrap()
    );
}

#[test]
#[ignore = "requires exact private 2887 collection; in-memory faults only"]
fn actual_original_metadata_missing_or_tampered_refuses() {
    let mut fixture = actual_original_fixture();
    assert!(
        fixture.verify().is_ok(),
        "actual original baseline must pass before negative cases"
    );
    for item in ORIGINALS {
        let original = fixture.controls.remove(item.name).unwrap();
        assert!(fixture.verify().is_err(), "missing original accepted");
        let mut tampered = original.clone();
        tampered[0] ^= 1;
        fixture.controls.insert(item.name.into(), tampered);
        assert!(fixture.verify().is_err(), "tampered original accepted");
        fixture.controls.insert(item.name.into(), original);
    }
    for name in [
        "retirement_plan",
        "retirement_receipt",
        "capture_completion",
    ] {
        let original = fixture.controls[name].clone();
        fixture.controls.get_mut(name).unwrap().push(b' ');
        assert!(
            fixture.verify().is_err(),
            "changed original byte identity accepted"
        );
        fixture.controls.insert(name.into(), original);
    }
    assert!(
        fixture.verify().is_ok(),
        "original in-memory baseline was not restored"
    );
}

#[test]
#[ignore = "requires exact private 2887 collection; in-memory faults only"]
fn actual_original_source_permission_and_inventory_mismatch_refuses() {
    let mut fixture = actual_original_fixture();
    assert!(
        fixture.verify().is_ok(),
        "actual original baseline must pass before negative cases"
    );
    let original_selection = fixture.controls["producer_selection"].clone();
    let original_terminal = fixture.controls["retirement_completion"].clone();
    let original_terminal_sha = fixture.document.retirement_completion_sha256.clone();
    let mut selection = parsed(&original_selection, SMALL, true);
    selection["source_authority_sha256"] = json!(PERMISSION_REFERENCE);
    let raw = bytes(&selection).unwrap();
    let sha = hash(&raw);
    fixture.controls.insert("producer_selection".into(), raw);
    let mut terminal = parsed(&original_terminal, SMALL, true);
    terminal["selection_sha256"] = json!(sha);
    let raw = bytes(&terminal).unwrap();
    fixture.document.retirement_completion_sha256 = hash(&raw);
    fixture.controls.insert("retirement_completion".into(), raw);
    assert!(
        fixture.verify().is_err(),
        "rehashed permission-as-source selection accepted"
    );
    fixture
        .controls
        .insert("producer_selection".into(), original_selection);
    fixture
        .controls
        .insert("retirement_completion".into(), original_terminal);
    fixture.document.retirement_completion_sha256 = original_terminal_sha;
    let inventory = fixture.document.custody_index_sha256.clone();
    fixture.document.custody_index_sha256 = "0".repeat(64);
    assert!(
        fixture.verify().is_err(),
        "wrong actual inventory binding accepted"
    );
    fixture.document.custody_index_sha256 = inventory;
    assert!(
        fixture.verify().is_ok(),
        "original role bindings were not restored"
    );
}
