//! Opt-in qualification over original private bytes from an independently run initializer.
//! No fixture output is written into a Store or used to settle an execution.
use super::{result_report, sha, tiny, ExecutionBinding, LocalOutcome};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

const REQUEST: &str = "97ab1645ea9d86f572f7170f990afb582011b8f09d9777d87b9ed2bea3a13041";
const RELEASE: &str = "37d3f8e390367845fb6fc072ef0f3f164a466d1a4e4164ce37dd589883fc3dbb";
const RESULT: &str = "7a6977be4674c4f4f338b68892150807ff1af69e6dc7d772f6e04e77a2d5b946";

fn read_original(directory: &Path, name: &str, maximum: u64, digest: &str) -> Vec<u8> {
    let file = std::fs::File::open(directory.join(name)).unwrap();
    let mut bytes = Vec::new();
    file.take(maximum + 1).read_to_end(&mut bytes).unwrap();
    assert!(bytes.len() as u64 <= maximum);
    assert_eq!(sha(&bytes), digest);
    bytes
}

#[allow(dead_code)]
mod disposable {
    // Reuse the inert admission/claim setup. Its report-producing and model
    // acceptance helpers must not run: the only worker reply belongs elsewhere.
    include!("../../../lab-store/tests/support/model_fixture.rs");

    pub(super) fn rejects_other_ticket(raw: &[u8], original: &lab_core::tiny::TinyInstrument) {
        let root = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(root.path(), true);
        let permit = fixture.start();
        let before = fixture.store.info().unwrap();
        let error = permit.invoke_tiny(|invocation| {
            let fresh = super::super::execution_binding(&invocation)?;
            assert!(fresh.consumption_sequence > 1);
            // Hold request, release, instrument and every original result byte
            // fixed to isolate the binding check at the real adapter boundary.
            super::result_report(raw, &fresh, super::REQUEST, super::RELEASE, original)
        });
        assert!(matches!(error, Err(LabError::Conflict(_))));
        assert_eq!(fixture.store.info().unwrap(), before);
        assert_eq!(
            fixture.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "start_consumed"
        );
        assert!(
            fixture.store.entity("attempt:a").unwrap().unwrap().data["collection_id"].is_null()
        );
        assert!(
            fixture.store.entity("execution:e").unwrap().unwrap().data["first_collection_id"]
                .is_null()
        );
    }
}

#[test]
#[ignore = "requires the consented, read-only original two-update initializer fixture"]
fn original_eight_body_result_yields_nine_owned_slots_only_for_its_recorded_binding() {
    let fixture = std::env::var_os("LABD_RETAINED_INITIALIZER_DIR")
        .expect("supply the four original fixture files in a private read-only directory");
    let root = Path::new(&fixture);
    let raw = read_original(root, "result.json", 142117, RESULT);
    assert_eq!(raw.len(), 142117);
    let instrument = read_original(
        root,
        "instrument.json",
        4096,
        "7acbcc2f1e1c8b1838d9b8f95c162dafbaa00a73e1ba85926b2729ac230f689e",
    );
    let instrument: tiny::TinyInstrument = serde_json::from_slice(&instrument).unwrap();
    let release = read_original(
        root,
        "release.json",
        4096,
        "3149dca79eac4c2c4ca53f4af14f93111291090a23f373cbad03eb7842355192",
    );
    let request = read_original(root, "request.json", 4096, REQUEST);
    let checked = tiny::validate_request_for_release(&instrument, &request, &release).unwrap();
    assert_eq!(checked.operation, "initialize");
    assert_eq!(checked.parameters["updates"], 2);
    assert_eq!(instrument.adapter_release_sha256, RELEASE);
    let original = ExecutionBinding {
        schema_version: 1,
        authority_generation: "local-disposable-destination-init-v1".into(),
        execution_id: "local-destination-init-e1".into(),
        attempt_id: "local-destination-init-a1".into(),
        worker_id: "local-fixture-worker".into(),
        consumption_command_id: "local-fixture-consume".into(),
        consumption_sequence: 1,
        operating_policy_sha256: None,
    };
    let report = result_report(&raw, &original, REQUEST, RELEASE, &instrument).unwrap();
    assert_eq!(report.outcome, LocalOutcome::Completed);
    let outputs: BTreeMap<_, _> = report
        .outputs
        .into_iter()
        .map(|o| (o.slot, o.bytes))
        .collect();
    assert_eq!(outputs.len(), 9);
    let receipt: Value = serde_json::from_slice(&outputs["adapter_result"]).unwrap();
    assert_eq!(receipt["kind"], "tiny_adapter_result_v1");
    assert_eq!(receipt["model_accepted"], false);
    assert_eq!(receipt["scientific_validity_established"], false);
    assert_eq!(receipt["original_result_sha256"], RESULT);
    assert_eq!(
        receipt["execution_binding"],
        serde_json::to_value(&original).unwrap()
    );
    assert_eq!(receipt["structural_load_verified"], true);
    assert_eq!(receipt["output_manifest_verified"], true);
    let rows = receipt["artifacts"].as_array().unwrap();
    assert_eq!(rows.len(), 8);
    for item in rows {
        let name = item["name"].as_str().unwrap();
        assert_eq!(sha(&outputs[name]), item["sha256"]);
        assert_eq!(
            outputs[name].len(),
            item["size_bytes"].as_u64().unwrap() as usize
        );
        assert!(item.get("content_base64").is_none());
    }
    disposable::rejects_other_ticket(&raw, &instrument);
}
