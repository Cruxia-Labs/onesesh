use super::*;
use serde_json::{json, Value};
const BOOT: &str = "10000000-0000-4000-8000-000000000001";
fn fixture(now: u64) -> Value {
    operating_window_inspection::tests::fixture(
        "generated",
        BOOT,
        &"2".repeat(64),
        &"3".repeat(64),
        now,
    )
}
fn inspected(v: &Value) -> Inspection {
    operating_window_inspection::inspect(
        &lab_core::canonical_record_bytes(v).unwrap(),
        "generated",
        BOOT,
    )
    .unwrap()
}
fn expected() -> ExpectedWindowSelection {
    ExpectedWindowSelection {
        binding: Binding {
            schema_version: 1,
            profile: lab_core::existing_host::operating_window::PROFILE.into(),
            generation: "generated".into(),
            window_id: "generated-window".into(),
            manifest_sha256: "5".repeat(64),
            maximum_new_worker_starts: 1,
            valid_from_unix_seconds: 100,
            valid_until_unix_seconds: 200,
        },
        boot_id: BOOT.into(),
        geometry_sha256: "2".repeat(64),
        installed_daemon_sha256: "3".repeat(64),
        worker_release_sha256: "3".repeat(64),
        worker_image_id: format!("sha256:{}", "4".repeat(64)),
    }
}
fn interval(a: u64, b: u64) -> SuppliedCaptureInterval {
    SuppliedCaptureInterval {
        before_unix_seconds: a,
        after_unix_seconds: b,
    }
}
#[test]
fn selection_keeps_unknowns_and_is_never_current_permission() {
    let v = fixture(150);
    let raw = lab_core::canonical_record_bytes(&v).unwrap();
    let selection = select_window_binding(inspected(&v), expected(), interval(149, 151)).unwrap();
    assert_eq!(selection.selected_binding(), &expected().binding);
    assert_eq!(selection.status(), SelectionStatus::Incomplete);
    assert_eq!(selection.remaining_closure(), REMAINING);
    assert_eq!(
        selection.observed_unknown_scope(),
        inspected(&v).unknown_scope
    );
    assert_eq!(selection.inspection_sha256(), sagrada_lab::sha256(&raw));
    assert_eq!(selection.observed_at_unix_seconds(), 150);
    assert_eq!(selection.supplied_interval().before_unix_seconds, 149);
    // Timestamp150 is intentionally historical; selection makes no currentclock
    // or authenticated freshness claim and has no dispatch/proof API.
}
#[test]
fn every_expected_identity_is_exact() {
    for field in [
        "generation",
        "window",
        "manifest",
        "count",
        "from",
        "until",
        "boot",
        "geometry",
        "daemon",
        "worker",
        "image",
    ] {
        let mut e = expected();
        match field {
            "generation" => e.binding.generation = "other".into(),
            "window" => e.binding.window_id = "other".into(),
            "manifest" => e.binding.manifest_sha256 = "8".repeat(64),
            "count" => e.binding.maximum_new_worker_starts = 2,
            "from" => e.binding.valid_from_unix_seconds = 101,
            "until" => e.binding.valid_until_unix_seconds = 199,
            "boot" => e.boot_id = "99999999-9999-9999-9999-999999999999".into(),
            "geometry" => e.geometry_sha256 = "8".repeat(64),
            "daemon" => e.installed_daemon_sha256 = "8".repeat(64),
            "worker" => e.worker_release_sha256 = "8".repeat(64),
            _ => e.worker_image_id = format!("sha256:{}", "8".repeat(64)),
        }
        assert!(
            select_window_binding(inspected(&fixture(150)), e, interval(149, 151)).is_err(),
            "{field}"
        );
    }
}
#[test]
fn projection_currentness_and_supplied_interval_are_separate_checks() {
    for now in [99, 200] {
        assert!(
            select_window_binding(inspected(&fixture(now)), expected(), interval(now, now))
                .is_err()
        );
    }
    for (a, b) in [
        (0, 151),
        (151, 149),
        (151, 152),
        (148, 149),
        (149, u64::MAX),
    ] {
        assert!(
            select_window_binding(inspected(&fixture(150)), expected(), interval(a, b)).is_err()
        );
    }
    for now in [100, 199] {
        select_window_binding(inspected(&fixture(now)), expected(), interval(now, now)).unwrap();
    }
}
#[test]
fn serde_constructed_inspection_cannot_bypass_existing_semantics() {
    for field in [
        "dispatch_authority",
        "financial_authority",
        "collection_authority",
        "physical_capacity_reserved",
        "operationally_qualified",
        "new_start_count_enforced_here",
    ] {
        let mut v = fixture(150);
        v[field] = json!(true);
        let injected: Inspection = serde_json::from_value(v).unwrap();
        assert!(
            select_window_binding(injected, expected(), interval(149, 151)).is_err(),
            "{field}"
        );
    }
}
#[test]
fn empty_diagnostic_unknowns_do_not_complete_permission() {
    let mut v = fixture(150);
    let source = v["administrator_commitments"]["source"].clone();
    v["administrator_commitments"]["declared_scope_complete"] = json!(true);
    v["writer_dispositions"][0]["disposition"] = json!("excluded_by_commitment");
    v["writer_dispositions"][0]["sources"] = json!([source.clone()]);
    for row in v["backup_dispositions"].as_array_mut().unwrap() {
        row["disposition"] = json!("excluded_by_commitment");
        row["sources"] = json!([source.clone()]);
    }
    v["unknown_scope"] = json!([]);
    let s = select_window_binding(inspected(&v), expected(), interval(149, 151)).unwrap();
    assert!(s.observed_unknown_scope().is_empty());
    assert_eq!(s.status(), SelectionStatus::Incomplete);
    assert_eq!(s.remaining_closure().len(), 4);
}
