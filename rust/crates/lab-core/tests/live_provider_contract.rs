//! Pure transport-attribution contracts; no transport or account verification.
use lab_core::provider::{decode_instrument, validate_binding, ProviderCollectionBinding};
use serde_json::{json, Value};

fn instrument(route: &str) -> Value {
    let (model, format) = lab_core::investigator::route_identity(route).unwrap();
    json!({"schema_version":2,"profile":"investigator_provider_bridge_v1",
        "route":route,"model":model,"continuation_format":format,
        "adapter_release_sha256":"a".repeat(64),"transport_profile":"live_http_once_v1",
        "timeout_seconds":60,"account_reference":"alpha-account"})
}
fn valid(v: &Value) -> bool {
    decode_instrument(&lab_core::canonical_record_bytes(v).unwrap()).is_ok()
}
#[test]
fn live_instrument_requires_version_account_and_exact_route() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let good = instrument(route);
        assert!(valid(&good));
        for (field, value) in [
            ("schema_version", json!(1)),
            ("account_reference", Value::Null),
            ("account_reference", json!("")),
            ("account_reference", json!("bad/account")),
            ("model", json!("substituted")),
            ("transport_profile", json!("fixed_fixture_v1")),
            ("endpoint", json!("https://elsewhere.invalid")),
            ("credential", json!("unpermitted")),
        ] {
            let mut wrong = good.clone();
            wrong[field] = value;
            assert!(!valid(&wrong), "{field}");
        }
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove("account_reference");
        assert!(!valid(&missing));
    }
}
#[test]
fn old_fixture_encoding_remains_unchanged_and_cannot_claim_an_account() {
    let mut old = instrument("anthropic_direct");
    old["schema_version"] = json!(1);
    old["transport_profile"] = json!("fixed_fixture_v1");
    old.as_object_mut().unwrap().remove("account_reference");
    let raw = lab_core::canonical_record_bytes(&old).unwrap();
    let decoded = decode_instrument(&raw).unwrap().unwrap();
    assert_eq!(
        lab_core::canonical_record_bytes(&serde_json::to_value(decoded).unwrap()).unwrap(),
        raw
    );
    old["account_reference"] = Value::Null;
    assert!(!valid(&old));
    old["account_reference"] = json!("alpha-account");
    assert!(!valid(&old));
}
fn binding() -> ProviderCollectionBinding {
    serde_json::from_value(json!({"authority_generation":"generation","investigator_id":"one",
        "investigator_request_version":1,"execution_id":"execution","attempt_id":"attempt","worker_id":"worker",
        "specification_sha256":"1".repeat(64),"instrument_sha256":"2".repeat(64),"request_sha256":"3".repeat(64),
        "consumption_command_id":"consume","consumption_sequence":1,"receipt_sha256":"4".repeat(64),"receipt_bytes":100,
        "artifacts":[{"slot":"raw_body","artifact_sha256":"5".repeat(64),"size_bytes":1},
            {"slot":"transport_metadata","artifact_sha256":"6".repeat(64),"size_bytes":1},
            {"slot":"normalized_report","artifact_sha256":"7".repeat(64),"size_bytes":1}],
        "route":"anthropic_direct","model":"claude-fable-5-1","continuation_format":"anthropic_messages_v1",
        "outcome":"uncertain","transport_profile":"live_http_once_v1","adapter_release_sha256":"8".repeat(64),
        "observed_tool_call_count":0,"account_reference":"alpha-account"})).unwrap()
}
#[test]
fn retained_transport_and_account_attribution_cannot_be_reclassified_independently() {
    let mut b = binding();
    validate_binding(&b).unwrap();
    b.account_reference = None;
    assert!(validate_binding(&b).is_err());
    b.transport_profile = "fixed_fixture_v1".into();
    validate_binding(&b).unwrap();
    b.account_reference = Some("alpha-account".into());
    assert!(validate_binding(&b).is_err());
    b.transport_profile = "inert_fixture_v1".into();
    assert!(validate_binding(&b).is_err());
}

#[test]
fn price_capped_kimi_has_separate_release_version_route_and_account() {
    use lab_core::provider::CAPPED_KIMI_FIRST_TURN;
    let mut original = instrument("openrouter_inferencenet");
    original["profile"] = json!(CAPPED_KIMI_FIRST_TURN);
    assert!(!valid(&original));
    original["schema_version"] = json!(3);
    assert!(valid(&original));
    for (field, wrong) in [("account_reference", Value::Null), ("model", json!("other")),
                           ("transport_profile", json!("fixed_fixture_v1")),
                           ("profile", json!("investigator_provider_bridge_v1"))] {
        let mut changed = original.clone();
        changed[field] = wrong;
        assert!(!valid(&changed));
    }
    let mut direct = instrument("anthropic_direct");
    direct["profile"] = json!(CAPPED_KIMI_FIRST_TURN);
    direct["schema_version"] = json!(3);
    assert!(!valid(&direct));
}
