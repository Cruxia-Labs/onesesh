use super::Selection;
use crate::{canonical_record_bytes, decode_record_json};

#[test]
fn legacy_provider_selection_retains_its_exact_canonical_bytes() {
    let raw = br#"{"adapter_release_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","capability_id":"provider-1","kind":"provider","maximum_output_tokens":512,"target_enrollment_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
    let selection: Selection = serde_json::from_value(decode_record_json(raw).unwrap()).unwrap();
    assert!(matches!(selection, Selection::Provider { request_sha256: None, .. }));
    assert_eq!(canonical_record_bytes(&serde_json::to_value(selection).unwrap()).unwrap(), raw);
}

#[test]
fn a_selected_request_changes_the_identity_and_unknown_cost_fields_refuse() {
    let legacy = serde_json::json!({"kind":"provider","capability_id":"provider-1",
        "adapter_release_sha256":"a".repeat(64),"target_enrollment_sha256":"b".repeat(64),
        "maximum_output_tokens":512});
    let mut pinned = legacy.clone(); pinned["request_sha256"] = serde_json::json!("c".repeat(64));
    let selection: Selection = serde_json::from_value(pinned.clone()).unwrap();
    assert_eq!(serde_json::to_value(selection).unwrap(), pinned);
    assert_ne!(canonical_record_bytes(&legacy).unwrap(), canonical_record_bytes(&pinned).unwrap());
    pinned["cost_policy"] = serde_json::json!({"eligible":true});
    assert!(serde_json::from_value::<Selection>(pinned).is_err());
}
