use lab_core::{canonical_bytes, request_hash, Envelope};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../conformance/canonical-v1.json")).unwrap()
}

#[test]
fn shared_python_rust_canonical_bytes_and_hashes_match() {
    for case in vectors()["valid"].as_array().unwrap() {
        let bytes = canonical_bytes(&case["value"]).unwrap();
        assert_eq!(
            bytes,
            case["canonical_utf8"].as_str().unwrap().as_bytes(),
            "{}",
            case["name"]
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(bytes)),
            case["sha256"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn shared_unsupported_json_values_are_rejected() {
    for case in vectors()["invalid_json_values"].as_array().unwrap() {
        let decoded = serde_json::from_str::<Value>(case["json_text"].as_str().unwrap());
        match decoded {
            Err(_) => {}
            Ok(value) => assert!(canonical_bytes(&value).is_err(), "{}", case["name"]),
        }
    }
}

#[test]
fn shared_normalized_request_hashes_match() {
    for case in vectors()["requests"].as_array().unwrap() {
        let envelope: Envelope = serde_json::from_value(case["input"].clone()).unwrap();
        let normalized = serde_json::to_value(&envelope).unwrap();
        assert_eq!(normalized, case["normalized"]);
        assert_eq!(
            canonical_bytes(&normalized).unwrap(),
            case["canonical_utf8"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            request_hash(&envelope).unwrap(),
            case["sha256"].as_str().unwrap()
        );
    }
}

#[test]
fn nesting_bound_is_enforced_for_programmatically_constructed_json() {
    let mut value = Value::Null;
    for _ in 0..128 {
        value = Value::Array(vec![value]);
    }
    assert!(canonical_bytes(&value).is_ok());
    value = Value::Array(vec![value]);
    assert!(canonical_bytes(&value).is_err());
}
