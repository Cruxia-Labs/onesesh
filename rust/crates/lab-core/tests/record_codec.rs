use lab_core::{
    canonical_bytes, canonical_record_bytes, decode_envelope, decode_record_json, request_hash,
    validate_envelope, Envelope,
};
use serde_json::{json, Value};

fn return_command(result: Value) -> Envelope {
    serde_json::from_value(json!({"schema_version":2,"command_id":"c",
        "type":"queue.return","payload":{"item_id":"q","status":"returned","result":result}}))
    .unwrap()
}

#[test]
fn deepest_valid_request_remains_readable_inside_four_record_wrappers() {
    let mut result = Value::Null;
    for _ in 0..126 {
        result = Value::Array(vec![result]);
    }
    let request = return_command(result);
    validate_envelope(&request).unwrap();
    let mut wrapped = serde_json::to_value(&request).unwrap();
    let request_bytes = canonical_bytes(&wrapped).unwrap();
    assert_eq!(decode_envelope(&request_bytes).unwrap(), request);
    for _ in 0..4 {
        wrapped = json!({"record":wrapped});
    }
    assert!(canonical_bytes(&wrapped).is_err());
    let retained = canonical_record_bytes(&wrapped).unwrap();
    assert_eq!(decode_record_json(&retained).unwrap(), wrapped);
    wrapped = json!({"record":wrapped});
    assert!(canonical_record_bytes(&wrapped).is_err());
    assert!(decode_record_json(&serde_json::to_vec(&wrapped).unwrap()).is_err());
}

#[test]
fn internal_record_parser_and_serializer_enforce_same_one_mib_limit() {
    let at_limit = Value::String("x".repeat(1024 * 1024 - 2));
    let bytes = canonical_record_bytes(&at_limit).unwrap();
    assert_eq!(bytes.len(), 1024 * 1024);
    assert_eq!(decode_record_json(&bytes).unwrap(), at_limit);
    let over_limit = Value::String("x".repeat(1024 * 1024 - 1));
    assert!(canonical_record_bytes(&over_limit).is_err());
    assert!(decode_record_json(&serde_json::to_vec(&over_limit).unwrap()).is_err());
    assert!(canonical_bytes(&at_limit).is_err());
}

#[test]
fn record_codec_preserves_shared_canonical_bytes_without_widening_numeric_rules() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../conformance/canonical-v1.json")).unwrap();
    for case in vectors["valid"].as_array().unwrap() {
        let bytes = canonical_record_bytes(&case["value"]).unwrap();
        assert_eq!(bytes, case["canonical_utf8"].as_str().unwrap().as_bytes());
        assert_eq!(decode_record_json(&bytes).unwrap(), case["value"]);
    }
    for case in vectors["invalid_json_values"].as_array().unwrap() {
        assert!(decode_record_json(case["json_text"].as_str().unwrap().as_bytes()).is_err());
    }
    assert!(canonical_record_bytes(&json!({"nested":[0.5]})).is_err());
    assert!(canonical_record_bytes(&json!(u64::MAX)).is_err());
    for bytes in [
        br#"{"x":1,"x":2}"#.as_slice(),
        br#"{"x":[{"y":1,"\u0079":2}]}"#.as_slice(),
        br#"{"x":1} {}"#.as_slice(),
    ] {
        assert!(decode_record_json(bytes).is_err());
    }
}

#[test]
fn in_process_envelope_validation_cannot_bypass_wire_size_or_depth() {
    let empty = return_command(json!(""));
    let overhead = canonical_bytes(&serde_json::to_value(&empty).unwrap())
        .unwrap()
        .len();
    let at_limit = return_command(json!("x".repeat(256 * 1024 - overhead)));
    let encoded = canonical_bytes(&serde_json::to_value(&at_limit).unwrap()).unwrap();
    assert_eq!(encoded.len(), 256 * 1024);
    validate_envelope(&at_limit).unwrap();
    request_hash(&at_limit).unwrap();
    assert_eq!(decode_envelope(&encoded).unwrap(), at_limit);

    let too_large = return_command(json!("x".repeat(256 * 1024 - overhead + 1)));
    assert!(validate_envelope(&too_large).is_err());
    assert!(request_hash(&too_large).is_err());
    // Omitted defaults fit on the wire but normalization must still reject.
    let mut abbreviated = serde_json::to_value(&too_large).unwrap();
    let fields = abbreviated.as_object_mut().unwrap();
    fields.remove("preconditions");
    fields.remove("expected_head");
    let wire = serde_json::to_vec(&abbreviated).unwrap();
    assert!(wire.len() < 256 * 1024);
    assert!(decode_envelope(&wire).is_err());

    let mut result = Value::Null;
    for _ in 0..127 {
        result = Value::Array(vec![result]);
    }
    // The payload itself is only128 levels, but normalized envelope is129.
    let too_deep = return_command(result);
    assert!(canonical_bytes(&too_deep.payload).is_ok());
    assert!(validate_envelope(&too_deep).is_err());
    assert!(request_hash(&too_deep).is_err());
}
