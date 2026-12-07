use lab_core::{
    canonical_artifact_record_bytes_v1, canonical_bytes, canonical_record_bytes,
    decode_artifact_record_json_v1, decode_envelope, decode_record_json,
};
use serde_json::{json, Value};

const MIB: usize = 1024 * 1024;

#[test]
fn common_domain_preserves_existing_and_python_canonical_bytes() {
    let original = br#"{"z":[true,null,-9223372036854775808],"a":{"b":"line\n","a":9223372036854775807}}"#;
    let value = decode_artifact_record_json_v1(original).unwrap();
    let expected = br#"{"a":{"a":9223372036854775807,"b":"line\n"},"z":[true,null,-9223372036854775808]}"#;
    assert_eq!(canonical_artifact_record_bytes_v1(&value).unwrap(), expected);
    assert_eq!(canonical_record_bytes(&value).unwrap(), expected);
    assert_eq!(canonical_bytes(&value).unwrap(), expected);
    assert_eq!(decode_record_json(original).unwrap(), value);
    // Python json.dumps(..., ensure_ascii=False, sort_keys=True,
    // separators=(',', ':')) has the same UTF-8, without normalization.
    let unicode = json!({"é": "e\u{301}", "a": "雪", "slash": "/"});
    let expected = "{\"a\":\"雪\",\"slash\":\"/\",\"é\":\"e\u{301}\"}".as_bytes();
    assert_eq!(canonical_artifact_record_bytes_v1(&unicode).unwrap(), expected);
    assert_eq!(canonical_record_bytes(&unicode).unwrap(), expected);
}

#[test]
fn complete_large_report_roundtrips_without_widening_old_profiles() {
    let value = json!({"report": "x".repeat(MIB + 128)});
    let raw = canonical_artifact_record_bytes_v1(&value).unwrap();
    assert!(raw.len() > MIB);
    assert_eq!(decode_artifact_record_json_v1(&raw).unwrap(), value);
    assert!(canonical_record_bytes(&value).is_err());
    assert!(decode_record_json(&raw).is_err());
    assert!(canonical_bytes(&value).is_err());
    assert!(decode_envelope(&raw).is_err());
}

#[test]
fn artifact_byte_limit_is_exact_on_decode_and_encode() {
    // Two quotes plus the string contents are exactly 4 MiB of canonical JSON.
    let value = Value::String("x".repeat(4 * MIB - 2));
    let raw = canonical_artifact_record_bytes_v1(&value).unwrap();
    assert_eq!(raw.len(), 4 * MIB);
    assert_eq!(decode_artifact_record_json_v1(&raw).unwrap(), value);
    let too_large = Value::String("x".repeat(4 * MIB - 1));
    assert!(canonical_artifact_record_bytes_v1(&too_large).is_err());
    let mut oversized_wire = raw;
    oversized_wire.push(b' ');
    assert!(decode_artifact_record_json_v1(&oversized_wire).is_err());
}

#[test]
fn malformed_and_non_integer_records_do_not_gain_a_larger_semantic_domain() {
    for raw in [
        &b"{\"x\":1,\"x\":2}"[..],
        &b"{\"x\":{\"y\":1,\"y\":2}}"[..],
        &b"{\"x\":1.0}"[..],
        &b"{\"x\":1e0}"[..],
        &b"{\"x\":9223372036854775808}"[..],
        &b"{\"x\":-9223372036854775809}"[..],
        &b"{}{}"[..],
        &b"{\"x\":NaN}"[..],
        &b"\"\xff\""[..],
    ] {
        assert!(decode_artifact_record_json_v1(raw).is_err());
        assert!(decode_record_json(raw).is_err());
    }
    assert!(canonical_artifact_record_bytes_v1(&json!({"x": 1.0})).is_err());
}

#[test]
fn artifact_profile_preserves_the_record_nesting_limit() {
    fn nested(depth: usize) -> Vec<u8> {
        let mut raw = vec![b'['; depth];
        raw.extend_from_slice(b"0");
        raw.extend(std::iter::repeat_n(b']', depth));
        raw
    }
    let accepted = nested(132);
    let value = decode_record_json(&accepted).unwrap();
    assert_eq!(decode_artifact_record_json_v1(&accepted).unwrap(), value);
    assert_eq!(canonical_artifact_record_bytes_v1(&value).unwrap(), accepted);
    let rejected = nested(133);
    assert!(decode_record_json(&rejected).is_err());
    assert!(decode_artifact_record_json_v1(&rejected).is_err());
}
