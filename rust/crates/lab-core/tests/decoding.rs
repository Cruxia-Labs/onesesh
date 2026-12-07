use lab_core::{decode_envelope, request_hash, LabError};
use serde_json::{json, Value};

fn command(payload: &str) -> Vec<u8> {
    format!(r#"{{"schema_version":2,"command_id":"c","type":"queue.enqueue","payload":{payload}}}"#)
        .into_bytes()
}

#[test]
fn duplicate_keys_are_rejected_at_every_relevant_level() {
    let invalid = [
        r#"{"schema_version":2,"command_id":"c","command_id":"d","type":"session.create","payload":{"session_id":"s"}}"#,
        r#"{"schema_version":2,"command_id":"c","type":"session.create","payload":{"session_id":"s","session_id":"t"}}"#,
        r#"{"schema_version":2,"command_id":"c","type":"session.create","preconditions":{"session:s":0,"session:s":1},"payload":{"session_id":"s"}}"#,
        r#"{"schema_version":2,"command_id":"c","type":"queue.return","payload":{"item_id":"q","status":"returned","result":[{"x":1,"x":2}]}}"#,
        r#"{"schema_version":2,"command_id":"c","type":"session.create","payload":{"session_id":"s","\u0073ession_id":"t"}}"#,
    ];
    for input in invalid {
        assert!(matches!(
            decode_envelope(input.as_bytes()),
            Err(LabError::Invalid(_))
        ));
    }
    let input = command(
        r#"{"item_id":"q","investigation_id":"i","operation":"fixture","arguments":{"outer":[{"x":1,"x":2}]},"after":[]}"#,
    );
    assert!(decode_envelope(&input).is_err());
}

#[test]
fn parser_rejects_malformed_unsupported_and_trailing_input() {
    let payloads = [
        r#"{"item_id":"q","investigation_id":"i","operation":"fixture","arguments":{"x":0.5},"after":[]}"#,
        r#"{"item_id":"q","investigation_id":"i","operation":"fixture","arguments":{"x":9223372036854775808},"after":[]}"#,
        r#"{"item_id":"q","investigation_id":"i","operation":"fixture","arguments":{"x":-9223372036854775809},"after":[]}"#,
        r#"{"item_id":"q","investigation_id":"i","operation":"fixture","arguments":{"x":"\ud800"},"after":[]}"#,
    ];
    for payload in payloads {
        assert!(decode_envelope(&command(payload)).is_err());
    }
    assert!(decode_envelope(b"").is_err());
    assert!(decode_envelope(b"{}").is_err());
    assert!(decode_envelope(b"[]").is_err());
    assert!(decode_envelope(b"{\"x\":\"\xff\"}").is_err());
    let good = br#"{"schema_version":2,"command_id":"c","type":"session.create","payload":{"session_id":"s"}}"#;
    let mut bad = good.to_vec();
    bad.extend_from_slice(b" {}");
    assert!(decode_envelope(&bad).is_err());
    bad = good.to_vec();
    bad.extend_from_slice(b"\n\t ");
    assert!(decode_envelope(&bad).is_ok());
}

#[test]
fn bounded_body_is_checked_before_decoding() {
    let prefix = br#"{"schema_version":2,"command_id":"c","type":"session.create","payload":{"session_id":"s"}}"#;
    let mut at_limit = prefix.to_vec();
    at_limit.resize(256 * 1024, b' ');
    assert!(decode_envelope(&at_limit).is_ok());
    at_limit.push(b' ');
    assert!(decode_envelope(&at_limit).is_err());
}

#[test]
fn wire_depth_uses_full_envelope_root_and_cannot_bypass_limit() {
    let mut result = Value::Null;
    // Envelope -> payload -> result starts at depth2.
    for _ in 0..126 {
        result = Value::Array(vec![result]);
    }
    let mut input = json!({"schema_version":2,"command_id":"c","type":"queue.return",
        "payload":{"item_id":"q","status":"returned","result":result}});
    let bytes = serde_json::to_vec(&input).unwrap();
    assert!(decode_envelope(&bytes).is_ok());
    let prior = input["payload"]["result"].take();
    input["payload"]["result"] = Value::Array(vec![prior]);
    assert!(decode_envelope(&serde_json::to_vec(&input).unwrap()).is_err());
}

#[test]
fn decoded_request_uses_the_same_normalized_hash() {
    let decoded = decode_envelope(br#"{"schema_version":2,"command_id":"c1","type":"session.create","payload":{"session_id":"s1"}}"#).unwrap();
    assert_eq!(
        request_hash(&decoded).unwrap(),
        "3044d2b9bac4f4c9ab867835251fd4afec6891bb96f7ddd9bf5814e852cca966"
    );
}
