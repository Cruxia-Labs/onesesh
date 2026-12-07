//! Short-deadline transport fixtures. These manually constructed inert tickets
//! are unit fixtures, not committed authority or production activation proofs.
use super::*;
use crate::execution::StartTicket;
use crate::remote::{OwnedDispatch, RemoteSendPermit};
use lab_core::{execution::ResourceClass, Entity};
use serde_json::json;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::thread;
use std::time::Duration;

fn object(raw: &[u8]) -> core::ObjectRef {
    core::ObjectRef {
        sha256: sagrada_lab::sha256(raw),
        size_bytes: raw.len() as u64,
    }
}
fn invocation(size: usize) -> RemoteInvocation {
    let raw = vec![3; size];
    RemoteInvocation {
        ticket: StartTicket {
            schema_version: 1,
            operating_policy: None,
            authority_generation: "unit-transport".into(),
            attempt_id: "a".into(),
            worker_id: "w".into(),
            consumption_command_id: "consume".into(),
            consumption_sequence: 2,
            attempt: Entity {
                key: "attempt:a".into(),
                kind: "attempt".into(),
                version: 1,
                data: json!({"status":"start_consumed"}),
            },
            execution: Entity {
                key: "execution:e".into(),
                kind: "execution".into(),
                version: 1,
                data: json!({"execution_id":"e","instrument_sha256":"a".repeat(64)}),
            },
        },
        request_bytes: b"inert unit scientific request".to_vec(),
        invocation_bytes: raw.clone(),
        prepared_request_bytes: raw.clone(),
        instrument: core::Instrument {
            schema_version: 1,
            profile: core::PROFILE.into(),
            transport_profile: core::TRANSPORT_PROFILE.into(),
            target: core::Target {
                sender_config_sha256: "1".repeat(64),
                deployment_sha256: "2".repeat(64),
                function_id: "fu-inert".into(),
                sandbox: None,
                worker_release_sha256: "3".repeat(64),
                image_manifest_sha256: "4".repeat(64),
                resource_profile_sha256: "5".repeat(64),
                output_checker_sha256: "6".repeat(64),
                resource_class: ResourceClass::Cpu,
                outputs: vec![core::OutputSlot {
                    slot: "result".into(),
                    maximum_bytes: 1024,
                    required_on_success: true,
                }],
            },
            specification_sha256: "7".repeat(64),
            request_sha256: "8".repeat(64),
            reservation_nano_usd: lab_accounting::Money::new(100).unwrap(),
            invocation: object(&raw),
            prepared_request: object(&raw),
        },
    }
}
fn configured(inv: &RemoteInvocation, socket: &Path) -> FixedUnixSidecar {
    FixedUnixSidecar::unqualified_fixed(
        &inv.instrument,
        socket,
        std::process::id() as i32,
        unsafe { libc::geteuid() },
        unsafe { libc::getegid() },
    )
    .unwrap()
}
fn read_request(stream: &mut std::os::unix::net::UnixStream) -> WireRequest {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let mut raw = vec![0; u32::from_be_bytes(header) as usize];
    stream.read_exact(&mut raw).unwrap();
    serde_json::from_slice(&raw).unwrap()
}
fn reply(request: &WireRequest) -> Vec<u8> {
    let ack = b"valid but unqualified inert ACK";
    let v = WireResponse {
        schema_version: 1,
        profile: RESPONSE_PROFILE.into(),
        exchange_nonce: request.exchange_nonce.clone(),
        request_sha256: sagrada_lab::sha256(
            &STANDARD.decode(&request.prepared_request_base64).unwrap(),
        ),
        state: "accepted".into(),
        reason: "single_input_acknowledged".into(),
        call_id: Some("fc-inert".into()),
        input_id: Some("in-inert".into()),
        raw_ack_base64: Some(STANDARD.encode(ack)),
        raw_ack_sha256: Some(sagrada_lab::sha256(ack)),
        raw_ack_size: Some(ack.len() as u64),
    };
    let raw = serde_json::to_vec(&v).unwrap();
    let mut result = (raw.len() as u32).to_be_bytes().to_vec();
    result.extend(raw);
    result
}

#[test]
fn expired_owned_permit_never_connects_or_renews_its_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let inv = invocation(32);
    let socket = dir.path().join("sidecar.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let config = configured(&inv, &socket);
    let private = ArtifactStore::create(&dir.path().join("private")).unwrap();
    let permit = RemoteSendPermit::from_committed(
        inv.ticket,
        inv.request_bytes,
        inv.instrument,
        OwnedDispatch {
            invocation: inv.invocation_bytes,
            prepared_request: inv.prepared_request_bytes,
        },
        Instant::now() + Duration::from_millis(10),
        private,
    );
    thread::sleep(Duration::from_millis(20));
    assert!(permit.invoke_modal_sidecar(&config).is_err());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn late_complete_ack_is_retained_with_original_deadline_and_unknown_status() {
    let dir = tempfile::tempdir().unwrap();
    let inv = invocation(32);
    let socket = dir.path().join("sidecar.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let config = configured(&inv, &socket);
    let private = ArtifactStore::create(&dir.path().join("private")).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_request(&mut stream);
        let stop = request.deadline_monotonic_ns + 20_000_000;
        while monotonic_ns().unwrap() < stop {
            thread::sleep(Duration::from_millis(2));
        }
        stream.write_all(&reply(&request)).unwrap();
        request.deadline_monotonic_ns
    });
    let before = monotonic_ns().unwrap();
    let deadline = Instant::now() + Duration::from_millis(500);
    let upper = monotonic_ns().unwrap() + 500_000_000;
    let report = exchange_linux(&config, &inv, deadline, &private).unwrap();
    let wire_deadline = server.join().unwrap();
    assert!(wire_deadline > before && wire_deadline <= upper);
    assert_eq!(report.diagnostic_code, "modal_sidecar_late_unknown");
    let record: Original = serde_json::from_slice(&report.raw_response).unwrap();
    assert_eq!(record.external_outcome, "unknown");
    assert!(record.observed_monotonic_ns >= wire_deadline);
    let ack = private.read(&record.raw_ack.unwrap().sha256).unwrap();
    assert_eq!(ack, b"valid but unqualified inert ACK");
}

#[test]
fn nonclosing_peer_has_bounded_receive_only_grace_and_retains_complete_ack() {
    let dir = tempfile::tempdir().unwrap();
    let inv = invocation(32);
    let socket = dir.path().join("sidecar.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let config = configured(&inv, &socket);
    let private = ArtifactStore::create(&dir.path().join("private")).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_request(&mut stream);
        stream.write_all(&reply(&request)).unwrap();
        thread::sleep(Duration::from_millis(2800));
    });
    let start = Instant::now();
    let report =
        exchange_linux(&config, &inv, start + Duration::from_millis(500), &private).unwrap();
    assert!(start.elapsed() < Duration::from_secs(4));
    assert_eq!(report.diagnostic_code, "modal_sidecar_eof_unknown");
    let record: Original = serde_json::from_slice(&report.raw_response).unwrap();
    assert!(record.raw_ack.is_some());
    assert_eq!(record.io_outcome, IoOutcome::ResponseUnterminated);
    server.join().unwrap();
}

#[test]
fn backpressured_partial_request_is_never_resent_and_records_the_written_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let inv = invocation(core::MAX_INVOCATION_BYTES as usize);
    let socket = dir.path().join("sidecar.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let config = configured(&inv, &socket);
    let private = ArtifactStore::create(&dir.path().join("private")).unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_millis(2500));
        drop(stream);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
    let report = exchange_linux(
        &config,
        &inv,
        Instant::now() + Duration::from_secs(2),
        &private,
    )
    .unwrap();
    assert_eq!(report.diagnostic_code, "modal_sidecar_write_unknown");
    let record: Original = serde_json::from_slice(&report.raw_response).unwrap();
    assert!(record.request_bytes_written > 0);
    assert!(record.request_bytes_written < record.wire_request.size_bytes + 4);
    assert_eq!(record.io_outcome, IoOutcome::WriteIncomplete);
    assert_eq!(record.wire_response.size_bytes, 0);
    server.join().unwrap();
}

#[test]
fn old_none_record_preserves_bytes_and_opaque_profile_collision_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let private = ArtifactStore::create(&dir.path().join("private")).unwrap();
    let inv = invocation(32);
    let raw = br#"{"profile":"rust_modal_sidecar_original_v1"}"#;
    let raw_ref = retain(&private, raw).unwrap();
    let receipt = retain(&private, b"inert old metadata receipt").unwrap();
    let binding = core::ObservationBinding {
        authority_generation: "unit-transport".into(),
        execution_id: "e".into(),
        attempt_id: "a".into(),
        worker_id: "w".into(),
        consumption_command_id: "consume".into(),
        consumption_sequence: 2,
        instrument_sha256: "a".repeat(64),
        prepared_request_sha256: inv.instrument.prepared_request.sha256.clone(),
        sender_config_sha256: inv.instrument.target.sender_config_sha256.clone(),
        raw_response: raw_ref,
        diagnostic_code: "old_opaque".into(),
        transport_profile: core::TRANSPORT_PROFILE.into(),
        provider_origin_verified: false,
        accepted_ack: false,
        compute_start_authorized: false,
    };
    // Actual old JSON has no private_originals field; this is not a new Some
    // record with a permissive producer. Default + skip-none preserves it.
    let old = json!({"observation_id":"o","receipt":receipt,"binding":binding});
    let old_bytes = lab_core::canonical_record_bytes(&old).unwrap();
    let mut decoded: core::ObservationData = serde_json::from_slice(&old_bytes).unwrap();
    assert!(decoded.private_originals.is_none());
    assert_eq!(
        lab_core::canonical_record_bytes(&serde_json::to_value(&decoded).unwrap()).unwrap(),
        old_bytes
    );
    let dispatch = core::DispatchData {
        schema_version: 1,
        execution_id: "e".into(),
        attempt_id: "a".into(),
        worker_id: "w".into(),
        consumption_command_id: "consume".into(),
        instrument_sha256: "a".repeat(64),
        instrument: inv.instrument,
        provider_origin_verified: false,
        compute_start_authorized: false,
    };
    crate::remote::verify_secondary_originals(&decoded, &dispatch, &private).unwrap();
    // The same bytes are not accepted as a new typed recording; qualification
    // of new Some records must validate the complete closed original schema.
    decoded.private_originals = Some(vec![]);
    assert!(crate::remote::verify_secondary_originals(&decoded, &dispatch, &private).is_err());
}
