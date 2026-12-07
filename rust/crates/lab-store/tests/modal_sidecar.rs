//! Real disposable Store permits and Unix IPC; fixture peers only. No SDK,
//! credential, internet, provider authentication or remote compute is involved.
#![cfg(target_os = "linux")]
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{remote as core, Envelope, LabError};
use lab_store::{
    execution::{ExecutionAdmission, VerifiedExecutionCommand},
    modal_sidecar::FixedUnixSidecar,
    remote::{OwnedDispatch, RemoteAdapterBinding, RemoteSendPermit, RemoteStartAdmission},
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    os::unix::net::UnixListener,
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const GENERATION: &str = "remote-kernel-tests";
fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .iter()
            .map(|key| {
                (
                    (*key).into(),
                    store.entity(key).unwrap().map_or(0, |e| e.version),
                )
            })
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let c = command(store, id, kind, payload, keys);
    store.execute(&c).unwrap();
}
fn grant(store: &mut Store, id: &str, grant_id: &str, hash: &str, active: bool) {
    let c = command(
        store,
        id,
        "science.grant",
        json!({"grant_id":grant_id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[&format!("scientific_grant:{grant_id}")],
    );
    let verified = match store.scientific_admission(&c).unwrap() {
        ScientificAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("fresh grant expected"),
    };
    store.execute_scientific(verified).unwrap();
}
fn proof(store: &Store, c: &Envelope) -> VerifiedExecutionCommand {
    match store.execution_admission(c).unwrap() {
        ExecutionAdmission::Pending(s) => s.verify().unwrap(),
        _ => panic!("fresh execution proof expected"),
    }
}
fn perform(store: &mut Store, c: &Envelope) -> Result<Receipt, LabError> {
    match store.execution_admission(c)? {
        ExecutionAdmission::Pending(s) => store.execute_execution(s.verify()?),
        ExecutionAdmission::Retained(r) => Ok(r),
    }
}
fn retain_json(store: &Store, doc: Value) -> String {
    store
        .artifacts()
        .put(&lab_core::canonical_record_bytes(&doc).unwrap())
        .unwrap()
        .sha256
}
fn reference(bytes: &[u8]) -> core::ObjectRef {
    core::ObjectRef {
        sha256: sagrada_lab::sha256(bytes),
        size_bytes: bytes.len() as u64,
    }
}
struct Fixture {
    store: Store,
    instrument: core::Instrument,
    request: String,
    invocation: Vec<u8>,
    prepared: Vec<u8>,
}
impl Fixture {
    fn new(path: &Path) -> Self {
        let mut store = Store::create(&path.join("lab.db"), GENERATION).unwrap();
        ordinary(
            &mut store,
            "session",
            "session.create",
            json!({"session_id":"s"}),
            &[],
        );
        ordinary(
            &mut store,
            "investigation",
            "investigation.create",
            json!({"session_id":"s","investigation_id":"i","question":"Inert remote authority kernel"}),
            &[],
        );
        ordinary(
            &mut store,
            "plan",
            "plan.accept",
            json!({"investigation_id":"i","plan_sha256":"a".repeat(64)}),
            &["investigation:i"],
        );
        ordinary(
            &mut store,
            "mode",
            "investigation.mode",
            json!({"investigation_id":"i","mode":"execution"}),
            &["investigation:i"],
        );
        let spec = store
            .artifacts()
            .put(b"Generated inert scientific specification")
            .unwrap()
            .sha256;
        let request = store
            .artifacts()
            .put(b"Original inert scientific request; no numerical execution")
            .unwrap()
            .sha256;
        let invocation = b"Original inert invocation; contains no credential".to_vec();
        let prepared = b"Original inert prepared transport bytes; NOT a Modal protobuf".to_vec();
        let instrument = core::Instrument {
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
                resource_class: lab_core::execution::ResourceClass::Cpu,
                outputs: vec![core::OutputSlot {
                    slot: "full_result".into(),
                    maximum_bytes: 1024,
                    required_on_success: true,
                }],
            },
            specification_sha256: spec.clone(),
            request_sha256: request.clone(),
            reservation_nano_usd: lab_accounting::Money::new(100).unwrap(),
            invocation: reference(&invocation),
            prepared_request: reference(&prepared),
        };
        let instrument_hash = retain_json(&store, serde_json::to_value(&instrument).unwrap());
        for (id, hash) in [
            ("spec", &spec),
            ("instrument", &instrument_hash),
            ("request", &request),
        ] {
            grant(&mut store, &format!("grant-{id}"), id, hash, true);
        }
        let approval = retain_json(
            &store,
            json!({"schema_version":1,"budget_id":"b","ceiling_nano_usd":1000,"released_nano_usd":1000}),
        );
        let c = command(
            &store,
            "install",
            "authority.install",
            json!({"budget_id":"b","approval_sha256":approval}),
            &["budget:b"],
        );
        perform(&mut store, &c).unwrap();
        let scope = retain_json(
            &store,
            json!({"schema_version":1,"investigation_id":"i","plan_sha256":"a".repeat(64),"budget_id":"b",
            "entries":[{"specification_sha256":spec,"instrument_sha256":instrument_hash,"request_sha256":request,"resource_class":"cpu",
                "maximum_reservation_nano_usd":100,"grant_ids":["spec","instrument","request"]}]}),
        );
        let c = command(
            &store,
            "scope",
            "execution.scope_admit",
            json!({"scope_id":"scope","investigation_id":"i","scope_sha256":scope}),
            &[
                "execution_scope:scope",
                "investigation:i",
                "budget:b",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        );
        perform(&mut store, &c).unwrap();
        let c = command(
            &store,
            "submit",
            "execution.submit",
            json!({"execution_id":"e","attempt_id":"a","scope_id":"scope",
            "specification_sha256":spec,"instrument_sha256":instrument_hash,"request_sha256":request,"resource_class":"cpu","reservation_nano_usd":100,"replication_of":null}),
            &[
                "execution_scope:scope",
                "budget:b",
                "execution:e",
                "attempt:a",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        );
        perform(&mut store, &c).unwrap();
        let c = command(
            &store,
            "claim",
            "attempt.claim",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a"],
        );
        perform(&mut store, &c).unwrap();
        Self {
            store,
            instrument,
            request,
            invocation,
            prepared,
        }
    }
    fn consume(&self, id: &str) -> Envelope {
        command(
            &self.store,
            id,
            "attempt.consume_start",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a", "remote_dispatch:a"],
        )
    }
    fn owned(&self) -> OwnedDispatch {
        OwnedDispatch {
            invocation: self.invocation.clone(),
            prepared_request: self.prepared.clone(),
        }
    }
    fn adapter(&self) -> RemoteAdapterBinding {
        RemoteAdapterBinding::unqualified_embedding(&self.instrument).unwrap()
    }
    fn start(&mut self) -> (Envelope, Receipt, RemoteSendPermit) {
        let c = self.consume("consume");
        let p = proof(&self.store, &c);
        let adapter = self.adapter();
        let owned = self.owned();
        match self
            .store
            .consume_remote_start(p, Some(&adapter), owned)
            .unwrap()
        {
            RemoteStartAdmission::Fresh { receipt, permit } => (c, receipt, permit),
            _ => panic!("one fresh send expected"),
        }
    }
    fn observe_command(&self, id: &str) -> Envelope {
        command(
            &self.store,
            id,
            "remote.observe",
            json!({"attempt_id":"a","observation_id":"o"}),
            &["remote_dispatch:a", "remote_observation:o"],
        )
    }
    fn worker_start(&self) -> Envelope {
        command(
            &self.store,
            "compute",
            "remote.worker_start",
            json!({"attempt_id":"a","worker_id":"w","worker_instance_id":"instance","observation_id":"o"}),
            &["attempt:a", "remote_dispatch:a"],
        )
    }
    fn held(&self) {
        let b = self.store.entity("budget:b").unwrap().unwrap();
        assert_eq!(b.data["totals"]["reserved_nano_usd"], "100");
        assert_eq!(b.data["totals"]["spent_nano_usd"], "0");
        assert_eq!(
            self.store
                .entity("resource_capacity:cpu")
                .unwrap()
                .unwrap()
                .data["active_attempt_ids"],
            json!(["a"])
        );
    }
}

fn sidecar(f: &Fixture, socket: &Path, pid: i32) -> FixedUnixSidecar {
    // The fixture has no privilege separation. This exercises exact kernel
    // identity matching, not actual production multi-UID enrollment.
    FixedUnixSidecar::unqualified_fixed(
        &f.instrument,
        socket,
        pid,
        unsafe { libc::geteuid() },
        unsafe { libc::getegid() },
    )
    .unwrap()
}
fn frame(raw: &[u8]) -> Vec<u8> {
    let mut result = (raw.len() as u32).to_be_bytes().to_vec();
    result.extend_from_slice(raw);
    result
}
fn accepted(request: &Value, ack: &[u8]) -> Value {
    json!({"schema_version":1,"profile":"rust_modal_send_result_ipc_v1",
        "exchange_nonce":request["exchange_nonce"],
        "request_sha256":sagrada_lab::sha256(&STANDARD.decode(request["prepared_request_base64"].as_str().unwrap()).unwrap()),
        "state":"accepted","reason":"single_input_acknowledged","call_id":"fc-fixture","input_id":"in-fixture",
        "raw_ack_base64":STANDARD.encode(ack),"raw_ack_sha256":sagrada_lab::sha256(ack),"raw_ack_size":ack.len()})
}
fn server(
    path: &Path,
    reply: impl FnOnce(Value) -> Vec<u8> + Send + 'static,
) -> thread::JoinHandle<Value> {
    let listener = UnixListener::bind(path).unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut header = [0; 4];
        stream.read_exact(&mut header).unwrap();
        let n = u32::from_be_bytes(header) as usize;
        assert!(n <= 3 * 1024 * 1024);
        let mut raw = vec![0; n];
        stream.read_exact(&mut raw).unwrap();
        let request: Value = serde_json::from_slice(&raw).unwrap();
        let response = reply(request.clone());
        stream.write_all(&response).unwrap();
        request
    })
}
fn private(path: &Path) -> lab_artifacts::ArtifactStore {
    lab_artifacts::ArtifactStore::open(&path.join("lab.db.provider-private")).unwrap()
}
fn recording(f: &Fixture, path: &Path) -> Value {
    let data = f
        .store
        .entity("remote_observation:o")
        .unwrap()
        .unwrap()
        .data;
    let hash = data["binding"]["raw_response"]["sha256"].as_str().unwrap();
    serde_json::from_slice(&private(path).read(hash).unwrap()).unwrap()
}
fn record(f: &mut Fixture, observed: lab_store::remote::RemoteObservation) -> Receipt {
    let c = f.observe_command("observe");
    let r = f.store.record_remote_observation(&c, observed).unwrap();
    assert_eq!(r.outcome["external_outcome"], "unknown");
    assert_eq!(r.outcome["accepted_ack"], false);
    assert_eq!(r.outcome["provider_origin_verified"], false);
    assert!(f
        .store
        .consume_remote_worker_start(&f.worker_start())
        .is_err());
    f.held();
    f.store.verify().unwrap();
    r
}

#[test]
fn owned_permit_exchanges_full_large_ack_without_granting_compute_and_replays_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let socket = dir.path().join("ipc.sock");
    let handle = server(&socket, |request| {
        frame(&serde_json::to_vec(&accepted(&request, &vec![37; 65536])).unwrap())
    });
    let adapter = sidecar(&f, &socket, std::process::id() as i32);
    let (consume, start, permit) = f.start();
    let observed = permit.invoke_modal_sidecar(&adapter).unwrap();
    let wire = handle.join().unwrap();
    assert_eq!(wire["authority_generation"], GENERATION);
    assert_eq!(wire["consumption_command_id"], "consume");
    assert_eq!(wire["consumption_sequence"], start.sequence);
    assert_eq!(wire["attempt_id"], "a");
    assert_eq!(wire["worker_id"], "w");
    assert_eq!(
        STANDARD
            .decode(wire["invocation_base64"].as_str().unwrap())
            .unwrap(),
        f.invocation
    );
    let r = record(&mut f, observed);
    let journal = recording(&f, dir.path());
    assert_eq!(journal["diagnostic_code"], "modal_sidecar_ack_unqualified");
    assert!(journal["wire_response"]["size_bytes"].as_u64().unwrap() > core::MAX_OBSERVATION_BYTES);
    let ack = private(dir.path())
        .read(journal["raw_ack"]["sha256"].as_str().unwrap())
        .unwrap();
    assert_eq!(ack, vec![37; 65536]);
    let committed = f.store.info().unwrap();
    drop(f);
    let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(store.info().unwrap(), committed);
    assert_eq!(store.receipt("observe").unwrap().unwrap(), r);
    assert_eq!(
        store.remote_reconciliation(&consume).unwrap().consumption,
        start
    );
    assert!(matches!(
        store.execution_admission(&consume).unwrap(),
        ExecutionAdmission::Retained(_)
    ));
    store.verify().unwrap();
}

#[test]
fn malformed_response_and_partial_or_trailing_frames_keep_unknown_originals() {
    for case in [
        "nonce",
        "duplicate",
        "missing",
        "extra",
        "oversized",
        "partial",
        "trailing",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path());
        let socket = dir.path().join("ipc.sock");
        let handle = server(&socket, move |request| {
            let mut v = accepted(&request, b"bounded inert ACK");
            match case {
                "nonce" => v["exchange_nonce"] = json!("f".repeat(64)),
                "missing" => {
                    v.as_object_mut().unwrap().remove("input_id");
                }
                "extra" => v["unknown_field"] = json!(true),
                "oversized" => return (3u32 * 1024 * 1024 + 1).to_be_bytes().to_vec(),
                "partial" => return vec![0, 0, 0, 4, b'{'],
                "duplicate" => {
                    let mut raw = serde_json::to_vec(&v).unwrap();
                    raw.pop();
                    raw.extend_from_slice(b",\"state\":\"accepted\"}");
                    return frame(&raw);
                }
                _ => {}
            }
            let mut raw = frame(&serde_json::to_vec(&v).unwrap());
            if case == "trailing" {
                raw.extend_from_slice(b"second frame or junk");
            }
            raw
        });
        let adapter = sidecar(&f, &socket, std::process::id() as i32);
        let (_, _, permit) = f.start();
        let observed = permit.invoke_modal_sidecar(&adapter).unwrap();
        handle.join().unwrap();
        record(&mut f, observed);
        let journal = recording(&f, dir.path());
        assert_eq!(journal["external_outcome"], "unknown");
        assert_eq!(journal["raw_ack"], Value::Null);
        let expected = match case {
            "oversized" => "modal_sidecar_frame_refused",
            "partial" => "modal_sidecar_read_unknown",
            "trailing" => "modal_sidecar_trailing_refused",
            _ => "modal_sidecar_invalid_response",
        };
        assert_eq!(journal["diagnostic_code"], expected, "case {case}");
        assert!(journal["wire_response"]["size_bytes"].as_u64().unwrap() > 0);
    }
}

#[test]
fn wrong_kernel_peer_gets_no_payload_and_connect_failure_retains_consumption() {
    for wrong_peer in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path());
        let socket = dir.path().join("ipc.sock");
        let listener = wrong_peer.then(|| UnixListener::bind(&socket).unwrap());
        let handle = listener.map(|listener| {
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut b = [0; 1];
                assert_eq!(stream.read(&mut b).unwrap(), 0);
            })
        });
        let pid = std::process::id() as i32 + i32::from(wrong_peer);
        let adapter = sidecar(&f, &socket, pid);
        let (_, _, permit) = f.start();
        let observed = permit.invoke_modal_sidecar(&adapter).unwrap();
        if let Some(handle) = handle {
            handle.join().unwrap();
        }
        record(&mut f, observed);
        let journal = recording(&f, dir.path());
        assert_eq!(journal["request_bytes_written"], 0);
        assert_eq!(
            journal["diagnostic_code"],
            if wrong_peer {
                "modal_sidecar_peer_refused"
            } else {
                "modal_sidecar_connect_unknown"
            }
        );
    }
}

#[test]
fn remote_wait_does_not_hold_the_database_writer_and_result_can_arrive_while_paused() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let socket = dir.path().join("ipc.sock");
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let handle = server(&socket, move |request| {
        entered_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        frame(&serde_json::to_vec(&accepted(&request, b"ACK retained after pause")).unwrap())
    });
    let adapter = sidecar(&f, &socket, std::process::id() as i32);
    let (_, _, permit) = f.start();
    let send = thread::spawn(move || permit.invoke_modal_sidecar(&adapter));
    entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    ordinary(
        &mut f.store,
        "concurrent-message",
        "message.append",
        json!({"session_id":"s","message_id":"during-call","content":"continue safely"}),
        &["session:s", "message:during-call"],
    );
    ordinary(
        &mut f.store,
        "pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    release_tx.send(()).unwrap();
    handle.join().unwrap();
    record(&mut f, send.join().unwrap().unwrap());
}

#[test]
fn configured_target_mismatch_does_not_connect_or_write() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let mut wrong = f.instrument.clone();
    wrong.target.sender_config_sha256 = "f".repeat(64);
    let configured = FixedUnixSidecar::unqualified_fixed(
        &wrong,
        &dir.path().join("missing.sock"),
        std::process::id() as i32,
        unsafe { libc::geteuid() },
        unsafe { libc::getegid() },
    )
    .unwrap();
    let (_, _, permit) = f.start();
    assert!(permit.invoke_modal_sidecar(&configured).is_err());
    f.held();
    f.store.verify().unwrap();
}

#[test]
fn private_recording_closure_cannot_be_reuploaded_and_granted_as_scientific_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let socket = dir.path().join("ipc.sock");
    let handle = server(&socket, |request| {
        frame(&serde_json::to_vec(&accepted(&request, b"private ACK")).unwrap())
    });
    let adapter = sidecar(&f, &socket, std::process::id() as i32);
    let (_, _, permit) = f.start();
    let observed = permit.invoke_modal_sidecar(&adapter).unwrap();
    handle.join().unwrap();
    record(&mut f, observed);
    let data = f
        .store
        .entity("remote_observation:o")
        .unwrap()
        .unwrap()
        .data;
    let originals = data["private_originals"].as_array().unwrap();
    assert!(originals.len() >= 5 && originals.len() <= 8);
    for (index, object) in originals.iter().enumerate() {
        let hash = object["sha256"].as_str().unwrap();
        let raw = private(dir.path()).read(hash).unwrap();
        assert_eq!(f.store.artifacts().put(&raw).unwrap().sha256, hash);
        assert_eq!(
            f.store
                .entity(&format!("private_artifact:{hash}"))
                .unwrap()
                .unwrap()
                .data["classification"],
            "provider_private_v1"
        );
        let id = format!("forged-{index}");
        let c = command(
            &f.store,
            &id,
            "science.grant",
            json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":true}),
            &[&format!("scientific_grant:{id}")],
        );
        assert!(f.store.scientific_admission(&c).is_err());
    }
    // Admitted public scientific inputs are not swept into provider privacy.
    assert!(f
        .store
        .entity(&format!(
            "private_artifact:{}",
            f.instrument.invocation.sha256
        ))
        .unwrap()
        .is_none());
    assert!(f
        .store
        .entity(&format!("private_artifact:{}", f.request))
        .unwrap()
        .is_none());
    f.store.verify().unwrap();
}

#[test]
fn missing_or_corrupt_secondary_originals_refuse_replay_without_releasing_holds() {
    for field in ["wire_request", "wire_response", "raw_ack"] {
        for missing in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut f = Fixture::new(dir.path());
            let socket = dir.path().join("ipc.sock");
            let handle = server(&socket, |request| {
                frame(&serde_json::to_vec(&accepted(&request, b"private replay original")).unwrap())
            });
            let adapter = sidecar(&f, &socket, std::process::id() as i32);
            let (_, _, permit) = f.start();
            let observed = permit.invoke_modal_sidecar(&adapter).unwrap();
            handle.join().unwrap();
            record(&mut f, observed);
            let journal = recording(&f, dir.path());
            let hash = journal[field]["sha256"].as_str().unwrap();
            let artifact = dir.path().join("lab.db.provider-private").join(hash);
            let committed = f.store.info().unwrap();
            if missing {
                std::fs::remove_file(artifact).unwrap();
            } else {
                std::fs::write(artifact, b"deliberately corrupt disposable original").unwrap();
            }
            assert!(
                f.store.verify().is_err(),
                "field {field}, missing {missing}"
            );
            assert_eq!(f.store.info().unwrap(), committed);
            f.held();
        }
    }
}

#[test]
#[ignore = "requires explicit copied Python interpreter and sidecar source paths; no SDK or credentials"]
fn actual_python_exchange_server_delivers_owned_frame_to_the_same_rust_attempt() {
    let python =
        std::env::var("LAB_SIDECAR_TEST_PYTHON").expect("explicit interpreter path required");
    let source =
        std::env::var("LAB_SIDECAR_TEST_SOURCE").expect("explicit frozen source path required");
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path());
    let socket = dir.path().join("ipc.sock");
    let script = r#"
import asyncio, hashlib, importlib.util, os, sys, types
spec = importlib.util.spec_from_file_location('bridge_sidecar', sys.argv[1])
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)
prepared = bytes.fromhex(sys.argv[4])
invocation = bytes.fromhex(sys.argv[5])
class FakeRpc:
    def prepare_send(self, function, raw):
        assert function == 'fu-inert' and raw == invocation
        return prepared
    async def send_prepared(self, raw, timeout, *, deadline_monotonic_ns):
        assert raw == prepared and timeout > 0 and deadline_monotonic_ns > 0
        return types.SimpleNamespace(state='accepted',reason='single_input_acknowledged',
            request_sha256=hashlib.sha256(raw).hexdigest(),call_id='fc-python-fixture',
            input_id='in-python-fixture',raw_response=b'complete inert Python ACK')
async def main():
    config = m.Config(sys.argv[2], 'fu-inert', int(sys.argv[3]), os.geteuid(), os.getegid())
    exchange = m.ExchangeServer(config, FakeRpc())
    done = asyncio.Event()
    async def handle(reader, writer):
        await exchange.handle(reader, writer)
        done.set()
    server = await asyncio.start_unix_server(handle, path=sys.argv[2], limit=65536)
    async with server:
        await asyncio.wait_for(done.wait(), 5)
    await exchange.close()
asyncio.run(main())
"#;
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut child = std::process::Command::new(python)
        .args(["-I", "-S", "-B", "-c", script, &source])
        .arg(&socket)
        .arg(std::process::id().to_string())
        .arg(hex(&f.prepared))
        .arg(hex(&f.invocation))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while !socket.exists() {
        assert!(
            Instant::now() < until,
            "Python fixture listener did not open"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "Python fixture exited before listener"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let adapter = sidecar(&f, &socket, child.id() as i32);
    let (_, _, permit) = f.start();
    let observed = permit.invoke_modal_sidecar(&adapter).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "Python fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    record(&mut f, observed);
    let journal = recording(&f, dir.path());
    assert_eq!(journal["diagnostic_code"], "modal_sidecar_ack_unqualified");
    assert_eq!(
        private(dir.path())
            .read(journal["raw_ack"]["sha256"].as_str().unwrap())
            .unwrap(),
        b"complete inert Python ACK"
    );
}
