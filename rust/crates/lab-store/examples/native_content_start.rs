//! Disposable native checkpoint start qualification with no provider transport.
use std::{collections::BTreeMap, env, error::Error, fs, path::Path};

use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{Envelope, LabError};
use lab_store::{
    execution::{ExecutionAdmission, StartAdmission},
    Store,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const GENERATION: &str = "local-olmo";
const ATTEMPT: &str = "qwen-fixture-attempt";
const WORKER: &str = "qwen-fixture-worker";
const SPEC: &str = "a84c01d3a65eda98e925f7e71a36a8d485b398525802d851b425b099756316d5";
const WIRE: &str = "58a8fc3809fdb0bd4a498a338425a8a1810be3655be8aa57dd0ff1aea0c99a2b";

fn refused() -> LabError {
    LabError::Conflict("not the pinned disposable Qwen content start".into())
}

#[cfg(target_os = "linux")]
fn partial_reply(
    store: &mut Store,
    permit: lab_store::execution::StartPermit,
    deployment: &str,
) -> Result<String, Box<dyn Error>> {
    use lab_store::sandbox::native_socket::NativeCheckpointSocket;
    use std::{
        io::{Read, Write},
        os::unix::net::UnixListener,
        time::{Duration, Instant},
    };
    let root = tempfile::tempdir_in("/tmp")?;
    let path = root.path().join("fixture.sock");
    let listener = UnixListener::bind(&path)?;
    listener.set_nonblocking(true)?;
    // SAFETY: geteuid/getegid only read the current process credentials.
    let peer = unsafe { (std::process::id() as i32, libc::geteuid(), libc::getegid()) };
    let ticks = NativeCheckpointSocket::observe_start_ticks(peer.0)?;
    let socket =
        NativeCheckpointSocket::for_embedding(&path, peer, ticks, deployment.into(), WIRE.into())?;
    let frame = std::thread::scope(|scope| -> Result<Vec<u8>, Box<dyn Error>> {
        let worker = scope.spawn(|| -> std::io::Result<Vec<u8>> {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => return Err(e),
                }
            };
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut size = [0; 4];
            stream.read_exact(&mut size)?;
            let length = u32::from_be_bytes(size) as usize;
            assert!((1..=16 * 1024).contains(&length));
            let mut request = vec![0; length];
            stream.read_exact(&mut request)?;
            stream.write_all(b"\x00\x00\x00\x10{")?;
            Ok(request)
        });
        permit.invoke_native_checkpoint_create_unix(store, "qwen-claim", &socket)?;
        Ok(worker.join().map_err(|_| refused())??)
    })?;
    Ok(STANDARD.encode(frame))
}

#[cfg(target_os = "linux")]
fn python_reply(
    store: &mut Store,
    permit: lab_store::execution::StartPermit,
    deployment: &str,
    path: &Path,
    pid: i32,
    ticks: u64,
) -> Result<(), Box<dyn Error>> {
    use lab_store::sandbox::native_socket::NativeCheckpointSocket;
    // SAFETY: these calls only read the current effective credentials.
    let peer = unsafe { (pid, libc::geteuid(), libc::getegid()) };
    let socket =
        NativeCheckpointSocket::for_embedding(path, peer, ticks, deployment.into(), WIRE.into())?;
    permit.invoke_native_checkpoint_create_unix(store, "qwen-claim", &socket)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn python_reply(
    _: &mut Store,
    _: lab_store::execution::StartPermit,
    _: &str,
    _: &Path,
    _: i32,
    _: u64,
) -> Result<(), Box<dyn Error>> {
    Err("socket fixture requires Linux".into())
}

#[cfg(not(target_os = "linux"))]
fn partial_reply(
    _: &mut Store,
    _: lab_store::execution::StartPermit,
    _: &str,
) -> Result<String, Box<dyn Error>> {
    Err("socket fixture requires Linux".into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (database, preparation, wire_path, partial, python) = match args.as_slice() {
        [db, prep, wire] => (db, prep, wire, false, None),
        [db, prep, wire, mode] if mode == "--partial-reply" => (db, prep, wire, true, None),
        [db, prep, wire, mode, path, pid, ticks] if mode == "--python-reply" => {
            (db, prep, wire, false, Some((Path::new(path), pid.to_str().ok_or_else(refused)?.parse()?,
                ticks.to_str().ok_or_else(refused)?.parse()?)))
        }
        _ => return Err("usage: native_content_start FIXTURE_DB PREPARATION_JSON CREATE_PROTO [--partial-reply | --python-reply PATH PID START_TICKS]".into()),
    };
    if python.is_some() {
        use std::io::Read;
        let mut ready = [0; 1];
        std::io::stdin().lock().read_exact(&mut ready)?;
        if ready != [1] {
            return Err(refused().into());
        }
    }
    let preparation: Value = serde_json::from_slice(&fs::read(preparation)?)?;
    let wire = fs::read(wire_path)?;
    let hash = format!("{:x}", Sha256::digest(&wire));
    let ticket = &preparation["ticket"];
    let intent = format!(
        "native-content-start-{:x}",
        Sha256::digest(lab_core::canonical_bytes(&json!([GENERATION, ATTEMPT]))?)
    );
    if hash != WIRE
        || preparation["wire_sha256"] != hash
        || preparation["wire_bytes"] != wire.len()
        || preparation["dispatch_authorized"] != false
        || preparation["schema"] != "native-checkpoint-claim-preparation/1"
        || ticket["authority_generation"] != GENERATION
        || ticket["attempt_id"] != ATTEMPT
        || ticket["worker_id"] != WORKER
        || ticket["specification_sha256"] != SPEC
        || ticket["consumption_command_id"] != intent
    {
        return Err(refused().into());
    }
    let mut store = Store::open(Path::new(database), GENERATION)?;
    let prepared_head = store.info()?;
    let (rust_ticket, rust_wire) = store.prepare_native_checkpoint_create("qwen-claim", ATTEMPT)?;
    if rust_ticket != *ticket || rust_wire != wire || prepared_head != store.info()? {
        return Err(refused().into());
    }
    let claim = store.receipt("qwen-claim")?.ok_or_else(refused)?;
    let key = format!("attempt:{ATTEMPT}");
    let attempt = store.entity(&key)?.ok_or_else(refused)?;
    let execution = store
        .entity("execution:qwen-fixture-execution")?
        .ok_or_else(refused)?;
    if preparation["claim_head"] != claim.head
        || ticket["execution_id"] != "qwen-fixture-execution"
        || attempt.data["execution_id"] != ticket["execution_id"]
        || execution.data["investigation_id"] != "qwen-content"
        || execution.data["budget_id"] != "qwen-fixture"
        || execution.data["resource_class"] != "cpu"
        || execution.data["plan_sha256"] != SPEC
        || execution.data["specification_sha256"] != SPEC
        || execution.data["request_sha256"] != SPEC
        || execution.data["instrument_sha256"] != ticket["deployment_sha256"]
        || execution.data["reservation_nano_usd"] != 50
    {
        return Err(refused().into());
    }
    let command = Envelope {
        schema_version: 2,
        command_id: intent,
        command_type: "attempt.consume_start".into(),
        payload: json!({"attempt_id":ATTEMPT,"worker_id":WORKER}),
        expected_head: None,
        preconditions: BTreeMap::from([(key.clone(), attempt.version)]),
    };
    let ExecutionAdmission::Pending(snapshot) = store.execution_admission(&command)? else {
        return Err("fixture already consumed".into());
    };
    let StartAdmission::Fresh { receipt, permit } = store.consume_start(snapshot.verify()?)? else {
        return Err("fixture did not receive one-use permit".into());
    };
    let deployment = ticket["deployment_sha256"].as_str().ok_or_else(refused)?;
    let sidecar_frame = if let Some((socket, pid, ticks)) = python {
        python_reply(&mut store, permit, deployment, socket, pid, ticks)?;
        None
    } else if partial {
        Some(partial_reply(&mut store, permit, deployment)?)
    } else {
        Some(permit.invoke_native_checkpoint_create(
            &mut store,
            "qwen-claim",
            deployment,
            WIRE,
            |frame| Ok(STANDARD.encode(frame)),
        )?)
    };

    // Restart after deliberately discarding the first receipt as caller input.
    drop(store);
    let reopened = Store::open(Path::new(database), GENERATION)?;
    let ExecutionAdmission::Retained(replay) = reopened.execution_admission(&command)? else {
        return Err("same command after restart produced a new admission".into());
    };
    let attempt = reopened.entity(&key)?.ok_or_else(refused)?;
    let custody = reopened
        .entity(&format!("native_checkpoint_create_custody:{ATTEMPT}"))?
        .ok_or_else(refused)?;
    let held = reopened
        .entity("execution:qwen-fixture-execution")?
        .ok_or_else(refused)?;
    assert_eq!(receipt, replay);
    assert_eq!(attempt.data["status"], "start_consumed");
    assert_eq!(held.data["ledger"]["nominal_reservation_nano_usd"], 50);
    assert_eq!(custody.data["consumption_sequence"], receipt.sequence);
    assert_eq!(
        reopened.info()?.sequence,
        receipt.sequence + 1 + u64::from(partial || python.is_some())
    );
    if let Some(frame) = &sidecar_frame {
        assert_eq!(
            custody.data["request"]["sha256"],
            format!("{:x}", Sha256::digest(STANDARD.decode(frame)?)),
        );
    }
    let consumption = reopened.native_checkpoint_create_consumption("qwen-claim", ATTEMPT)?;
    assert_eq!(consumption["receipt"], serde_json::to_value(&receipt)?);
    let observation =
        reopened.entity(&format!("native_checkpoint_create_observation:{ATTEMPT}"))?;
    let observation = observation.map(|row| row.data);
    let mut verified_create = None;
    let mut task_preview = None;
    if partial {
        let value = observation.as_ref().ok_or_else(refused)?;
        assert_eq!(value["request"], custody.data["request"]);
        assert_eq!(value["response_bound"], false);
        assert_eq!(value["response_frame"]["size_bytes"], 5);
        let error = reopened
            .preview_native_checkpoint_task(ATTEMPT, "fixture-workspace", &"0".repeat(64))
            .expect_err("partial create reply must not identify a task target");
        assert!(error.to_string().contains("reply was not bound on time"));
    } else if python.is_some() {
        let value = observation.as_ref().ok_or_else(refused)?;
        assert_eq!(value["request"], custody.data["request"]);
        assert_eq!(value["response_bound"], true);
        let reference = format!(
            "{:x}",
            Sha256::digest(lab_core::canonical_record_bytes(&json!({
                "schema_version":1,"profile":"rust_modal_selected_client_v1",
                "endpoint":"https://api.modal.com","client_type":"CLIENT_TYPE_CLIENT","token_id":"fixture-token-id",
            }))?)
        );
        let verified =
            reopened.verify_native_create_bytes(ATTEMPT, "fixture-workspace", &reference)?;
        assert_eq!(verified.sandbox_id, "sb-generated-fixture");
        assert!(reopened
            .verify_native_create_bytes(ATTEMPT, "wrong-workspace", &reference)
            .is_err());
        assert!(reopened
            .verify_native_create_bytes(ATTEMPT, "fixture-workspace", &"0".repeat(64))
            .is_err());
        let before_preview = reopened.info()?;
        let preview =
            reopened.preview_native_checkpoint_task(ATTEMPT, "fixture-workspace", &reference)?;
        assert_eq!(reopened.info()?, before_preview);
        assert_eq!(preview.sandbox_id, verified.sandbox_id);
        assert_eq!(preview.create_reply_sha256, verified.response_sha256);
        assert_eq!(preview.consumption_sequence, receipt.sequence);
        assert_eq!(preview.consumption_command_id, receipt.command_id);
        assert_eq!(preview.attempt_id, ATTEMPT);
        task_preview = Some(json!({"prepared_base64":STANDARD.encode(&preview.prepared),
            "create_reply_sha256":preview.create_reply_sha256,
            "consumption_sequence":preview.consumption_sequence,"dispatch_authorized":false}));
        verified_create = Some(
            json!({"sandbox_id":verified.sandbox_id,"response_sha256":verified.response_sha256,
            "wrong_workspace_refused":true,"wrong_client_refused":true}),
        );
    } else {
        assert!(observation.is_none());
    }
    println!(
        "{}",
        json!({"sequence":receipt.sequence,"provider_calls":0,"fresh_permits":1,"rust_rederived_create":true,
            "replay_retained":true,"reservation_held_nano_usd":50,"wire_sha256":hash,
            "consumption":consumption,"sidecar_frame_base64":sidecar_frame,
            "custody_reopened":true,"custody_sequence":receipt.sequence + 1,
            "observation":observation,"verified_create_bytes":verified_create,"task_preview":task_preview})
    );
    Ok(())
}
