//! Verification of the original serialized Modal operations and their stdout.
use super::*;
use crate::sandbox::{proto_bytes, stdout, varint};

const MAX_CAPTURE: usize = 512 * 1024;
const MAX_REPLY: usize = 64 * 1024;
const WIRE_LIMIT: usize = 256 * 1024;
const MAX_STDOUT: usize = 2048;
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Stop {
    Completed,
    TerminalFailure,
    Unresolved,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    handoff: Handoff,
    sdk_version: String,
    proto_sha256: String,
    token_info: Stage,
    create: Stage,
    task: Stage,
    wait: Stage,
    stdout: Stage,
    elapsed_ms: u64,
    stop_reason: Stop,
}
fn integer(out: &mut Vec<u8>, field: u64, value: u64) {
    varint(out, field << 3);
    varint(out, value);
}
fn create_request(h: &Handoff) -> Vec<u8> {
    let mut def = Vec::new();
    for arg in [
        "/usr/bin/setpriv",
        "--reuid=10001",
        "--regid=10001",
        "--clear-groups",
        "--no-new-privs",
        "/opt/venv/bin/python",
        "-I",
        "-B",
        "-c",
        GUEST,
        &h.challenge,
    ] {
        proto_bytes(&mut def, 1, arg.as_bytes());
    }
    proto_bytes(&mut def, 3, h.image_id.as_bytes());
    let mut limits = Vec::new();
    for (field, amount) in [(2, 256), (3, 125), (5, 256), (7, 125)] {
        integer(&mut limits, field, amount);
    }
    proto_bytes(&mut def, 5, &limits);
    integer(&mut def, 7, 120);
    proto_bytes(&mut def, 22, &[8, 2]); // NetworkAccess.BLOCKED
    proto_bytes(&mut def, 28, b"gvisor");
    proto_bytes(
        &mut def,
        30,
        format!("olmo-image-cpu-{}", &h.challenge[..32]).as_bytes(),
    );
    let mut request = Vec::new();
    proto_bytes(&mut request, 1, h.app_id.as_bytes());
    proto_bytes(&mut request, 2, &def);
    request
}
fn request(method: &str, sandbox: &str) -> Result<Vec<u8>, LabError> {
    let mut out = Vec::new();
    proto_bytes(&mut out, 1, sandbox.as_bytes());
    match method {
        "SandboxGetTaskId" => {
            out.push(0x15);
            out.extend(120f32.to_le_bytes());
            out.extend([0x18, 1]);
        }
        "SandboxWait" => {
            out.push(0x15);
            out.extend(120f32.to_le_bytes());
        }
        "SandboxGetLogs" => {
            out.extend([0x10, 1, 0x1d]);
            out.extend(5f32.to_le_bytes());
        }
        _ => return Err(no()),
    }
    Ok(out)
}
fn unary(stage: &Stage, method: &str, expected: &[u8]) -> Result<Option<Vec<u8>>, LabError> {
    match stage {
        Stage::Empty(_) => Ok(None),
        Stage::Unary(v) => {
            require(
                v.method == method
                    && v.request.bytes(CONTROL)? == expected
                    && (v.rpc_entered || v.response.is_none()),
            )?;
            v.response.as_ref().map(|p| p.bytes(MAX_REPLY)).transpose()
        }
        _ => Err(no()),
    }
}
fn incomplete(
    c: &Capture,
    remaining: &[&Stage],
) -> Result<(core::Outcome, Option<Value>), LabError> {
    require(
        c.stop_reason == Stop::Unresolved && remaining.iter().all(|v| matches!(v, Stage::Empty(_))),
    )?;
    Ok((core::Outcome::Uncertain, None))
}
fn named(raw: &[u8], prefix: &str) -> Result<String, LabError> {
    let s = std::str::from_utf8(raw).map_err(|_| no())?;
    require(
        s.starts_with(prefix)
            && s.len() > prefix.len()
            && s.len() <= prefix.len() + 96
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
    )?;
    Ok(s.into())
}
fn measured(challenge: &str) -> Value {
    json!({"schema":"olmo-image-cpu-witness/1","challenge":challenge,"release_sha256":WORKER,"source_count":155,
        "worker_entry_sha256":ENTRY,"plan_sha256":PLAN,"uid":10001,"gid":10001})
}
pub(super) fn classify(
    raw: &[u8],
    h: &Handoff,
    original_token: &[u8],
) -> Result<(core::Outcome, Option<Value>), LabError> {
    require(!raw.is_empty() && raw.len() <= MAX_CAPTURE)?;
    let c: Capture = serde_json::from_slice(raw).map_err(|_| no())?;
    require(
        c.schema == "olmo-image-cpu-capture/1"
            && c.handoff == *h
            && c.sdk_version == "1.4.2"
            && c.proto_sha256 == PROTO,
    )?;
    require(c.stop_reason == Stop::Unresolved || c.elapsed_ms <= 180_000)?;
    // The collector bounds five gRPC prefix bytes and the original response bytes together.
    let mut remaining = WIRE_LIMIT;
    for stage in [&c.token_info, &c.create, &c.task, &c.wait, &c.stdout] {
        let replies = match stage {
            Stage::Unary(u) => u.response.as_slice(),
            Stage::Stream(s) if s.responses.len() <= 32 => s.responses.as_slice(),
            Stage::Empty(_) => &[],
            _ => return Err(no()),
        };
        for reply in replies {
            let n = usize::try_from(reply.size_bytes).map_err(|_| no())?;
            require(n <= MAX_REPLY)?;
            remaining = remaining.checked_sub(n + 5).ok_or_else(no)?;
        }
    }
    lab_core::validate_digest(&h.challenge)?;
    let rest = [&c.create, &c.task, &c.wait, &c.stdout];
    let Some(token) = unary(&c.token_info, "TokenInfoGet", &[])? else {
        return incomplete(&c, &rest);
    };
    if identity(&token).ok() != Some(identity(original_token)?) {
        return incomplete(&c, &rest);
    }
    let Some(create) = unary(&c.create, "SandboxCreate", &create_request(h))? else {
        return incomplete(&c, &rest[1..]);
    };
    let Ok(sb) = bytes(&create, 1).and_then(|b| named(b, "sb-")) else {
        return incomplete(&c, &rest[1..]);
    };
    let Some(task) = unary(
        &c.task,
        "SandboxGetTaskId",
        &request("SandboxGetTaskId", &sb)?,
    )?
    else {
        return incomplete(&c, &rest[2..]);
    };
    let Ok(ta) = bytes(&task, 1).and_then(|b| named(b, "ta-")) else {
        return incomplete(&c, &rest[2..]);
    };
    let Some(wait) = unary(&c.wait, "SandboxWait", &request("SandboxWait", &sb)?)? else {
        return incomplete(&c, &rest[3..]);
    };
    let result = bytes(&wait, 1)?;
    let status = number(result, 1)?;
    let exit = number(result, 3)?;
    if c.stop_reason == Stop::TerminalFailure {
        require(
            (matches!(status, 2..=4) || (status == 1 && exit != 0))
                && matches!(c.stdout, Stage::Empty(_)),
        )?;
        return Ok((core::Outcome::Failed, None));
    }
    if status != 1 || exit != 0 {
        return incomplete(&c, &rest[3..]);
    }
    let Stage::Stream(s) = &c.stdout else {
        require(matches!(c.stdout, Stage::Empty(_)))?;
        return incomplete(&c, &[]);
    };
    let req = s.request.bytes(CONTROL)?;
    require(
        s.method == "SandboxGetLogs"
            && req == request("SandboxGetLogs", &sb)?
            && s.responses.len() <= 32
            && s.provider_status.is_none()
            && s.last_entry_id.is_none()
            && (s.rpc_entered || (!s.eof_observed && !s.stream_complete && s.responses.is_empty())),
    )?;
    let mut frames = Vec::with_capacity(s.responses.len());
    let mut remaining = WIRE_LIMIT;
    for item in &s.responses {
        let frame = item.bytes(remaining)?;
        remaining -= frame.len();
        frames.push(frame);
    }
    if c.stop_reason == Stop::Unresolved {
        return Ok((core::Outcome::Uncertain, None));
    }
    require(
        s.eof_observed && s.stream_complete && s.rpc_entered && stdout::terminal_task(&task)? == ta,
    )?;
    let mut expected = encode(&measured(&h.challenge))?;
    expected.push(b'\n');
    let (actual, named_frames) = stdout::cpu_witness_stream(&sb, &ta, &req, &frames, MAX_STDOUT)?;
    require(actual == expected)?;
    Ok((
        core::Outcome::Completed,
        Some(json!({"sandbox_id":sb,"task_id":ta,"release_sha256":WORKER,
        "source_count":155,"worker_entry_sha256":ENTRY,"plan_sha256":PLAN,"stdout_sha256":hash(&actual),
        "all_data_frames_named_task":named_frames})),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    const POSITIVE: &str = include_str!("../tests/fixtures/olmo_cpu_generated_sdk_success_v1.json");
    fn original(b: &[u8]) -> Value {
        serde_json::to_value(RawObject::new(b)).unwrap()
    }
    fn raw(o: &Value) -> Vec<u8> {
        STANDARD.decode(o["raw_base64"].as_str().unwrap()).unwrap()
    }
    fn run(
        v: &Value,
        h: &Handoff,
        token: &[u8],
    ) -> Result<(core::Outcome, Option<Value>), LabError> {
        classify(&serde_json::to_vec(v).unwrap(), h, token)
    }
    #[test]
    fn measured_sdk_original_requires_selected_app_task_exit_and_contents() {
        let v: Value = serde_json::from_str(POSITIVE).unwrap();
        let h: Handoff = serde_json::from_value(v["handoff"].clone()).unwrap();
        let token = raw(&v["token_info"]["response"]);
        let receipt = crate::Receipt {
            command_id: cpu::CONSUME_ID.into(),
            sequence: 1382,
            head: h.consumption_head.clone(),
            request_hash: "a".repeat(64),
            outcome: Value::Null,
        };
        assert_eq!(h.challenge, handoff(&receipt).unwrap().challenge);
        let (result, proof) = run(&v, &h, &token).unwrap();
        assert_eq!(result, core::Outcome::Completed);
        assert_eq!(proof.unwrap()["all_data_frames_named_task"], true);
        let mut cases = Vec::new();
        for stage in ["create", "task", "wait", "stdout"] {
            let mut q = v.clone();
            let mut b = raw(&q[stage]["request"]);
            b.extend([0xf8, 0x07, 0x01]);
            q[stage]["request"] = original(&b);
            cases.push(q);
        }
        for (before, after) in [
            (b"ta-fixture".as_slice(), b"ta-foreign".as_slice()),
            (WORKER.as_bytes(), "0".repeat(64).as_bytes()),
            (h.challenge.as_bytes(), "1".repeat(64).as_bytes()),
        ] {
            let mut q = v.clone();
            let mut b = raw(&q["stdout"]["responses"][0]);
            let pos = b.windows(before.len()).position(|w| w == before).unwrap();
            b[pos..pos + before.len()].copy_from_slice(after);
            q["stdout"]["responses"][0] = original(&b);
            cases.push(q);
        }
        let mut q = v.clone();
        q["stdout"]["responses"].as_array_mut().unwrap().pop();
        cases.push(q);
        let mut q = v.clone();
        q["stdout"]["stream_complete"] = json!(false);
        cases.push(q);
        let mut q = v.clone();
        q["elapsed_ms"] = json!(180001);
        cases.push(q);
        let mut q = v.clone();
        q["handoff"]["image_id"] = json!("im-other");
        cases.push(q);
        let mut q = v.clone();
        q["wait"]["response"] = original(&[10, 2, 8, 2]);
        cases.push(q);
        for q in cases {
            assert!(run(&q, &h, &token).is_err());
        }
        assert!(run(&v, &h, b"\x0a\x01x\x12\x01y\x1a\x01z").is_err());

        let mut q = v.clone();
        let b = raw(&q["stdout"]["responses"][0]);
        let mut rest = b.as_slice();
        assert!(matches!(field(&mut rest).unwrap(), (1, Field::Bytes(_))));
        q["stdout"]["responses"][0] = original(rest);
        assert_eq!(
            run(&q, &h, &token).unwrap().1.unwrap()["all_data_frames_named_task"],
            false
        );
    }
    #[test]
    fn lost_ack_and_real_failure_have_no_runnable_projection() {
        let v: Value = serde_json::from_str(POSITIVE).unwrap();
        let h: Handoff = serde_json::from_value(v["handoff"].clone()).unwrap();
        let token = raw(&v["token_info"]["response"]);
        let mut q = v.clone();
        q["stop_reason"] = json!("unresolved");
        q["create"]["response"] = Value::Null;
        for k in ["task", "wait", "stdout"] {
            q[k] = json!({});
        }
        assert_eq!(
            run(&q, &h, &token).unwrap(),
            (core::Outcome::Uncertain, None)
        );
        let mut q = v.clone();
        q["stop_reason"] = json!("terminal_failure");
        q["wait"]["response"] = original(&[10, 2, 8, 2]);
        q["stdout"] = json!({});
        assert_eq!(run(&q, &h, &token).unwrap(), (core::Outcome::Failed, None));
        q["wait"]["response"] = original(&[10, 2, 8, 1]);
        assert!(run(&q, &h, &token).is_err());
    }
}
