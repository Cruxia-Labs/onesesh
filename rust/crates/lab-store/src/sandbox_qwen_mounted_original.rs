//! Decode only the enrolled Mac's native RPC messages for this consumed permit.
//! Originals come from its protected manager file, never from the HTTP request.
use super::{
    calibration_collection as codec, calibration_readback, calibration_result, calibration_timeout,
    native_create_observation, prepare_read, stdout,
};
use lab_core::worker_gate::SandboxIdentityV1;
use lab_core::{
    qwen_mounted_cpu::{
        self as cpu,
        channel::{Job, Original, Scope},
        Role,
    },
    qwen_volume as vol, LabError,
};
use serde_json::{json, Value};

fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Invalid(
            "Native mounted observation differs from the enrolled Mac, worker or consumed receipt"
                .into(),
        ))
    }
}
fn exact(v: &Value, names: &[&str]) -> Result<(), LabError> {
    need(
        v.as_object()
            .is_some_and(|o| o.len() == names.len() && names.iter().all(|k| o.contains_key(*k))),
    )
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    v[k].as_str()
        .ok_or_else(|| LabError::Invalid("Missing native identity".into()))
}
fn unary(v: &Value, method: &str, bound: usize) -> Result<(Vec<u8>, Vec<u8>), LabError> {
    exact(v, &["method", "request", "response", "stream_complete"])?;
    need(v["method"] == method && v["stream_complete"] == true)?;
    Ok((
        codec::raw(&v["request"], bound)?,
        codec::raw(&v["response"], 256 * 1024)?,
    ))
}
pub(crate) struct Checked {
    pub sandbox: String,
    pub task: Option<String>,
    pub exit: Option<i32>,
    pub timeout: Option<lab_core::calibration_collection::ProviderTimeout>,
    pub result: Option<Vec<u8>>,
}
impl Checked {
    pub(crate) fn original(&self, verb: &str) -> Result<Original<'_>, LabError> {
        Ok(match verb {
            "created" => Original::Created {
                sandbox: &self.sandbox,
            },
            "task" => Original::Task {
                sandbox: &self.sandbox,
                task: self
                    .task
                    .as_deref()
                    .ok_or_else(|| LabError::Invalid("missing task".into()))?,
            },
            "collect" => Original::Terminal {
                sandbox: &self.sandbox,
                task: self
                    .task
                    .as_deref()
                    .ok_or_else(|| LabError::Invalid("missing task".into()))?,
                exit: self.exit,
                timeout: self.timeout,
                result: self.result.as_deref(),
            },
            _ => return Err(LabError::Invalid("unknown mounted original".into())),
        })
    }
}
pub(crate) fn verify(
    s: &Scope,
    j: &Job,
    verb: &str,
    raw: &[u8],
    permit: &Value,
    created: Option<&[u8]>,
    observed: u64,
) -> Result<Checked, LabError> {
    let v = codec::wire(raw, 32 * 1024 * 1024)?;
    let issued = j
        .issued_unix_seconds
        .ok_or_else(|| LabError::Invalid("missing consumed permit".into()))?;
    let date = v["observed_unix_seconds"]
        .as_u64()
        .ok_or_else(|| LabError::Invalid("missing original clock".into()))?;
    need(
        v["origin"] == "named_mac_operator"
            && v["operator_sha256"] == s.operator_sha256
            && v["permit_sha256"]
                == sagrada_lab::sha256(&lab_core::canonical_record_bytes(permit)?)
            && date >= issued
            && date <= observed.saturating_add(2)
            && (verb != "created"
                || date <= j.expires_unix_seconds.unwrap_or(0).saturating_add(125)),
    )?;
    let (account_query, account) = unary(&v["account"], "TokenInfoGet", 0)?;
    let (_, workspace, label) = stdout::token_identity(&account)?;
    need(account_query.is_empty() && workspace == vol::WORKSPACE && label == vol::PROFILE)?;
    let sandbox = text(&v, "sandbox_id")?.to_owned();
    lab_core::validate_id(&sandbox)?;
    need(sandbox.starts_with("sb-"))?;
    let mut checked = Checked {
        sandbox: sandbox.clone(),
        task: None,
        exit: None,
        timeout: None,
        result: None,
    };
    if verb == "created" {
        exact(
            &v,
            &[
                "schema",
                "origin",
                "operator_sha256",
                "permit_sha256",
                "workspace_id",
                "account",
                "create",
                "observed_unix_seconds",
                "sandbox_id",
                "state",
            ],
        )?;
        need(
            v["schema"] == "catechism-qwen-mounted-create-original/1"
                && v["workspace_id"] == vol::WORKSPACE
                && v["state"] == "created"
                && created.is_none(),
        )?;
        let (query, reply) = unary(&v["create"], "SandboxCreate", 64 * 1024)?;
        let expected = cpu::create_bytes(
            j.role,
            &j.pair.volume_id,
            j.verification.as_ref().map(|x| x.report_sha256.as_str()),
        )?;
        need(
            query == expected
                && native_create_observation::olmo_create_identity(&reply, vol::APP)? == sandbox,
        )?;
        return Ok(checked);
    }
    exact(
        &v,
        &[
            "schema",
            "origin",
            "operator_sha256",
            "permit_sha256",
            "create_original_sha256",
            "sandbox_id",
            "task_id",
            "observed_unix_seconds",
            "state",
            "account",
            "task",
            "wait",
            "stdout",
        ],
    )?;
    let birth =
        created.ok_or_else(|| LabError::Invalid("missing original sandbox creation".into()))?;
    need(
        v["schema"] == "catechism-qwen-mounted-observation/1"
            && v["create_original_sha256"] == sagrada_lab::sha256(birth)
            && Some(sandbox.as_str()) == j.sandbox_id.as_deref()
            && j.create_original_sha256 == Some(sagrada_lab::sha256(birth)),
    )?;
    let b = codec::wire(birth, 256 * 1024)?;
    let ack = codec::raw(&b["create"]["response"], 8192)?;
    need(native_create_observation::olmo_create_identity(&ack, vol::APP)? == sandbox)?;
    let mut tail = ack.as_slice();
    stdout::field(&mut tail)?;
    let app = (!tail.is_empty()).then_some(vol::APP);
    let task = text(&v, "task_id")?.to_owned();
    lab_core::validate_id(&task)?;
    need(task.starts_with("ta-"))?;
    let (query, task_raw) = unary(&v["task"], "SandboxGetTaskId", 8192)?;
    need(query == prepare_read("task", &sandbox)?)?;
    let id = SandboxIdentityV1 {
        sandbox_id: sandbox.clone(),
        task_id: task.clone(),
    };
    checked.task = Some(task.clone());
    if verb == "task" {
        need(v["state"] == "task_observed" && v["wait"] == json!({}) && v["stdout"] == json!({}))?;
        if stdout::verify_bootstrap_target(&id, &ack[..ack.len() - tail.len()], &task_raw).is_err()
        {
            // A short verifier may already be finished when its task is first
            // discovered. This receipt binds its identity only.
            // Completed and failed tasks can both predate our first read. The
            // outcome is independently interpreted later from task and wait.
            codec::failed_task_identity(&task_raw, &task)?;
        }
        return Ok(checked);
    }
    need(verb == "collect" && Some(task.as_str()) == j.task_id.as_deref())?;
    let (query, wait) = unary(&v["wait"], "SandboxWait", 8192)?;
    need(query == prepare_read("status", &sandbox)?)?;
    if v["state"] == "stdout_observed" {
        need(stdout::terminal_task(&task_raw)? == task)?;
        stdout::successful_olmo_wait(&wait, app)?;
        exact(
            &v["stdout"],
            &["method", "request", "frames", "eof", "stream_complete"],
        )?;
        let (req, frames) = codec::ordered_logs(&v["stdout"])?;
        let pin = if j.role == Role::Verify {
            &j.ticket.request_sha256
        } else {
            cpu::SCIENCE_REQUEST
        };
        let data = calibration_result::decode(&id, pin, &req, &frames)?;
        if j.role == Role::Verify {
            cpu::verify_report(
                &j.pair.volume_id,
                &j.ticket.request_sha256,
                cpu::channel::MANIFEST_BYTES,
                &data,
            )?;
        } else {
            let report: Value = serde_json::from_slice(&data)
                .map_err(|_| LabError::Invalid("invalid raw numerical report".into()))?;
            need(
                report["schema"] == "catechism-linux-calibration-result/1"
                    && report["worker_status"] == "completed"
                    && report["manifest_sha256"] == cpu::MANIFEST
                    && report["model"] == "Qwen/Qwen2.5-7B-Instruct"
                    && report["revision"] == "a09a35458c702b33eeacc393d103063234e8bc28"
                    && report["generated_task_seed"] == 80327
                    && report["execution"]["current_plan_sha256"]
                        == "9fd6968be0e2c9a4dae3554d4de047d83bfa3da331121e632348c235b74de84a",
            )?;
        }
        checked.result = Some(data);
        checked.exit = Some(0);
    } else {
        need(v["state"] == "terminal_unsuccessful" && v["stdout"] == json!({}))?;
        if let Ok(reason) = calibration_timeout::wait(&wait, app) {
            calibration_timeout::task(&task_raw, &task, reason)?;
            checked.timeout = Some(reason);
        } else {
            let exit = calibration_readback::explicit_failed_exit(&wait, app)?;
            compatible_failed_task(&task_raw, &task, exit)?;
            checked.exit = Some(exit);
        }
    }
    Ok(checked)
}

fn compatible_failed_task(wire: &[u8], task: &str, wait_exit: i32) -> Result<(), LabError> {
    codec::failed_task_identity(wire, task)?;
    let mut fields = wire;
    while !fields.is_empty() {
        if let (2, stdout::Field::Bytes(mut summary)) = stdout::field(&mut fields)? {
            let mut exit = None;
            let mut status = None;
            while !summary.is_empty() {
                match stdout::field(&mut summary)? {
                    (1, stdout::Field::Int(n)) if status.is_none() => status = Some(n),
                    (3, stdout::Field::Int(n)) if exit.is_none() => exit = Some(n as u32 as i32),
                    (1 | 3, _) => return Err(LabError::Invalid("conflicting task result".into())),
                    _ => (),
                }
            }
            need(
                status.is_none_or(|n| matches!(n, 0 | 2..=7))
                    && exit.is_none_or(|n| n == wait_exit),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn differing_terminal_task_and_wait_do_not_release_capacity() {
        // SandboxGetTaskIdResponse with task "ta-A", GENERIC_STATUS_FAILURE and an explicit exit code 17.
        let failed = [10, 4, b't', b'a', b'-', b'A', 18, 4, 8, 2, 24, 17];
        compatible_failed_task(&failed, "ta-A", 17).unwrap();
        assert!(compatible_failed_task(&failed, "ta-A", 7).is_err());
        assert!(compatible_failed_task(&failed, "ta-B", 17).is_err());
        let mut success = failed;
        success[9] = 1;
        assert!(compatible_failed_task(&success, "ta-A", 17).is_err());
        let duplicate = [10, 4, b't', b'a', b'-', b'A', 18, 6, 8, 2, 24, 17, 24, 17];
        assert!(compatible_failed_task(&duplicate, "ta-A", 17).is_err());
    }
}
