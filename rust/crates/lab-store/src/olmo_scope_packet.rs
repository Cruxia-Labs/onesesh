//! Build a single immutable guest packet from already-captured Store originals.
//! No provider calls, state changes, authority acquisition or token generation.
use lab_core::{
    olmo::{self, NativeTask, Readback, Role},
    LabError,
};
use serde_json::{json, value::RawValue, Value};
use std::collections::BTreeMap;

const ASSETS: &str = "/assets/olmo";
const SCRATCH: &str = "/scratch/olmo";
const PUBLISHED: &str = "/published/olmo";
const WRITER_DRIVER: &str = "23e586bc30a2f56da3a0c1d171c8f9dcfc9ad2530cbe2217977cf2da3a7f08f5";
const READER_DRIVER: &str = "0b6c25250830348c3d5f15831dcfc7932d3775959f6058d88a54ebbf850cd58f";
const IMAGE: &str = crate::provisioning::OLMO_REGISTRY_IMAGE;
const LIMIT: usize = 768 * 1024;

pub(crate) struct WriterOrigin<'a> {
    pub(crate) task: &'a NativeTask,
    pub(crate) report: &'a [u8],
    pub(crate) result: &'a [u8],
    pub(crate) command: &'a [u8],
    pub(crate) readback: &'a Readback,
}
pub(crate) struct ScopeInputs<'a> {
    pub(crate) task: &'a NativeTask,
    pub(crate) claim_id: &'a str,
    pub(crate) claim_head: &'a str,
    pub(crate) start_head: &'a str,
    pub(crate) specification_sha256: &'a str,
    pub(crate) parent_tensor_sha256: &'a str,
    pub(crate) runtime_sha256: &'a str,
    pub(crate) publication_volume: &'a str,
    pub(crate) scientific_request: &'a [u8],
    pub(crate) worker_release: &'a [u8],
    pub(crate) deployment: &'a Value,
    pub(crate) grant_originals: &'a [Vec<u8>],
    pub(crate) ca_pem: &'a str,
    pub(crate) token: &'a str,
    pub(crate) writer: Option<WriterOrigin<'a>>,
}
fn bad() -> LabError {
    LabError::Invalid("OLMo numerical bootstrap original differs".into())
}
fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}
fn sha(raw: &[u8]) -> String {
    sagrada_lab::sha256(raw)
}
fn val(raw: &[u8]) -> Result<Value, LabError> {
    crate::olmo_workload_roles::parse(raw)
}
fn bytes(v: &Value) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_artifact_record_bytes_v1(v)
}
fn digest(v: &Value) -> Result<String, LabError> {
    Ok(sha(&bytes(v)?))
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    v[k].as_str().ok_or_else(bad)
}
fn number(v: &Value, k: &str) -> Result<u64, LabError> {
    v[k].as_u64().filter(|v| *v > 0).ok_or_else(bad)
}
fn object(base: Value, nested: &[(&str, &[u8])]) -> Result<Vec<u8>, LabError> {
    let mut fields: BTreeMap<String, Box<RawValue>> =
        serde_json::from_value(base).map_err(|_| bad())?;
    for (name, raw) in nested {
        let value: Box<RawValue> = serde_json::from_slice(raw).map_err(|_| bad())?;
        need(fields.insert((*name).into(), value).is_none())?;
    }
    serde_json::to_vec(&fields).map_err(|_| bad())
}
fn grant(all: &[Vec<u8>], schema: &str) -> Result<Value, LabError> {
    let mut found = None;
    for raw in all {
        let row: Value = serde_json::from_slice(raw).map_err(|_| bad())?;
        if row["schema"] == schema {
            need(found.is_none())?;
            found = Some(val(raw)?);
        }
    }
    found.ok_or_else(bad)
}
fn scoped(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn label(role: Role) -> Result<&'static str, LabError> {
    match role {
        Role::ReadUpdate2 => Ok("boundary2"),
        Role::ReadUpdate3 => Ok("final3"),
        _ => Err(bad()),
    }
}
fn resource(d: &Value, storage: u64, command_bytes: u64) -> Result<Value, LabError> {
    let cpu = number(d, "cpu_milli")?;
    let mem = number(d, "memory_mib")?;
    let timeout = number(d, "timeout_seconds")?;
    let hold = number(d, "reservation_nano_usd")?;
    need(
        cpu <= 32000
            && cpu % 1000 == 0
            && mem <= 524288
            && timeout <= 3600
            && hold <= 1_000_000_000_000_000
            && storage > 0
            && storage <= 1 << 40
            && command_bytes > 0
            && command_bytes <= 1 << 20,
    )?;
    Ok(
        json!({"cpu":cpu/1000,"memory_mib":mem,"timeout_seconds":timeout,"max_cost_nano_usd":hold,
        "scratch_bytes":storage,"checkpoint_bytes":storage,"command_bytes":command_bytes,"receipt_bytes":1<<20}),
    )
}

pub(crate) fn verify_stage_paths(
    role: Role,
    scientific_request: &[u8],
    deployment: &Value,
    grant_originals: &[Vec<u8>],
    execution: &str,
    attempt: &str,
) -> Result<(), LabError> {

    verify_selected_paths(role,scientific_request,deployment,grant_originals,execution,attempt,None)
}
pub(crate) fn verify_selected_paths(
    role: Role,
    scientific_request: &[u8],
    deployment: &Value,
    grant_originals: &[Vec<u8>],
    execution: &str,
    attempt: &str,
    paths:Option<&lab_core::olmo_recovery::Paths>,
) -> Result<(), LabError> {
    let req = val(scientific_request)?;
    need(
        scoped(execution, "exec_")
            && scoped(attempt, "attempt_")
            && deployment["role"] == role.label()
            && deployment["image_manifest_sha256"] == olmo::WORKER_IMAGE
            && deployment["worker_release_sha256"] == olmo::WORKER
            && grant_originals
                .iter()
                .filter(|r| r.as_slice() == scientific_request)
                .count()
                == 1,
    )?;
    let publication = text(&deployment["volumes"], "publication")?;
    if role == Role::Writer {
        let e = grant(grant_originals, "language-writer-enrollment/1")?;
        crate::olmo_workload_roles::writer(&e)?;
        need(
            sha(scientific_request) == olmo::WRITER
                && e["volume"] == publication
                && e["asset_root"] == ASSETS
                && e["scratch_root"] == paths.map_or(SCRATCH,|p|p.scratch_writer_root.as_str())
                && e["publication_root"] == paths.map_or(PUBLISHED,|p|p.publication_root.as_str()),
        )?;
        resource(
            deployment,
            number(&e, "max_checkpoint_bytes")?,
            scientific_request.len() as u64,
        )?;
    } else {
        let _ = label(role)?;
        let release = grant(grant_originals, "language-remote-release/1")?;
        need(
            digest(&release["source_sha256"])? == READER_DRIVER
                && release["image"] == IMAGE
                && release["resource"] == "gpu"
                && release["runtime_sha256"] == req["expected_context"]["runtime_sha256"]
                && release["operations"]
                    .as_array()
                    .is_some_and(|v| v.iter().any(|op| op == "read_checkpoint"))
                && req["route"] == "pinned_pretrained"
                && req["asset_root"] == ASSETS
                && req["materialized_root"]
                    == format!("{SCRATCH}/{execution}/{attempt}/materialized")
                && req["expected_context"]["volume"] == publication
                && req["expected_context"]["execution_id"] != execution
                && req["expected_context"]["attempt_id"] != attempt,
        )?;
        let ctx = &req["expected_context"];
        let references_root = format!(
            "{PUBLISHED}/{}/{}/",
            text(ctx, "execution_id")?,
            text(ctx, "attempt_id")?
        );
        let references_root=paths.map(|p|format!("{}/",p.reader_publication_root)).unwrap_or(references_root);
        let path = text(&req, "publication_root")?;
        let rid = path
            .strip_prefix(&references_root)
            .and_then(|rest| rest.strip_prefix("backend_checkpoint_"))
            .ok_or_else(bad)?;
        lab_core::validate_digest(rid)?;
        let size = number(&req, "max_total_bytes")?;
        // Digest and label are fixed-length; this is the exact command wire size.
        let cmd = json!({"schema":"language-reader-command/1","label":label(role)?,"producer_report_sha256":"0".repeat(64)});
        let resources = resource(deployment, size, bytes(&cmd)?.len() as u64)?;
        for (k, n) in resources.as_object().ok_or_else(bad)? {
            need(number(&release["caps"], k)? >= n.as_u64().ok_or_else(bad)?)?;
        }
    }
    Ok(())
}
fn writer_sources(release: &Value) -> Result<Value, LabError> {
    let mut names = vec![
        "backend_checkpoint_bytes.py",
        "backend_checkpoint_restore.py",
        "contracts.py",
        "large_model_reference.py",
        "language_checkpoint_reader.py",
        "backend_checkpoint_publish.py",
        "language_checkpoint_handoff.py",
        "language_remote_contracts.py",
        "language_start_delivery.py",
        "language_worker_driver.py",
        "language_worker_local.py",
        "language_writer_command.py",
        "remote_worker_contracts.py",
    ]
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();
    for name in [
        "decode",
        "distributed",
        "distributed_helpers",
        "encoder",
        "episode_checkpoint",
        "experience",
        "full_checkpoint_v2",
        "history_identity",
        "input_adapter",
        "lifecycle",
        "native_model",
        "pretrained",
        "training",
    ] {
        names.push(format!("backends/olmo_lifecycle_v1/{name}.py"));
    }
    let mut map = BTreeMap::new();
    for k in names {
        map.insert(k.clone(), text(&release["sources"], &k)?);
    }
    let sources = json!(map);
    need(digest(&sources)? == WRITER_DRIVER)?;
    Ok(sources)
}
struct Parts {
    command: Vec<u8>,
    release: Value,
    enrollment: Value,
    resolved: Vec<u8>,
    resources: Value,
}
fn writer(
    v: &ScopeInputs<'_>,
    binding: &Value,
    attempt_root: &str,
    source: &Value,
    paths:Option<&lab_core::olmo_recovery::Paths>,
) -> Result<Parts, LabError> {
    need(v.writer.is_none())?;
    let enrollment = grant(v.grant_originals, "language-writer-enrollment/1")?;
    let max = number(&enrollment, "max_checkpoint_bytes")?;
    let resources = resource(v.deployment, max, v.scientific_request.len() as u64)?;
    let release = json!({"schema":"language-remote-release/1","release_id":"olmo-alpha-writer","image":IMAGE,
        "backend":"olmo_lifecycle_v1","route":"pinned_pretrained","runtime_sha256":v.runtime_sha256,
        "source_sha256":writer_sources(source)?,"operations":["write_lifecycle"],"resource":"gpu","caps":resources});
    let resolved = object(
        json!({"enrollment_sha256":digest(&enrollment)?,"command_sha256":olmo::WRITER,"binding":binding,
        "asset_root":ASSETS,"output_root":format!("{attempt_root}/run"),
        "publication_root":format!("{}/{}/{}",paths.map_or(PUBLISHED,|p|p.publication_root.as_str()),v.task.stage.execution_id,v.task.stage.attempt_id),
        "volume":v.publication_volume,"max_checkpoint_bytes":max,"start_authorized":false,"provider_qualified":false}),
        &[("command", v.scientific_request)],
    )?;
    Ok(Parts {
        command: v.scientific_request.to_vec(),
        release,
        enrollment,
        resolved,
        resources,
    })
}
fn reader(
    v: &ScopeInputs<'_>,
    binding: &Value,
    attempt_root: &str,
    source: &Value,
    paths:Option<&lab_core::olmo_recovery::Paths>,
) -> Result<Parts, LabError> {
    let w = v.writer.as_ref().ok_or_else(bad)?;
    let read = w.readback;
    let report = val(w.report)?;
    let result = val(w.result)?;
    let req = val(v.scientific_request)?;
    let ctx = &req["expected_context"];
    let rsha = sha(w.result);
    let repin = sha(w.report);
    let rel = grant(v.grant_originals, "language-remote-release/1")?;
    let fields: BTreeMap<String, &RawValue> =
        serde_json::from_slice(w.report).map_err(|_| bad())?;
    need(
        fields.len() == 8
            && [
                "schema",
                "binding_id",
                "request_sha256",
                "remote_job_id",
                "remote_invocation_id",
                "status",
                "result",
                "error",
            ]
            .iter()
            .all(|name| fields.contains_key(*name))
            && fields.get("result").ok_or_else(bad)?.get().as_bytes() == w.result
            && w.task.stage == read.stage
            && w.task.consumption_sequence == read.consumption_sequence
            && w.task.sandbox_id == read.sandbox_id
            && w.task.task_id == read.task_id
            && w.task.stage.role == Role::Writer
            && w.task.stage.campaign_sha256 == v.task.stage.campaign_sha256
            && w.task.sandbox_id != v.task.sandbox_id
            && w.task.task_id != v.task.task_id
            && report["remote_job_id"] == w.task.sandbox_id
            && report["remote_invocation_id"] == w.task.task_id
            && report["schema"] == "language-worker-report/1"
            && report["status"] == "completed"
            && report["error"].is_null()
            && w.task.stage.request_sha256 == olmo::WRITER
            && report["binding_id"] == format!("ladm_{}", text(&report, "request_sha256")?)
            && read.result.sha256 == rsha
            && read.result.size_bytes == w.result.len() as u64
            && sha(w.command) == olmo::WRITER
            && v.grant_originals
                .iter()
                .filter(|r| r.as_slice() == w.result)
                .count()
                == 1
            && ctx["execution_id"] == w.task.stage.execution_id
            && ctx["attempt_id"] == w.task.stage.attempt_id
            && ctx["parent_sha256"] == v.parent_tensor_sha256
            && ctx["runtime_sha256"] == v.runtime_sha256,
    )?;
    crate::olmo_workload_roles::verify_hosted_output(
        Role::Writer,
        w.result,
        w.command,
        v.parent_tensor_sha256,
        v.runtime_sha256,
        &w.task.stage.execution_id,
        &w.task.stage.attempt_id,
        v.publication_volume,
    )?;
    need(crate::olmo_workload_roles::reader_at(&req, w.result, &rel,paths.map(|p|p.reader_publication_root.as_str()))? == v.task.stage.role)?;
    for (k, pin) in rel["source_sha256"].as_object().ok_or_else(bad)? {
        need(source["sources"][k] == *pin)?;
    }
    let label = label(v.task.stage.role)?;
    let assertion = json!({"schema":"olmo-native-writer-readback-assessment/1","context":ctx,"report_sha256":repin,
        "result_sha256":rsha,"readback":read,"internally_consistent":true});
    let max = number(&req, "max_total_bytes")?;
    let enrollment = json!({"schema":"language-reader-enrollment/1","producer_binding_id":report["binding_id"],
        "producer_report_sha256":repin,"producer_assessment_sha256":digest(&assertion)?,"producer_command_sha256":olmo::WRITER,"asset_root":ASSETS,
        "publication_root":paths.map(|p|p.reader_publication_root.clone()).unwrap_or_else(||format!("{PUBLISHED}/{}/{}",w.task.stage.execution_id,w.task.stage.attempt_id)),
        "scratch_root":SCRATCH,"source_sha256":req["source_sha256"],"max_checkpoint_bytes":max});
    let command = bytes(
        &json!({"schema":"language-reader-command/1","label":label,"producer_report_sha256":repin}),
    )?;
    let resolved = object(
        json!({"schema":"language-reader-resolution/1","reader_request_sha256":sha(v.scientific_request),"invocation_root":attempt_root,
        "binding":binding,"enrollment_sha256":digest(&enrollment)?,"start_authorized":false,"provider_verified":false,"accepted":false}),
        &[("reader_request", v.scientific_request)],
    )?;
    let resources = resource(v.deployment, max, command.len() as u64)?;
    need(result["checkpoint_handoff"]["context"] == *ctx)?;
    Ok(Parts {
        command,
        release: rel,
        enrollment,
        resolved,
        resources,
    })
}
pub(crate) fn build(v: &ScopeInputs<'_>) -> Result<Vec<u8>, LabError> {
    build_selected(v,None)
}
pub(crate) fn build_selected(v:&ScopeInputs<'_>,paths:Option<&lab_core::olmo_recovery::Paths>)->Result<Vec<u8>,LabError> {
    let t = v.task;
    verify_selected_paths(
        t.stage.role,
        v.scientific_request,
        v.deployment,
        v.grant_originals,
        &t.stage.execution_id,
        &t.stage.attempt_id,
        paths,
    )?;
    for key in [
        v.claim_head,
        v.start_head,
        v.specification_sha256,
        v.parent_tensor_sha256,
        v.runtime_sha256,
        v.token,
    ] {
        lab_core::validate_digest(key)?;
    }
    lab_core::validate_id(v.claim_id)?;
    need(
        !v.claim_id.is_empty()
            && v.claim_id.len() <= 200
            && t.consumption_sequence > 0
            && t.sandbox_id.starts_with("sb-")
            && t.task_id.starts_with("ta-")
            && (v.specification_sha256 == olmo::PLAN
                || (t.stage.role != Role::Writer
                    && v.specification_sha256 == t.stage.request_sha256))
            && t.stage.request_sha256 == sha(v.scientific_request)
            && sha(v.worker_release) == olmo::WORKER
            && v.publication_volume == text(&v.deployment["volumes"], "publication")?
            && !v.ca_pem.is_empty()
            && v.ca_pem.is_ascii()
            && v.ca_pem.len() <= 256 * 1024
            && sha(v.ca_pem.as_bytes())
                == text(&v.deployment["publication_endpoint"], "ca_sha256")?,
    )?;
    let source = val(v.worker_release)?;
    need(source["schema"] == "language-publication-source-release/1")?;
    let binding = json!({"execution_id":t.stage.execution_id,"attempt_id":t.stage.attempt_id,"spec_id":format!("spec_{}",v.specification_sha256),"claim_id":v.claim_id,"claim_head":v.claim_head});
    let scratch=if t.stage.role==Role::Writer {paths.map_or(SCRATCH,|p|p.scratch_writer_root.as_str())}else{SCRATCH};
    let attempt_root = format!("{scratch}/{}/{}", t.stage.execution_id, t.stage.attempt_id);
    let is_writer = t.stage.role == Role::Writer;
    let p = if is_writer {
        writer(v, &binding, &attempt_root, &source,paths)?
    } else {
        reader(v, &binding, &attempt_root, &source,paths)?
    };
    let release_sha = digest(&p.release)?;
    let mut request = json!({"schema":"language-remote-request/1","binding":binding,"release_sha256":release_sha,"operation":if is_writer{"write_lifecycle"}else{"read_checkpoint"},
        "route":"pinned_pretrained","runtime_sha256":v.runtime_sha256,"command_sha256":sha(&p.command),"resources":p.resources});
    let request_sha = digest(&request)?;
    request["request_sha256"] = json!(request_sha);
    let binding_id = if is_writer {
        format!("ladm_{request_sha}")
    } else {
        format!("lrdr_{}", digest(&request)?)
    };
    let mut nested = vec![("resolved", p.resolved.as_slice())];
    if !is_writer {
        nested.push(("command", p.command.as_slice()));
    }
    let delivery = object(
        json!({"schema":if is_writer{"language-start-delivery/1"}else{"language-reader-delivery/1"},"request":request,
        "release":p.release,"enrollment":p.enrollment}),
        &nested,
    )?;
    let dpin = sha(&delivery);
    let grant = object(
        json!({"binding_id":binding_id,"remote_job_id":t.sandbox_id,"remote_invocation_id":t.task_id,"request_sha256":request_sha,
        "start_authorized":true,"accepted":false,"reservation_released":false,"provider_attested":false,"retry_authorized":false,
        "head":v.start_head,"delivery_sha256":dpin}),
        &[("delivery", &delivery)],
    )?;
    let pins = json!({"expected_binding_id":binding_id,"expected_request_sha256":request_sha,"expected_release_sha256":release_sha,"expected_delivery_sha256":dpin,
        "remote_job_id":t.sandbox_id,"remote_invocation_id":t.task_id});
    let mut input = json!({"pins":pins});
    if !is_writer {
        input["cuda_visible_devices"] = json!("0");
    }
    let input = object(
        input,
        &[("grant", &grant), ("source_release", v.worker_release)],
    )?;
    let scope = object(
        json!({"schema":"language-publication-scope/1","binding_id":binding_id,"request_sha256":request_sha,"remote_job_id":t.sandbox_id,
        "remote_invocation_id":t.task_id,"max_report_bytes":1<<20,"workspace":format!("{attempt_root}/report-custody"),
        "endpoint":v.deployment["publication_endpoint"],"publication_release_sha256":olmo::WORKER}),
        &[("publication_release", v.worker_release)],
    )?;
    let publication = object(
        json!({"ca_pem":v.ca_pem,"token":v.token}),
        &[("scope", &scope)],
    )?;
    let packet = object(
        json!({"schema":"olmo-numerical-bootstrap/1","input_sha256":sha(&input),"scope_sha256":sha(&scope)}),
        &[("input", &input), ("publication", &publication)],
    )?;
    need(packet.len() <= LIMIT)?;
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_core::remote::ObjectRef;
    fn pin(raw: &[u8]) -> ObjectRef {
        ObjectRef {
            sha256: sha(raw),
            size_bytes: raw.len() as u64,
        }
    }
    fn task(role: Role, req: &[u8], n: usize) -> NativeTask {
        let suffix = match n {
            0 => "a",
            1 => "b",
            _ => "c",
        }
        .repeat(32);
        NativeTask {
            stage: olmo::StageUse {
                activation_id: "activation".into(),
                campaign_sha256: "1".repeat(64),
                role,
                execution_id: format!("exec_{suffix}"),
                attempt_id: format!("attempt_{suffix}"),
                worker_id: "worker".into(),
                consumption_command_id: format!("consume-{n}"),
                request_sha256: sha(req),
            },
            consumption_sequence: 10 + n as u64,
            sandbox_id: format!("sb-fixture{n}"),
            task_id: format!("ta-fixture{n}"),
            create_reply_sha256: "2".repeat(64),
            task_reply_sha256: "3".repeat(64),
            journal: pin(b"journal"),
            query: pin(b"query"),
            response_frame: pin(b"response"),
        }
    }
    #[test]
    fn embeds_original_numerical_exponent_and_rejects_collisions() {
        let raw = br#"{"lr":1e-05}"#;
        assert_eq!(
            object(json!({"stage":"reader"}), &[("config", raw)]).unwrap(),
            br#"{"config":{"lr":1e-05},"stage":"reader"}"#
        );
        assert!(object(json!({"config":1}), &[("config", raw)]).is_err());
        assert!(!scoped("attempt_fixture", "attempt_"));
    }
    #[test]
    #[ignore = "requires the public, locally generated worker qualification corpus"]
    fn three_packets_match_guest_protocol() {
        let dir =
            std::path::PathBuf::from(std::env::var_os("OLMO_NUMERICAL_OUTPUT_CORPUS").unwrap());
        let open = |k: &str| std::fs::read(dir.join(k)).unwrap();
        let write = |k: &str, b: &[u8]| std::fs::write(dir.join(k), b).unwrap();
        let writer_req = open("writer.request");
        let writer_result = open("writer.result");
        let w = task(Role::Writer, &writer_req, 0);
        let wr = val(&writer_result).unwrap();
        let ctx = &wr["checkpoint_handoff"]["context"];
        let source = open("worker.release");
        let token = "9".repeat(64);
        let ca = "DISPOSABLE TEST CA MATERIAL";
        let h = "e".repeat(64);
        let grant_vec = vec![writer_req.clone(), open("writer.enrollment")];
        let d = json!({"role":"writer","image_manifest_sha256":olmo::WORKER_IMAGE,"worker_release_sha256":olmo::WORKER,
            "cpu_milli":4000,"memory_mib":65536,"timeout_seconds":600,"reservation_nano_usd":1500000000,
            "publication_endpoint":{"host":"report.example.test","port":443,"ca_sha256":sha(ca.as_bytes()),"timeout_seconds":30},
            "volumes":{"publication":ctx["volume"],"assets":"vo-assets","scratch":"vo-scratch"}});
        let base = ScopeInputs {
            task: &w,
            claim_id: "claim-writer",
            claim_head: &h,
            start_head: &h,
            specification_sha256: olmo::PLAN,
            parent_tensor_sha256: text(ctx, "parent_sha256").unwrap(),
            runtime_sha256: text(ctx, "runtime_sha256").unwrap(),
            publication_volume: text(ctx, "volume").unwrap(),
            scientific_request: &writer_req,
            worker_release: &source,
            deployment: &d,
            grant_originals: &grant_vec,
            ca_pem: ca,
            token: &token,
            writer: None,
        };
        let pkt = build(&base).unwrap();
        let packet: Value = serde_json::from_slice(&pkt).unwrap();
        write("writer.packet", &pkt);
        let g = &packet["input"]["grant"];
        let report=object(json!({"schema":"language-worker-report/1","binding_id":g["binding_id"],"request_sha256":g["request_sha256"],
            "remote_job_id":w.sandbox_id,"remote_invocation_id":w.task_id,"status":"completed","error":null}),&[("result",&writer_result)]).unwrap();
        write("writer.report", &report);
        let read = Readback {
            stage: w.stage.clone(),
            consumption_sequence: w.consumption_sequence,
            sandbox_id: w.sandbox_id.clone(),
            task_id: w.task_id.clone(),
            result: pin(&writer_result),
            witness: pin(b"witness"),
            journal: pin(b"collection"),
            query: pin(b"read"),
            response_frame: pin(b"complete"),
        };
        write("writer.assessment",&bytes(&json!({"schema":"olmo-native-writer-readback-assessment/1","context":ctx,
            "report_sha256":sha(&report),"result_sha256":sha(&writer_result),"readback":read,"internally_consistent":true})).unwrap());
        let mut deployment = d.clone();
        for (n, (label, role)) in [
            ("boundary2", Role::ReadUpdate2),
            ("final3", Role::ReadUpdate3),
        ]
        .into_iter()
        .enumerate()
        {
            let req = open(&format!("{label}.request"));
            let t = task(role, &req, n + 1);
            let originals = vec![req.clone(), open("reader.release"), writer_result.clone()];
            deployment["role"] = json!(role.label());
            let mut job = ScopeInputs {
                task: &t,
                claim_id: "claim-reader",
                scientific_request: &req,
                deployment: &deployment,
                grant_originals: &originals,
                writer: Some(WriterOrigin {
                    task: &w,
                    report: &report,
                    result: &writer_result,
                    command: &writer_req,
                    readback: &read,
                }),
                ..base
            };
            let pkt = build(&job).unwrap_or_else(|e| panic!("{label}: {e:?}"));
            write(&format!("{label}.packet"), &pkt);
            job.writer = None;
            assert!(build(&job).is_err());
        }
    }
}
