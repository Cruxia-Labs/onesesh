//! Generated CPU report qualification only. This event is unavailable in the
//! production build and replay refuses any other Store generation. It seeds
//! no activation, paid start, native create, operating policy, or grant to run.
use crate::{storage, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{
    execution as ex, olmo, remote::ObjectRef, sandbox as core, Envelope, LabError, StateReader,
};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::collections::BTreeMap;
pub const GENERATION: &str = "local-olmo-report-fixture";
fn invalid() -> LabError {
    LabError::Invalid("Generated report fixture source differs".into())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source<'a> {
    schema: String,
    role: olmo::Role,
    token: String,
    #[serde(borrow)]
    grant: &'a RawValue,
    max_report_bytes: u64,
    writer_result_sha256: Option<String>,
}
fn pin(raw: &[u8]) -> ObjectRef {
    ObjectRef {
        sha256: sagrada_lab::sha256(raw),
        size_bytes: raw.len() as u64,
    }
}
fn member<'a>(raw: &'a RawValue, name: &str) -> Result<&'a RawValue, LabError> {
    let m: BTreeMap<&str, &RawValue> = serde_json::from_str(raw.get()).map_err(storage)?;
    m.get(name).copied().ok_or_else(invalid)
}
fn stored(r: &impl StateReader, k: &str) -> Result<Value, LabError> {
    Ok(r.entity(k)?.ok_or_else(invalid)?.data)
}
fn result(
    r: &impl StateReader,
    p: &ArtifactStore,
    role: olmo::Role,
) -> Result<Option<Vec<u8>>, LabError> {
    let Some(info) = r.entity(&format!("olmo_fixture_stage:{}", role.label()))? else {
        return Ok(None);
    };
    let attempt = info.data["attempt_id"].as_str().ok_or_else(invalid)?;
    let Some(report) = r.entity(&format!("olmo_publication_receipt:{attempt}"))? else {
        return Ok(None);
    };
    let v: olmo::PublicationReports = serde_json::from_value(report.data).map_err(storage)?;
    let [object] = v.reports.as_slice() else {
        return Err(invalid());
    };
    let b = p.read(&object.sha256).map_err(storage)?;
    if pin(&b) != *object {
        return Err(invalid());
    }
    Ok(Some(b))
}
struct Bound {
    task: olmo::NativeTask,
    packet: Vec<u8>,
    binding: String,
}
fn bound(
    r: &impl StateReader,
    p: &ArtifactStore,
    generation: &str,
    raw: &[u8],
) -> Result<Bound, LabError> {
    if generation != GENERATION
        || raw.len() > 768 * 1024
        || lab_core::activation::current(r)?.is_some()
    {
        return Err(invalid());
    }
    let s: Source = serde_json::from_slice(raw).map_err(storage)?;
    let grant: Value = serde_json::from_str(s.grant.get()).map_err(storage)?;
    let d = &grant["delivery"];
    let req = &d["request"];
    let b = &req["binding"];
    let role = s.role;
    let field = |v: &Value, k: &str| -> Result<String, LabError> {
        v[k].as_str().map(str::to_owned).ok_or_else(invalid)
    };
    let (execution, attempt) = (field(b, "execution_id")?, field(b, "attempt_id")?);
    lab_core::validate_id(&execution)?;
    lab_core::validate_id(&attempt)?;
    let (sandbox, task, binding, request) = (
        field(&grant, "remote_job_id")?,
        field(&grant, "remote_invocation_id")?,
        field(&grant, "binding_id")?,
        field(&grant, "request_sha256")?,
    );
    lab_core::validate_digest(&s.token)?;
    lab_core::validate_digest(&request)?;
    if s.schema != "generated-olmo-tls-scope/1"
        || !role.numerical()
        || s.max_report_bytes == 0
        || s.max_report_bytes > 1024 * 1024
        || req["route"] != "generated_cpu_fixture"
        || d["release"]["resource"] != "cpu"
        || grant["start_authorized"] != true
        || grant["provider_attested"] != false
        || req["request_sha256"] != request
        || !sandbox.starts_with("sb-")
        || !task.starts_with("ta-")
        || (role == olmo::Role::Writer) != s.writer_result_sha256.is_none()
        || !binding.starts_with(if role == olmo::Role::Writer {
            "ladm_"
        } else {
            "lrdr_"
        })
    {
        return Err(invalid());
    }
    if role != olmo::Role::Writer {
        let writer = result(r, p, olmo::Role::Writer)?.ok_or_else(invalid)?;
        let original: &RawValue = serde_json::from_slice(&writer).map_err(storage)?;
        let value: Value = serde_json::from_slice(&writer).map_err(storage)?;
        if value["status"] != "completed"
            || s.writer_result_sha256.as_deref()
                != Some(&sagrada_lab::sha256(
                    member(original, "result")?.get().as_bytes(),
                ))
            || value["remote_job_id"] == sandbox
            || value["remote_invocation_id"] == task
            || d["resolved"]["reader_request"]["reference"]["completed_updates"]
                != if role == olmo::Role::ReadUpdate2 {
                    2
                } else {
                    3
                }
        {
            return Err(invalid());
        }
        let writer_row = stored(r, "olmo_fixture_stage:writer")?;
        if writer_row["attempt_id"] == attempt || writer_row["execution_id"] == execution {
            return Err(invalid());
        }
    }
    let src = pin(raw);
    let ident = sagrada_lab::sha256(b"generated CPU fixture: no provider operation");
    let stage = olmo::StageUse {
        activation_id: GENERATION.into(),
        campaign_sha256: ident.clone(),
        role,
        execution_id: execution,
        attempt_id: attempt.clone(),
        worker_id: format!("fixture-{}", role.label()),
        consumption_command_id: format!("fixture-cpu-{attempt}"),
        request_sha256: request.clone(),
    };
    let task = olmo::NativeTask {
        stage,
        consumption_sequence: 0,
        sandbox_id: sandbox.clone(),
        task_id: task.clone(),
        create_reply_sha256: ident.clone(),
        task_reply_sha256: ident,
        journal: src.clone(),
        query: src.clone(),
        response_frame: src,
    };
    let packet=serde_json::to_vec(&json!({"schema":"generated-report-fixture-packet/1","input":{"grant":grant},
        "publication":{"token":s.token,"scope":{"binding_id":binding,"request_sha256":request,"remote_job_id":sandbox,"remote_invocation_id":task.task_id,"max_report_bytes":s.max_report_bytes}}})).map_err(storage)?;
    Ok(Bound {
        task,
        packet,
        binding,
    })
}
fn ev(b: &Bound, raw: &[u8]) -> ex::Evidence {
    ex::Evidence::Sandbox {
        evidence: core::Evidence::OlmoGeneratedReportScope {
            grant: olmo::PublicationGrant {
                schema: "olmo-rust-publication-grant/1".into(),
                task: b.task.clone(),
                packet: pin(&b.packet),
            },
            binding_id: b.binding.clone(),
            source: pin(raw),
        },
    }
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    p: &ArtifactStore,
    generation: &str,
) -> Result<lab_core::Transition, LabError> {
    core::validate(c)?;
    let raw = p
        .read(c.payload["original_sha256"].as_str().ok_or_else(invalid)?)
        .map_err(storage)?;
    let b = bound(r, p, generation, &raw)?;
    if p.read(&pin(&b.packet).sha256).map_err(storage)? != b.packet {
        return Err(invalid());
    }
    ex::decide(c, r, &ev(&b, &raw))
}
impl Store {
    pub fn register_generated_report_scope(
        &mut self,
        role: olmo::Role,
        raw: &[u8],
    ) -> Result<crate::Receipt, LabError> {
        let r = SqlReader(&self.connection);
        let b = bound(&r, &self.private_artifacts, &self.info()?.generation, raw)?;
        if b.task.stage.role != role {
            return Err(invalid());
        }
        let attempt = &b.task.stage.attempt_id;
        let cmdid = format!("generated-report-{}", role.label());
        if let Some(old) = self.receipt(&cmdid)? {
            if old.outcome["original_sha256"] != pin(raw).sha256 {
                return Err(invalid());
            }
            return Ok(old);
        }
        let c = Envelope {
            schema_version: 2,
            command_type: core::OLMO_FIXTURE_SCOPE.into(),
            command_id: cmdid,
            expected_head: None,
            preconditions: BTreeMap::from([
                (format!("olmo_native_task:{attempt}"), 0),
                (format!("olmo_publication_binding:{}", b.binding), 0),
                (format!("olmo_publication_grant:{attempt}"), 0),
                (format!("sandbox_bootstrap_intent:{attempt}"), 0),
                (format!("olmo_fixture_stage:{}", role.label()), 0),
            ]),
            payload: json!({"attempt_id":attempt,"original_sha256":pin(raw).sha256}),
        };
        let e = ev(&b, raw);
        ex::decide(&c, &r, &e)?;
        self.private_artifacts.put(raw).map_err(storage)?;
        self.private_artifacts.put(&b.packet).map_err(storage)?;
        self.execute_bound(&c, None, None, Some(&e))
    }
    pub fn read_generated_report_original(
        &self,
        role: olmo::Role,
    ) -> Result<Option<Vec<u8>>, LabError> {
        if self.info()?.generation != GENERATION {
            return Err(invalid());
        }
        result(&SqlReader(&self.connection), &self.private_artifacts, role)
    }
}
