//! Authenticated original report custody using the same Store and numerical grant.
//! This operation cannot allocate, dispatch, accept a checkpoint, or release funds.
use super::{invalid, native_create_observation as create};
use crate::{storage, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{
    execution as ex, olmo, remote::ObjectRef, sandbox as core, Envelope, LabError, StateReader,
};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report<'a> {
    schema: String,
    binding_id: String,
    request_sha256: String,
    #[serde(default, borrow)]
    delivery_sha256: Option<&'a RawValue>,
    remote_job_id: String,
    remote_invocation_id: String,
    status: String,
    #[serde(borrow)]
    result: &'a RawValue,
    #[serde(borrow)]
    error: &'a RawValue,
}
struct Captured {
    attempt: String,
    binding: String,
    request: String,
    token: String,
    object: ObjectRef,
}
fn entity<T: serde::de::DeserializeOwned>(r: &impl StateReader, key: &str) -> Result<T, LabError> {
    serde_json::from_value(
        r.entity(key)?
            .ok_or_else(|| invalid("OLMo publication scope unavailable"))?
            .data,
    )
    .map_err(storage)
}
fn same_token(a: &str, b: &str) -> bool {
    if a.len() != 64 || b.len() != 64 {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        difference |= x ^ y;
    }
    difference == 0
}
fn cap(raw: &[u8]) -> Result<(), LabError> {
    if raw.is_empty() || raw.len() > 1024 * 1024 {
        return Err(invalid("OLMo report body size differs"));
    }
    Ok(())
}
fn check_report(raw: &[u8], writer: bool) -> Result<Report<'_>, LabError> {
    cap(raw)?;
    let report: Report = serde_json::from_slice(raw).map_err(storage)?;
    let prefix = if writer { "ladm_" } else { "lrdr_" };
    lab_core::validate_digest(
        report
            .binding_id
            .strip_prefix(prefix)
            .ok_or_else(|| invalid("OLMo report role differs"))?,
    )?;
    lab_core::validate_digest(&report.request_sha256)?;
    if report.schema
        != if writer {
            "language-worker-report/1"
        } else {
            "language-reader-report/1"
        }
    {
        return Err(invalid("OLMo report schema differs"));
    }
    let map: BTreeMap<&str, &RawValue> = serde_json::from_slice(raw).map_err(storage)?;
    if map.contains_key("delivery_sha256") == writer {
        return Err(invalid("OLMo delivery field differs"));
    }
    match report.status.as_str() {
        "completed" if report.result.get().starts_with('{') && report.error.get() == "null" => (),
        "failed" | "uncertain" if report.result.get() == "null" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Failure {
                stage: String,
                code: String,
            }
            let error: Failure = serde_json::from_str(report.error.get()).map_err(storage)?;
            for v in [error.stage, error.code] {
                if v.is_empty()
                    || v.len() > 64
                    || !v.as_bytes()[0].is_ascii_lowercase()
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(invalid("OLMo report failure codes differ"));
                }
            }
        }
        _ => return Err(invalid("OLMo report completion fields differ")),
    }
    Ok(report)
}
fn capture(
    r: &impl StateReader,
    p: &ArtifactStore,
    raw: &[u8],
    writer: bool,
) -> Result<Captured, LabError> {
    let body = check_report(raw, writer)?;
    let binding: Value = entity(r, &format!("olmo_publication_binding:{}", body.binding_id))?;
    let attempt = binding["attempt_id"]
        .as_str()
        .ok_or_else(|| invalid("Original publication binding missing"))?;
    let task: olmo::NativeTask = entity(r, &format!("olmo_native_task:{attempt}"))?;
    let grant: olmo::PublicationGrant = entity(r, &format!("olmo_publication_grant:{attempt}"))?;
    let intent: core::PhaseIntent = entity(r, &format!("sandbox_bootstrap_intent:{attempt}"))?;
    let bytes = create::original(p, &grant.packet, 768 * 1024)?;
    let packet: Value = serde_json::from_slice(&bytes).map_err(storage)?;
    let pub_config = &packet["publication"];
    let scope = &pub_config["scope"];
    let input = &packet["input"]["grant"];
    if grant.schema != "olmo-rust-publication-grant/1"
        || grant.task != task
        || task.stage.attempt_id != attempt
        || !task.stage.role.numerical()
        || (task.stage.role == olmo::Role::Writer) != writer
        || intent.payload != grant.packet
        || intent.attempt_id != attempt
        || intent.phase != "bootstrap"
        || task.sandbox_id != body.remote_job_id
        || task.task_id != body.remote_invocation_id
        || scope["binding_id"] != body.binding_id
        || scope["request_sha256"] != body.request_sha256
        || input["binding_id"] != body.binding_id
        || input["request_sha256"] != body.request_sha256
        || scope["remote_job_id"] != task.sandbox_id
        || scope["remote_invocation_id"] != task.task_id
        || raw.len() as u64 > scope["max_report_bytes"].as_u64().unwrap_or_default()
        || (!writer
            && body
                .delivery_sha256
                .and_then(|v| serde_json::from_str::<String>(v.get()).ok())
                .is_none_or(|d| input["delivery_sha256"] != d))
    {
        return Err(invalid(
            "OLMo report differs from its immutable grant and physical task",
        ));
    }
    let token = pub_config["token"]
        .as_str()
        .ok_or_else(|| invalid("Original scoped token missing"))?;
    lab_core::validate_digest(token)?;
    Ok(Captured {
        attempt: attempt.into(),
        binding: body.binding_id,
        request: body.request_sha256,
        token: token.into(),
        object: ObjectRef {
            sha256: sagrada_lab::sha256(raw),
            size_bytes: raw.len() as u64,
        },
    })
}
fn evidence(v: &Captured) -> ex::Evidence {
    ex::Evidence::Sandbox {
        evidence: core::Evidence::OlmoReport {
            binding_id: v.binding.clone(),
            request_sha256: v.request.clone(),
            report: v.object.clone(),
        },
    }
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    private: &ArtifactStore,
) -> Result<lab_core::Transition, LabError> {
    core::validate(c)?;
    let attempt = c.payload["attempt_id"]
        .as_str()
        .ok_or_else(|| invalid("Missing report attempt"))?;
    let task: olmo::NativeTask = entity(r, &format!("olmo_native_task:{attempt}"))?;
    let raw = private
        .read(c.payload["report_sha256"].as_str().unwrap_or_default())
        .map_err(storage)?;
    let cap = capture(r, private, &raw, task.stage.role == olmo::Role::Writer)?;
    ex::decide(c, r, &evidence(&cap))
}
impl Store {
    /// Invoked only by the fixed worker TLS route, using the scoped bearer from
    /// the original one-use packet. Duplicate delivery never replays a mutation.
    pub fn retain_olmo_publication_report(
        &mut self,
        writer: bool,
        token: &str,
        raw: &[u8],
    ) -> Result<Value, LabError> {
        lab_core::validate_digest(token)?;
        let r = SqlReader(&self.connection);
        let bound = capture(&r, &self.private_artifacts, raw, writer)?;
        if !same_token(token, &bound.token) {
            return Err(invalid("OLMo report authorization refused"));
        }
        let id = &bound.attempt;
        let key = format!("olmo_publication_receipt:{id}");
        let previous = r.entity(&key)?;
        let command_id = format!(
            "olmo-report-{}",
            sagrada_lab::sha256(format!("{id}:{}", bound.object.sha256).as_bytes())
        );
        if let Some(receipt) = self.receipt(&command_id)? {
            let retained: olmo::PublicationReports = entity(&r, &key)?;
            if !retained.reports.contains(&bound.object) {
                return Err(invalid("Original OLMo report receipt differs"));
            }
            let mut value = receipt.outcome;
            value["retained_reports"] = json!(retained.reports.len());
            value["needs_reconciliation"] = json!(retained.reports.len() > 1);
            value["duplicate"] = json!(true);
            value["head"] = json!(self.info()?.head);
            return Ok(value);
        }
        let c = Envelope {
            schema_version: 2,
            command_type: core::OLMO_REPORT.into(),
            command_id,
            expected_head: None,
            preconditions: BTreeMap::from([
                (format!("olmo_native_task:{id}"), 1),
                (format!("olmo_publication_grant:{id}"), 1),
                (format!("sandbox_bootstrap_intent:{id}"), 1),
                (key, previous.map_or(0, |e| e.version)),
            ]),
            payload: json!({"attempt_id":id,"report_sha256":bound.object.sha256}),
        };
        let ev = evidence(&bound);
        ex::decide(&c, &r, &ev)?;
        self.private_artifacts.put(raw).map_err(storage)?;
        let receipt = self.execute_bound(&c, None, None, Some(&ev))?;
        let mut result = receipt.outcome;
        result["duplicate"] = json!(false);
        result["head"] = json!(receipt.head);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_core::Entity;
    #[derive(Default)]
    struct State(BTreeMap<String, Entity>);
    impl StateReader for State {
        fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(k).cloned())
        }
    }
    impl State {
        fn set(&mut self, kind: &str, id: &str, v: Value) {
            let k = format!("{kind}:{id}");
            self.0.insert(
                k.clone(),
                Entity {
                    key: k,
                    kind: kind.into(),
                    version: 1,
                    data: v,
                },
            );
        }
    }
    fn val(v: &impl serde::Serialize) -> Value {
        serde_json::to_value(v).unwrap()
    }
    #[test]
    fn olmo_report_reconciles_scoped_tls_original_to_its_granted_task() {
        let dir = tempfile::tempdir().unwrap();
        let disk = ArtifactStore::create(&dir.path().join("private")).unwrap();
        let token = "a".repeat(64);
        let binding = format!("ladm_{}", "b".repeat(64));
        let request = "b".repeat(64);
        let native = ObjectRef {
            sha256: "f".repeat(64),
            size_bytes: 5,
        };
        let t = olmo::NativeTask {
            stage: olmo::StageUse {
                activation_id: "e".repeat(64),
                campaign_sha256: "c".repeat(64),
                role: olmo::Role::Writer,
                execution_id: "exec_123".into(),
                attempt_id: "attempt_123".into(),
                worker_id: "worker".into(),
                consumption_command_id: "start".into(),
                request_sha256: olmo::WRITER.into(),
            },
            consumption_sequence: 7,
            sandbox_id: "sb-job".into(),
            task_id: "ta-task".into(),
            create_reply_sha256: "a".repeat(64),
            task_reply_sha256: "c".repeat(64),
            journal: native.clone(),
            query: native.clone(),
            response_frame: native.clone(),
        };
        let mut g = json!({"binding_id":binding,"request_sha256":request,"remote_job_id":t.sandbox_id,"remote_invocation_id":t.task_id});
        let auth = json!({"input":{"grant":g},"publication":{"token":token,"scope":{"binding_id":binding,"request_sha256":request,"remote_job_id":t.sandbox_id,
            "remote_invocation_id":t.task_id,"max_report_bytes":4096}}});
        let packet = disk.put(&serde_json::to_vec(&auth).unwrap()).unwrap();
        let packet = ObjectRef {
            sha256: packet.sha256,
            size_bytes: packet.bytes,
        };
        let grant = olmo::PublicationGrant {
            schema: "olmo-rust-publication-grant/1".into(),
            task: t.clone(),
            packet: packet.clone(),
        };
        let a = &t.stage.attempt_id;
        let mut r = State::default();
        r.set(
            "olmo_publication_binding",
            &binding,
            json!({"attempt_id":a}),
        );
        r.set("olmo_native_task", a, val(&t));
        r.set("olmo_publication_grant", a, val(&grant));
        g["status"] = json!("completed");
        g["error"] = Value::Null;
        g["schema"] = json!("language-worker-report/1");
        g["result"] = json!({"ok":true});
        let raw = serde_json::to_vec(&g).unwrap();
        assert!(capture(&r, &disk, &raw, true).is_err());
        let intent = core::PhaseIntent {
            attempt_id: a.clone(),
            phase: "bootstrap".into(),
            prepared: native,
            payload: packet,
            consumption_command_id: "stdin".into(),
        };
        r.set("sandbox_bootstrap_intent", a, val(&intent));
        let scoped = capture(&r, &disk, &raw, true).unwrap();
        assert!(same_token(&scoped.token, &token));
        assert!(!same_token(&scoped.token, &"c".repeat(64)));
        assert!(!same_token(&scoped.token, ""));
        assert!(capture(&r, &disk, &raw, false).is_err());
        let cmd = Envelope {
            schema_version: 2,
            command_type: core::OLMO_REPORT.into(),
            command_id: "report".into(),
            expected_head: None,
            preconditions: BTreeMap::from([
                (format!("olmo_native_task:{a}"), 1),
                (format!("olmo_publication_grant:{a}"), 1),
                (format!("sandbox_bootstrap_intent:{a}"), 1),
                (format!("olmo_publication_receipt:{a}"), 0),
            ]),
            payload: json!({"attempt_id":a,"report_sha256":scoped.object.sha256}),
        };
        let ex::Evidence::Sandbox { evidence: proof } = evidence(&scoped) else {
            unreachable!()
        };
        assert!(core::decide(&cmd, &r, None).is_err());
        let retained = core::decide(&cmd, &r, Some(&proof)).unwrap();
        assert_eq!(retained.outcome["retained_reports"], 1);
        assert_eq!(retained.outcome["accepted"], false);
        assert_eq!(retained.outcome["reservation_released"], false);
        for e in retained.writes {
            r.0.insert(e.key.clone(), e);
        }
        assert!(core::decide(&cmd, &r, Some(&proof)).is_err());
        for (field, v) in [
            ("remote_invocation_id", json!("ta-other")),
            ("remote_job_id", json!("sb-other")),
            ("delivery_sha256", Value::Null),
            ("request_sha256", json!("4".repeat(64))),
        ] {
            let mut bad = g.clone();
            bad[field] = v;
            assert!(
                capture(&r, &disk, &serde_json::to_vec(&bad).unwrap(), true).is_err(),
                "{field}"
            );
        }
    }
}
