//! Retain the enrolled sandbox/task before staging and the terminal wait on that same task.
use super::{
    calibration_collection as collect, calibration_observer_peer::Observation, conflict, invalid,
    native_create_observation, prepare_read, stdout,
};
use crate::{storage, Event, Receipt, SqlReader, StorageCommitEvidence, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    execution, remote::ObjectRef, sandbox::PhaseObservation, worker_gate::SandboxIdentityV1,
    Entity, Envelope, LabError, StateReader, Transition,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::File,
    sync::{Arc, Weak},
};

#[path = "sandbox_calibration_mac.rs"]
pub(crate) mod named_mac;

pub(crate) use lab_core::calibration_phase::COMMAND;
const JOURNAL: &str = "catechism-calibration-worker-observation/1";
const MAX_REPLY: usize = 32 * 1024 * 1024;

fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict(
            "calibration phase differs from its owned provider observation",
        ))
    }
}
fn pin(raw: &[u8]) -> String {
    sagrada_lab::sha256(raw)
}
fn object(raw: &[u8]) -> ObjectRef {
    ObjectRef {
        sha256: pin(raw),
        size_bytes: raw.len() as u64,
    }
}
fn value<'a>(doc: &'a Value, field: &str) -> Result<&'a str, LabError> {
    doc[field]
        .as_str()
        .ok_or_else(|| invalid("missing calibration phase field"))
}
fn command_id(attempt: &str, stage: &str) -> String {
    format!("calibration-{stage}-{}", pin(attempt.as_bytes()))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: String,
    generation: String,
    attempt_id: String,
    selection_sha256: String,
    query: ObjectRef,
    reply: ObjectRef,
    observed_monotonic_ns: u64,
}
struct Phase {
    name: &'static str,
    state: &'static str,
    request: Vec<u8>,
    response: Vec<u8>,
}
struct Derived {
    stage: &'static str,
    generation: String,
    attempt: String,
    command: String,
    sequence: u64,
    sandbox: String,
    task: String,
    journal: ObjectRef,
    phases: Vec<Phase>,
}

fn derive(
    j: &Journal,
    jbytes: &[u8],
    request: &[u8],
    reply: &[u8],
    rows: &impl StateReader,
    db: &Connection,
    through: u64,
    artifacts: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Derived, LabError> {
    need(j.schema == JOURNAL && j.query == object(request) && j.reply == object(reply))?;
    let q = collect::wire(request, 65536)?;
    let r = collect::wire(reply, MAX_REPLY)?;
    need(
        q["schema"] == "catechism-calibration-observer-query/1"
            && r["schema"] == "catechism-calibration-observer-original/1"
            && j.observed_monotonic_ns > 0
            && q["deadline_monotonic_ns"]
                .as_u64()
                .is_some_and(|end| j.observed_monotonic_ns < end)
            && r["query_sha256"] == j.query.sha256
            && r["sandbox_id"] == q["sandbox_id"],
    )?;
    let (t, consumed, receipt, created) = collect::observed_owner(
        &j.generation,
        &j.attempt_id,
        &j.selection_sha256,
        &q,
        &r,
        db,
        through,
        rows,
        archives,
    )?;
    let (_, attempt) = execution::attempt(rows, &t.attempt_id)?;
    let (_, run) = execution::execution(rows, &t.execution_id)?;
    need(
        attempt.status == execution::AttemptStatus::StartConsumed
            && attempt.execution_id == t.execution_id
            && attempt.worker_id.as_deref() == Some(t.worker_id.as_str())
            && run.current_attempt_id == t.attempt_id
            && run.scope_id == t.scope_id
            && !run.hard_conflict,
    )?;
    let spec = artifacts.read(&t.specification_sha256).map_err(storage)?;
    let instrument = artifacts.read(&t.instrument_sha256).map_err(storage)?;
    let selection = artifacts.read(&t.request_sha256).map_err(storage)?;
    lab_core::calibration_replacement::verify_enrolled_inputs(rows, &t, &spec, &instrument, &selection)?;
    need(lab_core::decode_record_json(&selection)?["attempt_id"] == run.first_attempt_id)?;
    let tool = lab_core::decode_record_json(&instrument)?;
    let earlier = lab_core::sandbox::created_task_identity(rows, &t.attempt_id)?;
    let (stage, phases) = decode_phases(&tool, &q, &r, &created, earlier)?;
    Ok(Derived {
        stage,
        generation: j.generation.clone(),
        attempt: j.attempt_id.clone(),
        command: consumed.command_id,
        sequence: receipt.sequence,
        sandbox: value(&q, "sandbox_id")?.into(),
        task: value(&r, "task_id")?.into(),
        journal: object(jbytes),
        phases,
    })
}

fn decode_phases(
    tool: &Value,
    q: &Value,
    r: &Value,
    created: &Value,
    earlier: Option<SandboxIdentityV1>,
) -> Result<(&'static str, Vec<Phase>), LabError> {
    let app = value(tool, "app_id")?;
    let sb = value(q, "sandbox_id")?;
    let task = value(r, "task_id")?;
    lab_core::validate_id(sb)?;
    lab_core::validate_id(task)?;
    need(sb.starts_with("sb-") && task.starts_with("ta-"))?;
    let op = &created["operation"];
    need(op["method"] == "SandboxCreate" && op["rpc_entered"] == true)?;
    let create_req = collect::raw(&op["request"], 1024 * 1024)?;
    let ack = collect::raw(&op["response"], 8192)?;
    need(
        pin(&create_req) == tool["sandbox_create_sha256"]
            && created["create_request_sha256"] == tool["sandbox_create_sha256"]
            && r["create_request_sha256"] == tool["sandbox_create_sha256"]
            && r["create_response_sha256"] == pin(&ack)
            && native_create_observation::olmo_create_identity(&ack, app)? == sb,
    )?;
    let (task_query, task_raw) = collect::unary(&r["task"], "SandboxGetTaskId")?;
    need(task_query == prepare_read("task", sb)?)?;
    let sid = SandboxIdentityV1 {
        sandbox_id: sb.into(),
        task_id: task.into(),
    };
    let mut tail = ack.as_slice();
    stdout::field(&mut tail)?;
    let mut phases = Vec::new();
    let stage = if q["expected_task_id"].is_null() {
        need(r["state"] == "task_observed" && earlier.is_none())?;
        stdout::verify_bootstrap_target(&sid, &ack[..ack.len() - tail.len()], &task_raw)?;
        phases.push(Phase {
            name: "create",
            state: "created",
            request: create_req,
            response: ack,
        });
        phases.push(Phase {
            name: "task",
            state: "task_observed",
            request: task_query,
            response: task_raw,
        });
        "task"
    } else {
        need(q["expected_task_id"] == task && earlier == Some(sid))?;
        let (wait_query, wait) = collect::unary(&r["wait"], "SandboxWait")?;
        need(wait_query == prepare_read("status", sb)?)?;
        let bound_app = (!tail.is_empty()).then_some(app);
        match r["state"].as_str() {
            Some("stdout_observed") => {
                need(stdout::terminal_task(&task_raw)? == task)?;
                stdout::successful_olmo_wait(&wait, bound_app)?;
            }
            Some("terminal_unsuccessful") => {
                collect::failed_task_identity(&task_raw, task)?;
                super::calibration_readback::explicit_failed_exit(&wait, bound_app)?;
            }
            _ => return Err(conflict("no verified terminal wait for calibration")),
        }
        phases.push(Phase {
            name: "status",
            state: "terminal",
            request: wait_query,
            response: wait,
        });
        "status"
    };
    Ok((stage, phases))
}

impl Derived {
    fn envelope(&self, rows: &impl StateReader) -> Result<Envelope, LabError> {
        let (attempt, state) = execution::attempt(rows, &self.attempt)?;
        need(
            state.consumption_command_id.as_deref() == Some(self.command.as_str())
                && state.status == execution::AttemptStatus::StartConsumed,
        )?;
        let mut versions = BTreeMap::from([(attempt.key, attempt.version)]);
        for p in &self.phases {
            let key = lab_core::sandbox::phase_key(&self.attempt, p.name)?;
            need(rows.entity(&key)?.is_none())?;
            versions.insert(key, 0);
        }
        Ok(Envelope {
            schema_version: 2,
            command_id: command_id(&self.attempt, self.stage),
            command_type: COMMAND.into(),
            expected_head: None,
            preconditions: versions,
            payload: json!({"attempt_id":self.attempt,"stage":self.stage}),
        })
    }

    fn transition(
        &self,
        command: &Envelope,
        rows: &impl StateReader,
        generation: &str,
    ) -> Result<Transition, LabError> {
        need(self.generation == generation && self.envelope(rows)? == *command)?;
        let mut writes = Vec::new();
        for p in &self.phases {
            let data = PhaseObservation {
                attempt_id: self.attempt.clone(),
                observation_id: command.command_id.clone(),
                phase: p.name.into(),
                state: p.state.into(),
                sandbox_id: Some(self.sandbox.clone()),
                task_id: (p.name != "create").then(|| self.task.clone()),
                prepared: object(&p.request),
                raw_response: Some(object(&p.response)),
                source_original: self.journal.clone(),
                on_time: true,
                consumption_sequence: self.sequence,
                consumption_command_id: self.command.clone(),
            };
            writes.push(Entity {
                key: lab_core::sandbox::phase_key(&self.attempt, p.name)?,
                kind: "sandbox_phase".into(),
                version: 1,
                data: serde_json::to_value(data).map_err(storage)?,
            });
        }
        Ok(Transition {
            writes,
            outcome: json!({"attempt_id":self.attempt,"stage":self.stage,"sandbox_id":self.sandbox,
            "task_id":self.task,"source_sha256":self.journal.sha256,"consumption_sequence":self.sequence}),
        })
    }
}

pub(crate) struct VerifiedPhases {
    writer: Weak<File>,
    source: Derived,
}
impl VerifiedPhases {
    pub(crate) fn check_store(&self, store: &Store) -> Result<(), LabError> {
        need(Weak::ptr_eq(
            &self.writer,
            &Arc::downgrade(&store._writer_lock),
        ))
    }
    pub(crate) fn transition(
        &self,
        c: &Envelope,
        r: &impl StateReader,
        g: &str,
    ) -> Result<Transition, LabError> {
        self.source.transition(c, r, g)
    }
}

impl Store {
    /// Finalize the selected attempt from retained terminal evidence without a live peer.
    pub fn collect_selected_calibration(
        &mut self,
        investigation: &str,
        attempt: &str,
    ) -> Result<crate::Receipt, lab_core::LabError> {
        let scope = self.calibration_scope().ok_or_else(|| {
            lab_core::LabError::Conflict("no calibration episode selected".into())
        })?;
        if scope.investigation_id() != investigation || scope.attempt_id() != attempt {
            return Err(lab_core::LabError::NotFound(
                "selected calibration unavailable".into(),
            ));
        }
        self.collect_retained_calibration(attempt)
    }

    pub(crate) fn collect_retained_calibration(
        &mut self,
        attempt: &str,
    ) -> Result<Receipt, LabError> {
        let id = lab_core::calibration_collection::collection_id(attempt)?;
        if let Some((_,status))=lab_core::sandbox::phase(&SqlReader(&self.connection),attempt,"status")? {
            let raw=self.private_archives.read(&status.source_original.sha256).map_err(storage)?;
            if named_mac::journal_type(&collect::wire(&raw,65536)?["schema"]) {
                need(object(&raw)==status.source_original)?;
                if let Some(receipt)=self.receipt(&id)? {need(receipt.outcome["calibration_collection_originals_sha256"]==status.source_original.sha256)?;return Ok(receipt);}
                let info=self.info()?;
                let recovered=named_mac::recover_collection(&raw,&SqlReader(&self.connection),&self.connection,
                    info.sequence,&self.artifacts,&self.private_artifacts,&self.private_archives)?;
                return self.commit_verified_calibration(recovered,status.source_original.sha256);
            }
        }
        let observation = Observation::reopen_terminal(self, attempt)?;
        self.collect_calibration_observation(&observation)
    }

    pub(crate) fn record_calibration_phases(
        &mut self,
        observation: &Observation,
    ) -> Result<Receipt, LabError> {
        let tip = self.info()?;
        need(tip.generation == observation.generation())?;
        let query = observation.query();
        let reply = observation.reply();
        let j = Journal {
            schema: JOURNAL.into(),
            generation: tip.generation,
            attempt_id: observation.attempt_id().into(),
            selection_sha256: observation.selection_sha256().into(),
            query: object(query),
            reply: object(reply),
            observed_monotonic_ns: observation.observed_monotonic_ns(),
        };
        let original =
            lab_core::canonical_record_bytes(&serde_json::to_value(&j).map_err(storage)?)?;
        let query_value = collect::wire(query, 65536)?;
        let stage = if query_value["expected_task_id"].is_null() {
            "task"
        } else {
            "status"
        };
        if let Some(receipt) = self.receipt(&command_id(&j.attempt_id, stage))? {
            need(receipt.outcome["source_sha256"] == pin(&original))?;
            return Ok(receipt);
        }
        let rows = SqlReader(&self.connection);
        let source = derive(
            &j,
            &original,
            query,
            reply,
            &rows,
            &self.connection,
            tip.sequence,
            &self.artifacts,
            &self.private_archives,
        )?;
        let cmd = source.envelope(&rows)?;
        for raw in [query, reply, &original] {
            self.private_archives.put(raw).map_err(storage)?;
        }
        self.private_artifacts.put(&original).map_err(storage)?;
        for p in &source.phases {
            for raw in [&p.request, &p.response] {
                self.private_artifacts.put(raw).map_err(storage)?;
            }
        }
        self.commit_calibration_phases(&cmd, source)
    }

    fn commit_calibration_phases(&mut self, cmd: &Envelope, source: Derived) -> Result<Receipt, LabError> {
        let verified = VerifiedPhases {
            writer: Arc::downgrade(&self._writer_lock),
            source,
        };
        self.commit_bound_all_with_administrative(
            cmd,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(StorageCommitEvidence::CalibrationPhase(&verified)),
            None,
        )
        .map(|(r, _)| r)
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhaseRecovery {
    pub schema: String,
    pub attempt_id: String,
    pub stage: String,
    pub consumption_sequence: u64,
    pub consumption_head: String,
    pub create_original_sha256: String,
    pub journal_sha256: String,
    pub sandbox_id: String,
    pub task_id: String,
}

impl PhaseRecovery {
    fn check(&self, attempt: &str) -> Result<(), LabError> {
        need(self.schema == "catechism-calibration-retained-phase/1"
            && self.attempt_id == attempt && matches!(self.stage.as_str(),"task"|"status")
            && self.consumption_sequence > 0 && self.sandbox_id.starts_with("sb-")
            && self.task_id.starts_with("ta-"))?;
        for id in [&self.attempt_id, &self.sandbox_id, &self.task_id] { lab_core::validate_id(id)?; }
        for h in [&self.consumption_head,&self.create_original_sha256,&self.journal_sha256] {
            lab_core::validate_digest(h)?;
        }
        Ok(())
    }
}

impl Store {
    /// Recover only originals preserved by the qualified peer reader before
    /// commit. The operator selects their enrolled identity at private startup.
    pub fn recover_calibration_phase(&mut self, enrolled: &PhaseRecovery) -> Result<Receipt, LabError> {
        let scope = self.calibration_scope().ok_or_else(||conflict("no selected calibration"))?;
        enrolled.check(scope.attempt_id())?;
        let tip = self.info()?;
        let jbytes = self.private_archives.read(&enrolled.journal_sha256).map_err(storage)?;
        need(pin(&jbytes)==enrolled.journal_sha256 && self.private_artifacts.read(&enrolled.journal_sha256).map_err(storage)?==jbytes)?;
        let j:Journal=serde_json::from_value(collect::wire(&jbytes,65536)?).map_err(storage)?;
        need(j.schema==JOURNAL && j.generation==tip.generation && j.attempt_id==enrolled.attempt_id)?;
        let query=self.private_archives.read(&j.query.sha256).map_err(storage)?;
        let reply=self.private_archives.read(&j.reply.sha256).map_err(storage)?;
        let q=collect::wire(&query,65536)?;
        let r=collect::wire(&reply,MAX_REPLY)?;
        need(j.query==object(&query) && j.reply==object(&reply)
            && q["create_original_sha256"] == enrolled.create_original_sha256
            && q["consumption"]["receipt"]["head"] == enrolled.consumption_head
            && q["consumption"]["receipt"]["sequence"] == enrolled.consumption_sequence
            && q["sandbox_id"]==enrolled.sandbox_id && r["task_id"]==enrolled.task_id
            && if enrolled.stage=="task" {q["expected_task_id"].is_null()} else {q["expected_task_id"]==enrolled.task_id})?;
        let id=command_id(&enrolled.attempt_id,&enrolled.stage);
        if let Some(receipt)=self.receipt(&id)? {
            need(receipt.outcome["source_sha256"]==enrolled.journal_sha256
                && receipt.outcome["task_id"]==enrolled.task_id && receipt.outcome["stage"]==enrolled.stage)?;
            return Ok(receipt);
        }
        let rows=SqlReader(&self.connection);
        let source=derive(&j,&jbytes,&query,&reply,&rows,&self.connection,tip.sequence,&self.artifacts,&self.private_archives)?;
        need(source.stage==enrolled.stage && source.sandbox==enrolled.sandbox_id
            && source.task==enrolled.task_id && source.sequence==enrolled.consumption_sequence)?;
        for phase in &source.phases {
            for raw in [&phase.request,&phase.response] {
                need(self.private_artifacts.read(&pin(raw)).map_err(storage)?==*raw)?;
            }
        }
        let command=source.envelope(&rows)?;
        self.commit_calibration_phases(&command,source)
    }
}

pub(crate) fn replay(
    event: &Event,
    rows: &impl StateReader,
    db: &Connection,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Transition, LabError> {
    let journal_pin = value(&event.outcome, "source_sha256")?;
    let original = archives.read(journal_pin).map_err(storage)?;
    need(private.read(journal_pin).map_err(storage)? == original)?;
    let doc=collect::wire(&original,65536)?;
    let through=event.sequence.checked_sub(1).ok_or_else(||invalid("invalid phase sequence"))?;
    let source=if named_mac::journal_type(&doc["schema"]) {
        named_mac::replay_phase(&original,rows,db,through,artifacts,private,archives)?
    } else {
        let j:Journal=serde_json::from_value(doc).map_err(storage)?;
        let q=archives.read(&j.query.sha256).map_err(storage)?;
        let r=archives.read(&j.reply.sha256).map_err(storage)?;
        derive(&j,&original,&q,&r,rows,db,through,artifacts,archives)?
    };
    for p in &source.phases {
        for raw in [&p.request, &p.response] {
            need(private.read(&pin(raw)).map_err(storage)? == *raw)?;
        }
    }
    source.transition(&event.command, rows, &event.generation)
}

/// Fetch only the originals linked by the accepted status event and its phase row.
pub(super) fn retained_status(
    store: &Store,
    attempt: &str,
) -> Result<(Vec<u8>, Vec<u8>, String, String, u64), LabError> {
    lab_core::validate_id(attempt)?;
    let tip = store.info()?;
    let id = command_id(attempt, "status");
    let (command, receipt) =
        collect::committed(&store.connection, &id, &tip.generation, tip.sequence)?;
    need(
        command.command_type == COMMAND
            && command.payload == json!({"attempt_id":attempt,"stage":"status"}),
    )?;
    let (_, phase) = lab_core::sandbox::phase(&SqlReader(&store.connection), attempt, "status")?
        .ok_or_else(|| conflict("missing committed calibration status"))?;
    need(
        phase.state == "terminal"
            && phase.on_time
            && phase.observation_id == id
            && receipt.outcome["source_sha256"] == phase.source_original.sha256,
    )?;
    let original = store
        .private_archives
        .read(&phase.source_original.sha256)
        .map_err(storage)?;
    need(
        object(&original) == phase.source_original
            && store
                .private_artifacts
                .read(&phase.source_original.sha256)
                .map_err(storage)?
                == original,
    )?;
    let j: Journal = serde_json::from_value(collect::wire(&original, 65536)?).map_err(storage)?;
    need(j.schema == JOURNAL && j.generation == tip.generation && j.attempt_id == attempt)?;
    let q = store
        .private_archives
        .read(&j.query.sha256)
        .map_err(storage)?;
    let r = store
        .private_archives
        .read(&j.reply.sha256)
        .map_err(storage)?;
    need(object(&q) == j.query && object(&r) == j.reply)?;
    Ok((
        q,
        r,
        j.generation,
        j.selection_sha256,
        j.observed_monotonic_ns,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    fn raw(b: &[u8]) -> Value {
        json!({"raw_base64":STANDARD.encode(b),"sha256":pin(b),"size_bytes":b.len()})
    }
    fn unary(name: &str, request: &[u8], reply: &[u8]) -> Value {
        json!({"method":name,"stream_complete":true,"request":raw(request),"response":raw(reply)})
    }
    #[test]
    fn early_and_terminal_phases_require_the_same_task_and_actual_wait() {
        let sb = "sb-one";
        let task = "ta-one";
        let create_wire = b"selected provider request";
        let ack = b"\x0a\x06sb-one";
        let task_wire = b"\x0a\x06ta-one";
        let gate = || {
            Some(SandboxIdentityV1 {
                sandbox_id: sb.into(),
                task_id: task.into(),
            })
        };
        let tool = json!({"app_id":"ap-test","sandbox_create_sha256":pin(create_wire)});
        let created = json!({"create_request_sha256":pin(create_wire),"operation":{"method":"SandboxCreate",
            "rpc_entered":true,"request":raw(create_wire),"response":raw(ack)}});
        let mut q = json!({"sandbox_id":sb,"expected_task_id":null});
        let mut r = json!({"task_id":task,"state":"task_observed","create_response_sha256":pin(ack),
            "create_request_sha256":pin(create_wire),"task":unary("SandboxGetTaskId",&prepare_read("task",sb).unwrap(),task_wire)});
        let (name, early) = decode_phases(&tool, &q, &r, &created, None).unwrap();
        assert_eq!(name, "task");
        assert_eq!(
            early.iter().map(|p| p.name).collect::<Vec<_>>(),
            ["create", "task"]
        );
        assert_eq!(early[0].response, ack);
        assert_eq!(early[1].response, task_wire);
        assert!(decode_phases(&tool, &q, &r, &created, gate()).is_err());
        q["expected_task_id"] = json!(task);
        let wait = prepare_read("status", sb).unwrap();
        r["wait"] = unary("SandboxWait", &wait, &[10, 2, 8, 1]);
        r["state"] = json!("stdout_observed");
        assert!(decode_phases(&tool, &q, &r, &created, None).is_err());
        assert_eq!(
            decode_phases(&tool, &q, &r, &created, gate()).unwrap().1[0].response,
            [10, 2, 8, 1]
        );
        r["state"] = json!("terminal_unsuccessful");
        assert!(decode_phases(&tool, &q, &r, &created, gate()).is_err());
        r["wait"] = unary("SandboxWait", &wait, &[10, 4, 8, 2, 24, 9]);
        assert_eq!(
            decode_phases(&tool, &q, &r, &created, gate()).unwrap().0,
            "status"
        );
        r["task"] = unary(
            "SandboxGetTaskId",
            &prepare_read("task", sb).unwrap(),
            b"\x0a\x06ta-two",
        );
        assert!(decode_phases(&tool, &q, &r, &created, gate()).is_err());
    }
}
