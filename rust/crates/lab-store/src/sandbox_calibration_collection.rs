//! Collect an authenticated reply and replay the decision from its private originals.
//! The ordinary command endpoint has no constructor for an Observation.
use super::{
    calibration_observer_peer::Observation, calibration_readback, conflict, invalid, stdout,
    RawObject,
};
use crate::{
    calibration_admission::retained_ticket, event_hash, read_receipt, storage, Event, Receipt,
    SqlReader, StorageCommitEvidence, Store,
};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    calibration_admission::{Stage, Ticket},
    calibration_collection as terminal, execution as ex, Entity, Envelope, LabError, StateReader,
    Transition,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::File,
    sync::{Arc, Weak},
};

const JOURNAL: &str = "catechism-calibration-observer-custody/1";
const ORIGINALS: &str = "calibration_collection_originals_sha256";
const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const MAX_PROTO: usize = 16 * 1024 * 1024;

fn check(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "calibration original differs from its owner or retained receipt",
        ))
    }
}
fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str, LabError> {
    v[name]
        .as_str()
        .ok_or_else(|| invalid("missing field in calibration original"))
}
pub(super) fn raw(v: &Value, limit: usize) -> Result<Vec<u8>, LabError> {
    serde_json::from_value::<RawObject>(v.clone())
        .map_err(storage)?
        .bytes(limit)
}
pub(super) fn wire(bytes: &[u8], bound: usize) -> Result<Value, LabError> {
    check(!bytes.is_empty() && bytes.len() <= bound)?;
    let v: Value = serde_json::from_slice(bytes).map_err(storage)?;
    // The Modal adapter writes sorted compact UTF-8 JSON. This also rejects
    // duplicate object keys and trailing data without a small command-size limit.
    check(serde_json::to_vec(&v).map_err(storage)? == bytes)?;
    Ok(v)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: String,
    generation: String,
    attempt_id: String,
    selection_sha256: String,
    query_sha256: String,
    reply_sha256: String,
    observed_monotonic_ns: u64,
}
pub(super) struct Recovered {
    pub(super) ticket: Ticket,
    pub(super) consumed: Envelope,
    pub(super) receipt: Receipt,
    pub(super) result: Option<Vec<u8>>,
    pub(super) exit_code: terminal::TerminalOutcome,
    pub(super) proof: Vec<u8>,
}
impl Recovered {
    fn artifacts(&self, operational: bool) -> impl Iterator<Item = (&'static str, &[u8])> {
        self.result
            .as_deref()
            .map(|b| ("result", b))
            .into_iter()
            .chain((!operational).then_some(("transport_proof", self.proof.as_slice())))
    }
    fn evidence(&self) -> terminal::Evidence<'_,terminal::TerminalOutcome> {
        terminal::Evidence {
            ticket: &self.ticket,
            consumed: &self.consumed,
            consumption_sequence: self.receipt.sequence,
            result: self.result.as_deref(),
            transport_proof: &self.proof,
            observed_exit_code: self.exit_code,
        }
    }
}

// Read one earlier immutable event and the actual receipt, including their shared head.
pub(crate) fn committed(
    connection: &Connection,
    id: &str,
    generation: &str,
    through: u64,
) -> Result<(Envelope, Receipt), LabError> {
    let receipt = read_receipt(connection, id)?
        .ok_or_else(|| conflict("missing calibration start receipt"))?;
    check(receipt.sequence > 0 && receipt.sequence <= through)?;
    let (event_bytes, head): (String, String) = connection
        .query_row(
            "SELECT event_json,head FROM events WHERE sequence=?1 AND command_id=?2",
            rusqlite::params![i64::try_from(receipt.sequence).map_err(storage)?, id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(storage)?;
    let event: Event = serde_json::from_str(&event_bytes).map_err(storage)?;
    check(
        head == receipt.head
            && event_hash(event_bytes.as_bytes()) == head
            && event.generation == generation
            && event.sequence == receipt.sequence
            && event.command.command_id == id
            && event.outcome == receipt.outcome
            && event.request_hash == receipt.request_hash
            && lab_core::request_hash(&event.command)? == receipt.request_hash,
    )?;
    Ok((event.command, receipt))
}

pub(super) fn unary(v: &Value, name: &str) -> Result<(Vec<u8>, Vec<u8>), LabError> {
    check(v["method"] == name && v["stream_complete"] == true)?;
    Ok((raw(&v["request"], 8192)?, raw(&v["response"], 8192)?))
}
pub(super) fn account(v: &Value, workspace: &str, name: &str) -> Result<(), LabError> {
    check(
        v["method"] == "TokenInfoGet"
            && v["rpc_entered"] == true
            && raw(&v["request"], 0)?.is_empty(),
    )?;
    let resp = raw(&v["response"], 256 * 1024)?;
    let (_, wid, label) = stdout::token_identity(&resp)?;
    check(
        wid == workspace && label == name && v["response_size"].as_u64() == Some(resp.len() as u64),
    )
}
pub(super) fn ordered_logs(v: &Value) -> Result<(Vec<u8>, Vec<Vec<u8>>), LabError> {
    check(v["method"] == "SandboxGetLogs" && v["stream_complete"] == true && v["eof"] == true)?;
    let parts = v["frames"]
        .as_array()
        .ok_or_else(|| invalid("missing original log frames"))?;
    check((1..=8192).contains(&parts.len()))?;
    let mut remaining = MAX_PROTO;
    let mut frames = Vec::with_capacity(parts.len());
    for item in parts {
        let frame = raw(item, remaining)?;
        check(!frame.is_empty())?;
        remaining -= frame.len();
        frames.push(frame);
    }
    Ok((raw(&v["request"], 8192)?, frames))
}

/// Reconstruct the retained create owner independently for early and final observations.
/// The caller verifies query/response schema, timing and the stage being observed.
pub(super) fn observed_owner(
    generation: &str,
    attempt_id: &str,
    selection_sha256: &str,
    query: &Value,
    r: &Value,
    connection: &Connection,
    through: u64,
    rows: &impl StateReader,
    archives: &ArchiveStore,
) -> Result<(Ticket, Envelope, Receipt, Value), LabError> {
    let sid = field(query, "sandbox_id")?;
    let (_, attempt) = ex::attempt(rows, attempt_id)?;
    let (consumed, receipt) = committed(
        connection,
        attempt
            .consumption_command_id
            .as_deref()
            .ok_or_else(|| conflict("calibration start was not consumed"))?,
        generation,
        through,
    )?;
    let pin = field(&receipt.outcome, "calibration_ticket_sha256")?;
    let t = retained_ticket(archives, pin)?;
    let owned = json!({"authority_generation":t.generation,"execution_id":t.execution_id,"attempt_id":t.attempt_id,
        "worker_id":t.worker_id,"consumption_command_id":consumed.command_id,"calibration_ticket_sha256":pin,
        "specification_sha256":t.specification_sha256,"instrument_sha256":t.instrument_sha256,"request_sha256":t.request_sha256});
    check(
        query["ticket"] == owned
            && query["consumption"] == json!({"command":consumed,"receipt":receipt})
            && t.generation == generation
            && t.attempt_id == attempt_id
            && t.request_sha256 == selection_sha256
            && t.prepare(Stage::ConsumeStart, consumed.preconditions.clone())? == consumed,
    )?;
    let create_pin = field(&query, "create_original_sha256")?;
    check(r["create_original_sha256"] == create_pin)?;
    let created = wire(
        &archives.read(create_pin).map_err(storage)?,
        4 * 1024 * 1024,
    )?;
    let sender = wire(
        &archives
            .read(field(&created, "sender_selection_sha256")?)
            .map_err(storage)?,
        64 * 1024,
    )?;
    let workspace = field(&sender, "expected_workspace_id")?;
    let workspace_name = field(&sender, "expected_workspace_name")?;
    if let Some(binding) = lab_core::calibration_replacement::retained(rows, attempt_id)? {
        check(sender["schema"] == "catechism-calibration-create-sender-selection/3"
            && sender["replacement"] == json!({"selection":binding.selection,"original_ticket":binding.original})
            && binding.successor.digest()? == pin)?;
    } else {
        check(sender["schema"] == "catechism-calibration-create-sender-selection/2"
            && sender.get("replacement").is_none())?;
    }
    check(
        sender["ticket"] == owned
            && created["schema"] == "catechism-calibration-create-original/1"
            && created["state"] == "created"
            && created["create_intent_recorded"] == true
            && created["expected_workspace_id"] == workspace,
    )?;
    let marker = &receipt.outcome["operating_policy_use"];
    let use_record=lab_core::operating_policy::consumed(rows, attempt_id)?
        .ok_or_else(||conflict("missing original calibration policy binding"))?;
    let policy_entity=rows.entity(&format!("operating_policy:{}",use_record.policy_id))?
        .ok_or_else(||conflict("missing original calibration policy"))?;
    let document:lab_core::operating_policy::Document=serde_json::from_value(policy_entity.data).map_err(storage)?;
    check(marker==&serde_json::to_value(&use_record).map_err(storage)?)?;
    let intent=lab_core::catechism_calibration::policy_intent_sha256(&document)?;

    check(
        sender["policy_id"] == marker["policy_id"]
            && sender["policy_intent_sha256"] == intent
            && sender["policy_version"] == marker["policy_current_version"],
    )?;
    for v in [&created, r] {
        check(
            v["authority_generation"] == generation
                && v["attempt_id"] == t.attempt_id
                && v["execution_id"] == t.execution_id
                && v["calibration_ticket_sha256"] == pin
                && v["selection_sha256"] == t.request_sha256
                && v["consumption_command_id"] == receipt.command_id
                && v["consumption_sequence"] == receipt.sequence
                && v["consumption_request_hash"] == receipt.request_hash
                && v["consumption_head"] == receipt.head
                && v["sandbox_id"] == sid
                && v["verified_workspace_id"] == workspace
                && v["sender_selection_sha256"] == created["sender_selection_sha256"],
        )?;
        account(&v["account"], workspace, workspace_name)?;
    }
    Ok((t, consumed, receipt, created))
}

pub(super) fn failed_task_identity(mut body: &[u8], task_id: &str) -> Result<(), LabError> {
    let (mut id, mut status) = (None, None);
    while !body.is_empty() {
        match stdout::field(&mut body)? {
            (1, stdout::Field::Bytes(v)) if id.is_none() => id = Some(v),
            (2, stdout::Field::Bytes(v)) if status.is_none() => status = Some(v),
            _ => return Err(invalid("invalid failed calibration task response")),
        }
    }
    check(id == Some(task_id.as_bytes()))?;
    if let Some(mut summary) = status {
        let mut observed = None;
        while !summary.is_empty() {
            match stdout::field(&mut summary)? {
                (1, stdout::Field::Int(v @ 0..=7)) if observed.is_none() => observed = Some(v),
                (1, _) => return Err(invalid("invalid failed calibration task status")),
                _ => (),
            }
        }
    }
    Ok(())
}

fn recover(
    j: &Journal,
    qraw: &[u8],
    reply: &[u8],
    connection: &Connection,
    through: u64,
    rows: &impl StateReader,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Recovered, LabError> {
    check(
        j.schema == JOURNAL
            && j.query_sha256 == sagrada_lab::sha256(qraw)
            && j.reply_sha256 == sagrada_lab::sha256(reply),
    )?;
    let query = wire(qraw, 65536)?;
    let r = wire(reply, MAX_RESPONSE)?;
    let sid = field(&query, "sandbox_id")?;
    let task_id = field(&query, "expected_task_id")?;
    check(
        query["schema"] == "catechism-calibration-observer-query/1"
            && j.observed_monotonic_ns > 0
            && query["deadline_monotonic_ns"]
                .as_u64()
                .is_some_and(|d| j.observed_monotonic_ns < d)
            && r["schema"] == "catechism-calibration-observer-original/1"
            && matches!(
                r["state"].as_str(),
                Some("stdout_observed" | "terminal_unsuccessful")
            )
            && r["query_sha256"] == j.query_sha256
            && r["sandbox_id"] == sid
            && r["task_id"] == task_id,
    )?;
    let (t, consumed, receipt, created) = observed_owner(
        &j.generation,
        &j.attempt_id,
        &j.selection_sha256,
        &query,
        &r,
        connection,
        through,
        rows,
        archives,
    )?;
    let logs = if r["state"] == "stdout_observed" {
        Some(ordered_logs(&r["stdout"])?)
    } else {
        check(r["stdout"] == json!({}))?;
        None
    };
    let (result, proof, exit_code) = calibration_readback::derive_terminal(
        rows,
        artifacts,
        private,
        &j.generation,
        &t,
        &receipt,
        &j.attempt_id,
        logs.as_ref().map(|(q, f)| (q.as_slice(), f.as_slice())),
    )?;
    let p = lab_core::decode_record_json(&proof)?;
    let (task_request, task_response) = unary(&r["task"], "SandboxGetTaskId")?;
    let (wait_request, wait_response) = unary(&r["wait"], "SandboxWait")?;
    let op = &created["operation"];
    check(
        op["method"] == "SandboxCreate"
            && op["rpc_entered"] == true
            && p["create_request_sha256"]
                == sagrada_lab::sha256(&raw(&op["request"], 4 * 1024 * 1024)?)
            && p["create_request_sha256"] == created["create_request_sha256"]
            && p["create_request_sha256"] == r["create_request_sha256"]
            && p["create_response_sha256"]
                == sagrada_lab::sha256(&raw(&op["response"], 1024 * 1024)?)
            && p["create_response_sha256"] == r["create_response_sha256"]
            && p["sandbox_id"] == sid
            && p["task_id"] == task_id
            && task_request == super::prepare_read("task", sid)?
            && wait_request == super::prepare_read("status", sid)?
            && p["status_response_sha256"] == sagrada_lab::sha256(&wait_response),
    )?;
    if result.is_some() {
        check(stdout::terminal_task(&task_response)? == task_id)?;
    } else {
        failed_task_identity(&task_response, task_id)?;
    }
    Ok(Recovered {
        ticket: t,
        consumed,
        receipt,
        result,
        proof,
        exit_code:exit_code.into(),
    })
}

fn output(role: &str, attempt: &str, bytes: &[u8]) -> terminal::Output {
    let id = sagrada_lab::sha256(attempt.as_bytes());
    terminal::Output {
        grant_id: format!("cx-calibration-{role}-{id}"),
        grant_version: 1,
        sha256: sagrada_lab::sha256(bytes),
    }
}
fn outputs(r: &Recovered, operational: bool) -> BTreeMap<String, terminal::Output> {
    r.artifacts(operational)
        .map(|(role, b)| (role.to_owned(), output(role, &r.ticket.attempt_id, b)))
        .collect()
}
fn grant_command(
    investigation: &str,
    b: &terminal::Output,
    bindings: &[lab_core::science::GrantBinding],
) -> Result<Envelope, LabError> {
    let mut parents = BTreeMap::new();
    for src in bindings {
        check(parents.insert(src.grant_id.clone(), src.version).is_none())?;
    }
    let mut versions = BTreeMap::from([(format!("scientific_grant:{}", b.grant_id), 0)]);
    for (id, version) in &parents {
        versions.insert(format!("scientific_grant:{id}"), *version);
    }
    Ok(Envelope {
        schema_version: 2,
        command_id: b.grant_id.clone(),
        command_type: "science.grant".into(),
        expected_head: None,
        preconditions: versions,
        payload: json!({"grant_id":b.grant_id,"investigation_id":investigation,
        "active":true,"provider_disclosure":false,"artifact_sha256":b.sha256,"source_grant_ids":parents.keys().collect::<Vec<_>>()}),
    })
}
/// Stage ordinary scientific grant and disclosure reducers without publishing
/// their entities. An aborted decision leaves every grant unchanged.
struct GrantView<'a, R> {
    previous: &'a R,
    writes: BTreeMap<String, Entity>,
}
impl<R: StateReader> StateReader for GrantView<'_, R> {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        if let Some(e) = self.writes.get(key) {
            Ok(Some(e.clone()))
        } else {
            self.previous.entity(key)
        }
    }
    fn entity_source_head(&self, key: &str, kind: &str) -> Result<Option<String>, LabError> {
        if self.writes.contains_key(key) {
            Ok(None)
        } else {
            self.previous.entity_source_head(key, kind)
        }
    }
}
impl<'a, R: StateReader> GrantView<'a, R> {
    fn new(previous: &'a R) -> Self {
        Self {
            previous,
            writes: BTreeMap::new(),
        }
    }
    fn grant(
        &mut self,
        owner: &str,
        dest: &terminal::Output,
        size: usize,
        bindings: &[lab_core::science::GrantBinding],
    ) -> Result<(), LabError> {
        let cmd = grant_command(owner, dest, bindings)?;
        for binding in bindings {
            let (row, grant) = lab_core::science::scientific_grant(self, &binding.grant_id)?;
            check(
                row.version == binding.version
                    && grant.active
                    && grant.investigation_id == owner
                    && grant.artifact_sha256 == binding.artifact_sha256,
            )?;
        }
        let meta = lab_core::science::Evidence::Object(lab_core::science::ObjectBinding {
            artifact_sha256: dest.sha256.clone(),
            size_bytes: size as u64,
        });
        let tr = lab_core::science::decide(&cmd, self, &meta)?;
        for entity in tr.writes {
            check(self.writes.insert(entity.key.clone(), entity).is_none())?;
        }
        Ok(())
    }
}
fn terminal_command(rows: &impl StateReader, r: &Recovered, operational: bool) -> Result<Envelope, LabError> {
    let t = &r.ticket;
    let id = terminal::collection_id(&t.attempt_id)?;
    let outputs = outputs(r, operational);
    let mut keys = vec![
        format!("{}:{id}", terminal::KIND),
        format!("execution:{}", t.execution_id),
        format!("attempt:{}", t.attempt_id),
        format!("worker:{}", t.worker_id),
        format!("budget:{}", t.budget_id),
        format!("calibration_ticket_use:{}", r.consumed.command_id),
        "resource_capacity:cpu".into(),
    ];
    keys.extend(
        outputs
            .values()
            .map(|o| format!("scientific_grant:{}", o.grant_id)),
    );
    let mut preconditions = BTreeMap::new();
    for k in keys {
        let v = rows.entity(&k)?.map_or(0, |e| e.version);
        preconditions.insert(k, v);
    }
    let mut payload = json!({"collection_id":id,"attempt_id":t.attempt_id,"outputs":outputs});
    if operational {
        payload["projection"] = json!(terminal::TIMEOUT_REFERENCE);
    }
    Ok(Envelope {
        schema_version: 2,
        command_id: id.clone(),
        command_type: terminal::COMMAND.into(),
        expected_head: None,
        preconditions,
        payload,
    })
}
fn decision(
    cmd: &Envelope,
    rows: &impl StateReader,
    context: &Recovered,
    journal_pin: &str,
) -> Result<Transition, LabError> {
    let operational = cmd.payload.get("projection").is_some();
    check(terminal_command(rows, context, operational)? == *cmd)?;
    let (_, run) = ex::execution(rows, &context.ticket.execution_id)?;
    for input in [
        &context.ticket.specification_sha256,
        &context.ticket.instrument_sha256,
        &context.ticket.request_sha256,
    ] {
        check(
            run.grant_bindings
                .iter()
                .filter(|b| &b.artifact_sha256 == input)
                .count()
                == 1,
        )?;
    }
    if operational {
        // This is an operational disposition with no artifact output. Preserve the
        // source owners and revocation boundary without granting their private bytes.
        check(context.exit_code.provider_timeout().is_some() && context.result.is_none()
            && run.grant_bindings.len() == 3)?;
        for binding in &run.grant_bindings {
            let (entity, grant) = lab_core::science::scientific_grant(rows, &binding.grant_id)?;
            check(entity.version == binding.version && grant.active
                && grant.investigation_id == context.ticket.investigation_id
                && grant.artifact_sha256 == binding.artifact_sha256 && grant.provider_disclosure == Some(false))?;
        }
        let mut transition = terminal::transition(cmd, rows, &context.evidence())?;
        transition.outcome[ORIGINALS] = json!(journal_pin);
        return Ok(transition);
    }
    let mut view = GrantView::new(rows);
    for (role, bytes) in context.artifacts(false) {
        let dest = output(role, &context.ticket.attempt_id, bytes);
        view.grant(
            &context.ticket.investigation_id,
            &dest,
            bytes.len(),
            &run.grant_bindings,
        )?;
    }
    // The outer envelope binds precommit versions. Inside this single atomic
    // operation the terminal reducer uses the two just-created grants.
    let inner = terminal_command(&view, context, false)?;
    let mut transition = terminal::transition(&inner, &view, &context.evidence())?;
    transition.writes.splice(0..0, view.writes.into_values());
    transition.outcome[ORIGINALS] = json!(journal_pin);
    Ok(transition)
}

pub(crate) struct VerifiedCollection {
    writer: Weak<File>,
    context: Recovered,
    command: Envelope,
    journal_pin: String,
}
impl VerifiedCollection {
    pub(crate) fn check_store(&self, s: &Store) -> Result<(), LabError> {
        check(
            Weak::ptr_eq(&self.writer, &Arc::downgrade(&s._writer_lock))
                && s.info()?.generation == self.context.ticket.generation,
        )
    }
    pub(crate) fn transition(
        &self,
        cmd: &Envelope,
        r: &impl StateReader,
        generation: &str,
    ) -> Result<Transition, LabError> {
        check(cmd == &self.command && generation == self.context.ticket.generation)?;
        decision(cmd, r, &self.context, &self.journal_pin)
    }
}
impl Store {
    /// A new authenticated peer observation may supply the selected result once.
    /// Both grants and the paid collection are one atomic event. Interrupted
    /// publication can leave immutable bytes without granting them to anyone.
    pub(crate) fn collect_calibration_observation(
        &mut self,
        obs: &Observation,
    ) -> Result<Receipt, LabError> {
        let info = self.info()?;
        check(
            info.generation == obs.generation()
                && obs.query().len() <= 65536
                && obs.reply().len() <= MAX_RESPONSE,
        )?;
        lab_core::validate_id(obs.attempt_id())?;
        let journal = Journal {
            schema: JOURNAL.into(),
            generation: info.generation,
            attempt_id: obs.attempt_id().into(),
            selection_sha256: obs.selection_sha256().into(),
            query_sha256: sagrada_lab::sha256(obs.query()),
            reply_sha256: sagrada_lab::sha256(obs.reply()),
            observed_monotonic_ns: obs.observed_monotonic_ns(),
        };
        let raw =
            lab_core::canonical_record_bytes(&serde_json::to_value(&journal).map_err(storage)?)?;
        let journal_pin = sagrada_lab::sha256(&raw);
        if let Some(receipt) = self.receipt(&terminal::collection_id(&journal.attempt_id)?)? {
            check(receipt.outcome[ORIGINALS] == journal_pin)?;
            return Ok(receipt);
        }
        let context = recover(
            &journal,
            obs.query(),
            obs.reply(),
            &self.connection,
            info.sequence,
            &SqlReader(&self.connection),
            &self.artifacts,
            &self.private_artifacts,
            &self.private_archives,
        )?;
        for (bytes, pin) in [
            (obs.query(), &journal.query_sha256),
            (obs.reply(), &journal.reply_sha256),
            (raw.as_slice(), &journal_pin),
        ] {
            check(self.private_archives.put(bytes).map_err(storage)?.sha256 == *pin)?;
        }
        self.commit_verified_calibration(context,journal_pin)
    }

    pub(super) fn commit_verified_calibration(&mut self,context:Recovered,journal_pin:String)->Result<Receipt,LabError>{
        let rows = SqlReader(&self.connection);
        let operational = context.exit_code.provider_timeout().is_some();
        let command = terminal_command(&rows, &context, operational)?;
        decision(&command, &rows, &context, &journal_pin)?;
        for (_, bytes) in context.artifacts(operational) {
            check(
                self.artifacts.put(bytes).map_err(storage)?.sha256 == sagrada_lab::sha256(bytes),
            )?;
        }
        let verified = VerifiedCollection {
            writer: Arc::downgrade(&self._writer_lock),
            command,
            context,
            journal_pin,
        };
        self.commit_bound_all_with_administrative(
            &verified.command,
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
            Some(StorageCommitEvidence::Calibration(&verified)),
            None,
        )
        .map(|(receipt, _)| receipt)
    }
}

pub(crate) fn replay(
    event: &Event,
    r: &impl StateReader,
    connection: &Connection,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Transition, LabError> {
    let pin = field(&event.outcome, ORIGINALS)?;
    lab_core::validate_digest(pin)?;
    let bytes = archives.read(pin).map_err(storage)?;
    let doc=wire(&bytes,65536)?;
    let through=event.sequence.checked_sub(1).ok_or_else(||invalid("invalid collection sequence"))?;
    let context=if super::calibration_phases::named_mac::journal_type(&doc["schema"]) {
        check(doc["generation"]==event.generation)?;
        super::calibration_phases::named_mac::recover_collection(&bytes,r,connection,through,artifacts,private,archives)?
    } else {
        let j: Journal=serde_json::from_value(doc).map_err(storage)?;
        check(j.generation==event.generation)?;
        let query=archives.read(&j.query_sha256).map_err(storage)?;
        let reply=archives.read(&j.reply_sha256).map_err(storage)?;
        recover(&j,&query,&reply,connection,through,r,artifacts,private,archives)?
    };
    let operational = event.command.payload.get("projection").is_some();
    for (_, original) in context.artifacts(operational) {
        check(
            artifacts
                .read(&sagrada_lab::sha256(original))
                .map_err(storage)?
                == original,
        )?;
    }
    decision(&event.command, r, &context, pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scientific::ScientificAdmission;

    fn fixture(id: &str, kind: &str, payload: Value) -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: id.into(),
            command_type: kind.into(),
            payload,
            expected_head: None,
            preconditions: BTreeMap::new(),
        }
    }
    fn scientific(store: &mut Store, command: &Envelope) -> Result<Receipt, LabError> {
        match store.scientific_admission(command)? {
            ScientificAdmission::Pending(p) => store.execute_scientific(p.verify()?),
            ScientificAdmission::Retained(receipt) => Ok(receipt),
        }
    }
    #[test]
    fn derived_grant_uses_real_receipts_and_earlier_sequence_across_reopen() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("lab.sqlite");
        let mut s = Store::create(&path, "calibration-replay").unwrap();
        let session = fixture("session", "session.create", json!({"session_id":"session"}));
        s.execute(&session).unwrap();
        s.execute(&fixture("investigation","investigation.create",json!({"session_id":"session","investigation_id":"investigation","question":"Inspect one calibration"}))).unwrap();
        let src = b"generated source";
        let ob = output("fixture", "test-attempt", src);
        s.artifacts.put(src).unwrap();
        scientific(&mut s, &grant_command("investigation", &ob, &[]).unwrap()).unwrap();
        let parents = [lab_core::science::GrantBinding {
            grant_id: ob.grant_id.clone(),
            version: 1,
            artifact_sha256: ob.sha256,
        }];
        let bytes = b"generated result";
        let o = output("result", "test-attempt", bytes);
        s.artifacts.put(bytes).unwrap();
        let cmd = grant_command("investigation", &o, &parents).unwrap();

        let info = s.info().unwrap();
        let db = SqlReader(&s.connection);
        let mut staged = GrantView::new(&db);
        staged
            .grant("investigation", &o, bytes.len(), &parents)
            .unwrap();
        assert!(staged
            .entity(&format!("scientific_grant:{}", o.grant_id))
            .unwrap()
            .is_some());
        let wrong = output("transport_proof", "test-attempt", b"other");
        assert!(staged
            .grant("another-investigation", &wrong, 5, &parents)
            .is_err());
        drop(staged);
        assert_eq!(s.info().unwrap(), info);
        assert!(s
            .entity(&format!("scientific_grant:{}", o.grant_id))
            .unwrap()
            .is_none());
        let grant = scientific(&mut s, &cmd).unwrap();

        assert_eq!(grant, scientific(&mut s, &cmd).unwrap());
        assert!(committed(
            &s.connection,
            &cmd.command_id,
            "calibration-replay",
            grant.sequence - 1
        )
        .is_err());
        assert!(committed(
            &s.connection,
            &cmd.command_id,
            "wrong-generation",
            grant.sequence
        )
        .is_err());
        let prior = s.info().unwrap();
        let attempt = "test-attempt";
        let id = terminal::collection_id(attempt).unwrap();
        let forged = fixture(
            &id,
            terminal::COMMAND,
            json!({"collection_id":id,"attempt_id":attempt,"outputs":{}}),
        );
        assert!(s.execute(&forged).is_err());
        assert_eq!(s.info().unwrap(), prior);
        drop(s);
        let reopened = Store::open(&path, "calibration-replay").unwrap();
        let (retained, receipt) = committed(
            &reopened.connection,
            &cmd.command_id,
            "calibration-replay",
            prior.sequence,
        )
        .unwrap();
        assert_eq!(retained, cmd);
        assert_eq!(receipt, grant);
        assert_eq!(reopened.artifacts.read(&o.sha256).unwrap(), bytes);
        assert_eq!(
            reopened
                .entity(&format!("scientific_grant:{}", o.grant_id))
                .unwrap()
                .unwrap()
                .data["provider_disclosure"],
            false
        );
    }
    #[test]
    fn observe_stream_preserves_order_and_refuses_partial_or_changed_original_refs() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let object = |bytes: &[u8]| json!({"raw_base64":STANDARD.encode(bytes),"sha256":sagrada_lab::sha256(bytes),"size_bytes":bytes.len()});
        let mut stream = json!({"method":"SandboxGetLogs","stream_complete":true,"eof":true,"request":object(b"q"),"frames":[object(b"first"),object(b"second")]});
        let (q, originals) = ordered_logs(&stream).unwrap();
        assert_eq!(q, b"q");
        assert_eq!(originals, vec![b"first".to_vec(), b"second".to_vec()]);
        stream["eof"] = json!(false);
        assert!(ordered_logs(&stream).is_err());
        stream["eof"] = json!(true);
        stream["frames"][1]["sha256"] = json!(sagrada_lab::sha256(b"first"));
        assert!(ordered_logs(&stream).is_err());
        assert!(wire(br#"{"a":1,"a":2}"#, 1024).is_err());
    }
}
