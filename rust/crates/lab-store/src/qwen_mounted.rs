//! One mounted owner, qualified Mac operator, immutable originals, one SQLite writer.
use super::*;
use crate::sandbox::qwen_mounted_original as native;
use lab_core::{
    qwen_mounted_cpu::{
        self as cpu,
        channel::{self as core, Job, Scope},
        Role,
    },
    qwen_volume as vol, StateReader, Transition,
};
type LedgerReceipt = crate::Receipt;
fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(storage(
            "mounted worker ownership, original, program or cutoff differs",
        ))
    }
}
pub fn now() -> Result<u64, LabError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(storage)
}
fn bytes<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
pub(crate) struct Source {
    scope: Scope,
    original: Option<Vec<u8>>,
}
fn receipt(
    db: &Connection,
    j: &Job,
    verb: &str,
    through: u64,
) -> Result<(Envelope, LedgerReceipt), LabError> {
    let id = core::command_id(j, verb)?;
    let (c, rec) =
        crate::sandbox::calibration_collection::committed(db, &id, &j.pair.generation, through)?;
    let q = core::request(&c)?;
    need(
        q.scope_sha256 == j.authority_sha256
            && q.ticket_sha256 == j.ticket.digest()?
            && q.role == j.role
            && q.verb == verb,
    )?;
    Ok((c, rec))
}
fn brief(rec: &LedgerReceipt) -> Value {
    json!({"command_id":rec.command_id,"sequence":rec.sequence,"head":rec.head})
}
fn permit(
    db: &Connection,
    rows: &impl StateReader,
    j: &Job,
    through: u64,
) -> Result<Value, LabError> {
    let (consume, r) = receipt(db, j, "consume", through)?;
    let q = core::request(&consume)?;
    let t = &j.ticket;
    let mut verification = Value::Null;
    if j.role == Role::Calibrate {
        let (_, cold, head) =
            cpu::read_cold(rows, &j.pair)?.ok_or_else(|| storage("missing cold receipt"))?;
        let first = core::retained(rows, &j.pair, Role::Verify)?
            .ok_or_else(|| storage("missing cold job"))?
            .1;
        let (_, report) = receipt(db, &first, "collect", through)?;
        need(
            report.sequence < r.sequence
                && head == report.head
                && report.outcome["result_sha256"] == cold.report_sha256
                && j.verification.as_ref().is_some_and(|v| {
                    v.report_sha256 == cold.report_sha256 && v.collection_head == head
                }),
        )?;
        verification = brief(&report);
        verification["report_sha256"] = json!(cold.report_sha256);
    }
    let wire = cpu::create_bytes(
        j.role,
        &j.pair.volume_id,
        j.verification.as_ref().map(|v| v.report_sha256.as_str()),
    )?;
    let mut source = brief(&r);
    source["request_hash"] = json!(r.request_hash);
    need(
        j.issued_unix_seconds == Some(q.observed_unix_seconds)
            && j.expires_unix_seconds > j.issued_unix_seconds
            && r.outcome["status"] == "start_consumed",
    )?;
    Ok(
        json!({"schema":"catechism-qwen-mounted-create-permit/1","pair":j.pair,"role":j.role,"generation":t.generation,"investigation_id":t.investigation_id,"execution_id":t.execution_id,
      "attempt_id":t.attempt_id,"ticket_sha256":t.digest()?,"selection":j.selection,"selection_sha256":t.request_sha256,"create_request_sha256":sagrada_lab::sha256(&wire),
      "create_request_bytes":wire.len(),"app_id":vol::APP,"workspace_id":vol::WORKSPACE,"workspace_name":vol::PROFILE,"verification_receipt":verification,
      "consumption_receipt":source,"issued_unix_seconds":j.issued_unix_seconds,"expires_unix_seconds":j.expires_unix_seconds,"maximum_attempts":1,"automatic_retries":0}),
    )
}
fn funding_anchor(
    db: &Connection,
    r: &impl StateReader,
    generation: &str,
    through: u64,
    s: &Scope,
) -> Result<(), LabError> {
    s.pin()?;
    need(generation == s.generation && through >= 1587)?;
    let (c, rec) =
        crate::sandbox::calibration_collection::committed(db, vol::FUND_ID, generation, through)?;
    need(
        rec.sequence == 1587
            && c.expected_head.as_deref()
                == Some("8b77ee7411fff6bdd574321aff177ffc1692e50c97beff6d7c84db6af0ef3893")
            && c.payload["approval_sha256"] == crate::qwen_volume::FUNDS
            && vol::is_funding(&c)
            && rec.outcome["dispatch_authorized"] == false,
    )?;
    let v = vol::registry(r)?.ok_or_else(|| storage("missing volume registry"))?;
    need(
        v.scope_sha256 == s.volume_scope_sha256
            && s.until_unix_seconds <= v.retire_at_unix_seconds
            && s.operator_sha256
                == "24c4a072f8986986e29ee97deaadb783fa0fe22e371dce2d1eafb9c959c64b6f",
    )
}
fn evaluate(
    c: &Envelope,
    source: &Source,
    r: &impl StateReader,
    db: &Connection,
    archives: &lab_artifacts::ArchiveStore,
    gen: &str,
    through: u64,
) -> Result<(Transition, Option<Vec<u8>>), LabError> {
    let q = core::request(c)?;
    let s = &source.scope;
    funding_anchor(db, r, gen, through, s)?;
    let j = core::prepare(r, s, q.role)?;
    need(q.original_sha256 == source.original.as_deref().map(sagrada_lab::sha256))?;
    let verified = if let Some(raw) = source.original.as_deref() {
        let birth = if q.verb != "created" {
            Some(
                archives
                    .read(
                        j.create_original_sha256
                            .as_deref()
                            .ok_or_else(|| storage("no enrolled sandbox"))?,
                    )
                    .map_err(storage)?,
            )
        } else {
            None
        };
        Some(native::verify(
            s,
            &j,
            &q.verb,
            raw,
            &permit(db, r, &j, through)?,
            birth.as_deref(),
            q.observed_unix_seconds,
        )?)
    } else {
        None
    };
    let mut d = core::transition(
        r,
        s,
        c,
        verified.as_ref().map(|v| v.original(&q.verb)).transpose()?,
    )?;
    // Keep the private provider reply separate from the generated numerical result.
    // Its exact decoded bytes remain owner-scoped and can receive a later scientific grant.
    for original in [Some(bytes(s)?), source.original.clone()]
        .into_iter()
        .flatten()
    {
        let h = sagrada_lab::sha256(&original);
        let item =
            json!({"sha256":h,"bytes":original.len(),"classification":"legacy_private_archive_v1"});
        let k = format!("private_archive:{h}");
        if let Some(old) = r.entity(&k)? {
            need(old.kind == "private_archive" && old.data == item)?;
        } else if !d.writes.iter().any(|e| e.key == k) {
            d.writes.push(lab_core::Entity {
                key: k,
                kind: "private_archive".into(),
                version: 1,
                data: item,
            });
        }
    }
    Ok((d, verified.and_then(|v| v.result)))
}
pub(super) fn commit(
    c: &Envelope,
    source: &Source,
    db: &Connection,
    archives: &lab_artifacts::ArchiveStore,
    i: &StoreInfo,
) -> Result<Transition, LabError> {
    let q = core::request(c)?;
    let n = now()?;
    need(q.observed_unix_seconds <= n && n - q.observed_unix_seconds <= 90)?;
    if matches!(
        c.command_type.as_str(),
        core::SUBMIT | core::CLAIM | core::CONSUME
    ) {
        need(n + u64::from(q.role.limits().1) < source.scope.until_unix_seconds)?;
    }
    Ok(evaluate(
        c,
        source,
        &SqlReader(db),
        db,
        archives,
        &i.generation,
        i.sequence,
    )?
    .0)
}
pub(super) fn replay(
    e: &Event,
    r: &impl StateReader,
    db: &Connection,
    archives: &lab_artifacts::ArchiveStore,
) -> Result<Transition, LabError> {
    let q = core::request(&e.command)?;
    let raw = archives.read(&q.scope_sha256).map_err(storage)?;
    let scope: Scope = serde_json::from_slice(&raw).map_err(storage)?;
    need(bytes(&scope)? == raw)?;
    let original = q
        .original_sha256
        .as_deref()
        .map(|h| archives.read(h).map_err(storage))
        .transpose()?;
    Ok(evaluate(
        &e.command,
        &Source { scope, original },
        r,
        db,
        archives,
        &e.generation,
        e.sequence - 1,
    )?
    .0)
}
impl Store {
    pub fn check_qwen_cpu_scope(&self, s: &Scope) -> Result<(), LabError> {
        let i = self.info()?;
        funding_anchor(
            &self.connection,
            &SqlReader(&self.connection),
            &i.generation,
            i.sequence,
            s,
        )?;
        let sc = self
            .calibration_scope()
            .ok_or_else(|| storage("no selected private episode"))?;
        need(
            sc.selected_volume()
                .is_some_and(|v| v.pin().ok().as_ref() == Some(&s.volume_scope_sha256))
                && sc.selected_cpu() == Some(s),
        )
    }
    pub fn qwen_cpu_command(
        &self,
        s: &Scope,
        role: Role,
        verb: &str,
        raw: Option<&[u8]>,
        at: u64,
    ) -> Result<Envelope, LabError> {
        self.check_qwen_cpu_scope(s)?;
        let i = self.info()?;
        let r = SqlReader(&self.connection);
        let j = core::prepare(&r, s, role)?;
        let id = core::command_id(&j, verb)?;
        if self.receipt(&id)?.is_some() {
            return Ok(receipt(&self.connection, &j, verb, i.sequence)?.0);
        }
        let q = core::Request {
            schema: "catechism-qwen-mounted-command/1".into(),
            scope_sha256: s.pin()?,
            ticket_sha256: j.ticket.digest()?,
            role,
            verb: verb.into(),
            observed_unix_seconds: at,
            original_sha256: raw.map(sagrada_lab::sha256),
        };
        let c = Envelope {
            schema_version: 2,
            command_id: id,
            command_type: core::kind(verb)?.into(),
            expected_head: Some(i.head),
            preconditions: core::keys(&r, &j)?,
            payload: serde_json::to_value(q).map_err(storage)?,
        };
        lab_core::validate_envelope(&c)?;
        Ok(c)
    }
    pub fn qwen_cpu_apply(
        &mut self,
        s: &Scope,
        role: Role,
        verb: &str,
        c: &Envelope,
        raw: Option<&[u8]>,
    ) -> Result<Value, LabError> {
        let q = core::request(c)?;
        need(self.qwen_cpu_command(s, role, verb, raw, q.observed_unix_seconds)? == *c)?;
        if let Some(rec) = self.receipt(&c.command_id)? {
            return Ok(json!({"receipt":rec,"fresh_ticket":null}));
        }
        let i = self.info()?;
        let source = Source {
            scope: s.clone(),
            original: raw.map(Vec::from),
        };
        let (_, result) = evaluate(
            c,
            &source,
            &SqlReader(&self.connection),
            &self.connection,
            &self.private_archives,
            &i.generation,
            i.sequence,
        )?;
        for item in [Some(bytes(s)?), source.original.clone(), result]
            .into_iter()
            .flatten()
        {
            need(
                self.private_archives.put(&item).map_err(storage)?.sha256
                    == sagrada_lab::sha256(&item),
            )?;
        }
        let (rec, fresh) = self.commit_bound_all_with_administrative(
            c,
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
            Some(StorageCommitEvidence::QwenMounted(&source)),
            None,
        )?;
        let ticket = if fresh && verb == "consume" {
            Some(self.qwen_cpu_read(s, role, "permit")?)
        } else {
            None
        };
        Ok(json!({"receipt":rec,"fresh_ticket":ticket}))
    }
    pub fn qwen_cpu_read(&self, s: &Scope, role: Role, verb: &str) -> Result<Value, LabError> {
        self.check_qwen_cpu_scope(s)?;
        let i = self.info()?;
        let r = SqlReader(&self.connection);
        let p = core::pair(&r, s)?;
        if verb == "status" {
            let (exec, attempt) = p.ids(role)?;
            let j = core::retained(&r, &p, role)?;
            let e = if j.is_some() {
                Some(lab_core::execution::execution(&r, &exec)?.1)
            } else {
                None
            };
            let ret = e
                .as_ref()
                .map(|v| lab_accounting::execution_contribution(&v.ledger))
                .transpose()
                .map_err(storage)?;
            let lab = r
                .entity("lab:control")?
                .ok_or_else(|| storage("missing live lab control"))?;
            let be = lab_core::execution::budget(&r, "legacy")?.1;
            let ready = core::prepare(&r, s, role).is_ok();
            return Ok(
                json!({"schema":"catechism-qwen-mounted-status/1","generation":i.generation,"sequence":i.sequence,"head":i.head,"role":role,"pair":p,"execution_id":exec,"attempt_id":attempt,
                "lab_paused":lab.data["paused"],"lab_control_version":lab.version,"input_ready":ready,"attempt_status":e.as_ref().map(|e|e.ledger.status()),"current_budget_released":be.authority.released().get(),"reservation_nano_usd":ret.map_or(0,|v|v.reserved_nano_usd.get() as i64),
                "prior_liability_nano_usd":vol::original_liability(&r)?.0,"collection_id":e.and_then(|v|v.first_collection_id),"settled":false,"dispatch_authorized":false}),
            );
        }
        let j = core::retained(&r, &p, role)?
            .ok_or_else(|| storage("mounted job is not admitted"))?
            .1;
        if let Some(phase) = verb.strip_prefix("receipt-") {
            return serde_json::to_value(receipt(&self.connection, &j, phase, i.sequence)?.1)
                .map_err(storage);
        }
        let doc = permit(&self.connection, &r, &j, i.sequence)?;
        if verb == "permit" {
            return Ok(doc);
        }
        if verb == "staging" {
            need(
                role == Role::Calibrate
                    && j.task_id.is_some()
                    && j.sandbox_id.is_some()
                    && self.receipt(&core::command_id(&j, "collect")?)?.is_none(),
            )?;
            let (_, t) = receipt(&self.connection, &j, "task", i.sequence)?;
            let (_, c) = receipt(&self.connection, &j, "consume", i.sequence)?;
            need(
                c.sequence < t.sequence
                    && t.outcome["task_id"] == j.task_id.as_deref().unwrap()
                    && t.outcome["sandbox_id"] == j.sandbox_id.as_deref().unwrap(),
            )?;
            let start = j.issued_unix_seconds.unwrap();
            let server = now()?;
            let end = start + u64::from(role.limits().1);
            need(start <= server && server < end)?;
            return Ok(
                json!({"schema":"catechism-qwen-mounted-staging/1","generation":p.generation,"investigation_id":p.investigation_id,"attempt_id":j.ticket.attempt_id,"execution_id":j.ticket.execution_id,
                 "ticket_sha256":doc["ticket_sha256"],"request_sha256":doc["selection_sha256"],"selection":j.selection,"app_id":vol::APP,"sandbox_create_sha256":doc["create_request_sha256"],
                 "workspace_id":vol::WORKSPACE,"workspace_name":vol::PROFILE,"sandbox_id":j.sandbox_id,"task_id":j.task_id,"start_issued_unix_seconds":start,"server_unix_seconds":server,"expires_unix_seconds":end,
                 "pair":p,"verification_receipt":doc["verification_receipt"],"task_receipt":brief(&t),"consumption_receipt":brief(&c)}),
            );
        }
        Err(storage("unknown mounted read"))
    }
    pub fn qwen_cpu_result_bytes(&self, s: &Scope, role: Role) -> Result<Vec<u8>, LabError> {
        self.check_qwen_cpu_scope(s)?;
        let r = SqlReader(&self.connection);
        let p = core::pair(&r, s)?;
        let j = core::retained(&r, &p, role)?
            .ok_or_else(|| storage("no mounted result"))?
            .1;
        let id = core::command_id(&j, "collect")?;
        let (_, rec) = receipt(&self.connection, &j, "collect", self.info()?.sequence)?;
        let pin = rec.outcome["result_sha256"]
            .as_str()
            .ok_or_else(|| storage("no numerical output retained"))?;
        let result = r
            .entity(&format!("{}:{}", core::TERMINAL, id))?
            .ok_or_else(|| storage("missing collection"))?;
        need(
            result.data["investigation_id"] == p.investigation_id
                && result.data["outputs"]["result"]["sha256"] == pin,
        )?;
        let (_, old) = lab_core::execution::execution(&r, vol::EXECUTION)?;
        cpu::channel::operator_read(&r, &old)?;
        let data = self.private_archives.read(pin).map_err(storage)?;
        need(sagrada_lab::sha256(&data) == pin)?;
        Ok(data)
    }
}
/// A global pause is still an ordinary recorded lab.pause transition.
pub(crate) fn control_matches(s: &Scope, c: &Envelope) -> Result<bool, LabError> {
    let Some(paused) = c.payload.get("paused").and_then(Value::as_bool) else {
        return Ok(false);
    };
    let Some(version) = c.preconditions.get("lab:control") else {
        return Ok(false);
    };
    Ok(c.schema_version == 2
        && c.command_type == "lab.pause"
        && c.expected_head
            .as_ref()
            .is_some_and(|v| lab_core::validate_digest(v).is_ok())
        && c.preconditions.len() == 1
        && c.payload == json!({"paused":paused})
        && c.command_id
            == format!(
                "qwen-mounted-control-{}-{}-{}",
                &s.pin()?[..32],
                if paused { "pause" } else { "resume" },
                version
            ))
}
impl Store {
    pub fn qwen_cpu_control_command(&self, s: &Scope, paused: bool) -> Result<Envelope, LabError> {
        self.check_qwen_cpu_scope(s)?;
        let i = self.info()?;
        let r = SqlReader(&self.connection);
        let lab = r
            .entity("lab:control")?
            .ok_or_else(|| storage("missing lab control"))?;
        need(lab.data["paused"] == !paused)?;
        if !paused {
            let reg = vol::enrollment(&r)?.ok_or_else(|| storage("missing seeded volume"))?;
            let at = now()?;
            need(
                !reg.new_consumers_fenced
                    && at >= s.valid_from_unix_seconds
                    && at + 900_u64 < s.until_unix_seconds,
            )?;
        }
        Ok(Envelope {
            schema_version: 2,
            command_type: "lab.pause".into(),
            command_id: format!(
                "qwen-mounted-control-{}-{}-{}",
                &s.pin()?[..32],
                if paused { "pause" } else { "resume" },
                lab.version
            ),
            expected_head: Some(i.head),
            preconditions: std::collections::BTreeMap::from([(lab.key, lab.version)]),
            payload: json!({"paused":paused}),
        })
    }
    pub fn apply_qwen_cpu_control(
        &mut self,
        s: &Scope,
        paused: bool,
        c: &Envelope,
    ) -> Result<Receipt, LabError> {
        self.check_qwen_cpu_scope(s)?;
        need(control_matches(s, c)? && c.payload["paused"] == paused)?;
        if let Some(rec) = self.receipt(&c.command_id)? {
            need(rec.request_hash == lab_core::request_hash(c)?)?;
            return Ok(rec);
        }
        need(self.qwen_cpu_control_command(s, paused)? == *c)?;
        self.execute(c)
    }
}
