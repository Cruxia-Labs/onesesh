//! The same Ohio writer owns reservations, one-shot handoffs and collection.
//! The HTTP caller cannot supply provider originals or an alternate owner.
use super::*;
use lab_core::qwen_volume::{self as core, Operation as Op, Scope};
use lab_core::{StateReader, Transition};
use std::collections::BTreeMap;
mod original;

const CLOSED: &str = "8b77ee7411fff6bdd574321aff177ffc1692e50c97beff6d7c84db6af0ef3893";
pub const DECISION: &str = "4ea1d1bc588cfa8b69a1db2c4fae724af862ff506177259f5ac39fce0fef87b4";
pub const FUNDS: &str = "7b46c59ac3c5cd751957d3a9026c40e945aeb6c82593e589ab43bcb1daf4c24d";
use core::require as need;
fn now() -> Result<u64, LabError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|x| x.as_secs())
        .map_err(storage)
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, LabError> {
    let v = lab_core::decode_record_json(bytes)?;
    need(lab_core::canonical_record_bytes(&v)? == bytes)?;
    serde_json::from_value(v).map_err(storage)
}
fn anchor(db: &Connection, generation: &str, s: &Scope) -> Result<(), LabError> {
    s.validate()?;
    need(
        s.closed_head == CLOSED
            && s.decision_sha256 == DECISION
            && generation == "rust-paused-authority-2881",
    )?;
    let id = lab_core::calibration_collection::collection_id(core::ATTEMPT)?;
    let (_, r) = crate::sandbox::calibration_collection::committed(db, &id, generation, 1586)?;
    need(
        r.sequence == 1586
            && r.head == CLOSED
            && r.outcome["provider_terminal"] == "sandbox_timeout"
            && r.outcome["holds_released"] == false
            && r.outcome["settled"] == false
            && r.outcome["exit_code"].is_null(),
    )
}
fn funding(r: &impl StateReader, c: &Envelope) -> Result<(), LabError> {
    let (e, b) = lab_core::execution::budget(r, "legacy")?;
    let totals = lab_accounting::indexed_budget_totals(&b.authority, &b.totals).map_err(storage)?;
    need(
        core::funding_command(CLOSED, e.version)? == *c
            && b.authority.ceiling().get() == core::ENVELOPE
            && b.authority.released().get() == core::RELEASED
            && b.approval_sha256
                == "4c35ea6dd7f923ee85e3b444cf19f4e3976bdbce2ca0eac434026458d9270882"
            && b.totals.reserved_nano_usd.get() == 562734360000
            && b.totals.spent_nano_usd.get() == 1284868574
            && totals.available_nano_usd.get() >= 0,
    )?;
    need(core::original_liability(r)? == (core::OLD_HOLD, 0))
}
fn receipt(
    db: &Connection,
    op: Op,
    stage: &str,
    generation: &str,
    through: u64,
) -> Result<(Envelope, Receipt), LabError> {
    crate::sandbox::calibration_collection::committed(db, &op.id(stage), generation, through)
}
fn ticket_with_operator(
    op: Op,
    r: &impl StateReader,
    s: &Scope,
    c: &Envelope,
    rec: &Receipt,
    workspace_id: &str,
    profile: &str,
    app_id: &str,
) -> Result<Value, LabError> {
    let d = core::registry(r)?.ok_or_else(|| storage("missing volume registry"))?;
    need(
        c.command_id == op.id("consume")
            && rec.command_id == c.command_id
            && rec.request_hash == lab_core::request_hash(c)?
            && rec.outcome["stage"] == "consumed"
            && d.scope_sha256 == s.pin()?,
    )?;
    let q = core::request(c)?;
    Ok(
        json!({"schema":"qwen-asset-volume-ticket/1","operation":op,"selection_sha256":q.selection_sha256,"execution_id":op.id("execution"),"attempt_id":op.id("attempt"),
   "workspace_id":workspace_id,"workspace_name":profile,"profile":profile,"client_reference_sha256":core::CLIENT,"app_id":app_id,
   "manifest_sha256":core::MANIFEST,"size_bytes":core::SIZE,"budget_id":"legacy","maximum_nano_usd":op.ceiling(),"valid_until_unix_seconds":s.until(op),
   "retire_at_unix_seconds":s.retire_at_unix_seconds,"volume_id":if op==Op::Create {None} else {d.volume_id.as_ref()},
   "consumption":{"command_id":c.command_id,"sequence":rec.sequence,"head":rec.head},"consumer_fence":q.consumer_fence}),
    )
}
fn ticket(
    op: Op,
    r: &impl StateReader,
    s: &Scope,
    c: &Envelope,
    rec: &Receipt,
) -> Result<Value, LabError> {
    ticket_with_operator(op, r, s, c, rec, core::WORKSPACE, core::PROFILE, core::APP)
}
pub(super) struct Source {
    scope: Scope,
    original: Option<Vec<u8>>,
    copies: Option<Vec<u8>>,
}
fn retire_copy(
    bytes: &[u8],
    s: &Scope,
    volume: &str,
    seq: u64,
    head: &str,
) -> Result<u64, LabError> {
    let d: Value = parse(bytes)?;
    let v = d["observed_unix_seconds"]
        .as_u64()
        .ok_or_else(|| storage("missing alternative-copy observation"))?;
    let selection = Op::Create.selection()?;
    need(
        d == json!({"schema":"qwen-asset-volume-alternative-copy/1","scope_sha256":s.pin()?,"volume_id":volume,
   "sequence":seq,"head":head,"observed_unix_seconds":v,"verified_copy":{"schema":"qwen-volume-local-files/1","manifest_sha256":core::MANIFEST,
   "verified_bytes":core::SIZE,"files":selection["files"],"provider_calls":0}}),
    )?;
    Ok(v)
}
fn replay_source(
    c: &Envelope,
    s: &Source,
    r: &impl StateReader,
    db: &Connection,
    generation: &str,
    through: u64,
) -> Result<Transition, LabError> {
    anchor(db, generation, &s.scope)?;
    let (fund, release) =
        crate::sandbox::calibration_collection::committed(db, core::FUND_ID, generation, through)?;
    need(
        release.sequence == 1587
            && fund.expected_head.as_deref() == Some(CLOSED)
            && core::is_funding(&fund)
            && fund.payload == json!({"budget_id":"legacy","approval_sha256":FUNDS})
            && release.outcome["dispatch_authorized"] == false,
    )?;
    let q = core::request(c)?;
    let op = q.operation;
    let mut verified = None;
    if let Some(bytes) = &s.original {
        let (cmd, commit) = receipt(db, op, "consume", generation, through)?;
        let raw_doc = lab_core::decode_record_json(bytes)?;
        let ws = raw_doc["account"]["workspace_id"].as_str().unwrap_or(core::WORKSPACE);
        let prof = raw_doc["account"]["profile"].as_str().unwrap_or(core::PROFILE);
        let hist_app: Option<String> = db
            .query_row(
                "SELECT json_extract(event_json, '$.command.payload.app_id') FROM events WHERE json_extract(event_json, '$.command.type')='olmo_setup.allocate' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?
            .flatten();
        let app = if prof == core::PROFILE {
            core::APP
        } else {
            hist_app.as_deref().unwrap_or(core::APP)
        };
        verified = Some(original::verify(
            op,
            bytes,
            &ticket_with_operator(op, r, &s.scope, &cmd, &commit, ws, prof, app)?,
        )?);
        if op == Op::Create {
            if let Some(old) = lab_core::olmo_setup::current(r)? {
                need(
                    !old.volume_ids
                        .values()
                        .any(|x| x == &verified.as_ref().unwrap().volume_id),
                )?;
            }
        }
    }
    if let Some(copy) = &s.copies {
        let f = q
            .consumer_fence
            .as_ref()
            .ok_or_else(|| storage("missing consumer fence"))?;
        let s0 = f["sequence"]
            .as_u64()
            .ok_or_else(|| storage("missing volume fence sequence"))?;
        need(
            s0 == through
                && f["head"]
                    == *c
                        .expected_head
                        .as_ref()
                        .ok_or_else(|| storage("missing fence head"))?
                && f["observed_unix_seconds"]
                    == retire_copy(
                        copy,
                        &s.scope,
                        f["volume_id"].as_str().unwrap_or(""),
                        s0,
                        c.expected_head.as_deref().unwrap_or(""),
                    )?
                && q.copy_proof_sha256.as_deref() == Some(&sagrada_lab::sha256(copy)),
        )?;
    }
    need(
        s.copies.is_some() == q.copy_proof_sha256.is_some()
            && s.original.is_some() == q.original_sha256.is_some(),
    )?;
    let mut result = core::transition(c, r, &s.scope, verified.as_ref())?;
    let bytes =
        lab_core::canonical_record_bytes(&serde_json::to_value(&s.scope).map_err(storage)?)?;
    let scope_mark = lab_core::handoff::PrivateArchiveIdentity {
        sha256: s.scope.pin()?,
        bytes: bytes.len() as u64,
    };
    let mut roles = vec![scope_mark];
    if let Some(b) = &s.copies {
        roles.push(lab_core::handoff::PrivateArchiveIdentity {
            sha256: sagrada_lab::sha256(b),
            bytes: b.len() as u64,
        });
    }
    result.writes.extend(lab_core::existing_host::private_marks(
        r,
        &roles.iter().collect::<Vec<_>>(),
    )?);
    Ok(result)
}
pub(crate) fn replay(
    e: &Event,
    r: &impl StateReader,
    db: &Connection,
    archives: &lab_artifacts::ArchiveStore,
) -> Result<Transition, LabError> {
    let q = core::request(&e.command)?;
    let scope = parse(&archives.read(&q.scope_sha256).map_err(storage)?)?;
    let source = Source {
        scope,
        original: q
            .original_sha256
            .as_ref()
            .map(|v| archives.read(v).map_err(storage))
            .transpose()?,
        copies: q
            .copy_proof_sha256
            .as_ref()
            .map(|v| archives.read(v).map_err(storage))
            .transpose()?,
    };
    replay_source(&e.command, &source, r, db, &e.generation, e.sequence - 1)
}
impl Store {
    pub fn check_qwen_volume_scope(&self, s: &Scope) -> Result<(), LabError> {
        let info = self.info()?;
        anchor(&self.connection, &info.generation, s)?;
        core::original_liability(&SqlReader(&self.connection))?;
        if let Some(d) = core::registry(&SqlReader(&self.connection))? {
            need(d.scope_sha256 == s.pin()?)?;
        }
        Ok(())
    }
    pub fn qwen_volume_status(&self, s: &Scope) -> Result<Value, LabError> {
        self.check_qwen_volume_scope(s)?;
        let r = SqlReader(&self.connection);
        let info = self.info()?;
        let (_, b) = lab_core::execution::budget(&r, "legacy")?;
        let totals =
            lab_accounting::indexed_budget_totals(&b.authority, &b.totals).map_err(storage)?;
        let reg = core::registry(&r)?;
        let mut ops = Vec::new();
        for op in [Op::Create, Op::Seed, Op::Retire] {
            let row = reg.as_ref().and_then(|d| d.operations.get(&op));
            let held = row
                .map(|x| lab_accounting::execution_contribution(&x.ledger))
                .transpose()
                .map_err(storage)?;
            ops.push(json!({"operation":op,"selection_sha256":op.pin(),"execution_id":op.id("execution"),"attempt_id":op.id("attempt"),
     "stage":row.map_or("not_started",|x|x.stage.as_str()),"original_sha256":row.and_then(|x|x.original_sha256.as_deref()),
     "reservation_nano_usd":held.map_or(0,|x|x.reserved_nano_usd.get() as i64),"cost_settled":false}));
        }
        Ok(
            json!({"schema":"qwen-asset-volume-progress/1","sequence":info.sequence,"head":info.head,"scope_sha256":s.pin()?,
    "manifest_sha256":core::MANIFEST,"volume_id":reg.as_ref().and_then(|r|r.volume_id.as_ref()),"operations":ops,
    "retire_at_unix_seconds":s.retire_at_unix_seconds,"new_consumers_fenced":reg.is_some_and(|r|r.new_consumers_fenced),
    "budget_id":"legacy","released_nano_usd":b.authority.released().get(),"indexed_available_nano_usd":totals.available_nano_usd.get().to_string(),
    "prior_held_nano_usd":core::original_liability(&r)?.0,"prior_spent_nano_usd":core::original_liability(&r)?.1,"scope_maximum_nano_usd":core::STAGE}),
        )
    }
    /// A retained envelope is immutable. Fetching it never reissues a handoff.
    pub fn qwen_volume_command(
        &self,
        s: &Scope,
        operation: Option<Op>,
        verb: &str,
        raw: Option<&[u8]>,
        at: u64,
    ) -> Result<Envelope, LabError> {
        self.check_qwen_volume_scope(s)?;
        let info = self.info()?;
        let r = SqlReader(&self.connection);
        let id = operation.map_or_else(|| core::FUND_ID.into(), |o| o.id(verb));
        if self.receipt(&id)?.is_some() {
            return Ok(crate::sandbox::calibration_collection::committed(
                &self.connection,
                &id,
                &info.generation,
                info.sequence,
            )?
            .0);
        }
        let (be, _) = lab_core::execution::budget(&r, "legacy")?;
        let Some(op) = operation else {
            need(verb == "release" && info.head == s.closed_head)?;
            return core::funding_command(&info.head, be.version);
        };
        let kind = match verb {
            "intent" => core::INTENT,
            "consume" => core::CONSUME,
            "observe" => core::OBSERVE,
            _ => return Err(storage("unknown volume phase")),
        };
        let mut pre = BTreeMap::from([(
            core::KEY.into(),
            r.entity(core::KEY)?.map_or(0, |v| v.version),
        )]);
        if kind == core::INTENT {
            pre.insert("budget:legacy".into(), be.version);
        }
        let pin = raw.map(sagrada_lab::sha256);
        let mut fence = None;
        if kind == core::CONSUME && op == Op::Retire {
            let d = core::registry(&r)?.ok_or_else(|| storage("missing registry"))?;
            let id = d
                .volume_id
                .as_deref()
                .ok_or_else(|| storage("missing volume"))?;
            let observation = retire_copy(
                raw.ok_or_else(|| storage("no verified alternative copy"))?,
                s,
                id,
                info.sequence,
                &info.head,
            )?;
            fence = Some(
                json!({"volume_id":id,"sequence":info.sequence,"head":info.head,"scope_sha256":s.pin()?,"observed_unix_seconds":observation,
     "new_consumers_fenced":true,"active_consumers":0,"uncertain_consumers":0,"writers":0,"copies_verified":true}),
            );
        }
        let q = core::Request {
            operation: op,
            selection_sha256: op.pin().into(),
            scope_sha256: s.pin()?,
            observed_unix_seconds: at,
            original_sha256: if kind == core::OBSERVE {
                pin.clone()
            } else {
                None
            },
            copy_proof_sha256: if fence.is_some() { pin } else { None },
            consumer_fence: fence,
        };
        let cmd = Envelope {
            schema_version: 2,
            command_id: id,
            command_type: kind.into(),
            expected_head: Some(info.head),
            preconditions: pre,
            payload: serde_json::to_value(q).map_err(storage)?,
        };
        core::request(&cmd)?;
        Ok(cmd)
    }
    pub fn qwen_volume_apply(
        &mut self,
        s: &Scope,
        op: Option<Op>,
        verb: &str,
        c: &Envelope,
        raw: Option<&[u8]>,
    ) -> Result<Value, LabError> {
        let at = if op.is_some() {
            core::request(c)?.observed_unix_seconds
        } else {
            0
        };
        need(self.qwen_volume_command(s, op, verb, raw, at)? == *c)?;
        if let Some(rec) = self.receipt(&c.command_id)? {
            return Ok(json!({"receipt":rec,"fresh_ticket":null}));
        }
        let clock = now()?;
        let Some(op) = op else {
            s.open(Op::Create, clock)?;
            funding(&SqlReader(&self.connection), c)?;
            let raw = lab_core::canonical_bytes(&core::funding_document())?;
            need(sagrada_lab::sha256(&raw) == FUNDS)?;
            need(self.artifacts.put(&raw).map_err(storage)?.sha256 == FUNDS)?;
            let receipt = match self.execution_admission(c)? {
                crate::execution::ExecutionAdmission::Retained(receipt) => receipt,
                crate::execution::ExecutionAdmission::Pending(source) => {
                    self.execute_execution(source.verify()?)?
                }
            };
            return Ok(json!({"receipt":receipt,"fresh_ticket":null}));
        };
        need(at <= clock && clock - at <= 300)?;
        if verb != "observe" {
            s.open(op, clock)?;
        }
        let scope_bytes =
            lab_core::canonical_record_bytes(&serde_json::to_value(s).map_err(storage)?)?;
        let source = Source {
            scope: s.clone(),
            original: raw.filter(|_| verb == "observe").map(Vec::from),
            copies: raw
                .filter(|_| verb == "consume" && op == Op::Retire)
                .map(Vec::from),
        };
        let info = self.info()?;
        // Validate the original before charging its private publication allowance.
        replay_source(
            c,
            &source,
            &SqlReader(&self.connection),
            &self.connection,
            &info.generation,
            info.sequence,
        )?;
        for bytes in [
            Some(scope_bytes.as_slice()),
            source.original.as_deref(),
            source.copies.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            need(
                self.private_archives.put(bytes).map_err(storage)?.sha256
                    == sagrada_lab::sha256(bytes),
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
            Some(StorageCommitEvidence::QwenVolume(&source)),
            None,
        )?;
        let t = if fresh && verb == "consume" {
            Some(ticket(op, &SqlReader(&self.connection), s, c, &rec)?)
        } else {
            None
        };
        Ok(json!({"receipt":rec,"fresh_ticket":t}))
    }
}
pub(super) fn commit(
    c: &Envelope,
    source: &Source,
    db: &Connection,
    info: &StoreInfo,
) -> Result<Transition, LabError> {
    let q = core::request(c)?;
    let time = now()?;
    need(q.observed_unix_seconds <= time && time - q.observed_unix_seconds <= 300)?;
    if c.command_type != core::OBSERVE {
        source.scope.open(q.operation, time)?;
    }
    if q.operation == Op::Retire && c.command_type == core::CONSUME {
        let stamp = q
            .consumer_fence
            .as_ref()
            .and_then(|f| f["observed_unix_seconds"].as_u64())
            .ok_or_else(|| storage("missing retirement observation"))?;
        need(stamp <= time && time - stamp < 300)?;
    }
    replay_source(
        c,
        source,
        &SqlReader(db),
        db,
        &info.generation,
        info.sequence,
    )
}

#[cfg(test)]
mod tests;
