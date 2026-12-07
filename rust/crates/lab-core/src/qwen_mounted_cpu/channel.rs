//! A finite, owner-selected CPU program. Model input and the complete provider
//! request are derived from the seeded volume and the two independently owned jobs.
use super::*;
use crate::execution as ex;
use crate::{qwen_volume as volume, to_value};
use lab_accounting as account;
use std::collections::BTreeMap;

pub const SOURCE: &str = "qwen_mounted_job";
pub const TERMINAL: &str = "qwen_mounted_collection";
pub const OWNER: &str =
    "cx-investigation-e37f6f9a78f775dc73f5f0911b46cff5aa72b3a04c488fffe08840963c76c252";
pub const GENERATION: &str = "rust-paused-authority-2881";
pub const SCIENCE_BYTES: &[u8] = include_bytes!("science.json");
pub const MANIFEST_BYTES: &[u8] = include_bytes!("input-manifest.json");
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub schema: String,
    pub generation: String,
    pub investigation_id: String,
    pub decision_sha256: String,
    pub volume_scope_sha256: String,
    pub operator_sha256: String,
    pub policy_id: String,
    pub policy_pointer_version: u64,
    pub activation_sha256: String,
    pub valid_from_unix_seconds: u64,
    pub until_unix_seconds: u64,
}
impl Scope {
    pub fn pin(&self) -> Result<String, LabError> {
        need(
            self.schema == "catechism-qwen-mounted-authority/1"
                && self.generation == GENERATION
                && self.investigation_id == OWNER
                && self.decision_sha256 == DECISION
                && self.valid_from_unix_seconds > 0
                && self.until_unix_seconds > self.valid_from_unix_seconds
                && self.until_unix_seconds - self.valid_from_unix_seconds <= volume::WEEK
                && self.policy_pointer_version > 0,
            "invalid finite CPU authority",
        )?;
        for h in [
            &self.operator_sha256,
            &self.volume_scope_sha256,
            &self.activation_sha256,
        ] {
            validate_digest(h)?;
        }
        validate_id(&self.policy_id)?;
        Ok(pin(&canonical_record_bytes(&json!(self))?))
    }
}
impl Role {
    pub fn path(self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::Calibrate => "calibrate",
        }
    }
    pub fn parse_path(s: &str) -> Result<Self, LabError> {
        match s {
            "verify" => Ok(Self::Verify),
            "calibrate" => Ok(Self::Calibrate),
            _ => Err(conflict("unselected CPU role")),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub schema: String,
    pub role: Role,
    pub pair: Pair,
    pub ticket: Ticket,
    pub authority_sha256: String,
    pub verification: Option<VerificationRef>,
    pub selection: Value,
    pub issued_unix_seconds: Option<u64>,
    pub expires_unix_seconds: Option<u64>,
    pub create_original_sha256: Option<String>,
    pub task_original_sha256: Option<String>,
    pub sandbox_id: Option<String>,
    pub task_id: Option<String>,
}
pub fn pair(r: &impl StateReader, s: &Scope) -> Result<Pair, LabError> {
    s.pin()?;
    let reg = volume::registry(r)?.ok_or_else(|| conflict("volume not registered"))?;
    let e = volume::enrollment(r)?.ok_or_else(|| conflict("volume has no verified seed"))?;
    need(
        reg.scope_sha256 == s.volume_scope_sha256 && e.manifest_sha256 == MANIFEST,
        "different seeded volume program",
    )?;
    Ok(Pair {
        schema: "catechism-qwen-mounted-pair/1".into(),
        decision_sha256: DECISION.into(),
        generation: s.generation.clone(),
        investigation_id: s.investigation_id.clone(),
        volume_id: e.volume_id,
        seed_original_sha256: e.seed_original_sha256,
    })
}
pub fn retained(
    r: &impl StateReader,
    p: &Pair,
    role: Role,
) -> Result<Option<(Entity, Job)>, LabError> {
    let (exec, attempt) = p.ids(role)?;
    let Some(row) = r.entity(&key(SOURCE, &attempt))? else {
        return Ok(None);
    };
    let j: Job = parse_stored(&row.data)?;
    need(
        row.kind == SOURCE
            && j.schema == "catechism-qwen-mounted-job-record/1"
            && j.role == role
            && &j.pair == p
            && j.ticket.execution_id == exec
            && j.ticket.attempt_id == attempt,
        "different retained CPU job",
    )?;
    p.check_ticket(&j.ticket, role)?;
    Ok(Some((row, j)))
}
pub fn prepare(r: &impl StateReader, s: &Scope, role: Role) -> Result<Job, LabError> {
    let p = pair(r, s)?;
    if let Some((_, j)) = retained(r, &p, role)? {
        need(j.authority_sha256 == s.pin()?, "CPU authority changed")?;
        return Ok(j);
    }
    let verification = match role {
        Role::Verify => None,
        Role::Calibrate => {
            let (_, cold, head) = super::read_cold(r, &p)?
                .ok_or_else(|| conflict("mounted calibration requires verified cold report"))?;
            Some(VerificationRef {
                report_sha256: cold.report_sha256,
                collection_head: head,
            })
        }
    };
    let report = verification.as_ref().map(|v| v.report_sha256.as_str());
    let (mem, timeout) = role.limits();
    let selection = selection_for(role, &p.volume_id, report)?;
    let sel = canonical_record_bytes(&selection)?;
    let selector = verify_selection(
        &p,
        role,
        &sel,
        SCIENCE_BYTES,
        role.guest_sha256(),
        verification.as_ref(),
    )?;
    let wire = create_bytes(role, &p.volume_id, report)?;
    let spec = Specification {
        schema: SPEC_SCHEMA.into(),
        role,
        pair: p.clone(),
        original_specification_sha256: SCIENCE_SPEC.into(),
        original_selection_sha256: SCIENCE_REQUEST.into(),
        verification: verification.clone(),
    };
    let instrument = json!({"schema":INSTRUMENT_SCHEMA,"profile":PROFILE,"role":role,"selection_sha256":selector,"create_request_sha256":pin(&wire),
        "create_request_bytes":wire.len(),"cpu_milli":1000,"memory_mib":mem,"timeout_seconds":timeout,"maximum_attempts":1,"automatic_retries":0,
        "image_id":"im-zeAJkAAdoEOMkx3M56Pc0j","app_id":volume::APP,"workspace_id":volume::WORKSPACE,"volume_id":p.volume_id,"mount_path":MOUNT,
        "read_only":true,"allow_background_commits":false,"network":"blocked","identity_token":false,"guest_sha256":role.guest_sha256()});
    let prepared = Prepared::from_artifacts(
        &canonical_record_bytes(&json!(spec))?,
        &canonical_record_bytes(&instrument)?,
        &sel,
    )?;
    let previous = crate::calibration_replacement::retained(r, volume::ATTEMPT)?
        .ok_or_else(|| conflict("original CPU authority unavailable"))?
        .successor;
    let (execution_id, attempt_id) = p.ids(role)?;
    let native = required(r, "resource_capacity:cpu")?;
    let be = required(r, "budget:legacy")?;
    let t = Ticket {
        decision_sha256: DECISION.into(),
        generation: s.generation.clone(),
        investigation_id: OWNER.into(),
        plan_sha256: previous.plan_sha256,
        budget_id: "legacy".into(),
        scope_id: format!("qwen-mounted-{}", p.digest()?),
        execution_id,
        attempt_id,
        worker_id: "qwen-mounted-mac-worker".into(),
        specification_sha256: prepared.specification_sha256,
        instrument_sha256: prepared.instrument_sha256,
        request_sha256: prepared.request_sha256,
        reservation_nano_usd: role.reservation(),
        unprovisioned_nano_usd: role.reservation(),
        prior_native_attempt: previous.prior_native_attempt,
        native_version_before_claim: native.version,
        budget_version_before_submit: be.version,
        imported_cpu_sha256: previous.imported_cpu_sha256,
        policy_id: s.policy_id.clone(),
        policy_pointer_version: s.policy_pointer_version,
    };
    p.check_ticket(&t, role)?;
    t.validate()?;
    Ok(Job {
        schema: "catechism-qwen-mounted-job-record/1".into(),
        role,
        pair: p,
        ticket: t,
        authority_sha256: s.pin()?,
        verification,
        selection,
        issued_unix_seconds: None,
        expires_unix_seconds: None,
        create_original_sha256: None,
        task_original_sha256: None,
        sandbox_id: None,
        task_id: None,
    })
}
pub const SUBMIT: &str = "qwen_mounted.submit";
pub const CLAIM: &str = "qwen_mounted.claim";
pub const CONSUME: &str = "qwen_mounted.consume";
pub const CREATED: &str = "qwen_mounted.created";
pub const TASK: &str = "qwen_mounted.task";
pub const COLLECT: &str = "qwen_mounted.collect";
pub fn kind(verb: &str) -> Result<&'static str, LabError> {
    match verb {
        "submit" => Ok(SUBMIT),
        "claim" => Ok(CLAIM),
        "consume" => Ok(CONSUME),
        "created" => Ok(CREATED),
        "task" => Ok(TASK),
        "collect" => Ok(COLLECT),
        _ => Err(conflict("unknown mounted operation")),
    }
}
pub fn command_id(j: &Job, verb: &str) -> Result<String, LabError> {
    let t = &j.ticket;
    match verb {
        "submit" | "claim" | "consume" => Ok(format!(
            "calibration-{}-{}",
            t.digest()?,
            if verb == "consume" { "start" } else { verb }
        )),
        "created" | "task" => Ok(format!(
            "calibration-{}-{}",
            verb,
            pin(t.attempt_id.as_bytes())
        )),
        "collect" => crate::calibration_collection::collection_id(&t.attempt_id),
        _ => Err(conflict("unknown mounted operation")),
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: String,
    pub scope_sha256: String,
    pub ticket_sha256: String,
    pub role: Role,
    pub verb: String,
    pub observed_unix_seconds: u64,
    pub original_sha256: Option<String>,
}
pub fn request(c: &Envelope) -> Result<Request, LabError> {
    let q: Request = crate::payload(&c.payload)?;
    need(
        q.schema == "catechism-qwen-mounted-command/1"
            && c.command_type == kind(&q.verb)?
            && c.schema_version == 2
            && c.expected_head
                .as_ref()
                .is_some_and(|v| validate_digest(v).is_ok())
            && q.observed_unix_seconds > 0
            && q.original_sha256.is_some()
                == matches!(c.command_type.as_str(), CREATED | TASK | COLLECT),
        "invalid mounted command",
    )?;
    validate_digest(&q.scope_sha256)?;
    validate_digest(&q.ticket_sha256)?;
    if let Some(h) = &q.original_sha256 {
        validate_digest(h)?;
    }
    Ok(q)
}
pub fn keys(r: &impl StateReader, j: &Job) -> Result<BTreeMap<String, u64>, LabError> {
    let t = &j.ticket;
    let (_, old) = ex::execution(r, volume::EXECUTION)?;
    let mut names = vec![
        REGISTRY.into(),
        consumer_key(&j.pair.volume_id),
        cold_key(&j.pair.volume_id),
        key("budget", "legacy"),
        "lab:control".into(),
        key("investigation", OWNER),
        "operating_policy_current:active".into(),
        key("resource_capacity", "cpu"),
        key("imported_capacity", "cpu"),
        key("execution", &t.execution_id),
        key("attempt", &t.attempt_id),
        key("worker", &t.worker_id),
        key(SOURCE, &t.attempt_id),
        key("execution", &old.execution_id),
        key("execution_scope", &old.scope_id),
        key(TERMINAL, &command_id(j, "collect")?),
    ];
    for g in &old.grant_bindings {
        names.push(ex::execution_grant_key(r, &g.grant_id)?);
    }
    let (_, handoff) =
        crate::handoff::current(r)?.ok_or_else(|| conflict("original handoff unavailable"))?;
    names.push(key("authority_activation_current", &handoff.handoff_id));
    names
        .into_iter()
        .map(|k| Ok((k.clone(), r.entity(&k)?.map_or(0, |e| e.version))))
        .collect()
}
fn live(
    r: &impl StateReader,
    s: &Scope,
    j: &Job,
    q: &Request,
    c: &Envelope,
) -> Result<(), LabError> {
    let t = &j.ticket;
    let old = ex::execution(r, volume::EXECUTION)?.1;
    need(
        old.scientific_owner()? == OWNER
            && old.plan_sha256 == t.plan_sha256
            && old.specification_sha256 == SCIENCE_SPEC
            && old.request_sha256 == SCIENCE_REQUEST,
        "different existing investigation/source",
    )?;
    ex::scientific_execution_gate(r, &old)?; // recheck all original grant revisions, reader permissions, accepted plan, lab pause, ownership and available funds
    crate::handoff::check_handoff_budget(r, "legacy")?;
    crate::handoff::check_new_effect(r, ex::ResourceClass::Cpu)?;
    let policy =
        crate::operating_policy::current(r)?.ok_or_else(|| conflict("operating policy missing"))?;
    need(
        policy.policy_id == s.policy_id
            && policy.generation == s.generation
            && policy.activation_sha256 == s.activation_sha256
            && policy.maximum_cpu_jobs == 2
            && q.observed_unix_seconds >= s.valid_from_unix_seconds,
        "current policy or CPU operation window changed",
    )?;
    let st = super::stage(c)?;
    super::prerequisites(
        r,
        c,
        &j.pair,
        t,
        j.role,
        st,
        j.verification.as_ref(),
        q.observed_unix_seconds,
        s.until_unix_seconds,
    )?;
    t.check_capacity(r, st == Stage::ConsumeStart)?;
    let (be, b) = ex::budget(r, "legacy")?;
    need(
        b.approval_sha256 == crate::qwen_volume::digest(&volume::funding_document())?
            && b.authority.ceiling().get() == volume::ENVELOPE
            && b.authority.released().get() == volume::NEW_RELEASE
            && (st != Stage::Submit || be.version == t.budget_version_before_submit),
        "mounted CPU funding changed",
    )?;
    let available = account::indexed_budget_totals(&b.authority, &b.totals)
        .map_err(|_| conflict("invalid committed budget"))?;
    if st == Stage::Submit {
        available
            .check_reservation(
                account::Money::new(t.reservation_nano_usd)
                    .map_err(|_| conflict("invalid reservation"))?,
            )
            .map_err(|_| conflict("insufficient actual funds"))?;
    } else {
        available
            .check_existing_claim()
            .map_err(|_| conflict("unfunded committed work"))?;
    }
    let (prior_held, prior_spent) = volume::original_liability(r)?;
    let volumes = volume::add_contributions(r, account::IndexedBudget::empty())?;
    let mut staged = i128::from(prior_held)
        + i128::from(prior_spent)
        + volumes.reserved_nano_usd.get()
        + volumes.spent_nano_usd.get();
    for role in [Role::Verify, Role::Calibrate] {
        let (e, _) = j.pair.ids(role)?;
        if let Some(row) = r.entity(&key("execution", &e))? {
            let other: ex::ExecutionData = parse_stored(&row.data)?;
            let a = account::execution_contribution(&other.ledger)
                .map_err(|_| conflict("invalid mounted reservation"))?;
            staged += a.reserved_nano_usd.get() + a.spent_nano_usd.get();
        }
    }
    if st == Stage::Submit {
        staged += i128::from(j.role.reservation());
    }
    need(
        staged + 100_000_000 <= i128::from(volume::STAGE),
        "stage budget cannot cover CPU work and retirement",
    )
}
/// Native interpretation is manufactured only by the private Store producer.
pub enum Original<'a> {
    Created {
        sandbox: &'a str,
    },
    Task {
        sandbox: &'a str,
        task: &'a str,
    },
    Terminal {
        sandbox: &'a str,
        task: &'a str,
        exit: Option<i32>,
        timeout: Option<crate::calibration_collection::ProviderTimeout>,
        result: Option<&'a [u8]>,
    },
}
fn acc<T>(v: Result<T, account::AccountingError>) -> Result<T, LabError> {
    v.map_err(|e| conflict(&e.to_string()))
}
fn checked_job(
    r: &impl StateReader,
    j: &Job,
) -> Result<(Entity, ex::ExecutionData, Entity, ex::AttemptData), LabError> {
    let t = &j.ticket;
    let (ee, e) = ex::execution(r, &t.execution_id)?;
    let (ae, a) = ex::attempt(r, &t.attempt_id)?;
    need(
        e.scientific_owner()? == t.investigation_id
            && e.plan_sha256 == t.plan_sha256
            && e.scope_id == t.scope_id
            && e.scope_sha256 == j.authority_sha256
            && e.budget_id == "legacy"
            && e.resource_class == ex::ResourceClass::Cpu
            && e.request_sha256 == t.request_sha256
            && e.specification_sha256 == t.specification_sha256
            && e.instrument_sha256 == t.instrument_sha256
            && e.reservation_nano_usd.get() == j.role.reservation()
            && e.first_attempt_id == t.attempt_id
            && e.current_attempt_id == t.attempt_id
            && e.ledger.attempts().len() == 1
            && !e.hard_conflict
            && e.first_collection_id.is_none()
            && a.execution_id == e.execution_id
            && a.collection_id.is_none(),
        "mounted execution identity or state changed",
    )?;
    Ok((ee, e, ae, a))
}
pub fn transition(
    r: &impl StateReader,
    s: &Scope,
    c: &Envelope,
    original: Option<Original<'_>>,
) -> Result<Transition, LabError> {
    let q = request(c)?;
    let mut j = prepare(r, s, q.role)?;
    let t = j.ticket.clone();
    let selection = t.request_sha256.clone();
    need(
        q.scope_sha256 == s.pin()?
            && q.ticket_sha256 == t.digest()?
            && c.command_id == command_id(&j, &q.verb)?
            && keys(r, &j)? == c.preconditions,
        "mounted caller, ownership or version mismatch",
    )?;
    let monetary = matches!(c.command_type.as_str(), SUBMIT | CLAIM | CONSUME);
    need(
        original.is_none() == monetary,
        "missing or unexpected native evidence",
    )?;
    if monetary {
        live(r, s, &j, &q, c)?;
    }
    let meta = key(SOURCE, &t.attempt_id);
    let prior = r.entity(&meta)?;
    let mut d = Transition {
        writes: Vec::new(),
        outcome: json!({"attempt_id":t.attempt_id,"execution_id":t.execution_id,"role":j.role,"dispatch_authorized":false}),
    };
    let k = &c.command_type[..];
    if k == SUBMIT {
        let (_, old) = ex::execution(r, volume::EXECUTION)?;
        let (be, mut b) = ex::budget(r, "legacy")?;
        let hold = acc(account::Money::new(t.reservation_nano_usd))?;
        crate::absent(r, &key("execution", &t.execution_id))?;
        crate::absent(r, &key("attempt", &t.attempt_id))?;
        need(prior.is_none(), "job already submitted")?;
        let ledger = acc(account::new_first_execution(
            t.execution_id.clone(),
            t.attempt_id.clone(),
            hold,
        ))?;
        b.totals = acc(account::replace_contribution(
            &b.totals,
            None,
            Some(&acc(account::execution_contribution(&ledger))?),
        ))?;
        let e = ex::ExecutionData {
            execution_id: t.execution_id.clone(),
            investigation_id: Some(t.investigation_id.clone()),
            scope_id: t.scope_id.clone(),
            scope_sha256: s.pin()?,
            plan_sha256: t.plan_sha256.clone(),
            budget_id: "legacy".into(),
            specification_sha256: t.specification_sha256.clone(),
            instrument_sha256: t.instrument_sha256.clone(),
            request_sha256: selection.clone(),
            resource_class: ex::ResourceClass::Cpu,
            reservation_nano_usd: hold,
            first_attempt_id: t.attempt_id.clone(),
            current_attempt_id: t.attempt_id.clone(),
            first_collection_id: None,
            hard_conflict: false,
            replication_of: None,
            grant_bindings: old.grant_bindings,
            ledger,
            source_model: old.source_model,
            provisioning: None,
            admin_registry: None,
        };
        let a = ex::AttemptData {
            attempt_id: t.attempt_id.clone(),
            execution_id: e.execution_id.clone(),
            status: ex::AttemptStatus::Queued,
            worker_id: None,
            consumption_command_id: None,
            collection_id: None,
            recovery_reason: None,
        };
        d.writes.extend([
            changed(be, to_value(b)?)?,
            created("execution", &e.execution_id, to_value(&e)?),
            created("attempt", &a.attempt_id, to_value(&a)?),
        ]);
        record_submission(&t, j.role, &j.pair, r, &mut d)?;
        d.outcome["status"] = json!("queued");
        d.outcome["reservation_nano_usd"] = json!(t.reservation_nano_usd);
    } else {
        let (ee, mut e, ae, mut a) = checked_job(r, &j)?;
        let (ce, mut cap) = ex::capacity(r, ex::ResourceClass::Cpu)?;
        let ce = ce.ok_or_else(|| conflict("missing existing CPU capacity"))?;
        let wk = key("worker", &t.worker_id);
        let we = r.entity(&wk)?;
        let mut w = we
            .as_ref()
            .map(|v| parse_stored::<ex::WorkerData>(&v.data))
            .transpose()?
            .unwrap_or(ex::WorkerData {
                worker_id: t.worker_id.clone(),
                active_attempt_id: None,
            });
        need(w.worker_id == t.worker_id, "wrong worker")?;
        let before = acc(account::execution_contribution(&e.ledger))?;
        match k {
            CLAIM => {
                need(
                    a.status == ex::AttemptStatus::Queued
                        && w.active_attempt_id.is_none()
                        && !cap.active_attempt_ids.contains(&a.attempt_id),
                    "worker already occupied",
                )?;
                e.ledger = acc(account::project_current_claim(&e.ledger, &a.attempt_id))?;
                w.active_attempt_id = Some(a.attempt_id.clone());
                cap.active_attempt_ids.push(a.attempt_id.clone());
                cap.active_attempt_ids.sort();
                d.writes.push(match we {
                    Some(v) => changed(v, to_value(&w)?)?,
                    None => created("worker", &w.worker_id, to_value(&w)?),
                });
                d.writes.push(changed(ce, to_value(cap)?)?);
                a.status = ex::AttemptStatus::Dispatching;
                a.worker_id = Some(t.worker_id.clone());
                d.outcome["status"] = json!("dispatching");
            }
            CONSUME => {
                need(
                    a.status == ex::AttemptStatus::Dispatching
                        && a.worker_id.as_ref() == Some(&t.worker_id)
                        && w.active_attempt_id.as_ref() == Some(&a.attempt_id)
                        && cap.active_attempt_ids.contains(&a.attempt_id)
                        && j.issued_unix_seconds.is_none(),
                    "consume requires sole current claim",
                )?;
                e.ledger = acc(account::project_current_start_consumed(
                    &e.ledger,
                    &a.attempt_id,
                ))?;
                a.status = ex::AttemptStatus::StartConsumed;
                a.consumption_command_id = Some(c.command_id.clone());
                j.issued_unix_seconds = Some(q.observed_unix_seconds);
                j.expires_unix_seconds = Some(
                    q.observed_unix_seconds
                        .checked_add(300)
                        .ok_or_else(|| conflict("permit time overflow"))?
                        .min(s.until_unix_seconds - u64::from(j.role.limits().1)),
                );
                need(
                    j.expires_unix_seconds > j.issued_unix_seconds,
                    "no transfer window remains",
                )?;
                d.outcome["status"] = json!("start_consumed");
                d.outcome["external_outcome"] = json!("unresolved");
            }
            _ => {
                need(
                    a.status == ex::AttemptStatus::StartConsumed
                        && a.worker_id.as_ref() == Some(&t.worker_id)
                        && w.active_attempt_id.as_ref() == Some(&t.attempt_id)
                        && cap.active_attempt_ids.contains(&t.attempt_id)
                        && a.consumption_command_id == Some(command_id(&j, "consume")?),
                    "collection has no current consumed owner",
                )?;
                match (k, original) {
                    (CREATED, Some(Original::Created { sandbox })) if j.sandbox_id.is_none() => {
                        crate::validate_id(sandbox)?;
                        need(sandbox.starts_with("sb-"), "invalid native sandbox")?;
                        j.sandbox_id = Some(sandbox.into());
                        j.create_original_sha256 = q.original_sha256.clone();
                        d.outcome["sandbox_id"] = json!(sandbox);
                    }
                    (TASK, Some(Original::Task { sandbox, task }))
                        if j.sandbox_id.as_deref() == Some(sandbox) && j.task_id.is_none() =>
                    {
                        crate::validate_id(task)?;
                        need(task.starts_with("ta-"), "invalid native task")?;
                        j.task_id = Some(task.into());
                        j.task_original_sha256 = q.original_sha256.clone();
                        d.outcome["task_id"] = json!(task);
                        d.outcome["sandbox_id"] = json!(sandbox);
                    }
                    (
                        COLLECT,
                        Some(Original::Terminal {
                            sandbox,
                            task,
                            exit,
                            timeout,
                            result,
                        }),
                    ) if j.sandbox_id.as_deref() == Some(sandbox)
                        && j.task_id.as_deref() == Some(task) =>
                    {
                        need(
                            exit.is_some() != timeout.is_some()
                                && result.is_some() == (exit == Some(0)),
                            "ambiguous terminal evidence",
                        )?;
                        let id = c.command_id.clone();
                        let success = exit == Some(0);
                        e.ledger = acc(account::project_remote_collection(
                            &e.ledger,
                            &a.attempt_id,
                            if success {
                                account::Status::Completed
                            } else {
                                account::Status::Failed
                            },
                            false,
                        ))?;
                        a.status = if success {
                            ex::AttemptStatus::Completed
                        } else {
                            ex::AttemptStatus::Failed
                        };
                        e.first_collection_id = Some(id.clone());
                        a.collection_id = Some(id.clone());
                        w.active_attempt_id = None;
                        cap.active_attempt_ids.retain(|v| v != &t.attempt_id);
                        d.writes.extend([
                            changed(ce, to_value(cap)?)?,
                            changed(
                                we.ok_or_else(|| conflict("missing occupied worker"))?,
                                to_value(&w)?,
                            )?,
                        ]);
                        let outputs = result.map_or_else(
                            || json!({}),
                            |v| json!({"result":{"sha256":pin(v),"size_bytes":v.len()}}),
                        );
                        let row = json!({"schema":"catechism-qwen-mounted-collection/1","role":j.role,"investigation_id":OWNER,"attempt_id":t.attempt_id,"execution_id":t.execution_id,
                            "ticket_sha256":t.digest()?,"collection_id":id,"worker_id":t.worker_id,"consumption_command_id":a.consumption_command_id,"cost_profile":crate::calibration_collection::COST,
                            "original_sha256":q.original_sha256,"exit_code":exit,"provider_terminal":timeout,"outputs":outputs,"scientific_claim":false});
                        d.writes.push(created(TERMINAL, &id, row));
                        d.outcome = json!({"attempt_id":t.attempt_id,"execution_id":t.execution_id,"collection_id":id,"exit_code":exit,"provider_terminal":timeout,
                            "result_sha256":result.map(pin),"capacity_released":true,"holds_released":false,"settled":false,"scientific_claim":false,"dispatch_authorized":false});
                        record_terminal(
                            j.role,
                            &j.pair,
                            &t,
                            &selection,
                            r,
                            &mut d,
                            if j.role == Role::Verify {
                                result.map(|v| (MANIFEST_BYTES, v))
                            } else {
                                None
                            },
                        )?;
                    }
                    _ => {
                        return Err(conflict(
                            "native phase is out of order or belongs to another task",
                        ))
                    }
                }
            }
        }
        if matches!(k, CLAIM | CONSUME | COLLECT) {
            need(
                acc(account::execution_contribution(&e.ledger))? == before,
                "cost changes require independently verified billing",
            )?;
            d.writes
                .extend([changed(ee, to_value(&e)?)?, changed(ae, to_value(&a)?)?]);
        }
    }
    if matches!(k, SUBMIT | CONSUME | CREATED | TASK) {
        d.writes.push(match prior {
            None => created(SOURCE, &t.attempt_id, to_value(&j)?),
            Some(row) => changed(row, to_value(&j)?)?,
        });
    }
    Ok(d)
}
pub fn collected(
    r: &impl StateReader,
    id: &str,
    e: &ex::ExecutionData,
) -> Result<Option<(ex::AttemptStatus, String, String)>, LabError> {
    let Some(row) = r.entity(&key(TERMINAL, id))? else {
        return Ok(None);
    };
    let v = &row.data;
    let a = &e.first_attempt_id;
    let jrow = required(r, &key(SOURCE, a))?;
    let j: Job = parse_stored(&jrow.data)?;
    need(
        row.version == 1
            && row.kind == TERMINAL
            && v["schema"] == "catechism-qwen-mounted-collection/1"
            && v["collection_id"] == id
            && v["attempt_id"] == *a
            && v["execution_id"] == e.execution_id
            && v["investigation_id"] == e.scientific_owner()?
            && v["ticket_sha256"] == j.ticket.digest()?
            && v["worker_id"] == j.ticket.worker_id
            && v["cost_profile"] == crate::calibration_collection::COST
            && j.ticket.execution_id == e.execution_id
            && command_id(&j, "collect")? == id
            && v["consumption_command_id"] == command_id(&j, "consume")?
            && e.ledger.attempts().len() == 1
            && e.ledger.attempts()[0].id() == a
            && e.current_attempt_id == *a
            && e.specification_sha256 == j.ticket.specification_sha256
            && v["scientific_claim"] == false,
        "corrupt mounted collection",
    )?;
    let status = if v["exit_code"].as_i64() == Some(0) {
        need(
            v["outputs"]["result"]["sha256"]
                .as_str()
                .is_some_and(|h| validate_digest(h).is_ok()),
            "missing mounted result",
        )?;
        ex::AttemptStatus::Completed
    } else {
        need(
            v["outputs"] == json!({}),
            "failed mounted operation has numerical results",
        )?;
        ex::AttemptStatus::Failed
    };
    Ok(Some((
        status,
        j.ticket.worker_id.clone(),
        command_id(&j, "consume")?,
    )))
}

/// Owner read authorization is independent of pause and all later job grants.
pub fn operator_read(r: &impl StateReader, original: &ex::ExecutionData) -> Result<(), LabError> {
    need(original.scientific_owner()? == OWNER, "wrong read owner")?;
    let (_, scope) = ex::scope(r, &original.scope_id)?;
    let entry = scope
        .document
        .entries
        .iter()
        .find(|v| v.specification_sha256 == original.specification_sha256)
        .ok_or_else(|| conflict("scope lacks original inputs"))?;
    ex::current_scoped_grants(
        r,
        Some((&scope.scope_id, &scope.scope_sha256)),
        OWNER,
        entry,
        &original.grant_bindings,
    )
}
pub fn is_command(t: &str) -> bool {
    matches!(t, SUBMIT | CLAIM | CONSUME | CREATED | TASK | COLLECT)
}
