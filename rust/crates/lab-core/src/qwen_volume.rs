//! A privately supervised, single-writer volume for the pinned public Qwen model.
use crate::*;
use lab_accounting::{self as account, ExecutionLedger, IndexedBudget, Money};

pub const KIND: &str = "qwen_asset_volume";
pub const KEY: &str = "qwen_asset_volume:main";
pub const CONSUMER: &str = "qwen_volume_consumer";
pub const INTENT: &str = "qwen_volume.intent";
pub const CONSUME: &str = "qwen_volume.consume";
pub const OBSERVE: &str = "qwen_volume.observe";
pub const FUND_ID: &str = "qwen-volume-release-733-v1";
pub const ATTEMPT: &str =
    "attempt_e39da543e24c05602cbfb683f9780e36ab2264392ea070700b425115e235563b";
pub const EXECUTION: &str = "exec_123135d0cd35469149eea7b8c20adc1951d819ff";
pub const MANIFEST: &str = "fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0";
pub const SIZE: u64 = 15_238_339_496;
pub const WORKSPACE: &str = crate::operator_identity::FIXTURE_WORKSPACE;
pub const PROFILE: &str = crate::operator_identity::FIXTURE_PROFILE;
pub const APP: &str = crate::operator_identity::FIXTURE_APP;
pub const CLIENT: &str = "c5f2fc2b726840e39e94ebc74073d7e42c2e0a0014e510d4a2480825735bf798";
pub const WEEK: u64 = 604800;
pub const OLD_HOLD: i64 = 2_290_000_000;
pub const RELEASED: i64 = 725_000_000_000;
pub const NEW_RELEASE: i64 = 733_000_000_000;
pub const ENVELOPE: i64 = 2_000_000_000_000;
pub const STAGE: i64 = 10_000_000_000;

pub fn require(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict("Qwen volume scope, custody or obligation differs"))
    }
}
fn acc<T>(v: Result<T, account::AccountingError>) -> Result<T, LabError> {
    v.map_err(|e| conflict(&e.to_string()))
}
pub fn digest(v: &Value) -> Result<String, LabError> {
    Ok(format!("{:x}", Sha256::digest(canonical_record_bytes(v)?)))
}
pub fn original_id(volume: &str) -> bool {
    volume
        .strip_prefix("vo-")
        .is_some_and(|x| x.len() == 22 && x.bytes().all(|v| v.is_ascii_alphanumeric()))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub enum Operation {
    #[serde(rename = "volume.create")]
    Create,
    #[serde(rename = "volume.seed")]
    Seed,
    #[serde(rename = "volume.retire")]
    Retire,
}
impl Operation {
    pub fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Seed => "seed",
            Self::Retire => "retire",
        }
    }
    pub fn from_path(s: &str) -> Result<Self, LabError> {
        match s {
            "create" => Ok(Self::Create),
            "seed" => Ok(Self::Seed),
            "retire" => Ok(Self::Retire),
            _ => Err(invalid("unknown volume operation")),
        }
    }
    pub fn pin(self) -> &'static str {
        match self {
            Self::Create => "8e398cda0954f50e790d2cfdf7cee0f55b670b821e09aa791ef54a5e990efd2c",
            Self::Seed => "c7a5fd0c70be1800c8032b045311df6e20ccc8c9d3759fbc1e9790a0f6cacd8b",
            Self::Retire => "9b3f3478569312c7281c293454f2e2f048da5ea6f4e7dfcc2eafab569bd503bd",
        }
    }
    pub fn historical_pin(self) -> &'static str {
        match self {
            Self::Create => "34e6e53810ae8dec7a63e1b626e6539b03efe02f5ed42d9ca1e8f8f0a003b505",
            Self::Seed => "a70f5910a45e1c4b0626728e229edb2d47635b6db4e20dc3ba56b223f6be9266",
            Self::Retire => "79383da2dd22bb91138ad2489cb928265d64ccdfd2af332af66a62f5199a5d1a",
        }
    }
    pub fn matches_pin(self, candidate: &str) -> bool {
        candidate == self.pin() || candidate == self.historical_pin()
    }
    pub fn ceiling(self) -> i64 {
        if self == Self::Retire {
            100_000_000
        } else {
            1_000_000_000
        }
    }
    pub fn id(self, verb: &str) -> String {
        format!("qwen-volume-{}-{}-v1", self.name(), verb)
    }
    pub fn selection(self) -> Result<Value, LabError> {
        let mut v = decode_record_json(include_bytes!("qwen_volume/create.json"))?;
        v["operation"] = to_value(self)?;
        v["maximum_nano_usd"] = json!(self.ceiling());
        require(digest(&v)? == self.pin())?;
        Ok(v)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub schema: String,
    pub closed_head: String,
    pub decision_sha256: String,
    pub valid_from_unix_seconds: u64,
    pub create_until_unix_seconds: u64,
    pub seed_until_unix_seconds: u64,
    pub retire_at_unix_seconds: u64,
    pub retire_until_unix_seconds: u64,
}
impl Scope {
    pub fn validate(&self) -> Result<(), LabError> {
        validate_digest(&self.closed_head)?;
        validate_digest(&self.decision_sha256)?;
        let f = self.valid_from_unix_seconds;
        let c = self.create_until_unix_seconds;
        let s = self.seed_until_unix_seconds;
        let t = self.retire_at_unix_seconds;
        require(
            self.schema == "qwen-asset-volume-scope/1"
                && f > 0
                && f < c
                && c <= s
                && s <= t
                && t - f <= WEEK
                && t < self.retire_until_unix_seconds
                && self.retire_until_unix_seconds - t <= 86400,
        )
    }
    pub fn pin(&self) -> Result<String, LabError> {
        self.validate()?;
        digest(&to_value(self)?)
    }
    pub fn until(&self, op: Operation) -> u64 {
        match op {
            Operation::Create => self.create_until_unix_seconds,
            Operation::Seed => self.seed_until_unix_seconds,
            Operation::Retire => self.retire_until_unix_seconds,
        }
    }
    pub fn open(&self, op: Operation, now: u64) -> Result<(), LabError> {
        require(
            now >= if op == Operation::Retire {
                self.retire_at_unix_seconds
            } else {
                self.valid_from_unix_seconds
            } && now < self.until(op),
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationState {
    pub ledger: ExecutionLedger,
    pub stage: String,
    pub consumer_fence: Option<Value>,
    pub original_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub schema: String,
    pub scope_sha256: String,
    pub volume_id: Option<String>,
    pub retire_at_unix_seconds: u64,
    pub new_consumers_fenced: bool,
    pub operations: BTreeMap<Operation, OperationState>,
}
pub fn registry(r: &impl StateReader) -> Result<Option<Registry>, LabError> {
    let Some(e) = r.entity(KEY)? else {
        return Ok(None);
    };
    require(e.kind == KIND && e.key == KEY)?;
    let d: Registry = payload(&e.data)?;
    require(d.schema == "qwen-asset-registry/1")?;
    Ok(Some(d))
}
pub struct Enrollment {
    pub volume_id: String,
    pub manifest_sha256: String,
    pub create_attempt_id: String,
    pub seed_attempt_id: String,
    pub seed_original_sha256: String,
    pub retire_at_unix_seconds: u64,
    pub new_consumers_fenced: bool,
}
pub fn enrollment(r: &impl StateReader) -> Result<Option<Enrollment>, LabError> {
    let Some(d) = registry(r)? else {
        return Ok(None);
    };
    let (Some(id), Some(c), Some(s)) = (
        d.volume_id,
        d.operations.get(&Operation::Create),
        d.operations.get(&Operation::Seed),
    ) else {
        return Ok(None);
    };
    if s.stage != "observed" {
        return Ok(None);
    }
    let hash = s
        .original_sha256
        .as_deref()
        .ok_or_else(|| corrupt("missing seed evidence"))?;
    require(
        c.stage == "observed"
            && original_id(&id)
            && s.ledger.attempts().len() == 1
            && c.ledger.attempts().len() == 1,
    )?;
    validate_digest(hash)?;
    Ok(Some(Enrollment {
        volume_id: id,
        manifest_sha256: MANIFEST.into(),
        create_attempt_id: c.ledger.attempts()[0].id().into(),
        seed_attempt_id: s.ledger.attempts()[0].id().into(),
        seed_original_sha256: hash.into(),
        retire_at_unix_seconds: d.retire_at_unix_seconds,
        new_consumers_fenced: d.new_consumers_fenced,
    }))
}
pub fn add_contributions(
    r: &impl StateReader,
    mut total: IndexedBudget,
) -> Result<IndexedBudget, LabError> {
    if let Some(d) = registry(r)? {
        for op in d.operations.values() {
            total = acc(account::replace_contribution(
                &total,
                None,
                Some(&acc(account::execution_contribution(&op.ledger))?),
            ))?;
        }
    }
    Ok(total)
}
pub fn funding_document() -> Value {
    json!({"schema_version":1,"budget_id":"legacy","ceiling_nano_usd":ENVELOPE,"released_nano_usd":NEW_RELEASE})
}
pub fn is_funding(c: &Envelope) -> bool {
    c.command_type == "authority.release" && c.command_id == FUND_ID
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, INTENT | CONSUME | OBSERVE)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation: Operation,
    pub selection_sha256: String,
    pub scope_sha256: String,
    pub observed_unix_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_fence: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_proof_sha256: Option<String>,
}
pub fn request(c: &Envelope) -> Result<Request, LabError> {
    let p: Request = payload(&c.payload)?;
    let verb = match c.command_type.as_str() {
        INTENT => "intent",
        CONSUME => "consume",
        OBSERVE => "observe",
        _ => return Err(invalid("unknown Qwen volume command")),
    };
    validate_digest(&p.scope_sha256)?;
    validate_digest(c.expected_head.as_deref().unwrap_or_default())?;
    require(
        c.command_id == p.operation.id(verb)
            && p.operation.matches_pin(&p.selection_sha256)
            && p.observed_unix_seconds > 0
            && p.original_sha256.is_some() == (c.command_type == OBSERVE)
            && p.consumer_fence.is_some()
                == (c.command_type == CONSUME && p.operation == Operation::Retire),
    )?;
    require(p.consumer_fence.is_some() == p.copy_proof_sha256.is_some())?;
    for s in [&p.original_sha256, &p.copy_proof_sha256]
        .into_iter()
        .flatten()
    {
        validate_digest(s)?;
    }
    Ok(p)
}
pub fn funding_command(head: &str, version: u64) -> Result<Envelope, LabError> {
    Ok(Envelope {
        schema_version: 2,
        command_type: "authority.release".into(),
        command_id: FUND_ID.into(),
        expected_head: Some(head.into()),
        preconditions: BTreeMap::from([("budget:legacy".into(), version)]),
        payload: json!({"budget_id":"legacy","approval_sha256":digest(&funding_document())?}),
    })
}
pub fn original_liability(r: &impl StateReader) -> Result<(i64, i64), LabError> {
    let c = calibration_collection::collection_id(ATTEMPT)?;
    let d: calibration_collection::Collection =
        payload(&required(r, &key(calibration_collection::KIND, &c))?.data)?;
    require(
        d.attempt_id == ATTEMPT
            && d.execution_id == EXECUTION
            && d.schema == calibration_collection::OPERATIONAL_SCHEMA
            && d.provider_terminal == Some(calibration_collection::ProviderTimeout::SandboxTimeout)
            && d.exit_code.is_none()
            && d.outputs.is_empty(),
    )?;
    let (_, ex) = execution::execution(r, EXECUTION)?;
    let a = ex
        .ledger
        .attempts()
        .iter()
        .find(|a| a.id() == ATTEMPT)
        .ok_or_else(|| conflict("source hold absent"))?;
    require(
        ex.budget_id == "legacy"
            && a.reservation().get() == OLD_HOLD
            && a.status() == account::Status::Failed,
    )?;
    let known = a.known_cost().map_or(0, |v| v.get());
    if a.settled() {
        require(a.known_cost().is_some())?;
        Ok((0, known))
    } else {
        Ok((OLD_HOLD.max(known), 0))
    }
}
pub fn consumer_idle(r: &impl StateReader, volume: &str) -> Result<(), LabError> {
    if let Some(e) = r.entity(&key(CONSUMER, volume))? {
        require(
            e.kind == CONSUMER
                && e.data.as_object().is_some_and(|o| o.len() == 8)
                && matches!(e.data["role"].as_str(), Some("verify" | "calibrate"))
                && validate_digest(e.data["pair_sha256"].as_str().unwrap_or_default()).is_ok()
                && validate_id(e.data["execution_id"].as_str().unwrap_or_default()).is_ok()
                && validate_id(e.data["collection_id"].as_str().unwrap_or_default()).is_ok()
                && e.data["schema"] == "qwen-volume-consumer/1"
                && e.data["volume_id"] == volume
                && e.data.get("active_attempt_id") == Some(&Value::Null)
                && e.data["reservation_pending"] == false,
        )?;
    }
    Ok(())
}
pub struct Observation {
    pub original_sha256: String,
    pub original_bytes: u64,
    pub volume_id: String,
}
pub fn transition(
    c: &Envelope,
    r: &impl StateReader,
    scope: &Scope,
    observed: Option<&Observation>,
) -> Result<Transition, LabError> {
    let q = request(c)?;
    let op = q.operation;
    require(q.scope_sha256 == scope.pin()?)?;
    for (key, expected) in &c.preconditions {
        require(r.entity(key)?.as_ref().map_or(0, |e| e.version) == *expected)?;
    }
    let (old_held, old_spent) = original_liability(r)?;
    let current = r.entity(KEY)?;
    let mut d = registry(r)?.unwrap_or_else(|| Registry {
        schema: "qwen-asset-registry/1".into(),
        scope_sha256: q.scope_sha256.clone(),
        volume_id: None,
        retire_at_unix_seconds: scope.retire_at_unix_seconds,
        new_consumers_fenced: false,
        operations: BTreeMap::new(),
    });
    require(
        d.scope_sha256 == q.scope_sha256
            && c.preconditions.get(KEY) == Some(&current.as_ref().map_or(0, |e| e.version)),
    )?;
    let mut writes = Vec::new();
    let selected_pin = q.selection_sha256.clone();
    match c.command_type.as_str() {
        INTENT => {
            scope.open(op, q.observed_unix_seconds)?;
            require(observed.is_none() && !d.operations.contains_key(&op))?;
            match op {
                Operation::Create => require(d.volume_id.is_none() && d.operations.is_empty())?,
                Operation::Seed => require(
                    d.volume_id.is_some()
                        && d.operations
                            .get(&Operation::Create)
                            .is_some_and(|v| v.stage == "observed")
                        && !d.new_consumers_fenced,
                )?,
                Operation::Retire => {
                    let v = d
                        .volume_id
                        .as_deref()
                        .ok_or_else(|| conflict("no enrolled volume"))?;
                    // A missing or unresolved publication is still a writer.
                    require(
                        d.operations
                            .get(&Operation::Seed)
                            .is_none_or(|x| x.stage == "observed"),
                    )?;
                    consumer_idle(r, v)?;
                    d.new_consumers_fenced = true;
                }
            }
            let (be, mut b) = execution::budget(r, "legacy")?;
            require(
                c.preconditions.get("budget:legacy") == Some(&be.version)
                    && b.authority.ceiling().get() == ENVELOPE,
            )?;
            let amount = acc(Money::new(op.ceiling()))?;
            acc(
                acc(account::indexed_budget_totals(&b.authority, &b.totals))?
                    .check_reservation(amount),
            )?;
            let prior = add_contributions(r, IndexedBudget::empty())?;
            require(
                i128::from(old_held)
                    + i128::from(old_spent)
                    + prior.reserved_nano_usd.get()
                    + prior.spent_nano_usd.get()
                    + i128::from(op.ceiling())
                    <= i128::from(STAGE),
            )?;
            let ledger = acc(account::new_first_execution(
                op.id("execution"),
                op.id("attempt"),
                amount,
            ))?;
            b.totals = acc(account::replace_contribution(
                &b.totals,
                None,
                Some(&acc(account::execution_contribution(&ledger))?),
            ))?;
            writes.push(changed(be, to_value(b)?)?);
            d.operations.insert(
                op,
                OperationState {
                    ledger,
                    stage: "intent".into(),
                    consumer_fence: None,
                    original_sha256: None,
                },
            );
        }
        CONSUME => {
            scope.open(op, q.observed_unix_seconds)?;
            require(observed.is_none())?;
            if op == Operation::Retire {
                check_fence(r, &d, &q, c)?;
            }
            let row = d
                .operations
                .get_mut(&op)
                .ok_or_else(|| conflict("missing durable volume intent"))?;
            require(row.stage == "intent")?;
            row.ledger = acc(account::project_first_start_consumed(&acc(
                account::project_first_claim(&row.ledger),
            )?))?;
            row.stage = "consumed".into();
            row.consumer_fence = q.consumer_fence;
        }
        OBSERVE => {
            let obs = observed.ok_or_else(|| conflict("missing original volume evidence"))?;
            require(
                original_id(&obs.volume_id)
                    && q.original_sha256.as_deref() == Some(&obs.original_sha256),
            )?;
            if op == Operation::Create {
                require(d.volume_id.is_none())?;
                d.volume_id = Some(obs.volume_id.clone());
            } else {
                require(d.volume_id.as_deref() == Some(&obs.volume_id))?;
            }
            let row = d
                .operations
                .get_mut(&op)
                .ok_or_else(|| conflict("missing consumed volume operation"))?;
            require(row.stage == "consumed")?;
            let held = acc(account::execution_contribution(&row.ledger))?;
            row.ledger = acc(account::project_remote_collection(
                &row.ledger,
                &op.id("attempt"),
                account::Status::Completed,
                false,
            ))?;
            require(held == acc(account::execution_contribution(&row.ledger))?)?;
            row.stage = "observed".into();
            row.original_sha256 = Some(obs.original_sha256.clone());
            writes.extend(existing_host::private_marks(
                r,
                &[&handoff::PrivateArchiveIdentity {
                    sha256: obs.original_sha256.clone(),
                    bytes: obs.original_bytes,
                }],
            )?);
        }
        _ => unreachable!(),
    }
    let stage = &d.operations[&op].stage;
    let outcome = json!({"operation":op,"stage":stage,"selection_sha256":selected_pin,"execution_id":op.id("execution"),"attempt_id":op.id("attempt"),
 "reservation_nano_usd":op.ceiling(),"source_manifest_sha256":MANIFEST,"volume_id":d.volume_id,"cost_settled":false,"scientific_result":false});
    writes.push(match current {
        Some(row) => changed(row, to_value(d)?)?,
        None => created(KIND, "main", to_value(d)?),
    });
    Ok(Transition { writes, outcome })
}

fn check_fence(
    r: &impl StateReader,
    d: &Registry,
    q: &Request,
    c: &Envelope,
) -> Result<(), LabError> {
    let v = d
        .volume_id
        .as_deref()
        .ok_or_else(|| conflict("missing retirement source"))?;
    consumer_idle(r, v)?;
    let f = q
        .consumer_fence
        .as_ref()
        .ok_or_else(|| invalid("missing retirement evidence"))?;
    let time = f["observed_unix_seconds"]
        .as_u64()
        .ok_or_else(|| invalid("invalid fence time"))?;
    let seq = f["sequence"]
        .as_u64()
        .ok_or_else(|| invalid("invalid fence cut"))?;
    require(
        d.new_consumers_fenced
            && seq >= 1586
            && time >= d.retire_at_unix_seconds
            && time <= q.observed_unix_seconds
            && q.observed_unix_seconds - time < 300
            && f == &json!({"scope_sha256":d.scope_sha256,"volume_id":v,"sequence":seq,"head":c.expected_head,
   "observed_unix_seconds":time,"new_consumers_fenced":true,"copies_verified":true,"writers":0,"active_consumers":0,"uncertain_consumers":0}),
    )
}

#[cfg(test)]
mod tests;
