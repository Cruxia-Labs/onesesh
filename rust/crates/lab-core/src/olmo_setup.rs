//! Supervised, one-campaign setup on the same canonical budget as GPU starts.
//! A retained consume is an uncertain external outcome. Only the live Store
//! commit can issue the single handoff, and an observation never settles cost.
use crate::{
    olmo_setup_effect::{self as effect, Context, Step},
    *,
};
use accounting::{ExecutionLedger, IndexedBudget, Money};
use lab_accounting as accounting;

#[path = "olmo_public_workspace.rs"]
pub mod public_workspace;
#[path = "olmo_bound_workspace.rs"]
pub mod bound_workspace;
#[path = "olmo_marker_observation.rs"]
pub mod marker_observation;
#[path = "olmo_paired_volume.rs"]
pub mod paired_volume;
#[path = "olmo_volume_markers.rs"]
pub mod volume_markers;
#[path = "olmo_mount_layout.rs"]
pub mod mount_layout;
#[path = "olmo_setup_recovery.rs"]
pub mod recovery;
#[path = "olmo_setup_root_recovery.rs"]
pub mod root_recovery;

pub const SCOPE: &str = "33bd3f7e5a05f82c961994e02641d5ba0ea91a7d8461a86ff6728ee1186f8b27";
pub const KIND: &str = "olmo_setup";
pub const KEY: &str = "olmo_setup:original";
pub const ALLOCATE: &str = "olmo_setup.allocate";
pub const CONSUME: &str = "olmo_setup.consume";
pub const OBSERVE: &str = "olmo_setup.observe";
pub const NOTE: &str = "olmo_setup.note";
pub const STORAGE: i64 = 11_000_000_000;
pub const CPU_EACH: i64 = 5_000_000;
pub const RETENTION_SECONDS: u64 = 30 * 86400;
pub const STAGES: [Step; 6] = [
    Step::CreateAssets,
    Step::CreateScratch,
    Step::CreatePublication,
    Step::SeedAssets,
    Step::Prepare,
    Step::Verify,
];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    pub scope_sha256: String,
    pub generation: String,
    pub budget_approval_sha256: String,
    pub app_observation_id: String,
    pub image_observation_id: String,
    pub app_id: String,
    pub image_id: String,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Consume {
    pub step: Step,
    pub selection_sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observe {
    pub step: Step,
    pub consumption_command_id: String,
    pub original: Value,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedReason {
    LostAcknowledgement,
    IncompleteObservation,
    WorkerFailure,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    pub step: Step,
    pub consumption_command_id: String,
    pub reason: UnresolvedReason,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub step: Step,
    pub consumption_command_id: String,
    pub selection_sha256: String,
    pub operator_result_sha256: Option<String>,
    pub unresolved_note: Option<UnresolvedReason>,
    pub sandbox_id: Option<String>,
    pub task_id: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Data {
    pub allocation: Allocation,
    pub activation_id: Option<String>,
    pub volume_ids: BTreeMap<String, String>,
    pub actions: Vec<Action>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_recovery: Option<recovery::Recovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_recovery: Option<root_recovery::Recovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_layout: Option<mount_layout::Diagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_markers: Option<volume_markers::Enrollment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_volume: Option<paired_volume::Diagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_workspace: Option<public_workspace::Enrollment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_observation: Option<marker_observation::Enrollment>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bound_workspaces: BTreeMap<String, bound_workspace::Enrollment>,
    pub storage: ExecutionLedger,
    pub prepare: ExecutionLedger,
    pub verify: ExecutionLedger,
}
fn account<T>(result: Result<T, accounting::AccountingError>) -> Result<T, LabError> {
    result.map_err(|_| conflict("setup reserve or budget index refused"))
}
fn ledger(name: &str, amount: i64) -> Result<ExecutionLedger, LabError> {
    account(accounting::new_first_execution(
        format!("olmo-setup-{name}"),
        format!("olmo-setup-{name}-original"),
        account(Money::new(amount))?,
    ))
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, ALLOCATE | CONSUME | OBSERVE | NOTE)
        || recovery::is_command(kind)
        || root_recovery::is_command(kind)
        || mount_layout::is_command(kind)
        || volume_markers::is_command(kind)
        || paired_volume::is_command(kind)
        || public_workspace::is_command(kind)
        || marker_observation::is_command(kind)
        || bound_workspace::is_command(kind)
}
pub fn validate(c: &Envelope) -> Result<(), LabError> {
    match c.command_type.as_str() {
        ALLOCATE => {
            let a: Allocation = payload(&c.payload)?;
            if a.scope_sha256 != SCOPE
                || a.valid_until_unix_seconds
                    .checked_sub(a.valid_from_unix_seconds)
                    .is_none_or(|d| d == 0 || d > RETENTION_SECONDS)
                || a.valid_from_unix_seconds.checked_add(34 * 86400).is_none()
            {
                return Err(invalid(
                    "setup requires the approved fixed scope and bounded retention interval",
                ));
            }
            for id in [
                &a.generation,
                &a.app_observation_id,
                &a.image_observation_id,
            ] {
                validate_id(id)?;
            }
            validate_digest(&a.budget_approval_sha256)?;
            effect::selection(
                Step::CreateAssets,
                &Context {
                    app_id: a.app_id,
                    image_id: a.image_id,
                    volume_ids: BTreeMap::new(),
                },
            )?;
        }
        CONSUME => {
            let c: Consume = payload(&c.payload)?;
            validate_digest(&c.selection_sha256)?;
        }
        NOTE => {
            let n: Note = payload(&c.payload)?;
            validate_id(&n.consumption_command_id)?;
        }
        OBSERVE => {
            let o: Observe = payload(&c.payload)?;
            validate_id(&o.consumption_command_id)?;
        }
        kind if public_workspace::is_command(kind) => public_workspace::validate(c)?,
        kind if bound_workspace::is_command(kind) => bound_workspace::validate(c)?,
        kind if marker_observation::is_command(kind) => marker_observation::validate(c)?,
        kind if paired_volume::is_command(kind) => paired_volume::validate(c)?,
        kind if volume_markers::is_command(kind) => volume_markers::validate(c)?,
        kind if mount_layout::is_command(kind) => mount_layout::validate(c)?,
        kind if root_recovery::is_command(kind) => root_recovery::validate(c)?,
        kind if recovery::is_command(kind) => recovery::validate(c)?,
        _ => return Err(invalid("unsupported setup command")),
    }
    Ok(())
}
pub fn current(r: &impl StateReader) -> Result<Option<Data>, LabError> {
    read(r, KEY)?.map(|e| parse_stored(&e.data)).transpose()
}
pub fn window(c: &Envelope, r: &impl StateReader) -> Result<Option<(u64, u64)>, LabError> {
    if c.command_type == bound_workspace::CONSUME {
        let q: bound_workspace::Consume = payload(&c.payload)?;
        return Ok(Some((q.release.valid_from_unix_seconds, q.release.valid_until_unix_seconds)));
    }
    if c.command_type == marker_observation::CONSUME {
        let q: marker_observation::Consume = payload(&c.payload)?;
        return Ok(Some((q.release.valid_from_unix_seconds, q.release.valid_until_unix_seconds)));
    }
    if c.command_type == public_workspace::CONSUME {
        let q:public_workspace::Consume=payload(&c.payload)?;
        return Ok(Some((q.release.valid_from_unix_seconds,q.release.valid_until_unix_seconds)));
    }
    if c.command_type == paired_volume::CONSUME {
        let release = paired_volume::selected_release(c)?;
        return Ok(Some((release.valid_from_unix_seconds, release.valid_until_unix_seconds)));
    }
    if volume_markers::is_consume(&c.command_type) {
        return volume_markers::window(c, r).map(Some);
    }
    let a = match c.command_type.as_str() {
        ALLOCATE => payload::<Allocation>(&c.payload)?,
        CONSUME | recovery::CONSUME | root_recovery::CONSUME | mount_layout::CONSUME => {
            current(r)?
                .ok_or_else(|| conflict("setup allocation absent"))?
                .allocation
        }
        _ => return Ok(None),
    };
    Ok(Some((
        a.valid_from_unix_seconds,
        if c.command_type == mount_layout::CONSUME {
            a.valid_until_unix_seconds.min(mount_layout::UNTIL)
        } else {
            a.valid_until_unix_seconds
        },
    )))
}
impl Data {
    pub fn selection(&self, step: Step) -> Result<Value, LabError> {
        effect::selection(step, &self.context())
    }
    pub fn selection_for_profile(&self, step: Step, profile: &str) -> Result<Value, LabError> {
        effect::selection_for_profile(step, &self.context(), profile)
    }
    pub fn observed(&self, a: &Action) -> bool {
        a.operator_result_sha256.is_some()
            || (a.step == Step::Prepare
                && a.consumption_command_id == root_recovery::OLD_PREPARE
                && self
                    .root_recovery
                    .as_ref()
                    .is_some_and(|r| r.prepare.operator_result_sha256.is_some()))
            || (a.step == Step::SeedAssets
                && a.consumption_command_id == recovery::PRIOR_ID
                && self
                    .seed_recovery
                    .as_ref()
                    .is_some_and(|r| r.operator_result_sha256.is_some()))
    }
    fn context(&self) -> Context {
        Context {
            app_id: self.allocation.app_id.clone(),
            image_id: self.allocation.image_id.clone(),
            volume_ids: self.volume_ids.clone(),
        }
    }
    pub fn add_contributions(&self, mut totals: IndexedBudget) -> Result<IndexedBudget, LabError> {
        for ledger in [&self.storage, &self.prepare, &self.verify]
            .into_iter()
            .chain(self.public_workspace.iter().flat_map(|e| e.actions.values().map(|a| &a.ledger)))
            .chain(self.marker_observation.iter().map(|e| &e.action.ledger))
            .chain(self.bound_workspaces.values().flat_map(|e| e.actions.values().map(|a| &a.ledger)))
            .chain(self.paired_volume.iter().map(|p| &p.ledger))
            .chain(self.root_recovery.iter().map(|r| &r.ledger))
            .chain(self.mount_layout.iter().map(|r| &r.ledger))
            .chain(self.volume_markers.iter().flat_map(|e| e.actions.values().map(|a| &a.ledger)))
        {
            totals = account(accounting::replace_contribution(
                &totals,
                None,
                Some(&account(accounting::execution_contribution(ledger))?),
            ))?;
        }
        Ok(totals)
    }
    fn obligation(&mut self, s: Step) -> Option<&mut ExecutionLedger> {
        match s {
            Step::CreateAssets => Some(&mut self.storage),
            Step::Prepare => Some(&mut self.prepare),
            Step::Verify => Some(&mut self.verify),
            _ => None,
        }
    }
}
fn active(r: &impl StateReader) -> Result<Option<String>, LabError> {
    if read(r, "lab:control")?.is_none_or(|e| e.data["paused"] != false) {
        return Err(conflict("setup requires explicit unpaused control"));
    }
    Ok(activation::require_active(r)?.map(|(_, a)| a.activation_id))
}
pub fn decide(c: &Envelope, r: &impl StateReader) -> Result<Transition, LabError> {
    validate(c)?;
    require_precondition(c, KEY)?;
    for (key, version) in &c.preconditions {
        if read(r, key)?.map_or(0, |e| e.version) != *version {
            return Err(conflict("setup state version changed"));
        }
    }
    if c.command_type == ALLOCATE {
        absent(r, KEY)?;
        require_precondition(c, "budget:legacy")?;
        require_precondition(c, "lab:control")?;
        let a: Allocation = payload(&c.payload)?;
        let (be, mut b) = execution::budget(r, "legacy")?;
        if b.approval_sha256 != a.budget_approval_sha256 {
            return Err(conflict("current budget approval differs"));
        }
        let totals = account(accounting::indexed_budget_totals(&b.authority, &b.totals))?;
        account(totals.check_reservation(account(Money::new(STORAGE + 2 * CPU_EACH))?))?;
        let d = Data {
            allocation: a,
            activation_id: active(r)?,
            volume_ids: BTreeMap::new(),
            actions: vec![],
            seed_recovery: None,
            root_recovery: None,
            mount_layout: None,
            volume_markers: None,
            paired_volume: None,
            public_workspace: None,
            marker_observation: None,
            bound_workspaces: BTreeMap::new(),
            storage: ledger("storage", STORAGE)?,
            prepare: ledger("prepare", CPU_EACH)?,
            verify: ledger("verify", CPU_EACH)?,
        };
        b.totals = d.add_contributions(b.totals)?;
        return Ok(Transition {
            writes: vec![
                created(KIND, "original", to_value(&d)?),
                changed(be, to_value(b)?)?,
            ],
            outcome: json!({"allocation_nano_usd":STORAGE+2*CPU_EACH,"storage_nano_usd":STORAGE,"cpu_nano_usd_each":CPU_EACH,
                "retention_review_unix_seconds":d.allocation.valid_from_unix_seconds+RETENTION_SECONDS,
                "additional_deletion_billing_days":4,"durable_bytes_limit":107374182400u64,"dispatch_authorized":false}),
        });
    }
    let entity = required(r, KEY)?;
    let mut d: Data = parse_stored(&entity.data)?;
    if bound_workspace::is_command(&c.command_type) {
        return bound_workspace::transition(c, r, entity, d);
    }
    if marker_observation::is_command(&c.command_type) {
        return marker_observation::transition(c, r, entity, d);
    }
    if public_workspace::is_command(&c.command_type) {
        return public_workspace::transition(c,r,entity,d);
    }
    if paired_volume::is_command(&c.command_type) {
        return paired_volume::transition(c, r, entity, d);
    }
    if volume_markers::is_command(&c.command_type) {
        return volume_markers::transition(c, r, entity, d);
    }
    if mount_layout::is_command(&c.command_type) {
        return mount_layout::transition(c, r, entity, d);
    }
    if root_recovery::is_command(&c.command_type) {
        return root_recovery::transition(c, r, entity, d);
    }
    if recovery::is_command(&c.command_type) {
        return recovery::transition(c, r, entity, d);
    }
    if d.root_recovery.is_some() {
        return Err(conflict(
            "the fixed root recovery owns the remaining two CPU actions",
        ));
    }
    let outcome = if c.command_type == CONSUME {
        let q: Consume = payload(&c.payload)?;
        require_precondition(c, "lab:control")?;
        if active(r)? != d.activation_id
            || STAGES.get(d.actions.len()) != Some(&q.step)
            || d.actions.last().is_some_and(|a| !d.observed(a))
        {
            return Err(conflict(
                "setup stage is consumed, unresolved, out of order or no longer active",
            ));
        }
        let (_, b) = execution::budget(r, "legacy")?;
        account(accounting::indexed_budget_totals(&b.authority, &b.totals))?
            .check_existing_claim()
            .map_err(|_| conflict("budget cannot sustain setup claim"))?;
        let selection = d.selection_for_profile(q.step, r.operator_profile())?;
        if reserved_paid::digest(&selection)? != q.selection_sha256 {
            return Err(conflict("physical setup selection differs"));
        }
        if let Some(l) = d.obligation(q.step) {
            *l = account(accounting::project_first_start_consumed(&account(
                accounting::project_first_claim(l),
            )?))?;
        }
        d.actions.push(Action {
            step: q.step,
            consumption_command_id: c.command_id.clone(),
            selection_sha256: q.selection_sha256.clone(),
            operator_result_sha256: None,
            unresolved_note: None,
            sandbox_id: None,
            task_id: None,
        });
        json!({"step":q.step,"selection_sha256":q.selection_sha256,"outcome":"unresolved","dispatch_authorized":false})
    } else if c.command_type == NOTE {
        let q: Note = payload(&c.payload)?;
        let a = d
            .actions
            .last_mut()
            .ok_or_else(|| conflict("setup was never consumed"))?;
        if a.step != q.step
            || a.consumption_command_id != q.consumption_command_id
            || a.operator_result_sha256.is_some()
            || a.unresolved_note.is_some()
        {
            return Err(conflict(
                "an unresolved note can only attach once to the outstanding original",
            ));
        }
        a.unresolved_note = Some(q.reason);
        json!({"step":q.step,"operator_report":q.reason,"outcome":"unresolved","holds_released":false,"dispatch_authorized":false})
    } else {
        let q: Observe = payload(&c.payload)?;
        let a = d
            .actions
            .last()
            .ok_or_else(|| conflict("setup was never consumed"))?;
        if a.step != q.step
            || a.consumption_command_id != q.consumption_command_id
            || a.operator_result_sha256.is_some()
        {
            return Err(conflict(
                "setup observation requires its original outstanding handoff",
            ));
        }
        if q.step == Step::SeedAssets && d.seed_recovery.is_some() {
            return Err(conflict(
                "the separate seed recovery already owns follow-up evidence",
            ));
        }
        let new_volume = effect::verify_result(q.step, &d.context(), &q.original)?;
        let sandbox = q.original["evidence"]["sandbox_id"]
            .as_str()
            .map(str::to_owned);
        let task = q.original["evidence"]["task_id"]
            .as_str()
            .map(str::to_owned);
        if matches!(q.step, Step::Prepare | Step::Verify)
            && (sandbox.is_none()
                || task.is_none()
                || d.actions
                    .iter()
                    .any(|x| x.sandbox_id == sandbox || x.task_id == task))
        {
            return Err(conflict(
                "setup and cold verification require distinct sandbox and task IDs",
            ));
        }
        if let Some(id) = new_volume {
            let role = match q.step {
                Step::CreateAssets => "assets",
                Step::CreateScratch => "scratch",
                Step::CreatePublication => "publication",
                _ => return Err(invalid("unexpected setup volume result")),
            };
            if d.volume_ids.values().any(|v| v == &id)
                || d.volume_ids.insert(role.to_owned(), id).is_some()
            {
                return Err(conflict("duplicate setup volume"));
            }
        }
        if matches!(q.step, Step::Prepare | Step::Verify) {
            let l = d
                .obligation(q.step)
                .ok_or_else(|| corrupt("setup CPU obligation absent"))?;
            *l = account(accounting::project_provider_collection(
                l,
                l.attempts()[0].id(),
                accounting::Status::Completed,
                false,
            ))?;
        }
        let a = d
            .actions
            .last_mut()
            .ok_or_else(|| corrupt("setup action absent"))?;
        a.operator_result_sha256 = Some(reserved_paid::digest(&q.original)?);
        a.sandbox_id = sandbox;
        a.task_id = task;
        json!({"step":q.step,"operator_result_sha256":a.operator_result_sha256,"provider_custody_verified":false,
            "dispatch_authorized":false,"holds_released":false})
    };
    Ok(Transition {
        writes: vec![changed(entity, to_value(d)?)?],
        outcome,
    })
}
