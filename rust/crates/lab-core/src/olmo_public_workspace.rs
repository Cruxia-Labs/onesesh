//! Two single-use CPU roles using the original workspace grants and public model sample.
use super::*;
use volume_markers::{Action, CpuRelease, CpuRequest, Observation, Uncertain};

pub const ORIGIN: &str = "1669f2454cdc5a0fc4b6d9acfbe10846527dc30611dc905bb4df2be2da8ead7b";
pub const ORIGIN_REQUEST: &str = "e636868a9fec88a498fd151b35d95f72a745c3a8e669335a0fdced2a2e9cb76b";
pub const CONSUME: &str = "olmo_setup.consume_public_workspace";
pub const OBSERVE: &str = "olmo_setup.observe_public_workspace";
pub const NOTE: &str = "olmo_setup.note_public_workspace";
pub const ROLES: [&str; 2] = ["prepare", "verify"];

pub const IDS: [&str; 6] = [
    "olmo-public-workspace-prepare-consume-01",
    "olmo-public-workspace-prepare-observed-01",
    "olmo-public-workspace-prepare-uncertain-01",
    "olmo-public-workspace-verify-consume-01",
    "olmo-public-workspace-verify-observed-01",
    "olmo-public-workspace-verify-uncertain-01",
];
pub fn id(role: &str, action: &str) -> String {
    format!("olmo-public-workspace-{role}-{action}-01")
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | OBSERVE | NOTE)
}
fn ensure(ok: bool, message: &'static str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema: String,
    pub generation: String,
    pub budget_approval_sha256: String,
    pub marker_selection_sha256: String,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
    pub cpu: CpuRelease,
}
impl Release {
    pub fn request(&self, role: &str) -> Result<&CpuRequest, LabError> {
        match role {
            "prepare" => Ok(&self.cpu.prepare),
            "verify" => Ok(&self.cpu.verify),
            _ => Err(invalid("unknown public workspace role")),
        }
    }
    pub fn validate(&self) -> Result<(), LabError> {
        ensure(
            self.schema == "olmo-public-workspace-release/1"
                && self.generation == mount_layout::GENERATION
                && self
                    .valid_until_unix_seconds
                    .checked_sub(self.valid_from_unix_seconds)
                    .is_some_and(|time| (1..=86_400).contains(&time))
                && self.cpu.prepare.request_sha256 != self.cpu.verify.request_sha256,
            "different workspace release or interval",
        )?;
        for digest in [
            &self.budget_approval_sha256,
            &self.marker_selection_sha256,
            &self.cpu.sender_sha256,
            &self.cpu.input_sha256,
        ] {
            validate_digest(digest)?;
        }
        for role in ROLES {
            let q = self.request(role)?;
            validate_digest(&q.request_sha256)?;
            validate_digest(&q.guest_sha256)?;
            ensure(
                (1..=24_576).contains(&q.request_bytes),
                "workspace request outside evidence bound",
            )?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consume {
    pub role: String,
    pub release: Release,
    pub request_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub release: Release,
    pub actions: BTreeMap<String, Action>,
}
impl Enrollment {
    pub fn verified(&self, role: &str) -> bool {
        self.actions.get(role).is_some_and(|a| {
            a.verified_observation_sha256.is_some()
                && a.terminal.as_ref().is_some_and(|t| t["success"] == true)
        })
    }
}
pub fn validate(c: &Envelope) -> Result<(), LabError> {
    validate_digest(c.expected_head.as_deref().unwrap_or_default())?;
    let keys: &[&str] = if c.command_type == CONSUME {
        &[KEY, "budget:legacy", "lab:control"]
    } else {
        &[KEY]
    };
    ensure(
        c.preconditions.len() == keys.len()
            && keys
                .iter()
                .all(|k| c.preconditions.get(*k).is_some_and(|n| *n > 0)),
        "wrong workspace preconditions",
    )?;
    let role = c.payload["role"].as_str().unwrap_or_default();
    ensure(ROLES.contains(&role), "unselected workspace role")?;
    let action = match c.command_type.as_str() {
        CONSUME => {
            let q: Consume = payload(&c.payload)?;
            q.release.validate()?;
            ensure(
                q.release.request(role)?.request_sha256 == q.request_sha256
                    && (role != "prepare" || c.expected_head.as_deref() == Some(ORIGIN)),
                "different workspace request or prepare origin",
            )?;
            "consume"
        }
        NOTE | OBSERVE => {
            ensure(
                c.payload["consumption_command_id"] == id(role, "consume"),
                "different workspace receipt owner",
            )?;
            validate_digest(
                c.payload["consumption_request_sha256"]
                    .as_str()
                    .unwrap_or_default(),
            )?;
            if c.command_type == NOTE {
                let q: Uncertain = payload(&c.payload)?;
                ensure(
                    q.reason == "incomplete_observation",
                    "unselected uncertainty reason",
                )?;
                "uncertain"
            } else {
                let q: Observation = payload(&c.payload)?;
                validate_digest(q.original["consumption_head"].as_str().unwrap_or_default())?;
                ensure(
                    canonical_record_bytes(&q.original)?.len() <= 65536,
                    "oversized workspace terminal",
                )?;
                "observed"
            }
        }
        _ => return Err(invalid("unsupported public workspace command")),
    };
    ensure(
        c.command_id == id(role, action),
        "wrong workspace command identity",
    )
}

pub fn bound_terminal(release: &Release, q: &Observation) -> Result<Value, LabError> {
    let s = release.request(&q.role)?;
    effect::mount_wire::verify_public_workspace(
        &q.original,
        &q.role,
        &release.cpu.input_sha256,
        &s.guest_sha256,
        &s.request_sha256,
        s.request_bytes,
    )
}

pub(super) fn prior(d: &Data, release: &Release) -> Result<(), LabError> {
    let marker = d
        .volume_markers
        .as_ref()
        .ok_or_else(|| conflict("no retained workspace grants"))?;
    marker.release.validate()?;
    let smoke = d
        .paired_volume
        .as_ref()
        .and_then(|s| s.observation.as_ref())
        .ok_or_else(|| conflict("paired public mount observation missing"))?;
    ensure(
        d.allocation.generation == release.generation
            && d.allocation.scope_sha256 == SCOPE
            && d.allocation.budget_approval_sha256 == release.budget_approval_sha256
            && d.allocation.valid_from_unix_seconds <= release.valid_from_unix_seconds
            && d.allocation.valid_until_unix_seconds >= release.valid_until_unix_seconds
            && smoke.selection_sha256 == paired_volume::SELECTION
            && smoke.comparison == "readonly_denied"
            && smoke.cleanup == "deleted_verified"
            && d.volume_ids
                .get("assets")
                .is_some_and(|v| v == "vo-rUknypf0Im1OWVqfFfZY5w")
            && marker.release.selection_sha256 == release.marker_selection_sha256
            && marker.release.cpu.input_sha256 == release.cpu.input_sha256
            && ["scratch", "publication"].iter().all(|&role| {
                marker.actions.get(role).is_some_and(|a| {
                    a.verified_observation_sha256.is_some()
                        && !a.uncertain
                        && a.incomplete_observation_sha256.is_none()
                }) && marker
                    .release
                    .selection
                    .markers
                    .get(role)
                    .is_some_and(|g| d.volume_ids.get(role) == Some(&g.volume_id))
            })
            && marker
                .actions
                .get("prepare")
                .and_then(|a| a.terminal.as_ref())
                .is_some_and(|t| t["success"] == false)
            && !marker.actions.contains_key("verify"),
        "prior volume identities, evidence or allocation differ",
    )
}

pub(super) fn reserve_cpu(
    c: &Envelope,
    r: &impl StateReader,
    d: &Data,
    approval: &str,
    execution_id: String,
) -> Result<(Entity, ExecutionLedger), LabError> {
    let image = crate::olmo_image_cpu::current(r)?
        .ok_or_else(|| conflict("missing existing OLMo image charge"))?;
    let stage = d.add_contributions(image.add_contributions(IndexedBudget::empty())?)?;
    let cost = stage
        .spent_nano_usd
        .get()
        .checked_add(stage.reserved_nano_usd.get())
        .and_then(|sum| sum.checked_add(i128::from(CPU_EACH)));
    ensure(
        cost.is_some_and(|sum| sum <= 30_000_000_000),
        "OLMo allocation cannot cover new role",
    )?;
    let (be, mut budget) = execution::budget(r, "legacy")?;
    ensure(
        budget.approval_sha256 == approval,
        "different current budget",
    )?;
    let amount = account(Money::new(CPU_EACH))?;
    account(
        account(accounting::indexed_budget_totals(
            &budget.authority,
            &budget.totals,
        ))?
        .check_reservation(amount),
    )?;
    let queued = account(accounting::new_first_execution(
        execution_id,
        c.command_id.clone(),
        amount,
    ))?;
    let ledger = account(accounting::project_first_start_consumed(&account(
        accounting::project_first_claim(&queued),
    )?))?;
    budget.totals = account(accounting::replace_contribution(
        &budget.totals,
        None,
        Some(&account(accounting::execution_contribution(&ledger))?),
    ))?;
    Ok((changed(be, to_value(budget)?)?, ledger))
}

pub(super) fn transition(
    c: &Envelope,
    r: &impl StateReader,
    entity: Entity,
    mut d: Data,
) -> Result<Transition, LabError> {
    ensure(
        required(r, "lab:control")?.data == json!({"paused":true}),
        "public workspace requires paused lab control",
    )?;
    let role = c.payload["role"]
        .as_str()
        .ok_or_else(|| invalid("missing workspace role"))?;
    let mut writes = Vec::new();
    let outcome = if c.command_type == CONSUME {
        let q: Consume = payload(&c.payload)?;
        prior(&d, &q.release)?;
        ensure(
            d.activation_id == activation::require_active(r)?.map(|(_, v)| v.activation_id),
            "different current operational activation",
        )?;
        if role == "prepare" {
            ensure(
                d.public_workspace.is_none()
                    && r.entity_source_head(KEY, paired_volume::OBSERVE)?
                        .as_deref()
                        == Some(ORIGIN),
                "wrong setup origin or prepare already consumed",
            )?;
        } else {
            ensure(
                d.public_workspace.as_ref().is_some_and(|e| {
                    e.release == q.release && e.verified("prepare") && !e.actions.contains_key(role)
                }),
                "fresh verifier requires retained successful preparation",
            )?;
        }
        let (budget, ledger) = reserve_cpu(c, r, &d, &q.release.budget_approval_sha256,
            format!("public-workspace-{role}"))?;
        writes.push(budget);
        let req = q.release.request(role)?;
        let outcome = json!({"role":role,"request_sha256":q.request_sha256,"guest_sha256":req.guest_sha256,"input_sha256":q.release.cpu.input_sha256,
            "reservation_nano_usd":CPU_EACH,"maximum_provider_starts":1});
        let e = d.public_workspace.get_or_insert_with(|| Enrollment {
            release: q.release,
            actions: BTreeMap::new(),
        });
        e.actions.insert(
            role.into(),
            Action {
                ledger,
                consumption_request_sha256: request_hash(c)?,
                incomplete_observation_sha256: None,
                verified_observation_sha256: None,
                terminal: None,
                uncertain: false,
                consumption_head: None,
            },
        );
        outcome
    } else {
        let e = d
            .public_workspace
            .as_mut()
            .ok_or_else(|| conflict("workspace run absent"))?;
        let terminal = if c.command_type == OBSERVE {
            let q: Observation = payload(&c.payload)?;
            let t = bound_terminal(&e.release, &q)?;
            let crosses = |other: &Value| {
                other["sandbox_id"] == t["sandbox_id"] || other["task_id"] == t["task_id"]
            };
            ensure(
                !e.actions
                    .values()
                    .filter_map(|a| a.terminal.as_ref())
                    .any(crosses)
                    && !d
                        .volume_markers
                        .iter()
                        .flat_map(|stage| stage.actions.values())
                        .filter_map(|a| a.terminal.as_ref())
                        .any(crosses)
                    && !d
                        .mount_layout
                        .iter()
                        .filter_map(|diag| diag.terminal.as_ref())
                        .any(crosses)
                    && !d
                        .actions
                        .iter()
                        .chain(d.root_recovery.iter().map(|v| &v.prepare))
                        .any(|a| {
                            a.sandbox_id
                                .as_ref()
                                .is_some_and(|id| t["sandbox_id"] == *id)
                                || a.task_id.as_ref().is_some_and(|id| t["task_id"] == *id)
                        }),
                "different job required for each role",
            )?;
            Some(t)
        } else {
            None
        };
        let a = e
            .actions
            .get_mut(role)
            .ok_or_else(|| conflict("workspace role was never consumed"))?;
        let previous = r.entity_source_head(KEY, CONSUME)?;
        let head = a
            .consumption_head
            .as_ref()
            .or(previous.as_ref())
            .ok_or_else(|| conflict("workspace consume receipt missing"))?;
        ensure(
            a.terminal.is_none()
                && c.payload["consumption_request_sha256"] == a.consumption_request_sha256,
            "different or already collected workspace attempt",
        )?;
        a.consumption_head = Some(head.clone());
        if let Some(t) = terminal {
            ensure(
                c.payload["original"]["consumption_head"] == *a.consumption_head.as_ref().unwrap(),
                "terminal for another workspace ticket",
            )?;
            let before = account(accounting::execution_contribution(&a.ledger))?;
            let success = t["success"] == true;
            a.ledger = account(accounting::project_remote_collection(
                &a.ledger,
                &id(role, "consume"),
                if success {
                    accounting::Status::Completed
                } else {
                    accounting::Status::Failed
                },
                false,
            ))?;
            ensure(
                account(accounting::execution_contribution(&a.ledger))? == before,
                "workspace collection changed its hold",
            )?;
            if success {
                a.verified_observation_sha256 =
                    Some(reserved_paid::digest(&c.payload["original"])?);
            }
            a.terminal = Some(t);
            a.uncertain = false;
        } else {
            ensure(!a.uncertain, "workspace uncertainty already recorded")?;
            a.uncertain = true;
        }
        json!({"role":role,"terminal":a.terminal,"uncertain":a.uncertain,"cost_settled":false,"holds_released":false})
    };
    writes.push(changed(entity, to_value(d)?)?);
    Ok(Transition { writes, outcome })
}
