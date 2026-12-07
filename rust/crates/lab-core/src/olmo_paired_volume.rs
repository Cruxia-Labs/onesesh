//! A single supervised application smoke on a new, disposable v2 volume.
//! The operator selection names the public mount, the fixed jobs and cleanup.
//! The ledger reserves once. An observed outcome does not settle its charge.
use super::*;

pub const ORIGIN: &str = "99470d9e7756bd0eda5b5bcec19460163318b8cbf7300bd2e5e608e5330c3fa8";
pub const ORIGIN_REQUEST: &str = "59b6a3cc930461550165808207e61c30b2f5e1613f6bee599a21f42127768871";
pub const SELECTION: &str = "39a9c12a0d87a7c9ec83bf74dc7181b0cf81e7f12b8d0f128794c280c89dd503";
pub const AMOUNT: i64 = 200_000_000;
pub const CONSUME: &str = "olmo_setup.consume_paired_volume";
pub const NOTE: &str = "olmo_setup.note_paired_volume";
pub const OBSERVE: &str = "olmo_setup.observe_paired_volume";
pub const CONSUME_ID: &str = "olmo-paired-volume-consume-01";
pub const NOTE_ID: &str = "olmo-paired-volume-uncertain-01";
pub const OBSERVE_ID: &str = "olmo-paired-volume-observed-01";
pub const IDS: [&str; 3] = [CONSUME_ID, NOTE_ID, OBSERVE_ID];
const STEPS: [&str; 7] = [
    "create",
    "seed",
    "seed_read",
    "writable_job",
    "writable_read",
    "readonly_job",
    "readonly_read",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema: String,
    pub selection_sha256: String,
    pub budget_approval_sha256: String,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
}

fn require(ok: bool, message: &'static str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

impl Release {
    pub fn validate(&self) -> Result<(), LabError> {
        validate_digest(&self.selection_sha256)?;
        validate_digest(&self.budget_approval_sha256)?;
        require(
            self.schema == "olmo-paired-volume-release/1"
                && self.selection_sha256 == SELECTION
                && self
                    .valid_until_unix_seconds
                    .checked_sub(self.valid_from_unix_seconds)
                    .is_some_and(|v| (1..=86400).contains(&v)),
            "unexpected paired-volume release or duration",
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub release: Release,
    pub ledger: ExecutionLedger,
    pub uncertain: bool,
    pub consumption_head: Option<String>,
    pub observation: Option<Observation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRecord {
    pub step: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub schema: String,
    pub selection_sha256: String,
    pub volume_id: Option<String>,
    pub comparison: String,
    pub cleanup: String,
    pub journal_sha256: String,
    pub records: Vec<StepRecord>,
}

impl Observation {
    fn validate(&self) -> Result<(), LabError> {
        validate_digest(&self.selection_sha256)?;
        validate_digest(&self.journal_sha256)?;
        require(
            self.schema == "olmo-paired-volume-observation/1" && self.records.len() <= 9,
            "unknown paired-volume observation",
        )?;
        if let Some(id) = &self.volume_id {
            require(
                ![
                    "vo-rUknypf0Im1OWVqfFfZY5w",
                    "vo-h14q72ZmJsrI6Hop2AX2jJ",
                    "vo-mbOLbUsq6xZI8Z17leEi8p",
                ]
                .contains(&id.as_str()),
                "enrolled scientific volume is outside disposable scope",
            )?;
            require(
                id.strip_prefix("vo-")
                    .is_some_and(|x| x.len() == 22 && x.bytes().all(|v| v.is_ascii_alphanumeric())),
                "unexpected disposable volume identity",
            )?;
        }
        for item in &self.records {
            validate_digest(&item.sha256)?;
        }
        let labels: Vec<_> = self.records.iter().map(|r| r.step.as_str()).collect();
        let prefix = labels
            .iter()
            .take_while(|s| **s != "delete" && **s != "delete_read")
            .count();
        let cleanup_steps = &labels[prefix..];
        require(
            prefix <= STEPS.len()
                && labels[..prefix] == STEPS[..prefix]
                && (cleanup_steps.is_empty()
                    || cleanup_steps == ["delete"]
                    || cleanup_steps == ["delete", "delete_read"])
                && (prefix > 0 || cleanup_steps.is_empty())
                && (self.volume_id.is_some() == (prefix > 0)),
            "incomplete or crossed paired-volume evidence sequence",
        )?;
        require(
            match self.cleanup.as_str() {
                "deleted_verified" => cleanup_steps == ["delete", "delete_read"],
                "never_created" => self.volume_id.is_none() && labels.is_empty(),
                "retained" => self.volume_id.is_some() && cleanup_steps.is_empty(),
                "unresolved" => cleanup_steps.len() < 2,
                _ => false,
            },
            "paired-volume cleanup disagrees with retained evidence",
        )?;
        require(
            match self.comparison.as_str() {
                "readonly_denied" | "readonly_write_observed" => prefix == STEPS.len(),
                "inconclusive" => true,
                _ => false,
            },
            "unexpected or unsupported paired-volume comparison",
        )
    }
}

pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | NOTE | OBSERVE)
}

pub fn selected_release(c: &Envelope) -> Result<Release, LabError> {
    let release: Release = payload(&c.payload["release"])?;
    release.validate()?;
    require(
        c.payload == json!({"release":release}),
        "different consume fields",
    )?;
    Ok(release)
}

pub fn validate(c: &Envelope) -> Result<(), LabError> {
    validate_digest(c.expected_head.as_deref().unwrap_or_default())?;
    let keys: &[&str] = if c.command_type == CONSUME {
        &[KEY, "lab:control", "budget:legacy"]
    } else {
        &[KEY]
    };
    require(
        c.preconditions.len() == keys.len()
            && keys
                .iter()
                .all(|k| c.preconditions.get(*k).is_some_and(|n| *n > 0)),
        "wrong paired-volume preconditions",
    )?;
    match (c.command_type.as_str(), c.command_id.as_str()) {
        (CONSUME, CONSUME_ID) => {
            require(
                c.expected_head.as_deref() == Some(ORIGIN),
                "paired-volume origin differs",
            )?;
            selected_release(c)?;
        }
        (OBSERVE, OBSERVE_ID) | (NOTE, NOTE_ID) => {
            let h = c.payload["consumption_head"].as_str().unwrap_or_default();
            validate_digest(h)?;
            if c.command_type == NOTE {
                require(
                    c.payload == json!({"consumption_head":h,"reason":"incomplete_observation"}),
                    "different unresolved reason",
                )?;
            } else {
                let o: Observation = payload(&c.payload["original"])?;
                o.validate()?;
                require(
                    c.payload == json!({"consumption_head":h,"original":o}),
                    "different observation fields",
                )?;
            }
        }
        _ => return Err(invalid("unselected paired-volume command")),
    }
    Ok(())
}

pub(super) fn transition(
    c: &Envelope,
    r: &impl StateReader,
    entity: Entity,
    mut d: Data,
) -> Result<Transition, LabError> {
    require(
        required(r, "lab:control")?.data == json!({"paused":true})
            && d.allocation.generation == mount_layout::GENERATION
            && d.allocation.scope_sha256 == SCOPE,
        "paired-volume smoke requires the paused original generation",
    )?;
    let mut writes = Vec::new();
    let outcome = if c.command_type == CONSUME {
        let release = selected_release(c)?;
        require(
            d.paired_volume.is_none()
                && d.allocation.budget_approval_sha256 == release.budget_approval_sha256
                && r.entity_source_head("lab:control", "lab.pause")?.as_deref() == Some(ORIGIN),
            "paired-volume ticket already taken or wrong closed cut",
        )?;
        let image = crate::olmo_image_cpu::current(r)?
            .ok_or_else(|| conflict("missing original OLMo image check obligation"))?;
        let stage = d.add_contributions(image.add_contributions(IndexedBudget::empty())?)?;
        let cap = stage
            .spent_nano_usd
            .get()
            .checked_add(stage.reserved_nano_usd.get())
            .and_then(|x| x.checked_add(i128::from(AMOUNT)));
        require(
            cap.is_some_and(|x| x <= 30_000_000_000),
            "existing OLMo stage cannot cover the smoke",
        )?;
        let (be, mut budget) = execution::budget(r, "legacy")?;
        require(
            budget.approval_sha256 == release.budget_approval_sha256,
            "different current budget authority",
        )?;
        let amount = account(Money::new(AMOUNT))?;
        account(
            account(accounting::indexed_budget_totals(
                &budget.authority,
                &budget.totals,
            ))?
            .check_reservation(amount),
        )?;
        let queued = account(accounting::new_first_execution(
            "olmo-paired-volume-smoke".into(),
            CONSUME_ID.into(),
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
        writes.push(changed(be, to_value(budget)?)?);
        let out = json!({"selection_sha256":release.selection_sha256,"reservation_nano_usd":AMOUNT,"cost_settled":false});
        d.paired_volume = Some(Diagnostic {
            release,
            ledger,
            consumption_head: None,
            uncertain: false,
            observation: None,
        });
        out
    } else {
        let diag = d
            .paired_volume
            .as_mut()
            .ok_or_else(|| conflict("paired-volume ticket missing"))?;
        let h = c.payload["consumption_head"].as_str().unwrap_or_default();
        let committed = r.entity_source_head(KEY, CONSUME)?;
        require(
            diag.consumption_head.as_deref().or(committed.as_deref()) == Some(h)
                && diag.observation.is_none(),
            "different paired-volume consumption or existing observation",
        )?;
        diag.consumption_head = Some(h.into());
        let status = if c.command_type == NOTE {
            require(!diag.uncertain, "uncertainty already recorded")?;
            diag.uncertain = true;
            accounting::Status::Uncertain
        } else {
            let obs: Observation = payload(&c.payload["original"])?;
            require(
                obs.selection_sha256 == diag.release.selection_sha256
                    && obs
                        .volume_id
                        .as_ref()
                        .is_none_or(|id| !d.volume_ids.values().any(|v| v == id)),
                "observation selected another release or existing scientific volume",
            )?;
            let status = if obs.cleanup == "deleted_verified" && obs.comparison == "readonly_denied"
            {
                accounting::Status::Completed
            } else {
                accounting::Status::Uncertain
            };
            diag.uncertain = status == accounting::Status::Uncertain;
            diag.observation = Some(obs);
            status
        };
        let old = account(accounting::execution_contribution(&diag.ledger))?;
        if diag.ledger.status() != status {
            diag.ledger = account(accounting::project_remote_collection(
                &diag.ledger,
                CONSUME_ID,
                status,
                false,
            ))?;
        }
        require(
            account(accounting::execution_contribution(&diag.ledger))? == old,
            "collection altered financial obligation",
        )?;
        json!({"selection_sha256":diag.release.selection_sha256,"consumption_head":h,"observation":diag.observation,"uncertain":diag.uncertain,"cost_settled":false,"holds_released":false})
    };
    writes.push(changed(entity, to_value(d)?)?);
    Ok(Transition { writes, outcome })
}
