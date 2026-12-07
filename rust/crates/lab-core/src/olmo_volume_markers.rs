//! Two create-only Volume-ID operations with separate holds and supervised readback.
//! A readback records the sender's observations. It cannot qualify a mounted workspace.
use super::*;
use sha2::{Digest, Sha256};

pub const CONSUME: &str = "olmo_setup.consume_volume_marker";
pub const OBSERVE: &str = "olmo_setup.observe_volume_marker";
pub const CPU_CONSUME: &str = "olmo_setup.consume_verified_workspace";
pub const CPU_OBSERVE: &str = "olmo_setup.observe_verified_workspace";
pub const NOTE: &str = "olmo_setup.note_corrected_setup";
pub const RECEIPT_IDS: &[&str] = &[
    "olmo-volume-marker-scratch-01",
    "olmo-volume-marker-publication-01",
    "olmo-volume-marker-scratch-observed-01",
    "olmo-volume-marker-publication-observed-01",
    "olmo-volume-marker-scratch-incomplete-01",
    "olmo-volume-marker-publication-incomplete-01",
    "olmo-volume-marker-scratch-uncertain-01",
    "olmo-volume-marker-publication-uncertain-01",
    "olmo-verified-workspace-prepare-01",
    "olmo-verified-workspace-verify-01",
    "olmo-verified-workspace-prepare-observed-01",
    "olmo-verified-workspace-verify-observed-01",
    "olmo-verified-workspace-prepare-uncertain-01",
    "olmo-verified-workspace-verify-uncertain-01",
];
pub fn is_consume(k: &str) -> bool {
    matches!(k, CONSUME | CPU_CONSUME)
}
fn cpu(role: &str) -> bool {
    matches!(role, "prepare" | "verify")
}
fn prefix(role: &str) -> &'static str {
    if cpu(role) {
        "olmo-verified-workspace"
    } else {
        "olmo-volume-marker"
    }
}
const ROLES: [&str; 2] = ["scratch", "publication"];

pub fn is_command(k: &str) -> bool {
    matches!(k, CONSUME | OBSERVE | CPU_CONSUME | CPU_OBSERVE | NOTE)
}

fn ensure(ok: bool, context: &'static str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict(context))
    }
}

fn volume(role: &str) -> Result<&'static str, LabError> {
    match role {
        "scratch" => Ok("vo-h14q72ZmJsrI6Hop2AX2jJ"),
        "publication" => Ok("vo-mbOLbUsq6xZI8Z17leEi8p"),
        _ => Err(invalid("unknown OLMo marker role")),
    }
}
pub fn consume_id(role: &str) -> String {
    format!("{}-{role}-01", prefix(role))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub role: String,
    pub volume_id: String,
    pub challenge: String,
    pub content_sha256: String,
}
impl Grant {
    fn body(&self) -> Vec<u8> {
        format!(
            "olmo-root-marker/2\n{}\n{}\n{}\n",
            self.challenge, self.role, self.volume_id
        )
        .into_bytes()
    }
    fn name(&self) -> String {
        format!("olmo-root-v2-{}", self.content_sha256)
    }
    fn put_sha(&self) -> String {
        effect::marker_requests(&self.volume_id, &self.name(), &self.body()).0
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub schema: String,
    pub workspace_id_sha256: String,
    pub markers: BTreeMap<String, Grant>,
    pub disallow_overwrite_existing_files: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuRequest {
    pub request_sha256: String,
    pub guest_sha256: String,
    pub request_bytes: usize,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuRelease {
    pub sender_sha256: String,
    pub input_sha256: String,
    pub prepare: CpuRequest,
    pub verify: CpuRequest,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema: String,
    pub generation: String,
    pub sender_sha256: String,
    pub budget_approval_sha256: String,
    pub selection_sha256: String,
    pub selection: Selection,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
    pub reservation_per_role_nano_usd: i64,
    pub cpu: CpuRelease,
}
impl Release {
    pub fn cpu_request(&self, role: &str) -> Result<&CpuRequest, LabError> {
        match role {
            "prepare" => Ok(&self.cpu.prepare),
            "verify" => Ok(&self.cpu.verify),
            _ => Err(invalid("unknown CPU role")),
        }
    }
    fn selected_request(&self, role: &str) -> Result<String, LabError> {
        if cpu(role) {
            return Ok(self.cpu_request(role)?.request_sha256.clone());
        }
        volume(role)?;
        Ok(self.selection.markers[role].put_sha())
    }
    pub fn validate(&self) -> Result<(), LabError> {
        validate_id(&self.generation)?;
        for h in [
            &self.sender_sha256,
            &self.budget_approval_sha256,
            &self.selection_sha256,
        ] {
            validate_digest(h)?;
        }
        let s = &self.selection;
        for d in [&self.cpu.input_sha256, &self.cpu.sender_sha256] {
            validate_digest(d)?;
        }
        for o in [&self.cpu.prepare, &self.cpu.verify] {
            validate_digest(&o.guest_sha256)?;
            validate_digest(&o.request_sha256)?;
            ensure(
                (1..=24_576).contains(&o.request_bytes),
                "CPU request size exceeds terminal evidence bound",
            )?;
        }
        let input = json!({"placement_policy":"modal-sdk-1.4.2-exact-volume-paths/1","storage_parent":"/__modal/volumes",
                         "expected_targets":{"scratch":format!("/__modal/volumes/{}",volume("scratch")?),
                         "publication":format!("/__modal/volumes/{}",volume("publication")?)}, "grants":s.markers});
        ensure(
            reserved_paid::digest(&input)? == self.cpu.input_sha256
                && self.cpu.prepare.request_sha256 != self.cpu.verify.request_sha256,
            "different CPU input or reused request",
        )?;

        ensure(
            self.schema == "olmo-corrected-setup-release/1"
                && self.generation == mount_layout::GENERATION
                && (1..=20_000_000).contains(&self.reservation_per_role_nano_usd)
                && self.valid_from_unix_seconds < self.valid_until_unix_seconds
                && s.schema == "olmo-volume-role-marker-selection/1"
                && s.workspace_id_sha256 == effect::WORKSPACE_SHA
                && s.disallow_overwrite_existing_files
                && s.markers.len() == ROLES.len()
                && reserved_paid::digest(s)? == self.selection_sha256,
            "different marker release",
        )?;
        for role in ROLES {
            let g = s
                .markers
                .get(role)
                .ok_or_else(|| invalid("missing marker role"))?;
            validate_digest(&g.challenge)?;
            ensure(
                g.role == role
                    && g.volume_id == volume(role)?
                    && g.content_sha256 == format!("{:x}", Sha256::digest(g.body())),
                "different role marker or content",
            )?;
        }
        ensure(
            s.markers["scratch"].challenge != s.markers["publication"].challenge,
            "marker challenges must be separate",
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consume {
    pub role: String,
    pub release: Release,
    pub request_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub role: String,
    pub consumption_command_id: String,
    pub consumption_request_sha256: String,
    pub original: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub ledger: ExecutionLedger,
    pub consumption_request_sha256: String,
    pub incomplete_observation_sha256: Option<String>,
    pub verified_observation_sha256: Option<String>,
    pub terminal: Option<Value>,
    pub uncertain: bool,
    pub consumption_head: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub release: Release,
    pub actions: BTreeMap<String, Action>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uncertain {
    pub role: String,
    pub consumption_command_id: String,
    pub consumption_request_sha256: String,
    pub reason: String,
}
impl Enrollment {
    pub fn verified_setup_step(&self, step: effect::Step) -> bool {
        let role = match step {
            effect::Step::Prepare => "prepare",
            effect::Step::Verify => "verify",
            _ => return false,
        };
        self.actions
            .get(role)
            .and_then(|a| a.terminal.as_ref())
            .is_some_and(|t| t["success"] == true)
    }
}
pub fn validate_command(c: &Envelope, release: &Release) -> Result<(), LabError> {
    release.validate()?;
    validate(c)?;
    if is_consume(&c.command_type) {
        let q: Consume = payload(&c.payload)?;
        ensure(
            &q.release == release,
            "request uses a different enrolled release",
        )?;
    }
    if c.command_type == OBSERVE {
        let q: Observation = payload(&c.payload)?;
        ensure(
            q.original["selection_sha256"] == release.selection_sha256,
            "observation belongs to a different marker selection",
        )?;
    }
    if c.command_type == CPU_OBSERVE {
        let q: Observation = payload(&c.payload)?;
        cpu_terminal(release, &q)?;
    }
    Ok(())
}
fn cpu_terminal(release: &Release, q: &Observation) -> Result<Value, LabError> {
    let x = release.cpu_request(&q.role)?;
    effect::mount_wire::verify_workspace(
        &q.original,
        &q.role,
        &release.cpu.input_sha256,
        &x.guest_sha256,
        &x.request_sha256,
        x.request_bytes,
    )
}
pub(super) fn validate(c: &Envelope) -> Result<(), LabError> {
    validate_digest(c.expected_head.as_deref().unwrap_or_default())?;
    match c.command_type.as_str() {
        CONSUME | CPU_CONSUME => {
            let q: Consume = payload(&c.payload)?;
            q.release.validate()?;
            ensure(
                (c.command_type == CPU_CONSUME) == cpu(&q.role),
                "incorrect operation family",
            )?;
            ensure(
                c.command_id == consume_id(&q.role)
                    && c.preconditions.len() == 3
                    && [KEY, "lab:control", "budget:legacy"]
                        .iter()
                        .all(|k| c.preconditions.get(*k).is_some_and(|v| *v > 0))
                    && q.release.selected_request(&q.role)? == q.request_sha256,
                "different marker claim",
            )
        }
        OBSERVE | CPU_OBSERVE => {
            let q: Observation = payload(&c.payload)?;
            if !cpu(&q.role) {
                volume(&q.role)?;
            }
            let name = prefix(&q.role);
            let valid_id = c.command_id == format!("{name}-{}-observed-01", q.role)
                || (!cpu(&q.role) && c.command_id == format!("{name}-{}-incomplete-01", q.role));
            ensure(
                valid_id && (c.command_type == CPU_OBSERVE) == cpu(&q.role),
                "different collection identity",
            )?;
            validate_digest(&q.consumption_request_sha256)?;
            ensure(
                q.consumption_command_id == consume_id(&q.role)
                    && c.preconditions.len() == 1
                    && c.preconditions.get(KEY).is_some_and(|v| *v > 0)
                    && canonical_record_bytes(&q.original)?.len()
                        <= if cpu(&q.role) { 65536 } else { 16384 },
                "different marker collection",
            )
        }
        NOTE => {
            let q: Uncertain = payload(&c.payload)?;
            if !cpu(&q.role) {
                volume(&q.role)?;
            }
            validate_digest(&q.consumption_request_sha256)?;
            ensure(
                q.reason == "incomplete_observation"
                    && q.consumption_command_id == consume_id(&q.role)
                    && c.command_id == format!("{}-{}-uncertain-01", prefix(&q.role), q.role)
                    && c.preconditions.len() == 1
                    && c.preconditions.get(KEY).is_some_and(|v| *v > 0),
                "different uncertainty record",
            )
        }
        _ => Err(invalid("unsupported corrected setup command")),
    }
}

pub(super) fn window(c: &Envelope, r: &impl StateReader) -> Result<(u64, u64), LabError> {
    let q: Consume = payload(&c.payload)?;
    let d = current(r)?.ok_or_else(|| conflict("missing OLMo allocation"))?;
    ensure(
        q.release.valid_from_unix_seconds >= d.allocation.valid_from_unix_seconds
            && q.release.valid_until_unix_seconds <= d.allocation.valid_until_unix_seconds,
        "marker release exceeds allocation interval",
    )?;
    Ok((
        q.release.valid_from_unix_seconds,
        q.release.valid_until_unix_seconds,
    ))
}

fn row_presence(own_volume: &str, grant: &Grant, row: &Value, own: bool) -> Result<bool, LabError> {
    let paths = effect::marker_requests(own_volume, &grant.name(), &grant.body());
    let mut expected = json!({"method":"VolumeGetFile2","volume_id":own_volume,"path":format!("/{}",grant.name()),
                            "request_sha256":paths.1,"state":"absent","grpc_status":"NOT_FOUND"});
    if row == &expected {
        return Ok(false);
    }
    ensure(own, "crossed volume marker")?;
    let frame = row["response_sha256"].as_str().unwrap_or_default();
    validate_digest(frame)?;
    expected.as_object_mut().unwrap().remove("grpc_status");
    expected["state"] = json!("present");
    expected["response_sha256"] = json!(frame);
    expected["content_sha256"] = json!(grant.content_sha256);
    expected["size_bytes"] = json!(grant.body().len());
    ensure(row == &expected, "marker readback bytes or path differ")?;
    Ok(true)
}

fn readback(enrolled: &Enrollment, q: &Observation) -> Result<bool, LabError> {
    let release = &enrolled.release;
    let grants = &release.selection.markers;
    let rows = &q.original["roles"];
    ensure(
        rows.as_object().is_some_and(|r| r.len() == 2),
        "expected both volume probes",
    )?;
    let mut verified = BTreeMap::new();
    for role in ROLES {
        let g = &grants[role];
        let other = &grants[if role == "scratch" {
            "publication"
        } else {
            "scratch"
        }];
        let row = &rows[role];
        let intended = row["intent_recorded"]
            .as_bool()
            .ok_or_else(|| invalid("missing marker intent observation"))?;
        let ack = row["commit_acknowledged"]
            .as_bool()
            .ok_or_else(|| invalid("missing marker acknowledgment observation"))?;
        let present = row_presence(&g.volume_id, g, &row["own"], true)?;
        row_presence(&g.volume_id, other, &row["foreign"], false)?;
        ensure(
            row.as_object().is_some_and(|r| r.len() == 4)
                && (!present && !ack || intended)
                && (!intended || enrolled.actions.contains_key(role)),
            "unattributed marker readback",
        )?;
        verified.insert(role, present && intended);
    }
    let both = verified.values().all(|ok| *ok);
    let expected = json!({"schema":"olmo-volume-marker-readback/1","selection_sha256":release.selection_sha256,
        "workspace_id_sha256":effect::WORKSPACE_SHA,"roles":rows,"state":if both{"both_verified"}else{"incomplete"},
        "grants":if both {to_value(grants)?} else {Value::Null}});
    ensure(
        q.original == expected && rows[&q.role]["intent_recorded"] == true,
        "different observation scope",
    )?;
    Ok(verified[q.role.as_str()])
}

pub(super) fn transition(
    c: &Envelope,
    r: &impl StateReader,
    entity: Entity,
    mut d: Data,
) -> Result<Transition, LabError> {
    let mut writes = Vec::new();
    let outcome = if is_consume(&c.command_type) {
        let q: Consume = payload(&c.payload)?;
        let a = &q.release;
        window(c, r)?;
        ensure(
            d.activation_id == active(r)?
                && d.allocation.scope_sha256 == SCOPE
                && d.allocation.generation == a.generation
                && d.allocation.budget_approval_sha256 == a.budget_approval_sha256
                && ROLES.iter().all(|role| {
                    d.volume_ids.get(*role) == Some(&a.selection.markers[*role].volume_id)
                }),
            "enrolled activation, funds or previously established volumes differ",
        )?;
        let cost = if cpu(&q.role) {
            CPU_EACH
        } else {
            a.reservation_per_role_nano_usd
        };
        let stage = d.add_contributions(IndexedBudget::empty())?;
        let committed = stage
            .reserved_nano_usd
            .get()
            .checked_add(stage.spent_nano_usd.get())
            .and_then(|x| x.checked_add(i128::from(cost)))
            .ok_or_else(|| conflict("invalid OLMo stage total"))?;
        ensure(
            committed <= 30_000_000_000,
            "OLMo setup exceeds the existing stage ceiling",
        )?;
        let state = d.volume_markers.get_or_insert_with(|| Enrollment {
            release: a.clone(),
            actions: BTreeMap::new(),
        });
        ensure(
            state.release == *a && !state.actions.contains_key(&q.role),
            "different release or consumed role",
        )?;
        let ready = match q.role.as_str() {
            "scratch" => state.actions.is_empty(),
            "publication" => state
                .actions
                .get("scratch")
                .is_some_and(|a| a.verified_observation_sha256.is_some()),
            "prepare" => state
                .actions
                .get("publication")
                .is_some_and(|a| a.verified_observation_sha256.is_some()),
            "verify" => state.verified_setup_step(effect::Step::Prepare),
            _ => false,
        };
        ensure(
            ready
                && state
                    .actions
                    .values()
                    .all(|a| !a.uncertain && a.incomplete_observation_sha256.is_none()),
            "previous corrected step unfinished, failed or uncertain",
        )?;
        let (be, mut b) = execution::budget(r, "legacy")?;
        ensure(
            b.approval_sha256 == a.budget_approval_sha256,
            "different budget approval",
        )?;
        let amount = account(Money::new(cost))?;
        account(
            account(accounting::indexed_budget_totals(&b.authority, &b.totals))?
                .check_reservation(amount),
        )?;
        let queued = account(accounting::new_first_execution(
            format!("{}-{}", prefix(&q.role), q.role),
            c.command_id.clone(),
            amount,
        ))?;
        let ledger = account(accounting::project_first_start_consumed(&account(
            accounting::project_first_claim(&queued),
        )?))?;
        b.totals = account(accounting::replace_contribution(
            &b.totals,
            None,
            Some(&account(accounting::execution_contribution(&ledger))?),
        ))?;
        state.actions.insert(
            q.role.clone(),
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
        writes.push(changed(be, to_value(b)?)?);
        if cpu(&q.role) {
            json!({"role":q.role,"selection_sha256":a.selection_sha256,"request_sha256":q.request_sha256,"guest_sha256":a.cpu_request(&q.role)?.guest_sha256,"input_sha256":a.cpu.input_sha256,"reservation_nano_usd":cost,"maximum_provider_starts":1})
        } else {
            json!({"role":q.role,"selection_sha256":a.selection_sha256,"request_sha256":q.request_sha256,
               "volume_id":a.selection.markers[&q.role].volume_id,"reservation_nano_usd":a.reservation_per_role_nano_usd,
               "maximum_file_creations":1})
        }
    } else if c.command_type == NOTE {
        let q: Uncertain = payload(&c.payload)?;
        let state = d
            .volume_markers
            .as_mut()
            .ok_or_else(|| conflict("no corrected stage"))?;
        let action = state
            .actions
            .get_mut(&q.role)
            .ok_or_else(|| conflict("no such corrected attempt"))?;
        ensure(
            action.consumption_request_sha256 == q.consumption_request_sha256
                && action.terminal.is_none()
                && action.verified_observation_sha256.is_none()
                && !action.uncertain,
            "different or closed attempt",
        )?;
        if cpu(&q.role) {
            action.consumption_head = Some(
                r.entity_source_head(KEY, CPU_CONSUME)?
                    .ok_or_else(|| conflict("CPU consume head missing"))?,
            );
        }
        action.uncertain = true;
        json!({"role":q.role,"state":"uncertain","operator_observation_sha256":Value::Null,"cost_settled":false,"holds_released":false})
    } else if c.command_type == CPU_OBSERVE {
        let q: Observation = payload(&c.payload)?;
        let state = d
            .volume_markers
            .as_mut()
            .ok_or_else(|| conflict("no corrected stage"))?;
        let terminal = cpu_terminal(&state.release, &q)?;
        ensure(
            !["sb-iPHHYYzUxHfDEcbvxrK5Ac"].contains(&terminal["sandbox_id"].as_str().unwrap_or(""))
                && terminal["task_id"] != "ta-01M8F3AW7GYM795VNGX7Y5A3RS"
                && state
                    .actions
                    .values()
                    .filter_map(|a| a.terminal.as_ref())
                    .all(|t| {
                        t["task_id"] != terminal["task_id"]
                            && t["sandbox_id"] != terminal["sandbox_id"]
                    }),
            "CPU task or sandbox already used",
        )?;
        let action = state
            .actions
            .get_mut(&q.role)
            .ok_or_else(|| conflict("unconsumed CPU role"))?;
        let source = match action.consumption_head.clone() {
            Some(s) => s,
            None => r
                .entity_source_head(KEY, CPU_CONSUME)?
                .ok_or_else(|| conflict("CPU consume head missing"))?,
        };
        ensure(
            q.original["consumption_head"] == source
                && action.consumption_request_sha256 == q.consumption_request_sha256
                && action.terminal.is_none(),
            "different or closed CPU attempt",
        )?;
        let success = terminal["success"] == true;
        let before = account(accounting::execution_contribution(&action.ledger))?;
        action.ledger = account(accounting::project_remote_collection(
            &action.ledger,
            &q.consumption_command_id,
            if success {
                accounting::Status::Completed
            } else {
                accounting::Status::Failed
            },
            false,
        ))?;
        ensure(
            account(accounting::execution_contribution(&action.ledger))? == before,
            "CPU observation changed hold",
        )?;
        let digest = reserved_paid::digest(&q.original)?;
        if success {
            action.verified_observation_sha256 = Some(digest.clone());
        }
        action.terminal = Some(terminal);
        action.consumption_head = Some(source);
        json!({"role":q.role,"state":if success{"observed"}else{"failed"},"operator_observation_sha256":digest,"cost_settled":false,"holds_released":false})
    } else {
        let q: Observation = payload(&c.payload)?;
        let state = d
            .volume_markers
            .as_mut()
            .ok_or_else(|| conflict("no marker selection consumed"))?;
        let present = readback(state, &q)?;
        if present && q.role == "publication" {
            ensure(
                q.original["state"] == "both_verified",
                "both exact marker bytes must still exist",
            )?;
        }
        let status = if present { "observed" } else { "incomplete" };
        ensure(
            c.command_id == format!("olmo-volume-marker-{}-{status}-01", q.role),
            "different observation command identity",
        )?;
        let action = state
            .actions
            .get_mut(&q.role)
            .ok_or_else(|| conflict("no such marker attempt"))?;
        ensure(
            action.consumption_request_sha256 == q.consumption_request_sha256
                && action.verified_observation_sha256.is_none(),
            "wrong or terminal marker attempt",
        )?;
        let digest = reserved_paid::digest(&q.original)?;
        if present {
            let before = account(accounting::execution_contribution(&action.ledger))?;
            action.ledger = account(accounting::project_remote_collection(
                &action.ledger,
                &q.consumption_command_id,
                accounting::Status::Completed,
                false,
            ))?;
            ensure(
                account(accounting::execution_contribution(&action.ledger))? == before,
                "observation changed financial hold",
            )?;
            action.verified_observation_sha256 = Some(digest.clone());
            if q.original["roles"][&q.role]["commit_acknowledged"] != true {
                action.uncertain = true;
            }
        } else {
            ensure(
                action.incomplete_observation_sha256.is_none(),
                "incomplete observation already retained",
            )?;
            action.incomplete_observation_sha256 = Some(digest.clone());
        }
        json!({"role":q.role,"state":status,"operator_observation_sha256":digest,"cost_settled":false,"holds_released":false})
    };
    writes.push(changed(entity, to_value(d)?)?);
    Ok(Transition { writes, outcome })
}
