//! A separately enrolled prepare/verify pair. A release defines the two immutable
//! operations; the original preparation, its unused verifier, and their costs stay intact.
use super::*;
use volume_markers::{Action, CpuRelease, CpuRequest, Observation, Uncertain};

pub const CONSUME: &str = "olmo_setup.consume_bound_workspace";
pub const NOTE: &str = "olmo_setup.note_bound_workspace";
pub const OBSERVE: &str = "olmo_setup.observe_bound_workspace";
pub const ROLES: [&str; 2] = ["prepare", "verify"];
pub const GUEST_SHA: &str = "22ec1b2b97f854de223b9f510d6d3650e57b4c57736ea2bf85879f34f48a0d39";
pub const INPUT_SHA: &str = "dbb70c041e7e856edb61ff375e8fe0c967067d9afdfd54f51bb876581da946d3";
const GENERATED_GUEST: &str = "c0400c1aced473a73e33f40bae569f19614d9d38f780c063d32953368523b7bb";
const GENERATED_INPUT: &str = "2159de9388df4792856fd975d74c29f024f711eea51cbc35c4bfdfec8978ac8c";

pub(crate) fn request_name_prefix(guest: &str, input: &str) -> Result<&'static str, LabError> {
    match (guest, input) {
        (GUEST_SHA, INPUT_SHA) => Ok("olmo-mode-setup"),
        (GENERATED_GUEST, GENERATED_INPUT) => Ok("olmo-mode-fixture"),
        _ => Err(invalid("unqualified workspace launcher or grant input")),
    }
}

fn require(ok: bool, reason: &'static str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict(reason))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema: String,
    pub generation: String,
    pub budget_approval_sha256: String,
    pub marker_selection_sha256: String,
    pub marker_sha256s: [String; 2],
    pub predecessor_sequence: u64,
    pub predecessor_command_id: String,
    pub predecessor_head: String,
    pub predecessor_request_sha256: String,
    pub predecessor_observation_sha256: String,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
    pub cpu: CpuRelease,
}

impl Release {
    pub fn validate(&self) -> Result<(), LabError> {
        require(
            self.schema == "olmo-public-workspace-release/2"
                && self.generation == mount_layout::GENERATION
                && self.predecessor_sequence == 1422
                && self.predecessor_command_id == marker_observation::OBSERVE_ID
                && self.marker_sha256s[0] != self.marker_sha256s[1]
                && self
                    .valid_until_unix_seconds
                    .checked_sub(self.valid_from_unix_seconds)
                    .is_some_and(|n| (1..=86_400).contains(&n))
                && self.cpu.prepare.request_sha256 != self.cpu.verify.request_sha256
                && self.cpu.prepare.guest_sha256 == self.cpu.verify.guest_sha256,
            "different workspace profile, role pair, origin or window",
        )?;
        request_name_prefix(&self.cpu.prepare.guest_sha256, &self.cpu.input_sha256)?;
        for digest in [
            &self.marker_selection_sha256,
            &self.budget_approval_sha256,
            &self.marker_sha256s[0],
            &self.marker_sha256s[1],
            &self.predecessor_head,
            &self.predecessor_request_sha256,
            &self.predecessor_observation_sha256,
            &self.cpu.input_sha256,
            &self.cpu.sender_sha256,
            &self.cpu.prepare.guest_sha256,
        ] {
            validate_digest(digest)?;
        }
        for action in [&self.cpu.prepare, &self.cpu.verify] {
            validate_digest(&action.request_sha256)?;
            require(
                (1..=24_576).contains(&action.request_bytes),
                "workspace request exceeds its bound",
            )?;
        }
        Ok(())
    }
    /// A generated SDK request can qualify the reducer but cannot be installed on the host.
    pub fn validate_production(&self) -> Result<(), LabError> {
        self.validate()?;
        require(
            self.cpu.prepare.guest_sha256 == GUEST_SHA && self.cpu.input_sha256 == INPUT_SHA,
            "host workspace release requires the original grants and production launcher",
        )
    }
    pub fn sha256(&self) -> Result<String, LabError> {
        reserved_paid::digest(self)
    }
    pub fn request(&self, role: &str) -> Result<&CpuRequest, LabError> {
        match role {
            "prepare" => Ok(&self.cpu.prepare),
            "verify" => Ok(&self.cpu.verify),
            _ => Err(invalid("unknown workspace role")),
        }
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
pub struct Enrollment {
    pub release: Release,
    pub actions: BTreeMap<String, Action>,
}
impl Enrollment {
    pub fn verified(&self, role: &str) -> bool {
        self.actions.get(role).is_some_and(|a| {
            !a.uncertain
                && a.verified_observation_sha256.is_some()
                && a.terminal.as_ref().is_some_and(|t| t["success"] == true)
        })
    }
}

pub fn id(release_sha256: &str, role: &str, action: &str) -> String {
    format!("olmo-ws-{release_sha256}-{role}-{action}")
}
pub fn release_from_owner<'a>(role: &str, owner: &'a str) -> Result<&'a str, LabError> {
    require(ROLES.contains(&role), "unselected workspace role")?;
    let digest = owner
        .strip_prefix("olmo-ws-")
        .and_then(|rest| rest.strip_suffix(&format!("-{role}-consume")))
        .ok_or_else(|| invalid("different workspace owner"))?;
    validate_digest(digest)?;
    Ok(digest)
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | NOTE | OBSERVE)
}

pub fn validate(c: &Envelope) -> Result<(), LabError> {
    validate_digest(c.expected_head.as_deref().unwrap_or_default())?;
    let keys: &[&str] = if c.command_type == CONSUME {
        &[KEY, "budget:legacy", "lab:control"]
    } else {
        &[KEY]
    };
    require(
        c.preconditions.len() == keys.len()
            && keys
                .iter()
                .all(|k| c.preconditions.get(*k).is_some_and(|v| *v > 0)),
        "wrong workspace preconditions",
    )?;
    let role = c.payload["role"].as_str().unwrap_or_default();
    require(ROLES.contains(&role), "unexpected workspace role")?;
    let expected = match c.command_type.as_str() {
        CONSUME => {
            let q: Consume = payload(&c.payload)?;
            q.release.validate()?;
            require(
                q.request_sha256 == q.release.request(role)?.request_sha256
                    && (role != "prepare"
                        || c.expected_head.as_ref() == Some(&q.release.predecessor_head)),
                "different workspace request or origin",
            )?;
            id(&q.release.sha256()?, role, "consume")
        }
        NOTE | OBSERVE => {
            let sha = release_from_owner(
                role,
                c.payload["consumption_command_id"]
                    .as_str()
                    .unwrap_or_default(),
            )?;
            validate_digest(
                c.payload["consumption_request_sha256"]
                    .as_str()
                    .unwrap_or_default(),
            )?;
            if c.command_type == NOTE {
                let q: Uncertain = payload(&c.payload)?;
                require(
                    q.reason == "incomplete_observation",
                    "unexpected workspace uncertainty reason",
                )?;
                id(sha, role, "uncertain")
            } else {
                let q: Observation = payload(&c.payload)?;
                validate_digest(q.original["consumption_head"].as_str().unwrap_or_default())?;
                require(
                    canonical_record_bytes(&q.original)?.len() <= 131_072,
                    "oversized workspace terminal",
                )?;
                id(sha, role, "observed")
            }
        }
        _ => return Err(invalid("unsupported bound workspace command")),
    };
    require(
        c.command_id == expected,
        "workspace command differs from enrolled identity",
    )
}

pub fn bound_terminal(
    release: &Release,
    observation: &Observation,
    consumption_head: &str,
) -> Result<Value, LabError> {
    let role = &observation.role;
    require(
        observation.consumption_command_id == id(&release.sha256()?, role, "consume")
            && observation.original["consumption_head"] == consumption_head,
        "different workspace result owner",
    )?;
    effect::mount_wire::verify_protected_workspace(
        &observation.original,
        role,
        &release.cpu.input_sha256,
        &release.marker_sha256s,
        release.request(role)?,
    )
}

pub fn prior(d: &Data, release: &Release) -> Result<(), LabError> {
    release.validate()?;
    let earlier = d
        .public_workspace
        .as_ref()
        .ok_or_else(|| conflict("earlier preparation missing"))?;
    public_workspace::prior(d, &earlier.release)?;
    let diagnostic = d
        .marker_observation
        .as_ref()
        .ok_or_else(|| conflict("workspace marker observation missing"))?;
    let terminal = diagnostic
        .action
        .terminal
        .as_ref()
        .ok_or_else(|| conflict("marker measurement outstanding"))?;
    let grants = &d
        .volume_markers
        .as_ref()
        .ok_or_else(|| conflict("marker enrollment missing"))?
        .release
        .selection
        .markers;
    let roles = terminal["report"]["roles"]
        .as_array()
        .ok_or_else(|| invalid("missing measured markers"))?;
    let expected_modes = roles.len() == 2 && roles.iter().zip([("scratch",118),("publication",122)])
        .all(|(row,(name,size))| row["role"] == name && row["outcome"] == "metadata_observed"
            && row["parent"] == json!({"uid":0,"gid":0,"mode":493,"vfs_readonly":false})
            && row["marker"] == json!({"uid":0,"gid":0,"type":"regular","nlink":1,"mode":438,"size":size,
                "original_checks":{"regular":true,"single_link":true,"uid_zero":true,"protected_mode":false,"expected_size":true}}));
    require(
        expected_modes
            && STAGES[..4]
                .iter()
                .all(|stage| d.actions.iter().any(|a| a.step == *stage && d.observed(a)))
            && ["scratch", "publication"]
                .iter()
                .zip(&release.marker_sha256s)
                .all(|(role, pin)| grants.get(*role).is_some_and(|g| &g.content_sha256 == pin))
            && terminal["success"] == true
            && terminal["setup_credit"] == false
            && terminal["measurement_status"] == "both_roles_observed"
            && terminal["original_sha256"] == release.predecessor_observation_sha256
            && !diagnostic.action.uncertain
            && diagnostic.action.verified_observation_sha256.as_ref()
                == Some(&release.predecessor_observation_sha256)
            && diagnostic.release.marker_selection_sha256 == release.marker_selection_sha256
            && diagnostic.release.marker_sha256s == release.marker_sha256s
            && earlier.release.generation == release.generation
            && earlier.release.cpu.input_sha256 == release.cpu.input_sha256
            && earlier.release.marker_selection_sha256 == release.marker_selection_sha256
            && earlier.release.budget_approval_sha256 == release.budget_approval_sha256
            && earlier.actions.len() == 1
            && earlier
                .actions
                .get("prepare")
                .and_then(|a| a.terminal.as_ref())
                .is_some_and(marker_observation::previous_failure)
            && d.allocation.valid_from_unix_seconds <= release.valid_from_unix_seconds
            && d.allocation.valid_until_unix_seconds >= release.valid_until_unix_seconds,
        "different original grants, preparation, measurement or funding interval",
    )
}

pub(super) fn transition(
    c: &Envelope,
    r: &impl StateReader,
    entity: Entity,
    mut d: Data,
) -> Result<Transition, LabError> {
    let mut writes = Vec::new();
    let role = c.payload["role"]
        .as_str()
        .ok_or_else(|| invalid("missing workspace role"))?;
    let outcome = if c.command_type == CONSUME {
        let q: Consume = payload(&c.payload)?;
        let release_sha256 = q.release.sha256()?;
        prior(&d, &q.release)?;
        require(
            required(r, "lab:control")?.data == json!({"paused":true})
                && d.activation_id == activation::require_active(r)?.map(|(_, a)| a.activation_id),
            "workspace capability or current activation differs",
        )?;
        if role == "prepare" {
            require(
                d.bound_workspaces.is_empty()
                    && r.entity_source_head(KEY, marker_observation::OBSERVE)?
                        .as_ref()
                        == Some(&q.release.predecessor_head),
                "workspace prepare already issued or origin differs",
            )?;
        } else {
            require(d.bound_workspaces.get(&release_sha256).is_some_and(|s| s.release == q.release && s.verified("prepare") && !s.actions.contains_key("verify")),
                "verification requires this release's completed preparation and unused verification")?;
        }
        let execution_id = format!("olmo-ws-{release_sha256}-{role}");
        let (budget, ledger) = public_workspace::reserve_cpu(
            c,
            r,
            &d,
            &q.release.budget_approval_sha256,
            execution_id.clone(),
        )?;
        writes.push(budget);
        let result = json!({"role":role,"release_sha256":release_sha256,"execution_id":execution_id,"attempt_id":c.command_id,
            "request_sha256":q.request_sha256,"guest_sha256":q.release.request(role)?.guest_sha256,"input_sha256":q.release.cpu.input_sha256,
            "reservation_nano_usd":CPU_EACH,"maximum_provider_starts":1});
        let entry = d
            .bound_workspaces
            .entry(release_sha256)
            .or_insert_with(|| Enrollment {
                release: q.release,
                actions: BTreeMap::new(),
            });
        entry.actions.insert(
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
        result
    } else {
        let owner = c.payload["consumption_command_id"]
            .as_str()
            .unwrap_or_default();
        let sha = release_from_owner(role, owner)?;
        let stage = d
            .bound_workspaces
            .get(sha)
            .ok_or_else(|| conflict("workspace release was never consumed"))?;
        let action = stage
            .actions
            .get(role)
            .ok_or_else(|| conflict("workspace role never consumed"))?;
        require(
            action.terminal.is_none()
                && c.payload["consumption_request_sha256"] == action.consumption_request_sha256,
            "workspace collection differs from its retained attempt",
        )?;
        let head = action
            .consumption_head
            .clone()
            .or(r.entity_source_head(KEY, CONSUME)?)
            .ok_or_else(|| conflict("workspace consumption head unavailable"))?;
        let terminal = if c.command_type == OBSERVE {
            let t = bound_terminal(&stage.release, &payload(&c.payload)?, &head)?;
            let crossed = |old: &Value| {
                t["sandbox_id"] == old["sandbox_id"] || t["task_id"] == old["task_id"]
            };
            require(
                !marker_observation::reused_job(&d, &t)
                    && !d
                        .marker_observation
                        .iter()
                        .filter_map(|s| s.action.terminal.as_ref())
                        .any(crossed)
                    && !d
                        .bound_workspaces
                        .values()
                        .flat_map(|s| s.actions.values())
                        .filter_map(|a| a.terminal.as_ref())
                        .any(crossed),
                "workspace worker identity reused across jobs",
            )?;
            Some(t)
        } else {
            None
        };
        let a = d
            .bound_workspaces
            .get_mut(sha)
            .and_then(|s| s.actions.get_mut(role))
            .ok_or_else(|| conflict("workspace role missing"))?;
        a.consumption_head = Some(head);
        let status = if let Some(t) = terminal {
            let ok = t["success"] == true;
            a.verified_observation_sha256 = Some(reserved_paid::digest(&c.payload["original"])?);
            a.terminal = Some(t);
            a.uncertain = false;
            if ok {
                accounting::Status::Completed
            } else {
                accounting::Status::Failed
            }
        } else {
            require(!a.uncertain, "workspace uncertainty already recorded")?;
            a.uncertain = true;
            a.incomplete_observation_sha256 = Some(request_hash(c)?);
            accounting::Status::Uncertain
        };
        let before = account(accounting::execution_contribution(&a.ledger))?;
        a.ledger = account(accounting::project_remote_collection(
            &a.ledger, owner, status, false,
        ))?;
        require(
            account(accounting::execution_contribution(&a.ledger))? == before,
            "collection changed a workspace hold",
        )?;
        json!({"role":role,"release_sha256":sha,"terminal":a.terminal,"uncertain":a.uncertain,"cost_settled":false,"holds_released":false})
    };
    writes.push(changed(entity, to_value(d)?)?);
    Ok(Transition { writes, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Release, Value) {
        let frames: Value = serde_json::from_str(include_str!(
            "../../lab-store/tests/fixtures/olmo_bound_workspace_generated_v2.json"
        ))
        .unwrap();
        let req = |role: &str| CpuRequest {
            request_sha256: frames[role]["request_sha256"].as_str().unwrap().into(),
            guest_sha256: frames[role]["guest_sha256"].as_str().unwrap().into(),
            request_bytes: frames[role]["create_proof"]["request_hex"]
                .as_str()
                .unwrap()
                .len()
                / 2,
        };
        let release = Release {
            schema: "olmo-public-workspace-release/2".into(),
            generation: mount_layout::GENERATION.into(),
            budget_approval_sha256: "a".repeat(64),
            marker_selection_sha256: "b".repeat(64),
            marker_sha256s: [0, 1].map(|i| {
                frames["prepare"]["report"]["protected_markers"][i]["content_sha256"]
                    .as_str()
                    .unwrap()
                    .into()
            }),
            predecessor_sequence: 1422,
            predecessor_command_id: marker_observation::OBSERVE_ID.into(),
            predecessor_head: "c".repeat(64),
            predecessor_request_sha256: "d".repeat(64),
            predecessor_observation_sha256: "e".repeat(64),
            valid_from_unix_seconds: 1,
            valid_until_unix_seconds: 50,
            cpu: CpuRelease {
                input_sha256: GENERATED_INPUT.into(),
                sender_sha256: "f".repeat(64),
                prepare: req("prepare"),
                verify: req("verify"),
            },
        };
        (release, frames)
    }

    #[test]
    fn bound_workspace_distinguishes_production_from_fixed_offline_fixture() {
        let (mut r, _) = fixture();
        r.validate().unwrap();
        assert!(r.validate_production().is_err());
        let original = r.sha256().unwrap();
        r.cpu.input_sha256 = INPUT_SHA.into();
        assert!(r.validate().is_err());
        r.cpu.prepare.guest_sha256 = GUEST_SHA.into();
        assert!(r.validate().is_err());
        r.cpu.verify.guest_sha256 = GUEST_SHA.into();
        r.validate_production().unwrap();
        assert_ne!(original, r.sha256().unwrap());
        r.predecessor_sequence -= 1;
        assert!(r.validate().is_err());
    }

    #[test]
    fn bound_workspace_command_identity_follows_release_role_and_predecessor() {
        let (r, _) = fixture();
        let sha = r.sha256().unwrap();
        let mut c = Envelope {
            schema_version: 2,
            command_type: CONSUME.into(),
            command_id: id(&sha, "prepare", "consume"),
            expected_head: Some(r.predecessor_head.clone()),
            preconditions: [KEY, "lab:control", "budget:legacy"]
                .map(|k| (k.into(), 1))
                .into(),
            payload: json!({"release":r,"role":"prepare","request_sha256":r.cpu.prepare.request_sha256}),
        };
        validate(&c).unwrap();
        assert_eq!(release_from_owner("prepare", &c.command_id).unwrap(), sha);
        assert!(release_from_owner("verify", &c.command_id).is_err());
        c.payload["release"]["valid_until_unix_seconds"] = json!(51);
        assert!(validate(&c).is_err());
        c.payload["release"]["valid_until_unix_seconds"] = json!(50);
        c.expected_head = Some("0".repeat(64));
        assert!(validate(&c).is_err());
        c.expected_head = Some(r.predecessor_head.clone());
        c.command_id = public_workspace::id("prepare", "consume");
        assert!(validate(&c).is_err());
    }

    #[test]
    fn bound_workspace_reopens_both_generated_stdout_and_exact_sdk_transcripts() {
        let (r, frames) = fixture();
        for role in ROLES {
            let mut obs = Observation {
                role: role.into(),
                consumption_command_id: id(&r.sha256().unwrap(), role, "consume"),
                consumption_request_sha256: "1".repeat(64),
                original: frames[role].clone(),
            };
            let head = obs.original["consumption_head"]
                .as_str()
                .unwrap()
                .to_owned();
            let result = bound_terminal(&r, &obs, &head).unwrap();
            assert_eq!(result["success"], true);
            assert_eq!(
                result["report"]["protected_markers"],
                frames["prepare"]["report"]["protected_markers"]
            );
            assert!(bound_terminal(&r, &obs, &"0".repeat(64)).is_err());
            let mut wrong = r.clone();
            wrong.marker_sha256s.swap(0, 1);
            obs.consumption_command_id = id(&wrong.sha256().unwrap(), role, "consume");
            assert!(bound_terminal(&wrong, &obs, &head).is_err());
            obs.consumption_command_id = id(&r.sha256().unwrap(), role, "consume");
            obs.original["report"]["protected_markers"][0]["mode"] = json!(438);
            assert!(bound_terminal(&r, &obs, &head).is_err());
        }
    }
}
