//! A single supervised measurement of the failed preparation's two markers.
//! The operational receipt does not qualify either of the remaining setup steps.
use super::*;
use effect::mount_wire::{verify_marker_metadata, MarkerMetadataBinding};
use volume_markers::{Action, Observation, Uncertain};

pub const ROLE: &str = "marker_metadata";
pub const GUEST_SHA: &str = "793a7cf6437cd4a5bf41881eb4ba566947983a6e5323306e4f86cad6a5e381fd";
pub const CONSUME: &str = "olmo_setup.consume_marker_observation";
pub const NOTE: &str = "olmo_setup.note_marker_observation";
pub const OBSERVE: &str = "olmo_setup.observe_marker_observation";
pub const CONSUME_ID: &str = "olmo-marker-metadata-consume-01";
pub const NOTE_ID: &str = "olmo-marker-metadata-uncertain-01";
pub const OBSERVE_ID: &str = "olmo-marker-metadata-observed-01";
pub const IDS: [&str; 3] = [CONSUME_ID, NOTE_ID, OBSERVE_ID];
pub const EXECUTION: &str = "olmo-marker-metadata";

fn require(ok: bool, reason: &'static str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict(reason))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema: String,
    pub generation: String,
    pub budget_approval_sha256: String,
    pub marker_selection_sha256: String,
    pub marker_sha256s: [String; 2],
    pub predecessor_head: String,
    pub predecessor_command_id: String,
    pub predecessor_request_sha256: String,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
    pub guest_sha256: String,
    pub request_sha256: String,
    pub request_bytes: usize,
}

impl Release {
    pub fn validate(&self) -> Result<(), LabError> {
        for digest in [
            &self.budget_approval_sha256,
            &self.marker_selection_sha256,
            &self.marker_sha256s[0],
            &self.marker_sha256s[1],
            &self.predecessor_head,
            &self.predecessor_request_sha256,
            &self.request_sha256,
        ] {
            validate_digest(digest)?;
        }
        require(
            self.schema == "olmo-marker-metadata-release/1"
                && self.generation == mount_layout::GENERATION
                && self.predecessor_command_id == public_workspace::id("prepare", "observed")
                && self.guest_sha256 == GUEST_SHA
                && self.marker_sha256s[0] != self.marker_sha256s[1]
                && (1..=16_384).contains(&self.request_bytes)
                && self
                    .valid_until_unix_seconds
                    .checked_sub(self.valid_from_unix_seconds)
                    .is_some_and(|n| (1..=86_400).contains(&n)),
            "different marker guest, predecessor identity or release bounds",
        )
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
    pub action: Action,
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
                .all(|k| c.preconditions.get(*k).is_some_and(|v| *v > 0))
            && c.payload["role"] == ROLE,
        "different marker role or version preconditions",
    )?;
    match (c.command_type.as_str(), c.command_id.as_str()) {
        (CONSUME, CONSUME_ID) => {
            let q: Consume = payload(&c.payload)?;
            q.release.validate()?;
            require(
                q.request_sha256 == q.release.request_sha256
                    && c.expected_head.as_deref() == Some(q.release.predecessor_head.as_str()),
                "marker request or predecessor head differs",
            )
        }
        (NOTE, NOTE_ID) | (OBSERVE, OBSERVE_ID) => {
            require(
                c.payload["consumption_command_id"] == CONSUME_ID,
                "different marker attempt",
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
                    "different marker uncertainty",
                )
            } else {
                let q: Observation = payload(&c.payload)?;
                validate_digest(q.original["consumption_head"].as_str().unwrap_or_default())?;
                require(
                    canonical_record_bytes(&q.original)?.len() <= 131072,
                    "oversized marker terminal",
                )
            }
        }
        _ => Err(invalid("unknown marker operation or identity")),
    }
}

pub fn bound_terminal(
    release: &Release,
    q: &Observation,
    consumption_head: &str,
) -> Result<Value, LabError> {
    require(
        q.role == ROLE && q.consumption_command_id == CONSUME_ID,
        "different marker result owner",
    )?;
    verify_marker_metadata(
        &q.original,
        &MarkerMetadataBinding {
            consumption_head,
            request_sha256: &release.request_sha256,
            request_bytes: release.request_bytes,
            marker_sha256s: [&release.marker_sha256s[0], &release.marker_sha256s[1]],
        },
    )
}

pub fn previous_failure(terminal: &Value) -> bool {
    terminal["success"] == false
        && terminal["exitcode"] == 1
        && terminal["result_status"] == 2
        && terminal["failure_diagnostic"]
            == json!({"schema":"olmo-verified-workspace-failure/2",
            "role":"prepare","phase":"volume_binding","condition":"marker_metadata",
            "errno":null,"storage_role":null,"steps":["asset_check"]})
}

fn prior(d: &Data, release: &Release) -> Result<(), LabError> {
    let workspace = d
        .public_workspace
        .as_ref()
        .ok_or_else(|| conflict("public preparation absent"))?;
    let markers = d
        .volume_markers
        .as_ref()
        .ok_or_else(|| conflict("marker grants absent"))?;
    markers.release.validate()?;
    workspace.release.validate()?;
    let original = &markers.release.selection.markers;
    let selected = ["scratch", "publication"].map(|k| original[k].content_sha256.as_str());
    require(
        d.marker_observation.is_none()
            && d.allocation.generation == release.generation
            && d.allocation.scope_sha256 == SCOPE
            && d.allocation.budget_approval_sha256 == release.budget_approval_sha256
            && d.allocation.valid_from_unix_seconds <= release.valid_from_unix_seconds
            && d.allocation.valid_until_unix_seconds >= release.valid_until_unix_seconds
            && markers.release.budget_approval_sha256 == release.budget_approval_sha256
            && workspace.release.budget_approval_sha256 == release.budget_approval_sha256
            && markers.release.selection_sha256 == release.marker_selection_sha256
            && workspace.release.marker_selection_sha256 == release.marker_selection_sha256
            && selected
                == [
                    release.marker_sha256s[0].as_str(),
                    release.marker_sha256s[1].as_str(),
                ]
            && ["scratch", "publication"].iter().all(|&role| {
                markers.actions.get(role).is_some_and(|a| {
                    a.verified_observation_sha256.is_some()
                        && !a.uncertain
                        && a.incomplete_observation_sha256.is_none()
                }) && d.volume_ids.get(role) == Some(&original[role].volume_id)
            })
            && workspace.actions.len() == 1
            && workspace
                .actions
                .get("prepare")
                .and_then(|a| a.terminal.as_ref())
                .is_some_and(previous_failure),
        "marker grant, prior failure, reservation authority or unconsumed role differs",
    )
}

pub(super) fn reused_job(d: &Data, terminal: &Value) -> bool {
    let crossed = |t: &Value| {
        t["sandbox_id"] == terminal["sandbox_id"] || t["task_id"] == terminal["task_id"]
    };
    d.public_workspace
        .iter()
        .flat_map(|w| w.actions.values())
        .chain(d.volume_markers.iter().flat_map(|m| m.actions.values()))
        .filter_map(|a| a.terminal.as_ref())
        .any(crossed)
        || d.mount_layout
            .iter()
            .filter_map(|m| m.terminal.as_ref())
            .any(crossed)
        || d.actions
            .iter()
            .chain(d.root_recovery.iter().map(|r| &r.prepare))
            .any(|a| {
                a.sandbox_id
                    .as_ref()
                    .is_some_and(|id| terminal["sandbox_id"] == *id)
                    || a.task_id
                        .as_ref()
                        .is_some_and(|id| terminal["task_id"] == *id)
            })
}

pub(super) fn transition(
    c: &Envelope,
    r: &impl StateReader,
    entity: Entity,
    mut d: Data,
) -> Result<Transition, LabError> {
    let mut writes = Vec::new();
    let outcome = if c.command_type == CONSUME {
        let q: Consume = payload(&c.payload)?;
        prior(&d, &q.release)?;
        require(
            required(r, "lab:control")?.data == json!({"paused":true})
                && activation::require_active(r)?.map(|(_, a)| a.activation_id) == d.activation_id
                && r.entity_source_head(KEY, public_workspace::OBSERVE)?
                    .as_deref()
                    == Some(q.release.predecessor_head.as_str()),
            "different current control, activation or predecessor",
        )?;
        let (budget, ledger) = public_workspace::reserve_cpu(
            c,
            r,
            &d,
            &q.release.budget_approval_sha256,
            EXECUTION.into(),
        )?;
        writes.push(budget);
        let result = json!({"role":ROLE,"execution_id":EXECUTION,"attempt_id":CONSUME_ID,"request_sha256":q.request_sha256,
            "guest_sha256":GUEST_SHA,"reservation_nano_usd":CPU_EACH,"maximum_provider_starts":1,"setup_credit":false});
        d.marker_observation = Some(Enrollment {
            release: q.release,
            action: Action {
                ledger,
                consumption_request_sha256: request_hash(c)?,
                incomplete_observation_sha256: None,
                verified_observation_sha256: None,
                terminal: None,
                uncertain: false,
                consumption_head: None,
            },
        });
        result
    } else {
        let entry = d
            .marker_observation
            .as_ref()
            .ok_or_else(|| conflict("marker measurement not consumed"))?;
        let source = r.entity_source_head(KEY, CONSUME)?;
        let head = entry
            .action
            .consumption_head
            .as_ref()
            .or(source.as_ref())
            .ok_or_else(|| conflict("no owned marker consume receipt"))?
            .clone();
        require(
            entry.action.terminal.is_none()
                && c.payload["consumption_request_sha256"]
                    == entry.action.consumption_request_sha256,
            "marker measurement already collected or owned by another request",
        )?;
        let terminal = if c.command_type == OBSERVE {
            let t = bound_terminal(&entry.release, &payload(&c.payload)?, &head)?;
            require(
                !reused_job(&d, &t),
                "marker measurement reused a previous sandbox or task",
            )?;
            Some(t)
        } else {
            None
        };
        let action = &mut d.marker_observation.as_mut().unwrap().action;
        action.consumption_head = Some(head);
        let status = if let Some(t) = terminal {
            let ok = t["success"] == true;
            action.verified_observation_sha256 =
                Some(reserved_paid::digest(&c.payload["original"])?);
            action.terminal = Some(t);
            action.uncertain = false;
            if ok {
                accounting::Status::Completed
            } else {
                accounting::Status::Failed
            }
        } else {
            require(!action.uncertain, "marker uncertainty already recorded")?;
            action.incomplete_observation_sha256 = Some(request_hash(c)?);
            action.uncertain = true;
            accounting::Status::Uncertain
        };
        let before = account(accounting::execution_contribution(&action.ledger))?;
        action.ledger = account(accounting::project_remote_collection(
            &action.ledger,
            CONSUME_ID,
            status,
            false,
        ))?;
        require(
            account(accounting::execution_contribution(&action.ledger))? == before,
            "marker observation changed its cost hold",
        )?;
        json!({"role":ROLE,"execution_id":EXECUTION,"attempt_id":CONSUME_ID,"terminal":action.terminal,
            "uncertain":action.uncertain,"cost_settled":false,"holds_released":false,"setup_credit":false})
    };
    writes.push(changed(entity, to_value(d)?)?);
    Ok(Transition { writes, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Read {
        row: Entity,
        source_kind: &'static str,
        source_head: String,
    }
    impl StateReader for Read {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok((key == KEY).then(|| self.row.clone()))
        }
        fn entity_source_head(&self, key: &str, kind: &str) -> Result<Option<String>, LabError> {
            Ok((key == KEY && kind == self.source_kind).then(|| self.source_head.clone()))
        }
    }
    fn action() -> Action {
        let issued = accounting::project_first_start_consumed(
            &accounting::project_first_claim(
                &accounting::new_first_execution(
                    EXECUTION.into(),
                    CONSUME_ID.into(),
                    Money::new(CPU_EACH).unwrap(),
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        Action {
            ledger: issued,
            consumption_request_sha256: "d".repeat(64),
            incomplete_observation_sha256: None,
            verified_observation_sha256: None,
            terminal: None,
            uncertain: false,
            consumption_head: None,
        }
    }
    fn fixture() -> (Data, Release) {
        let workspace: Value = serde_json::from_str(include_str!(
            "../../lab-store/tests/fixtures/olmo_public_workspace_generated_v2.json"
        ))
        .unwrap();
        let req: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_marker_metadata_generated_request_v1.json"
        ))
        .unwrap();
        let budget = "b".repeat(64);
        let select = volume_markers::Selection {
            schema: "olmo-volume-role-marker-selection/1".into(),
            workspace_id_sha256: effect::WORKSPACE_SHA.into(),
            markers: serde_json::from_value(workspace["grants"].clone()).unwrap(),
            disallow_overwrite_existing_files: true,
        };
        let request = |role: &str| volume_markers::CpuRequest {
            request_sha256: workspace[role]["request_sha256"].as_str().unwrap().into(),
            guest_sha256: workspace[role]["guest_sha256"].as_str().unwrap().into(),
            request_bytes: 12000,
        };
        let cpu = volume_markers::CpuRelease {
            sender_sha256: "e".repeat(64),
            input_sha256: workspace["prepare"]["input_sha256"]
                .as_str()
                .unwrap()
                .into(),
            prepare: request("prepare"),
            verify: request("verify"),
        };
        let selection_sha = reserved_paid::digest(&select).unwrap();
        let rel = Release {
            schema: "olmo-marker-metadata-release/1".into(),
            generation: mount_layout::GENERATION.into(),
            budget_approval_sha256: budget.clone(),
            marker_selection_sha256: selection_sha.clone(),
            marker_sha256s: [
                req["markers"][0].as_str().unwrap().into(),
                req["markers"][1].as_str().unwrap().into(),
            ],
            predecessor_head: "a".repeat(64),
            predecessor_command_id: public_workspace::id("prepare", "observed"),
            predecessor_request_sha256: "c".repeat(64),
            valid_from_unix_seconds: 11,
            valid_until_unix_seconds: 20,
            guest_sha256: GUEST_SHA.into(),
            request_sha256: req["request_sha256"].as_str().unwrap().into(),
            request_bytes: req["request_bytes"].as_u64().unwrap() as usize,
        };
        let marker_release = volume_markers::Release {
            schema: "olmo-corrected-setup-release/1".into(),
            generation: rel.generation.clone(),
            sender_sha256: "e".repeat(64),
            budget_approval_sha256: budget.clone(),
            selection_sha256: selection_sha.clone(),
            selection: select,
            valid_from_unix_seconds: 1,
            valid_until_unix_seconds: 9,
            reservation_per_role_nano_usd: CPU_EACH,
            cpu: cpu.clone(),
        };
        let volume_ids = marker_release
            .selection
            .markers
            .iter()
            .map(|(k, g)| (k.clone(), g.volume_id.clone()))
            .collect();
        let mut marked = action();
        marked.verified_observation_sha256 = Some("f".repeat(64));
        let mut failed = action();
        failed.terminal = Some(
            json!({"success":false,"result_status":2,"exitcode":1,"sandbox_id":"sb-earlier","task_id":"ta-earlier",
            "failure_diagnostic":{"schema":"olmo-verified-workspace-failure/2","role":"prepare","phase":"volume_binding",
            "condition":"marker_metadata","errno":null,"storage_role":null,"steps":["asset_check"]}}),
        );
        let data = Data {
            allocation: Allocation {
                generation: rel.generation.clone(),
                scope_sha256: SCOPE.into(),
                budget_approval_sha256: budget.clone(),
                app_id: "ap-fixture".into(),
                image_id: "im-fixture".into(),
                app_observation_id: "a".into(),
                image_observation_id: "i".into(),
                valid_from_unix_seconds: 1,
                valid_until_unix_seconds: 30,
            },
            activation_id: None,
            volume_ids,
            actions: vec![],
            seed_recovery: None,
            root_recovery: None,
            mount_layout: None,
            volume_markers: Some(volume_markers::Enrollment {
                release: marker_release,
                actions: BTreeMap::from([
                    ("scratch".into(), marked.clone()),
                    ("publication".into(), marked),
                ]),
            }),
            paired_volume: None,
            public_workspace: Some(public_workspace::Enrollment {
                release: public_workspace::Release {
                    schema: "olmo-public-workspace-release/1".into(),
                    generation: rel.generation.clone(),
                    budget_approval_sha256: budget,
                    marker_selection_sha256: selection_sha,
                    valid_from_unix_seconds: 1,
                    valid_until_unix_seconds: 9,
                    cpu,
                },
                actions: BTreeMap::from([("prepare".into(), failed)]),
            }),
            marker_observation: None,
            bound_workspaces: BTreeMap::new(),
            storage: ledger("storage", STORAGE).unwrap(),
            prepare: ledger("prepare", CPU_EACH).unwrap(),
            verify: ledger("verify", CPU_EACH).unwrap(),
        };
        (data, rel)
    }

    #[test]
    fn marker_observation_requires_specific_failure_original_grants_and_unused_diagnostic() {
        let (mut data, release) = fixture();
        release.validate().unwrap();
        prior(&data, &release).unwrap();
        assert!(serde_json::to_value(&data)
            .unwrap()
            .get("marker_observation")
            .is_none());
        let mut crossed = release.clone();
        crossed.marker_sha256s.swap(0, 1);
        assert!(prior(&data, &crossed).is_err());
        crossed = release.clone();
        crossed.valid_until_unix_seconds = 31;
        assert!(prior(&data, &crossed).is_err());
        let entry = data.public_workspace.as_mut().unwrap();
        entry.actions.insert("verify".into(), action());
        assert!(prior(&data, &release).is_err());
        let entry = data.public_workspace.as_mut().unwrap();
        entry.actions.remove("verify");
        entry
            .actions
            .get_mut("prepare")
            .unwrap()
            .terminal
            .as_mut()
            .unwrap()["failure_diagnostic"]["condition"] = json!("os_error");
        assert!(prior(&data, &release).is_err());
        let (mut d, rel) = fixture();
        d.marker_observation = Some(Enrollment {
            release: rel.clone(),
            action: action(),
        });
        assert!(prior(&d, &rel).is_err());
        let mut bad = rel.clone();
        bad.predecessor_command_id = "other-prepare".into();
        assert!(bad.validate().is_err());
    }

    fn cmd(kind: &str, id: &str, payload: Value, head: &str, version: u64) -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: id.into(),
            command_type: kind.into(),
            payload,
            expected_head: Some(head.into()),
            preconditions: BTreeMap::from([(KEY.into(), version)]),
        }
    }

    #[test]
    fn marker_observation_consume_binds_window_budget_and_its_predecessor() {
        let (data, release) = fixture();
        let reader = Read {
            row: created(KIND, "original", to_value(&data).unwrap()),
            source_kind: public_workspace::OBSERVE,
            source_head: release.predecessor_head.clone(),
        };
        let mut claim = cmd(
            CONSUME,
            CONSUME_ID,
            json!({"role":ROLE,"release":release,"request_sha256":release.request_sha256}),
            &reader.source_head,
            reader.row.version,
        );
        claim.preconditions.insert("lab:control".into(), 1);
        assert!(validate(&claim).is_err());
        claim.preconditions.insert("budget:legacy".into(), 1);
        validate(&claim).unwrap();
        assert_eq!(
            super::super::window(&claim, &reader).unwrap(),
            Some((11, 20))
        );
        let mut changed = claim.clone();
        changed.payload["request_sha256"] = json!("e".repeat(64));
        assert!(validate(&changed).is_err());
        changed = claim.clone();
        changed.expected_head = Some("d".repeat(64));
        assert!(validate(&changed).is_err());
        claim.payload["release"]["valid_until_unix_seconds"] = json!(11);
        assert!(validate(&claim).is_err());
    }

    #[test]
    fn marker_observation_uncertainty_and_late_partial_result_preserve_hold_and_setup() {
        let (mut data, release) = fixture();
        let original: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_marker_metadata_collected_failure_v1.json"
        ))
        .unwrap();
        let head = original["consumption_head"].as_str().unwrap();
        let claimed = action();
        let req = claimed.consumption_request_sha256.clone();
        data.marker_observation = Some(Enrollment {
            release,
            action: claimed,
        });
        let held = data.add_contributions(IndexedBudget::empty()).unwrap();
        let before = data.public_workspace.as_ref().unwrap().verified("prepare");
        let mut state = Read {
            row: created(KIND, "original", to_value(&data).unwrap()),
            source_kind: CONSUME,
            source_head: head.into(),
        };
        let note = cmd(
            NOTE,
            NOTE_ID,
            json!({"role":ROLE,"consumption_command_id":CONSUME_ID,
            "consumption_request_sha256":req,"reason":"incomplete_observation"}),
            head,
            state.row.version,
        );
        let noted = super::super::decide(&note, &state).unwrap();
        assert!(super::super::window(&note, &state).unwrap().is_none());
        assert_eq!(noted.writes.len(), 1);
        assert_eq!(noted.outcome["uncertain"], true);
        state.row = noted.writes[0].clone();
        state.source_kind = NOTE;
        state.source_head = "f".repeat(64);
        let observe = cmd(
            OBSERVE,
            OBSERVE_ID,
            json!({"role":ROLE,"consumption_command_id":CONSUME_ID,
            "consumption_request_sha256":req,"original":original}),
            &state.source_head,
            state.row.version,
        );
        let mut crossed = observe.clone();
        crossed.payload["consumption_request_sha256"] = json!("a".repeat(64));
        assert!(super::super::decide(&crossed, &state).is_err());
        assert!(super::super::window(&observe, &state).unwrap().is_none());
        let final_state = super::super::decide(&observe, &state).unwrap();
        assert_eq!(final_state.writes.len(), 1);
        assert_eq!(
            final_state.outcome["terminal"]["measurement_status"],
            "incomplete"
        );
        assert_eq!(final_state.outcome["holds_released"], false);
        assert_eq!(final_state.outcome["setup_credit"], false);
        let after: Data = parse_stored(&final_state.writes[0].data).unwrap();
        assert_eq!(
            after.add_contributions(IndexedBudget::empty()).unwrap(),
            held
        );
        assert_eq!(after.public_workspace.unwrap().verified("prepare"), before);
        assert_eq!(
            after.marker_observation.unwrap().action.ledger.status(),
            accounting::Status::Failed
        );
        state.row = final_state.writes[0].clone();
        let mut repeat = observe;
        repeat.preconditions.insert(KEY.into(), state.row.version);
        assert!(super::super::decide(&repeat, &state).is_err());
    }
}
